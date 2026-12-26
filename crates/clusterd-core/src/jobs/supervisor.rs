//! The supervisor: the small process that stays with one job, from before
//! its command starts until after it has ended. It is `clusterd` itself,
//! started by the agent as `clusterd internal job-run <directory>`, one
//! per job.
//!
//! It exists so that a job does not depend on the agent that started it.
//! The supervisor starts the command, writes what it prints into the job's
//! directory, stops it when asked, and records how it ended — all in that
//! directory (see [`super::dir`]), where an agent finds it whenever it
//! looks. An agent may therefore stop, crash or be upgraded while jobs
//! run, and they carry on.
//!
//! For a job that has a directory of its own, the supervisor also unpacks
//! into it the files that came with the job, before the command starts,
//! and packs what the command left there, after it has ended. Both can be
//! a great deal of reading and writing, which is why they are done here
//! and not in the agent: here they hold nobody up, and count against the
//! job's own limits.
//!
//! It uses no async runtime and no thread pool: a job should cost the
//! machine little more than the job.

use std::io::{PipeReader, Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use clusterd_proto::{printable, JobOutcome, JobResult, JobSpec, MAX_JOB_FAILURE_LEN};
use rustix::process::{kill_process_group, Pid, Signal};
use uuid::Uuid;

use super::archive::{self, PackError, Snapshot, UnpackError};
use super::dir::{remove_tree, JobDir, Requests};
use super::human_bytes;
use super::kept::Keeping;
use crate::oom;

/// How long a job that was asked to stop (SIGTERM) is given before it is
/// killed (SIGKILL).
pub const CANCEL_GRACE: Duration = Duration::from_secs(10);
/// How often the supervisor looks whether it was asked to stop the job.
const POLL: Duration = Duration::from_millis(200);
/// How long, after the command has ended, the supervisor waits for the
/// rest of its output. The output ends when everything that could still
/// write to it is gone; a process the command left behind, outside its
/// process group, can keep it open for ever, and is not waited for.
const OUTPUT_DRAIN: Duration = Duration::from_secs(2);

/// How long the supervisor waits before it tries again to write down how
/// the job ended, when it could not.
const RESULT_RETRY: Duration = Duration::from_secs(1);
/// How often it tries when what is in the way is not a full disk, which
/// may well have room again.
const RESULT_TRIES: u32 = 10;

/// What a job is not told about the agent it was started by: these
/// describe the agent's own service to programs that know systemd, and
/// would be wrong for the job.
const NOT_INHERITED: [&str; 6] = [
    "INVOCATION_ID",
    "JOURNAL_STREAM",
    "NOTIFY_SOCKET",
    "SYSTEMD_EXEC_PID",
    "MEMORY_PRESSURE_WATCH",
    "MEMORY_PRESSURE_WRITE",
];

/// How often a supervisor leaves a sign that it is still with its job. A
/// job that nobody saw end — its machine went down under it — is taken to
/// have run until the last of these, so this is how far off what is said
/// of it can be.
pub const ALIVE_EVERY: Duration = Duration::from_secs(60);

/// What tests need to change about a supervisor.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub cancel_grace: Duration,
    pub alive_every: Duration,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            cancel_grace: CANCEL_GRACE,
            alive_every: ALIVE_EVERY,
        }
    }
}

/// The name of the systemd scope a job is run in, where there is one.
pub fn scope_name(job_id: Uuid) -> String {
    format!("clusterd-job-{job_id}.scope")
}

/// The control group this process is in: what the kernel limits and
/// accounts for it and everything it starts.
pub struct ControlGroup {
    dir: PathBuf,
}

/// Whose memory had run out when the kernel killed something of a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shortage {
    /// The job's: it wanted more than its limit.
    OfTheJob,
    /// The machine's, which anything on it may have used up.
    OfTheMachine,
}

impl ControlGroup {
    /// The control group of this process, on a system that has them in
    /// the one form used here (Linux, version 2).
    pub fn own() -> Option<Self> {
        let text = std::fs::read_to_string("/proc/self/cgroup").ok()?;
        let path = text.lines().find_map(|line| line.strip_prefix("0::"))?;
        let dir = Path::new("/sys/fs/cgroup").join(path.trim_start_matches('/'));
        dir.is_dir().then_some(Self { dir })
    }

    /// The control group of this process if it is the scope made for the
    /// job `job_id` and for nothing else. Only then do its figures
    /// describe the job, and only then may everything in it be killed.
    pub fn of_job(job_id: Uuid) -> Option<Self> {
        let own = Self::own()?;
        (own.dir.file_name()?.to_str()? == scope_name(job_id)).then_some(own)
    }

    fn read(&self, file: &str) -> Option<String> {
        std::fs::read_to_string(self.dir.join(file)).ok()
    }

    /// The value after `key` in a file of `key value` lines.
    fn field(&self, file: &str, key: &str) -> Option<u64> {
        self.read(file)?
            .lines()
            .find_map(|line| line.strip_prefix(key)?.trim().parse().ok())
    }

    /// Whether the memory of what runs in it is limited.
    pub fn memory_limited(&self) -> bool {
        self.read("memory.max")
            .is_some_and(|value| value.trim() != "max")
    }

    /// Whether the processor time of what runs in it is limited.
    pub fn cpu_limited(&self) -> bool {
        self.read("cpu.max")
            .is_some_and(|value| !value.trim_start().starts_with("max"))
    }

    fn peak_mem_bytes(&self) -> Option<u64> {
        self.read("memory.peak")?.trim().parse().ok()
    }

    fn cpu_time_ms(&self) -> Option<u64> {
        Some(self.field("cpu.stat", "usage_usec ")? / 1000)
    }

    /// Whether something in it was killed for want of memory, and whose.
    /// The kernel counts every such kill here, but only those times that
    /// this group's own limit was in the way (`oom`).
    fn shortage(&self) -> Option<Shortage> {
        let count = |what| self.field("memory.events", what);
        match (count("oom_kill "), count("oom ")) {
            (None | Some(0), _) => None,
            (Some(_), Some(0)) => Some(Shortage::OfTheMachine),
            (Some(_), _) => Some(Shortage::OfTheJob),
        }
    }

    /// Kills everything in it — this process included.
    fn kill_all(&self) {
        let _ = std::fs::write(self.dir.join("cgroup.kill"), "1");
    }
}

/// Where the output goes, shared between the thread that copies it and
/// the supervisor, which decides when it is over.
struct Sink {
    keeping: Keeping,
    /// Some of it could not be written down.
    missing: bool,
    closed: bool,
}

/// Copies what the command writes to where the job's output is kept. It is
/// read whatever becomes of it, so that a command is never left waiting on
/// a full pipe.
fn copy_output(mut from: PipeReader, sink: &Mutex<Sink>) {
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let n = match from.read(&mut buffer) {
            Ok(0) => return,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return,
        };
        let mut sink = sink.lock().unwrap_or_else(PoisonError::into_inner);
        if sink.closed {
            return;
        }
        // A full disk, most likely. The command goes on; this is not kept,
        // which is said, and what comes when there is room again is.
        if sink.keeping.add(&buffer[..n]).is_err() {
            sink.missing = true;
        }
    }
}

fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// The directory the job runs in, and — if that is not the one it asked
/// for — a few words on why.
fn working_directory(spec: &JobSpec) -> Result<(PathBuf, Option<String>), String> {
    let home = home_dir();
    let wanted = match spec.cwd.strip_prefix('~') {
        Some(under_home) => match under_home.trim_start_matches('/') {
            "" => home.clone(),
            path => home.join(path),
        },
        None => PathBuf::from(&spec.cwd),
    };
    if wanted.is_dir() {
        return Ok((wanted, None));
    }
    if spec.cwd_required {
        return Err(format!(
            "the directory {} does not exist on this machine",
            wanted.display()
        ));
    }
    let note = format!(
        "the directory it was submitted from, {}, does not exist on this machine",
        wanted.display()
    );
    Ok((home, Some(note)))
}

fn signal_group(group: Option<Pid>, signal: Signal) {
    if let Some(group) = group {
        // Fails once nothing is left in the group, which is the aim.
        let _ = kill_process_group(group, signal);
    }
}

/// Says something in the supervisor's log. Not with `eprintln!`, which
/// panics if it cannot — and the log is on the same disk as everything
/// else, which may be full.
fn note(what: impl std::fmt::Display) {
    let _ = writeln!(std::io::stderr(), "{what}");
}

/// Why a job's command was not started.
enum NotStarted {
    /// This machine cannot start it, for a reason of its own. Another may.
    Here(String),
    /// It cannot be started, as far as can be told from here.
    Anywhere(String),
}

impl NotStarted {
    /// For the error `e`, as told in `said`.
    fn because(e: &std::io::Error, said: String) -> Self {
        if is_the_machines(e) {
            NotStarted::Here(said)
        } else {
            NotStarted::Anywhere(said)
        }
    }
}

impl From<NotStarted> for JobResult {
    fn from(why: NotStarted) -> Self {
        match why {
            NotStarted::Here(reason) => JobResult::refused(&reason),
            NotStarted::Anywhere(reason) => JobResult::failed(&reason),
        }
    }
}

/// Whether an error says something about this machine rather than about
/// what was asked of it: its disk is full or cannot be written to, or it
/// has no more memory, processes or open files to give.
fn is_the_machines(e: &std::io::Error) -> bool {
    use rustix::io::Errno;
    use std::io::ErrorKind;
    is_full(e)
        || matches!(
            e.kind(),
            ErrorKind::ReadOnlyFilesystem | ErrorKind::OutOfMemory | ErrorKind::WouldBlock
        )
        || matches!(
            Errno::from_io_error(e),
            Some(Errno::MFILE | Errno::NFILE | Errno::IO)
        )
}

fn is_full(e: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(e.kind(), ErrorKind::StorageFull | ErrorKind::QuotaExceeded)
}

/// Runs the job in `dir` from start to end and records how it ended.
/// Returns once the result is written; an error means it could not be.
///
/// The caller holds the job's lock for as long as this runs (see
/// [`JobDir::take_lock`]): the agent takes it and hands it to the
/// supervisor process as its standard input.
pub fn supervise(dir: &JobDir, options: Options) -> std::io::Result<JobResult> {
    // A supervisor started again for a job that is over has nothing to do.
    if let Some(result) = dir.result() {
        return Ok(result);
    }
    // Whoever finds the job without this mark takes it that its command
    // never ran. So if the mark cannot be left, it does not.
    dir.mark_begun()?;
    // Without this the job can still be stopped, for as long as the disk
    // takes a file. (The path of a socket may be no longer than about a
    // hundred characters.)
    let requests = dir.take_requests().ok();
    let ended = match dir.spec() {
        Ok(spec) => run(dir, &spec, requests.as_ref(), options),
        Err(e) => Err(NotStarted::Here(format!(
            "the job's description could not be read: {e}"
        ))),
    };
    let result = ended.unwrap_or_else(|why| {
        // What was unpacked for it is of no use now, and may be what the
        // disk is full of.
        let _ = remove_tree(&dir.work_path());
        why.into()
    });
    match write_down(dir, &result) {
        // Taking the mark back says the same, and needs no room.
        Err(_) if result.refused => dir.unmark_begun()?,
        written => written?,
    }
    Ok(result)
}

/// Writes down how the job ended. If the disk is full, for as long as it
/// takes until there is room: nobody else knows how the job ended, and
/// nothing but this can say it. All it takes meanwhile is one process that
/// sleeps.
fn write_down(dir: &JobDir, result: &JobResult) -> std::io::Result<()> {
    let Err(mut e) = dir.write_result(result) else {
        return Ok(());
    };
    // Most likely the job filled the disk itself; this much was kept for
    // the purpose.
    dir.free_reserve();
    for tried in 1u32.. {
        match dir.write_result(result) {
            Ok(()) => return Ok(()),
            Err(again) => e = again,
        }
        let hopeless = result.refused || !dir.path().exists();
        if hopeless || (!is_full(&e) && tried >= RESULT_TRIES) {
            break;
        }
        if tried == 1 {
            note(format!(
                "could not record how the job ended, trying again: {e}"
            ));
        }
        std::thread::sleep(RESULT_RETRY);
    }
    Err(e)
}

/// The job's own directory, for a job that has one: where it is, and what
/// was in it before the command ran.
struct Work {
    path: PathBuf,
    before: Snapshot,
}

/// Makes the job's own directory and unpacks into it the files that came
/// with the job.
fn prepare_work(dir: &JobDir, spec: &JobSpec) -> Result<Work, NotStarted> {
    let path = dir.work_path();
    std::fs::create_dir_all(&path)
        .map_err(|e| NotStarted::Here(format!("the job's directory could not be created: {e}")))?;
    if spec.input_len > 0 {
        // The agent starts the job when all of it has arrived; anything
        // else is a file that was cut short on disk.
        let arrived = dir.input_len();
        if arrived != spec.input_len {
            return Err(NotStarted::Here(format!(
                "the files sent with the job did not arrive whole ({arrived} of {} bytes)",
                spec.input_len
            )));
        }
        archive::unpack(&dir.input_path(), &path).map_err(|e| {
            let said = format!("the files sent with the job could not be unpacked: {e}");
            match &e {
                UnpackError::Io(e) => NotStarted::because(e, said),
                UnpackError::Refused(_) => NotStarted::Anywhere(said),
            }
        })?;
    }
    let before = archive::snapshot(&path).map_err(|e| {
        NotStarted::because(&e, format!("the job's directory could not be read: {e}"))
    })?;
    Ok(Work { path, before })
}

/// Packs what the job left in its directory, for the head. Returns the
/// length of the archive and, if there is something to know about the
/// files, a note.
///
/// Files that cannot be sent — too many, usually — are not lost with the
/// job's directory when the job is forgotten: the directory is moved
/// aside, and the note says where.
fn collect_files(dir: &JobDir, spec: &JobSpec, work: &Work) -> (u64, Option<String>) {
    match archive::pack_changed(
        &work.path,
        &work.before,
        &dir.files_path(),
        spec.max_files_bytes,
    ) {
        Ok(packed) => {
            let note = (packed.left_out > 0).then(|| {
                format!(
                    "{} thing(s) it left that are neither files nor directories were not \
                     brought back",
                    packed.left_out
                )
            });
            (packed.archive_len, note)
        }
        Err(e) => {
            let why = match e {
                PackError::TooLarge { limit } => format!(
                    "the files it left are more than the {} that is brought back",
                    human_bytes(limit)
                ),
                other => format!("the files it left could not be packed ({other})"),
            };
            let kept = dir.kept_path();
            let moved = kept
                .parent()
                .map_or(Ok(()), std::fs::create_dir_all)
                .and_then(|()| std::fs::rename(&work.path, &kept));
            let note = match moved {
                Ok(()) => format!(
                    "{why}; they are kept on the machine that ran it, in {}",
                    kept.display()
                ),
                Err(e) => format!("{why}, and could not be kept either: {e}"),
            };
            (0, Some(printable(&note, MAX_JOB_FAILURE_LEN)))
        }
    }
}

/// What is said of a job that ended as in `outcome` after the kernel had
/// killed it, or something it had started, because the machine had run out
/// of memory.
fn killed_for_the_machine(outcome: &JobOutcome) -> String {
    match outcome {
        JobOutcome::Exited(code) => format!(
            "the machine ran out of memory, and its kernel killed a process of the job, which \
             then ended with exit code {code}"
        ),
        _ => "the machine ran out of memory, and its kernel killed the job, which had not used \
              more than it was given"
            .to_string(),
    }
}

/// Runs the command of the job in `dir`, from everything it needs before
/// it can start to what is to be packed after it has ended.
fn run(
    dir: &JobDir,
    spec: &JobSpec,
    requests: Option<&Requests>,
    options: Options,
) -> Result<JobResult, NotStarted> {
    // A job with a directory of its own runs there; any other, where it
    // was asked to, or at home.
    let work = if spec.collect {
        Some(prepare_work(dir, spec)?)
    } else {
        None
    };
    let (cwd, cwd_note) = match &work {
        Some(work) => (work.path.clone(), None),
        None => working_directory(spec).map_err(NotStarted::Anywhere)?,
    };
    // The command's standard output and standard error are one pipe, so
    // that what it writes to each stays in the order it was written.
    let (keeping, reader, writer, both) = Keeping::open(dir.output(), spec.max_output_bytes)
        .and_then(|mut keeping| {
            keeping.begin()?;
            let (reader, writer) = std::io::pipe()?;
            let both = writer.try_clone()?;
            Ok((keeping, reader, writer, both))
        })
        .map_err(|e| NotStarted::Here(format!("the job's output could not be set up: {e}")))?;

    let control_group = ControlGroup::of_job(dir.job_id());
    let limits_enforced = control_group
        .as_ref()
        .is_some_and(ControlGroup::memory_limited);

    let mut command = Command::new(&spec.argv[0]);
    command
        .args(&spec.argv[1..])
        .current_dir(&cwd)
        .stdin(Stdio::null())
        .stdout(writer)
        .stderr(both)
        // A group of its own, so that the command and whatever it starts
        // can be signalled together, and without the supervisor.
        .process_group(0);
    for name in NOT_INHERITED {
        command.env_remove(name);
    }
    command
        .env("CLUSTERD_JOB_ID", dir.job_id().to_string())
        .env("CLUSTERD_JOB_CPUS", spec.cpus.to_string())
        .env("CLUSTERD_JOB_MEM_BYTES", spec.mem_bytes.to_string())
        // Python holds back what it prints when its output is not a
        // terminal; a job's output should show as it is written.
        .env("PYTHONUNBUFFERED", "1")
        .envs(spec.env.iter().map(|(name, value)| (name, value)));

    let started = Instant::now();
    let spawned = oom::spawn_to_go_first(&mut command);
    // The command now has its own copies of the pipe's writing end. Ours
    // must go, or the output would never end.
    drop(command);
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) => {
            let mut reason = format!(
                "could not start `{}` in {}: {e}",
                spec.argv[0],
                if work.is_some() {
                    "the job's own directory".to_string()
                } else {
                    cwd.display().to_string()
                }
            );
            if let Some(note) = cwd_note {
                reason.push_str(&format!(" ({note})"));
            }
            return Err(NotStarted::because(&e, reason));
        }
    };
    // Not fatal: the head then learns that the job ran when it ends.
    if let Err(e) = dir.write_started(&cwd.display().to_string(), limits_enforced) {
        note(format!("could not record that the job started: {e}"));
    }

    let group = Pid::from_raw(child.id() as i32);
    let sink = Arc::new(Mutex::new(Sink {
        keeping,
        missing: false,
        closed: false,
    }));
    let copier = {
        let sink = sink.clone();
        std::thread::spawn(move || copy_output(reader, &sink))
    };
    let (ended, wait) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = ended.send(child.wait());
    });

    let time_limit = (spec.time_limit_secs > 0).then(|| Duration::from_secs(spec.time_limit_secs));
    // When the job was told to stop, and whether that was because someone
    // asked or because its time was up.
    let mut told_to_stop: Option<Instant> = None;
    let mut cancelled = false;
    let mut timed_out = false;
    let mut killed = false;
    let mut last_sign = Instant::now();
    let status = loop {
        match wait.recv_timeout(POLL) {
            Ok(status) => break status,
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                break Err(std::io::Error::other("lost track of the command"))
            }
        }
        match told_to_stop {
            None => {
                cancelled = dir.cancel_requested() || requests.is_some_and(Requests::any);
                timed_out =
                    !cancelled && time_limit.is_some_and(|limit| started.elapsed() >= limit);
                if cancelled || timed_out {
                    signal_group(group, Signal::TERM);
                    told_to_stop = Some(Instant::now());
                }
            }
            Some(since) if !killed && since.elapsed() >= options.cancel_grace => {
                signal_group(group, Signal::KILL);
                killed = true;
            }
            Some(_) => {}
        }
        if last_sign.elapsed() >= options.alive_every {
            dir.mark_alive();
            last_sign = Instant::now();
        }
    };
    let wall_time = started.elapsed();

    // The job is over when its command is. Whatever the command started
    // and left behind goes with it.
    signal_group(group, Signal::KILL);
    let deadline = Instant::now() + OUTPUT_DRAIN;
    while !copier.is_finished() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let (output_len, output_truncated) = {
        let mut sink = sink.lock().unwrap_or_else(PoisonError::into_inner);
        // From here on nothing more is added, whatever still arrives.
        sink.closed = true;
        let _ = sink.keeping.kept().sync();
        let range = sink.keeping.range();
        (range.end, sink.missing || range.start > 0)
    };

    let mut outcome = match status {
        Ok(status) => match (status.code(), status.signal()) {
            (Some(code), _) => JobOutcome::Exited(code as u8),
            (None, Some(signal)) => JobOutcome::Signaled(signal.clamp(1, 64) as u8),
            (None, None) => JobOutcome::Failed(
                "the command ended in a way the system did not explain".to_string(),
            ),
        },
        Err(e) => JobOutcome::Failed(format!("the command's end could not be observed: {e}")),
    };
    // The figures are the command's: read before the files it left are
    // packed, which is the supervisor's work and not the job's.
    let shortage = control_group.as_ref().and_then(ControlGroup::shortage);
    // Killed for what others had used, it did not end by itself, as little
    // as if its machine had gone down: it may be run again if its submitter
    // allows that. One that got over it, or that was told to stop, ended as
    // it did.
    let lost = shortage == Some(Shortage::OfTheMachine)
        && outcome != JobOutcome::Exited(0)
        && !cancelled
        && !timed_out;
    if lost {
        outcome = JobOutcome::Failed(killed_for_the_machine(&outcome));
    }
    let peak_mem_bytes = control_group
        .as_ref()
        .and_then(ControlGroup::peak_mem_bytes);
    let cpu_time_ms = control_group.as_ref().and_then(ControlGroup::cpu_time_ms);
    let (files_len, files_note) = match &work {
        Some(work) => collect_files(dir, spec, work),
        None => (0, None),
    };
    Ok(JobResult {
        outcome,
        output_len,
        output_truncated,
        cancelled,
        out_of_memory: shortage == Some(Shortage::OfTheJob),
        peak_mem_bytes,
        cpu_time_ms,
        wall_time_ms: u64::try_from(wall_time.as_millis()).unwrap_or(u64::MAX),
        files_len,
        files_note,
        timed_out,
        lost,
        refused: false,
    })
}

/// What `clusterd internal job-run` does: supervises the job in `path`,
/// and takes with it whatever the job left running.
pub fn run_as_process(path: &Path) -> std::io::Result<()> {
    let dir = JobDir::open(path).ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{} is not a job directory", path.display()),
        )
    })?;
    let supervised = supervise(&dir, Options::default());
    // Last of all, and only in a scope made for this job: everything in
    // it is killed — processes the command left outside its own process
    // group, and this one. The result is on disk by now.
    if let Some(control_group) = ControlGroup::of_job(dir.job_id()) {
        control_group.kill_all();
    }
    supervised.map(drop)
}

/// What `clusterd internal job-probe` does: says what the control group
/// it was started in limits. The launcher starts it the way it would
/// start a job, to find out what that way achieves on this machine.
pub fn probe() -> String {
    let group = ControlGroup::own();
    let yes_no = |limited: bool| if limited { "yes" } else { "no" };
    format!(
        "memory={} cpu={}",
        yes_no(group.as_ref().is_some_and(ControlGroup::memory_limited)),
        yes_no(group.as_ref().is_some_and(ControlGroup::cpu_limited)),
    )
}

#[cfg(test)]
mod tests {
    use super::super::dir::tests::spec;
    use super::*;

    fn quick() -> Options {
        Options {
            cancel_grace: Duration::from_millis(300),
            alive_every: Duration::from_millis(100),
        }
    }

    /// A job directory for `sh -c script`, and the folder that holds it.
    fn job(script: &str, change: impl FnOnce(&mut JobSpec)) -> (tempfile::TempDir, JobDir) {
        let jobs = tempfile::tempdir().unwrap();
        let mut spec = spec(&["sh", "-c", script]);
        change(&mut spec);
        let dir = JobDir::create(jobs.path(), Uuid::now_v7(), &spec).unwrap();
        (jobs, dir)
    }

    fn output(dir: &JobDir) -> String {
        String::from_utf8(std::fs::read(dir.path().join("output")).unwrap()).unwrap()
    }

    /// How much the command has written so far.
    fn written(dir: &JobDir) -> u64 {
        dir.output().range().unwrap().end
    }

    #[test]
    fn a_running_job_leaves_a_sign_of_life_that_says_how_long_it_has_run() {
        // Silent for half a second: only the supervisor's own sign shows
        // that it was there all that time.
        let (_jobs, dir) = job("sleep 0.5", |_| {});
        supervise(&dir, quick()).unwrap();
        let ran = dir.ran_for_at_least().expect("it started");
        assert!(ran >= Duration::from_millis(300), "{ran:?}");
        assert!(ran < Duration::from_secs(5), "{ran:?}");
    }

    #[test]
    fn a_command_runs_and_its_output_and_exit_code_are_recorded() {
        let (_jobs, dir) = job("echo out; echo err >&2; exit 3", |_| {});
        let result = supervise(&dir, quick()).unwrap();

        assert_eq!(result.outcome, JobOutcome::Exited(3));
        assert_eq!(output(&dir), "out\nerr\n");
        assert_eq!(result.output_len, 8);
        assert!(!result.output_truncated && !result.cancelled && !result.out_of_memory);
        // What the supervisor returned is what is on disk for the agent.
        assert_eq!(dir.result(), Some(result));
        assert!(dir.started().is_some());
    }

    #[test]
    fn a_job_is_told_what_it_is_and_what_it_was_given() {
        let (_jobs, dir) = job(
            "echo $CLUSTERD_JOB_ID $CLUSTERD_JOB_CPUS $CLUSTERD_JOB_MEM_BYTES $SEED $PYTHONUNBUFFERED",
            |spec| {
                spec.cpus = 3;
                spec.env = vec![("SEED".to_string(), "41".to_string())];
            },
        );
        supervise(&dir, quick()).unwrap();
        assert_eq!(
            output(&dir),
            format!("{} 3 {} 41 1\n", dir.job_id(), 64 << 20)
        );
    }

    #[test]
    fn what_the_submitter_sets_wins_over_what_is_set_for_it() {
        let (_jobs, dir) = job("echo [$PYTHONUNBUFFERED]", |spec| {
            spec.env = vec![("PYTHONUNBUFFERED".to_string(), String::new())];
        });
        supervise(&dir, quick()).unwrap();
        assert_eq!(output(&dir), "[]\n");
    }

    #[test]
    fn a_job_runs_where_it_was_asked_to() {
        let place = tempfile::tempdir().unwrap();
        let place_path = std::fs::canonicalize(place.path()).unwrap();
        let (_jobs, dir) = job("pwd", |spec| {
            spec.cwd = place_path.to_str().unwrap().to_string();
        });
        supervise(&dir, quick()).unwrap();
        assert_eq!(output(&dir).trim(), place_path.to_str().unwrap());
        assert_eq!(
            dir.started().unwrap().0,
            place_path.to_str().unwrap(),
            "and says so"
        );
    }

    #[test]
    fn a_directory_that_is_not_there_is_replaced_by_home_unless_it_was_insisted_on() {
        let (_jobs, dir) = job("pwd", |spec| {
            spec.cwd = "/no/such/directory".to_string();
        });
        let result = supervise(&dir, quick()).unwrap();
        assert_eq!(result.outcome, JobOutcome::Exited(0));
        let home = std::fs::canonicalize(home_dir()).unwrap();
        assert_eq!(
            std::fs::canonicalize(output(&dir).trim()).unwrap(),
            home,
            "ran in the home directory"
        );

        let (_jobs, dir) = job("pwd", |spec| {
            spec.cwd = "/no/such/directory".to_string();
            spec.cwd_required = true;
        });
        let result = supervise(&dir, quick()).unwrap();
        match result.outcome {
            JobOutcome::Failed(reason) => {
                assert!(
                    reason.contains("/no/such/directory does not exist"),
                    "{reason}"
                )
            }
            other => panic!("expected a failure, got {other:?}"),
        }
        assert!(dir.started().is_none(), "nothing was started");
    }

    #[test]
    fn a_path_under_home_is_found_under_this_machines_home() {
        let spec_for = |cwd: &str| {
            let mut spec = spec(&["true"]);
            spec.cwd = cwd.to_string();
            spec
        };
        let home = home_dir();
        assert_eq!(
            working_directory(&spec_for("~")).unwrap(),
            (home.clone(), None)
        );
        // Whatever is under home on this machine, the path is built on it.
        let (dir, note) = working_directory(&spec_for("~/no-such-dir-here")).unwrap();
        assert_eq!(dir, home);
        assert!(note
            .unwrap()
            .contains(home.join("no-such-dir-here").to_str().unwrap()));
    }

    #[test]
    fn a_command_that_does_not_exist_is_reported_with_where_it_was_looked_for() {
        let jobs = tempfile::tempdir().unwrap();
        let mut asked = spec(&["./no-such-program", "--seed", "3"]);
        asked.cwd = "/no/such/directory".to_string();
        let dir = JobDir::create(jobs.path(), Uuid::now_v7(), &asked).unwrap();

        let result = supervise(&dir, quick()).unwrap();
        match &result.outcome {
            JobOutcome::Failed(reason) => {
                assert!(
                    reason.contains("could not start `./no-such-program`"),
                    "{reason}"
                );
                assert!(
                    reason.contains("/no/such/directory, does not exist"),
                    "{reason}"
                );
            }
            other => panic!("expected a failure, got {other:?}"),
        }
        assert!(!result.refused, "no machine is asked twice for it");
        assert!(dir.started().is_none());
        assert_eq!(dir.result(), Some(result));
    }

    #[test]
    fn a_command_killed_by_a_signal_is_reported_as_such() {
        let (_jobs, dir) = job("kill -9 $$", |_| {});
        let result = supervise(&dir, quick()).unwrap();
        assert_eq!(result.outcome, JobOutcome::Signaled(9));
        assert!(!result.cancelled);
    }

    #[test]
    fn of_a_command_that_writes_a_great_deal_the_end_is_kept() {
        // 340 KB against a limit of 100 KiB.
        let (_jobs, dir) = job("seq 1 60000; echo the end; exit 7", |spec| {
            spec.max_output_bytes = 100 * 1024
        });
        let result = supervise(&dir, quick()).unwrap();
        assert_eq!(result.outcome, JobOutcome::Exited(7));
        assert!(result.output_truncated);
        let whole: String = (1..=60_000)
            .map(|line| format!("{line}\n"))
            .chain(["the end\n".to_string()])
            .collect();
        assert_eq!(result.output_len, whole.len() as u64);

        let range = dir.output().range().unwrap();
        assert_eq!(range.end, result.output_len);
        assert!((50 * 1024..=100 * 1024).contains(&(range.end - range.start)));
        let mut kept = Vec::new();
        while range.start + (kept.len() as u64) < range.end {
            let at = range.start + kept.len() as u64;
            kept.extend(dir.output().read(at, 1 << 20).unwrap());
        }
        assert_eq!(kept, whole.as_bytes()[range.start as usize..]);
    }

    #[test]
    fn a_job_asked_to_stop_is_stopped_and_says_it_was_asked() {
        let (_jobs, dir) = job("echo started; sleep 30", |_| {});
        let canceller = {
            let dir = dir.clone();
            std::thread::spawn(move || {
                // Once it is really running.
                while written(&dir) == 0 {
                    std::thread::sleep(Duration::from_millis(10));
                }
                dir.request_cancel().unwrap();
            })
        };
        let began = Instant::now();
        let result = supervise(&dir, quick()).unwrap();
        canceller.join().unwrap();

        assert!(result.cancelled);
        assert_eq!(
            result.outcome,
            JobOutcome::Signaled(15),
            "SIGTERM was enough"
        );
        assert!(began.elapsed() < Duration::from_secs(10));
        assert_eq!(output(&dir), "started\n");
    }

    #[test]
    fn a_job_that_ignores_the_request_is_killed_after_the_grace_period() {
        let (_jobs, dir) = job(
            "trap '' TERM; echo started; while :; do sleep 1; done",
            |_| {},
        );
        let canceller = {
            let dir = dir.clone();
            std::thread::spawn(move || {
                while written(&dir) == 0 {
                    std::thread::sleep(Duration::from_millis(10));
                }
                dir.request_cancel().unwrap();
            })
        };
        let result = supervise(&dir, quick()).unwrap();
        canceller.join().unwrap();
        assert!(result.cancelled);
        assert_eq!(result.outcome, JobOutcome::Signaled(9));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_job_whose_mark_does_not_fit_on_the_disk_has_not_begun() {
        // Regression test: the file was there, if empty, and the job taken
        // for one that had been running and was lost. Another machine could
        // have run it.
        let (_jobs, dir) = job("echo ran", |_| {});
        std::os::unix::fs::symlink("/dev/full", dir.path().join("begun")).unwrap();
        let refused = supervise(&dir, quick()).unwrap_err();
        assert!(is_full(&refused), "{refused}");
        assert!(!dir.begun());
        assert_eq!(dir.result(), None);
        assert_eq!(written(&dir), 0);
    }

    #[test]
    fn a_job_can_be_stopped_while_the_disk_takes_nothing() {
        use std::os::unix::fs::PermissionsExt;
        // Regression test: to ask for it took a file. So a job that had
        // filled the disk could not be stopped, and one on a disk gone
        // read-only neither. (Here, a directory that takes no more files.)
        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        let mut jobs = tmp.path().to_path_buf();
        if cfg!(target_os = "linux") {
            // Elsewhere the path of a socket has to be short.
            jobs.push("a-long-way-down".repeat(10));
            std::fs::create_dir(&jobs).unwrap();
        }
        let spec = spec(&["sh", "-c", "echo started; sleep 30"]);
        let dir = JobDir::create(&jobs, Uuid::now_v7(), &spec).unwrap();
        let takes_files = |yes: bool| {
            let mode = std::fs::Permissions::from_mode(if yes { 0o700 } else { 0o500 });
            std::fs::set_permissions(dir.path(), mode).unwrap();
        };
        let began = Instant::now();
        let result = std::thread::scope(|threads| {
            let supervising = threads.spawn(|| supervise(&dir, quick()).unwrap());
            while written(&dir) == 0 {
                std::thread::sleep(Duration::from_millis(10));
            }
            takes_files(false);
            let asked = dir.request_cancel();
            // For the result: that is tried again.
            std::thread::sleep(Duration::from_millis(500));
            takes_files(true);
            let no_file = !dir.cancel_requested();
            // Not without stopping it, whatever comes out.
            dir.request_cancel().unwrap();
            let result = supervising.join().unwrap();
            asked.unwrap();
            assert!(no_file, "the directory was to take none");
            result
        });
        assert!(result.cancelled);
        assert_eq!(result.outcome, JobOutcome::Signaled(15));
        assert!(began.elapsed() < Duration::from_secs(10));
        // Nobody is there to be asked any more: what is said then is what
        // the disk had against the file.
        std::fs::remove_file(dir.path().join("cancel")).unwrap();
        takes_files(false);
        let nobody = dir.request_cancel();
        takes_files(true);
        let said = nobody.unwrap_err().kind();
        assert_eq!(said, std::io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn what_the_command_leaves_running_goes_with_it() {
        // The command starts something in the background and exits at
        // once. The job is then over: it must not take the 30 seconds of
        // what was left behind, which would also keep the output open.
        let (_jobs, dir) = job("sleep 30 & echo parent done", |_| {});
        let began = Instant::now();
        let result = supervise(&dir, quick()).unwrap();
        assert_eq!(result.outcome, JobOutcome::Exited(0));
        assert!(
            began.elapsed() < Duration::from_secs(10),
            "took {:?}",
            began.elapsed()
        );
        assert_eq!(output(&dir), "parent done\n");
    }

    #[test]
    fn supervising_a_job_that_is_over_changes_nothing() {
        let (_jobs, dir) = job("echo once", |_| {});
        let first = supervise(&dir, quick()).unwrap();
        let again = supervise(&dir, quick()).unwrap();
        assert_eq!(first, again);
        assert_eq!(output(&dir), "once\n", "the command did not run twice");
    }

    #[test]
    fn a_job_whose_description_is_unreadable_was_not_started_here() {
        let (_jobs, dir) = job("true", |_| {});
        std::fs::write(dir.path().join("spec"), b"\xff\xff").unwrap();
        let result = supervise(&dir, quick()).unwrap();
        assert!(matches!(result.outcome, JobOutcome::Failed(_)));
        assert!(result.refused, "{result:?}");
        assert_eq!(dir.result(), Some(result));
    }

    #[test]
    fn what_the_machine_lacks_is_told_from_what_the_job_asked_for() {
        use rustix::io::Errno;
        let error = |errno: Errno| std::io::Error::from_raw_os_error(errno.raw_os_error());
        for its_own in [
            Errno::NOSPC,
            Errno::DQUOT,
            Errno::ROFS,
            Errno::NOMEM,
            Errno::AGAIN,
            Errno::MFILE,
            Errno::NFILE,
            Errno::IO,
        ] {
            assert!(is_the_machines(&error(its_own)), "{its_own:?}");
        }
        // No such program; not one that may be run; more arguments than a
        // program can be given: no machine would do better.
        for the_jobs in [
            Errno::NOENT,
            Errno::ACCESS,
            Errno::TOOBIG,
            Errno::NAMETOOLONG,
        ] {
            assert!(!is_the_machines(&error(the_jobs)), "{the_jobs:?}");
        }
        // As `tar` passes an error of the disk on: with its kind only.
        let wrapped = std::io::Error::new(error(Errno::NOSPC).kind(), "failed to unpack");
        assert!(is_the_machines(&wrapped));
    }

    #[test]
    fn a_job_that_cannot_be_set_up_was_not_started_here_and_says_so() {
        // Something is in the way of its output.
        let (_jobs, dir) = job("echo ran > ran.txt", |_| {});
        std::fs::create_dir(dir.path().join("output")).unwrap();
        let result = supervise(&dir, quick()).unwrap();
        assert!(result.refused && !result.lost, "{result:?}");
        assert!(dir.started().is_none());
        assert_eq!(dir.result(), Some(result));

        // Nor can that be written down: then taking the mark back says it.
        let (_jobs, dir) = job("echo ran", |_| {});
        std::fs::create_dir(dir.path().join("output")).unwrap();
        std::fs::create_dir(dir.path().join("result.tmp")).unwrap();
        assert!(supervise(&dir, quick()).unwrap().refused);
        assert!(dir.result().is_none());
        assert!(!dir.begun(), "as if no supervisor had ever run");

        // And if not even the mark can be left, nothing is started.
        let (_jobs, dir) = job("echo ran", |_| {});
        std::fs::create_dir(dir.path().join("begun")).unwrap();
        assert!(supervise(&dir, quick()).is_err());
        assert!(dir.started().is_none());
    }

    #[test]
    fn how_a_job_ended_is_written_down_as_soon_as_it_can_be() {
        let (_jobs, dir) = job("echo done; exit 6", |_| {});
        let in_the_way = dir.path().join("result.tmp");
        std::fs::create_dir(&in_the_way).unwrap();
        let out_of_the_way = {
            let dir = dir.clone();
            std::thread::spawn(move || {
                while written(&dir) == 0 {
                    std::thread::sleep(Duration::from_millis(10));
                }
                std::thread::sleep(Duration::from_millis(500));
                assert!(dir.result().is_none());
                std::fs::remove_dir(in_the_way).unwrap();
            })
        };
        let result = supervise(&dir, quick()).unwrap();
        out_of_the_way.join().unwrap();
        assert_eq!(result.outcome, JobOutcome::Exited(6));
        assert_eq!(dir.result(), Some(result));
    }

    // -- a job with a directory of its own -----------------------------------

    use super::super::archive::Source;
    use super::super::dir::tests::collected;

    /// A job directory for a job that has its own, running `sh -c
    /// script`, with `files` (name and content) sent along.
    fn job_with_files(
        script: &str,
        files: &[(&str, &[u8])],
        change: impl FnOnce(&mut JobSpec),
    ) -> (tempfile::TempDir, JobDir) {
        // Laid out as an agent's data directory is, so that what is kept
        // aside lands inside it.
        let data = tempfile::tempdir().unwrap();
        let jobs = data.path().join("jobs");
        std::fs::create_dir(&jobs).unwrap();
        let mut spec = collected(&["sh", "-c", script]);

        let staging = tempfile::tempdir().unwrap();
        let archive_path = staging.path().join("input.tar");
        if !files.is_empty() {
            let sources = staging.path().join("sources");
            std::fs::create_dir(&sources).unwrap();
            for (name, content) in files {
                let path = sources.join(name);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, content).unwrap();
            }
            let all = Source {
                path: sources,
                contents_only: true,
            };
            let packed = archive::pack_named(&[all], &archive_path, 1 << 30).unwrap();
            spec.input_len = packed.archive_len;
        }
        change(&mut spec);
        let dir = JobDir::create(&jobs, Uuid::now_v7(), &spec).unwrap();
        if !files.is_empty() {
            std::fs::copy(&archive_path, dir.input_path()).unwrap();
        }
        (data, dir)
    }

    /// What is in the archive of files a job left, by name.
    fn files_left(dir: &JobDir) -> Vec<(String, Vec<u8>)> {
        let dest = tempfile::tempdir().unwrap();
        let mut files: Vec<(String, Vec<u8>)> = archive::unpack(&dir.files_path(), dest.path())
            .unwrap()
            .into_iter()
            .map(|(path, _)| {
                let content = std::fs::read(dest.path().join(&path)).unwrap();
                (path.to_str().unwrap().to_string(), content)
            })
            .collect();
        files.sort();
        files
    }

    #[test]
    fn a_job_runs_among_the_files_sent_with_it_and_what_it_leaves_is_packed() {
        let (_data, dir) = job_with_files(
            "cat params.txt; ls; echo result of $(cat params.txt) > result.txt; mkdir out; \
             echo plot > out/plot.dat",
            &[
                ("params.txt", b"seed 3\n"),
                ("lib/helper.sh", b"# helper\n"),
            ],
            |_| {},
        );
        let result = supervise(&dir, quick()).unwrap();
        assert_eq!(result.outcome, JobOutcome::Exited(0));
        assert_eq!(output(&dir), "seed 3\nlib\nparams.txt\n");
        // It ran in its own directory, and says so.
        let (cwd, _) = dir.started().unwrap();
        assert_eq!(Path::new(&cwd), dir.work_path());

        // What it wrote comes back; what it was only sent does not.
        assert_eq!(result.files_len, dir.files_len());
        assert!(result.files_len > 0);
        assert_eq!(result.files_note, None);
        assert_eq!(
            files_left(&dir),
            [
                ("out/plot.dat".to_string(), b"plot\n".to_vec()),
                ("result.txt".to_string(), b"result of seed 3\n".to_vec()),
            ]
        );
    }

    #[test]
    fn a_job_that_leaves_nothing_has_no_archive_and_one_without_a_directory_is_not_asked() {
        let (_data, dir) = job_with_files("cat params.txt", &[("params.txt", b"x\n")], |_| {});
        let result = supervise(&dir, quick()).unwrap();
        assert_eq!((result.files_len, result.files_note.clone()), (0, None));
        assert!(!dir.files_path().exists());

        // Without a directory of its own, a job's files are its own
        // business: whatever it writes where it runs stays there.
        let place = tempfile::tempdir().unwrap();
        let (_jobs, dir) = job("echo x > left-here.txt", |spec| {
            spec.cwd = place.path().to_str().unwrap().to_string();
        });
        let result = supervise(&dir, quick()).unwrap();
        assert_eq!(result.files_len, 0);
        assert!(place.path().join("left-here.txt").exists());
        assert!(!dir.work_path().exists());
    }

    #[test]
    fn files_too_large_to_bring_back_are_kept_and_the_result_says_where() {
        let (data, dir) = job_with_files(
            "head -c 300000 /dev/zero > big.bin; echo small > small.txt",
            &[],
            |spec| spec.max_files_bytes = 100_000,
        );
        let result = supervise(&dir, quick()).unwrap();
        assert_eq!(
            result.outcome,
            JobOutcome::Exited(0),
            "the job itself did well"
        );
        assert_eq!(result.files_len, 0);
        let note = result.files_note.unwrap();
        assert!(
            note.contains("more than the 97.7KB that is brought back"),
            "{note}"
        );
        let kept = data.path().join("kept").join(dir.job_id().to_string());
        assert!(note.contains(kept.to_str().unwrap()), "{note}");
        // Not lost: moved out of the directory that goes with the job.
        assert_eq!(
            std::fs::metadata(kept.join("big.bin")).unwrap().len(),
            300_000
        );
        assert!(kept.join("small.txt").exists());
        assert!(!dir.work_path().exists());
    }

    #[test]
    fn what_is_not_a_file_is_left_out_and_counted() {
        let (_data, dir) = job_with_files("echo x > real.txt; ln -s real.txt link", &[], |_| {});
        let result = supervise(&dir, quick()).unwrap();
        assert_eq!(
            files_left(&dir),
            [("real.txt".to_string(), b"x\n".to_vec())]
        );
        assert!(
            result
                .files_note
                .as_deref()
                .unwrap()
                .starts_with("1 thing(s)"),
            "{:?}",
            result.files_note
        );
    }

    #[test]
    fn files_that_did_not_arrive_whole_or_are_no_archive_stop_the_job_before_it_starts() {
        let (_data, dir) = job_with_files("echo should not run", &[("a.txt", b"a")], |_| {});
        // Cut short on disk.
        let whole = std::fs::read(dir.input_path()).unwrap();
        std::fs::write(dir.input_path(), &whole[..whole.len() / 2]).unwrap();
        let result = supervise(&dir, quick()).unwrap();
        match &result.outcome {
            JobOutcome::Failed(reason) => {
                assert!(reason.contains("did not arrive whole"), "{reason}")
            }
            other => panic!("expected a failure, got {other:?}"),
        }
        assert!(result.refused, "that is this machine's disk's doing");
        assert!(dir.started().is_none());
        assert_eq!(written(&dir), 0, "the command never ran");

        // The right length, and not an archive.
        let (_data, dir) = job_with_files("echo should not run", &[("a.txt", b"a")], |_| {});
        std::fs::write(dir.input_path(), vec![0xa5u8; whole.len()]).unwrap();
        let result = supervise(&dir, quick()).unwrap();
        match &result.outcome {
            JobOutcome::Failed(reason) => {
                assert!(reason.contains("could not be unpacked"), "{reason}")
            }
            other => panic!("expected a failure, got {other:?}"),
        }
        assert!(!result.refused, "no machine could unpack that");
        assert!(dir.started().is_none());
        assert!(!dir.work_path().exists(), "nothing of it is left");
    }

    #[test]
    fn a_job_that_runs_past_its_time_is_stopped_and_says_so() {
        let (_jobs, dir) = job("echo started; sleep 30", |spec| spec.time_limit_secs = 1);
        let began = Instant::now();
        let result = supervise(&dir, quick()).unwrap();
        assert!(result.timed_out);
        assert!(!result.cancelled, "nobody asked");
        assert_eq!(result.outcome, JobOutcome::Signaled(15));
        assert!(began.elapsed() >= Duration::from_secs(1));
        assert!(began.elapsed() < Duration::from_secs(10));
        assert_eq!(output(&dir), "started\n");

        // One that ends in time is not touched.
        let (_jobs, dir) = job("echo quick", |spec| spec.time_limit_secs = 30);
        let result = supervise(&dir, quick()).unwrap();
        assert!(!result.timed_out);
        assert_eq!(result.outcome, JobOutcome::Exited(0));
    }

    #[test]
    fn what_a_stopped_job_had_written_is_still_brought_back() {
        let (_data, dir) = job_with_files(
            "echo partial > partial.txt; echo started; sleep 30",
            &[],
            |spec| spec.time_limit_secs = 1,
        );
        let result = supervise(&dir, quick()).unwrap();
        assert!(result.timed_out);
        assert_eq!(
            files_left(&dir),
            [("partial.txt".to_string(), b"partial\n".to_vec())]
        );
    }

    #[test]
    fn a_job_killed_for_its_own_use_of_memory_is_told_from_one_killed_for_the_machine() {
        let dir = tempfile::tempdir().unwrap();
        let group = ControlGroup {
            dir: dir.path().to_path_buf(),
        };
        assert_eq!(group.shortage(), None, "no such file");
        let counted = |oom: &str, kills: u32| {
            let events =
                format!("low 0\nhigh 0\nmax 35\n{oom}oom_kill {kills}\noom_group_kill 0\n");
            std::fs::write(dir.path().join("memory.events"), events).unwrap();
            group.shortage()
        };
        assert_eq!(counted("oom 0\n", 0), None);
        // It reached its limit, and what it asked for was found after all.
        assert_eq!(counted("oom 1\n", 0), None);
        assert_eq!(counted("oom 1\n", 1), Some(Shortage::OfTheJob));
        // As a job was found that the kernel had killed for what a compiler
        // on the same machine had used.
        assert_eq!(counted("oom 0\n", 1), Some(Shortage::OfTheMachine));
        // A kernel that does not say: as it is most of the time.
        assert_eq!(counted("", 1), Some(Shortage::OfTheJob));

        let killed = killed_for_the_machine(&JobOutcome::Signaled(9));
        assert!(killed.contains("killed the job"), "{killed}");
        let went_on = killed_for_the_machine(&JobOutcome::Exited(2));
        assert!(went_on.contains("a process of the job"), "{went_on}");
        assert!(went_on.ends_with("exit code 2"), "{went_on}");
        assert!(killed.len().max(went_on.len()) <= MAX_JOB_FAILURE_LEN);
    }

    #[test]
    fn scope_names_are_what_systemd_accepts() {
        let name = scope_name(Uuid::nil());
        assert_eq!(
            name,
            "clusterd-job-00000000-0000-0000-0000-000000000000.scope"
        );
        assert!(name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.')));
    }

    #[test]
    fn the_probe_answers_in_the_form_the_launcher_reads() {
        let answer = probe();
        assert!(answer.starts_with("memory="), "{answer}");
        assert!(answer.contains(" cpu="), "{answer}");
    }
}
