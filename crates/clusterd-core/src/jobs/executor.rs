//! What an agent does with the jobs it holds, and what it tells the head
//! about them.
//!
//! An agent *holds* a job from the moment the head gives it until the head
//! has acknowledged its result. The executor keeps nothing about a job
//! that is not also in the job's directory ([`super::dir`]) — so an agent
//! that starts finds the jobs of the agent before it and carries on with
//! them — except where the conversation with the head stands, which is
//! worked out again on every new connection anyway.
//!
//! That conversation, for each job, goes in this order, and each part of
//! it is repeated after a reconnection until the head has taken it:
//!
//! 1. `JobInputAck`, if files come with the job: how much of them is here.
//!    The head answers with the next piece (`JobInput`), and so on until
//!    all of it is here; only then is the job started.
//! 2. `JobStarted`, once the command runs.
//! 3. `JobOutput`, in pieces, each acknowledged by the head with the
//!    position it has reached — so that output is neither lost nor
//!    repeated, however often the connection breaks. A few pieces may be
//!    on their way at once ([`STREAM_WINDOW`]): waiting for each one's
//!    acknowledgement before sending the next would make the speed of a
//!    transfer one piece per round trip of the network, which between
//!    machines on a slow link is a small fraction of what the link
//!    carries. Of a job that prints a great deal only the end is kept, here
//!    as on the head ([`super::kept`]): if the head has not got as far as
//!    where that begins, it is told to go on from there.
//! 4. `JobFiles`, the same way, for the files the job left in its
//!    directory, once it has ended.
//! 5. `JobResult`, once the head has all of the output and all of the
//!    files. When the head acknowledges it, the job's directory is removed
//!    and the job is no longer held.

use clusterd_proto::{JobResult, JobSpec, Message, MAX_JOB_OUTPUT_CHUNK, MAX_RUNNING_JOBS};
use rustix::process::{waitpid, Pid, WaitOptions};
use std::collections::BTreeMap;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::{mpsc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};
use uuid::Uuid;

use super::dir::{remove_tree, JobDir};
use super::launcher::Launcher;
use super::{boot_time, human_bytes, written_before, SlowDisk, Working, DEFAULT_MAX_JOB_OUTPUT};

/// The supervisors this process started and has not collected, once the
/// executor that started them is gone: a head that changes role opens
/// another executor, and an agent that starts again as a new version (see
/// `clusterd agent run`) is the same process, whose children they stay.
/// Collected as they end, by whichever executor looks next, so that no
/// process that has ended is left behind.
static UNCOLLECTED: Mutex<Vec<Uncollected>> = Mutex::new(Vec::new());

enum Uncollected {
    Child(Child),
    /// A child that this process started as the version before an
    /// upgrade, known only by its id.
    Adopted(Pid),
}

fn uncollected() -> std::sync::MutexGuard<'static, Vec<Uncollected>> {
    UNCOLLECTED.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Takes the processes `pids` — children of this process, which it started
/// as the version that ran before an upgrade — as its own to collect.
pub fn adopt(pids: &[i32]) {
    uncollected().extend(
        pids.iter()
            .filter_map(|pid| Pid::from_raw(*pid))
            .map(Uncollected::Adopted),
    );
}

/// The ids of the processes this process has started and not collected,
/// for the version it is about to become: see [`adopt`].
pub fn not_collected() -> Vec<i32> {
    uncollected()
        .iter()
        .filter_map(|process| match process {
            Uncollected::Child(child) => i32::try_from(child.id()).ok(),
            Uncollected::Adopted(pid) => Some(pid.as_raw_pid()),
        })
        .collect()
}

/// Collects those of them that have ended.
fn collect_ended() {
    uncollected().retain_mut(|process| match process {
        Uncollected::Child(child) => matches!(child.try_wait(), Ok(None)),
        // Not a child of this process (any more): nothing to collect.
        Uncollected::Adopted(pid) => matches!(waitpid(Some(*pid), WaitOptions::NOHANG), Ok(None)),
    });
}

/// How much of one stream of a job's bytes — its output, or the files it
/// left — may be on its way to the head and not acknowledged yet: sixteen
/// pieces, half a megabyte.
const STREAM_WINDOW: u64 = 16 * MAX_JOB_OUTPUT_CHUNK as u64;
/// How much is handed over to be sent in one go, for all jobs together: a
/// megabyte. Whoever sends it does nothing else until it is sent — hears
/// nothing, sends no heartbeat — so this is what bounds how long that can
/// take.
const BURST: usize = 32 * MAX_JOB_OUTPUT_CHUNK;

/// How long jobs are started for, one after the other, before the rest have
/// to wait for the next time. Starting one waits for the disk, for seconds
/// if that is busy, and meanwhile nothing is said of those that have been.
const STARTING: Duration = Duration::from_millis(250);

/// How much of all jobs' streams together may be on its way and not
/// acknowledged yet: two megabytes. What has been handed to a connection is
/// sent before anything that comes after it, heartbeats included, and is
/// answered piece by piece: with a window for every job and nothing over
/// them, a few hundred jobs that all have much to say would keep a slow
/// link busy for longer than a machine may be silent.
const ALL_STREAMS_WINDOW: u64 = 4 * STREAM_WINDOW;

/// How much of what it prints a job that is running sends to the head in
/// the long run, per second: a mebibyte. See [`Allowance`].
const OUTPUT_PER_SECOND: u64 = 1 << 20;

/// How much a job that is running may still send of what it prints. A job
/// may print without end, as fast as its machine goes. Sending all of that
/// would fill the network and wear out the disks of the heads, for something
/// of which they keep the end alone. So a job may send as much as is kept of
/// its output at once, and from then on [`OUTPUT_PER_SECOND`]. If it prints
/// more than that, the head gets it with gaps — until the job has ended: then
/// all that is still kept here is sent.
struct Allowance {
    most: u64,
    left: u64,
    since: Instant,
}

impl Allowance {
    fn new(most: u64) -> Self {
        // At least a piece, or none would ever be sent.
        let most = most.max(MAX_JOB_OUTPUT_CHUNK as u64);
        Self {
            most,
            left: most,
            since: Instant::now(),
        }
    }

    /// Whether `len` more bytes may be sent at `now`.
    fn covers(&mut self, len: u64, now: Instant) -> bool {
        let passed = now.saturating_duration_since(self.since).as_millis();
        let gained = u64::try_from(passed)
            .map_or(self.most, |ms| ms.saturating_mul(OUTPUT_PER_SECOND) / 1000);
        if gained > 0 {
            self.left = self.left.saturating_add(gained).min(self.most);
            self.since = now;
        }
        self.left >= len
    }

    fn spend(&mut self, len: u64) {
        self.left = self.left.saturating_sub(len);
    }
}

/// Where the sending of one stream of a job's bytes to the head stands:
/// its output, or the files it left.
#[derive(Default)]
struct Stream {
    /// How much of it the head has acknowledged.
    acked: u64,
    /// How much of it has been sent on this connection. What lies between
    /// `acked` and this is on its way.
    sent: u64,
    /// The head's last acknowledgement brought nothing new: it could not
    /// take what was sent. Tried again at the next tick, not at once.
    stalled: bool,
}

impl Stream {
    /// The head has it up to `offset`, of the `len` there is. `waiting`
    /// is whether something else was sent that this may be the answer to
    /// (the result).
    fn acknowledged(&mut self, offset: u64, len: u64, waiting: bool) {
        let offset = offset.min(len);
        if offset > self.acked {
            self.acked = offset;
            // A head that has more than was sent it, on this connection,
            // has it from an earlier one.
            self.sent = self.sent.max(offset);
            self.stalled = false;
            return;
        }
        // No further than it was. If something was on its way, the head
        // did not take it, and everything from here is sent again — at
        // the next tick. (The pieces that were behind that one are each
        // answered the same way; by then nothing is on its way, and
        // those answers change nothing.)
        if self.sent > offset || waiting {
            self.stalled = true;
        }
        self.acked = offset;
        self.sent = offset;
    }

    /// A new connection: nothing is on its way on it.
    fn reset(&mut self) {
        self.sent = self.acked;
        self.stalled = false;
    }

    /// Where the next piece starts, if one may be sent now, of the `len`
    /// there is.
    fn next(&self, len: u64) -> Option<u64> {
        let may = !self.stalled && self.sent < len && self.sent - self.acked < STREAM_WINDOW;
        may.then_some(self.sent)
    }

    /// How much of it is on its way.
    fn on_its_way(&self) -> u64 {
        self.sent.saturating_sub(self.acked)
    }
}

/// Removes the directories of jobs that are no longer held, one after the
/// other and out of the way: a job may have left a great many files, and
/// the agent has more to do than wait for them to go. What it has not
/// come to when the agent stops, the next one finds.
struct Remover {
    queue: mpsc::Sender<PathBuf>,
}

impl Remover {
    fn start() -> Self {
        let (queue, dirs) = mpsc::channel::<PathBuf>();
        let started = std::thread::Builder::new()
            .name("remove-job-dirs".to_string())
            .spawn(move || {
                for dir in dirs {
                    if let Err(e) = remove_tree(&dir) {
                        tracing::warn!("could not remove {}: {e}", dir.display());
                    }
                }
            });
        if let Err(e) = started {
            tracing::warn!("the directories of jobs that are over will stay for now: {e}");
        }
        Self { queue }
    }

    fn remove(&self, dir: PathBuf) {
        // Fails if there is no thread to take it: the next agent does.
        let _ = self.queue.send(dir);
    }
}

/// One job this agent holds.
struct Held {
    /// `None` for a job that could not even be written down: it has a
    /// result (that failure) and nothing else.
    dir: Option<JobDir>,
    /// What it is to run; needed until it has been started.
    spec: Option<JobSpec>,
    /// How much comes with it before it can start, and how much of that
    /// is here.
    input_len: u64,
    input_have: u64,
    /// A supervisor was started for it, by this agent or one before it.
    launched: bool,
    /// What was started to supervise it, until it has been collected.
    child: Option<Child>,
    /// The directory it runs in and whether its memory is limited, once
    /// its command is running.
    started: Option<(String, bool)>,
    /// How it ended, once it has.
    result: Option<JobResult>,
    /// Its supervisor has been asked to stop it.
    asked_to_stop: bool,
    /// Why it could not be asked, as the log was told last.
    cannot_ask: Option<String>,

    // Where the conversation with the head stands. Forgotten on every
    // new connection, except what the head has acknowledged, which it
    // corrects.
    /// The head has been told where the input stands and has not sent
    /// the next piece yet.
    input_asked: bool,
    started_sent: bool,
    output: Stream,
    files: Stream,
    result_sent: bool,
    /// How much of its output it may send while it is running.
    allowance: Allowance,
}

impl Held {
    fn new(dir: Option<JobDir>, child: Option<Child>, result: Option<JobResult>) -> Self {
        // As found on disk, for a job that has a directory.
        let spec = dir.as_ref().and_then(|dir| dir.spec().ok());
        let launched = dir.as_ref().is_some_and(JobDir::launched);
        // A job that an agent ended before it was ever started has its
        // result there already, and no supervisor whose word to wait for.
        let result = result.or_else(|| match &dir {
            Some(dir) if !launched => dir.result(),
            _ => None,
        });
        let most = spec
            .as_ref()
            .map_or(DEFAULT_MAX_JOB_OUTPUT, |spec| spec.max_output_bytes);
        Self {
            input_len: spec.as_ref().map_or(0, |spec| spec.input_len),
            input_have: dir.as_ref().map_or(0, JobDir::input_len),
            launched,
            dir,
            spec,
            child,
            started: None,
            result,
            asked_to_stop: false,
            cannot_ask: None,
            input_asked: false,
            started_sent: false,
            output: Stream::default(),
            files: Stream::default(),
            result_sent: false,
            allowance: Allowance::new(most),
        }
    }

    /// What there is to send of its output, from where to where: what is
    /// here now, or, once the job has ended, up to all there will ever be.
    fn output_range(&self) -> Range<u64> {
        let here = self.dir.as_ref().map(|dir| dir.output().range());
        let here = here.and_then(Result::ok).unwrap_or(0..0);
        match &self.result {
            Some(result) => here.start.min(result.output_len)..result.output_len,
            None => here,
        }
    }

    /// How much there is to send of the files it left: nothing until it
    /// has ended.
    fn files_len(&self) -> u64 {
        self.result.as_ref().map_or(0, |result| result.files_len)
    }

    /// Whether it is waiting to be started: not started, and not over
    /// before it could be.
    fn waiting(&self) -> bool {
        !self.launched && self.result.is_none()
    }

    /// Ends a job for a reason of this machine's own, and writes that
    /// down if there is a directory to write it in.
    fn end(&mut self, job_id: Uuid, result: JobResult) {
        if let Some(dir) = &self.dir {
            if let Err(e) = dir.write_result(&result) {
                tracing::warn!(%job_id, "could not record how the job ended: {e}");
            }
        }
        self.result = Some(result);
    }

    /// Brings what is known about the job up to date with its directory.
    fn refresh(&mut self, job_id: Uuid, launcher: Option<&Launcher>) {
        if let Some(child) = &mut self.child {
            if !matches!(child.try_wait(), Ok(None)) {
                self.child = None;
            }
        }
        // Not started yet: there is no supervisor to have written anything.
        if self.result.is_some() || !self.launched {
            return;
        }
        let Some(dir) = &self.dir else { return };

        // In this order: see `JobDir::supervised`.
        let supervised = dir.supervised();
        if self.started.is_none() {
            self.started = dir.started();
        }
        let mut result = dir.result();
        let output = dir.output().range().unwrap_or(0..0);
        if result.is_none() && !supervised {
            let started = self.started.is_some();
            let machine_restarted = machine_restarted(dir);
            let why = why_unsupervised(dir, started, machine_restarted);
            let ended = if !started && !dir.begun() && !machine_restarted {
                // No supervisor ever ran, so neither did the command. (The
                // mark one leaves is not forced onto the disk: after the
                // machine went down, that there is none says nothing.)
                JobResult::refused(&why)
            } else {
                // The supervisor is gone and left no result: it was killed,
                // or the machine went down under it. Nobody is left to say
                // how the command ended, so that is what is reported.
                Launcher::kill_leftovers(launcher, job_id);
                JobResult {
                    output_len: output.end,
                    output_truncated: output.start > 0,
                    lost: true,
                    // How long it ran is not known; at least until its last
                    // sign of life, which is said rather than nothing.
                    wall_time_ms: dir
                        .ran_for_at_least()
                        .map_or(0, |ran| u64::try_from(ran.as_millis()).unwrap_or(u64::MAX)),
                    ..JobResult::failed(&why)
                }
            };
            if let Err(e) = dir.write_result(&ended) {
                tracing::warn!(%job_id, "could not record that the job was lost: {e}");
            }
            result = Some(ended);
        }
        if let Some(mut result) = result {
            // Never promise the head more than there is to send: it would
            // wait for the rest for ever.
            result.output_len = result.output_len.min(output.end);
            // And the beginning of an archive is no archive.
            if dir.files_len() < result.files_len {
                result.files_len = 0;
                result.files_note = Some(
                    "the archive of the files it left was cut short on the machine that ran it"
                        .to_string(),
                );
            }
            if self.started.is_none() {
                self.started = dir.started();
            }
            self.result = Some(result);
        }
    }
}

/// Whether the machine was started again since it was given the job.
fn machine_restarted(dir: &JobDir) -> bool {
    match (boot_time(), dir.created()) {
        (Some(booted), Some(created)) => booted > created,
        _ => false,
    }
}

/// Why a job has neither a supervisor nor a result.
fn why_unsupervised(dir: &JobDir, command_was_running: bool, machine_restarted: bool) -> String {
    match (command_was_running, machine_restarted) {
        (true, true) => "the machine restarted while the job was running".to_string(),
        (true, false) => {
            "the process supervising the job was killed while the job was running".to_string()
        }
        (false, true) => "the machine restarted before the job had started".to_string(),
        (false, false) => match dir.supervisor_complaint() {
            Some(complaint) => format!("the job could not be started: {complaint}"),
            None => "the job could not be started: its supervisor did not run".to_string(),
        },
    }
}

/// Whether the disk that `jobs_dir` is on has too little room for the files
/// that go with a job — once as they arrive, and once unpacked — and if so,
/// how to say it. Better before they are sent than after.
fn lack_of_room(jobs_dir: &Path, spec: &JobSpec) -> Option<String> {
    if spec.input_len == 0 {
        return None;
    }
    let needed = spec.input_len.saturating_mul(2);
    let disk = rustix::fs::statvfs(jobs_dir).ok()?;
    let free = disk.f_bavail.saturating_mul(disk.f_frsize);
    (free < needed).then(|| {
        format!(
            "the files sent with the job need {} of disk space here, and {} is free",
            human_bytes(needed),
            human_bytes(free)
        )
    })
}

/// The jobs an agent holds. See the module documentation.
pub struct Executor {
    jobs_dir: PathBuf,
    /// This program, which is also what supervises a job.
    exe: PathBuf,
    /// How supervisors are started; found out when the first job arrives.
    launcher: Option<Launcher>,
    held: BTreeMap<Uuid, Held>,
    /// What was started for jobs that are no longer held and had not
    /// quite gone when its job was forgotten: a supervisor writes its
    /// result a moment before it exits, and the head may acknowledge the
    /// result within that moment. Kept until it has exited and been
    /// collected, so that no dead process is left behind.
    leaving: Vec<Child>,
    /// The job that had more to send than there was room for in one go
    /// when the jobs were last gone through: it goes first next time.
    turn: Option<Uuid>,
    remover: Remover,
    /// [`STARTING`], but in tests.
    starting: Duration,
    pub(crate) slow_disk: SlowDisk,
    /// How the thread that calls this gets on. Each job that it looks after
    /// is a thing of its own: on a slow disk many of them take long together,
    /// and that is no sign that it hangs.
    pub(crate) working: Working,
}

impl Drop for Executor {
    /// What it started and has not collected is left to be collected by
    /// the next executor of this process: see [`UNCOLLECTED`].
    fn drop(&mut self) {
        let mut left = uncollected();
        for job in self.held.values_mut() {
            left.extend(job.child.take().map(Uncollected::Child));
        }
        left.extend(self.leaving.drain(..).map(Uncollected::Child));
    }
}

impl Executor {
    /// Opens the jobs under `jobs_dir`, creating it if need be. The jobs
    /// found there are held from here on, whoever started them.
    ///
    /// `launcher` is how supervisors are started; `None` to find out
    /// from the machine when the first job arrives.
    pub fn open(jobs_dir: &Path, exe: &Path, launcher: Option<Launcher>) -> std::io::Result<Self> {
        Self::open_on(jobs_dir, exe, launcher, boot_time())
    }

    /// [`Executor::open`], on a machine that was started at `booted`.
    fn open_on(
        jobs_dir: &Path,
        exe: &Path,
        launcher: Option<Launcher>,
        booted: Option<SystemTime>,
    ) -> std::io::Result<Self> {
        crate::config::create_private_dir(jobs_dir)?;
        let found = JobDir::list(jobs_dir)?;
        let remover = Remover::start();
        for dir in found.leftovers {
            remover.remove(dir);
        }
        let held = found
            .jobs
            .into_iter()
            .map(|dir| {
                // Files that were arriving for a job when the machine went
                // down are asked for again from the start: see
                // `written_before`.
                if !dir.launched() && written_before(&dir.input_path(), booted) {
                    let _ = std::fs::remove_file(dir.input_path());
                }
                let job_id = dir.job_id();
                let mut job = Held::new(Some(dir), None, None);
                if job.waiting() && job.input_have >= job.input_len {
                    // Nothing is missing, and it was not started: the agent
                    // before this one stopped in the moment between taking
                    // the job and starting it. It is not started now,
                    // however long after it was given. A job is only ever
                    // started on the head's word: when it gives it, or
                    // sends the last of its files.
                    let not_started = JobResult::refused(match job.spec {
                        Some(_) => "the agent stopped before it had started the job",
                        None => "the job's description could not be read",
                    });
                    job.end(job_id, not_started);
                }
                (job_id, job)
            })
            .collect::<BTreeMap<_, _>>();
        if !held.is_empty() {
            tracing::info!(
                "found {} job(s) from before this agent started; carrying on with them",
                held.len()
            );
        }
        Ok(Self {
            jobs_dir: jobs_dir.to_path_buf(),
            exe: exe.to_path_buf(),
            launcher,
            held,
            leaving: Vec::new(),
            turn: None,
            remover,
            starting: STARTING,
            slow_disk: SlowDisk::default(),
            working: Working::default(),
        })
    }

    /// The jobs held, for the heartbeat.
    pub fn held(&self) -> Vec<Uuid> {
        self.held.keys().copied().take(MAX_RUNNING_JOBS).collect()
    }

    fn launcher(&mut self) -> Launcher {
        let exe = &self.exe;
        *self.launcher.get_or_insert_with(|| {
            let (launcher, missing) = Launcher::detect(exe);
            match (&launcher, missing) {
                (Launcher::Scope { cpu, .. }, None) => tracing::info!(
                    "jobs run in systemd scopes: memory limits are enforced, CPU limits {}",
                    if *cpu { "too" } else { "are not" }
                ),
                (_, Some(missing)) => tracing::warn!(
                    "jobs run without an enforced memory limit on this machine: {missing}"
                ),
                (_, None) => {}
            }
            launcher
        })
    }

    /// A connection to the head has just been made: everything is said
    /// again from the start.
    pub fn link_reset(&mut self) {
        for job in self.held.values_mut() {
            job.input_asked = false;
            job.started_sent = false;
            job.output.reset();
            job.files.reset();
            job.result_sent = false;
        }
    }

    /// The head gives this agent a job. It is written down here, and
    /// started at the next [`Executor::poll`] — or, if files come with
    /// it, once they have all arrived.
    pub fn assign(&mut self, job_id: Uuid, spec: JobSpec) {
        if let Some(job) = self.held.get_mut(&job_id) {
            // Given twice: it is held already. Say so again.
            job.input_asked = false;
            job.started_sent = false;
            return;
        }
        if self.held.len() >= MAX_RUNNING_JOBS {
            self.refuse(job_id, "this machine already holds as many jobs as it can");
            return;
        }
        if let Some(lack) = lack_of_room(&self.jobs_dir, &spec) {
            self.refuse(job_id, &lack);
            return;
        }
        self.slow_disk.wait();
        match JobDir::create(&self.jobs_dir, job_id, &spec) {
            Ok(dir) => {
                self.held.insert(job_id, Held::new(Some(dir), None, None));
            }
            Err(e) => {
                tracing::error!(%job_id, "could not write the job down: {e}");
                self.refuse(
                    job_id,
                    &format!("the job could not be written to disk: {e}"),
                );
            }
        }
    }

    /// Starts the supervisor of a job that is waiting and has everything
    /// it needs.
    fn launch(&mut self, job_id: Uuid) {
        let launcher = self.launcher();
        let Some(job) = self.held.get_mut(&job_id) else {
            return;
        };
        let (Some(dir), Some(spec)) = (&job.dir, &job.spec) else {
            let unreadable = JobResult::refused("the job's description could not be read");
            job.end(job_id, unreadable);
            return;
        };
        match launcher.launch(&self.exe, dir, spec) {
            Ok(child) => {
                tracing::info!(%job_id, "started job: {}", spec.argv.join(" "));
                job.child = child;
                job.launched = true;
            }
            Err(e) => {
                tracing::error!(%job_id, "could not start the job's supervisor: {e}");
                let refused = JobResult::refused(&format!("the job could not be started: {e}"));
                job.end(job_id, refused);
            }
        }
        // Not needed again, and it may be large.
        job.spec = None;
    }

    /// The head gives this agent a job that it cannot or will not run, for
    /// the reason given. It is held, as one that was not started here, until
    /// the head has heard so; another machine may then be given it.
    pub fn refuse(&mut self, job_id: Uuid, reason: &str) {
        self.held
            .entry(job_id)
            .or_insert_with(|| Held::new(None, None, Some(JobResult::refused(reason))));
    }

    /// The head sends a piece of the files that come with a job.
    pub fn input(&mut self, job_id: Uuid, offset: u64, data: &[u8]) {
        let Some(job) = self.held.get_mut(&job_id) else {
            return;
        };
        // A job that is running, or over, has all it is going to get.
        if !job.waiting() || job.input_have >= job.input_len {
            return;
        }
        if offset < job.input_have {
            // A piece that is here already, sent twice. Answering it
            // would have the head send the next one twice as well.
            return;
        }
        if offset == job.input_have {
            // Never more than was announced, whatever is sent.
            let room = (job.input_len - job.input_have).min(data.len() as u64) as usize;
            let stored = match &job.dir {
                Some(dir) => dir.append_input(&data[..room]),
                None => Ok(()),
            };
            match stored {
                Ok(()) => job.input_have += room as u64,
                Err(e) => {
                    tracing::error!(%job_id, "could not store the job's files: {e}");
                    // What has arrived of them is of no use here, and may be
                    // what the disk is full of.
                    if let Some(dir) = &job.dir {
                        let _ = std::fs::remove_file(dir.input_path());
                    }
                    let refused = JobResult::refused(&format!(
                        "the files sent with the job could not be written to disk: {e}"
                    ));
                    job.end(job_id, refused);
                    return;
                }
            }
        }
        // Stored, or from further on than what is here: either way the
        // head is told where this machine is, and goes on from there.
        job.input_asked = false;
    }

    /// The head asks for a job to be stopped. Its result follows in the
    /// usual way, once its supervisor has stopped it.
    pub fn cancel(&mut self, job_id: Uuid) {
        let Some(job) = self.held.get_mut(&job_id) else {
            return;
        };
        if job.result.is_some() {
            return;
        }
        if !job.launched {
            // Nothing runs yet: it is over here and now.
            tracing::info!(%job_id, "job cancelled before it had started");
            let mut cancelled = JobResult::failed("it was cancelled before it had started");
            cancelled.cancelled = true;
            job.end(job_id, cancelled);
            return;
        }
        // The head asks again and again until it is over; the supervisor is
        // asked once.
        let Some(dir) = job.dir.as_ref().filter(|_| !job.asked_to_stop) else {
            return;
        };
        match dir.request_cancel() {
            Ok(()) => {
                tracing::info!(%job_id, "stopping job at the head's request");
                job.asked_to_stop = true;
            }
            Err(e) => {
                let why = Some(e.to_string());
                if job.cannot_ask != why {
                    tracing::error!(%job_id, "could not ask for the job to be stopped: {e}");
                    job.cannot_ask = why;
                }
            }
        }
    }

    /// The head has the job's output up to `offset`.
    pub fn output_acked(&mut self, job_id: Uuid, offset: u64) {
        let Some(job) = self.held.get_mut(&job_id) else {
            return;
        };
        let len = job.output_range().end;
        job.output.acknowledged(offset, len, job.result_sent);
        // A head that has less than was thought is not ready for the
        // result either.
        job.result_sent = false;
    }

    /// The head has the files the job left up to `offset`.
    pub fn files_acked(&mut self, job_id: Uuid, offset: u64) {
        let Some(job) = self.held.get_mut(&job_id) else {
            return;
        };
        let len = job.files_len();
        job.files.acknowledged(offset, len, job.result_sent);
        job.result_sent = false;
    }

    /// The head has recorded the job's result: it is no longer held.
    pub fn result_acked(&mut self, job_id: Uuid) {
        let Some(job) = self.held.get(&job_id) else {
            return;
        };
        // Only for a result that exists: an acknowledgement of anything
        // else is not one this agent asked for.
        if job.result.is_none() {
            return;
        }
        if let Some(dir) = &job.dir {
            match dir.set_aside() {
                Ok(gone) => self.remover.remove(gone),
                Err(e) => tracing::warn!(%job_id, "could not remove the job's directory: {e}"),
            }
        }
        if let Some(Held {
            child: Some(mut child),
            ..
        }) = self.held.remove(&job_id)
        {
            if matches!(child.try_wait(), Ok(None)) {
                self.leaving.push(child);
            }
        }
    }

    /// What there is to tell the head now. `tick` is true when this is
    /// asked on the clock rather than because something just happened;
    /// only then are the jobs' directories looked at for news, and only
    /// then is what the head could not take last time tried again.
    pub fn poll(&mut self, tick: bool) -> Vec<Message> {
        self.poll_at(tick, Instant::now())
    }

    /// [`Executor::poll`], at `now`.
    fn poll_at(&mut self, tick: bool, now: Instant) -> Vec<Message> {
        let mut messages = Vec::new();
        self.leaving
            .retain_mut(|child| matches!(child.try_wait(), Ok(None)));
        if tick {
            collect_ended();
        }

        // Jobs that have all they need are started — once the head has
        // been told that the last of their files is here, for it goes on
        // to the next job's only then.
        let ready: Vec<Uuid> = self
            .held
            .iter()
            .filter(|(_, job)| job.waiting() && job.input_have >= job.input_len)
            .map(|(job_id, _)| *job_id)
            .collect();
        let begun = Instant::now();
        for job_id in ready {
            if let Some(job) = self.held.get_mut(&job_id) {
                if job.input_len > 0 && !job.input_asked {
                    messages.push(Message::JobInputAck {
                        job_id,
                        offset: job.input_have,
                    });
                    job.input_asked = true;
                }
            }
            self.launch(job_id);
            if begun.elapsed() >= self.starting {
                break;
            }
        }

        let launcher = self.launcher.as_ref();
        // In turn: a job that was cut short last time goes first, so that
        // jobs with a great deal to send do not keep the others waiting.
        let mut order: Vec<Uuid> = self.held.keys().copied().collect();
        if let Some(first) = self.turn.take() {
            let (Ok(at) | Err(at)) = order.binary_search(&first);
            order.rotate_left(at);
        }
        let on_its_way: u64 = self
            .held
            .values()
            .map(|job| job.output.on_its_way() + job.files.on_its_way())
            .sum();
        let mut room = ALL_STREAMS_WINDOW
            .saturating_sub(on_its_way)
            .min(BURST as u64) as usize;
        for job_id in order {
            let Some(job) = self.held.get_mut(&job_id) else {
                continue;
            };
            self.working.begins();
            if tick {
                job.refresh(job_id, launcher);
                job.output.stalled = false;
                job.files.stalled = false;
            }

            // Waiting for the files that come with it: say where they
            // stand, once per piece.
            if job.waiting() {
                if !job.input_asked {
                    messages.push(Message::JobInputAck {
                        job_id,
                        offset: job.input_have,
                    });
                    job.input_asked = true;
                }
                continue;
            }

            if !job.started_sent {
                if let Some((cwd, limits_enforced)) = &job.started {
                    messages.push(Message::JobStarted {
                        job_id,
                        cwd: cwd.clone(),
                        limits_enforced: *limits_enforced,
                    });
                    job.started_sent = true;
                }
            }

            let kept = job.output_range();
            while let Some(sent) = job.output.next(kept.end) {
                if room == 0 {
                    self.turn.get_or_insert(job_id);
                    break;
                }
                // What came next is no longer kept: the head goes on from
                // what is — once it has answered for all it was sent, so
                // that it is clear what the answer to this is.
                let no_earlier = sent < kept.start;
                if no_earlier && job.output.on_its_way() > 0 {
                    break;
                }
                let offset = sent.max(kept.start);
                let running = job.result.is_none();
                let len = (kept.end - offset).min(MAX_JOB_OUTPUT_CHUNK as u64);
                if running && !job.allowance.covers(len, now) {
                    break;
                }
                let piece = job
                    .dir
                    .as_ref()
                    .map(|dir| dir.output().read(offset, MAX_JOB_OUTPUT_CHUNK));
                match piece {
                    Some(Ok(data)) if !data.is_empty() => {
                        let len = data.len() as u64;
                        room = room.saturating_sub(data.len());
                        job.allowance.spend(len);
                        if no_earlier {
                            job.output.acked = offset;
                        }
                        job.output.sent = offset + len;
                        messages.push(Message::JobOutput {
                            job_id,
                            offset,
                            data,
                            no_earlier,
                        });
                    }
                    // The job has written on, and this part of it has gone
                    // since: the next time, there is another to begin with.
                    _ if running => break,
                    // Output that was there and can no longer be read. What
                    // was sent is then all the head will get; say so rather
                    // than wait for ever.
                    _ => {
                        if let Some(result) = &mut job.result {
                            result.output_len = sent;
                            result.output_truncated = true;
                        }
                        break;
                    }
                }
            }

            let files_len = job.files_len();
            while let Some(offset) = job.files.next(files_len) {
                if room == 0 {
                    self.turn.get_or_insert(job_id);
                    break;
                }
                let piece = job
                    .dir
                    .as_ref()
                    .map(|dir| dir.read_files(offset, MAX_JOB_OUTPUT_CHUNK));
                match piece {
                    Some(Ok(data)) if !data.is_empty() => {
                        room = room.saturating_sub(data.len());
                        job.files.sent = offset + data.len() as u64;
                        messages.push(Message::JobFiles {
                            job_id,
                            offset,
                            data,
                        });
                    }
                    // Half an archive is no archive: the head is told
                    // that there are no files, and why.
                    _ => {
                        if let Some(result) = &mut job.result {
                            result.files_len = 0;
                            result.files_note = Some(
                                "the files it left could no longer be read on the machine \
                                 that ran it"
                                    .to_string(),
                            );
                        }
                        job.files = Stream::default();
                        break;
                    }
                }
            }

            if let Some(result) = &job.result {
                let all_sent =
                    job.output.acked >= result.output_len && job.files.acked >= result.files_len;
                let held_back = job.output.stalled || job.files.stalled;
                if !job.result_sent && all_sent && !held_back {
                    messages.push(Message::JobResult {
                        job_id,
                        result: result.clone(),
                    });
                    job.result_sent = true;
                }
            }
        }
        messages
    }
}

#[cfg(test)]
mod tests {
    use super::super::archive::{self, Source};
    use super::super::dir::tests::{collected, spec};
    use super::*;
    use clusterd_proto::JobOutcome;

    fn open(dir: &Path) -> Executor {
        Executor::open(
            &dir.join("jobs"),
            Path::new("/unused"),
            Some(Launcher::InProcess),
        )
        .unwrap()
    }

    /// An executor on a fresh directory, starting supervisors as threads.
    fn executor() -> (tempfile::TempDir, Executor) {
        let dir = tempfile::tempdir().unwrap();
        let executor = open(dir.path());
        (dir, executor)
    }

    fn sh(script: &str) -> JobSpec {
        spec(&["sh", "-c", script])
    }

    /// Waits until there is nothing left in the directory `dir`, which is
    /// a moment after the executor has let go of its last job.
    fn emptied(dir: &Path) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while std::fs::read_dir(dir).unwrap().next().is_some() {
            assert!(Instant::now() < deadline, "something is left on disk");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn job_of(message: &Message) -> Uuid {
        match message {
            Message::JobStarted { job_id, .. }
            | Message::JobInputAck { job_id, .. }
            | Message::JobOutput { job_id, .. }
            | Message::JobFiles { job_id, .. }
            | Message::JobResult { job_id, .. } => *job_id,
            other => panic!("an executor does not say {other:?}"),
        }
    }

    /// What a head ends up with for one job.
    struct Taken {
        output: Vec<u8>,
        /// The archive of the files the job left.
        files: Vec<u8>,
        result: JobResult,
        /// Everything the executor said about the job, in order.
        said: Vec<Message>,
    }

    /// A head that takes everything said about one job: polls `executor`,
    /// sends it the pieces of `input` it asks for and acknowledges what it
    /// says about `job_id`, until that job's result has come.
    fn converse_with(executor: &mut Executor, job_id: Uuid, input: &[u8]) -> Taken {
        let (mut output, mut files, mut said) = (Vec::new(), Vec::new(), Vec::new());
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            assert!(
                Instant::now() < deadline,
                "no result; said so far: {said:?}"
            );
            let messages = executor.poll(true);
            if messages.is_empty() {
                std::thread::sleep(Duration::from_millis(20));
            }
            for message in messages {
                if job_of(&message) != job_id {
                    continue;
                }
                said.push(message.clone());
                match message {
                    Message::JobInputAck { offset, .. } => {
                        let from = (offset as usize).min(input.len());
                        let to = (from + MAX_JOB_OUTPUT_CHUNK).min(input.len());
                        executor.input(job_id, offset, &input[from..to]);
                    }
                    Message::JobOutput { offset, data, .. } => {
                        assert_eq!(offset, output.len() as u64, "no gap and no repeat");
                        output.extend_from_slice(&data);
                        executor.output_acked(job_id, output.len() as u64);
                    }
                    Message::JobFiles { offset, data, .. } => {
                        assert_eq!(offset, files.len() as u64, "no gap and no repeat");
                        files.extend_from_slice(&data);
                        executor.files_acked(job_id, files.len() as u64);
                    }
                    Message::JobResult { result, .. } => {
                        return Taken {
                            output,
                            files,
                            result,
                            said,
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    /// The same, for a job that no files come with: its output, its
    /// result, and what was said.
    fn converse(executor: &mut Executor, job_id: Uuid) -> (Vec<u8>, JobResult, Vec<Message>) {
        let taken = converse_with(executor, job_id, &[]);
        (taken.output, taken.result, taken.said)
    }

    /// A job directory as an agent leaves it once it has started a
    /// supervisor for the job: with its lock, which nobody holds now.
    fn started_dir(jobs_dir: &Path, job_id: Uuid, spec: &JobSpec) -> JobDir {
        let dir = JobDir::create(jobs_dir, job_id, spec).unwrap();
        drop(dir.take_lock().unwrap());
        dir
    }

    /// An archive of one file, `data.txt`, of `len` bytes, and a job that
    /// counts them and leaves two files of its own.
    fn job_with_files(len: usize) -> (tempfile::TempDir, Vec<u8>, JobSpec) {
        let place = tempfile::tempdir().unwrap();
        let data = place.path().join("data.txt");
        std::fs::write(&data, vec![b'd'; len]).unwrap();
        let packed = place.path().join("input.tar");
        let source = Source {
            path: data,
            contents_only: false,
        };
        archive::pack_named(&[source], &packed, u64::MAX).unwrap();
        let input = std::fs::read(&packed).unwrap();
        let mut spec = collected(&[
            "sh",
            "-c",
            "wc -c < data.txt | tr -d ' '; echo made > made.txt; mkdir out; echo more > out/more.txt",
        ]);
        spec.input_len = input.len() as u64;
        (place, input, spec)
    }

    /// The files in an archive, by name, with what they hold.
    fn unpacked(archive_bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
        let place = tempfile::tempdir().unwrap();
        let packed = place.path().join("files.tar");
        std::fs::write(&packed, archive_bytes).unwrap();
        let into = place.path().join("into");
        let mut files: Vec<(String, Vec<u8>)> = archive::unpack(&packed, &into)
            .unwrap()
            .into_iter()
            .map(|(path, _)| {
                let held = std::fs::read(into.join(&path)).unwrap();
                (path.to_str().unwrap().to_string(), held)
            })
            .collect();
        files.sort();
        files
    }

    #[test]
    fn a_job_is_started_its_output_sent_in_order_and_its_result_last() {
        let (_dir, mut executor) = executor();
        let job_id = Uuid::now_v7();
        executor.assign(job_id, sh("echo one; echo two; exit 5"));
        assert_eq!(executor.held(), vec![job_id]);

        let (output, result, said) = converse(&mut executor, job_id);
        assert_eq!(output, b"one\ntwo\n");
        assert_eq!(result.outcome, JobOutcome::Exited(5));
        assert_eq!(result.output_len, 8);
        assert!(!result.lost);
        assert!(
            matches!(said.first(), Some(Message::JobStarted { .. })),
            "{said:?}"
        );
        assert!(matches!(said.last(), Some(Message::JobResult { .. })));
        assert!(
            !said
                .iter()
                .any(|m| matches!(m, Message::JobInputAck { .. } | Message::JobFiles { .. })),
            "no files come with it or are left by it: {said:?}"
        );

        // Held until the head says it has the result.
        assert_eq!(executor.held(), vec![job_id]);
        assert!(executor.poll(true).is_empty(), "nothing is said twice");
        executor.result_acked(job_id);
        assert!(executor.held().is_empty());
        emptied(&executor.jobs_dir);
    }

    /// Polls until the job has ended, acknowledging nothing, and returns
    /// the pieces of output that were sent meanwhile.
    fn output_until_ended(executor: &mut Executor, job_id: Uuid) -> Vec<(u64, usize)> {
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut pieces = Vec::new();
        let mut take = |messages: Vec<Message>| {
            for message in messages {
                match message {
                    Message::JobOutput {
                        job_id: id,
                        offset,
                        data,
                        ..
                    } if id == job_id => pieces.push((offset, data.len())),
                    Message::JobResult { job_id: id, .. } if id == job_id => {
                        panic!("no result before the output is taken")
                    }
                    _ => {}
                }
            }
        };
        while executor.held.get(&job_id).unwrap().result.is_none() {
            assert!(Instant::now() < deadline);
            take(executor.poll(true));
            std::thread::sleep(Duration::from_millis(20));
        }
        for _ in 0..5 {
            take(executor.poll(true));
        }
        pieces
    }

    #[test]
    fn no_more_than_a_window_of_output_is_on_its_way_at_once() {
        let (_dir, mut executor) = executor();
        let job_id = Uuid::now_v7();
        // A megabyte: twice the window.
        executor.assign(job_id, sh("head -c 1048576 /dev/zero | tr '\\0' x"));
        let pieces = output_until_ended(&mut executor, job_id);

        // One after the other from the start, without a gap, each no
        // longer than a piece may be.
        let mut end = 0;
        for (offset, len) in &pieces {
            assert_eq!(*offset, end, "{pieces:?}");
            assert!(*len <= MAX_JOB_OUTPUT_CHUNK);
            end += *len as u64;
        }
        // As much as the window, give or take the piece that filled it;
        // not all of it, however long the head takes to answer.
        assert!(end >= STREAM_WINDOW, "{end}");
        assert!(end < STREAM_WINDOW + MAX_JOB_OUTPUT_CHUNK as u64, "{end}");

        // Each acknowledgement makes room for more.
        executor.output_acked(job_id, pieces[0].1 as u64);
        let more: usize = executor
            .poll(false)
            .iter()
            .map(|message| match message {
                Message::JobOutput { offset, data, .. } => {
                    assert_eq!(*offset, end);
                    data.len()
                }
                other => panic!("{other:?}"),
            })
            .sum();
        assert!(more > 0 && more <= MAX_JOB_OUTPUT_CHUNK, "{more}");

        // A new connection, to a head that has none of it yet.
        executor.link_reset();
        executor.output_acked(job_id, 0);
        let (output, result, _) = converse(&mut executor, job_id);
        assert_eq!(output.len(), 1 << 20);
        assert_eq!(result.output_len, 1 << 20);
    }

    #[test]
    fn jobs_with_much_to_send_take_turns_and_none_is_kept_waiting() {
        let (_dir, mut executor) = executor();
        // Three jobs with more than a window of output each: more, in
        // all, than is handed over to be sent in one go.
        let jobs: Vec<Uuid> = (0..3).map(|_| Uuid::now_v7()).collect();
        for job_id in &jobs {
            executor.assign(*job_id, sh("head -c 600000 /dev/zero | tr '\\0' x"));
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        while jobs
            .iter()
            .any(|job_id| executor.held.get(job_id).unwrap().result.is_none())
        {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(20));
            executor.poll(true);
        }
        // A new connection: everything is to be sent, and nothing is
        // acknowledged. (Whose turn it was depends on which of them had
        // printed how much each time it was looked.)
        executor.link_reset();
        executor.turn = None;
        for job_id in &jobs {
            executor.output_acked(*job_id, 0);
        }
        let sent_for = |messages: &[Message]| -> Vec<usize> {
            jobs.iter()
                .map(|job_id| {
                    messages
                        .iter()
                        .map(|message| match message {
                            Message::JobOutput {
                                job_id: id, data, ..
                            } if id == job_id => data.len(),
                            _ => 0,
                        })
                        .sum()
                })
                .collect()
        };

        // The first go is as much as one go may be, and no more: the
        // third job gets nothing of it.
        let first = sent_for(&executor.poll(true));
        assert_eq!(first.iter().sum::<usize>(), BURST, "{first:?}");
        assert_eq!(first[2], 0, "{first:?}");
        // The next begins with the job that was cut short, and the last
        // has its turn.
        let second = sent_for(&executor.poll(true));
        assert!(second[2] as u64 >= STREAM_WINDOW, "{second:?}");
        // By then each has a window on its way, and nothing more goes
        // out until the head answers.
        assert_eq!(sent_for(&executor.poll(true)), [0, 0, 0]);
        for job_id in &jobs {
            let stream = &executor.held.get(job_id).unwrap().output;
            assert_eq!(stream.sent - stream.acked, STREAM_WINDOW);
        }
    }

    #[test]
    fn many_jobs_with_much_to_send_have_no_more_on_its_way_than_a_few() {
        // Regression test: with a window for each job and none for all of
        // them, what was on its way grew with the number of jobs.
        let (dir, mut executor) = executor();
        let jobs_dir = dir.path().join("jobs");
        let jobs: Vec<Uuid> = (0..12).map(|_| Uuid::now_v7()).collect();
        for job_id in &jobs {
            let job_dir = started_dir(&jobs_dir, *job_id, &sh("true"));
            std::fs::write(job_dir.path().join("output"), vec![b'x'; 600_000]).unwrap();
            let ended = JobResult {
                outcome: JobOutcome::Exited(0),
                output_len: 600_000,
                ..JobResult::failed("")
            };
            job_dir.write_result(&ended).unwrap();
            executor
                .held
                .insert(*job_id, Held::new(Some(job_dir), None, None));
        }
        let on_its_way = |executor: &Executor| -> u64 {
            let jobs = executor.held.values();
            jobs.map(|job| job.output.on_its_way()).sum()
        };
        for _ in 0..12 {
            executor.poll(true);
        }
        let most = on_its_way(&executor);
        assert!(most >= ALL_STREAMS_WINDOW, "{most}");
        assert!(most < ALL_STREAMS_WINDOW + MAX_JOB_OUTPUT_CHUNK as u64);

        // A head that takes what it is sent gets all of all of them.
        let mut have: BTreeMap<Uuid, u64> = BTreeMap::new();
        executor.link_reset();
        let deadline = Instant::now() + Duration::from_secs(20);
        while !executor.held.is_empty() {
            assert!(Instant::now() < deadline, "{have:?}");
            for message in executor.poll(true) {
                match message {
                    Message::JobOutput {
                        job_id,
                        offset,
                        data,
                        ..
                    } => {
                        let have = have.entry(job_id).or_default();
                        assert_eq!(*have, offset);
                        *have += data.len() as u64;
                        executor.output_acked(job_id, *have);
                    }
                    Message::JobResult { job_id, .. } => executor.result_acked(job_id),
                    other => panic!("{other:?}"),
                }
            }
            assert!(on_its_way(&executor) <= ALL_STREAMS_WINDOW);
        }
        assert!(jobs.iter().all(|job_id| have[job_id] == 600_000));
    }

    /// An executor that holds one job, which is running as far as it can
    /// tell, and what the job's supervisor would write its output with. The
    /// lock that shows the job is supervised comes with them.
    fn printing(
        most: u64,
    ) -> (
        tempfile::TempDir,
        Executor,
        Uuid,
        super::super::kept::Keeping,
        std::fs::File,
    ) {
        let (dir, mut executor) = executor();
        let job_id = Uuid::now_v7();
        let spec = JobSpec {
            max_output_bytes: most,
            ..sh("unused")
        };
        let job_dir = JobDir::create(&dir.path().join("jobs"), job_id, &spec).unwrap();
        let lock = job_dir.take_lock().unwrap();
        job_dir.write_started("/", false).unwrap();
        let keeping = super::super::kept::Keeping::open(job_dir.output(), most).unwrap();
        executor
            .held
            .insert(job_id, Held::new(Some(job_dir), None, None));
        (dir, executor, job_id, keeping, lock)
    }

    /// The pieces of output among `messages`: where each starts, how long it
    /// is, and whether it says that nothing earlier is left.
    fn pieces(messages: Vec<Message>) -> Vec<(u64, u64, bool)> {
        messages
            .into_iter()
            .filter_map(|message| match message {
                Message::JobOutput {
                    offset,
                    data,
                    no_earlier,
                    ..
                } => Some((offset, data.len() as u64, no_earlier)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_head_that_is_far_behind_goes_on_from_what_is_still_kept() {
        const CHUNK: u64 = MAX_JOB_OUTPUT_CHUNK as u64;
        // Kept in parts of four pieces each; two of them.
        let (_dir, mut executor, job_id, mut output, lock) = printing(8 * CHUNK);
        output.add(&[b'a'; 6 * CHUNK as usize]).unwrap();
        let sent = pieces(executor.poll(true));
        assert_eq!(sent[0], (0, CHUNK, false));
        assert_eq!(sent.len(), 6);
        executor.output_acked(job_id, 2 * CHUNK);

        // The job writes on, and the head answers no more: the part that
        // comes next for it goes meanwhile.
        output.add(&[b'b'; 7 * CHUNK as usize]).unwrap();
        assert_eq!(output.range(), 8 * CHUNK..13 * CHUNK);
        executor.link_reset();
        executor.held.get_mut(&job_id).unwrap().allowance = Allowance::new(u64::MAX);
        let sent = pieces(executor.poll(true));
        assert_eq!(sent[0], (8 * CHUNK, CHUNK, true), "it is told so, once");
        assert_eq!(sent[1], (9 * CHUNK, CHUNK, false));
        assert_eq!(sent.len(), 5);

        // It could not take that, and is where it was: told again, at the
        // next tick.
        executor.output_acked(job_id, 2 * CHUNK);
        assert!(pieces(executor.poll(false)).is_empty());
        let sent = pieces(executor.poll(true));
        assert_eq!(sent[0], (8 * CHUNK, CHUNK, true));

        // More goes while that is on its way: first the answers, so that
        // they are not taken for answers to something else.
        output.add(&[b'c'; 4 * CHUNK as usize]).unwrap();
        assert_eq!(output.range().start, 12 * CHUNK);
        executor.output_acked(job_id, 9 * CHUNK);
        executor.held.get_mut(&job_id).unwrap().output.sent = 11 * CHUNK;
        assert!(pieces(executor.poll(true)).is_empty());
        executor.output_acked(job_id, 11 * CHUNK);
        assert_eq!(pieces(executor.poll(true))[0], (12 * CHUNK, CHUNK, true));

        // The job ends with nobody to say how: the result is not sent before
        // the head has all that there is.
        drop(lock);
        executor.link_reset();
        executor.output_acked(job_id, 13 * CHUNK);
        assert_eq!(pieces(executor.poll(true)).len(), 4);
        assert!(executor.poll(true).is_empty(), "not all of it is there yet");
        executor.output_acked(job_id, 17 * CHUNK);
        // (The lock may be seen as held for a moment longer: another test
        // may be starting a process, which has it until it is running.)
        let deadline = Instant::now() + Duration::from_secs(10);
        let result = loop {
            match executor.poll(true).pop() {
                Some(Message::JobResult { result, .. }) => break result,
                Some(other) => panic!("{other:?}"),
                None => assert!(Instant::now() < deadline),
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(result.output_len, 17 * CHUNK);
        assert!(result.output_truncated && result.lost);
    }

    #[test]
    fn an_agent_that_starts_again_finds_out_how_far_the_head_is() {
        const CHUNK: u64 = MAX_JOB_OUTPUT_CHUNK as u64;
        let (_dir, mut executor, job_id, mut output, _lock) = printing(4 * CHUNK);
        output.add(&vec![b'x'; 11 * CHUNK as usize]).unwrap();
        assert_eq!(output.range(), 8 * CHUNK..11 * CHUNK);
        // It knows nothing of what the one before it sent. The head has more
        // than what is offered first, and says so.
        assert_eq!(pieces(executor.poll(true))[0], (8 * CHUNK, CHUNK, true));
        executor.output_acked(job_id, 10 * CHUNK + 7);
        executor.link_reset();
        assert_eq!(
            pieces(executor.poll(true)),
            [(10 * CHUNK + 7, CHUNK - 7, false)]
        );
    }

    #[test]
    fn a_job_that_never_stops_printing_does_not_take_up_the_network() {
        const CHUNK: u64 = MAX_JOB_OUTPUT_CHUNK as u64;
        // What a head gets that answers at once, over `secs` seconds in
        // which the job prints as fast as it can.
        let (_dir, mut executor, job_id, mut output, lock) = printing(16 * CHUNK);
        let began = Instant::now();
        let (mut got, mut have) = (0, 0);
        for tick in 0..=40u32 {
            output.add(&vec![b'x'; 20 * CHUNK as usize]).unwrap();
            let now = began + Duration::from_millis(250) * tick;
            loop {
                let sent = pieces(executor.poll_at(true, now));
                let Some((offset, len, _)) = sent.last() else {
                    break;
                };
                got += sent.iter().map(|(_, len, _)| len).sum::<u64>();
                have = offset + len;
                executor.output_acked(job_id, have);
            }
        }
        // As much as is kept of it at once, and a mebibyte per second for
        // the ten that this lasts.
        let most = 16 * CHUNK + 10 * OUTPUT_PER_SECOND;
        assert!(got <= most && got > most - 4 * CHUNK, "{got} of {most}");
        assert!(have < output.range().end);

        // Once it has ended, the end arrives, however much that is.
        drop(lock);
        let now = began + Duration::from_secs(10);
        let mut end = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        while end.last().map(|piece: &Range<u64>| piece.end) != Some(output.range().end) {
            assert!(Instant::now() < deadline, "{end:?}");
            for (offset, len, _) in pieces(executor.poll_at(true, now)) {
                end.push(offset..offset + len);
                executor.output_acked(job_id, offset + len);
            }
        }
        let range = output.range();
        assert_eq!(end.first().unwrap().start, have.max(range.start));
        assert!(end.windows(2).all(|pair| pair[0].end == pair[1].start));
    }

    #[test]
    fn what_a_job_may_send_grows_with_time_up_to_what_is_kept() {
        let now = Instant::now();
        let after = |ms| now + Duration::from_millis(ms);
        let mut allowance = Allowance::new(1 << 20);
        allowance.since = now;
        assert!(allowance.covers(1 << 20, now));
        assert!(!allowance.covers((1 << 20) + 1, after(5_000)), "no more");
        allowance.spend(1 << 20);
        assert!(!allowance.covers(1, after(5_000)));
        assert!(allowance.covers(1 << 19, after(5_500)));
        assert!(!allowance.covers(1 << 20, after(5_500)));
        assert!(allowance.covers(1 << 20, after(6_000)));
        // A job that may print next to nothing can still send a piece.
        assert!(Allowance::new(1).covers(MAX_JOB_OUTPUT_CHUNK as u64, now));
    }

    #[test]
    fn after_a_reconnection_everything_not_acknowledged_is_said_again() {
        let (_dir, mut executor) = executor();
        let job_id = Uuid::now_v7();
        executor.assign(job_id, sh("echo hello"));
        let (_, result, _) = converse(&mut executor, job_id);

        // The connection is lost before the head acknowledges the result,
        // and the head that comes back has lost the output as well.
        executor.link_reset();
        executor.output_acked(job_id, 0);
        let (output, again, said) = converse(&mut executor, job_id);
        assert_eq!(output, b"hello\n");
        assert_eq!(again, result);
        assert!(matches!(said.first(), Some(Message::JobStarted { .. })));
    }

    #[test]
    fn a_head_that_has_more_than_was_acknowledged_is_not_sent_it_again() {
        let (_dir, mut executor) = executor();
        let job_id = Uuid::now_v7();
        executor.assign(job_id, sh("printf 0123456789"));
        let (_, _, _) = converse(&mut executor, job_id);

        // A new agent would start from nothing; the head corrects it with
        // its first acknowledgement.
        executor.link_reset();
        executor.held.get_mut(&job_id).unwrap().output = Stream::default();
        let first = executor.poll(true);
        assert!(first.iter().any(
            |m| matches!(m, Message::JobOutput { offset: 0, data, .. } if data == b"0123456789")
        ));
        executor.output_acked(job_id, 10);
        let next = executor.poll(false);
        assert!(
            matches!(next.as_slice(), [Message::JobResult { .. }]),
            "{next:?}"
        );
    }

    #[test]
    fn what_the_head_could_not_take_is_tried_again_at_the_next_tick_not_at_once() {
        let (_dir, mut executor) = executor();
        let job_id = Uuid::now_v7();
        executor.assign(job_id, sh("echo hello"));
        // Wait for the job to end, taking nothing.
        let deadline = Instant::now() + Duration::from_secs(20);
        while executor.held.get(&job_id).unwrap().result.is_none() {
            assert!(Instant::now() < deadline);
            executor.poll(true);
            std::thread::sleep(Duration::from_millis(20));
        }
        let output_messages = |messages: Vec<Message>| {
            messages
                .into_iter()
                .filter(|m| matches!(m, Message::JobOutput { .. }))
                .count()
        };

        // The head answers that it is still where it was.
        executor.output_acked(job_id, 0);
        assert_eq!(output_messages(executor.poll(false)), 0, "not at once");
        assert_eq!(output_messages(executor.poll(true)), 1, "at the next tick");

        // The same for a result the head could not record: it answers
        // with where its output and the job's files stand, which is where
        // they already were.
        executor.output_acked(job_id, 6);
        let said = executor.poll(false);
        assert!(matches!(said.as_slice(), [Message::JobResult { .. }]));
        executor.output_acked(job_id, 6);
        executor.files_acked(job_id, 0);
        assert!(executor.poll(false).is_empty());
        let said = executor.poll(true);
        assert!(
            matches!(said.as_slice(), [Message::JobResult { .. }]),
            "{said:?}"
        );
    }

    #[test]
    fn jobs_that_are_ready_are_started_a_few_at_a_time() {
        // Regression test: on a busy disk nothing was said of any of them
        // until the last had been started.
        let (_dir, mut executor) = executor();
        for _ in 0..3 {
            executor.assign(Uuid::now_v7(), sh("true"));
        }
        executor.starting = Duration::ZERO;
        for started in 1..=3 {
            executor.poll(false);
            let launched = executor.held.values().map(|job| job.launched);
            let expected = (0..3).map(|n| n < started);
            assert!(launched.eq(expected), "the oldest first, one at a time");
        }
        // Their supervisors are done with the directory before it goes.
        while executor.held.values().any(|job| job.result.is_none()) {
            executor.poll(true);
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn each_job_looked_after_is_a_thing_of_its_own() {
        // Else a machine with a great many jobs and a slow disk would be
        // taken for one whose disk hangs.
        let (_dir, mut executor) = executor();
        let long = Duration::from_millis(100);
        let job_id = Uuid::now_v7();
        executor.assign(job_id, sh("true"));
        for tick in [false, true] {
            executor.working.begins();
            std::thread::sleep(long);
            assert!(executor.working.stuck_for() >= long);
            executor.poll(tick);
            assert!(executor.held[&job_id].launched);
            assert!(executor.working.stuck_for() < long, "tick: {tick}");
        }
        // With nothing held there is nothing it could have got on with.
        executor.link_reset();
        converse(&mut executor, job_id);
        executor.result_acked(job_id);
        assert!(executor.held.is_empty());
        executor.working.begins();
        std::thread::sleep(long);
        executor.poll(true);
        assert!(executor.working.stuck_for() >= long);
    }

    #[test]
    fn a_job_that_cannot_start_is_reported_without_ever_having_started() {
        let (_dir, mut executor) = executor();
        let job_id = Uuid::now_v7();
        executor.assign(job_id, spec(&["/no/such/program"]));
        let (output, result, said) = converse(&mut executor, job_id);
        assert!(output.is_empty());
        assert!(matches!(result.outcome, JobOutcome::Failed(_)));
        assert!(!result.lost, "it is known how it ended: it did not start");
        assert!(!said.iter().any(|m| matches!(m, Message::JobStarted { .. })));
    }

    #[test]
    fn a_job_that_cannot_be_written_down_is_not_started_here_and_says_why() {
        let (dir, mut executor) = executor();
        // Nowhere to write: what a full disk does to a new job.
        let jobs_dir = dir.path().join("jobs");
        std::fs::remove_dir(&jobs_dir).unwrap();
        std::fs::write(&jobs_dir, b"in the way").unwrap();

        let job_id = Uuid::now_v7();
        executor.assign(job_id, sh("echo never"));
        assert_eq!(executor.held(), vec![job_id], "held until the head knows");
        let (output, result, said) = converse(&mut executor, job_id);
        assert!(output.is_empty());
        assert!(result.refused, "another machine may run it");
        match &result.outcome {
            JobOutcome::Failed(reason) => {
                assert!(reason.contains("could not be written to disk"), "{reason}")
            }
            other => panic!("expected a failure, got {other:?}"),
        }
        assert!(!said.iter().any(|m| matches!(m, Message::JobStarted { .. })));
        executor.result_acked(job_id);
        assert!(executor.held().is_empty());
    }

    #[test]
    fn a_job_the_machine_will_not_run_is_handed_back_with_the_reason() {
        let (_dir, mut executor) = executor();
        let job_id = Uuid::now_v7();
        executor.refuse(job_id, "this machine is set not to run jobs");
        // Refused twice, or given after all: still the one answer.
        executor.refuse(job_id, "another reason");
        let (_, result, _) = converse(&mut executor, job_id);
        assert_eq!(
            result.outcome,
            JobOutcome::Failed("this machine is set not to run jobs".to_string())
        );
        assert!(result.refused);
    }

    #[test]
    fn a_job_handed_back_can_be_given_again_under_the_same_name() {
        let (_dir, mut executor) = executor();
        let job_id = Uuid::now_v7();
        // Its files could not be stored: something is in their way.
        let (_place, input, spec) = job_with_files(1000);
        executor.assign(job_id, spec.clone());
        let dir = executor.held.get(&job_id).unwrap().dir.clone().unwrap();
        std::fs::create_dir(dir.input_path()).unwrap();
        let taken = converse_with(&mut executor, job_id, &input);
        assert!(taken.result.refused, "{:?}", taken.result);
        executor.result_acked(job_id);

        // The head gives it again, and nothing of the first time is in the
        // way of the second.
        executor.assign(job_id, spec);
        let taken = converse_with(&mut executor, job_id, &input);
        assert_eq!(taken.result.outcome, JobOutcome::Exited(0));
        assert_eq!(taken.output, b"1000\n");
        executor.result_acked(job_id);
        emptied(&executor.jobs_dir);
    }

    #[test]
    fn files_there_is_no_room_for_are_not_even_asked_for() {
        let (_dir, mut executor) = executor();
        let job_id = Uuid::now_v7();
        let mut too_much = collected(&["true"]);
        too_much.input_len = 1 << 60;
        executor.assign(job_id, too_much);
        let taken = converse_with(&mut executor, job_id, &[]);
        assert!(taken.result.refused);
        assert_eq!(taken.said.len(), 1, "{:?}", taken.said);
        match &taken.result.outcome {
            JobOutcome::Failed(reason) => assert!(
                reason.contains("need 2097152.0TB of disk space here, and"),
                "{reason}"
            ),
            other => panic!("expected a failure, got {other:?}"),
        }
    }

    #[test]
    fn a_supervisor_still_exiting_when_its_job_is_forgotten_is_collected_later() {
        let (dir, mut executor) = executor();
        // A job that has its result, and a process started for it that
        // takes a moment longer to go: what the head's acknowledgement
        // can overtake.
        let job_id = Uuid::now_v7();
        let job_dir = started_dir(&dir.path().join("jobs"), job_id, &sh("true"));
        let mut ended = JobResult::failed("");
        ended.outcome = JobOutcome::Exited(0);
        job_dir.write_result(&ended).unwrap();
        let lingering = std::process::Command::new("sleep")
            .arg("0.4")
            .spawn()
            .unwrap();
        let pid = lingering.id();
        executor
            .held
            .insert(job_id, Held::new(Some(job_dir), Some(lingering), None));

        let (_, result, _) = converse(&mut executor, job_id);
        assert_eq!(result.outcome, JobOutcome::Exited(0));
        executor.result_acked(job_id);
        assert!(executor.held().is_empty());
        assert_eq!(executor.leaving.len(), 1, "not dropped while it runs");

        let deadline = Instant::now() + Duration::from_secs(10);
        while !executor.leaving.is_empty() {
            assert!(
                Instant::now() < deadline,
                "process {pid} was never collected"
            );
            executor.poll(true);
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn a_job_given_twice_is_started_once() {
        let (_dir, mut executor) = executor();
        let job_id = Uuid::now_v7();
        executor.assign(job_id, sh("echo once"));
        executor.assign(job_id, sh("echo twice"));
        let (output, _, _) = converse(&mut executor, job_id);
        assert_eq!(output, b"once\n");
    }

    #[test]
    fn a_cancelled_job_ends_and_says_it_was_asked_to() {
        let (_dir, mut executor) = executor();
        let job_id = Uuid::now_v7();
        executor.assign(job_id, sh("echo started; sleep 30"));
        // Until it runs.
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            assert!(Instant::now() < deadline);
            let said = executor.poll(true);
            if said.iter().any(|m| matches!(m, Message::JobOutput { .. })) {
                executor.output_acked(job_id, 8);
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        executor.cancel(job_id);
        executor.cancel(job_id); // asked twice: no harm
        executor.cancel(Uuid::now_v7()); // a job it does not hold: nothing

        let began = Instant::now();
        let (_, result, _) = converse(&mut executor, job_id);
        assert!(result.cancelled);
        assert!(began.elapsed() < Duration::from_secs(15));
    }

    #[test]
    fn an_agent_that_starts_finds_the_jobs_of_the_one_before_it() {
        let (dir, mut first) = executor();
        let running = Uuid::now_v7();
        let ended = Uuid::now_v7();
        first.assign(running, sh("echo still here; sleep 1; echo done"));
        first.assign(ended, sh("echo short"));
        // The short one ends; nothing is acknowledged; then the agent goes.
        let deadline = Instant::now() + Duration::from_secs(20);
        while first.held.get(&ended).unwrap().result.is_none() {
            assert!(Instant::now() < deadline);
            first.poll(true);
            std::thread::sleep(Duration::from_millis(20));
        }
        drop(first);

        let mut second = open(dir.path());
        let mut held = second.held();
        held.sort();
        let mut expected = vec![running, ended];
        expected.sort();
        assert_eq!(held, expected);

        let (output, result, _) = converse(&mut second, ended);
        assert_eq!(output, b"short\n");
        assert_eq!(result.outcome, JobOutcome::Exited(0));
        // The other went on running all along, under its own supervisor.
        // (What was said about it meanwhile went unheard: say it again.)
        second.link_reset();
        let (output, result, _) = converse(&mut second, running);
        assert_eq!(output, b"still here\ndone\n");
        assert_eq!(result.outcome, JobOutcome::Exited(0));
    }

    #[test]
    fn a_job_whose_supervisor_is_gone_without_a_word_is_reported_lost() {
        let (dir, executor) = executor();
        // What a machine that lost power leaves: a job that was started
        // and has no supervisor and no result.
        let job_id = Uuid::now_v7();
        let job_dir = started_dir(&dir.path().join("jobs"), job_id, &sh("sleep 30"));
        job_dir.write_started("/", false).unwrap();
        std::fs::write(job_dir.path().join("output"), b"got this far\n").unwrap();
        // It had been running for ten minutes when it was last seen.
        let started = SystemTime::now() - std::time::Duration::from_secs(900);
        for (name, at) in [
            ("started", started),
            ("alive", started + std::time::Duration::from_secs(600)),
        ] {
            std::fs::File::options()
                .create(true)
                .truncate(false)
                .write(true)
                .open(job_dir.path().join(name))
                .unwrap()
                .set_modified(at)
                .unwrap();
        }
        std::fs::File::options()
            .write(true)
            .open(job_dir.path().join("output"))
            .unwrap()
            .set_modified(started + std::time::Duration::from_secs(300))
            .unwrap();
        drop(executor);

        let mut executor = open(dir.path());
        let (output, result, _) = converse(&mut executor, job_id);
        assert_eq!(
            output, b"got this far\n",
            "what it wrote is not lost with it"
        );
        match &result.outcome {
            JobOutcome::Failed(reason) => assert!(
                reason.contains("supervising the job was killed")
                    || reason.contains("machine restarted"),
                "{reason}"
            ),
            other => panic!("expected a failure, got {other:?}"),
        }
        assert!(result.lost, "nobody saw it end, and the head is told so");
        assert_eq!(
            result.wall_time_ms, 600_000,
            "it ran at least until its last sign of life"
        );
        // Written down, so that it is the same answer next time.
        assert_eq!(job_dir.result().unwrap(), result);
    }

    #[test]
    fn a_supervisor_that_never_ran_is_reported_with_what_it_said() {
        let (dir, mut executor) = executor();
        let job_id = Uuid::now_v7();
        let job_dir = started_dir(&dir.path().join("jobs"), job_id, &sh("true"));
        std::fs::write(
            job_dir.supervisor_log_path(),
            "Failed to connect to bus: No medium found\n",
        )
        .unwrap();
        executor
            .held
            .insert(job_id, Held::new(Some(job_dir), None, None));

        let (_, result, said) = converse(&mut executor, job_id);
        match &result.outcome {
            JobOutcome::Failed(reason) => {
                assert!(reason.contains("Failed to connect to bus"), "{reason}")
            }
            other => panic!("expected a failure, got {other:?}"),
        }
        assert!(!said.iter().any(|m| matches!(m, Message::JobStarted { .. })));
        assert!(result.refused && !result.lost, "it certainly never ran");
    }

    #[test]
    fn a_supervisor_that_went_before_it_said_the_job_had_started_may_have_started_it() {
        let (dir, mut executor) = executor();
        let job_id = Uuid::now_v7();
        let job_dir = started_dir(&dir.path().join("jobs"), job_id, &sh("true"));
        job_dir.mark_begun().unwrap();
        executor
            .held
            .insert(job_id, Held::new(Some(job_dir), None, None));
        let (_, result, _) = converse(&mut executor, job_id);
        assert!(result.lost && !result.refused, "{result:?}");
    }

    #[test]
    fn a_result_never_promises_more_than_there_is_to_send() {
        let (dir, mut executor) = executor();
        let job_id = Uuid::now_v7();
        let job_dir = started_dir(&dir.path().join("jobs"), job_id, &sh("true"));
        // A result written just before the machine lost power, with the
        // end of the output and of the files not on disk.
        std::fs::write(job_dir.path().join("output"), b"half").unwrap();
        std::fs::write(job_dir.files_path(), b"part of an archive").unwrap();
        let mut result = JobResult::failed("x");
        result.outcome = JobOutcome::Exited(0);
        result.output_len = 4096;
        result.files_len = 1 << 20;
        job_dir.write_result(&result).unwrap();
        executor
            .held
            .insert(job_id, Held::new(Some(job_dir), None, None));

        let taken = converse_with(&mut executor, job_id, &[]);
        // What there is of the output is worth having.
        assert_eq!(taken.output, b"half");
        assert_eq!(taken.result.output_len, 4);
        // The beginning of an archive is not: none is sent, and it is said.
        assert!(taken.files.is_empty());
        assert_eq!(taken.result.files_len, 0);
        assert!(taken
            .result
            .files_note
            .as_deref()
            .is_some_and(|note| note.contains("cut short")));
    }

    #[test]
    fn acknowledgements_of_jobs_not_held_or_not_ended_change_nothing() {
        let (_dir, mut executor) = executor();
        let job_id = Uuid::now_v7();
        executor.assign(job_id, sh("sleep 0.5"));
        executor.result_acked(job_id);
        assert_eq!(executor.held(), vec![job_id], "it has not ended");
        executor.result_acked(Uuid::now_v7());
        executor.output_acked(Uuid::now_v7(), 100);
        executor.files_acked(Uuid::now_v7(), 100);
        executor.input(Uuid::now_v7(), 0, b"for nobody");
        executor.output_acked(job_id, 1 << 40);
        executor.files_acked(job_id, 1 << 40);
        let job = executor.held.get(&job_id).unwrap();
        assert_eq!(
            (job.output.acked, job.files.acked),
            (0, 0),
            "never beyond what there is"
        );
        let (_, _, _) = converse(&mut executor, job_id);
    }

    #[test]
    fn no_more_jobs_are_taken_than_a_heartbeat_can_list() {
        let (_dir, mut executor) = executor();
        for _ in 0..MAX_RUNNING_JOBS {
            executor.held.insert(
                Uuid::now_v7(),
                Held::new(None, None, Some(JobResult::failed("placeholder"))),
            );
        }
        let one_too_many = Uuid::now_v7();
        executor.assign(one_too_many, sh("true"));
        let job = executor.held.get(&one_too_many).unwrap();
        assert!(job.dir.is_none(), "nothing was started");
        assert!(matches!(
            job.result.as_ref().unwrap().outcome,
            JobOutcome::Failed(_)
        ));
        assert_eq!(executor.held().len(), MAX_RUNNING_JOBS);
    }

    // -----------------------------------------------------------------
    // Files that come with a job, and files it leaves
    // -----------------------------------------------------------------

    #[test]
    fn a_job_waits_for_its_files_runs_among_them_and_what_it_leaves_is_sent_back() {
        let (_dir, mut executor) = executor();
        // Enough for three pieces each way.
        let (_place, input, spec) = job_with_files(70_000);
        assert!(input.len() > 2 * MAX_JOB_OUTPUT_CHUNK);
        let job_id = Uuid::now_v7();
        executor.assign(job_id, spec);

        let taken = converse_with(&mut executor, job_id, &input);
        assert_eq!(taken.result.outcome, JobOutcome::Exited(0));
        assert_eq!(
            taken.output, b"70000\n",
            "it ran among the files sent with it"
        );

        // In this order: its files asked for, piece after piece, each
        // once; then started; then what it left; then the result.
        let kinds: Vec<&str> = taken
            .said
            .iter()
            .map(|message| match message {
                Message::JobInputAck { .. } => "ask",
                Message::JobStarted { .. } => "started",
                Message::JobOutput { .. } => "output",
                Message::JobFiles { .. } => "files",
                Message::JobResult { .. } => "result",
                other => panic!("{other:?}"),
            })
            .collect();
        let asked: Vec<u64> = taken
            .said
            .iter()
            .filter_map(|message| match message {
                Message::JobInputAck { offset, .. } => Some(*offset),
                _ => None,
            })
            .collect();
        // Before each piece, and once all of it is here.
        assert_eq!(asked, [0, 32_768, 65_536, input.len() as u64], "{kinds:?}");
        assert_eq!(
            &kinds[..5],
            ["ask", "ask", "ask", "ask", "started"],
            "{kinds:?}"
        );
        assert_eq!(kinds.last(), Some(&"result"));
        assert!(kinds.iter().filter(|kind| **kind == "files").count() >= 1);

        // What it left is what comes back — and not what it was sent and
        // did not touch.
        assert_eq!(taken.result.files_len, taken.files.len() as u64);
        assert_eq!(
            unpacked(&taken.files),
            [
                ("made.txt".to_string(), b"made\n".to_vec()),
                ("out/more.txt".to_string(), b"more\n".to_vec()),
            ]
        );
        assert_eq!(taken.result.files_note, None);

        executor.result_acked(job_id);
        emptied(&executor.jobs_dir);
    }

    #[test]
    fn pieces_of_a_jobs_files_that_come_twice_or_out_of_place_do_no_harm() {
        let (_dir, mut executor) = executor();
        let (_place, input, spec) = job_with_files(70_000);
        let job_id = Uuid::now_v7();
        executor.assign(job_id, spec);
        let ask = |executor: &mut Executor| -> Vec<u64> {
            executor
                .poll(false)
                .iter()
                .map(|message| match message {
                    Message::JobInputAck { offset, .. } => *offset,
                    other => panic!("nothing but asking is done before it starts: {other:?}"),
                })
                .collect()
        };

        assert_eq!(ask(&mut executor), [0]);
        assert!(
            ask(&mut executor).is_empty(),
            "asked once, not at every look"
        );
        executor.input(job_id, 0, &input[..1000]);
        assert_eq!(ask(&mut executor), [1000]);
        // The same piece again: it is here, and answering it would have
        // the head send the next one twice as well.
        executor.input(job_id, 0, &input[..1000]);
        assert!(ask(&mut executor).is_empty());
        // A piece from further on than what is here: not kept, and the
        // head is told again where this machine is.
        executor.input(job_id, 5000, &input[5000..6000]);
        assert_eq!(ask(&mut executor), [1000]);
        // A new connection: said again.
        executor.link_reset();
        assert_eq!(ask(&mut executor), [1000]);
        // More than was announced: only what was announced is kept.
        let mut too_much = input[1000..].to_vec();
        too_much.extend_from_slice(b"and then some");
        executor.input(job_id, 1000, &too_much);
        let dir = executor.held.get(&job_id).unwrap().dir.clone().unwrap();
        assert_eq!(std::fs::read(dir.input_path()).unwrap(), input);

        // It has all of it: it runs, and what comes for it now is ignored.
        let taken = converse_with(&mut executor, job_id, &[]);
        assert_eq!(taken.output, b"70000\n");
        executor.input(job_id, 0, b"too late");
        assert_eq!(std::fs::read(dir.input_path()).unwrap(), input);
    }

    #[test]
    fn a_job_cancelled_while_its_files_are_arriving_never_starts() {
        let (_dir, mut executor) = executor();
        let (_place, input, spec) = job_with_files(70_000);
        let job_id = Uuid::now_v7();
        executor.assign(job_id, spec);
        executor.poll(true);
        executor.input(job_id, 0, &input[..1000]);
        executor.cancel(job_id);

        let taken = converse_with(&mut executor, job_id, &input);
        assert!(taken.result.cancelled);
        assert!(!taken.result.lost);
        assert!(
            !taken
                .said
                .iter()
                .any(|m| matches!(m, Message::JobStarted { .. } | Message::JobInputAck { .. })),
            "{:?}",
            taken.said
        );
        let dir = executor.held.get(&job_id).unwrap().dir.clone().unwrap();
        assert!(!dir.launched(), "no supervisor was ever started for it");

        // An agent that starts now finds it as it is: over, and not to be
        // started.
        let jobs_dir = executor.jobs_dir.clone();
        drop(executor);
        let mut executor = open(jobs_dir.parent().unwrap());
        let again = converse_with(&mut executor, job_id, &input);
        assert_eq!(again.result, taken.result);
        assert!(!dir.launched());
    }

    #[test]
    fn the_last_piece_of_a_jobs_files_is_acknowledged_too() {
        // The head sends a machine the files of one job at a time, and goes
        // on to the next job's once it hears that the machine has all of
        // the first: a job that started without saying so held up every
        // job with files behind it on that machine for as long as it ran.
        let (_dir, mut executor) = executor();
        let (_place, input, spec) = job_with_files(40_000);
        let job_id = Uuid::now_v7();
        executor.assign(job_id, spec);
        let taken = converse_with(&mut executor, job_id, &input);
        assert_eq!(taken.output, b"40000\n");
        let whole = input.len() as u64;
        let acks: Vec<u64> = taken
            .said
            .iter()
            .filter_map(|message| match message {
                Message::JobInputAck { offset, .. } => Some(*offset),
                _ => None,
            })
            .collect();
        assert_eq!(acks, [0, 32_768, whole]);
        let last_ack = taken
            .said
            .iter()
            .position(|m| matches!(m, Message::JobInputAck { offset, .. } if *offset == whole))
            .unwrap();
        let started = taken
            .said
            .iter()
            .position(|m| matches!(m, Message::JobStarted { .. }))
            .unwrap();
        assert!(last_ack < started, "before it is said to have started");
    }

    #[test]
    fn an_agent_that_restarts_while_files_are_arriving_goes_on_from_what_it_has() {
        let (dir, mut first) = executor();
        let (_place, input, spec) = job_with_files(70_000);
        let job_id = Uuid::now_v7();
        first.assign(job_id, spec);
        first.poll(true);
        first.input(job_id, 0, &input[..40_000]);
        drop(first);

        let mut second = open(dir.path());
        let taken = converse_with(&mut second, job_id, &input);
        assert_eq!(taken.output, b"70000\n");
        assert!(
            matches!(
                taken.said.first(),
                Some(Message::JobInputAck { offset: 40_000, .. })
            ),
            "{:?}",
            taken.said.first()
        );
    }

    #[test]
    fn files_that_were_arriving_when_the_machine_went_down_are_asked_for_again() {
        let (dir, mut first) = executor();
        let (_place, input, spec) = job_with_files(70_000);
        let job_id = Uuid::now_v7();
        first.assign(job_id, spec);
        first.poll(true);
        first.input(job_id, 0, &input[..40_000]);
        drop(first);

        // The machine was started after that was written.
        let later = SystemTime::now() + Duration::from_secs(3600);
        let mut second = Executor::open_on(
            &dir.path().join("jobs"),
            Path::new("/unused"),
            Some(Launcher::InProcess),
            Some(later),
        )
        .unwrap();
        let taken = converse_with(&mut second, job_id, &input);
        assert_eq!(taken.output, b"70000\n");
        assert!(
            matches!(
                taken.said.first(),
                Some(Message::JobInputAck { offset: 0, .. })
            ),
            "{:?}",
            taken.said.first()
        );
    }

    #[test]
    fn a_job_found_with_nothing_missing_and_not_started_is_not_started_now() {
        let (dir, executor) = executor();
        let jobs_dir = dir.path().join("jobs");
        let marker = dir.path().join("it-ran");
        // What an agent leaves that stops in the moment between taking a
        // job and starting it.
        let plain = Uuid::now_v7();
        JobDir::create(
            &jobs_dir,
            plain,
            &spec(&["touch", marker.to_str().unwrap()]),
        )
        .unwrap();
        // And one that stops between the last of a job's files and
        // starting it.
        let (_place, input, with_files) = job_with_files(1000);
        let fed = Uuid::now_v7();
        JobDir::create(&jobs_dir, fed, &with_files)
            .unwrap()
            .append_input(&input)
            .unwrap();
        drop(executor);

        let mut executor = open(dir.path());
        for job_id in [plain, fed] {
            // What was said about the one while the other was listened
            // to went unheard: said again.
            executor.link_reset();
            let taken = converse_with(&mut executor, job_id, &input);
            assert_eq!(
                taken.result.outcome,
                JobOutcome::Failed("the agent stopped before it had started the job".to_string())
            );
            assert!(taken.result.refused, "so that it is given out again");
            assert!(!taken.result.lost);
            assert!(!taken
                .said
                .iter()
                .any(|m| matches!(m, Message::JobStarted { .. } | Message::JobInputAck { .. })));
        }
        std::thread::sleep(Duration::from_millis(300));
        assert!(!marker.exists(), "the command was never run");
    }

    #[test]
    fn files_a_job_left_that_the_head_could_not_take_are_sent_again_from_where_it_is() {
        let (_dir, mut executor) = executor();
        let job_id = Uuid::now_v7();
        // Incompressible, and more than two pieces.
        executor.assign(
            job_id,
            collected(&["sh", "-c", "head -c 80000 /dev/urandom > big.bin"]),
        );
        // Let it end, taking nothing but its first piece of files.
        let deadline = Instant::now() + Duration::from_secs(20);
        let first = loop {
            assert!(Instant::now() < deadline);
            let piece = executor.poll(true).into_iter().find_map(|m| match m {
                Message::JobFiles { offset, data, .. } => Some((offset, data)),
                _ => None,
            });
            if let Some(piece) = piece {
                break piece;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(first.0, 0);
        assert_eq!(first.1.len(), MAX_JOB_OUTPUT_CHUNK);
        let files_messages = |messages: Vec<Message>| {
            messages
                .into_iter()
                .filter(|m| matches!(m, Message::JobFiles { .. }))
                .count()
        };
        assert_eq!(
            files_messages(executor.poll(true)),
            0,
            "all of it is on its way, and none of it twice"
        );

        // The head could not store the first piece: it is where it was,
        // and says so once for each piece that was on its way.
        for _ in 0..3 {
            executor.files_acked(job_id, 0);
        }
        assert_eq!(files_messages(executor.poll(false)), 0, "not at once");
        // And at the next tick they are sent again, from the start.
        let taken = converse_with(&mut executor, job_id, &[]);
        assert_eq!(taken.result.files_len, taken.files.len() as u64);
        let files = unpacked(&taken.files);
        assert_eq!(files.len(), 1);
        assert_eq!((files[0].0.as_str(), files[0].1.len()), ("big.bin", 80_000));

        // A head that comes back having lost them all is sent them all
        // again, and then the same result.
        executor.link_reset();
        executor.files_acked(job_id, 0);
        let again = converse_with(&mut executor, job_id, &[]);
        assert_eq!(again.files, taken.files);
        assert_eq!(again.result, taken.result);
    }

    #[test]
    fn files_that_can_no_longer_be_read_are_given_up_and_the_head_is_told() {
        let (_dir, mut executor) = executor();
        let job_id = Uuid::now_v7();
        executor.assign(job_id, collected(&["sh", "-c", "echo x > kept.txt"]));
        // Until it has ended.
        let deadline = Instant::now() + Duration::from_secs(20);
        while executor.held.get(&job_id).unwrap().result.is_none() {
            assert!(Instant::now() < deadline);
            executor.poll(true);
            std::thread::sleep(Duration::from_millis(20));
        }
        let dir = executor.held.get(&job_id).unwrap().dir.clone().unwrap();
        std::fs::remove_file(dir.files_path()).unwrap();
        executor.link_reset();

        let taken = converse_with(&mut executor, job_id, &[]);
        assert_eq!(taken.result.outcome, JobOutcome::Exited(0));
        assert_eq!(taken.result.files_len, 0);
        assert!(taken
            .result
            .files_note
            .as_deref()
            .is_some_and(|note| note.contains("could no longer be read")));
    }
}
