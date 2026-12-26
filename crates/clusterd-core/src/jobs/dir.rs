//! A job as it exists on the machine that runs it: one directory, under
//! `jobs/` in the agent's data directory, named after the job.
//!
//! | file             | written by | holds                                   |
//! |------------------|------------|-----------------------------------------|
//! | `spec`           | agent      | what to run (a `JobAssign`)             |
//! | `input`          | agent      | the archive of files sent with the job, as it arrives |
//! | `lock`           | agent      | nothing; locked while the job is supervised |
//! | `supervisor.log` | supervisor | what went wrong with the supervisor itself |
//! | `begun`          | supervisor | nothing of meaning; there from before the command can run |
//! | `work/`          | supervisor | the job's own directory, if it has one: the files sent with it, unpacked, and whatever it writes there |
//! | `started`        | supervisor | that the command is running (a `JobStarted`) |
//! | `alive`          | supervisor | nothing; written at least once a minute while the command runs |
//! | `output`         | supervisor | what the command wrote; the end of it, if that is a great deal, in `output.more/` (see [`super::kept`]) |
//! | `files`          | supervisor | the archive of files the job left in `work/` |
//! | `result`         | supervisor | how it ended (a `JobResult`)            |
//! | `cancel`         | agent      | nothing; its presence asks for the job to be stopped |
//! | `ask`            | supervisor | nothing; a socket, and to connect to it asks for the same |
//!
//! The agent and the supervisor are separate processes that share nothing
//! but this directory, on purpose. An agent can stop, crash or be replaced
//! by a newer version while jobs run: the agent that comes next reads the
//! directory and knows as much as the one before it did.
//!
//! `spec` is written before anything is started and `result` before
//! anything is reported, each in one piece (written under another name,
//! flushed to disk, then renamed). `lock` is created when a supervisor is
//! started for the job and not before. So a job with a `spec` and no
//! `lock` has not been started: it is waiting for the files that come
//! with it, and is started when the last of them arrives — or, if
//! nothing is missing, its agent stopped in the moment between taking it
//! and starting it, and it is reported as not started here. A job with a
//! `lock` that nobody holds and no `result` is one whose supervisor died,
//! with the machine usually, and is reported as such — unless there is no
//! `begun` either: then no supervisor ever ran, nor did the command, and
//! another machine may as well start it. And a job with no `spec` never
//! existed.
//!
//! `begun` also holds room on the disk that the result can have, should
//! the job have filled the disk by the time it ends.
//!
//! `ask` is there because a job has to be stoppable above all when it is
//! what has filled the disk, and `cancel` may then be a file too many; or
//! when the disk has gone read-only. To connect to a socket that exists
//! takes nothing of a disk. (On a system other than Linux it is there only if
//! its path has no more than some hundred characters.)
//!
//! A directory that is no longer needed is first renamed, to a name that
//! no job has, and then removed at leisure: a job may have left a great
//! many files, and an agent has more to do than wait for them to go.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use clusterd_proto::{JobResult, JobSpec, Message};
use uuid::Uuid;

use super::kept::Kept;

/// The directory of one job. See the module documentation.
#[derive(Debug, Clone)]
pub struct JobDir {
    path: PathBuf,
    job_id: Uuid,
}

/// Writes `contents` to `path` so that the file either does not exist
/// under that name or is complete and on disk.
fn write_whole(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let mut file = File::create(&tmp)?;
    file.write_all(contents)?;
    file.sync_all()?;
    std::fs::rename(&tmp, path)?;
    // The new name is itself only on disk once the directory is.
    if let Some(parent) = path.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn invalid(what: impl std::fmt::Display) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, what.to_string())
}

/// How much room `begun` holds for the result: more than the longest there
/// can be.
const RESERVE: usize = 16 * 1024;

/// What the name of a directory that is being removed starts with.
const GONE: &str = ".gone-";

/// Removes the directory `path` with everything in it — also with what is
/// in directories that whoever made them has made read-only, as some
/// programs do with what they keep (Go's module cache, for one).
pub(crate) fn remove_tree(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_dir_all(path) {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            open_up(path);
            std::fs::remove_dir_all(path)
        }
        other => other,
    }
}

/// Makes `top` and every directory under it one whose entries can be
/// listed and removed. Links are not followed.
fn open_up(top: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut dirs = vec![top.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                dirs.push(entry.path());
            }
        }
    }
}

/// The socket `ask`, as its supervisor has it.
pub struct Requests(UnixListener);

impl Requests {
    /// Whether anybody has asked for the job to be stopped, since this was
    /// asked last.
    pub fn any(&self) -> bool {
        self.0.accept().is_ok()
    }
}

/// What is found under a `jobs/` directory.
#[derive(Debug, Default)]
pub struct Listed {
    /// The jobs.
    pub jobs: Vec<JobDir>,
    /// Directories that are nobody's any more, to be removed: of jobs that
    /// were over, or whose creation was cut short before anything was
    /// started.
    pub leftovers: Vec<PathBuf>,
}

impl JobDir {
    /// Creates the directory of a job that is about to be started, with
    /// its `spec` in it.
    pub fn create(jobs_dir: &Path, job_id: Uuid, spec: &JobSpec) -> std::io::Result<Self> {
        let dir = Self {
            path: jobs_dir.join(job_id.to_string()),
            job_id,
        };
        std::fs::create_dir(&dir.path)?;
        let record = Message::JobAssign {
            job_id,
            spec: spec.clone(),
        };
        let written = record
            .encode()
            .map_err(invalid)
            .and_then(|bytes| write_whole(&dir.file("spec"), &bytes));
        if let Err(e) = written {
            let _ = std::fs::remove_dir_all(&dir.path);
            return Err(e);
        }
        Ok(dir)
    }

    /// The job directory at `path`, if that is what it is named like.
    pub fn open(path: &Path) -> Option<Self> {
        let job_id = path.file_name()?.to_str()?.parse().ok()?;
        Some(Self {
            path: path.to_path_buf(),
            job_id,
        })
    }

    /// What is under `jobs_dir`. Anything that is not named as a job, or
    /// as what is left of one, is left alone.
    pub fn list(jobs_dir: &Path) -> std::io::Result<Listed> {
        let mut listed = Listed::default();
        for entry in std::fs::read_dir(jobs_dir)? {
            let path = entry?.path();
            let gone = path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(GONE));
            match Self::open(&path) {
                Some(dir) if dir.file("spec").exists() => listed.jobs.push(dir),
                Some(_) => listed.leftovers.push(path),
                None if gone => listed.leftovers.push(path),
                None => {}
            }
        }
        Ok(listed)
    }

    pub fn job_id(&self) -> Uuid {
        self.job_id
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    /// Reads one of the records, which are messages of the wire protocol.
    /// `None` if it is not there or is not what it should be.
    fn read_record(&self, name: &str) -> Option<Message> {
        let bytes = std::fs::read(self.file(name)).ok()?;
        Message::decode(&bytes).ok()?
    }

    pub fn spec(&self) -> std::io::Result<JobSpec> {
        let bytes = std::fs::read(self.file("spec"))?;
        match Message::decode(&bytes).map_err(invalid)? {
            Some(Message::JobAssign { job_id, spec }) if job_id == self.job_id => Ok(spec),
            _ => Err(invalid("not the description of this job")),
        }
    }

    /// When the job was given to this machine.
    pub fn created(&self) -> Option<SystemTime> {
        std::fs::metadata(self.file("spec")).ok()?.modified().ok()
    }

    /// Records that the command is running, in `cwd`.
    pub fn write_started(&self, cwd: &str, limits_enforced: bool) -> std::io::Result<()> {
        let record = Message::JobStarted {
            job_id: self.job_id,
            cwd: clusterd_proto::printable(cwd, clusterd_proto::MAX_JOB_PATH_LEN),
            limits_enforced,
        };
        write_whole(&self.file("started"), &record.encode().map_err(invalid)?)
    }

    /// The directory the command runs in and whether its memory is
    /// limited, once it is running.
    pub fn started(&self) -> Option<(String, bool)> {
        match self.read_record("started")? {
            Message::JobStarted {
                cwd,
                limits_enforced,
                ..
            } => Some((cwd, limits_enforced)),
            _ => None,
        }
    }

    /// Leaves the mark that a supervisor is with the job, before it does
    /// anything else: whoever finds this directory without it knows that
    /// the command never ran. So a mark that does not fit on the disk is not
    /// left in part.
    pub fn mark_begun(&self) -> std::io::Result<()> {
        std::fs::write(self.file("begun"), [b'.'; RESERVE]).inspect_err(|_| {
            let _ = self.unmark_begun();
        })
    }

    /// Takes the mark back, before the command was started after all.
    pub fn unmark_begun(&self) -> std::io::Result<()> {
        std::fs::remove_file(self.file("begun"))
    }

    /// Whether a supervisor was ever with this job: if not, its command
    /// has certainly not run.
    pub fn begun(&self) -> bool {
        self.file("begun").exists()
    }

    /// Gives back the room that `begun` holds on the disk.
    pub fn free_reserve(&self) {
        let _ = OpenOptions::new()
            .write(true)
            .open(self.file("begun"))
            .and_then(|file| file.set_len(0));
    }

    pub fn write_result(&self, result: &JobResult) -> std::io::Result<()> {
        let record = Message::JobResult {
            job_id: self.job_id,
            result: result.clone(),
        };
        write_whole(&self.file("result"), &record.encode().map_err(invalid)?)
    }

    /// How the job ended, once it has.
    pub fn result(&self) -> Option<JobResult> {
        match self.read_record("result")? {
            Message::JobResult { result, .. } => Some(result),
            _ => None,
        }
    }

    /// Opens `lock` and locks it, for the supervisor that is about to be
    /// started: the lock is handed to it, and lasts as long as it does.
    /// Fails if a supervisor already holds it.
    pub fn take_lock(&self) -> std::io::Result<File> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(self.file("lock"))?;
        match file.try_lock() {
            Ok(()) => Ok(file),
            Err(TryLockError::WouldBlock) => Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "this job is already being supervised",
            )),
            Err(TryLockError::Error(e)) => Err(e),
        }
    }

    /// Whether a supervisor is with this job at the moment.
    ///
    /// To know that a job is over, ask this *before* looking for its
    /// result: a supervisor writes the result and then goes, so if it had
    /// gone when asked, whatever it was going to write is there.
    pub fn supervised(&self) -> bool {
        let Ok(file) = File::open(self.file("lock")) else {
            return false;
        };
        // Taken, if it can be, only for as long as `file` lives: to the
        // end of this function.
        matches!(file.try_lock(), Err(TryLockError::WouldBlock))
    }

    /// Asks the supervisor to stop the job: with a file, which is there also
    /// for a supervisor that has yet to start, or, if the disk does not take
    /// one, over the supervisor's socket.
    pub fn request_cancel(&self) -> std::io::Result<()> {
        File::create(self.file("cancel")).map(drop).or_else(|e| {
            let asked = self.with_ask(|ask| UnixStream::connect(ask));
            asked.map(drop).map_err(|_| e)
        })
    }

    /// Does `what` with the path of the socket `ask`. The path of a socket may
    /// be no longer than some hundred characters, and a data directory may be
    /// deep down: where the system lets it, the way to it is by the directory
    /// that is open here.
    fn with_ask<T>(&self, what: impl FnOnce(&Path) -> std::io::Result<T>) -> std::io::Result<T> {
        if cfg!(target_os = "linux") {
            let dir = File::open(&self.path)?;
            let ask = format!("/proc/self/fd/{}/ask", dir.as_raw_fd());
            return what(Path::new(&ask));
        }
        what(&self.file("ask"))
    }

    /// Whether the job is to be stopped, as far as the file says.
    pub fn cancel_requested(&self) -> bool {
        self.file("cancel").exists()
    }

    /// For the supervisor: has it asked over a socket, too, from here on.
    pub fn take_requests(&self) -> std::io::Result<Requests> {
        // Left by nobody, for a job is supervised once. But a socket is not
        // bound where there is anything.
        let _ = std::fs::remove_file(self.file("ask"));
        let listener = self.with_ask(|ask| UnixListener::bind(ask))?;
        listener.set_nonblocking(true)?;
        Ok(Requests(listener))
    }

    /// Leaves a sign that the job is still being supervised: the time
    /// `alive` was last written. Failing to is of no consequence.
    pub fn mark_alive(&self) {
        let _ = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.file("alive"))
            .and_then(|file| file.set_modified(SystemTime::now()));
    }

    fn written_at(&self, name: &str) -> Option<SystemTime> {
        std::fs::metadata(self.file(name)).ok()?.modified().ok()
    }

    /// How long the command ran as far as can be told from here: from when
    /// it started to the last sign that it, or its supervisor, was still
    /// there — what it last wrote, or the supervisor's own sign of life.
    /// For a job that nobody saw end. `None` if it never started.
    pub fn ran_for_at_least(&self) -> Option<std::time::Duration> {
        let started = self.written_at("started")?;
        let last = [self.output().written(), self.written_at("alive")]
            .into_iter()
            .flatten()
            .fold(started, SystemTime::max);
        Some(last.duration_since(started).unwrap_or_default())
    }

    /// Whether a supervisor was ever started for this job.
    pub fn launched(&self) -> bool {
        self.file("lock").exists()
    }

    fn len_of(&self, name: &str) -> u64 {
        std::fs::metadata(self.file(name)).map_or(0, |meta| meta.len())
    }

    /// Up to `max` bytes of one of the job's files, from `offset`.
    fn read_from(&self, name: &str, offset: u64, max: usize) -> std::io::Result<Vec<u8>> {
        let mut file = File::open(self.file(name))?;
        file.seek(SeekFrom::Start(offset))?;
        let mut data = Vec::with_capacity(max.min(64 * 1024));
        file.take(max as u64).read_to_end(&mut data)?;
        Ok(data)
    }

    /// What the command wrote, as far as it is kept.
    pub fn output(&self) -> Kept {
        Kept::at(self.file("output"))
    }

    /// The archive of files sent with the job, as far as it has arrived.
    pub fn input_path(&self) -> PathBuf {
        self.file("input")
    }

    /// How much of that archive is here.
    pub fn input_len(&self) -> u64 {
        self.len_of("input")
    }

    /// Adds the next piece of that archive.
    pub fn append_input(&self, data: &[u8]) -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.input_path())?;
        file.write_all(data)
    }

    /// The job's own directory, if it runs in one.
    pub fn work_path(&self) -> PathBuf {
        self.file("work")
    }

    /// The archive of files the job left in its directory.
    pub fn files_path(&self) -> PathBuf {
        self.file("files")
    }

    pub fn files_len(&self) -> u64 {
        self.len_of("files")
    }

    /// Up to `max` bytes of that archive, from `offset`.
    pub fn read_files(&self, offset: u64, max: usize) -> std::io::Result<Vec<u8>> {
        self.read_from("files", offset, max)
    }

    /// Where the job's directory is moved to, instead of being removed
    /// with the job, when what it holds could not be sent to the head:
    /// `kept/<job>` in the agent's data directory.
    pub fn kept_path(&self) -> PathBuf {
        let data_dir = self.path.parent().and_then(Path::parent);
        data_dir
            .unwrap_or(Path::new("."))
            .join("kept")
            .join(self.job_id.to_string())
    }

    pub fn supervisor_log_path(&self) -> PathBuf {
        self.file("supervisor.log")
    }

    /// The last thing the supervisor, or whatever was to start it, had to
    /// say about itself, if anything.
    pub fn supervisor_complaint(&self) -> Option<String> {
        let text = std::fs::read_to_string(self.supervisor_log_path()).ok()?;
        let last = text.lines().rev().find(|line| !line.trim().is_empty())?;
        Some(last.trim().to_string())
    }

    /// Takes the job's name off its directory: there is no such job on this
    /// machine from here on. Returns the directory under the name it now
    /// has, to be removed (see [`remove_tree`]), which may take a while.
    pub fn set_aside(&self) -> std::io::Result<PathBuf> {
        let gone = self
            .path
            .with_file_name(format!("{GONE}{}", Uuid::now_v7()));
        std::fs::rename(&self.path, &gone)?;
        Ok(gone)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use clusterd_proto::JobOutcome;

    pub(crate) fn spec(argv: &[&str]) -> JobSpec {
        JobSpec {
            argv: argv.iter().map(|arg| arg.to_string()).collect(),
            env: vec![],
            cwd: "/".to_string(),
            cwd_required: false,
            cpus: 1,
            mem_bytes: 64 << 20,
            max_output_bytes: 1 << 20,
            collect: false,
            input_len: 0,
            max_files_bytes: 0,
            time_limit_secs: 0,
        }
    }

    /// The same, as a job that runs in a directory of its own.
    pub(crate) fn collected(argv: &[&str]) -> JobSpec {
        JobSpec {
            collect: true,
            max_files_bytes: 1 << 30,
            ..spec(argv)
        }
    }

    #[test]
    fn a_job_directory_holds_what_was_asked_and_how_it_went() {
        let jobs = tempfile::tempdir().unwrap();
        let job_id = Uuid::now_v7();
        let asked = spec(&["echo", "hello"]);
        let dir = JobDir::create(jobs.path(), job_id, &asked).unwrap();

        assert_eq!(dir.job_id(), job_id);
        assert_eq!(dir.spec().unwrap(), asked);
        assert!(dir.created().is_some());
        assert_eq!(dir.started(), None);
        assert_eq!(dir.result(), None);
        assert!(!dir.cancel_requested());
        assert_eq!(dir.output().range().unwrap(), 0..0);

        dir.write_started("/home/ann/sim", true).unwrap();
        assert_eq!(dir.started(), Some(("/home/ann/sim".to_string(), true)));

        std::fs::write(dir.path().join("output"), b"0123456789").unwrap();
        assert_eq!(dir.output().range().unwrap(), 0..10);
        assert_eq!(dir.output().read(8, 4).unwrap(), b"89");

        let ended = JobResult {
            outcome: JobOutcome::Exited(3),
            output_len: 10,
            ..JobResult::failed("")
        };
        dir.write_result(&ended).unwrap();
        assert_eq!(dir.result(), Some(ended));

        dir.request_cancel().unwrap();
        assert!(dir.cancel_requested());
        dir.request_cancel().unwrap(); // Again: no harm.

        // The files that come with it arrive piece by piece; the files it
        // leaves are read the same way.
        assert_eq!(dir.input_len(), 0);
        dir.append_input(b"first ").unwrap();
        dir.append_input(b"second").unwrap();
        assert_eq!(dir.input_len(), 12);
        assert_eq!(std::fs::read(dir.input_path()).unwrap(), b"first second");
        assert_eq!(dir.files_len(), 0);
        std::fs::write(dir.files_path(), b"an archive").unwrap();
        assert_eq!(dir.files_len(), 10);
        assert_eq!(dir.read_files(3, 4).unwrap(), b"arch");
        assert_eq!(
            dir.kept_path(),
            jobs.path()
                .parent()
                .unwrap()
                .join("kept")
                .join(job_id.to_string())
        );

        // Found again by whoever looks at the directory next.
        let found = JobDir::list(jobs.path()).unwrap();
        assert_eq!(found.jobs.len(), 1);
        assert_eq!(found.jobs[0].job_id(), job_id);
        assert_eq!(found.jobs[0].spec().unwrap(), asked);
        assert!(found.leftovers.is_empty());

        // No longer needed: at once no job's any more, and then removed —
        // by whoever looks next, if need be.
        let gone = dir.set_aside().unwrap();
        assert!(!dir.path().exists());
        let found = JobDir::list(jobs.path()).unwrap();
        assert!(found.jobs.is_empty());
        assert_eq!(found.leftovers, std::slice::from_ref(&gone));
        remove_tree(&gone).unwrap();
        assert_eq!(std::fs::read_dir(jobs.path()).unwrap().count(), 0);
    }

    #[test]
    fn whether_the_command_can_have_run_is_told_from_the_mark_left_before() {
        let jobs = tempfile::tempdir().unwrap();
        let dir = JobDir::create(jobs.path(), Uuid::now_v7(), &spec(&["true"])).unwrap();
        assert!(!dir.begun());
        dir.mark_begun().unwrap();
        assert!(dir.begun());
        assert_eq!(dir.len_of("begun"), RESERVE as u64);
        // The room it holds is given back; the mark stays.
        dir.free_reserve();
        assert!(dir.begun());
        assert_eq!(dir.len_of("begun"), 0);
        dir.unmark_begun().unwrap();
        assert!(!dir.begun());
        // No longer than the longest result there can be.
        let longest = JobResult {
            files_note: Some("x".repeat(clusterd_proto::MAX_JOB_FAILURE_LEN)),
            ..JobResult::failed(&"y".repeat(clusterd_proto::MAX_JOB_FAILURE_LEN))
        };
        dir.write_result(&longest).unwrap();
        assert!(dir.len_of("result") < RESERVE as u64);
    }

    #[test]
    fn what_a_job_left_read_only_is_removed_all_the_same() {
        use std::os::unix::fs::PermissionsExt;
        let place = tempfile::tempdir().unwrap();
        let outside = place.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("theirs.txt"), b"theirs").unwrap();
        let top = place.path().join("job");
        let deep = top.join("cache/mod@v1/pkg");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("file.go"), b"package pkg").unwrap();
        std::os::unix::fs::symlink(&outside, top.join("cache/link")).unwrap();
        for dir in [&deep, deep.parent().unwrap(), &top.join("cache"), &top] {
            let only_read = std::fs::Permissions::from_mode(0o500);
            std::fs::set_permissions(dir, only_read).unwrap();
        }
        remove_tree(&top).unwrap();
        assert!(!top.exists());
        // What a link leads to is not the job's.
        assert_eq!(
            std::fs::read(outside.join("theirs.txt")).unwrap(),
            b"theirs"
        );
        assert!(remove_tree(&top).is_err(), "there is no such thing");
    }

    #[test]
    fn a_directory_that_never_got_its_description_is_nobodys() {
        let jobs = tempfile::tempdir().unwrap();
        let half_made = jobs.path().join(Uuid::now_v7().to_string());
        std::fs::create_dir(&half_made).unwrap();
        std::fs::write(half_made.join("spec.tmp"), b"cut short").unwrap();
        // Not a job at all: left alone.
        std::fs::create_dir(jobs.path().join("notes")).unwrap();

        let found = JobDir::list(jobs.path()).unwrap();
        assert!(found.jobs.is_empty());
        assert_eq!(found.leftovers, [half_made]);
    }

    #[test]
    fn a_job_cannot_be_created_twice() {
        let jobs = tempfile::tempdir().unwrap();
        let job_id = Uuid::now_v7();
        JobDir::create(jobs.path(), job_id, &spec(&["true"])).unwrap();
        assert!(JobDir::create(jobs.path(), job_id, &spec(&["true"])).is_err());
    }

    #[test]
    fn a_description_that_is_not_this_jobs_is_refused() {
        let jobs = tempfile::tempdir().unwrap();
        let dir = JobDir::create(jobs.path(), Uuid::now_v7(), &spec(&["true"])).unwrap();
        let other = JobDir::create(jobs.path(), Uuid::now_v7(), &spec(&["false"])).unwrap();
        std::fs::copy(other.file("spec"), dir.file("spec")).unwrap();
        assert!(dir.spec().is_err());
        std::fs::write(dir.file("spec"), b"\xff\xff garbage").unwrap();
        assert!(dir.spec().is_err());
        std::fs::write(dir.file("result"), b"\xff\xff garbage").unwrap();
        assert_eq!(dir.result(), None);
    }

    #[test]
    fn a_job_is_supervised_exactly_while_its_lock_is_held() {
        let jobs = tempfile::tempdir().unwrap();
        let dir = JobDir::create(jobs.path(), Uuid::now_v7(), &spec(&["true"])).unwrap();
        assert!(!dir.supervised(), "never started");

        assert!(!dir.launched());
        let lock = dir.take_lock().unwrap();
        assert!(
            dir.launched(),
            "from the moment a supervisor is to be started"
        );
        assert!(dir.supervised());
        assert!(dir.take_lock().is_err(), "one supervisor at a time");
        // Asking does not disturb the lock.
        assert!(dir.supervised());

        drop(lock);
        assert!(!dir.supervised());
        // And asking did not leave the lock taken.
        drop(dir.take_lock().unwrap());
    }

    #[test]
    fn how_long_a_job_ran_is_told_from_its_last_sign_of_life() {
        let jobs = tempfile::tempdir().unwrap();
        let dir = JobDir::create(jobs.path(), Uuid::now_v7(), &spec(&["true"])).unwrap();
        assert_eq!(dir.ran_for_at_least(), None, "it never started");

        dir.write_started("/", true).unwrap();
        let at = |secs: u64| SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(secs);
        let date = |name: &str, secs: u64| {
            File::options()
                .write(true)
                .open(dir.file(name))
                .unwrap()
                .set_modified(at(secs))
                .unwrap()
        };
        date("started", 1_000);
        assert_eq!(dir.ran_for_at_least(), Some(std::time::Duration::ZERO));

        std::fs::write(dir.path().join("output"), b"a line\n").unwrap();
        date("output", 1_090);
        assert_eq!(dir.ran_for_at_least().unwrap().as_secs(), 90);
        // The supervisor's own sign of life, later than the last output.
        dir.mark_alive();
        date("alive", 1_130);
        assert_eq!(dir.ran_for_at_least().unwrap().as_secs(), 130);
        // Written again: now.
        dir.mark_alive();
        assert!(dir.ran_for_at_least().unwrap().as_secs() > 1_000_000);
    }

    #[test]
    fn the_supervisors_last_words_are_found() {
        let jobs = tempfile::tempdir().unwrap();
        let dir = JobDir::create(jobs.path(), Uuid::now_v7(), &spec(&["true"])).unwrap();
        assert_eq!(dir.supervisor_complaint(), None);
        std::fs::write(
            dir.supervisor_log_path(),
            "first line\nFailed to connect to bus: No medium found\n\n",
        )
        .unwrap();
        assert_eq!(
            dir.supervisor_complaint().as_deref(),
            Some("Failed to connect to bus: No medium found")
        );
    }
}
