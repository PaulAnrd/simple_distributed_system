//! Jobs: commands submitted on the head and run on whichever machine of
//! the pool has room.
//!
//! The parts, from the machine that runs a job to the head that gave it:
//!
//! - [`dir`]: a job as it exists on the machine that runs it — a
//!   directory holding what was asked, what the command wrote, and how it
//!   ended. Everything else on that machine works from this directory, so
//!   nothing about a job is lost when a process stops.
//! - [`supervisor`]: the small process that stays with one job, from
//!   before its command starts until after it has ended.
//! - [`kept`]: what a job wrote, as it is kept there and on the heads: all
//!   of it up to a size, and beyond that the end.
//! - [`archive`]: the files that travel with a job — those sent with it
//!   and those it leaves — as one archive, unpacked with care.
//! - [`launcher`]: how a supervisor is started — inside a systemd scope
//!   that limits the job's memory and CPU where the machine has one.
//! - [`executor`]: what an agent does with the jobs it holds, and what it
//!   says to the head about them.
//! - [`scheduler`]: which machine a waiting job goes to. Pure arithmetic.
//! - [`store`]: the head's record of every job, in `state.db`.
//! - [`manager`]: the head's side — the queue, the conversation with
//!   every machine about its jobs, and what the command line asks.

pub mod archive;
pub mod dir;
pub mod executor;
pub mod kept;
pub mod launcher;
pub mod manager;
pub mod replica;
pub mod scheduler;
pub mod store;
pub mod supervisor;

use std::collections::hash_map::{Entry, HashMap};
use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::hash::Hash;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use clusterd_proto::JobSpec;
use uuid::Uuid;

use crate::resources::disk_free_bytes_for;

pub use clusterd_proto::MAX_JOB_INPUT_BYTES;

/// Memory a job gets when it asks for none: 1 GiB.
pub const DEFAULT_JOB_MEM_BYTES: u64 = 1 << 30;
/// The most output kept for a job unless the head is told otherwise:
/// 64 MiB. Of a job that writes more, the end is kept: see [`kept`].
pub const DEFAULT_MAX_JOB_OUTPUT: u64 = 64 << 20;
/// How long the head remembers a job after it has ended.
pub const JOB_RETENTION: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// The name of the environment variable in which a job finds its number.
pub const JOB_NUMBER_VAR: &str = "CLUSTERD_JOB";
/// The name of the environment variable in which a job finds which run
/// of it this is: 1, unless it was lost and is being run again.
pub const JOB_RUN_VAR: &str = "CLUSTERD_JOB_RUN";

/// How long whoever does one thing after the other for many jobs, each of
/// which waits for the disk, goes on before looking at what else there is to
/// do. A machine that is given many jobs at once would otherwise keep what
/// the others print, and how they ended, from the head; and a head that gives
/// out many could not be stopped, nor heard, until it is through.
pub(crate) const LONG_TURN: Duration = Duration::from_millis(250);

/// A number of bytes as people write it: `512.0MB`, `3.9GB`.
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1}{}", UNITS[unit])
}

/// Where a job is in its life, as the head knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobState {
    /// Waiting for a machine with room.
    Queued,
    /// Given to a machine, which has not said yet that it is running.
    Starting,
    Running,
    /// Its command exited with code 0.
    Done,
    /// Its command exited with another code, was killed, could not be
    /// started, or was lost.
    Failed,
    /// It was stopped because someone asked.
    Cancelled,
}

impl JobState {
    pub fn as_str(self) -> &'static str {
        match self {
            JobState::Queued => "queued",
            JobState::Starting => "starting",
            JobState::Running => "running",
            JobState::Done => "done",
            JobState::Failed => "failed",
            JobState::Cancelled => "cancelled",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "queued" => JobState::Queued,
            "starting" => JobState::Starting,
            "running" => JobState::Running,
            "done" => JobState::Done,
            "failed" => JobState::Failed,
            "cancelled" => JobState::Cancelled,
            _ => return None,
        })
    }

    /// Whether the job has ended, one way or another.
    pub fn is_over(self) -> bool {
        matches!(
            self,
            JobState::Done | JobState::Failed | JobState::Cancelled
        )
    }

    /// Whether the job is on a machine: given to it and not known to have
    /// ended.
    pub fn is_placed(self) -> bool {
        matches!(self, JobState::Starting | JobState::Running)
    }
}

/// Everything the head knows about one job. This is a row of `state.db`.
#[derive(Debug, Clone, PartialEq)]
pub struct JobRecord {
    /// What people call the job: 1, 2, 3... Never reused.
    pub number: u64,
    /// What machines call it.
    pub id: Uuid,
    pub spec: JobSpec,
    /// The machine it must run on, if it was given one.
    pub pinned: Option<String>,
    pub state: JobState,
    /// The machine it was given to: its id, and its name at the time.
    pub node: Option<(Uuid, String)>,
    pub submitted: SystemTime,
    pub started: Option<SystemTime>,
    pub finished: Option<SystemTime>,
    /// Someone asked for it to be stopped, and it has not ended yet.
    pub cancel_requested: bool,
    pub exit_code: Option<u8>,
    pub signal: Option<u8>,
    /// Why it failed, if it has no exit status that says so.
    pub reason: Option<String>,
    /// The directory it ran in.
    pub cwd: Option<String>,
    /// Whether the machine enforced its memory as a limit.
    pub limits_enforced: Option<bool>,
    pub out_of_memory: bool,
    pub output_truncated: bool,
    /// How much output the head has for it.
    pub output_bytes: u64,
    pub peak_mem_bytes: Option<u64>,
    pub cpu_time_ms: Option<u64>,
    pub wall_time_ms: Option<u64>,
    /// How many times it may be run again if it is lost.
    pub retries: u32,
    /// Which run this is, counting from 1.
    pub attempt: u32,
    /// How much the head has of the archive of files it left.
    pub files_bytes: u64,
    /// Something to know about those files.
    pub files_note: Option<String>,
    /// It was stopped for running longer than its time limit.
    pub timed_out: bool,
    /// For a job that was run again: how the run before this one ended,
    /// or why it was lost.
    pub earlier: Option<String>,
    /// It is a service: started again whenever it ends, and on another
    /// machine when its own is lost, until it is cancelled.
    pub service: bool,
    /// How long its machine may be out of contact with the head before
    /// it is started on another; 0 for the default (see
    /// [`JobRecord::move_after`]).
    pub move_after_secs: u64,
    /// What the run before this one was called between machines, if
    /// there was one: its output is kept until the next run begins.
    pub previous_id: Option<Uuid>,
}

impl JobRecord {
    /// How many more times it may be run again.
    pub fn retries_left(&self) -> u32 {
        self.retries.saturating_sub(self.attempt.saturating_sub(1))
    }

    /// Whether it is run again if it is lost now. Not if someone has
    /// asked for it to be stopped.
    pub fn may_run_again(&self) -> bool {
        (self.service || self.retries_left() > 0) && !self.cancel_requested
    }

    /// How long its machine may be out of contact with the head before
    /// the job is started on another, for a job that may be run again.
    pub fn move_after(&self) -> Duration {
        match self.move_after_secs {
            0 => MOVE_AFTER,
            secs => Duration::from_secs(secs),
        }
    }
}

/// A job as the command line is shown it: the record, and what only the
/// running head can add.
#[derive(Debug, Clone, PartialEq)]
pub struct JobView {
    pub record: JobRecord,
    /// For a job that is waiting, what it is waiting for — for a machine,
    /// or to be sent to the one it was given to. For one that runs, or has
    /// run, what keeps this head from having what it printed or left.
    /// Otherwise empty.
    pub waiting_for: String,
    /// Whether the machine the job is on answers the head at the moment.
    pub node_up: bool,
    /// In the answer to someone who submitted or cancelled the job: whether
    /// that is certain to outlast this head, which it is with one head, and
    /// with a standby once the standby has it too.
    pub confirmed: bool,
}

/// What `clusterd run` asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Submission {
    pub spec: JobSpec,
    /// Run it on the machine of this name and no other.
    pub node: Option<String>,
    /// How many times to run it again if it is lost with its machine.
    pub retries: u32,
    /// The archive of files to send with it: the name of a file that
    /// `clusterd run` has put in the head's staging directory (see
    /// [`staging_dir`]).
    pub input_archive: Option<String>,
    /// Keep it running: see [`JobRecord::service`].
    pub service: bool,
    /// See [`JobRecord::move_after_secs`].
    pub move_after_secs: u64,
}

/// What is to happen to a job that is lost, or that ends: how it is
/// written down, with the job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Again {
    /// How many times it may be run again if it is lost.
    pub retries: u32,
    /// See [`JobRecord::service`].
    pub service: bool,
    /// See [`JobRecord::move_after_secs`].
    pub move_after_secs: u64,
}

/// The most that is brought back of the files a job leaves, unless the
/// head is told otherwise: 4 GiB, as the length of their archive.
pub const DEFAULT_MAX_JOB_FILES: u64 = 4 << 30;
/// The most times a job may be asked to be run again.
pub const MAX_JOB_RETRIES: u32 = 100;
/// How long the machine of a job that may be moved — a service, or a job
/// submitted with `--retry` — may fail to answer before the job is started
/// on another, unless it was told otherwise. Counted from when the
/// machine was last heard from: with the default heartbeat timeout it is
/// taken for down after 15 s, and has 15 s more to come back — its agent
/// tries every two seconds meanwhile (see `agent`) — before its jobs are
/// moved.
pub const MOVE_AFTER: Duration = Duration::from_secs(30);
/// The least time a job may be given before it is started on another
/// machine: more than it takes an agent to be restarted (about two
/// seconds, as a service), which moves nothing (its jobs run on).
pub const MIN_MOVE_AFTER: Duration = Duration::from_secs(5);

/// When this machine was started.
pub(crate) fn boot_time() -> Option<SystemTime> {
    match sysinfo::System::boot_time() {
        0 => None,
        secs => Some(SystemTime::UNIX_EPOCH + Duration::from_secs(secs)),
    }
}

/// Whether the file at `path` was last written before `booted`, the time
/// this machine was started.
///
/// A file that was being written when a machine went down may not hold
/// what its length says: the last of it may never have reached the disk.
/// For most files here that is of no consequence, or shows. An archive
/// that was arriving piece by piece is the exception — it would be
/// unpacked as if it were whole — so one that this says yes about is
/// thrown away and asked for again, from whoever still has all of it.
pub(crate) fn written_before(path: &Path, booted: Option<SystemTime>) -> bool {
    let written = std::fs::metadata(path).and_then(|meta| meta.modified());
    matches!((written, booted), (Ok(written), Some(booted)) if written < booted)
}

/// Where `clusterd run` leaves the archive of files to send with a job,
/// for the head to take: `job-files/incoming` in the head's data
/// directory. Command and agent run as the same account on the same
/// machine, so the archive need not travel through the control socket.
pub fn staging_dir(data_dir: &Path) -> std::path::PathBuf {
    crate::config::job_files_dir(data_dir).join("incoming")
}

/// The archive of files that goes with the job `job_id`, on the head,
/// until the job has ended.
pub fn input_archive_path(data_dir: &Path, job_id: Uuid) -> std::path::PathBuf {
    crate::config::job_files_dir(data_dir)
        .join(job_id.to_string())
        .join("input.tar")
}

/// The archive of files the job `job_id` left, on the head, once the job
/// has ended. `clusterd fetch` unpacks it.
pub fn files_archive_path(data_dir: &Path, job_id: Uuid) -> std::path::PathBuf {
    crate::config::job_files_dir(data_dir)
        .join(job_id.to_string())
        .join("files.tar")
}

/// Where a head keeps the files that travel with the job `job_id`.
pub(crate) fn job_files_path(data_dir: &Path, job_id: Uuid) -> std::path::PathBuf {
    crate::config::job_files_dir(data_dir).join(job_id.to_string())
}

/// The archive of the files a job left, while it is arriving.
pub(crate) fn files_part_path(data_dir: &Path, job_id: Uuid) -> std::path::PathBuf {
    job_files_path(data_dir, job_id).join("files.tar.part")
}

/// What the job `job_id` wrote, on a head.
pub(crate) fn job_log(data_dir: &Path, job_id: Uuid) -> kept::Kept {
    kept::Kept::at(crate::config::job_logs_dir(data_dir).join(format!("{job_id}.log")))
}

/// Has the list of names in a directory put on disk: a file created,
/// renamed or linked there is only then sure to be found after a power
/// cut.
pub(crate) fn sync_dir(dir: &Path) -> std::io::Result<()> {
    File::open(dir)?.sync_all()
}

/// Has all of these files and directories put on disk; what is not there is
/// left out. If it fails, it says of which.
///
/// The disk is given all of them before any is waited for, and as a rule
/// takes them as one write, or a few. One after the other, each would be
/// waited for as long as all are now: 32 small files on an SD card that
/// something else kept busy took more than a second, and together 30 ms.
pub(crate) fn settle_files(paths: &[PathBuf]) -> Result<(), (PathBuf, std::io::Error)> {
    for paths in paths.chunks(MOST_OPEN) {
        #[cfg(test)]
        SETTLED.with_borrow_mut(|settled| settled.push(paths.to_vec()));
        let mut files = Vec::with_capacity(paths.len());
        for path in paths {
            match File::open(path) {
                Ok(file) => files.push((path, file)),
                Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
                Err(e) => return Err((path.clone(), e)),
            }
        }
        let of = |path: &PathBuf| {
            let path = path.clone();
            move |e| (path, e)
        };
        for (path, file) in &files {
            give_to_disk(file).map_err(of(path))?;
        }
        // Once the disk of a Mac has been given all of them, what it does for
        // one it does for all that it was given.
        let waited_for = if cfg!(target_vendor = "apple") {
            files.len().saturating_sub(1)
        } else {
            0
        };
        for (path, file) in &files[waited_for..] {
            file.sync_all().map_err(of(path))?;
        }
    }
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// What this thread had put on disk by [`settle_files`], each time that it
    /// waited: a test cannot see otherwise whether something is.
    pub(crate) static SETTLED: std::cell::RefCell<Vec<Vec<PathBuf>>> = const {
        std::cell::RefCell::new(Vec::new())
    };
}

/// Has the system give what it holds of `file` to the disk, which may keep that
/// in a memory of its own for a while.
#[cfg(target_vendor = "apple")]
fn give_to_disk(file: &File) -> std::io::Result<()> {
    Ok(rustix::fs::fsync(file)?)
}

/// Has the system begin to write what it holds of `file`. That is what Linux
/// does when it is told that this is not needed in memory any more. If it does
/// not, it does when the file is waited for.
#[cfg(not(target_vendor = "apple"))]
fn give_to_disk(file: &File) -> std::io::Result<()> {
    let _ = rustix::fs::fadvise(file, 0, None, rustix::fs::Advice::DontNeed);
    Ok(())
}

/// How much of what arrives piece by piece a head lets gather before it has
/// it put on disk: 8 MiB. Left to itself the system writes when it sees fit,
/// and what it has not written when the job is over is waited for in one go:
/// with gigabytes of files and a slow disk, for a minute, in which the head
/// does nothing else.
pub(crate) const SETTLE_EVERY: u64 = 8 << 20;

/// How many of the files that pieces are added to a head has open at once,
/// of each sort. A process may have only so many, 1024 as a rule and 256 on
/// a Mac, its connections among them; and a cluster may have thousands of
/// jobs. To open one again takes next to no time.
pub(crate) const MOST_OPEN: usize = 64;

/// What pieces are added to: a file that is opened for that, and can be
/// closed at any time in between.
pub(crate) trait AddedTo {
    fn is_open(&self) -> bool;
    fn close(&mut self);
}

/// Whatever pieces are being added to, by what it is of. Not more than
/// [`MOST_OPEN`] of them are open.
#[derive(Debug)]
pub(crate) struct Growing<K, F>(HashMap<K, F>);

impl<K, F> Default for Growing<K, F> {
    fn default() -> Self {
        Self(HashMap::new())
    }
}

impl<K: Eq + Hash, F: AddedTo> Growing<K, F> {
    /// What there is of `key`, to be added to; `begin` says how that begins.
    pub(crate) fn of<E>(
        &mut self,
        key: K,
        begin: impl FnOnce() -> Result<F, E>,
    ) -> Result<&mut F, E> {
        if !self.0.get(&key).is_some_and(F::is_open) && self.open() >= MOST_OPEN {
            self.0.values_mut().for_each(F::close);
        }
        match self.0.entry(key) {
            Entry::Occupied(entry) => Ok(entry.into_mut()),
            Entry::Vacant(entry) => Ok(entry.insert(begin()?)),
        }
    }

    /// Nothing more is added to that of `key`.
    pub(crate) fn done_with(&mut self, key: &K) {
        self.0.remove(key);
    }

    fn open(&self) -> usize {
        self.0.values().filter(|file| file.is_open()).count()
    }
}

/// An archive of files on a head, while its pieces arrive.
#[derive(Debug)]
pub(crate) struct Arriving {
    path: PathBuf,
    /// Open while it is added to.
    file: Option<File>,
    /// How much was added since it was last put on disk.
    loose: u64,
}

impl AddedTo for Arriving {
    fn is_open(&self) -> bool {
        self.file.is_some()
    }

    fn close(&mut self) {
        self.file = None;
    }
}

impl Arriving {
    /// Goes on with what is at `path`, if anything is.
    pub(crate) fn at(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
            file: None,
            loose: 0,
        }
    }

    fn file(&mut self) -> std::io::Result<&mut File> {
        let file = match self.file.take() {
            Some(file) => file,
            None => OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?,
        };
        Ok(self.file.insert(file))
    }

    /// Adds `data` after the `have` bytes there are: all of it, or none if
    /// that fails, so that the file holds exactly what is acknowledged.
    pub(crate) fn add(&mut self, have: u64, data: &[u8]) -> std::io::Result<()> {
        let written = self.file().and_then(|file| file.write_all(data));
        let added = written.and_then(|()| {
            self.loose += data.len() as u64;
            if self.loose < SETTLE_EVERY {
                return Ok(());
            }
            self.settle()
        });
        if let (Err(_), Some(file)) = (&added, &self.file) {
            let _ = file.set_len(have);
        }
        added
    }

    /// Has all of it put on disk.
    pub(crate) fn settle(&mut self) -> std::io::Result<()> {
        self.loose = 0;
        self.file()?.sync_data()
    }
}

/// How much there has to be room for on a disk that did not take a file before
/// it is taken for one that does: more than comes in one piece.
const ROOM_FOR_FILES: usize = 1 << 20;
/// The name, for a moment, of the file that this is tried with.
const TRIAL: &str = "trial.tmp";

/// Whether the disk takes files in `dir`, which is found out with one.
pub(crate) fn takes_files(dir: &Path) -> std::io::Result<()> {
    takes_file_of(ROOM_FOR_FILES, dir)
}

/// [`takes_files`], with one of `len` bytes. It is not tried unless there is
/// twice the room: whatever else writes there is not to find the disk full
/// because of this. And the file has no name while it is written, so that
/// nothing is left of it, whatever happens.
fn takes_file_of(len: usize, dir: &Path) -> std::io::Result<()> {
    if disk_free_bytes_for(dir) / 2 < len as u64 {
        return Err(ErrorKind::StorageFull.into());
    }
    let path = dir.join(TRIAL);
    let mut file = File::create(&path)?;
    std::fs::remove_file(&path)?;
    file.write_all(&vec![0; len])?;
    file.sync_data()
}

/// How a thread that waits for the disk gets on, for those to see who must
/// not wait with it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Working(Arc<Mutex<Option<Instant>>>);

impl Working {
    fn since(&self) -> MutexGuard<'_, Option<Instant>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The thread begins something, and is through with what it was at: one
    /// thing, for which the disk is waited for a few times and no more.
    pub(crate) fn begins(&self) {
        *self.since() = Some(Instant::now());
    }

    /// The thread has nothing to do.
    pub(crate) fn rests(&self) {
        *self.since() = None;
    }

    /// Whether the thread is at something.
    pub(crate) fn is_at_it(&self) -> bool {
        self.since().is_some()
    }

    /// How long the thread has been at one and the same thing.
    pub(crate) fn stuck_for(&self) -> Duration {
        self.since().map_or(Duration::ZERO, |since| since.elapsed())
    }
}

/// Stands in, for tests, for a disk that something else keeps busy: some
/// of what an agent writes then takes longer than it does, by a time that
/// can be changed while the agent runs. Or for one that is not there any
/// more, as a network mount whose server has gone, or one that is full.
/// Otherwise it is nothing at all.
#[derive(Debug, Clone, Copy, Default)]
pub struct SlowDisk(Option<&'static Delays>);

#[derive(Debug, Default)]
struct Delays {
    /// In milliseconds, like the next.
    writes: AtomicU64,
    answers: AtomicU64,
    /// Whether what a head has to record is refused.
    refuses: AtomicBool,
}

impl SlowDisk {
    /// One that is as quick as the disk is until it is told to be slow.
    pub fn for_tests() -> Self {
        Self(Some(Box::leak(Box::default())))
    }

    /// Has each write take this much longer from now on, also one that is
    /// under way.
    pub fn delay(&self, by: Duration) {
        if let Some(delays) = self.0 {
            delays
                .writes
                .store(by.as_millis() as u64, Ordering::Relaxed);
        }
    }

    /// Has it take this much longer from now on to say how much room it has.
    pub fn delay_answers(&self, by: Duration) {
        if let Some(delays) = self.0 {
            delays
                .answers
                .store(by.as_millis() as u64, Ordering::Relaxed);
        }
    }

    /// Has it refuse from now on what a head has to record, or take it again.
    pub fn refuse(&self, refuse: bool) {
        if let Some(delays) = self.0 {
            delays.refuses.store(refuse, Ordering::Relaxed);
        }
    }

    pub(crate) fn refuses(&self) -> Option<bool> {
        Some(self.0?.refuses.load(Ordering::Relaxed))
    }

    pub(crate) fn wait(&self) {
        if let Some(delays) = self.0 {
            Self::wait_for(&delays.writes);
        }
    }

    pub(crate) fn wait_for_answer(&self) {
        if let Some(delays) = self.0 {
            Self::wait_for(&delays.answers);
        }
    }

    /// Waits for as long as it says, now or once that has been changed.
    fn wait_for(millis: &AtomicU64) {
        let began = Instant::now();
        loop {
            let all = Duration::from_millis(millis.load(Ordering::Relaxed));
            let Some(left) = all.checked_sub(began.elapsed()) else {
                return;
            };
            std::thread::sleep(left.min(Duration::from_millis(20)));
        }
    }
}

/// Gives the file at `from` a second name, `to`, in a directory that is
/// created for it, and has that on disk before returning.
pub(crate) fn link_into_place(from: &Path, to: &Path) -> std::io::Result<()> {
    link_into_dir(from, to)?;
    settle_links(&[to])
}

/// [`link_into_place`], but for the wait for the disk: that is
/// [`settle_links`], for several files at a time.
pub(crate) fn link_into_dir(from: &Path, to: &Path) -> std::io::Result<()> {
    let Some(dir) = to.parent() else {
        return Err(std::io::Error::other("no directory to put it in"));
    };
    crate::config::create_private_dir(dir)?;
    std::fs::hard_link(from, to)
}

/// Has it on disk that each of these files is in its directory, and that is
/// there. The first of them takes the others along, as a rule: a disk that is
/// waited for writes all that it has been given.
pub(crate) fn settle_links(files: &[impl AsRef<Path>]) -> std::io::Result<()> {
    let dirs = || files.iter().filter_map(|file| file.as_ref().parent());
    dirs().try_for_each(sync_dir)?;
    let parents: BTreeSet<&Path> = dirs().filter_map(Path::parent).collect();
    parents.into_iter().try_for_each(sync_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_arrives_is_put_on_disk_a_few_megabytes_at_a_time() {
        // Regression test: all of it was when the job was over, in one go
        // that a head did nothing else in.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("files.tar.part");
        let len = || std::fs::metadata(&path).map_or(0, |meta| meta.len());
        let mut arriving = Arriving::at(&path);
        let piece = vec![7u8; 3 << 20];
        for _ in 0..7 {
            arriving.add(len(), &piece).unwrap();
            assert!(arriving.loose < SETTLE_EVERY, "{}", arriving.loose);
        }
        assert_eq!(len(), 21 << 20);
        // Whoever comes next goes on from there.
        let mut arriving = Arriving::at(&path);
        arriving.add(len(), b"the end").unwrap();
        arriving.settle().unwrap();
        assert_eq!(len(), (21 << 20) + 7);
    }

    #[test]
    fn files_are_put_on_disk_many_at_a_time_and_whichever_are_there() {
        let dir = tempfile::tempdir().unwrap();
        let mut paths: Vec<PathBuf> = (0..MOST_OPEN + 1)
            .map(|n| dir.path().join(n.to_string()))
            .collect();
        for path in &paths[1..] {
            std::fs::write(path, b"something").unwrap();
        }
        paths.push(dir.path().to_path_buf());
        paths.push(paths[1].join("below a file"));
        SETTLED.take();
        settle_files(&paths).unwrap();
        assert_eq!(SETTLED.take().len(), 2);
        settle_files(&[]).unwrap();
        // Of one that cannot be, it says which that is.
        let no_name = dir.path().join("no\0name");
        paths.insert(3, no_name.clone());
        let (path, _) = settle_files(&paths).unwrap_err();
        assert_eq!(path, no_name);
    }

    #[test]
    fn whether_a_disk_takes_files_is_tried_with_one_of_which_nothing_is_left() {
        let dir = tempfile::tempdir().unwrap();
        takes_files(dir.path()).unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        // More than half of what there is room for by its own account.
        let full = takes_file_of(usize::MAX, dir.path()).unwrap_err();
        assert_eq!(full.kind(), ErrorKind::StorageFull);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        // There may be room, and it takes nothing all the same.
        std::fs::create_dir(dir.path().join(TRIAL)).unwrap();
        takes_files(dir.path()).unwrap_err();
        takes_files(&dir.path().join("not there")).unwrap_err();
    }

    #[test]
    fn however_many_files_grow_only_so_many_are_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = |n: usize| dir.path().join(n.to_string());
        let mut growing = Growing::default();
        let begin = |n| move || Ok::<_, std::io::Error>(Arriving::at(&path(n)));
        for round in 0..3u64 {
            for n in 0..3 * MOST_OPEN {
                let file = growing.of(n, begin(n)).unwrap();
                file.add(2 * round, b"ab").unwrap();
                assert_eq!(file.loose, 2 * (round + 1), "it is the same one");
                assert!(growing.open() <= MOST_OPEN, "{}", growing.open());
            }
        }
        // One that is open is not opened again.
        let others = growing.open();
        growing.of(3 * MOST_OPEN - 1, begin(0)).unwrap();
        assert_eq!(growing.open(), others);
        for n in 0..3 * MOST_OPEN {
            assert_eq!(std::fs::read(path(n)).unwrap(), b"ababab");
            growing.done_with(&n);
        }
        assert_eq!(growing.open(), 0);
    }

    #[test]
    fn sizes_are_written_with_the_largest_unit_that_fits() {
        assert_eq!(human_bytes(0), "0.0B");
        assert_eq!(human_bytes(1023), "1023.0B");
        assert_eq!(human_bytes(1024), "1.0KB");
        assert_eq!(human_bytes(DEFAULT_JOB_MEM_BYTES), "1.0GB");
        assert_eq!(human_bytes(3 * (1 << 30) + (1 << 29)), "3.5GB");
        assert_eq!(human_bytes(u64::MAX), "16777216.0TB");
    }

    #[test]
    fn states_read_back_as_written() {
        for state in [
            JobState::Queued,
            JobState::Starting,
            JobState::Running,
            JobState::Done,
            JobState::Failed,
            JobState::Cancelled,
        ] {
            assert_eq!(JobState::parse(state.as_str()), Some(state));
            assert_eq!(
                state.is_over(),
                !(state == JobState::Queued || state.is_placed())
            );
        }
        assert_eq!(JobState::parse("resting"), None);
    }

    #[test]
    fn only_a_file_from_before_the_machine_started_is_distrusted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("archive.part");
        std::fs::write(&path, b"some of it").unwrap();
        let written = std::fs::metadata(&path).unwrap().modified().unwrap();
        let minute = Duration::from_secs(60);

        assert!(written_before(&path, Some(written + minute)));
        assert!(!written_before(&path, Some(written - minute)));
        // Written in the very moment the machine started: since.
        assert!(!written_before(&path, Some(written)));
        // A machine that cannot say when it started is taken at its word
        // about its files; a file that is not there was never written.
        assert!(!written_before(&path, None));
        assert!(!written_before(
            &dir.path().join("absent"),
            Some(written + minute)
        ));
        // This machine can say, and it was before this test.
        assert!(boot_time().is_some_and(|booted| booted < SystemTime::now()));
    }
}
