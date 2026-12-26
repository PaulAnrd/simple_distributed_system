//! A standby head's copy of what the head in charge keeps about jobs: its
//! record of every job (`state.db`) and the files it keeps for them (what
//! each job wrote, the files sent with it, the files it left).
//!
//! The copy is kept exactly where the head in charge keeps the original,
//! in the same form, so that a standby that takes over opens it as its
//! own, as if it had been in charge all along. Nothing here decides
//! anything: the head in charge sends, and this applies what it is sent,
//! in order, and says how far it has got — only once that is on disk. The
//! head in charge relies on that answer before it tells anyone that a job
//! was accepted, given out or has ended (see `manager`), so that a standby
//! that takes over knows everything anyone was told.
//!
//! What arrives, and what becomes of it:
//!
//! - `ReplicaSpec`, then `ReplicaRow`: a job, put under its number.
//! - `ReplicaForget`: jobs that are forgotten, with their files.
//! - `ReplicaSnapshot`: around a copy of every row, after which any job
//!   the copy did not hold is forgotten.
//! - `ReplicaHeads`: the head list, which the caller keeps.
//! - `ReplicaFile`: a piece of a file, appended where it belongs. (Of what
//!   a job wrote, the end is kept, as on the head in charge: see
//!   [`super::kept`].)
//! - `ReplicaFileAck`: how much the head in charge has of a file that this one
//!   has more of, having been in charge itself before. It is sent the rest.
//!
//! A standby does all this on a thread of its own: see [`Copying`].

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use clusterd_proto::pb::wire as pb;
use clusterd_proto::{FileKind, HeadList, JobSpec, Message, MAX_HAVE_FILES, MAX_JOB_OUTPUT_CHUNK};
use tokio::sync::oneshot;
use uuid::Uuid;

use super::kept::{Keeping, Kept};
use super::store::{is_refusal, Store};
use super::{
    files_archive_path, files_part_path, input_archive_path, job_files_path, job_log,
    link_into_place, settle_files, Arriving, Growing, JobRecord, JobState, SlowDisk,
    DEFAULT_MAX_JOB_OUTPUT,
};
use crate::config;
use crate::error::Error;

/// How much of the files may be on their way from one head to the other at
/// once: sixteen pieces, half a megabyte.
pub(super) const FILE_WINDOW: u64 = 16 * MAX_JOB_OUTPUT_CHUNK as u64;

fn to_ms(time: SystemTime) -> u64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

fn from_ms(ms: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_millis(ms)
}

/// A job as it is sent to a standby head: all of it but its description.
pub fn row_of(job: &JobRecord) -> pb::JobRow {
    let (node_id, node_name) = match &job.node {
        Some((id, name)) => (id.as_bytes().to_vec(), name.clone()),
        None => (Vec::new(), String::new()),
    };
    pb::JobRow {
        number: job.number,
        id: job.id.as_bytes().to_vec(),
        state: job.state.as_str().to_string(),
        pinned: job.pinned.clone(),
        node_id,
        node_name,
        submitted_ms: to_ms(job.submitted),
        started_ms: job.started.map(to_ms),
        finished_ms: job.finished.map(to_ms),
        cancel_requested: job.cancel_requested,
        exit_code: job.exit_code.map(u32::from),
        signal: job.signal.map(u32::from),
        reason: job.reason.clone(),
        cwd: job.cwd.clone(),
        limits_enforced: job.limits_enforced,
        out_of_memory: job.out_of_memory,
        output_truncated: job.output_truncated,
        output_bytes: job.output_bytes,
        peak_mem_bytes: job.peak_mem_bytes,
        cpu_time_ms: job.cpu_time_ms,
        wall_time_ms: job.wall_time_ms,
        retries: job.retries,
        attempt: job.attempt,
        files_bytes: job.files_bytes,
        files_note: job.files_note.clone(),
        timed_out: job.timed_out,
        earlier: job.earlier.clone(),
        service: job.service,
        move_after_secs: job.move_after_secs,
        previous_id: job
            .previous_id
            .map_or(Vec::new(), |id| id.as_bytes().to_vec()),
    }
}

/// The job a row and its description make. The row has been validated as
/// it was decoded; what that cannot see is checked here.
pub fn record_of(row: &pb::JobRow, spec: JobSpec) -> Result<JobRecord, Error> {
    let bad = |why: &str| Error::Replica(why.to_string());
    let id = Uuid::from_slice(&row.id).map_err(|_| bad("a job identifier is not 16 bytes"))?;
    let state = JobState::parse(&row.state).ok_or_else(|| bad("a job's state is unknown"))?;
    let node = match row.node_id.len() {
        0 => None,
        _ => Some((
            Uuid::from_slice(&row.node_id).map_err(|_| bad("a node id is not 16 bytes"))?,
            row.node_name.clone(),
        )),
    };
    let previous_id = match row.previous_id.len() {
        0 => None,
        _ => Some(
            Uuid::from_slice(&row.previous_id)
                .map_err(|_| bad("a job identifier is not 16 bytes"))?,
        ),
    };
    let small = |value: Option<u32>| value.and_then(|v| u8::try_from(v).ok());
    Ok(JobRecord {
        number: row.number,
        id,
        spec,
        pinned: row.pinned.clone(),
        state,
        node,
        submitted: from_ms(row.submitted_ms),
        started: row.started_ms.map(from_ms),
        finished: row.finished_ms.map(from_ms),
        cancel_requested: row.cancel_requested,
        exit_code: small(row.exit_code),
        signal: small(row.signal),
        reason: row.reason.clone(),
        cwd: row.cwd.clone(),
        limits_enforced: row.limits_enforced,
        out_of_memory: row.out_of_memory,
        output_truncated: row.output_truncated,
        output_bytes: row.output_bytes,
        peak_mem_bytes: row.peak_mem_bytes,
        cpu_time_ms: row.cpu_time_ms,
        wall_time_ms: row.wall_time_ms,
        retries: row.retries,
        attempt: row.attempt,
        files_bytes: row.files_bytes,
        files_note: row.files_note.clone(),
        timed_out: row.timed_out,
        earlier: row.earlier.clone(),
        service: row.service,
        move_after_secs: row.move_after_secs,
        previous_id,
    })
}

/// Where a head keeps the archive of the files sent with a job, or of those
/// it left: the latter under another name until it is whole.
pub fn archive_path(data_dir: &Path, job_id: Uuid, kind: FileKind) -> PathBuf {
    match kind {
        FileKind::Input => input_archive_path(data_dir, job_id),
        _ => {
            let whole = files_archive_path(data_dir, job_id);
            if whole.exists() {
                whole
            } else {
                files_part_path(data_dir, job_id)
            }
        }
    }
}

/// How far a head has got with one of the files of a job. (Of what a job
/// wrote, the beginning may be gone.)
pub fn length_of(data_dir: &Path, job_id: Uuid, kind: FileKind) -> u64 {
    match kind {
        FileKind::Output => {
            let range = job_log(data_dir, job_id).range();
            range.map_or(0, |range| range.end)
        }
        kind => {
            std::fs::metadata(archive_path(data_dir, job_id, kind)).map_or(0, |meta| meta.len())
        }
    }
}

/// One of the files a head keeps for a job, to be sent to the other.
pub(super) enum Source {
    Output(Kept),
    Archive(PathBuf),
}

impl Source {
    pub(super) fn of(data_dir: &Path, job_id: Uuid, kind: FileKind) -> Self {
        match kind {
            FileKind::Output => Source::Output(job_log(data_dir, job_id)),
            kind => Source::Archive(archive_path(data_dir, job_id, kind)),
        }
    }

    pub(super) fn path(&self) -> &Path {
        match self {
            Source::Output(kept) => kept.path(),
            Source::Archive(path) => path,
        }
    }

    /// What is here of it.
    pub(super) fn range(&self) -> Range<u64> {
        match self {
            Source::Output(kept) => kept.range().unwrap_or(0..0),
            Source::Archive(path) => 0..std::fs::metadata(path).map_or(0, |meta| meta.len()),
        }
    }

    /// The piece that starts at `offset`.
    pub(super) fn read(&self, offset: u64) -> std::io::Result<Vec<u8>> {
        let path = match self {
            Source::Output(kept) => return kept.read(offset, MAX_JOB_OUTPUT_CHUNK),
            Source::Archive(path) => path,
        };
        let mut file = File::open(path)?;
        file.seek(SeekFrom::Start(offset))?;
        let mut data = Vec::with_capacity(MAX_JOB_OUTPUT_CHUNK);
        file.take(MAX_JOB_OUTPUT_CHUNK as u64)
            .read_to_end(&mut data)?;
        Ok(data)
    }
}

/// Every file a head keeps for jobs, with its length: what is in
/// `job-logs/` and `job-files/<id>/`.
pub fn files_on_disk(data_dir: &Path) -> Vec<(Uuid, FileKind, u64)> {
    let entries = |dir: PathBuf| std::fs::read_dir(dir).into_iter().flatten().flatten();
    let logs: BTreeSet<Uuid> = entries(config::job_logs_dir(data_dir))
        .filter_map(|entry| {
            let name = entry.file_name();
            let id = Kept::output_of(name.to_str()?, ".log")?;
            id.parse::<Uuid>().ok()
        })
        .collect();
    let mut files: Vec<(Uuid, FileKind, u64)> = logs
        .into_iter()
        .map(|id| {
            let len = length_of(data_dir, id, FileKind::Output);
            (id, FileKind::Output, len)
        })
        .collect();
    for entry in entries(config::job_files_dir(data_dir)) {
        let Some(id) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<Uuid>().ok())
        else {
            continue;
        };
        for kind in [FileKind::Input, FileKind::Files] {
            if archive_path(data_dir, id, kind).exists() {
                files.push((id, kind, length_of(data_dir, id, kind)));
            }
        }
    }
    files
}

/// How long a standby that could not keep its copy waits before it has it
/// begun anew: after the first time, the second, and so on, and the last of
/// these from then on.
const PAUSES: [Duration; 5] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(15),
];
/// If it could keep it for this long, the next time counts as the first.
const KEPT_FOR_A_WHILE: Duration = Duration::from_secs(60);
/// The log says what stands in the way when that is something else than the
/// last time, or after this long.
const SAY_AGAIN: Duration = Duration::from_secs(60 * 60);

/// What is to be said to the head in charge, once it is known.
pub type Answers = oneshot::Receiver<Result<Vec<Message>, Error>>;
/// The other end of it.
type Answer = oneshot::Sender<Result<Vec<Message>, Error>>;

/// What the thread of a [`Copying`] is asked to do.
enum Work {
    Inventory(Answer),
    Apply(Vec<Message>, Answer),
    Stop,
}

/// A [`Replica`] on a thread of its own.
///
/// Every answer of a replica waits for the disk, and something else on the
/// machine — a job that writes a lot, on an SD card — can keep that busy
/// for seconds at a time. If the task that serves the connection to the
/// head in charge waited for it, no heartbeat would go out meanwhile, and a
/// standby that is only slow would look like one that is gone.
///
/// What is asked is done in the order it was asked in, also across
/// connections: what a standby says it has when it connects includes what
/// arrived last on the connection before. Dropping this waits for all of it
/// to be done; the files are then closed, and may be opened anew.
///
/// When something cannot be kept — the disk is full, say — the connection it
/// came by ends, for the copy has to be begun anew. On the next, the standby
/// waits a while before it says what it has, which is what the head in
/// charge waits for before it sends any files, and before it answers
/// anything: longer each time, up to a quarter of a minute. It is connected
/// meanwhile, like any other machine, with the jobs it holds, and says what
/// is in the way ([`CopyLink::trouble`]).
pub struct Copying {
    link: CopyLink,
    thread: Option<thread::JoinHandle<()>>,
    /// Closed when the thread ends.
    ended: oneshot::Receiver<()>,
}

/// How a connection reaches a [`Copying`].
#[derive(Clone)]
pub struct CopyLink {
    work: mpsc::Sender<Work>,
    trouble: Arc<Mutex<Option<String>>>,
}

/// What the thread of a [`Copying`] works with.
struct Keeper<K> {
    data_dir: PathBuf,
    /// Opened anew after something could not be kept: what was open may be
    /// of no use since.
    replica: Option<Replica>,
    keep_list: K,
    slow_disk: SlowDisk,
    /// See [`CopyLink::trouble`].
    trouble: Arc<Mutex<Option<String>>>,
    pauses: [Duration; 5],
    /// How many times in a row it could not keep something, and when that
    /// was the last time.
    failed: Option<(usize, Instant)>,
    /// What the log was told of it last.
    said: Option<(String, Instant)>,
}

impl<K: FnMut(HeadList) -> Result<(), Error>> Keeper<K> {
    /// Opens the copy, if it is not open. Whether it went wrong is noted.
    fn open(&mut self) -> Result<(), Error> {
        if self.replica.is_none() {
            match Replica::open(&self.data_dir) {
                Ok(replica) => self.replica = Some(replica),
                Err(e) => {
                    self.could_not(&e);
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    /// See [`Replica::inventory`]. If something could not be kept a moment
    /// ago, this waits a while first, for as long as anybody waits for
    /// `answer`.
    fn inventory(&mut self, answer: &Answer) -> Result<Vec<Message>, Error> {
        if let Some((times, at)) = self.failed {
            let pause = self.pauses[times.min(self.pauses.len()) - 1];
            while at.elapsed() < pause && !answer.is_closed() {
                thread::sleep((pause / 20).min(Duration::from_millis(100)));
            }
        }
        self.open()?;
        let replica = self.replica.as_ref().expect("it is open");
        Ok(replica.inventory())
    }

    /// See [`Replica::apply`].
    fn apply(&mut self, messages: Vec<Message>) -> Result<Vec<Message>, Error> {
        self.slow_disk.wait();
        self.open()?;
        let replica = self.replica.as_mut().expect("it is open");
        if let Some(refuse) = self.slow_disk.refuses() {
            replica.store.refuse_writes(refuse);
        }
        let applied = replica.apply(messages, &mut self.keep_list);
        match &applied {
            Ok(_) => self.set_trouble(None),
            Err(e) => {
                self.replica = None;
                self.could_not(e);
            }
        }
        applied
    }

    fn could_not(&mut self, error: &Error) {
        let why = error.chain().to_string();
        let now = Instant::now();
        let before = self
            .failed
            .filter(|(_, at)| now - *at < KEPT_FOR_A_WHILE)
            .map_or(0, |(times, _)| times);
        self.failed = Some((before + 1, now));
        let said = self.said.as_ref();
        if !said.is_some_and(|(said, at)| *said == why && now - *at < SAY_AGAIN) {
            tracing::error!(
                "cannot keep the copy of what the head in charge knows: {why}; trying again \
                 every now and then"
            );
            self.said = Some((why.clone(), now));
        }
        self.set_trouble(Some(why));
    }

    fn set_trouble(&self, trouble: Option<String>) {
        *self.trouble.lock().unwrap_or_else(PoisonError::into_inner) = trouble;
    }
}

impl Copying {
    /// Starts the thread. `keep_list` is as for [`Replica::apply`].
    ///
    /// A disk that refuses what it takes to open the copy is no error: this
    /// machine is of use without, and tries again.
    pub fn start(
        data_dir: &Path,
        keep_list: impl FnMut(HeadList) -> Result<(), Error> + Send + 'static,
        slow_disk: SlowDisk,
    ) -> Result<Self, Error> {
        Self::start_with(data_dir, keep_list, slow_disk, PAUSES)
    }

    fn start_with(
        data_dir: &Path,
        keep_list: impl FnMut(HeadList) -> Result<(), Error> + Send + 'static,
        slow_disk: SlowDisk,
        pauses: [Duration; 5],
    ) -> Result<Self, Error> {
        let trouble = Arc::<Mutex<Option<String>>>::default();
        let mut keeper = Keeper {
            data_dir: data_dir.to_path_buf(),
            replica: None,
            keep_list,
            slow_disk,
            trouble: trouble.clone(),
            pauses,
            failed: None,
            said: None,
        };
        match keeper.open() {
            Err(Error::StateDb { source, .. }) if is_refusal(&source) => {}
            Err(Error::JobFiles { .. }) => {}
            opened => opened?,
        }
        let (work, to_do) = mpsc::channel();
        let (alive, ended) = oneshot::channel();
        let thread = thread::Builder::new()
            .name("copy".to_string())
            .spawn(move || {
                // Dropped last, once the files are closed.
                let _alive = alive;
                for work in to_do {
                    // Whoever asked may no longer wait for the answer, if
                    // the connection is gone; what was asked for is done.
                    match work {
                        Work::Inventory(answer) => {
                            let inventory = keeper.inventory(&answer);
                            let _ = answer.send(inventory);
                        }
                        Work::Apply(messages, answer) => {
                            let _ = answer.send(keeper.apply(messages));
                        }
                        Work::Stop => break,
                    }
                }
                drop(keeper);
            })
            .map_err(|source| Error::StartThread { source })?;
        Ok(Self {
            link: CopyLink { work, trouble },
            thread: Some(thread),
            ended,
        })
    }

    pub fn link(&self) -> CopyLink {
        self.link.clone()
    }

    /// Returns if the thread ends by itself, which takes a panic.
    pub async fn failed(&mut self) {
        let _ = (&mut self.ended).await;
    }
}

impl Drop for Copying {
    fn drop(&mut self) {
        let _ = self.link.work.send(Work::Stop);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl CopyLink {
    fn ask(
        &self,
        work: impl FnOnce(oneshot::Sender<Result<Vec<Message>, Error>>) -> Work,
    ) -> Answers {
        let (answer, answers) = oneshot::channel();
        // If the thread is gone, the answer is that there will be none.
        let _ = self.work.send(work(answer));
        answers
    }

    /// What is in the way of keeping the copy, if something is.
    pub fn trouble(&self) -> Option<String> {
        self.trouble
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// See [`Replica::inventory`].
    pub fn inventory(&self) -> Answers {
        self.ask(Work::Inventory)
    }

    /// See [`Replica::apply`].
    pub fn apply(&self, messages: Vec<Message>) -> Answers {
        self.ask(|answer| Work::Apply(messages, answer))
    }
}

/// See the module documentation.
pub struct Replica {
    data_dir: PathBuf,
    store: Store,
    /// Descriptions of jobs that came before their first row.
    specs: HashMap<u64, JobSpec>,
    /// The numbers the copy of every row under way has held so far.
    snapshot: Option<HashSet<u64>>,
    /// What jobs wrote, being added to.
    outputs: Growing<Uuid, Keeping>,
    /// The archives being added to.
    archives: Growing<(Uuid, FileKind), Arriving>,
    /// What is to be on disk before this head says that it has what it is
    /// being sent: all that jobs printed and left that are over, by job, with
    /// how long the archive is of the files that each left; and other files that
    /// are whole by now. See [`Replica::put_on_disk`].
    ended: BTreeMap<Uuid, u64>,
    whole: Vec<PathBuf>,
}

impl Replica {
    /// Opens the copy kept in `data_dir`, creating what it needs.
    pub fn open(data_dir: &Path) -> Result<Self, Error> {
        let store = Store::open(&config::state_db_path(data_dir))?;
        for dir in [
            config::job_logs_dir(data_dir),
            config::job_files_dir(data_dir),
        ] {
            config::create_private_dir(&dir)
                .map_err(|source| Error::JobFiles { path: dir, source })?;
        }
        Ok(Self {
            data_dir: data_dir.to_path_buf(),
            store,
            specs: HashMap::new(),
            snapshot: None,
            outputs: Growing::default(),
            archives: Growing::default(),
            ended: BTreeMap::new(),
            whole: Vec::new(),
        })
    }

    /// What this head has of the files the head in charge keeps, to tell
    /// it on connecting: as many `ReplicaHave` as it takes, the last one
    /// `done`.
    pub fn inventory(&self) -> Vec<Message> {
        let files = files_on_disk(&self.data_dir);
        let mut messages: Vec<Message> = files
            .chunks(MAX_HAVE_FILES)
            .map(|files| Message::ReplicaHave {
                files: files.to_vec(),
                done: false,
            })
            .collect();
        match messages.last_mut() {
            Some(Message::ReplicaHave { done, .. }) => *done = true,
            _ => messages.push(Message::ReplicaHave {
                files: Vec::new(),
                done: true,
            }),
        }
        messages
    }

    /// Applies what the head in charge sent, in order, and returns what to
    /// answer: how far it has got, of the numbered messages and of each
    /// file it was sent a piece of. `keep_list` is given each head list
    /// that arrives, and must have it on disk when it returns.
    ///
    /// The changes to the record are made in one transaction, so that the
    /// many rows of a copy cost one wait for the disk. Anything that cannot
    /// be applied fails the whole call, and nothing of it is answered: the
    /// head in charge sends it all again when the connection is made anew.
    pub fn apply(
        &mut self,
        messages: Vec<Message>,
        keep_list: &mut dyn FnMut(HeadList) -> Result<(), Error>,
    ) -> Result<Vec<Message>, Error> {
        let mut seq = None;
        let mut files: Vec<(Uuid, FileKind)> = Vec::new();
        let mut asked_for: Vec<(Uuid, FileKind, u64)> = Vec::new();
        // Left from what could not be applied.
        self.ended.clear();
        self.whole.clear();
        let begun = self.store.begin();
        let applied = begun.and_then(|()| {
            for message in messages {
                match message {
                    Message::ReplicaSpec { number, spec, .. } => {
                        self.specs.insert(number, spec);
                    }
                    Message::ReplicaRow { seq: at, row } => {
                        self.apply_row(&row)?;
                        seq = Some(at);
                    }
                    Message::ReplicaForget { seq: at, numbers } => {
                        let ids = self.store.forget(&numbers)?;
                        self.remove_files(&ids);
                        seq = Some(at);
                    }
                    Message::ReplicaSnapshot {
                        seq: at,
                        end,
                        last_number,
                    } => {
                        if end {
                            self.end_snapshot(last_number)?;
                        } else {
                            self.snapshot = Some(HashSet::new());
                        }
                        seq = Some(at);
                    }
                    Message::ReplicaHeads { seq: at, list } => {
                        keep_list(list)?;
                        seq = Some(at);
                    }
                    Message::ReplicaRevoked { seq: at, text } => {
                        self.keep_revoked(&text)?;
                        seq = Some(at);
                    }
                    Message::ReplicaFile {
                        job_id,
                        kind,
                        offset,
                        data,
                        no_earlier,
                    } => {
                        match kind {
                            FileKind::Output => {
                                self.add_output(job_id, offset, &data, no_earlier)?
                            }
                            kind => self.add_to_archive(job_id, kind, offset, &data)?,
                        }
                        if !files.contains(&(job_id, kind)) {
                            files.push((job_id, kind));
                        }
                    }
                    Message::ReplicaFileAck {
                        job_id,
                        kind,
                        offset,
                    } => asked_for.push((job_id, kind, offset)),
                    _ => {}
                }
            }
            Ok(())
        });
        let on_disk = applied.and_then(|()| self.put_on_disk());
        if let Err(e) = on_disk.and_then(|()| self.store.commit()) {
            self.store.rollback();
            // A copy of every row that this was a part of is not complete any
            // more, and its end, if that is on its way already, not the end
            // of one.
            self.snapshot = None;
            return Err(e);
        }
        let mut answers: Vec<Message> = files
            .into_iter()
            .map(|(job_id, kind)| Message::ReplicaFileAck {
                job_id,
                kind,
                offset: length_of(&self.data_dir, job_id, kind),
            })
            .collect();
        answers.extend(seq.map(|seq| Message::ReplicaAck { seq }));
        for (job_id, kind, offset) in asked_for {
            answers.extend(self.rest_of(job_id, kind, offset));
        }
        Ok(answers)
    }

    /// What follows `offset` of a file of which the head in charge has no more
    /// than that: as much as may be on its way at once. It asks again when it
    /// has it. If there is nothing, that is what it is told.
    fn rest_of(&self, job_id: Uuid, kind: FileKind, offset: u64) -> Vec<Message> {
        let file = Source::of(&self.data_dir, job_id, kind);
        let here = file.range();
        let from = offset.max(here.start);
        let mut at = from;
        let mut pieces = Vec::new();
        while at < here.end && at < from + FILE_WINDOW {
            let Some(data) = file.read(at).ok().filter(|data| !data.is_empty()) else {
                break;
            };
            let next = at + data.len() as u64;
            pieces.push(Message::ReplicaFile {
                job_id,
                kind,
                offset: at,
                data,
                no_earlier: at > offset && at == from,
            });
            at = next;
        }
        if pieces.is_empty() {
            pieces.push(Message::ReplicaHave {
                files: vec![(job_id, kind, offset)],
                done: true,
            });
        }
        pieces
    }

    /// Puts the list of revoked machines of the head in charge in place of
    /// this head's, whole.
    fn keep_revoked(&self, text: &str) -> Result<(), Error> {
        let path = config::revoked_path(&self.data_dir);
        if std::fs::read_to_string(&path).is_ok_and(|current| current == text) {
            return Ok(());
        }
        config::replace_file(&path, text.as_bytes())
            .map_err(|source| Error::WriteRevoked { path, source })
    }

    fn apply_row(&mut self, row: &pb::JobRow) -> Result<(), Error> {
        let number = row.number;
        let before = self.store.get(number)?;
        let spec = match self.specs.remove(&number) {
            Some(spec) => spec,
            None => match &before {
                Some(before) => before.spec.clone(),
                None => {
                    return Err(Error::Replica(format!(
                        "the row of job {number} arrived before what it is to run"
                    )))
                }
            },
        };
        let job = record_of(row, spec)?;
        if let Some(before) = before.as_ref().filter(|before| before.id != job.id) {
            // Another run of it, usually the next one, as the head in charge
            // made it: the files to send with it go under its new name. But
            // a head that was in charge itself for a while, with nobody to
            // hear it, may have got further than this — or have given the
            // number to another job altogether, with other files.
            let same_job = job.previous_id == Some(before.id) || before.previous_id == Some(job.id);
            if same_job && job.spec.input_len > 0 {
                let to = input_archive_path(&self.data_dir, job.id);
                if !to.exists() {
                    let _ = link_into_place(&input_archive_path(&self.data_dir, before.id), &to);
                }
            }
            self.close(before.id);
            let _ = std::fs::remove_dir_all(job_files_path(&self.data_dir, before.id));
            // What the row does not speak of any more goes, and only that:
            // the head in charge has been told that this one has it, and
            // would not send it again.
            for run in [Some(before.id), before.previous_id].into_iter().flatten() {
                if run != job.id && Some(run) != job.previous_id {
                    self.close(run);
                    let _ = job_log(&self.data_dir, run).remove();
                }
            }
        }
        self.store.put(&job)?;
        if let Some(snapshot) = &mut self.snapshot {
            snapshot.insert(number);
        }
        self.settle(&job);
        Ok(())
    }

    /// If this job is over, what is here of its files is to be on disk before
    /// anything is answered: see [`Replica::put_on_disk`].
    fn settle(&mut self, job: &JobRecord) {
        if job.state.is_over() {
            self.close(job.id);
            self.ended.insert(job.id, job.files_bytes);
        }
    }

    /// Has the files put on disk of which that is to be said, and sees to those
    /// of the jobs that are over, as the head in charge does: what a job left
    /// takes its name once it is whole, and what was sent with it goes.
    ///
    /// This is done once for all that has arrived. Whatever a busy disk takes
    /// over one write, it then takes for all of them, and not for each: with
    /// that many short jobs, the head in charge would wait too long, and let go
    /// of this one.
    fn put_on_disk(&mut self) -> Result<(), Error> {
        let ended = std::mem::take(&mut self.ended);
        let mut files = std::mem::take(&mut self.whole);
        let mut left = Vec::new();
        for (&job_id, &files_bytes) in &ended {
            let log = job_log(&self.data_dir, job_id);
            files.extend(log.files().map_err(|source| Error::JobLog {
                path: log.path().to_path_buf(),
                source,
            })?);
            let part = files_part_path(&self.data_dir, job_id);
            let whole = files_archive_path(&self.data_dir, job_id);
            let part_len = std::fs::metadata(&part).map_or(0, |meta| meta.len());
            if files_bytes > 0 && part_len == files_bytes && !whole.exists() {
                files.push(part.clone());
                left.push((part, whole));
            }
        }
        let failed = |(path, source)| Error::JobFiles { path, source };
        settle_files(&files).map_err(failed)?;
        let mut dirs = Vec::new();
        for (part, whole) in left {
            std::fs::rename(&part, &whole).map_err(|e| failed((whole.clone(), e)))?;
            dirs.extend(whole.parent().map(Path::to_path_buf));
        }
        settle_files(&dirs).map_err(failed)?;
        for (job_id, files_bytes) in ended {
            let _ = std::fs::remove_file(input_archive_path(&self.data_dir, job_id));
            if files_bytes == 0 || files_archive_path(&self.data_dir, job_id).exists() {
                let _ = std::fs::remove_file(files_part_path(&self.data_dir, job_id));
            }
            let _ = std::fs::remove_dir(job_files_path(&self.data_dir, job_id));
        }
        Ok(())
    }

    fn end_snapshot(&mut self, last_number: u64) -> Result<(), Error> {
        // Without its beginning, there is no telling which jobs it held.
        let held = self.snapshot.take().ok_or_else(|| {
            Error::Replica("the end of a copy of all jobs arrived without the rest".to_string())
        })?;
        let gone: Vec<u64> = self
            .store
            .numbers()?
            .into_iter()
            .filter(|number| !held.contains(number))
            .collect();
        let ids = self.store.forget(&gone)?;
        self.remove_files(&ids);
        self.store.raise_last_number(last_number)?;
        // And whatever no job of the copy accounts for: what was left of
        // jobs the head in charge never told anyone it had.
        let known: HashSet<Uuid> = self.store.ids()?.into_iter().collect();
        let unknown: Vec<Uuid> = files_on_disk(&self.data_dir)
            .into_iter()
            .map(|(id, _, _)| id)
            .filter(|id| !known.contains(id))
            .collect();
        self.remove_files(&unknown);
        Ok(())
    }

    fn remove_files(&mut self, ids: &[Uuid]) {
        for &id in ids {
            self.close(id);
            let _ = job_log(&self.data_dir, id).remove();
            let _ = std::fs::remove_dir_all(job_files_path(&self.data_dir, id));
        }
    }

    fn close(&mut self, id: Uuid) {
        self.outputs.done_with(&id);
        for kind in [FileKind::Input, FileKind::Files] {
            self.archives.done_with(&(id, kind));
        }
    }

    /// Adds a piece to what a job wrote: what follows what this head has,
    /// and nothing else — unless what lies between is not to be had any more
    /// (`no_earlier`). A piece from further on is otherwise not taken; the
    /// answer says where to go on from.
    fn add_output(
        &mut self,
        job_id: Uuid,
        offset: u64,
        data: &[u8],
        no_earlier: bool,
    ) -> Result<(), Error> {
        // What this head knows of the job, to tell when it has all of it.
        let job = self.job_by_id(job_id)?;
        let kept = job_log(&self.data_dir, job_id);
        let path = kept.path().to_path_buf();
        let failed = |source| Error::JobLog {
            path: path.clone(),
            source,
        };
        let most = job
            .as_ref()
            .map_or(DEFAULT_MAX_JOB_OUTPUT, |job| job.spec.max_output_bytes);
        let begin = || Keeping::open(kept, most);
        let output = self.outputs.of(job_id, begin).map_err(failed)?;
        let had = output.range().end;
        if offset <= had {
            let known = usize::try_from(had - offset).unwrap_or(usize::MAX);
            output
                .add(data.get(known..).unwrap_or_default())
                .map_err(failed)?;
        } else if no_earlier {
            output.go_on_from(offset).map_err(failed)?;
            output.add(data).map_err(failed)?;
        }
        output.settle().map_err(failed)?;
        // If this was the last of it: on disk before that is said.
        let has = output.range().end;
        if let Some(job) = job.filter(|job| job.state.is_over() && job.output_bytes == has) {
            self.settle(&job);
        }
        Ok(())
    }

    /// Adds a piece to an archive of files, likewise.
    fn add_to_archive(
        &mut self,
        job_id: Uuid,
        kind: FileKind,
        offset: u64,
        data: &[u8],
    ) -> Result<(), Error> {
        if kind == FileKind::Files && files_archive_path(&self.data_dir, job_id).exists() {
            return Ok(());
        }
        let path = archive_path(&self.data_dir, job_id, kind);
        let have = std::fs::metadata(&path).map_or(0, |meta| meta.len());
        if offset > have {
            return Ok(());
        }
        let Some(new) = data
            .get((have - offset) as usize..)
            .filter(|new| !new.is_empty())
        else {
            return Ok(());
        };
        // What this head knows of the job, to tell when the file is whole.
        let job = self.job_by_id(job_id)?;
        let failed = |source| Error::JobFiles {
            path: path.clone(),
            source,
        };
        let begin = || {
            let dir = path.parent().map_or(Ok(()), config::create_private_dir);
            dir.map(|()| Arriving::at(&path))
        };
        let file = self.archives.of((job_id, kind), begin).map_err(failed)?;
        file.add(have, new).map_err(failed)?;
        // A file whose last piece this was: on disk before that is said,
        // and the files a job left under their name.
        let now = have + new.len() as u64;
        let complete = job.as_ref().is_some_and(|job| match kind {
            FileKind::Input => job.spec.input_len == now,
            _ => job.state.is_over() && job.files_bytes == now,
        });
        if complete {
            self.archives.done_with(&(job_id, kind));
            match job {
                Some(job) if kind == FileKind::Files => self.settle(&job),
                _ => self.whole.push(path),
            }
        }
        Ok(())
    }

    fn job_by_id(&self, job_id: Uuid) -> Result<Option<JobRecord>, Error> {
        self.store.by_id(job_id)
    }
}

#[cfg(test)]
mod tests {
    use super::super::dir::tests::spec;
    use super::*;
    use crate::jobs::{Again, JobState, MOST_OPEN, SETTLED};

    #[test]
    fn a_batch_that_could_not_even_be_begun_leaves_no_copy_to_be_ended() {
        // Regression test: the jobs of that batch were missing from the copy,
        // and at the end of it were forgotten.
        let mut active = Active::new();
        let (dir, mut replica) = standby();
        let jobs: Vec<JobRecord> = (0..3).map(|_| active.submit(&["./sim"])).collect();
        for job in &jobs {
            replica.apply(active.first(job), &mut no_lists).unwrap();
        }
        let edge = |seq, end| Message::ReplicaSnapshot {
            seq,
            end,
            last_number: 3,
        };
        let mut part = vec![edge(100, false)];
        part.extend(active.first(&jobs[0]));
        replica.apply(part, &mut no_lists).unwrap();
        // Somebody else is writing to the database.
        let path = config::state_db_path(dir.path());
        let other = rusqlite::Connection::open(path).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        let mut part = active.first(&jobs[1]);
        part.extend(active.first(&jobs[2]));
        assert!(replica.apply(part, &mut no_lists).is_err());
        other.execute_batch("ROLLBACK").unwrap();
        assert!(replica.apply(vec![edge(200, true)], &mut no_lists).is_err());
        assert_eq!(replica.store.numbers().unwrap(), [1, 2, 3]);
    }

    /// The head in charge, as far as these tests need one: a record of
    /// jobs, and the messages that send a job of it to a standby.
    struct Active {
        _dir: tempfile::TempDir,
        store: Store,
        seq: u64,
    }

    impl Active {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(&dir.path().join("state.db")).unwrap();
            Self {
                _dir: dir,
                store,
                seq: 0,
            }
        }

        fn submit(&self, argv: &[&str]) -> JobRecord {
            self.store
                .insert(
                    Uuid::now_v7(),
                    &spec(argv),
                    None,
                    Again::default(),
                    SystemTime::now(),
                )
                .unwrap()
        }

        fn row(&mut self, job: &JobRecord) -> Message {
            self.seq += 1;
            Message::ReplicaRow {
                seq: self.seq,
                row: Box::new(row_of(job)),
            }
        }

        fn first(&mut self, job: &JobRecord) -> Vec<Message> {
            vec![
                Message::ReplicaSpec {
                    number: job.number,
                    job_id: job.id,
                    spec: job.spec.clone(),
                },
                self.row(job),
            ]
        }
    }

    fn standby() -> (tempfile::TempDir, Replica) {
        let dir = tempfile::tempdir().unwrap();
        let replica = Replica::open(dir.path()).unwrap();
        (dir, replica)
    }

    fn no_lists(_: HeadList) -> Result<(), Error> {
        panic!("no head list was sent")
    }

    #[tokio::test]
    async fn a_copy_on_a_thread_of_its_own_is_kept_in_order_and_to_the_end() {
        let mut active = Active::new();
        let dir = tempfile::tempdir().unwrap();
        let slow = SlowDisk::for_tests();
        slow.delay(Duration::from_millis(30));
        let copying = Copying::start(dir.path(), no_lists, slow).unwrap();
        let jobs: Vec<JobRecord> = (0..4).map(|_| active.submit(&["./sim"])).collect();

        let link = copying.link();
        let first = link.apply(active.first(&jobs[0]));
        let mut output = active.first(&jobs[1]);
        output.push(Message::ReplicaFile {
            job_id: jobs[1].id,
            kind: FileKind::Output,
            offset: 0,
            data: b"hello".to_vec(),
            no_earlier: false,
        });
        // The connection is lost with this on its way. The next one says
        // what is here with that done.
        drop(link.apply(output));
        drop(link);
        let link = copying.link();
        let has = link.inventory();
        assert_eq!(
            first.await.unwrap().unwrap(),
            vec![Message::ReplicaAck { seq: 1 }]
        );
        assert_eq!(
            has.await.unwrap().unwrap(),
            vec![Message::ReplicaHave {
                files: vec![(jobs[1].id, FileKind::Output, 5)],
                done: true,
            }]
        );

        // What cannot be kept is said to be so, and what follows is kept.
        let nothing_to_run = active.row(&jobs[2]);
        assert!(link.apply(vec![nothing_to_run]).await.unwrap().is_err());
        drop(link.apply(active.first(&jobs[3])));
        drop(copying);
        // By now: whoever opens the files next finds all of it.
        let replica = Replica::open(dir.path()).unwrap();
        assert_eq!(replica.store.numbers().unwrap(), [1, 2, 4]);
        assert!(link.inventory().await.is_err(), "nobody is there any more");
    }

    #[tokio::test]
    async fn what_follows_a_copy_of_all_jobs_that_failed_forgets_none_of_them() {
        // Regression test: with a part of it lost to a full disk, say, the
        // end of such a copy was taken for that of an empty one, and every
        // job for one that the head in charge no longer had.
        let mut active = Active::new();
        let dir = tempfile::tempdir().unwrap();
        let copying = Copying::start(dir.path(), no_lists, SlowDisk::default()).unwrap();
        let link = copying.link();
        let jobs: Vec<JobRecord> = (0..4).map(|_| active.submit(&["./sim"])).collect();
        for job in &jobs[..3] {
            assert!(link.apply(active.first(job)).await.unwrap().is_ok());
        }
        // On the next connection all of them, in two parts, of which the
        // second is on its way when the first turns out not to be kept.
        let edge = |seq, end| Message::ReplicaSnapshot {
            seq,
            end,
            last_number: 4,
        };
        let mut part = vec![edge(100, false)];
        part.extend(active.first(&jobs[0]));
        part.push(active.row(&jobs[3])); // Without what it is to run.
        part.extend(active.first(&jobs[1]));
        let first = link.apply(part);
        let second = link.apply(vec![edge(200, true)]);
        assert!(first.await.unwrap().is_err());
        assert!(second.await.unwrap().is_err());

        // Nothing is gone; and the next one, whole, is taken as ever.
        let mut whole = vec![edge(300, false)];
        whole.extend(active.first(&jobs[0]));
        whole.extend(active.first(&jobs[3]));
        whole.push(edge(400, true));
        drop(copying);
        let mut replica = Replica::open(dir.path()).unwrap();
        assert_eq!(replica.store.numbers().unwrap(), [1, 2, 3]);
        assert_eq!(
            replica.apply(whole, &mut no_lists).unwrap(),
            [Message::ReplicaAck { seq: 400 }]
        );
        assert_eq!(replica.store.numbers().unwrap(), [1, 4]);
    }

    #[tokio::test]
    async fn a_copy_that_cannot_be_kept_is_begun_anew_after_longer_each_time() {
        let mut active = Active::new();
        let dir = tempfile::tempdir().unwrap();
        let disk = SlowDisk::for_tests();
        let ms = Duration::from_millis;
        let pauses = [ms(100), ms(200), ms(400), ms(600), ms(3000)];
        let copying = Copying::start_with(dir.path(), no_lists, disk, pauses).unwrap();
        let link = copying.link();
        let job = active.submit(&["./sim"]);
        assert!(link.inventory().await.unwrap().is_ok());
        assert_eq!(link.trouble(), None);

        disk.refuse(true);
        for pause in &pauses[..4] {
            let began = Instant::now();
            let refused = link.apply(active.first(&job)).await.unwrap();
            assert!(matches!(refused, Err(Error::StateDb { .. })));
            assert!(link.trouble().unwrap().contains("state.db"));
            // As it does on the next connection.
            assert!(link.inventory().await.unwrap().is_ok());
            assert!(began.elapsed() >= *pause, "{:?}", began.elapsed());
        }

        // No longer than anybody waits for it: that connection is lost, too.
        assert!(link.apply(active.first(&job)).await.unwrap().is_err());
        let has = link.inventory();
        tokio::time::sleep(ms(50)).await;
        drop(has);
        disk.refuse(false);
        let began = Instant::now();
        assert!(link.apply(active.first(&job)).await.unwrap().is_ok());
        assert!(began.elapsed() < ms(2000), "{:?}", began.elapsed());
        assert_eq!(link.trouble(), None);
        drop(copying);
        let replica = Replica::open(dir.path()).unwrap();
        assert_eq!(replica.store.numbers().unwrap(), [1]);
    }

    #[tokio::test]
    async fn a_copy_that_cannot_be_opened_is_opened_once_it_can_be() {
        // A head that was in charge until its disk was full goes on as the
        // standby with the disk as it is.
        let mut active = Active::new();
        let dir = tempfile::tempdir().unwrap();
        let record = config::state_db_path(dir.path());
        std::fs::create_dir(&record).unwrap();
        let start = |data_dir: &Path| {
            let pauses = [Duration::from_millis(10); 5];
            Copying::start_with(data_dir, no_lists, SlowDisk::default(), pauses)
        };
        let copying = start(dir.path()).unwrap();
        let link = copying.link();
        assert!(link.trouble().unwrap().contains("state.db"));
        assert!(link.inventory().await.unwrap().is_err());
        std::fs::remove_dir(&record).unwrap();
        assert!(link.inventory().await.unwrap().is_ok());
        let job = active.submit(&["./sim"]);
        assert!(link.apply(active.first(&job)).await.unwrap().is_ok());
        assert_eq!(link.trouble(), None);
        drop(copying);

        // One that a later version has written is no trouble with the disk,
        // and not to be got over by waiting.
        let conn = rusqlite::Connection::open(&record).unwrap();
        conn.pragma_update(None, "user_version", 1000).unwrap();
        drop(conn);
        let later = start(dir.path()).err();
        assert!(matches!(later, Some(Error::StateDbVersion { .. })));
    }

    #[tokio::test]
    async fn a_copy_whose_thread_is_gone_is_noticed() {
        let dir = tempfile::tempdir().unwrap();
        let mut copying = Copying::start(dir.path(), no_lists, SlowDisk::default()).unwrap();
        let link = copying.link();
        assert!(link.inventory().await.is_ok());
        let still_there = tokio::time::timeout(Duration::from_millis(50), copying.failed());
        assert!(still_there.await.is_err());
        // Which takes a panic, such as that of `no_lists`.
        let list = HeadList {
            term: 1,
            version: 1,
            active: Uuid::now_v7(),
            heads: vec![],
            members: vec![],
        };
        let answers = link.apply(vec![Message::ReplicaHeads { seq: 1, list }]);
        assert!(answers.await.is_err());
        tokio::time::timeout(Duration::from_secs(5), copying.failed())
            .await
            .expect("it is gone");
    }

    #[test]
    fn a_job_and_every_change_to_it_are_kept_as_the_head_in_charge_has_them() {
        let mut active = Active::new();
        let (_dir, mut replica) = standby();
        let mut job = active.submit(&["./sim"]);
        let answers = replica.apply(active.first(&job), &mut no_lists).unwrap();
        assert_eq!(answers, vec![Message::ReplicaAck { seq: 1 }]);
        assert_eq!(replica.store.get(1).unwrap(), Some(job.clone()));

        job.state = JobState::Running;
        job.node = Some((Uuid::now_v7(), "pi".to_string()));
        job.started = Some(SystemTime::UNIX_EPOCH + Duration::from_millis(1_800_000_000_000));
        let row = active.row(&job);
        assert_eq!(
            replica.apply(vec![row], &mut no_lists).unwrap(),
            vec![Message::ReplicaAck { seq: 2 }]
        );
        assert_eq!(replica.store.get(1).unwrap(), Some(job));
    }

    #[test]
    fn a_row_with_nothing_to_run_is_not_taken_and_nothing_is_said_of_it() {
        let mut active = Active::new();
        let (_dir, mut replica) = standby();
        let job = active.submit(&["./sim"]);
        let row = active.row(&job);
        assert!(replica.apply(vec![row], &mut no_lists).is_err());
        assert_eq!(replica.store.numbers().unwrap(), Vec::<u64>::new());
    }

    #[test]
    fn of_a_job_that_prints_without_end_the_end_is_kept_here_too() {
        let mut active = Active::new();
        let (dir, mut replica) = standby();
        let mut spec = spec(&["./feeder"]);
        spec.max_output_bytes = 20;
        let mut job = active.submit(&["./feeder"]);
        job.spec = spec;
        replica.apply(active.first(&job), &mut no_lists).unwrap();
        let piece = |offset, data: &[u8], no_earlier| Message::ReplicaFile {
            job_id: job.id,
            kind: FileKind::Output,
            offset,
            data: data.to_vec(),
            no_earlier,
        };
        let ack = |offset| Message::ReplicaFileAck {
            job_id: job.id,
            kind: FileKind::Output,
            offset,
        };
        let say = |replica: &mut Replica, piece| replica.apply(vec![piece], &mut no_lists).unwrap();
        assert_eq!(say(&mut replica, piece(0, &[b'a'; 25], false)), [ack(25)]);
        let kept = job_log(dir.path(), job.id);
        assert_eq!(kept.range().unwrap(), 10..25);
        // The head in charge has nothing left of what comes next.
        assert_eq!(say(&mut replica, piece(90, b"later", false)), [ack(25)]);
        assert_eq!(say(&mut replica, piece(90, b"later", true)), [ack(95)]);
        assert_eq!(kept.range().unwrap(), 90..95);

        // A standby that starts again says how far it is, and goes on.
        let mut replica = Replica::open(dir.path()).unwrap();
        assert_eq!(
            replica.inventory(),
            [Message::ReplicaHave {
                files: vec![(job.id, FileKind::Output, 95)],
                done: true
            }]
        );
        assert_eq!(say(&mut replica, piece(95, b" on", false)), [ack(98)]);
        assert_eq!(kept.read(90, 100).unwrap(), b"later on");
        // And all of it goes with the job.
        let forget = Message::ReplicaForget {
            seq: 9,
            numbers: vec![job.number],
        };
        replica.apply(vec![forget], &mut no_lists).unwrap();
        let logs = config::job_logs_dir(dir.path());
        assert_eq!(std::fs::read_dir(logs).unwrap().count(), 0);
    }

    #[test]
    fn pieces_of_files_are_added_in_order_and_a_gap_is_not_filled_with_what_follows() {
        let (dir, mut replica) = standby();
        let job_id = Uuid::now_v7();
        let piece = |offset, data: &[u8]| Message::ReplicaFile {
            job_id,
            kind: FileKind::Output,
            offset,
            data: data.to_vec(),
            no_earlier: false,
        };
        let ack = |offset| Message::ReplicaFileAck {
            job_id,
            kind: FileKind::Output,
            offset,
        };
        assert_eq!(
            replica
                .apply(vec![piece(0, b"hello ")], &mut no_lists)
                .unwrap(),
            vec![ack(6)]
        );
        // Sent twice, and overlapping: only what is new is added.
        assert_eq!(
            replica
                .apply(
                    vec![piece(0, b"hello "), piece(3, b"lo world")],
                    &mut no_lists
                )
                .unwrap(),
            vec![ack(11)]
        );
        // From further on: not taken, and the answer says from where.
        assert_eq!(
            replica.apply(vec![piece(20, b"!")], &mut no_lists).unwrap(),
            vec![ack(11)]
        );
        let log = std::fs::read(job_log(dir.path(), job_id).path()).unwrap();
        assert_eq!(log, b"hello world");
    }

    #[test]
    fn the_head_in_charge_is_sent_what_it_lacks_of_a_file_as_much_as_it_takes_at_a_time() {
        let (_dir, mut replica) = standby();
        let job_id = Uuid::now_v7();
        // Of what this job wrote, the beginning is gone.
        let piece = |offset: u64, data: &[u8]| Message::ReplicaFile {
            job_id,
            kind: FileKind::Output,
            offset,
            data: data.to_vec(),
            no_earlier: offset == 100,
        };
        let end = 100 + FILE_WINDOW + 10;
        let written: Vec<u8> = (100..end).map(|i| (i % 251) as u8).collect();
        let pieces = || (100..end).step_by(MAX_JOB_OUTPUT_CHUNK);
        let of = |at: u64| {
            let from = &written[at as usize - 100..];
            piece(at, &from[..from.len().min(MAX_JOB_OUTPUT_CHUNK)])
        };
        let all = pieces().map(of).collect();
        replica.apply(all, &mut no_lists).unwrap();

        let mut asked = |kind, offset| {
            let ask = Message::ReplicaFileAck {
                job_id,
                kind,
                offset,
            };
            replica.apply(vec![ask], &mut no_lists).unwrap()
        };
        let sent = asked(FileKind::Output, 40);
        assert_eq!(sent, pieces().take(16).map(of).collect::<Vec<_>>());
        let from = 100 + FILE_WINDOW - 5;
        assert_eq!(asked(FileKind::Output, from), [of(from)]);
        // Of what it has not, or has no more of, it says that.
        let has = |kind, len| {
            [Message::ReplicaHave {
                files: vec![(job_id, kind, len)],
                done: true,
            }]
        };
        assert_eq!(asked(FileKind::Output, end), has(FileKind::Output, end));
        assert_eq!(asked(FileKind::Files, 0), has(FileKind::Files, 0));
    }

    #[test]
    fn the_files_of_a_job_that_ended_take_their_name_and_what_came_with_it_goes() {
        let mut active = Active::new();
        let (dir, mut replica) = standby();
        let mut job = active.submit(&["./sim"]);
        job.spec.input_len = 3;
        job.spec.collect = true;
        job.spec.max_files_bytes = 100;
        let mut first = active.first(&job);
        first.push(Message::ReplicaFile {
            job_id: job.id,
            kind: FileKind::Input,
            offset: 0,
            data: b"abc".to_vec(),
            no_earlier: false,
        });
        replica.apply(first, &mut no_lists).unwrap();
        assert!(input_archive_path(dir.path(), job.id).exists());

        // Its files arrive, then the row that says it ended with them.
        let files = Message::ReplicaFile {
            job_id: job.id,
            kind: FileKind::Files,
            offset: 0,
            data: b"tarball".to_vec(),
            no_earlier: false,
        };
        replica.apply(vec![files], &mut no_lists).unwrap();
        assert!(files_part_path(dir.path(), job.id).exists());
        job.state = JobState::Done;
        job.files_bytes = 7;
        job.finished = Some(SystemTime::UNIX_EPOCH);
        let row = active.row(&job);
        replica.apply(vec![row], &mut no_lists).unwrap();
        assert_eq!(
            std::fs::read(files_archive_path(dir.path(), job.id)).unwrap(),
            b"tarball"
        );
        assert!(!files_part_path(dir.path(), job.id).exists());
        assert!(!input_archive_path(dir.path(), job.id).exists());
        assert_eq!(
            length_of(dir.path(), job.id, FileKind::Files),
            7,
            "and it says so"
        );
    }

    #[test]
    fn what_arrives_together_is_put_on_disk_together() {
        // Regression test: each file of each job that was over was waited for by
        // itself. A disk that something else keeps busy may take a second over
        // each; with some dozen short jobs at once the head in charge would
        // have let go of this one.
        let mut active = Active::new();
        let (dir, mut replica) = standby();
        let piece = |job: &JobRecord, kind, data: &[u8]| Message::ReplicaFile {
            job_id: job.id,
            kind,
            offset: 0,
            data: data.to_vec(),
            no_earlier: false,
        };
        let collects = |active: &Active| {
            let mut job = active.submit(&["./sim"]);
            (job.spec.collect, job.spec.max_files_bytes) = (true, 100);
            job
        };
        let mut settled = |messages: Vec<Message>| {
            SETTLED.take();
            replica.apply(messages, &mut no_lists).unwrap();
            let mut settled = SETTLED.take();
            settled.iter_mut().for_each(|paths| paths.sort());
            settled
        };
        // As they run, and as they are in a copy of all jobs: the files last.
        for files_last in [false, true] {
            let (mut rows, mut messages) = (Vec::new(), Vec::new());
            let (mut files, mut dirs) = (Vec::new(), Vec::new());
            for n in 0..20 {
                // Every other one leaves files.
                let leaves = n % 2 == 0;
                let mut job = collects(&active);
                rows.extend(active.first(&job));
                (job.state, job.finished) = (JobState::Done, Some(SystemTime::now()));
                (job.output_bytes, job.files_bytes) = (11, if leaves { 7 } else { 0 });
                let mut its_files = vec![piece(&job, FileKind::Output, b"all is well")];
                files.push(job_log(dir.path(), job.id).path().to_path_buf());
                if leaves {
                    its_files.push(piece(&job, FileKind::Files, b"tarball"));
                    files.push(files_part_path(dir.path(), job.id));
                    dirs.push(job_files_path(dir.path(), job.id));
                }
                messages.extend(its_files);
                let row = active.row(&job);
                if files_last {
                    rows.push(row);
                } else {
                    messages.push(row);
                }
            }
            // And what another is to work on.
            let mut job = collects(&active);
            job.spec.input_len = 3;
            rows.extend(active.first(&job));
            messages.push(piece(&job, FileKind::Input, b"abc"));
            files.push(input_archive_path(dir.path(), job.id));
            files.sort();
            dirs.sort();
            assert!(settled(rows).is_empty(), "there is nothing yet");
            assert_eq!(settled(messages), [files, dirs.clone()]);
            for dir in dirs {
                assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "{dir:?}");
            }
        }
        // What there will be more of is not waited for.
        let job = collects(&active);
        let mut messages = active.first(&job);
        messages.push(piece(&job, FileKind::Output, b"all is"));
        messages.push(piece(&job, FileKind::Files, b"tar"));
        assert!(settled(messages).is_empty());
    }

    #[test]
    fn a_run_again_takes_the_files_sent_with_the_job_and_leaves_the_output_of_the_run_before() {
        let mut active = Active::new();
        let (dir, mut replica) = standby();
        let mut job = active.submit(&["./sim"]);
        job.spec.input_len = 3;
        job.spec.collect = true;
        job.spec.max_files_bytes = 100;
        let mut first = active.first(&job);
        for (kind, data) in [(FileKind::Input, b"abc"), (FileKind::Output, b"run")] {
            first.push(Message::ReplicaFile {
                job_id: job.id,
                kind,
                offset: 0,
                data: data.to_vec(),
                no_earlier: false,
            });
        }
        replica.apply(first, &mut no_lists).unwrap();

        let before = job.id;
        job.id = Uuid::now_v7();
        job.attempt = 2;
        job.previous_id = Some(before);
        let row = active.row(&job);
        replica.apply(vec![row], &mut no_lists).unwrap();
        assert_eq!(
            std::fs::read(input_archive_path(dir.path(), job.id)).unwrap(),
            b"abc"
        );
        assert!(!job_files_path(dir.path(), before).exists());
        assert!(
            job_log(dir.path(), before).path().exists(),
            "kept, as the run before's"
        );
    }

    /// The copy of every row, holding only `job`.
    fn copy_of(active: &mut Active, job: &JobRecord) -> Vec<Message> {
        let mut copy = vec![Message::ReplicaSnapshot {
            seq: 100,
            end: false,
            last_number: 0,
        }];
        copy.extend(active.first(job));
        copy.push(Message::ReplicaSnapshot {
            seq: 101,
            end: true,
            last_number: job.number,
        });
        copy
    }

    #[test]
    fn a_head_that_had_gone_on_alone_keeps_what_the_run_that_counts_has_written() {
        // Regression test: cut off, this head had put a job back in its
        // queue as a new run. The other head took over and kept the run
        // there was. Its row arrived — and this head removed the output of
        // that very run, having said a moment before that it had it.
        let mut active = Active::new();
        let (dir, mut replica) = standby();
        let mut job = active.submit(&["./serve"]);
        job.spec.input_len = 3;
        job.spec.collect = true;
        job.spec.max_files_bytes = 100;
        replica.apply(active.first(&job), &mut no_lists).unwrap();
        std::fs::write(job_log(dir.path(), job.id).path(), b"all that it wrote").unwrap();
        let mut own = job.clone();
        own.id = Uuid::now_v7();
        own.previous_id = Some(job.id);
        own.attempt += 1;
        replica.store.put(&own).unwrap();
        std::fs::write(
            job_log(dir.path(), own.id).path(),
            b"of a run that is no more",
        )
        .unwrap();
        let input = input_archive_path(dir.path(), own.id);
        std::fs::create_dir_all(input.parent().unwrap()).unwrap();
        std::fs::write(&input, b"abc").unwrap();

        let copy = copy_of(&mut active, &job);
        replica.apply(copy, &mut no_lists).unwrap();
        assert_eq!(replica.store.get(1).unwrap().unwrap().id, job.id);
        let log = |id| std::fs::read(job_log(dir.path(), id).path()).unwrap_or_default();
        assert_eq!(log(job.id), b"all that it wrote");
        assert!(log(own.id).is_empty());
        assert!(!job_files_path(dir.path(), own.id).exists());
        // It is the same job, sent with the same files.
        let input = input_archive_path(dir.path(), job.id);
        assert_eq!(std::fs::read(input).unwrap(), b"abc");
    }

    #[test]
    fn another_job_under_the_same_number_does_not_get_the_files_of_the_one_before() {
        // Regression test: a job that only this head had ever heard of has
        // the number the other head then gave to another. Its files passed
        // for the other's, which were then never sent.
        let mut active = Active::new();
        let (dir, mut replica) = standby();
        let mut theirs = active.submit(&["./theirs"]);
        theirs.spec.input_len = 6;
        theirs.spec.collect = true;
        theirs.spec.max_files_bytes = 100;
        let mut own = theirs.clone();
        own.id = Uuid::now_v7();
        own.spec.argv = vec!["./own".to_string()];
        replica.store.put(&own).unwrap();
        let input = input_archive_path(dir.path(), own.id);
        std::fs::create_dir_all(input.parent().unwrap()).unwrap();
        std::fs::write(&input, b"wrong!").unwrap();
        std::fs::write(job_log(dir.path(), own.id).path(), b"wrong too").unwrap();

        let mut copy = copy_of(&mut active, &theirs);
        copy.push(Message::ReplicaFile {
            job_id: theirs.id,
            kind: FileKind::Input,
            offset: 0,
            data: b"right!".to_vec(),
            no_earlier: false,
        });
        replica.apply(copy, &mut no_lists).unwrap();
        let known = replica.store.get(1).unwrap().unwrap();
        assert_eq!((known.id, known.spec.argv), (theirs.id, theirs.spec.argv));
        let input = input_archive_path(dir.path(), theirs.id);
        assert_eq!(std::fs::read(input).unwrap(), b"right!");
        assert!(!job_files_path(dir.path(), own.id).exists());
        assert!(!job_log(dir.path(), own.id).path().exists());
    }

    #[test]
    fn a_copy_of_many_jobs_that_have_ended_leaves_no_file_open() {
        // Regression test: what each of them had written stayed open. A new
        // standby of a cluster with a thousand such jobs ran out of files it
        // may open, and began again and again.
        const JOBS: usize = 2 * MOST_OPEN;
        let mut active = Active::new();
        let (dir, mut replica) = standby();
        let jobs: Vec<JobRecord> = (0..JOBS)
            .map(|_| {
                let mut job = active.submit(&["./sim"]);
                job.spec.input_len = 4;
                job.spec.collect = true;
                job.spec.max_files_bytes = 100;
                job.state = JobState::Done;
                job.output_bytes = 4;
                job
            })
            .collect();
        let piece = |job: &JobRecord, kind, offset, data: &[u8]| Message::ReplicaFile {
            job_id: job.id,
            kind,
            offset,
            data: data.to_vec(),
            no_earlier: false,
        };
        let pieces = |jobs: &[JobRecord], kind, offset, data: &[u8]| {
            let pieces = jobs.iter().map(|job| piece(job, kind, offset, data));
            pieces.collect::<Vec<_>>()
        };
        let rows = |active: &mut Active, jobs: &[JobRecord]| -> Vec<Message> {
            jobs.iter().flat_map(|job| active.first(job)).collect()
        };
        // Of half of them the row comes first, of the others what they wrote.
        let (first, last) = jobs.split_at(JOBS / 2);
        replica
            .apply(rows(&mut active, first), &mut no_lists)
            .unwrap();
        for (offset, data) in [(0, b"ab"), (2, b"cd")] {
            let batch = pieces(first, FileKind::Output, offset, data);
            replica.apply(batch, &mut no_lists).unwrap();
        }
        assert_eq!(replica.outputs.open(), 0);
        for (offset, data) in [(0, b"ab"), (2, b"cd")] {
            let batch = pieces(last, FileKind::Output, offset, data);
            replica.apply(batch, &mut no_lists).unwrap();
            assert!(replica.outputs.open() <= MOST_OPEN);
        }
        replica
            .apply(rows(&mut active, last), &mut no_lists)
            .unwrap();
        assert_eq!(replica.outputs.open(), 0);
        for job in &jobs {
            let written = std::fs::read(job_log(dir.path(), job.id).path());
            assert_eq!(written.unwrap(), b"abcd");
        }

        // Nor what was sent with one that goes on, once that is whole.
        let mut runs = jobs[0].clone();
        (runs.id, runs.state) = (Uuid::now_v7(), JobState::Running);
        replica.apply(active.first(&runs), &mut no_lists).unwrap();
        for (offset, open) in [(0, 1), (2, 0)] {
            let batch = vec![piece(&runs, FileKind::Input, offset, b"ab")];
            replica.apply(batch, &mut no_lists).unwrap();
            assert_eq!(replica.archives.open(), open);
        }
        let input = input_archive_path(dir.path(), runs.id);
        assert_eq!(std::fs::read(input).unwrap(), b"abab");
    }

    #[test]
    fn a_copy_of_every_row_leaves_only_those_jobs_and_their_files() {
        let mut active = Active::new();
        let (dir, mut replica) = standby();
        let kept = active.submit(&["kept"]);
        let gone = active.submit(&["gone"]);
        let mut batch = active.first(&kept);
        batch.extend(active.first(&gone));
        batch.push(Message::ReplicaFile {
            job_id: gone.id,
            kind: FileKind::Output,
            offset: 0,
            data: b"x".to_vec(),
            no_earlier: false,
        });
        replica.apply(batch, &mut no_lists).unwrap();
        // A file of a job nobody ever heard of.
        std::fs::write(job_log(dir.path(), Uuid::now_v7()).path(), b"stray").unwrap();

        // The head in charge forgot `gone` while this standby was away,
        // and has given numbers up to 9 since.
        let batch = vec![
            Message::ReplicaSnapshot {
                seq: 10,
                end: false,
                last_number: 0,
            },
            Message::ReplicaSpec {
                number: kept.number,
                job_id: kept.id,
                spec: kept.spec.clone(),
            },
            active.row(&kept),
            Message::ReplicaSnapshot {
                seq: 11,
                end: true,
                last_number: 9,
            },
        ];
        assert_eq!(
            replica.apply(batch, &mut no_lists).unwrap(),
            vec![Message::ReplicaAck { seq: 11 }]
        );
        assert_eq!(replica.store.numbers().unwrap(), vec![kept.number]);
        assert_eq!(replica.store.last_number().unwrap(), 9);
        assert!(
            files_on_disk(dir.path()).is_empty(),
            "{:?}",
            files_on_disk(dir.path())
        );
    }

    #[test]
    fn a_head_list_is_kept_before_it_is_answered_for() {
        let (_dir, mut replica) = standby();
        let mut kept = Vec::new();
        let list = clusterd_proto::HeadList {
            term: 2,
            version: 1,
            active: Uuid::now_v7(),
            heads: vec![],
            members: vec![],
        };
        let answers = replica
            .apply(
                vec![Message::ReplicaHeads {
                    seq: 4,
                    list: list.clone(),
                }],
                &mut |list| {
                    kept.push(list);
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(kept, vec![list]);
        assert_eq!(answers, vec![Message::ReplicaAck { seq: 4 }]);
    }

    #[test]
    fn what_a_standby_has_is_listed_for_the_head_in_charge() {
        let (dir, replica) = standby();
        assert_eq!(
            replica.inventory(),
            vec![Message::ReplicaHave {
                files: vec![],
                done: true
            }]
        );
        let id = Uuid::now_v7();
        std::fs::write(job_log(dir.path(), id).path(), b"12345").unwrap();
        std::fs::create_dir_all(job_files_path(dir.path(), id)).unwrap();
        std::fs::write(files_part_path(dir.path(), id), b"12").unwrap();
        let mut listed = match replica.inventory().as_slice() {
            [Message::ReplicaHave { files, done: true }] => files.clone(),
            other => panic!("{other:?}"),
        };
        listed.sort();
        assert_eq!(
            listed,
            vec![(id, FileKind::Output, 5), (id, FileKind::Files, 2)]
        );
    }
}
