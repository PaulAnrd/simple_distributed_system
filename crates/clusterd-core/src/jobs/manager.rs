//! The head's side of jobs: the queue, the conversation with every
//! machine about the jobs it holds, and what the command line asks.
//!
//! All of it is one task, the [`Manager`], which owns everything it
//! works with and is told what happens through a channel — by the
//! connections of the workers, by the head's own executor, and by the
//! control socket. Nothing about jobs is shared between tasks, so there
//! is no order of locks to get wrong, and what the manager does about one
//! event is done before it looks at the next.
//!
//! What the head knows about a job is always a guess about another
//! machine, and the rules below are about being wrong safely:
//!
//! - A job is written to `state.db` at every step before the step is
//!   acted on (see [`super::store`]).
//! - A job is given to one machine, and is never given to another unless
//!   it is certain that the first never received it, or never started it
//!   (it says so: see `JobResult::refused`). A machine that stops
//!   answering has not been shown to have stopped running: its jobs stay
//!   where they are until it comes back and says what became of them, or
//!   someone cancels them or shuts the machine out.
//! - What is held back for the standby head (see `ha`) counts as not said
//!   yet: a job is known to have gone out to its machine only once it has
//!   ([`Given::sent`]), and goes out once for each time it is given.
//! - A job that a machine says it never started goes back into the queue
//!   as it was, and that is not counted as a run. A machine that says so of
//!   one job is not given that one again for a while; one that says so of
//!   two in a row is given none for a while, and then one at a time until
//!   it starts one ([`Trouble`]). So a machine whose disk is full, say,
//!   turns down two jobs, and not every job in the queue.
//! - Every heartbeat lists the jobs its machine holds. That list, not
//!   the head's memory, is the truth about the machine: a job the head
//!   thought was there and is not has been lost; a job that is there and
//!   should not be is stopped.
//! - A job that is lost — with its machine, or by it — has failed, unless
//!   whoever submitted it said that it may be run again (`--retry`). It is
//!   then put back into the queue as a new run, under a new identifier
//!   between machines, so that nothing the machine that had the run before
//!   may still say can be taken to be about the new one. Only such a job
//!   is ever given up on because its machine stopped answering: the
//!   machine may well be running it still, and whoever submitted it has
//!   said that this does no harm.
//!
//! The files that travel with a job are kept in `job-files/`, one
//! directory per job: the archive to send with it (`input.tar`) until the
//! job has ended, and the archive of what it left (`files.tar`), which
//! arrives in pieces as `files.tar.part` and takes its name when the
//! result that vouches for it is recorded.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use clusterd_proto::{
    FileKind, HeadEntry, HeadList, JobOutcome, JobResult, Message, MAX_JOB_OUTPUT_CHUNK,
};
use tokio::sync::{mpsc, oneshot, watch};
use uuid::Uuid;

mod ha;
pub(crate) use ha::would_take_over;
use ha::Key;
pub use ha::{HeadsView, StandbyView, SteppedDown};

use super::kept::{Keeping, Kept};
use super::replica::length_of;
use super::scheduler::{self, Machine, WaitReason, Waiting};
use super::store::Store;
use super::{
    boot_time, files_archive_path, files_part_path, human_bytes, input_archive_path,
    job_files_path, link_into_dir, link_into_place, settle_files, settle_links, staging_dir,
    sync_dir, takes_files, written_before, Again, Arriving, Growing, JobRecord, JobState, JobView,
    SlowDisk, Submission, Working, JOB_NUMBER_VAR, JOB_RETENTION, JOB_RUN_VAR, LONG_TURN,
    MAX_JOB_RETRIES, MIN_MOVE_AFTER,
};
use crate::config;
use crate::error::Error;
use crate::nodes::NodeTable;
use crate::repeated::Repeated;

/// How many events may wait for the manager before whoever sends the
/// next has to wait too; and as many of those that are heard first.
const EVENT_QUEUE: usize = 1024;
/// How many of the events that are heard first are dealt with in a row, if
/// there is always one more, before something else is.
const FIRST_IN_A_ROW: usize = 64;
/// How many messages may wait to be sent to one machine. Messages to a
/// machine are few and small; a queue this full means the connection has
/// stopped taking them, and it is closed.
///
/// Few, that is, in the ordinary way. A head that could say nothing for a
/// while, its standby gone, says all of it at once when it can again — a
/// word for every job that waited — and a queue that took less than that
/// would close every connection at the very moment the cluster recovers.
pub const LINK_QUEUE: usize = 4096;
/// How often the manager looks for waiting jobs that now fit somewhere,
/// without anything having told it to.
const TICK: Duration = Duration::from_secs(1);
/// How many jobs are changed together, with one wait for the disk, if there is
/// one occasion for all: their machine is gone, or one is there that has room
/// for them. One by one, the last of a hundred services would be running again
/// only after two hundred such waits.
const CHANGED_AT_ONCE: usize = 128;
/// How often jobs that ended long ago are forgotten.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
/// How many of them at once. There may be a great many, after a head was off
/// for a week, and each has files to remove: the rest of what there is to do
/// does not wait until all are gone.
const FORGET_AT_ONCE: usize = 200;
/// How many jobs that have ended `clusterd jobs` shows unless asked for
/// all of them.
const RECENT_JOBS: u32 = 10;
/// How long an archive that `clusterd run` put down for a job is left
/// lying if no job ever claims it.
const STAGED_FOR: Duration = Duration::from_secs(24 * 60 * 60);
/// How much of the files that go with a job may be on their way to its
/// machine and not acknowledged yet: sixteen pieces, half a megabyte.
/// Sending one piece and waiting for the answer before the next would
/// make the speed of a transfer one piece per round trip of the network.
const INPUT_WINDOW: u64 = 16 * MAX_JOB_OUTPUT_CHUNK as u64;
/// How long someone who submits or cancels a job waits for the standby
/// head to have it too, before being answered that it does not yet.
const REPLY_WITHIN: Duration = Duration::from_secs(10);

/// Where the sending of a job's files to its machine stands.
struct Feed {
    job_id: Uuid,
    /// How much of them the machine has said it has.
    acked: u64,
    /// How much has been sent on this connection.
    sent: u64,
}

/// One connection to a machine, as the manager knows it. A machine that
/// reconnects gets a new one, so that what was said on the old
/// connection can be told from what is said on the new.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LinkId(u64);

/// What the manager is told or asked. Whatever changes a job waits for the disk,
/// for as long as that takes, and there may be a great deal of it. So some of
/// this is heard before all else, however much waits: what changes no job, and
/// others wait for. That is what each machine has of the heads, and the standby
/// of its copy, for without that this head may say nothing; that a machine is
/// there, which is then told of the heads; and what only looks something up.
///
/// It is not in order with the rest then, and nothing may depend on that. What
/// a machine says about its jobs stays in order, up to the end of its
/// connection ([`Event::Disconnected`]).
enum Event {
    Submit {
        submission: Submission,
        /// Whether whoever asks waits for the standby to have it too.
        wait: bool,
        reply: oneshot::Sender<Result<JobView, Error>>,
    },
    Cancel {
        number: u64,
        reply: oneshot::Sender<Result<(JobView, String), Error>>,
    },
    List {
        all: bool,
        reply: oneshot::Sender<Result<(Vec<JobView>, bool), Error>>,
    },
    Get {
        number: u64,
        reply: oneshot::Sender<Result<Option<JobView>, Error>>,
    },
    Connected {
        node_id: Uuid,
        link: LinkId,
        name: String,
        accepts_jobs: bool,
        /// Whether its certificate is a head's.
        is_head: bool,
        outbound: mpsc::Sender<Message>,
    },
    /// The connection is gone. If it was the standby's, that is what counts,
    /// and is heard first; the rest of it is in [`Event::Disconnected`].
    Gone {
        node_id: Uuid,
        link: LinkId,
    },
    /// The connection is gone, and all that was said on it has been heard.
    Disconnected {
        node_id: Uuid,
        link: LinkId,
        /// When it was last heard from, if it was.
        last_heard: Option<Instant>,
    },
    FromNode {
        node_id: Uuid,
        link: LinkId,
        message: Message,
    },
    Heartbeat {
        node_id: Uuid,
        link: LinkId,
        held: Vec<Uuid>,
    },
    Revoked {
        node_id: Uuid,
    },
    ShutOutLasts {
        reply: oneshot::Sender<Result<bool, Error>>,
    },
    AddHead {
        own: HeadEntry,
        standby: HeadEntry,
        reply: oneshot::Sender<Result<HeadList, Error>>,
    },
    HigherTerm {
        term: u64,
        why: String,
    },
    Claimed {
        node_id: Uuid,
        who: String,
        term: u64,
        reply: oneshot::Sender<bool>,
    },
    #[cfg(test)]
    Do(Box<dyn FnOnce(&mut Manager) + Send>),
}

/// The last time that this head said nothing to anyone, since its disk was of
/// no use (see `Head::no_use` in `agent`): since when, and when that was last
/// so. The machines left it for that, and are no reason to run their jobs
/// elsewhere.
#[derive(Clone, Default)]
struct Silence(Arc<Mutex<Option<(Instant, Instant)>>>);

impl Silence {
    /// It is so now, and already was when this was last told if `still`.
    fn goes_on(&self, still: bool) {
        let mut last = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let since = last.filter(|_| still).map_or(now, |(since, _)| since);
        *last = Some((since, now));
    }

    /// How long it was so after `at`.
    fn after(&self, at: Instant) -> Duration {
        let last = *self.0.lock().unwrap_or_else(PoisonError::into_inner);
        last.map_or(Duration::ZERO, |(since, until)| {
            until.saturating_duration_since(since.max(at))
        })
    }
}

/// How the rest of the head talks to the [`Manager`].
#[derive(Clone)]
pub struct Jobs {
    /// Those that are heard first, and the others: see [`Event`].
    first: mpsc::Sender<Event>,
    events: mpsc::Sender<Event>,
    logs_dir: Arc<PathBuf>,
    heads: Arc<Mutex<HeadsView>>,
    stepped_down: watch::Receiver<Option<SteppedDown>>,
    working: Working,
    giving_way: Working,
    silence: Silence,
    later_term: Arc<AtomicU64>,
    next_link: Arc<AtomicU64>,
}

impl Jobs {
    /// How long the manager has been at one and the same thing. It waits for
    /// the disk; whoever asks does not.
    pub(crate) fn stuck_for(&self) -> Duration {
        self.working.stuck_for()
    }

    /// Whether the manager leaves it to the standby to take over, for its
    /// disk refuses what it has to record (see [`Manager::ha_give_way`]).
    pub(crate) fn gives_way(&self) -> bool {
        self.giving_way.is_at_it()
    }

    /// This head says nothing to anyone; and did not when it was last asked, if
    /// `still`.
    pub(crate) fn says_nothing(&self, still: bool) {
        self.silence.goes_on(still);
    }

    /// Puts a question into `queue`, one of the two, and waits for the answer.
    async fn ask<T>(
        queue: &mpsc::Sender<Event>,
        event: impl FnOnce(oneshot::Sender<T>) -> Event,
    ) -> Result<T, Error> {
        let (reply, answer) = oneshot::channel();
        queue
            .send(event(reply))
            .await
            .map_err(|_| Error::JobsStopped)?;
        answer.await.map_err(|_| Error::JobsStopped)
    }

    /// Accepts a job. It is on disk when this returns. With `wait`, that is
    /// once the standby head, if there is one, has it too, or after a while
    /// (see [`JobView::confirmed`]).
    pub async fn submit(&self, submission: Submission, wait: bool) -> Result<JobView, Error> {
        Self::ask(&self.events, |reply| Event::Submit {
            submission,
            wait,
            reply,
        })
        .await?
    }

    /// Asks for a job to be stopped. Returns the job as it is afterwards
    /// and a sentence on what was done.
    pub async fn cancel(&self, number: u64) -> Result<(JobView, String), Error> {
        Self::ask(&self.events, |reply| Event::Cancel { number, reply }).await?
    }

    /// The jobs that have not ended and the most recent that have — or,
    /// with `all`, every job the head remembers — oldest first; and
    /// whether the head remembers jobs that the list leaves out.
    pub async fn list(&self, all: bool) -> Result<(Vec<JobView>, bool), Error> {
        Self::ask(&self.first, |reply| Event::List { all, reply }).await?
    }

    pub async fn get(&self, number: u64) -> Result<Option<JobView>, Error> {
        Self::ask(&self.first, |reply| Event::Get { number, reply }).await?
    }

    /// What the head has of the output of the job `job_id`.
    pub fn log(&self, job_id: Uuid) -> Kept {
        log(&self.logs_dir, job_id)
    }

    /// What a new connection to a machine is to be known by.
    pub fn new_link(&self) -> LinkId {
        LinkId(self.next_link.fetch_add(1, Ordering::Relaxed))
    }

    /// A machine has connected, by `link`. What the manager wants to tell it
    /// goes into `outbound`; if that is ever dropped, the manager has given
    /// up on the connection, which is then to be closed.
    ///
    /// Like everything a machine says, this is only put where the manager
    /// finds it: that may be waiting for the disk, and a machine that has
    /// just connected is not to wait for it before it is answered.
    pub async fn connected(
        &self,
        node_id: Uuid,
        link: LinkId,
        name: String,
        accepts_jobs: bool,
        is_head: bool,
        outbound: mpsc::Sender<Message>,
    ) -> Result<(), Error> {
        self.first
            .send(Event::Connected {
                node_id,
                link,
                name,
                accepts_jobs,
                is_head,
                outbound,
            })
            .await
            .map_err(|_| Error::JobsStopped)
    }

    /// The connection `link` of a machine is gone; it was last heard from
    /// at `last_heard`, if at all.
    pub async fn disconnected(&self, node_id: Uuid, link: LinkId, last_heard: Option<Instant>) {
        let _ = self.first.send(Event::Gone { node_id, link }).await;
        let _ = self
            .events
            .send(Event::Disconnected {
                node_id,
                link,
                last_heard,
            })
            .await;
    }

    /// The heads of the cluster, as this head knows them.
    pub fn heads(&self) -> HeadsView {
        self.heads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Says, once this head is no longer in charge, why.
    pub fn stepped_down(&self) -> watch::Receiver<Option<SteppedDown>> {
        self.stepped_down.clone()
    }

    /// Adds a standby head; see `Manager::ha_add_head`.
    pub async fn add_head(&self, own: HeadEntry, standby: HeadEntry) -> Result<HeadList, Error> {
        Self::ask(&self.first, |reply| Event::AddHead {
            own,
            standby,
            reply,
        })
        .await?
    }

    /// Another head is in term `term`, which may be later than this head's.
    pub async fn higher_term(&self, term: u64, why: String) {
        self.later_term.fetch_max(term, Ordering::Relaxed);
        let _ = self.first.send(Event::HigherTerm { term, why }).await;
    }

    /// The worker `node_id`, `who`, says that it has seen `term`, later than
    /// this head's. True if it is certain that no head is in charge in a later
    /// term than this one's: see `Manager::ha_claimed`.
    pub async fn disproves(&self, node_id: Uuid, who: String, term: u64) -> bool {
        Self::ask(&self.first, |reply| Event::Claimed {
            node_id,
            who,
            term,
            reply,
        })
        .await
        .unwrap_or(false)
    }

    /// Something a machine said about a job, or about the heads.
    pub async fn node_said(&self, node_id: Uuid, link: LinkId, message: Message) {
        let queue = match message {
            Message::HeadListAck { .. }
            | Message::ReplicaHave { .. }
            | Message::ReplicaAck { .. }
            | Message::ReplicaFileAck { .. }
            | Message::ReplicaTrouble { .. } => &self.first,
            _ => &self.events,
        };
        let _ = queue
            .send(Event::FromNode {
                node_id,
                link,
                message,
            })
            .await;
    }

    /// The jobs a machine said it holds, in a heartbeat. One that cannot
    /// be passed on at once is dropped: the next says the same and more.
    pub fn heartbeat(&self, node_id: Uuid, link: LinkId, held: Vec<Uuid>) {
        let _ = self.events.try_send(Event::Heartbeat {
            node_id,
            link,
            held,
        });
    }

    /// A machine has been shut out of the cluster.
    pub async fn revoked(&self, node_id: Uuid) {
        let _ = self.events.send(Event::Revoked { node_id }).await;
    }

    /// Whether those who are shut out by now stay so if this head is lost: true
    /// once no other head can take over that does not know of it, false if that
    /// takes too long.
    pub async fn shut_out_lasts(&self) -> Result<bool, Error> {
        Self::ask(&self.events, |reply| Event::ShutOutLasts { reply }).await?
    }
}

fn log(logs_dir: &Path, job_id: Uuid) -> Kept {
    Kept::at(logs_dir.join(format!("{job_id}.log")))
}

/// What this head has yet to receive of a run of a job that is over: see
/// [`Manager::take_rest`].
struct Rest {
    number: u64,
    /// The machine that has it.
    node_id: Uuid,
    /// How much is kept of what the job prints.
    max_output_bytes: u64,
    /// How long the archive of the files it left is; 0 if there is none.
    files_len: u64,
}

struct Link {
    id: LinkId,
    name: String,
    accepts_jobs: bool,
    outbound: mpsc::Sender<Message>,
}

/// How a job was last given to its machine.
#[derive(Debug, Clone, Copy)]
struct Given {
    /// Tells this time from every other: what was held back to send the
    /// job an earlier time is void.
    turn: u64,
    /// The connection it is to go out on, and no other.
    link: LinkId,
    /// Whether it has. Until then it is certain that the machine does not
    /// have the job, and it may be taken back. (What the queue of a
    /// connection has taken counts as sent, whatever becomes of the
    /// connection.)
    sent: bool,
}

/// A job that has not ended.
struct Active {
    record: JobRecord,
    /// How it was last given to the machine it is on. `None` if a head
    /// before this one gave it, or this one before it last started: it is
    /// then for the machine to say whether it has it.
    given: Option<Given>,
    /// For a service that ended and is to be started again: not before
    /// this.
    not_before: Option<Instant>,
    /// How many of its runs in a row ended within [`QUICK_END`].
    quick_ends: u32,
    /// The machines that could not start this run of it.
    handed_back: Vec<HandedBack>,
    /// What there is to say of it while a piece of what it printed or left is
    /// not here because the disk did not take it.
    not_kept: Option<String>,
}

/// The disk of this head did not take what a job was sent, printed or left.
struct NotTaken {
    /// The directory that it was for.
    dir: PathBuf,
    /// What the system said of it.
    why: String,
}

/// A machine could not start a job it was given.
struct HandedBack {
    node_id: Uuid,
    why: String,
    /// How many times in a row.
    times: u32,
    /// It is not given the job again before this.
    until: Instant,
}

/// A machine that has not started a job since it last handed one back.
struct Trouble {
    /// What it said of the last one.
    why: String,
    /// The job it handed back last.
    number: u64,
    /// How many times in a row it has been given no jobs for a while; 0
    /// if all it handed back is one job: that may be the job's doing.
    times: u32,
    /// It is given none before this.
    until: Instant,
    /// Jobs given from this turn on (see [`Given::turn`]) tell whether it
    /// can start jobs again.
    since: u64,
}

/// How long a machine is left alone after the last of `times` times in a
/// row that it could not start what it was given: 10 s, 20 s, 40 s and so
/// on, up to five minutes.
fn left_alone(times: u32) -> Duration {
    Duration::from_secs(10 << times.saturating_sub(1).min(5)).min(Duration::from_secs(300))
}

impl Active {
    fn new(record: JobRecord) -> Self {
        Self {
            record,
            given: None,
            not_before: None,
            quick_ends: 0,
            handed_back: Vec::new(),
            not_kept: None,
        }
    }

    /// Whether it is waiting to be started again, and is not to be yet.
    fn resting(&self, now: Instant) -> bool {
        self.not_before.is_some_and(|at| at > now)
    }

    /// How many of its runs in a row did not last, with one that has ended
    /// after `ran`.
    fn quick_ends_with(&self, ran: Duration) -> u32 {
        if ran < QUICK_END {
            self.quick_ends.saturating_add(1)
        } else {
            0
        }
    }

    /// It as the scheduler sees it.
    fn waiting(&self, now: Instant) -> Waiting<'_> {
        Waiting {
            job_id: self.record.id,
            cpus: self.record.spec.cpus,
            mem_bytes: self.record.spec.mem_bytes,
            pinned: self.record.pinned.as_deref(),
            service: self.record.service,
            not_on: self
                .handed_back
                .iter()
                .filter(|back| back.until > now)
                .map(|back| (back.node_id, back.why.as_str()))
                .collect(),
        }
    }
}

/// A run of a service that ends sooner than this counts as a quick end:
/// the next start waits, the longer the more such ends there were in a
/// row, so that a service that cannot run does not take its machine with
/// it.
const QUICK_END: Duration = Duration::from_secs(60);
/// The longest wait before a service that keeps ending is started again.
const MAX_RESTART_WAIT: Duration = Duration::from_secs(60);

/// How long a service that ended `quick_ends` times in a row within
/// [`QUICK_END`] waits before it is started again: not at all after a
/// run that lasted, then 1 s, 2 s, 4 s and so on up to a minute.
fn restart_wait(quick_ends: u32) -> Duration {
    match quick_ends {
        0 => Duration::ZERO,
        n => Duration::from_secs(1 << (n - 1).min(6)).min(MAX_RESTART_WAIT),
    }
}

/// A length of time as said in a sentence: `30 s`, `5 min`, `1 min 30 s`.
fn spoken(length: Duration) -> String {
    let secs = length.as_secs();
    match (secs / 60, secs % 60) {
        (0, s) => format!("{s} s"),
        (m, 0) => format!("{m} min"),
        (m, s) => format!("{m} min {s} s"),
    }
}

/// How a run that ended by itself ended, in a few words.
fn how_it_ended(result: &JobResult) -> String {
    if result.out_of_memory {
        return "ran out of memory".to_string();
    }
    match &result.outcome {
        JobOutcome::Exited(code) => format!("ended (exit code {code})"),
        JobOutcome::Signaled(signal) => format!("was killed by signal {signal}"),
        JobOutcome::Failed(reason) => format!("failed: {reason}"),
    }
}

/// See the module documentation.
pub struct Manager {
    /// What is heard first, and the rest: see [`Event`].
    first: mpsc::Receiver<Event>,
    events: mpsc::Receiver<Event>,
    store: Store,
    data_dir: PathBuf,
    logs_dir: Arc<PathBuf>,
    node_table: Arc<Mutex<NodeTable>>,
    /// The jobs that have not ended, by number: oldest first.
    active: BTreeMap<u64, Active>,
    numbers: HashMap<Uuid, u64>,
    /// What each of them prints, as it is kept here, once there is some.
    outputs: Growing<Uuid, Keeping>,
    /// The archives of the files they left, while those arrive.
    archives: Growing<Uuid, Arriving>,
    /// The runs that are over and of which something is still to come.
    late: HashMap<Uuid, Rest>,
    /// When this machine was started, as far as is known.
    booted: Option<SystemTime>,
    links: HashMap<Uuid, Link>,
    /// Numbers the times jobs are given to machines: see [`Given::turn`].
    next_turn: u64,
    /// The jobs each machine has asked for the files of, by number. They
    /// are served one job at a time, the oldest first: the connection
    /// carries what it carries, and this way the jobs start one after the
    /// other instead of all at the end. Kept per connection: a machine
    /// that connects again asks again.
    feeds: HashMap<Uuid, BTreeMap<u64, Feed>>,
    /// Since when each machine that jobs are on has had no connection.
    away_since: HashMap<Uuid, Instant>,
    /// For tests: how long a machine may be so before the jobs on it that
    /// may be run again are, instead of what each job says.
    lost_after: Option<Duration>,
    /// Memory in use on each machine when it last ran no jobs.
    mem_outside: HashMap<Uuid, u64>,
    /// The machines that could not start what they were last given.
    trouble: HashMap<Uuid, Trouble>,
    /// The machine that this head is.
    me: Uuid,
    /// What its disk did not take last, until it takes something there.
    not_taken: Option<NotTaken>,
    /// What is wrong with it, for as long as that goes on.
    disk_trouble: Option<String>,
    /// What went wrong, and is tried again and again.
    complaints: RefCell<Repeated>,
    last_cleanup: Option<Instant>,
    /// How long this manager has listened, all in all: the time it had
    /// nothing to do but wait for what comes next. Whether a machine takes
    /// too long to answer is measured with this and not with the clock: the
    /// time this head was busy itself, with its own disk above all, is no
    /// evidence, for the answers were piling up unread.
    listened: Duration,
    /// How many of the events that are heard first this manager has dealt
    /// with.
    heard: u64,
    /// The jobs, by number, whose machine was found to have been away for too
    /// long, and how many events are to have been dealt with before each is
    /// run again: all that waited at that moment.
    given_up_after: HashMap<u64, u64>,
    /// Whether there is more to do of what the last turn was about: it had
    /// taken [`LONG_TURN`].
    more_to_do: bool,
    long_turn: Duration,
    /// For the rest of the head to see how this gets on.
    working: Working,
    /// Since when it leaves it to the standby to take over, while it does.
    giving_way: Working,
    /// For how long it does, at most.
    pub(crate) give_way_for: Duration,
    /// When it last did so for nothing.
    gave_way_at: Option<Instant>,
    silence: Silence,
    /// The latest term that another head has said it is in: known here before
    /// the manager comes to it ([`Jobs::higher_term`]).
    later_term: Arc<AtomicU64>,
    pub(crate) slow_disk: SlowDisk,
    /// With several heads: everything about them (see `ha`).
    ha: Option<ha::Ha>,
    heads_view: Arc<Mutex<HeadsView>>,
    step_down: watch::Sender<Option<SteppedDown>>,
}

/// A job ends without the machine that ran it having said so. What is here of
/// the files it left is not all of them then, and no use.
fn given_up(job: &mut JobRecord) {
    job.finished = Some(SystemTime::now());
    if job.files_bytes > 0 {
        job.files_bytes = 0;
        job.files_note = Some("they had not all arrived when the job was given up".to_string());
    }
}

fn describe(reason: WaitReason) -> String {
    match reason {
        WaitReason::NoMachine => "no machine that runs jobs is connected".to_string(),
        WaitReason::MachineUnknown(name) => {
            format!("waiting for a machine named {name}; none is connected")
        }
        WaitReason::MachineAway(name) => format!("waiting for {name}, which is not answering"),
        WaitReason::MachineUnwilling(name) => format!("{name} is set not to run jobs"),
        WaitReason::TooLarge { cpus, mem_bytes } => format!(
            "no machine is large enough: the most one has is {cpus} CPUs and {} of memory",
            human_bytes(mem_bytes)
        ),
        WaitReason::BesideServices { cpus, mem_bytes } => format!(
            "no machine has room for it beside the services that run there: the most one has \
             left is {cpus} CPUs and {} of memory",
            human_bytes(mem_bytes)
        ),
        WaitReason::CannotStart { name, why, others } => format!(
            "waiting for a machine that can start it: {name} could not ({why}){}; tried again \
             from time to time",
            match others {
                0 => String::new(),
                1 => ", nor could one other".to_string(),
                n => format!(", nor could {n} others"),
            }
        ),
        WaitReason::NoMemory => {
            "waiting for memory: what the machines have is promised to other jobs".to_string()
        }
        WaitReason::NoCpus => "waiting for a processor to be free".to_string(),
        WaitReason::NoRoom => "waiting for room".to_string(),
    }
}

impl Manager {
    /// Opens the head's record of jobs in `data_dir` and takes up the
    /// jobs that had not ended when the head last stopped.
    pub fn open(data_dir: &Path, node_table: Arc<Mutex<NodeTable>>) -> Result<(Self, Jobs), Error> {
        Self::open_on(data_dir, node_table, boot_time(), Uuid::nil(), None)
    }

    /// [`Manager::open`] for the head `me`, of a cluster that may have
    /// several. `away` is a machine known to have been out of contact
    /// since some time before now: the head this one takes over from.
    pub fn open_as(
        data_dir: &Path,
        node_table: Arc<Mutex<NodeTable>>,
        me: Uuid,
        away: Option<(Uuid, Instant)>,
    ) -> Result<(Self, Jobs), Error> {
        Self::open_on(data_dir, node_table, boot_time(), me, away)
    }

    /// [`Manager::open_as`], on a machine that was started at `booted`.
    fn open_on(
        data_dir: &Path,
        node_table: Arc<Mutex<NodeTable>>,
        booted: Option<SystemTime>,
        me: Uuid,
        away: Option<(Uuid, Instant)>,
    ) -> Result<(Self, Jobs), Error> {
        let store = Store::open(&config::state_db_path(data_dir))?;
        let logs_dir = Arc::new(config::job_logs_dir(data_dir));
        config::create_private_dir(&logs_dir).map_err(|source| Error::JobLog {
            path: logs_dir.to_path_buf(),
            source,
        })?;
        for dir in [config::job_files_dir(data_dir), staging_dir(data_dir)] {
            config::create_private_dir(&dir)
                .map_err(|source| Error::JobFiles { path: dir, source })?;
        }

        let mut active = BTreeMap::new();
        let mut numbers = HashMap::new();
        let mut away_since = HashMap::new();
        let now = Instant::now();
        let len_of = |path: &Path| std::fs::metadata(path).map_or(0, |meta| meta.len());
        for mut record in store.not_over()? {
            // What a job sent was written as it came, the row only at
            // each step: the files say how much there is.
            let output = log(&logs_dir, record.id).range().unwrap_or(0..0);
            record.output_bytes = output.end;
            record.output_truncated = output.start > 0;
            let part = files_part_path(data_dir, record.id);
            // An archive that was arriving when the machine went down may
            // not hold what its length says. It is asked for again from
            // the start: the machine that ran the job still has it.
            if written_before(&part, booted) {
                let _ = std::fs::remove_file(&part);
            }
            record.files_bytes = len_of(&part);
            // A machine that never comes back has been away since now, as
            // far as this head can tell.
            if let (true, Some((node_id, _))) = (record.state.is_placed(), &record.node) {
                away_since.insert(*node_id, now);
            }
            numbers.insert(record.id, record.number);
            active.insert(record.number, Active::new(record));
        }
        if !active.is_empty() {
            tracing::info!(
                "{} job(s) had not ended when this head last stopped",
                active.len()
            );
        }
        if let Some((node_id, since)) = away {
            if away_since.contains_key(&node_id) {
                away_since.insert(node_id, since);
            }
        }
        let ha = ha::Ha::open(data_dir, me)?;
        let heads_view = Arc::new(Mutex::new(HeadsView::default()));
        let (step_down, stepped_down) = watch::channel(None);

        let (tell_first, first) = mpsc::channel(EVENT_QUEUE);
        let (tell, events) = mpsc::channel(EVENT_QUEUE);
        let mut manager = Self {
            first,
            events,
            store,
            data_dir: data_dir.to_path_buf(),
            logs_dir: logs_dir.clone(),
            node_table,
            active,
            numbers,
            outputs: Growing::default(),
            archives: Growing::default(),
            late: HashMap::new(),
            booted,
            links: HashMap::new(),
            next_turn: 0,
            feeds: HashMap::new(),
            away_since,
            lost_after: None,
            mem_outside: HashMap::new(),
            trouble: HashMap::new(),
            me,
            not_taken: None,
            disk_trouble: None,
            complaints: RefCell::default(),
            last_cleanup: None,
            listened: Duration::ZERO,
            heard: 0,
            given_up_after: HashMap::new(),
            more_to_do: false,
            long_turn: LONG_TURN,
            working: Working::default(),
            giving_way: Working::default(),
            give_way_for: ha::GIVE_WAY,
            gave_way_at: None,
            silence: Silence::default(),
            later_term: Arc::default(),
            slow_disk: SlowDisk::default(),
            ha,
            heads_view: heads_view.clone(),
            step_down,
        };
        // With no worker to wait for, a standby that was lost is no
        // obstacle: nothing could make it win a vote.
        manager.ha_check_witnessed();
        manager.ha_view();
        let jobs = Jobs {
            first: tell_first,
            events: tell,
            logs_dir,
            heads: heads_view,
            stepped_down,
            working: manager.working.clone(),
            giving_way: manager.giving_way.clone(),
            silence: manager.silence.clone(),
            later_term: manager.later_term.clone(),
            next_link: Arc::default(),
        };
        Ok((manager, jobs))
    }

    /// Runs until every [`Jobs`] handle is gone.
    pub async fn run(mut self) {
        enum Woken {
            First(Event),
            Event(Event),
            Overdue,
            Tick,
            GoOn,
        }
        let mut tick = tokio::time::interval(TICK);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // How many events that are heard first have been, in a row, and since
        // when.
        let (mut in_a_row, mut since) = (0, Instant::now());
        loop {
            // Whoever wants this stopped is not to wait until there is
            // nothing left to do.
            tokio::task::yield_now().await;
            let overdue = self.ha_next_overdue().map(tokio::time::Instant::from_std);
            let waiting = Instant::now();
            if in_a_row == 0 {
                since = waiting;
            }
            let first = if in_a_row < FIRST_IN_A_ROW && since.elapsed() < LONG_TURN {
                self.first.try_recv().ok()
            } else {
                None
            };
            let woken = match first {
                Some(event) => Woken::First(event),
                None => tokio::select! {
                    Some(event) = self.first.recv() => Woken::First(event),
                    event = self.events.recv() => match event {
                        Some(event) => Woken::Event(event),
                        None => return,
                    },
                    _ = tokio::time::sleep_until(overdue.unwrap_or_else(tokio::time::Instant::now)),
                        if overdue.is_some() => Woken::Overdue,
                    _ = tick.tick() => Woken::Tick,
                    () = std::future::ready(()), if self.more_to_do => Woken::GoOn,
                },
            };
            in_a_row = match woken {
                Woken::First(_) => in_a_row + 1,
                _ => 0,
            };
            // No wait is longer than from one tick to the next, unless this
            // whole program was stopped meanwhile, and heard nothing.
            self.listened += waiting.elapsed().min(TICK);
            self.working.begins();
            if let Some(refuse) = self.slow_disk.refuses() {
                self.store.refuse_writes(refuse);
            }
            match woken {
                Woken::First(event) => self.hear(event),
                Woken::Event(event) => self.handle(event),
                Woken::Overdue => self.release(),
                Woken::GoOn => self.give_up_on_absent(),
                Woken::Tick => {
                    // Which also gives waiting jobs the room there now is.
                    self.give_up_on_absent();
                    self.forget_old_jobs();
                    // A job whose files were being sent may have ended
                    // meanwhile; the next in line is not kept waiting
                    // for a request that will not come.
                    for node_id in self.feeds.keys().copied().collect::<Vec<_>>() {
                        self.feed(node_id);
                    }
                    self.ha_tick();
                    self.ha_give_way().await;
                }
            }
            self.working.rests();
        }
    }

    /// Deals with the next of the events that are heard first.
    fn hear(&mut self, event: Event) {
        self.handle(event);
        self.heard += 1;
        let mut after = self.given_up_after.values();
        if after.any(|after| *after <= self.heard) {
            self.give_up_on_absent();
        }
    }

    /// Whether what is done for one job after the other, since `began`, is to
    /// be left at that for now: the rest is done after what else there is.
    fn out_of_time(&mut self, began: Instant) -> bool {
        let out_of_time = began.elapsed() >= self.long_turn;
        self.more_to_do |= out_of_time;
        out_of_time
    }

    fn handle(&mut self, event: Event) {
        self.working.begins();
        match event {
            // What is accepted is said once the standby, if there is one,
            // has it — files and all — or, if that takes long, that it is
            // accepted here and the standby does not have it yet.
            Event::Submit {
                submission,
                wait,
                reply,
            } => match self.submit(submission) {
                Ok(mut view) => {
                    let record = &view.record;
                    let files = (record.spec.input_len > 0)
                        .then_some((record.id, FileKind::Input, record.spec.input_len))
                        .into_iter()
                        .collect();
                    let within = if wait {
                        self.ha_patience(REPLY_WITHIN)
                    } else {
                        Duration::ZERO
                    };
                    self.after_within(
                        within,
                        files,
                        Box::new(move |_, confirmed| {
                            view.confirmed = confirmed;
                            let _ = reply.send(Ok(view));
                        }),
                    );
                }
                Err(e) => {
                    let _ = reply.send(Err(e));
                }
            },
            Event::Cancel { number, reply } => match self.cancel(number) {
                Ok((mut view, said)) => self.after_within(
                    self.ha_patience(REPLY_WITHIN),
                    Vec::new(),
                    Box::new(move |_, confirmed| {
                        view.confirmed = confirmed;
                        let _ = reply.send(Ok((view, said)));
                    }),
                ),
                Err(e) => {
                    let _ = reply.send(Err(e));
                }
            },
            Event::List { all, reply } => {
                let _ = reply.send(self.list(all));
            }
            Event::Get { number, reply } => {
                let _ = reply.send(self.get(number));
            }
            Event::Connected {
                node_id,
                link: id,
                name,
                accepts_jobs,
                is_head,
                outbound,
            } => {
                self.away_since.remove(&node_id);
                self.feeds.remove(&node_id);
                // A connection that replaces another: what was the other's
                // is over.
                if self.links.contains_key(&node_id) {
                    self.unlink(node_id);
                }
                self.away_since.remove(&node_id);
                // Its agent may have been started again because someone put
                // right whatever kept it from starting jobs.
                self.forgive(node_id);
                self.links.insert(
                    node_id,
                    Link {
                        id,
                        name,
                        accepts_jobs,
                        outbound,
                    },
                );
                self.ha_connected(node_id, is_head);
            }
            Event::Gone { node_id, link } => {
                if self.links.get(&node_id).is_some_and(|l| l.id == link) {
                    self.ha_disconnected(node_id);
                }
            }
            Event::Disconnected {
                node_id,
                link,
                last_heard,
            } => {
                // Only if it is still that connection: the machine may
                // have connected again already.
                if self.links.get(&node_id).is_some_and(|l| l.id == link) {
                    self.unlink(node_id);
                    // Out of contact since it was last heard from, not
                    // since its connection was given up on.
                    if let (Some(heard), Some(since)) =
                        (last_heard, self.away_since.get_mut(&node_id))
                    {
                        *since = heard.min(*since);
                    }
                    // What was still to be sent on it can go elsewhere.
                    self.schedule();
                }
            }
            Event::FromNode {
                node_id,
                link,
                message,
            } => {
                if self.links.get(&node_id).is_some_and(|l| l.id == link) {
                    self.ha_alive(node_id);
                    if let Some(message) = self.ha_heard(node_id, message) {
                        self.node_said(node_id, message);
                    }
                }
            }
            Event::Heartbeat {
                node_id,
                link,
                held,
            } => {
                if self.links.get(&node_id).is_some_and(|l| l.id == link) {
                    self.ha_alive(node_id);
                    self.reconcile(node_id, link, held);
                    self.schedule();
                }
            }
            Event::Revoked { node_id } => self.revoked(node_id),
            Event::ShutOutLasts { reply } => self.ha_shut_out_lasts(reply),
            Event::AddHead {
                own,
                standby,
                reply,
            } => {
                self.ha_add(own, standby, reply);
            }
            Event::HigherTerm { term, why } => self.ha_higher_term(term, &why),
            Event::Claimed {
                node_id,
                who,
                term,
                reply,
            } => self.ha_claimed(node_id, who, term, reply),
            #[cfg(test)]
            Event::Do(what) => what(self),
        }
    }

    // -----------------------------------------------------------------
    // What the command line asks
    // -----------------------------------------------------------------

    fn submit(&mut self, submission: Submission) -> Result<JobView, Error> {
        let Submission {
            mut spec,
            node,
            retries,
            input_archive,
            service,
            move_after_secs,
        } = submission;
        // The files to send with it, where `clusterd run` left them: how
        // much there is to send is what is there.
        spec.input_len = 0;
        let mut staged = None;
        if let Some(name) = &input_archive {
            // A name and nothing more: what is taken is in that directory.
            let path = staging_dir(&self.data_dir).join(name);
            let plain = Path::new(name)
                .file_name()
                .is_some_and(|only| only == name.as_str());
            let found = match std::fs::symlink_metadata(&path) {
                Ok(meta) if plain && meta.is_file() => meta.len(),
                _ => {
                    return Err(Error::JobRefused(format!(
                        "the files to send with it are not where `clusterd run` should have \
                         put them, in {}",
                        path.display()
                    )))
                }
            };
            if found > 0 {
                spec.input_len = found;
                staged = Some(path);
            }
        }
        if retries > MAX_JOB_RETRIES {
            return Err(Error::JobRefused(format!(
                "a job may be run again at most {MAX_JOB_RETRIES} times"
            )));
        }
        if service && spec.time_limit_secs > 0 {
            return Err(Error::JobRefused(
                "a service runs until it is cancelled, and has no time limit".to_string(),
            ));
        }
        if move_after_secs > 0 {
            if !service && retries == 0 {
                return Err(Error::JobRefused(
                    "only a job that may be run again is moved to another machine: ask for that \
                     with --service or --retry"
                        .to_string(),
                ));
            }
            if Duration::from_secs(move_after_secs) < MIN_MOVE_AFTER {
                return Err(Error::JobRefused(format!(
                    "a job is moved to another machine after {} at the soonest",
                    spoken(MIN_MOVE_AFTER)
                )));
            }
        }
        // As it will be sent, with the variables the head adds to it.
        let mut as_sent = spec.clone();
        as_sent
            .env
            .push((JOB_NUMBER_VAR.to_string(), u64::MAX.to_string()));
        as_sent
            .env
            .push((JOB_RUN_VAR.to_string(), u32::MAX.to_string()));
        as_sent
            .validate()
            .map_err(|reason| Error::JobRefused(reason.to_string()))?;
        if let Some(node) = &node {
            config::validate_node_name(node)
                .map_err(|_| Error::JobRefused(format!("{node:?} cannot be a machine's name")))?;
        }

        let id = Uuid::now_v7();
        // Its files are the job's own, and on disk, before the job is.
        if let Some(staged) = &staged {
            let to = input_archive_path(&self.data_dir, id);
            if let Err(source) = link_into_place(staged, &to) {
                self.tidy(id);
                let e = Error::JobFiles { path: to, source };
                self.was_not_taken(&e);
                return Err(e);
            }
        }
        let again = Again {
            // A service is run again however many times it takes.
            retries: if service { 0 } else { retries },
            service,
            move_after_secs,
        };
        let record = match self
            .store
            .insert(id, &spec, node.as_deref(), again, SystemTime::now())
        {
            Ok(record) => record,
            Err(e) => {
                self.tidy(id);
                return Err(e);
            }
        };
        let number = record.number;
        tracing::info!(
            job_id = %record.id,
            "job {number} submitted: {}",
            record.spec.argv.join(" ")
        );
        self.ha_row(&record, true);
        if staged.is_some() {
            self.ha_file_grew(record.id, FileKind::Input);
        }
        self.numbers.insert(record.id, number);
        self.active.insert(number, Active::new(record));
        self.schedule();
        Ok(self
            .get(number)?
            .expect("a job that was just accepted is known"))
    }

    fn cancel(&mut self, number: u64) -> Result<(JobView, String), Error> {
        let Some(job) = self.active.get(&number) else {
            return match self.get(number)? {
                Some(view) => {
                    let said = format!(
                        "job {number} had already ended ({})",
                        view.record.state.as_str()
                    );
                    Ok((view, said))
                }
                None => Err(Error::NoSuchJob(number)),
            };
        };
        let job_id = job.record.id;
        // Given to a machine and not sent to it yet, it has not left this
        // head: there is nobody to ask.
        let sent = job.given.is_none_or(|given| given.sent);
        let said = match (job.record.state, job.record.node.clone()) {
            (JobState::Starting | JobState::Running, Some((node_id, node_name))) if sent => {
                self.update(number, |job| job.cancel_requested = true)?;
                if self.links.contains_key(&node_id) {
                    self.cancel_after(node_id, job_id);
                    format!("asked {node_name} to stop job {number}")
                } else {
                    // Nobody to ask. The job is over as far as the head
                    // is concerned; the machine is told to stop it when
                    // it next says that it holds it.
                    self.update(number, |job| {
                        given_up(job);
                        job.state = JobState::Cancelled;
                        job.reason = Some(format!(
                            "cancelled while {node_name} was not answering; \
                             whether it ran to its end there is not known"
                        ));
                    })?;
                    format!(
                        "job {number} is cancelled. {node_name} is not answering: it will be \
                         told to stop the job when it comes back"
                    )
                }
            }
            _ => {
                self.update(number, |job| {
                    job.state = JobState::Cancelled;
                    job.finished = Some(SystemTime::now());
                })?;
                format!("job {number} is cancelled; it had not started")
            }
        };
        tracing::info!(%job_id, "{said}");
        let view = self.get(number)?.ok_or(Error::NoSuchJob(number))?;
        self.schedule();
        Ok((view, said))
    }

    fn list(&self, all: bool) -> Result<(Vec<JobView>, bool), Error> {
        let (machines, up) = self.survey();
        let mut records: Vec<JobRecord> = if all {
            self.store.all()?
        } else {
            // One more than is shown, to know whether there are more.
            self.store.recently_over(RECENT_JOBS + 1)?
        };
        // Those that have not ended, as they are in memory: that is
        // where their output is counted.
        records.retain(|record| record.state.is_over());
        let more_ended = !all && records.len() > RECENT_JOBS as usize;
        if !all {
            records.truncate(RECENT_JOBS as usize);
        }
        records.extend(self.active.values().map(|job| job.record.clone()));
        records.sort_by_key(|record| record.number);
        let views = records
            .into_iter()
            .map(|record| self.view(record, &machines, &up))
            .collect();
        Ok((views, more_ended))
    }

    fn get(&self, number: u64) -> Result<Option<JobView>, Error> {
        let record = match self.active.get(&number) {
            Some(job) => Some(job.record.clone()),
            None => self.store.get(number)?,
        };
        let (machines, up) = self.survey();
        Ok(record.map(|record| self.view(record, &machines, &up)))
    }

    fn view(&self, record: JobRecord, machines: &[Machine], up: &HashSet<Uuid>) -> JobView {
        let now = Instant::now();
        let resting_until = self
            .active
            .get(&record.number)
            .filter(|job| job.resting(now))
            .and_then(|job| job.not_before);
        let unsent = self
            .active
            .get(&record.number)
            .is_some_and(|job| job.given.is_some_and(|given| !given.sent));
        let waiting_for = match (record.state, resting_until) {
            (JobState::Queued, Some(at)) => format!(
                "starting again in {}",
                spoken((at - now) + Duration::from_millis(999))
            ),
            (JobState::Queued, None) => match self.active.get(&record.number) {
                Some(job) => describe(scheduler::why_waiting(&job.waiting(now), machines)),
                None => String::new(),
            },
            (JobState::Starting, _) if unsent => self.ha_waiting_for(),
            _ => {
                let job = self.active.get(&record.number);
                job.and_then(|job| job.not_kept.clone()).unwrap_or_default()
            }
        };
        let node_up = record
            .node
            .as_ref()
            .is_some_and(|(node_id, _)| up.contains(node_id));
        JobView {
            record,
            waiting_for,
            node_up,
            confirmed: true,
        }
    }

    // -----------------------------------------------------------------
    // Placing jobs
    // -----------------------------------------------------------------

    /// The machines as they are for placing jobs, and which of them are
    /// answering.
    fn survey(&self) -> (Vec<Machine>, HashSet<Uuid>) {
        let now = Instant::now();
        let statuses = self
            .node_table
            .lock()
            .expect("node table mutex poisoned")
            .snapshot();
        let up = statuses
            .iter()
            .filter(|status| status.up)
            .map(|status| status.node_id)
            .collect();
        let machines = statuses
            .into_iter()
            .map(|status| {
                let here = || {
                    self.active
                        .values()
                        .filter(|job| job.record.state.is_placed())
                        .filter(|job| job.record.node.as_ref().map(|n| n.0) == Some(status.node_id))
                };
                let promised = |services_only: bool| {
                    here()
                        .filter(|job| job.record.service || !services_only)
                        .fold((0u32, 0u64), |(cpus, mem), job| {
                            (
                                cpus.saturating_add(job.record.spec.cpus),
                                mem.saturating_add(job.record.spec.mem_bytes),
                            )
                        })
                };
                let (cpus_promised, mem_promised) = promised(false);
                let (cpus_for_services, mem_for_services) = promised(true);
                // One that could not start jobs is left alone for a while,
                // and then given one job; until that has started, no more.
                let trouble = self
                    .trouble
                    .get(&status.node_id)
                    .filter(|trouble| trouble.times > 0);
                let cannot_start = trouble.filter(|trouble| {
                    trouble.until > now
                        || here().any(|job| {
                            job.record.state == JobState::Starting
                                && job.given.is_some_and(|given| given.turn >= trouble.since)
                        })
                });
                let link = self.links.get(&status.node_id);
                Machine {
                    node_id: status.node_id,
                    // Answering, and reachable: a machine whose last
                    // heartbeat is recent but whose connection has just
                    // closed cannot be given anything.
                    up: status.up && link.is_some(),
                    accepts_jobs: link.is_none_or(|link| link.accepts_jobs),
                    name: status.node_name,
                    cpus: status.cpu_count,
                    mem_total: status.mem_total_bytes,
                    mem_free: status.mem_free_bytes,
                    mem_outside: self.mem_outside.get(&status.node_id).copied(),
                    cpus_promised,
                    mem_promised,
                    cpus_for_services,
                    mem_for_services,
                    cannot_start: cannot_start.map(|trouble| trouble.why.clone()),
                    on_trial: trouble.is_some() && cannot_start.is_none(),
                }
            })
            .collect();
        (machines, up)
    }

    /// Puts back into the queue the jobs that were given to a machine and
    /// have not been sent to it, when the connection they were to go out
    /// on is gone. They never left this head.
    fn take_back_unsent(&mut self) {
        let stranded: Vec<u64> = self
            .active
            .iter()
            .filter(|(_, job)| {
                job.given.is_some_and(|given| {
                    let link = job
                        .record
                        .node
                        .as_ref()
                        .and_then(|(node_id, _)| self.links.get(node_id));
                    !given.sent && link.is_none_or(|link| link.id != given.link)
                })
            })
            .map(|(number, _)| *number)
            .collect();
        let began = Instant::now();
        for numbers in stranded.chunks(CHANGED_AT_ONCE) {
            self.back_into_the_queue(numbers);
            if self.out_of_time(began) {
                break;
            }
        }
    }

    /// Puts jobs that certainly never reached the machine they were given to
    /// back into the queue.
    fn back_into_the_queue(&mut self, numbers: &[u64]) {
        let mut waiting = Vec::new();
        for number in numbers {
            self.drop_held(Key::Assign(*number));
            if let Some(job) = self.active.get(number) {
                let mut job = job.record.clone();
                job.state = JobState::Queued;
                job.node = None;
                waiting.push(job);
            }
        }
        if let Err(e) = self.change_to(&waiting) {
            self.complain(&format!(
                "what was not sent to its machine is not back in the queue yet: {}",
                e.chain()
            ));
        }
    }

    /// Gives every waiting job that now fits somewhere to its machine: the
    /// oldest first, and as many as there is time for in one go.
    fn schedule(&mut self) {
        self.take_back_unsent();
        let now = Instant::now();
        let placed = {
            let waiting: Vec<Waiting<'_>> = self
                .active
                .values()
                .filter(|job| job.record.state == JobState::Queued && !job.resting(now))
                .map(|job| job.waiting(now))
                .collect();
            if waiting.is_empty() {
                return;
            }
            let (mut machines, _) = self.survey();
            scheduler::place(&waiting, &mut machines)
                .into_iter()
                .map(|(job_id, index)| (job_id, machines[index].node_id))
                .collect::<Vec<_>>()
        };
        let began = Instant::now();
        for placed in placed.chunks(CHANGED_AT_ONCE) {
            if let Err(e) = self.assign(placed) {
                self.complain(&format!("no job is given to a machine: {}", e.chain()));
                break;
            }
            if self.out_of_time(began) {
                break;
            }
        }
    }

    /// Gives each of these jobs to this machine.
    fn assign(&mut self, placed: &[(Uuid, Uuid)]) -> Result<(), Error> {
        let given = placed.iter().filter_map(|(job_id, node_id)| {
            let link = self.links.get(node_id)?;
            let mut job = self.active.get(self.numbers.get(job_id)?)?.record.clone();
            job.state = JobState::Starting;
            job.node = Some((*node_id, link.name.clone()));
            Some((job, link.id))
        });
        let (jobs, links): (Vec<JobRecord>, Vec<LinkId>) = given.unzip();
        self.change_to(&jobs)?;
        for (job, link) in jobs.into_iter().zip(links) {
            self.give(job, link);
        }
        Ok(())
    }

    /// Has a job sent to the machine that it has been given to, by `link`.
    fn give(&mut self, record: JobRecord, link: LinkId) {
        let number = record.number;
        // What the head tells a job about itself: its number, and which
        // run of it this is. A job that sets either itself keeps its own.
        let mut spec = record.spec;
        for (name, value) in [
            (JOB_RUN_VAR, record.attempt.to_string()),
            (JOB_NUMBER_VAR, number.to_string()),
        ] {
            if !spec.env.iter().any(|(set, _)| set == name) {
                spec.env.insert(0, (name.to_string(), value));
            }
        }
        let message = Message::JobAssign {
            job_id: record.id,
            spec,
        };
        let turn = self.next_turn;
        self.next_turn += 1;
        if let Some(job) = self.active.get_mut(&number) {
            job.given = Some(Given {
                turn,
                link,
                sent: false,
            });
        }
        // Given out once the standby, if there is one, knows: a standby
        // that took over and thought it still waiting would give it out
        // again.
        self.drop_held(Key::Assign(number));
        self.after_once(
            Key::Assign(number),
            Vec::new(),
            Box::new(move |manager, _| manager.deliver(number, turn, message)),
        );
    }

    /// Sends a job to the machine it was given to, if this is still the
    /// time it was last given to one, and that machine is still on the same
    /// connection.
    fn deliver(&mut self, number: u64, turn: u64, message: Message) {
        let Some(job) = self.active.get(&number) else {
            return;
        };
        let (Some(given), Some((node_id, node_name))) = (job.given, job.record.node.clone()) else {
            return;
        };
        if given.turn != turn || given.sent || job.record.state != JobState::Starting {
            return;
        }
        let job_id = job.record.id;
        let same_link = self
            .links
            .get(&node_id)
            .is_some_and(|link| link.id == given.link);
        if same_link && self.send(node_id, message) {
            if let Some(given) = self
                .active
                .get_mut(&number)
                .and_then(|job| job.given.as_mut())
            {
                given.sent = true;
            }
            tracing::info!(%job_id, "job {number} given to {node_name}");
        } else {
            // It never left this machine, so it is certain that the
            // other never had it: back into the queue.
            self.back_into_the_queue(&[number]);
        }
    }

    // -----------------------------------------------------------------
    // What machines say
    // -----------------------------------------------------------------

    /// Sends `message` to a machine. False if it could not be: the
    /// machine has no connection, or one that has stopped taking
    /// messages — which is then given up on.
    fn send(&mut self, node_id: Uuid, message: Message) -> bool {
        let Some(link) = self.links.get(&node_id) else {
            return false;
        };
        if link.outbound.try_send(message).is_ok() {
            return true;
        }
        tracing::warn!(
            %node_id,
            "the connection to {} is not taking messages; closing it",
            link.name
        );
        // Dropping the queue is what tells the connection to close.
        self.unlink(node_id);
        false
    }

    /// A machine no longer has a connection.
    fn unlink(&mut self, node_id: Uuid) {
        self.feeds.remove(&node_id);
        self.nothing_late_from(node_id);
        if self.links.remove(&node_id).is_some() {
            self.away_since.insert(node_id, Instant::now());
            self.ha_disconnected(node_id);
        }
    }

    /// The number of the job `job_id`, if it has not ended and is on the
    /// machine `node_id`.
    fn placed_on(&self, job_id: Uuid, node_id: Uuid) -> Option<u64> {
        let number = *self.numbers.get(&job_id)?;
        let record = &self.active.get(&number)?.record;
        (record.state.is_placed() && record.node.as_ref().map(|n| n.0) == Some(node_id))
            .then_some(number)
    }

    fn node_said(&mut self, node_id: Uuid, message: Message) {
        match message {
            Message::JobStarted {
                job_id,
                cwd,
                limits_enforced,
            } => match self.placed_on(job_id, node_id) {
                Some(number) => {
                    self.starts_jobs(node_id, number);
                    // A job that has started has all its files, whatever
                    // the machine said of them: the next in line gets its.
                    let fed = self
                        .feeds
                        .get_mut(&node_id)
                        .and_then(|feeds| feeds.remove(&number))
                        .is_some();
                    if fed {
                        self.feed(node_id);
                    }
                    let updated = self.update(number, |job| {
                        if job.state == JobState::Starting {
                            job.state = JobState::Running;
                            job.started = Some(SystemTime::now());
                        }
                        job.cwd = Some(cwd);
                        job.limits_enforced = Some(limits_enforced);
                    });
                    if let Err(e) = updated {
                        self.complain(&format!("job {number}: {}", e.chain()));
                    }
                }
                // Not a job of that machine, or not any more: it is to
                // stop it. Its result is then acknowledged like any other.
                None => self.cancel_after(node_id, job_id),
            },
            Message::JobInputAck { job_id, offset } => self.send_input(node_id, job_id, offset),
            Message::JobOutput {
                job_id,
                offset,
                data,
                no_earlier,
            } => {
                let have = match self.placed_on(job_id, node_id) {
                    Some(number) => self.take_output(number, offset, &data, no_earlier),
                    None => Some(self.take_late_output(node_id, job_id, offset, &data, no_earlier)),
                };
                if let Some(offset) = have {
                    self.send(node_id, Message::JobOutputAck { job_id, offset });
                }
            }
            Message::JobFiles {
                job_id,
                offset,
                data,
            } => {
                let have = match self.placed_on(job_id, node_id) {
                    Some(number) => self.take_files(number, node_id, offset, &data),
                    None => Some(self.take_late_files(node_id, job_id, offset, &data)),
                };
                if let Some(offset) = have {
                    self.send(node_id, Message::JobFilesAck { job_id, offset });
                }
            }
            Message::JobResult { job_id, result } => {
                let recorded = match self.placed_on(job_id, node_id) {
                    Some(number) => self.take_result(number, &result),
                    None => self.take_rest(node_id, job_id, &result),
                };
                match recorded {
                    // The machine forgets the job once told: the standby,
                    // if there is one, is to have its end first, with all
                    // it wrote and left.
                    Ok(true) => {
                        let files = if self.ha_on() {
                            [FileKind::Output, FileKind::Files]
                                .map(|kind| (job_id, kind, self.length_of(job_id, kind)))
                                .into_iter()
                                .filter(|(_, _, len)| *len > 0)
                                .collect()
                        } else {
                            Vec::new()
                        };
                        self.after_once(
                            Key::ResultAck(node_id, job_id),
                            files,
                            Box::new(move |manager, _| {
                                manager.send(node_id, Message::JobResultAck { job_id });
                            }),
                        );
                    }
                    // Not all of what the job wrote or left is here, or
                    // the result could not be written down: the machine
                    // is told where each stands, and tries again from
                    // there.
                    Ok(false) | Err(_) => {
                        if let Err(e) = &recorded {
                            self.was_not_taken(e);
                            self.complain(&format!(
                                "could not record how {job_id} ended: {}",
                                e.chain()
                            ));
                        }
                        let record = self
                            .numbers
                            .get(&job_id)
                            .and_then(|number| self.active.get(number))
                            .map(|job| &job.record);
                        // Only a job that leaves files has any to speak of.
                        let (output, files) = match record {
                            Some(job) => {
                                let files = job.spec.collect.then_some(job.files_bytes);
                                (job.output_bytes, files)
                            }
                            None => {
                                let leaves = |rest: &Rest| rest.files_len > 0;
                                let files = self.late.get(&job_id).is_some_and(leaves);
                                (
                                    self.length_of(job_id, FileKind::Output),
                                    files.then(|| self.length_of(job_id, FileKind::Files)),
                                )
                            }
                        };
                        self.send(
                            node_id,
                            Message::JobOutputAck {
                                job_id,
                                offset: output,
                            },
                        );
                        if let Some(offset) = files {
                            self.send(node_id, Message::JobFilesAck { job_id, offset });
                        }
                    }
                }
                self.schedule();
            }
            // Nothing else a machine says is about jobs.
            _ => {}
        }
    }

    /// A machine says how much it has of the files that go with a job: it
    /// is sent what follows.
    fn send_input(&mut self, node_id: Uuid, job_id: Uuid, offset: u64) {
        // Not a job of that machine: the list of what it holds, in its
        // next heartbeat, settles that.
        let Some(number) = self.placed_on(job_id, node_id) else {
            return;
        };
        let feed = self
            .feeds
            .entry(node_id)
            .or_default()
            .entry(number)
            .or_insert(Feed {
                job_id,
                acked: offset,
                sent: offset,
            });
        if feed.job_id == job_id && offset > feed.acked {
            feed.acked = offset;
            feed.sent = feed.sent.max(offset);
        } else {
            // It is where it said it was before, or this is another run
            // of the job: what was sent beyond that point did not
            // arrive, or was not kept, and is sent again.
            *feed = Feed {
                job_id,
                acked: offset,
                sent: offset,
            };
        }
        self.feed(node_id);
    }

    /// Sends the machine `node_id` more of the files of the oldest job it
    /// is waiting for them for, as far as the window allows.
    fn feed(&mut self, node_id: Uuid) {
        loop {
            let Some(feeds) = self.feeds.get_mut(&node_id) else {
                return;
            };
            let Some((&number, feed)) = feeds.iter_mut().next() else {
                self.feeds.remove(&node_id);
                return;
            };
            // How long they are, if this is still the job that machine
            // is to run.
            let input_len = self
                .active
                .get(&number)
                .map(|job| &job.record)
                .filter(|record| {
                    record.id == feed.job_id
                        && record.state.is_placed()
                        && record.node.as_ref().map(|n| n.0) == Some(node_id)
                })
                .map(|record| record.spec.input_len);
            let Some(input_len) = input_len.filter(|len| feed.acked < *len) else {
                // Not its job any more, or it has all of them: the next.
                feeds.remove(&number);
                continue;
            };
            if feed.sent >= input_len || feed.sent - feed.acked >= INPUT_WINDOW {
                // All that may be on its way is.
                return;
            }

            let (job_id, offset) = (feed.job_id, feed.sent);
            let path = input_archive_path(&self.data_dir, job_id);
            let piece = File::open(&path).and_then(|mut file| {
                file.seek(SeekFrom::Start(offset))?;
                let mut data = Vec::with_capacity(MAX_JOB_OUTPUT_CHUNK);
                file.take(MAX_JOB_OUTPUT_CHUNK as u64)
                    .read_to_end(&mut data)?;
                Ok(data)
            });
            match piece {
                Ok(data) if !data.is_empty() => {
                    feed.sent = offset + data.len() as u64;
                    let message = Message::JobInput {
                        job_id,
                        offset,
                        data,
                    };
                    if !self.send(node_id, message) {
                        return;
                    }
                }
                // Gone, or shorter than it was when the job was accepted.
                unreadable => {
                    tracing::error!(
                        %job_id,
                        "the files to send with job {number} cannot be read from {}: \
                         {unreadable:?}",
                        path.display()
                    );
                    feeds.remove(&number);
                    self.cancel_after(node_id, job_id);
                    self.end(number, |job| {
                        job.state = JobState::Failed;
                        job.reason = Some(
                            "the files that were to be sent with it are no longer on the head"
                                .to_string(),
                        );
                    });
                }
            }
        }
    }

    /// Adds a piece to what the head has of a job's output. Returns how
    /// much of it the head then has, which is what the machine that runs the
    /// job is told; `None` if there is no such job.
    fn take_output(
        &mut self,
        number: u64,
        offset: u64,
        data: &[u8],
        no_earlier: bool,
    ) -> Option<u64> {
        let record = &self.active.get(&number)?.record;
        let (job_id, most) = (record.id, record.spec.max_output_bytes);
        let added = self.add_output(number, job_id, most, offset, data, no_earlier);
        let record = &mut self.active.get_mut(&number)?.record;
        if let Some(here) = added {
            record.output_bytes = here.end;
            record.output_truncated = here.start > 0;
        }
        Some(record.output_bytes)
    }

    /// Adds a piece to what is here of what the run `job_id` of the job
    /// `number` printed, of which `most` is kept. Returns what is here then,
    /// if that can be told.
    fn add_output(
        &mut self,
        number: u64,
        job_id: Uuid,
        most: u64,
        offset: u64,
        data: &[u8],
        no_earlier: bool,
    ) -> Option<Range<u64>> {
        let output = self.outputs.of(job_id, || {
            let kept = log(&self.logs_dir, job_id);
            Keeping::open(kept, most)
        });
        let output = match output {
            Ok(output) => output,
            Err(source) => {
                // Nor can it be told what is here already.
                let path = log(&self.logs_dir, job_id).path().to_path_buf();
                self.piece_refused(number, job_id, Error::JobLog { path, source });
                return None;
            }
        };
        let had = output.range();
        let added = if offset <= had.end {
            // What is here already is skipped; the rest is new.
            let known = usize::try_from(had.end - offset).unwrap_or(usize::MAX);
            output.add(data.get(known..).unwrap_or_default())
        } else if no_earlier {
            // What lies between is not to be had any more.
            output.go_on_from(offset).and_then(|()| output.add(data))
        } else {
            // Something is missing in between: the machine is to send from
            // where the head is.
            Ok(())
        };
        let added = added.and_then(|()| output.settle());
        let has = output.range();
        if let Err(source) = added {
            // Nothing gained; the machine tries again shortly.
            let path = output.kept().path().to_path_buf();
            self.piece_refused(number, job_id, Error::JobLog { path, source });
        } else if has != had {
            self.piece_kept(number);
        }
        if has != had {
            self.ha_file_grew(job_id, FileKind::Output);
        }
        Some(has)
    }

    /// The same for the archive of the files a job left; `None` also if the
    /// job was ended because of it.
    fn take_files(&mut self, number: u64, node_id: Uuid, offset: u64, data: &[u8]) -> Option<u64> {
        let record = &self.active.get(&number)?.record;
        let (job_id, have) = (record.id, record.files_bytes);
        let end = offset.saturating_add(data.len() as u64);
        if offset <= have && end > record.spec.max_files_bytes {
            // A machine that plays by the rules stops at the limit it
            // was given. This one would fill the head's disk.
            let node_name = record.node.as_ref().map_or("?", |n| &n.1).to_string();
            self.cancel_after(node_id, job_id);
            self.end(number, |job| {
                job.state = JobState::Failed;
                job.reason = Some(format!(
                    "{node_name} sent more files than the job was allowed to leave"
                ));
            });
            return None;
        }
        let have = self.add_files(number, job_id, have, offset, data);
        self.active.get_mut(&number)?.record.files_bytes = have;
        Some(have)
    }

    /// Adds a piece to the archive of the files that the run `job_id` of the
    /// job `number` left, of which `have` bytes are here. Returns how many are
    /// then.
    fn add_files(&mut self, number: u64, job_id: Uuid, have: u64, offset: u64, data: &[u8]) -> u64 {
        // Further on than what is here: something is missing in between,
        // and the machine is to send from where the head is.
        if offset > have {
            return have;
        }
        // What is here already is skipped; the rest is new.
        let new = data.get((have - offset) as usize..).unwrap_or_default();
        if new.is_empty() {
            return have;
        }
        let path = files_part_path(&self.data_dir, job_id);
        let archive = self.archives.of(job_id, || {
            let dir = path.parent().map_or(Ok(()), config::create_private_dir);
            dir.map(|()| Arriving::at(&path))
        });
        if let Err(source) = archive.and_then(|archive| archive.add(have, new)) {
            // Nothing gained; the machine tries again shortly.
            self.piece_refused(number, job_id, Error::JobFiles { path, source });
            return have;
        }
        self.piece_kept(number);
        self.ha_file_grew(job_id, FileKind::Files);
        have + new.len() as u64
    }

    /// The disk of this head did not take a piece of what the run `job_id` of
    /// the job `number` printed or left.
    fn piece_refused(&mut self, number: u64, job_id: Uuid, e: Error) {
        self.complain(&format!("job {number}: {}", e.chain()));
        self.was_not_taken(&e);
        let what = match e {
            Error::JobLog { .. } => "its output",
            _ => "the files it left",
        };
        let why = self.not_taken.as_ref().map(|it| &it.why);
        let note = why.map(|why| format!("{what} cannot be kept: {why}"));
        // It may be the run before that has something to come.
        let job = self.active.get_mut(&number);
        if let Some(job) = job.filter(|job| job.record.id == job_id) {
            job.not_kept = note;
        }
    }

    /// It took a piece of what the job `number` printed or left.
    fn piece_kept(&mut self, number: u64) {
        if let Some(job) = self.active.get_mut(&number) {
            job.not_kept = None;
        }
    }

    /// If this is about a file that the disk of this head did not take: whether
    /// it takes any is found out at the next tick (see
    /// [`Manager::disk_refuses`]).
    fn was_not_taken(&mut self, e: &Error) {
        let (dir, why) = match e {
            Error::JobLog { source, .. } => (self.logs_dir.to_path_buf(), source),
            Error::JobFiles { source, .. } => (config::job_files_dir(&self.data_dir), source),
            _ => return,
        };
        let why = why.to_string();
        self.not_taken = Some(NotTaken { dir, why });
    }

    /// Whether the disk of this head refuses what it has to keep: the record of
    /// the jobs, or what they are sent, print and leave. If it has refused
    /// something, that is tried once more. It may be over; or it had to do with
    /// one file. `clusterd status` says so for as long as it is so.
    ///
    /// A full disk may well refuse the one and not the other: the record is
    /// written over in place, and takes no room.
    pub(super) fn disk_refuses(&mut self) -> bool {
        let record = self.store.refused() && !self.store.can_write();
        let taken = |it: &NotTaken| takes_files(&it.dir).is_ok();
        self.not_taken.take_if(|it| taken(it));
        let trouble = if record {
            Some("cannot record anything, for its disk refuses it".to_string())
        } else {
            self.not_taken.as_ref().map(|it| {
                format!(
                    "cannot keep what jobs print and leave, and they do not end until it can: {}",
                    it.why
                )
            })
        };
        let refuses = trouble.is_some();
        if trouble != self.disk_trouble {
            self.disk_trouble = trouble;
            self.show_trouble(self.me);
        }
        refuses
    }

    /// Logs what went wrong with something that is tried again: at once, and
    /// then now and then.
    fn complain(&self, what: &str) {
        if let Some(again) = self.complaints.borrow_mut().is_due(what) {
            tracing::error!("{what}{again}");
        }
    }

    /// How much is here of what the run `job_id` of a job printed or left.
    fn length_of(&self, job_id: Uuid, kind: FileKind) -> u64 {
        length_of(&self.data_dir, job_id, kind)
    }

    /// A machine says how a run of a job ended that is over already, as far as
    /// the record goes. It says so until it hears that this is known, and
    /// keeps what the job printed and left for as long. `Ok(false)` if that is
    /// not all here, and is to be sent.
    ///
    /// That is so when this head has taken over. That a job is over is with a
    /// standby at once; what it printed may be a great deal, and on its way
    /// still when the head in charge is lost. (Of the run before, all is
    /// wanted that the machine has, also if it was given up on.)
    fn take_rest(
        &mut self,
        node_id: Uuid,
        job_id: Uuid,
        result: &JobResult,
    ) -> Result<bool, Error> {
        let on_it = |job: &JobRecord| job.node.as_ref().is_some_and(|(on, _)| *on == node_id);
        let (job, output_len, files_len) = match self.store.by_id(job_id)? {
            Some(job) if job.state.is_over() && on_it(&job) => {
                let (output_len, files_len) = (job.output_bytes, job.files_bytes);
                (Some(job), output_len, files_len)
            }
            // Another machine has it now.
            Some(_) => (None, 0, 0),
            None => (self.with_run_before(job_id)?, u64::MAX, 0),
        };
        let Some(mut job) = job else {
            // That, or it is forgotten here, or was two runs ago.
            self.nothing_late(job_id);
            return Ok(true);
        };
        // It may no longer be able to read all it had.
        let output_len = output_len.min(result.output_len);
        let files_len = files_len.min(result.files_len);
        let part = files_part_path(&self.data_dir, job_id);
        let whole = files_archive_path(&self.data_dir, job_id);
        if written_before(&part, self.booted) {
            let _ = std::fs::remove_file(&part);
        }
        let number = job.number;
        let output = log(&self.logs_dir, job_id);
        let here = output.range().map_err(|source| Error::JobLog {
            path: output.path().to_path_buf(),
            source,
        })?;
        if here.end < output_len
            || (!whole.exists() && self.length_of(job_id, FileKind::Files) < files_len)
        {
            let rest = Rest {
                number,
                node_id,
                max_output_bytes: job.spec.max_output_bytes,
                files_len,
            };
            if self.late.insert(job_id, rest).is_none() {
                tracing::info!(
                    %job_id,
                    "job {number}: not all that it printed and left is here; the machine that \
                     ran it sends the rest"
                );
            }
            return Ok(false);
        }
        if self.late.contains_key(&job_id) {
            self.sync(job_id)?;
        }
        self.name_files(job_id, files_len)?;
        // The record is not to speak of more than there is to be had.
        let no_output = here.end < job.output_bytes;
        let no_files = job.files_bytes > 0 && !whole.exists();
        if job.id == job_id && (no_output || no_files) {
            if no_output {
                job.output_bytes = here.end;
                job.output_truncated = true;
            }
            if no_files {
                job.files_bytes = 0;
                job.files_note = result.files_note.clone();
            }
            self.store.save(&job)?;
            self.ha_row(&job, false);
        }
        if self.nothing_late(job_id) {
            self.tidy(job_id);
            tracing::info!(%job_id, "job {number}: all that it printed and left is here now");
        }
        Ok(true)
    }

    /// The job of which `run` was the run before the present one.
    fn with_run_before(&self, run: Uuid) -> Result<Option<JobRecord>, Error> {
        let mut active = self.active.values().map(|job| &job.record);
        match active.find(|job| job.previous_id == Some(run)) {
            Some(job) => Ok(Some(job.clone())),
            None => self.store.by_previous_id(run),
        }
    }

    /// Takes a piece of what a run that is over printed: see
    /// [`Manager::take_rest`]. Returns how much of it is here, as the machine
    /// is to be told.
    fn take_late_output(
        &mut self,
        node_id: Uuid,
        job_id: Uuid,
        offset: u64,
        data: &[u8],
        no_earlier: bool,
    ) -> u64 {
        match self.late.get(&job_id) {
            Some(rest) if rest.node_id == node_id => {
                let (number, most) = (rest.number, rest.max_output_bytes);
                self.add_output(number, job_id, most, offset, data, no_earlier)
                    .map_or(0, |here| here.end)
            }
            // Something nobody is waiting for: let the machine get on to the
            // result, which ends the matter.
            _ => offset.saturating_add(data.len() as u64),
        }
    }

    /// The same for the archive of the files it left.
    fn take_late_files(&mut self, node_id: Uuid, job_id: Uuid, offset: u64, data: &[u8]) -> u64 {
        let end = offset.saturating_add(data.len() as u64);
        match self.late.get(&job_id) {
            Some(rest) if rest.node_id == node_id => {
                let have = self.length_of(job_id, FileKind::Files);
                // More than there is, by its own account.
                if end > rest.files_len {
                    return have;
                }
                self.add_files(rest.number, job_id, have, offset, data)
            }
            _ => end,
        }
    }

    /// Nothing more is to come of the run `job_id`. False if nothing was.
    fn nothing_late(&mut self, job_id: Uuid) -> bool {
        let was = self.late.remove(&job_id).is_some();
        if was {
            self.outputs.done_with(&job_id);
            self.archives.done_with(&job_id);
        }
        was
    }

    /// Nor of any that the machine `node_id` has: not before it says again
    /// how each of them ended.
    fn nothing_late_from(&mut self, node_id: Uuid) {
        let late = self.late.iter().filter(|(_, rest)| rest.node_id == node_id);
        let late: Vec<Uuid> = late.map(|(job_id, _)| *job_id).collect();
        for job_id in late {
            self.nothing_late(job_id);
            self.ha_lacks(job_id);
        }
    }

    /// Has what the head holds of what a job wrote and left put on disk.
    fn sync(&self, job_id: Uuid) -> Result<(), Error> {
        let output = log(&self.logs_dir, job_id);
        let mut files = output.files().map_err(|source| Error::JobLog {
            path: output.path().to_path_buf(),
            source,
        })?;
        files.push(files_part_path(&self.data_dir, job_id));
        settle_files(&files).map_err(|(path, source)| Error::JobFiles { path, source })
    }

    /// The archive of the files a job left takes its name now that it is
    /// whole: `len` bytes, of which none are if it left none. (Unless it has
    /// it already: a result that could not be recorded the first time is sent
    /// again.)
    fn name_files(&self, job_id: Uuid, len: u64) -> Result<(), Error> {
        let whole = files_archive_path(&self.data_dir, job_id);
        if len == 0 || whole.exists() {
            return Ok(());
        }
        let part = files_part_path(&self.data_dir, job_id);
        let named = OpenOptions::new()
            .write(true)
            .open(&part)
            // Exactly as long as the machine that ran the job says it is.
            .and_then(|file| {
                file.set_len(len)?;
                file.sync_all()
            })
            .and_then(|()| std::fs::rename(&part, &whole))
            .and_then(|()| whole.parent().map_or(Ok(()), sync_dir));
        named.map_err(|source| Error::JobFiles {
            path: whole,
            source,
        })
    }

    /// Records how a job ended. `Ok(false)` if the head does not have all
    /// of its output and of the files it left yet, in which case nothing
    /// is recorded.
    fn take_result(&mut self, number: u64, result: &JobResult) -> Result<bool, Error> {
        let Some(job) = self.active.get(&number) else {
            return Ok(true);
        };
        if job.record.output_bytes < result.output_len || job.record.files_bytes < result.files_len
        {
            return Ok(false);
        }
        // Its machine never started it: another may as well. (One that has
        // said that it did, or sent something the job wrote, is not
        // believed.)
        let never_started = job.record.state == JobState::Starting
            && job.record.output_bytes == 0
            && job.record.files_bytes == 0;
        if result.refused && never_started {
            let why = match &result.outcome {
                JobOutcome::Failed(reason) => reason.clone(),
                _ => "no reason given".to_string(),
            };
            return self.handed_back(number, &why).map(|()| true);
        }
        let job_id = job.record.id;
        if let (Some((node_id, _)), false) = (job.record.node.clone(), result.lost) {
            self.starts_jobs(node_id, number);
        }
        // What it wrote first: the machine that ran it forgets it once this
        // is written down, and the row that says that the job is over must not
        // be on disk before what it speaks of.
        self.sync(job_id)?;
        let ran = Duration::from_millis(result.wall_time_ms);
        let Some(job) = self.active.get(&number) else {
            return Ok(true);
        };
        // It did not end by itself, and may be run again: then it is.
        if result.lost && job.record.may_run_again() {
            let why = match &result.outcome {
                JobOutcome::Failed(reason) => reason.clone(),
                _ => "nobody saw it end".to_string(),
            };
            return self
                .run_again_after(number, &format!("was lost: {why}"), ran, true)
                .map(|()| true);
        }
        // A service that ended is started again, unless it ended because
        // someone asked it to.
        if job.record.service && !result.cancelled && !job.record.cancel_requested {
            return self
                .run_again_after(number, &how_it_ended(result), ran, false)
                .map(|()| true);
        }

        self.name_files(job_id, result.files_len)?;
        let record = self.update(number, |job| {
            // Nobody saw it end, and it was to be stopped: on a machine whose
            // disk takes nothing any more it can be, and that not be written
            // down.
            let stopped = result.cancelled || (result.lost && job.cancel_requested);
            job.state = if stopped {
                JobState::Cancelled
            } else if result.outcome == JobOutcome::Exited(0) && !result.timed_out {
                JobState::Done
            } else {
                JobState::Failed
            };
            job.finished = Some(SystemTime::now());
            match &result.outcome {
                JobOutcome::Exited(code) => job.exit_code = Some(*code),
                JobOutcome::Signaled(signal) => job.signal = Some(*signal),
                JobOutcome::Failed(reason) => job.reason = Some(reason.clone()),
            }
            job.out_of_memory = result.out_of_memory;
            // Here or there: it says whether there is more to be had.
            job.output_truncated |= result.output_truncated;
            job.peak_mem_bytes = result.peak_mem_bytes;
            job.cpu_time_ms = result.cpu_time_ms;
            job.wall_time_ms = Some(result.wall_time_ms);
            job.files_bytes = result.files_len;
            job.files_note = result.files_note.clone();
            job.timed_out = result.timed_out;
        })?;
        tracing::info!(
            job_id = %record.id,
            "job {number} ended on {}: {}",
            record.node.as_ref().map_or("?", |n| &n.1),
            record.state.as_str()
        );
        Ok(true)
    }

    /// A machine says that it did not start a job it was given: the job goes
    /// back into the queue, and is not given to that machine for a while.
    /// (See [`Trouble`] for when nothing else is, either.)
    fn handed_back(&mut self, number: u64, why: &str) -> Result<(), Error> {
        let Some(job) = self.active.get(&number) else {
            return Ok(());
        };
        let Some((node_id, node_name)) = job.record.node.clone() else {
            return Ok(());
        };
        // Someone asked for it to be stopped meanwhile, and nothing of it
        // ever ran.
        let cancelled = job.record.cancel_requested;
        self.update(number, |job| {
            job.node = None;
            if cancelled {
                job.state = JobState::Cancelled;
                job.finished = Some(SystemTime::now());
            } else {
                job.state = JobState::Queued;
            }
        })?;
        tracing::warn!(
            "job {number} was not started: {node_name} could not ({why}); {}",
            if cancelled {
                "it is cancelled"
            } else {
                "it is back in the queue"
            }
        );
        self.feed(node_id);

        let now = Instant::now();
        if let Some(job) = self.active.get_mut(&number) {
            let times = match job.handed_back.iter().position(|b| b.node_id == node_id) {
                Some(at) => job.handed_back.swap_remove(at).times + 1,
                None => 1,
            };
            job.handed_back.push(HandedBack {
                node_id,
                why: why.to_string(),
                times,
                until: now + left_alone(times),
            });
        }
        let since = self.next_turn;
        let first = Trouble {
            why: why.to_string(),
            number,
            times: 0,
            until: now,
            since,
        };
        match self.trouble.entry(node_id) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(first);
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                let trouble = entry.get_mut();
                let another = trouble.times > 0 || trouble.number != number;
                trouble.why = why.to_string();
                trouble.number = number;
                // What it was given before it was last left alone says no
                // more than that did.
                if another && trouble.until <= now {
                    trouble.times += 1;
                    trouble.until = now + left_alone(trouble.times);
                    trouble.since = since;
                    tracing::warn!(
                        "{node_name} is given no jobs for {}: it could not start the last ones",
                        spoken(left_alone(trouble.times))
                    );
                }
            }
        }
        self.show_trouble(node_id);
        Ok(())
    }

    /// The machine `node_id` has started the job `number`, or has at least
    /// run it: whatever kept it from starting jobs is over — if it was given
    /// this one since.
    fn starts_jobs(&mut self, node_id: Uuid, number: u64) {
        let turn = self
            .active
            .get(&number)
            .and_then(|job| job.given)
            .map(|given| given.turn);
        let over = self.trouble.get(&node_id).is_some_and(|trouble| {
            trouble.times == 0 || turn.is_some_and(|turn| turn >= trouble.since)
        });
        if over {
            self.trouble.remove(&node_id);
            self.show_trouble(node_id);
        } else if let Some(trouble) = self.trouble.get_mut(&node_id) {
            // An earlier one. But where one has started there may be room
            // for another when it ends, which is worth a try.
            trouble.until = trouble.until.min(Instant::now() + left_alone(1));
        }
    }

    /// Nothing is held against the machine `node_id` any more for not having
    /// started jobs.
    fn forgive(&mut self, node_id: Uuid) {
        self.trouble.remove(&node_id);
        for job in self.active.values_mut() {
            job.handed_back.retain(|back| back.node_id != node_id);
        }
        self.show_trouble(node_id);
    }

    /// Has `clusterd status` show what keeps a machine from starting jobs, and
    /// this one from being the head that it should be.
    fn show_trouble(&self, node_id: Uuid) {
        let trouble = self.trouble.get(&node_id);
        let starts_none = trouble.filter(|trouble| trouble.times > 0).map(|trouble| {
            format!(
                "could not start the last jobs it was given: {}",
                trouble.why
            )
        });
        let keeps_none = self.disk_trouble.clone().filter(|_| node_id == self.me);
        let problem = match (keeps_none, starts_none) {
            (Some(keeps_none), Some(starts_none)) => {
                Some(format!("{keeps_none}; it {starts_none}"))
            }
            (keeps_none, starts_none) => keeps_none.or(starts_none),
        };
        self.node_table
            .lock()
            .expect("node table mutex poisoned")
            .set_problem(node_id, problem);
    }

    /// Compares what a machine says it holds with what the head thinks
    /// it holds, and settles every difference.
    fn reconcile(&mut self, node_id: Uuid, link: LinkId, held: Vec<Uuid>) {
        let held: HashSet<Uuid> = held.into_iter().collect();
        let here: Vec<(u64, Uuid, JobState, bool, Option<Given>)> = self
            .active
            .values()
            .filter(|job| job.record.node.as_ref().map(|n| n.0) == Some(node_id))
            .map(|job| {
                (
                    job.record.number,
                    job.record.id,
                    job.record.state,
                    job.record.cancel_requested,
                    job.given,
                )
            })
            .collect();
        let node_name = self
            .links
            .get(&node_id)
            .map_or_else(|| "the machine".to_string(), |link| link.name.clone());

        let began = Instant::now();
        for &(number, job_id, state, cancel_requested, given) in &here {
            match (state, held.contains(&job_id)) {
                // Given to the machine on an earlier connection, and the
                // machine does not have it: it never arrived. (Given on
                // this connection, it may simply not have arrived *yet*, or
                // not have been sent.)
                (JobState::Starting, false) if given.is_none_or(|given| given.link != link) => {
                    tracing::warn!(
                        %job_id,
                        "job {number} never reached {node_name}; back into the queue"
                    );
                    self.back_into_the_queue(&[number]);
                }
                // The machine said it was running it, and no longer
                // knows it. It keeps a job until the head has its
                // result, so this is a machine that lost its records.
                (JobState::Running, false) => {
                    tracing::warn!(%job_id, "job {number} is lost: {node_name} no longer has it");
                    self.lose(
                        number,
                        &format!(
                            "{node_name} no longer knows this job: its records of it were lost"
                        ),
                    );
                }
                // Asked to be stopped, and still there: say it again, in
                // case it was not heard.
                (_, true) if cancel_requested => self.cancel_after(node_id, job_id),
                _ => {}
            }
            // The next heartbeat says the same of the rest.
            if self.out_of_time(began) {
                break;
            }
        }

        // What the machine holds and should not: stop it. It answers
        // with a result, which is acknowledged, and then it is gone.
        // (Unless that is on its way, or waits for the rest of what the job
        // wrote.)
        for job_id in &held {
            if self.placed_on(*job_id, node_id).is_none() && !self.late.contains_key(job_id) {
                self.cancel_after(node_id, *job_id);
            }
        }

        // A machine with no jobs shows what else is using it.
        let idle = held.is_empty()
            && !self
                .active
                .values()
                .any(|job| job.record.node.as_ref().map(|n| n.0) == Some(node_id));
        if idle {
            let statuses = self
                .node_table
                .lock()
                .expect("node table mutex poisoned")
                .snapshot();
            if let Some(status) = statuses.iter().find(|s| s.node_id == node_id) {
                self.mem_outside.insert(
                    node_id,
                    status.mem_total_bytes.saturating_sub(status.mem_free_bytes),
                );
            }
        }
    }

    fn revoked(&mut self, node_id: Uuid) {
        let here: Vec<(u64, Uuid)> = self
            .active
            .values()
            .filter(|job| job.record.node.as_ref().map(|n| n.0) == Some(node_id))
            .map(|job| (job.record.number, job.record.id))
            .collect();
        // A machine that is merely retired does as it is told; one that
        // is not was shut out for that reason.
        for (_, job_id) in &here {
            self.cancel_after(node_id, *job_id);
        }
        // Nothing more is given to it: not the jobs it just lost, if
        // they are run again.
        if self.links.remove(&node_id).is_some() {
            self.ha_disconnected(node_id);
        }
        self.ha_revoked(node_id);
        self.feeds.remove(&node_id);
        self.nothing_late_from(node_id);
        self.mem_outside.remove(&node_id);
        self.away_since.remove(&node_id);
        self.forgive(node_id);
        for (number, _) in here {
            self.lose(
                number,
                "the machine it was on was shut out of the cluster (revoked)",
            );
        }
        self.schedule();
    }

    /// Jobs that may be run again, on a machine that has had no
    /// connection to the head for long enough, are. Whoever submitted
    /// them said that running them twice does no harm — which is what
    /// this risks, if the machine is only cut off and not down. Jobs
    /// that were not submitted so stay where they are.
    ///
    /// Not before what waited to be heard first when its time was up has been:
    /// the machine may have been back by then, and that be part of it. This
    /// head waits for its own disk, for as long as that takes, before it hears
    /// anything. It is heard turn by turn, like anything else, for there may be
    /// a great deal of it.
    fn give_up_on_absent(&mut self) {
        self.more_to_do = false;
        let waiting = self.waiting_to_be_heard();
        let before = std::mem::take(&mut self.given_up_after);
        let mut now = Vec::new();
        for (number, why) in self.absent() {
            let after = before.get(&number).copied();
            let after = after.unwrap_or(self.heard + waiting);
            if waiting > 0 && after > self.heard {
                self.given_up_after.insert(number, after);
            } else {
                now.push((number, why));
            }
        }
        let began = Instant::now();
        let mut now = now.chunks(CHANGED_AT_ONCE);
        for jobs in now.by_ref() {
            if let Err(e) = self.run_all_again(jobs, Duration::ZERO) {
                self.was_not_taken(&e);
                self.complain(&format!(
                    "the jobs of a machine that is gone are not in the queue yet: {}",
                    e.chain()
                ));
            }
            if self.out_of_time(began) {
                break;
            }
        }
        // The rest is next, whatever comes meanwhile.
        let rest = now.flatten().map(|(number, _)| (*number, self.heard));
        self.given_up_after.extend(rest);
        self.schedule();
    }

    /// How many events wait to be heard first, or will in a moment. Whoever
    /// finds the queue full waits for room in it; how many do, it does not say,
    /// and as many again are counted for them.
    fn waiting_to_be_heard(&self) -> u64 {
        let all = self.first.max_capacity();
        // What has been given to someone who waited for it is not free, if it
        // is empty still.
        let waiting = match self.first.capacity() {
            0 => 2 * all,
            free => all - free,
        };
        waiting as u64
    }

    /// The jobs to be moved because their machine has been away for as long
    /// as they allow, and what to say of each.
    fn absent(&self) -> Vec<(u64, String)> {
        self.active
            .values()
            .filter(|job| job.record.state.is_placed() && job.record.may_run_again())
            .filter_map(|job| {
                let (node_id, name) = job.record.node.as_ref()?;
                let since = *self.away_since.get(node_id)?;
                let away_for = since.elapsed().saturating_sub(self.silence.after(since));
                let after = self.lost_after.unwrap_or_else(|| job.record.move_after());
                (!self.links.contains_key(node_id) && away_for >= after).then(|| {
                    let why = format!(
                        "was lost: {name} did not answer for {}",
                        spoken(job.record.move_after())
                    );
                    (job.record.number, why)
                })
            })
            .collect()
    }

    // -----------------------------------------------------------------
    // Changing a job
    // -----------------------------------------------------------------

    /// Changes a job that has not ended. The change is made to a copy,
    /// the copy is written to the database, and only then does it take
    /// the place of what is in memory — so that memory never runs ahead
    /// of what a restarted head would find. A job that the change ends
    /// is no longer kept in memory. One that is as it was before is not
    /// written again: every machine that connects names all the jobs it
    /// runs, and right after a takeover each of them would be one more wait
    /// for the disk before this head gets on with anything.
    fn update(
        &mut self,
        number: u64,
        change: impl FnOnce(&mut JobRecord),
    ) -> Result<JobRecord, Error> {
        let job = self.active.get(&number).ok_or(Error::NoSuchJob(number))?;
        let mut changed = job.record.clone();
        change(&mut changed);
        self.change_to(std::slice::from_ref(&changed))?;
        Ok(changed)
    }

    /// Has these jobs, none of which has ended, be like this: all of it is
    /// written down together, with one wait for the disk, or none of it is, and
    /// then nothing has changed. See [`Manager::update`].
    fn change_to(&mut self, jobs: &[JobRecord]) -> Result<(), Error> {
        let differs = |job: &&JobRecord| {
            let now = self.active.get(&job.number);
            now.is_some_and(|now| now.record != **job)
        };
        let jobs: Vec<&JobRecord> = jobs.iter().filter(differs).collect();
        if jobs.is_empty() {
            return Ok(());
        }
        // There may be more of that on one occasion, each a thing of its own.
        self.working.begins();
        self.slow_disk.wait();
        match jobs[..] {
            [job] => self.store.save(job)?,
            _ => {
                let save_all = || jobs.iter().try_for_each(|job| self.store.save(job));
                self.store.in_transaction(save_all)?;
            }
        }
        for job in jobs {
            self.is_now(job);
        }
        Ok(())
    }

    /// A job was written down like this.
    fn is_now(&mut self, changed: &JobRecord) {
        let number = changed.number;
        let Some(job) = self.active.get_mut(&number) else {
            return;
        };
        let before = job.record.id;
        if !changed.state.is_over() {
            if !changed.state.is_placed() {
                job.given = None;
            }
            job.record = changed.clone();
        }
        if changed.id != before || changed.state.is_over() {
            // Nothing more arrives under the name it had.
            self.numbers.remove(&before);
            self.outputs.done_with(&before);
            self.archives.done_with(&before);
        }
        if changed.state.is_over() {
            self.active.remove(&number);
            self.tidy(changed.id);
        } else {
            self.numbers.insert(changed.id, number);
        }
        // What is written down is the standby's to have too.
        self.ha_row(changed, false);
    }

    /// Ends a job for a reason of the head's own.
    fn end(&mut self, number: u64, change: impl FnOnce(&mut JobRecord)) {
        let ended = self.update(number, |job| {
            given_up(job);
            change(job);
        });
        if let Err(e) = ended {
            // It stays as it was, and is ended when the reason for it
            // comes up again.
            self.complain(&format!("job {number}: {}", e.chain()));
        }
    }

    /// A job is lost, for the reason given: it is run again if it may
    /// be, and has failed if not.
    fn lose(&mut self, number: u64, why: &str) {
        let Some(job) = self.active.get(&number) else {
            return;
        };
        if job.record.may_run_again() {
            let ran = job
                .record
                .started
                .and_then(|started| started.elapsed().ok())
                .unwrap_or_default();
            // If that cannot be written down, the job stays as it was,
            // and is lost again when the reason for it comes up again.
            if let Err(e) = self.run_again_after(number, &format!("was lost: {why}"), ran, true) {
                self.complain(&format!("job {number}: {}", e.chain()));
            }
        } else {
            self.end(number, |job| {
                job.state = JobState::Failed;
                job.reason = Some(why.to_string());
            });
        }
    }

    /// [`Manager::run_again`] for a job that ran for `ran` before this
    /// `happened` to it: the longer from now, the more often it has not lasted.
    /// One that was `lost` does not wait the first time, for most likely its
    /// machine is gone, and another is there for it.
    fn run_again_after(
        &mut self,
        number: u64,
        happened: &str,
        ran: Duration,
        lost: bool,
    ) -> Result<(), Error> {
        let Some(job) = self.active.get(&number) else {
            return Ok(());
        };
        let quick_ends = job.quick_ends_with(ran);
        let wait = restart_wait(quick_ends.saturating_sub(u32::from(lost)));
        self.run_again(number, happened, wait)?;
        // Counted once that is written down. Until then its machine goes on
        // saying that it has ended, and that is one end.
        if let Some(job) = self.active.get_mut(&number) {
            job.quick_ends = quick_ends;
        }
        Ok(())
    }

    /// Puts a job back into the queue, as a new run of it, not before
    /// `wait` from now. `happened` says what became of the run before:
    /// `was lost: ...`, or for a service, how it ended.
    ///
    /// The new run goes by a new identifier between machines. Whatever
    /// the machine that had the run before still says about it is then
    /// about a job the head does not have, and is dealt with as that:
    /// the machine is told to stop it and is rid of it. Nothing of the
    /// run before can be taken for the new one's — not its output, not
    /// the files it left, not its result. Its output is kept, as the
    /// output of the run before, until the next run begins.
    fn run_again(&mut self, number: u64, happened: &str, wait: Duration) -> Result<(), Error> {
        self.run_all_again(&[(number, happened.to_string())], wait)
    }

    /// [`Manager::run_again`] for several jobs, with what happened to each. If
    /// it cannot be written down, all of them stay as they were.
    fn run_all_again(&mut self, jobs: &[(u64, String)], wait: Duration) -> Result<(), Error> {
        let mut next = Vec::new();
        for (number, happened) in jobs {
            next.extend(self.next_run(*number, happened));
        }
        let (runs, earlier): (Vec<JobRecord>, Vec<Option<Uuid>>) = next.into_iter().unzip();
        // The files to send with each are there under its new name before the
        // record says that this is its name.
        let with_files = runs.iter().filter(|run| run.spec.input_len > 0);
        let files: Vec<PathBuf> = with_files
            .map(|run| input_archive_path(&self.data_dir, run.id))
            .collect();
        let there = settle_links(&files).map_err(|source| Error::JobFiles {
            path: config::job_files_dir(&self.data_dir),
            source,
        });
        if let Err(e) = there.and_then(|()| self.change_to(&runs)) {
            for run in &runs {
                self.tidy(run.id);
            }
            return Err(e);
        }
        for (run, earlier_run) in runs.iter().zip(earlier) {
            tracing::warn!(
                job_id = %run.id,
                "job {}: {}; it is queued to run again{}",
                run.number,
                run.earlier.as_deref().unwrap_or_default(),
                if wait.is_zero() {
                    String::new()
                } else {
                    format!(" in {}", spoken(wait))
                }
            );
            if let Some(job) = self.active.get_mut(&run.number) {
                job.not_before = (!wait.is_zero()).then(|| Instant::now() + wait);
                job.handed_back.clear();
            }
            if run.spec.input_len > 0 {
                self.ha_file_grew(run.id, FileKind::Input);
            }
            // What the run before wrote is kept, as the run before's; what the
            // one before that wrote, and what the run before left, go.
            if let Some(earlier_run) = earlier_run {
                self.nothing_late(earlier_run);
                let _ = log(&self.logs_dir, earlier_run).remove();
            }
            if let Some(before) = run.previous_id {
                let _ = std::fs::remove_dir_all(job_files_path(&self.data_dir, before));
            }
        }
        Ok(())
    }

    /// The next run of a job that `happened` to, with the files to send with it
    /// under its name; and the run before the one that is over. `None` if it
    /// has none: those files are gone, and it has failed.
    fn next_run(&mut self, number: u64, happened: &str) -> Option<(JobRecord, Option<Uuid>)> {
        let mut job = self.active.get(&number)?.record.clone();
        let (before, run) = (job.id, job.attempt);
        let next = Uuid::now_v7();
        if job.spec.input_len > 0 {
            let from = input_archive_path(&self.data_dir, before);
            let to = input_archive_path(&self.data_dir, next);
            if let Err(e) = link_into_dir(&from, &to) {
                tracing::error!(
                    "job {number} cannot be run again: the files to send with it could not be \
                     taken from {}: {e}",
                    from.display()
                );
                self.tidy(next);
                self.end(number, |job| {
                    job.state = JobState::Failed;
                    job.reason = Some(format!(
                        "run {run} {happened}; and it could not be run again, because the files \
                         that were sent with it are no longer on the head"
                    ));
                });
                return None;
            }
        }
        let on = match &job.node {
            Some((_, name)) => format!(", on {name},"),
            None => String::new(),
        };
        job.id = next;
        job.attempt += 1;
        job.state = JobState::Queued;
        job.node = None;
        job.started = None;
        job.cwd = None;
        job.limits_enforced = None;
        job.output_bytes = 0;
        job.files_bytes = 0;
        // Nothing of how the run before went is this run's.
        job.finished = None;
        job.exit_code = None;
        job.signal = None;
        job.reason = None;
        job.out_of_memory = false;
        job.output_truncated = false;
        job.timed_out = false;
        job.peak_mem_bytes = None;
        job.cpu_time_ms = None;
        job.wall_time_ms = None;
        job.files_note = None;
        job.earlier = Some(format!("run {run}{on} {happened}"));
        let earlier_run = job.previous_id.replace(before);
        Some((job, earlier_run))
    }

    /// Removes what the head no longer needs of a job that is over: the
    /// files that were sent with it, and files it left that never became
    /// whole.
    fn tidy(&self, job_id: Uuid) {
        let _ = std::fs::remove_file(input_archive_path(&self.data_dir, job_id));
        let _ = std::fs::remove_file(files_part_path(&self.data_dir, job_id));
        // Only if nothing is left in it: the files it left stay.
        let _ = std::fs::remove_dir(job_files_path(&self.data_dir, job_id));
    }

    /// Forgets jobs that ended more than [`JOB_RETENTION`] ago, with
    /// what they wrote and left, and clears away what no job accounts
    /// for.
    fn forget_old_jobs(&mut self) {
        if self
            .last_cleanup
            .is_some_and(|at| at.elapsed() < CLEANUP_INTERVAL)
        {
            return;
        }
        let Some(before) = SystemTime::now().checked_sub(JOB_RETENTION) else {
            return;
        };
        let old = self.store.numbers_over_before(before, FORGET_AT_ONCE);
        let forgetting = old.and_then(|numbers| {
            let forgotten = self.store.in_transaction(|| self.store.forget(&numbers))?;
            Ok((numbers, forgotten))
        });
        let mut more = false;
        match forgetting {
            Ok((numbers, forgotten)) => {
                more = numbers.len() == FORGET_AT_ONCE;
                self.ha_forgot(&numbers);
                for job_id in &forgotten {
                    self.working.begins();
                    let _ = log(&self.logs_dir, *job_id).remove();
                    let _ = std::fs::remove_dir_all(job_files_path(&self.data_dir, *job_id));
                }
                if !forgotten.is_empty() {
                    tracing::info!(
                        "forgot {} job(s) that ended more than {} days ago",
                        forgotten.len(),
                        JOB_RETENTION.as_secs() / 86_400
                    );
                }
            }
            Err(e) => tracing::error!("could not forget old jobs: {}", e.chain()),
        }
        // The next of them at the next tick, and what else there is to clear
        // away once they are gone.
        if more {
            return;
        }
        self.last_cleanup = Some(Instant::now());
        self.sweep();
    }

    /// Clears away what no job accounts for: archives that `clusterd run`
    /// put down and never submitted, and what is left of a job or of a
    /// run of one when a head stopped between recording that it was no
    /// more and removing its files.
    fn sweep(&self) {
        let entries = |dir: PathBuf| std::fs::read_dir(dir).into_iter().flatten().flatten();

        let stale = SystemTime::now().checked_sub(STAGED_FOR);
        for entry in entries(staging_dir(&self.data_dir)) {
            let written = entry.metadata().and_then(|meta| meta.modified()).ok();
            if written
                .zip(stale)
                .is_some_and(|(written, stale)| written < stale)
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }

        let known: HashSet<Uuid> = match self.store.ids() {
            Ok(ids) => ids.into_iter().collect(),
            Err(e) => {
                tracing::error!("could not list the jobs: {}", e.chain());
                return;
            }
        };
        // Only what is named like a job's: anything else was put there
        // by someone else, and is theirs.
        let unknown = |id: &str| {
            let id = id.parse::<Uuid>().ok()?;
            (!known.contains(&id)).then_some(id)
        };
        for entry in entries(config::job_files_dir(&self.data_dir)) {
            if entry.file_name().to_str().and_then(unknown).is_some() {
                let _ = std::fs::remove_dir_all(entry.path());
            }
        }
        for entry in entries(self.logs_dir.to_path_buf()) {
            let name = entry.file_name();
            let id = name.to_str().and_then(|name| Kept::output_of(name, ".log"));
            if let Some(id) = id.and_then(unknown) {
                let _ = log(&self.logs_dir, id).remove();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::dir::tests::{collected, spec};
    use super::*;
    use crate::nodes::HeartbeatSnapshot;
    use clusterd_proto::JobSpec;
    use futures_util::FutureExt;

    pub(super) const GB: u64 = 1 << 30;

    /// What `clusterd run` asks for when it asks for nothing special.
    pub(super) fn submission(spec: JobSpec) -> Submission {
        Submission {
            spec,
            node: None,
            retries: 0,
            input_archive: None,
            service: false,
            move_after_secs: 0,
        }
    }

    /// A head's job manager on a directory of its own, driven by hand:
    /// every event is handled before the next line of the test runs.
    pub(super) struct Head {
        pub(super) dir: tempfile::TempDir,
        pub(super) table: Arc<Mutex<NodeTable>>,
        pub(super) manager: Manager,
    }

    /// A machine as the manager sees one: a line in the node table and a
    /// queue of what the manager has sent it.
    pub(super) struct Node {
        pub(super) id: Uuid,
        pub(super) name: String,
        pub(super) link: LinkId,
        pub(super) inbox: mpsc::Receiver<Message>,
    }

    impl Node {
        /// What the manager has sent since this was last asked.
        pub(super) fn heard(&mut self) -> Vec<Message> {
            std::iter::from_fn(|| self.inbox.try_recv().ok()).collect()
        }

        /// The pieces of the files of `job` that it was sent since this
        /// was last asked — where each starts and how long it is — and
        /// nothing else.
        pub(super) fn input(&mut self, job: Uuid) -> Vec<(u64, usize)> {
            self.heard()
                .into_iter()
                .map(|message| match message {
                    Message::JobInput {
                        job_id,
                        offset,
                        data,
                    } if job_id == job => (offset, data.len()),
                    other => panic!("expected a piece of job {job}'s files, got {other:?}"),
                })
                .collect()
        }

        /// The jobs it was given since this was last asked.
        pub(super) fn given(&mut self) -> Vec<Uuid> {
            self.heard()
                .into_iter()
                .filter_map(|message| match message {
                    Message::JobAssign { job_id, .. } => Some(job_id),
                    _ => None,
                })
                .collect()
        }
    }

    pub(super) fn open(dir: &Path) -> (Arc<Mutex<NodeTable>>, Manager) {
        let table = Arc::new(Mutex::new(NodeTable::new(Duration::from_secs(15))));
        let (mut manager, _jobs) = Manager::open(dir, table.clone()).unwrap();
        // All that there is to do is done at once, however slow the disk.
        manager.long_turn = Duration::MAX;
        (table, manager)
    }

    /// For a connection of a machine.
    fn new_link() -> LinkId {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        LinkId(NEXT.fetch_add(1, Ordering::Relaxed))
    }

    impl Head {
        pub(super) fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let (table, manager) = open(dir.path());
            Self {
                dir,
                table,
                manager,
            }
        }

        /// The head stops and starts again: nothing is left but what is
        /// on disk, and no machine is connected.
        pub(super) fn restart(&mut self) {
            let (table, manager) = open(self.dir.path());
            self.table = table;
            self.manager = manager;
        }

        /// Records what a machine reports about itself.
        pub(super) fn report(
            &self,
            id: Uuid,
            name: &str,
            cpus: u32,
            mem_total: u64,
            mem_free: u64,
        ) {
            let snapshot = HeartbeatSnapshot {
                cpu_free_pct: 90.0,
                cpu_count: cpus,
                mem_total_bytes: mem_total,
                mem_free_bytes: mem_free,
                disk_free_bytes: 100 * GB,
                running_jobs: vec![],
                agent_version: "0.2.0".to_string(),
                reported_at: SystemTime::now(),
                platform: String::new(),
                build: None,
            };
            let expiry = SystemTime::now() + Duration::from_secs(86_400);
            self.table
                .lock()
                .unwrap()
                .record_heartbeat(id, name.to_string(), expiry, snapshot);
        }

        pub(super) fn connect_as(&mut self, id: Uuid, name: &str, accepts_jobs: bool) -> Node {
            self.connect(id, name, accepts_jobs, false)
        }

        /// A machine connects; `is_head` with a head's certificate.
        pub(super) fn connect(
            &mut self,
            id: Uuid,
            name: &str,
            accepts_jobs: bool,
            is_head: bool,
        ) -> Node {
            let (outbound, inbox) = mpsc::channel(LINK_QUEUE);
            let link = new_link();
            self.manager.handle(Event::Connected {
                node_id: id,
                link,
                name: name.to_string(),
                accepts_jobs,
                is_head,
                outbound,
            });
            Node {
                id,
                name: name.to_string(),
                link,
                inbox,
            }
        }

        /// A machine that runs jobs joins: `cpus` processors, `mem_gb` of
        /// memory of which 1 GB is in use, and it holds no jobs.
        pub(super) fn node(&mut self, name: &str, cpus: u32, mem_gb: u64) -> Node {
            let id = Uuid::now_v7();
            self.report(id, name, cpus, mem_gb * GB, (mem_gb - 1) * GB);
            let node = self.connect_as(id, name, true);
            self.beat(&node, &[]);
            node
        }

        /// The machine connects again, as after a network failure.
        pub(super) fn reconnect(&mut self, node: &mut Node) {
            *node = self.connect_as(node.id, &node.name.clone(), true);
        }

        pub(super) fn disconnect(&mut self, node: &Node) {
            self.manager.handle(Event::Disconnected {
                node_id: node.id,
                link: node.link,
                last_heard: None,
            });
        }

        /// A heartbeat of `node` that lists `held`.
        pub(super) fn beat(&mut self, node: &Node, held: &[Uuid]) {
            self.manager.handle(Event::Heartbeat {
                node_id: node.id,
                link: node.link,
                held: held.to_vec(),
            });
        }

        pub(super) fn says(&mut self, node: &Node, message: Message) {
            self.manager.handle(Event::FromNode {
                node_id: node.id,
                link: node.link,
                message,
            });
        }

        /// Puts `count` jobs, each as `change` makes it, into the head's
        /// record. It knows of those that have not ended once it has started
        /// again.
        pub(super) fn record(
            &self,
            count: usize,
            change: impl Fn(&mut JobRecord),
        ) -> Vec<JobRecord> {
            let store = &self.manager.store;
            let now = SystemTime::now();
            let again = Again {
                retries: 1,
                ..Again::default()
            };
            let add = |_| {
                let mut job = store.insert(Uuid::now_v7(), &spec(&["./sim"]), None, again, now)?;
                change(&mut job);
                store.save(&job)?;
                Ok(job)
            };
            store
                .in_transaction(|| (0..count).map(add).collect())
                .unwrap()
        }

        pub(super) fn submit(&mut self, cpus: u32, mem_gb: u64) -> JobRecord {
            self.submit_on(cpus, mem_gb, None)
        }

        pub(super) fn submit_on(
            &mut self,
            cpus: u32,
            mem_gb: u64,
            node: Option<&str>,
        ) -> JobRecord {
            let spec = JobSpec {
                cpus,
                mem_bytes: mem_gb * GB,
                ..spec(&["./sim", "--seed", "3"])
            };
            self.manager
                .submit(Submission {
                    node: node.map(str::to_string),
                    ..submission(spec)
                })
                .unwrap()
                .record
        }

        /// A job of one processor and little memory, to run on `node` if
        /// one is named, and to be run again `retries` times if it is
        /// lost.
        pub(super) fn submit_job(
            &mut self,
            node: Option<&str>,
            retries: u32,
            change: impl FnOnce(&mut JobSpec),
        ) -> JobRecord {
            let mut spec = spec(&["./sim", "--seed", "3"]);
            change(&mut spec);
            self.manager
                .submit(Submission {
                    node: node.map(str::to_string),
                    retries,
                    ..submission(spec)
                })
                .unwrap()
                .record
        }

        /// Puts an archive where `clusterd run` leaves the files to send
        /// with a job.
        pub(super) fn stage(&self, name: &str, archive: &[u8]) -> PathBuf {
            let path = staging_dir(self.dir.path()).join(name);
            std::fs::write(&path, archive).unwrap();
            path
        }

        /// A job that runs in a directory of its own, with the staged
        /// archive `archive` sent with it if one is named.
        pub(super) fn submit_files(&mut self, archive: Option<&str>, retries: u32) -> JobRecord {
            self.manager
                .submit(Submission {
                    retries,
                    input_archive: archive.map(str::to_string),
                    ..submission(collected(&["./sim"]))
                })
                .unwrap()
                .record
        }

        /// What the head keeps of the files that travel with jobs: every
        /// file under `job-files` but those the command left to be
        /// taken. A directory with nothing in it is listed as such.
        pub(super) fn kept_for_jobs(&self) -> Vec<String> {
            let names = |dir: PathBuf| -> Vec<String> {
                std::fs::read_dir(dir)
                    .unwrap()
                    .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                    .collect()
            };
            let root = config::job_files_dir(self.dir.path());
            let mut kept = Vec::new();
            for job in names(root.clone()) {
                if job == "incoming" {
                    continue;
                }
                let inside = names(root.join(&job));
                if inside.is_empty() {
                    kept.push(format!("{job}/"));
                }
                kept.extend(inside.into_iter().map(|file| format!("{job}/{file}")));
            }
            kept.sort();
            kept
        }

        /// `node` says how much it has of the files that come with a job.
        pub(super) fn asks(&mut self, node: &Node, job_id: Uuid, offset: u64) {
            self.says(node, Message::JobInputAck { job_id, offset });
        }

        /// `node` sends a piece of the files a job left.
        pub(super) fn files(&mut self, node: &Node, job_id: Uuid, offset: u64, data: &[u8]) {
            self.says(
                node,
                Message::JobFiles {
                    job_id,
                    offset,
                    data: data.to_vec(),
                },
            );
        }

        pub(super) fn job(&self, number: u64) -> JobView {
            self.manager.get(number).unwrap().expect("the job is known")
        }

        pub(super) fn state(&self, number: u64) -> JobState {
            self.job(number).record.state
        }

        pub(super) fn log(&self, job_id: Uuid) -> Vec<u8> {
            std::fs::read(log(&self.manager.logs_dir, job_id).path()).unwrap_or_default()
        }

        /// The job starts running on `node`.
        pub(super) fn started(&mut self, node: &Node, job_id: Uuid) {
            self.says(
                node,
                Message::JobStarted {
                    job_id,
                    cwd: "/home/ann/sim".to_string(),
                    limits_enforced: true,
                },
            );
        }

        pub(super) fn output(&mut self, node: &Node, job_id: Uuid, offset: u64, data: &[u8]) {
            self.says(
                node,
                Message::JobOutput {
                    job_id,
                    offset,
                    data: data.to_vec(),
                    no_earlier: false,
                },
            );
        }

        /// The same from a machine that has nothing from before `offset`.
        pub(super) fn later_output(&mut self, node: &Node, job_id: Uuid, offset: u64, data: &[u8]) {
            self.says(
                node,
                Message::JobOutput {
                    job_id,
                    offset,
                    data: data.to_vec(),
                    no_earlier: true,
                },
            );
        }

        pub(super) fn result(&mut self, node: &Node, job_id: Uuid, result: JobResult) {
            self.says(node, Message::JobResult { job_id, result });
        }
    }

    pub(super) fn exited(code: u8, output_len: u64) -> JobResult {
        JobResult {
            outcome: JobOutcome::Exited(code),
            output_len,
            peak_mem_bytes: Some(300 << 20),
            cpu_time_ms: Some(1_200),
            wall_time_ms: 1_500,
            ..JobResult::failed("")
        }
    }

    /// What a machine says of a job it could not start.
    fn not_here(why: &str) -> JobResult {
        JobResult::refused(why)
    }

    impl Head {
        /// As if the time for which `node` is left alone had passed, or
        /// is not given the jobs it could not start.
        fn time_passes_for(&mut self, node: &Node) {
            let now = Instant::now();
            if let Some(trouble) = self.manager.trouble.get_mut(&node.id) {
                trouble.until = now;
            }
            for job in self.manager.active.values_mut() {
                for back in &mut job.handed_back {
                    back.until = now;
                }
            }
        }

        /// What `clusterd status` shows to be the matter with `node`.
        fn problem(&self, node: &Node) -> Option<String> {
            let statuses = self.table.lock().unwrap().snapshot();
            let status = statuses.into_iter().find(|s| s.node_id == node.id);
            status.and_then(|status| status.problem)
        }
    }

    // -- machines that cannot start what they are given ------------------

    #[test]
    fn a_job_its_machine_could_not_start_goes_to_another_as_it_was() {
        let mut head = Head::new();
        let mut a = head.node("a", 8, 16);
        let mut b = head.node("b", 4, 16);
        let job = head.submit(1, 1);
        assert_eq!(a.given(), [job.id]);
        head.result(&a, job.id, not_here("no space left on device"));

        // The same run, under the same name; and `a` is rid of it.
        assert_eq!(b.given(), [job.id]);
        assert!(a
            .heard()
            .contains(&Message::JobResultAck { job_id: job.id }));
        let now = head.job(job.number).record;
        assert_eq!(now.node.as_ref().map(|(_, name)| name.as_str()), Some("b"));
        assert_eq!((now.id, now.attempt, now.earlier), (job.id, 1, None));
        // What `a` may still say of it is not about `b`'s.
        head.beat(&a, &[job.id]);
        head.result(&a, job.id, not_here("no space left on device"));
        assert_eq!(head.state(job.number), JobState::Starting);
        head.started(&b, job.id);
        head.output(&b, job.id, 0, b"done\n");
        head.result(&b, job.id, exited(0, 5));
        assert_eq!(head.state(job.number), JobState::Done);
        assert_eq!(head.log(job.id), b"done\n");

        // One job says nothing about a machine: it is given the next.
        assert_eq!(head.problem(&a), None);
        let next = head.submit(1, 1);
        assert_eq!(a.given(), [next.id]);
    }

    #[test]
    fn a_machine_that_can_start_nothing_costs_the_queue_no_job() {
        // Regression test: such a machine is always the one with the most
        // room, and was given, and failed, every job there was.
        let mut head = Head::new();
        let mut bad = head.node("bad", 16, 64);
        let mut good = head.node("good", 2, 16);
        let jobs: Vec<JobRecord> = (0..60).map(|_| head.submit(1, 1)).collect();
        let mut turned_down = 0;
        for _ in 0..200 {
            for job_id in bad.given() {
                head.result(&bad, job_id, not_here("no space left on device"));
                turned_down += 1;
            }
            for job_id in good.given() {
                head.started(&good, job_id);
                head.result(&good, job_id, exited(0, 0));
            }
        }
        for job in &jobs {
            assert_eq!(head.state(job.number), JobState::Done, "{}", job.number);
        }
        // What it was given before it had said anything, and one more: the
        // first may have been that job's own doing.
        assert_eq!(turned_down, 17);
        let problem = head.problem(&bad).unwrap();
        assert!(
            problem.contains("could not start") && problem.contains("no space left on device"),
            "{problem}"
        );

        // Alone, with nothing else for a job to wait for: the job says so.
        head.disconnect(&good);
        let waiting = head.submit(1, 1);
        let note = head.job(waiting.number).waiting_for;
        assert!(
            note.contains("bad could not (no space left on device); tried again"),
            "{note}"
        );
    }

    #[test]
    fn a_machine_that_could_not_start_jobs_is_tried_with_one_until_it_does() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 16);
        for _ in 0..6 {
            head.submit(1, 1);
        }
        let mut given = pi.given();
        assert_eq!(given.len(), 4);
        while let Some(job_id) = given.pop() {
            head.result(&pi, job_id, not_here("no more processes"));
            given.extend(pi.given());
        }
        // It had them all before it was left alone: that is one failure.
        assert_eq!(head.manager.trouble[&pi.id].times, 1);
        head.beat(&pi, &[]);
        assert!(pi.given().is_empty(), "left alone");

        head.time_passes_for(&pi);
        head.beat(&pi, &[]);
        let tried = pi.given();
        assert_eq!(tried.len(), 1, "one job, to see");
        head.beat(&pi, &tried);
        assert!(pi.given().is_empty(), "and no other until it is known");
        head.result(&pi, tried[0], not_here("no more processes"));
        assert_eq!(head.manager.trouble[&pi.id].times, 2);
        assert!(pi.given().is_empty());

        head.time_passes_for(&pi);
        head.beat(&pi, &[]);
        let tried = pi.given();
        assert_eq!(tried.len(), 1);
        head.started(&pi, tried[0]);
        assert_eq!(head.problem(&pi), None);
        head.beat(&pi, &tried);
        assert_eq!(pi.given().len(), 3, "it can again, and is given its fill");
        assert_eq!(left_alone(1).as_secs(), 10);
        assert_eq!(left_alone(3).as_secs(), 40);
        assert_eq!(left_alone(u32::MAX).as_secs(), 300);
    }

    #[test]
    fn a_job_no_machine_can_start_waits_and_keeps_nobody_waiting() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 16);
        let odd = head.submit(1, 1);
        let why = "the files sent with the job need 9.0TB of disk space here";
        assert_eq!(pi.given(), [odd.id]);
        head.result(&pi, odd.id, not_here(why));
        assert_eq!(head.state(odd.number), JobState::Queued);
        assert!(head.job(odd.number).waiting_for.contains(why));

        // Other jobs run there all the while, and it is tried again.
        for times in 2..5 {
            let job = head.submit(1, 1);
            assert_eq!(pi.given(), [job.id]);
            head.started(&pi, job.id);
            head.result(&pi, job.id, exited(0, 0));
            assert!(pi.given().is_empty());
            head.time_passes_for(&pi);
            head.beat(&pi, &[]);
            assert_eq!(pi.given(), [odd.id]);
            head.result(&pi, odd.id, not_here(why));
            let back = &head.active(odd.number).handed_back;
            assert_eq!((back.len(), back[0].times), (1, times));
            assert_eq!(head.problem(&pi), None);
        }
        // It connects again: whatever kept it may have been put right.
        head.reconnect(&mut pi);
        head.beat(&pi, &[]);
        assert_eq!(pi.given(), [odd.id]);
    }

    #[test]
    fn a_job_handed_back_after_someone_cancelled_it_is_cancelled() {
        let mut head = Head::new();
        let pi = head.node("pi", 4, 16);
        let job = head.submit(1, 1);
        head.manager.cancel(job.number).unwrap();
        head.result(&pi, job.id, not_here("no space left on device"));
        assert_eq!(head.state(job.number), JobState::Cancelled);
        assert!(head.job(job.number).record.finished.is_some());
    }

    #[test]
    fn a_machine_that_ran_a_job_is_not_believed_that_it_never_started_it() {
        let mut head = Head::new();
        let pi = head.node("pi", 4, 16);
        let started = head.submit(1, 1);
        let wrote = head.submit(1, 1);
        head.started(&pi, started.id);
        head.output(&pi, wrote.id, 0, b"something");
        for job in [started, wrote] {
            head.result(&pi, job.id, not_here("never started"));
            assert_eq!(head.state(job.number), JobState::Failed);
        }
        assert!(head.manager.trouble.is_empty());
    }

    #[test]
    fn a_service_that_is_lost_again_and_again_is_started_ever_more_slowly() {
        // Regression test: a run that ended by itself waited its time; one
        // that was lost did not, and was started again as fast as machine
        // and head could go.
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 16);
        let job = head
            .manager
            .submit(Submission {
                service: true,
                ..submission(spec(&["./feeder"]))
            })
            .unwrap()
            .record;
        let mut waits = Vec::new();
        for _ in 0..4 {
            let given = pi.given();
            assert_eq!(given.len(), 1);
            head.started(&pi, given[0]);
            head.result(&pi, given[0], lost("its supervisor was killed", 0));
            let job = head.manager.active.get_mut(&job.number).unwrap();
            let wait = job.not_before.map(|at| at - Instant::now());
            waits.push(wait.map_or(0, |wait| wait.as_secs_f64().ceil() as u64));
            job.not_before = None;
            head.manager.schedule();
        }
        // At once the first time: most likely its machine was lost with it.
        assert_eq!(waits, [0, 1, 2, 4]);
        // The same when it is the head that finds it gone.
        let given = pi.given();
        head.started(&pi, given[0]);
        head.beat(&pi, &[]);
        let job = head.active(job.number);
        assert_eq!(job.record.attempt, 6);
        assert!(job.resting(Instant::now()));
    }

    // -- the ordinary life of a job --------------------------------------

    #[test]
    fn a_job_waits_for_a_machine_then_runs_there_and_ends() {
        let mut head = Head::new();
        let job = head.submit(1, 1);
        assert_eq!((job.number, job.state), (1, JobState::Queued));
        assert_eq!(
            head.job(1).waiting_for,
            "no machine that runs jobs is connected"
        );

        let mut pi = head.node("pi", 4, 4);
        // The heartbeat that came with it was enough to place the job.
        match pi.heard().as_slice() {
            [Message::JobAssign { job_id, spec }] => {
                assert_eq!(*job_id, job.id);
                assert_eq!(spec.argv, ["./sim", "--seed", "3"]);
                assert_eq!(
                    spec.env.first(),
                    Some(&(JOB_NUMBER_VAR.to_string(), "1".to_string())),
                    "the job is told its number"
                );
            }
            other => panic!("expected the job to be given to pi, got {other:?}"),
        }
        let view = head.job(1);
        assert_eq!(view.record.state, JobState::Starting);
        assert_eq!(view.record.node, Some((pi.id, "pi".to_string())));
        assert!(view.node_up);
        assert_eq!(view.waiting_for, "");

        head.started(&pi, job.id);
        let view = head.job(1);
        assert_eq!(view.record.state, JobState::Running);
        assert!(view.record.started.is_some());
        assert_eq!(view.record.cwd.as_deref(), Some("/home/ann/sim"));
        assert_eq!(view.record.limits_enforced, Some(true));

        head.output(&pi, job.id, 0, b"step 1\n");
        head.output(&pi, job.id, 7, b"step 2\n");
        assert_eq!(
            pi.heard(),
            [
                Message::JobOutputAck {
                    job_id: job.id,
                    offset: 7
                },
                Message::JobOutputAck {
                    job_id: job.id,
                    offset: 14
                },
            ]
        );
        assert_eq!(head.job(1).record.output_bytes, 14);

        head.result(&pi, job.id, exited(0, 14));
        assert_eq!(pi.heard(), [Message::JobResultAck { job_id: job.id }]);
        let view = head.job(1);
        assert_eq!(view.record.state, JobState::Done);
        assert_eq!(view.record.exit_code, Some(0));
        assert!(view.record.finished.is_some());
        assert_eq!(view.record.output_bytes, 14);
        assert_eq!(view.record.peak_mem_bytes, Some(300 << 20));
        assert_eq!(view.record.wall_time_ms, Some(1_500));
        assert_eq!(head.log(job.id), b"step 1\nstep 2\n");
        assert!(head.manager.active.is_empty());
    }

    #[test]
    fn how_a_job_ended_decides_what_it_is_called() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 8, 8);
        let mut end = |result: JobResult| {
            let job = head.submit(1, 1);
            assert_eq!(pi.given(), [job.id]);
            head.started(&pi, job.id);
            head.result(&pi, job.id, result);
            head.job(job.number).record
        };

        let failed = end(exited(2, 0));
        assert_eq!(
            (failed.state, failed.exit_code),
            (JobState::Failed, Some(2))
        );

        let killed = end(JobResult {
            outcome: JobOutcome::Signaled(9),
            out_of_memory: true,
            ..exited(0, 0)
        });
        assert_eq!((killed.state, killed.signal), (JobState::Failed, Some(9)));
        assert!(killed.out_of_memory);

        let never_ran = end(JobResult::failed("could not start `./sim`: not found"));
        assert_eq!(never_ran.state, JobState::Failed);
        assert_eq!(
            never_ran.reason.as_deref(),
            Some("could not start `./sim`: not found")
        );
        assert_eq!(never_ran.exit_code, None);

        // Stopped because it was asked to, whatever its exit status.
        let cancelled = end(JobResult {
            outcome: JobOutcome::Signaled(15),
            cancelled: true,
            ..exited(0, 0)
        });
        assert_eq!(cancelled.state, JobState::Cancelled);
        let truncated = end(JobResult {
            output_truncated: true,
            ..exited(0, 0)
        });
        assert_eq!(truncated.state, JobState::Done);
        assert!(truncated.output_truncated);
    }

    #[test]
    fn a_job_that_could_not_start_goes_from_given_to_failed() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit(1, 1);
        pi.heard();
        // No JobStarted: the machine could not start it.
        head.result(&pi, job.id, JobResult::failed("no such directory"));
        let record = head.job(1).record;
        assert_eq!(record.state, JobState::Failed);
        assert_eq!(record.started, None);
    }

    // -- output ----------------------------------------------------------

    #[test]
    fn output_is_kept_once_whatever_is_sent_twice_or_out_of_place() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit(1, 1);
        pi.heard();
        let ack = |offset| Message::JobOutputAck {
            job_id: job.id,
            offset,
        };

        head.output(&pi, job.id, 0, b"0123456789");
        assert_eq!(pi.heard(), [ack(10)]);
        // The same piece again, as after a reconnection.
        head.output(&pi, job.id, 0, b"0123456789");
        assert_eq!(pi.heard(), [ack(10)]);
        // A piece that overlaps what is there: only its end is new.
        head.output(&pi, job.id, 5, b"56789abcde");
        assert_eq!(pi.heard(), [ack(15)]);
        // A piece from further on: something is missing in between, so
        // nothing is taken and the machine is told where the head is.
        head.output(&pi, job.id, 100, b"too far");
        assert_eq!(pi.heard(), [ack(15)]);

        assert_eq!(head.log(job.id), b"0123456789abcde");
    }

    #[test]
    fn a_result_is_not_recorded_before_all_of_the_output_is_here() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit(1, 1);
        head.started(&pi, job.id);
        head.output(&pi, job.id, 0, b"half");
        pi.heard();

        head.result(&pi, job.id, exited(0, 8));
        // Not acknowledged: told where the output stands instead.
        assert_eq!(
            pi.heard(),
            [Message::JobOutputAck {
                job_id: job.id,
                offset: 4
            }]
        );
        assert_eq!(head.state(1), JobState::Running);

        head.output(&pi, job.id, 4, b"rest");
        head.result(&pi, job.id, exited(0, 8));
        assert_eq!(head.state(1), JobState::Done);
        assert_eq!(head.log(job.id), b"halfrest");
    }

    #[test]
    fn of_a_job_that_prints_without_end_the_head_keeps_the_end() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit(1, 1);
        head.started(&pi, job.id);
        let limit = job.spec.max_output_bytes;
        let half = limit / 2;
        let kept = log(&head.manager.logs_dir, job.id);

        // Two and a half times what is kept of it, each piece another byte.
        const PIECE: u64 = 32 * 1024;
        let byte = |at: u64| (at / PIECE % 251) as u8;
        let mut at = 0;
        while at < limit {
            head.output(&pi, job.id, at, &[byte(at); PIECE as usize]);
            at += PIECE;
        }
        let record = head.job(1).record;
        assert_eq!(
            (record.output_bytes, record.output_truncated),
            (limit, false)
        );
        assert_eq!(kept.range().unwrap(), 0..limit, "up to there, all of it");
        while at < 5 * half {
            head.output(&pi, job.id, at, &[byte(at); PIECE as usize]);
            at += PIECE;
        }
        let record = head.job(1).record;
        assert_eq!(record.state, JobState::Running, "and it goes on");
        assert_eq!(
            (record.output_bytes, record.output_truncated),
            (5 * half, true)
        );
        assert_eq!(kept.range().unwrap(), 3 * half..5 * half);
        for at in [3 * half, 4 * half, 5 * half - PIECE] {
            assert_eq!(kept.read(at, 1).unwrap(), [byte(at)]);
        }
        pi.heard();

        // A head that starts again goes on from there, and knows as much.
        head.restart();
        head.reconnect(&mut pi);
        let record = head.job(1).record;
        assert_eq!(
            (record.output_bytes, record.output_truncated),
            (5 * half, true)
        );
        head.output(&pi, job.id, at, b"the end\n");
        let ended = JobResult {
            output_truncated: true,
            ..exited(0, at + 8)
        };
        head.result(&pi, job.id, ended);
        assert_eq!(
            pi.heard(),
            [
                Message::JobOutputAck {
                    job_id: job.id,
                    offset: at + 8
                },
                Message::JobResultAck { job_id: job.id },
            ]
        );
        let record = head.job(1).record;
        assert_eq!(record.state, JobState::Done);
        assert!(record.output_truncated);
        assert_eq!(kept.read(at, 100).unwrap(), b"the end\n");

        // Forgotten, nothing of it stays.
        let logs = head.manager.logs_dir.to_path_buf();
        assert!(logs.join(format!("{}.log.more", job.id)).exists());
        kept.remove().unwrap();
        assert_eq!(std::fs::read_dir(&logs).unwrap().count(), 0);
    }

    #[test]
    fn a_head_goes_on_from_further_on_only_when_what_lies_between_is_gone() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit(1, 1);
        head.started(&pi, job.id);
        pi.heard();
        let ack = |offset| Message::JobOutputAck {
            job_id: job.id,
            offset,
        };
        head.output(&pi, job.id, 0, b"0123456789");
        head.output(&pi, job.id, 50, b"further on");
        assert_eq!(pi.heard(), [ack(10), ack(10)]);
        // What it has already is no gap, whatever is said with it.
        head.later_output(&pi, job.id, 5, b"56789abc");
        assert_eq!(pi.heard(), [ack(13)]);
        assert!(!head.job(1).record.output_truncated);

        head.later_output(&pi, job.id, 50, b"further on");
        head.output(&pi, job.id, 60, b", and on");
        assert_eq!(pi.heard(), [ack(60), ack(68)]);
        let kept = log(&head.manager.logs_dir, job.id);
        assert_eq!(kept.range().unwrap(), 50..68);
        assert_eq!(kept.read(50, 100).unwrap(), b"further on, and on");
        let record = head.job(1).record;
        assert_eq!((record.output_bytes, record.output_truncated), (68, true));
    }

    // -- a head that cannot write ----------------------------------------

    #[test]
    fn output_the_head_cannot_store_is_not_acknowledged_and_is_taken_later() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit(1, 1);
        head.started(&pi, job.id);
        pi.heard();
        // Something in the way of the job's file: a write that fails, as
        // on a disk that is full.
        let path = log(&head.manager.logs_dir, job.id).path().to_path_buf();
        std::fs::create_dir(&path).unwrap();

        head.output(&pi, job.id, 0, b"first\n");
        assert_eq!(
            pi.heard(),
            [Message::JobOutputAck {
                job_id: job.id,
                offset: 0
            }],
            "told that nothing was gained, so that it is sent again"
        );
        assert_eq!(head.job(1).record.output_bytes, 0);
        assert_eq!(head.state(1), JobState::Running);

        // The same piece again, once there is room.
        std::fs::remove_dir(&path).unwrap();
        head.output(&pi, job.id, 0, b"first\n");
        assert_eq!(
            pi.heard(),
            [Message::JobOutputAck {
                job_id: job.id,
                offset: 6
            }]
        );
        assert_eq!(head.log(job.id), b"first\n");
    }

    #[test]
    fn output_that_goes_on_after_a_refusal_is_said_not_to_be_kept_until_it_is() {
        let mut head = Head::new();
        let pi = head.node("pi", 4, 4);
        let mut short = spec(&["./sim"]);
        // Kept in parts of ten bytes, each a file of its own.
        short.max_output_bytes = 20;
        let job = head.manager.submit(submission(short)).unwrap().record;
        head.started(&pi, job.id);
        head.output(&pi, job.id, 0, b"0123456789");
        let parts = log(&head.manager.logs_dir, job.id).more();
        std::fs::write(&parts, b"in the way").unwrap();

        head.output(&pi, job.id, 10, b"abcde");
        let refused = head.job(1).waiting_for;
        assert!(refused.starts_with("its output cannot be kept: "));
        // What was on its way then, and is of no use now, changes nothing
        // about that; nor does what is here already.
        head.output(&pi, job.id, 15, b"fghij");
        head.output(&pi, job.id, 0, b"0123456789");
        assert_eq!(head.job(1).waiting_for, refused);
        assert_eq!(head.job(1).record.output_bytes, 10);

        std::fs::remove_file(&parts).unwrap();
        head.output(&pi, job.id, 10, b"abcde");
        assert_eq!(head.job(1).waiting_for, "");
        assert_eq!(head.job(1).record.output_bytes, 15);
    }

    #[test]
    fn a_head_whose_disk_takes_no_files_or_no_record_says_so_until_it_does() {
        use std::os::unix::fs::PermissionsExt;

        let mut head = Head::new();
        let pi = head.node("pi", 4, 4);
        // The head is one of its own machines.
        head.manager.me = pi.id;
        let refused = [head.submit(1, 1), head.submit(1, 1)];
        for job in &refused {
            head.started(&pi, job.id);
        }
        let [first, second] = refused.map(|job| (job.number, job.id));
        let first_file = log(&head.manager.logs_dir, first.1).path().to_path_buf();
        let any_file = head.manager.logs_dir.join(super::super::TRIAL);

        // In the way of one file: that is said of the one job.
        std::fs::create_dir(&first_file).unwrap();
        for _ in 0..10 {
            head.output(&pi, first.1, 0, b"first\n");
        }
        head.output(&pi, second.1, 0, b"second\n");
        let note = |head: &Head, (number, _): (u64, Uuid)| head.job(number).waiting_for;
        assert!(note(&head, first).starts_with("its output cannot be kept: "));
        assert_eq!(note(&head, second), "");
        assert!(!head.manager.disk_refuses());
        assert_eq!(head.problem(&pi), None);
        assert!(!note(&head, first).is_empty(), "nothing of it is kept yet");

        // In the way of any: that is wrong with the head.
        std::fs::create_dir(&any_file).unwrap();
        head.output(&pi, first.1, 0, b"first\n");
        assert!(head.manager.disk_refuses());
        let problem = head.problem(&pi).unwrap();
        assert!(problem.starts_with("cannot keep what jobs print"));
        // Whatever else is said of it.
        head.manager.show_trouble(pi.id);
        assert_eq!(head.problem(&pi), Some(problem));

        // It was logged once.
        let note_of_it = note(&head, first);
        let why = note_of_it.split_once("cannot be kept: ").unwrap().1;
        let file = first_file.display();
        let what = format!("job {}: writing job output at {file}: {why}", first.0);
        let logged = head.manager.complaints.borrow_mut().is_due(&what);
        assert_eq!(logged, None, "{what}");

        // Until it takes files again.
        std::fs::remove_dir(&any_file).unwrap();
        assert!(!head.manager.disk_refuses());
        assert_eq!(head.problem(&pi), None);
        std::fs::remove_dir(&first_file).unwrap();
        head.output(&pi, first.1, 0, b"first\n");
        assert_eq!(note(&head, first), "");

        // The same for the files that jobs leave.
        let files = head.submit_files(None, 0);
        head.started(&pi, files.id);
        let part = files_part_path(head.dir.path(), files.id);
        let any_file = config::job_files_dir(head.dir.path()).join(super::super::TRIAL);
        for in_the_way in [&part, &any_file] {
            std::fs::create_dir_all(in_the_way).unwrap();
        }
        head.files(&pi, files.id, 0, b"archive");
        let note = head.job(files.number).waiting_for;
        assert!(note.starts_with("the files it left cannot be kept: "));
        assert!(head.manager.disk_refuses());
        for in_the_way in [&part, &any_file] {
            std::fs::remove_dir(in_the_way).unwrap();
        }
        head.files(&pi, files.id, 0, b"archive");
        assert_eq!(head.job(files.number).waiting_for, "");
        assert!(!head.manager.disk_refuses());
        // They take their name when the job is over, which is as much of a
        // reason.
        std::fs::remove_file(&part).unwrap();
        for in_the_way in [&part, &any_file] {
            std::fs::create_dir(in_the_way).unwrap();
        }
        let mut result = exited(0, 0);
        result.files_len = 7;
        head.result(&pi, files.id, result);
        assert_eq!(head.state(files.number), JobState::Running);
        assert!(head.manager.disk_refuses());
        std::fs::remove_dir(&any_file).unwrap();
        assert!(!head.manager.disk_refuses());
        // Nor is there a place for those that are sent with one.
        head.stage("input.tar", b"archive");
        let all = config::job_files_dir(head.dir.path());
        let mode = |mode| std::fs::set_permissions(&all, PermissionsExt::from_mode(mode)).unwrap();
        mode(0o500);
        let not_accepted = head.manager.submit(Submission {
            input_archive: Some("input.tar".to_string()),
            ..submission(collected(&["./sim"]))
        });
        assert!(matches!(not_accepted, Err(Error::JobFiles { .. })));
        assert!(head.manager.disk_refuses());
        mode(0o700);
        assert!(!head.manager.disk_refuses());

        // And for the record.
        head.manager.store.refuse_writes(true);
        head.result(&pi, second.1, exited(0, 7));
        assert!(head.manager.disk_refuses());
        let problem = head.problem(&pi).unwrap();
        assert!(problem.starts_with("cannot record anything"));
        head.manager.store.refuse_writes(false);
        assert!(!head.manager.disk_refuses());
        assert_eq!(head.problem(&pi), None);
    }

    #[test]
    fn a_result_the_head_cannot_record_is_not_acknowledged_and_is_taken_later() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit(1, 1);
        head.started(&pi, job.id);
        head.output(&pi, job.id, 0, b"all of it\n");
        pi.heard();

        head.manager.store.refuse_writes(true);
        head.result(&pi, job.id, exited(0, 10));
        // Not acknowledged: the machine must keep the job. It is told
        // where the output stands instead, which makes it try again.
        assert_eq!(
            pi.heard(),
            [Message::JobOutputAck {
                job_id: job.id,
                offset: 10
            }]
        );
        assert_eq!(head.state(1), JobState::Running, "memory did not run ahead");
        assert!(head.manager.active.contains_key(&1));

        head.manager.store.refuse_writes(false);
        head.result(&pi, job.id, exited(0, 10));
        assert_eq!(pi.heard(), [Message::JobResultAck { job_id: job.id }]);
        assert_eq!(head.state(1), JobState::Done);
    }

    #[test]
    fn a_job_the_head_cannot_write_down_is_not_accepted() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        head.manager.store.refuse_writes(true);
        let refused = head.manager.submit(submission(spec(&["./sim"])));
        assert!(matches!(refused, Err(Error::StateDb { .. })), "{refused:?}");
        assert!(head.manager.active.is_empty());
        assert!(pi.heard().is_empty(), "and nothing was given to anyone");

        // A job that is waiting cannot be given out either while that
        // lasts: it would run without the head having it on record.
        head.manager.store.refuse_writes(false);
        let job = head.submit_on(1, 1, Some("nuc"));
        head.manager.store.refuse_writes(true);
        let mut nuc = head.node("nuc", 4, 4);
        assert!(nuc.heard().is_empty());
        assert_eq!(head.state(job.number), JobState::Queued);
        head.manager.store.refuse_writes(false);
        head.beat(&nuc, &[]);
        assert_eq!(nuc.given(), [job.id]);
    }

    // -- placing ---------------------------------------------------------

    #[test]
    fn jobs_are_placed_by_what_was_promised_not_by_what_machines_report() {
        let mut head = Head::new();
        let mut big = head.node("big", 8, 16);
        let first = head.submit(1, 10);
        let second = head.submit(1, 10);
        // The machine still reports 15 GB free; 10 of them are spoken for.
        assert_eq!(big.given(), [first.id]);
        assert_eq!(head.state(second.number), JobState::Queued);
        assert_eq!(
            head.job(second.number).waiting_for,
            "waiting for memory: what the machines have is promised to other jobs"
        );

        // It gets its turn when the first has ended.
        head.started(&big, first.id);
        head.result(&big, first.id, exited(0, 0));
        assert_eq!(big.given(), [second.id]);
    }

    #[test]
    fn a_job_too_large_for_every_machine_says_so_and_does_not_block_the_queue() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let huge = head.submit(1, 64);
        let small = head.submit(1, 1);
        assert_eq!(pi.given(), [small.id]);
        assert_eq!(
            head.job(huge.number).waiting_for,
            "no machine is large enough: the most one has is 4 CPUs and 3.0GB of memory"
        );
    }

    #[test]
    fn a_job_given_a_machine_waits_for_that_machine() {
        let mut head = Head::new();
        let mut nuc = head.node("nuc", 4, 16);
        let job = head.submit_on(1, 1, Some("pi"));
        assert!(nuc.given().is_empty());
        assert_eq!(
            head.job(job.number).waiting_for,
            "waiting for a machine named pi; none is connected"
        );
        assert_eq!(head.job(job.number).record.pinned.as_deref(), Some("pi"));

        let mut pi = head.node("pi", 4, 4);
        assert_eq!(pi.given(), [job.id]);
    }

    #[test]
    fn a_machine_that_takes_no_jobs_or_is_not_answering_is_given_none() {
        let mut head = Head::new();
        // Connected, but set not to run jobs.
        let id = Uuid::now_v7();
        head.report(id, "idle", 16, 64 * GB, 60 * GB);
        let mut unwilling = head.connect_as(id, "idle", false);
        head.beat(&unwilling, &[]);
        // Known to the head, but not connected.
        head.report(Uuid::now_v7(), "away", 16, 64 * GB, 60 * GB);

        let job = head.submit(1, 1);
        assert!(unwilling.heard().is_empty());
        assert_eq!(head.state(job.number), JobState::Queued);
        assert_eq!(
            head.job(job.number).waiting_for,
            "no machine that runs jobs is connected"
        );

        // Asked for by name, each says why not.
        let on_idle = head.submit_on(1, 1, Some("idle"));
        let on_away = head.submit_on(1, 1, Some("away"));
        assert!(unwilling.heard().is_empty());
        assert_eq!(
            head.job(on_idle.number).waiting_for,
            "idle is set not to run jobs"
        );
        assert_eq!(
            head.job(on_away.number).waiting_for,
            "waiting for away, which is not answering"
        );
    }

    #[test]
    fn memory_in_use_on_an_idle_machine_is_not_promised_to_jobs() {
        let mut head = Head::new();
        // 16 GB, of which 10 are taken by other things when it runs no job.
        let id = Uuid::now_v7();
        head.report(id, "desk", 8, 16 * GB, 6 * GB);
        let mut desk = head.connect_as(id, "desk", true);
        head.beat(&desk, &[]);
        assert_eq!(head.manager.mem_outside.get(&id), Some(&(10 * GB)));

        let first = head.submit(1, 4);
        assert_eq!(desk.given(), [first.id]);
        // The machine's report has not caught up (it still says 6 GB
        // free), and a heartbeat that lists the job does not change what
        // was measured at rest.
        head.beat(&desk, &[first.id]);
        assert_eq!(head.manager.mem_outside.get(&id), Some(&(10 * GB)));
        // 16 - 10 - 4 leaves 2 GB, and no more.
        let second = head.submit(1, 2);
        assert_eq!(desk.given(), [second.id]);
        let third = head.submit(1, 1);
        assert!(desk.given().is_empty());
        assert_eq!(head.state(third.number), JobState::Queued);
    }

    #[test]
    fn a_younger_job_does_not_take_the_room_an_older_one_is_waiting_for() {
        let mut head = Head::new();
        let mut only = head.node("only", 4, 8);
        let running = head.submit(1, 4);
        // Needs 4 of the 7 GB there are for jobs; 3 are left.
        let older = head.submit(1, 4);
        // Would fit in what is left, but the machine is the only place
        // the older job can ever run, so it is kept for that one.
        let younger = head.submit(1, 2);
        assert_eq!(only.given(), [running.id]);

        head.started(&only, running.id);
        head.result(&only, running.id, exited(0, 0));
        // In the order they were submitted, and both fit now.
        assert_eq!(only.given(), [older.id, younger.id]);
    }

    // -- stopping jobs ---------------------------------------------------

    #[test]
    fn a_waiting_job_is_cancelled_on_the_spot() {
        let mut head = Head::new();
        let job = head.submit(1, 1);
        let (view, said) = head.manager.cancel(job.number).unwrap();
        assert_eq!(view.record.state, JobState::Cancelled);
        assert!(view.record.finished.is_some());
        assert!(said.contains("had not started"), "{said}");

        // It is never given to a machine afterwards.
        let mut pi = head.node("pi", 4, 4);
        assert!(pi.heard().is_empty());
        // And cancelling it again changes nothing.
        let (view, said) = head.manager.cancel(job.number).unwrap();
        assert_eq!(view.record.state, JobState::Cancelled);
        assert!(said.contains("had already ended"), "{said}");
    }

    #[test]
    fn a_running_job_is_stopped_by_its_machine_and_is_cancelled_when_that_says_so() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit(1, 1);
        head.started(&pi, job.id);
        pi.heard();

        let (view, said) = head.manager.cancel(job.number).unwrap();
        assert_eq!(pi.heard(), [Message::JobCancel { job_id: job.id }]);
        assert_eq!(
            view.record.state,
            JobState::Running,
            "still running until the machine says otherwise"
        );
        assert!(view.record.cancel_requested);
        assert!(said.contains("asked pi to stop"), "{said}");

        // Said again with every heartbeat that still lists the job, in
        // case the first request was lost.
        head.beat(&pi, &[job.id]);
        assert_eq!(pi.heard(), [Message::JobCancel { job_id: job.id }]);

        head.result(
            &pi,
            job.id,
            JobResult {
                outcome: JobOutcome::Signaled(15),
                cancelled: true,
                ..exited(0, 0)
            },
        );
        assert_eq!(head.state(job.number), JobState::Cancelled);
    }

    #[test]
    fn a_job_that_ended_by_itself_just_before_it_was_stopped_keeps_its_own_ending() {
        let mut head = Head::new();
        let pi = head.node("pi", 4, 4);
        let job = head.submit(1, 1);
        head.started(&pi, job.id);
        head.manager.cancel(job.number).unwrap();
        // The command had exited before the request reached it.
        head.result(&pi, job.id, exited(0, 0));
        assert_eq!(head.state(job.number), JobState::Done);
    }

    #[test]
    fn a_job_that_was_to_be_stopped_and_that_nobody_saw_end_is_cancelled() {
        let mut head = Head::new();
        let pi = head.node("pi", 4, 4);
        let job = head.submit(1, 1);
        head.started(&pi, job.id);
        head.manager.cancel(job.number).unwrap();
        let lost = JobResult {
            lost: true,
            ..JobResult::failed("the process supervising the job was killed")
        };
        head.result(&pi, job.id, lost);
        assert_eq!(head.state(job.number), JobState::Cancelled);
    }

    #[test]
    fn a_job_on_a_machine_that_is_away_is_cancelled_at_once_and_stopped_when_it_returns() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit(1, 1);
        head.started(&pi, job.id);
        head.disconnect(&pi);

        let (view, said) = head.manager.cancel(job.number).unwrap();
        assert_eq!(view.record.state, JobState::Cancelled);
        assert!(said.contains("pi is not answering"), "{said}");
        assert!(view.record.reason.unwrap().contains("not known"));

        // It comes back still running the job: it is told to stop it,
        // and what it then reports is taken off its hands.
        head.reconnect(&mut pi);
        head.beat(&pi, &[job.id]);
        assert_eq!(pi.heard(), [Message::JobCancel { job_id: job.id }]);
        head.output(&pi, job.id, 0, b"late");
        head.result(&pi, job.id, exited(0, 4));
        assert_eq!(
            pi.heard(),
            [
                Message::JobOutputAck {
                    job_id: job.id,
                    offset: 4
                },
                Message::JobResultAck { job_id: job.id },
            ]
        );
        assert_eq!(head.state(job.number), JobState::Cancelled, "unchanged");
    }

    #[test]
    fn jobs_of_a_machine_that_is_shut_out_are_given_up() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let mut nuc = head.node("nuc", 2, 4);
        let on_pi = head.submit_on(1, 1, Some("pi"));
        let on_nuc = head.submit_on(1, 1, Some("nuc"));
        head.started(&pi, on_pi.id);
        pi.heard();
        nuc.heard();

        head.manager.handle(Event::Revoked { node_id: pi.id });
        let record = head.job(on_pi.number).record;
        assert_eq!(record.state, JobState::Failed);
        assert!(record.reason.unwrap().contains("shut out"));
        // Told to stop it, for what that is worth.
        assert_eq!(pi.heard(), [Message::JobCancel { job_id: on_pi.id }]);
        assert_eq!(head.state(on_nuc.number), JobState::Starting, "untouched");
    }

    // -- machines that come and go ---------------------------------------

    #[test]
    fn a_job_that_never_reached_its_machine_goes_back_into_the_queue() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit(1, 1);
        assert_eq!(pi.given(), [job.id]);

        // A heartbeat sent before the job arrived does not list it. On
        // the connection the job was sent on, that proves nothing.
        head.beat(&pi, &[]);
        assert_eq!(head.state(job.number), JobState::Starting);
        assert!(pi.heard().is_empty());

        // The connection is lost and made again, and the machine still
        // does not have the job: it was lost on the way. Only now is it
        // safe to give it out again.
        head.disconnect(&pi);
        assert_eq!(head.state(job.number), JobState::Starting, "not yet known");
        head.reconnect(&mut pi);
        head.beat(&pi, &[]);
        assert_eq!(pi.given(), [job.id], "given again");
        assert_eq!(head.state(job.number), JobState::Starting);
    }

    #[test]
    fn a_job_that_did_reach_its_machine_is_not_given_out_again() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let mut nuc = head.node("nuc", 4, 16);
        let job = head.submit_on(1, 1, Some("pi"));
        assert_eq!(pi.given(), [job.id]);

        // The connection breaks before the machine could say that the job
        // had started; when it is back, the job is among those it holds.
        head.disconnect(&pi);
        head.reconnect(&mut pi);
        head.beat(&pi, &[job.id]);
        assert!(pi.heard().is_empty());
        assert!(nuc.heard().is_empty());
        assert_eq!(head.state(job.number), JobState::Starting);

        head.started(&pi, job.id);
        assert_eq!(head.state(job.number), JobState::Running);
    }

    #[test]
    fn a_job_on_a_machine_that_stops_answering_stays_where_it_is() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let mut nuc = head.node("nuc", 4, 16);
        let job = head.submit_on(1, 1, Some("pi"));
        head.started(&pi, job.id);
        pi.heard();

        // Whether the machine lost its network or its power cannot be
        // told from here, so the job is neither failed nor run again.
        head.disconnect(&pi);
        head.manager.schedule();
        assert_eq!(head.state(job.number), JobState::Running);
        assert!(nuc.heard().is_empty());

        // It was the network: the job is still there, and goes on.
        head.reconnect(&mut pi);
        head.beat(&pi, &[job.id]);
        head.output(&pi, job.id, 0, b"still here\n");
        head.result(&pi, job.id, exited(0, 11));
        assert_eq!(head.state(job.number), JobState::Done);
    }

    #[test]
    fn a_running_job_its_machine_no_longer_knows_is_lost() {
        let mut head = Head::new();
        let pi = head.node("pi", 4, 4);
        let job = head.submit(1, 1);
        head.started(&pi, job.id);
        head.beat(&pi, &[job.id]);
        assert_eq!(head.state(job.number), JobState::Running);

        // A machine keeps a job until the head has its result. One that
        // lists nothing has lost its records.
        head.beat(&pi, &[]);
        let record = head.job(job.number).record;
        assert_eq!(record.state, JobState::Failed);
        assert!(record.reason.unwrap().contains("no longer knows this job"));
    }

    #[test]
    fn a_job_a_machine_holds_and_should_not_is_stopped_and_taken_off_its_hands() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let stray = Uuid::now_v7();

        head.beat(&pi, &[stray]);
        assert_eq!(pi.heard(), [Message::JobCancel { job_id: stray }]);
        head.started(&pi, stray);
        assert_eq!(pi.heard(), [Message::JobCancel { job_id: stray }]);
        head.output(&pi, stray, 0, b"whatever");
        head.result(&pi, stray, exited(0, 8));
        assert_eq!(
            pi.heard(),
            [
                Message::JobOutputAck {
                    job_id: stray,
                    offset: 8
                },
                Message::JobResultAck { job_id: stray },
            ]
        );
        assert!(head.log(stray).is_empty(), "nothing of it is kept");
    }

    #[test]
    fn a_job_of_one_machine_is_not_another_machines_to_report() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let mut nuc = head.node("nuc", 2, 2);
        let job = head.submit_on(1, 1, Some("pi"));
        head.started(&pi, job.id);
        pi.heard();

        // Another machine claims the job and its result.
        head.result(&nuc, job.id, exited(0, 0));
        assert_eq!(head.state(job.number), JobState::Running);
        assert_eq!(nuc.heard(), [Message::JobResultAck { job_id: job.id }]);
        head.started(&nuc, job.id);
        assert_eq!(nuc.heard(), [Message::JobCancel { job_id: job.id }]);
    }

    #[test]
    fn what_is_said_on_a_connection_that_has_been_replaced_is_ignored() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit(1, 1);
        head.started(&pi, job.id);
        let old_link = pi.link;
        head.reconnect(&mut pi);

        let stale = Node {
            id: pi.id,
            name: "pi".to_string(),
            link: old_link,
            inbox: mpsc::channel(1).1,
        };
        head.result(&stale, job.id, exited(0, 0));
        head.beat(&stale, &[]);
        assert_eq!(head.state(job.number), JobState::Running);
        // And the old connection going away does not take the new one
        // with it.
        head.disconnect(&stale);
        assert!(head.manager.links.contains_key(&pi.id));
    }

    #[test]
    fn a_connection_that_stops_taking_messages_is_given_up_and_its_job_requeued() {
        let mut head = Head::new();
        let id = Uuid::now_v7();
        head.report(id, "stuck", 4, 4 * GB, 3 * GB);
        // A connection whose queue is closed: nothing can be sent on it.
        let stuck = head.connect_as(id, "stuck", true);
        drop(stuck.inbox);

        let job = head.submit(1, 1);
        assert_eq!(
            head.state(job.number),
            JobState::Queued,
            "it never left the head, so it is certain the machine never had it"
        );
        assert!(!head.manager.links.contains_key(&id), "given up on");
        assert_eq!(head.job(job.number).record.node, None);
    }

    // -- a head that restarts ----------------------------------------------

    #[test]
    fn a_head_that_restarts_takes_up_its_jobs_where_they_were() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let done = head.submit(1, 1);
        let running = head.submit(1, 1);
        let starting = head.submit(1, 1);
        let queued = head.submit(4, 1);
        head.started(&pi, done.id);
        head.result(&pi, done.id, exited(0, 0));
        head.started(&pi, running.id);
        head.output(&pi, running.id, 0, b"before the restart\n");

        head.restart();
        let states: Vec<JobState> = (1..=4).map(|n| head.state(n)).collect();
        assert_eq!(
            states,
            [
                JobState::Done,
                JobState::Running,
                JobState::Starting,
                JobState::Queued
            ]
        );
        assert_eq!(
            head.job(running.number).record.output_bytes,
            19,
            "as much as there is in the file"
        );
        assert!(!head.job(running.number).node_up, "nobody has reported yet");

        // The machine comes back holding the job that was running, and
        // without the one it had been given just before the restart.
        head.report(pi.id, "pi", 4, 4 * GB, 3 * GB);
        head.reconnect(&mut pi);
        head.beat(&pi, &[running.id]);
        assert_eq!(head.state(running.number), JobState::Running);
        // The one that never arrived is given out again; the large one
        // still has no room next to the others.
        assert_eq!(pi.given(), [starting.id]);
        assert_eq!(head.state(queued.number), JobState::Queued);

        // The output goes on from where the head has it, whatever the
        // machine starts from.
        head.output(&pi, running.id, 0, b"before the restart\nand after\n");
        head.result(&pi, running.id, exited(0, 29));
        assert_eq!(head.log(running.id), b"before the restart\nand after\n");
        assert_eq!(head.state(running.number), JobState::Done);

        // And numbers go on from where they were.
        assert_eq!(head.submit(1, 1).number, 5);
    }

    #[test]
    fn what_a_machine_says_again_of_its_jobs_is_not_written_down_again() {
        // Regression test: a head that had just taken over wrote down once
        // more, for each job that was running, that it was running, and did
        // nothing else meanwhile. With a disk that was busy: for seconds each.
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit(1, 1);
        head.started(&pi, job.id);
        head.output(&pi, job.id, 0, b"before the restart\n");
        head.restart();
        head.report(pi.id, "pi", 4, 4 * GB, 3 * GB);
        head.reconnect(&mut pi);
        // From here on the disk refuses whatever is to be written, and that it
        // was asked to is known.
        head.manager.store.refuse_writes(true);
        head.started(&pi, job.id);
        head.beat(&pi, &[job.id]);
        assert_eq!(head.state(job.number), JobState::Running);
        assert!(!head.manager.store.refused(), "there was nothing to write");

        // What is new is written.
        head.says(
            &pi,
            Message::JobStarted {
                job_id: job.id,
                cwd: "/home/ann/elsewhere".to_string(),
                limits_enforced: true,
            },
        );
        assert!(head.manager.store.refused());
    }

    #[test]
    fn a_head_restarted_while_its_machines_ran_jobs_promises_only_what_is_surely_free() {
        let mut head = Head::new();
        let mut big = head.node("big", 8, 16);
        let first = head.submit(1, 8);
        head.started(&big, first.id);

        head.restart();
        // Back, running the job, and reporting 10 GB free. Of the 6 in
        // use, how much is the job's and how much other things'? This
        // head has never seen the machine at rest.
        head.report(big.id, "big", 8, 16 * GB, 10 * GB);
        head.reconnect(&mut big);
        head.beat(&big, &[first.id]);
        assert_eq!(head.manager.mem_outside.get(&big.id), None);

        // 16 less the 8 promised would be 8. But only 10 - 8 are surely
        // free if the job has not taken its share yet.
        let too_bold = head.submit(1, 4);
        assert!(big.given().is_empty());
        assert_eq!(head.state(too_bold.number), JobState::Queued);
        head.manager.cancel(too_bold.number).unwrap();
        let safe = head.submit(1, 2);
        assert_eq!(big.given(), [safe.id]);
    }

    // -- what the command line asks ----------------------------------------

    #[test]
    fn jobs_are_listed_oldest_first_with_the_recent_ones_that_ended() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 64, 64);
        // Fourteen that have ended, then two that have not.
        for _ in 0..14 {
            let job = head.submit(1, 1);
            head.started(&pi, job.id);
            head.result(&pi, job.id, exited(0, 0));
        }
        head.submit(1, 1);
        head.submit(1, 1);
        pi.heard();

        let numbers = |jobs: Vec<JobView>| jobs.iter().map(|j| j.record.number).collect::<Vec<_>>();
        let (listed, more_ended) = head.manager.list(false).unwrap();
        let listed = numbers(listed);
        assert_eq!(
            listed.len(),
            12,
            "the ten latest that ended, and the two that have not"
        );
        assert!(listed.is_sorted());
        assert_eq!(listed[10..], [15, 16]);
        assert!(!listed.contains(&1));
        assert!(more_ended, "four are left out");

        let (all, more_ended) = head.manager.list(true).unwrap();
        assert_eq!(numbers(all), (1..=16).collect::<Vec<_>>());
        assert!(!more_ended);
    }

    #[test]
    fn a_short_list_leaves_nothing_out_and_says_so() {
        let mut head = Head::new();
        let pi = head.node("pi", 64, 64);
        for _ in 0..10 {
            let job = head.submit(1, 1);
            head.started(&pi, job.id);
            head.result(&pi, job.id, exited(0, 0));
        }
        let (listed, more_ended) = head.manager.list(false).unwrap();
        assert_eq!(listed.len(), 10);
        assert!(!more_ended);
    }

    #[test]
    fn a_job_nobody_knows_is_said_to_be_unknown() {
        let mut head = Head::new();
        assert!(head.manager.get(7).unwrap().is_none());
        assert!(matches!(head.manager.cancel(7), Err(Error::NoSuchJob(7))));
        assert!(head.manager.list(false).unwrap().0.is_empty());
    }

    #[test]
    fn a_job_that_cannot_be_run_is_refused_and_not_recorded() {
        let mut head = Head::new();
        let mut refuse = |change: &dyn Fn(&mut Submission)| {
            let mut submission = submission(spec(&["./sim"]));
            change(&mut submission);
            match head.manager.submit(submission) {
                Err(Error::JobRefused(why)) => why,
                other => panic!("expected the job to be refused, got {other:?}"),
            }
        };
        refuse(&|s| s.spec.argv.clear());
        refuse(&|s| s.spec.cpus = 0);
        refuse(&|s| s.spec.mem_bytes = 1);
        refuse(&|s| s.spec.cwd = "relative".to_string());
        refuse(&|s| s.node = Some("two words".to_string()));
        // With the variable the head adds, there is one too many.
        refuse(&|s| {
            s.spec.env = (0..clusterd_proto::MAX_JOB_ENV_VARS)
                .map(|i| (format!("V{i}"), String::new()))
                .collect()
        });
        assert!(head.manager.list(true).unwrap().0.is_empty());
        assert_eq!(head.submit(1, 1).number, 1, "no number was used up");
    }

    #[test]
    fn a_job_is_told_its_number_and_its_run_unless_it_sets_them_itself() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let env_of = |pi: &mut Node| match pi.heard().as_slice() {
            [Message::JobAssign { spec, .. }] => spec.env.clone(),
            other => panic!("{other:?}"),
        };
        let pair = |name: &str, value: &str| (name.to_string(), value.to_string());

        let mut asked = spec(&["./sim"]);
        asked.env = vec![pair("SEED", "41")];
        let job = head
            .manager
            .submit(Submission {
                retries: 1,
                ..submission(asked)
            })
            .unwrap()
            .record;
        assert_eq!(
            env_of(&mut pi),
            [
                pair(JOB_NUMBER_VAR, "1"),
                pair(JOB_RUN_VAR, "1"),
                pair("SEED", "41")
            ]
        );
        // Lost and run again: the same number, the next run.
        head.started(&pi, job.id);
        pi.heard();
        head.result(
            &pi,
            job.id,
            lost("the machine restarted while the job was running", 0),
        );
        let told = pi.heard();
        match &told[1..] {
            [Message::JobAssign { spec, .. }] => assert_eq!(
                spec.env[..2],
                [pair(JOB_NUMBER_VAR, "1"), pair(JOB_RUN_VAR, "2")]
            ),
            other => panic!("{other:?}"),
        }

        let mut own = spec(&["./sim"]);
        own.env = vec![pair(JOB_NUMBER_VAR, "mine"), pair(JOB_RUN_VAR, "mine too")];
        head.manager.submit(submission(own)).unwrap();
        assert_eq!(
            env_of(&mut pi),
            [pair(JOB_NUMBER_VAR, "mine"), pair(JOB_RUN_VAR, "mine too")]
        );
    }

    #[test]
    fn jobs_that_ended_long_ago_are_forgotten_with_their_output() {
        let mut head = Head::new();
        let pi = head.node("pi", 4, 4);
        let old = head.submit(1, 1);
        let recent = head.submit(1, 1);
        for job in [&old, &recent] {
            head.started(&pi, job.id);
            head.output(&pi, job.id, 0, b"output\n");
            head.result(&pi, job.id, exited(0, 7));
        }
        // The first ended forty days ago.
        let mut record = head.job(old.number).record;
        record.finished = Some(SystemTime::now() - Duration::from_secs(40 * 86_400));
        head.manager.store.save(&record).unwrap();

        head.manager.forget_old_jobs();
        assert!(head.manager.get(old.number).unwrap().is_none());
        assert!(!log(&head.manager.logs_dir, old.id).path().exists());
        assert_eq!(head.state(recent.number), JobState::Done);
        assert_eq!(head.log(recent.id), b"output\n");

        // Not looked at again until some hours have passed.
        let mut record = head.job(recent.number).record;
        record.finished = Some(SystemTime::now() - Duration::from_secs(40 * 86_400));
        head.manager.store.save(&record).unwrap();
        head.manager.forget_old_jobs();
        assert!(head.manager.get(recent.number).unwrap().is_some());
    }

    // -- files that travel with a job ------------------------------------

    #[test]
    fn files_to_send_with_a_job_are_taken_from_where_the_command_left_them() {
        let mut head = Head::new();
        let archive: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
        let staged = head.stage("abc.tar", &archive);
        let mut pi = head.node("pi", 4, 4);

        let job = head.submit_files(Some("abc.tar"), 0);
        assert_eq!(job.spec.input_len, 70_000, "as long as the archive is");
        let kept = input_archive_path(head.dir.path(), job.id);
        assert_eq!(std::fs::read(&kept).unwrap(), archive);
        // The command that put it there removes it: it may submit more
        // jobs with the same files.
        assert!(staged.exists());
        match pi.heard().as_slice() {
            [Message::JobAssign { job_id, spec }] => {
                assert_eq!(*job_id, job.id);
                assert_eq!((spec.input_len, spec.collect), (70_000, true));
            }
            other => panic!("{other:?}"),
        }

        // The machine says how much it has, and is sent what follows: all
        // of it, since it is less than may be on its way at once.
        head.asks(&pi, job.id, 0);
        assert_eq!(
            pi.input(job.id),
            [(0, 32_768), (32_768, 32_768), (65_536, 4464)]
        );
        // It says so again as each piece arrives, and is sent nothing
        // twice.
        for have in [32_768, 65_536, 70_000, 1 << 40] {
            head.asks(&pi, job.id, have);
            assert!(pi.heard().is_empty(), "{have}");
        }
        // Asked again from further back, as after a reconnection: sent
        // again from there.
        head.asks(&pi, job.id, 65_536);
        assert_eq!(pi.input(job.id), [(65_536, 4464)]);
        // And what was sent is what was left for the head, byte for byte.
        head.asks(&pi, job.id, 0);
        let mut received = Vec::new();
        for message in pi.heard() {
            match message {
                Message::JobInput { offset, data, .. } => {
                    assert_eq!(offset, received.len() as u64);
                    received.extend_from_slice(&data);
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(received, archive);
        // A machine that was not given the job is sent none of it.
        let mut nuc = head.node("nuc", 2, 4);
        head.asks(&nuc, job.id, 0);
        assert!(nuc.heard().is_empty());

        // Once the job is over the head has no more use for them.
        head.started(&pi, job.id);
        head.result(&pi, job.id, exited(0, 0));
        assert_eq!(head.state(job.number), JobState::Done);
        assert!(!kept.exists());
        assert!(!kept.parent().unwrap().exists(), "nor for their directory");
    }

    #[test]
    fn no_more_than_a_window_of_a_jobs_files_is_on_its_way_at_once() {
        let mut head = Head::new();
        let piece = MAX_JOB_OUTPUT_CHUNK as u64;
        // Two megabytes: four times the window.
        head.stage("big.tar", &vec![7u8; 2 << 20]);
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit_files(Some("big.tar"), 0);
        pi.heard();

        head.asks(&pi, job.id, 0);
        let sent = pi.input(job.id);
        assert_eq!(sent.len() as u64, INPUT_WINDOW / piece);
        assert_eq!(sent.last(), Some(&(INPUT_WINDOW - piece, piece as usize)));
        // Each piece that arrives makes room for one more.
        head.asks(&pi, job.id, piece);
        assert_eq!(pi.input(job.id), [(INPUT_WINDOW, piece as usize)]);
        head.asks(&pi, job.id, 3 * piece);
        assert_eq!(
            pi.input(job.id),
            [
                (INPUT_WINDOW + piece, piece as usize),
                (INPUT_WINDOW + 2 * piece, piece as usize)
            ]
        );
        // The machine says again where it is: a piece did not arrive, or
        // was not kept. Everything from there is sent again.
        head.asks(&pi, job.id, 3 * piece);
        let again = pi.input(job.id);
        assert_eq!(again.first(), Some(&(3 * piece, piece as usize)));
        assert_eq!(again.len() as u64, INPUT_WINDOW / piece);
    }

    #[test]
    fn the_files_of_one_job_at_a_time_are_sent_to_a_machine_the_oldest_first() {
        let mut head = Head::new();
        head.stage("a.tar", &[1u8; 100_000]);
        head.stage("b.tar", &[2u8; 50_000]);
        head.stage("c.tar", &[3u8; 10]);
        let mut pi = head.node("pi", 8, 8);
        let first = head.submit_files(Some("a.tar"), 0);
        let second = head.submit_files(Some("b.tar"), 0);
        let third = head.submit_files(Some("c.tar"), 0);
        pi.heard();

        // The machine asks for all three. The oldest is sent its files;
        // the others wait their turn.
        head.asks(&pi, first.id, 0);
        assert_eq!(pi.input(first.id).len(), 4);
        head.asks(&pi, second.id, 0);
        head.asks(&pi, third.id, 0);
        head.asks(&pi, first.id, 65_536);
        assert!(pi.heard().is_empty());
        // When the oldest has everything, the next is sent its files
        // without having to ask again, and then the one after it.
        head.asks(&pi, first.id, 100_000);
        assert_eq!(pi.input(second.id), [(0, 32_768), (32_768, 17_232)]);
        head.asks(&pi, second.id, 50_000);
        assert_eq!(pi.input(third.id), [(0, 10)]);

        // Nor does one that has started, whether or not its machine said
        // that it had the last piece.
        head.asks(&pi, third.id, 10);
        let early = head.submit_files(Some("c.tar"), 0);
        let late = head.submit_files(Some("c.tar"), 0);
        pi.heard();
        head.asks(&pi, early.id, 0);
        assert_eq!(pi.input(early.id), [(0, 10)]);
        head.asks(&pi, late.id, 0);
        assert!(pi.heard().is_empty());
        head.started(&pi, early.id);
        assert_eq!(pi.input(late.id), [(0, 10)]);

        // A job that ends while it is being served does not hold up the
        // one behind it: the head looks every second.
        let mut nuc = head.node("nuc", 8, 8);
        let stopped = head.submit_job(Some("nuc"), 0, |spec| *spec = collected(&["./sim"]));
        let waiting = head.submit_files(Some("c.tar"), 0);
        assert_eq!(head.job(waiting.number).record.node.unwrap().1, "nuc");
        // (No files go with the first of them; give it some.)
        let mut record = head.job(stopped.number).record;
        record.spec.input_len = 1 << 20;
        head.manager.active.get_mut(&stopped.number).unwrap().record = record;
        std::fs::create_dir_all(
            input_archive_path(head.dir.path(), stopped.id)
                .parent()
                .unwrap(),
        )
        .unwrap();
        std::fs::write(
            input_archive_path(head.dir.path(), stopped.id),
            vec![9u8; 1 << 20],
        )
        .unwrap();
        nuc.heard();
        head.asks(&nuc, stopped.id, 0);
        head.asks(&nuc, waiting.id, 0);
        assert_eq!(
            nuc.input(stopped.id).len() as u64,
            INPUT_WINDOW / MAX_JOB_OUTPUT_CHUNK as u64
        );
        // It is stopped, and its machine says that it never started.
        head.manager.cancel(stopped.number).unwrap();
        let mut never_started = JobResult::failed("it was cancelled before it had started");
        never_started.cancelled = true;
        head.result(&nuc, stopped.id, never_started);
        assert_eq!(head.state(stopped.number), JobState::Cancelled);
        nuc.heard();
        head.manager.feed(nuc.id);
        assert_eq!(nuc.input(waiting.id), [(0, 10)]);
    }

    #[test]
    fn a_job_whose_files_are_no_longer_on_the_head_fails_and_says_so() {
        let mut head = Head::new();
        head.stage("abc.tar", &[7u8; 5000]);
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit_files(Some("abc.tar"), 0);
        pi.heard();
        std::fs::remove_file(input_archive_path(head.dir.path(), job.id)).unwrap();

        head.asks(&pi, job.id, 0);
        let record = head.job(job.number).record;
        assert_eq!(record.state, JobState::Failed);
        assert!(record.reason.unwrap().contains("no longer on the head"));
        assert_eq!(pi.heard(), [Message::JobCancel { job_id: job.id }]);
    }

    #[test]
    fn files_that_are_not_where_they_should_be_or_are_too_many_are_refused() {
        let mut head = Head::new();
        head.stage("abc.tar", &[7u8; 5000]);
        let mut refuse = |name: &str, change: &dyn Fn(&mut Submission)| {
            let mut submission = submission(collected(&["./sim"]));
            submission.input_archive = Some(name.to_string());
            change(&mut submission);
            match head.manager.submit(submission) {
                Err(Error::JobRefused(why)) => why,
                other => panic!("expected the job to be refused, got {other:?}"),
            }
        };

        // Nothing but a name in the staging directory is ever taken.
        for name in [
            "missing.tar",
            "../state.db",
            "/etc/passwd",
            "",
            ".",
            "..",
            "sub/abc.tar",
        ] {
            let why = refuse(name, &|_| {});
            assert!(why.contains("are not where"), "{name}: {why}");
        }
        // Files, and no directory of its own to put them in.
        let why = refuse("abc.tar", &|s| s.spec.collect = false);
        assert!(why.contains("a directory of its own"), "{why}");
        // More than can be sent. (A file with nothing in it but its
        // length takes no room.)
        let huge = staging_dir(head.dir.path()).join("huge.tar");
        File::create(&huge)
            .unwrap()
            .set_len(clusterd_proto::MAX_JOB_INPUT_BYTES + 1)
            .unwrap();
        let why = refuse("huge.tar", &|_| {});
        assert!(why.contains("at most 1 GiB"), "{why}");
        let why = refuse("abc.tar", &|s| s.retries = MAX_JOB_RETRIES + 1);
        assert!(why.contains("at most 100 times"), "{why}");

        // Nothing was recorded, and nothing kept, for any of them.
        assert!(head.manager.active.is_empty());
        assert_eq!(head.kept_for_jobs(), Vec::<String>::new());

        // An archive with nothing in it is no files at all.
        head.stage("empty.tar", &[]);
        let job = head.submit_files(Some("empty.tar"), 0);
        assert_eq!(job.spec.input_len, 0);
        assert_eq!(head.kept_for_jobs(), Vec::<String>::new());
    }

    #[test]
    fn a_job_that_cannot_be_written_down_leaves_none_of_its_files_behind() {
        let mut head = Head::new();
        head.stage("abc.tar", &[7u8; 5000]);
        head.manager.store.refuse_writes(true);
        let mut with_files = submission(collected(&["./sim"]));
        with_files.input_archive = Some("abc.tar".to_string());
        let refused = head.manager.submit(with_files);
        assert!(matches!(refused, Err(Error::StateDb { .. })), "{refused:?}");
        assert_eq!(head.kept_for_jobs(), Vec::<String>::new());
    }

    #[test]
    fn files_a_job_left_are_kept_as_they_arrive_and_named_when_its_result_vouches_for_them() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit_files(None, 0);
        head.started(&pi, job.id);
        pi.heard();
        let ack = |offset| Message::JobFilesAck {
            job_id: job.id,
            offset,
        };
        let part = files_part_path(head.dir.path(), job.id);
        let whole = files_archive_path(head.dir.path(), job.id);

        head.files(&pi, job.id, 0, b"0123456789");
        assert_eq!(pi.heard(), [ack(10)]);
        // The same piece again; one that overlaps; one from further on.
        head.files(&pi, job.id, 0, b"0123456789");
        assert_eq!(pi.heard(), [ack(10)]);
        head.files(&pi, job.id, 5, b"56789abcde");
        assert_eq!(pi.heard(), [ack(15)]);
        head.files(&pi, job.id, 100, b"too far");
        assert_eq!(pi.heard(), [ack(15)]);
        assert_eq!(std::fs::read(&part).unwrap(), b"0123456789abcde");
        assert!(!whole.exists(), "not an archive until it is all there");
        assert_eq!(head.job(job.number).record.files_bytes, 15);

        // A result that speaks of more than is here is not recorded: the
        // machine is told where both stand.
        let mut result = exited(0, 0);
        result.files_len = 20;
        result.files_note = Some("1 thing(s) it left were not brought back".to_string());
        head.result(&pi, job.id, result.clone());
        assert_eq!(
            pi.heard(),
            [
                Message::JobOutputAck {
                    job_id: job.id,
                    offset: 0
                },
                ack(15)
            ]
        );
        assert_eq!(head.state(job.number), JobState::Running);

        head.files(&pi, job.id, 15, b"fghij");
        head.result(&pi, job.id, result);
        assert_eq!(
            pi.heard(),
            [ack(20), Message::JobResultAck { job_id: job.id }]
        );
        let record = head.job(job.number).record;
        assert_eq!(record.state, JobState::Done);
        assert_eq!(record.files_bytes, 20);
        assert_eq!(
            record.files_note.as_deref(),
            Some("1 thing(s) it left were not brought back")
        );
        assert_eq!(std::fs::read(&whole).unwrap(), b"0123456789abcdefghij");
        assert!(!part.exists());
    }

    #[test]
    fn a_job_that_left_no_files_leaves_nothing_on_the_head() {
        let mut head = Head::new();
        let pi = head.node("pi", 4, 4);
        let job = head.submit_files(None, 0);
        head.started(&pi, job.id);
        // Pieces arrived, and then the machine could no longer read the
        // rest: the result says that there are none after all.
        head.files(&pi, job.id, 0, b"half an archive");
        let mut result = exited(0, 0);
        result.files_note = Some("the files it left could no longer be read".to_string());
        head.result(&pi, job.id, result);

        let record = head.job(job.number).record;
        assert_eq!((record.state, record.files_bytes), (JobState::Done, 0));
        assert!(record.files_note.is_some());
        assert_eq!(head.kept_for_jobs(), Vec::<String>::new());
    }

    #[test]
    fn a_machine_that_sends_more_files_than_the_job_may_leave_is_cut_off() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let allowed = head
            .manager
            .submit(Submission {
                spec: JobSpec {
                    max_files_bytes: 10,
                    ..collected(&["./sim"])
                },
                ..submission(spec(&["unused"]))
            })
            .unwrap()
            .record;
        // And one that was to leave none at all.
        let plain = head.submit(1, 1);
        pi.heard();

        head.files(&pi, allowed.id, 0, b"0123456789");
        assert_eq!(head.state(allowed.number), JobState::Starting, "up to it");
        pi.heard();
        head.files(&pi, allowed.id, 10, b"x");
        head.files(&pi, plain.id, 0, b"x");
        for job in [&allowed, &plain] {
            let record = head.job(job.number).record;
            assert_eq!(record.state, JobState::Failed);
            assert!(record.reason.unwrap().contains("more files than"));
        }
        assert_eq!(
            pi.heard(),
            [
                Message::JobCancel { job_id: allowed.id },
                Message::JobCancel { job_id: plain.id }
            ]
        );
        assert_eq!(head.kept_for_jobs(), Vec::<String>::new(), "and none kept");
    }

    #[test]
    fn files_the_head_cannot_store_are_not_acknowledged_and_are_taken_later() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit_files(None, 0);
        head.started(&pi, job.id);
        pi.heard();
        // Something in the way: a write that fails, as on a full disk.
        let part = files_part_path(head.dir.path(), job.id);
        std::fs::create_dir_all(&part).unwrap();

        head.files(&pi, job.id, 0, b"archive");
        assert_eq!(
            pi.heard(),
            [Message::JobFilesAck {
                job_id: job.id,
                offset: 0
            }]
        );
        std::fs::remove_dir(&part).unwrap();
        head.files(&pi, job.id, 0, b"archive");
        let mut result = exited(0, 0);
        result.files_len = 7;
        head.result(&pi, job.id, result);
        assert_eq!(head.state(job.number), JobState::Done);
        assert_eq!(
            std::fs::read(files_archive_path(head.dir.path(), job.id)).unwrap(),
            b"archive"
        );
    }

    #[test]
    fn a_result_that_could_not_be_recorded_is_taken_when_it_is_sent_again_files_and_all() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit_files(None, 0);
        head.started(&pi, job.id);
        head.files(&pi, job.id, 0, b"archive");
        pi.heard();
        let mut result = exited(0, 0);
        result.files_len = 7;

        head.manager.store.refuse_writes(true);
        head.result(&pi, job.id, result.clone());
        assert_eq!(
            pi.heard(),
            [
                Message::JobOutputAck {
                    job_id: job.id,
                    offset: 0
                },
                Message::JobFilesAck {
                    job_id: job.id,
                    offset: 7
                }
            ],
            "not acknowledged"
        );
        assert_eq!(head.state(job.number), JobState::Running);

        head.manager.store.refuse_writes(false);
        head.result(&pi, job.id, result);
        assert_eq!(pi.heard(), [Message::JobResultAck { job_id: job.id }]);
        assert_eq!(head.state(job.number), JobState::Done);
        assert_eq!(
            std::fs::read(files_archive_path(head.dir.path(), job.id)).unwrap(),
            b"archive"
        );
    }

    #[test]
    fn a_head_that_restarts_while_files_arrive_goes_on_from_what_it_has() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit_files(None, 0);
        head.started(&pi, job.id);
        head.output(&pi, job.id, 0, b"out\n");
        head.files(&pi, job.id, 0, b"0123456789");

        head.restart();
        assert_eq!(head.job(job.number).record.files_bytes, 10);
        head.reconnect(&mut pi);
        // The machine starts again from what was last acknowledged to
        // it, or from nothing; either way it is told where the head is.
        head.files(&pi, job.id, 0, b"01234");
        assert_eq!(
            pi.heard(),
            [Message::JobFilesAck {
                job_id: job.id,
                offset: 10
            }]
        );
        head.files(&pi, job.id, 10, b"abcde");
        // And the head restarts once more, between the last piece and
        // the result: nothing of this job is open in the new one, and
        // what the old one wrote is still put on disk before the result.
        head.restart();
        head.reconnect(&mut pi);
        let mut result = exited(0, 4);
        result.files_len = 15;
        head.result(&pi, job.id, result);
        assert_eq!(head.state(job.number), JobState::Done);
        assert_eq!(
            std::fs::read(files_archive_path(head.dir.path(), job.id)).unwrap(),
            b"0123456789abcde"
        );
        assert_eq!(head.log(job.id), b"out\n");
    }

    #[test]
    fn files_that_were_arriving_when_the_head_went_down_are_asked_for_again() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit_files(None, 0);
        head.started(&pi, job.id);
        head.files(&pi, job.id, 0, b"0123456789");

        // The machine the head is on was started after that was written.
        let later = SystemTime::now() + Duration::from_secs(3600);
        let table = Arc::new(Mutex::new(NodeTable::new(Duration::from_secs(15))));
        let (manager, _jobs) = Manager::open_on(
            head.dir.path(),
            table.clone(),
            Some(later),
            Uuid::nil(),
            None,
        )
        .unwrap();
        (head.table, head.manager) = (table, manager);
        assert_eq!(head.job(job.number).record.files_bytes, 0);
        assert!(!files_part_path(head.dir.path(), job.id).exists());

        head.reconnect(&mut pi);
        head.files(&pi, job.id, 10, b"abcde");
        assert_eq!(
            pi.heard(),
            [Message::JobFilesAck {
                job_id: job.id,
                offset: 0
            }],
            "from the start"
        );
    }

    #[test]
    fn a_job_stopped_for_running_too_long_has_failed_whatever_it_exited_with() {
        let mut head = Head::new();
        let pi = head.node("pi", 4, 4);
        let job = head.submit(1, 1);
        head.started(&pi, job.id);
        let mut result = exited(0, 0);
        result.timed_out = true;
        head.result(&pi, job.id, result);
        let record = head.job(job.number).record;
        assert_eq!(record.state, JobState::Failed);
        assert!(record.timed_out);
        assert_eq!(record.exit_code, Some(0));
    }

    // -- jobs that are run again -----------------------------------------

    /// What a machine reports of a job whose supervisor is gone.
    fn lost(why: &str, output_len: u64) -> JobResult {
        JobResult {
            output_len,
            lost: true,
            ..JobResult::failed(why)
        }
    }

    #[test]
    fn a_job_that_is_lost_is_run_again_as_often_as_was_asked_and_no_more() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit_files(None, 1);
        head.started(&pi, job.id);
        head.output(&pi, job.id, 0, b"from the first run\n");
        pi.heard();

        head.result(
            &pi,
            job.id,
            lost("the machine restarted while the job was running", 19),
        );
        // Taken off the machine's hands, and given out again at once —
        // to the same machine, which is back and has room — as a job the
        // machine has never heard of.
        let heard = pi.heard();
        assert_eq!(heard[0], Message::JobResultAck { job_id: job.id });
        let second = match &heard[1..] {
            [Message::JobAssign { job_id, spec }] => {
                assert_eq!(spec.argv, job.spec.argv);
                *job_id
            }
            other => panic!("{other:?}"),
        };
        assert_ne!(second, job.id);
        let record = head.job(job.number).record;
        assert_eq!(record.id, second);
        assert_eq!((record.number, record.attempt), (job.number, 2));
        assert_eq!(record.state, JobState::Starting);
        assert_eq!((record.started, record.output_bytes), (None, 0));
        assert_eq!(
            record.earlier.as_deref(),
            Some("run 1, on pi, was lost: the machine restarted while the job was running")
        );
        // What the first run wrote is kept, as the run before's.
        assert_eq!(record.previous_id, Some(job.id));
        assert_eq!(head.log(job.id), b"from the first run\n");

        // What is still said about the first run is about no job at all,
        // and adds nothing to what was kept of it.
        head.output(&pi, job.id, 19, b"more\n");
        head.started(&pi, job.id);
        assert_eq!(
            pi.heard(),
            [
                Message::JobOutputAck {
                    job_id: job.id,
                    offset: 24
                },
                Message::JobCancel { job_id: job.id }
            ]
        );
        assert_eq!(head.job(job.number).record.output_bytes, 0);
        assert_eq!(head.log(job.id), b"from the first run\n");

        // Lost again: that was the one time it could be run again.
        head.started(&pi, second);
        head.result(
            &pi,
            second,
            lost("the machine restarted while the job was running", 0),
        );
        let record = head.job(job.number).record;
        assert_eq!(record.state, JobState::Failed);
        assert_eq!(
            record.reason.as_deref(),
            Some("the machine restarted while the job was running")
        );
        assert_eq!(record.attempt, 2);
        assert!(
            record.earlier.is_some(),
            "and it still says what came before"
        );
    }

    #[test]
    fn a_job_that_was_not_to_be_run_again_fails_when_it_is_lost() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit(1, 1);
        head.started(&pi, job.id);
        pi.heard();
        head.result(
            &pi,
            job.id,
            lost("the machine restarted while the job was running", 0),
        );
        assert_eq!(pi.heard(), [Message::JobResultAck { job_id: job.id }]);
        let record = head.job(job.number).record;
        assert_eq!((record.state, record.attempt), (JobState::Failed, 1));
        assert_eq!(record.earlier, None);
    }

    #[test]
    fn a_job_that_ended_is_not_run_again_however_it_ended() {
        let mut head = Head::new();
        let pi = head.node("pi", 4, 4);
        // It failed; it ran out of memory; it was stopped: none of them
        // is being lost.
        let mut killed = exited(0, 0);
        killed.outcome = JobOutcome::Signaled(9);
        killed.out_of_memory = true;
        let mut stopped = exited(0, 0);
        stopped.cancelled = true;
        for (result, state) in [
            (exited(3, 0), JobState::Failed),
            (killed, JobState::Failed),
            (stopped, JobState::Cancelled),
            (
                JobResult::failed("could not start `./sim`"),
                JobState::Failed,
            ),
        ] {
            let job = head.submit_files(None, 5);
            head.started(&pi, job.id);
            head.result(&pi, job.id, result);
            let record = head.job(job.number).record;
            assert_eq!((record.state, record.attempt), (state, 1));
        }
    }

    #[test]
    fn the_files_sent_with_a_job_go_with_it_when_it_is_run_again() {
        let mut head = Head::new();
        head.stage("abc.tar", &[7u8; 5000]);
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit_files(Some("abc.tar"), 1);
        head.started(&pi, job.id);
        head.files(&pi, job.id, 0, b"left by the first run");
        pi.heard();

        head.result(
            &pi,
            job.id,
            lost("the machine restarted while the job was running", 0),
        );
        let second = head.job(job.number).record.id;
        assert_ne!(second, job.id);
        assert_eq!(head.kept_for_jobs(), [format!("{second}/input.tar")]);
        pi.heard();
        head.asks(&pi, second, 0);
        assert_eq!(pi.input(second), [(0, 5000)]);
    }

    #[test]
    fn a_job_whose_files_are_gone_cannot_be_run_again_and_says_both_things() {
        let mut head = Head::new();
        head.stage("abc.tar", &[7u8; 5000]);
        let pi = head.node("pi", 4, 4);
        let job = head.submit_files(Some("abc.tar"), 1);
        head.started(&pi, job.id);
        std::fs::remove_file(input_archive_path(head.dir.path(), job.id)).unwrap();

        head.result(
            &pi,
            job.id,
            lost("the machine restarted while the job was running", 0),
        );
        let record = head.job(job.number).record;
        assert_eq!((record.state, record.attempt), (JobState::Failed, 1));
        let reason = record.reason.unwrap();
        assert!(reason.contains("the machine restarted"), "{reason}");
        assert!(reason.contains("could not be run again"), "{reason}");
        assert_eq!(head.kept_for_jobs(), Vec::<String>::new());
    }

    #[test]
    fn a_job_that_cannot_be_written_down_as_run_again_stays_until_it_can() {
        let mut head = Head::new();
        head.stage("abc.tar", &[7u8; 5000]);
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit_files(Some("abc.tar"), 1);
        head.started(&pi, job.id);
        pi.heard();
        let was_lost = lost("the machine restarted while the job was running", 0);

        head.manager.store.refuse_writes(true);
        head.result(&pi, job.id, was_lost.clone());
        assert!(
            !pi.heard()
                .contains(&Message::JobResultAck { job_id: job.id }),
            "the machine keeps it: the head has nothing to show for it yet"
        );
        let record = head.job(job.number).record;
        assert_eq!((record.id, record.state), (job.id, JobState::Running));
        assert_eq!(head.kept_for_jobs(), [format!("{}/input.tar", job.id)]);

        head.manager.store.refuse_writes(false);
        head.result(&pi, job.id, was_lost);
        let record = head.job(job.number).record;
        assert_ne!(record.id, job.id);
        assert_eq!(record.attempt, 2);
        assert_eq!(head.kept_for_jobs(), [format!("{}/input.tar", record.id)]);
    }

    #[test]
    fn only_jobs_that_may_be_run_again_are_given_up_on_when_their_machine_stays_away() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 8, 8);
        let mut nuc = head.node("nuc", 2, 4);
        // All three go to the larger machine.
        let again = head.submit_job(None, 2, |_| {});
        let once = head.submit(1, 1);
        let stopping = head.submit_job(None, 2, |_| {});
        assert_eq!(pi.given(), [again.id, once.id, stopping.id]);
        for job in [&again, &once, &stopping] {
            head.started(&pi, job.id);
        }
        head.manager.cancel(stopping.number).unwrap();
        pi.heard();
        nuc.heard();

        // Away, but not for long: nothing changes.
        head.disconnect(&pi);
        head.manager.give_up_on_absent();
        for job in [&again, &once, &stopping] {
            assert_eq!(head.state(job.number), JobState::Running);
        }

        // Away for as long as it takes.
        head.manager.lost_after = Some(Duration::ZERO);
        head.manager.give_up_on_absent();
        let record = head.job(again.number).record;
        assert_eq!((record.state, record.attempt), (JobState::Starting, 2));
        assert_eq!(record.node.as_ref().map(|n| n.1.as_str()), Some("nuc"));
        assert!(
            record
                .earlier
                .as_deref()
                .is_some_and(|why| why.starts_with("run 1, on pi, was lost: pi did not answer for")),
            "{:?}",
            record.earlier
        );
        assert_eq!(nuc.given(), [record.id]);
        // The one that was to run once stays: its machine may be running
        // it still. And so does the one someone asked to stop.
        assert_eq!(head.state(once.number), JobState::Running);
        assert_eq!(head.state(stopping.number), JobState::Running);

        // The machine comes back, with the run that was given up on: it
        // is told to stop it, and what it says of it changes nothing.
        head.reconnect(&mut pi);
        head.beat(&pi, &[again.id, once.id, stopping.id]);
        let told = pi.heard();
        assert!(
            told.contains(&Message::JobCancel { job_id: again.id }),
            "{told:?}"
        );
        assert!(!told.contains(&Message::JobCancel { job_id: once.id }));
        head.result(&pi, again.id, exited(0, 0));
        assert_eq!(pi.heard(), [Message::JobResultAck { job_id: again.id }]);
        assert_eq!(head.job(again.number).record.state, JobState::Starting);
        // A machine that is connected is not given up on, however long
        // its jobs take.
        head.manager.give_up_on_absent();
        assert_eq!(head.state(once.number), JobState::Running);
    }

    #[test]
    fn a_machine_whose_return_is_waiting_to_be_heard_is_not_given_up_on() {
        // Regression test: a head whose own disk had held it up for longer
        // than a machine may stay away moved the jobs of one that had been
        // back all along, only because it looked at the clock first.
        let mut head = Head::new();
        let (events, receiver) = mpsc::channel(EVENT_QUEUE);
        head.manager.first = receiver;
        let pi = head.node("pi", 8, 8);
        let nuc = head.node("nuc", 8, 8);
        let there = head.submit_job(Some("pi"), 1, |_| {});
        let gone = head.submit_job(Some("nuc"), 1, |_| {});
        head.started(&pi, there.id);
        head.started(&nuc, gone.id);
        head.disconnect(&pi);
        head.disconnect(&nuc);
        head.manager.lost_after = Some(Duration::ZERO);

        // Behind a queue full of other things, in which it finds no room.
        for _ in 0..EVENT_QUEUE {
            let other = Event::Do(Box::new(|_| {}));
            assert!(events.try_send(other).is_ok());
        }
        let (back, mut inbox) = is_back(&pi);
        let mut back = Box::pin(events.send(back));
        assert!(back.as_mut().now_or_never().is_none(), "it waits for room");

        // Nobody is given up on while any of that waits, whoever says when
        // it is time to look: nor while what waited for room has been given
        // some and has not come yet, with the queue empty.
        loop {
            head.manager.give_up_on_absent();
            assert_eq!(head.job(there.number).record.attempt, 1);
            assert_eq!(head.job(gone.number).record.attempt, 1);
            match head.manager.first.try_recv() {
                Ok(event) => head.manager.hear(event),
                Err(_) => break,
            }
        }
        assert!(back.now_or_never().unwrap().is_ok());
        let event = head.manager.first.try_recv().unwrap();
        head.manager.hear(event);
        assert_eq!(head.job(there.number).record.attempt, 1);
        assert_eq!(head.state(there.number), JobState::Running);
        assert!(inbox.try_recv().is_err(), "it is told nothing");
        // The other one is not back, and there is nothing left to hear.
        // (Regression test: since the queue had been full, as much again was
        // to be heard first, which in quiet times took minutes.)
        head.manager.give_up_on_absent();
        assert_eq!(head.job(there.number).record.attempt, 1);
        assert_eq!(head.job(gone.number).record.attempt, 2);
        assert_eq!(head.state(gone.number), JobState::Queued);

        // With nothing that waits, whoever is away for too long is given up
        // on at once.
        head.manager.links.clear();
        head.manager.away_since.insert(pi.id, Instant::now());
        head.manager.give_up_on_absent();
        assert_eq!(head.job(there.number).record.attempt, 2);
    }

    /// The machine `node` is back: what is heard of that, and where it is told
    /// things from then on.
    fn is_back(node: &Node) -> (Event, mpsc::Receiver<Message>) {
        let (outbound, inbox) = mpsc::channel(LINK_QUEUE);
        let back = Event::Connected {
            node_id: node.id,
            link: new_link(),
            name: node.name.clone(),
            accepts_jobs: true,
            is_head: false,
            outbound,
        };
        (back, inbox)
    }

    #[test]
    fn a_machine_that_is_back_in_time_is_not_given_up_on_with_another() {
        // Regression test: what was to be heard first was counted once for all
        // machines that were away. One whose time was up a moment after that
        // of another was given up on with it, with word of its return next in
        // the queue.
        let mut head = Head::new();
        let (events, receiver) = mpsc::channel(EVENT_QUEUE);
        head.manager.first = receiver;
        let pi = head.node("pi", 8, 8);
        let nuc = head.node("nuc", 8, 8);
        let on_pi = head.submit_job(Some("pi"), 1, |_| {});
        let on_nuc = head.submit_job(Some("nuc"), 1, |_| {});
        head.started(&pi, on_pi.id);
        head.started(&nuc, on_nuc.id);
        head.disconnect(&pi);
        head.disconnect(&nuc);
        let limit = Duration::from_secs(60);
        head.manager.lost_after = Some(limit);
        let long_ago = Instant::now().checked_sub(limit).unwrap();
        let attempt = |head: &Head, number| head.job(number).record.attempt;

        // The time of one of them is up, with five other things to hear.
        head.manager.away_since.insert(nuc.id, long_ago);
        for _ in 0..5 {
            let other = Event::Do(Box::new(|_| {}));
            assert!(events.try_send(other).is_ok());
        }
        head.manager.give_up_on_absent();
        // The other one is back, and its time is up before that is heard.
        let (back, _inbox) = is_back(&pi);
        assert!(events.try_send(back).is_ok());
        head.manager.away_since.insert(pi.id, long_ago);
        for heard in 0..5 {
            assert_eq!(attempt(&head, on_nuc.number), 1, "after {heard}");
            let event = head.manager.first.try_recv().unwrap();
            head.manager.hear(event);
            assert_eq!(attempt(&head, on_pi.number), 1, "after {heard}");
        }
        assert_eq!(attempt(&head, on_nuc.number), 2);
        let event = head.manager.first.try_recv().unwrap();
        head.manager.hear(event);
        head.manager.give_up_on_absent();
        assert_eq!(attempt(&head, on_pi.number), 1, "it is back");
        assert!(head.manager.given_up_after.is_empty());
    }

    #[test]
    fn the_time_that_this_head_said_nothing_to_anyone_is_nobodys_absence() {
        // Regression test: the machines leave a head that says nothing, as
        // they are to. When its disk was of use again, and no other head had
        // taken over, all their services were started elsewhere at once: they
        // had been away for half a minute.
        let mut head = Head::new();
        let pi = head.node("pi", 8, 8);
        let nuc = head.node("nuc", 8, 8);
        let on_pi = head.submit_job(Some("pi"), 1, |_| {});
        let on_nuc = head.submit_job(Some("nuc"), 1, |_| {});
        head.started(&pi, on_pi.id);
        head.started(&nuc, on_nuc.id);
        head.disconnect(&pi);
        head.disconnect(&nuc);
        head.manager.lost_after = Some(Duration::from_secs(30));
        let ago = |secs| Instant::now().checked_sub(Duration::from_secs(secs));
        let ago = |secs| ago(secs).unwrap();
        let attempts = |head: &mut Head| {
            head.manager.give_up_on_absent();
            [&on_pi, &on_nuc].map(|job| head.job(job.number).record.attempt)
        };
        // Silent from 46 to 1 s ago. The one was gone 20 s before that; the
        // other left 15 s into it.
        *head.manager.silence.0.lock().unwrap() = Some((ago(46), ago(1)));
        head.manager.away_since.insert(pi.id, ago(66));
        head.manager.away_since.insert(nuc.id, ago(31));
        assert_eq!(attempts(&mut head), [1, 1], "away for 21 s, and for 1 s");
        *head.manager.silence.0.lock().unwrap() = Some((ago(55), ago(10)));
        head.manager.away_since.insert(pi.id, ago(75));
        head.manager.away_since.insert(nuc.id, ago(40));
        assert_eq!(attempts(&mut head), [2, 1], "away for 30 s, and for 10 s");
        // Whoever has left since is away like any other.
        head.manager.away_since.insert(nuc.id, ago(9));
        assert_eq!(attempts(&mut head), [2, 1]);
        *head.manager.silence.0.lock().unwrap() = Some((ago(90), ago(45)));
        head.manager.away_since.insert(nuc.id, ago(30));
        assert_eq!(attempts(&mut head), [2, 2]);

        // It is one silence for as long as it goes on.
        let silence = Silence::default();
        let long_ago = ago(100);
        assert_eq!(silence.after(long_ago), Duration::ZERO);
        silence.goes_on(false);
        std::thread::sleep(Duration::from_millis(20));
        silence.goes_on(true);
        let took = silence.after(long_ago);
        assert!(took >= Duration::from_millis(20), "{took:?}");
        silence.goes_on(false);
        assert_eq!(silence.after(long_ago), Duration::ZERO);
    }

    #[test]
    fn whoever_waited_for_room_in_a_full_queue_is_heard_first() {
        // Regression test: with one of those who waited just given some, the
        // queue was not full any more, and nobody was thought to wait.
        let mut head = Head::new();
        let (events, receiver) = mpsc::channel(EVENT_QUEUE);
        head.manager.first = receiver;
        let pi = head.node("pi", 8, 8);
        let there = head.submit_job(Some("pi"), 1, |_| {});
        head.started(&pi, there.id);
        head.disconnect(&pi);
        head.manager.lost_after = Some(Duration::ZERO);
        let other = || Event::Do(Box::new(|_: &mut Manager| {}));
        for _ in 0..EVENT_QUEUE {
            assert!(events.try_send(other()).is_ok());
        }
        let mut first = Box::pin(events.send(other()));
        assert!(first.as_mut().now_or_never().is_none());
        let (back, _inbox) = is_back(&pi);
        let mut back = Box::pin(events.send(back));
        assert!(back.as_mut().now_or_never().is_none());

        // One thing is heard, and it is time to look before the first of the
        // two has used the room there is for it.
        let event = head.manager.first.try_recv().unwrap();
        head.manager.hear(event);
        head.manager.give_up_on_absent();
        assert!(first.now_or_never().unwrap().is_ok());
        let event = head.manager.first.try_recv().unwrap();
        head.manager.hear(event);
        assert!(back.now_or_never().unwrap().is_ok());
        while let Ok(event) = head.manager.first.try_recv() {
            assert_eq!(head.job(there.number).record.attempt, 1);
            head.manager.hear(event);
        }
        head.manager.give_up_on_absent();
        assert_eq!(head.job(there.number).record.attempt, 1);
        assert_eq!(head.state(there.number), JobState::Running);
    }

    #[test]
    fn a_machine_is_given_up_on_also_if_there_is_always_more_to_hear() {
        let mut head = Head::new();
        let (events, receiver) = mpsc::channel(EVENT_QUEUE);
        head.manager.first = receiver;
        let nuc = head.node("nuc", 8, 8);
        let gone = head.submit_job(Some("nuc"), 1, |_| {});
        head.started(&nuc, gone.id);
        head.disconnect(&nuc);
        head.manager.lost_after = Some(Duration::ZERO);
        let more = || assert!(events.try_send(Event::Do(Box::new(|_| {}))).is_ok());
        for _ in 0..5 {
            more();
        }
        // What came after it was found to be away for too long is not waited
        // for.
        for heard in 0..5 {
            head.manager.give_up_on_absent();
            let attempt = head.job(gone.number).record.attempt;
            assert_eq!(attempt, 1, "with {heard} of 5 heard");
            more();
            let event = head.manager.first.try_recv().unwrap();
            head.manager.hear(event);
        }
        assert_eq!(head.job(gone.number).record.attempt, 2);
    }

    /// Runs `manager` for a moment, and returns how long it then takes to
    /// stop it.
    async fn time_to_stop(manager: Manager) -> Duration {
        let running = tokio::spawn(manager.run());
        tokio::time::sleep(Duration::from_millis(400)).await;
        let asked = Instant::now();
        running.abort();
        let _ = running.await;
        asked.elapsed()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_manager_that_gives_out_many_jobs_can_be_stopped() {
        // Regression test: all that had room were given out in one go, and
        // each of them is written down first.
        let mut head = Head::new();
        let jobs = head.record(5 * CHANGED_AT_ONCE, |_| {});
        head.restart();
        let (events, receiver) = mpsc::channel(EVENT_QUEUE);
        head.manager.events = receiver;
        let ms = Duration::from_millis;
        head.manager.long_turn = ms(100);
        let disk = SlowDisk::for_tests();
        head.manager.slow_disk = disk;
        let id = Uuid::now_v7();
        head.report(id, "pi", 1024, 1024 * GB, 1023 * GB);
        let pi = head.connect_as(id, "pi", true);
        disk.delay(ms(150));
        let beat = Event::Heartbeat {
            node_id: id,
            link: pi.link,
            held: Vec::new(),
        };
        assert!(events.try_send(beat).is_ok());
        let took = time_to_stop(head.manager).await;
        assert!(took < ms(800), "{took:?}");

        // The oldest were given out first; the next head sees to the rest.
        let (_, manager) = open(head.dir.path());
        let states: Vec<JobState> = jobs
            .iter()
            .map(|job| manager.active[&job.number].record.state)
            .collect();
        let mut given = states.iter().map(|state| *state == JobState::Starting);
        let first = given.by_ref().take_while(|given| *given).count();
        assert!((1..jobs.len()).contains(&first), "{states:?}");
        assert!(!given.any(|given| given), "{states:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_manager_with_a_machine_to_give_up_on_can_be_stopped() {
        // Regression test: before it gave up on one it dealt with all that
        // was waiting to be heard, in one go.
        let mut head = Head::new();
        let (events, receiver) = mpsc::channel(EVENT_QUEUE);
        head.manager.events = receiver;
        let ms = Duration::from_millis;
        let pi = head.node("pi", 8, 8);
        let job = head.submit_job(Some("pi"), 1, |_| {});
        head.started(&pi, job.id);
        head.disconnect(&pi);
        head.manager.lost_after = Some(Duration::ZERO);
        for _ in 0..30 {
            let other = Event::Do(Box::new(move |_| std::thread::sleep(ms(50))));
            assert!(events.try_send(other).is_ok());
        }
        let took = time_to_stop(head.manager).await;
        assert!(took < ms(800), "{took:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn all_jobs_are_given_out_and_given_up_on_whatever_time_that_takes() {
        // With no time at all for each turn, one thing is done in each.
        let mut head = Head::new();
        // Their machine is gone, and another is there.
        let pi = (Uuid::now_v7(), "pi".to_string());
        let jobs = head.record(5 * CHANGED_AT_ONCE, |job| {
            job.state = JobState::Running;
            job.node = Some(pi.clone());
        });
        head.restart();
        let (events, receiver) = mpsc::channel(EVENT_QUEUE);
        head.manager.events = receiver;
        head.manager.lost_after = Some(Duration::ZERO);
        let id = Uuid::now_v7();
        head.report(id, "nuc", 1024, 1024 * GB, 1023 * GB);
        let mut nuc = head.connect_as(id, "nuc", true);
        head.manager.long_turn = Duration::ZERO;
        let running = tokio::spawn(head.manager.run());
        let mut given = HashSet::new();
        let all = async {
            while given.len() < jobs.len() {
                if let Some(Message::JobAssign { job_id, .. }) = nuc.inbox.recv().await {
                    given.insert(job_id);
                }
            }
        };
        // One after the other, and not one each time the clock ticks: here it
        // stands still for as long as anybody has something to do.
        let began = tokio::time::Instant::now();
        tokio::time::timeout(100 * TICK, all)
            .await
            .expect("all of them should be given to the other machine");
        assert!(began.elapsed() < TICK, "{:?}", began.elapsed());
        drop(events);
        running.await.unwrap();
    }

    #[test]
    fn many_jobs_of_a_machine_that_is_gone_run_elsewhere_after_two_writes() {
        // Regression test: each was written down by itself, first that it was
        // to be run again, then where. With a busy disk that takes half a
        // second each time, the last of twenty services was back only after
        // twenty more seconds.
        let mut head = Head::new();
        let pi = (Uuid::now_v7(), "pi".to_string());
        let jobs = head.record(50, |job| {
            job.state = JobState::Running;
            job.node = Some(pi.clone());
        });
        head.restart();
        let mut nuc = head.node("nuc", 64, 64);
        let disk = SlowDisk::for_tests();
        head.manager.slow_disk = disk;
        let once = Duration::from_millis(300);
        disk.delay(once);
        head.manager.lost_after = Some(Duration::ZERO);
        let began = Instant::now();
        head.manager.give_up_on_absent();
        let took = began.elapsed();
        assert!((2 * once..4 * once).contains(&took), "{took:?}");
        disk.delay(Duration::ZERO);

        // Each is given out as itself, and written down so.
        let given = nuc.given();
        assert_eq!(given.len(), jobs.len());
        head.restart();
        for (job, given) in jobs.iter().zip(given) {
            let now = &head.manager.active[&job.number].record;
            assert_eq!((now.id, now.state), (given, JobState::Starting));
            assert_eq!((now.attempt, now.previous_id), (2, Some(job.id)));
            let on = now.node.as_ref().map(|(_, name)| name.as_str());
            assert_eq!(on, Some("nuc"));
        }

        // Nor does the disk take longer over them if they were not sent.
        disk.delay(once);
        head.manager.slow_disk = disk;
        for job in head.manager.active.values_mut() {
            let (link, turn) = (new_link(), 0);
            job.given = Some(Given {
                turn,
                link,
                sent: false,
            });
        }
        let began = Instant::now();
        head.manager.take_back_unsent();
        let took = began.elapsed();
        assert!((once..3 * once).contains(&took), "{took:?}");
        let mut waiting = head.manager.active.values();
        assert!(waiting.all(|job| job.record.state == JobState::Queued));
    }

    #[test]
    fn jobs_changed_together_all_stay_as_they_were_if_the_disk_refuses() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 8, 8);
        let jobs: Vec<JobRecord> = ["a.tar", "b.tar", "c.tar"]
            .iter()
            .map(|name| {
                head.stage(name, name.as_bytes());
                let job = head.submit_files(Some(name), 1);
                head.started(&pi, job.id);
                job
            })
            .collect();
        pi.heard();
        head.disconnect(&pi);
        let mut nuc = head.node("nuc", 8, 8);
        let kept = head.kept_for_jobs();
        head.manager.lost_after = Some(Duration::ZERO);
        head.manager.store.refuse_writes(true);
        head.manager.give_up_on_absent();
        for job in &jobs {
            let now = head.job(job.number).record;
            assert_eq!((now.id, now.state), (job.id, JobState::Running));
        }
        assert_eq!(nuc.heard(), []);
        assert_eq!(head.kept_for_jobs(), kept, "nothing is left of the attempt");

        // Once it takes something again: all but one, whose files are gone.
        let gone = input_archive_path(head.dir.path(), jobs[1].id);
        std::fs::remove_file(gone).unwrap();
        head.manager.store.refuse_writes(false);
        head.manager.give_up_on_absent();
        let given = nuc.given();
        assert_eq!(given.len(), 2);
        let states: Vec<JobState> = jobs.iter().map(|job| head.state(job.number)).collect();
        use JobState::{Failed, Starting};
        assert_eq!(states, [Starting, Failed, Starting]);
        let of_both = given.iter().map(|id| format!("{id}/input.tar"));
        assert_eq!(head.kept_for_jobs(), of_both.collect::<Vec<_>>());
        for (id, name) in given.iter().zip(["a.tar", "c.tar"]) {
            let input = std::fs::read(input_archive_path(head.dir.path(), *id));
            assert_eq!(input.unwrap(), name.as_bytes());
        }
    }

    #[test]
    fn of_jobs_changed_together_none_is_if_one_cannot_be() {
        let mut head = Head::new();
        let jobs: Vec<JobRecord> = (0..3).map(|_| head.submit(1, 1)).collect();
        head.manager.store.refuse_job(jobs[2].number);
        let mut pi = head.node("pi", 8, 8);
        assert_eq!(pi.given(), Vec::<Uuid>::new());
        // Nor is it here, or on disk.
        for _ in 0..2 {
            for job in &jobs {
                assert_eq!(head.job(job.number).record, *job);
            }
            head.restart();
        }
        let mut pi = head.node("pi", 8, 8);
        assert_eq!(pi.given().len(), 3);
    }

    #[tokio::test]
    async fn what_others_wait_for_is_put_before_what_waits_for_the_disk() {
        // Regression test: there was one queue. A head that had just taken
        // over, with a busy disk, came to what it was waiting for itself only
        // after all that the machines had to say about their jobs.
        let dir = tempfile::tempdir().unwrap();
        let table = Arc::new(Mutex::new(NodeTable::new(Duration::from_secs(15))));
        let (mut manager, jobs) = Manager::open(dir.path(), table).unwrap();
        let (node, job_id) = (Uuid::now_v7(), Uuid::now_v7());
        let link = jobs.new_link();
        let (outbound, _inbox) = mpsc::channel(LINK_QUEUE);
        let data = Vec::new();
        let kind = FileKind::Output;

        // Each is told, or asked, for as long as it takes to be in a queue.
        macro_rules! goes {
            ($queue:ident, $other:ident, $what:expr) => {
                let _ = tokio::time::timeout(Duration::from_millis(20), $what).await;
                assert!(manager.$queue.try_recv().is_ok(), "{}", stringify!($what));
                assert!(manager.$other.try_recv().is_err(), "{}", stringify!($what));
            };
        }
        let who = || "pi".to_string();
        goes!(
            first,
            events,
            jobs.connected(node, link, who(), true, false, outbound)
        );
        goes!(first, events, jobs.higher_term(7, String::new()));
        goes!(first, events, jobs.disproves(node, who(), 7));
        goes!(first, events, jobs.list(true));
        goes!(first, events, jobs.get(1));
        for of_the_heads in [
            Message::HeadListAck {
                term: 1,
                version: 1,
            },
            Message::ReplicaHave {
                files: Vec::new(),
                done: true,
            },
            Message::ReplicaAck { seq: 1 },
            Message::ReplicaFileAck {
                job_id,
                kind,
                offset: 1,
            },
            Message::ReplicaTrouble { reason: who() },
        ] {
            goes!(first, events, jobs.node_said(node, link, of_the_heads));
        }

        goes!(
            events,
            first,
            jobs.submit(submission(spec(&["./sim"])), true)
        );
        goes!(events, first, jobs.cancel(1));
        goes!(events, first, jobs.revoked(node));
        goes!(events, first, async { jobs.heartbeat(node, link, vec![]) });
        // In the order in which it was said.
        for of_a_job in [
            Message::JobInputAck { job_id, offset: 0 },
            Message::JobStarted {
                job_id,
                cwd: String::new(),
                limits_enforced: true,
            },
            Message::JobOutput {
                job_id,
                offset: 0,
                data: data.clone(),
                no_earlier: false,
            },
            Message::JobFiles {
                job_id,
                offset: 0,
                data,
            },
            Message::JobResult {
                job_id,
                result: exited(0, 0),
            },
        ] {
            goes!(events, first, jobs.node_said(node, link, of_a_job));
        }
        // That a connection is gone, twice: at once for what the standby has,
        // and then after all that was said on it.
        jobs.disconnected(node, link, None).await;
        let at_once = manager.first.try_recv();
        assert!(matches!(at_once, Ok(Event::Gone { .. })));
        let then = manager.events.try_recv();
        assert!(matches!(then, Ok(Event::Disconnected { .. })));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn what_is_heard_first_waits_for_no_more_than_one_thing() {
        let dir = tempfile::tempdir().unwrap();
        let table = Arc::new(Mutex::new(NodeTable::new(Duration::from_secs(15))));
        let (manager, jobs) = Manager::open(dir.path(), table).unwrap();
        let running = tokio::spawn(manager.run());
        let begun = Arc::new(AtomicU64::new(0));
        for _ in 0..500 {
            let begun = begun.clone();
            let other = Event::Do(Box::new(move |_| {
                begun.fetch_add(1, Ordering::Relaxed);
                std::thread::sleep(Duration::from_millis(10));
            }));
            assert!(jobs.events.send(other).await.is_ok());
        }
        for _ in 0..30 {
            let before = begun.load(Ordering::Relaxed);
            assert!(jobs.list(true).await.is_ok());
            // The one that was under way, and another that began just before
            // this was asked.
            let waited_for = begun.load(Ordering::Relaxed) - before;
            assert!(waited_for <= 2, "it waited for {waited_for}");
        }
        assert!(begun.load(Ordering::Relaxed) < 500, "there was always more");
        running.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn what_is_heard_first_leaves_time_for_the_rest() {
        // There is always more of it than the manager gets done.
        let dir = tempfile::tempdir().unwrap();
        let table = Arc::new(Mutex::new(NodeTable::new(Duration::from_secs(15))));
        let (manager, jobs) = Manager::open(dir.path(), table).unwrap();
        let ms = Duration::from_millis;
        let always: Vec<_> = (0..4)
            .map(|_| {
                let first = jobs.first.clone();
                tokio::spawn(async move {
                    let more = || Event::Do(Box::new(move |_| std::thread::sleep(ms(1))));
                    while first.send(more()).await.is_ok() {}
                })
            })
            .collect();
        let running = tokio::spawn(manager.run());
        let asked = async {
            for _ in 0..5 {
                let job = jobs.submit(submission(spec(&["./sim"])), true).await;
                assert_eq!(job.unwrap().record.state, JobState::Queued);
            }
        };
        let answered = tokio::time::timeout(Duration::from_secs(20), asked).await;
        assert!(answered.is_ok(), "it should have been heard by now");
        running.abort();
        for more in always {
            more.abort();
        }
    }

    #[test]
    fn a_machine_that_never_returns_after_the_head_restarts_is_given_up_on_too() {
        let mut head = Head::new();
        let pi = head.node("pi", 4, 4);
        let job = head.submit_files(None, 1);
        head.started(&pi, job.id);

        head.restart();
        head.manager.give_up_on_absent();
        assert_eq!(head.state(job.number), JobState::Running, "not at once");
        head.manager.lost_after = Some(Duration::ZERO);
        head.manager.give_up_on_absent();
        let record = head.job(job.number).record;
        assert_eq!((record.state, record.attempt), (JobState::Queued, 2));
    }

    #[test]
    fn jobs_that_may_be_run_again_are_when_their_machine_is_shut_out_or_forgets_them() {
        let mut head = Head::new();
        let pi = head.node("pi", 4, 4);
        let mut nuc = head.node("nuc", 2, 4);
        let shut_out = head.submit_job(Some("pi"), 1, |_| {});
        head.started(&pi, shut_out.id);
        head.manager.handle(Event::Revoked { node_id: pi.id });
        let record = head.job(shut_out.number).record;
        // It was to run on that machine and no other: it waits for it.
        assert_eq!((record.state, record.attempt), (JobState::Queued, 2));
        assert!(record.earlier.unwrap().contains("shut out"));

        let forgotten = head.submit_job(Some("nuc"), 1, |_| {});
        head.started(&nuc, forgotten.id);
        head.beat(&nuc, &[forgotten.id]);
        nuc.heard();
        head.beat(&nuc, &[]);
        let record = head.job(forgotten.number).record;
        assert_eq!(record.attempt, 2);
        assert!(record.earlier.unwrap().contains("no longer knows this job"));
        // Given to it again, as a new job.
        assert_eq!(nuc.given(), [record.id]);
    }

    // -- services ----------------------------------------------------------

    impl Head {
        /// A service of one processor and little memory, moved after
        /// `move_after_secs` without its machine (0: the default).
        fn submit_service(&mut self, node: Option<&str>, move_after_secs: u64) -> JobRecord {
            self.manager
                .submit(Submission {
                    node: node.map(str::to_string),
                    service: true,
                    move_after_secs,
                    ..submission(spec(&["./feeder", "--symbols", "ABC"]))
                })
                .unwrap()
                .record
        }

        /// The job, as the manager keeps it while it has not ended.
        fn active(&mut self, number: u64) -> &mut Active {
            self.manager
                .active
                .get_mut(&number)
                .expect("the job has not ended")
        }
    }

    /// How a run of `ran_ms` milliseconds that exited with `code` ended.
    fn ran_and_exited(code: u8, ran_ms: u64) -> JobResult {
        JobResult {
            wall_time_ms: ran_ms,
            ..exited(code, 0)
        }
    }

    /// The job that `node` was given since this was last asked: there
    /// must be exactly one.
    fn given_one(node: &mut Node) -> Uuid {
        match node.given().as_slice() {
            [job_id] => *job_id,
            other => panic!("expected one job to be given, got {other:?}"),
        }
    }

    #[test]
    fn the_wait_before_a_service_starts_again_grows_with_its_quick_ends() {
        let secs = |n| restart_wait(n).as_secs();
        assert_eq!(secs(0), 0, "after a run that lasted: at once");
        assert_eq!([secs(1), secs(2), secs(3), secs(4)], [1, 2, 4, 8]);
        assert_eq!(secs(7), 60, "never more than a minute");
        assert_eq!(secs(u32::MAX), 60);
        assert_eq!(spoken(Duration::from_secs(30)), "30 s");
        assert_eq!(spoken(Duration::from_secs(300)), "5 min");
        assert_eq!(spoken(Duration::from_secs(90)), "1 min 30 s");
    }

    #[test]
    fn a_service_is_started_again_whenever_it_ends_and_never_once_cancelled() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit_service(None, 0);
        assert!(job.service && job.may_run_again());
        assert_eq!(given_one(&mut pi), job.id);
        head.started(&pi, job.id);
        head.output(&pi, job.id, 0, b"first run\n");
        pi.heard();

        // It ran for two minutes and ended: started again at once, under
        // a new identifier, with what its first run wrote kept.
        head.result(&pi, job.id, ran_and_exited(0, 120_000));
        assert_eq!(pi.heard()[0], Message::JobResultAck { job_id: job.id });
        let record = head.job(job.number).record;
        assert_eq!((record.state, record.attempt), (JobState::Starting, 2));
        assert_ne!(record.id, job.id);
        assert_eq!(record.previous_id, Some(job.id));
        assert_eq!(
            record.earlier.as_deref(),
            Some("run 1, on pi, ended (exit code 0)")
        );
        assert_eq!(head.log(job.id), b"first run\n");
        let second = record.id;

        // It ended within a second: started again, but not at once.
        head.started(&pi, second);
        head.result(&pi, second, ran_and_exited(1, 400));
        assert_eq!(pi.heard(), [Message::JobResultAck { job_id: second }]);
        let view = head.job(job.number);
        assert_eq!(view.record.state, JobState::Queued);
        assert_eq!(view.waiting_for, "starting again in 1 s");
        assert_eq!(
            view.record.earlier.as_deref(),
            Some("run 2, on pi, ended (exit code 1)")
        );
        head.manager.schedule();
        assert!(pi.heard().is_empty(), "not before its time");
        // Once its time has come, it is.
        head.active(job.number).not_before = Some(Instant::now());
        head.manager.schedule();
        let third = given_one(&mut pi);
        assert_eq!(head.job(job.number).record.attempt, 3);

        // Ended quickly again: the wait doubles.
        head.started(&pi, third);
        let mut killed = ran_and_exited(0, 200);
        killed.outcome = JobOutcome::Signaled(9);
        head.result(&pi, third, killed);
        let view = head.job(job.number);
        assert_eq!(view.waiting_for, "starting again in 2 s");
        assert_eq!(
            view.record.earlier.as_deref(),
            Some("run 3, on pi, was killed by signal 9")
        );
        head.active(job.number).not_before = Some(Instant::now());
        head.manager.schedule();
        let fourth = given_one(&mut pi);

        // Cancelled: stopped, and not started again.
        head.started(&pi, fourth);
        head.manager.cancel(job.number).unwrap();
        assert_eq!(pi.heard(), [Message::JobCancel { job_id: fourth }]);
        let mut stopped = ran_and_exited(0, 5_000);
        stopped.outcome = JobOutcome::Signaled(15);
        stopped.cancelled = true;
        head.result(&pi, fourth, stopped);
        let record = head.job(job.number).record;
        assert_eq!((record.state, record.attempt), (JobState::Cancelled, 4));
        head.manager.schedule();
        assert_eq!(pi.heard(), [Message::JobResultAck { job_id: fourth }]);
    }

    #[test]
    fn a_service_that_lasted_is_started_again_at_once_whatever_came_before() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit_service(None, 0);
        let mut run = given_one(&mut pi);
        // Three quick ends in a row...
        for _ in 0..3 {
            head.started(&pi, run);
            head.result(&pi, run, ran_and_exited(1, 100));
            head.active(job.number).not_before = Some(Instant::now());
            head.manager.schedule();
            run = given_one(&mut pi);
        }
        assert_eq!(head.active(job.number).quick_ends, 3);
        // Regression test: an end that could not be written down counted each
        // time that its machine said it. A service whose head had a full disk
        // for a moment was not started again for a minute.
        head.started(&pi, run);
        head.manager.store.refuse_writes(true);
        for _ in 0..5 {
            head.result(&pi, run, ran_and_exited(1, 100));
        }
        assert_eq!(head.active(job.number).quick_ends, 3);
        head.manager.store.refuse_writes(false);
        head.result(&pi, run, ran_and_exited(1, 100));
        assert_eq!(head.active(job.number).quick_ends, 4);
        assert_eq!(head.job(job.number).waiting_for, "starting again in 8 s");
        head.active(job.number).not_before = Some(Instant::now());
        pi.heard();
        head.manager.schedule();
        run = given_one(&mut pi);
        // ... then a run of an hour: the count starts over.
        head.started(&pi, run);
        head.result(&pi, run, ran_and_exited(1, 3_600_000));
        assert_eq!(head.active(job.number).quick_ends, 0);
        assert_eq!(head.state(job.number), JobState::Starting, "at once");
        // And one that was lost with its machine is no fault of its own.
        let run = head.job(job.number).record.id;
        head.started(&pi, run);
        head.result(
            &pi,
            run,
            lost("the machine restarted while the job was running", 0),
        );
        assert_eq!(head.state(job.number), JobState::Starting, "at once");
        assert_eq!(
            head.job(job.number).record.earlier.as_deref(),
            Some("run 6, on pi, was lost: the machine restarted while the job was running")
        );
    }

    #[test]
    fn a_service_moves_to_another_machine_when_its_own_stays_away() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 8, 8);
        let mut nuc = head.node("nuc", 2, 4);
        let service = head.submit_service(None, 0);
        // A plain job beside it, which is not moved.
        let plain = head.submit(1, 1);
        assert_eq!(pi.given(), [service.id, plain.id]);
        head.started(&pi, service.id);
        head.started(&pi, plain.id);
        nuc.heard();

        head.disconnect(&pi);
        head.manager.give_up_on_absent();
        assert_eq!(head.state(service.number), JobState::Running, "not at once");

        head.manager.lost_after = Some(Duration::ZERO);
        head.manager.give_up_on_absent();
        let record = head.job(service.number).record;
        assert_eq!((record.state, record.attempt), (JobState::Starting, 2));
        assert_eq!(record.node.as_ref().map(|n| n.1.as_str()), Some("nuc"));
        assert_eq!(
            record.earlier.as_deref(),
            Some("run 1, on pi, was lost: pi did not answer for 30 s")
        );
        assert_eq!(nuc.given(), [record.id]);
        assert_eq!(head.state(plain.number), JobState::Running);

        // Back, with the run that was moved: it is told to stop it.
        head.reconnect(&mut pi);
        head.beat(&pi, &[service.id, plain.id]);
        assert_eq!(pi.heard(), [Message::JobCancel { job_id: service.id }]);
    }

    #[test]
    fn how_long_a_machine_may_stay_away_is_the_jobs_own() {
        let mut head = Head::new();
        // Thirty seconds, for a service or a job that may be run again:
        // fifteen to be taken for down, fifteen more to come back.
        let service = head.submit_service(None, 0);
        assert_eq!(service.move_after(), Duration::from_secs(30));
        let soon = head.submit_service(None, 6);
        assert_eq!(soon.move_after(), Duration::from_secs(6));
        let batch = head.submit_job(None, 2, |_| {});
        assert_eq!(batch.move_after(), Duration::from_secs(30));
        let batch_soon = head
            .manager
            .submit(Submission {
                retries: 1,
                move_after_secs: 60,
                ..submission(spec(&["./sim"]))
            })
            .unwrap()
            .record;
        assert_eq!(batch_soon.move_after(), Duration::from_secs(60));
    }

    #[test]
    fn what_makes_no_sense_for_a_service_is_refused() {
        let mut head = Head::new();
        let mut refuse = |change: &dyn Fn(&mut Submission)| {
            let mut asked = submission(spec(&["./feeder"]));
            change(&mut asked);
            match head.manager.submit(asked) {
                Err(Error::JobRefused(why)) => why,
                other => panic!("expected the job to be refused, got {other:?}"),
            }
        };
        let why = refuse(&|s| {
            s.service = true;
            s.spec.time_limit_secs = 60;
        });
        assert!(why.contains("no time limit"), "{why}");
        let why = refuse(&|s| s.move_after_secs = 60);
        assert!(why.contains("--service or --retry"), "{why}");
        let why = refuse(&|s| {
            s.service = true;
            s.move_after_secs = 2;
        });
        assert!(why.contains("after 5 s at the soonest"), "{why}");
        assert!(head.manager.active.is_empty());
    }

    #[test]
    fn the_output_of_the_run_before_is_kept_until_the_next_run_begins() {
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 4);
        let job = head.submit_service(None, 0);
        let mut runs = vec![given_one(&mut pi)];
        for (n, text) in [b"one\n", b"two\n"].iter().enumerate() {
            let run = runs[n];
            head.started(&pi, run);
            head.output(&pi, run, 0, *text);
            head.result(&pi, run, ran_and_exited(0, 120_000));
            runs.push(given_one(&mut pi));
        }
        let record = head.job(job.number).record;
        assert_eq!(record.previous_id, Some(runs[1]));
        assert!(head.log(runs[0]).is_empty(), "two runs back: gone");
        assert_eq!(head.log(runs[1]), b"two\n");
        // Kept as long as the job is remembered, like its own output.
        let mut known = head.manager.store.ids().unwrap();
        known.sort();
        let mut expected = vec![runs[1], runs[2]];
        expected.sort();
        assert_eq!(known, expected);
    }

    // -- clearing up -----------------------------------------------------

    #[test]
    fn what_no_job_accounts_for_is_cleared_away_and_nothing_else() {
        let mut head = Head::new();
        head.stage("mine.tar", &[7u8; 100]);
        let pi = head.node("pi", 4, 4);
        let job = head.submit_files(Some("mine.tar"), 0);
        head.started(&pi, job.id);
        head.output(&pi, job.id, 0, b"output\n");
        let data = head.dir.path().to_path_buf();
        let logs = config::job_logs_dir(&data);
        let files = config::job_files_dir(&data);

        // What a head leaves that stops between recording that a run is
        // no more and removing what the run had.
        let orphan = Uuid::now_v7();
        std::fs::create_dir(files.join(orphan.to_string())).unwrap();
        std::fs::write(files.join(orphan.to_string()).join("input.tar"), b"x").unwrap();
        std::fs::write(logs.join(format!("{orphan}.log")), b"x").unwrap();
        // An archive that was put down two days ago and never submitted,
        // and one from just now.
        let stale = head.stage("stale.tar", b"x");
        File::options()
            .write(true)
            .open(&stale)
            .unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(2 * 86_400))
            .unwrap();
        // Things that are nobody's business here.
        std::fs::write(logs.join("notes.txt"), b"x").unwrap();
        std::fs::create_dir(files.join("scratch")).unwrap();

        head.manager.forget_old_jobs();
        assert!(!files.join(orphan.to_string()).exists());
        assert!(!logs.join(format!("{orphan}.log")).exists());
        assert!(!stale.exists());
        assert!(staging_dir(&data).join("mine.tar").exists());
        assert!(logs.join("notes.txt").exists());
        assert!(files.join("scratch").exists());
        // And what belongs to a job is where it was.
        assert_eq!(head.log(job.id), b"output\n");
        assert!(input_archive_path(&data, job.id).exists());
    }

    #[test]
    fn jobs_that_ended_long_ago_are_forgotten_with_the_files_they_left() {
        let mut head = Head::new();
        let pi = head.node("pi", 4, 4);
        let job = head.submit_files(None, 0);
        head.started(&pi, job.id);
        head.files(&pi, job.id, 0, b"archive");
        let mut result = exited(0, 0);
        result.files_len = 7;
        head.result(&pi, job.id, result);
        let whole = files_archive_path(head.dir.path(), job.id);
        assert!(whole.exists());

        let mut record = head.job(job.number).record;
        record.finished = Some(SystemTime::now() - Duration::from_secs(40 * 86_400));
        head.manager.store.save(&record).unwrap();
        head.manager.forget_old_jobs();
        assert!(head.manager.get(job.number).unwrap().is_none());
        assert!(!whole.exists());
        assert_eq!(head.kept_for_jobs(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn only_the_time_the_manager_had_nothing_to_do_counts_as_listening() {
        // Regression test: a head whose own disk had held it up for 7 s let
        // go of its standby the moment that was over, for having had no
        // acknowledgement for 5 s. It was there, waiting to be read.
        let mut head = Head::new();
        let (events, receiver) = mpsc::channel(8);
        head.manager.events = receiver;
        let running = tokio::spawn(head.manager.run());
        let listened = || async {
            let (tell, told) = oneshot::channel();
            let ask = Event::Do(Box::new(move |manager| {
                let _ = tell.send(manager.listened);
            }));
            assert!(events.send(ask).await.is_ok());
            told.await.unwrap()
        };
        let ms = Duration::from_millis;

        tokio::time::sleep(ms(300)).await;
        let before = listened().await;
        assert!(before >= ms(250), "{before:?}");
        // Busy, with more to do waiting behind it.
        for _ in 0..3 {
            let busy = Event::Do(Box::new(move |_| std::thread::sleep(ms(200))));
            assert!(events.send(busy).await.is_ok());
        }
        let after = listened().await;
        assert!(after - before < ms(150), "{before:?}, then {after:?}");
        // This whole program was stopped for a while, and heard nothing.
        std::thread::sleep(TICK + ms(500));
        let woken = listened().await;
        assert!(woken - after < TICK + ms(150), "{after:?}, then {woken:?}");

        drop(events);
        running.await.unwrap();
    }

    #[test]
    fn a_great_many_old_jobs_are_forgotten_a_few_at_a_time() {
        // Regression test: all of them were in one go, that is with their
        // files removed one by one, and nothing else was done meanwhile.
        let mut head = Head::new();
        let long_ago = SystemTime::now() - Duration::from_secs(40 * 86_400);
        let store = &head.manager.store;
        let old = 2 * FORGET_AT_ONCE + 5;
        let submitting = store.in_transaction(|| {
            for _ in 0..old {
                let id = Uuid::now_v7();
                let mut job =
                    store.insert(id, &spec(&["old"]), None, Again::default(), long_ago)?;
                job.state = JobState::Done;
                job.finished = Some(long_ago);
                store.save(&job)?;
            }
            Ok(())
        });
        submitting.unwrap();
        let recent = head.submit(1, 1);

        for left in [FORGET_AT_ONCE + 5, 5, 0] {
            // Until the last of them is gone, at each tick.
            assert!(head.manager.last_cleanup.is_none());
            head.manager.forget_old_jobs();
            assert_eq!(head.manager.store.numbers().unwrap().len(), left + 1);
        }
        assert!(head.manager.last_cleanup.is_some());
        assert!(head.manager.get(recent.number).unwrap().is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn how_long_the_disk_has_kept_the_manager_waiting_is_known() {
        let mut head = Head::new();
        let disk = SlowDisk::for_tests();
        head.manager.slow_disk = disk;
        let numbers: Vec<u64> = (0..5).map(|_| head.submit(1, 1).number).collect();
        let (events, receiver) = mpsc::channel(8);
        head.manager.events = receiver;
        let working = head.manager.working.clone();
        let running = tokio::spawn(head.manager.run());
        let ms = Duration::from_millis;
        tokio::time::sleep(ms(300)).await;
        assert!(working.stuck_for() < ms(100), "it has nothing to do");

        // Five jobs changed on one occasion are five things.
        disk.delay(ms(300));
        let (tell, mut told) = oneshot::channel();
        let change = Event::Do(Box::new(move |manager| {
            for number in numbers {
                let change = |job: &mut JobRecord| job.reason = Some("changed".to_string());
                manager.update(number, change).unwrap();
            }
            let _ = tell.send(());
        }));
        assert!(events.send(change).await.is_ok());
        let mut longest = Duration::ZERO;
        while told.try_recv().is_err() {
            longest = longest.max(working.stuck_for());
            tokio::time::sleep(ms(5)).await;
        }
        // As long as one of them, whatever the real disk adds, and not as
        // long as all.
        assert!(longest >= ms(250), "{longest:?}");
        assert!(longest < ms(1300), "{longest:?}");
        drop(events);
        running.await.unwrap();
    }

    #[tokio::test]
    async fn the_manager_answers_through_its_handle_while_it_runs() {
        let dir = tempfile::tempdir().unwrap();
        let table = Arc::new(Mutex::new(NodeTable::new(Duration::from_secs(15))));
        let (manager, jobs) = Manager::open(dir.path(), table).unwrap();
        let running = tokio::spawn(manager.run());

        let submitted = jobs
            .submit(submission(spec(&["./sim"])), true)
            .await
            .unwrap();
        assert_eq!(submitted.record.number, 1);
        assert_eq!(jobs.list(false).await.unwrap().0.len(), 1);
        assert_eq!(
            jobs.get(1).await.unwrap().unwrap().record.id,
            submitted.record.id
        );
        let (cancelled, _) = jobs.cancel(1).await.unwrap();
        assert_eq!(cancelled.record.state, JobState::Cancelled);
        assert!(matches!(jobs.cancel(2).await, Err(Error::NoSuchJob(2))));
        assert_eq!(
            jobs.log(submitted.record.id).path(),
            config::job_logs_dir(dir.path()).join(format!("{}.log", submitted.record.id))
        );

        // A manager that is gone is an error, not a wait for ever.
        running.abort();
        let _ = running.await;
        assert!(matches!(jobs.list(false).await, Err(Error::JobsStopped)));
    }
}
