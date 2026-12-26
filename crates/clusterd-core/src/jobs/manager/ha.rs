//! The side of the head in charge in a cluster with a standby head: what
//! it sends the standby, and what it waits for before it tells anyone
//! anything.
//!
//! The one rule that matters: nothing the head in charge says outside —
//! that a job is accepted, the job itself to a machine, an order to stop
//! one, that a result is recorded — goes out before the standby has, on
//! disk, the change to the record it follows from, and for a result the
//! output and files that go with it. A standby that takes over then knows
//! everything anybody was told, and nothing is run twice that was not to
//! be or lost that was accepted. What is said is held back (`after`) and
//! let out (`release`) as the standby acknowledges.
//!
//! When the standby is not there to acknowledge — it is gone, or still
//! catching up, so that it may not take over — the head in charge acts on
//! its own; but only once it is certain that the standby cannot win a vote
//! ([`HeadState::witnessed`]). It is as soon as the standby has said itself
//! that it knows that it may not take over: it does not stand for election
//! then. Or, if that is not there to say so, once so many workers know that
//! the others would not make a majority. From the moment the standby is lost
//! until then, what is said waits.
//!
//! Two things are let out without the standby, after a while: the answers
//! to someone who submits or cancels a job. They wait at a terminal, the
//! job is on disk here, and they are told exactly that — that the standby
//! does not have it yet ([`Manager::after_within`]).
//!
//! What this head says of the heads itself — the list, and in it who may
//! take over — is on disk before it is said to anyone: a head that started
//! again with an older list than the one the others hold would count
//! another majority than they do.
//!
//! A standby that connects is first sent a copy of everything: every row
//! of the record, the head list, then every file it does not have or has
//! only part of (it says what it has, in `ReplicaHave`). From then on
//! every change is sent as it is made, and every piece of a file as it is
//! written. Once it has the record, and the files that jobs which are not
//! over are run with, the list says that it may take over.
//!
//! There may never be a moment at which nothing is on its way to a standby
//! with a slow disk, in a cluster with a lot to do. So it is not waited for:
//! once there is little left, the head in charge waits for the standby with
//! what it says, as it will from then on. When that has all that was said
//! before without it, it has everything (`Mirror::joins`).
//!
//! What jobs print, and the files they leave, are not part of that: they may
//! be more than its disk or the line to it takes, and there would be nobody to
//! take over for as long. A new head gets them later. While a job runs, and
//! until the machine that ran it has been told that its result is recorded,
//! that machine has them; and that waits, as ever, until the standby has them
//! too. What is only here, because the standby was not there when the job
//! ended, a new head gets from this one when that is back as its standby
//! ([`Manager::ha_ask_for_files`]).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::ops::{Bound, Range};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::PoisonError;
use std::time::{Duration, Instant};

use clusterd_proto::{FileKind, HeadEntry, HeadList, Message};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use super::{Manager, Rest};
use crate::error::Error;
use crate::heads::{HeadState, MAX_TERM_STEP};
use crate::jobs::replica::{files_on_disk, length_of, row_of, Source, FILE_WINDOW};
use crate::jobs::{files_part_path, written_before, JobRecord};
use crate::repeated::Repeated;
use crate::revocation;

/// How many numbered messages may be on their way to the standby at once: as
/// many as it takes in and writes to its disk together (`INBOX_LIMIT` in
/// `agent`). Whatever its disk takes over one write, it takes for all of
/// them; with fewer, a standby with a busy disk could not keep up with a
/// cluster that runs many short jobs, and would never be in step.
const ROW_WINDOW: usize = 512;
/// Of how many files something may be on its way at once. The standby has them
/// put on disk together, but has to create each, and it answers for all of them
/// at once: what this head says meanwhile waits for as long.
const FEW_FILES: usize = 32;
/// When a standby is asked again for the rest of a file, if nothing came of
/// that: this head could not write it down, say.
const ASK_AGAIN: Duration = Duration::from_secs(30);
/// Room left in the standby's queue for what else it is sent as a worker.
const RESERVE: usize = 64;
/// The most the head in charge keeps waiting to be sent to the standby. A
/// standby this far behind is not keeping up, and is let go: it comes back
/// and starts from a copy, in which each job is sent as it is by then and
/// not every change to it.
const OUTBOX_LIMIT: usize = 50_000;
/// How often the bytes that the standby lacks are added up while it lacks
/// many files. It is only shown, and is done with each answer otherwise.
const ADD_UP_EVERY: Duration = Duration::from_secs(1);
/// How long a standby that may take over may leave what it was sent
/// unacknowledged, and say nothing else either, before it is let go. What
/// the head in charge says waits for those acknowledgements, and a standby
/// that has gone silent would otherwise hold it up for as long as the head
/// takes to give up on a silent machine — the heartbeat timeout, 15 s by
/// default. Like the next, this is measured in [`Manager::listened`].
const STANDBY_SILENT: Duration = Duration::from_secs(5);
/// How long it may if it goes on saying that it is there. It is slow then,
/// not gone: each acknowledgement waits for its disk, and a job that writes
/// a lot can keep that busy for seconds at a time (on an SD card, up to
/// five were measured for one small write, and an acknowledgement may take
/// several). To let it go would leave the cluster with no head to take
/// over, for nothing: it would be back at once, and no faster.
const STANDBY_SLOW: Duration = Duration::from_secs(15);
/// How long this head takes to find out whether a term that a worker says
/// it has seen, later than its own, can be one with a head in charge (see
/// [`Manager::ha_claimed`]). Less than a worker waits for the answer to its
/// `Hello` (see `agent`).
const CLAIM_WAIT: Duration = Duration::from_secs(1);
/// How long this head must have been unable to act before it steps down on
/// the workers' word of a later term: longer than the machines that are there
/// take to say that they know of a standby's loss, which is a round trip.
const SHUT_BEFORE_BELIEVING: Duration = Duration::from_secs(5);
/// For how long a worker that has named a later term, and was turned away for
/// it, counts as one that is there: it comes again every few seconds.
const COMES_AGAIN: Duration = Duration::from_secs(30);
/// How often the list is sent again to a machine that has not taken it, while
/// this head cannot act without knowing that it has. Its disk may have been
/// full, say.
const SAY_AGAIN: Duration = Duration::from_secs(3);
/// How long whoever adds a standby waits for it to be certain that no other
/// head is in charge. The one that it replaces may have been shut out just now.
const ADD_WITHIN: Duration = Duration::from_secs(10);
/// For how long a head whose disk refuses what it has to record leaves it to
/// the standby to take over: well over the time that takes, which is the
/// heartbeat timeout and a moment.
pub(super) const GIVE_WAY: Duration = Duration::from_secs(60);
/// And for how long it then goes on, if nobody has, before it does so again.
const GIVE_WAY_AGAIN: Duration = Duration::from_secs(10 * 60);
/// When what is safe to forget is written down at the latest (see
/// [`Ha::save_later`]). By then a head that has taken over has started the
/// services of the one that was lost elsewhere.
const SAVED_WITHIN: Duration = Duration::from_secs(30);

/// Something held back until the standby has what it follows from. It is
/// told whether the standby has: always, but for what is let out after a
/// while regardless (see [`Manager::after_within`]).
pub(super) type Effect = Box<dyn FnOnce(&mut Manager, bool) + Send>;

/// What is held back once and no more: a second one, while the first waits
/// still, would say the same again. A machine repeats what it wants
/// answered for as long as it is not, so without this the queue of what is
/// held back would grow for as long as the standby is out — and go out all
/// at once in the end, more than any connection takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Key {
    /// The job with this number, to the machine it was given to.
    Assign(u64),
    /// To a machine: stop this job.
    Cancel(Uuid, Uuid),
    /// To a machine: the result of this job is recorded.
    ResultAck(Uuid, Uuid),
}

/// So much of what this head has: all it had changed when `seq` was the last
/// number, and so much of each of these files.
#[derive(Debug)]
struct Extent {
    seq: u64,
    files: Vec<(Uuid, FileKind, u64)>,
}

/// What something held back waits for.
enum Needs {
    /// The standby has this on disk; or this head acts on its own.
    Has(Extent),
    /// The standby has answered this question, or a later one, whether it
    /// follows this head: see [`Manager::ha_ask`].
    Follows(u64),
    /// No other head is in charge, nor may take over.
    Alone,
}

/// Why a head stops being in charge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SteppedDown {
    pub why: String,
    /// Not because another head is: this one has it settled by a vote, and is
    /// in charge again as it was if it does not win that (see
    /// [`Manager::ha_doubt`]).
    pub to_stand: bool,
}

pub(super) struct Gated {
    needs: Needs,
    key: Option<Key>,
    /// When it is let out whether or not the standby has all that.
    until: Option<Instant>,
    effect: Effect,
}

/// What the rest of the head is shown of the heads, by the manager.
#[derive(Debug, Clone, Default)]
pub struct HeadsView {
    /// This head.
    pub me: Uuid,
    /// The highest term it has seen.
    pub term: u64,
    /// The list it is in charge with; `None` in a cluster that never had
    /// a second head.
    pub list: Option<HeadList>,
    /// See [`HeadState::witnessed`].
    pub witnessed: bool,
    /// The standby, while it is connected.
    pub standby: Option<StandbyView>,
    /// How many of the workers the list counts are connected now.
    pub members_up: usize,
}

/// Whether the standby would take over if the head in charge were gone, by the
/// list of that and with `members_up` of its workers there: it is in step, and
/// with them it makes a majority. With no worker it never does.
pub(crate) fn would_take_over(list: &HeadList, members_up: usize) -> bool {
    list.eligible_standby().is_some() && members_up + 1 >= list.majority()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandbyView {
    pub node_id: Uuid,
    /// It has everything, and may take over.
    pub caught_up: bool,
    /// Rows of the copy it has not acknowledged yet.
    pub rows_left: usize,
    /// Bytes of files it does not have yet, as far as is known.
    pub bytes_left: u64,
    /// How many files are to come from it: it was in charge before this head.
    pub files_to_come: usize,
    /// What it says keeps it from keeping the copy.
    pub trouble: Option<String>,
}

/// The head in charge's state of a cluster that has, or had, several heads.
pub(super) struct Ha {
    me: Uuid,
    data_dir: PathBuf,
    state: HeadState,
    /// Numbers what is sent to the standby; also stands for "everything
    /// changed so far" in what is held back.
    seq: u64,
    /// The list (term, version) each node has acknowledged.
    acks: HashMap<Uuid, (u64, u64)>,
    /// Acknowledgments of a list from this (term, version) on say that
    /// the lost standby may not take over.
    witness_from: (u64, u64),
    mirror: Option<Mirror>,
    gated: VecDeque<Gated>,
    /// The number of the proposal sent to the standby, if one is waiting.
    proposal_seq: Option<u64>,
    /// The number of the last question whether it follows this head that a
    /// standby was asked, and of the last that one has answered.
    questions: u64,
    answered: u64,
    /// The workers that have named a later term than this head's, and when
    /// each last did.
    named_later: HashMap<Uuid, Instant>,
    /// The machines that are shut out of the cluster: to be taken off the
    /// list, as soon as that can be changed, and not to be put on it again.
    shut_out: HashSet<Uuid>,
    /// What the file says that this is from, and how many times it has said
    /// something else.
    revoked: Option<String>,
    revoked_changes: u64,
    /// When the list was last sent to those who had not taken it, or to
    /// everyone: a reading of [`Manager::listened`].
    said: Duration,
    /// Since when this head has been unable to act: its standby is gone,
    /// and not enough machines know that it may not take over.
    shut_since: Option<Instant>,
    /// What is on disk is behind `state`: the disk would not take it.
    unsaved: bool,
    /// It is behind because nothing was to wait for it: see
    /// [`Ha::save_later`]. When it is to be written at the latest.
    save_at: Option<Instant>,
    /// What the log was last told that keeps the standby from keeping its
    /// copy.
    trouble_said: Option<String>,
    /// What went wrong, and is tried again and again.
    complaints: Repeated,
}

/// What the head in charge knows of what its standby has.
struct Mirror {
    node: Uuid,
    /// What is to be sent, in order; and how many of these are numbered.
    outbox: VecDeque<Message>,
    outbox_rows: usize,
    /// The numbered messages sent and not acknowledged, by number, with
    /// when each was sent. (This and the other times here are readings of
    /// [`Manager::listened`].)
    in_flight: VecDeque<(u64, Duration)>,
    acked: u64,
    /// The jobs the copy has still to send; `None` once its end is.
    copy: Option<BTreeSet<u64>>,
    copy_end: Option<u64>,
    /// Whether it has said what files it has.
    inventory_done: bool,
    /// How much it has of each file; and up to where each has been sent that
    /// it has not answered for yet.
    have: HashMap<(Uuid, FileKind), u64>,
    sent: HashMap<(Uuid, FileKind), u64>,
    in_flight_bytes: u64,
    /// Since when pieces of files have been on their way with none
    /// acknowledged.
    files_waiting_since: Option<Duration>,
    /// When it last said anything, a heartbeat at least.
    heard: Duration,
    /// The number of the question that it has not answered yet, if there is
    /// one, and since when it has not had an answer to any: see
    /// [`Manager::ha_ask`].
    asked: Option<u64>,
    unanswered_since: Option<Duration>,
    /// Whether the log says that it is slow, since it last had nothing left
    /// to acknowledge.
    called_slow: bool,
    /// Files there may be more of to send, with what is here of each. Then the
    /// one that a piece was sent of last, of each rank, and whether it goes on
    /// with that; and which rank that was the last time: see
    /// [`Mirror::next_in_turn`].
    pending: BTreeMap<Place, Range<u64>>,
    turns: BTreeMap<Rank, (Place, bool)>,
    last_rank: Option<Rank>,
    /// Those that this head cannot read: see [`Mirror::leave_out`].
    unreadable: BTreeSet<(Uuid, FileKind)>,
    /// How many bytes that is, and when it was added up.
    added_up: Option<(Instant, u64)>,
    /// What it must have before it may take over: all that this head has said
    /// anything about without waiting for it, but for what jobs printed and
    /// left. Since this was set, this head does wait.
    joins: Option<Extent>,
    caught_up: bool,
    /// The files it has more of than this head, which is to have that too, the
    /// next one last; up to where that has been asked for, and when; and how
    /// many have come from it. See [`Manager::ha_ask_for_files`].
    lacking: Vec<(Uuid, FileKind)>,
    asked_for: Option<(u64, Instant)>,
    came: usize,
    /// Which list of the machines that are shut out was sent last: see
    /// [`Ha::revoked_changes`].
    revoked_sent: Option<u64>,
    /// What it says keeps it from keeping the copy, until it does keep
    /// something.
    trouble: Option<String>,
}

/// How soon the standby is to have a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Rank {
    /// It was sent with a job. A new head cannot run that without.
    Input,
    /// What a job printed or left, and something held back waits for it: the
    /// machine that ran the job keeps all of it for as long, and holds no more
    /// than so many jobs.
    Wanted,
    /// What a job prints that runs. There may always be more; and as long as it
    /// runs, its machine has all of it.
    Running,
    /// What jobs had printed and left that were over before the standby was
    /// there. That may be a great deal, and it is nowhere but here.
    Old,
}

/// Where a file stands in the order in which they are sent.
type Place = (Rank, Uuid, FileKind);

/// The first place after those of all files that were sent with jobs.
const AFTER_INPUT: Place = (Rank::Wanted, Uuid::nil(), FileKind::Output);

impl Mirror {
    fn new(node: Uuid, numbers: Vec<u64>, now: Duration) -> Self {
        Self {
            node,
            outbox: VecDeque::new(),
            outbox_rows: 0,
            in_flight: VecDeque::new(),
            acked: 0,
            copy: Some(numbers.into_iter().collect()),
            copy_end: None,
            inventory_done: false,
            have: HashMap::new(),
            sent: HashMap::new(),
            in_flight_bytes: 0,
            files_waiting_since: None,
            heard: now,
            asked: None,
            unanswered_since: None,
            called_slow: false,
            pending: BTreeMap::new(),
            turns: BTreeMap::new(),
            last_rank: None,
            unreadable: BTreeSet::new(),
            added_up: None,
            joins: None,
            caught_up: false,
            lacking: Vec::new(),
            asked_for: None,
            came: 0,
            revoked_sent: None,
            trouble: None,
        }
    }

    /// Has `message` sent when its turn comes.
    fn push(&mut self, message: Message) {
        self.outbox_rows += usize::from(seq_of(&message).is_some());
        self.outbox.push_back(message);
    }

    fn has(&self, job_id: Uuid, kind: FileKind) -> u64 {
        self.have.get(&(job_id, kind)).copied().unwrap_or(0)
    }

    /// The rows it does not have yet.
    fn rows_left(&self) -> usize {
        self.copy.as_ref().map_or(0, BTreeSet::len) + self.outbox_rows + self.in_flight.len()
    }

    /// The bytes of files it does not have yet, as far as is known.
    fn bytes_left(&mut self) -> u64 {
        if let Some((at, bytes)) = self.added_up {
            if self.pending.len() > FEW_FILES && at.elapsed() < ADD_UP_EVERY {
                return bytes;
            }
        }
        let left = self.pending.iter().map(|(&(_, job_id, kind), here)| {
            let has = self.has(job_id, kind).max(here.start);
            here.end.saturating_sub(has)
        });
        let bytes = left.sum();
        self.added_up = Some((Instant::now(), bytes));
        bytes
    }

    /// Since when it has had something unacknowledged, if it has.
    fn waiting_since(&self) -> Option<Duration> {
        let rows = self.in_flight.front().map(|(_, sent)| *sent);
        match (rows, self.files_waiting_since) {
            (Some(rows), Some(files)) => Some(rows.min(files)),
            (rows, files) => rows.or(files),
        }
    }

    fn done_with_copy(&self) -> bool {
        self.copy.is_none() && self.copy_end.is_some_and(|end| self.acked >= end)
    }

    /// Whether it has all of that.
    fn keeps(&self, extent: &Extent, data_dir: &Path) -> bool {
        self.acked >= extent.seq
            && extent.files.iter().all(|&(job_id, kind, len)| {
                self.has(job_id, kind) >= len
                    // Or it is not kept any more, here or there: a job that
                    // has ended meanwhile needs the files sent with it no
                    // longer.
                    || length_of(data_dir, job_id, kind) < len
            })
    }

    /// The files sent with jobs that it lacks something of, with how long each
    /// is; or `None` as long as that is more than is on its way at one time, or
    /// it has yet to say what it has. (A new head can run none of those jobs
    /// without them; and the rest can wait.)
    fn input_left(&self) -> Option<Vec<(Uuid, FileKind, u64)>> {
        if !self.inventory_done {
            return None;
        }
        let on_their_way = self
            .sent
            .iter()
            .map(|(&(job_id, kind), &sent)| (job_id, kind, sent));
        let mut left: BTreeMap<Uuid, u64> = on_their_way
            .filter(|(_, kind, _)| *kind == FileKind::Input)
            .map(|(job_id, _, sent)| (job_id, sent))
            .collect();
        for (&(_, job_id, _), here) in self.pending.range(..AFTER_INPUT) {
            left.insert(job_id, here.end);
            if left.len() > FEW_FILES {
                return None;
            }
        }
        let mut bytes = 0;
        let files = left.into_iter().map(|(job_id, len)| {
            bytes += len.saturating_sub(self.has(job_id, FileKind::Input));
            (job_id, FileKind::Input, len)
        });
        let files = files.collect();
        (bytes <= FILE_WINDOW).then_some(files)
    }

    /// There is, or may be, more of a file to send; `here` is what there is.
    fn more_of(&mut self, job_id: Uuid, kind: FileKind, here: Range<u64>) {
        if self.unreadable.contains(&(job_id, kind)) {
            return;
        }
        let is = |rank: &Rank| self.pending.contains_key(&(*rank, job_id, kind));
        let rank = match kind {
            FileKind::Input => Rank::Input,
            _ => [Rank::Wanted, Rank::Old]
                .into_iter()
                .find(is)
                .unwrap_or(Rank::Running),
        };
        self.pending.insert((rank, job_id, kind), here);
    }

    /// Something held back waits for these files.
    fn wants(&mut self, files: &[(Uuid, FileKind, u64)]) {
        for &(job_id, kind, _) in files {
            for rank in [Rank::Running, Rank::Old] {
                if let Some(here) = self.pending.remove(&(rank, job_id, kind)) {
                    self.pending.insert((Rank::Wanted, job_id, kind), here);
                }
            }
        }
    }

    /// The standby goes without a file that this head cannot read, for as long as
    /// it is connected. It is no worse off than this head: a job that this was
    /// sent with cannot be run again by either. Tried again and again, it would
    /// hold up all the others, and this head for as long as the disk takes to
    /// give up on it.
    fn leave_out(&mut self, place: Place) {
        let (_, job_id, kind) = place;
        self.pending.remove(&place);
        self.unreadable.insert((job_id, kind));
        if let Some(joins) = &mut self.joins {
            joins
                .files
                .retain(|&(id, it, _)| (id, it) != (job_id, kind));
        }
    }

    /// The file that a piece is to be sent of next. One that was sent with a job,
    /// if there is one; then one of each other rank by turns. Within a rank it
    /// is a piece of each in turn: a job that never stops writing would otherwise
    /// keep the standby from ever having what another wrote.
    ///
    /// But what is old goes whole, one file after the other, the newest first. It
    /// is nowhere else: if this head is lost on the way, the standby is to have
    /// as many of them as can be, and those that matter most.
    fn next_in_turn(&self) -> Option<Place> {
        let next_of = |rank| {
            let oldest = (rank, Uuid::nil(), FileKind::Output);
            let newest = (rank, Uuid::max(), FileKind::Files);
            let from = match self.turns.get(&rank) {
                Some((last, true)) => Bound::Included(*last),
                Some((last, false)) => Bound::Excluded(*last),
                None => Bound::Included(newest),
            };
            let mut older = self.pending.range((Bound::Included(oldest), from));
            let from_the_newest = || self.pending.range(oldest..=newest).next_back();
            let next = older.next_back().or_else(from_the_newest);
            next.map(|(place, _)| *place)
        };
        let mut ranks = [Rank::Wanted, Rank::Running, Rank::Old];
        let last = ranks.iter().position(|rank| Some(*rank) == self.last_rank);
        ranks.rotate_left(last.map_or(0, |last| last + 1));
        let ranks = std::iter::once(Rank::Input).chain(ranks);
        ranks.into_iter().find_map(next_of)
    }

    /// Sends what there is of the files, as far as the windows and its queue
    /// allow, in the order of [`Mirror::next_in_turn`].
    fn send_files(&mut self, data_dir: &Path, outbound: &mpsc::Sender<Message>, now: Duration) {
        // How many, one after the other, there is nothing to send of now: all of
        // them, once it was the turn of each rank so many times.
        let mut in_vain = 0;
        while in_vain < 3 * self.pending.len()
            && self.in_flight_bytes < FILE_WINDOW
            && self.sent.len() < FEW_FILES
            && outbound.capacity() > RESERVE
        {
            let Some(place) = self.next_in_turn() else {
                return;
            };
            let (rank, job_id, kind) = place;
            self.turns.insert(rank, (place, false));
            self.last_rank = Some(rank);
            let key = (job_id, kind);
            let file = Source::of(data_dir, job_id, kind);
            let here = file.range();
            let have = self.has(job_id, kind);
            let sent = self.sent.get(&key).copied().unwrap_or(have).max(have);
            if sent >= here.end {
                self.pending.remove(&place);
                continue;
            }
            in_vain += 1;
            // What comes next is no longer kept here: the standby goes on from
            // what is, once it has answered for all it was sent.
            let no_earlier = sent < here.start;
            if no_earlier && sent > have {
                continue;
            }
            let offset = sent.max(here.start);
            let data = match file.read(offset) {
                Ok(data) if !data.is_empty() => data,
                Err(e) if !is_passing(&e) => {
                    tracing::error!(
                        "{} cannot be read, and is not sent to the standby: {e}. If it is \
                         mended, start the agent of the standby again",
                        file.path().display()
                    );
                    self.leave_out(place);
                    continue;
                }
                _ => continue,
            };
            let len = data.len() as u64;
            let piece = Message::ReplicaFile {
                job_id,
                kind,
                offset,
                data,
                no_earlier,
            };
            if outbound.try_send(piece).is_err() {
                return;
            }
            in_vain = 0;
            self.turns.insert(rank, (place, rank == Rank::Old));
            if no_earlier {
                self.have.insert(key, offset);
            }
            if self.in_flight_bytes == 0 {
                self.files_waiting_since = Some(now);
            }
            self.in_flight_bytes += len;
            self.sent.insert(key, offset + len);
            if offset + len >= here.end {
                self.pending.remove(&place);
            }
        }
    }

    /// It has answered for a file: it has `offset` bytes of it. `here` is what
    /// there is.
    fn has_of(&mut self, key: (Uuid, FileKind), offset: u64, here: Range<u64>, now: Duration) {
        let (job_id, kind) = key;
        let have = self.has(job_id, kind);
        let sent = self.sent.get(&key).copied().unwrap_or(have).max(have);
        self.in_flight_bytes = self.in_flight_bytes.saturating_sub(sent - have);
        self.have.insert(key, offset);
        // No further than before: what was sent beyond it did not arrive, or
        // was not kept. It is sent again.
        let sent = if offset > have {
            sent.max(offset)
        } else {
            offset
        };
        if sent > offset {
            self.in_flight_bytes += sent - offset;
            self.sent.insert(key, sent);
        } else {
            self.sent.remove(&key);
        }
        // Progress, or nothing left on its way: not waiting.
        if self.in_flight_bytes == 0 {
            self.files_waiting_since = None;
        } else if offset > have {
            self.files_waiting_since = Some(now);
        }
        if here.end > sent {
            self.more_of(job_id, kind, here);
        }
    }
}

/// Whether a file may be read all the same the next time: what was to be read is
/// no longer kept, and there is something else now; or this program or the
/// machine had no room for one more open file at that moment.
fn is_passing(error: &std::io::Error) -> bool {
    use rustix::io::Errno;
    let short_of = [Errno::MFILE, Errno::NFILE, Errno::NOMEM];
    error.kind() == std::io::ErrorKind::NotFound
        || Errno::from_io_error(error).is_some_and(|errno| short_of.contains(&errno))
}

/// The number a message to the standby is acknowledged by, if it has one.
fn seq_of(message: &Message) -> Option<u64> {
    match message {
        Message::ReplicaRow { seq, .. }
        | Message::ReplicaForget { seq, .. }
        | Message::ReplicaSnapshot { seq, .. }
        | Message::ReplicaHeads { seq, .. }
        | Message::ReplicaRevoked { seq, .. } => Some(*seq),
        _ => None,
    }
}

impl Ha {
    fn new(data_dir: &Path, me: Uuid, state: HeadState, list: &HeadList) -> Self {
        Self {
            me,
            data_dir: data_dir.to_path_buf(),
            witness_from: (list.term, list.version),
            state,
            seq: 0,
            acks: HashMap::new(),
            mirror: None,
            gated: VecDeque::new(),
            proposal_seq: None,
            questions: 0,
            answered: 0,
            named_later: HashMap::new(),
            shut_out: HashSet::new(),
            revoked: None,
            revoked_changes: 0,
            said: Duration::ZERO,
            shut_since: None,
            unsaved: false,
            save_at: None,
            trouble_said: None,
            complaints: Repeated::default(),
        }
    }

    /// The head state of `data_dir`, if this cluster has or had several
    /// heads: a standby that was taken off the list may still have to be
    /// known, by enough workers, to be out. A standby that the list says may
    /// take over is not connected yet, so may no longer: that is said at
    /// once, and waits for witnesses like any loss of the standby.
    pub(super) fn open(data_dir: &Path, me: Uuid) -> Result<Option<Self>, Error> {
        let state = HeadState::load(data_dir)?;
        let Some(list) = state.list.clone() else {
            return Ok(None);
        };
        let mut ha = Self::new(data_dir, me, state, &list);
        // Some while this head was stopped, or just before it did.
        ha.read_who_is_shut_out()?;
        if list.eligible_standby().is_some() || ha.state.proposed.is_some() {
            ha.standby_lost_in_state();
        }
        Ok(Some(ha))
    }

    /// Notes who is shut out, by the file that `clusterd node revoke` writes.
    /// What cannot be understood there is complained of once.
    fn read_who_is_shut_out(&mut self) -> Result<(), Error> {
        let path = crate::config::revoked_path(&self.data_dir);
        let text = revocation::read_text(&path)?.unwrap_or_default();
        if self.revoked.as_ref() == Some(&text) {
            return Ok(());
        }
        let entries = revocation::parse(&text, &path);
        self.revoked = Some(text);
        self.revoked_changes += 1;
        let shut_out = entries?.into_iter().map(|entry| entry.node_id);
        self.shut_out = shut_out.filter(|id| *id != self.me).collect();
        Ok(())
    }

    fn list(&self) -> &HeadList {
        self.state
            .list
            .as_ref()
            .expect("a head in charge has a list")
    }

    /// Has `state` written down as it is, but not now. Only for what is safe
    /// to forget: that the standby may not take over any more, and that
    /// enough machines know — a head that starts again without either finds
    /// them out anew, if enough machines are there. Both come up when a head
    /// has others waiting for it: it has just taken over, or lost its
    /// standby. Whatever it writes then holds up everything else, for
    /// seconds if the disk is busy.
    ///
    /// Everything else goes through [`Ha::change`], which takes this along.
    fn save_later(&mut self) {
        self.save_at.get_or_insert(Instant::now() + SAVED_WITHIN);
    }

    /// Writes `state` down as it is, now. What the disk does not take is
    /// written again shortly.
    fn save(&mut self) {
        self.save_at = None;
        match self.state.save(&self.data_dir) {
            Ok(()) => self.unsaved = false,
            Err(e) => {
                if !self.unsaved {
                    tracing::error!("{}", e.chain());
                }
                self.unsaved = true;
            }
        }
    }

    /// Changes what is known of the heads: on disk first, then here, so
    /// that nothing is said to anyone that this head would not know after
    /// starting again. False, and nothing is changed, if the disk does not
    /// take it.
    fn change(&mut self, change: impl FnOnce(&mut HeadState)) -> bool {
        let mut next = self.state.clone();
        change(&mut next);
        match next.save(&self.data_dir) {
            Ok(()) => {
                self.state = next;
                self.unsaved = false;
                self.save_at = None;
                true
            }
            Err(e) => {
                let what = e.chain().to_string();
                if let Some(again) = self.complaints.is_due(&what) {
                    tracing::error!("{what}{again}");
                }
                false
            }
        }
    }

    /// Whether no other head can be in charge, nor can win a vote: no standby
    /// may take over, and enough machines know that.
    fn alone(&self) -> bool {
        self.list().eligible_standby().is_none() && self.state.witnessed
    }

    /// Whether what this head says waits for a standby that may not take over
    /// yet, but is about to.
    fn waits_for_one_that_joins(&self) -> bool {
        let mirror = self.mirror.as_ref();
        mirror.is_some_and(|mirror| mirror.joins.is_some())
    }

    /// Whether the machine `node` has a list on disk by which the lost standby
    /// may not take over. (One that has a later list than there is has it from
    /// elsewhere: from this head as it was before it was put back to an
    /// earlier state, say. What that says, this one does not know.)
    fn knows(&self, node: Uuid) -> bool {
        let (from_term, from) = self.witness_from;
        self.acks.get(&node).is_some_and(|&(term, version)| {
            term == from_term && (from..=self.list().version).contains(&version)
        })
    }

    /// How many more workers must know that the lost standby may not take
    /// over before this head acts on its own.
    fn witnesses_missing(&self) -> usize {
        if self.state.witnessed {
            return 0;
        }
        let missing = |list: &HeadList| {
            let members = list.members.iter();
            let witnesses = members.filter(|member| self.knows(**member)).count();
            list.witnesses_needed().saturating_sub(witnesses)
        };
        match self.state.witness_lists.as_slice() {
            [] => missing(self.list()),
            lists => lists.iter().map(missing).max().unwrap_or(0),
        }
    }

    /// Whether every other head that the workers might still vote for knows
    /// itself that it may not take over. It then does not ask for their votes,
    /// whoever would give it one: see `Known::stand` in `agent`. That there is
    /// none, for all that this head has on disk, is nobody's word.
    fn others_stand_back(&self) -> bool {
        let lists = self.state.witness_lists.iter();
        let mut others = lists
            .flat_map(HeadList::voteable)
            .filter(|head| *head != self.me)
            .peekable();
        others.peek().is_some() && others.all(|head| self.knows(head))
    }

    /// Whether a head other than `node` and this one might still win a
    /// vote, because too few machines know that it may not.
    fn another_may_win(&self, node: Uuid) -> bool {
        let lists = &self.state.witness_lists;
        !self.state.witnessed
            && (lists.is_empty()
                || lists
                    .iter()
                    .flat_map(HeadList::voteable)
                    .any(|head| head != node && head != self.me))
    }

    /// Whether the machines that count may be others from now on: not while
    /// another head may be in charge. See [`Manager::ha_update_list`].
    fn may_change_who_counts(&self) -> bool {
        self.alone() || self.list().eligible_standby().is_some()
    }

    /// The standby, eligible until now, is gone: the list says so, and
    /// what is said waits until enough workers know.
    ///
    /// The machines that count stay those of the present list. The standby may
    /// not have heard of a change that was proposed to it: if it has taken over
    /// by the present list, that is all it knows of who may vote for this head.
    fn standby_lost_in_state(&mut self) {
        let open = self.state.by_which_another_may_win(self.me);
        let proposed = self.state.proposed.take();
        let mut list = self.list().clone();
        for head in &mut list.heads {
            // Where it is found has no part in that.
            if let Some(proposed) = proposed.as_ref().and_then(|l| l.head(head.node_id)) {
                head.name.clone_from(&proposed.name);
                head.addrs.clone_from(&proposed.addrs);
            }
            if head.node_id != list.active {
                head.eligible = false;
            }
        }
        list.version = proposed.map_or(list.version, |l| l.version.max(list.version)) + 1;
        self.witness_from = (list.term, list.version);
        self.state.witness_lists = open;
        self.state.witnessed = false;
        self.state.previous = self.state.list.replace(list);
        self.proposal_seq = None;
        self.save_later();
    }
}

impl Manager {
    /// Whether this head is in charge of a cluster with several heads.
    pub(super) fn ha_on(&self) -> bool {
        self.ha.is_some()
    }

    /// Everything changed so far, and these files as far as given.
    fn all_with(&self, files: Vec<(Uuid, FileKind, u64)>) -> Needs {
        let seq = self.ha.as_ref().map_or(0, |ha| ha.seq);
        Needs::Has(Extent { seq, files })
    }

    /// Holds `effect` back until there is what it `needs`; does it at once
    /// with one head. With a `key` that something held back already has, it is
    /// that which waits on, and `effect` is dropped.
    fn hold(&mut self, key: Option<Key>, within: Option<Duration>, needs: Needs, effect: Effect) {
        let Some(ha) = &mut self.ha else {
            effect(self, true);
            return;
        };
        if key.is_some() && ha.gated.iter().any(|gated| gated.key == key) {
            return;
        }
        if let (Needs::Has(extent), Some(mirror)) = (&needs, &mut ha.mirror) {
            mirror.wants(&extent.files);
        }
        ha.gated.push_back(Gated {
            needs,
            key,
            until: within.map(|within| Instant::now() + within),
            effect,
        });
        self.release();
    }

    /// Holds `effect` back for no longer than `within`: it is then told
    /// that the standby does not have everything yet. Only for what does no
    /// harm if this head is lost at that moment and the standby never knew.
    pub(super) fn after_within(
        &mut self,
        within: Duration,
        files: Vec<(Uuid, FileKind, u64)>,
        effect: Effect,
    ) {
        let needs = self.all_with(files);
        self.hold(None, Some(within), needs, effect);
    }

    /// Holds `effect` back until the standby has everything changed so far,
    /// and these files as far as given. While something with this `key` is
    /// held back already, there is nothing more to do.
    pub(super) fn after_once(
        &mut self,
        key: Key,
        files: Vec<(Uuid, FileKind, u64)>,
        effect: Effect,
    ) {
        let needs = self.all_with(files);
        self.hold(Some(key), None, needs, effect);
    }

    /// Drops what is held back with this `key`.
    pub(super) fn drop_held(&mut self, key: Key) {
        if let Some(ha) = &mut self.ha {
            ha.gated.retain(|gated| gated.key != Some(key));
        }
    }

    /// Tells a machine to stop a job, once the standby has what that
    /// follows from.
    pub(super) fn cancel_after(&mut self, node_id: Uuid, job_id: Uuid) {
        self.after_once(
            Key::Cancel(node_id, job_id),
            Vec::new(),
            Box::new(move |manager, _| {
                manager.send(node_id, Message::JobCancel { job_id });
            }),
        );
    }

    fn gate_open(&self, needs: &Needs) -> bool {
        let Some(ha) = &self.ha else {
            return true;
        };
        let mirror = ha.mirror.as_ref();
        match needs {
            Needs::Has(extent) => {
                let has_it = || mirror.is_some_and(|mirror| mirror.keeps(extent, &ha.data_dir));
                match ha.list().eligible_standby() {
                    Some(standby) => {
                        mirror.is_some_and(|mirror| mirror.node == standby) && has_it()
                    }
                    None if ha.waits_for_one_that_joins() => ha.state.witnessed && has_it(),
                    None => ha.state.witnessed,
                }
            }
            Needs::Follows(question) => {
                let follows =
                    |mirror: &Mirror| ha.answered >= *question && !ha.another_may_win(mirror.node);
                ha.alone() || mirror.is_some_and(follows)
            }
            Needs::Alone => ha.alone(),
        }
    }

    /// Lets out what may go now, in the order it was held back.
    pub(super) fn release(&mut self) {
        loop {
            let Some(ha) = &self.ha else {
                return;
            };
            let now = Instant::now();
            let next = ha.gated.iter().enumerate().find_map(|(i, gated)| {
                if self.gate_open(&gated.needs) {
                    Some((i, true))
                } else {
                    gated
                        .until
                        .is_some_and(|until| until <= now)
                        .then_some((i, false))
                }
            });
            let Some((i, confirmed)) = next else {
                return;
            };
            let gated = self
                .ha
                .as_mut()
                .and_then(|ha| ha.gated.remove(i))
                .expect("just found");
            (gated.effect)(self, confirmed);
        }
    }

    /// How long whoever asks for something is to wait for the standby, of
    /// the `most` there is: not all of it again if this head has been unable
    /// to act for some of that already, or a hundred jobs submitted one
    /// after the other would take a hundred times as long.
    pub(super) fn ha_patience(&self, most: Duration) -> Duration {
        let shut_since = self.ha.as_ref().and_then(|ha| ha.shut_since);
        most.saturating_sub(shut_since.map_or(Duration::ZERO, |since| since.elapsed()))
    }

    /// When something held back is next to be let out whatever the standby
    /// has.
    pub(super) fn ha_next_overdue(&self) -> Option<Instant> {
        self.ha
            .as_ref()?
            .gated
            .iter()
            .filter_map(|gated| gated.until)
            .min()
    }

    /// Why a job that was given to a machine has not been sent to it: what
    /// this head waits for before it says anything.
    pub(super) fn ha_waiting_for(&self) -> String {
        let Some(ha) = &self.ha else {
            return String::new();
        };
        match ha.witnesses_missing() {
            0 if ha.alone() && !ha.waits_for_one_that_joins() => String::new(),
            0 => "about to be sent: the standby head is noting it first".to_string(),
            n => format!(
                "held back: until the standby head answers, or {n} more of the workers {}, this \
                 head cannot be sure that it has not taken over",
                if n == 1 { "does" } else { "do" }
            ),
        }
    }

    /// A change to a job was written down: the standby is to have it.
    pub(super) fn ha_row(&mut self, job: &JobRecord, new: bool) {
        let Some(ha) = &mut self.ha else {
            return;
        };
        ha.seq += 1;
        let seq = ha.seq;
        let Some(mirror) = &mut ha.mirror else {
            return;
        };
        match &mut mirror.copy {
            // Sent with the copy, as it is when its turn comes.
            Some(copy) => {
                copy.insert(job.number);
            }
            None => {
                if new {
                    mirror.push(Message::ReplicaSpec {
                        number: job.number,
                        job_id: job.id,
                        spec: job.spec.clone(),
                    });
                }
                mirror.push(Message::ReplicaRow {
                    seq,
                    row: Box::new(row_of(job)),
                });
            }
        }
        self.ha_flush();
    }

    /// Jobs were forgotten.
    pub(super) fn ha_forgot(&mut self, numbers: &[u64]) {
        let Some(ha) = &mut self.ha else {
            return;
        };
        for numbers in numbers.chunks(clusterd_proto::MAX_FORGET_NUMBERS) {
            ha.seq += 1;
            let seq = ha.seq;
            if let Some(mirror) = &mut ha.mirror {
                if let Some(copy) = &mut mirror.copy {
                    for number in numbers {
                        copy.remove(number);
                    }
                }
                mirror.push(Message::ReplicaForget {
                    seq,
                    numbers: numbers.to_vec(),
                });
            }
        }
        self.ha_flush();
    }

    /// One of the files the head keeps for a job has more in it.
    pub(super) fn ha_file_grew(&mut self, job_id: Uuid, kind: FileKind) {
        if let Some(mirror) = self.ha.as_mut().and_then(|ha| ha.mirror.as_mut()) {
            if mirror.inventory_done {
                let here = Source::of(&self.data_dir, job_id, kind).range();
                mirror.more_of(job_id, kind, here);
            }
        }
        self.ha_flush();
    }

    /// A machine connected. A head of the list is the standby: it is sent
    /// a copy of everything. A worker is sent the list.
    pub(super) fn ha_connected(&mut self, node_id: Uuid, is_head: bool) {
        let Some(ha) = &mut self.ha else {
            return;
        };
        if is_head && node_id != ha.me && ha.list().is_head(node_id) {
            let numbers = match self.store.numbers() {
                Ok(numbers) => numbers,
                Err(e) => {
                    tracing::error!("cannot send the standby a copy: {}", e.chain());
                    return;
                }
            };
            tracing::info!(%node_id, "the standby head connected; sending it a copy of everything");
            let mut mirror = Mirror::new(node_id, numbers, self.listened);
            ha.seq += 1;
            mirror.push(Message::ReplicaSnapshot {
                seq: ha.seq,
                end: false,
                last_number: 0,
            });
            ha.seq += 1;
            mirror.push(Message::ReplicaHeads {
                seq: ha.seq,
                list: ha.list().clone(),
            });
            ha.mirror = Some(mirror);
            // Whether it knows that it may not take over, this head is to hear
            // before the standby is done with any of that.
            self.ha_ask();
            self.ha_flush();
        } else if !is_head {
            let list = ha.list().clone();
            self.send(node_id, Message::HeadList(list));
            self.ha_update_list();
        }
        self.ha_view();
    }

    /// A machine's connection is gone.
    pub(super) fn ha_disconnected(&mut self, node_id: Uuid) {
        let Some(ha) = &mut self.ha else {
            return;
        };
        if ha
            .mirror
            .as_ref()
            .is_some_and(|mirror| mirror.node == node_id)
        {
            ha.mirror = None;
            tracing::warn!(%node_id, "the standby head is no longer connected");
            let eligible = ha.list().eligible_standby() == Some(node_id);
            if eligible || ha.state.proposed.is_some() {
                self.ha_standby_lost();
            }
            // What waited for it because it was about to be in step.
            self.release();
        }
        self.ha_view();
    }

    /// Asks the standby whether it follows this head, unless it has yet to
    /// answer that: it is sent the list, and says what it has of the heads
    /// on disk. If that is not of a later term, it has won no vote; nor will it
    /// win one that it has asked for before, for that is over with the list
    /// (see `Known::take` in `agent`).
    ///
    /// The answer comes by itself, and not in its turn among those about the
    /// copy: these wait for whatever the standby is writing of it, which may
    /// take seconds each time.
    fn ha_ask(&mut self) {
        let now = self.listened;
        let Some(ha) = &mut self.ha else {
            return;
        };
        let list = ha.list().clone();
        let Some(mirror) = ha.mirror.as_mut().filter(|mirror| mirror.asked.is_none()) else {
            return;
        };
        ha.questions += 1;
        mirror.asked = Some(ha.questions);
        mirror.unanswered_since.get_or_insert(now);
        let node = mirror.node;
        self.send(node, Message::HeadList(list));
    }

    /// The standby has answered what it was asked: that it follows this head,
    /// or, not `certain`, nothing of use.
    fn ha_answered(&mut self, certain: bool) {
        let Some(ha) = &mut self.ha else {
            return;
        };
        let Some(mirror) = &mut ha.mirror else {
            return;
        };
        let asked = mirror.asked.take();
        if let Some(question) = asked.filter(|_| certain) {
            mirror.unanswered_since = None;
            ha.answered = question;
            self.release();
            // And for those who have come meanwhile.
            self.ha_ask_if_wanted();
        }
    }

    /// Asks the standby whether it follows this head, if somebody waits for
    /// that who has come since it was last asked.
    fn ha_ask_if_wanted(&mut self) {
        let Some(ha) = &self.ha else {
            return;
        };
        let wants_to_know = |gated: &Gated| match gated.needs {
            Needs::Follows(question) => question > ha.questions,
            Needs::Has(_) | Needs::Alone => false,
        };
        if ha.gated.iter().any(wants_to_know) {
            self.ha_ask();
        }
    }

    fn ha_standby_lost(&mut self) {
        let Some(ha) = &mut self.ha else {
            return;
        };
        ha.standby_lost_in_state();
        tracing::warn!(
            "the standby may no longer take over; what this head says now waits until that knows, \
             or {} of the workers",
            ha.list().witnesses_needed()
        );
        self.ha_distribute(false);
        self.ha_check_witnessed();
    }

    /// Sends the list to every worker, and to the standby when `standby`.
    fn ha_distribute(&mut self, standby: bool) {
        let Some(ha) = &mut self.ha else {
            return;
        };
        ha.said = self.listened;
        let list = ha.list().clone();
        let mirror_node = ha.mirror.as_ref().map(|mirror| mirror.node);
        if standby {
            if let Some(mirror) = &mut ha.mirror {
                ha.seq += 1;
                mirror.push(Message::ReplicaHeads {
                    seq: ha.seq,
                    list: list.clone(),
                });
            }
        }
        let workers: Vec<Uuid> = self
            .links
            .keys()
            .copied()
            .filter(|node| Some(*node) != mirror_node && !list.is_head(*node))
            .collect();
        for node in workers {
            self.send(node, Message::HeadList(list.clone()));
        }
        self.ha_flush();
        self.ha_view();
    }

    /// Makes `list` the list: on disk, then to everyone (but the standby
    /// when it was sent to it already, as a proposal). False if it could
    /// not be written down: nobody has been told anything then.
    fn ha_make_current(&mut self, list: HeadList, standby_has_it: bool) -> bool {
        let Some(ha) = &mut self.ha else {
            return false;
        };
        let changed = ha.change(|state| {
            state.previous = state.list.replace(list);
            state.proposed = None;
        });
        if changed {
            self.ha_distribute(!standby_has_it);
        }
        changed
    }

    /// A change to the list: when the standby may take over, it is sent
    /// to the standby first, and is the list once the standby has it;
    /// otherwise it is the list at once. False if it could not be written
    /// down, and nothing was changed.
    fn ha_propose(&mut self, list: HeadList) -> bool {
        let Some(ha) = &mut self.ha else {
            return false;
        };
        if ha.list().eligible_standby().is_none() {
            return self.ha_make_current(list, false);
        }
        if !ha.change(|state| state.proposed = Some(list.clone())) {
            return false;
        }
        ha.seq += 1;
        ha.proposal_seq = Some(ha.seq);
        let seq = ha.seq;
        if let Some(mirror) = &mut ha.mirror {
            mirror.push(Message::ReplicaHeads { seq, list });
        }
        self.ha_flush();
        true
    }

    /// Makes the list that was proposed to the standby the list, once the
    /// standby has it.
    fn ha_adopt_proposal(&mut self) {
        let Some(ha) = &mut self.ha else {
            return;
        };
        let acked = ha.mirror.as_ref().map_or(0, |mirror| mirror.acked);
        if ha.proposal_seq.is_none_or(|proposal| proposal > acked) {
            return;
        }
        // Should the disk not take it, it stays proposed, and is taken up
        // again shortly.
        let list = ha.state.proposed.clone();
        if list.is_none_or(|list| self.ha_make_current(list, true)) {
            if let Some(ha) = &mut self.ha {
                ha.proposal_seq = None;
            }
            // There may be more to change: see there.
            self.ha_update_list();
        }
    }

    /// Brings the list up to date with the cluster: the workers that are
    /// connected count from now on, and the machines that were shut out no
    /// longer do.
    ///
    /// But not while another head may be in charge, for all that this one
    /// knows. That one goes by the machines that were on the list while it was
    /// the standby. If this head could win a vote with those that have joined
    /// it since, or without those it has shut out, the other would not know:
    /// it would take it for certain that this head cannot, and both would act.
    ///
    /// And one after the other while a standby may take over, which knows of a
    /// change before this head goes by it. If several machines were added at
    /// once, there could be a majority by the one list and another by the
    /// other, with no machine in common that votes only once in a term.
    pub(super) fn ha_update_list(&mut self) {
        let Some(ha) = &mut self.ha else {
            return;
        };
        if ha.proposal_seq.is_some() || ha.state.proposed.is_some() || !ha.may_change_who_counts() {
            return;
        }
        let list = ha.list();
        let on_it = list.heads.iter().map(|head| head.node_id);
        let on_it = on_it.chain(list.members.iter().copied());
        let gone = on_it.filter(|node| ha.shut_out.contains(node));
        let is_new = |node: &Uuid| {
            !list.is_head(*node) && !list.is_member(*node) && !ha.shut_out.contains(node)
        };
        let come = self.links.keys().copied().filter(is_new);
        let at_once = match list.eligible_standby() {
            Some(_) => 1,
            None => usize::MAX,
        };
        let mut next = list.clone();
        for node in gone.chain(come).take(at_once) {
            if is_new(&node) {
                next.members.push(node);
            } else {
                next.heads.retain(|head| head.node_id != node);
                next.members.retain(|member| *member != node);
            }
        }
        next.members.truncate(clusterd_proto::ha::MAX_MEMBERS);
        if next == *list {
            return;
        }
        next.version += 1;
        self.ha_propose(next);
    }

    /// Sends the list again, now and then, to those who are here and have not
    /// taken it, while this head cannot act before it knows that enough of them
    /// have.
    fn ha_say_again(&mut self) {
        let now = self.listened;
        let Some(ha) = &mut self.ha else {
            return;
        };
        if ha.state.witnessed || now.saturating_sub(ha.said) < SAY_AGAIN {
            return;
        }
        ha.said = now;
        let list = ha.list().clone();
        let lacks = |node: &Uuid| !list.is_head(*node) && !ha.knows(*node);
        let lacking: Vec<Uuid> = self.links.keys().copied().filter(lacks).collect();
        let mirror = ha.mirror.as_ref();
        let standby_lacks = mirror.is_some_and(|mirror| !ha.knows(mirror.node));
        for node in lacking {
            self.send(node, Message::HeadList(list.clone()));
        }
        if standby_lacks {
            self.ha_ask();
        }
    }

    /// A machine has been shut out: it no longer counts, and if it was the
    /// standby head, it no longer is — another can take its place. Neither
    /// changes what this head has to know before it may act: that is about the
    /// lists by which another head may still win a vote.
    pub(super) fn ha_revoked(&mut self, node_id: Uuid) {
        let Some(ha) = &mut self.ha else {
            return;
        };
        if node_id == ha.me {
            return;
        }
        // It may have been let in again since. If that cannot be told, it is
        // not.
        if ha.read_who_is_shut_out().is_err() {
            ha.shut_out.insert(node_id);
        }
        self.ha_update_list();
    }

    /// Tells `reply` whether the list of those who are shut out, as it is now,
    /// is that of any head which may be in charge after this one.
    pub(super) fn ha_shut_out_lasts(&mut self, reply: oneshot::Sender<Result<bool, Error>>) {
        if let Some(ha) = &mut self.ha {
            if let Err(e) = ha.read_who_is_shut_out() {
                let _ = reply.send(Err(e));
                return;
            }
            // If the standby is one of them, it is not enough that it knows: it
            // must not be able to take over.
            let standbys = ha.list().standbys().map(|head| head.node_id);
            let out: Vec<Uuid> = standbys.filter(|id| ha.shut_out.contains(id)).collect();
            for node_id in out {
                self.revoked(node_id);
            }
        }
        self.ha_flush();
        self.after_within(
            self.ha_patience(super::REPLY_WITHIN),
            Vec::new(),
            Box::new(move |_, lasts| {
                let _ = reply.send(Ok(lasts));
            }),
        );
    }

    pub(super) fn ha_check_witnessed(&mut self) {
        let Some(ha) = &mut self.ha else {
            return;
        };
        if ha.state.witnessed || (ha.witnesses_missing() > 0 && !ha.others_stand_back()) {
            return;
        }
        ha.state.witnessed = true;
        ha.state.witness_lists.clear();
        ha.save_later();
        tracing::info!("it is certain that no other head can take over: going on");
        self.release();
        self.ha_make_eligible();
        self.ha_view();
    }

    /// What this head has still to do about the heads, looked at again now
    /// and then: whatever the disk or the standby was not ready for when
    /// the reason for it came up.
    pub(super) fn ha_tick(&mut self) {
        if let Some(ha) = &mut self.ha {
            if ha.unsaved || ha.save_at.is_some_and(|at| at <= Instant::now()) {
                ha.save();
            }
            // Whoever keeps the machines out says so if it cannot be read.
            let _ = ha.read_who_is_shut_out();
        }
        self.ha_adopt_proposal();
        self.ha_update_list();
        self.ha_check_standby();
        self.ha_check_witnessed();
        self.ha_say_again();
        self.ha_flush();
        self.ha_make_eligible();
        self.ha_ask_for_files();
        self.release();
        self.ha_view();
    }

    /// Leaves it to the standby to take over, if that can and the disk of this
    /// head refuses what is to be kept there: it is full, say, or read-only by
    /// now. Such a head accepts no job, and runs none again whose machine is
    /// gone; or no job ends that has printed something or left files.
    /// It is of no more use than one whose disk hangs, and the others are to
    /// give up on it in the same way: for as long as this waits, nothing is
    /// done here and nothing is said (see `Head::no_use`). Not even that the
    /// standby is lost, although that will be silent before long; it could no
    /// longer take over then.
    ///
    /// It is over once the disk takes something again, and once another head
    /// has taken over: this one is then the standby, with a full disk, and can
    /// at least be told which of the jobs on this machine to stop. Or after a
    /// while: if nobody has taken over by then, nobody is going to. The
    /// standby's disk may be as full as this one, and a head that can record
    /// nothing is better than none: the machines go on with what they are at.
    pub(super) async fn ha_give_way(&mut self) {
        if !self.disk_refuses() {
            return;
        }
        self.ha_view();
        let could = {
            let view = self.heads_view.lock();
            let view = view.unwrap_or_else(PoisonError::into_inner);
            let list = view.list.as_ref();
            list.is_some_and(|list| would_take_over(list, view.members_up))
        };
        let mirror = self.ha.as_ref().and_then(|ha| ha.mirror.as_ref());
        let is_there = mirror
            .is_some_and(|mirror| self.listened.saturating_sub(mirror.heard) < STANDBY_SILENT);
        let in_vain = self
            .gave_way_at
            .is_some_and(|at| at.elapsed() < GIVE_WAY_AGAIN);
        if !could || !is_there || in_vain {
            return;
        }
        self.giving_way.begins();
        let since = Instant::now();
        loop {
            self.working.rests();
            tokio::time::sleep(super::TICK.min(self.give_way_for)).await;
            self.working.begins();
            if let Some(refuse) = self.slow_disk.refuses() {
                self.store.refuse_writes(refuse);
            }
            if !self.disk_refuses() {
                tracing::warn!("the disk of this head takes what is to be kept there again");
                break;
            }
            let term = self.later_term.load(Ordering::Relaxed);
            if self.ha.as_ref().is_some_and(|ha| ha.state.term < term) {
                self.ha_higher_term(term, "another head has taken over");
                break;
            }
            if since.elapsed() >= self.give_way_for {
                tracing::error!(
                    "the standby has not taken over: this head goes on, although its disk \
                     refuses what is to be kept there"
                );
                self.gave_way_at = Some(Instant::now());
                break;
            }
        }
        self.giving_way.rests();
    }

    /// A machine said something, whatever it was.
    pub(super) fn ha_alive(&mut self, node_id: Uuid) {
        let now = self.listened;
        let mirror = self.ha.as_mut().and_then(|ha| ha.mirror.as_mut());
        if let Some(mirror) = mirror.filter(|mirror| mirror.node == node_id) {
            mirror.heard = now;
        }
    }

    /// What a node said that is about the heads. Anything else is handed
    /// back.
    pub(super) fn ha_heard(&mut self, node_id: Uuid, message: Message) -> Option<Message> {
        let now = self.listened;
        let Some(ha) = &mut self.ha else {
            return Some(message);
        };
        let from_standby = ha
            .mirror
            .as_ref()
            .is_some_and(|mirror| mirror.node == node_id);
        match message {
            Message::HeadListAck { term, version } => {
                if term > ha.state.term {
                    // A machine that connected while this cluster had one
                    // head, and remembers a term of its own. What is behind
                    // that comes out when it connects again, and says so in
                    // its `Hello` (see `ha_claimed`).
                    tracing::warn!(
                        %node_id,
                        "a machine did not take the list of heads, having seen term {term}; \
                         closing its connection"
                    );
                    self.unlink(node_id);
                    return None;
                }
                ha.acks.insert(node_id, (term, version));
                self.ha_check_witnessed();
                // A standby that names no term cannot tell what it has.
                if from_standby {
                    self.ha_answered(term > 0);
                }
            }
            Message::ReplicaAck { seq } if from_standby => {
                let mirror = ha.mirror.as_mut().expect("from the standby");
                mirror.trouble = None;
                mirror.acked = mirror.acked.max(seq);
                while mirror
                    .in_flight
                    .front()
                    .is_some_and(|(sent, _)| *sent <= seq)
                {
                    mirror.in_flight.pop_front();
                }
                mirror.called_slow &= mirror.waiting_since().is_some();
                self.ha_adopt_proposal();
                self.ha_progress();
            }
            Message::ReplicaFileAck {
                job_id,
                kind,
                offset,
            } if from_standby => {
                let mirror = ha.mirror.as_mut().expect("from the standby");
                let here = Source::of(&ha.data_dir, job_id, kind).range();
                mirror.has_of((job_id, kind), offset, here, now);
                mirror.called_slow &= mirror.waiting_since().is_some();
                self.ha_progress();
            }
            Message::ReplicaTrouble { reason } if from_standby => {
                if ha.trouble_said.as_ref() != Some(&reason) {
                    tracing::warn!(
                        %node_id,
                        "the standby head cannot keep its copy, and may not take over until it \
                         can: {reason}"
                    );
                    ha.trouble_said = Some(reason.clone());
                }
                ha.mirror.as_mut().expect("from the standby").trouble = Some(reason);
                self.ha_view();
            }
            Message::ReplicaHave { files, done } if from_standby => {
                let data_dir = ha.data_dir.clone();
                let mirror = ha.mirror.as_mut().expect("from the standby");
                for (job_id, kind, len) in files {
                    mirror.have.insert((job_id, kind), len);
                }
                if done && !mirror.inventory_done {
                    mirror.inventory_done = true;
                    mirror.added_up = None;
                    // Of a job that is not over, its machine sends everything.
                    let runs = &self.numbers;
                    let mut more_there = mirror.have.clone();
                    more_there.retain(|(job_id, kind), _| {
                        *kind != FileKind::Input && !runs.contains_key(job_id)
                    });
                    for (job_id, kind, len) in files_on_disk(&data_dir) {
                        let there = mirror.has(job_id, kind);
                        // How much of it is kept is looked at when it is sent.
                        if len > there {
                            if kind != FileKind::Input && !runs.contains_key(&job_id) {
                                let place = (Rank::Old, job_id, kind);
                                mirror.pending.insert(place, 0..len);
                            } else {
                                mirror.more_of(job_id, kind, 0..len);
                            }
                        }
                        if len >= there {
                            more_there.remove(&(job_id, kind));
                        }
                    }
                    // What was left last is taken first.
                    mirror.lacking = more_there.into_keys().collect();
                    mirror.lacking.sort_unstable();
                }
                self.ha_ask_for_files();
                self.ha_progress();
            }
            // Of a file that this head has asked for: it is not the machine
            // that ran the job, but it has what that sent.
            Message::ReplicaFile {
                job_id,
                kind,
                offset,
                data,
                no_earlier,
            } if from_standby => {
                match kind {
                    FileKind::Output => {
                        self.take_late_output(node_id, job_id, offset, &data, no_earlier)
                    }
                    _ => self.take_late_files(node_id, job_id, offset, &data),
                };
                self.ha_ask_for_files();
                self.ha_view();
            }
            other => return Some(other),
        }
        None
    }

    /// The standby acknowledged something: send more, let out what may go,
    /// and see whether it has everything now.
    fn ha_progress(&mut self) {
        self.ha_flush();
        self.release();
        self.ha_make_eligible();
        self.ha_view();
    }

    /// Lets the standby take over from now on, if it has everything. This
    /// head then goes by what the standby acknowledges, and no longer by what
    /// enough workers know. It begins with that a little earlier: see
    /// [`Mirror::joins`].
    ///
    /// Not while a standby that was here before this one might still win a
    /// vote: there would be two that may take over, and this head would go
    /// by the word of only one of them.
    fn ha_make_eligible(&mut self) {
        let Some(ha) = &mut self.ha else {
            return;
        };
        let Some(mirror) = &ha.mirror else {
            return;
        };
        let node = mirror.node;
        if mirror.caught_up
            || !mirror.done_with_copy()
            || ha.another_may_win(node)
            || ha.shut_out.contains(&node)
            || ha.state.proposed.is_some()
            || !ha.list().is_head(node)
        {
            return;
        }
        if mirror.joins.is_none() && mirror.outbox.len() + mirror.in_flight.len() <= ROW_WINDOW {
            let files = mirror.input_left();
            let seq = ha.seq;
            if let Some(mirror) = &mut ha.mirror {
                mirror.joins = files.map(|files| Extent { seq, files });
            }
        }
        let mirror = ha.mirror.as_ref().expect("it is there");
        let joins = mirror.joins.as_ref();
        if !joins.is_some_and(|extent| mirror.keeps(extent, &ha.data_dir)) {
            return;
        }
        let mut next = ha.list().clone();
        for head in &mut next.heads {
            if head.node_id == node {
                head.eligible = true;
            }
        }
        next.version += 1;
        // On disk before anyone is told, above all: a head that started
        // again not knowing that its standby may take over would act
        // without asking it.
        let written = ha.change(|state| {
            state.previous = state.list.replace(next);
            // Nothing that is ineligible is left to be witnessed.
            state.witnessed = true;
            state.witness_lists.clear();
        });
        if !written {
            return;
        }
        if let Some(mirror) = &mut ha.mirror {
            mirror.caught_up = true;
            mirror.joins = None;
        }
        tracing::info!(%node, "the standby head has caught up: it may take over from now on");
        self.ha_distribute(true);
        self.release();
    }

    /// Asks the standby for what it has and this head lacks of what jobs printed
    /// and left that are over. It was in charge before; the machines that ran
    /// them had been told by it to forget them, at a time when this head was
    /// not there; and it was lost before this one had all of it. (Of a job that
    /// is not over, its machine has everything.)
    ///
    /// One file after the other, and of that no more at a time than is sent to
    /// a standby. What arrives is kept like what a machine sends late: see
    /// [`Manager::take_rest`].
    fn ha_ask_for_files(&mut self) {
        loop {
            let Some(mirror) = self.ha.as_ref().and_then(|ha| ha.mirror.as_ref()) else {
                return;
            };
            let Some(&(job_id, kind)) = mirror.lacking.last() else {
                return;
            };
            let (node, there) = (mirror.node, mirror.has(job_id, kind));
            let (asked_for, first) = (mirror.asked_for, mirror.came == 0);
            let came = match self.late.get(&job_id) {
                // It is not wanted; or what is there now is no use.
                None => {
                    let part = files_part_path(&self.data_dir, job_id);
                    if let Some(rest) = self.ha_rest(node, job_id, kind, there) {
                        if kind == FileKind::Files && written_before(&part, self.booted) {
                            let _ = std::fs::remove_file(&part);
                        }
                        self.late.insert(job_id, rest);
                        continue;
                    }
                    false
                }
                // The machine that ran the job has it still, and sends it.
                Some(rest) if rest.node_id != node => false,
                Some(rest) => {
                    let files_len = rest.files_len;
                    let here = self.length_of(job_id, kind);
                    if here < there {
                        let on_its_way = asked_for.is_some_and(|(up_to, since)| {
                            here < up_to && since.elapsed() < ASK_AGAIN
                        });
                        let offset = here;
                        let rest = Message::ReplicaFileAck {
                            job_id,
                            kind,
                            offset,
                        };
                        if on_its_way || !self.send(node, rest) {
                            return;
                        }
                        if first && asked_for.is_none() {
                            tracing::info!(
                                "some of what jobs printed and left is not here, but on the \
                                 standby, which was in charge before: it is sent"
                            );
                        }
                        let up_to = there.min(here + FILE_WINDOW);
                        self.ha_lacking(|mirror| mirror.asked_for = Some((up_to, Instant::now())));
                        return;
                    }
                    let whole = match kind {
                        FileKind::Files if there == files_len => self.name_files(job_id, there),
                        // It has no more of it, after all.
                        FileKind::Files => Ok(()),
                        _ => self.sync(job_id),
                    };
                    if let Err(e) = whole {
                        tracing::error!("{}", e.chain());
                    }
                    self.nothing_late(job_id);
                    true
                }
            };
            self.ha_lacking(|mirror| {
                mirror.lacking.pop();
                mirror.asked_for = None;
                mirror.came += usize::from(came);
                if mirror.lacking.is_empty() && mirror.came > 0 {
                    tracing::info!("what only the standby had of that is here now");
                }
            });
        }
    }

    /// The machine that was to send the rest of what the run `job_id` printed
    /// and left is gone. If the standby has it as well, that is asked, once it
    /// has sent the others.
    pub(super) fn ha_lacks(&mut self, job_id: Uuid) {
        for kind in [FileKind::Output, FileKind::Files] {
            let here = self.length_of(job_id, kind);
            self.ha_lacking(|mirror| {
                let file = (job_id, kind);
                if mirror.has(job_id, kind) > here && !mirror.lacking.contains(&file) {
                    mirror.lacking.insert(0, file);
                }
            });
        }
    }

    fn ha_lacking(&mut self, change: impl FnOnce(&mut Mirror)) {
        if let Some(mirror) = self.ha.as_mut().and_then(|ha| ha.mirror.as_mut()) {
            change(mirror);
        }
    }

    /// What there is to know of a run of a job that is over to take the `there`
    /// bytes from the standby that it has of one of its files; `None` if they
    /// are not wanted.
    fn ha_rest(&self, node_id: Uuid, job_id: Uuid, kind: FileKind, there: u64) -> Option<Rest> {
        let known = self.store.by_id(job_id).ok()?;
        let job = match known {
            Some(job) => {
                // No more than the record speaks of; and of the files that it
                // left, no less.
                let wanted = match kind {
                    FileKind::Output => there <= job.output_bytes,
                    FileKind::Files => there == job.files_bytes,
                    FileKind::Input => false,
                };
                wanted.then_some(job)
            }
            // The run before the present one: of that, what it printed is kept.
            None => {
                let job = self.with_run_before(job_id).ok()?;
                job.filter(|_| kind == FileKind::Output)
            }
        }?;
        Some(Rest {
            number: job.number,
            node_id,
            max_output_bytes: job.spec.max_output_bytes,
            files_len: job.files_bytes,
        })
    }

    /// Sends the standby what is waiting for it, as far as the windows and
    /// its queue allow.
    pub(super) fn ha_flush(&mut self) {
        let now = self.listened;
        let Some(ha) = self.ha.as_mut() else {
            return;
        };
        let Some(mirror) = ha.mirror.as_mut() else {
            return;
        };
        let Some(link) = self.links.get(&mirror.node) else {
            return;
        };
        let outbound = link.outbound.clone();

        // The machines shut out of the cluster, whenever that changes: a
        // standby that takes over must refuse them too.
        if mirror.revoked_sent != Some(ha.revoked_changes) {
            let text = ha.revoked.clone().unwrap_or_default();
            // Notes and all if that fits; the identifiers alone if not.
            let text = if text.len() <= clusterd_proto::MAX_REVOKED_TEXT {
                text
            } else {
                text.lines()
                    .filter_map(|line| line.split_whitespace().next())
                    .map(|id| format!("{id}\n"))
                    .collect()
            };
            if text.len() <= clusterd_proto::MAX_REVOKED_TEXT {
                ha.seq += 1;
                mirror.push(Message::ReplicaRevoked { seq: ha.seq, text });
            }
            mirror.revoked_sent = Some(ha.revoked_changes);
        }

        // The copy, a window's worth at a time.
        while mirror.outbox.len() < ROW_WINDOW * 2 {
            let Some(copy) = &mut mirror.copy else {
                break;
            };
            let Some(number) = copy.pop_first() else {
                ha.seq += 1;
                let last_number = self.store.last_number().unwrap_or(0);
                mirror.push(Message::ReplicaSnapshot {
                    seq: ha.seq,
                    end: true,
                    last_number,
                });
                mirror.copy = None;
                mirror.copy_end = Some(ha.seq);
                break;
            };
            let record = match self.active.get(&number) {
                Some(job) => Some(job.record.clone()),
                None => self.store.get(number).ok().flatten(),
            };
            if let Some(job) = record {
                ha.seq += 1;
                mirror.push(Message::ReplicaSpec {
                    number,
                    job_id: job.id,
                    spec: job.spec.clone(),
                });
                mirror.push(Message::ReplicaRow {
                    seq: ha.seq,
                    row: Box::new(row_of(&job)),
                });
            }
        }

        while let Some(front) = mirror.outbox.front() {
            if outbound.capacity() <= RESERVE {
                break;
            }
            let numbered = seq_of(front);
            if numbered.is_some() && mirror.in_flight.len() >= ROW_WINDOW {
                break;
            }
            let message = mirror.outbox.pop_front().expect("there is one");
            mirror.outbox_rows -= usize::from(numbered.is_some());
            if outbound.try_send(message).is_err() {
                break;
            }
            if let Some(seq) = numbered {
                mirror.in_flight.push_back((seq, now));
            }
        }

        // The rows of a copy go before all files. With the row of a job that is
        // over, the standby knows when it has all that this wrote.
        if mirror.inventory_done && mirror.copy.is_none() {
            mirror.send_files(&self.data_dir, &outbound, now);
        }

        if mirror.outbox.len() > OUTBOX_LIMIT {
            let node = mirror.node;
            tracing::warn!(%node, "the standby head is not keeping up; letting it go");
            // Dropping its queue closes its connection.
            self.unlink(node);
        }
    }

    /// Lets go of a standby that this head waits for and that has left what it was
    /// sent unacknowledged for too long: for [`STANDBY_SILENT`], if nothing
    /// else was heard of it either, or for [`STANDBY_SLOW`]. It is gone, or
    /// no longer keeping up, and what the head says would wait on it. Its
    /// connection is closed, so that it is no longer eligible; it comes
    /// back, if it can, with a copy.
    pub(super) fn ha_check_standby(&mut self) {
        let now = self.listened;
        let Some(ha) = &mut self.ha else {
            return;
        };
        let eligible = ha.list().eligible_standby();
        let joins = ha.waits_for_one_that_joins();
        let Some(mirror) = &mut ha.mirror else {
            return;
        };
        let node = mirror.node;
        let waited_for = joins || eligible == Some(node);
        let Some(since) = mirror.waiting_since().filter(|_| waited_for) else {
            return;
        };
        let unacknowledged = now.saturating_sub(since);
        let silent = now.saturating_sub(mirror.heard);
        if unacknowledged < STANDBY_SILENT {
            return;
        }
        if silent >= STANDBY_SILENT {
            tracing::warn!(
                %node,
                "the standby head has said nothing for {} s; letting it go",
                silent.as_secs()
            );
            self.unlink(node);
        } else if unacknowledged >= STANDBY_SLOW {
            tracing::warn!(
                %node,
                "the standby head has acknowledged nothing for {} s, though it is there; \
                 letting it go",
                unacknowledged.as_secs()
            );
            self.unlink(node);
        } else if !mirror.called_slow {
            mirror.called_slow = true;
            tracing::warn!(
                %node,
                "the standby head is slow to note what it is sent, as when its disk is busy; \
                 what this head says waits for it"
            );
        }
    }

    /// The worker `node_id`, `who`, says that it has seen `term`, which is
    /// later than this head's. Either another head has stood for election
    /// since, and may be in charge; or it means nothing — left from a vote that
    /// nobody won, or never true. `reply` is told `true` once it is certain
    /// that no head is in charge in a later term, and `false` if that does not
    /// come out within [`CLAIM_WAIT`].
    ///
    /// It is certain once the standby has said *after* this that it follows
    /// this head (see [`Manager::ha_ask`]); or if no standby can have won a
    /// vote, because it may not take over and enough machines know that.
    pub(super) fn ha_claimed(
        &mut self,
        node_id: Uuid,
        who: String,
        term: u64,
        reply: oneshot::Sender<bool>,
    ) {
        let question = match &mut self.ha {
            None => 0,
            Some(ha) => {
                if term <= ha.state.term + MAX_TERM_STEP {
                    ha.named_later.insert(node_id, Instant::now());
                }
                // One it has been asked already is from before this.
                ha.questions + 1
            }
        };
        self.hold(
            None,
            Some(CLAIM_WAIT),
            Needs::Follows(question),
            Box::new(move |manager, disproved| {
                if disproved {
                    tracing::warn!(
                        "{who} says it has seen term {term}, in which no head is in charge: it \
                         is told to forget it"
                    );
                    if let Some(ha) = &mut manager.ha {
                        ha.named_later.remove(&node_id);
                    }
                } else {
                    manager.ha_doubt(&who, term);
                }
                let _ = reply.send(disproved);
            }),
        );
        self.ha_ask_if_wanted();
    }

    /// `who` says that it has seen the later term `term`, and this head
    /// cannot tell that no other is in charge in it.
    ///
    /// The word of workers never makes a head that can act step down: a
    /// single machine that is wrong, or that lies, would otherwise stop the
    /// whole cluster as often as it liked. A head that has been unable to act
    /// for a while has it settled by a vote, in a later term than any of them
    /// has seen: if it wins that, it can act. That is only for a head that would
    /// win, with the workers that say so and those that are connected, which
    /// would vote for it as well. With fewer it stays, and acts again as soon as
    /// the other head is there, or another worker.
    ///
    /// It does not take the later term for one with a head in charge, for it
    /// may well not be: it keeps its place, and if it does not win, it is in
    /// charge again as it was. If it gave that up first, and one of those
    /// workers were lost before it has won, nobody would be in charge even with
    /// the other head back; and heads do not vote for each other. (If another
    /// head is in charge, this one hears of it from that: see
    /// `watch_other_heads` in `agent`.)
    ///
    /// And not while the standby is there, and is only slow to say that it
    /// follows: it has to write down first that it may not take over.
    fn ha_doubt(&mut self, who: &str, term: u64) {
        let now = self.listened;
        let Some(ha) = &mut self.ha else {
            return;
        };
        let shut_for = ha.shut_since.map_or(Duration::ZERO, |at| at.elapsed());
        if shut_for < SHUT_BEFORE_BELIEVING || term > ha.state.term + MAX_TERM_STEP {
            return;
        }
        let is_about_to_say = |mirror: &Mirror| {
            let since = mirror.unanswered_since.unwrap_or(now);
            now.saturating_sub(since) < STANDBY_SLOW
                && now.saturating_sub(mirror.heard) < STANDBY_SILENT
                && !ha.another_may_win(mirror.node)
        };
        let is_there = |member: &&Uuid| {
            let named_later = ha.named_later.get(*member);
            self.links.contains_key(*member)
                || named_later.is_some_and(|at| at.elapsed() < COMES_AGAIN)
        };
        let list = ha.list();
        let would_win = list.members.iter().filter(is_there).count() + 1 >= list.majority();
        if !would_win || ha.mirror.as_ref().is_some_and(is_about_to_say) {
            return;
        }
        let why = format!(
            "{who} has seen term {term}, and this head's is {}",
            list.term
        );
        // What it goes on from: also its votes are given by the list on disk.
        if ha.unsaved || ha.save_at.is_some() {
            ha.save();
        }
        tracing::warn!(
            "this head cannot tell whether another one has taken over: it stands for election \
             ({why})"
        );
        self.step_down.send_replace(Some(SteppedDown {
            why,
            to_stand: true,
        }));
    }

    /// Another head is in a later term than this one's: in one that a head has
    /// won, for no head notes any other. This one steps down.
    pub(super) fn ha_higher_term(&mut self, term: u64, why: &str) {
        let Some(ha) = &mut self.ha else {
            return;
        };
        if !ha.state.saw_term(term) {
            return;
        }
        ha.save();
        let why = format!("{why} (term {term}; this head's was {})", ha.list().term);
        tracing::warn!("this head is no longer in charge: {why}");
        self.step_down.send_replace(Some(SteppedDown {
            why,
            to_stand: false,
        }));
    }

    /// Adds a standby head and tells `reply`: see [`Manager::ha_add_head`]. If
    /// that is all there is in the way, it waits until it is certain that no
    /// other head is in charge: the one whose place this takes may have been
    /// shut out a moment ago.
    pub(super) fn ha_add(
        &mut self,
        own: HeadEntry,
        standby: HeadEntry,
        reply: oneshot::Sender<Result<HeadList, Error>>,
    ) {
        let mut within = Duration::ZERO;
        if let Some(ha) = &mut self.ha {
            // It is told of that a moment later.
            if let Err(e) = ha.read_who_is_shut_out() {
                tracing::error!("{}", e.chain());
            }
            let is_another = |head: &HeadEntry| {
                head.node_id != standby.node_id && !ha.shut_out.contains(&head.node_id)
            };
            if !ha.list().is_head(standby.node_id) && !ha.list().standbys().any(is_another) {
                within = ADD_WITHIN;
            }
        }
        self.hold(
            None,
            Some(within),
            Needs::Alone,
            Box::new(move |manager, _| {
                let _ = reply.send(manager.ha_add_head(own, standby));
            }),
        );
    }

    /// Adds a standby head: `own` is this head as the list is to show it,
    /// `standby` the one to add. With one head until now, the cluster gets
    /// its first list. Returns the list, for the standby to start with.
    pub(super) fn ha_add_head(
        &mut self,
        own: HeadEntry,
        standby: HeadEntry,
    ) -> Result<HeadList, Error> {
        if own.node_id == standby.node_id {
            return Err(Error::NotActiveHead(
                "a head cannot be its own standby".to_string(),
            ));
        }
        match &self.ha {
            None => {
                let mut state = HeadState::load(&self.data_dir)?;
                let term = state.term.max(1);
                let members = self
                    .links
                    .keys()
                    .copied()
                    .filter(|node| *node != standby.node_id && *node != own.node_id)
                    .collect();
                let list = HeadList {
                    term,
                    version: state.list.as_ref().map_or(1, |list| list.version + 1),
                    active: own.node_id,
                    heads: vec![
                        HeadEntry {
                            eligible: false,
                            ..own
                        },
                        HeadEntry {
                            eligible: false,
                            ..standby
                        },
                    ],
                    members,
                };
                state.term = term;
                state.previous = state.list.replace(list.clone());
                state.witnessed = true;
                let mut ha = Ha::new(&self.data_dir, own.node_id, state, &list);
                ha.read_who_is_shut_out()?;
                ha.state.save(&self.data_dir)?;
                tracing::info!(
                    "this cluster has a standby head from now on: {}",
                    list.heads[1].name
                );
                self.ha = Some(ha);
                self.ha_distribute(false);
                Ok(list)
            }
            Some(ha) => {
                let mut list = ha
                    .state
                    .proposed
                    .clone()
                    .unwrap_or_else(|| ha.list().clone());
                // One that was shut out and not taken off the list yet does
                // not stand in the way.
                list.heads
                    .retain(|head| head.node_id == ha.me || !ha.shut_out.contains(&head.node_id));
                if let Some(other) = list.standbys().find(|head| head.node_id != standby.node_id) {
                    return Err(Error::NotActiveHead(format!(
                        "this cluster has a standby head already, {name}, and can have one. If \
                         {name} is gone for good, or is to be replaced, take it out first with \
                         `clusterd node revoke {name}`",
                        name = other.name
                    )));
                }
                let mut next = list.clone();
                let mut changed = false;
                for entry in [own, standby] {
                    match next.heads.iter_mut().find(|h| h.node_id == entry.node_id) {
                        Some(head) => {
                            if head.name != entry.name || head.addrs != entry.addrs {
                                head.name = entry.name;
                                head.addrs = entry.addrs;
                                changed = true;
                            }
                        }
                        None => {
                            next.heads.push(HeadEntry {
                                eligible: false,
                                ..entry
                            });
                            changed = true;
                        }
                    }
                }
                // A worker made into the standby counts as a head, once.
                next.members
                    .retain(|member| !next.heads.iter().any(|head| head.node_id == *member));
                let heads = |list: &HeadList| -> Vec<Uuid> {
                    list.heads.iter().map(|head| head.node_id).collect()
                };
                if heads(&next) != heads(ha.list()) && !ha.alone() {
                    // As with any other machine: see `ha_update_list`.
                    return Err(Error::NotActiveHead(format!(
                        "this head cannot be sure yet that the standby it had has not taken over, \
                         and takes no other before it is: {} more of the workers must be \
                         connected and note that it may not. Try again then",
                        ha.witnesses_missing().max(1)
                    )));
                }
                if changed {
                    next.version = next.version.max(ha.list().version) + 1;
                    if !self.ha_propose(next.clone()) {
                        return Err(Error::NotActiveHead(
                            "the list of heads could not be written down on this head, and is \
                             unchanged: see its log"
                                .to_string(),
                        ));
                    }
                }
                Ok(next)
            }
        }
    }

    /// Brings what the rest of the head is shown up to date.
    pub(super) fn ha_view(&mut self) {
        if let Some(ha) = &mut self.ha {
            let shut = !ha.alone() && ha.list().eligible_standby().is_none();
            ha.shut_since = shut.then(|| ha.shut_since.unwrap_or_else(Instant::now));
        }
        let mirror = self.ha.as_mut().and_then(|ha| ha.mirror.as_mut());
        let standby = mirror.map(|mirror| StandbyView {
            node_id: mirror.node,
            caught_up: mirror.caught_up,
            rows_left: mirror.rows_left(),
            bytes_left: mirror.bytes_left(),
            files_to_come: mirror.lacking.len(),
            trouble: mirror.trouble.clone(),
        });
        let view = match &self.ha {
            None => HeadsView::default(),
            Some(ha) => {
                let list = ha.list();
                HeadsView {
                    me: ha.me,
                    term: ha.state.term,
                    list: Some(list.clone()),
                    witnessed: ha.state.witnessed,
                    standby,
                    members_up: list
                        .members
                        .iter()
                        .filter(|member| self.links.contains_key(member))
                        .count(),
                }
            }
        };
        *self
            .heads_view
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = view;
    }
}

#[cfg(test)]
mod chance;

#[cfg(test)]
mod tests {
    use super::super::tests::{exited, open, submission, Head, Node, GB};
    use super::super::{Event, Given, LINK_QUEUE, REPLY_WITHIN};
    use super::*;
    use crate::heads::refuse_writes;
    use crate::jobs::dir::tests::{collected, spec};
    use crate::jobs::replica::{archive_path, Replica};
    use crate::jobs::store::Store;
    use crate::jobs::{files_archive_path, job_files_path, job_log, JobState, JobView, Submission};
    use clusterd_proto::{JobResult, MAX_JOB_OUTPUT_CHUNK};
    use std::time::SystemTime;

    /// A standby head, driven by hand: the real copy, on a directory of its
    /// own, behind a connection on which nothing moves until it is told to.
    struct Standby {
        node: Node,
        dir: tempfile::TempDir,
        replica: Replica,
        /// What it was sent of the copy and has not looked at.
        unread: Vec<Message>,
        /// The list it was last sent with that.
        list: Option<HeadList>,
    }

    fn entry(node_id: Uuid, name: &str) -> HeadEntry {
        HeadEntry {
            node_id,
            name: name.to_string(),
            addrs: vec![format!("{name}.lan:7700")],
            eligible: false,
        }
    }

    /// `clusterd join --standby` has the head add the head `name`.
    fn adds(
        head: &mut Head,
        node_id: Uuid,
        name: &str,
    ) -> oneshot::Receiver<Result<HeadList, Error>> {
        let (reply, answer) = oneshot::channel();
        head.manager.handle(Event::AddHead {
            own: entry(Uuid::nil(), "head-1"),
            standby: entry(node_id, name),
            reply,
        });
        answer
    }

    /// `clusterd node revoke` shuts a machine out. The head hears of it when it
    /// looks next, unless it has just looked for a reason of its own.
    fn is_shut_out(head: &Head, node_id: Uuid, name: &str) {
        let path = crate::config::revoked_path(head.dir.path());
        crate::revocation::revoke(&path, node_id, name).unwrap();
    }

    impl Standby {
        /// Makes `name` the standby of the cluster `head` is in charge of,
        /// and connects it.
        fn join(head: &mut Head, name: &str) -> Result<Self, Error> {
            Self::join_with(head, name, tempfile::tempdir().unwrap())
        }

        /// The same with what is in `dir`, from when it was a head before.
        fn join_with(head: &mut Head, name: &str, dir: tempfile::TempDir) -> Result<Self, Error> {
            let id = Uuid::now_v7();
            adds(head, id, name).try_recv().expect("at once")?;
            Ok(Self::connect(head, id, name, dir))
        }

        /// The head `node_id` of the list connects, with what is in `dir`.
        fn connect(head: &mut Head, node_id: Uuid, name: &str, dir: tempfile::TempDir) -> Self {
            let node = head.connect(node_id, name, false, true);
            let mut standby = Self {
                node,
                replica: Replica::open(dir.path()).unwrap(),
                dir,
                unread: Vec::new(),
                list: None,
            };
            standby.say_what_it_has(head);
            standby
        }

        fn say_what_it_has(&mut self, head: &mut Head) {
            for message in self.replica.inventory() {
                head.says(&self.node, message);
            }
        }

        /// Takes what it was sent and answers, until nothing more comes.
        fn sync(&mut self, head: &mut Head) {
            loop {
                let asked = self.hear();
                let copy = std::mem::take(&mut self.unread);
                if asked.is_empty() && copy.is_empty() {
                    return;
                }
                for list in asked {
                    self.says_it_has(head, list.term, list.version);
                }
                self.keep(head, copy);
            }
        }

        /// What it was asked since it last looked: whether it follows the
        /// head, each time with the list. What else it was sent, of the copy,
        /// is put aside.
        fn hear(&mut self) -> Vec<HeadList> {
            let mut asked = Vec::new();
            for message in self.node.heard() {
                match message {
                    Message::HeadList(list) => asked.push(list),
                    other => self.unread.push(other),
                }
            }
            asked
        }

        fn says_it_has(&self, head: &mut Head, term: u64, version: u64) {
            head.says(&self.node, Message::HeadListAck { term, version });
        }

        /// Writes down what it was sent of the copy, and says so.
        fn keep(&mut self, head: &mut Head, copy: Vec<Message>) {
            let list = &mut self.list;
            let keep_list = &mut |sent| {
                *list = Some(sent);
                Ok(())
            };
            for answer in self.replica.apply(copy, keep_list).unwrap() {
                head.says(&self.node, answer);
            }
        }

        /// What it has on disk of the job with this number.
        fn job(&self, number: u64) -> Option<JobRecord> {
            let record = crate::config::state_db_path(self.dir.path());
            Store::open(&record).unwrap().get(number).unwrap()
        }

        fn reconnect(&mut self, head: &mut Head) {
            self.node = head.connect(self.node.id, &self.node.name.clone(), false, true);
            self.unread.clear();
            self.replica = Replica::open(self.dir.path()).unwrap();
            self.say_what_it_has(head);
        }
    }

    /// `node` takes the lists of heads it was sent, and says so, as a worker
    /// does. Returns whatever else it was sent.
    fn takes_lists(head: &mut Head, node: &mut Node) -> Vec<Message> {
        let mut rest = Vec::new();
        for message in node.heard() {
            match message {
                Message::HeadList(list) => head.says(
                    node,
                    Message::HeadListAck {
                        term: list.term,
                        version: list.version,
                    },
                ),
                other => rest.push(other),
            }
        }
        rest
    }

    fn ha(head: &Head) -> &Ha {
        head.manager.ha.as_ref().expect("several heads")
    }

    fn names(list: &HeadList) -> Vec<&str> {
        list.heads.iter().map(|head| head.name.as_str()).collect()
    }

    fn jobs_in(messages: &[Message]) -> Vec<Uuid> {
        messages
            .iter()
            .filter_map(|message| match message {
                Message::JobAssign { job_id, .. } => Some(*job_id),
                _ => None,
            })
            .collect()
    }

    /// A head with a standby in step and `workers` workers.
    fn cluster(workers: usize) -> (Head, Standby, Vec<Node>) {
        let mut head = Head::new();
        let mut nodes: Vec<Node> = (1..=workers)
            .map(|i| head.node(&format!("worker-{i}"), 4, 8))
            .collect();
        let mut standby = Standby::join(&mut head, "head-2").unwrap();
        for node in &mut nodes {
            takes_lists(&mut head, node);
        }
        standby.sync(&mut head);
        assert_eq!(ha(&head).list().members.len(), workers);
        assert_eq!(
            ha(&head).list().eligible_standby(),
            Some(standby.node.id),
            "in step"
        );
        for node in &mut nodes {
            takes_lists(&mut head, node);
        }
        (head, standby, nodes)
    }

    /// Submits a job as `clusterd run` does, and returns what it will be
    /// told.
    fn submit(
        head: &mut Head,
        submission: Submission,
    ) -> oneshot::Receiver<Result<JobView, Error>> {
        let (reply, answer) = oneshot::channel();
        let wait = true;
        head.manager.handle(Event::Submit {
            submission,
            wait,
            reply,
        });
        answer
    }

    fn given(head: &Head, number: u64) -> Option<Given> {
        head.manager.active[&number].given
    }

    #[test]
    fn a_job_is_accepted_and_given_out_once_the_standby_has_it() {
        let (mut head, mut standby, mut nodes) = cluster(1);
        let mut answer = submit(&mut head, submission(spec(&["./sim"])));
        assert!(answer.try_recv().is_err(), "nothing is said yet");
        assert!(nodes[0].heard().is_empty(), "nor is it given out");
        assert!(!given(&head, 1).unwrap().sent);
        assert_eq!(
            head.job(1).waiting_for,
            "about to be sent: the standby head is noting it first"
        );

        standby.sync(&mut head);
        let view = answer.try_recv().unwrap().unwrap();
        assert!(view.confirmed);
        assert_eq!(nodes[0].given(), [view.record.id]);
        assert!(given(&head, 1).unwrap().sent);
        assert_eq!(head.job(1).waiting_for, "");
    }

    /// The head listens for another second. True if `standby` may still
    /// take over after that.
    fn after_a_second(head: &mut Head, standby: &Standby) -> bool {
        head.manager.listened += Duration::from_secs(1);
        head.manager.ha_tick();
        ha(head).list().eligible_standby() == Some(standby.node.id)
    }

    #[test]
    fn a_standby_that_is_slow_is_given_longer_than_one_that_is_silent() {
        // Regression test, from two real machines: a job that filled the SD
        // card of the standby made it wait for seconds over each small
        // write. The head in charge took it for lost after 5 s without an
        // acknowledgement, over and over: for most of that time, there was
        // no head to take over.
        let (mut head, mut standby, mut nodes) = cluster(1);
        let mut answer = submit(&mut head, submission(spec(&["./sim"])));
        for second in 1..=14 {
            head.beat(&standby.node, &[]);
            assert!(after_a_second(&mut head, &standby), "after {second} s");
        }
        assert!(answer.try_recv().is_err(), "and everything waits for it");
        assert!(nodes[0].given().is_empty());
        standby.sync(&mut head);
        assert!(answer.try_recv().unwrap().unwrap().confirmed);
        assert_eq!(nodes[0].given().len(), 1);

        // It has as long again for what comes next, and no longer.
        let _next = submit(&mut head, submission(spec(&["./sim"])));
        for second in 1..=14 {
            head.beat(&standby.node, &[]);
            assert!(after_a_second(&mut head, &standby), "after {second} s");
        }
        head.beat(&standby.node, &[]);
        assert!(!after_a_second(&mut head, &standby));

        // One that says nothing at all is let go after five.
        let (mut head, standby, _nodes) = cluster(1);
        for _ in 0..20 {
            assert!(
                after_a_second(&mut head, &standby),
                "nothing is asked of it"
            );
        }
        head.beat(&standby.node, &[]);
        let _answer = submit(&mut head, submission(spec(&["./sim"])));
        for second in 1..=4 {
            assert!(after_a_second(&mut head, &standby), "after {second} s");
        }
        assert!(!after_a_second(&mut head, &standby));
    }

    /// Lets the head have its turn at giving way, and returns how long it
    /// took and what the rest of the head was shown meanwhile.
    async fn gives_way(head: &mut Head) -> (Duration, bool) {
        let shown = head.manager.giving_way.clone();
        let began = Instant::now();
        let mut seen = false;
        let turn = head.manager.ha_give_way();
        tokio::pin!(turn);
        loop {
            tokio::select! {
                biased;
                () = &mut turn => break,
                () = tokio::time::sleep(Duration::from_millis(5)) => seen |= shown.is_at_it(),
            }
        }
        assert!(!shown.is_at_it());
        (began.elapsed(), seen)
    }

    #[tokio::test]
    async fn a_head_whose_disk_refuses_to_record_anything_gives_way_to_the_standby() {
        let ms = Duration::from_millis;
        let refused = |head: &mut Head| {
            head.manager.store.refuse_writes(true);
            let mut answer = submit(head, submission(spec(&["./sim"])));
            let answer = answer.try_recv().unwrap();
            assert!(matches!(answer, Err(Error::StateDb { .. })), "at once");
        };
        // (How long it takes to see that depends on the disk of this machine.)
        let at_once = |(_, seen): (Duration, bool)| !seen;

        // Not while its disk takes everything, nor for something that has
        // passed.
        let (mut head, standby, _nodes) = cluster(1);
        head.manager.give_way_for = ms(200);
        assert!(at_once(gives_way(&mut head).await));
        refused(&mut head);
        head.manager.store.refuse_writes(false);
        assert!(at_once(gives_way(&mut head).await));
        // For a while, if nobody takes over; and the standby is not let go
        // meanwhile, for then it could not.
        refused(&mut head);
        let (took, seen) = gives_way(&mut head).await;
        assert!(took >= ms(200) && seen, "{took:?}");
        assert_eq!(ha(&head).list().eligible_standby(), Some(standby.node.id));
        // And not again right after.
        refused(&mut head);
        assert!(at_once(gives_way(&mut head).await));

        // No longer than the disk refuses.
        let (mut head, _standby, _nodes) = cluster(1);
        head.manager.slow_disk = crate::jobs::SlowDisk::for_tests();
        head.manager.give_way_for = Duration::from_secs(20);
        refused(&mut head);
        let (took, seen) = gives_way(&mut head).await;
        assert!(took < Duration::from_secs(5) && seen, "{took:?}");
        assert!(!head.manager.store.refused());

        // Not to one that has not been heard from, or that would not win a
        // vote, and not to nobody.
        let (mut head, _standby, _nodes) = cluster(1);
        refused(&mut head);
        head.manager.listened += STANDBY_SILENT;
        assert!(at_once(gives_way(&mut head).await));
        for (workers, there) in [(0, 0), (2, 1), (4, 1)] {
            let (mut head, _standby, nodes) = cluster(workers);
            for node in &nodes[there..] {
                head.disconnect(node);
            }
            refused(&mut head);
            assert!(at_once(gives_way(&mut head).await), "{there}/{workers}");
        }
        let mut head = Head::new();
        refused(&mut head);
        assert!(at_once(gives_way(&mut head).await));
        // Enough of the workers will do.
        let (mut head, _standby, nodes) = cluster(3);
        head.disconnect(&nodes[2]);
        head.manager.give_way_for = ms(100);
        refused(&mut head);
        assert!(gives_way(&mut head).await.1);
    }

    #[tokio::test]
    async fn a_head_whose_disk_takes_no_files_gives_way_even_if_it_takes_the_record() {
        // Regression test: a full disk takes the record for a long time, which
        // is written over in place. Only what jobs printed was refused, and none
        // of them ended, with a standby there that had room for all of it.
        let ms = Duration::from_millis;
        let (mut head, _standby, nodes) = cluster(1);
        let job = submit(&mut head, submission(spec(&["./sim"])));
        drop(job);
        let job_id = head.job(1).record.id;
        head.started(&nodes[0], job_id);
        let logs = crate::config::job_logs_dir(head.dir.path());
        let its_file = logs.join(format!("{job_id}.log"));
        let any_file = logs.join(crate::jobs::TRIAL);
        head.manager.give_way_for = ms(200);

        // Not for one file: then the disk takes others.
        std::fs::create_dir(&its_file).unwrap();
        head.output(&nodes[0], job_id, 0, b"first\n");
        assert_eq!(head.job(1).record.output_bytes, 0);
        assert!(!gives_way(&mut head).await.1);
        // For a while, if nobody takes over.
        std::fs::create_dir(&any_file).unwrap();
        head.output(&nodes[0], job_id, 0, b"first\n");
        let (took, seen) = gives_way(&mut head).await;
        assert!(took >= ms(200) && seen, "{took:?}");
        assert!(!head.manager.store.refused(), "it takes the record");
        // And no longer than the disk takes none.
        head.manager.gave_way_at = None;
        head.manager.give_way_for = Duration::from_secs(20);
        let room = async {
            tokio::time::sleep(ms(200)).await;
            std::fs::remove_dir(&any_file).unwrap();
        };
        let ((took, seen), ()) = tokio::join!(gives_way(&mut head), room);
        assert!(took < Duration::from_secs(5) && seen, "{took:?}");
        assert!(!gives_way(&mut head).await.1);
    }

    #[test]
    fn what_keeps_the_standby_from_keeping_its_copy_is_shown_until_it_keeps_something() {
        let shown = |head: &Head| {
            let view = head.manager.heads_view.lock().unwrap();
            view.standby.as_ref().unwrap().trouble.clone()
        };
        let trouble = |reason: &str| Message::ReplicaTrouble {
            reason: reason.to_string(),
        };
        let (mut head, mut standby, nodes) = cluster(1);
        assert_eq!(shown(&head), None);
        head.disconnect(&standby.node);
        standby.node = head.connect(standby.node.id, "head-2", false, true);
        head.says(&standby.node, trouble("its disk is full"));
        head.says(&nodes[0], trouble("not a head at all"));
        assert_eq!(shown(&head).as_deref(), Some("its disk is full"));

        // It tries again after a while, and until something of it is kept
        // nothing is known to have changed.
        standby.say_what_it_has(&mut head);
        assert!(shown(&head).is_some());
        assert_eq!(ha(&head).list().eligible_standby(), None);
        standby.sync(&mut head);
        assert_eq!(shown(&head), None);
        assert_eq!(ha(&head).list().eligible_standby(), Some(standby.node.id));
    }

    #[tokio::test]
    async fn a_head_that_gives_way_steps_down_once_another_has_taken_over() {
        // Regression test: it did so once its disk was well again, and said
        // until then that it was in charge.
        let (mut head, _standby, _nodes) = cluster(1);
        let later_term = head.manager.later_term.clone();
        head.manager.store.refuse_writes(true);
        let _answer = submit(&mut head, submission(spec(&["./sim"])));
        // The term it is in itself, as any other head may be, says nothing.
        let term = ha(&head).state.term;
        later_term.store(term, Ordering::Relaxed);
        head.manager.give_way_for = Duration::from_millis(100);
        assert!(gives_way(&mut head).await.1);
        assert!(head.manager.step_down.borrow().is_none());

        head.manager.gave_way_at = None;
        head.manager.give_way_for = Duration::from_secs(20);
        let taken_over = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            later_term.store(term + 1, Ordering::Relaxed);
        };
        let ((took, seen), ()) = tokio::join!(gives_way(&mut head), taken_over);
        assert!(took < Duration::from_secs(5) && seen, "{took:?}");
        assert!(head.manager.step_down.borrow().is_some());
        assert!(head.manager.store.refused(), "with the disk as it was");
    }

    #[test]
    fn a_standby_slow_to_take_files_has_as_long_from_each_piece_it_takes() {
        let (mut head, mut standby, nodes) = cluster(1);
        let job = submit(&mut head, submission(spec(&["./sim"])));
        standby.sync(&mut head);
        let job_id = job.blocking_recv().unwrap().unwrap().record.id;
        head.started(&nodes[0], job_id);
        standby.sync(&mut head);
        for piece in 0..20 {
            head.output(&nodes[0], job_id, piece * 1000, &[b'x'; 1000]);
        }
        let sent = standby.node.heard();
        assert!(sent.len() >= 16, "{}", sent.len());
        for (piece, message) in sent.into_iter().take(4).enumerate() {
            for second in 1..=10 {
                head.beat(&standby.node, &[]);
                assert!(after_a_second(&mut head, &standby), "{piece}: {second} s");
            }
            let answers = standby.replica.apply(vec![message], &mut |_| Ok(()));
            for answer in answers.unwrap() {
                head.says(&standby.node, answer);
            }
        }
        for _ in 1..=15 {
            head.beat(&standby.node, &[]);
            after_a_second(&mut head, &standby);
        }
        assert_eq!(ha(&head).list().eligible_standby(), None);
    }

    #[test]
    fn a_job_held_back_for_long_is_given_out_once() {
        // Regression test: while the standby was gone and too few workers
        // were there to know, every heartbeat of the machine a job had been
        // given to put it back into the queue, as never having arrived, and
        // gave it out again — a copy of the same order each time, all held
        // back. When enough workers were back, all of them went out: more
        // than the connection took, so it was closed, and the job, which had
        // just been sent, was "never sent" and given to another machine too.
        // Each of eight jobs ran twice.
        let (mut head, standby, mut nodes) = cluster(3);
        head.disconnect(&nodes[1]);
        head.disconnect(&nodes[2]);
        head.disconnect(&standby.node);
        let left = takes_lists(&mut head, &mut nodes[0]);
        assert!(left.is_empty());
        assert!(!ha(&head).state.witnessed, "one of the two needed");

        let mut answers: Vec<_> = (0..4)
            .map(|_| submit(&mut head, submission(spec(&["./sim"]))))
            .collect();
        for _ in 0..500 {
            head.beat(&nodes[0], &[]);
            head.manager.ha_tick();
        }
        assert!(nodes[0].heard().is_empty(), "all of it is held back");
        assert_eq!(head.state(1), JobState::Starting);
        let why = head.job(1).waiting_for;
        assert!(why.contains("or 1 more of the workers does"), "{why}");
        // One word for each job, and an answer to each of those waiting.
        assert_eq!(ha(&head).gated.len(), 4 + 4);

        // Another worker is back, and knows that the standby is out.
        let mut other = std::mem::replace(&mut nodes[1], head.node("spare", 1, 1));
        head.reconnect(&mut other);
        let mut sent = jobs_in(&takes_lists(&mut head, &mut other));
        assert!(ha(&head).state.witnessed);
        for _ in 0..5 {
            head.beat(&nodes[0], &[]);
            head.beat(&other, &sent.clone());
            sent.extend(jobs_in(&other.heard()));
        }
        sent.extend(nodes[0].given());
        let mut jobs: Vec<Uuid> = answers
            .iter_mut()
            .map(|answer| answer.try_recv().unwrap().unwrap().record.id)
            .collect();
        jobs.sort();
        sent.sort();
        assert_eq!(sent, jobs, "each job went out, and once");
        assert!(head.manager.links.contains_key(&nodes[0].id));
    }

    #[test]
    fn a_job_not_sent_yet_goes_elsewhere_with_its_machine_gone_and_is_cancelled_at_once() {
        let (mut head, mut standby, mut nodes) = cluster(2);
        let _first = submit(&mut head, submission(spec(&["./sim"])));
        let on = head.job(1).record.node.unwrap().0;
        let gone = nodes.iter().position(|node| node.id == on).unwrap();
        // Its machine goes before the word has gone out: another gets it,
        // and an order to the first is not among what is sent in the end.
        head.disconnect(&nodes[gone]);
        assert_eq!(head.job(1).record.node.unwrap().0, nodes[1 - gone].id);
        head.reconnect(&mut nodes[gone]);
        head.beat(&nodes[gone], &[]);
        standby.sync(&mut head);
        assert!(jobs_in(&takes_lists(&mut head, &mut nodes[gone])).is_empty());
        assert_eq!(nodes[1 - gone].given().len(), 1);

        // And one that has not been sent has not started, for certain.
        let _second = submit(&mut head, submission(spec(&["./sim"])));
        let (view, said) = head.manager.cancel(2).unwrap();
        assert_eq!(view.record.state, JobState::Cancelled);
        assert!(said.contains("had not started"), "{said}");
        standby.sync(&mut head);
        assert_eq!(nodes[0].given().len() + nodes[1].given().len(), 0);
    }

    #[test]
    fn whoever_waits_too_long_for_the_standby_is_told_that_it_does_not_have_the_job() {
        // Regression test: `clusterd run` said that it had failed, after
        // half a minute, for a job that was accepted — and had run.
        let (mut head, mut standby, mut nodes) = cluster(1);
        let mut submitted = submit(&mut head, submission(spec(&["./sim"])));
        let overdue = |head: &mut Head| {
            let ha = head.manager.ha.as_mut().unwrap();
            for gated in &mut ha.gated {
                gated.until = gated.until.map(|_| Instant::now());
            }
            assert!(head.manager.ha_next_overdue().is_some());
            head.manager.release();
        };
        overdue(&mut head);
        let view = submitted.try_recv().unwrap().unwrap();
        assert_eq!((view.record.number, view.confirmed), (1, false));
        assert!(nodes[0].heard().is_empty(), "the job itself still waits");
        standby.sync(&mut head);
        assert_eq!(nodes[0].given(), [view.record.id]);

        let (reply, mut cancelled) = oneshot::channel();
        head.manager.handle(Event::Cancel { number: 1, reply });
        overdue(&mut head);
        assert!(!cancelled.try_recv().unwrap().unwrap().0.confirmed);
        assert!(nodes[0].heard().is_empty());
        standby.sync(&mut head);
        assert_eq!(
            nodes[0].heard(),
            [Message::JobCancel {
                job_id: view.record.id
            }]
        );
    }

    #[test]
    fn one_after_the_other_they_do_not_each_wait_for_a_standby_that_is_gone() {
        // Regression test: each of a hundred jobs submitted in a row was
        // answered after ten seconds, a standby being gone that no worker
        // was there to speak for.
        let (mut head, standby, nodes) = cluster(2);
        for node in &nodes {
            head.disconnect(node);
        }
        head.disconnect(&standby.node);
        head.manager.ha_tick();
        assert!(head.manager.ha_patience(REPLY_WITHIN) > REPLY_WITHIN / 2);
        let mut first = submit(&mut head, submission(spec(&["./sim"])));
        assert!(first.try_recv().is_err(), "it may answer yet");

        let long_ago = Instant::now() - REPLY_WITHIN;
        head.manager.ha.as_mut().unwrap().shut_since = Some(long_ago);
        for number in 2..5 {
            let mut answer = submit(&mut head, submission(spec(&["./sim"])));
            let view = answer.try_recv().expect("at once").unwrap();
            assert_eq!(view.record.number, number);
            assert!(!view.confirmed);
        }
        // Nor is one waited for that says that more is to come, however
        // well the standby is.
        let (mut head, _standby, _nodes) = cluster(1);
        let (reply, mut answer) = oneshot::channel();
        head.manager.handle(Event::Submit {
            submission: submission(spec(&["./sim"])),
            wait: false,
            reply,
        });
        assert!(!answer.try_recv().unwrap().unwrap().confirmed);
    }

    #[test]
    fn a_standby_gets_the_end_of_what_a_job_printed_when_the_beginning_is_gone() {
        const PIECE: usize = MAX_JOB_OUTPUT_CHUNK;
        let mut head = Head::new();
        let mut pi = head.node("pi", 4, 8);
        let mut feeder = spec(&["./feeder"]);
        feeder.max_output_bytes = 40 * PIECE as u64;
        let job = head.manager.submit(submission(feeder)).unwrap().record;
        head.manager.schedule();
        head.started(&pi, job.id);
        let mut printed = 0;
        let mut print = |head: &mut Head, pi: &Node, pieces: usize| {
            for _ in 0..pieces {
                let byte = (printed / PIECE % 251) as u8;
                head.output(pi, job.id, printed as u64, &[byte; PIECE]);
                printed += PIECE;
            }
            printed as u64
        };
        let same = |head: &Head, standby: &Standby| {
            let here = job_log(head.dir.path(), job.id);
            let there = job_log(standby.dir.path(), job.id);
            let (from, to) = (here.range().unwrap(), there.range().unwrap());
            assert_eq!(from.end, to.end);
            assert!(from.end - from.start >= 20 * PIECE as u64);
            // At least as much of the end as is kept for certain.
            for at in (to.end - 20 * PIECE as u64..to.end).step_by(PIECE) {
                assert_eq!(
                    here.read(at, PIECE).unwrap(),
                    there.read(at, PIECE).unwrap()
                );
            }
        };

        // One that joins when most of it has gone.
        print(&mut head, &pi, 100);
        let mut standby = Standby::join(&mut head, "head-2").unwrap();
        takes_lists(&mut head, &mut pi);
        standby.sync(&mut head);
        assert_eq!(ha(&head).list().eligible_standby(), Some(standby.node.id));
        same(&head, &standby);
        // One that is in step gets what is printed, as it is.
        for _ in 0..30 {
            print(&mut head, &pi, 3);
            standby.sync(&mut head);
        }
        same(&head, &standby);
        // One that is not listening for a while, and is then further behind
        // than what is kept, with half of what it was sent on its way still.
        print(&mut head, &pi, 100);
        assert_eq!(
            ha(&head).mirror.as_ref().unwrap().in_flight_bytes,
            FILE_WINDOW
        );
        standby.sync(&mut head);
        assert_eq!(ha(&head).mirror.as_ref().unwrap().in_flight_bytes, 0);
        same(&head, &standby);
        // And one that was away.
        head.disconnect(&standby.node);
        print(&mut head, &pi, 100);
        standby.reconnect(&mut head);
        standby.sync(&mut head);
        assert_eq!(ha(&head).list().eligible_standby(), Some(standby.node.id));
        same(&head, &standby);

        // The machine is told that it may forget the job once the standby
        // has all that is left of what it printed.
        let len = print(&mut head, &pi, 1);
        head.result(&pi, job.id, exited(0, len));
        let forget = Message::JobResultAck { job_id: job.id };
        assert!(!takes_lists(&mut head, &mut pi).contains(&forget));
        standby.sync(&mut head);
        assert_eq!(takes_lists(&mut head, &mut pi), [forget]);
        same(&head, &standby);
    }

    /// `standby` writes down what it was sent, but for the pieces of files:
    /// those are on their way still.
    fn keeps_rows_only(head: &mut Head, standby: &mut Standby) {
        standby.hear();
        let sent = std::mem::take(&mut standby.unread).into_iter();
        let rows = sent.filter(|message| !matches!(message, Message::ReplicaFile { .. }));
        standby.keep(head, rows.collect());
    }

    /// The head in charge is lost, and the standby takes its place, with what
    /// it has on disk. The worker `node` connects to it, holding `held`.
    fn takes_over(standby: Standby, node: &mut Node, held: &[Uuid]) -> Head {
        let dir = standby.dir;
        drop(standby.replica);
        let (table, manager) = open(dir.path());
        let mut head = Head {
            dir,
            table,
            manager,
        };
        head.report(node.id, &node.name, 4, 8 * GB, 7 * GB);
        head.reconnect(node);
        head.beat(node, held);
        head
    }

    #[test]
    fn what_a_job_that_is_over_printed_and_left_arrives_after_a_takeover_too() {
        // Regression test: that a job is over is with the standby before the
        // last of what it printed and left is. One that took over in between
        // had the machine that ran the job forget it, and the rest was gone.
        let printed = b"seed 3: a result\n".as_slice();
        let left = b"the archive of its files".as_slice();
        let ended = JobResult {
            files_len: left.len() as u64,
            ..exited(0, printed.len() as u64)
        };
        let (mut head, mut standby, mut nodes) = cluster(1);
        let mut node = nodes.remove(0);
        drop(submit(&mut head, submission(collected(&["./sim"]))));
        standby.sync(&mut head);
        let job = node.given()[0];
        head.started(&node, job);
        head.output(&node, job, 0, &printed[..4]);
        head.files(&node, job, 0, &left[..5]);
        standby.sync(&mut head);
        head.output(&node, job, 4, &printed[4..]);
        head.files(&node, job, 5, &left[5..]);
        head.result(&node, job, ended.clone());
        keeps_rows_only(&mut head, &mut standby);
        assert_eq!(standby.job(1).unwrap().state, JobState::Done);
        let forget = Message::JobResultAck { job_id: job };
        assert!(!node.heard().contains(&forget));

        // The machine has been told that a head has all of it, and says how
        // the job ended.
        let mut head = takes_over(standby, &mut node, &[job]);
        assert_eq!(head.state(1), JobState::Done);
        node.heard();
        let has = |output, files| {
            [
                Message::JobOutputAck {
                    job_id: job,
                    offset: output,
                },
                Message::JobFilesAck {
                    job_id: job,
                    offset: files,
                },
            ]
        };
        head.result(&node, job, ended.clone());
        assert_eq!(node.heard(), has(4, 5));
        // It is not to stop what it has to send.
        head.beat(&node, &[job]);
        assert_eq!(node.heard(), []);
        head.output(&node, job, 4, &printed[4..]);
        head.result(&node, job, ended.clone());
        assert_eq!(node.heard()[1..], has(17, 5));
        // Cut off, and there again. A piece from further on is of no use.
        head.reconnect(&mut node);
        head.result(&node, job, ended.clone());
        assert_eq!(node.heard(), has(17, 5));
        head.files(&node, job, 9, &left[9..]);
        assert_eq!(node.heard(), has(17, 5)[1..]);

        // A new standby is to have the rest as well.
        let mut standby = Standby::join(&mut head, "head-3").unwrap();
        takes_lists(&mut head, &mut node);
        standby.sync(&mut head);
        assert_eq!(ha(&head).list().eligible_standby(), Some(standby.node.id));
        takes_lists(&mut head, &mut node);
        head.files(&node, job, 5, &left[5..]);
        head.result(&node, job, ended);
        assert_eq!(node.heard(), has(17, 24)[1..]);
        standby.sync(&mut head);
        assert_eq!(node.heard(), [forget]);
        for dir in [head.dir.path(), standby.dir.path()] {
            assert_eq!(std::fs::read(job_log(dir, job).path()).unwrap(), printed);
            let files = files_archive_path(dir, job);
            assert_eq!(std::fs::read(files).unwrap(), left);
        }
        let record = head.job(1).record;
        assert_eq!((record.output_bytes, record.files_bytes), (17, 24));
        assert!(head.manager.late.is_empty());
    }

    /// Some bytes, others for each `n`: more than is sent of a file in one go.
    fn a_lot(n: u8) -> Vec<u8> {
        let bytes = 0..FILE_WINDOW as u32 * 5 / 2;
        bytes.map(|i| (i % 251) as u8 ^ n).collect()
    }

    /// `node` sends what the run `job` of a job printed and left, in pieces.
    fn sends(head: &mut Head, node: &Node, job: Uuid, printed: &[u8], left: &[u8]) {
        for (n, piece) in printed.chunks(MAX_JOB_OUTPUT_CHUNK).enumerate() {
            head.output(node, job, (n * MAX_JOB_OUTPUT_CHUNK) as u64, piece);
        }
        for (n, piece) in left.chunks(MAX_JOB_OUTPUT_CHUNK).enumerate() {
            head.files(node, job, (n * MAX_JOB_OUTPUT_CHUNK) as u64, piece);
        }
    }

    /// A head that has taken over from another as soon as it could: it knew
    /// of every job by then, and had nothing of what they printed and left.
    /// That is in the directory of the other, but for `running`, whose machine,
    /// `node`, has it as well. In order: that head, the directory, the job
    /// that is over, with an archive, and the run before of a service.
    fn took_over_with_the_record_only() -> (Head, tempfile::TempDir, Node, [Uuid; 3]) {
        let (mut head, mut standby, mut nodes) = cluster(1);
        let mut node = nodes.remove(0);
        head.disconnect(&standby.node);
        takes_lists(&mut head, &mut node);
        let mut submit = |head: &mut Head, service: bool| {
            let mut spec = collected(&["./sim"]);
            spec.max_output_bytes = 100 * FILE_WINDOW;
            let submission = Submission {
                service,
                ..submission(spec)
            };
            head.manager.submit(submission).unwrap();
            head.manager.schedule();
            let job = node.given()[0];
            head.started(&node, job);
            job
        };
        let over = submit(&mut head, false);
        let service = submit(&mut head, true);
        let running = submit(&mut head, false);
        sends(&mut head, &node, over, &a_lot(1), &a_lot(2));
        sends(&mut head, &node, service, &a_lot(3), &[]);
        sends(&mut head, &node, running, &a_lot(4), &[]);
        let len = a_lot(0).len() as u64;
        let ended = JobResult {
            files_len: len,
            ..exited(0, len)
        };
        // Nobody else has it, and its machine is told to forget it.
        head.result(&node, over, ended);
        head.result(&node, service, exited(1, len));
        let told = node.heard();
        for job_id in [over, service] {
            assert!(told.contains(&Message::JobResultAck { job_id }));
        }

        standby.reconnect(&mut head);
        for _ in 0..10 {
            keeps_rows_only(&mut head, &mut standby);
        }
        assert!(ha(&head).list().eligible_standby().is_some());
        let new = takes_over(standby, &mut node, &[running]);
        for job in [over, service, running] {
            assert_eq!(length_of(new.dir.path(), job, FileKind::Output), 0);
        }
        (new, head.dir, node, [over, service, running])
    }

    fn to_come(head: &Head) -> usize {
        let view = head.manager.heads_view.lock().unwrap();
        view.standby.as_ref().map_or(0, |them| them.files_to_come)
    }

    #[test]
    fn what_only_the_head_before_this_one_has_comes_from_it_when_it_is_back() {
        let (mut head, before, mut node, jobs) = took_over_with_the_record_only();
        let [over, service, running] = jobs;
        assert_eq!(head.state(1), JobState::Done);
        let printed = |head: &Head, job| std::fs::read(job_log(head.dir.path(), job).path());
        let archive = files_archive_path(head.dir.path(), over);
        assert!(!archive.exists());

        let mut standby = Standby::join_with(&mut head, "head-3", before).unwrap();
        takes_lists(&mut head, &mut node);
        // What the service printed is of the run before; and what the last job
        // prints, its machine sends.
        assert_eq!(to_come(&head), 3);
        standby.sync(&mut head);
        assert_eq!(to_come(&head), 0);
        assert_eq!(printed(&head, over).unwrap(), a_lot(1));
        assert_eq!(std::fs::read(&archive).unwrap(), a_lot(2));
        assert_eq!(printed(&head, service).unwrap(), a_lot(3));
        assert_eq!(
            length_of(head.dir.path(), running, FileKind::Output),
            0,
            "nobody asked"
        );
        sends(&mut head, &node, running, &a_lot(4), &[]);
        assert_eq!(printed(&head, running).unwrap(), a_lot(4));
        // Nothing is open any more, and nothing left over.
        assert!(head.manager.late.is_empty());
        assert!(!files_part_path(head.dir.path(), over).exists());
        assert_eq!(files_on_disk(standby.dir.path()).len(), 4);
    }

    #[test]
    fn what_comes_from_the_head_before_is_what_the_record_speaks_of() {
        // What it has of the first job is not that: more was printed there
        // than was known when that was over here, and the archive is another.
        let (mut head, before, _node, [over, service, _]) = took_over_with_the_record_only();
        let output = job_log(before.path(), over);
        let mut printed = a_lot(1);
        printed.push(b'!');
        std::fs::write(output.path(), printed).unwrap();
        std::fs::write(files_archive_path(before.path(), over), b"files").unwrap();
        let mut standby = Standby::join_with(&mut head, "head-3", before).unwrap();
        standby.sync(&mut head);
        assert_eq!(to_come(&head), 0);
        let here = |job, kind| length_of(head.dir.path(), job, kind);
        let len = a_lot(0).len() as u64;
        assert_eq!(here(service, FileKind::Output), len);
        assert_eq!(here(over, FileKind::Output), 0);
        assert_eq!(here(over, FileKind::Files), 0);

        // Nor does it go on from a part that was written before the machine
        // was started: whether the disk had all of that, nobody knows.
        let (mut head, before, _node, [over, ..]) = took_over_with_the_record_only();
        let part = files_part_path(head.dir.path(), over);
        std::fs::create_dir_all(part.parent().unwrap()).unwrap();
        std::fs::write(&part, vec![0; 100]).unwrap();
        head.manager.booted = Some(SystemTime::now() + Duration::from_secs(60));
        let mut standby = Standby::join_with(&mut head, "head-3", before).unwrap();
        standby.sync(&mut head);
        let archive = std::fs::read(files_archive_path(head.dir.path(), over));
        assert!(archive.unwrap() == a_lot(2));
    }

    #[test]
    fn a_file_that_does_not_come_whole_from_the_head_before_is_not_taken_for_one() {
        let (mut head, before, mut node, [over, ..]) = took_over_with_the_record_only();
        let there = files_archive_path(before.path(), over);
        let mut standby = Standby::join_with(&mut head, "head-3", before).unwrap();
        takes_lists(&mut head, &mut node);
        // What it is asked for first does not get here; it is asked again
        // after a while.
        let asks = |standby: &mut Standby| {
            standby.hear();
            let copy = std::mem::take(&mut standby.unread).into_iter();
            let asked = copy.filter_map(|message| match message {
                Message::ReplicaFileAck { kind, offset, .. } => Some((kind, offset)),
                _ => None,
            });
            asked.collect::<Vec<_>>()
        };
        assert_eq!(asks(&mut standby).len(), 1);
        head.manager.ha_tick();
        assert_eq!(asks(&mut standby), []);
        let since = Instant::now().checked_sub(ASK_AGAIN).unwrap();
        head.manager.ha_lacking(|mirror| {
            mirror.lacking = vec![(over, FileKind::Files)];
            mirror.asked_for = Some((1, since));
        });
        head.manager.ha_tick();
        assert_eq!(asks(&mut standby), [(FileKind::Files, 0)]);
        // The first pieces do. Then there is no more to be had.
        let asked = Message::ReplicaFileAck {
            job_id: over,
            kind: FileKind::Files,
            offset: 0,
        };
        standby.keep(&mut head, vec![asked]);
        assert_eq!(asks(&mut standby), [(FileKind::Files, FILE_WINDOW)]);
        std::fs::remove_file(&there).unwrap();
        let asked = Message::ReplicaFileAck {
            job_id: over,
            kind: FileKind::Files,
            offset: FILE_WINDOW,
        };
        standby.keep(&mut head, vec![asked]);
        assert_eq!(to_come(&head), 0);
        assert!(!files_archive_path(head.dir.path(), over).exists());
        let part = std::fs::read(files_part_path(head.dir.path(), over)).unwrap();
        assert_eq!(part, a_lot(2)[..FILE_WINDOW as usize]);
    }

    #[test]
    fn what_the_machine_that_ran_a_job_has_still_is_not_asked_for_elsewhere() {
        let (mut head, before, mut node, [over, ..]) = took_over_with_the_record_only();
        // It was not told to forget it, as far as it knows.
        let len = a_lot(0).len() as u64;
        let ended = JobResult {
            files_len: len,
            ..exited(0, len)
        };
        head.result(&node, over, ended.clone());
        let mut standby = Standby::join_with(&mut head, "head-3", before).unwrap();
        takes_lists(&mut head, &mut node);
        standby.sync(&mut head);
        assert_eq!(to_come(&head), 0);
        assert_eq!(length_of(head.dir.path(), over, FileKind::Output), 0);
        // It is the machine that sends it; and is gone before that is done.
        sends(&mut head, &node, over, &a_lot(1), &a_lot(2)[..10]);
        head.reconnect(&mut node);
        assert!(head.manager.late.is_empty());
        head.manager.ha_tick();
        standby.sync(&mut head);
        assert_eq!(to_come(&head), 0);
        let archive = files_archive_path(head.dir.path(), over);
        assert_eq!(std::fs::read(archive).unwrap(), a_lot(2));
        head.result(&node, over, ended);
        assert!(node
            .heard()
            .contains(&Message::JobResultAck { job_id: over }));
    }

    #[test]
    fn no_more_is_asked_for_of_a_job_that_is_over_than_its_machine_has() {
        let (mut head, mut standby, mut nodes) = cluster(2);
        let (other, mut node) = (nodes.remove(1), nodes.remove(0));
        // The record speaks of more than there is here.
        let there = Some((node.id, node.name.clone()));
        let jobs = head.record(3, |job| {
            job.state = JobState::Done;
            job.finished = Some(SystemTime::now());
            job.node = there.clone();
            job.output_bytes = 10;
            job.files_bytes = 10;
        });
        head.disconnect(&standby.node);
        standby.reconnect(&mut head);
        standby.sync(&mut head);
        let wanted = |head: &mut Head, node: &Node, job, output, files| {
            let result = JobResult {
                files_len: files,
                ..exited(0, output)
            };
            !head.manager.take_rest(node.id, job, &result).unwrap()
        };
        // Another machine never had it.
        assert!(!wanted(&mut head, &other, jobs[0].id, 10, 10));
        head.output(&other, jobs[0].id, 0, b"not its job");
        assert_eq!(head.log(jobs[0].id), b"");
        // Its machine sends more than there is, by its own account; and when
        // it had sent it all, it could read no more than that.
        assert!(wanted(&mut head, &node, jobs[0].id, 10, 10));
        head.files(&node, jobs[0].id, 0, b"far too much of it");
        let part = files_part_path(head.dir.path(), jobs[0].id);
        assert!(!part.exists());
        head.files(&node, jobs[0].id, 0, b"half ");
        head.output(&node, jobs[0].id, 0, b"half ");
        assert!(wanted(&mut head, &node, jobs[0].id, 10, 10));
        let why = "they could no longer be read";
        let unreadable = JobResult {
            files_note: Some(why.to_string()),
            ..exited(0, 5)
        };
        head.result(&node, jobs[0].id, unreadable);
        assert_eq!(head.log(jobs[0].id), b"half ");
        assert!(!part.exists());
        standby.sync(&mut head);
        let forget = Message::JobResultAck { job_id: jobs[0].id };
        assert_eq!(node.heard().last(), Some(&forget));
        // Nor does the record speak of more, here and with the standby.
        let number = jobs[0].number;
        for record in [head.job(number).record, standby.job(number).unwrap()] {
            assert_eq!((record.output_bytes, record.files_bytes), (5, 0));
            assert!(record.output_truncated);
            assert_eq!(record.files_note.as_deref(), Some(why));
        }

        // One that has it all is not doubted for what its machine says later.
        let record = |head: &Head| head.job(jobs[2].number).record;
        let before = record(&head);
        std::fs::write(job_log(head.dir.path(), jobs[2].id).path(), b"0123456789").unwrap();
        let whole = files_archive_path(head.dir.path(), jobs[2].id);
        std::fs::create_dir_all(whole.parent().unwrap()).unwrap();
        std::fs::write(&whole, b"an archive").unwrap();
        assert!(!wanted(&mut head, &node, jobs[2].id, 0, 0));
        assert_eq!(record(&head), before);
        assert!(whole.exists());

        // An archive that was arriving when this machine went down may not
        // hold what its length says.
        assert!(wanted(&mut head, &node, jobs[1].id, 0, 10));
        head.files(&node, jobs[1].id, 0, b"half ");
        head.manager.booted = Some(SystemTime::now() + Duration::from_secs(1));
        assert!(wanted(&mut head, &node, jobs[1].id, 0, 10));
        assert!(!files_part_path(head.dir.path(), jobs[1].id).exists());
    }

    #[test]
    fn what_the_run_before_printed_is_whole_too() {
        // Regression test: the machine that had run it was told to forget it
        // whether the standby had what it had printed or not.
        let service = || Submission {
            service: true,
            ..submission(spec(&["./feeder"]))
        };
        let (mut head, mut standby, mut nodes) = cluster(1);
        let mut node = nodes.remove(0);
        drop(submit(&mut head, service()));
        standby.sync(&mut head);
        let run = node.given()[0];
        let forget = Message::JobResultAck { job_id: run };
        head.started(&node, run);
        head.output(&node, run, 0, b"connected; ");
        standby.sync(&mut head);
        head.output(&node, run, 11, b"no more data");
        head.result(&node, run, exited(1, 23));
        assert_eq!(head.job(1).record.previous_id, Some(run));
        keeps_rows_only(&mut head, &mut standby);
        assert_eq!(standby.job(1).unwrap().previous_id, Some(run));
        assert!(!node.heard().contains(&forget));

        let mut head = takes_over(standby, &mut node, &[run]);
        node.heard();
        head.result(&node, run, exited(1, 23));
        let has = |offset| Message::JobOutputAck {
            job_id: run,
            offset,
        };
        assert_eq!(node.heard(), [has(11)]);
        head.output(&node, run, 11, b"no more data");
        head.result(&node, run, exited(1, 23));
        assert_eq!(node.heard(), [has(23), forget.clone()]);
        assert_eq!(head.log(run), b"connected; no more data");
        // Nobody asks for it once there is a later one that is over.
        let next = head.manager.active[&1].record.id;
        let again = head.manager.run_again(1, "ended", Duration::ZERO);
        assert!(again.is_ok());
        assert_eq!(head.job(1).record.previous_id, Some(next));
        head.result(&node, run, exited(1, 23));
        assert_eq!(node.heard()[0], forget);
        assert_eq!(head.log(run), b"");
    }

    #[test]
    fn a_job_that_ends_on_the_heads_word_has_left_none_of_the_files_that_did_not_all_arrive() {
        // Regression test: it was said to have left files, of which there were
        // none to be had; and on the standby, part of the archive was taken
        // for all of it.
        let (mut head, mut standby, mut nodes) = cluster(1);
        let mut node = nodes.remove(0);
        drop(submit(&mut head, submission(collected(&["./sim"]))));
        standby.sync(&mut head);
        let job = node.given()[0];
        head.started(&node, job);
        head.output(&node, job, 0, b"some of it");
        head.files(&node, job, 0, b"part of an arch");
        standby.sync(&mut head);
        head.disconnect(&node);
        head.manager.cancel(1).unwrap();
        standby.sync(&mut head);
        for (dir, record) in [
            (head.dir.path(), head.job(1).record),
            (standby.dir.path(), standby.job(1).unwrap()),
        ] {
            assert_eq!(record.state, JobState::Cancelled);
            assert_eq!((record.output_bytes, record.files_bytes), (10, 0));
            let note = record.files_note.unwrap();
            assert!(note.contains("had not all arrived"), "{note}");
            assert!(!job_files_path(dir, job).exists());
        }

        // It comes back with all of it, which nobody waits for any more.
        head.reconnect(&mut node);
        takes_lists(&mut head, &mut node);
        let ended = JobResult {
            files_len: 20,
            ..exited(0, 40)
        };
        head.result(&node, job, ended);
        standby.sync(&mut head);
        assert_eq!(node.heard(), [Message::JobResultAck { job_id: job }]);
    }

    #[test]
    fn files_that_are_no_longer_needed_are_not_waited_for() {
        // Regression test: the job had ended before the standby had all the
        // files sent with it, they were removed, and `clusterd run --copy`
        // waited for the standby to have them until it gave up.
        let (mut head, mut standby, mut nodes) = cluster(1);
        let archive = vec![7u8; 3 * FILE_WINDOW as usize];
        head.stage("job.tar", &archive);
        let mut answer = submit(
            &mut head,
            Submission {
                input_archive: Some("job.tar".to_string()),
                ..submission(collected(&["./sim"]))
            },
        );
        // The standby notes the job, and has the first of its files only.
        let first = standby.node.heard();
        let rows = first
            .into_iter()
            .filter(|m| !matches!(m, Message::ReplicaFile { .. }));
        let answers = standby
            .replica
            .apply(rows.collect(), &mut |_| Ok(()))
            .unwrap();
        for said in answers {
            head.says(&standby.node, said);
        }
        let job = nodes[0].given();
        assert_eq!(job.len(), 1, "it runs");
        assert!(answer.try_recv().is_err());
        head.started(&nodes[0], job[0]);
        head.result(&nodes[0], job[0], exited(0, 0));
        // Its end is on its way to the standby; what else of it is not.
        head.manager.ha_tick();
        let rows = standby
            .node
            .heard()
            .into_iter()
            .filter(|m| !matches!(m, Message::ReplicaFile { .. }));
        let answers = standby
            .replica
            .apply(rows.collect(), &mut |_| Ok(()))
            .unwrap();
        for said in answers {
            head.says(&standby.node, said);
        }
        assert!(answer.try_recv().unwrap().unwrap().confirmed);
    }

    #[test]
    fn a_standby_that_is_shut_out_makes_room_for_another() {
        // Regression test: a dead standby could not be replaced, ever.
        let (mut head, standby, mut nodes) = cluster(2);
        let refused = Standby::join(&mut head, "head-3").err().unwrap();
        assert!(
            refused
                .to_string()
                .contains("`clusterd node revoke head-2`"),
            "{refused}"
        );
        is_shut_out(&head, standby.node.id, "head-2");
        head.manager.handle(Event::Revoked {
            node_id: standby.node.id,
        });
        assert!(!ha(&head).state.witnessed, "nobody knows yet");

        // While that one might still win a vote — it need not be dead — it
        // counts, and no other does in its place; whoever adds one waits.
        let third = Uuid::now_v7();
        let mut added = adds(&mut head, third, "head-3");
        let mut answer = submit(&mut head, submission(spec(&["./sim"])));
        head.manager.ha_tick();
        assert_eq!(names(ha(&head).list()), ["head-1", "head-2"]);
        assert!(added.try_recv().is_err() && answer.try_recv().is_err());

        // One of the two workers is enough to know that it may not.
        assert!(jobs_in(&takes_lists(&mut head, &mut nodes[0])).is_empty());
        assert!(ha(&head).state.witnessed);
        assert!(answer.try_recv().unwrap().unwrap().confirmed);
        let list = added.try_recv().unwrap().unwrap();
        assert_eq!(names(&list), ["head-1", "head-3"]);
        assert_eq!(ha(&head).list(), &list);
        let dir = tempfile::tempdir().unwrap();
        let mut next = Standby::connect(&mut head, third, "head-3", dir);
        next.sync(&mut head);
        assert_eq!(ha(&head).list().eligible_standby(), Some(third));
        assert_eq!(nodes[0].given().len() + nodes[1].given().len(), 1);
    }

    #[test]
    fn a_standby_can_be_replaced_as_soon_as_it_is_shut_out() {
        // The one who does both is quicker than this head, which looks at who
        // is shut out only every second.
        let (mut head, standby, mut nodes) = cluster(1);
        is_shut_out(&head, standby.node.id, "head-2");
        let third = Uuid::now_v7();
        let mut added = adds(&mut head, third, "head-3");
        assert!(added.try_recv().is_err());
        head.manager.handle(Event::Revoked {
            node_id: standby.node.id,
        });
        assert!(added.try_recv().is_err());
        takes_lists(&mut head, &mut nodes[0]);
        assert_eq!(names(&added.try_recv().unwrap().unwrap())[1], "head-3");

        // Its place may be taken the same way, and by one that is there
        // already: nobody has to know of anything then.
        is_shut_out(&head, third, "head-3");
        let mut added = adds(&mut head, nodes[0].id, "worker-1");
        let list = added.try_recv().unwrap().unwrap();
        assert_eq!(names(&list), ["head-1", "worker-1"]);
        assert!(list.members.is_empty(), "it counts once");

        // If nobody is there to know, it is said what is missing.
        let (mut head, standby, nodes) = cluster(1);
        head.disconnect(&nodes[0]);
        head.manager.handle(Event::Revoked {
            node_id: standby.node.id,
        });
        is_shut_out(&head, standby.node.id, "head-2");
        let mut added = adds(&mut head, third, "head-3");
        assert!(added.try_recv().is_err());
        let until = head.manager.ha_next_overdue().unwrap();
        assert!(until <= Instant::now() + ADD_WITHIN);
        for gated in &mut head.manager.ha.as_mut().unwrap().gated {
            gated.until = Some(Instant::now());
        }
        head.manager.release();
        let why = added.try_recv().unwrap().unwrap_err().to_string();
        assert!(
            why.contains("1 more of the workers must be connected"),
            "{why}"
        );
        assert_eq!(names(ha(&head).list()), ["head-1", "head-2"]);
        // To say where the one is that there is needs nobody.
        let mut moved = adds(&mut head, standby.node.id, "head-2");
        moved.try_recv().unwrap().unwrap();
    }

    #[test]
    fn a_standby_may_not_take_over_while_one_from_before_may() {
        // It does not come to that: a head is added once no other one can win
        // a vote. If it did, two might take over, and this head would go by
        // the word of only one of them.
        let mut head = Head::new();
        let mut worker = head.node("worker-1", 4, 8);
        let mut standby = Standby::join(&mut head, "head-2").unwrap();
        let state = &mut head.manager.ha.as_mut().unwrap().state;
        let list = state.list.clone().unwrap();
        let where_may_win = |other: HeadEntry| {
            let mut list = list.clone();
            list.heads[1] = HeadEntry {
                eligible: true,
                ..other
            };
            list
        };
        state.witnessed = false;
        state.witness_lists = vec![
            where_may_win(list.heads[1].clone()),
            where_may_win(entry(Uuid::now_v7(), "head-3")),
        ];

        // That head-2 stands back is only its own word.
        standby.sync(&mut head);
        head.manager.ha_tick();
        standby.sync(&mut head);
        assert_eq!(ha(&head).list().eligible_standby(), None);

        // The worker's vote is the one that head-3 would need.
        takes_lists(&mut head, &mut worker);
        assert!(ha(&head).state.witnessed);
        head.manager.ha_tick();
        standby.sync(&mut head);
        let may = ha(&head).list().eligible_standby();
        assert_eq!(may, Some(standby.node.id));
    }

    #[test]
    fn who_counts_stays_as_it_is_while_another_head_may_be_in_charge() {
        // Regression test: a machine that joined a head which could not act
        // counted at once. The head could win a vote with it that the other
        // one, which had won one meanwhile, knew nothing of: both confirmed
        // jobs. The same if it was shut out there, or only about to count.
        let (mut head, mut standby, mut nodes) = cluster(3);
        let first = head.node("worker-4", 4, 8);
        assert!(ha(&head).state.proposed.is_some(), "the standby is told");
        head.disconnect(&nodes[1]);
        head.disconnect(&nodes[2]);
        let before = ha(&head).list().clone();
        head.disconnect(&standby.node);
        let after = ha(&head).list().clone();
        assert_eq!(after.members, before.members, "it had not said so yet");
        assert_eq!(after.version, before.version + 2);
        let open = &ha(&head).state.witness_lists;
        assert_eq!(open[0], before);
        assert_eq!(open[1].members.last(), Some(&first.id));
        assert_eq!(open.len(), 2);

        let second = head.node("worker-5", 4, 8);
        is_shut_out(&head, nodes[2].id, "worker-3");
        head.manager.handle(Event::Revoked {
            node_id: nodes[2].id,
        });
        head.manager.ha_tick();
        assert_eq!(ha(&head).list(), &after);
        // Nor does what they know count for what the others would.
        for node in [&first, &second] {
            let (term, version) = (after.term, after.version);
            head.says(node, Message::HeadListAck { term, version });
        }
        assert!(!ha(&head).state.witnessed);
        takes_lists(&mut head, &mut nodes[0]);
        assert_eq!(ha(&head).witnesses_missing(), 1);
        head.reconnect(&mut nodes[1]);
        takes_lists(&mut head, &mut nodes[1]);
        assert!(ha(&head).state.witnessed);

        // Now that no other is, and none can be, all of it is done at once.
        head.manager.ha_tick();
        let now = ha(&head).list().clone();
        assert_eq!(now.version, after.version + 1);
        let mut expected = vec![nodes[0].id, nodes[1].id, first.id, second.id];
        let mut members = now.members.clone();
        expected.sort();
        members.sort();
        assert_eq!(members, expected);
        standby.reconnect(&mut head);
        standby.sync(&mut head);
        assert_eq!(ha(&head).list().members, now.members);
    }

    #[test]
    fn machines_come_to_count_one_after_the_other_while_a_standby_may_take_over() {
        // Regression test: they did all at once. By the list that the standby
        // had there was then a majority without any machine of one by the list
        // that this head had, and both could win a vote.
        let (mut head, mut standby, mut nodes) = cluster(2);
        let before = ha(&head).list().clone();
        let more: Vec<Node> = (3..=6)
            .map(|n| head.node(&format!("worker-{n}"), 4, 8))
            .collect();
        is_shut_out(&head, nodes[1].id, "worker-2");
        head.manager.handle(Event::Revoked {
            node_id: nodes[1].id,
        });
        let mut lists = vec![before.clone()];
        while ha(&head).state.proposed.is_some() {
            assert_eq!(
                ha(&head).list(),
                lists.last().unwrap(),
                "it is not the list yet"
            );
            let mut heard = standby.node.heard();
            heard.retain(|message| !matches!(message, Message::ReplicaRevoked { .. }));
            let [Message::ReplicaHeads { seq, list }] = &heard[..] else {
                panic!("the standby is told of one at a time");
            };
            let (seq, list) = (*seq, list.clone());
            lists.push(list);
            // There is more to do, and this head does not wait for its next
            // turn for it: many machines may join at the same time.
            head.says(&standby.node, Message::ReplicaAck { seq });
        }
        assert_eq!(lists.len(), 6);
        assert_eq!(ha(&head).list(), lists.last().unwrap());
        for (before, after) in lists.iter().zip(&lists[1..]) {
            assert_eq!(after.version, before.version + 1);
            let new = after.members.iter().filter(|m| !before.is_member(**m));
            let gone = before.members.iter().filter(|m| !after.is_member(**m));
            assert_eq!(new.count() + gone.count(), 1);
        }
        let now = ha(&head).list().clone();
        assert!(more.iter().all(|node| now.is_member(node.id)));
        assert!(!now.is_member(nodes[1].id));
        assert_eq!(now.members.len(), 5);
        head.manager.ha_tick();
        assert_eq!(ha(&head).list(), &now, "nothing is left to be done");
        takes_lists(&mut head, &mut nodes[0]);
        assert_eq!(ha(&head).acks[&nodes[0].id], (now.term, now.version));
    }

    #[test]
    fn a_machine_that_is_let_in_again_counts_again_and_for_good() {
        // Regression test: shut out by mistake and let in again at once, it
        // was taken off the list and put on it again every second.
        for standby_first in [true, false] {
            let (mut head, mut standby, mut nodes) = cluster(2);
            let node_id = nodes[0].id;
            is_shut_out(&head, node_id, "worker-1");
            head.manager.handle(Event::Revoked { node_id });
            if standby_first {
                standby.sync(&mut head);
            }
            // It may be back before this head has noticed.
            head.reconnect(&mut nodes[0]);
            let mut settles = |head: &mut Head, member: bool| {
                let mut versions = Vec::new();
                for _ in 0..5 {
                    standby.sync(head);
                    head.manager.ha_tick();
                    versions.push(ha(head).list().version);
                }
                assert_eq!(versions[2..], [versions[1]; 3]);
                assert_eq!(ha(head).list().is_member(node_id), member);
            };
            settles(&mut head, false);
            let path = crate::config::revoked_path(head.dir.path());
            crate::revocation::unrevoke(&path, node_id).unwrap();
            settles(&mut head, true);
            // And if this head hears only now that it was shut out.
            head.manager.handle(Event::Revoked { node_id });
            settles(&mut head, true);
        }
    }

    /// Who has changed the list of those who are shut out asks whether that
    /// lasts if the standby takes over.
    fn asks_whether_it_lasts(head: &mut Head) -> oneshot::Receiver<Result<bool, Error>> {
        let (reply, answer) = oneshot::channel();
        head.manager.handle(Event::ShutOutLasts { reply });
        answer
    }

    #[test]
    fn who_is_shut_out_is_said_to_last_once_the_standby_knows() {
        // Regression test: nothing was said, and a standby that took over a
        // moment later let the machine in.
        let (mut head, mut standby, nodes) = cluster(1);
        let revoked_there = |standby: &Standby| -> Vec<Uuid> {
            let path = crate::config::revoked_path(standby.dir.path());
            let entries = crate::revocation::read(&path).unwrap();
            entries.into_iter().map(|entry| entry.node_id).collect()
        };
        is_shut_out(&head, nodes[0].id, "worker-1");
        // The head has yet to look, and is asked already.
        let mut lasts = asks_whether_it_lasts(&mut head);
        assert!(lasts.try_recv().is_err(), "the standby has not heard of it");
        assert!(revoked_there(&standby).is_empty());
        standby.sync(&mut head);
        assert!(lasts.try_recv().unwrap().unwrap());
        assert_eq!(revoked_there(&standby), [nodes[0].id]);
        // It is not sent again for the asking.
        let mut lasts = asks_whether_it_lasts(&mut head);
        assert!(lasts.try_recv().unwrap().unwrap());
        assert!(standby.node.heard().is_empty());

        // A standby that is slow to say so is not waited for without end.
        let path = crate::config::revoked_path(head.dir.path());
        crate::revocation::unrevoke(&path, nodes[0].id).unwrap();
        let mut lasts = asks_whether_it_lasts(&mut head);
        let until = head.manager.ha_next_overdue().unwrap();
        assert!(until <= Instant::now() + REPLY_WITHIN);
        for gated in &mut head.manager.ha.as_mut().unwrap().gated {
            gated.until = gated.until.map(|_| Instant::now());
        }
        head.manager.release();
        assert!(!lasts.try_recv().unwrap().unwrap());
        assert_eq!(revoked_there(&standby), [nodes[0].id]);
        standby.sync(&mut head);
        assert!(revoked_there(&standby).is_empty());
        let mut lasts = asks_whether_it_lasts(&mut head);
        assert!(lasts.try_recv().unwrap().unwrap());

        // Nor is anything said of a list that cannot be read.
        std::fs::write(&path, "no list").unwrap();
        let mut lasts = asks_whether_it_lasts(&mut head);
        assert!(lasts.try_recv().unwrap().is_err());

        // With one head there is nobody else who has to know.
        let mut head = Head::new();
        let mut lasts = asks_whether_it_lasts(&mut head);
        assert!(lasts.try_recv().unwrap().unwrap());
    }

    #[test]
    fn a_standby_that_is_shut_out_is_said_to_be_out_once_it_cannot_take_over() {
        // It would say itself, still, that it has the list with its own name
        // on it; and could take over the next moment.
        let (mut head, mut standby, mut nodes) = cluster(1);
        is_shut_out(&head, standby.node.id, "head-2");
        let mut lasts = asks_whether_it_lasts(&mut head);
        standby.sync(&mut head);
        assert!(lasts.try_recv().is_err());
        assert_eq!(ha(&head).list().eligible_standby(), None);
        takes_lists(&mut head, &mut nodes[0]);
        assert!(lasts.try_recv().unwrap().unwrap());
    }

    #[test]
    fn a_new_address_of_the_standby_is_kept_though_it_is_lost_before_it_says_so() {
        // Who counts goes by what the standby may not have heard of. Where it
        // is found does not: the one that joined it again has been told that
        // it is noted.
        let (mut head, mut standby, mut nodes) = cluster(1);
        let (reply, mut moved) = oneshot::channel();
        let addrs = vec!["head-2.example.org:7700".to_string()];
        head.manager.handle(Event::AddHead {
            own: entry(Uuid::nil(), "head-1"),
            standby: HeadEntry {
                addrs: addrs.clone(),
                ..entry(standby.node.id, "head-2")
            },
            reply,
        });
        assert!(ha(&head).state.proposed.is_some(), "the standby is told");
        let version = ha(&head).list().version;
        head.disconnect(&standby.node);
        let list = ha(&head).list().clone();
        assert_eq!(list.heads[1].addrs, addrs);
        assert_eq!(list.version, version + 2);
        assert!(!list.heads[1].eligible);
        takes_lists(&mut head, &mut nodes[0]);
        assert_eq!(moved.try_recv().unwrap().unwrap().heads[1].addrs, addrs);
        standby.reconnect(&mut head);
        standby.sync(&mut head);
        assert_eq!(ha(&head).list().heads[1].addrs, addrs);
        assert_eq!(ha(&head).list().eligible_standby(), Some(standby.node.id));
    }

    #[test]
    fn a_machine_that_did_not_take_the_list_is_sent_it_again_until_it_does() {
        // Regression test: it was sent it once. If the disk of the machine
        // whose word was needed was full at that moment, this head could never
        // act again.
        let (mut head, standby, mut nodes) = cluster(1);
        let before = ha(&head).list().version;
        let mut answer = submit(&mut head, submission(spec(&["./sim"])));
        head.disconnect(&standby.node);
        let list = |heard: Vec<Message>| match &heard[..] {
            [] => None,
            [Message::HeadList(list)] => Some(list.version),
            other => panic!("{other:?}"),
        };
        let now = list(nodes[0].heard()).unwrap();
        // It says what it has.
        let had = Message::HeadListAck {
            term: 1,
            version: before,
        };
        head.says(&nodes[0], had);
        let mut times = 0;
        for _ in 0..12 {
            head.manager.listened += Duration::from_secs(1);
            head.manager.ha_tick();
            times += u32::from(list(nodes[0].heard()) == Some(now));
        }
        assert_eq!(times, 4, "every three seconds");
        assert!(answer.try_recv().is_err() && !ha(&head).state.witnessed);
        // Then there is room.
        head.says(
            &nodes[0],
            Message::HeadListAck {
                term: 1,
                version: now,
            },
        );
        assert!(answer.try_recv().unwrap().unwrap().confirmed);
        nodes[0].heard();
        for _ in 0..12 {
            head.manager.listened += Duration::from_secs(1);
            head.manager.ha_tick();
        }
        assert!(nodes[0].heard().is_empty(), "it is not sent for nothing");

        // Nor to one that still lacks it, once enough of the others do not.
        let (mut head, standby, mut nodes) = cluster(2);
        head.disconnect(&standby.node);
        takes_lists(&mut head, &mut nodes[0]);
        assert!(ha(&head).state.witnessed);
        nodes[1].heard();
        for _ in 0..12 {
            head.manager.listened += Duration::from_secs(1);
            head.manager.ha_tick();
        }
        assert!(!ha(&head).knows(nodes[1].id));
        assert!(nodes[1].heard().is_empty());
    }

    #[test]
    fn a_head_that_wins_again_still_waits_for_those_who_would_vote_for_the_other() {
        // Regression test: it forgot whose word it had been waiting for, and
        // took it for certain that nobody would. The other head was back a
        // moment later, and the workers voted for that: both confirmed jobs,
        // and those which this one had were lost.
        let (mut head, standby, nodes) = cluster(2);
        nodes.iter().for_each(|node| head.disconnect(node));
        head.disconnect(&standby.node);
        let mut open = ha(&head).state.witness_lists.clone();
        assert_eq!(open[0].eligible_standby(), Some(standby.node.id));
        for (term, more) in [(3, 1), (5, 1)] {
            has_long_been_shut(&mut head);
            for node in &nodes {
                claims_in_vain(&mut head, node.id, term - 1);
            }
            assert!(head.manager.step_down.borrow().is_some(), "it stands");
            // Both have voted for it, and are gone again before they have
            // heard that it has won.
            let dir = head.dir.path().to_path_buf();
            let mut state = HeadState::load(&dir).unwrap();
            open.insert(0, state.list.clone().unwrap());
            let mut won = state.list.clone().unwrap();
            (won.term, won.version) = (term, 1);
            state.win(won);
            state.save(&dir).unwrap();
            head.restart();
            head.manager.ha_tick();
            assert_eq!(ha(&head).list().term, term);
            assert_eq!(ha(&head).state.witness_lists, open);
            assert_eq!(ha(&head).witnesses_missing(), more);
            assert!(!ha(&head).others_stand_back());
            assert!(!ha(&head).state.witnessed);
            let mut answer = submit(&mut head, submission(spec(&["./sim"])));
            assert!(answer.try_recv().is_err());
        }
        // One of them says that it knows.
        let mut worker = head.connect_as(nodes[1].id, "worker-2", true);
        takes_lists(&mut head, &mut worker);
        assert!(ha(&head).state.witnessed);

        // That there is no other head on any of its lists is no reason to be
        // certain either: it waits for the workers all the same.
        let state = &mut head.manager.ha.as_mut().unwrap().state;
        let me = state.list.clone().unwrap().active;
        state.witnessed = false;
        state.witness_lists = open.split_off(open.len() - 1);
        state.witness_lists[0]
            .heads
            .retain(|head| head.node_id == me);
        assert!(!ha(&head).others_stand_back());
    }

    #[test]
    fn a_head_that_restarts_after_its_standby_was_shut_out_still_waits_for_those_who_know() {
        let (mut head, standby, nodes) = cluster(1);
        head.disconnect(&nodes[0]);
        // Revoked while the head is stopped: it finds that out by itself.
        is_shut_out(&head, standby.node.id, "head-2");
        for _ in 0..2 {
            head.restart();
            head.manager.ha_tick();
            assert_eq!(names(ha(&head).list()), ["head-1", "head-2"]);
            assert_eq!(ha(&head).list().eligible_standby(), None);
            assert!(!ha(&head).state.witnessed);
            assert_eq!(ha(&head).witnesses_missing(), 1);
        }
        for written_down in [false, true] {
            let mut worker = head.connect_as(nodes[0].id, "worker-1", true);
            takes_lists(&mut head, &mut worker);
            assert!(ha(&head).state.witnessed);
            // Only now does it count no longer. That is written down, and with
            // it that this is certain.
            if written_down {
                head.manager.ha_tick();
                assert_eq!(names(ha(&head).list()), ["head-1"]);
            }
            head.restart();
            assert_eq!(ha(&head).state.witnessed, written_down);
            assert_eq!(ha(&head).list().heads.len(), 2 - usize::from(written_down));
        }
    }

    #[test]
    fn a_head_whose_standby_is_lost_goes_on_without_waiting_for_its_disk() {
        // Regression test: one that had just taken over, and whose disk was
        // busy, was held up for ten seconds by a note that nothing depends on.
        let (mut head, standby, mut nodes) = cluster(1);
        let dir = head.dir.path().to_path_buf();
        let on_disk = || HeadState::load(&dir).unwrap();
        // The disk refuses whatever is to be written.
        refuse_writes(&dir, true);
        let mut answer = submit(&mut head, submission(spec(&["./sim"])));
        assert!(answer.try_recv().is_err(), "the standby has to have it");
        head.disconnect(&standby.node);
        takes_lists(&mut head, &mut nodes[0]);
        assert!(answer.try_recv().unwrap().unwrap().confirmed);
        assert!(!ha(&head).unsaved, "nothing was to be written");
        assert!(on_disk().list.unwrap().eligible_standby().is_some());

        // It is, a while later, as often as it takes.
        head.manager.ha.as_mut().unwrap().save_at = Some(Instant::now());
        head.manager.ha_tick();
        assert!(ha(&head).unsaved);
        refuse_writes(&dir, false);
        head.manager.ha_tick();
        assert!(!ha(&head).unsaved);
        assert!(on_disk().witnessed);
        assert_eq!(on_disk().list.unwrap().eligible_standby(), None);
    }

    /// The worker `node_id` is there and says that it has seen `term`. Returns
    /// what it will be told: whether nobody is in charge in it.
    fn claims(head: &mut Head, node_id: Uuid, term: u64) -> oneshot::Receiver<bool> {
        let (reply, answer) = oneshot::channel();
        head.manager.handle(Event::Claimed {
            node_id,
            who: "node 'worker-9'".to_string(),
            term,
            reply,
        });
        answer
    }

    /// The same, if nobody can say within the time there is. Returns why the
    /// head is not in charge any more for it, if it is not.
    fn claims_in_vain(head: &mut Head, node_id: Uuid, term: u64) -> Option<SteppedDown> {
        let mut answer = claims(head, node_id, term);
        for gated in &mut head.manager.ha.as_mut().unwrap().gated {
            gated.until = gated.until.map(|_| Instant::now());
        }
        head.manager.release();
        assert_eq!(answer.try_recv(), Ok(false));
        head.manager.step_down.borrow().clone()
    }

    /// This head has been unable to act for as long as it takes to believe the
    /// workers.
    fn has_long_been_shut(head: &mut Head) {
        let long_ago = Instant::now().checked_sub(SHUT_BEFORE_BELIEVING).unwrap();
        let ha = head.manager.ha.as_mut().unwrap();
        assert!(ha.shut_since.is_some());
        ha.shut_since = Some(long_ago);
    }

    #[test]
    fn a_workers_word_of_a_later_term_is_checked_and_not_believed() {
        // Regression test: a worker that said it had seen a later term took
        // the head in charge down; one that said 2^63 - 1, for good.
        let (mut head, mut standby, mut nodes) = cluster(1);
        let worker = nodes[0].id;
        let in_charge = |head: &Head| head.manager.step_down.borrow().is_none();

        // The standby still follows this head *now*: not what it said before.
        let mut answer = claims(&mut head, worker, 9);
        assert!(answer.try_recv().is_err());
        standby.sync(&mut head);
        assert_eq!(answer.try_recv(), Ok(true));

        // It is silent: that proves nothing, and is no reason to go either.
        let last = clusterd_proto::MAX_TERM;
        assert_eq!(claims_in_vain(&mut head, worker, last), None);
        assert_eq!(claims_in_vain(&mut head, worker, 9), None);

        // It is lost, and the workers know it: none can have won a vote.
        head.disconnect(&standby.node);
        takes_lists(&mut head, &mut nodes[0]);
        assert_eq!(claims(&mut head, worker, 9).try_recv(), Ok(true));
        assert!(in_charge(&head));
        assert_eq!(ha(&head).state.term, 1);
    }

    #[test]
    fn a_standby_says_that_it_follows_whatever_it_is_writing() {
        // Regression test: it said so in its turn, behind what it was writing
        // of the copy. If that took it more than a second each time, a worker
        // that a vote which nobody won had left in a later term was turned
        // away, for as long as that lasted.
        let (mut head, mut standby, nodes) = cluster(1);
        let _answer = submit(&mut head, submission(spec(&["./sim"])));
        let mut first = claims(&mut head, nodes[0].id, 2);
        // Whoever comes while it is being asked is not answered by that: the
        // standby may have said it before. For all of them it is asked once.
        let mut later: Vec<_> = (3..9)
            .map(|term| claims(&mut head, nodes[0].id, term))
            .collect();
        let none_knows = |answers: &mut Vec<oneshot::Receiver<bool>>| {
            answers.iter_mut().all(|answer| answer.try_recv().is_err())
        };
        let asked = standby.hear();
        assert_eq!(asked, [ha(&head).list().clone()]);
        let version = asked[0].version;
        standby.says_it_has(&mut head, 1, version);
        assert_eq!(first.try_recv(), Ok(true));
        assert!(none_knows(&mut later));
        assert_eq!(standby.hear().len(), 1);
        // One that cannot tell what is on its disk has said nothing. It is
        // asked again when somebody comes again.
        standby.says_it_has(&mut head, 0, 0);
        assert!(standby.hear().is_empty() && none_knows(&mut later));
        later.push(claims(&mut head, nodes[0].id, 9));
        assert_eq!(standby.hear().len(), 1);
        assert!(none_knows(&mut later));
        standby.says_it_has(&mut head, 1, version);
        assert!(later.iter_mut().all(|answer| answer.try_recv() == Ok(true)));
        assert!(standby.hear().is_empty(), "nobody waits for more");
        assert!(!standby.unread.is_empty(), "and none of it was written");
        assert!(ha(&head).named_later.is_empty());
    }

    #[test]
    fn a_head_that_cannot_act_has_a_vote_settle_it_once_enough_workers_say_so() {
        // Regression test: one was enough. If the term that it named was from
        // a vote that nobody had won, and another worker was gone, nobody was
        // in charge from then on: neither head had enough votes any more. This
        // one would have been, once its standby was back.
        let cluster_shut = |workers| {
            let (mut head, standby, nodes) = cluster(workers);
            nodes.iter().for_each(|node| head.disconnect(node));
            head.disconnect(&standby.node);
            (head, nodes)
        };
        let (mut head, nodes) = cluster_shut(2);
        for worker in &nodes {
            let went = claims_in_vain(&mut head, worker.id, 2);
            assert_eq!(went, None, "the standby was only just lost");
        }
        let (mut head, nodes) = cluster_shut(2);
        let (first, second) = (nodes[0].id, nodes[1].id);
        has_long_been_shut(&mut head);
        assert_eq!(claims_in_vain(&mut head, first, 2), None);
        assert_eq!(claims_in_vain(&mut head, first, 3), None, "the same one");
        let stranger = Uuid::now_v7();
        let went = claims_in_vain(&mut head, stranger, 2);
        assert_eq!(went, None, "it does not count");
        // Too far ahead to be anything but wrong.
        assert_eq!(claims_in_vain(&mut head, second, 2 + MAX_TERM_STEP), None);
        // One that has not come again since is not there.
        let seen = &mut head.manager.ha.as_mut().unwrap().named_later;
        let before = Instant::now().checked_sub(COMES_AGAIN).unwrap();
        seen.insert(first, before);
        assert_eq!(claims_in_vain(&mut head, second, 2), None);
        let went = claims_in_vain(&mut head, first, 2).expect("it would win");
        assert!(went.to_stand);
        assert_eq!(
            went.why,
            "node 'worker-9' has seen term 2, and this head's is 1"
        );
        // It keeps its place until it has won. Regression test: it noted the
        // later term, which nobody had won. If one of the two workers was gone
        // before it had, nobody was in charge even with the other head back.
        let kept = HeadState::load(head.dir.path()).unwrap();
        assert!(kept.is_active(ha(&head).me), "{kept:?}");
        assert_eq!(kept, ha(&head).state, "and all that it has told anyone");
        assert_eq!(kept.list.unwrap().eligible_standby(), None);

        // Regression test: only those counted who had named a later term. Of
        // four workers one had not heard of it, and another was gone: a
        // majority was there, and no head that could act.
        let (mut head, mut nodes) = cluster_shut(4);
        has_long_been_shut(&mut head);
        assert_eq!(claims_in_vain(&mut head, nodes[0].id, 2), None);
        assert_eq!(claims_in_vain(&mut head, nodes[1].id, 2), None);
        head.reconnect(&mut nodes[2]);
        assert_eq!(head.manager.step_down.borrow().clone(), None);
        let went = claims_in_vain(&mut head, nodes[1].id, 2).expect("it would win");
        assert!(went.to_stand);
    }

    #[test]
    fn a_head_does_not_step_down_while_its_standby_is_about_to_say_that_it_follows() {
        // Regression test: the standby was there, with all of what it had
        // missed to write down first. The head stepped down for the workers'
        // word, and nobody was in charge.
        let (mut head, mut standby, nodes) = cluster(1);
        head.disconnect(&nodes[0]);
        head.disconnect(&standby.node);
        standby.reconnect(&mut head);
        has_long_been_shut(&mut head);
        let asked = standby.hear();
        let listens = |head: &mut Head, standby: &Standby, seconds| {
            for _ in 0..seconds {
                head.beat(&standby.node, &[]);
                assert_eq!(claims_in_vain(head, nodes[0].id, 2), None);
                head.manager.listened += Duration::from_secs(1);
            }
        };
        listens(&mut head, &standby, 15);
        // It has said so: then the worker is right in nothing.
        standby.says_it_has(&mut head, 1, asked[0].version);
        let mut answer = claims(&mut head, nodes[0].id, 2);
        assert_eq!(answer.try_recv(), Ok(true));

        // But not for ever: it may be of no use, with a disk that hangs.
        let (mut head, mut standby, nodes) = cluster(1);
        head.disconnect(&nodes[0]);
        head.disconnect(&standby.node);
        standby.reconnect(&mut head);
        has_long_been_shut(&mut head);
        for _ in 0..15 {
            // It is there, and cannot say what is on its disk.
            standby.hear();
            standby.says_it_has(&mut head, 0, 0);
            assert_eq!(claims_in_vain(&mut head, nodes[0].id, 2), None);
            head.manager.listened += Duration::from_secs(1);
        }
        head.beat(&standby.node, &[]);
        assert!(claims_in_vain(&mut head, nodes[0].id, 2).is_some());

        // Nor for one that is silent altogether.
        let (mut head, mut standby, nodes) = cluster(1);
        head.disconnect(&nodes[0]);
        head.disconnect(&standby.node);
        standby.reconnect(&mut head);
        has_long_been_shut(&mut head);
        for _ in 0..5 {
            assert_eq!(claims_in_vain(&mut head, nodes[0].id, 2), None);
            head.manager.listened += Duration::from_secs(1);
        }
        assert!(claims_in_vain(&mut head, nodes[0].id, 2).is_some());
    }

    #[test]
    fn a_head_goes_on_once_its_standby_knows_that_it_may_not_take_over() {
        // Regression test: with too few workers there, a head whose standby had
        // been away did nothing until that had a copy of everything again,
        // however long that took.
        let (mut head, mut standby, nodes) = cluster(3);
        nodes.iter().for_each(|node| head.disconnect(node));
        head.disconnect(&standby.node);
        let may_take_over = HeadState::load(head.dir.path()).unwrap().list.unwrap();
        assert_eq!(may_take_over.eligible_standby(), Some(standby.node.id));
        let mut answer = submit(&mut head, submission(spec(&["./sim"])));
        standby.reconnect(&mut head);
        let asked = standby.hear();
        assert_eq!(asked, [ha(&head).list().clone()]);
        assert_eq!(asked[0].eligible_standby(), None);
        // It goes by what it has on disk. That it follows is not enough.
        for (term, version) in [
            (0, 0),
            (1, may_take_over.version),
            // One that this head has never sent it.
            (1, asked[0].version + 1),
        ] {
            standby.says_it_has(&mut head, term, version);
            assert!(!ha(&head).state.witnessed, "version {version}");
            assert!(answer.try_recv().is_err());
        }
        standby.says_it_has(&mut head, 1, asked[0].version);
        assert!(ha(&head).state.witnessed);
        assert!(answer.try_recv().unwrap().unwrap().confirmed);
        assert_eq!(ha(&head).list().eligible_standby(), None, "not in step");
        assert!(!standby.unread.is_empty(), "for it has all to write yet");

        // It knows that still if it goes again, but not once it was in step.
        standby.sync(&mut head);
        assert_eq!(ha(&head).list().eligible_standby(), Some(standby.node.id));
        head.disconnect(&standby.node);
        assert!(!ha(&head).state.witnessed);
    }

    #[test]
    fn a_head_that_has_taken_over_goes_on_once_the_other_one_follows_it() {
        let (mut head, standby, nodes) = cluster(2);
        // As it is written down when a vote is won. The other head might win
        // one with the workers that have not heard of it.
        let mut state = HeadState::load(head.dir.path()).unwrap();
        let mut before = state.list.take().unwrap();
        let me = before.active;
        before.active = standby.node.id;
        let mut won = HeadList {
            term: 2,
            version: 1,
            active: me,
            ..before.clone()
        };
        won.heads.iter_mut().for_each(|head| head.eligible = false);
        before
            .heads
            .iter_mut()
            .for_each(|h| h.eligible = h.node_id == me);
        state.term = 2;
        state.list = Some(won);
        state.witnessed = false;
        state.witness_lists = vec![before];
        state.save(head.dir.path()).unwrap();
        head.restart();
        assert_eq!(ha(&head).witnesses_missing(), 1);
        let mut other = Standby {
            node: head.connect(standby.node.id, "head-2", false, true),
            ..standby
        };
        assert_eq!(other.hear()[0].term, 2);
        other.says_it_has(&mut head, 1, 9);
        assert!(
            !ha(&head).state.witnessed,
            "it is in charge still, it thinks"
        );
        other.says_it_has(&mut head, 2, 1);
        assert!(ha(&head).state.witnessed);
        drop(nodes);
    }

    #[test]
    fn a_connected_worker_that_remembers_a_later_term_connects_again() {
        let (mut head, _standby, nodes) = cluster(1);
        head.says(
            &nodes[0],
            Message::HeadListAck {
                term: 7,
                version: 0,
            },
        );
        assert!(!head.manager.links.contains_key(&nodes[0].id));
        assert!(head.manager.step_down.borrow().is_none());
    }

    #[test]
    fn a_standby_is_in_step_though_something_is_always_on_its_way_to_it() {
        // Regression test: for that there had to be a moment with nothing on
        // its way. With a job every second or so, and a standby that takes as
        // long to write one down, there is none; and if the head was lost then,
        // nobody took over.
        let (mut head, mut standby, mut nodes) = cluster(1);
        head.disconnect(&standby.node);
        takes_lists(&mut head, &mut nodes[0]);
        standby.reconnect(&mut head);
        let (mut accepted, mut forgotten) = (Vec::new(), Vec::new());
        for round in 0.. {
            if ha(&head).list().eligible_standby() == Some(standby.node.id) {
                break;
            }
            assert!(round < 10, "it should be in step by now");
            // While it writes down what it was sent, a job is submitted, and
            // the one before runs, prints something and ends.
            let asked = standby.hear();
            let copy = std::mem::take(&mut standby.unread);
            accepted.push(submit(&mut head, submission(spec(&["./sim"]))));
            for message in nodes[0].heard() {
                if let Message::JobAssign { job_id, .. } = message {
                    head.started(&nodes[0], job_id);
                    head.output(&nodes[0], job_id, 0, &[b'x'; 100]);
                    head.result(&nodes[0], job_id, exited(0, 100));
                } else if let Message::JobResultAck { job_id } = message {
                    forgotten.push(job_id);
                }
            }
            for list in asked {
                standby.says_it_has(&mut head, 1, list.version);
            }
            standby.keep(&mut head, copy);
        }
        // Whatever anybody was told by then, the standby has: which jobs were
        // accepted; and all of those that the machine may forget.
        let told: Vec<u64> = accepted
            .iter_mut()
            .filter_map(|answer| answer.try_recv().ok())
            .map(|view| view.unwrap().record.number)
            .collect();
        assert!(!told.is_empty() && !forgotten.is_empty());
        for number in told {
            assert!(standby.job(number).is_some(), "job {number}");
        }
        for job_id in forgotten {
            let printed = length_of(standby.dir.path(), job_id, FileKind::Output);
            assert_eq!(printed, 100, "job {job_id}");
        }
    }

    #[test]
    fn what_waits_for_a_standby_that_is_about_to_be_in_step_goes_on_without_it() {
        let joining = || {
            let (mut head, mut standby, mut nodes) = cluster(1);
            head.disconnect(&standby.node);
            takes_lists(&mut head, &mut nodes[0]);
            standby.reconnect(&mut head);
            // Its copy is written, and what came meanwhile is on its way.
            for round in 0.. {
                if ha(&head).waits_for_one_that_joins() {
                    break;
                }
                assert!(round < 10, "it should be waited for by now");
                standby.hear();
                let copy = std::mem::take(&mut standby.unread);
                drop(submit(&mut head, submission(spec(&["./sim"]))));
                standby.keep(&mut head, copy);
            }
            assert!(ha(&head).alone(), "it may not take over yet");
            nodes[0].heard();
            let answer = submit(&mut head, submission(spec(&["./sim"])));
            (head, standby, nodes, answer)
        };
        let (mut head, mut standby, _nodes, mut answer) = joining();
        assert!(answer.try_recv().is_err());
        let number = head.manager.active.keys().max().copied().unwrap();
        assert_eq!(
            head.job(number).waiting_for,
            "about to be sent: the standby head is noting it first"
        );
        standby.sync(&mut head);
        assert!(answer.try_recv().unwrap().unwrap().confirmed);
        assert_eq!(ha(&head).list().eligible_standby(), Some(standby.node.id));

        // It goes.
        let (mut head, standby, _, mut answer) = joining();
        head.disconnect(&standby.node);
        assert!(answer.try_recv().unwrap().unwrap().confirmed);
        assert!(ha(&head).alone());

        // Or says nothing any more, and is let go like one that is in step.
        let (mut head, standby, _nodes, mut answer) = joining();
        for second in 1..=5 {
            assert!(answer.try_recv().is_err(), "after {second} s");
            assert!(head.manager.links.contains_key(&standby.node.id));
            after_a_second(&mut head, &standby);
        }
        assert!(!head.manager.links.contains_key(&standby.node.id));
        assert!(answer.try_recv().unwrap().unwrap().confirmed);
    }

    /// The jobs that `head`'s cluster has run, each of which has printed this.
    fn has_run(head: &Head, jobs: usize, printed: &[u8]) -> Vec<Uuid> {
        let jobs = head.record(jobs, |job| {
            job.state = JobState::Done;
            job.finished = Some(SystemTime::now());
            job.output_bytes = printed.len() as u64;
        });
        for job in jobs.iter().filter(|_| !printed.is_empty()) {
            std::fs::write(job_log(head.dir.path(), job.id).path(), printed).unwrap();
        }
        jobs.iter().map(|job| job.id).collect()
    }

    #[test]
    fn that_the_standby_is_gone_is_known_before_all_that_it_had_said_is_heard() {
        // Regression test: until then the head waited for it, with a disk that
        // was busy for many seconds. What its machine had said about its jobs
        // counts all the same.
        let (mut head, mut standby, mut nodes) = cluster(1);
        let (node_id, link) = (standby.node.id, standby.node.link);
        let there = Some((node_id, standby.node.name.clone()));
        let job = head.submit_job(Some("nowhere"), 0, |_| {});
        let runs = head.manager.update(job.number, |job| {
            job.state = JobState::Running;
            job.node = there;
        });
        assert!(runs.is_ok());
        standby.sync(&mut head);
        nodes[0].heard();
        head.manager.handle(Event::Gone { node_id, link });
        assert_eq!(ha(&head).list().eligible_standby(), None);
        assert!(ha(&head).mirror.is_none());
        let version = ha(&head).list().version;
        let told = nodes[0].heard();
        let list = |message: &Message| matches!(message, Message::HeadList(_));
        assert!(told.iter().any(list), "{told:?}");

        // It is still connected as a machine that runs jobs, until the end of
        // what it said is heard, and that changes nothing more.
        head.result(&standby.node, job.id, exited(0, 0));
        assert_eq!(head.state(job.number), JobState::Done);
        assert!(head.manager.links.contains_key(&node_id));
        head.disconnect(&standby.node);
        assert!(!head.manager.links.contains_key(&node_id));
        assert_eq!(ha(&head).list().version, version);
        // Of a connection that has been replaced since, it means nothing.
        standby.reconnect(&mut head);
        assert!(ha(&head).mirror.is_some());
        head.manager.handle(Event::Gone { node_id, link });
        assert!(ha(&head).mirror.is_some());
    }

    #[test]
    fn a_long_record_is_copied_a_great_deal_at_a_time_and_then_the_files() {
        // Regression test: 64 rows were on their way at most, however long
        // the disk of the standby took over them; and of a thousand jobs
        // that had ended, a thousand files. What was left was said to be 64.
        let mut head = Head::new();
        has_run(&head, 2 * ROW_WINDOW, b"");
        has_run(&head, 2 * FEW_FILES + 10, b"all is well");
        let mut standby = Standby::join(&mut head, "head-2").unwrap();
        let shown = |head: &Head| {
            let view = head.manager.heads_view.lock().unwrap();
            let standby = view.standby.as_ref().unwrap();
            (standby.rows_left, standby.bytes_left)
        };
        let all = 2 * ROW_WINDOW + 2 * FEW_FILES + 10;
        let (mut rows_left, bytes) = shown(&head);
        assert!((all..all + 10).contains(&rows_left), "{rows_left}");
        assert_eq!(bytes, 11 * (2 * FEW_FILES as u64 + 10));
        let mut batches = Vec::new();
        loop {
            standby.hear();
            let copy = std::mem::take(&mut standby.unread);
            if copy.is_empty() {
                break;
            }
            let rows = copy.iter().filter_map(seq_of).count();
            let of_files = |message: &&Message| matches!(message, Message::ReplicaFile { .. });
            let files = copy.iter().filter(of_files).count();
            assert!(rows == 0 || files == 0 || rows_left <= ROW_WINDOW);
            batches.push((rows, files));
            standby.keep(&mut head, copy);
            let before = std::mem::replace(&mut rows_left, shown(&head).0);
            assert!(rows_left < before || rows == 0, "{before}, {rows_left}");
        }
        assert!(batches[0].0 == ROW_WINDOW && batches[1].0 == ROW_WINDOW);
        assert!(batches.iter().all(|(rows, _)| *rows <= ROW_WINDOW));
        assert!(batches.iter().all(|(_, files)| *files <= FEW_FILES));
        assert!(batches.iter().any(|(_, files)| *files == FEW_FILES));
        assert_eq!(shown(&head), (0, 0));
        assert_eq!(ha(&head).list().eligible_standby(), Some(standby.node.id));
        assert_eq!(files_on_disk(standby.dir.path()).len(), 2 * FEW_FILES + 10);
    }

    #[test]
    fn what_a_standby_lacks_is_added_up_now_and_then_while_that_is_a_lot() {
        // Regression test: each time it answered for a file, all that were
        // left were looked at. With some thousand of them the head did nothing
        // else for seconds.
        let mut mirror = Mirror::new(Uuid::now_v7(), Vec::new(), Duration::ZERO);
        let files = FEW_FILES as u64 + 2;
        for _ in 0..files {
            let job_id = Uuid::now_v7();
            mirror.more_of(job_id, FileKind::Output, 5..15);
            mirror.have.insert((job_id, FileKind::Output), 7);
        }
        assert_eq!(mirror.bytes_left(), 8 * files);
        mirror.pending.pop_first();
        assert_eq!(mirror.bytes_left(), 8 * files, "that was just now");
        let before = Instant::now().checked_sub(ADD_UP_EVERY).unwrap();
        mirror.added_up = Some((before, 8 * files));
        assert_eq!(mirror.bytes_left(), 8 * (files - 1));
        // Few of them are.
        mirror.pending.pop_first();
        assert_eq!(mirror.bytes_left(), 8 * (files - 2));
    }

    #[test]
    fn a_job_that_writes_without_end_does_not_keep_what_others_wrote_from_the_standby() {
        // Regression test: of the files that there was more of to send, the
        // one of the oldest job was sent first each time. It must not be that
        // of the newest either.
        let (mut head, mut standby, mut nodes) = cluster(1);
        let mut submit = |head: &mut Head, standby: &mut Standby| {
            drop(super::tests::submit(head, submission(spec(&["./sim"]))));
            standby.sync(head);
            let given = nodes[0].given();
            assert_eq!(given.len(), 1);
            head.started(&nodes[0], given[0]);
            standby.sync(head);
            nodes[0].heard();
            given[0]
        };
        let before = submit(&mut head, &mut standby);
        let endless = submit(&mut head, &mut standby);
        let after = submit(&mut head, &mut standby);
        // Each time the standby has written down what it was sent, there is
        // twice as much more.
        let much = vec![b'x'; MAX_JOB_OUTPUT_CHUNK];
        let mut printed = 0;
        let mut goes_on = |head: &mut Head| {
            for _ in 0..2 * FILE_WINDOW / much.len() as u64 {
                head.output(&nodes[0], endless, printed, &much);
                printed += much.len() as u64;
            }
        };
        goes_on(&mut head);
        // One of them goes on running.
        head.output(&nodes[0], before, 0, b"done");
        head.output(&nodes[0], after, 0, b"done");
        head.result(&nodes[0], after, exited(0, 4));
        let has = |standby: &Standby, job| length_of(standby.dir.path(), job, FileKind::Output);
        for round in 0.. {
            if has(&standby, before) == 4 && has(&standby, after) == 4 {
                break;
            }
            assert!(round < 3, "it should have that by now");
            standby.hear();
            let copy = std::mem::take(&mut standby.unread);
            goes_on(&mut head);
            standby.keep(&mut head, copy);
        }
        let forget = Message::JobResultAck { job_id: after };
        assert!(nodes[0].heard().contains(&forget));
    }

    #[test]
    fn a_job_that_has_to_wait_for_the_standby_does_not_hold_up_the_others() {
        // Of the first job the end is kept, up to twenty bytes in parts of ten.
        let (mut head, mut standby, mut nodes) = cluster(1);
        let mut ids = Vec::new();
        for most in [20, 1000] {
            let mut prints = spec(&["./sim"]);
            prints.max_output_bytes = most;
            drop(submit(&mut head, submission(prints)));
            standby.sync(&mut head);
            ids.extend(nodes[0].given());
        }
        let [first, second] = ids[..] else {
            panic!("{ids:?}");
        };
        for job in [first, second] {
            head.started(&nodes[0], job);
        }
        standby.sync(&mut head);

        // While the beginning of what the first one prints is on its way, it is
        // dropped here. What comes next of it has to wait until the standby has
        // answered; what the second one prints has not.
        head.output(&nodes[0], first, 0, b"0123456789");
        head.output(&nodes[0], first, 10, &[b'x'; 25]);
        head.output(&nodes[0], second, 0, b"one\n");
        head.output(&nodes[0], second, 4, b"two\n");
        let sent = |standby: &mut Standby, job| -> Vec<Vec<u8>> {
            let heard = standby.node.heard().into_iter();
            let of_it = heard.filter_map(|message| match message {
                Message::ReplicaFile { job_id, data, .. } if job_id == job => Some(data),
                _ => None,
            });
            of_it.collect()
        };
        assert_eq!(sent(&mut standby, second).concat(), b"one\ntwo\n");
    }

    #[test]
    fn what_was_there_before_the_standby_comes_whole_the_newest_first() {
        // Regression test: it was a piece of each in turn, the oldest first. A
        // head was given up some seconds after its standby had come, and that
        // had the beginning of everything, and nothing whole.
        let mut head = Head::new();
        let pieces = 5;
        let old = has_run(&head, 9, &[b'x'; 5 * MAX_JOB_OUTPUT_CHUNK]);
        // What one of them left cannot be read: that holds up nothing else.
        let unreadable = files_archive_path(head.dir.path(), old[6]);
        std::fs::create_dir_all(unreadable.join("a directory")).unwrap();

        let mut standby = Standby::join(&mut head, "head-2").unwrap();
        let mut came = Vec::new();
        loop {
            standby.hear();
            let copy = std::mem::take(&mut standby.unread);
            if copy.is_empty() {
                break;
            }
            came.extend(copy.iter().filter_map(|message| match message {
                Message::ReplicaFile { job_id, offset, .. } => Some((*job_id, *offset)),
                _ => None,
            }));
            standby.keep(&mut head, copy);
        }
        let of_each = |job: &Uuid| {
            let at = |piece| (*job, piece * MAX_JOB_OUTPUT_CHUNK as u64);
            Vec::from_iter((0..pieces).map(at))
        };
        assert_eq!(came, Vec::from_iter(old.iter().rev().flat_map(of_each)));
    }

    #[test]
    fn a_file_that_cannot_be_read_does_not_keep_a_standby_from_being_in_step() {
        // Regression test: what was sent with a job goes before everything
        // else, and this one was tried again and again. Nothing else followed,
        // and nobody could take over; which nobody was told.
        let mut head = Head::new();
        let sent = [7; 100_000];
        let [unreadable, sound] = ["a.tar", "b.tar"].map(|name| {
            head.stage(name, &sent);
            let waits = Submission {
                input_archive: Some(name.to_string()),
                ..submission(collected(&["./sim"]))
            };
            head.manager.submit(waits).unwrap().record.id
        });
        let old = has_run(&head, 1, b"all is well")[0];
        let archive = archive_path(head.dir.path(), unreadable, FileKind::Input);
        let as_it_was = archive.with_extension("away");
        std::fs::rename(&archive, &as_it_was).unwrap();
        std::fs::create_dir_all(archive.join("a directory")).unwrap();

        let mut standby = Standby::join(&mut head, "head-2").unwrap();
        standby.sync(&mut head);
        assert_eq!(ha(&head).list().eligible_standby(), Some(standby.node.id));
        let has = |standby: &Standby, job, kind| length_of(standby.dir.path(), job, kind);
        assert_eq!(has(&standby, sound, FileKind::Input), sent.len() as u64);
        assert_eq!(has(&standby, old, FileKind::Output), 11);
        assert_eq!(has(&standby, unreadable, FileKind::Input), 0);

        // Once it can be read, it comes with the next copy.
        std::fs::remove_dir_all(&archive).unwrap();
        std::fs::rename(&as_it_was, &archive).unwrap();
        standby.reconnect(&mut head);
        standby.sync(&mut head);
        assert_eq!(ha(&head).list().eligible_standby(), Some(standby.node.id));
        assert_eq!(
            has(&standby, unreadable, FileKind::Input),
            sent.len() as u64
        );
    }

    #[test]
    fn a_file_that_cannot_be_read_any_more_is_not_waited_for() {
        let dir = tempfile::tempdir().unwrap();
        let (tx, mut outbound) = mpsc::channel(LINK_QUEUE);
        let mut mirror = Mirror::new(Uuid::now_v7(), Vec::new(), Duration::ZERO);
        mirror.inventory_done = true;
        let [unreadable, sound] = [(); 2].map(|()| Uuid::now_v7());
        for job_id in [unreadable, sound] {
            let archive = archive_path(dir.path(), job_id, FileKind::Input);
            std::fs::create_dir_all(archive.parent().unwrap()).unwrap();
            std::fs::write(&archive, b"files").unwrap();
            mirror.more_of(job_id, FileKind::Input, 0..5);
        }
        // It is about to be in step, once it has these two.
        let files = mirror.input_left().unwrap();
        assert_eq!(files.len(), 2);
        mirror.joins = Some(Extent { seq: 0, files });
        let archive = archive_path(dir.path(), unreadable, FileKind::Input);
        std::fs::remove_file(&archive).unwrap();
        std::fs::create_dir_all(archive.join("a directory")).unwrap();

        mirror.send_files(dir.path(), &tx, Duration::ZERO);
        let of = |message: Message| match message {
            Message::ReplicaFile { job_id, .. } => job_id,
            other => panic!("a file was to be sent, not {other:?}"),
        };
        assert_eq!(outbound.try_recv().map(of), Ok(sound));
        assert!(outbound.try_recv().is_err());
        let joins = mirror.joins.as_ref().unwrap();
        assert_eq!(joins.files, [(sound, FileKind::Input, 5)]);
        // Not even if there seems to be more of it.
        mirror.more_of(unreadable, FileKind::Input, 0..10);
        assert!(mirror.pending.is_empty());

        // But for one more open file there may be room again in a moment.
        use rustix::io::Errno;
        for errno in [Errno::MFILE, Errno::NFILE, Errno::NOMEM, Errno::NOENT] {
            assert!(is_passing(&errno.into()), "{errno}");
        }
        for errno in [Errno::IO, Errno::ACCESS, Errno::ISDIR] {
            assert!(!is_passing(&errno.into()), "{errno}");
        }
    }

    #[test]
    fn what_a_machine_waits_for_does_not_wait_for_all_that_was_there_before() {
        let mut head = Head::new();
        let mut node = head.node("pi", 4, 8);
        let piece = [b'x'; MAX_JOB_OUTPUT_CHUNK];
        let old = has_run(&head, 6 * FEW_FILES, &piece);
        let mut standby = Standby::join(&mut head, "head-2").unwrap();
        takes_lists(&mut head, &mut node);
        let running = [(); 4].map(|()| {
            let job = submission(spec(&["./sim"]));
            head.manager.submit(job).map(drop).unwrap();
            head.manager.schedule();
            let job = node.given()[0];
            head.started(&node, job);
            job
        });
        // It is in step, and has nothing yet of what was printed before.
        let mut files = Vec::new();
        while ha(&head).list().eligible_standby().is_none() {
            standby.hear();
            let copy = std::mem::take(&mut standby.unread).into_iter();
            let is_file = |message: &Message| matches!(message, Message::ReplicaFile { .. });
            let (of_files, rows) = copy.partition(is_file);
            files.push(of_files);
            standby.keep(&mut head, rows);
        }
        standby.unread = files.concat();
        let on_their_way = standby.unread.len();
        let has = |standby: &Standby, job: &Uuid| {
            let len = length_of(standby.dir.path(), *job, FileKind::Output);
            len as usize / piece.len()
        };
        let of_old = |standby: &Standby| old.iter().map(|job| has(standby, job)).sum::<usize>();
        assert_eq!(of_old(&standby), 0);

        // Several jobs print a great deal, and one of them ends. What it printed
        // the standby has some answers later. (With each it is sent half a
        // megabyte.) So it has what the oldest of all printed, that its machine
        // has not been told to forget. The others go on meanwhile.
        let [ended, going_on @ ..] = running;
        let printed = 40;
        for job in going_on.iter().chain([&ended]) {
            for at in 0..printed {
                head.output(&node, *job, (at * piece.len()) as u64, &piece);
            }
        }
        let len = |pieces: usize| (pieces * piece.len()) as u64;
        head.result(&node, ended, exited(0, len(printed)));
        head.result(&node, old[0], exited(0, len(1)));
        let mut waits = Vec::from([(old[0], 3), (ended, 10)]);
        for answers in 0.. {
            let heard = node.heard();
            waits.retain(|(job, _)| !heard.contains(&Message::JobResultAck { job_id: *job }));
            if waits.is_empty() {
                break;
            }
            for (job, most) in &waits {
                assert!(answers < *most, "it should have that of {job} by now");
            }
            head.manager.ha_lacking(|mirror| {
                let places = mirror.pending.keys().filter(|(_, id, _)| *id == ended);
                assert!(places.count() <= 1);
            });
            standby.hear();
            let copy = std::mem::take(&mut standby.unread);
            standby.keep(&mut head, copy);
        }
        assert_eq!(has(&standby, &ended), printed);
        let there = of_old(&standby);
        assert!(
            there > on_their_way + 20 && there < old.len() / 2,
            "{there}"
        );
        assert!(going_on.iter().all(|job| has(&standby, job) > 5));
        // What is left to send is counted once; and what is on its way of a
        // file only if that is not the end of it.
        let left_of = |job: &Uuid| printed - has(&standby, job);
        let left = len(old.len() - there + going_on.iter().map(left_of).sum::<usize>());
        head.manager.ha_lacking(|mirror| {
            mirror.added_up = None;
            let but_for_that = left - mirror.in_flight_bytes;
            assert!((but_for_that..=left).contains(&mirror.bytes_left()));
        });
        standby.sync(&mut head);
        assert_eq!(of_old(&standby), old.len());
    }

    #[test]
    fn a_job_that_writes_without_end_does_not_keep_a_standby_from_being_in_step() {
        // Regression test: one that came while a job printed more than its disk
        // took had to have that too, and there was always more. No head could
        // take over then, for as long as the job ran. The same went for a
        // cluster in which many jobs ended that left a lot.
        let (mut head, mut standby, mut nodes) = cluster(1);
        let mut node = nodes.remove(0);
        head.disconnect(&standby.node);
        takes_lists(&mut head, &mut node);
        assert!(ha(&head).alone());
        // One job has ended meanwhile, and its machine has forgotten it; the
        // other goes on. It has files of its own.
        let archive = vec![7u8; 2 * FILE_WINDOW as usize];
        head.stage("job.tar", &archive);
        let mut submit = |input: Option<&str>| {
            let mut spec = collected(&["./sim"]);
            spec.max_output_bytes = 100 * FILE_WINDOW;
            let submission = Submission {
                input_archive: input.map(str::to_string),
                ..submission(spec)
            };
            let job = head.manager.submit(submission).unwrap().record.id;
            head.manager.schedule();
            head.started(&node, job);
            job
        };
        let (endless, short) = (submit(Some("job.tar")), submit(None));
        let prints = |head: &mut Head, node: &Node, job: Uuid, from: u64| {
            let much = [b'x'; MAX_JOB_OUTPUT_CHUNK];
            for at in (from..from + 2 * FILE_WINDOW).step_by(much.len()) {
                head.output(node, job, at, &much);
            }
            from + 2 * FILE_WINDOW
        };
        let len = prints(&mut head, &node, short, 0);
        head.result(&node, short, exited(0, len));
        let forget = |job_id| Message::JobResultAck { job_id };
        assert!(node.heard().contains(&forget(short)));

        // Each time the standby has written down what it was sent, there is
        // more than it was sent.
        let mut printed = prints(&mut head, &node, endless, 0);
        standby.reconnect(&mut head);
        for round in 0.. {
            if ha(&head).list().eligible_standby().is_some() {
                break;
            }
            assert!(round < 30, "it should be in step by now");
            for list in standby.hear() {
                standby.says_it_has(&mut head, list.term, list.version);
            }
            let copy = std::mem::take(&mut standby.unread);
            printed = prints(&mut head, &node, endless, printed);
            standby.keep(&mut head, copy);
        }
        // It has the files that one may have to be run again with. What was
        // printed follows.
        let has = |job, kind| length_of(standby.dir.path(), job, kind);
        assert_eq!(has(endless, FileKind::Input), archive.len() as u64);
        assert!(has(short, FileKind::Output) < len);
        assert!(has(endless, FileKind::Output) < printed);
        for round in 0.. {
            if length_of(standby.dir.path(), short, FileKind::Output) == len {
                break;
            }
            assert!(round < 10, "it should have what the other printed by now");
            standby.hear();
            let copy = std::mem::take(&mut standby.unread);
            printed = prints(&mut head, &node, endless, printed);
            standby.keep(&mut head, copy);
        }

        // The machine keeps the rest until the standby has it as well.
        head.result(&node, endless, exited(0, printed));
        assert!(!node.heard().contains(&forget(endless)));
        standby.sync(&mut head);
        assert!(node.heard().contains(&forget(endless)));
        let has = |job| length_of(standby.dir.path(), job, FileKind::Output);
        assert_eq!((has(short), has(endless)), (len, printed));
    }

    #[test]
    fn nothing_waits_for_a_standby_that_lacks_a_lot_of_what_was_sent_with_jobs() {
        // It is not in step before it has that, however long it takes; and what
        // is said waits for it only when little is left.
        let window = FILE_WINDOW as usize;
        for archives in [vec![4 * window], vec![10; 3 * FEW_FILES]] {
            let (mut head, mut standby, mut nodes) = cluster(1);
            head.disconnect(&standby.node);
            takes_lists(&mut head, &mut nodes[0]);
            for (n, len) in archives.iter().enumerate() {
                let name = format!("{n}.tar");
                head.stage(&name, &vec![7; *len]);
                head.submit_files(Some(&name), 0);
            }
            // The files it lacks something of, and how much that is.
            let lacks = |head: &Head, standby: &Standby| {
                let there = |job| length_of(standby.dir.path(), job, FileKind::Input);
                let files = files_on_disk(head.dir.path()).into_iter();
                let left = files.map(|(job, _, len)| len - there(job));
                let left: Vec<u64> = left.filter(|left| *left > 0).collect();
                (left.len(), left.iter().sum::<u64>())
            };
            standby.reconnect(&mut head);
            let mut without_it = 0;
            for round in 0.. {
                let (files, bytes) = lacks(&head, &standby);
                let mut answer = submit(&mut head, submission(spec(&["./sim"])));
                if files > FEW_FILES || bytes > FILE_WINDOW {
                    assert!(answer.try_recv().unwrap().unwrap().confirmed);
                    assert!(ha(&head).list().eligible_standby().is_none());
                    without_it += 1;
                } else if ha(&head).list().eligible_standby().is_some() {
                    assert_eq!((files, bytes), (0, 0));
                    break;
                }
                assert!(round < 10, "it should be in step by now");
                for list in standby.hear() {
                    standby.says_it_has(&mut head, list.term, list.version);
                }
                let copy = std::mem::take(&mut standby.unread);
                standby.keep(&mut head, copy);
            }
            // The first time, it had none of the record either.
            assert!(without_it > 1);
        }
    }

    #[test]
    fn a_standby_is_not_in_step_before_it_has_said_what_it_has() {
        let (mut head, mut standby, mut nodes) = cluster(1);
        head.disconnect(&standby.node);
        takes_lists(&mut head, &mut nodes[0]);
        head.stage("job.tar", b"what the job works on");
        let job = head.submit_files(Some("job.tar"), 0).id;
        standby.node = head.connect(standby.node.id, "head-2", false, true);
        standby.sync(&mut head);
        assert!(standby.job(1).is_some(), "it has the record");
        assert!(ha(&head).list().eligible_standby().is_none());
        standby.say_what_it_has(&mut head);
        standby.sync(&mut head);
        assert_eq!(ha(&head).list().eligible_standby(), Some(standby.node.id));
        assert_eq!(length_of(standby.dir.path(), job, FileKind::Input), 21);
    }

    #[test]
    fn nothing_is_said_of_the_heads_that_is_not_on_disk() {
        // The dangerous one: a standby that everyone knows may take over,
        // and a head that would not know after starting again.
        let mut head = Head::new();
        let mut worker = head.node("worker-1", 4, 8);
        let mut standby = Standby::join(&mut head, "head-2").unwrap();
        takes_lists(&mut head, &mut worker);
        // The disk takes no new list.
        refuse_writes(head.dir.path(), true);
        standby.sync(&mut head);
        assert!(takes_lists(&mut head, &mut worker).is_empty());
        assert_eq!(ha(&head).list().eligible_standby(), None);
        assert_eq!(standby.list.as_ref().unwrap().eligible_standby(), None);
        // Nor is a worker counted that this head would forget.
        let mut late = head.node("worker-2", 4, 8);
        head.manager.ha_tick();
        assert!(!ha(&head).list().is_member(late.id));

        refuse_writes(head.dir.path(), false);
        head.manager.ha_tick();
        standby.sync(&mut head);
        takes_lists(&mut head, &mut late);
        let on_disk = HeadState::load(head.dir.path()).unwrap().list.unwrap();
        assert_eq!(&on_disk, ha(&head).list());
        assert_eq!(on_disk.eligible_standby(), Some(standby.node.id));
        assert!(on_disk.is_member(late.id));
    }

    #[test]
    fn a_standby_that_comes_back_is_in_step_again_whoever_knows_that_it_was_out() {
        // The standby itself is the only head that could win a vote: that it
        // has everything again is all that matters.
        let (mut head, mut standby, nodes) = cluster(3);
        for node in &nodes {
            head.disconnect(node);
        }
        head.disconnect(&standby.node);
        assert!(!ha(&head).state.witnessed);
        let mut answer = submit(&mut head, submission(spec(&["./sim"])));
        standby.reconnect(&mut head);
        assert!(answer.try_recv().is_err());
        standby.sync(&mut head);
        assert!(answer.try_recv().unwrap().unwrap().confirmed);
        assert_eq!(ha(&head).list().eligible_standby(), Some(standby.node.id));
    }
}
