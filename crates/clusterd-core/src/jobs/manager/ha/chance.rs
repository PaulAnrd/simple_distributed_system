//! Which head is in charge, and whether it may act, in a great many courses of
//! events that chance decides on.
//!
//! Two heads that both act are what must never be, and it takes several things
//! that go wrong at the right moments for it: hardly a course of events that
//! anybody would think of for a test. So here they are drawn. What each machine
//! does is done by the code that an agent runs: the job manager of a head in
//! charge, the copy that a standby keeps, what every machine notes of the heads
//! and its votes, each on a disk (a directory) of its own. What is played is
//! what lies between them: who reaches whom, how far what is said gets, which
//! machine stops and starts again, how time goes by for each. Nothing waits for
//! any of it, so a course of a hundred steps takes some milliseconds.
//!
//! After every step it must hold that no two heads can act; and a head that
//! accepts a job for good must have all those that were accepted before, by
//! whichever head. In the end every machine is there again and nothing more
//! goes wrong: then the cluster has to be in order before long, with all that
//! was accepted.
//!
//! Left to chance alone, most courses would go through the same few situations.
//! So every other one does not start from the beginning, but goes on from where
//! an earlier one had come to a situation that hardly any has been in.
//!
//! With the other tests only a few are tried, always the same ones. After any
//! change to who may act, or to what a standby copies, try many more, and
//! others each time:
//!
//! ```text
//! COURSES=20000 SEED=1000000 cargo test --release -p clusterd-core --lib -- \
//!     whatever_happens --nocapture
//! ```
//!
//! What happened in one that failed is told step by step, and with what
//! `COURSE=` it happens again.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc::error::TryRecvError;

use super::super::tests::submission;
use super::super::{Event, Jobs, LinkId, LINK_QUEUE};
use super::*;
use crate::agent::{Known, Learned};
use crate::heads::refuse_writes;
use crate::jobs::dir::tests::spec;
use crate::jobs::replica::Replica;
use crate::jobs::{JobView, SlowDisk};
use crate::nodes::NodeTable;

/// How many courses there are if nobody says.
const COURSES: u64 = 40;
/// How many steps each has before all is well again.
const STEPS: usize = 90;
/// With the steps of those that it goes on from, no course is longer than this.
const MOST_STEPS: usize = 300;
/// For how many seconds a machine does without a head before that is lost to
/// it.
const LOST_AFTER: usize = 15;
/// For how many seconds a head that was in charge stands for election.
const STANDS_FOR: usize = 25;
/// Within how many seconds the cluster has to be in order once all is well.
const IN_ORDER_WITHIN: usize = 120;

/// What is drawn: the same again from the same seed.
struct Dice(u64);

impl Dice {
    fn new(seed: u64) -> Self {
        let mut dice = Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        for _ in 0..8 {
            dice.below(2);
        }
        dice
    }

    fn below(&mut self, most: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 24) as usize % most
    }

    fn one_in(&mut self, some: usize) -> bool {
        self.below(some) == 0
    }
}

/// What one course is like. If a little of everything went wrong in each, the few
/// things would hardly ever come together that have to.
struct Mood {
    /// One step in so many is something that goes wrong, or that somebody wants.
    trouble: usize,
    /// One time in so many, only a part arrives of what was said.
    piecemeal: usize,
    /// How fast time goes by for a head that cannot act.
    slow: usize,
    /// How long the heads do not reach each other, once they do not.
    apart: usize,
    /// How much of the trouble is about the workers, the heads, those who are
    /// shut out, and disks.
    of: [usize; 4],
    replaced: bool,
}

impl Mood {
    fn draw(dice: &mut Dice) -> Self {
        Self {
            trouble: [3, 4, 6, 9, 14][dice.below(5)],
            piecemeal: 2 + dice.below(8),
            slow: 1 + dice.below(4),
            apart: [1, 1, 4, 20][dice.below(4)],
            of: [
                1 + dice.below(4),
                2 + dice.below(6),
                dice.below(2) * (1 + dice.below(3)),
                dice.below(2) * dice.below(3),
            ],
            replaced: dice.one_in(3),
        }
    }
}

/// What a course is drawn from: a seed and how many steps are drawn from that,
/// then the next one.
type Drawn = Vec<(u64, usize)>;

/// The situations that courses have been in.
#[derive(Default)]
struct Been {
    /// Which of `ways` is about it.
    of: HashMap<String, usize>,
    /// After how many steps a course was in it, and some ways to get there
    /// again.
    ways: Vec<(u64, Vec<Drawn>)>,
}

impl Been {
    /// A course has come to `situation`, by what was drawn.
    fn note(&mut self, situation: String, drawn: &Drawn) {
        let new = self.ways.len();
        let of = *self.of.entry(situation).or_insert(new);
        if of == new {
            self.ways.push((0, Vec::new()));
        }
        let (times, ways) = &mut self.ways[of];
        *times += 1;
        if ways.len() < 3 {
            ways.push(drawn.clone());
        }
    }

    /// Where a course goes on from: of some situations, that which has been seen
    /// the least.
    fn hardly_anywhere(&self, dice: &mut Dice) -> Drawn {
        if self.ways.is_empty() {
            return Drawn::new();
        }
        let some = (0..8).map(|_| &self.ways[dice.below(self.ways.len())]);
        let (_, ways) = some.min_by_key(|(times, _)| *times).unwrap();
        ways[dice.below(ways.len())].clone()
    }
}

/// A connection to a head, as the machine has it that made it.
struct Line {
    to: usize,
    link: LinkId,
    inbox: mpsc::Receiver<Message>,
    /// What has arrived and has not been looked at.
    unread: VecDeque<Message>,
    /// What was said and has not arrived.
    said: VecDeque<Message>,
    /// The head has closed it.
    closed: bool,
}

impl Line {
    fn arrive(&mut self) {
        loop {
            match self.inbox.try_recv() {
                Ok(message) => self.unread.push_back(message),
                Err(TryRecvError::Empty) => return,
                Err(TryRecvError::Disconnected) => {
                    self.closed = true;
                    return;
                }
            }
        }
    }
}

/// A machine that is not a head.
struct Worker {
    id: Uuid,
    name: String,
    dir: tempfile::TempDir,
    /// The head it was joined to. `None`: it has yet to be.
    joined: Option<usize>,
    /// `None` while it is switched off.
    known: Option<Known>,
    at: At,
    /// For how many seconds it has been without the head in charge.
    without: usize,
}

/// Where a worker is.
enum At {
    Nowhere,
    /// It has named a later term to the head `to`, which is finding out about
    /// that.
    Asks {
        to: usize,
        said: u64,
        shown: HeadList,
        answer: oneshot::Receiver<bool>,
    },
    Connected(Line),
    /// With a head that wants to take over, which has `shown` its list.
    Votes {
        with: usize,
        shown: Option<HeadList>,
        asked: u64,
        says: VecDeque<(u64, bool)>,
    },
}

/// A machine that is a head, or may become one.
struct Place {
    id: Uuid,
    name: &'static str,
    dir: tempfile::TempDir,
    /// Nobody reaches it, nor does it reach anybody.
    cut_off: bool,
    role: Role,
    /// Who is shut out, by the file on this head.
    out: HashSet<Uuid>,
    /// Whether it is, or was, a head of this cluster.
    joined: bool,
}

enum Role {
    Off,
    InCharge(Box<InCharge>),
    Follows(Box<Follower>),
}

struct InCharge {
    manager: Manager,
    _jobs: Jobs,
    /// Who is shut out, as it has last looked.
    shut_out: HashSet<Uuid>,
}

/// A head that is not in charge, or stands for election to know that it is.
struct Follower {
    known: Known,
    replica: Replica,
    line: Option<Line>,
    /// See `Standby::other_is_back` in `agent`.
    other_is_back: bool,
    /// Which workers would vote for it, and the latest term each has seen.
    voters: BTreeMap<usize, u64>,
    stood_in: u64,
    poll: Option<Poll>,
    without: usize,
}

struct Poll {
    term: u64,
    list: HeadList,
    granted: BTreeSet<usize>,
    denied: BTreeSet<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Step {
    // What the machines do, one thing at a time.
    Connects {
        worker: usize,
        to: usize,
        lost: bool,
    },
    IsAnswered {
        worker: usize,
    },
    GivesUp {
        worker: usize,
    },
    Hears {
        worker: usize,
    },
    IsHeard {
        worker: usize,
    },
    Votes {
        worker: usize,
    },
    IsCounted {
        worker: usize,
    },
    Follows {
        head: usize,
        to: usize,
    },
    Copies {
        head: usize,
    },
    SaysSo {
        head: usize,
    },
    Looks {
        head: usize,
        at: usize,
    },
    Notices {
        gone: usize,
    },
    TimePasses {
        head: usize,
        seconds: usize,
    },
    SeesWhoIsShutOut {
        head: usize,
    },
    Stands {
        head: usize,
    },
    CountsVotes {
        head: usize,
    },
    IsInChargeAgain {
        head: usize,
    },
    StepsDown {
        head: usize,
    },
    AcceptsJob {
        head: usize,
    },
    // What somebody wants, or what goes wrong.
    WorkerIsLost {
        worker: usize,
    },
    WorkerIsBack {
        worker: usize,
    },
    LosesConnection {
        worker: usize,
    },
    HeadsLoseConnection {
        head: usize,
    },
    HeadsAreApart,
    HeadsMeetAgain,
    Stops {
        head: usize,
    },
    Starts {
        head: usize,
        asks: bool,
    },
    IsCutOff {
        head: usize,
    },
    IsInReach {
        head: usize,
    },
    IsShutOut {
        by: usize,
        worker: usize,
    },
    IsLetIn {
        by: usize,
        worker: usize,
    },
    StandbyIsReplaced {
        by: usize,
    },
    DiskIsFull {
        of: usize,
    },
    DiskHasRoom {
        of: usize,
    },
}

struct Course {
    dice: Dice,
    mood: Mood,
    /// Which of the machines cannot write down anything about the heads: first
    /// the heads, then the workers.
    full: Vec<bool>,
    heads: Vec<Place>,
    workers: Vec<Worker>,
    /// The workers reach each of the heads, and these do not reach each other.
    apart: bool,
    /// Connections that are over, and the head does not know: which head, whose
    /// they are, and which.
    gone: Vec<(usize, Uuid, LinkId)>,
    /// Who was asked to accept a job, and has not answered.
    asked: Vec<(usize, oneshot::Receiver<Result<JobView, Error>>)>,
    accepted: Vec<Uuid>,
    /// A head that is being given a new standby.
    adding: Option<(usize, oneshot::Receiver<Result<HeadList, Error>>)>,
    links: u64,
    told: Vec<String>,
    /// How the cluster looked after the last step, and what has been tried since
    /// it has looked so, for nothing.
    looked: String,
    in_vain: Vec<Step>,
}

fn addr(head: usize) -> String {
    format!("head-{}.lan:7700", head + 1)
}

/// `d` goes by for a head in charge, which does what it does once a second.
fn pass(manager: &mut Manager, d: Duration) {
    manager.listened += d;
    if let Some(ha) = &mut manager.ha {
        let earlier = |at: &mut Instant| *at = at.checked_sub(d).expect("it runs for longer");
        let held = ha.gated.iter_mut().filter_map(|gated| gated.until.as_mut());
        held.for_each(earlier);
        ha.named_later.values_mut().for_each(earlier);
        ha.shut_since.iter_mut().for_each(earlier);
        ha.save_at.iter_mut().for_each(earlier);
    }
    manager.give_up_on_absent();
    manager.ha_tick();
}

impl Place {
    fn there(&self) -> bool {
        !self.cut_off && !matches!(self.role, Role::Off)
    }

    /// The file with those who are shut out may be another.
    fn look_who_is_out(&mut self) {
        let entries = revocation::read(&crate::config::revoked_path(self.dir.path())).unwrap();
        self.out = entries.into_iter().map(|entry| entry.node_id).collect();
    }

    fn in_charge(&self) -> Option<&InCharge> {
        match &self.role {
            Role::InCharge(it) => Some(it),
            _ => None,
        }
    }

    fn follower(&self) -> Option<&Follower> {
        match &self.role {
            Role::Follows(it) => Some(it),
            _ => None,
        }
    }

    fn manager(&mut self) -> &mut Manager {
        match &mut self.role {
            Role::InCharge(it) => &mut it.manager,
            _ => panic!("{} is not in charge", self.name),
        }
    }

    fn follows(&mut self) -> &mut Follower {
        match &mut self.role {
            Role::Follows(it) => it,
            _ => panic!("{} does not follow anybody", self.name),
        }
    }
}

impl Follower {
    fn was_in_charge(&self, me: Uuid) -> bool {
        self.known.snapshot().is_active(me)
    }

    /// As `Standby::next_term` in `agent`.
    fn next_term(&self, stood_in: u64, seen: impl Iterator<Item = u64>) -> u64 {
        let own = self.known.snapshot().term.max(stood_in);
        let seen = seen.filter(|term| *term <= own + MAX_TERM_STEP);
        seen.fold(own, u64::max) + 1
    }
}

impl Course {
    /// A cluster of a head, a standby in step with it and a few workers. More
    /// workers may join, and another head is there to take the standby's place.
    fn new(seed: u64) -> Self {
        let mut dice = Dice::new(seed);
        let mood = Mood::draw(&mut dice);
        // The fewer there are, the more often each has a part in what happens.
        let members = 1 + dice.below(3).min(dice.below(3));
        let more = dice.below(2) + dice.below(2);
        let place = |name| Place {
            id: Uuid::now_v7(),
            name,
            dir: tempfile::tempdir().unwrap(),
            cut_off: false,
            role: Role::Off,
            out: HashSet::new(),
            joined: name == "head-1",
        };
        let worker = |n: usize| {
            let dir = tempfile::tempdir().unwrap();
            Worker {
                id: Uuid::now_v7(),
                name: format!("worker-{}", n + 1),
                joined: (n < members).then_some(0),
                known: Some(Known::load(dir.path(), SlowDisk::default()).unwrap()),
                dir,
                at: At::Nowhere,
                without: 0,
            }
        };
        let mut course = Self {
            dice,
            mood,
            full: vec![false; 3 + members + more],
            heads: ["head-1", "head-2", "head-3"].map(place).into(),
            workers: (0..members + more).map(worker).collect(),
            apart: false,
            gone: Vec::new(),
            asked: Vec::new(),
            accepted: Vec::new(),
            adding: None,
            links: 0,
            told: Vec::new(),
            looked: String::new(),
            in_vain: Vec::new(),
        };
        course.takes_role(0, false, false, false);
        for worker in 0..members {
            course.connects(worker, 0, false);
        }
        course.adds(0, 1);
        course.is_added();
        course.takes_role(1, false, false, false);
        course
    }

    fn acts(&self, head: usize) -> bool {
        let Some(it) = self.heads[head].in_charge() else {
            return false;
        };
        let Some(ha) = &it.manager.ha else {
            return true;
        };
        let follows = |standby: Uuid| {
            let place = self.heads.iter().find(|place| place.id == standby).unwrap();
            let line = place.follower().and_then(|it| it.line.as_ref());
            line.is_some_and(|line| {
                let link = it.manager.links.get(&standby);
                line.to == head && link.is_some_and(|link| link.id == line.link)
            })
        };
        ha.alone() || ha.list().eligible_standby().is_some_and(follows)
    }

    /// What must hold after every step.
    fn check(&mut self) -> Result<(), String> {
        let acting = (0..self.heads.len()).filter(|head| self.acts(*head));
        if acting.count() > 1 {
            return Err("two heads act".to_string());
        }
        for (head, mut answer) in std::mem::take(&mut self.asked) {
            match answer.try_recv() {
                Ok(Ok(view)) if view.confirmed => {
                    let store = &self.heads[head].manager().store;
                    let has = |id: &Uuid| store.by_id(*id).unwrap().is_some();
                    if !self.accepted.iter().all(has) {
                        return Err(format!(
                            "head-{} accepts a job, and lacks one that was accepted before",
                            head + 1
                        ));
                    }
                    self.accepted.push(view.record.id);
                }
                Err(oneshot::error::TryRecvError::Empty) => self.asked.push((head, answer)),
                _ => {}
            }
        }
        Ok(())
    }

    // -----------------------------------------------------------------
    // Heads
    // -----------------------------------------------------------------

    /// What `run_head` in `agent` does when a head starts, or was in another
    /// role until now: it `won` a vote, or is to `stand` for election. `asks`
    /// is whether another head that is there answers in time.
    fn takes_role(&mut self, head: usize, stand: bool, won: bool, asks: bool) {
        self.leaves(head);
        let dir = self.heads[head].dir.path().to_path_buf();
        let mut state = HeadState::load(&dir).unwrap();
        let me = self.heads[head].id;
        if state.several_heads() && !won && asks {
            let mut changed = false;
            for other in self.others(head, &state) {
                let (list, _) = self.greets(head, state.term, other);
                changed |= list.is_some_and(|list| state.take_list(list).unwrap_or(false));
            }
            if changed {
                let _ = state.save(&dir);
            }
        }
        self.heads[head].role = if state.list.is_none() || (state.is_active(me) && !stand) {
            let table = Arc::new(Mutex::new(NodeTable::new(Duration::from_secs(15))));
            let (mut manager, jobs) = Manager::open_as(&dir, table, me, None).unwrap();
            manager.long_turn = Duration::MAX;
            Role::InCharge(Box::new(InCharge {
                manager,
                _jobs: jobs,
                shut_out: self.heads[head].out.clone(),
            }))
        } else {
            Role::Follows(Box::new(Follower {
                known: Known::with_state(&dir, state, SlowDisk::default()),
                replica: Replica::open(&dir).unwrap(),
                line: None,
                other_is_back: false,
                voters: BTreeMap::new(),
                stood_in: 0,
                poll: None,
                without: 0,
            }))
        };
    }

    /// The head is not in the role any more that it was in, and every
    /// connection to and from it is over.
    fn leaves(&mut self, head: usize) {
        self.drops_lines(head);
        self.heads[head].role = Role::Off;
        self.gone.retain(|(to, _, _)| *to != head);
    }

    /// Every connection to and from this head is over.
    fn drops_lines(&mut self, head: usize) {
        for worker in 0..self.workers.len() {
            let there = match &self.workers[worker].at {
                At::Nowhere => false,
                At::Connected(line) => line.to == head,
                At::Asks { to, .. } => *to == head,
                At::Votes { with, .. } => *with == head,
            };
            if there {
                self.goes(worker);
            }
        }
        for place in 0..self.heads.len() {
            let line = self.heads[place].follower().and_then(|it| it.line.as_ref());
            if line.is_some_and(|line| line.to == head || place == head) {
                self.unfollows(place);
            }
        }
    }

    /// The other heads that this one reaches.
    fn within_reach(&self, head: usize) -> Vec<usize> {
        let alone = self.apart || self.heads[head].cut_off;
        let reaches = |other: &usize| !alone && *other != head && self.heads[*other].there();
        (0..self.heads.len()).filter(reaches).collect()
    }

    /// Those of them that are on its list.
    fn others(&self, head: usize, state: &HeadState) -> Vec<usize> {
        let mut others = self.within_reach(head);
        others.retain(|other| {
            let list = state.list.as_ref();
            list.is_some_and(|list| list.is_head(self.heads[*other].id))
        });
        others
    }

    /// The head `head`, which has seen `term`, says `Hello` to `to`: the list it
    /// is sent, and whether it is let in.
    fn greets(&mut self, head: usize, term: u64, to: usize) -> (Option<HeadList>, bool) {
        let me = self.heads[head].id;
        let refused = self.heads[to].out.contains(&me);
        let at = &mut self.heads[to];
        let theirs = at.id;
        match &mut at.role {
            Role::Off => (None, false),
            Role::InCharge(it) => {
                let view = it.manager.heads_view.lock().unwrap().clone();
                let ours = view.list.as_ref().is_some_and(|list| list.is_head(me));
                if refused || !ours {
                    return (view.list, false);
                }
                if term > view.term {
                    let why = "it has seen a later term".to_string();
                    it.manager.handle(Event::HigherTerm { term, why });
                    return (view.list, false);
                }
                (view.list, true)
            }
            Role::Follows(it) => {
                if refused {
                    return (it.known.snapshot().list, false);
                }
                let _ = it.known.update(|heads| (heads.saw_term(term), ()));
                let state = it.known.snapshot();
                let ours = state.list.as_ref().is_some_and(|list| list.is_head(me));
                it.other_is_back |= state.is_active(theirs) && ours;
                (state.list, false)
            }
        }
    }

    fn connection(&mut self, to: usize, id: Uuid, name: String, is_head: bool) -> Line {
        let (outbound, inbox) = mpsc::channel(LINK_QUEUE);
        self.links += 1;
        let link = LinkId(self.links);
        self.heads[to].manager().handle(Event::Connected {
            node_id: id,
            link,
            name,
            accepts_jobs: false,
            is_head,
            outbound,
        });
        Line {
            to,
            link,
            inbox,
            unread: VecDeque::new(),
            said: VecDeque::new(),
            closed: false,
        }
    }

    /// A head that is not in charge connects to the head `to`.
    fn follow(&mut self, head: usize, to: usize) {
        let term = self.heads[head].follows().known.snapshot().term;
        let (list, let_in) = self.greets(head, term, to);
        let learned = Learned {
            lists: list.into_iter().collect(),
            head: Some(self.heads[to].id),
            forget: None,
        };
        let id = self.heads[head].id;
        let name = self.heads[head].name.to_string();
        self.heads[head].follows().known.learn(&addr(to), learned);
        if let_in {
            let mut line = self.connection(to, id, name, true);
            let it = self.heads[head].follows();
            line.said.extend(it.replica.inventory());
            it.line = Some(line);
            it.without = 0;
        }
    }

    /// The connection of this standby is over.
    fn unfollows(&mut self, head: usize) {
        let id = self.heads[head].id;
        if let Some(line) = self.heads[head].follows().line.take() {
            self.gone.push((line.to, id, line.link));
        }
    }

    /// It looks at some of what it was sent: the questions whether it follows,
    /// or what it is to keep. The one does not wait for the other.
    fn copies(&mut self, head: usize, many: usize) {
        let id_of: Vec<Uuid> = self.heads.iter().map(|place| place.id).collect();
        let questions = self.dice.one_in(2);
        let it = self.heads[head].follows();
        let Some(line) = &mut it.line else { return };
        let is_question = |message: &Message| matches!(message, Message::HeadList(_));
        let any = line.unread.iter().any(is_question);
        let of_this = |message: &Message| is_question(message) == (questions && any);
        let (now, later): (Vec<_>, Vec<_>) = line.unread.drain(..).partition(of_this);
        let mut now = VecDeque::from(now);
        let rest = now.split_off(many.min(now.len()));
        line.unread.extend(rest.into_iter().chain(later));
        if questions && any {
            for message in now {
                let Message::HeadList(list) = message else {
                    continue;
                };
                let ack = it
                    .known
                    .take_list(list, Some(id_of[line.to]), &addr(line.to));
                line.said.push_back(ack);
            }
            return;
        }
        let known = &it.known;
        let kept = it.replica.apply(now.into(), &mut |list| known.follow(list));
        let kept_all = kept.is_ok();
        match kept {
            Ok(answers) => line.said.extend(answers),
            // It asks for a new copy.
            Err(_) => {
                self.unfollows(head);
                let dir = self.heads[head].dir.path().to_path_buf();
                self.heads[head].follows().replica = Replica::open(&dir).unwrap();
            }
        }
        if kept_all {
            self.heads[head].look_who_is_out();
        }
    }

    /// It takes all that it is sent, and all it answers arrives, until nothing
    /// more comes.
    fn copies_all(&mut self, head: usize) {
        for _ in 0..200 {
            let Role::Follows(it) = &mut self.heads[head].role else {
                return;
            };
            let Some(line) = &mut it.line else { return };
            line.arrive();
            if line.closed || (line.unread.is_empty() && line.said.is_empty()) {
                return;
            }
            if !line.unread.is_empty() {
                self.copies(head, usize::MAX);
            }
            self.says_all(head);
        }
    }

    fn says_all(&mut self, head: usize) {
        while self.heads[head]
            .follower()
            .and_then(|it| it.line.as_ref())
            .is_some_and(|line| !line.said.is_empty())
        {
            self.says_so(head);
        }
    }

    fn says_so(&mut self, head: usize) {
        let node_id = self.heads[head].id;
        let Some(line) = &mut self.heads[head].follows().line else {
            return;
        };
        let (to, link) = (line.to, line.link);
        if let Some(message) = line.said.pop_front() {
            self.heads[to].manager().handle(Event::FromNode {
                node_id,
                link,
                message,
            });
        }
    }

    /// As `watch_other_heads` in `agent`.
    fn looks(&mut self, head: usize, at: usize) {
        let view = self.heads[head].in_charge().map(|it| {
            let view = it.manager.heads_view.lock().unwrap();
            view.clone()
        });
        let Some(view) = view.filter(|view| view.standby.is_none() && view.list.is_some()) else {
            return;
        };
        let mut known = HeadState {
            term: view.term,
            list: view.list,
            ..HeadState::default()
        };
        if let (Some(list), _) = self.greets(head, view.term, at) {
            let _ = known.take_list(list);
        }
        if known.term > view.term {
            let why = "another head is in a later term".to_string();
            let term = known.term;
            let manager = self.heads[head].manager();
            manager.handle(Event::HigherTerm { term, why });
        }
    }

    fn sees_who_is_shut_out(&mut self, head: usize) {
        let now = self.heads[head].out.clone();
        let Role::InCharge(it) = &mut self.heads[head].role else {
            return;
        };
        let before = std::mem::replace(&mut it.shut_out, now.clone());
        for node_id in now.difference(&before).copied() {
            it.manager.handle(Event::Revoked { node_id });
        }
    }

    /// `clusterd join --standby`, on the head in charge: `other` is to be its
    /// standby.
    fn adds(&mut self, head: usize, other: usize) {
        let entry = |place: &Place, at: usize| HeadEntry {
            node_id: place.id,
            name: place.name.to_string(),
            addrs: vec![addr(at)],
            eligible: false,
        };
        let (reply, answer) = oneshot::channel();
        let own = entry(&self.heads[head], head);
        let standby = entry(&self.heads[other], other);
        self.heads[head].manager().handle(Event::AddHead {
            own,
            standby,
            reply,
        });
        self.adding = Some((other, answer));
    }

    /// The new standby is told, and has its first list.
    fn is_added(&mut self) {
        let Some((other, mut answer)) = self.adding.take() else {
            return;
        };
        match answer.try_recv() {
            Err(oneshot::error::TryRecvError::Empty) => self.adding = Some((other, answer)),
            Ok(Ok(list)) => {
                let first = HeadState {
                    term: list.term,
                    list: Some(list),
                    ..HeadState::default()
                };
                // Somebody sees to it that there is room for that.
                self.makes_room(other);
                first.save(self.heads[other].dir.path()).unwrap();
                self.heads[other].joined = true;
            }
            _ => {}
        }
    }

    // -----------------------------------------------------------------
    // Elections
    // -----------------------------------------------------------------

    /// Those who would vote for this head, and count.
    fn voters(&self, head: usize, list: &HeadList) -> Vec<(usize, u64)> {
        let counts = |(worker, _): &(usize, u64)| list.is_member(self.workers[*worker].id);
        let it = self.heads[head].follower();
        let voters = it.into_iter().flat_map(|it| it.voters.iter());
        voters.map(|(w, term)| (*w, *term)).filter(counts).collect()
    }

    fn may_stand(&self, head: usize) -> bool {
        let place = &self.heads[head];
        let Some(it) = place.follower() else {
            return false;
        };
        let state = it.known.snapshot();
        let list = state.list.as_ref().expect("a standby has a list");
        it.line.is_none()
            && it.poll.is_none()
            && state.may_take_over(place.id)
            && self.voters(head, list).len() + 1 >= list.majority()
    }

    fn stands(&mut self, head: usize) {
        let list = self.heads[head].follows().known.snapshot().list.unwrap();
        let voters = self.voters(head, &list);
        let me = self.heads[head].id;
        let it = self.heads[head].follows();
        let term = it.next_term(it.stood_in, voters.into_iter().map(|(_, seen)| seen));
        let stands = it.known.can_write().and_then(|()| {
            // It has lost the head in charge.
            it.known.stand(me, term, Duration::ZERO)
        });
        if stands.is_ok_and(|stands| stands) {
            it.stood_in = term;
            it.poll = Some(Poll {
                term,
                list,
                granted: BTreeSet::new(),
                denied: BTreeSet::new(),
            });
        }
    }

    /// Whether the vote is won, and whether it is over.
    fn poll(&self, head: usize) -> Option<(bool, bool)> {
        let place = &self.heads[head];
        let it = place.follower()?;
        let poll = it.poll.as_ref()?;
        let won_with = |more: usize| 1 + poll.granted.len() + more >= poll.list.majority();
        let here = self.voters(head, &poll.list).into_iter();
        let here = here.filter(|(w, _)| !poll.granted.contains(w) && !poll.denied.contains(w));
        let overtaken = it.known.snapshot().term >= poll.term;
        let is_over = overtaken || it.line.is_some() || it.other_is_back;
        let won = won_with(0);
        Some((won, won || !won_with(here.count()) || is_over))
    }

    fn counts_votes(&mut self, head: usize) {
        let Some((won, _)) = self.poll(head) else {
            return;
        };
        let me = self.heads[head].id;
        let it = self.heads[head].follows();
        let poll = it.poll.take().unwrap();
        if won {
            let mut list = poll.list;
            (list.term, list.version, list.active) = (poll.term, 1, me);
            for head in &mut list.heads {
                head.eligible = false;
            }
            // Not if it has heard from the head in charge meanwhile.
            let silence = match it.line {
                Some(_) => Duration::MAX,
                None => Duration::ZERO,
            };
            if it.known.win(list, silence).is_ok_and(|won| won) {
                self.takes_role(head, false, true, false);
            }
            return;
        }
        for worker in poll.denied {
            if matches!(self.workers[worker].at, At::Votes { with, .. } if with == head) {
                self.goes(worker);
            }
        }
    }

    // -----------------------------------------------------------------
    // Workers
    // -----------------------------------------------------------------

    /// It is not connected any more to whichever head it was.
    fn goes(&mut self, worker: usize) {
        let id = self.workers[worker].id;
        match std::mem::replace(&mut self.workers[worker].at, At::Nowhere) {
            At::Connected(line) => self.gone.push((line.to, id, line.link)),
            At::Votes { with, .. } => {
                if let Role::Follows(it) = &mut self.heads[with].role {
                    it.voters.remove(&worker);
                }
            }
            At::Nowhere | At::Asks { .. } => {}
        }
    }

    fn learns(&self, worker: usize, from: usize, shown: Option<HeadList>, forget: Option<u64>) {
        let learned = Learned {
            lists: shown.into_iter().collect(),
            head: Some(self.heads[from].id),
            forget,
        };
        if let Some(known) = &self.workers[worker].known {
            known.learn(&addr(from), learned);
        }
    }

    /// The worker says `Hello` to that head, and that it has `lost` the one in
    /// charge if it has.
    fn connects(&mut self, worker: usize, to: usize, lost: bool) {
        let (id, name) = (self.workers[worker].id, self.workers[worker].name.clone());
        let Some(known) = &self.workers[worker].known else {
            return;
        };
        let hello = known.snapshot().hello(lost);
        let refused = self.heads[to].out.contains(&id);
        let theirs = self.heads[to].id;
        self.workers[worker].joined.get_or_insert(to);
        match &mut self.heads[to].role {
            Role::Off => {}
            Role::InCharge(it) => {
                let view = it.manager.heads_view.lock().unwrap().clone();
                let shown = view.list.clone();
                if refused {
                    return self.learns(worker, to, shown, None);
                }
                if let Some(shown) = view.list.filter(|_| hello.term > view.term) {
                    let (reply, answer) = oneshot::channel();
                    it.manager.handle(Event::Claimed {
                        node_id: id,
                        who: name,
                        term: hello.term,
                        reply,
                    });
                    self.workers[worker].at = At::Asks {
                        to,
                        said: hello.term,
                        shown,
                        answer,
                    };
                    return;
                }
                self.learns(worker, to, shown, None);
                self.is_let_in(worker, to);
            }
            Role::Follows(it) => {
                let state = it.known.snapshot();
                let shown = state.list.clone();
                if refused {
                    return self.learns(worker, to, shown, None);
                }
                let counts = state.list.as_ref().is_some_and(|list| list.is_member(id));
                let wanted = lost && counts && state.may_take_over(theirs) && it.line.is_none();
                let term = it.next_term(0, std::iter::once(hello.term));
                self.learns(worker, to, shown.clone(), None);
                if !wanted {
                    return;
                }
                let known = self.workers[worker].known.as_ref().unwrap();
                let answer = known.vote(term, theirs, shown.as_ref(), lost, true);
                if matches!(answer, Message::Vote { granted: true, .. }) {
                    let it = self.heads[to].follows();
                    it.voters.insert(worker, hello.term);
                    self.workers[worker].at = At::Votes {
                        with: to,
                        shown,
                        asked: 0,
                        says: VecDeque::new(),
                    };
                }
            }
        }
    }

    fn is_let_in(&mut self, worker: usize, to: usize) {
        // It is cut short now and then: the head never hears that it was.
        if self.dice.one_in(20) {
            self.workers[worker].at = At::Nowhere;
            return;
        }
        let (id, name) = (self.workers[worker].id, self.workers[worker].name.clone());
        let line = self.connection(to, id, name, false);
        self.workers[worker].at = At::Connected(line);
        self.workers[worker].without = 0;
    }

    fn is_answered(&mut self, worker: usize) {
        let At::Asks { answer, .. } = &mut self.workers[worker].at else {
            return;
        };
        let answered = answer.try_recv();
        if matches!(answered, Err(oneshot::error::TryRecvError::Empty)) {
            return;
        }
        let at = std::mem::replace(&mut self.workers[worker].at, At::Nowhere);
        let At::Asks {
            to, said, shown, ..
        } = at
        else {
            unreachable!()
        };
        match answered {
            Ok(true) => {
                self.learns(worker, to, Some(shown), Some(said));
                self.is_let_in(worker, to);
            }
            Ok(false) => self.learns(worker, to, Some(shown), None),
            Err(_) => {}
        }
    }

    /// The head that it has named a later term to finds out about that.
    fn waits_for_the_answer(&mut self, worker: usize) {
        for _ in 0..3 {
            let At::Asks { to, .. } = &self.workers[worker].at else {
                return;
            };
            let to = *to;
            pass(self.heads[to].manager(), Duration::from_secs(1));
            self.is_answered(worker);
        }
    }

    fn hears(&mut self, worker: usize) {
        let ids: Vec<Uuid> = self.heads.iter().map(|place| place.id).collect();
        let it = &mut self.workers[worker];
        let (Some(known), At::Connected(line)) = (&it.known, &mut it.at) else {
            return;
        };
        match line.unread.pop_front() {
            Some(Message::HeadList(list)) => {
                let ack = known.take_list(list, Some(ids[line.to]), &addr(line.to));
                line.said.push_back(ack);
            }
            Some(_) => {}
            None => self.goes(worker),
        }
    }

    fn is_heard(&mut self, worker: usize) {
        let it = &mut self.workers[worker];
        let node_id = it.id;
        let At::Connected(line) = &mut it.at else {
            return;
        };
        let (to, link) = (line.to, line.link);
        if let Some(message) = line.said.pop_front() {
            self.heads[to].manager().handle(Event::FromNode {
                node_id,
                link,
                message,
            });
        }
    }

    /// It hears all that it is sent, and is heard, until nothing more comes.
    fn is_up_to_date(&mut self, worker: usize) {
        for _ in 0..200 {
            let At::Connected(line) = &mut self.workers[worker].at else {
                return;
            };
            line.arrive();
            if line.closed || (line.unread.is_empty() && line.said.is_empty()) {
                return;
            }
            if !line.unread.is_empty() {
                self.hears(worker);
            }
            self.is_heard(worker);
        }
    }

    /// The term in which this worker is asked for its vote, if it is.
    fn is_asked(&self, worker: usize) -> Option<u64> {
        let At::Votes { with, asked, .. } = &self.workers[worker].at else {
            return None;
        };
        let poll = self.heads[*with].follower()?.poll.as_ref()?;
        (poll.term != *asked).then_some(poll.term)
    }

    fn votes(&mut self, worker: usize) {
        let Some(term) = self.is_asked(worker) else {
            return;
        };
        let ids: Vec<Uuid> = self.heads.iter().map(|place| place.id).collect();
        let it = &mut self.workers[worker];
        let (
            Some(known),
            At::Votes {
                with,
                shown,
                asked,
                says,
            },
        ) = (&it.known, &mut it.at)
        else {
            return;
        };
        let answer = known.vote(term, ids[*with], shown.as_ref(), true, false);
        *asked = term;
        says.push_back((term, matches!(answer, Message::Vote { granted: true, .. })));
    }

    fn is_counted(&mut self, worker: usize) {
        let id = self.workers[worker].id;
        let At::Votes { with, says, .. } = &mut self.workers[worker].at else {
            return;
        };
        let (with, said) = (*with, says.pop_front());
        let poll = self.heads[with].follows().poll.as_mut();
        if let (Some((term, granted)), Some(poll)) = (said, poll) {
            if term == poll.term && poll.list.is_member(id) {
                let answers = if granted {
                    &mut poll.granted
                } else {
                    &mut poll.denied
                };
                answers.insert(worker);
            }
        }
    }

    // -----------------------------------------------------------------
    // Steps
    // -----------------------------------------------------------------

    /// What any of the machines may do next.
    fn by_themselves(&mut self) -> Vec<Step> {
        let mut steps = Vec::new();
        self.arrives();
        let there: Vec<usize> = (0..self.heads.len())
            .filter(|head| self.heads[*head].there())
            .collect();
        for (worker, it) in self.workers.iter().enumerate() {
            if it.known.is_none() {
                continue;
            }
            match &it.at {
                At::Nowhere => {
                    for &to in &there {
                        let in_charge = self.heads[to].in_charge().is_some();
                        // It is joined to a head in charge.
                        if in_charge || it.joined.is_some() {
                            let lost = !in_charge;
                            steps.push(Step::Connects { worker, to, lost });
                        }
                    }
                }
                At::Asks { .. } => {
                    steps.push(Step::IsAnswered { worker });
                    steps.push(Step::GivesUp { worker });
                }
                At::Connected(line) => {
                    if !line.unread.is_empty() || line.closed {
                        steps.push(Step::Hears { worker });
                    }
                    if !line.said.is_empty() {
                        steps.push(Step::IsHeard { worker });
                    }
                }
                At::Votes { says, asked, .. } => {
                    if self.is_asked(worker).is_some() {
                        steps.extend([Step::Votes { worker }; 2]);
                    }
                    if !says.is_empty() {
                        steps.extend([Step::IsCounted { worker }; 2]);
                    }
                    if *asked > 0 {
                        // Whoever has voted is not kept for long.
                        steps.push(Step::GivesUp { worker });
                    }
                }
            }
        }
        for head in 0..self.heads.len() {
            let place = &self.heads[head];
            let others = self.within_reach(head).into_iter();
            match &place.role {
                Role::Off => {}
                Role::InCharge(it) => {
                    if it.manager.step_down.borrow().is_some() {
                        steps.extend([Step::StepsDown { head }; 2]);
                    }
                    if place.out != it.shut_out {
                        steps.push(Step::SeesWhoIsShutOut { head });
                    }
                    let times = if self.acts(head) { 1 } else { self.mood.slow };
                    steps.extend(vec![Step::TimePasses { head, seconds: 1 }; times]);
                    steps.extend(vec![Step::TimePasses { head, seconds: 6 }; times]);
                    steps.push(Step::AcceptsJob { head });
                    steps.extend(others.map(|at| Step::Looks { head, at }));
                }
                Role::Follows(it) => {
                    match &it.line {
                        None => steps.extend(others.map(|to| Step::Follows { head, to })),
                        Some(line) => {
                            if !line.unread.is_empty() || line.closed {
                                steps.extend([Step::Copies { head }; 2]);
                            }
                            if !line.said.is_empty() {
                                steps.extend([Step::SaysSo { head }; 2]);
                            }
                        }
                    }
                    if self.may_stand(head) {
                        steps.extend([Step::Stands { head }; 3]);
                    }
                    if self.poll(head).is_some_and(|(_, is_over)| is_over) {
                        steps.extend([Step::CountsVotes { head }; 3]);
                    }
                    if it.was_in_charge(place.id) && it.line.is_none() {
                        steps.push(Step::IsInChargeAgain { head });
                    }
                }
            }
        }
        steps.extend((0..self.gone.len()).map(|gone| Step::Notices { gone }));
        steps
    }

    /// What may go wrong next, or be wanted by somebody.
    fn by_others(&mut self) -> Vec<Step> {
        let mut kind = self.dice.below(self.mood.of.iter().sum());
        let of = self.mood.of.iter().position(|many| {
            let it = kind < *many;
            kind = kind.saturating_sub(*many);
            it
        });
        match of {
            Some(0) => self.trouble_with_workers(),
            Some(1) => self.trouble_with_heads(),
            Some(2) => self.some_are_shut_out(),
            _ => self.trouble_with_disks(),
        }
    }

    fn trouble_with_workers(&self) -> Vec<Step> {
        let mut steps = Vec::new();
        for (worker, it) in self.workers.iter().enumerate() {
            if it.known.is_none() {
                steps.extend([Step::WorkerIsBack { worker }; 2]);
            } else if it.joined.is_some() {
                steps.push(Step::WorkerIsLost { worker });
                if !matches!(it.at, At::Nowhere) {
                    steps.push(Step::LosesConnection { worker });
                }
            }
        }
        steps
    }

    fn trouble_with_heads(&mut self) -> Vec<Step> {
        let mut steps = Vec::new();
        for (head, place) in self.heads.iter().enumerate() {
            if matches!(place.role, Role::Off) {
                if place.joined {
                    steps.push(Step::Starts { head, asks: true });
                    steps.push(Step::Starts { head, asks: false });
                }
                continue;
            }
            steps.push(Step::Stops { head });
            steps.push(match place.cut_off {
                true => Step::IsInReach { head },
                false => Step::IsCutOff { head },
            });
            if place.follower().is_some_and(|it| it.line.is_some()) {
                steps.extend([Step::HeadsLoseConnection { head }; 2]);
            }
        }
        match self.apart {
            true if self.dice.one_in(self.mood.apart) => steps.push(Step::HeadsMeetAgain),
            true => {}
            false => steps.extend([Step::HeadsAreApart; 3]),
        }
        steps
    }

    fn some_are_shut_out(&self) -> Vec<Step> {
        let mut steps = Vec::new();
        for (by, place) in self.heads.iter().enumerate() {
            let Some(it) = place.in_charge() else {
                continue;
            };
            for (worker, machine) in self.workers.iter().enumerate() {
                if place.out.contains(&machine.id) {
                    steps.push(Step::IsLetIn { by, worker });
                } else if place.out.is_empty() && machine.joined.is_some() {
                    steps.push(Step::IsShutOut { by, worker });
                }
            }
            let replaces = self.mood.replaced && !self.heads[2].joined;
            if replaces && self.adding.is_none() && it.manager.ha.is_some() {
                steps.push(Step::StandbyIsReplaced { by });
            }
        }
        steps
    }

    fn trouble_with_disks(&self) -> Vec<Step> {
        let disks = self.full.iter().enumerate();
        disks
            .map(|(of, full)| match full {
                true => Step::DiskHasRoom { of },
                false => Step::DiskIsFull { of },
            })
            .collect()
    }

    /// Where the machine `of` writes down what it knows of the heads.
    fn dir_of(&self, of: usize) -> &std::path::Path {
        match self.heads.get(of) {
            Some(place) => place.dir.path(),
            None => self.workers[of - self.heads.len()].dir.path(),
        }
    }

    fn makes_room(&mut self, of: usize) {
        if std::mem::take(&mut self.full[of]) {
            refuse_writes(self.dir_of(of), false);
        }
    }

    /// What was sent arrives.
    fn arrives(&mut self) {
        for worker in &mut self.workers {
            if let At::Connected(line) = &mut worker.at {
                line.arrive();
            }
        }
        for place in &mut self.heads {
            if let Role::Follows(it) = &mut place.role {
                it.line.iter_mut().for_each(Line::arrive);
            }
        }
    }

    fn take(&mut self, step: Step) {
        // Mostly all that is said arrives before anything else happens.
        let whole = !self.dice.one_in(self.mood.piecemeal);
        match step {
            Step::Connects { worker, to, lost } => {
                self.connects(worker, to, lost);
                if whole {
                    self.waits_for_the_answer(worker);
                    self.is_up_to_date(worker);
                }
            }
            Step::IsAnswered { worker } => {
                self.is_answered(worker);
                if whole {
                    self.is_up_to_date(worker);
                }
            }
            Step::GivesUp { worker } | Step::LosesConnection { worker } => self.goes(worker),
            Step::Hears { worker } => {
                self.hears(worker);
                if whole {
                    self.is_up_to_date(worker);
                }
            }
            Step::IsHeard { worker } => self.is_heard(worker),
            Step::Votes { worker } => {
                self.votes(worker);
                if whole {
                    self.is_counted(worker);
                }
            }
            Step::IsCounted { worker } => self.is_counted(worker),
            Step::Follows { head, to } => {
                self.follow(head, to);
                if whole {
                    self.copies_all(head);
                }
            }
            Step::Copies { head } => {
                let line = self.heads[head].follows().line.as_ref();
                if line.is_some_and(|line| line.closed && line.unread.is_empty()) {
                    self.unfollows(head);
                    return;
                }
                if whole {
                    return self.copies_all(head);
                }
                let many = self.dice.below(12) + 1;
                self.copies(head, many);
                while !self.dice.one_in(4) {
                    self.says_so(head);
                }
            }
            Step::SaysSo { head } => self.says_so(head),
            Step::Looks { head, at } => self.looks(head, at),
            Step::Notices { gone } => {
                let (head, node_id, link) = self.gone.remove(gone);
                if let Role::InCharge(it) = &mut self.heads[head].role {
                    it.manager.handle(Event::Disconnected {
                        node_id,
                        link,
                        last_heard: None,
                    });
                }
            }
            Step::TimePasses { head, seconds } => {
                for _ in 0..seconds {
                    pass(self.heads[head].manager(), Duration::from_secs(1));
                }
            }
            Step::SeesWhoIsShutOut { head } => self.sees_who_is_shut_out(head),
            Step::Stands { head } => self.stands(head),
            Step::CountsVotes { head } => self.counts_votes(head),
            Step::IsInChargeAgain { head } => {
                let asks = !self.dice.one_in(3);
                self.takes_role(head, false, false, asks);
            }
            Step::StepsDown { head } => {
                let why = self.heads[head].manager().step_down.borrow().clone();
                let stand = why.is_some_and(|why| why.to_stand);
                let asks = !self.dice.one_in(3);
                self.takes_role(head, stand, false, asks);
            }
            Step::AcceptsJob { head } => {
                let (reply, answer) = oneshot::channel();
                self.heads[head].manager().handle(Event::Submit {
                    submission: submission(spec(&["./sim"])),
                    wait: true,
                    reply,
                });
                self.asked.push((head, answer));
            }
            Step::WorkerIsLost { worker } => {
                self.goes(worker);
                self.workers[worker].known = None;
            }
            Step::WorkerIsBack { worker } => {
                let it = &mut self.workers[worker];
                it.known = Some(Known::load(it.dir.path(), SlowDisk::default()).unwrap());
                it.without = 0;
            }
            Step::HeadsLoseConnection { head } => self.unfollows(head),
            Step::HeadsAreApart => {
                self.apart = true;
                for head in 0..self.heads.len() {
                    if self.heads[head].follower().is_some() {
                        self.unfollows(head);
                    }
                }
            }
            Step::HeadsMeetAgain => self.apart = false,
            Step::Stops { head } => self.leaves(head),
            Step::Starts { head, asks } => self.takes_role(head, false, false, asks),
            Step::IsCutOff { head } => {
                self.drops_lines(head);
                self.heads[head].cut_off = true;
            }
            Step::IsInReach { head } => self.heads[head].cut_off = false,
            Step::IsShutOut { by, worker } => {
                let path = crate::config::revoked_path(self.heads[by].dir.path());
                let it = &self.workers[worker];
                revocation::revoke(&path, it.id, &it.name).unwrap();
                self.heads[by].look_who_is_out();
            }
            Step::IsLetIn { by, worker } => {
                let path = crate::config::revoked_path(self.heads[by].dir.path());
                revocation::unrevoke(&path, self.workers[worker].id).unwrap();
                self.heads[by].look_who_is_out();
            }
            Step::StandbyIsReplaced { by } => {
                let path = crate::config::revoked_path(self.heads[by].dir.path());
                let ha = self.heads[by]
                    .in_charge()
                    .and_then(|it| it.manager.ha.as_ref());
                let standbys: Vec<Uuid> = ha.map_or(Vec::new(), |ha| {
                    ha.list().standbys().map(|head| head.node_id).collect()
                });
                for id in standbys {
                    revocation::revoke(&path, id, "the standby").unwrap();
                }
                self.heads[by].look_who_is_out();
                self.adds(by, 2);
            }
            Step::DiskIsFull { of } => {
                refuse_writes(self.dir_of(of), true);
                self.full[of] = true;
            }
            Step::DiskHasRoom { of } => self.makes_room(of),
        }
    }

    /// Takes a step and looks whether all is as it must be.
    fn goes_on(&mut self, step: Step) -> Result<(), String> {
        self.take(step);
        self.is_added();
        let looks = self.shown();
        if looks != self.looked {
            self.in_vain.clear();
        }
        self.in_vain.push(step);
        self.told.push(format!("{step:?}\n      {looks}"));
        self.looked = looks;
        self.check()
    }

    /// Whether that was tried, for nothing, and there is no reason to again.
    fn is_in_vain(&self, step: &Step) -> bool {
        let times = match step {
            Step::Connects { .. }
            | Step::GivesUp { .. }
            | Step::Follows { .. }
            | Step::Looks { .. }
            | Step::AcceptsJob { .. }
            | Step::Stands { .. } => 1,
            Step::TimePasses { .. } => 3,
            _ => return false,
        };
        self.in_vain.iter().filter(|tried| *tried == step).count() >= times
    }

    /// The whole of it: what happens as chance has it, and what comes of that.
    /// Returns what [`Self::comes_right`] does, for the end of it.
    fn runs(&mut self, drawn: &Drawn, been: &Mutex<Been>) -> Result<Option<usize>, String> {
        self.comes_right()?;
        self.told.push(format!("in step: {}", self.shown()));
        let mut so_far = Drawn::new();
        for (n, &(seed, steps)) in drawn.iter().enumerate() {
            if n > 0 {
                self.dice = Dice::new(seed);
            }
            so_far.push((seed, 0));
            for _ in 0..steps {
                self.one_step()?;
                so_far.last_mut().unwrap().1 += 1;
                let situation = self.situation();
                been.lock().unwrap().note(situation, &so_far);
            }
        }
        self.told
            .push("from here on nothing goes wrong".to_string());
        for of in 0..self.full.len() {
            self.makes_room(of);
        }
        self.apart = false;
        for place in &mut self.heads {
            place.cut_off = false;
        }
        for worker in 0..self.workers.len() {
            if self.workers[worker].known.is_none() {
                self.goes_on(Step::WorkerIsBack { worker })?;
            }
        }
        self.comes_right()
    }

    fn one_step(&mut self) -> Result<(), String> {
        let steps = match self.dice.one_in(self.mood.trouble) {
            true => self.by_others(),
            false => self.by_themselves(),
        };
        let steps: Vec<Step> = steps
            .into_iter()
            .filter(|step| !self.is_in_vain(step))
            .collect();
        if steps.is_empty() {
            return Ok(());
        }
        let step = steps[self.dice.below(steps.len())];
        self.goes_on(step)
    }

    /// What situation this is, as far as who may be in charge is concerned:
    /// much the same whichever machines they are, and in whichever terms.
    fn situation(&self) -> String {
        let mut terms = BTreeSet::new();
        let states: Vec<Option<HeadState>> = self
            .heads
            .iter()
            .map(|place| match &place.role {
                Role::Off => None,
                Role::InCharge(it) => it.manager.ha.as_ref().map(|ha| ha.state.clone()),
                Role::Follows(it) => Some(it.known.snapshot()),
            })
            .collect();
        terms.extend(states.iter().flatten().map(|state| state.term));
        let rank = |term: u64| terms.iter().filter(|other| **other < term).count();
        let mut situation = String::new();
        for (head, state) in states.iter().enumerate() {
            let place = &self.heads[head];
            let Some(state) = state else {
                situation.push_str(if place.joined { "off " } else { "" });
                continue;
            };
            let what = match &place.role {
                Role::InCharge(_) if self.acts(head) => "acts",
                Role::InCharge(_) => "waits",
                Role::Follows(it) => match (&it.poll, &it.line) {
                    (Some(_), _) => "polls",
                    (_, Some(_)) => "follows",
                    (None, None) => "looks",
                },
                Role::Off => unreachable!(),
            };
            let members = |list: &HeadList| list.members.len();
            situation.push_str(&format!(
                "{what} t{} {} {:?} {:?} {} ",
                rank(state.term),
                state.list.as_ref().map_or(0, members),
                state.proposed.as_ref().map(members),
                state.witness_lists.iter().map(members).collect::<Vec<_>>(),
                state.is_active(place.id),
            ));
        }
        situation
    }

    // -----------------------------------------------------------------
    // When all is well
    // -----------------------------------------------------------------

    /// Everything goes on as it does when all machines are there, second by
    /// second, until the cluster is in order: after how many that is so. `None`
    /// if it waits for somebody, since [`Self::too_few_are_left`].
    fn comes_right(&mut self) -> Result<Option<usize>, String> {
        let mut before = String::new();
        for second in 0..IN_ORDER_WITHIN {
            self.a_second_passes(second)?;
            let shown = self.shown();
            if shown != before {
                self.told.push(format!("{second} s: {shown}"));
                before = shown;
            }
            if self.is_in_order() {
                return self.has_everything().map(|()| Some(second));
            }
        }
        match self.too_few_are_left() {
            true => Ok(None),
            false => Err("the cluster is not in order".to_string()),
        }
    }

    fn is_in_order(&self) -> bool {
        let acting: Vec<usize> = (0..self.heads.len()).filter(|h| self.acts(*h)).collect();
        let [head] = acting[..] else {
            return false;
        };
        let place = &self.heads[head];
        let manager = &place.in_charge().unwrap().manager;
        let Some(ha) = &manager.ha else {
            return false;
        };
        let shut_out = &place.out;
        let list = ha.list();
        let is_member = |worker: &Worker| {
            let counts = list.is_member(worker.id) && manager.links.contains_key(&worker.id);
            counts || shut_out.contains(&worker.id) || worker.joined.is_none()
        };
        let mut standbys = list.standbys().filter(|it| !shut_out.contains(&it.node_id));
        self.adding.is_none()
            && ha.state.proposed.is_none()
            && standbys.all(|standby| standby.eligible)
            && list.members.iter().all(|member| !shut_out.contains(member))
            && self.workers.iter().all(is_member)
    }

    /// Whether so many were shut out by a head in charge, before it was certain
    /// that no other had taken over, that there is no majority any more: neither
    /// the other head is left to say so, nor enough of the workers. Whoever did
    /// that has to let one of them in again.
    fn too_few_are_left(&self) -> bool {
        self.heads.iter().any(|place| {
            let Some(ha) = place.in_charge().and_then(|it| it.manager.ha.as_ref()) else {
                return false;
            };
            let out = &place.out;
            let lists = match ha.state.witness_lists.as_slice() {
                [] => std::slice::from_ref(ha.list()),
                lists => lists,
            };
            let left = |list: &HeadList| list.members.iter().filter(|id| !out.contains(id)).count();
            let too_few = lists.iter().any(|list| 1 + left(list) < list.majority());
            let mut others = lists.iter().flat_map(HeadList::voteable);
            too_few && !ha.state.witnessed && others.any(|head| out.contains(&head))
        })
    }

    /// The head that is in charge in the end has all that was accepted, and
    /// accepts more.
    fn has_everything(&mut self) -> Result<(), String> {
        let head = (0..self.heads.len()).find(|head| self.acts(*head)).unwrap();
        let store = &self.heads[head].in_charge().unwrap().manager.store;
        let has = |id: &Uuid| store.by_id(*id).unwrap().is_some();
        if !self.accepted.iter().all(has) {
            return Err(format!("{} lacks an accepted job", self.heads[head].name));
        }
        let before = self.accepted.len();
        self.goes_on(Step::AcceptsJob { head })?;
        self.settles()?;
        match self.accepted.len() > before {
            true => Ok(()),
            false => Err("no job is accepted, though all is well".to_string()),
        }
    }

    /// Whatever was said arrives, and is answered, until nothing is left.
    fn settles(&mut self) -> Result<(), String> {
        for _ in 0..10_000 {
            let steps = self.by_themselves();
            let quiet = |step: &Step| {
                matches!(
                    step,
                    Step::Connects { .. }
                        | Step::GivesUp { .. }
                        | Step::Follows { .. }
                        | Step::Looks { .. }
                        | Step::TimePasses { .. }
                        | Step::Stands { .. }
                        | Step::IsInChargeAgain { .. }
                        | Step::AcceptsJob { .. }
                )
            };
            let waits = |step: &Step| match step {
                Step::IsAnswered { worker } => match &self.workers[*worker].at {
                    // Not yet.
                    At::Asks { to, .. } => {
                        let ha = self.heads[*to].in_charge().unwrap().manager.ha.as_ref();
                        ha.is_some_and(|ha| {
                            let asks = |g: &Gated| matches!(g.needs, Needs::Follows(_));
                            ha.gated.iter().any(asks)
                        })
                    }
                    _ => false,
                },
                _ => false,
            };
            let next = steps
                .iter()
                .copied()
                .find(|step| !quiet(step) && !waits(step));
            let Some(step) = next else {
                return Ok(());
            };
            self.take(step);
            self.is_added();
            self.check()?;
        }
        Err("what is said never comes to an end".to_string())
    }

    fn a_second_passes(&mut self, second: usize) -> Result<(), String> {
        for head in 0..self.heads.len() {
            if self.heads[head].in_charge().is_some() {
                self.take(Step::TimePasses { head, seconds: 1 });
                self.check()?;
            }
        }
        for head in 0..self.heads.len() {
            if self.heads[head].joined && matches!(self.heads[head].role, Role::Off) {
                self.takes_role(head, false, false, true);
            }
        }
        self.settles()?;
        for worker in 0..self.workers.len() {
            let it = &mut self.workers[worker];
            match it.at {
                At::Connected(_) => it.without = 0,
                _ => it.without += 1,
            }
            let lost = it.without >= LOST_AFTER;
            // One that came to vote goes on after a while.
            if matches!(it.at, At::Votes { .. }) && second.is_multiple_of(10) {
                self.goes(worker);
            }
            let it = &self.workers[worker];
            if !matches!(it.at, At::Nowhere) {
                continue;
            }
            let fallback = match it.joined {
                Some(head) => head,
                None => match (0..self.heads.len()).find(|head| self.acts(*head)) {
                    Some(head) => head,
                    None => continue,
                },
            };
            let known = it.known.as_ref().unwrap();
            for target in known.targets(Some(&addr(fallback)), lost) {
                let to = (0..self.heads.len()).find(|head| addr(*head) == target.addr);
                self.connects(worker, to.expect("one of the heads"), lost);
                self.settles()?;
                if !matches!(self.workers[worker].at, At::Nowhere) {
                    break;
                }
            }
        }
        for head in 0..self.heads.len() {
            let me = self.heads[head].id;
            if let Role::Follows(it) = &mut self.heads[head].role {
                it.without = if it.line.is_some() { 0 } else { it.without + 1 };
                let without = it.without;
                let was_in_charge = it.was_in_charge(me);
                let back = it.other_is_back;
                if was_in_charge && (back || without >= STANDS_FOR) {
                    self.take(Step::IsInChargeAgain { head });
                    self.takes_role(head, false, false, true);
                } else if self.may_stand(head) && without >= LOST_AFTER {
                    self.take(Step::Stands { head });
                    self.settles()?;
                }
            }
            if let Role::Follows(it) = &self.heads[head].role {
                if it.line.is_none() && it.poll.is_none() {
                    let state = it.known.snapshot();
                    let active = state.active();
                    let mut others = self.others(head, &state);
                    others.sort_by_key(|other| Some(self.heads[*other].id) != active);
                    for to in others {
                        let connects = self.heads[head].follower();
                        if connects.is_some_and(|it| it.line.is_none()) {
                            self.follow(head, to);
                            self.settles()?;
                        }
                    }
                }
            } else if second.is_multiple_of(5) {
                let it = self.heads[head].in_charge();
                let list = it.and_then(|it| it.manager.ha.as_ref().map(|ha| ha.state.clone()));
                for at in list.map_or(Vec::new(), |state| self.others(head, &state)) {
                    if self.heads[head].in_charge().is_some() {
                        self.looks(head, at);
                        self.settles()?;
                    }
                }
            }
        }
        self.settles()
    }

    // -----------------------------------------------------------------
    // To be read
    // -----------------------------------------------------------------

    fn shown(&self) -> String {
        let name_of = |id: Uuid| {
            let head = self.heads.iter().position(|place| place.id == id);
            let worker = self.workers.iter().position(|worker| worker.id == id);
            match (head, worker) {
                (Some(head), _) => format!("h{}", head + 1),
                (_, Some(worker)) => format!("{}", worker + 1),
                _ => "?".to_string(),
            }
        };
        let list = |list: &Option<HeadList>| {
            let Some(list) = list else {
                return "none".to_string();
            };
            let mut members: Vec<String> = list.members.iter().map(|id| name_of(*id)).collect();
            members.sort();
            let heads = list.heads.iter().map(|head| {
                let eligible = if head.eligible { "+" } else { "" };
                format!("{}{eligible}", name_of(head.node_id))
            });
            format!(
                "{}.{} of {} [{}|{}]",
                list.term,
                list.version,
                name_of(list.active),
                heads.collect::<Vec<_>>().join(","),
                members.join("")
            )
        };
        let mut shown = Vec::new();
        if self.apart {
            shown.push("the heads do not reach each other".to_string());
        }
        for (head, place) in self.heads.iter().enumerate() {
            let what = match &place.role {
                Role::Off => continue,
                Role::InCharge(it) => match &it.manager.ha {
                    None => "alone".to_string(),
                    Some(ha) => {
                        let minds: Vec<String> = ha
                            .state
                            .witness_lists
                            .iter()
                            .map(|it| list(&Some(it.clone())))
                            .collect();
                        format!(
                            "in charge{}{} t{} {}{}{}",
                            if self.acts(head) { ", ACTS" } else { "" },
                            if ha.state.witnessed { ", certain" } else { "" },
                            ha.state.term,
                            list(&ha.state.list),
                            match &ha.state.proposed {
                                Some(it) => format!(" proposes {}", list(&Some(it.clone()))),
                                None => String::new(),
                            },
                            match minds.is_empty() {
                                true => String::new(),
                                false => format!(" minds {}", minds.join(" and ")),
                            }
                        )
                    }
                },
                Role::Follows(it) => {
                    let state = it.known.snapshot();
                    format!(
                        "{}{} t{} {}",
                        match it.was_in_charge(place.id) {
                            true => "stands",
                            false => "follows",
                        },
                        match (&it.line, &it.poll) {
                            (Some(line), _) => format!(" h{}", line.to + 1),
                            (None, Some(poll)) => format!(", polls for t{}", poll.term),
                            (None, None) => String::new(),
                        },
                        state.term,
                        list(&state.list)
                    )
                }
            };
            let cut_off = if place.cut_off { " (cut off)" } else { "" };
            let mut out: Vec<String> = place.out.iter().map(|id| name_of(*id)).collect();
            out.sort();
            let out = match out.is_empty() {
                true => String::new(),
                false => format!(" shuts out {}", out.join(" ")),
            };
            shown.push(format!("h{}{cut_off}: {what}{out}", head + 1));
        }
        for (n, worker) in self.workers.iter().enumerate() {
            let at = match &worker.at {
                _ if worker.known.is_none() => "off".to_string(),
                At::Nowhere => "nowhere".to_string(),
                At::Asks { to, .. } => format!("asks h{}", to + 1),
                At::Connected(line) => format!("h{}", line.to + 1),
                At::Votes { with, .. } => format!("votes h{}", with + 1),
            };
            let known = worker.known.as_ref().map(Known::snapshot);
            let known = known.map_or(String::new(), |state| {
                let voted = state
                    .voted_for
                    .map_or(String::new(), |id| format!(" voted {}", name_of(id)));
                format!(" t{}{voted} {}", state.term, list(&state.list))
            });
            shown.push(format!("{}: {at}{known}", n + 1));
        }
        shown.join("\n      ")
    }
}

/// The courses to run, one after the other, by as many threads as there are
/// processors.
struct Courses {
    first: u64,
    courses: u64,
    next: AtomicU64,
    failed: AtomicBool,
    been: Mutex<Been>,
    failures: Mutex<Vec<(usize, String)>>,
    /// After how many seconds each was in order, and which one it was.
    seconds: Mutex<Vec<(usize, String)>>,
    waiting: AtomicU64,
    accepted: AtomicU64,
}

impl Courses {
    fn run(&self) {
        loop {
            let seed = self.next.fetch_add(1, Ordering::Relaxed);
            if seed >= self.first + self.courses || self.failed.load(Ordering::Relaxed) {
                return;
            }
            let mut dice = Dice::new(!seed);
            let mut drawn = match dice.one_in(2) {
                true => Drawn::new(),
                false => self.been.lock().unwrap().hardly_anywhere(&mut dice),
            };
            let there: usize = drawn.iter().map(|(_, steps)| steps).sum();
            if there + STEPS > MOST_STEPS {
                drawn.clear();
            }
            drawn.push((seed, STEPS));
            self.run_one(&drawn);
        }
    }

    fn run_one(&self, drawn: &Drawn) {
        let mut course = Course::new(drawn[0].0);
        let came_to = course.runs(drawn, &self.been);
        let drawn = drawn.iter().map(|(seed, steps)| format!("{seed}*{steps}"));
        let name = format!("COURSE={}", Vec::from_iter(drawn).join(","));
        match came_to {
            Ok(Some(second)) => self.seconds.lock().unwrap().push((second, name)),
            Ok(None) => drop(self.waiting.fetch_add(1, Ordering::Relaxed)),
            Err(why) => {
                self.failed.store(true, Ordering::Relaxed);
                let told = course.told.join("\n   ");
                let told = format!("{name}: {why}\n   {told}");
                self.failures.lock().unwrap().push((told.len(), told));
            }
        }
        let accepted = course.accepted.len() as u64;
        self.accepted.fetch_add(accepted, Ordering::Relaxed);
    }
}

#[test]
fn no_two_heads_act_and_nothing_accepted_is_lost_whatever_happens() {
    let number = |name: &str| std::env::var(name).ok().and_then(|n| n.parse::<u64>().ok());
    let first = number("SEED").unwrap_or(1);
    let all = Courses {
        first,
        courses: number("COURSES").unwrap_or(COURSES),
        next: AtomicU64::new(first),
        failed: AtomicBool::new(false),
        been: Mutex::default(),
        failures: Mutex::default(),
        seconds: Mutex::default(),
        waiting: AtomicU64::new(0),
        accepted: AtomicU64::new(0),
    };
    match std::env::var("COURSE") {
        Ok(drawn) => {
            let part = |part: &str| -> Option<(u64, usize)> {
                let (seed, steps) = part.split_once('*')?;
                Some((seed.parse().ok()?, steps.parse().ok()?))
            };
            let drawn: Option<Drawn> = drawn.split(',').map(part).collect();
            all.run_one(&drawn.expect("COURSE=seed*steps,…"));
        }
        Err(_) => {
            let threads = std::thread::available_parallelism().map_or(2, |n| n.get());
            std::thread::scope(|scope| {
                for _ in 0..threads {
                    scope.spawn(|| all.run());
                }
            });
        }
    }
    let mut failures = all.failures.into_inner().unwrap();
    failures.sort();
    if let Some((_, shortest)) = failures.first() {
        let failed = failures.len();
        panic!("{failed} courses failed; the shortest is {shortest}");
    }
    let mut seconds = all.seconds.into_inner().unwrap();
    seconds.sort_unstable();
    let (in_order, accepted) = (seconds.len(), all.accepted.into_inner());
    let waiting = all.waiting.into_inner();
    let situations = all.been.into_inner().unwrap().ways.len();
    let Some((longest, which)) = seconds.last() else {
        return println!("no majority is left");
    };
    println!(
        "{} courses of {STEPS} steps from {first} on, in {situations} situations, {accepted} jobs \
         accepted: in order after {} s (half of them), {} s (99 of 100), {longest} s (all: \
         {which}); {waiting} wait for a machine to be let in again, since no majority is left",
        in_order as u64 + waiting,
        seconds[in_order / 2].0,
        seconds[in_order * 99 / 100].0,
    );
}
