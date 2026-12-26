//! The jobs a worker or a standby holds, on a thread of their own.
//!
//! An executor (see [`crate::jobs::executor`]) waits for the disk as a
//! matter of course: a job is written down before it is started, and how
//! one ended before it is said. Something else on the machine — a job that
//! writes a lot, on an SD card — can keep the disk busy for seconds at a
//! time. If the task that serves the connection to the head waited for it,
//! the machine would say nothing meanwhile, not even that it is alive: the
//! head would take a worker for one that is gone, and let a standby go. So
//! the executor has a thread to itself, as on the head in charge (see
//! `run_own_executor`), and a connection reaches it over a pair of queues.
//!
//! From the jobs that the heartbeats say a machine holds, the head draws
//! conclusions: one that it gave on an earlier connection, and that is not
//! among them, never arrived, and goes back into the queue. So a job counts
//! as held from the moment the connection has heard of it, whether or not
//! the thread has come to it yet; and what came on a connection is done
//! even if that has ended meanwhile. Otherwise a job could be started here
//! that the head has just given to another machine.
//!
//! A disk that is busy is waited for; one that hangs is not, for ever: see
//! [`JobsLink::stuck_for`].

use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, Notify};
use uuid::Uuid;

use clusterd_proto::{Message, MAX_RUNNING_JOBS};

use super::{
    obey, open_executor, task_failed, AbortOnDrop, Limits, INBOX_LIMIT, JOB_POLL_INTERVAL,
};
use crate::error::Error;
use crate::jobs::executor::Executor;
use crate::jobs::{Working, LONG_TURN};

/// What the thread is asked to do. It does so in the order it was asked in,
/// also across connections.
enum Order {
    /// The head in charge listens, on a new connection: what there is to
    /// say goes here from now on, beginning with all that it has not
    /// acknowledged.
    SayTo(mpsc::UnboundedSender<Message>),
    /// To do what the head says about a job.
    Obey(Message),
}

/// What a connection can see of the jobs without waiting for the thread.
#[derive(Default)]
struct List {
    /// The jobs held when the thread last looked up.
    held: Vec<Uuid>,
    /// The jobs given that it has not come to since.
    given: Vec<Uuid>,
    /// How many orders it has not come to.
    waiting: usize,
}

#[derive(Default)]
struct Shared {
    list: Mutex<List>,
    /// The executor's.
    working: Working,
    /// Told when there is room for more orders again.
    room: Notify,
}

impl Shared {
    fn list(&self) -> MutexGuard<'_, List> {
        self.list.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The thread has done `done` orders, the jobs `given` among them, and
    /// holds `held` now.
    fn caught_up(&self, held: Vec<Uuid>, given: &[Uuid], done: usize) {
        let mut list = self.list();
        list.held = held;
        for job_id in given {
            if let Some(at) = list.given.iter().position(|waiting| waiting == job_id) {
                list.given.remove(at);
            }
        }
        let was_full = list.waiting >= INBOX_LIMIT;
        list.waiting -= done;
        if was_full && list.waiting < INBOX_LIMIT {
            self.room.notify_one();
        }
    }
}

/// How a connection reaches the jobs. Nothing here waits for the disk.
#[derive(Clone)]
pub(super) struct JobsLink {
    orders: mpsc::UnboundedSender<Order>,
    shared: Arc<Shared>,
}

impl JobsLink {
    /// The jobs held, for a heartbeat.
    pub(super) fn held(&self) -> Vec<Uuid> {
        let list = self.shared.list();
        let not_yet = list.given.iter().filter(|id| !list.held.contains(id));
        let all = list.held.iter().chain(not_yet).copied();
        all.take(MAX_RUNNING_JOBS).collect()
    }

    /// The head in charge listens, on a new connection. What there is to say
    /// to it arrives in what this returns, for as long as that is kept.
    pub(super) fn listen(&self) -> mpsc::UnboundedReceiver<Message> {
        // Without a bound on the queue, so that the thread never waits for
        // the connection. There is one on what goes in: an executor has only
        // so much on its way at a time.
        let (say, said) = mpsc::unbounded_channel();
        self.order(Order::SayTo(say));
        said
    }

    /// Passes on what the head says about a job.
    pub(super) fn tell(&self, message: Message) {
        self.order(Order::Obey(message));
    }

    fn order(&self, order: Order) {
        let mut list = self.shared.list();
        if let Order::Obey(Message::JobAssign { job_id, .. }) = &order {
            list.given.push(*job_id);
        }
        list.waiting += 1;
        // If the thread is gone, this agent stops: see `HeldJobs::failed`.
        let _ = self.orders.send(order);
    }

    /// Whether the thread can be passed on more of what the head says, or
    /// has enough to do.
    pub(super) fn has_room(&self) -> bool {
        self.shared.list().waiting < INBOX_LIMIT
    }

    /// Returns once it can.
    pub(super) async fn room(&self) {
        while !self.has_room() {
            self.shared.room.notified().await;
        }
    }

    /// How long the thread has been at one and the same thing. Its connection
    /// says that this machine is alive whatever its disk does; so once this
    /// is longer than a disk takes that works at all, there had better be
    /// none. What the machine is given would not start, and what it was
    /// running may not be either; without a connection it is down, and its
    /// jobs are dealt with like those of any machine that is.
    pub(super) fn stuck_for(&self) -> Duration {
        self.shared.working.stuck_for()
    }

    /// Returns once that is less than `limit`.
    pub(super) async fn unstuck(&self, limit: Duration) {
        if self.stuck_for() < limit {
            return;
        }
        while self.stuck_for() >= limit {
            tokio::time::sleep(JOB_POLL_INTERVAL).await;
        }
        tracing::info!("the disk of this machine answers again");
    }
}

/// The jobs held, and the thread that sees to them. That stops when this is
/// dropped, which waits until it has.
pub(super) struct HeldJobs {
    thread: AbortOnDrop,
    link: JobsLink,
}

impl HeldJobs {
    /// Takes over the jobs found in `data_dir`. `accepts_jobs` is whether
    /// this machine takes new ones.
    pub(super) fn start(
        data_dir: &Path,
        limits: Limits,
        accepts_jobs: bool,
    ) -> Result<Self, Error> {
        let executor = open_executor(data_dir, limits)?;
        let shared = Arc::new(Shared {
            working: executor.working.clone(),
            ..Shared::default()
        });
        shared.caught_up(executor.held(), &[], 0);
        let (orders, to_do) = mpsc::unbounded_channel();
        let work = keep(executor, accepts_jobs, to_do, shared.clone());
        Ok(Self {
            thread: AbortOnDrop::thread("job-executor", work)?,
            link: JobsLink { orders, shared },
        })
    }

    pub(super) fn link(&self) -> JobsLink {
        self.link.clone()
    }

    /// Returns if the thread ends by itself, which takes a panic.
    pub(super) async fn failed(&mut self) -> Error {
        task_failed("job executor", (&mut self.thread.0).await)
    }

    /// Stops the thread, and returns once it has stopped: what it was doing
    /// is done, and what waited behind that is not. Either the head finds,
    /// from the next heartbeat, that it did not arrive, or says it again.
    pub(super) async fn stop(self) {
        self.thread.stop().await;
    }
}

/// What the thread does.
async fn keep(
    mut executor: Executor,
    accepts_jobs: bool,
    mut orders: mpsc::UnboundedReceiver<Order>,
    shared: Arc<Shared>,
) {
    let mut ticker = tokio::time::interval(JOB_POLL_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Where to say what there is to say, while the head in charge listens.
    let mut say: Option<mpsc::UnboundedSender<Message>> = None;
    loop {
        // To be stopped here: see `OwnThread`.
        tokio::task::yield_now().await;
        // Whether the jobs are looked at because it is time to, rather than
        // because something was just heard about them. The clock comes first,
        // and never alone: on a slow disk it is always time to.
        let (mut next, on_the_clock) = tokio::select! {
            biased;
            _ = ticker.tick() => (orders.try_recv().ok(), true),
            order = orders.recv() => match order {
                Some(order) => (Some(order), false),
                None => return,
            },
        };
        // What has come, for as long as one turn may take: there is more to
        // say about the jobs than what comes of it.
        let turn = Instant::now();
        let mut done = 0;
        let mut given = Vec::new();
        while let Some(order) = next {
            shared.working.begins();
            done += 1;
            match order {
                Order::SayTo(there) => {
                    // The head has heard nothing there yet: whatever it has
                    // not acknowledged about the jobs held here is said again.
                    executor.link_reset();
                    say = Some(there);
                }
                Order::Obey(message) => {
                    if let Message::JobAssign { job_id, .. } = &message {
                        given.push(*job_id);
                    }
                    obey(&mut executor, accepts_jobs, message);
                }
            }
            next = match turn.elapsed() < LONG_TURN {
                true => orders.try_recv().ok(),
                false => None,
            };
        }
        // Before anything is said of these jobs: no heartbeat may leave out
        // one that the head has been told is running.
        shared.caught_up(executor.held(), &given, done);
        // Once the connection has ended there is nobody to say anything to,
        // and no job is started either: the head may be giving it to another
        // machine by now.
        say = say.filter(|there| !there.is_closed());
        if let Some(there) = &say {
            shared.working.begins();
            for message in executor.poll(on_the_clock) {
                let _ = there.send(message);
            }
        }
        shared.working.rests();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jobs::dir::tests::collected;
    use crate::jobs::launcher::Launcher;
    use crate::jobs::SlowDisk;
    use clusterd_proto::JobSpec;

    /// A job that comes with files, and waits for them: none is started
    /// here.
    fn job() -> (Uuid, Message) {
        let job_id = Uuid::now_v7();
        let spec = JobSpec {
            input_len: 1 << 20,
            ..collected(&["true"])
        };
        (job_id, Message::JobAssign { job_id, spec })
    }

    struct Machine {
        dir: tempfile::TempDir,
        disk: SlowDisk,
        jobs: HeldJobs,
    }

    fn machine() -> Machine {
        let dir = tempfile::tempdir().unwrap();
        let disk = SlowDisk::for_tests();
        let jobs = start(dir.path(), disk);
        Machine { dir, disk, jobs }
    }

    fn start(dir: &Path, slow_disk: SlowDisk) -> HeldJobs {
        let limits = Limits {
            launcher: Some(Launcher::InProcess),
            slow_disk,
            ..Limits::default()
        };
        HeldJobs::start(dir, limits, true).unwrap()
    }

    async fn hear(from: &mut mpsc::UnboundedReceiver<Message>) -> Message {
        tokio::time::timeout(Duration::from_secs(10), from.recv())
            .await
            .expect("something should be said")
            .expect("the thread should be there")
    }

    #[tokio::test]
    async fn a_job_counts_as_held_from_the_moment_it_is_heard_of() {
        // Regression test: what the head had given, and the disk was too
        // busy to take, was held by nobody until it had, and lost if the
        // connection ended before.
        let Machine { dir, disk, jobs } = machine();
        disk.delay(Duration::from_millis(300));
        let link = jobs.link();
        let mut said = link.listen();
        let given: Vec<(Uuid, Message)> = (0..4).map(|_| job()).collect();
        let ids: Vec<Uuid> = given.iter().map(|(job_id, _)| *job_id).collect();
        for (_, message) in given {
            link.tell(message);
        }
        assert_eq!(link.held(), ids, "at once");
        // As the thread comes to one after the other, none is left out.
        for _ in 0..2 {
            let heard = hear(&mut said).await;
            assert!(matches!(heard, Message::JobInputAck { .. }), "{heard:?}");
            assert_eq!(link.held(), ids);
        }
        // That connection ends. On the next, all of them are there, and the
        // head hears of each.
        drop(said);
        let mut said = link.listen();
        assert_eq!(link.held(), ids);
        let mut heard_of = Vec::new();
        while heard_of.len() < ids.len() {
            match hear(&mut said).await {
                Message::JobInputAck { job_id, offset: 0 } => heard_of.push(job_id),
                other => panic!("not expected: {other:?}"),
            }
            assert_eq!(link.held(), ids);
        }
        heard_of.sort();
        assert_eq!(heard_of, ids);
        // Stopped, it has let go of the files: another finds all of it.
        disk.delay(Duration::ZERO);
        jobs.stop().await;
        assert_eq!(start(dir.path(), disk).link().held(), ids);
    }

    #[tokio::test]
    async fn a_thread_with_enough_to_do_says_so_and_when_it_has_room_again() {
        let Machine {
            dir: _dir,
            disk,
            jobs,
        } = machine();
        let link = jobs.link();
        assert!(link.has_room());
        tokio::time::timeout(Duration::from_secs(5), link.room())
            .await
            .expect("there is room");
        disk.delay(Duration::from_millis(200));
        link.tell(job().1);
        for _ in 0..INBOX_LIMIT {
            let job_id = Uuid::now_v7();
            link.tell(Message::JobCancel { job_id });
        }
        assert!(!link.has_room());
        tokio::time::timeout(Duration::from_secs(5), link.room())
            .await
            .expect("there is room again");
        assert!(link.has_room());
    }

    #[tokio::test]
    async fn how_long_the_disk_has_kept_the_thread_waiting_is_known() {
        let Machine {
            dir: _dir,
            disk,
            jobs,
        } = machine();
        let ms = Duration::from_millis;
        let link = jobs.link();
        let mut said = link.listen();
        tokio::time::sleep(ms(400)).await;
        assert!(link.stuck_for() < ms(100), "it has nothing to do");

        disk.delay(ms(700));
        link.tell(job().1);
        tokio::time::sleep(ms(500)).await;
        let stuck_for = link.stuck_for();
        assert!(stuck_for >= ms(300), "{stuck_for:?}");
        // Which is over when that is.
        tokio::time::timeout(Duration::from_secs(5), link.unstuck(ms(300)))
            .await
            .expect("it is done");
        let heard = hear(&mut said).await;
        assert!(matches!(heard, Message::JobInputAck { .. }), "{heard:?}");
        assert!(link.stuck_for() < ms(100));
    }

    #[tokio::test]
    async fn stopping_waits_for_what_is_being_done_and_leaves_the_rest() {
        let Machine { dir, disk, jobs } = machine();
        disk.delay(Duration::from_secs(60));
        let link = jobs.link();
        let _said = link.listen();
        let given: Vec<(Uuid, Message)> = (0..3).map(|_| job()).collect();
        let first = given[0].0;
        for (_, message) in given {
            link.tell(message);
        }
        // Until the first has taken it more than one turn.
        while link.stuck_for() <= LONG_TURN {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let answers = async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            disk.delay(Duration::ZERO);
        };
        tokio::join!(jobs.stop(), answers);
        let after = start(dir.path(), disk);
        assert_eq!(after.link().held(), [first]);
    }
}
