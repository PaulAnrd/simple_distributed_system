//! The agent runtime: what `clusterd agent run` actually executes. A head
//! runs a TLS listener for workers plus a local control socket for the
//! CLI; a worker dials the head and heartbeats on a timer, reconnecting
//! with backoff if the connection drops. Head and worker share every other
//! module (`tls`, `resources`, `nodes`) — this file is just the wiring.
//!
//! A cluster may have a standby head (see `crate::heads`). A head is then
//! either in charge — what is described above — or the standby, which
//! connects to the head in charge like a worker and keeps a copy of all
//! it has (see `standby`), and takes over when a majority of the cluster
//! agrees that the head in charge is lost. A head goes from one to the
//! other without the process stopping: its role is decided again each
//! time ([`run_head`]). A worker, for its part, follows the head in
//! charge: it looks for another head once it has lost that one, and votes.
//!
//! Any agent may be upgraded (see `crate::upgrade`): it then stops, as if
//! it had been asked to, and says from which executable to start again
//! ([`Restart`]); `clusterd agent run` does so in the same process.

use std::collections::HashMap;
use std::convert::Infallible;
use std::fs::{File, OpenOptions, TryLockError};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use futures_util::{FutureExt, Sink, SinkExt, StreamExt};
use rustls::pki_types::CertificateDer;
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::task::{unconstrained, JoinError, JoinHandle, JoinSet};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use uuid::Uuid;

use clusterd_proto::{
    legacy, message_codec, CodecError, HeadList, Message, MAX_REASON_LEN, PROTOCOL_VERSION,
};

use crate::config::{self, Config, Role};
use crate::error::Error;
use crate::heads::{HeadState, Target};
use crate::identity::{self, date_of, CertRole, PemPair, Validity};
use crate::ipc;
use crate::jobs::executor::Executor;
use crate::jobs::launcher::Launcher;
use crate::jobs::manager::{would_take_over, Jobs, LinkId, Manager, LINK_QUEUE};
use crate::jobs::replica::{Answers, CopyLink};
use crate::jobs::{SlowDisk, Working, LONG_TURN, MOVE_AFTER};
use crate::nodes::{HeartbeatSnapshot, NodeTable};
use crate::oom;
use crate::repeated::Repeated;
use crate::resources::ResourceSampler;
use crate::revocation::RevocationList;
use crate::tls;
use crate::upgrade::{self, Executable, Heard, Sending, Upgrades};

mod chores;
mod held;
mod standby;
mod strangers;

use chores::{Chore, Chores, Desk, Done};
use held::{HeldJobs, JobsLink};
use strangers::{Stranger, Strangers};

const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// A connection that stayed up at least this long after its handshake is
/// considered to have been healthy, so its loss resets backoff instead of
/// continuing to climb from wherever it was before.
const HEALTHY_CONNECTION_THRESHOLD: Duration = Duration::from_secs(10);
/// Upper bound, on both sides, for TCP connect + TLS handshake + the
/// Hello/HelloAck exchange. On a LAN this takes milliseconds; the bound
/// stops a peer that connects and then says nothing from holding a task
/// and a file descriptor on the head indefinitely.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Most connections the head holds at once, counting those still in their
/// handshake. Each one costs a task and a file descriptor, and a process
/// that runs out of descriptors can serve nobody — not even
/// `clusterd status`. The head keeps one connection per node, so this is
/// far more than a pool of a few tens of machines needs. If the system does
/// not let this process open enough files there are fewer; and if there is no
/// room, somebody has to go. See [`strangers`].
pub const MAX_CONNECTIONS: usize = 256;
/// Pause after a failed `accept` before trying again; see `accept_loop`.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(100);
/// At most one "connection limit reached" warning per this long, so that a
/// flood of connections does not become a flood of log lines.
const SATURATION_LOG_INTERVAL: Duration = Duration::from_secs(10);
/// How long to wait before trying again after a certificate renewal did
/// not work out, on either side. Renewal starts with two thirds of the
/// certificate's life still ahead, so there is no hurry — and the head
/// issues at most one certificate per connection in this time, so that a
/// worker cannot keep it busy signing.
const RENEWAL_RETRY_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// The head starts warning this long before the cluster CA expires.
const CA_EXPIRY_WARNING: Duration = Duration::from_secs(180 * 24 * 60 * 60);
/// How often an agent looks at the jobs it holds for something new to
/// tell the head: a job that has started, more output, a job that has
/// ended. What a job writes therefore reaches the head within about this
/// long, and so does its end.
const JOB_POLL_INTERVAL: Duration = Duration::from_millis(250);
/// How many of the head's own answers to one worker — to its heartbeats,
/// to a request for a certificate — may wait to be sent. They are sent as
/// they come; this many waiting means that nothing has gone out to that
/// worker for many heartbeats, and the connection is given up.
const REPLY_QUEUE: usize = 32;
/// How many of a worker's acknowledgements of an executable it is being
/// sent may wait for the side that sends it. A window's worth is the most
/// there can be (see `crate::upgrade`): sixteen pieces.
const UPGRADE_HEARD_QUEUE: usize = 64;
/// How long a head that starts waits for each other head to say which term
/// it is in.
const HEAD_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// With several heads: the longest a node takes to connect to one before
/// it tries the next. A head that is gone is to be passed over quickly.
const HEADS_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// The longest a worker waits between two attempts to reach a head while
/// it tries often: see [`longest_wait`].
const QUICK_RETRY_WAIT: Duration = Duration::from_secs(2);
/// How many messages from the head a machine takes in at once, and, of
/// those a standby is sent for its copy, writes to disk together: about
/// that many, at most. With as many waiting for the disk, it reads no more
/// for now. (The head in charge sends a standby as many before it waits for an
/// answer: `ROW_WINDOW` in `jobs::manager::ha`.)
const INBOX_LIMIT: usize = 512;
/// How many messages about its jobs a machine sends the head before it looks
/// at whether a heartbeat is due and what the head has sent. The largest are
/// the pieces of what jobs print and leave: sixteen are half a megabyte.
const BREATH: usize = 16;
/// How long a machine may wait for its disk to be done with one thing before
/// it leaves the cluster, until it is: a worker or a standby by ending its
/// connection (see [`JobsLink::stuck_for`]), the head in charge by answering
/// nobody (see [`Head::no_use`]). A disk that is only busy is done before
/// that: on an SD card that a job was filling, up to eight seconds were
/// measured.
const DISK_PATIENCE: Duration = Duration::from_secs(60);
/// How long a standby that cannot take over holds on to a worker that came to
/// vote, before it lets it go to look for the head in charge again.
const VOTER_HOLD: Duration = Duration::from_secs(10);
/// How long the filesystem of a head in charge may take to say how much room
/// it has before that head answers nobody (see [`Head::no_use`]). No disk is
/// so busy that this takes any time, and answers that are held back for no
/// more than a few seconds are not missed.
const ROOM_PATIENCE: Duration = Duration::from_secs(1);
/// How long a node that connects is kept waiting, at most, while the list of
/// revoked nodes is read again. On a busy disk it is let in by the list as it
/// was last read, and sent away as soon as that turns out to be out of date.
const LIST_PATIENCE: Duration = Duration::from_millis(500);
/// How long the head's own side of jobs waits before it connects to the
/// manager again.
const OWN_RECONNECT_PAUSE: Duration = Duration::from_millis(200);
/// How often a head in charge whose standby is not connected asks the
/// other heads which term they are in.
const OTHER_HEADS_CHECK: Duration = Duration::from_secs(3);

/// Bounds that are fixed in production and that tests need to shrink.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub handshake_timeout: Duration,
    pub max_connections: usize,
    /// How the supervisors of jobs are started. `None`, which is what
    /// production uses, finds out from the machine when the first job
    /// arrives (see [`Launcher::detect`]).
    pub launcher: Option<Launcher>,
    /// How much longer than it takes this agent is to wait for its disk
    /// each time it writes down a job it is given or what it has learned of
    /// the heads, a standby head a part of its copy, or the head in charge a
    /// change to a job. In production, not at all.
    pub slow_disk: SlowDisk,
    /// How long a machine waits for its disk before it leaves the cluster.
    pub disk_patience: Duration,
    /// How long a standby head that cannot take over holds on to a worker
    /// that came to vote.
    pub voter_hold: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            handshake_timeout: HANDSHAKE_TIMEOUT,
            max_connections: MAX_CONNECTIONS,
            launcher: None,
            slow_disk: SlowDisk::default(),
            disk_patience: DISK_PATIENCE,
            voter_hold: VOTER_HOLD,
        }
    }
}

type HeadConnection = Framed<tokio_rustls::server::TlsStream<TcpStream>, LengthDelimitedCodec>;
type WorkerConnection = Framed<tokio_rustls::client::TlsStream<TcpStream>, LengthDelimitedCodec>;

/// What an agent that stops by itself, without failing, is to do next: it
/// was upgraded, and is to start again from `exe`, the new executable in
/// place of the one it ran from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restart {
    pub exe: PathBuf,
}

/// Runs the agent for the node whose data directory is `data_dir`. Returns
/// on failure, or when it has been upgraded: an agent that works runs
/// until its future is dropped (which is how `clusterd agent run` stops it
/// on a signal) or until then.
pub async fn run(data_dir: PathBuf) -> Result<Restart, Error> {
    oom::go_last();
    let limits = Limits {
        max_connections: strangers::room(),
        ..Limits::default()
    };
    run_with_limits(data_dir, limits).await
}

/// [`run`] with other limits than the production ones. For tests.
pub async fn run_with_limits(data_dir: PathBuf, limits: Limits) -> Result<Restart, Error> {
    let me = match Executable::current() {
        Ok(me) => Some(me),
        Err(e) => {
            tracing::warn!(
                "this agent cannot tell where its executable is, and cannot be upgraded: {e}"
            );
            None
        }
    };
    run_as(data_dir, limits, me).await
}

/// [`run_with_limits`], for an agent that runs `me` — which is what an
/// upgrade replaces — rather than this program. For tests.
pub async fn run_as(
    data_dir: PathBuf,
    limits: Limits,
    me: Option<Executable>,
) -> Result<Restart, Error> {
    let config = Config::load(&data_dir)?;
    // Held until this function returns, i.e. for the agent's lifetime.
    let _lock = lock_data_dir(&data_dir).await?;
    tracing::info!(
        "starting clusterd agent '{}' as {}",
        config.node_name,
        match config.role {
            Role::Head => "head",
            Role::Worker => "worker",
        }
    );
    adopt_children(&data_dir);

    match config.role {
        Role::Head => run_head(data_dir, config, limits, me).await,
        Role::Worker => run_worker(data_dir, config, limits, me).await,
    }
}

/// Before this process starts again as a new version: writes down, for
/// the agent it becomes, the processes it started that are still running
/// — the supervisors of jobs, which stay its children. To be called once
/// the agent has stopped, which leaves them all to be collected.
pub fn prepare_restart(data_dir: &Path) -> std::io::Result<()> {
    let pids: Vec<String> = crate::jobs::executor::not_collected()
        .iter()
        .map(i32::to_string)
        .collect();
    std::fs::write(config::adopted_path(data_dir), pids.join("\n"))
}

/// Takes as its own the children that this process started as the version
/// it was before an upgrade, if it was one: see [`prepare_restart`].
fn adopt_children(data_dir: &Path) {
    let path = config::adopted_path(data_dir);
    let Ok(text) = std::fs::read_to_string(&path) else {
        return;
    };
    let pids: Vec<i32> = text
        .split_whitespace()
        .filter_map(|pid| pid.parse().ok())
        .collect();
    crate::jobs::executor::adopt(&pids);
    if let Err(e) = std::fs::remove_file(&path) {
        tracing::warn!("could not remove {}: {e}", path.display());
    }
}

/// Takes an exclusive lock on the data directory for as long as the
/// returned file is kept. Two agents on one data directory would be one
/// node twice over, and on a head the second one would delete the first
/// one's control socket while starting up. The operating system releases
/// the lock when the process exits, however it exits, so a crash never
/// leaves a stale lock behind.
///
/// An agent that is started again the moment it was stopped may find the
/// lock taken still: by the one before it, on its last instructions, or by
/// a process that one was just about to start. So it is asked for more than
/// once.
async fn lock_data_dir(data_dir: &Path) -> Result<File, Error> {
    let path = config::lock_path(data_dir);
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|source| Error::LockDataDir {
            path: path.clone(),
            source,
        })?;
    let patience = Instant::now() + LOCK_WITHIN;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) if Instant::now() < patience => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(TryLockError::WouldBlock) => {
                return Err(Error::AlreadyRunning {
                    path: data_dir.to_path_buf(),
                })
            }
            Err(TryLockError::Error(source)) => return Err(Error::LockDataDir { path, source }),
        }
    }
}

/// How long an agent waits for the lock on its data directory.
const LOCK_WITHIN: Duration = Duration::from_secs(1);

/// Sends one message, giving up after `within`. Without the bound, a peer
/// that stops reading would eventually block the sender for ever.
///
/// `connection` is a framed connection, or the sending half of one.
async fn send<K>(connection: &mut K, message: &Message, within: Duration) -> Result<(), Error>
where
    K: Sink<Bytes, Error = std::io::Error> + Unpin,
{
    let bytes = Bytes::from(message.encode()?);
    match tokio::time::timeout(within, connection.send(bytes)).await {
        Ok(sent) => sent.map_err(Error::Io),
        Err(_) => Err(Error::SendTimeout(within)),
    }
}

/// Has the system send what is written to `stream` at once, instead of
/// holding back the end of a message in case more follows (Nagle's
/// algorithm, which is what a TCP connection does unless told otherwise).
///
/// Every message here is written whole and then flushed, so there is
/// never more to follow, and the waiting is pure loss — a large one for
/// the pieces of a job's files and of its output, each of which is
/// answered before the next is sent: the held-back end of a piece goes
/// out only when the other side acknowledges the beginning, and the other
/// side puts off acknowledging for some forty milliseconds in the hope of
/// having something to send back with it. Between two machines that
/// turned megabytes a second into hundreds of kilobytes.
fn send_at_once(stream: &TcpStream) {
    if let Err(e) = stream.set_nodelay(true) {
        // Slower, not wrong.
        tracing::debug!("could not switch off the delaying of small packets: {e}");
    }
}

/// Whether a read failed only because the peer closed the connection
/// without the TLS closing message. That is how every connection here
/// ends — an agent that stops just drops its sockets, and there is no
/// goodbye in the protocol — so it is a plain disconnection, not an error
/// worth a warning.
fn closed_without_goodbye(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::UnexpectedEof
}

/// Shortens `text` to at most `max` bytes without cutting a character.
fn truncated(text: &str, max: usize) -> &str {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Opens the jobs this machine holds — those an earlier agent left
/// running included.
fn open_executor(data_dir: &Path, limits: Limits) -> Result<Executor, Error> {
    // Found now, while this program is certainly where it was started
    // from: it is also what supervises each job, and the file may be
    // replaced by a newer version while this agent runs.
    let exe = std::env::current_exe().map_err(Error::Io)?;
    let jobs_dir = config::jobs_dir(data_dir);
    let mut executor =
        Executor::open(&jobs_dir, &exe, limits.launcher).map_err(|source| Error::JobsDir {
            path: jobs_dir,
            source,
        })?;
    executor.slow_disk = limits.slow_disk;
    Ok(executor)
}

/// Does what the head says about a job. `accepts_jobs` is whether this
/// machine takes new ones; what it already holds is seen through either
/// way.
fn obey(executor: &mut Executor, accepts_jobs: bool, message: Message) {
    match message {
        Message::JobAssign { job_id, spec } if accepts_jobs => executor.assign(job_id, spec),
        Message::JobAssign { job_id, .. } => {
            executor.refuse(job_id, "this machine is set not to run jobs")
        }
        Message::JobCancel { job_id } => executor.cancel(job_id),
        Message::JobInput {
            job_id,
            offset,
            data,
        } => executor.input(job_id, offset, &data),
        Message::JobOutputAck { job_id, offset } => executor.output_acked(job_id, offset),
        Message::JobFilesAck { job_id, offset } => executor.files_acked(job_id, offset),
        Message::JobResultAck { job_id } => executor.result_acked(job_id),
        _ => {}
    }
}

// ---------------------------------------------------------------------
// Head
// ---------------------------------------------------------------------

/// What every task of a head shares.
struct Head {
    data_dir: PathBuf,
    node_id: Uuid,
    node_name: String,
    /// Replaced when the head renews its own certificate; connections
    /// accepted from then on are served with the new one.
    acceptor: RwLock<TlsAcceptor>,
    /// When the certificate now in `acceptor` is valid.
    validity: Mutex<Validity>,
    /// The cluster CA, certificate and key, with which the head renews its
    /// own certificate and the workers'.
    ca: PemPair,
    /// How long the certificates this head issues are valid.
    cert_lifetime: Duration,
    node_table: Arc<Mutex<NodeTable>>,
    sessions: Mutex<Sessions>,
    revoked: Arc<RevocationList>,
    heartbeat_timeout: Duration,
    limits: Limits,
    /// Since when the filesystem has been asked how much room it has: see
    /// [`ResourceSampler`].
    asking: Working,
    /// Whether this head says nothing to anyone: see [`Head::no_use`].
    silent: AtomicBool,
    /// The queue of jobs, and what every machine is doing about its own.
    jobs: Jobs,
    /// The jobs the head itself holds, as its own executor last saw them:
    /// what a worker would list in its heartbeat.
    own_jobs: Mutex<Vec<Uuid>>,
    /// What `clusterd upgrade` has asked of the machines, this head among
    /// them.
    upgrades: Arc<Upgrades>,
}

impl Head {
    fn acceptor(&self) -> TlsAcceptor {
        self.acceptor
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Why this head had better be taken for one that is gone, if it had: what
    /// is wrong with its disk, so that nothing is recorded, given out or
    /// answered here. If a standby would take over and do all that, this head
    /// says nothing more to anyone, until its disk works. To the others, that
    /// is a head they have lost, and nothing is different if it comes back
    /// after all.
    fn no_use(&self) -> Option<&'static str> {
        let trouble = if self.jobs.gives_way() {
            "refuses what is to be recorded"
        } else if self.jobs.stuck_for() >= self.limits.disk_patience {
            "has kept it waiting for a minute with one write"
        } else if self.asking.stuck_for() >= ROOM_PATIENCE {
            "does not say how much room it has"
        } else {
            self.silent.store(false, Ordering::Relaxed);
            return None;
        };
        // Those who then leave this head, because it says nothing, are no
        // reason for it to speak again.
        let still = self.silent.load(Ordering::Relaxed);
        let silent = still || self.would_be_replaced();
        self.silent.store(silent, Ordering::Relaxed);
        if silent {
            self.jobs.says_nothing(still);
        }
        silent.then_some(trouble)
    }

    /// Whether the standby would take over if this head were gone, as far as
    /// can be told by who is connected now. The manager knows that too, but
    /// hears of nobody who comes while it waits for the disk.
    fn would_be_replaced(&self) -> bool {
        let Some(list) = self.jobs.heads().list else {
            return false;
        };
        let sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let live = &sessions.live;
        would_take_over(
            &list,
            list.members
                .iter()
                .filter(|id| live.contains_key(id))
                .count(),
        )
    }

    /// Forgets a node that has just been revoked: `status` no longer lists
    /// it, and its jobs are given up. Its connection, if it has one, is
    /// closed at its next heartbeat (see `serve_worker`).
    async fn shut_out(&self, node_id: Uuid) {
        self.node_table
            .lock()
            .expect("node table mutex poisoned")
            .remove(node_id);
        tracing::warn!(%node_id, "node revoked: it is refused from now on");
        self.jobs.revoked(node_id).await;
    }

    /// Replaces the head's own certificate with a new one for the same
    /// identity, on disk and for the connections accepted from now on.
    fn renew_own_certificate(&self) -> Result<(), Error> {
        let (acceptor, validity) = issue_own_certificate(
            &self.data_dir,
            &self.ca,
            &self.node_name,
            self.node_id,
            self.cert_lifetime,
        )?;
        *self
            .acceptor
            .write()
            .unwrap_or_else(PoisonError::into_inner) = acceptor;
        *self.validity.lock().unwrap_or_else(PoisonError::into_inner) = validity;
        Ok(())
    }
}

/// The connection currently serving each node. A node has at most one: a
/// newer connection from the same node replaces the older one.
#[derive(Default)]
struct Sessions {
    next_generation: u64,
    live: HashMap<Uuid, (u64, Arc<Notify>)>,
}

/// One node's place in [`Sessions`], given up when dropped.
struct Session<'a> {
    sessions: &'a Mutex<Sessions>,
    node_id: Uuid,
    generation: u64,
    /// Notified when a newer connection from the same node takes over.
    superseded: Arc<Notify>,
}

impl<'a> Session<'a> {
    fn open(sessions: &'a Mutex<Sessions>, node_id: Uuid) -> Self {
        let superseded = Arc::new(Notify::new());
        let mut registry = sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let generation = registry.next_generation;
        registry.next_generation += 1;
        let previous = registry
            .live
            .insert(node_id, (generation, superseded.clone()));
        drop(registry);

        if let Some((_, previous)) = previous {
            // Usually a worker reconnecting before the head has noticed that
            // its old connection died. If it keeps happening, two machines
            // are running with the same certificate (a cloned disk, a copied
            // data directory) and are taking the connection from each other.
            tracing::warn!(
                %node_id,
                "node connected again while its earlier connection was still open; \
                 closing the earlier one (if this repeats, two machines share this certificate)"
            );
            previous.notify_one();
        }
        Self {
            sessions,
            node_id,
            generation,
            superseded,
        }
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        let mut registry = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        // Only if the place is still ours: a newer connection may hold it.
        if registry
            .live
            .get(&self.node_id)
            .is_some_and(|(generation, _)| *generation == self.generation)
        {
            registry.live.remove(&self.node_id);
        }
    }
}

/// Aborts the task when dropped, so that a head whose future is dropped
/// takes its background tasks with it. A task may have a thread of its own:
/// what is awaited is then a task that ends with that one, in the same way.
struct AbortOnDrop(JoinHandle<()>, Option<OwnThread>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl AbortOnDrop {
    fn task(work: impl Future<Output = ()> + Send + 'static) -> Self {
        Self(tokio::spawn(work), None)
    }

    /// Runs `work` on a thread of its own: for what waits for the disk as a
    /// matter of course.
    ///
    /// What this program promises is on disk before it is said, and a disk
    /// that something else keeps busy can take seconds over each such
    /// write. The thread that waits for it does nothing else meanwhile. Nor
    /// does the task it woke last: the runtime keeps that for this same
    /// thread, and no other takes it from there. Among the tasks that serve
    /// the connections, such waits would hold up heartbeats, and the
    /// answers to them, and a machine that is only slow would look like one
    /// that is gone.
    ///
    /// The thread goes by `name` wherever the system lists them, of which
    /// Linux keeps the first 15 characters.
    fn thread(name: &str, work: impl Future<Output = ()> + Send + 'static) -> Result<Self, Error> {
        let (thread, outcome) =
            OwnThread::start(name, work).map_err(|source| Error::StartThread { source })?;
        let ends_with_it = tokio::spawn(async move {
            if let Ok(Err(panic)) = outcome.await {
                std::panic::resume_unwind(panic);
            }
        });
        Ok(Self(ends_with_it, Some(thread)))
    }

    /// Stops the task and waits until it has stopped, so that nothing it
    /// holds — a listener it accepts on, files it has open — is still in
    /// use once this returns. A task that has ended may have been waited
    /// for already, by whoever noticed that it had, and is not to be again.
    async fn stop(mut self) {
        match &mut self.1 {
            Some(thread) => thread.stop = None,
            None => self.0.abort(),
        }
        if !self.0.is_finished() {
            let _ = (&mut self.0).await;
        }
    }
}

/// A thread that runs one task. The task stops when this is dropped, at the
/// next point where it waits for something other than the disk; and that
/// waits until it has, so that the files it has open are not in use still
/// when an agent that is started right after opens them.
///
/// A task that takes one thing after the other from a queue waits for
/// nothing while there are more. If each may take a while, it is to yield in
/// between (`yield_now`), or it would go through all of them first.
struct OwnThread {
    /// Dropped to have the task stop.
    stop: Option<oneshot::Sender<Infallible>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl OwnThread {
    /// Starts it. The other half of what this returns is how the task ended:
    /// `Err` with what it panicked with.
    fn start(
        name: &str,
        work: impl Future<Output = ()> + Send + 'static,
    ) -> std::io::Result<(Self, oneshot::Receiver<std::thread::Result<()>>)> {
        let (stop, stopped) = oneshot::channel();
        let (tell, outcome) = oneshot::channel();
        let thread = std::thread::Builder::new().name(name.to_string());
        let thread = thread.spawn(move || {
            let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                // With clocks of its own, and nothing else: all that such
                // work waits for, besides the disk, is queues and time.
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_time()
                    .build()
                    .expect("clocks alone take nothing that could be lacking");
                runtime.block_on(async move {
                    tokio::select! {
                        biased;
                        _ = stopped => {}
                        () = work => {}
                    }
                });
            }));
            let _ = tell.send(ran);
        })?;
        let this = Self {
            stop: Some(stop),
            thread: Some(thread),
        };
        Ok((this, outcome))
    }
}

impl Drop for OwnThread {
    fn drop(&mut self) {
        self.stop = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Runs `work`, which waits for the disk, on a thread where that keeps
/// nothing else waiting (see [`AbortOnDrop::thread`] for what it would).
/// If this is dropped, `work` is done all the same.
async fn aside<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    finished(&mut tokio::task::spawn_blocking(work)).await
}

/// Brings `list` up to date with its file, or gives up on that after
/// [`LIST_PATIENCE`]: it is then up to date once the disk is through. While
/// the disk is known to take longer, it is not even tried.
async fn read_again(list: &Arc<RevocationList>) {
    if list.being_read_for() >= LIST_PATIENCE {
        return;
    }
    let list = list.clone();
    let reading = aside(move || {
        if let Err(e) = list.refresh() {
            tracing::error!(
                "the list of revoked nodes changed and cannot be read; the previous list \
                 stays in force: {}",
                e.chain()
            );
        }
    });
    let _ = tokio::time::timeout(LIST_PATIENCE, reading).await;
}

/// What `work` returned, once it has. If it panicked, so does this.
async fn finished<T>(work: &mut JoinHandle<T>) -> T {
    match work.await {
        Ok(done) => done,
        Err(e) => match e.try_into_panic() {
            Ok(panic) => std::panic::resume_unwind(panic),
            // It was never begun: the whole program is being taken down, and
            // this with it.
            Err(_) => std::future::pending().await,
        },
    }
}

fn task_failed(task: &'static str, outcome: Result<(), JoinError>) -> Error {
    let reason = match outcome {
        Ok(()) => "it returned".to_string(),
        Err(e) => e.to_string(),
    };
    Error::TaskFailed { task, reason }
}

/// Reads a PEM file of the cluster CA as text.
fn read_ca_file(path: PathBuf, what: &'static str) -> Result<String, Error> {
    std::fs::read_to_string(&path).map_err(|source| Error::ReadPem { what, path, source })
}

/// The cluster CA, certificate and key, after checking that it is still
/// valid — and warning, long before it runs out, that it will.
fn load_ca(data_dir: &Path) -> Result<PemPair, Error> {
    let ca = PemPair {
        cert_pem: read_ca_file(config::ca_cert_path(data_dir), "CA certificate")?,
        key_pem: read_ca_file(config::ca_key_path(data_dir), "CA private key")?,
    };
    // Everything in the cluster hangs on the CA certificate, and it is the
    // one certificate that is not renewed. Say so long before it runs out.
    let ca_validity =
        identity::cert_info(&tls::load_cert(&config::ca_cert_path(data_dir))?)?.validity;
    let now = SystemTime::now();
    if ca_validity.expired(now) {
        return Err(Error::CaExpired {
            date: date_of(ca_validity.not_after),
        });
    }
    if ca_validity.expired(now + CA_EXPIRY_WARNING) {
        tracing::warn!(
            "the cluster CA certificate expires on {} ({} days from now). It is not renewed \
             automatically: before then, the cluster has to be created again with a new CA",
            date_of(ca_validity.not_after),
            ca_validity.days_left(now)
        );
    }
    Ok(ca)
}

/// Issues this head a new certificate for its identity, signed by `ca`,
/// and puts it in place on disk. Returns the TLS configuration to accept
/// connections with from now on, and the new certificate's validity.
fn issue_own_certificate(
    data_dir: &Path,
    ca: &PemPair,
    node_name: &str,
    node_id: Uuid,
    lifetime: Duration,
) -> Result<(TlsAcceptor, Validity), Error> {
    let pair = identity::issue_node_cert(
        ca,
        node_name,
        node_id,
        CertRole::Head,
        Validity::starting_now(lifetime),
    )?;
    // Build the new TLS configuration before touching the disk: if
    // the new pair were unusable, the old one must stay.
    let new_identity = tls::identity_from_pem(&pair)?;
    let validity = new_identity.validity;
    let ca_roots = tls::load_ca_root_store(&config::ca_cert_path(data_dir))?;
    let tls_config = tls::server_config(new_identity, ca_roots)?;
    identity::install_identity(data_dir, &pair)?;
    tracing::info!(
        "renewed this head's certificate; the new one is valid until {}",
        date_of(validity.not_after)
    );
    Ok((TlsAcceptor::from(tls_config), validity))
}

/// What a head does once it is no longer in the role it was in.
#[derive(Default)]
struct Next {
    /// It has just won a vote, and is in charge.
    won: bool,
    /// With that: the head it takes over from, and since when that head has
    /// been out of contact.
    handoff: Option<(Uuid, Instant)>,
    /// It was in charge, and is to stand for election: see
    /// [`SteppedDown::to_stand`].
    stands: bool,
    /// When it was upgraded: the executable to start again from.
    restart: Option<PathBuf>,
}

/// Runs a head: in charge, or as the standby, and from one to the other
/// as the cluster decides, until it fails. The listeners are bound once,
/// for every role: a start-up problem (the port in use, a control-socket
/// path too long) stops the agent here with a clear error instead of
/// leaving a half-working head.
async fn run_head(
    data_dir: PathBuf,
    config: Config,
    limits: Limits,
    me: Option<Executable>,
) -> Result<Restart, Error> {
    let listen_addr = config.listen_addr.expect("validated by Config::load");
    let listener = Arc::new(TcpListener::bind(listen_addr).await.map_err(Error::Io)?);
    // `_socket_file` removes the socket when this function's future is
    // dropped, i.e. when the agent is stopped.
    let (uds_listener, _socket_file) = ipc::bind(&config::uds_socket_path(&data_dir))?;
    let uds_listener = Arc::new(uds_listener);
    tracing::info!(
        "listening for workers on {}",
        listener.local_addr().map_err(Error::Io)?
    );

    HeadState::settle(&data_dir);
    let mut from = Next::default();
    loop {
        let ca = load_ca(&data_dir)?;
        let mut own = tls::load_node_identity(&data_dir)?;
        // A head's certificate from before standby heads cannot be used to
        // connect to another head, as a standby does: it is replaced.
        if !own.client_auth {
            issue_own_certificate(
                &data_dir,
                &ca,
                &config.node_name,
                own.node_id,
                config.cert_lifetime(),
            )?;
            own = tls::load_node_identity(&data_dir)?;
        }
        let node_id = own.node_id;
        let mut heads = HeadState::load(&data_dir)?;
        // Unless it has just won a vote, and knows that no head is in
        // charge in a later term: asking the head it takes over from,
        // which may be switched off, would only hold it up.
        if heads.several_heads() && !from.won {
            learn_from_other_heads(&data_dir, &config, node_id, &mut heads).await;
        }
        let in_charge = heads.is_active(node_id) && !from.stands;
        let next = if heads.list.is_none() || in_charge {
            run_active(
                &data_dir,
                &config,
                limits,
                &listener,
                &uds_listener,
                ca,
                own,
                from.handoff.take(),
                &me,
            )
            .await?
        } else {
            standby::run(
                &data_dir,
                &config,
                limits,
                &listener,
                &uds_listener,
                ca,
                own,
                heads,
                &me,
            )
            .await?
        };
        if let Some(exe) = next.restart {
            return Ok(Restart { exe });
        }
        from = next;
    }
}

/// Asks the other heads, briefly, which term they are in: a head that
/// was stopped while another took over must not start as the one in
/// charge. What they say that is more recent than what this head knows
/// is kept, on disk.
async fn learn_from_other_heads(data_dir: &Path, config: &Config, me: Uuid, heads: &mut HeadState) {
    if learn_from_other_heads_in(data_dir, config, me, heads).await {
        tracing::info!(
            "another head says that the cluster has moved on, to term {}",
            heads.term
        );
        if let Err(e) = heads.save(data_dir) {
            tracing::error!("{}", e.chain());
        }
    }
}

/// [`learn_from_other_heads`], keeping what is learned in `heads` only.
/// True if it learned something.
async fn learn_from_other_heads_in(
    data_dir: &Path,
    config: &Config,
    me: Uuid,
    heads: &mut HeadState,
) -> bool {
    let Some(list) = heads.list.clone() else {
        return false;
    };
    let addrs: Vec<String> = list
        .heads
        .iter()
        .filter(|head| head.node_id != me)
        .flat_map(|head| heads.addrs_of(head.node_id))
        .collect();
    let probes = addrs.iter().map(|addr| {
        let state = heads.clone();
        async move {
            let mut learned = Learned::default();
            let attempt = connect(
                data_dir,
                config,
                addr,
                HEAD_PROBE_TIMEOUT,
                true,
                &state,
                false,
                &mut learned,
            );
            let _ = tokio::time::timeout(HEAD_PROBE_TIMEOUT, attempt).await;
            learned.lists
        }
    });
    let mut changed = false;
    for lists in futures_util::future::join_all(probes).await {
        for list in lists {
            changed |= heads.take_list(list).unwrap_or(false);
        }
    }
    changed
}

/// While its standby is not connected, the head in charge asks the other
/// heads, every few seconds, which term they are in. A head that was cut
/// off — frozen, or out of everyone's reach — while the standby took over
/// hears from nobody when it is back: the workers are the new head's. This
/// is how it learns that it is no longer in charge, and steps down.
async fn watch_other_heads(data_dir: PathBuf, config: Config, jobs: Jobs) {
    let mut ticker = tokio::time::interval(OTHER_HEADS_CHECK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        let view = jobs.heads();
        let Some(list) = &view.list else { continue };
        if view.standby.is_some() {
            continue;
        }
        let mut known = HeadState {
            term: view.term,
            list: Some(list.clone()),
            ..HeadState::default()
        };
        let before = known.term;
        learn_from_other_heads_in(&data_dir, &config, view.me, &mut known).await;
        if known.term > before {
            jobs.higher_term(known.term, "another head is in a later term".to_string())
                .await;
        }
    }
}

/// Runs this head as the one in charge, until it is no longer.
#[allow(clippy::too_many_arguments)]
async fn run_active(
    data_dir: &Path,
    config: &Config,
    limits: Limits,
    listener: &Arc<TcpListener>,
    uds_listener: &Arc<UnixListener>,
    ca: PemPair,
    own: tls::Identity,
    handoff: Option<(Uuid, Instant)>,
    me: &Option<Executable>,
) -> Result<Next, Error> {
    let data_dir = data_dir.to_path_buf();
    let node_id = own.node_id;
    let validity = own.validity;
    let ca_roots = tls::load_ca_root_store(&config::ca_cert_path(&data_dir))?;
    let tls_config = tls::server_config(own, ca_roots)?;
    let revoked = RevocationList::load(&config::revoked_path(&data_dir))?;

    let heartbeat_timeout = Duration::from_secs(config.heartbeat_timeout_secs);
    let node_table = Arc::new(Mutex::new(NodeTable::new(heartbeat_timeout)));
    // The jobs this head had accepted when it last stopped, and the ones
    // it was running itself. Like the listeners, opened before anything
    // is started: a record of jobs that cannot be read stops the head
    // here, with the reason.
    let (mut manager, jobs) = Manager::open_as(&data_dir, node_table.clone(), node_id, handoff)?;
    manager.slow_disk = limits.slow_disk;
    manager.give_way_for = manager.give_way_for.max(3 * heartbeat_timeout);
    let executor = open_executor(&data_dir, limits)?;
    let head = Arc::new(Head {
        data_dir: data_dir.clone(),
        node_id,
        node_name: config.node_name.clone(),
        acceptor: RwLock::new(TlsAcceptor::from(tls_config)),
        validity: Mutex::new(validity),
        ca,
        cert_lifetime: config.cert_lifetime(),
        node_table: node_table.clone(),
        sessions: Mutex::default(),
        revoked: Arc::new(revoked),
        heartbeat_timeout,
        limits,
        asking: Working::default(),
        silent: AtomicBool::new(false),
        jobs: jobs.clone(),
        own_jobs: Mutex::new(executor.held()),
        upgrades: Arc::new(Upgrades::new(node_id, me.clone())),
    });
    let upgrades = head.upgrades.clone();
    if let Some(list) = jobs.heads().list {
        tracing::info!(
            %node_id,
            "this head is in charge of the cluster (term {}), with {} other head(s)",
            list.term,
            list.heads.len() - 1
        );
    }

    // A head that was switched off past its certificate's renewal point —
    // or past its expiry — renews before it accepts anyone. Later renewals
    // happen in `housekeeping_loop`.
    if validity.renewal_due(SystemTime::now()) {
        head.renew_own_certificate()?;
    }

    let mut stepped_down = jobs.stepped_down();
    // Head is a superset of worker (see architecture doc): it contributes
    // its own resources to the pool too, so it feeds its own table
    // directly rather than looping heartbeats through the network to itself.
    let interval = Duration::from_secs(config.heartbeat_interval_secs);
    let mut own_heartbeat = AbortOnDrop::task(own_heartbeat_loop(head.clone(), interval));
    let mut housekeeping = AbortOnDrop::task(housekeeping_loop(head.clone(), interval));
    let mut job_manager = AbortOnDrop::thread("job-manager", manager.run())?;
    // The head runs jobs like any worker, with the same executor; it
    // talks to the manager directly instead of over a connection.
    let mut own_executor = AbortOnDrop::thread(
        "job-executor",
        run_own_executor(head.clone(), executor, config.accepts_jobs(), interval),
    )?;
    let report: ipc::HeadsReport = {
        let head = head.clone();
        Arc::new(move || {
            let mut heads = ipc::HeadsStatus::of_head_in_charge(&head.jobs.heads())?;
            heads.disk_trouble = head.no_use().unwrap_or_default().to_string();
            Some(heads)
        })
    };
    let mut control_socket = AbortOnDrop::task(ipc::serve(
        uds_listener.clone(),
        node_table,
        Some(jobs.clone()),
        report,
        Some(upgrades.clone()),
    ));
    let mut other_heads =
        AbortOnDrop::task(watch_other_heads(data_dir.clone(), config.clone(), jobs));

    // All of these run for ever. If one of the background tasks stops —
    // which takes a panic — the head stops with it: a head without its own
    // heartbeat reports itself down, one without its control socket
    // cannot be asked anything, one without its job manager accepts jobs
    // it will never start, and none of that should go unnoticed behind a
    // process that still looks alive.
    let ended = tokio::select! {
        outcome = &mut own_heartbeat.0 => return Err(task_failed("own heartbeat", outcome)),
        outcome = &mut housekeeping.0 => return Err(task_failed("housekeeping", outcome)),
        outcome = &mut control_socket.0 => return Err(task_failed("control socket", outcome)),
        outcome = &mut job_manager.0 => return Err(task_failed("job manager", outcome)),
        outcome = &mut own_executor.0 => return Err(task_failed("job executor", outcome)),
        outcome = &mut other_heads.0 => return Err(task_failed("other heads", outcome)),
        changed = stepped_down.changed() => match changed {
            Ok(()) => Next {
                stands: stepped_down.borrow().as_ref().is_some_and(|down| down.to_stand),
                ..Next::default()
            },
            Err(_) => return Err(task_failed("job manager", Ok(()))),
        },
        exe = upgrades.restart_requested() => Next {
            restart: Some(exe),
            ..Next::default()
        },
        never = accept_loop(listener.clone(), head) => match never {},
    };
    // Every task of this role is gone before the next one starts.
    for task in [
        own_heartbeat,
        housekeeping,
        control_socket,
        job_manager,
        own_executor,
        other_heads,
    ] {
        task.stop().await;
    }
    if ended.restart.is_none() && !ended.stands {
        tracing::warn!("this head is no longer in charge; it goes on as the standby");
    }
    Ok(ended)
}

/// The head's own jobs: what a worker does about its jobs over its
/// connection, done here over a pair of queues to the manager.
async fn run_own_executor(
    head: Arc<Head>,
    mut executor: Executor,
    accepts_jobs: bool,
    heartbeat_interval: Duration,
) {
    let mut job_ticker = tokio::time::interval(JOB_POLL_INTERVAL);
    job_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut heartbeat = tokio::time::interval(heartbeat_interval);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let (outbound, mut from_manager) = mpsc::channel(LINK_QUEUE);
        let link = head.jobs.new_link();
        let connected = head
            .jobs
            .connected(
                head.node_id,
                link,
                head.node_name.clone(),
                accepts_jobs,
                false,
                outbound,
            )
            .await;
        // The manager is gone, and the head with it.
        if connected.is_err() {
            return;
        }
        // The manager has heard nothing on this connection yet: what it has
        // not acknowledged about the jobs held here is said again.
        executor.link_reset();

        loop {
            // To be stopped here: see `OwnThread`.
            tokio::task::yield_now().await;
            let on_the_clock = tokio::select! {
                message = from_manager.recv() => {
                    let Some(message) = message else { break };
                    let turn = Instant::now();
                    obey(&mut executor, accepts_jobs, message);
                    // And what waits behind it, before anything more is
                    // said that the manager will answer.
                    while turn.elapsed() < LONG_TURN {
                        let Ok(message) = from_manager.try_recv() else {
                            break;
                        };
                        obey(&mut executor, accepts_jobs, message);
                    }
                    false
                }
                _ = job_ticker.tick() => true,
                _ = heartbeat.tick() => {
                    // What a worker says in its heartbeat.
                    head.jobs.heartbeat(head.node_id, link, executor.held());
                    false
                }
            };
            for message in executor.poll(on_the_clock) {
                head.jobs.node_said(head.node_id, link, message).await;
            }
            *head.own_jobs.lock().unwrap_or_else(PoisonError::into_inner) = executor.held();
        }
        // The manager gave up on this connection, as it does on any that
        // does not keep up with what it is sent. A worker connects again,
        // and so does this one.
        tracing::warn!("the head's own jobs fell behind what they were told; starting over");
        tokio::time::sleep(OWN_RECONNECT_PAUSE).await;
    }
}

async fn accept_loop(listener: Arc<TcpListener>, head: Arc<Head>) -> Infallible {
    // Dropped with this future, which aborts every connection task.
    let mut connections = JoinSet::new();
    let mut saturation_logged: Option<Instant> = None;
    let mut strangers = Strangers::default();
    // Who was not let in, and why.
    let mut turned_away = Repeated::default();

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(connection) => connection,
                    Err(e) => {
                        // Accept errors are transient in practice — typically
                        // the process running out of file descriptors.
                        // Stopping here would take the whole head down; pause
                        // so a persistent error doesn't spin, then carry on.
                        if let Some(again) = turned_away.is_due(&e.to_string()) {
                            tracing::warn!("accepting a connection failed ({e}); retrying{again}");
                        }
                        tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
                        continue;
                    }
                };
                if connections.len() >= head.limits.max_connections && !strangers.make_room() {
                    // Dropping the stream closes it. A legitimate worker
                    // turned away here retries with its usual backoff.
                    if saturation_logged.is_none_or(|at| at.elapsed() >= SATURATION_LOG_INTERVAL) {
                        tracing::warn!(
                            "connection limit of {} reached; refusing {peer_addr} and any \
                             other new connection until some close",
                            head.limits.max_connections
                        );
                        saturation_logged = Some(Instant::now());
                    }
                    continue;
                }
                send_at_once(&stream);
                let head = head.clone();
                let stranger = strangers.comes(peer_addr.ip());
                connections.spawn(async move {
                    let served = handle_worker_connection(stream, stranger, &head).await;
                    served.err().map(|e| (peer_addr, e))
                });
            }
            // Take finished tasks out of the set, so that its length is the
            // number of open connections.
            Some(finished) = connections.join_next() => match finished {
                Ok(None) => {}
                Ok(Some((peer_addr, e))) => {
                    let why = e.chain();
                    let again = turned_away.is_due(&format!("{}: {why}", peer_addr.ip()));
                    if let Some(again) = again {
                        tracing::warn!("connection from {peer_addr} ended: {why}{again}");
                    }
                }
                Err(e) => tracing::error!("connection task failed: {e}"),
            }
        }
    }
}

/// A worker whose handshake the head has accepted.
struct Peer {
    node_id: Uuid,
    node_name: String,
    /// When the certificate it connected with expires.
    cert_not_after: SystemTime,
    /// Whether it only came to try the handshake (see `check_head`).
    probe: bool,
    /// Whether it runs jobs.
    accepts_jobs: bool,
    /// Whether its certificate is a head's: it is this head's standby.
    is_head: bool,
}

async fn handle_worker_connection(
    stream: TcpStream,
    stranger: Stranger,
    head: &Head,
) -> Result<(), Error> {
    let handshake_timeout = head.limits.handshake_timeout;
    let handshake = stranger.says_who_it_is(accept_handshake(stream, head));
    let (mut framed, peer) = tokio::time::timeout(handshake_timeout, handshake)
        .await
        .map_err(|_| Error::HandshakeTimeout(handshake_timeout))??;
    let node_id = peer.node_id;
    if peer.probe {
        // It has its answer. It is not counted as connected, and above all
        // does not take the place of the connection that node's agent may
        // have.
        tracing::debug!(%node_id, "node '{}' tried the handshake", peer.node_name);
        return Ok(());
    }
    let session = Session::open(&head.sessions, peer.node_id);
    tracing::info!(
        %node_id,
        "{} '{}' connected",
        if peer.is_head { "standby head" } else { "node" },
        peer.node_name
    );

    let link = head.jobs.new_link();
    // What `clusterd upgrade` has for it arrives here.
    let mut attached = head.upgrades.attach(node_id);
    let mut last_heard = tokio::time::Instant::now();
    let outcome = serve_worker(
        &mut framed,
        head,
        &session,
        &peer,
        link,
        &mut last_heard,
        &mut attached,
    )
    .await;
    head.jobs
        .disconnected(node_id, link, Some(last_heard.into_std()))
        .await;
    match outcome {
        Ok(()) => tracing::info!(%node_id, "node '{}' disconnected", peer.node_name),
        Err(e) => {
            tracing::warn!(%node_id, "node '{}' disconnected: {}", peer.node_name, e.chain());
        }
    }
    Ok(())
}

/// Serves one connected worker until the connection ends: records its
/// heartbeats, passes on what it says about its jobs, and sends it what
/// the job manager has for it — and an executable, when `clusterd upgrade`
/// asks for one to be sent. `Ok` means the worker closed it.
#[allow(clippy::too_many_arguments)]
async fn serve_worker(
    framed: &mut HeadConnection,
    head: &Head,
    session: &Session<'_>,
    peer: &Peer,
    link: LinkId,
    last_heard: &mut tokio::time::Instant,
    attached: &mut upgrade::Attached,
) -> Result<(), Error> {
    let idle_timeout = head.heartbeat_timeout;
    // What the job manager has to say to this node arrives here.
    let (outbound, mut from_manager) = mpsc::channel(LINK_QUEUE);
    // Reading and writing are kept apart, so that the head goes on taking
    // what a worker sends while what it has for the worker waits to go
    // out. A worker sends the pieces of a job's output and files several
    // at a time, and reads nothing while it does; if the head in turn
    // read nothing while it was writing, each could wait on the other
    // with the buffers between them full. As it is, a worker can always
    // finish what it is sending, and then reads.
    let (mut sending, mut receiving) = framed.split();
    // What this side of the connection has to say itself, in answer to
    // what it reads. More than this many answers waiting means that
    // nothing has gone out for many heartbeats.
    let (answers, mut own) = mpsc::channel::<Message>(REPLY_QUEUE);
    // What the worker says of an executable it is being sent. No more than
    // a window's worth of acknowledgements can be waiting: what is sent
    // waits for them.
    let (heard, mut heard_in) = mpsc::channel::<Heard>(UPGRADE_HEARD_QUEUE);
    // And that executable, a piece at a time.
    let (piece, mut pieces) = mpsc::channel::<Message>(1);

    let upgrading = send_executables(head, peer, &mut attached.orders, &mut heard_in, &piece);
    let writing = async {
        loop {
            let message = tokio::select! {
                message = from_manager.recv() => match message {
                    Some(message) => message,
                    // The manager gave up on this connection: it had
                    // stopped taking what was sent on it.
                    None => return Err(Error::LinkClosed),
                },
                message = own.recv() => match message {
                    Some(message) => message,
                    // The reading side is done, and says how it ended.
                    None => return std::future::pending().await,
                },
                Some(piece) = pieces.recv() => piece,
            };
            send(&mut sending, &message, idle_timeout).await?;
        }
    };
    let reading = async {
        let connected = head.jobs.connected(
            peer.node_id,
            link,
            peer.node_name.clone(),
            peer.accepts_jobs,
            peer.is_head,
            outbound,
        );
        saying_that_it_is_here(head, &answers, connected).await??;
        hear_worker(
            &mut receiving,
            head,
            session,
            peer,
            link,
            &answers,
            &heard,
            last_heard,
        )
        .await
    };
    tokio::pin!(writing, reading, upgrading);
    tokio::select! {
        ended = &mut reading => ended,
        failed = &mut writing => failed,
        never = &mut upgrading => match never {},
    }
}

/// Sends the worker the executables that `clusterd upgrade` orders for it,
/// one after the other: puts what there is to say into `pieces`, as far as
/// the worker, by what is `heard` of it, has what came before. They are read
/// from the disk here, and not where the worker is answered: that would keep
/// it waiting for as long as the disk takes.
async fn send_executables(
    head: &Head,
    peer: &Peer,
    orders: &mut mpsc::Receiver<upgrade::Order>,
    heard: &mut mpsc::Receiver<Heard>,
    pieces: &mpsc::Sender<Message>,
) -> Infallible {
    loop {
        let order = tokio::select! {
            biased;
            // Of one that is not being sent any more.
            Some(_) = heard.recv() => continue,
            order = orders.recv() => match order {
                Some(order) => order,
                None => std::future::pending().await,
            },
        };
        let sending = async {
            let (mut outgoing, offer) = Sending::open(&order).await?;
            tracing::info!(
                node_id = %peer.node_id,
                "sending node '{}' a new executable ({} bytes)",
                peer.node_name,
                order.size
            );
            let _ = pieces.send(offer).await;
            while let Some(Heard::Acked(have)) = heard.recv().await {
                for piece in outgoing.pieces(have).await? {
                    let _ = pieces.send(piece).await;
                }
            }
            Ok::<(), std::io::Error>(())
        };
        if let Err(e) = sending.await {
            let why = format!("the executable could not be read: {e}");
            head.upgrades.failed(peer.node_id, why);
        }
    }
}

/// Waits for `passing_on`: for the job manager to have room for more of what
/// the machines say, which it does not while it waits for the disk of this
/// head and a great deal has been said. The worker's heartbeats are not read
/// meanwhile; so that it does not take this head for one that is gone, it is
/// told that it is here.
async fn saying_that_it_is_here<T>(
    head: &Head,
    answers: &mpsc::Sender<Message>,
    passing_on: impl Future<Output = T>,
) -> Result<T, Error> {
    let every = head.heartbeat_timeout / 5;
    tokio::pin!(passing_on);
    loop {
        tokio::select! {
            biased;
            passed_on = &mut passing_on => return Ok(passed_on),
            () = tokio::time::sleep(every) => {
                if head.no_use().is_none() {
                    let here = answers.try_send(Message::HeartbeatAck);
                    here.map_err(|_| Error::LinkClosed)?;
                }
            }
        }
    }
}

/// The reading half of [`serve_worker`]: takes what the worker says until
/// the connection ends, puts what is to be answered into `answers`, and
/// what it says of an executable it is being sent into `heard`.
#[allow(clippy::too_many_arguments)]
async fn hear_worker<R>(
    receiving: &mut R,
    head: &Head,
    session: &Session<'_>,
    peer: &Peer,
    link: LinkId,
    answers: &mpsc::Sender<Message>,
    heard: &mpsc::Sender<Heard>,
    last_heard: &mut tokio::time::Instant,
) -> Result<(), Error>
where
    R: futures_util::Stream<Item = std::io::Result<bytes::BytesMut>> + Unpin,
{
    let idle_timeout = head.heartbeat_timeout;
    let mut certificate_issued: Option<Instant> = None;
    // An answer that finds no room is the end of the connection: see
    // `REPLY_QUEUE`.
    let answer = |message: Message| answers.try_send(message).map_err(|_| Error::LinkClosed);

    loop {
        let frame = tokio::select! {
            // In this order: what the worker sent is read before the
            // silence below is believed.
            biased;
            _ = session.superseded.notified() => return Err(Error::Superseded),
            next = receiving.next() => match next {
                None => return Ok(()),
                Some(Err(e)) if closed_without_goodbye(&e) => return Ok(()),
                Some(frame) => frame.map_err(Error::Io)?,
            },
            // A connection silent for longer than the heartbeat timeout
            // belongs to a node that is already reported down, so close it.
            // Otherwise a peer that vanished without closing (power loss,
            // cable pulled) would hold this task and its socket for ever.
            // Counted from what was last *heard*: sending to a peer says
            // nothing about whether it is there.
            _ = tokio::time::sleep_until(*last_heard + idle_timeout) => {
                return Err(Error::IdleTimeout(idle_timeout))
            }
        };
        *last_heard = tokio::time::Instant::now();
        let message = Message::decode(&frame)?;

        // A connection outlives neither a revocation nor the certificate
        // it was opened with. Both are checked on every message, so either
        // takes effect within one heartbeat interval.
        if head.revoked.contains(peer.node_id) {
            return Err(Error::Revoked);
        }
        if SystemTime::now() > peer.cert_not_after {
            return Err(Error::PeerCertExpired);
        }

        // A kind of message this version has no name for comes from a
        // worker that has already been upgraded. Ignoring it, rather than
        // hanging up, is what lets the nodes of a cluster be upgraded one
        // at a time.
        let Some(message) = message else {
            tracing::debug!(
                node_id = %peer.node_id,
                "ignoring a message of a kind this version does not know"
            );
            continue;
        };

        match message {
            Message::Heartbeat {
                cpu_free_pct,
                cpu_count,
                mem_total_bytes,
                mem_free_bytes,
                disk_free_bytes,
                running_jobs,
                agent_version,
                timestamp,
                platform,
                build,
            } => {
                let snapshot = HeartbeatSnapshot {
                    cpu_free_pct,
                    cpu_count,
                    mem_total_bytes,
                    mem_free_bytes,
                    disk_free_bytes,
                    running_jobs,
                    agent_version,
                    reported_at: timestamp,
                    platform,
                    build,
                };
                let held = snapshot.running_jobs.clone();
                head.node_table
                    .lock()
                    .expect("node table mutex poisoned")
                    .record_heartbeat(
                        peer.node_id,
                        peer.node_name.clone(),
                        peer.cert_not_after,
                        snapshot,
                    );
                // After the table, which is where the manager reads the
                // figures that came with the list.
                head.jobs.heartbeat(peer.node_id, link, held);
                // The worker takes these as proof that the head is alive.
                if head.no_use().is_none() {
                    answer(Message::HeartbeatAck)?;
                }
            }
            // About its jobs; about the heads; and, from the standby, how
            // far it has got with its copy.
            for_the_manager @ (Message::JobStarted { .. }
            | Message::JobInputAck { .. }
            | Message::JobOutput { .. }
            | Message::JobFiles { .. }
            | Message::JobResult { .. }
            | Message::HeadListAck { .. }
            | Message::ReplicaAck { .. }
            | Message::ReplicaFile { .. }
            | Message::ReplicaFileAck { .. }
            | Message::ReplicaHave { .. }
            | Message::ReplicaTrouble { .. }) => {
                let passing_on = head.jobs.node_said(peer.node_id, link, for_the_manager);
                saying_that_it_is_here(head, answers, passing_on).await?;
            }
            // A vote it was asked for by a head that wanted to take over,
            // arriving late: nothing to do with this head.
            Message::Vote { .. } => {}
            // About an executable `clusterd upgrade` is having sent to it.
            Message::UpgradeAck { offset } => {
                head.upgrades.acked(peer.node_id, offset);
                let _ = heard.try_send(Heard::Acked(offset));
            }
            Message::UpgradeDone { installed, reason } => {
                if installed {
                    tracing::info!(
                        node_id = %peer.node_id,
                        "node '{}' took the new executable, and is starting again from it",
                        peer.node_name
                    );
                } else {
                    tracing::warn!(
                        node_id = %peer.node_id,
                        "node '{}' did not take the new executable: {reason}",
                        peer.node_name
                    );
                }
                head.upgrades.done(peer.node_id, installed, reason);
                let _ = heard.try_send(Heard::Done);
            }
            Message::CertRenewRequest { public_key } => {
                let reply = if peer.is_head {
                    // One issued here would be a worker's, and with that
                    // it would no longer be the standby.
                    Message::CertRenewRefused {
                        reason: "a head renews its certificate itself".to_string(),
                    }
                } else if certificate_issued.is_some_and(|at| at.elapsed() < RENEWAL_RETRY_INTERVAL)
                {
                    Message::CertRenewRefused {
                        reason: "a certificate was already issued on this connection within \
                                 the last hour"
                            .to_string(),
                    }
                } else {
                    match renew_worker_certificate(head, peer, &public_key) {
                        Ok(cert_der) => {
                            certificate_issued = Some(Instant::now());
                            Message::CertRenewed { cert_der }
                        }
                        Err(e) => {
                            tracing::warn!(
                                node_id = %peer.node_id,
                                "could not renew the certificate of node '{}': {}",
                                peer.node_name,
                                e.chain()
                            );
                            Message::CertRenewRefused {
                                reason: truncated(&e.to_string(), MAX_REASON_LEN).to_string(),
                            }
                        }
                    }
                };
                answer(reply)?;
            }
            // A worker has nothing else to say after the handshake.
            other => return Err(Error::UnexpectedMessage(Box::new(other))),
        }
    }
}

/// Issues a new certificate for the worker `peer`, for the public key it
/// sent. The certificate is for the identity the worker *connected* with —
/// the request carries a key and nothing else — so a worker can renew
/// itself and nobody else.
fn renew_worker_certificate(head: &Head, peer: &Peer, public_key: &[u8]) -> Result<Vec<u8>, Error> {
    let validity = Validity::starting_now(head.cert_lifetime);
    let cert = identity::issue_node_cert_for_key(
        &head.ca,
        &peer.node_name,
        peer.node_id,
        CertRole::Worker,
        validity,
        public_key,
    )?;
    tracing::info!(
        node_id = %peer.node_id,
        "renewed the certificate of node '{}'; the new one is valid until {}",
        peer.node_name,
        date_of(validity.not_after)
    );
    Ok(cert.to_vec())
}

/// Best effort: tells the peer why it is being turned away before the
/// connection is closed on it.
async fn refuse(framed: &mut HeadConnection, reason: &str) {
    let ack = Message::HelloAck {
        protocol_version: PROTOCOL_VERSION,
        accepted: false,
        reason: Some(truncated(reason, MAX_REASON_LEN).to_string()),
        forget_term: 0,
    };
    let _ = send(framed, &ack, Duration::from_secs(1)).await;
}

/// Head side of the handshake: TLS, then `Hello` in, `HelloAck` out.
/// Returns the connection and who is at the other end of it: the node
/// identifier comes from the peer's certificate, the name from its `Hello`.
async fn accept_handshake(stream: TcpStream, head: &Head) -> Result<(HeadConnection, Peer), Error> {
    let tls_stream = head.acceptor().accept(stream).await.map_err(Error::Io)?;
    // The handshake has verified that the peer holds the key of a
    // certificate signed by the cluster CA and still valid. Who the peer
    // is comes from that certificate and from nothing the peer says
    // afterwards.
    let certificate = match tls_stream.get_ref().1.peer_certificates() {
        Some([certificate, ..]) => Some(identity::cert_info(certificate)?),
        _ => None,
    };
    let mut framed = Framed::new(tls_stream, message_codec());

    let frame = framed
        .next()
        .await
        .ok_or(Error::HandshakeIncomplete)?
        .map_err(Error::Io)?;

    // A worker that still speaks the encoding used up to protocol version 3
    // cannot read anything this version says, so it is told why it is
    // turned away in that encoding: otherwise a worker missed in an upgrade
    // would only see its connection closed.
    if let Some(remote) = legacy::hello_version(&frame) {
        let reason = format!("protocol version mismatch: head={PROTOCOL_VERSION}, node={remote}");
        let refusal = Bytes::from(legacy::refusal(PROTOCOL_VERSION, &reason));
        let _ = tokio::time::timeout(Duration::from_secs(1), framed.send(refusal)).await;
        return Err(Error::ProtocolMismatch {
            local: PROTOCOL_VERSION,
            remote: u32::from(remote),
        });
    }
    // Checked before the rest of the `Hello` is looked at: a `Hello` of
    // another version may hold things this version would not accept.
    if let Some(remote) = Message::peek_hello_version(&frame) {
        if remote != PROTOCOL_VERSION {
            let reason =
                format!("protocol version mismatch: head={PROTOCOL_VERSION}, node={remote}");
            refuse(&mut framed, &reason).await;
            return Err(Error::ProtocolMismatch {
                local: PROTOCOL_VERSION,
                remote,
            });
        }
    }
    let (node_name, heartbeat_interval_secs, probe, accepts_jobs, hello_heads) =
        match Message::decode(&frame) {
            Ok(Some(Message::Hello {
                node_name,
                heartbeat_interval_secs,
                probe,
                accepts_jobs,
                heads,
                ..
            })) => (
                node_name,
                heartbeat_interval_secs,
                probe,
                accepts_jobs,
                heads,
            ),
            Ok(Some(other)) => return Err(Error::UnexpectedMessage(Box::new(other))),
            Ok(None) => return Err(Error::UnknownMessage { expected: "Hello" }),
            Err(CodecError::Invalid(reason)) => {
                refuse(&mut framed, reason).await;
                return Err(CodecError::Invalid(reason).into());
            }
            Err(e) => return Err(e.into()),
        };

    // The list of revoked nodes may have changed a moment ago.
    read_again(&head.revoked).await;
    let is_head = certificate.as_ref().is_some_and(|c| c.is_head);
    let certified = certificate.and_then(|c| Some((c.node_id?, c.validity.not_after)));
    let heads = head.jobs.heads();
    let a_head_of_ours = |node_id: Uuid| {
        heads
            .list
            .as_ref()
            .is_some_and(|list| list.is_head(node_id))
    };
    let said_term = hello_heads.term;
    let seen_later_term = heads.list.is_some() && said_term > heads.term;
    let no_use = head.no_use().filter(|_| !probe);
    let mut forget_term = 0;
    let admitted = match certified {
        None => Err(
            "this node's certificate carries no node id; issue a new one with \
             `clusterd cert issue` on the head"
                .to_string(),
        ),
        Some((node_id, _)) if node_id == head.node_id => {
            Err("this node's certificate carries the head's own node id".to_string())
        }
        Some((node_id, _)) if head.revoked.contains(node_id) => {
            Err("this node has been revoked on the head".to_string())
        }
        Some(_) if Duration::from_secs(heartbeat_interval_secs) >= head.heartbeat_timeout => {
            Err(format!(
                "heartbeat interval of {heartbeat_interval_secs}s is not shorter than the \
                 head's heartbeat timeout of {}s",
                head.heartbeat_timeout.as_secs()
            ))
        }
        Some((node_id, _)) if is_head && !a_head_of_ours(node_id) => Err(
            "this machine holds a head's certificate and is not a head of this cluster; make \
             it the standby head with `clusterd join --standby` on the head in charge"
                .to_string(),
        ),
        // The other head is in a later term than this one. A term in which it
        // only stood for election it does not name: that one it has won.
        Some(_) if is_head && seen_later_term => {
            head.jobs
                .higher_term(said_term, format!("{node_name} has seen a later term"))
                .await;
            Err("this head is no longer in charge of the cluster".to_string())
        }
        // Whoever is let in would wait here for answers that do not come, and
        // is wanted elsewhere meanwhile: with the standby, for its vote.
        Some(_) if no_use.is_some() => Err(format!(
            "this head answers nobody for now, so that the standby takes over: its disk {}",
            no_use.unwrap_or_default()
        )),
        // A worker has: so another head may be in charge, or not at all.
        Some(admitted) if seen_later_term => {
            if head
                .jobs
                .disproves(admitted.0, format!("node '{node_name}'"), said_term)
                .await
            {
                forget_term = said_term;
                Ok(admitted)
            } else {
                Err(format!(
                    "this machine has seen term {said_term} and this head is in term {}: \
                     another head may be in charge",
                    heads.term
                ))
            }
        }
        Some(admitted) => Ok(admitted),
    };
    // The list first: whoever is turned away learns from it where to go.
    if let Some(list) = &heads.list {
        let _ = send(
            &mut framed,
            &Message::HeadList(list.clone()),
            head.limits.handshake_timeout,
        )
        .await;
    }
    let (node_id, cert_not_after) = match admitted {
        Ok(admitted) => admitted,
        Err(reason) => {
            refuse(&mut framed, &reason).await;
            return Err(Error::NodeRefused { node_name, reason });
        }
    };

    let ack = Message::HelloAck {
        protocol_version: PROTOCOL_VERSION,
        accepted: true,
        reason: None,
        forget_term,
    };
    send(&mut framed, &ack, head.limits.handshake_timeout).await?;
    Ok((
        framed,
        Peer {
            node_id,
            node_name,
            cert_not_after,
            probe,
            accepts_jobs,
            is_head,
        },
    ))
}

/// The head's periodic chores, once per heartbeat interval: keep the list of
/// revoked nodes current, and renew the head's own certificate when it falls
/// due. Both wait for the disk.
async fn housekeeping_loop(head: Arc<Head>, interval: Duration) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut shut_out = head.revoked.all();
    let mut renewal_not_before = Instant::now();

    loop {
        ticker.tick().await;
        read_again(&head.revoked).await;
        let revoked = head.revoked.all();
        for node_id in revoked.difference(&shut_out) {
            head.shut_out(*node_id).await;
        }
        shut_out = revoked;

        let validity = *head.validity.lock().unwrap_or_else(PoisonError::into_inner);
        if validity.renewal_due(SystemTime::now()) && Instant::now() >= renewal_not_before {
            let renewing = head.clone();
            if let Err(e) = aside(move || renewing.renew_own_certificate()).await {
                tracing::error!(
                    "could not renew this head's certificate, which expires on {}; \
                     trying again in an hour: {}",
                    date_of(validity.not_after),
                    e.chain()
                );
                renewal_not_before = Instant::now() + RENEWAL_RETRY_INTERVAL;
            }
        }
    }
}

/// Records the head's own resources in the node table, once per heartbeat
/// interval: what a worker says in its heartbeats.
async fn own_heartbeat_loop(head: Arc<Head>, interval: Duration) {
    let mut sampler = ResourceSampler::new(&head.data_dir);
    sampler.asking = head.asking.clone();
    sampler.slow_disk = head.limits.slow_disk;
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut was_no_use = false;

    loop {
        ticker.tick().await;
        let no_use = head.no_use();
        if no_use.is_some() != was_no_use {
            was_no_use = no_use.is_some();
            match no_use {
                Some(trouble) => tracing::error!(
                    "this head answers nobody for now, so that the standby takes over: its disk \
                     {trouble}"
                ),
                None => tracing::warn!("this head answers the others again"),
            }
        }
        let sample = sampler.sample().await;
        let snapshot = HeartbeatSnapshot {
            cpu_free_pct: sample.cpu_free_pct,
            cpu_count: sample.cpu_count,
            mem_total_bytes: sample.mem_total_bytes,
            mem_free_bytes: sample.mem_free_bytes,
            disk_free_bytes: sample.disk_free_bytes,
            running_jobs: head
                .own_jobs
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            reported_at: SystemTime::now(),
            platform: upgrade::platform(),
            build: head.upgrades.me().and_then(Executable::build),
        };
        let cert_not_after = head
            .validity
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .not_after;
        head.node_table
            .lock()
            .expect("node table mutex poisoned")
            .record_heartbeat(
                head.node_id,
                head.node_name.clone(),
                cert_not_after,
                snapshot,
            );
    }
}

// ---------------------------------------------------------------------
// Worker
// ---------------------------------------------------------------------

/// Why a connection to the head ended.
enum Ending {
    /// It was lost, or could not be made.
    Lost(Error),
    /// The worker closed it itself, to come back with the certificate it
    /// has just been issued.
    Renewed,
    /// The head this worker had just voted for closed it: it has taken
    /// over, and is to be connected to again at once.
    Voted,
    /// The worker put the executable the head sent in place of its own,
    /// and is to start again from it: the path.
    Upgraded(PathBuf),
}

/// How one connection attempt ended.
struct Ended {
    ending: Ending,
    /// How long the connection lasted after its handshake; `None` if the
    /// handshake never completed.
    connected_for: Option<Duration>,
    /// Whether it was to the head in charge, as far as this node knows now
    /// that it has ended: not one that only held on to it for its vote.
    in_charge: bool,
}

impl Ended {
    fn before_connecting(error: Error) -> Self {
        Self {
            ending: Ending::Lost(error),
            connected_for: None,
            in_charge: false,
        }
    }
}

/// Given the wait that was due after the previous failure and how the
/// latest attempt went, returns how long to wait now and the wait that
/// will be due if the next attempt fails too.
///
/// Only a connection that was established and then stayed up counts as
/// healthy. Measuring from the start of the attempt instead — as an
/// earlier version did — let an attempt that spent ten seconds failing to
/// shake hands pass for a healthy connection, so a worker facing an
/// unresponsive head never backed off at all.
fn next_backoff(backoff: Duration, connected_for: Option<Duration>) -> (Duration, Duration) {
    let was_healthy = connected_for.is_some_and(|lasted| lasted >= HEALTHY_CONNECTION_THRESHOLD);
    let wait = if was_healthy { MIN_BACKOFF } else { backoff };
    (wait, (wait * 2).min(MAX_BACKOFF))
}

/// The longest a worker waits between two attempts to reach a head, when
/// it has not heard from one for `unheard_for`.
///
/// Two seconds for as long as its jobs may be waiting for it — the head
/// moves a job that may be moved once its machine has been silent for
/// [`MOVE_AFTER`], and a worker that is cut off for less than that is to
/// be back before it does, or the job would run twice for nothing — and
/// always in a cluster with several heads, where the next head to try may
/// be the one that is taking over. Otherwise the wait grows as far as
/// [`MAX_BACKOFF`], so that a head that is gone for long is not asked
/// every two seconds.
fn longest_wait(several_heads: bool, unheard_for: Duration) -> Duration {
    if several_heads || unheard_for < MOVE_AFTER {
        QUICK_RETRY_WAIT
    } else {
        MAX_BACKOFF
    }
}

async fn run_worker(
    data_dir: PathBuf,
    config: Config,
    limits: Limits,
    me: Option<Executable>,
) -> Result<Restart, Error> {
    let head_addr = config
        .head_addr
        .as_ref()
        .expect("validated by Config::load");
    // Certificate files that are missing, unreadable or of the wrong kind
    // are not going to fix themselves: stop now with the reason, rather
    // than retry for ever where only the log would show it. (Later
    // attempts load the files again, so that replacing them takes effect
    // at the next reconnection; a failure then is retried like any other.)
    let (_, identity) = load_connector(&data_dir)?;
    let node_id = identity.node_id;
    tracing::info!(%node_id, "worker started; head is at {head_addr}");
    if identity.validity.expired(SystemTime::now()) {
        // Not fatal: the clock of a machine that has just booted may be
        // wrong, and the files may be replaced while this agent runs.
        tracing::error!(
            %node_id,
            "this node's certificate expired on {}, so the head will refuse it and it can \
             no longer renew by itself. On the head, run `clusterd cert issue --name {} \
             --node-id {node_id} --out <dir>` and copy the files from <dir> into {}",
            date_of(identity.validity.not_after),
            config.node_name,
            data_dir.display()
        );
    }

    // The jobs this worker holds, which go on running whether or not there
    // is a connection to tell the head about them.
    let mut jobs = HeldJobs::start(&data_dir, limits, config.accepts_jobs())?;
    // And what it knows of the heads, which it keeps on disk.
    let known = Arc::new(Known::load(&data_dir, limits.slow_disk)?);
    let _closing = Closing(known.clone());
    let link = jobs.link();
    let ended = tokio::select! {
        exe = follow_the_head(&data_dir, &config, limits, &link, &known, me.as_ref()) => {
            Ok(Restart { exe })
        }
        error = jobs.failed() => Err(error),
    };
    // Before this agent starts again: the next one opens the same jobs, and
    // collects the processes that this one started for them.
    jobs.stop().await;
    ended
}

/// Keeps this worker connected to the head in charge, whichever that is.
/// Returns once this worker has been upgraded, with the executable to start
/// again from.
///
/// With several heads, it does not wait to look at the others once the one in
/// charge is lost: the sooner it is there to vote, the sooner one of them
/// takes over.
async fn follow_the_head(
    data_dir: &Path,
    config: &Config,
    limits: Limits,
    jobs: &JobsLink,
    known: &Arc<Known>,
    me: Option<&Executable>,
) -> PathBuf {
    // One sampler for the whole process, not one per connection: its CPU
    // reading is a delta against the previous sample, so a fresh sampler
    // on every reconnect would make each first heartbeat meaningless.
    let mut sampler = ResourceSampler::new(data_dir);
    sampler.slow_disk = limits.slow_disk;
    let head_addr = config.head_addr.as_deref();
    let silence_limit = Duration::from_secs(config.heartbeat_timeout_secs);
    let mut backoff = MIN_BACKOFF;
    // Why no head could be reached, since one was the last time.
    let mut unreachable = Repeated::default();

    loop {
        jobs.unstuck(limits.disk_patience).await;
        // With several heads: once the one in charge has been silent for
        // as long as a head waits before giving up on a worker, it is
        // lost, and the others are looked at first.
        let several = known.with(HeadState::several_heads);
        let lost = several && known.lost_for() >= silence_limit;
        let targets = known.targets(head_addr, lost);
        let mut ended = None;
        let mut failures = Vec::new();
        for target in &targets {
            let attempt = connect_and_heartbeat(
                data_dir,
                config,
                &target.addr,
                limits,
                &mut sampler,
                jobs,
                known,
                lost,
                None,
                me,
            )
            .await;
            match attempt.ending {
                Ending::Lost(error) if attempt.connected_for.is_none() => {
                    failures.push(format!("{}: {}", target.addr, error.chain()));
                }
                // A head that is not in charge held on to this machine for
                // its vote, and let it go: it does not take over, at least
                // for now. Starting over would lead back to it, again and
                // again, and never to the head in charge, which may well be
                // back: that one is looked for next.
                Ending::Lost(error) if !attempt.in_charge => failures.push(format!(
                    "{}: is not in charge, and did not take over ({})",
                    target.addr,
                    error.chain()
                )),
                // It was connected: look again at where to go, now.
                _ => {
                    ended = Some(attempt);
                    break;
                }
            }
        }
        let was_connected = ended.is_some();
        let connected_for = match ended {
            Some(Ended {
                ending: Ending::Upgraded(exe),
                ..
            }) => return exe,
            Some(Ended {
                ending: Ending::Renewed,
                ..
            }) => {
                tracing::info!("reconnecting with the renewed certificate");
                continue;
            }
            Some(Ended {
                ending: Ending::Voted,
                ..
            }) => {
                tracing::info!("the head this machine voted for has taken over; connecting to it");
                continue;
            }
            Some(Ended {
                ending: Ending::Lost(error),
                connected_for,
                ..
            }) => {
                tracing::warn!("lost connection to head: {}", error.chain());
                unreachable = Repeated::default();
                connected_for
            }
            None => {
                let why = failures.join("; ");
                if let Some(again) = unreachable.is_due(&why) {
                    tracing::warn!(
                        "could not connect to the head: {why}; trying again and again{again}"
                    );
                }
                None
            }
        };
        let looked = Looked {
            lost,
            connected_for,
        };
        let (wait, next) = looked.again_in(known, silence_limit, backoff);
        backoff = next;
        if was_connected {
            tracing::info!("looking for the head again in {:.1} s", wait.as_secs_f64());
        }
        tokio::time::sleep(wait).await;
    }
}

/// A round in which a worker has looked for a head.
struct Looked {
    /// Whether it had lost the head in charge before that.
    lost: bool,
    /// For how long it was connected to one, if it was.
    connected_for: Option<Duration>,
}

impl Looked {
    /// How long to wait before the next round, and with what to go on after
    /// that: see [`next_backoff`]. The head in charge is lost once it has been
    /// silent for `silence_limit`.
    ///
    /// What counts is what the worker knows by now. While it was connected, the
    /// cluster may have got its standby.
    fn again_in(
        &self,
        known: &Known,
        silence_limit: Duration,
        backoff: Duration,
    ) -> (Duration, Duration) {
        let several = known.with(HeadState::several_heads);
        let unheard_for = known.lost_for();
        let longest = longest_wait(several, unheard_for);
        let (wait, next) = next_backoff(backoff, self.connected_for);
        let mut wait = wait.min(longest);
        // The others have been looked at, if the head in charge was lost
        // before this round — unless it was there again for long enough to
        // be lost anew.
        let was_there = |lasted| lasted >= silence_limit;
        let looked = self.lost && !self.connected_for.is_some_and(was_there);
        if several && !looked {
            wait = wait.min(silence_limit.saturating_sub(unheard_for));
        }
        (wait, next.min(longest))
    }
}

/// What a node knows of the heads (see `crate::heads`), shared by its
/// tasks, and when it last heard from the head in charge. Every change is
/// on disk before it is acted on, but for one that nothing depends on: see
/// [`Known::reached`].
pub(crate) struct Known {
    data_dir: PathBuf,
    state: Mutex<HeadState>,
    /// Held while it is changed, which waits for the disk. To look at what
    /// is known, as the tasks that serve connections do all the time, does
    /// not wait for that.
    changing: Mutex<Changing>,
    heard: Mutex<Option<Instant>>,
    /// The latest list of heads that this node was shown while it connected,
    /// whether it has taken that or not: see [`HeadState::targets`].
    shown: Mutex<Option<HeadList>>,
    started: Instant,
    slow_disk: SlowDisk,
}

/// What concerns only those who change what is known.
#[derive(Default)]
struct Changing {
    /// Nothing is to be changed any more: see [`Known::close`].
    closed: bool,
    /// The term this head, a standby, stands for election in: see
    /// [`Known::stand`].
    stands_in: Option<u64>,
    /// Whether the last change is on disk.
    written: Written,
}

/// What came of writing a change down. One that the disk has refused has not
/// been made, as far as this node is concerned.
#[derive(Default, PartialEq)]
enum Written {
    #[default]
    Yes,
    /// It was refused, and the file is as it was.
    No,
    /// It was refused, but the file may hold it all the same. It does if all
    /// that the disk would not say is that it is there for good.
    Perhaps,
}

/// Closes a [`Known`] when dropped: see [`Known::close`].
struct Closing(Arc<Known>);

impl Drop for Closing {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl Known {
    /// What the worker whose data directory is `data_dir` knows of the
    /// heads. A record that is damaged is no reason to stop: a worker that
    /// knows nothing has no vote to give, goes to the head it was joined
    /// to, and is told all there is to know by the head in charge.
    pub(crate) fn load(data_dir: &Path, slow_disk: SlowDisk) -> Result<Self, Error> {
        HeadState::settle(data_dir);
        let state = match HeadState::load(data_dir) {
            Ok(state) => state,
            Err(e @ (Error::ParseHeads { .. } | Error::HeadsDamaged { .. })) => {
                tracing::warn!(
                    "starting without what this machine knew of the heads: {}",
                    e.chain()
                );
                HeadState::fresh(data_dir)
            }
            Err(e) => return Err(e),
        };
        Ok(Self::with_state(data_dir, state, slow_disk))
    }

    pub(crate) fn with_state(data_dir: &Path, state: HeadState, slow_disk: SlowDisk) -> Self {
        Self {
            data_dir: data_dir.to_path_buf(),
            state: Mutex::new(state),
            changing: Mutex::default(),
            heard: Mutex::new(None),
            shown: Mutex::new(None),
            started: Instant::now(),
            slow_disk,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HeadState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn changing(&self) -> std::sync::MutexGuard<'_, Changing> {
        self.changing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn with<T>(&self, look: impl FnOnce(&HeadState) -> T) -> T {
        look(&self.lock())
    }

    pub(crate) fn snapshot(&self) -> HeadState {
        self.lock().clone()
    }

    /// Whether the head `head` is the one in charge, as far as this node
    /// knows. With one head, that one is.
    fn in_charge(&self, head: Option<Uuid>) -> bool {
        self.with(|heads| !heads.several_heads() || head.is_some_and(|id| heads.is_active(id)))
    }

    /// Changes what is known, if `change` says that it changed something:
    /// on disk first. If the disk does not take it, nothing is changed.
    pub(crate) fn update<T>(
        &self,
        change: impl FnOnce(&mut HeadState) -> (bool, T),
    ) -> Result<T, Error> {
        self.change(|state, _| change(state))
    }

    /// [`Known::update`], for a change that has to do with [`Changing`] too.
    fn change<T>(
        &self,
        change: impl FnOnce(&mut HeadState, &mut Changing) -> (bool, T),
    ) -> Result<T, Error> {
        let mut changing = self.changing();
        if changing.closed {
            return Err(Error::Stopping);
        }
        let mut next = self.snapshot();
        let (changed, value) = change(&mut next, &mut changing);
        if changed {
            self.slow_disk.wait();
            if let Err(refused) = next.save(&self.data_dir) {
                changing.written = match self.is_on_disk() {
                    true => Written::No,
                    false => Written::Perhaps,
                };
                return Err(refused);
            }
            changing.written = Written::Yes;
            *self.lock() = next;
        }
        Ok(value)
    }

    /// Whether the file says what is known, but for what goes there only with
    /// the next change ([`Known::reached`]), and nothing else may be on disk.
    fn is_on_disk(&self) -> bool {
        let known = self.snapshot();
        HeadState::look(&self.data_dir).is_ok_and(|(mut there, perhaps_later)| {
            there.reached.clone_from(&known.reached);
            there == known && !perhaps_later
        })
    }

    /// Whether the disk would take a change: whether there is room for one,
    /// say. If it refused the last, it is tried in earnest, with what is known
    /// already; to do so each time would be to wait twice for a disk that is
    /// busy.
    pub(crate) fn can_write(&self) -> Result<(), Error> {
        self.change(|state, changing| match changing.written {
            Written::Yes => (false, state.could_save(&self.data_dir)),
            Written::No | Written::Perhaps => (true, Ok(())),
        })?
    }

    /// [`Known::update`], for a task that has others waiting on its thread.
    async fn update_aside<T: Send + 'static>(
        self: &Arc<Self>,
        change: impl FnOnce(&mut HeadState) -> (bool, T) + Send + 'static,
    ) -> Result<T, Error> {
        let known = self.clone();
        aside(move || known.update(change)).await
    }

    /// Has this node, the standby head `me`, stand for election in `term`:
    /// until it has won ([`Known::win`]), or takes a list from the head in
    /// charge, whom it follows with that. False if that head is not lost — it
    /// was heard from less than `silence` ago — or `term` has been seen
    /// already; or if this head may not take over, by the list it has. The head
    /// in charge goes by that, once it knows that this one has that list.
    ///
    /// Nobody hears of `term` from this head before it has won. The head in
    /// charge, should it be back, would step down for a head that is in
    /// charge in a later term; and if this one then never is, for one of the
    /// votes it needs does not come, nobody would be, nor could be, with both
    /// heads there. So nothing is written down either: this head's own vote
    /// is, together with that it has won. Nobody else asks for it.
    pub(crate) fn stand(&self, me: Uuid, term: u64, silence: Duration) -> Result<bool, Error> {
        self.change(|state, changing| {
            let lost = self.lost_for() >= silence;
            let stands = lost && state.term < term && state.may_take_over(me);
            changing.stands_in = stands.then_some(term);
            (false, stands)
        })
    }

    /// Notes that this head has won the vote of the term of `list`, in which
    /// that head is in charge: enough others have voted for it, and it gives
    /// itself its own vote. False, and nothing has changed, if it does not
    /// stand in that term any more, or the head in charge has been heard from
    /// less than `silence` ago.
    pub(crate) fn win(&self, list: HeadList, silence: Duration) -> Result<bool, Error> {
        self.change(|state, changing| {
            let stands = changing.stands_in.take() == Some(list.term);
            if !stands || state.term >= list.term || self.lost_for() < silence {
                return (false, false);
            }
            state.win(list);
            (true, true)
        })
    }

    /// Takes a list that the head in charge has sent, unless this node has it
    /// or a later one. `reached` is the head it came from, and where that was
    /// reached. Says why if it does not take the list, for this node has seen
    /// a later term: such a list must not be acknowledged.
    ///
    /// Of a list that its standby has taken, that head may conclude that this
    /// one follows it: it has not won a vote, nor will it win one that it has
    /// asked for before.
    fn take(
        &self,
        list: HeadList,
        reached: Option<(Uuid, &str)>,
    ) -> Result<Result<(), String>, Error> {
        self.change(|state, changing| match state.take_list(list) {
            Ok(mut changed) => {
                changing.stands_in = None;
                // A machine joined while the cluster had one head has not
                // noted where it reaches it; with a standby, that is where to
                // look should this head be the one to take over.
                if let Some((head, addr)) = reached.filter(|_| state.several_heads()) {
                    changed |= state.reached_at(head, addr);
                }
                // Nor must it be found on disk later that it has won.
                (changed || changing.written == Written::Perhaps, Ok(()))
            }
            Err(why) => (false, Err(why)),
        })
    }

    /// [`Known::take`], for a list that came to a standby with its copy: one
    /// that is not taken is an error like any other there.
    pub(crate) fn follow(&self, list: HeadList) -> Result<(), Error> {
        self.take(list, None)?
            .map_err(|why| Error::Replica(format!("not taking the list of heads: {why}")))
    }

    /// Waits for a change that is being written, and has none made after it.
    /// For when whoever keeps it is done: a task that was stopped may have
    /// left something to be written still, and who comes next — this head in
    /// another role, another agent — reads the file and changes it.
    fn close(&self) {
        self.changing().closed = true;
    }

    /// The head in charge was heard from at `at`.
    fn heard_at(&self, at: Instant) {
        let mut heard = self.heard.lock().unwrap_or_else(PoisonError::into_inner);
        *heard = Some(heard.map_or(at, |before| before.max(at)));
    }

    /// When the head in charge was last heard from, if it was since this
    /// started.
    fn last_heard(&self) -> Option<Instant> {
        *self.heard.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// For how long the head in charge has not been heard from: since this
    /// started, if it never was.
    fn lost_for(&self) -> Duration {
        self.last_heard().unwrap_or(self.started).elapsed()
    }

    /// Where to look for the head in charge: see [`HeadState::targets`].
    pub(crate) fn targets(&self, fallback: Option<&str>, lost: bool) -> Vec<Target> {
        let shown = self.shown.lock().unwrap_or_else(PoisonError::into_inner);
        self.with(|heads| heads.targets(shown.as_ref(), fallback, lost))
    }

    /// Keeps what was learned while connecting to `addr`.
    pub(crate) fn learn(&self, addr: &str, learned: Learned) {
        for list in &learned.lists {
            let mut shown = self.shown.lock().unwrap_or_else(PoisonError::into_inner);
            if shown.as_ref().is_none_or(|before| list.newer_than(before)) {
                *shown = Some(list.clone());
            }
        }
        let kept = self.change(|state, changing| {
            let mut changed = false;
            if let (Some(said), Some(list)) = (learned.forget, learned.lists.last()) {
                if state.go_back(said, list.clone()) {
                    tracing::warn!(
                        "no head is in charge in term {said}, says the one in charge in term \
                         {}: going back to that",
                        list.term
                    );
                    changed = true;
                }
            }
            for list in learned.lists {
                changed |= state.take_list(list).unwrap_or(false);
            }
            if changed {
                // What it stood by is no longer so. That a head which turned
                // it away has the list it had is no reason, though.
                changing.stands_in = None;
            }
            if let Some(head) = learned.head.filter(|&head| state.is_active(head)) {
                changed |= state.several_heads() && state.reached_at(head, addr);
            }
            (changed, ())
        });
        if let Err(e) = kept {
            tracing::error!("{}", e.chain());
        }
        if let Some(head) = learned.head {
            self.reached(head, addr);
        }
    }

    /// Notes that `head` was reached at `addr`, if the cluster has several
    /// heads: where to look for it first, should it be the one to take
    /// over, whatever the list says.
    ///
    /// It goes to the disk with the next change, and is not waited for. A
    /// worker that has lost the head in charge reaches the standby for the
    /// first time when that needs its vote, and says at once whether it would
    /// give it; the vote itself is the next change.
    fn reached(&self, head: Uuid, addr: &str) {
        let _changing = self.changing();
        let mut state = self.lock();
        if state.several_heads() {
            state.reached_at(head, addr);
        }
    }

    /// A head list arrived from `head`, reached at `addr`: kept if it is more
    /// recent. Answers with what this node has on disk then: the latest term
    /// it has seen, and the version of its list of that term.
    ///
    /// That is not always what it was sent. It may have seen a later term than
    /// a head that is behind; or its disk refuses the list, and it goes by the
    /// one it had. If it cannot tell what is on its disk, it names no term.
    pub(crate) fn take_list(&self, list: HeadList, head: Option<Uuid>, addr: &str) -> Message {
        match self.take(list, head.map(|head| (head, addr))) {
            Ok(Ok(())) => {}
            Ok(Err(why)) => tracing::warn!("not taking a head list: {why}"),
            Err(e) => tracing::error!("{}", e.chain()),
        }
        let changing = self.changing();
        let (term, version) = match changing.written {
            Written::Perhaps => (0, 0),
            Written::Yes | Written::No => self.with(|heads| (heads.term, heads.version())),
        };
        Message::HeadListAck { term, version }
    }

    /// A head asks for this node's vote; `its` is the list it has shown.
    /// Given only once it is on disk. With `trial`, it asks what the answer
    /// would be, and nothing changes: it would be no if there is no room on
    /// that disk, for example.
    pub(crate) fn vote(
        &self,
        term: u64,
        candidate: Uuid,
        its: Option<&HeadList>,
        lost_active: bool,
        trial: bool,
    ) -> Message {
        let able = if trial { self.can_write() } else { Ok(()) };
        let vote = |state: &mut HeadState| match state.vote(term, candidate, its, lost_active) {
            Ok(()) => (!trial, Ok(())),
            Err(why) => (false, Err(why)),
        };
        let decided = able.and_then(|()| self.update(vote));
        let (granted, reason) = match decided {
            Ok(Ok(())) => (true, String::new()),
            Ok(Err(why)) => (false, why),
            Err(e) => (
                false,
                format!("this machine cannot record its vote: {}", e.chain()),
            ),
        };
        if granted && !trial {
            tracing::warn!(%candidate, "voted for another head to take over, in term {term}");
        }
        Message::Vote {
            term,
            granted,
            reason: truncated(&reason, MAX_REASON_LEN).to_string(),
            trial,
        }
    }
}

/// Connects to the head, completes the handshake, then heartbeats until the
/// connection ends for any reason. `follow_the_head` owns all retry/backoff
/// policy in one place rather than this function looping itself.
///
/// `lost` is whether this node has lost the head in charge, which it says
/// in its `Hello`. `standby` is what the standby head has besides, when this
/// is that connecting to the head in charge. `me` is the executable this
/// agent runs, if it can tell: what its heartbeats say it runs, and what
/// an upgrade replaces.
#[allow(clippy::too_many_arguments)]
async fn connect_and_heartbeat(
    data_dir: &Path,
    config: &Config,
    head_addr: &str,
    limits: Limits,
    sampler: &mut ResourceSampler,
    jobs: &JobsLink,
    known: &Arc<Known>,
    lost: bool,
    standby: Option<AsStandby<'_>>,
    me: Option<&Executable>,
) -> Ended {
    let timeout = if known.with(HeadState::several_heads) {
        limits.handshake_timeout.min(HEADS_CONNECT_TIMEOUT)
    } else {
        limits.handshake_timeout
    };
    let state = known.snapshot();
    let mut learned = Learned::default();
    let handshake = connect(
        data_dir,
        config,
        head_addr,
        timeout,
        false,
        &state,
        lost,
        &mut learned,
    );
    let outcome = tokio::time::timeout(timeout, handshake)
        .await
        .unwrap_or(Err(Error::HandshakeTimeout(timeout)));
    let (mut framed, identity, key_exchange) = match outcome {
        Ok(connected) => connected,
        Err(error) => {
            // Among what it learned may be where to go instead.
            let (known, addr) = (known.clone(), head_addr.to_string());
            aside(move || known.learn(&addr, learned)).await;
            return Ended::before_connecting(error);
        }
    };
    tracing::info!("connected to head at {head_addr} (key exchange: {key_exchange})");

    let connected_at = Instant::now();
    let head_id = learned.head;
    let desk = Desk {
        data_dir: data_dir.to_path_buf(),
        identity,
        known: known.clone(),
        head_id,
        head_addr: head_addr.to_string(),
        head_list: None,
        lost_active: lost,
        me: me.cloned(),
        renewal: None,
        upgrading: None,
    };
    let ending = heartbeat_until_ended(
        &mut framed,
        config,
        limits,
        sampler,
        jobs,
        standby,
        desk,
        learned,
    )
    .await;
    Ended {
        ending,
        connected_for: Some(connected_at.elapsed()),
        in_charge: known.in_charge(head_id),
    }
}

/// What a standby head has for its connection to the head in charge that no
/// worker has.
#[derive(Clone, Copy)]
struct AsStandby<'a> {
    /// Its copy of all that head knows.
    copy: &'a CopyLink,
    /// When the certificate it has now is valid, which it renews itself; and
    /// when it was, that it had before it connected.
    validity: &'a Mutex<Validity>,
    connects_with: Validity,
}

impl AsStandby<'_> {
    /// Whether it has renewed its certificate since.
    fn renewed(&self) -> bool {
        let validity = self.validity.lock();
        *validity.unwrap_or_else(PoisonError::into_inner) != self.connects_with
    }
}

/// What a worker knows about the certificate it connected with.
struct WorkerIdentity {
    node_id: Uuid,
    validity: Validity,
}

/// A key pair generated for a renewal whose certificate has been asked
/// for and has not arrived yet.
struct PendingRenewal {
    key_pem: String,
    public_key: Vec<u8>,
}

/// How a connection to the head ended that could not be read from.
fn cannot_be_read(e: std::io::Error) -> Error {
    if closed_without_goodbye(&e) {
        Error::ConnectionClosed
    } else {
        Error::Io(e)
    }
}

/// Adds to `inbox`, up to [`INBOX_LIMIT`] frames, what has arrived and only
/// has to be read. Returns how the connection ended, if that comes next.
fn read_what_is_here(
    framed: &mut WorkerConnection,
    inbox: &mut Vec<bytes::BytesMut>,
) -> Option<Error> {
    while inbox.len() < INBOX_LIMIT {
        // All of it, however long this task has gone without waiting.
        match unconstrained(framed.next()).now_or_never() {
            Some(Some(Ok(frame))) => inbox.push(frame),
            Some(Some(Err(e))) => return Some(cannot_be_read(e)),
            Some(None) => return Some(Error::ConnectionClosed),
            None => break,
        }
    }
    None
}

/// Passes what the head sent on to whatever deals with it: the thread of the
/// jobs, `copy` for that of a standby's copy, or `chores`. None of that is
/// waited for.
fn take_in(
    inbox: Vec<bytes::BytesMut>,
    standby: bool,
    jobs: &JobsLink,
    copy: &mut Vec<Message>,
    chores: &mut Chores,
) {
    for frame in inbox {
        let message = match Message::decode(&frame) {
            Ok(Some(message)) => message,
            // A kind of message added by a later version of the head:
            // nothing to do.
            Ok(None) => continue,
            // A frame that does not decode is noted and skipped rather than
            // treated as fatal.
            Err(e) => {
                tracing::debug!("ignoring a frame from the head that does not decode: {e}");
                continue;
            }
        };
        match message {
            // What the head wants done about a job, or has taken note of
            // about one.
            Message::JobAssign { .. }
            | Message::JobCancel { .. }
            | Message::JobInput { .. }
            | Message::JobOutputAck { .. }
            | Message::JobFilesAck { .. }
            | Message::JobResultAck { .. } => jobs.tell(message),
            // What a standby head is sent by the head in charge, to keep its
            // copy, and what that wants to have of it.
            Message::ReplicaRow { .. }
            | Message::ReplicaSpec { .. }
            | Message::ReplicaForget { .. }
            | Message::ReplicaSnapshot { .. }
            | Message::ReplicaHeads { .. }
            | Message::ReplicaFile { .. }
            | Message::ReplicaFileAck { .. }
            | Message::ReplicaRevoked { .. } => {
                if standby {
                    copy.push(message);
                }
            }
            // A head that wants to take over. A standby is not asked, and
            // does not answer.
            Message::VoteRequest { .. } if standby => {}
            Message::VoteRequest { .. }
            | Message::HeadList(_)
            | Message::CertRenewed { .. }
            | Message::CertRenewRefused { .. }
            | Message::UpgradeOffer { .. }
            | Message::UpgradePiece { .. } => chores.add(Chore::Heed(message)),
            // `HeartbeatAck`, or nothing for a node to do.
            _ => {}
        }
    }
}

/// Serves a connection to a head, to which this node has just shown who it
/// is, until that ends.
///
/// Nothing in here waits for the disk, which may take seconds over a write
/// if something else on this machine keeps it busy: a node that says nothing
/// meanwhile is taken for one that is gone. What the head sends is passed on
/// to where it is dealt with — the thread that sees to the jobs (`held`),
/// that of a standby's copy (`jobs::replica`), or a list of chores
/// (`chores`) — and what comes of it is said to the head as it comes. What
/// has arrived when the connection ends is passed on like the rest.
#[allow(clippy::too_many_arguments)]
async fn heartbeat_until_ended(
    framed: &mut WorkerConnection,
    config: &Config,
    limits: Limits,
    sampler: &mut ResourceSampler,
    jobs: &JobsLink,
    standby: Option<AsStandby<'_>>,
    desk: Desk,
    learned: Learned,
) -> Ending {
    let replica = standby.map(|standby| standby.copy);
    let mut ticker = tokio::time::interval(Duration::from_secs(config.heartbeat_interval_secs));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // The head answers every heartbeat. If nothing has come back for this
    // long, the head is gone even though the connection looks open: a
    // machine that lost power or network does not close its connections,
    // and TCP alone takes many minutes to give up on one.
    let silence_limit = Duration::from_secs(config.heartbeat_timeout_secs);
    let mut head_last_heard = tokio::time::Instant::now();
    // When the head was last heard from, for `known`, if that has not been
    // told: only of the one in charge is it.
    let mut heard: Option<Instant> = None;

    let known = desk.known.clone();
    let head_id = desk.head_id;
    let me = desk.me.clone();
    let validity = desk.identity.validity;
    let mut renewal_not_before = Instant::now();
    let mut chores = Chores::at(desk);
    chores.add(Chore::Learn(learned));
    // What there is to say about the jobs held here: to the head in charge,
    // and to no other. A node may only have come to this one to vote for it.
    let mut about_jobs: Option<mpsc::UnboundedReceiver<Message>> = None;
    // Of a standby: what has arrived of the copy, and the answers to what
    // was passed on of it before, once that is on disk. One lot is written
    // at a time, and what arrives meanwhile makes the next. The first
    // answer is to say what this head has of the files.
    let mut copy: Vec<Message> = Vec::new();
    let mut applying: Option<Answers> = replica.map(CopyLink::inventory);
    // That may take a while, if something was in the way of the copy. What
    // that is, the head is told first.
    let mut first_of_all: Vec<Message> = replica
        .and_then(CopyLink::trouble)
        .map(|why| Message::ReplicaTrouble {
            reason: upgrade::reason(&why),
        })
        .into_iter()
        .collect();

    let ending = loop {
        chores.go_on();
        let mut inbox: Vec<bytes::BytesMut> = Vec::new();
        let mut to_say: Vec<Message> = std::mem::take(&mut first_of_all);
        // How the connection ended, if it has.
        let mut over: Option<Error> = None;
        // Nothing more is taken in while there is plenty to deal with; and
        // a head that is not listened to is not one that has gone quiet.
        let jobs_have_room = jobs.has_room();
        let listening =
            jobs_have_room && copy.len() < INBOX_LIMIT && chores.waiting() < INBOX_LIMIT;
        tokio::select! {
            // In this order, and the first that is ready is taken: the
            // clock before what the head sent, so that a stream of pieces
            // from the head does not hold up the heartbeat; what the head
            // sent before the silence limit, so that a head whose answers
            // are waiting to be read — this agent has just spent a while
            // sending — is not taken for one that has gone quiet.
            biased;
            _ = ticker.tick() => {
                if jobs.stuck_for() >= limits.disk_patience {
                    break Ending::Lost(Error::DiskStuck(limits.disk_patience));
                }
                let sample = sampler.sample().await;
                to_say.push(Message::Heartbeat {
                    cpu_free_pct: sample.cpu_free_pct,
                    cpu_count: sample.cpu_count,
                    mem_total_bytes: sample.mem_total_bytes,
                    mem_free_bytes: sample.mem_free_bytes,
                    disk_free_bytes: sample.disk_free_bytes,
                    running_jobs: jobs.held(),
                    agent_version: env!("CARGO_PKG_VERSION").to_string(),
                    timestamp: SystemTime::now(),
                    platform: upgrade::platform(),
                    build: me.as_ref().and_then(Executable::build),
                });
                if let Some(standby) = standby {
                    // A head issues its certificate itself, and connects with
                    // the new one from then on.
                    if standby.renewed() {
                        break Ending::Renewed;
                    }
                } else if validity.renewal_due(SystemTime::now())
                    && Instant::now() >= renewal_not_before
                    && known.in_charge(head_id)
                {
                    // Ask for a new certificate once this one is a third of
                    // the way through its life — of the head in charge.
                    renewal_not_before = Instant::now() + RENEWAL_RETRY_INTERVAL;
                    chores.add(Chore::AskForCertificate);
                }
            }
            answers = async { applying.as_mut().expect("is waited for").await },
                if applying.is_some() =>
            {
                applying = None;
                match answers {
                    Ok(Ok(answers)) => to_say.extend(answers),
                    Ok(Err(e)) => {
                        // Applied in part or not at all, so not answered:
                        // the head in charge sends it all again, with a
                        // copy, on the next connection. What came behind it
                        // is of no use without it.
                        copy.clear();
                        break Ending::Lost(e);
                    }
                    // Whoever keeps it is gone, and this head with it.
                    Err(_) => break Ending::Lost(Error::ConnectionClosed),
                }
            }
            done = chores.done() => match done {
                Done::Nothing => {}
                Done::Say(message) => to_say.push(message),
                Done::Arrived(message) => {
                    to_say.push(message);
                    chores.add_first(Chore::Install);
                }
                Done::Renewed => break Ending::Renewed,
                Done::Upgraded(exe) => {
                    // Said before this agent goes, if it can be; the head
                    // learns it anyway, from the heartbeats of the agent it
                    // becomes.
                    let installed = Message::UpgradeDone {
                        installed: true,
                        reason: String::new(),
                    };
                    let _ = send(framed, &installed, silence_limit).await;
                    break Ending::Upgraded(exe);
                }
            },
            frame = framed.next(), if listening => {
                over = match frame {
                    Some(Ok(frame)) => {
                        inbox.push(frame);
                        // And what has arrived behind it already, to be
                        // passed on together: a standby writes many messages
                        // of its copy to disk at once.
                        read_what_is_here(framed, &mut inbox)
                    }
                    Some(Err(e)) => Some(cannot_be_read(e)),
                    None => Some(Error::ConnectionClosed),
                };
                // Whatever it is, the head sent it, so the head is alive.
                if !inbox.is_empty() {
                    head_last_heard = tokio::time::Instant::now();
                    heard = Some(Instant::now());
                }
            }
            message = async { about_jobs.as_mut().expect("is listened to").recv().await },
                if about_jobs.is_some() => match message {
                    Some(message) => to_say.push(message),
                    // Whoever sees to them is gone, and this agent with it.
                    None => break Ending::Lost(Error::ConnectionClosed),
                },
            // On with listening.
            () = jobs.room(), if !jobs_have_room => {}
            _ = tokio::time::sleep_until(head_last_heard + silence_limit), if listening => {
                break Ending::Lost(Error::HeadSilent(silence_limit));
            }
        }

        take_in(inbox, replica.is_some(), jobs, &mut copy, &mut chores);
        if let Some(replica) = replica.filter(|_| applying.is_none() && !copy.is_empty()) {
            applying = Some(replica.apply(std::mem::take(&mut copy)));
        }
        let in_charge = known.in_charge(head_id);
        if let Some(at) = heard.take_if(|_| in_charge) {
            known.heard_at(at);
        }
        if let Some(error) = over {
            break Ending::Lost(error);
        }
        if in_charge {
            let about_jobs = about_jobs.get_or_insert_with(|| jobs.listen());
            while to_say.len() < BREATH {
                let Ok(message) = about_jobs.try_recv() else {
                    break;
                };
                to_say.push(message);
            }
        } else {
            about_jobs = None;
        }
        for message in &to_say {
            if let Err(error) = send(framed, message, silence_limit).await {
                over = Some(error);
                break;
            }
        }
        if let Some(error) = over {
            // It may have said something before it was gone.
            let mut inbox = Vec::new();
            let _ = read_what_is_here(framed, &mut inbox);
            take_in(inbox, replica.is_some(), jobs, &mut copy, &mut chores);
            break Ending::Lost(error);
        }
    };

    // The rest of what has arrived of the copy: there is nobody to answer any
    // more, but it is there. If this head is to take over now, it is all that
    // is left of what the one in charge knew last.
    if let Some(replica) = replica.filter(|_| !copy.is_empty()) {
        drop(replica.apply(copy));
    }
    let Ending::Lost(error) = ending else {
        return ending;
    };
    let decided = chores.finish().await;
    if let Some(at) = heard.take_if(|_| known.in_charge(head_id)) {
        known.heard_at(at);
    }
    match decided {
        Some(ending) => ending,
        // It closed the connection, whichever way that showed.
        None if chores.voted() && !matches!(error, Error::HeadSilent(_)) => Ending::Voted,
        None => Ending::Lost(error),
    }
}

/// Checks the certificate the head sent in answer to a renewal request
/// and, if it is what was asked for and would be accepted, puts it and its
/// key in place of the current ones. Returns the new certificate's
/// validity.
///
/// Everything is checked before the disk is touched, because after it the
/// old pair is gone: a certificate that the head would then refuse would
/// lock this node out for good.
fn install_renewed_certificate(
    data_dir: &Path,
    identity: &WorkerIdentity,
    renewal: PendingRenewal,
    cert_der: &[u8],
) -> Result<Validity, Error> {
    let unusable = |why: &str| Error::RenewedCertUnusable(why.to_string());

    let info = identity::cert_info(cert_der)?;
    if info.node_id != Some(identity.node_id) {
        return Err(unusable("it is for another node"));
    }
    if info.is_head {
        return Err(unusable("it is a head's certificate"));
    }
    if info.public_key != renewal.public_key {
        return Err(unusable("it is not for the key that was sent"));
    }
    if info.validity.not_after <= identity.validity.not_after {
        return Err(unusable("it does not last longer than the current one"));
    }
    let cert = CertificateDer::from(cert_der.to_vec());
    let ca_cert_path = config::ca_cert_path(data_dir);
    tls::verify_worker_cert(tls::load_ca_root_store(&ca_cert_path)?, &cert)
        .map_err(|e| Error::RenewedCertUnusable(e.chain().to_string()))?;

    let pair = PemPair {
        cert_pem: identity::cert_der_to_pem(cert_der),
        key_pem: renewal.key_pem,
    };
    // Lastly, that rustls takes the pair as a client identity, which
    // includes that the key belongs to the certificate.
    tls::client_config(
        tls::identity_from_pem(&pair)?,
        tls::load_ca_root_store(&ca_cert_path)?,
    )
    .map_err(|e| Error::RenewedCertUnusable(e.chain().to_string()))?;

    identity::install_identity(data_dir, &pair)?;
    Ok(info.validity)
}

/// Tries once what a worker's agent does first: connect to the head and
/// complete the handshake, within `within`. `clusterd join` runs this on a
/// machine it has just enrolled, to say at once — and why — if the machine
/// cannot in fact join, rather than leave an agent retrying in silence.
///
/// It goes all the way to the head's `HelloAck` on purpose. A firewall may
/// let a TCP connection open and then drop everything sent on it, and a
/// head may refuse a node it can be reached by; only the whole handshake
/// shows that this worker will be accepted. The `Hello` is marked as a
/// trial, so the head answers without counting the node as connected —
/// and without closing the connection that node's agent may have.
pub async fn check_head(data_dir: &Path, within: Duration) -> Result<(), Error> {
    let config = Config::load(data_dir)?;
    let head_addr = config
        .head_addr
        .clone()
        .ok_or(Error::WorkerMissingHeadAddr)?;
    let heads = HeadState::load(data_dir)?;
    let mut learned = Learned::default();
    let trial = connect(
        data_dir,
        &config,
        &head_addr,
        within,
        true,
        &heads,
        false,
        &mut learned,
    );
    match tokio::time::timeout(within, trial).await {
        Ok(connected) => connected.map(drop),
        Err(_) => Err(Error::HandshakeTimeout(within)),
    }
}

/// Tries, from a head, the handshake with the head at `addr`, within
/// `within`, the way a node that knows of both would: what `clusterd
/// join --standby` checks on the head in charge, so that a standby that
/// nothing could reach is known of at once. A standby answers that it is
/// not in charge, which shows just as well that it is there.
pub async fn check_peer(data_dir: &Path, addr: &str, within: Duration) -> Result<(), Error> {
    let config = Config::load(data_dir)?;
    let heads = HeadState::load(data_dir)?;
    let mut learned = Learned::default();
    let trial = connect(
        data_dir,
        &config,
        addr,
        within,
        true,
        &heads,
        false,
        &mut learned,
    );
    match tokio::time::timeout(within, trial).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(Error::HandshakeRejected(_))) if !learned.lists.is_empty() => Ok(()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(Error::HandshakeTimeout(within)),
    }
}

/// Builds the TLS connector from the certificate files as they are on disk
/// now, finishing first any replacement of them that was cut short.
fn load_connector(data_dir: &Path) -> Result<(TlsConnector, WorkerIdentity), Error> {
    let identity = tls::load_node_identity(data_dir)?;
    let worker_identity = WorkerIdentity {
        node_id: identity.node_id,
        validity: identity.validity,
    };
    let ca_roots = tls::load_ca_root_store(&config::ca_cert_path(data_dir))?;
    let tls_config = tls::client_config(identity, ca_roots)?;
    Ok((TlsConnector::from(tls_config), worker_identity))
}

/// What a node learns of the heads while it connects to one: the lists
/// the head sent, and which head it is.
#[derive(Default)]
pub(crate) struct Learned {
    pub(crate) lists: Vec<HeadList>,
    pub(crate) head: Option<Uuid>,
    /// The term this node named, if the head says that nobody is in charge
    /// in it: see [`HeadState::go_back`].
    pub(crate) forget: Option<u64>,
}

/// Worker side of the handshake: TCP, TLS, then `Hello` out, `HelloAck` in
/// — with, from a head of a cluster that has several, its head list in
/// between. Certificate files are reloaded on every attempt, so replacing
/// them on disk takes effect at the next reconnection; a host name in
/// `head_addr` is likewise resolved again on every attempt. Returns the
/// connection, this node's identity, and the name of the TLS key exchange
/// in use. What it learned of the heads is in `learned`, whether or not
/// it connected.
#[allow(clippy::too_many_arguments)]
async fn connect(
    data_dir: &Path,
    config: &Config,
    head_addr: &str,
    send_timeout: Duration,
    probe: bool,
    heads: &HeadState,
    lost_active: bool,
    learned: &mut Learned,
) -> Result<(WorkerConnection, WorkerIdentity, String), Error> {
    let from = data_dir.to_path_buf();
    let (connector, identity) = aside(move || load_connector(&from)).await?;

    let tcp = TcpStream::connect(head_addr).await.map_err(Error::Io)?;
    send_at_once(&tcp);
    let tls_stream = connector
        .connect(tls::head_server_name(), tcp)
        .await
        .map_err(Error::Io)?;
    // For the log: what the two sides actually agreed on, so that the
    // post-quantum exchange can be seen rather than assumed.
    let key_exchange = match tls_stream.get_ref().1.negotiated_key_exchange_group() {
        Some(group) => format!("{:?}", group.name()),
        None => "unknown".to_string(),
    };
    // Which head this is: what its certificate says.
    learned.head = match tls_stream.get_ref().1.peer_certificates() {
        Some([certificate, ..]) => identity::cert_info(certificate)
            .ok()
            .and_then(|info| info.node_id),
        _ => None,
    };
    let mut framed = Framed::new(tls_stream, message_codec());

    let hello = Message::Hello {
        protocol_version: PROTOCOL_VERSION,
        node_name: config.node_name.clone(),
        heartbeat_interval_secs: config.heartbeat_interval_secs,
        probe,
        accepts_jobs: config.accepts_jobs(),
        heads: heads.hello(lost_active),
    };
    send(&mut framed, &hello, send_timeout).await?;

    loop {
        let frame = framed
            .next()
            .await
            .ok_or(Error::HandshakeIncomplete)?
            .map_err(Error::Io)?;
        match Message::decode(&frame)? {
            Some(Message::HeadList(list)) => learned.lists.push(list),
            Some(Message::HelloAck {
                accepted: true,
                forget_term,
                ..
            }) => {
                learned.forget = (forget_term > 0).then_some(forget_term);
                return Ok((framed, identity, key_exchange));
            }
            Some(Message::HelloAck {
                accepted: false,
                reason,
                ..
            }) => {
                return Err(Error::HandshakeRejected(
                    reason.unwrap_or_else(|| "no reason given".to_string()),
                ))
            }
            Some(other) => return Err(Error::UnexpectedMessage(Box::new(other))),
            None => {
                return Err(Error::UnknownMessage {
                    expected: "HelloAck",
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::heads::{heads_path, refuse_writes};
    use crate::in_place;
    use clusterd_proto::HeadList;

    const fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[tokio::test]
    async fn a_task_on_a_thread_of_its_own_ends_like_any_other() {
        use std::sync::atomic::{AtomicU32, Ordering};
        // Holds its thread up, over and over, and waits for other things in
        // between. An odd count is a wait for the disk under way.
        let count = Arc::new(AtomicU32::new(0));
        let start = || {
            let count = count.clone();
            AbortOnDrop::thread("busy", async move {
                assert_eq!(std::thread::current().name(), Some("busy"));
                loop {
                    count.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(80));
                    count.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .unwrap()
        };
        let under_way = || async {
            while count.load(Ordering::SeqCst).is_multiple_of(2) {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let is_over = || {
            let seen = count.load(Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(100));
            seen.is_multiple_of(2) && count.load(Ordering::SeqCst) == seen
        };

        // Meanwhile this thread has other things to do. Stopped or dropped
        // in the middle of a wait for the disk, it is over right after that
        // wait, and by the time this goes on.
        let task = start();
        under_way().await;
        task.stop().await;
        assert!(is_over(), "stopped");
        let task = start();
        under_way().await;
        drop(task);
        assert!(is_over(), "dropped");

        // One that ends is noticed, and so is why.
        let mut task = AbortOnDrop::thread("idle", async {}).unwrap();
        assert!((&mut task.0).await.is_ok());
        task.stop().await;
        let mut task = AbortOnDrop::thread("thinker", async { panic!("out of ideas") }).unwrap();
        let outcome = (&mut task.0).await;
        let said = task_failed("thinking", outcome).to_string();
        assert!(said.contains("out of ideas"), "{said}");
    }

    #[test]
    fn what_is_known_of_the_heads_can_be_looked_at_while_a_change_is_written() {
        // Regression test: whoever changed it kept everybody else from
        // looking until the disk had it, among them the task that sends the
        // heartbeats.
        let dir = tempfile::tempdir().unwrap();
        let known = Arc::new(Known::with_state(
            dir.path(),
            HeadState::fresh(dir.path()),
            SlowDisk::default(),
        ));
        known
            .update(|state| {
                let (tell, told) = std::sync::mpsc::channel();
                let known = known.clone();
                std::thread::spawn(move || tell.send(known.with(|heads| heads.term)));
                let seen = told.recv_timeout(Duration::from_secs(5));
                assert_eq!(seen, Ok(0), "as it was before this change");
                state.term = 7;
                (true, ())
            })
            .unwrap();
        assert_eq!(known.with(|heads| heads.term), 7);
    }

    /// What a node knows that is in a cluster with two heads, both of which
    /// may be in charge, in term 1.
    fn knows_two_heads(dir: &Path, slow_disk: SlowDisk) -> (Arc<Known>, HeadList) {
        let head = |name: &str, eligible| clusterd_proto::HeadEntry {
            node_id: Uuid::now_v7(),
            name: name.to_string(),
            addrs: vec!["127.0.0.1:1".to_string()],
            eligible,
        };
        let heads = vec![head("head-1", false), head("head-2", true)];
        let list = HeadList {
            term: 1,
            version: 1,
            active: heads[0].node_id,
            heads,
            members: vec![Uuid::now_v7()],
        };
        let mut state = HeadState::fresh(dir);
        assert_eq!(state.take_list(list.clone()), Ok(true));
        state.save(dir).unwrap();
        (Arc::new(Known::with_state(dir, state, slow_disk)), list)
    }

    #[test]
    fn a_head_that_stands_for_election_is_in_a_new_term_only_once_it_has_won() {
        // Regression test: its own vote was on disk, and the new term in all
        // it said, before it asked for the votes of others. If one of those
        // never came, the head in charge stepped down for it as soon as it
        // was back, and nobody was in charge.
        let dir = tempfile::tempdir().unwrap();
        let (known, list) = knows_two_heads(dir.path(), SlowDisk::default());
        let me = list.heads[1].node_id;
        let at_once = Duration::ZERO;
        let stands_in = |term| known.stand(me, term, at_once).unwrap();
        let won = |term| HeadList {
            term,
            active: me,
            ..list.clone()
        };
        let wins = |term| known.win(won(term), at_once).unwrap();
        let everywhere = |what: &HeadState| {
            assert_eq!(&known.snapshot(), what);
            assert_eq!(&HeadState::load(dir.path()).unwrap(), what);
        };
        let as_it_was = known.snapshot();
        assert!(!wins(2), "it does not stand");
        assert!(stands_in(2));
        everywhere(&as_it_was);

        // The head in charge is heard from: it has not won, whatever votes
        // there are.
        known.heard_at(Instant::now());
        assert!(!known.win(won(2), secs(60)).unwrap());
        assert!(!known.stand(me, 3, secs(60)).unwrap());
        assert!(!wins(2) && !wins(3));
        // Or it has sent a list, be it the one that is known. It concludes
        // from the answer that this head follows it.
        assert!(stands_in(3));
        let said = known.take_list(list.clone(), None, "127.0.0.1:1");
        let (term, version) = (1, 1);
        assert_eq!(said, Message::HeadListAck { term, version });
        assert!(!wins(3));
        assert!(stands_in(4));
        known.follow(list.clone()).unwrap();
        assert!(!wins(4));
        // Or a later term has been seen, or that very one elsewhere.
        assert!(stands_in(5));
        assert!(!wins(4) && !wins(5));
        everywhere(&as_it_was);
        assert!(stands_in(6));
        known.update(|heads| (heads.saw_term(6), ())).unwrap();
        assert!(!wins(6) && !stands_in(6));

        // A head that turns this one away sends its list all the same. It is
        // of no use, and is to be replaced; unless there is news in it.
        let turned_away = |list: &HeadList| Learned {
            lists: vec![list.clone()],
            ..Learned::default()
        };
        let newer = HeadList {
            term: 6,
            ..list.clone()
        };
        assert!(stands_in(7));
        known.learn("127.0.0.1:1", turned_away(&newer));
        assert!(!wins(7));
        assert!(stands_in(8));
        known.learn("127.0.0.1:1", turned_away(&newer));
        assert!(wins(8));
        let state = known.snapshot();
        everywhere(&state);
        assert_eq!((state.term, state.voted_for), (8, Some(me)));
        assert_eq!(state.list, Some(won(8)));
        assert_eq!(state.previous, Some(newer.clone()));
        // The one before that was of another term, in which the head in charge
        // is no longer: it cannot go by it any more.
        assert_eq!(state.witness_lists, std::slice::from_ref(&newer));
        assert!(!state.witnessed);
        // And follows nobody of an earlier term any more.
        assert!(known.follow(newer).is_err());
    }

    #[test]
    fn a_head_that_knows_that_it_may_not_take_over_does_not_stand_for_election() {
        // The head in charge acts on its own once this one has said that it
        // knows, whoever would vote for it.
        let dir = tempfile::tempdir().unwrap();
        let (known, mut list) = knows_two_heads(dir.path(), SlowDisk::default());
        let me = list.heads[1].node_id;
        assert!(known.stand(me, 2, Duration::ZERO).unwrap());
        list.version = 2;
        list.heads[1].eligible = false;
        known.take_list(list.clone(), None, "127.0.0.1:1");
        assert!(!known.stand(me, 3, Duration::ZERO).unwrap());
        // One that was in charge itself may, until it has a list of another.
        let was = list.active;
        assert!(known.stand(was, 3, Duration::ZERO).unwrap());
        (list.term, list.active) = (2, me);
        known.take_list(list, None, "127.0.0.1:1");
        assert!(!known.stand(was, 3, Duration::ZERO).unwrap());
    }

    #[test]
    fn a_machine_goes_where_it_is_told_though_it_has_voted_in_a_later_term() {
        // Regression test: a worker had voted in a term that nobody won, and
        // was away while the standby was replaced by another, which then took
        // over. The one head that it knew and that was still there told it
        // where that is, in a list of the term that this one had won. The
        // worker had seen a later one, and went on asking there, for ever.
        let dir = tempfile::tempdir().unwrap();
        let (known, mut list) = knows_two_heads(dir.path(), SlowDisk::default());
        list.version = 2;
        list.heads[1].addrs = vec!["127.0.0.1:2".to_string()];
        known.take_list(list.clone(), None, "127.0.0.1:1");
        let (first, second) = (list.heads[0].clone(), list.heads[1].clone());
        known
            .update(|heads| (heads.vote(4, second.node_id, None, true).is_ok(), ()))
            .unwrap();
        let third = clusterd_proto::HeadEntry {
            node_id: Uuid::now_v7(),
            name: "head-3".to_string(),
            addrs: vec!["127.0.0.1:3".to_string()],
            eligible: false,
        };
        let now = HeadList {
            term: 2,
            version: 2,
            active: third.node_id,
            heads: vec![first.clone(), third.clone()],
            ..list.clone()
        };
        let goes_to = |lost| -> Vec<Option<Uuid>> {
            let targets = known.targets(None, lost).into_iter();
            targets.map(|target| target.head).collect()
        };
        let (first_id, second_id) = (Some(first.node_id), Some(second.node_id));
        assert_eq!(goes_to(true), [second_id, first_id]);
        let turned_away = |list: &HeadList| Learned {
            lists: vec![list.clone()],
            head: Some(first.node_id),
            forget: None,
        };
        let before = known.snapshot();
        known.learn(&first.addrs[0], turned_away(&now));
        assert_eq!(goes_to(true), [second_id, Some(third.node_id), first_id]);
        // It is no more than a hint: who may have its vote is as before.
        let after = known.snapshot();
        assert_eq!((after.term, after.voted_for), (4, second_id));
        assert_eq!(after.list, before.list);
        // What others say that know less changes nothing.
        known.learn(&second.addrs[0], turned_away(&list));
        assert_eq!(goes_to(true), [second_id, Some(third.node_id), first_id]);
        // There it hears that nobody is in charge in that later term.
        known.learn(
            &third.addrs[0],
            Learned {
                lists: vec![now.clone()],
                head: Some(third.node_id),
                forget: Some(4),
            },
        );
        assert_eq!(known.snapshot().list, Some(now));
        assert_eq!(goes_to(false), [Some(third.node_id)]);
    }

    #[test]
    fn a_machine_says_what_it_has_on_disk_of_the_heads() {
        // Regression test: it said what it had been sent, also if it had
        // something later; and nothing at all of what it had if its disk had
        // refused that.
        let dir = tempfile::tempdir().unwrap();
        let (known, list) = knows_two_heads(dir.path(), SlowDisk::default());
        let of = |term, version| HeadList {
            term,
            version,
            ..list.clone()
        };
        let says = |term, version| match known.take_list(of(term, version), None, "a:1") {
            Message::HeadListAck { term, version } => (term, version),
            other => panic!("not what it has: {other:?}"),
        };
        assert_eq!(says(1, 1), (1, 1));
        assert_eq!(says(1, 4), (1, 4));
        assert_eq!(says(1, 2), (1, 4), "that is an older one");
        refuse_writes(dir.path(), true);
        assert_eq!(says(1, 5), (1, 4), "there is no room for it");
        assert_eq!(says(2, 1), (1, 4));
        // The disk may have what it would not say that it has.
        let there = HeadState {
            list: Some(of(1, 6)),
            ..known.snapshot()
        };
        refuse_writes(dir.path(), false);
        there.save(dir.path()).unwrap();
        refuse_writes(dir.path(), true);
        assert_eq!(says(1, 6), (0, 0), "who knows");
        assert_eq!(says(1, 4), (0, 0));
        refuse_writes(dir.path(), false);
        assert_eq!(says(1, 4), (1, 4), "that is settled");
        // Nor if something else was written there, and it has not said that it
        // has that.
        in_place::write_in_vain(&heads_path(dir.path()), "term = 9");
        refuse_writes(dir.path(), true);
        assert_eq!(says(1, 5), (0, 0));
        refuse_writes(dir.path(), false);
        assert_eq!(says(1, 4), (1, 4));
        // It has seen a later term, and has no list of that.
        known.update(|heads| (heads.saw_term(3), ())).unwrap();
        assert_eq!(says(1, 7), (3, 0));
        assert_eq!(says(3, 1), (3, 1));
    }

    #[test]
    fn once_all_is_said_and_done_nothing_is_changed_any_more() {
        // What a task that was stopped has left to be written comes first; and
        // nothing after it, for the file is somebody else's by then.
        let dir = tempfile::tempdir().unwrap();
        let disk = SlowDisk::for_tests();
        let (known, _) = knows_two_heads(dir.path(), disk);
        let on_disk = || HeadState::load(dir.path()).unwrap().term;
        disk.delay(Duration::from_millis(500));
        let last = {
            let known = known.clone();
            std::thread::spawn(move || known.update(|heads| (heads.saw_term(2), ())))
        };
        while known.changing.try_lock().is_ok() {
            std::thread::yield_now();
        }
        drop(Closing(known.clone()));
        assert_eq!(on_disk(), 2, "it is waited for");
        last.join().unwrap().unwrap();
        let more = known.update(|heads| (heads.saw_term(3), ()));
        assert!(matches!(more, Err(Error::Stopping)), "{more:?}");
        assert_eq!((on_disk(), known.snapshot().term), (2, 2));
    }

    #[test]
    fn a_worker_looks_at_the_other_heads_as_soon_as_the_one_in_charge_is_lost() {
        let dir = tempfile::tempdir().unwrap();
        let (_, list) = knows_two_heads(dir.path(), SlowDisk::default());
        let known = Known::with_state(dir.path(), HeadState::default(), SlowDisk::default());
        let again_in = |lost, connected_for, silence_limit| {
            let looked = Looked {
                lost,
                connected_for,
            };
            looked.again_in(&known, silence_limit, secs(8))
        };
        let (at_once, minute) = (Duration::ZERO, Some(secs(60)));
        // With one head there is no other to look at.
        assert_eq!(again_in(false, minute, at_once).0, MIN_BACKOFF);
        assert_eq!(again_in(false, None, at_once).0, QUICK_RETRY_WAIT);
        // Regression test: a worker that had connected before the standby
        // joined went by that, and waited all the same.
        known.take(list, None).unwrap().unwrap();
        assert_eq!(again_in(false, minute, at_once).0, at_once);
        // Before the head is lost there is time until then.
        let (wait, _) = again_in(false, Some(secs(5)), secs(1));
        assert!(
            wait > Duration::from_millis(500) && wait < secs(1),
            "{wait:?}"
        );
        // They have been looked at, unless the head has been there since, and
        // was lost once more.
        assert_eq!(
            again_in(true, None, at_once),
            (QUICK_RETRY_WAIT, QUICK_RETRY_WAIT)
        );
        assert_eq!(again_in(true, Some(secs(1)), secs(2)).0, QUICK_RETRY_WAIT);
        assert_eq!(again_in(true, minute, at_once).0, at_once);
    }

    #[test]
    fn a_disk_that_has_refused_a_change_is_tried_in_earnest() {
        // Whether there is room can be told without waiting for the disk. What
        // else is wrong with it cannot: once that has shown, this node says
        // that it could write only after it has.
        let dir = tempfile::tempdir().unwrap();
        let (known, _) = knows_two_heads(dir.path(), SlowDisk::default());
        let file = heads_path(dir.path());
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        known.can_write().unwrap();
        assert!(!file.is_file(), "it has not tried");
        known
            .update(|heads| (heads.saw_term(2), ()))
            .expect_err("there is a directory where the file is to go");
        for _ in 0..2 {
            known.can_write().unwrap_err();
        }
        std::fs::remove_dir(&file).unwrap();
        known.can_write().unwrap();
        assert_eq!(HeadState::load(dir.path()).unwrap(), known.snapshot());
        assert_eq!(known.snapshot().term, 1, "that change was not made");
        std::fs::remove_file(&file).unwrap();
        known.can_write().unwrap();
        assert!(!file.exists(), "there is no reason to try any more");
    }

    #[test]
    fn a_head_that_follows_the_other_again_has_nowhere_that_it_won() {
        let dir = tempfile::tempdir().unwrap();
        let (known, list) = knows_two_heads(dir.path(), SlowDisk::default());
        let won = |term| HeadList {
            term,
            active: list.heads[1].node_id,
            ..list.clone()
        };
        let refused = |term| {
            let me = list.heads[1].node_id;
            assert!(known.stand(me, term, Duration::ZERO).unwrap());
            assert!(known.win(won(term), Duration::ZERO).is_err());
        };
        let as_it_was = known.snapshot();
        // There is no room for it, say. The other head must not wait for
        // some: that this one has won is not there, and will not be.
        refuse_writes(dir.path(), true);
        refused(2);
        assert_eq!(known.snapshot(), as_it_was, "not in charge");
        known.follow(list.clone()).unwrap();
        assert!(known.can_write().is_err());
        assert_eq!(HeadState::load(dir.path()).unwrap(), as_it_was);

        // The disk has it, but would not say that it is there for good. Then
        // this head cannot say that it follows before that is put right: an
        // agent that starts here would be in charge.
        let there = HeadState {
            term: 3,
            list: Some(won(3)),
            ..as_it_was.clone()
        };
        refuse_writes(dir.path(), false);
        there.save(dir.path()).unwrap();
        refuse_writes(dir.path(), true);
        refused(3);
        assert!(known.follow(list.clone()).is_err());
        refuse_writes(dir.path(), false);
        known.follow(list.clone()).unwrap();
        assert_eq!(HeadState::load(dir.path()).unwrap(), as_it_was);
        // With that it is settled, and not written again and again.
        refuse_writes(dir.path(), true);
        known.follow(list).unwrap();
    }

    #[test]
    fn a_machine_that_could_not_write_its_vote_down_would_not_vote() {
        // Regression test: asked whether it would, it said yes, and then
        // could not, as often as it was asked.
        let dir = tempfile::tempdir().unwrap();
        let (known, list) = knows_two_heads(dir.path(), SlowDisk::default());
        let standby = list.heads[1].node_id;
        let asked = |trial| match known.vote(2, standby, None, true, trial) {
            Message::Vote {
                granted, reason, ..
            } => (granted, reason),
            other => panic!("not a vote: {other:?}"),
        };
        assert_eq!(asked(true), (true, String::new()));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        refuse_writes(dir.path(), true);
        for trial in [true, true, false, true] {
            let (granted, why) = asked(trial);
            assert!(!granted);
            assert!(why.contains("cannot record its vote"), "{why}");
        }
        assert_eq!(known.snapshot().voted_for, None);
        refuse_writes(dir.path(), false);
        for trial in [true, false] {
            assert_eq!(asked(trial), (true, String::new()));
        }
        assert_eq!(known.snapshot().voted_for, Some(standby));
    }

    #[tokio::test]
    async fn a_machine_goes_by_the_list_of_the_head_that_asks_if_that_is_the_later_one() {
        // Regression test: it had missed that the standby may take over, and
        // could not take the list that said so, for it had voted since in a
        // term that nobody had won. It never gave that standby its vote; and
        // if that was needed, nobody was in charge.
        let r = Renewal::new();
        let (known, now) = knows_two_heads(r.dir.path(), SlowDisk::default());
        let standby = now.heads[1].node_id;
        let mut before = now.clone();
        before.version = 0;
        before.heads[1].eligible = false;
        let mut state = known.snapshot();
        state.list = Some(before.clone());
        state.saw_term(3);
        state.save(r.dir.path()).unwrap();
        let known = Arc::new(Known::with_state(r.dir.path(), state, SlowDisk::default()));
        let mut chores = Chores::at(Desk {
            data_dir: r.dir.path().to_path_buf(),
            identity: r.identity,
            known: known.clone(),
            head_id: Some(standby),
            head_addr: "127.0.0.1:2".to_string(),
            head_list: None,
            lost_active: true,
            me: None,
            renewal: None,
            upgrading: None,
        });
        for (shown, votes) in [(None, false), (Some(before), false), (Some(now), true)] {
            chores.add(Chore::Learn(Learned {
                lists: shown.into_iter().collect(),
                head: Some(standby),
                forget: None,
            }));
            chores.go_on();
            assert!(matches!(chores.done().await, Done::Nothing));
            for trial in [true, false] {
                let term = 4;
                chores.add(Chore::Heed(Message::VoteRequest { term, trial }));
                chores.go_on();
                let Done::Say(Message::Vote { granted, .. }) = chores.done().await else {
                    panic!("it says whether it votes");
                };
                assert_eq!(granted, votes);
            }
        }
        let state = HeadState::load(r.dir.path()).unwrap();
        assert_eq!((state.term, state.voted_for), (4, Some(standby)));
        assert_eq!(state.list.unwrap().version, 0, "that it cannot take");
    }

    #[tokio::test]
    async fn a_machine_says_whether_it_would_vote_without_waiting_for_its_disk() {
        // Regression test: a worker that has lost the head in charge reaches
        // the standby for the first time, and noted where before it said
        // anything. On a busy disk the takeover waited for that.
        let r = Renewal::new();
        let disk = SlowDisk::for_tests();
        let (known, list) = knows_two_heads(r.dir.path(), disk);
        let standby = list.heads[1].node_id;
        let first_addr = |state: &HeadState| state.addrs_of(standby)[0].clone();
        let mut chores = Chores::at(Desk {
            data_dir: r.dir.path().to_path_buf(),
            identity: r.identity,
            known: known.clone(),
            head_id: Some(standby),
            head_addr: "127.0.0.1:2".to_string(),
            head_list: None,
            lost_active: true,
            me: None,
            renewal: None,
            upgrading: None,
        });

        disk.delay(secs(6));
        let began = Instant::now();
        let request = |trial| Chore::Heed(Message::VoteRequest { term: 2, trial });
        chores.add(Chore::Learn(Learned {
            lists: vec![list.clone()],
            head: Some(standby),
            forget: None,
        }));
        chores.add(request(true));
        chores.go_on();
        assert!(matches!(chores.done().await, Done::Nothing));
        chores.go_on();
        let said = chores.done().await;
        assert!(matches!(
            said,
            Done::Say(Message::Vote {
                granted: true,
                trial: true,
                ..
            })
        ));
        assert!(began.elapsed() < secs(5), "took {:?}", began.elapsed());

        // It is where this machine looks from now on, and is on disk once
        // something is that has to be.
        let on_disk = || HeadState::load(r.dir.path()).unwrap();
        assert_eq!(first_addr(&known.snapshot()), "127.0.0.1:2");
        assert_eq!(first_addr(&on_disk()), "127.0.0.1:1");
        disk.delay(Duration::ZERO);
        chores.add(request(false));
        chores.go_on();
        assert!(matches!(chores.done().await, Done::Say(_)));
        assert_eq!(on_disk().voted_for, Some(standby));
        assert_eq!(first_addr(&on_disk()), "127.0.0.1:2");
    }

    #[test]
    fn a_list_and_where_it_came_from_are_written_at_once() {
        // Regression test: they were two writes. A head that has just taken
        // over waits for the machines to have its list on disk.
        let dir = tempfile::tempdir().unwrap();
        let disk = SlowDisk::for_tests();
        let (known, mut list) = knows_two_heads(dir.path(), disk);
        let standby = list.heads[1].node_id;
        (list.term, list.active) = (2, standby);
        disk.delay(secs(1));
        let began = Instant::now();
        let said = known.take_list(list.clone(), Some(standby), "127.0.0.1:2");
        assert!(began.elapsed() < Duration::from_millis(1_900));
        let (term, version) = (2, 1);
        assert_eq!(said, Message::HeadListAck { term, version });
        let on_disk = HeadState::load(dir.path()).unwrap();
        assert_eq!(on_disk.list, Some(list.clone()));
        assert_eq!(on_disk.addrs_of(standby)[0], "127.0.0.1:2");

        // The head in charge, reached elsewhere: that is on disk as well,
        // without another change.
        disk.delay(Duration::ZERO);
        let learned = Learned {
            head: Some(standby),
            ..Learned::default()
        };
        known.learn("127.0.0.1:3", learned);
        let on_disk = HeadState::load(dir.path()).unwrap();
        assert_eq!(on_disk.addrs_of(standby)[0], "127.0.0.1:3");
    }

    #[tokio::test]
    async fn a_vote_that_is_given_as_the_connection_ends_counts_as_one() {
        // Regression test: the head may have won with the votes of others,
        // and closed the connection before this one was on disk. The machine
        // then looked for a head elsewhere first.
        let r = Renewal::new();
        let (known, list) = knows_two_heads(r.dir.path(), SlowDisk::default());
        let mut chores = Chores::at(Desk {
            data_dir: r.dir.path().to_path_buf(),
            identity: r.identity,
            known: known.clone(),
            head_id: Some(list.heads[1].node_id),
            head_addr: "127.0.0.1:1".to_string(),
            head_list: None,
            lost_active: true,
            me: None,
            renewal: None,
            upgrading: None,
        });
        for trial in [true, false] {
            chores.add(Chore::Heed(Message::VoteRequest { term: 2, trial }));
            chores.go_on();
            assert!(chores.finish().await.is_none());
            assert_eq!(chores.voted(), !trial, "a trial is not a vote");
        }
        assert_eq!(known.snapshot().voted_for, Some(list.heads[1].node_id));
    }

    #[test]
    fn backoff_doubles_up_to_the_cap_while_attempts_keep_failing() {
        let mut backoff = MIN_BACKOFF;
        let mut waits = Vec::new();
        for _ in 0..8 {
            let wait;
            (wait, backoff) = next_backoff(backoff, None);
            waits.push(wait.as_secs());
        }
        assert_eq!(waits, vec![1, 2, 4, 8, 16, 30, 30, 30]);
    }

    #[test]
    fn handshake_that_timed_out_does_not_reset_the_backoff() {
        // Regression test: a ten-second handshake timeout used to count as
        // ten seconds of healthy connection, so the wait went back to one
        // second after every attempt against an unresponsive head.
        let (wait, next) = next_backoff(secs(8), None);
        assert_eq!((wait, next), (secs(8), secs(16)));
    }

    #[test]
    fn short_lived_connection_does_not_reset_the_backoff() {
        // Connects, then is dropped at once, over and over (a head that
        // refuses this node after the handshake, say): keep backing off.
        let (wait, next) = next_backoff(secs(8), Some(secs(9)));
        assert_eq!((wait, next), (secs(8), secs(16)));
    }

    #[test]
    fn a_worker_tries_every_two_seconds_while_its_jobs_may_still_wait_for_it() {
        // Cut off for less than its jobs are given to come back, it is
        // back within two seconds of the head being reachable again.
        assert_eq!(longest_wait(false, secs(0)), secs(2));
        assert_eq!(longest_wait(false, MOVE_AFTER - secs(1)), secs(2));
        // Then it backs off, as before.
        assert_eq!(longest_wait(false, MOVE_AFTER), MAX_BACKOFF);
        // With a standby, the next head may be taking over: always soon.
        assert_eq!(longest_wait(true, secs(3_600)), secs(2));
    }

    #[test]
    fn loss_of_a_healthy_connection_restarts_the_backoff() {
        let (wait, next) = next_backoff(secs(30), Some(HEALTHY_CONNECTION_THRESHOLD));
        assert_eq!((wait, next), (MIN_BACKOFF, secs(2)));
    }

    #[test]
    fn truncation_never_cuts_a_character_in_two() {
        assert_eq!(truncated("abcdef", 4), "abcd");
        assert_eq!(truncated("abc", 10), "abc");
        // 'é' is two bytes: cutting at 2 would split it.
        assert_eq!(truncated("aé", 2), "a");
        assert_eq!(truncated("aé", 3), "aé");
    }

    #[test]
    fn newer_session_notifies_the_older_one_and_keeps_its_place() {
        let sessions = Mutex::default();
        let node_id = Uuid::now_v7();

        let older = Session::open(&sessions, node_id);
        let newer = Session::open(&sessions, node_id);
        let live = |sessions: &Mutex<Sessions>| sessions.lock().unwrap().live.len();
        assert_eq!(live(&sessions), 1);

        // The older connection ending must not take the newer one's place.
        drop(older);
        assert_eq!(live(&sessions), 1);
        drop(newer);
        assert_eq!(live(&sessions), 0);
    }

    #[tokio::test]
    async fn superseded_session_is_told_so() {
        let sessions = Mutex::default();
        let node_id = Uuid::now_v7();

        let older = Session::open(&sessions, node_id);
        let _newer = Session::open(&sessions, node_id);
        tokio::time::timeout(secs(1), older.superseded.notified())
            .await
            .expect("the older session should have been notified");
    }

    #[test]
    fn sessions_of_different_nodes_do_not_disturb_each_other() {
        let sessions = Mutex::default();
        let a = Session::open(&sessions, Uuid::now_v7());
        let _b = Session::open(&sessions, Uuid::now_v7());
        assert_eq!(sessions.lock().unwrap().live.len(), 2);
        drop(a);
        assert_eq!(sessions.lock().unwrap().live.len(), 1);
    }

    // -- a worker deciding whether to trust a renewed certificate --------

    struct Renewal {
        dir: tempfile::TempDir,
        ca: PemPair,
        identity: WorkerIdentity,
        key_pem: String,
        public_key: Vec<u8>,
    }

    impl Renewal {
        /// A worker's data directory holding a certificate issued 40 days
        /// ago for 90, and a key pair generated to renew it.
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let ca = identity::generate_ca().unwrap();
            let node_id = Uuid::now_v7();
            let not_before = SystemTime::now() - secs(40 * 86_400);
            let current = identity::issue_node_cert(
                &ca,
                "worker-1",
                node_id,
                CertRole::Worker,
                Validity {
                    not_before,
                    not_after: not_before + secs(90 * 86_400),
                },
            )
            .unwrap();
            std::fs::write(config::ca_cert_path(dir.path()), &ca.cert_pem).unwrap();
            std::fs::write(config::node_cert_path(dir.path()), &current.cert_pem).unwrap();
            std::fs::write(config::node_key_path(dir.path()), &current.key_pem).unwrap();
            let loaded = tls::load_node_identity(dir.path()).unwrap();
            let (key_pem, public_key) = identity::generate_key().unwrap();
            Self {
                dir,
                ca,
                identity: WorkerIdentity {
                    node_id: loaded.node_id,
                    validity: loaded.validity,
                },
                key_pem,
                public_key,
            }
        }

        /// What the head would send back, with one thing changed at a time.
        fn issue(
            &self,
            ca: &PemPair,
            node_id: Uuid,
            role: CertRole,
            validity: Validity,
        ) -> Vec<u8> {
            identity::issue_node_cert_for_key(
                ca,
                "worker-1",
                node_id,
                role,
                validity,
                &self.public_key,
            )
            .unwrap()
            .to_vec()
        }

        fn install(&self, cert_der: &[u8]) -> Result<Validity, Error> {
            let pending = PendingRenewal {
                key_pem: self.key_pem.clone(),
                public_key: self.public_key.clone(),
            };
            install_renewed_certificate(self.dir.path(), &self.identity, pending, cert_der)
        }

        fn files(&self) -> (String, String) {
            (
                std::fs::read_to_string(config::node_cert_path(self.dir.path())).unwrap(),
                std::fs::read_to_string(config::node_key_path(self.dir.path())).unwrap(),
            )
        }
    }

    fn ninety_days() -> Validity {
        Validity::starting_now(identity::DEFAULT_CERT_LIFETIME)
    }

    #[test]
    fn renewed_certificate_is_installed_and_usable() {
        let r = Renewal::new();
        let cert = r.issue(&r.ca, r.identity.node_id, CertRole::Worker, ninety_days());
        let validity = r.install(&cert).unwrap();
        assert_eq!(validity.days_left(SystemTime::now()), 89);

        // What is on disk now loads, is the same node, and lasts longer.
        let (_, reloaded) = load_connector(r.dir.path()).unwrap();
        assert_eq!(reloaded.node_id, r.identity.node_id);
        assert!(reloaded.validity.not_after > r.identity.validity.not_after);
        assert_eq!(r.files().1, r.key_pem, "the key generated for the renewal");
    }

    #[test]
    fn unsuitable_renewed_certificate_leaves_the_current_one_in_place() {
        let r = Renewal::new();
        let before = r.files();
        let other_ca = identity::generate_ca().unwrap();
        let (_, other_key) = identity::generate_key().unwrap();
        let not_longer = Validity {
            not_before: SystemTime::now() - secs(3_600),
            not_after: r.identity.validity.not_after - secs(86_400),
        };

        let candidates: Vec<(&str, Vec<u8>)> = vec![
            ("garbage", b"not a certificate".to_vec()),
            (
                "another node's",
                r.issue(&r.ca, Uuid::now_v7(), CertRole::Worker, ninety_days()),
            ),
            (
                "for another key",
                identity::issue_node_cert_for_key(
                    &r.ca,
                    "worker-1",
                    r.identity.node_id,
                    CertRole::Worker,
                    ninety_days(),
                    &other_key,
                )
                .unwrap()
                .to_vec(),
            ),
            (
                "signed by another CA",
                r.issue(
                    &other_ca,
                    r.identity.node_id,
                    CertRole::Worker,
                    ninety_days(),
                ),
            ),
            (
                "a head certificate",
                r.issue(&r.ca, r.identity.node_id, CertRole::Head, ninety_days()),
            ),
            (
                "no longer-lived than the current one",
                r.issue(&r.ca, r.identity.node_id, CertRole::Worker, not_longer),
            ),
        ];
        for (what, cert) in candidates {
            assert!(r.install(&cert).is_err(), "{what} should be refused");
            assert!(r.files() == before, "{what} must not touch the disk");
        }
    }
}
