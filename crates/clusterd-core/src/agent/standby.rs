//! A head that is not in charge: the standby.
//!
//! It does three things at once:
//!
//! - It is connected to the head in charge like any worker — it runs jobs
//!   if it is given some — and keeps, over that connection, a copy of all
//!   that head has (see `jobs::replica`).
//! - It listens, as a head does, for workers that have lost the head in
//!   charge and come looking for the one that is to take over. It asks each
//!   whether it would vote for it, holds on to those that would, and sends
//!   the others on: the head in charge may be back, and they are to find
//!   it.
//! - It takes over when it has lost the head in charge itself, for as long
//!   as a head waits before giving up on a worker, and enough of those
//!   workers are there to make a majority with it. It asks them for their
//!   votes in a new term; with a majority of the cluster's machines, it
//!   writes down that it is in charge, and the agent starts again in that
//!   role (see `run_head`). A standby that was told that it is out of step
//!   with the head in charge never does, whoever would vote for it.
//!
//! A head that was in charge, and cannot tell whether another one has taken
//! over since, does the last two for a while to have that settled: if it wins
//! a vote, it is in charge for certain; if not, or if the other head shows up
//! and has not won one either, it is in charge again as it was (see
//! `Manager::ha_doubt`).
//!
//! Its control socket answers `clusterd status`, with what it knows of the
//! heads, and turns everything else away towards the head in charge.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime};

use futures_util::StreamExt;
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tokio_util::codec::Framed;
use uuid::Uuid;

use clusterd_proto::{
    message_codec, HeadList, Message, MAX_REASON_LEN, MAX_TERM, PROTOCOL_VERSION,
};

use super::strangers::{Stranger, Strangers};
use super::{
    aside, connect_and_heartbeat, issue_own_certificate, read_again, send, send_at_once,
    task_failed, truncated, AbortOnDrop, AsStandby, Closing, Ended, Ending, HeadConnection,
    HeldJobs, JobsLink, Known, Limits, Next, ACCEPT_ERROR_PAUSE, MIN_BACKOFF,
    RENEWAL_RETRY_INTERVAL,
};
use crate::config::{self, Config};
use crate::error::Error;
use crate::heads::{HeadState, MAX_TERM_STEP};
use crate::identity::{self, PemPair, Validity};
use crate::ipc::{self, HeadStatus, HeadsStatus};
use crate::jobs::replica::{CopyLink, Copying};
use crate::jobs::Working;
use crate::nodes::NodeTable;
use crate::repeated::Repeated;
use crate::resources::ResourceSampler;
use crate::revocation::RevocationList;
use crate::tls;
use crate::upgrade::Executable;

/// How often a standby looks whether it is to take over, and whether those
/// who came to vote are to go on.
const ELECTION_CHECK: Duration = Duration::from_millis(100);
/// What is added to the time between two heartbeats for how far apart two
/// machines may lose the same head: the network is not always as fast.
const LEEWAY: Duration = Duration::from_millis(250);
/// How long a standby that could not write down what it needs to take over
/// waits before it tries again.
const DISK_RETRY: Duration = Duration::from_secs(1);
/// Of how many machines that would not vote for it a standby shows why.
const REFUSALS_SHOWN: usize = 3;
/// How long a standby waits for those who would vote for it before it says
/// that it does. They lose the head in charge when it does, more or less.
const VOTERS_COME_WITHIN: Duration = Duration::from_secs(5);
/// For how long a head that was in charge stands for election, once the others
/// have lost it. It is in charge again as it was if it has not won by then:
/// those who would have voted for it may be gone.
const STANDS_FOR: Duration = Duration::from_secs(10);

/// A worker that came to vote, and said that it would vote for this head.
struct Voter {
    /// The latest term it has seen.
    term: u64,
    /// What is to be said to it.
    say: mpsc::Sender<Message>,
    /// Tells its connection from a later one of the same worker.
    generation: u64,
}

/// What every task of a standby head shares.
struct Standby {
    node_id: Uuid,
    node_name: String,
    data_dir: std::path::PathBuf,
    acceptor: RwLock<TlsAcceptor>,
    validity: Mutex<Validity>,
    ca: PemPair,
    cert_lifetime: Duration,
    limits: Limits,
    heartbeat_timeout: Duration,
    /// How much sooner than this head a worker may lose the head in charge,
    /// when that is gone: each hears from it at its own moments.
    apart: Duration,
    revoked: Arc<RevocationList>,
    known: Arc<Known>,
    voters: Mutex<HashMap<Uuid, Voter>>,
    /// Since when this head has been at the present step of standing for
    /// election: at waiting for the votes of the others, or at writing down
    /// that it has won.
    standing: Working,
    /// What the disk said when it refused what this head has to write down to
    /// take over, if it did since the head in charge was lost.
    refusal: Mutex<Option<String>>,
    /// What those say who came to vote since the head in charge was lost, and
    /// would not vote for this head.
    against: Mutex<HashMap<Uuid, String>>,
    next_generation: Mutex<u64>,
    /// The votes that come back, from whom and in which term.
    votes: mpsc::Sender<(Uuid, Message)>,
    /// Of one that was in charge: the other head is there, and has won no vote
    /// since.
    other_is_back: AtomicBool,
}

impl Standby {
    fn voters(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, Voter>> {
        self.voters.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// When this head's certificate is valid.
    fn validity(&self) -> Validity {
        *self.validity.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How long it is until the head in charge is lost, if it is not heard
    /// from: nothing, once it is.
    fn until_lost(&self) -> Duration {
        self.heartbeat_timeout.saturating_sub(self.known.lost_for())
    }

    /// Whether the head in charge has not been heard from for as long as it
    /// takes to be lost.
    fn has_lost_the_other(&self) -> bool {
        self.until_lost().is_zero()
    }

    /// Whether a worker that came to vote, `held_for` ago, is to go and look
    /// for the head in charge: once that is back, as far as this head can
    /// tell, and otherwise now and then, for it may be back where this head
    /// cannot see it. But not while this head stands for election — unless
    /// that comes to nothing, as with a disk that hangs.
    fn lets_go_of(&self, held_for: Duration) -> bool {
        let patience = self.limits.disk_patience;
        let stands = self.standing.is_at_it() && self.standing.stuck_for() < patience;
        !self.has_lost_the_other() || (held_for >= self.limits.voter_hold && !stands)
    }

    /// Whether this head may take over, as far as it was told: it is in
    /// step with the head in charge, or was in charge itself.
    fn may_take_over(&self) -> bool {
        self.known.with(|heads| heads.may_take_over(self.node_id))
    }

    /// Whether this head is in charge, for all it knows, and stands for
    /// election only to have that settled.
    fn was_in_charge(&self) -> bool {
        self.known.with(|heads| heads.is_active(self.node_id))
    }

    /// Whether that is over, and it is to be in charge again as it was.
    fn stands_no_longer(&self) -> bool {
        let long_enough = self.heartbeat_timeout + STANDS_FOR;
        self.was_in_charge()
            && (self.other_is_back.load(Ordering::Relaxed) || self.known.lost_for() >= long_enough)
    }

    /// The term to stand for election in: after this head's own, after the
    /// one it `stood_in` last, if it did, and after those its voters have
    /// seen — each at its word, which is worth no more than [`MAX_TERM_STEP`]
    /// (one that is further ahead than that gives no vote, and is none the
    /// worse for it: the head that wins tells it better). `None` if there is
    /// no such term.
    fn next_term(&self, stood_in: u64, seen: impl Iterator<Item = u64>) -> Option<u64> {
        let own = self.known.with(|heads| heads.term).max(stood_in);
        let latest = seen
            .filter(|term| *term <= own.saturating_add(MAX_TERM_STEP))
            .fold(own, u64::max);
        latest.checked_add(1).filter(|term| *term <= MAX_TERM)
    }

    fn refusal(&self) -> std::sync::MutexGuard<'_, Option<String>> {
        self.refusal.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn against(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, String>> {
        self.against.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The worker `name` came to vote, and would not vote for this head. It
    /// comes again and again; that is said once.
    fn refused_by(&self, node_id: Uuid, name: &str, reason: &str) {
        let says = format!("{name} says: \"{reason}\"");
        let before = self.against().insert(node_id, says.clone());
        if before.as_ref() != Some(&says) {
            tracing::warn!(%node_id, "'{name}' would not vote for this head: {reason}");
        }
    }

    /// One that would is held on to until it is asked.
    fn agreed_by(&self, node_id: Uuid, voter: Voter) {
        self.against().remove(&node_id);
        self.voters().insert(node_id, voter);
    }

    /// The latest term that each of those has seen who would vote for this
    /// head, and count.
    fn seen_by_voters(&self, list: &HeadList) -> Vec<u64> {
        self.voters()
            .iter()
            .filter(|(id, _)| list.is_member(**id))
            .map(|(_, voter)| voter.term)
            .collect()
    }

    /// What keeps this head from taking over, though the head in charge is
    /// lost and it has all that head had. Empty if nothing does.
    fn hindrance(&self, list: &HeadList) -> String {
        if !self.has_lost_the_other() || !self.may_take_over() || list.members.is_empty() {
            return String::new();
        }
        if let Some(refusal) = &*self.refusal() {
            return refusal.clone();
        }
        let agree = self.seen_by_voters(list).len();
        if agree + 1 >= list.majority() {
            return String::new();
        }
        let mut why = match agree {
            0 => "none of the other machines agrees yet".to_string(),
            1 => "only one of the other machines agrees yet".to_string(),
            some => format!("only {some} of the other machines agree yet"),
        };
        let mut against: Vec<String> = self.against().values().cloned().collect();
        against.sort();
        let more = against.len().saturating_sub(REFUSALS_SHOWN);
        against.truncate(REFUSALS_SHOWN);
        for says in against {
            why.push_str("; ");
            why.push_str(&says);
        }
        if more > 0 {
            why.push_str(&format!("; and {more} more would not either"));
        }
        why
    }

    /// The disk has refused what this head has to write down to take over. It
    /// does not stand for election while it waits to try again: whoever came
    /// to vote for it may go and look elsewhere.
    async fn waits_for_the_disk(&self, why: &Error) {
        self.standing.rests();
        let why = why.chain().to_string();
        let said = self.refusal().replace(why.clone());
        if said.as_ref() != Some(&why) {
            tracing::error!(
                "the head in charge is lost, and this one cannot take over: {why}; trying again \
                 every second"
            );
        }
        tokio::time::sleep(DISK_RETRY).await;
    }

    /// Why it is time for this head to take over, for the log.
    fn occasion(&self) -> String {
        if self.was_in_charge() {
            return "this head was in charge, and another may have taken over since".to_string();
        }
        format!(
            "the head in charge, {}, has not been heard from for {} s",
            self.active().0,
            self.known.lost_for().as_secs()
        )
    }

    /// The head in charge, as this one knows it, with where it is.
    fn active(&self) -> (String, Option<String>) {
        self.known.with(|heads| {
            let Some(list) = &heads.list else {
                return ("unknown".to_string(), None);
            };
            let name = list
                .head(list.active)
                .map_or_else(|| list.active.to_string(), |head| head.name.clone());
            (name, heads.addrs_of(list.active).into_iter().next())
        })
    }

    /// What `clusterd status` is told here.
    fn report(&self) -> HeadsStatus {
        let heads = self.known.snapshot();
        let heard_ms_ago = self
            .known
            .last_heard()
            .map(|at| u64::try_from(at.elapsed().as_millis()).unwrap_or(u64::MAX));
        let Some(list) = heads.list else {
            return HeadsStatus::default();
        };
        let takeover_trouble = self.hindrance(&list);
        HeadsStatus {
            term: heads.term,
            in_charge: false,
            heads: list
                .heads
                .iter()
                .map(|head| HeadStatus {
                    node_id: head.node_id,
                    name: head.name.clone(),
                    addrs: head.addrs.clone(),
                    active: head.node_id == list.active,
                    eligible: head.eligible,
                    connected: false,
                    this_one: head.node_id == self.node_id,
                })
                .collect(),
            members: list.members.len() as u32,
            members_up: 0,
            majority: list.majority() as u32,
            witnessed: false,
            heard_ms_ago,
            standby_rows_left: 0,
            standby_bytes_left: 0,
            files_to_come: 0,
            disk_trouble: String::new(),
            copy_trouble: String::new(),
            takeover_trouble,
        }
    }
}

/// Runs this head as the standby, until it takes over.
#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
    data_dir: &std::path::Path,
    config: &Config,
    limits: Limits,
    listener: &Arc<TcpListener>,
    uds_listener: &Arc<UnixListener>,
    ca: PemPair,
    own: tls::Identity,
    heads: HeadState,
    me: &Option<Executable>,
) -> Result<Next, Error> {
    let node_id = own.node_id;
    let validity = own.validity;
    let ca_roots = tls::load_ca_root_store(&config::ca_cert_path(data_dir))?;
    let tls_config = tls::server_config(own, ca_roots)?;
    let revoked = RevocationList::load(&config::revoked_path(data_dir))?;
    let (votes, votes_in) = mpsc::channel(64);
    let standby = Arc::new(Standby {
        node_id,
        node_name: config.node_name.clone(),
        data_dir: data_dir.to_path_buf(),
        acceptor: RwLock::new(TlsAcceptor::from(tls_config)),
        validity: Mutex::new(validity),
        ca,
        cert_lifetime: config.cert_lifetime(),
        limits,
        heartbeat_timeout: Duration::from_secs(config.heartbeat_timeout_secs),
        apart: Duration::from_secs(config.heartbeat_interval_secs) + LEEWAY,
        revoked: Arc::new(revoked),
        known: Arc::new(Known::with_state(data_dir, heads, limits.slow_disk)),
        voters: Mutex::default(),
        standing: Working::default(),
        refusal: Mutex::default(),
        against: Mutex::default(),
        next_generation: Mutex::new(0),
        votes,
        other_is_back: AtomicBool::new(false),
    });
    let closing = Closing(standby.known.clone());
    let (active, addr) = standby.active();
    if !standby.was_in_charge() {
        tracing::info!(
            %node_id,
            "this head is the standby; the head in charge is {active}{}",
            addr.map_or(String::new(), |addr| format!(", at {addr}"))
        );
    }

    let mut copying = {
        let known = standby.known.clone();
        let keep_list = move |list| known.follow(list);
        Copying::start(data_dir, keep_list, limits.slow_disk)?
    };
    // The jobs this machine holds, like any worker.
    let mut jobs = HeldJobs::start(data_dir, limits, config.accepts_jobs())?;

    // Where the link leaves the executable to start again from, when this
    // head has been upgraded.
    let upgraded: Arc<Mutex<Option<std::path::PathBuf>>> = Arc::default();
    let mut link = AbortOnDrop::task({
        let standby = standby.clone();
        let config = config.clone();
        let me = me.clone();
        let upgraded = upgraded.clone();
        let copy = copying.link();
        let jobs = jobs.link();
        async move {
            let exe = link_to_active(&standby, &config, &copy, &jobs, me.as_ref()).await;
            *upgraded.lock().unwrap_or_else(PoisonError::into_inner) = Some(exe);
        }
    });
    let report: ipc::HeadsReport = {
        let standby = standby.clone();
        let copy = copying.link();
        Arc::new(move || {
            let mut heads = standby.report();
            heads.copy_trouble = copy.trouble().unwrap_or_default();
            Some(heads)
        })
    };
    let mut control_socket = AbortOnDrop::task(ipc::serve(
        uds_listener.clone(),
        Arc::new(Mutex::new(NodeTable::new(Duration::from_secs(
            config.heartbeat_timeout_secs,
        )))),
        None,
        report,
        None,
    ));
    let interval = Duration::from_secs(config.heartbeat_interval_secs);
    let mut housekeeping = AbortOnDrop::task(housekeeping(standby.clone(), interval));
    let mut accepting = AbortOnDrop::task(accept_loop(listener.clone(), standby.clone()));

    let next = tokio::select! {
        outcome = &mut link.0 => {
            let restart = upgraded.lock().unwrap_or_else(PoisonError::into_inner).take();
            match restart {
                // Upgraded: to start again from the new executable.
                Some(exe) => Next {
                    restart: Some(exe),
                    ..Next::default()
                },
                None => return Err(task_failed("link to the head in charge", outcome)),
            }
        }
        outcome = &mut control_socket.0 => return Err(task_failed("control socket", outcome)),
        outcome = &mut housekeeping.0 => return Err(task_failed("housekeeping", outcome)),
        outcome = &mut accepting.0 => return Err(task_failed("listener", outcome)),
        () = copying.failed() => return Err(task_failed("copy of the head in charge", Ok(()))),
        error = jobs.failed() => return Err(error),
        next = elections(&standby, votes_in) => next?,
    };
    // Every task of this role is gone before the next one starts: the
    // jobs this machine holds are to be the head's own from now on.
    for task in [link, control_socket, housekeeping, accepting] {
        task.stop().await;
    }
    jobs.stop().await;
    // The copy last, with all that arrived of it on disk: a head that takes
    // over opens it as its own. And what it knows of the heads, for the same
    // reason.
    aside(move || {
        drop(copying);
        drop(closing);
    })
    .await;
    Ok(next)
}

/// How long a standby is away that has ended its connection to have the copy
/// begun anew.
const FOR_THE_COPY: Duration = Duration::from_millis(100);

/// The standby's connection to the head in charge, made again whenever it
/// is lost: as a worker, and to keep the copy. Returns once this head has
/// been upgraded, with the executable to start again from.
async fn link_to_active(
    standby: &Standby,
    config: &Config,
    copy: &CopyLink,
    jobs: &JobsLink,
    me: Option<&Executable>,
) -> std::path::PathBuf {
    let data_dir = &standby.data_dir;
    let mut sampler = ResourceSampler::new(data_dir);
    sampler.slow_disk = standby.limits.slow_disk;
    // Why none of them could be reached, since one was the last time.
    let mut unreachable = Repeated::default();
    loop {
        jobs.unstuck(standby.limits.disk_patience).await;
        let targets: Vec<String> = standby.known.with(|heads| {
            let Some(list) = &heads.list else {
                return Vec::new();
            };
            // The head in charge, or, in a term with no list yet, any
            // other head: one of them may have won.
            let in_charge = (list.active != standby.node_id).then_some(list.active);
            let others = list
                .heads
                .iter()
                .map(|head| head.node_id)
                .filter(|id| *id != standby.node_id && Some(*id) != in_charge);
            in_charge
                .into_iter()
                .chain(others)
                .flat_map(|id| heads.addrs_of(id))
                .collect()
        });
        let mut wait = MIN_BACKOFF;
        for addr in &targets {
            let Ended {
                ending,
                connected_for,
                ..
            } = connect_and_heartbeat(
                data_dir,
                config,
                addr,
                standby.limits,
                &mut sampler,
                jobs,
                &standby.known,
                false,
                Some(AsStandby {
                    copy,
                    validity: &standby.validity,
                    connects_with: standby.validity(),
                }),
                me,
            )
            .await;
            if connected_for.is_some() {
                unreachable = Repeated::default();
            }
            match ending {
                Ending::Upgraded(exe) => return exe,
                Ending::Lost(error) if connected_for.is_none() => {
                    let why = format!("{addr}: {}", error.chain());
                    if let Some(again) = unreachable.is_due(&why) {
                        tracing::warn!(
                            "cannot reach the head in charge at {why}; trying again every \
                             second{again}"
                        );
                    }
                }
                Ending::Lost(error) => {
                    if copy.trouble().is_none() {
                        tracing::warn!(
                            "lost the connection to the head in charge: {}",
                            error.chain()
                        );
                    } else {
                        // It ended for the copy, which the log has. How long
                        // that waits before the next attempt, it sees to
                        // itself, with this machine connected (see
                        // `Copying`).
                        wait = FOR_THE_COPY;
                    }
                    break;
                }
                Ending::Renewed | Ending::Voted => break,
            }
        }
        tokio::time::sleep(wait).await;
    }
}

/// Renews this head's own certificate when it falls due, as the head in
/// charge does.
async fn housekeeping(standby: Arc<Standby>, interval: Duration) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut not_before = Instant::now();
    loop {
        ticker.tick().await;
        let due = standby.validity().renewal_due(SystemTime::now());
        if !due || Instant::now() < not_before {
            continue;
        }
        let renewing = standby.clone();
        let renewed = aside(move || {
            issue_own_certificate(
                &renewing.data_dir,
                &renewing.ca,
                &renewing.node_name,
                renewing.node_id,
                renewing.cert_lifetime,
            )
        });
        match renewed.await {
            Ok((acceptor, validity)) => {
                *standby
                    .acceptor
                    .write()
                    .unwrap_or_else(PoisonError::into_inner) = acceptor;
                *standby
                    .validity
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = validity;
            }
            Err(e) => {
                tracing::error!(
                    "could not renew this head's certificate; trying again in an hour: {}",
                    e.chain()
                );
                not_before = Instant::now() + RENEWAL_RETRY_INTERVAL;
            }
        }
    }
}

async fn accept_loop(listener: Arc<TcpListener>, standby: Arc<Standby>) {
    let mut connections = JoinSet::new();
    let mut strangers = Strangers::default();
    let mut failures = Repeated::default();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer_addr) = match accepted {
                    Ok(connection) => connection,
                    Err(e) => {
                        if let Some(again) = failures.is_due(&e.to_string()) {
                            tracing::warn!("accepting a connection failed ({e}); retrying{again}");
                        }
                        tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
                        continue;
                    }
                };
                if connections.len() >= standby.limits.max_connections && !strangers.make_room() {
                    continue;
                }
                send_at_once(&stream);
                let standby = standby.clone();
                let stranger = strangers.comes(peer_addr.ip());
                connections.spawn(async move {
                    if let Err(e) = serve_peer(stream, stranger, &standby).await {
                        tracing::debug!("connection from {peer_addr} ended: {}", e.chain());
                    }
                });
            }
            Some(_) = connections.join_next() => {}
        }
    }
}

/// Turns a peer away, saying why, as the head in charge does.
async fn refuse(framed: &mut HeadConnection, reason: &str) {
    let ack = Message::HelloAck {
        protocol_version: PROTOCOL_VERSION,
        accepted: false,
        reason: Some(truncated(reason, MAX_REASON_LEN).to_string()),
        forget_term: 0,
    };
    let _ = send(framed, &ack, Duration::from_secs(1)).await;
}

/// One connection to the standby: a worker that came to vote is held, any
/// other peer is told where the head in charge is. So is one that was shut out:
/// it may be a head that was in charge, and is back. It would take itself for
/// the one in charge still, and keep the workers that know no other.
async fn serve_peer(stream: TcpStream, stranger: Stranger, standby: &Standby) -> Result<(), Error> {
    let within = standby.limits.handshake_timeout;
    let handshake = async {
        let acceptor = standby
            .acceptor
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let tls_stream = acceptor.accept(stream).await.map_err(Error::Io)?;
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
        let hello = Message::decode(&frame)?;
        Ok::<_, Error>((framed, certificate, hello))
    };
    let handshake = stranger.says_who_it_is(handshake);
    let (mut framed, certificate, hello) = tokio::time::timeout(within, handshake)
        .await
        .map_err(|_| Error::HandshakeTimeout(within))??;
    let Some(Message::Hello {
        node_name,
        protocol_version,
        probe,
        heads: said,
        ..
    }) = hello
    else {
        return Err(Error::UnknownMessage { expected: "Hello" });
    };
    if protocol_version != PROTOCOL_VERSION {
        refuse(&mut framed, "protocol version mismatch").await;
        return Ok(());
    }
    let Some((node_id, not_after, is_head)) = certificate
        .as_ref()
        .and_then(|c| Some((c.node_id?, c.validity.not_after, c.is_head)))
    else {
        refuse(&mut framed, "this node's certificate carries no node id").await;
        return Ok(());
    };
    let heads = standby.known.snapshot();
    // What it has to know to go elsewhere.
    if let Some(list) = &heads.list {
        let _ = send(&mut framed, &Message::HeadList(list.clone()), within).await;
    }
    // The head in charge may have sent a new list a moment ago.
    read_again(&standby.revoked).await;
    if standby.revoked.contains(node_id) {
        refuse(&mut framed, "this node has been revoked").await;
        return Ok(());
    }
    if SystemTime::now() > not_after {
        refuse(&mut framed, "this node's certificate has expired").await;
        return Ok(());
    }
    let Some(list) = heads.list.clone() else {
        refuse(&mut framed, "this head knows of no other head yet").await;
        return Ok(());
    };
    // Another head's word on terms counts as it is. A worker's does only
    // for as long as that worker is here to vote (see `next_term`).
    if is_head && said.term > standby.known.with(|heads| heads.term) {
        let saved = standby
            .known
            .update_aside(move |heads| (heads.saw_term(said.term), ()));
        if let Err(e) = saved.await {
            tracing::error!("{}", e.chain());
        }
    }
    let (active, addr) = standby.active();
    let was_in_charge = heads.is_active(standby.node_id);
    // It has named no later term, so it has won no vote. It is wanted: with
    // its word, this head can be certain that nobody has.
    if was_in_charge && is_head && list.is_head(node_id) {
        standby.other_is_back.store(true, Ordering::Relaxed);
    }
    let elsewhere = if was_in_charge {
        "this head was in charge, and stands for election to know that it still is: try again in \
         a moment"
            .to_string()
    } else {
        format!(
            "this is the standby head; the head in charge is {active}{}",
            addr.map_or(String::new(), |addr| format!(" at {addr}"))
        )
    };
    // Or will have, in a moment, if the head in charge is gone. One that is
    // sent away now would look at that one first, for seconds.
    let lost_too = standby.until_lost() <= standby.apart;
    let reason = if probe || is_head || !said.lost_active {
        Some(elsewhere)
    } else if !standby.may_take_over() {
        Some(format!(
            "this standby head is not in step with the head in charge, {active}, and cannot \
             take over from it: try {active} again"
        ))
    } else if !lost_too {
        Some(format!(
            "this standby head heard from the head in charge, {active}, {} s ago, and takes \
             over only after {} s without it: try {active} again",
            standby.known.lost_for().as_secs(),
            standby.heartbeat_timeout.as_secs()
        ))
    } else if !list.is_member(node_id) {
        Some("this machine does not count yet in this cluster: it has no vote".to_string())
    } else {
        None
    };
    if let Some(reason) = reason {
        refuse(&mut framed, &reason).await;
        return Ok(());
    }

    // A worker that has lost the head in charge too, and would vote.
    let ack = Message::HelloAck {
        protocol_version: PROTOCOL_VERSION,
        accepted: true,
        reason: None,
        forget_term: 0,
    };
    send(&mut framed, &ack, within).await?;
    hold_voter(framed, standby, node_id, &node_name, said.term).await
}

/// Asks a worker that came to vote, `name`, and has seen term `seen`, whether
/// it would vote for this head; and holds on to it if so: answers its
/// heartbeats, passes on what it is to be asked, and what it answers —
/// until the standby takes over, or lets it go.
///
/// A worker that would not is let go at once. It has nothing to do here,
/// and while it is held it cannot find the head in charge, should that be
/// back: a standby that was shut out of the cluster, or replaced, would
/// keep the workers from their own head for as long as it ran.
async fn hold_voter(
    mut framed: HeadConnection,
    standby: &Standby,
    node_id: Uuid,
    name: &str,
    seen: u64,
) -> Result<(), Error> {
    // If the head in charge is heard from meanwhile, this one lets go of the
    // worker as soon as it looks.
    tokio::time::sleep(standby.until_lost()).await;
    let Some(term) = standby.next_term(0, std::iter::once(seen)) else {
        return Ok(());
    };
    let trial = Message::VoteRequest { term, trial: true };
    send(&mut framed, &trial, standby.heartbeat_timeout).await?;
    let (say, mut to_say) = mpsc::channel(8);
    // Given to the elections once it has said yes.
    let mut say = Some(say);
    let generation = {
        let mut next = standby
            .next_generation
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *next += 1;
        *next
    };
    let held = async {
        let came = Instant::now();
        let mut look = tokio::time::interval(ELECTION_CHECK);
        look.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_heard = tokio::time::Instant::now();
        loop {
            tokio::select! {
                frame = framed.next() => {
                    let Some(Ok(frame)) = frame else { return Ok(()) };
                    last_heard = tokio::time::Instant::now();
                    match Message::decode(&frame) {
                        Ok(Some(Message::Heartbeat { .. })) => {
                            send(&mut framed, &Message::HeartbeatAck, standby.heartbeat_timeout)
                                .await?;
                        }
                        Ok(Some(Message::Vote { trial: true, granted, reason, .. })) => {
                            if !granted {
                                standby.refused_by(node_id, name, &reason);
                                return Ok(());
                            }
                            if let Some(say) = say.take() {
                                let voter = Voter {
                                    term: seen,
                                    say,
                                    generation,
                                };
                                standby.agreed_by(node_id, voter);
                            }
                        }
                        Ok(Some(vote @ Message::Vote { .. })) => {
                            let _ = standby.votes.try_send((node_id, vote));
                        }
                        // About its jobs, which are for the head in charge.
                        _ => {}
                    }
                }
                message = to_say.recv() => match message {
                    Some(message) => send(&mut framed, &message, standby.heartbeat_timeout).await?,
                    None => return Ok(()),
                },
                _ = look.tick() => {
                    if standby.lets_go_of(came.elapsed()) {
                        return Ok(());
                    }
                }
                _ = tokio::time::sleep_until(last_heard + standby.heartbeat_timeout) => {
                    return Err(Error::IdleTimeout(standby.heartbeat_timeout));
                }
            }
        }
    };
    let outcome = held.await;
    let mut voters = standby.voters();
    if voters
        .get(&node_id)
        .is_some_and(|voter| voter.generation == generation)
    {
        voters.remove(&node_id);
    }
    outcome
}

/// The votes in one term.
struct Poll<'a> {
    term: u64,
    list: &'a HeadList,
    /// The machines that voted for this head, and those that would not.
    granted: HashSet<Uuid>,
    denied: HashSet<Uuid>,
}

impl Poll<'_> {
    /// Counts what `node` answered, if it is about this term.
    fn count(&mut self, node: Uuid, answer: Message) {
        let Message::Vote {
            term,
            granted,
            reason,
            ..
        } = answer
        else {
            return;
        };
        if term != self.term || !self.list.is_member(node) {
            return;
        }
        if granted {
            self.granted.insert(node);
        } else if self.denied.insert(node) {
            tracing::warn!(%node, "a machine did not vote for this head: {reason}");
        }
    }

    /// Whether it is won, with this head's own vote and those of `more` other
    /// machines.
    fn won_with(&self, more: usize) -> bool {
        1 + self.granted.len() + more >= self.list.majority()
    }
}

/// Asks the machines that are here for their votes, and those that come
/// meanwhile, until the vote is won — or cannot be: with those who are here
/// there is no majority any more, a head has been in this term or a later
/// one, or the head in charge is back.
///
/// A machine says that it votes for this head once that is on its disk, which
/// may take a while on a disk that is busy. It is waited for, for as long as a
/// machine may wait for its disk: to ask again in another term, before it has
/// answered, would be to wait for the next write, and for ever.
async fn hold_vote(
    standby: &Standby,
    poll: &mut Poll<'_>,
    votes: &mut mpsc::Receiver<(Uuid, Message)>,
) {
    let until = tokio::time::Instant::now() + standby.limits.disk_patience;
    // On which of its connections each was asked.
    let mut asked: HashMap<Uuid, u64> = HashMap::new();
    loop {
        // Who is here first, and what they have said after that: whoever has
        // voted may be gone since.
        let mut here = Vec::new();
        for (&node, voter) in standby.voters().iter() {
            if !poll.list.is_member(node) {
                continue;
            }
            here.push(node);
            if asked.insert(node, voter.generation) != Some(voter.generation) {
                let term = poll.term;
                let _ = voter
                    .say
                    .try_send(Message::VoteRequest { term, trial: false });
            }
        }
        while let Ok((node, answer)) = votes.try_recv() {
            poll.count(node, answer);
        }
        here.retain(|node| !poll.granted.contains(node) && !poll.denied.contains(node));
        let overtaken = standby.known.with(|heads| heads.term) >= poll.term;
        let other_is_back = standby.other_is_back.load(Ordering::Relaxed);
        let is_over = overtaken || !standby.has_lost_the_other() || other_is_back;
        if poll.won_with(0) || !poll.won_with(here.len()) || is_over {
            return;
        }
        let look_again = tokio::time::Instant::now() + ELECTION_CHECK;
        match tokio::time::timeout_at(look_again, votes.recv()).await {
            Ok(Some((node, answer))) => poll.count(node, answer),
            Ok(None) => return,
            Err(_) if tokio::time::Instant::now() < until => {}
            Err(_) => return,
        }
    }
}

/// Looks, again and again, whether this standby is to take over, and
/// takes over when it is: returns once it has won a vote, with what the
/// agent needs to start as the head in charge.
async fn elections(
    standby: &Standby,
    mut votes: mpsc::Receiver<(Uuid, Message)>,
) -> Result<Next, Error> {
    let mut ticker = tokio::time::interval(ELECTION_CHECK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let me = standby.node_id;
    // The latest term this head has stood for election in. It does so once in
    // each: a vote that comes late counts in no other, and the machine that
    // gave it may have been told since to forget it.
    let mut stood_in = 0;
    // Whether it was said why this head does not take over, since it last
    // lost the one in charge.
    let mut said_why_not = false;
    loop {
        standby.standing.rests();
        ticker.tick().await;
        if standby.stands_no_longer() {
            tracing::warn!("this head has won no vote: it is in charge again as it was");
            return Ok(Next::default());
        }
        let lost_for = standby.known.lost_for();
        if lost_for < standby.heartbeat_timeout {
            said_why_not = false;
            *standby.refusal() = None;
            standby.against().clear();
            continue;
        }
        let heads = standby.known.snapshot();
        let Some(list) = heads.list.clone() else {
            continue;
        };
        let (active, _) = standby.active();
        // Told that it is out of step, it does not stand: not even if enough
        // machines would vote for it that have not heard. The head that told it
        // may have acted on its own since, on its word that it knows.
        if !standby.may_take_over() {
            if !said_why_not {
                tracing::warn!(
                    "the head in charge, {active}, has not been heard from for {} s, and this \
                     head cannot take over: it does not have everything that head had",
                    lost_for.as_secs()
                );
                said_why_not = true;
            }
            continue;
        }
        let voters = standby.seen_by_voters(&list);
        if voters.len() + 1 < list.majority() {
            if !said_why_not && lost_for >= standby.heartbeat_timeout + VOTERS_COME_WITHIN {
                let agree = match voters.len() {
                    0 => "none says".to_string(),
                    1 => "only one says".to_string(),
                    some => format!("only {some} say"),
                };
                let (majority, of) = (list.majority(), list.voters());
                let what_it_takes = if standby.was_in_charge() {
                    format!(
                        "is in charge for certain once {majority} of the {of} machines vote for \
                         it, and of the others {agree} so yet"
                    )
                } else if list.members.is_empty() {
                    "does not take over by itself: with no worker, nobody can tell a lost head \
                     from one out of reach"
                        .to_string()
                } else {
                    format!(
                        "takes over once {majority} of the {of} machines agree that it is lost, \
                         and of the others {agree} so yet"
                    )
                };
                tracing::warn!("{}; this head {what_it_takes}", standby.occasion());
                said_why_not = true;
            }
            continue;
        }

        let Some(term) = standby.next_term(stood_in, voters.iter().copied()) else {
            tracing::error!("there is no later term to stand for election in");
            tokio::time::sleep(DISK_RETRY).await;
            continue;
        };
        standby.standing.begins();
        let silence = standby.heartbeat_timeout;
        let stands = {
            let known = standby.known.clone();
            // The others are not asked for what would come to nothing.
            aside(move || {
                known.can_write()?;
                known.stand(me, term, silence)
            })
        };
        match stands.await {
            Ok(true) => stood_in = term,
            // The head in charge is back, or another has been in charge
            // since: this one looks again.
            Ok(false) => continue,
            Err(e) => {
                standby.waits_for_the_disk(&e).await;
                continue;
            }
        }
        *standby.refusal() = None;
        tracing::warn!(
            "{}; asking {} machine(s) for their votes, in term {term}",
            standby.occasion(),
            voters.len()
        );
        standby.standing.begins();
        let mut poll = Poll {
            term,
            list: &list,
            granted: HashSet::new(),
            denied: HashSet::new(),
        };
        hold_vote(standby, &mut poll, &mut votes).await;
        let received = poll.granted.len() + 1;
        if !poll.won_with(0) {
            // Whoever would vote for it and then did not is not asked again
            // on this connection: something is different by now.
            standby
                .voters()
                .retain(|node, _| !poll.denied.contains(node));
            if standby.has_lost_the_other() {
                tracing::warn!(
                    "{received} of the {} votes needed: this head has not won",
                    list.majority()
                );
            } else {
                tracing::warn!("{active} is back in charge: this head stays the standby");
            }
            continue;
        }

        // Won, once that is on disk. The list of the new term, in which no
        // other head may take over until it has caught up with this one; and
        // until enough workers know that, this head waits before it acts.
        let mut new_list: HeadList = list.clone();
        new_list.term = term;
        new_list.version = 1;
        new_list.active = me;
        for head in &mut new_list.heads {
            head.eligible = false;
        }
        let lost_since = standby
            .known
            .last_heard()
            .unwrap_or_else(|| Instant::now() - standby.known.lost_for());
        standby.standing.begins();
        let took_over = {
            let known = standby.known.clone();
            aside(move || known.win(new_list, silence))
        };
        match took_over.await {
            Ok(true) => {}
            Ok(false) => {
                tracing::warn!(
                    "enough votes in term {term}, but there is a head in charge by now: this \
                     head stays the standby"
                );
                continue;
            }
            Err(e) => {
                // Not in charge unless that is on disk. The next vote is in
                // another term, in which those who gave theirs may again.
                standby.waits_for_the_disk(&e).await;
                continue;
            }
        }
        let handoff = (list.active != me).then_some((list.active, lost_since));
        tracing::warn!(
            "this head won the vote of term {term} ({received} of {} machines): it {}",
            list.voters(),
            match handoff {
                Some(_) => format!("takes over from {active}"),
                None => "is in charge again".to_string(),
            }
        );
        return Ok(Next {
            won: true,
            handoff,
            ..Next::default()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::heads::refuse_writes;
    use crate::jobs::SlowDisk;
    use clusterd_proto::HeadEntry;

    /// The standby of a cluster in term 1 with `members` workers, that has
    /// lost the head in charge; and where the votes for it arrive.
    fn standby(
        dir: &std::path::Path,
        members: usize,
        limits: Limits,
    ) -> (Arc<Standby>, HeadList, mpsc::Receiver<(Uuid, Message)>) {
        let ca = identity::generate_ca().unwrap();
        std::fs::write(config::ca_cert_path(dir), &ca.cert_pem).unwrap();
        let entry = |name: &str, eligible| HeadEntry {
            node_id: Uuid::now_v7(),
            name: name.to_string(),
            addrs: vec!["127.0.0.1:1".to_string()],
            eligible,
        };
        let heads = vec![entry("head-1", false), entry("head-2", true)];
        let list = HeadList {
            term: 1,
            version: 1,
            active: heads[0].node_id,
            members: (0..members).map(|_| Uuid::now_v7()).collect(),
            heads,
        };
        let mut state = HeadState::fresh(dir);
        assert_eq!(state.take_list(list.clone()), Ok(true));
        let node_id = list.heads[1].node_id;
        let day = Duration::from_secs(86_400);
        let (acceptor, validity) = issue_own_certificate(dir, &ca, "head-2", node_id, day).unwrap();
        let (votes, votes_in) = mpsc::channel(64);
        let standby = Standby {
            node_id,
            node_name: "head-2".to_string(),
            data_dir: dir.to_path_buf(),
            acceptor: RwLock::new(acceptor),
            validity: Mutex::new(validity),
            ca,
            cert_lifetime: day,
            limits,
            heartbeat_timeout: Duration::ZERO,
            apart: Duration::ZERO,
            revoked: Arc::new(RevocationList::load(&config::revoked_path(dir)).unwrap()),
            known: Arc::new(Known::with_state(dir, state, limits.slow_disk)),
            voters: Mutex::default(),
            standing: Working::default(),
            refusal: Mutex::default(),
            against: Mutex::default(),
            next_generation: Mutex::new(0),
            votes,
            other_is_back: AtomicBool::new(false),
        };
        (Arc::new(standby), list, votes_in)
    }

    /// The worker `node` comes to vote. What it is asked arrives at what this
    /// returns.
    fn comes(standby: &Standby, node: Uuid, generation: u64) -> mpsc::Receiver<Message> {
        let (say, asked) = mpsc::channel(8);
        let voter = Voter {
            term: 1,
            say,
            generation,
        };
        standby.agreed_by(node, voter);
        asked
    }

    fn vote(term: u64, granted: bool) -> Message {
        Message::Vote {
            term,
            granted,
            reason: String::new(),
            trial: false,
        }
    }

    fn poll(list: &HeadList, term: u64) -> Poll<'_> {
        Poll {
            term,
            list,
            granted: HashSet::new(),
            denied: HashSet::new(),
        }
    }

    const WANTS_A_VOTE: Message = Message::VoteRequest {
        term: 2,
        trial: false,
    };

    #[test]
    fn a_list_that_is_not_taken_is_not_acknowledged() {
        // Regression test: a standby that had seen a later term kept its own
        // list and acknowledged the new one. By that, the head in charge
        // counted on a majority that the standby did not know of.
        let dir = tempfile::tempdir().unwrap();
        let (standby, list, _) = standby(dir.path(), 1, Limits::default());
        let later = |term, version| HeadList {
            term,
            version,
            ..list.clone()
        };
        standby.known.follow(later(1, 2)).unwrap();
        // One that it has, or a later one of: nothing to do, and well.
        standby.known.follow(later(1, 1)).unwrap();
        let known = || standby.known.snapshot().list.unwrap();
        assert_eq!(known(), later(1, 2));

        standby
            .known
            .update(|heads| (heads.saw_term(3), ()))
            .unwrap();
        let refused = standby.known.follow(later(2, 9)).unwrap_err();
        assert!(refused.to_string().contains("term 3"), "{refused}");
        assert_eq!(known(), later(1, 2));
        standby.known.follow(later(3, 1)).unwrap();
        assert_eq!(known(), later(3, 1));
    }

    #[test]
    fn who_came_to_vote_is_held_while_this_head_stands_for_election() {
        let dir = tempfile::tempdir().unwrap();
        let ms = Duration::from_millis;
        let limits = Limits {
            voter_hold: ms(100),
            disk_patience: ms(200),
            ..Limits::default()
        };
        let (standby, _, _) = standby(dir.path(), 1, limits);
        assert!(!standby.lets_go_of(ms(99)));
        assert!(standby.lets_go_of(ms(100)), "to look elsewhere");
        standby.standing.begins();
        assert!(!standby.lets_go_of(ms(100)), "it is wanted here");
        std::thread::sleep(ms(210));
        assert!(standby.lets_go_of(ms(100)), "this disk hangs");

        // The head in charge is back.
        standby.standing.begins();
        standby.known.heard_at(Instant::now() + ms(60_000));
        let standby = Standby {
            heartbeat_timeout: ms(1_000),
            ..Arc::into_inner(standby).unwrap()
        };
        assert!(standby.lets_go_of(Duration::ZERO));
    }

    #[tokio::test]
    async fn a_vote_is_waited_for_and_whoever_comes_meanwhile_is_asked_too() {
        // With three workers, it takes the votes of two.
        let dir = tempfile::tempdir().unwrap();
        let (standby, list, mut votes) = standby(dir.path(), 3, Limits::default());
        let ms = Duration::from_millis;
        let mut slow = comes(&standby, list.members[0], 1);
        let mut unwilling = comes(&standby, list.members[1], 2);
        let stranger = Uuid::now_v7();
        let mut uncounted = comes(&standby, stranger, 3);
        let answers = async {
            assert_eq!(unwilling.recv().await.unwrap(), WANTS_A_VOTE);
            assert_eq!(slow.recv().await.unwrap(), WANTS_A_VOTE);
            let says = |node, vote| standby.votes.try_send((node, vote)).unwrap();
            // Of another term, and of a machine that does not count.
            says(list.members[1], vote(1, true));
            says(stranger, vote(2, true));
            tokio::time::sleep(ms(150)).await;
            let mut last = comes(&standby, list.members[2], 4);
            says(list.members[1], vote(2, false));
            assert_eq!(last.recv().await.unwrap(), WANTS_A_VOTE);
            // Whoever connects again is asked again; its vote is the same.
            let mut again = comes(&standby, list.members[2], 5);
            assert_eq!(again.recv().await.unwrap(), WANTS_A_VOTE);
            tokio::time::sleep(ms(2_300)).await;
            says(list.members[2], vote(2, true));
            // It has voted, and is gone.
            standby.voters().remove(&list.members[2]);
            tokio::time::sleep(ms(300)).await;
            says(list.members[0], vote(2, true));
            standby.voters().remove(&list.members[0]);
            std::future::pending::<()>().await
        };
        let mut poll = poll(&list, 2);
        tokio::select! {
            () = hold_vote(&standby, &mut poll, &mut votes) => {}
            () = answers => {}
            () = tokio::time::sleep(ms(10_000)) => panic!("it should be won by now"),
        }
        assert!(poll.won_with(0));
        assert_eq!(poll.granted.len(), 2);
        assert!(uncounted.try_recv().is_err(), "it does not count");
    }

    #[tokio::test]
    async fn a_vote_won_in_a_term_that_is_over_by_then_does_not_count() {
        let dir = tempfile::tempdir().unwrap();
        let disk = SlowDisk::for_tests();
        let limits = Limits {
            slow_disk: disk,
            ..Limits::default()
        };
        let (standby, list, votes) = standby(dir.path(), 1, limits);
        let ms = Duration::from_millis;
        let voter = list.members[0];
        let mut asked = comes(&standby, voter, 1);
        let answers = async {
            assert_eq!(asked.recv().await.unwrap(), WANTS_A_VOTE);
            // A later term is heard of, and being written down as the vote
            // is won.
            disk.delay(ms(20_000));
            let known = standby.known.clone();
            let overtaken =
                std::thread::spawn(move || known.update(|heads| (heads.saw_term(6), ())));
            tokio::time::sleep(ms(100)).await;
            standby.votes.try_send((voter, vote(2, true))).unwrap();
            tokio::time::sleep(ms(300)).await;
            disk.delay(Duration::ZERO);
            overtaken.join().unwrap().unwrap();
            // It asks again, in a term after that one.
            let (term, trial) = (7, false);
            let again = Message::VoteRequest { term, trial };
            assert_eq!(asked.recv().await.unwrap(), again);
            assert_eq!(standby.known.snapshot().list, Some(list.clone()));
            standby.votes.try_send((voter, vote(7, true))).unwrap();
            std::future::pending::<()>().await
        };
        let next = tokio::select! {
            next = elections(&standby, votes) => next.unwrap(),
            () = answers => unreachable!(),
            () = tokio::time::sleep(ms(20_000)) => panic!("it should have won by now"),
        };
        assert_eq!(next.handoff.unwrap().0, list.active);
        let new = standby.known.snapshot().list.unwrap();
        assert_eq!((new.term, new.active), (7, standby.node_id));
        // Neither the other head, which has none of what happens from now on,
        // nor this one, once it is not in charge any more.
        let may_take_over = |head: &HeadEntry| head.eligible;
        assert!(!new.heads.iter().any(may_take_over), "{:?}", new.heads);
    }

    #[tokio::test]
    async fn a_standby_says_what_keeps_it_from_taking_over() {
        // Two others have to agree, or three.
        for (members, says) in [
            (3, "only one of the other machines agrees yet"),
            (5, "only 2 of the other machines agree yet"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (standby, list, votes) = standby(dir.path(), members, Limits::default());
            let said = || standby.report().takeover_trouble;
            assert_eq!(said(), "none of the other machines agrees yet");
            // One that does not count is none of them.
            let _uncounted = comes(&standby, Uuid::now_v7(), 9);
            let enough = list.majority() - 1;
            let mut held = Vec::new();
            for node in &list.members[..enough - 1] {
                held.push(comes(&standby, *node, 1));
            }
            assert_eq!(said(), says);
            for (node, name) in list.members.iter().zip(["w3", "w1", "w2", "w4", "w5"]) {
                standby.refused_by(*node, name, "no room");
            }
            let mut all = format!(r#"{says}; w1 says: "no room"; w2 says: "no room""#);
            all.push_str(r#"; w3 says: "no room""#);
            if members > 3 {
                all.push_str("; and 2 more would not either");
            }
            assert_eq!(said(), all);
            let last = list.members[enough - 1];
            assert!(standby.against().contains_key(&last));
            held.push(comes(&standby, last, 1));
            assert_eq!(said(), "", "nothing keeps it from that");
            assert!(!standby.against().contains_key(&last), "it would, now");

            // The head in charge is back.
            let back = Arc::try_unwrap(standby).ok().unwrap();
            let standby = Standby {
                heartbeat_timeout: Duration::from_secs(60),
                ..back
            };
            standby.voters().clear();
            assert_eq!(standby.report().takeover_trouble, "");
            tokio::select! {
                _ = elections(&standby, votes) => panic!("it has not lost the other"),
                () = tokio::time::sleep(ELECTION_CHECK * 3) => {}
            }
            assert!(standby.against().is_empty(), "that is over");
        }
    }

    #[tokio::test]
    async fn a_standby_with_no_room_to_say_that_it_won_asks_nobody_and_holds_nobody() {
        // Regression test: it stood for election again and again, and never
        // let go of the worker, although the head in charge was back.
        let ms = Duration::from_millis;
        let dir = tempfile::tempdir().unwrap();
        let limits = Limits {
            voter_hold: ms(300),
            ..Limits::default()
        };
        let (standby, list, votes) = standby(dir.path(), 1, limits);
        let voter = list.members[0];
        let mut asked = comes(&standby, voter, 1);
        refuse_writes(dir.path(), true);
        let wants_a_vote = |term| Message::VoteRequest { term, trial: false };
        let holds_nobody = || async {
            let (mut looks, mut goes) = (0, 0);
            for _ in 0..25 {
                tokio::time::sleep(ELECTION_CHECK).await;
                looks += 1;
                goes += u32::from(standby.lets_go_of(ms(300)));
            }
            assert!(goes > looks / 2, "let go of at {goes} of {looks} looks");
            let said = standby.report().takeover_trouble;
            assert!(said.contains("heads.toml"), "{said:?}");
            assert_eq!(standby.known.snapshot().list, Some(list.clone()));
        };
        let answers = async {
            holds_nobody().await;
            assert!(asked.try_recv().is_err(), "nothing could come of it");
            refuse_writes(dir.path(), false);
            assert_eq!(asked.recv().await.unwrap(), wants_a_vote(2));
            assert!(standby.standing.is_at_it(), "it waits for a vote");
            assert_eq!(standby.report().takeover_trouble, "");
            // Nor if there is no room only once it has the votes.
            refuse_writes(dir.path(), true);
            standby.votes.try_send((voter, vote(2, true))).unwrap();
            holds_nobody().await;
            assert!(asked.try_recv().is_err(), "nothing could come of it");
            refuse_writes(dir.path(), false);
            // In a term of its own again.
            assert_eq!(asked.recv().await.unwrap(), wants_a_vote(3));
            standby.votes.try_send((voter, vote(3, true))).unwrap();
            std::future::pending::<()>().await
        };
        tokio::select! {
            next = elections(&standby, votes) => assert!(next.unwrap().handoff.is_some()),
            () = answers => unreachable!(),
            () = tokio::time::sleep(ms(30_000)) => panic!("it should have won by now"),
        }
        assert_eq!(standby.known.snapshot().term, 3);
    }

    #[tokio::test]
    async fn an_election_is_over_once_the_head_in_charge_is_back() {
        let ms = Duration::from_millis;
        let dir = tempfile::tempdir().unwrap();
        let (standby, list, votes) = standby(dir.path(), 2, Limits::default());
        let standby = Arc::new(Standby {
            heartbeat_timeout: ms(500),
            ..Arc::into_inner(standby).unwrap()
        });
        let _first = comes(&standby, list.members[0], 1);
        let mut second = comes(&standby, list.members[1], 2);
        let as_it_was = standby.known.snapshot();
        let answers = async {
            // One vote is there. The other would do, but comes too late.
            assert_eq!(second.recv().await.unwrap(), WANTS_A_VOTE);
            let says = |node, vote| standby.votes.try_send((node, vote)).unwrap();
            says(list.members[0], vote(2, true));
            tokio::time::sleep(ms(300)).await;
            standby.known.heard_at(Instant::now());
            tokio::time::sleep(ms(250)).await;
            assert!(!standby.standing.is_at_it(), "nobody's vote is wanted");
            assert!(standby.lets_go_of(Duration::ZERO));
            says(list.members[1], vote(2, true));
            tokio::time::sleep(ms(100)).await;
            assert_eq!(standby.known.snapshot(), as_it_was);
            // And counts in no other term, should that head go again.
            let (term, trial) = (3, false);
            let again = Message::VoteRequest { term, trial };
            assert_eq!(second.recv().await.unwrap(), again);
            says(list.members[1], vote(2, true));
            tokio::time::sleep(ms(300)).await;
            assert_eq!(standby.known.snapshot(), as_it_was);
            // Whoever will not after all is let go, and may come again.
            says(list.members[1], vote(3, false));
            assert_eq!(second.recv().await, None);
        };
        tokio::select! {
            _ = elections(&standby, votes) => panic!("it has not won"),
            () = answers => {}
            () = tokio::time::sleep(ms(20_000)) => panic!("it takes too long"),
        }
        assert_eq!(
            HeadState::load(dir.path()).unwrap().term,
            0,
            "never written"
        );
    }

    /// The head of that list which was in charge, and stands for election to
    /// know whether it still is: for as long as the workers take to lose it,
    /// which is `silence`, and then until `left` before it gives up.
    fn was_in_charge(
        dir: &std::path::Path,
        silence: Duration,
        left: Duration,
    ) -> (Arc<Standby>, HeadList, mpsc::Receiver<(Uuid, Message)>) {
        let (standby, list, votes_in) = standby(dir, 2, Limits::default());
        let mut standby = Standby {
            node_id: list.active,
            heartbeat_timeout: silence,
            ..Arc::into_inner(standby).unwrap()
        };
        let known = Arc::get_mut(&mut standby.known).unwrap();
        known.started = known.started.checked_sub(STANDS_FOR - left).unwrap();
        (Arc::new(standby), list, votes_in)
    }

    #[tokio::test]
    async fn a_head_that_was_in_charge_is_so_again_if_it_wins_no_vote() {
        let ms = Duration::from_millis;
        for what in ["nobody votes", "the other is back", "it is back meanwhile"] {
            let dir = tempfile::tempdir().unwrap();
            let long = if what == "nobody votes" { 600 } else { 9_000 };
            let (standby, list, votes) = was_in_charge(dir.path(), ms(300), ms(long));
            let as_it_was = standby.known.snapshot();
            assert!(standby.report().stands_again() && standby.may_take_over());
            let mut held = Vec::new();
            if what == "it is back meanwhile" {
                // Both would vote for it, and one of them has.
                held.push(comes(&standby, list.members[0], 1));
                held.push(comes(&standby, list.members[1], 2));
                let has_voted = (list.members[0], vote(2, true));
                standby.votes.try_send(has_voted).unwrap();
            } else {
                // One of them does not do.
                held.push(comes(&standby, list.members[0], 1));
            }
            let comes_back = async {
                if what != "nobody votes" {
                    tokio::time::sleep(ms(700)).await;
                    standby.other_is_back.store(true, Ordering::Relaxed);
                }
                std::future::pending::<()>().await
            };
            let began = Instant::now();
            let next = tokio::select! {
                next = elections(&standby, votes) => next.unwrap(),
                () = comes_back => unreachable!(),
                () = tokio::time::sleep(ms(5_000)) => panic!("{what}: for too long"),
            };
            assert!(!next.won && !next.stands && next.handoff.is_none());
            assert!(began.elapsed() >= ms(450), "{what}: {:?}", began.elapsed());
            // As it was: it has its place still, and there is no later term.
            assert_eq!(standby.known.snapshot(), as_it_was, "{what}");
            assert!(standby.was_in_charge());
        }
    }

    #[tokio::test]
    async fn a_head_that_was_in_charge_and_wins_is_so_for_certain() {
        let ms = Duration::from_millis;
        let dir = tempfile::tempdir().unwrap();
        let (standby, list, votes) = was_in_charge(dir.path(), ms(300), ms(9_000));
        let _held: Vec<_> = (0..2)
            .map(|n| comes(&standby, list.members[n], n as u64))
            .collect();
        for node in &list.members {
            standby.votes.try_send((*node, vote(2, true))).unwrap();
        }
        let next = tokio::select! {
            next = elections(&standby, votes) => next.unwrap(),
            () = tokio::time::sleep(ms(5_000)) => panic!("it has the votes"),
        };
        // It comes after itself: no machine is away that would have to be
        // waited for, but it need not ask the other head who is in charge.
        assert!(next.won && !next.stands && next.handoff.is_none());
        let state = HeadState::load(dir.path()).unwrap();
        assert_eq!((state.term, state.is_active(standby.node_id)), (2, true));
        assert_eq!(state.witness_lists, [list], "by which the other may win");
    }

    #[tokio::test]
    async fn a_head_that_stands_and_hears_of_another_in_charge_follows_that() {
        let ms = Duration::from_millis;
        let dir = tempfile::tempdir().unwrap();
        let (standby, list, votes) = was_in_charge(dir.path(), ms(100), ms(0));
        let other = list.heads[1].node_id;
        let later = HeadList {
            term: 2,
            version: 1,
            active: other,
            ..list
        };
        standby.known.follow(later).unwrap();
        tokio::select! {
            _ = elections(&standby, votes) => panic!("it is not in charge any more"),
            () = tokio::time::sleep(ms(600)) => {}
        }
        assert!(!standby.was_in_charge() && !standby.report().stands_again());
    }

    #[tokio::test]
    async fn a_vote_that_cannot_be_won_is_given_up() {
        let ms = Duration::from_millis;
        let limits = Limits {
            disk_patience: ms(1_500),
            ..Limits::default()
        };
        // With two workers, it takes both of their votes.
        let vote_ends = |what: &'static str| async move {
            let dir = tempfile::tempdir().unwrap();
            let (standby, list, mut votes) = standby(dir.path(), 2, limits);
            let _first = comes(&standby, list.members[0], 1);
            let _second = comes(&standby, list.members[1], 2);
            let mut poll = poll(&list, 3);
            let then = async {
                tokio::time::sleep(ms(150)).await;
                match what {
                    "one leaves" => drop(standby.voters().remove(&list.members[0])),
                    "all leave" => standby.voters().clear(),
                    "one will not" => {
                        let refusal = (list.members[1], vote(3, false));
                        standby.votes.try_send(refusal).unwrap();
                    }
                    "that term" | "a later term" => {
                        let term = if what == "that term" { 3 } else { 4 };
                        let saw = |heads: &mut HeadState| (heads.saw_term(term), ());
                        standby.known.update(saw).unwrap();
                    }
                    _ => {}
                }
                std::future::pending::<()>().await
            };
            let began = Instant::now();
            tokio::select! {
                () = hold_vote(&standby, &mut poll, &mut votes) => {}
                () = then => {}
            }
            assert!(!poll.won_with(0));
            began.elapsed()
        };
        for what in [
            "one leaves",
            "all leave",
            "one will not",
            "that term",
            "a later term",
        ] {
            let took = vote_ends(what).await;
            assert!(took >= ms(150) && took < ms(1_200), "{what}: {took:?}");
        }
        // A machine whose disk hangs says nothing, and is not waited for for
        // ever.
        let took = vote_ends("nothing").await;
        assert!(took >= ms(1_500) && took < ms(6_000), "{took:?}");
    }
}
