//! The agent runtime: what `clusterd agent run` actually executes. A head
//! runs a TLS listener for workers plus a local control socket for the
//! CLI; a worker dials the head and heartbeats on a timer, reconnecting
//! with backoff if the connection drops. Head and worker share every other
//! module (`tls`, `resources`, `nodes`) — this file is just the wiring.

use std::collections::HashMap;
use std::convert::Infallible;
use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::{JoinError, JoinHandle, JoinSet};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use uuid::Uuid;

use clusterd_proto::{
    legacy, message_codec, CodecError, Message, MAX_REASON_LEN, PROTOCOL_VERSION,
};

use crate::config::{self, Config, Role};
use crate::error::Error;
use crate::identity::{self, date_of, CertRole, PemPair, Validity};
use crate::ipc;
use crate::nodes::{HeartbeatSnapshot, NodeTable};
use crate::resources::ResourceSampler;
use crate::revocation::RevocationList;
use crate::tls;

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
/// far more than a pool of a few tens of machines needs, and well below
/// the usual limit of 1024 descriptors per process.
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

/// Bounds that are fixed in production and that tests need to shrink.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub handshake_timeout: Duration,
    pub max_connections: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            handshake_timeout: HANDSHAKE_TIMEOUT,
            max_connections: MAX_CONNECTIONS,
        }
    }
}

type HeadConnection = Framed<tokio_rustls::server::TlsStream<TcpStream>, LengthDelimitedCodec>;
type WorkerConnection = Framed<tokio_rustls::client::TlsStream<TcpStream>, LengthDelimitedCodec>;

/// Runs the agent for the node whose data directory is `data_dir`. Only
/// returns on failure: an agent that works runs until its future is
/// dropped (which is how `clusterd agent run` stops it on a signal).
pub async fn run(data_dir: PathBuf) -> Result<(), Error> {
    run_with_limits(data_dir, Limits::default()).await
}

/// [`run`] with other limits than the production ones. For tests.
pub async fn run_with_limits(data_dir: PathBuf, limits: Limits) -> Result<(), Error> {
    let config = Config::load(&data_dir)?;
    // Held until this function returns, i.e. for the agent's lifetime.
    let _lock = lock_data_dir(&data_dir)?;
    tracing::info!(
        "starting clusterd agent '{}' as {}",
        config.node_name,
        match config.role {
            Role::Head => "head",
            Role::Worker => "worker",
        }
    );

    match config.role {
        Role::Head => run_head(data_dir, config, limits).await,
        Role::Worker => run_worker(data_dir, config, limits).await,
    }
}

/// Takes an exclusive lock on the data directory for as long as the
/// returned file is kept. Two agents on one data directory would be one
/// node twice over, and on a head the second one would delete the first
/// one's control socket while starting up. The operating system releases
/// the lock when the process exits, however it exits, so a crash never
/// leaves a stale lock behind.
fn lock_data_dir(data_dir: &Path) -> Result<File, Error> {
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
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(Error::AlreadyRunning {
            path: data_dir.to_path_buf(),
        }),
        Err(TryLockError::Error(source)) => Err(Error::LockDataDir { path, source }),
    }
}

/// Sends one message, giving up after `within`. Without the bound, a peer
/// that stops reading would eventually block the sender for ever.
async fn send<S>(
    framed: &mut Framed<S, LengthDelimitedCodec>,
    message: &Message,
    within: Duration,
) -> Result<(), Error>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let bytes = Bytes::from(message.encode()?);
    match tokio::time::timeout(within, framed.send(bytes)).await {
        Ok(sent) => sent.map_err(Error::Io),
        Err(_) => Err(Error::SendTimeout(within)),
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
    revoked: Mutex<RevocationList>,
    heartbeat_timeout: Duration,
    limits: Limits,
}

impl Head {
    fn acceptor(&self) -> TlsAcceptor {
        self.acceptor
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn is_revoked(&self, node_id: Uuid) -> bool {
        self.revoked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(node_id)
    }

    /// Brings the list of revoked nodes up to date with its file, and
    /// forgets any node that has just been revoked: `status` no longer
    /// lists it, and its connection, if it has one, is closed at its next
    /// heartbeat (see `serve_worker`).
    fn apply_revocations(&self) {
        let newly_revoked = self
            .revoked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .refresh();
        match newly_revoked {
            Ok(newly_revoked) => {
                for node_id in newly_revoked {
                    self.node_table
                        .lock()
                        .expect("node table mutex poisoned")
                        .remove(node_id);
                    tracing::warn!(%node_id, "node revoked: it is refused from now on");
                }
            }
            Err(e) => tracing::error!(
                "the list of revoked nodes changed and cannot be read; the previous list \
                 stays in force: {}",
                e.chain()
            ),
        }
    }

    /// Replaces the head's own certificate with a new one for the same
    /// identity, on disk and for the connections accepted from now on.
    fn renew_own_certificate(&self) -> Result<(), Error> {
        let pair = identity::issue_node_cert(
            &self.ca,
            &self.node_name,
            self.node_id,
            CertRole::Head,
            Validity::starting_now(self.cert_lifetime),
        )?;
        // Build the new TLS configuration before touching the disk: if
        // the new pair were unusable, the old one must stay.
        let new_identity = tls::identity_from_pem(&pair)?;
        let validity = new_identity.validity;
        let ca_roots = tls::load_ca_root_store(&config::ca_cert_path(&self.data_dir))?;
        let tls_config = tls::server_config(new_identity, ca_roots)?;

        identity::install_identity(&self.data_dir, &pair)?;
        *self
            .acceptor
            .write()
            .unwrap_or_else(PoisonError::into_inner) = TlsAcceptor::from(tls_config);
        *self.validity.lock().unwrap_or_else(PoisonError::into_inner) = validity;
        tracing::info!(
            "renewed this head's certificate; the new one is valid until {}",
            date_of(validity.not_after)
        );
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
/// takes its background tasks with it.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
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

async fn run_head(data_dir: PathBuf, config: Config, limits: Limits) -> Result<(), Error> {
    let ca = PemPair {
        cert_pem: read_ca_file(config::ca_cert_path(&data_dir), "CA certificate")?,
        key_pem: read_ca_file(config::ca_key_path(&data_dir), "CA private key")?,
    };
    // Everything in the cluster hangs on the CA certificate, and it is the
    // one certificate that is not renewed. Say so long before it runs out.
    let ca_validity =
        identity::cert_info(&tls::load_cert(&config::ca_cert_path(&data_dir))?)?.validity;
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

    let identity = tls::load_node_identity(&data_dir)?;
    let node_id = identity.node_id;
    let validity = identity.validity;
    let ca_roots = tls::load_ca_root_store(&config::ca_cert_path(&data_dir))?;
    let tls_config = tls::server_config(identity, ca_roots)?;
    let revoked = RevocationList::load(&config::revoked_path(&data_dir))?;

    // Bind both listeners before starting anything else, so that a start-up
    // problem (port already in use, control-socket path too long) stops the
    // agent with a clear error instead of leaving a half-working head.
    let listen_addr = config.listen_addr.expect("validated by Config::load");
    let listener = TcpListener::bind(listen_addr).await.map_err(Error::Io)?;
    // `_socket_file` removes the socket when this function's future is
    // dropped, i.e. when the agent is stopped.
    let (uds_listener, _socket_file) = ipc::bind(&config::uds_socket_path(&data_dir))?;
    tracing::info!(
        %node_id,
        "listening for workers on {}",
        listener.local_addr().map_err(Error::Io)?
    );

    let heartbeat_timeout = Duration::from_secs(config.heartbeat_timeout_secs);
    let node_table = Arc::new(Mutex::new(NodeTable::new(heartbeat_timeout)));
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
        revoked: Mutex::new(revoked),
        heartbeat_timeout,
        limits,
    });

    // A head that was switched off past its certificate's renewal point —
    // or past its expiry — renews before it accepts anyone. Later renewals
    // happen in `housekeeping_loop`.
    if validity.renewal_due(now) {
        head.renew_own_certificate()?;
    }

    // Head is a superset of worker (see architecture doc): it contributes
    // its own resources to the pool too, so it feeds its own table
    // directly rather than looping heartbeats through the network to itself.
    let mut housekeeping = AbortOnDrop(tokio::spawn(housekeeping_loop(
        head.clone(),
        Duration::from_secs(config.heartbeat_interval_secs),
    )));
    let mut control_socket = AbortOnDrop(tokio::spawn(ipc::serve(uds_listener, node_table)));

    // All three run for ever. If one of the two background tasks stops —
    // which takes a panic — the head stops with it: a head without its own
    // heartbeat reports itself down, and one without its control socket
    // cannot be asked anything, and neither should go unnoticed behind a
    // process that still looks alive.
    tokio::select! {
        outcome = &mut housekeeping.0 => Err(task_failed("housekeeping", outcome)),
        outcome = &mut control_socket.0 => Err(task_failed("control socket", outcome)),
        never = accept_loop(listener, head) => match never {},
    }
}

async fn accept_loop(listener: TcpListener, head: Arc<Head>) -> Infallible {
    // Dropped with this future, which aborts every connection task.
    let mut connections = JoinSet::new();
    let mut saturation_logged: Option<Instant> = None;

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
                        tracing::warn!("accepting a connection failed ({e}); retrying");
                        tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
                        continue;
                    }
                };
                if connections.len() >= head.limits.max_connections {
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
                let head = head.clone();
                connections.spawn(async move {
                    if let Err(e) = handle_worker_connection(stream, &head).await {
                        tracing::warn!("connection from {peer_addr} ended: {}", e.chain());
                    }
                });
            }
            // Take finished tasks out of the set, so that its length is the
            // number of open connections.
            Some(finished) = connections.join_next() => {
                if let Err(e) = finished {
                    tracing::error!("connection task failed: {e}");
                }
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
}

async fn handle_worker_connection(stream: TcpStream, head: &Head) -> Result<(), Error> {
    let handshake_timeout = head.limits.handshake_timeout;
    let (mut framed, peer) =
        tokio::time::timeout(handshake_timeout, accept_handshake(stream, head))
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
    tracing::info!(%node_id, "node '{}' connected", peer.node_name);

    let outcome = serve_worker(&mut framed, head, &session, &peer).await;
    tracing::info!(%node_id, "node '{}' disconnected", peer.node_name);
    outcome
}

/// Records the heartbeats of one connected worker until the connection
/// ends. `Ok` means the worker closed it.
async fn serve_worker(
    framed: &mut HeadConnection,
    head: &Head,
    session: &Session<'_>,
    peer: &Peer,
) -> Result<(), Error> {
    let idle_timeout = head.heartbeat_timeout;
    let mut certificate_issued: Option<Instant> = None;

    loop {
        let frame = tokio::select! {
            _ = session.superseded.notified() => return Err(Error::Superseded),
            // A connection silent for longer than the heartbeat timeout
            // belongs to a node that is already reported down, so close it.
            // Otherwise a peer that vanished without closing (power loss,
            // cable pulled) would hold this task and its socket for ever.
            next = tokio::time::timeout(idle_timeout, framed.next()) => match next {
                Err(_) => return Err(Error::IdleTimeout(idle_timeout)),
                Ok(None) => return Ok(()),
                Ok(Some(Err(e))) if closed_without_goodbye(&e) => return Ok(()),
                Ok(Some(frame)) => frame.map_err(Error::Io)?,
            },
        };
        let message = Message::decode(&frame)?;

        // A connection outlives neither a revocation nor the certificate
        // it was opened with. Both are checked on every message, so either
        // takes effect within one heartbeat interval.
        if head.is_revoked(peer.node_id) {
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
                };
                head.node_table
                    .lock()
                    .expect("node table mutex poisoned")
                    .record_heartbeat(
                        peer.node_id,
                        peer.node_name.clone(),
                        peer.cert_not_after,
                        snapshot,
                    );
                // The worker takes these as proof that the head is alive.
                send(framed, &Message::HeartbeatAck, idle_timeout).await?;
            }
            Message::CertRenewRequest { public_key } => {
                let reply =
                    if certificate_issued.is_some_and(|at| at.elapsed() < RENEWAL_RETRY_INTERVAL) {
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
                send(framed, &reply, idle_timeout).await?;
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
    let (node_name, heartbeat_interval_secs, probe) = match Message::decode(&frame) {
        Ok(Some(Message::Hello {
            node_name,
            heartbeat_interval_secs,
            probe,
            ..
        })) => (node_name, heartbeat_interval_secs, probe),
        Ok(Some(other)) => return Err(Error::UnexpectedMessage(Box::new(other))),
        Ok(None) => return Err(Error::UnknownMessage { expected: "Hello" }),
        Err(CodecError::Invalid(reason)) => {
            refuse(&mut framed, reason).await;
            return Err(CodecError::Invalid(reason).into());
        }
        Err(e) => return Err(e.into()),
    };

    // The list of revoked nodes may have changed a moment ago.
    head.apply_revocations();
    let certified = certificate.and_then(|c| Some((c.node_id?, c.validity.not_after)));
    let admitted = match certified {
        None => Err(
            "this node's certificate carries no node id; issue a new one with \
             `clusterd cert issue` on the head"
                .to_string(),
        ),
        Some((node_id, _)) if node_id == head.node_id => {
            Err("this node's certificate carries the head's own node id".to_string())
        }
        Some((node_id, _)) if head.is_revoked(node_id) => {
            Err("this node has been revoked on the head".to_string())
        }
        Some(_) if Duration::from_secs(heartbeat_interval_secs) >= head.heartbeat_timeout => {
            Err(format!(
                "heartbeat interval of {heartbeat_interval_secs}s is not shorter than the \
                 head's heartbeat timeout of {}s",
                head.heartbeat_timeout.as_secs()
            ))
        }
        Some(admitted) => Ok(admitted),
    };
    let (node_id, cert_not_after) = match admitted {
        Ok(admitted) => admitted,
        Err(reason) => {
            refuse(&mut framed, &reason).await;
            return Err(Error::NodeRefused(reason));
        }
    };

    let ack = Message::HelloAck {
        protocol_version: PROTOCOL_VERSION,
        accepted: true,
        reason: None,
    };
    send(&mut framed, &ack, head.limits.handshake_timeout).await?;
    Ok((
        framed,
        Peer {
            node_id,
            node_name,
            cert_not_after,
            probe,
        },
    ))
}

/// The head's periodic chores, once per heartbeat interval: record the
/// head's own resources in the node table, keep the list of revoked nodes
/// current, and renew the head's own certificate when it falls due.
async fn housekeeping_loop(head: Arc<Head>, interval: Duration) {
    let mut sampler = ResourceSampler::new(&head.data_dir);
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut renewal_not_before = Instant::now();

    loop {
        ticker.tick().await;
        head.apply_revocations();

        let validity = *head.validity.lock().unwrap_or_else(PoisonError::into_inner);
        if validity.renewal_due(SystemTime::now()) && Instant::now() >= renewal_not_before {
            if let Err(e) = head.renew_own_certificate() {
                tracing::error!(
                    "could not renew this head's certificate, which expires on {}; \
                     trying again in an hour: {}",
                    date_of(validity.not_after),
                    e.chain()
                );
                renewal_not_before = Instant::now() + RENEWAL_RETRY_INTERVAL;
            }
        }

        let sample = sampler.sample().await;
        let snapshot = HeartbeatSnapshot {
            cpu_free_pct: sample.cpu_free_pct,
            cpu_count: sample.cpu_count,
            mem_total_bytes: sample.mem_total_bytes,
            mem_free_bytes: sample.mem_free_bytes,
            disk_free_bytes: sample.disk_free_bytes,
            running_jobs: vec![],
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            reported_at: SystemTime::now(),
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
}

/// How one connection attempt ended.
struct Ended {
    ending: Ending,
    /// How long the connection lasted after its handshake; `None` if the
    /// handshake never completed.
    connected_for: Option<Duration>,
}

impl Ended {
    fn before_connecting(error: Error) -> Self {
        Self {
            ending: Ending::Lost(error),
            connected_for: None,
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

async fn run_worker(data_dir: PathBuf, config: Config, limits: Limits) -> Result<(), Error> {
    let head_addr = config.head_addr.clone().expect("validated by Config::load");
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

    // One sampler for the whole process, not one per connection: its CPU
    // reading is a delta against the previous sample, so a fresh sampler
    // on every reconnect would make each first heartbeat meaningless.
    let mut sampler = ResourceSampler::new(&data_dir);
    let mut backoff = MIN_BACKOFF;

    loop {
        let ended =
            connect_and_heartbeat(&data_dir, &config, &head_addr, limits, &mut sampler).await;
        match ended.ending {
            Ending::Lost(error) => {
                tracing::warn!("lost connection to head: {}", error.chain());
                let wait;
                (wait, backoff) = next_backoff(backoff, ended.connected_for);
                tracing::info!("retrying connection to head in {}s", wait.as_secs());
                tokio::time::sleep(wait).await;
            }
            // Nothing went wrong, so there is nothing to back off from.
            Ending::Renewed => tracing::info!("reconnecting with the renewed certificate"),
        }
    }
}

/// Connects to the head, completes the handshake, then heartbeats until the
/// connection ends for any reason. `run_worker` owns all retry/backoff
/// policy in one place rather than this function looping itself.
async fn connect_and_heartbeat(
    data_dir: &Path,
    config: &Config,
    head_addr: &str,
    limits: Limits,
    sampler: &mut ResourceSampler,
) -> Ended {
    let handshake = connect(data_dir, config, head_addr, limits.handshake_timeout, false);
    let (mut framed, identity, key_exchange) =
        match tokio::time::timeout(limits.handshake_timeout, handshake).await {
            Ok(Ok(connected)) => connected,
            Ok(Err(error)) => return Ended::before_connecting(error),
            Err(_) => {
                return Ended::before_connecting(Error::HandshakeTimeout(limits.handshake_timeout))
            }
        };
    tracing::info!("connected to head at {head_addr} (key exchange: {key_exchange})");

    let connected_at = Instant::now();
    let ending = heartbeat_until_ended(&mut framed, data_dir, config, &identity, sampler).await;
    Ended {
        ending,
        connected_for: Some(connected_at.elapsed()),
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

async fn heartbeat_until_ended(
    framed: &mut WorkerConnection,
    data_dir: &Path,
    config: &Config,
    identity: &WorkerIdentity,
    sampler: &mut ResourceSampler,
) -> Ending {
    let mut ticker = tokio::time::interval(Duration::from_secs(config.heartbeat_interval_secs));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // The head answers every heartbeat. If nothing has come back for this
    // long, the head is gone even though the connection looks open: a
    // machine that lost power or network does not close its connections,
    // and TCP alone takes many minutes to give up on one.
    let silence_limit = Duration::from_secs(config.heartbeat_timeout_secs);
    let mut head_last_heard = tokio::time::Instant::now();

    let mut pending_renewal: Option<PendingRenewal> = None;
    let mut renewal_not_before = Instant::now();

    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let sample = sampler.sample().await;
                let heartbeat = Message::Heartbeat {
                    cpu_free_pct: sample.cpu_free_pct,
                    cpu_count: sample.cpu_count,
                    mem_total_bytes: sample.mem_total_bytes,
                    mem_free_bytes: sample.mem_free_bytes,
                    disk_free_bytes: sample.disk_free_bytes,
                    running_jobs: vec![],
                    agent_version: env!("CARGO_PKG_VERSION").to_string(),
                    timestamp: SystemTime::now(),
                };
                if let Err(error) = send(framed, &heartbeat, silence_limit).await {
                    return Ending::Lost(error);
                }

                // Ask for a new certificate once this one is a third of
                // the way through its life.
                if identity.validity.renewal_due(SystemTime::now())
                    && Instant::now() >= renewal_not_before
                {
                    renewal_not_before = Instant::now() + RENEWAL_RETRY_INTERVAL;
                    match identity::generate_key() {
                        Ok((key_pem, public_key)) => {
                            let request = Message::CertRenewRequest {
                                public_key: public_key.clone(),
                            };
                            if let Err(error) = send(framed, &request, silence_limit).await {
                                return Ending::Lost(error);
                            }
                            pending_renewal = Some(PendingRenewal { key_pem, public_key });
                        }
                        Err(e) => tracing::error!(
                            "could not generate a key to renew this node's certificate: {}",
                            e.chain()
                        ),
                    }
                }
            }
            frame = framed.next() => {
                let frame = match frame {
                    None => return Ending::Lost(Error::ConnectionClosed),
                    Some(Err(e)) if closed_without_goodbye(&e) => {
                        return Ending::Lost(Error::ConnectionClosed)
                    }
                    Some(Err(e)) => return Ending::Lost(Error::Io(e)),
                    Some(Ok(frame)) => frame,
                };
                // Whatever it is, the head sent it, so the head is alive.
                head_last_heard = tokio::time::Instant::now();
                match Message::decode(&frame) {
                    Ok(Some(Message::CertRenewed { cert_der })) => {
                        let Some(renewal) = pending_renewal.take() else {
                            tracing::warn!(
                                "ignoring a certificate from the head that was not asked for"
                            );
                            continue;
                        };
                        match install_renewed_certificate(data_dir, identity, renewal, &cert_der) {
                            Ok(validity) => {
                                tracing::info!(
                                    "renewed this node's certificate; the new one is valid \
                                     until {}",
                                    date_of(validity.not_after)
                                );
                                // Use it at once: the head then sees, and
                                // `status` shows, the certificate this
                                // node really has.
                                return Ending::Renewed;
                            }
                            Err(e) => tracing::error!(
                                "keeping the current certificate, valid until {}; trying again \
                                 in an hour: {}",
                                date_of(identity.validity.not_after),
                                e.chain()
                            ),
                        }
                    }
                    Ok(Some(Message::CertRenewRefused { reason })) => {
                        pending_renewal = None;
                        tracing::warn!(
                            "the head did not renew this node's certificate, valid until {}; \
                             trying again in an hour: {reason}",
                            date_of(identity.validity.not_after)
                        );
                    }
                    // `HeartbeatAck`, or a kind of message added by a
                    // later version of the head: nothing to do.
                    Ok(_) => {}
                    // A frame that does not decode is noted and skipped
                    // rather than treated as fatal.
                    Err(e) => tracing::debug!(
                        "ignoring a frame from the head that does not decode: {e}"
                    ),
                }
            }
            _ = tokio::time::sleep_until(head_last_heard + silence_limit) => {
                return Ending::Lost(Error::HeadSilent(silence_limit));
            }
        }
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
    let trial = connect(data_dir, &config, &head_addr, within, true);
    match tokio::time::timeout(within, trial).await {
        Ok(connected) => connected.map(drop),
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

/// Worker side of the handshake: TCP, TLS, then `Hello` out, `HelloAck` in.
/// Certificate files are reloaded on every attempt, so replacing them on
/// disk takes effect at the next reconnection; a host name in `head_addr`
/// is likewise resolved again on every attempt. Returns the connection,
/// this node's identity, and the name of the TLS key exchange in use.
async fn connect(
    data_dir: &Path,
    config: &Config,
    head_addr: &str,
    send_timeout: Duration,
    probe: bool,
) -> Result<(WorkerConnection, WorkerIdentity, String), Error> {
    let (connector, identity) = load_connector(data_dir)?;

    let tcp = TcpStream::connect(head_addr).await.map_err(Error::Io)?;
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
    let mut framed = Framed::new(tls_stream, message_codec());

    let hello = Message::Hello {
        protocol_version: PROTOCOL_VERSION,
        node_name: config.node_name.clone(),
        heartbeat_interval_secs: config.heartbeat_interval_secs,
        probe,
    };
    send(&mut framed, &hello, send_timeout).await?;

    let frame = framed
        .next()
        .await
        .ok_or(Error::HandshakeIncomplete)?
        .map_err(Error::Io)?;
    match Message::decode(&frame)? {
        Some(Message::HelloAck { accepted: true, .. }) => Ok((framed, identity, key_exchange)),
        Some(Message::HelloAck {
            accepted: false,
            reason,
            ..
        }) => Err(Error::HandshakeRejected(
            reason.unwrap_or_else(|| "no reason given".to_string()),
        )),
        Some(other) => Err(Error::UnexpectedMessage(Box::new(other))),
        None => Err(Error::UnknownMessage {
            expected: "HelloAck",
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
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
