//! End-to-end tests over real localhost TCP with real TLS: real agents
//! against each other, and real agents against hand-driven peers that
//! misbehave in the ways a broken or hostile node could. This is the
//! automated counterpart of `bin/dev-smoke-test.sh` — that script is still
//! useful as a manual, human-readable demo, but this is what guards
//! against regressions under `cargo test`.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use uuid::Uuid;

use clusterd_core::agent::{self, Limits};
use clusterd_core::config::{self, Config, Role};
use clusterd_core::identity::{self, CertRole, PemPair, Validity};
use clusterd_core::nodes::NodeStatus;
use clusterd_core::{ipc, revocation, tls, Error};
use clusterd_proto::{message_codec, Message, MAX_FRAME_LEN, PROTOCOL_VERSION};

type Conn<S> = Framed<S, LengthDelimitedCodec>;
type ClientConn = Conn<tokio_rustls::client::TlsStream<TcpStream>>;
type ServerConn = Conn<tokio_rustls::server::TlsStream<TcpStream>>;

/// Long enough for anything that should happen "promptly" on a loaded
/// machine; tests that pass never wait this long.
const PATIENCE: Duration = Duration::from_secs(10);

/// A localhost address nothing is listening on, never handed out twice by
/// this process, so that tests running in parallel do not collide.
fn free_addr() -> SocketAddr {
    static HANDED_OUT: Mutex<Option<HashSet<u16>>> = Mutex::new(None);
    loop {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        let mut handed_out = HANDED_OUT.lock().unwrap();
        if handed_out
            .get_or_insert_with(HashSet::new)
            .insert(addr.port())
        {
            return addr;
        }
    }
}

/// A cluster on localhost: a CA, an initialised head data directory, and
/// the means to add nodes and to talk to the head by hand.
struct Pool {
    root: tempfile::TempDir,
    ca: PemPair,
    head_addr: SocketAddr,
    head_node_id: Uuid,
}

impl Pool {
    /// `interval` and `timeout` are the head's heartbeat settings, in
    /// seconds; tests use short ones so that timeouts are quick to observe.
    fn new(interval: u64, timeout: u64) -> Self {
        Self::with(interval, timeout, identity::generate_ca().unwrap(), fresh())
    }

    /// A pool whose CA is `ca` and whose head holds a certificate valid
    /// for `head_validity`.
    fn with(interval: u64, timeout: u64, ca: PemPair, head_validity: Validity) -> Self {
        let root = tempfile::tempdir().unwrap();
        let mut pool = Self {
            root,
            ca,
            head_addr: free_addr(),
            head_node_id: Uuid::nil(),
        };
        let dir = pool.head_dir();
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(config::ca_key_path(&dir), &pool.ca.key_pem).unwrap();
        pool.head_node_id = pool.write_identity(&dir, "head-1", CertRole::Head, head_validity);
        Config {
            node_name: "head-1".to_string(),
            role: Role::Head,
            listen_addr: Some(pool.head_addr),
            head_addr: None,
            heartbeat_interval_secs: interval,
            heartbeat_timeout_secs: timeout,
            cert_validity_days: None,
        }
        .save(&dir)
        .unwrap();
        pool
    }

    fn head_dir(&self) -> PathBuf {
        self.root.path().join("head")
    }

    /// Issues a certificate and writes it, with its key and the CA
    /// certificate, into `dir`. Returns the node id it was issued for.
    fn write_identity(&self, dir: &Path, name: &str, role: CertRole, validity: Validity) -> Uuid {
        let node_id = Uuid::now_v7();
        let pair = identity::issue_node_cert(&self.ca, name, node_id, role, validity).unwrap();
        self.write_pem(dir, &pair);
        node_id
    }

    fn write_pem(&self, dir: &Path, pair: &PemPair) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(config::ca_cert_path(dir), &self.ca.cert_pem).unwrap();
        std::fs::write(config::node_cert_path(dir), &pair.cert_pem).unwrap();
        std::fs::write(config::node_key_path(dir), &pair.key_pem).unwrap();
    }

    /// A directory holding a fresh worker certificate, for driving a
    /// connection by hand. Returns it with the certificate's node id.
    fn worker_certs(&self, name: &str) -> (PathBuf, Uuid) {
        self.worker_certs_valid(name, fresh())
    }

    fn worker_certs_valid(&self, name: &str, validity: Validity) -> (PathBuf, Uuid) {
        let dir = self.root.path().join(name);
        let node_id = self.write_identity(&dir, name, CertRole::Worker, validity);
        (dir, node_id)
    }

    /// A complete worker data directory, for running a real agent.
    fn worker_dir(&self, name: &str, interval: u64, timeout: u64) -> (PathBuf, Uuid) {
        self.worker_dir_valid(name, interval, timeout, fresh())
    }

    fn worker_dir_valid(
        &self,
        name: &str,
        interval: u64,
        timeout: u64,
        validity: Validity,
    ) -> (PathBuf, Uuid) {
        let (dir, node_id) = self.worker_certs_valid(name, validity);
        Config {
            node_name: name.to_string(),
            role: Role::Worker,
            listen_addr: None,
            // By name rather than by address: also covers resolution.
            head_addr: Some(format!("localhost:{}", self.head_addr.port())),
            heartbeat_interval_secs: interval,
            heartbeat_timeout_secs: timeout,
            cert_validity_days: None,
        }
        .save(&dir)
        .unwrap();
        (dir, node_id)
    }

    async fn start_head(&self) -> JoinHandle<Result<(), Error>> {
        self.start_head_with(Limits::default()).await
    }

    /// Starts the head agent and waits until it answers `status` and
    /// lists itself, which it does once it has taken its first sample.
    async fn start_head_with(&self, limits: Limits) -> JoinHandle<Result<(), Error>> {
        let head = tokio::spawn(agent::run_with_limits(self.head_dir(), limits));
        wait_for(|| async { (!self.status().await?.is_empty()).then_some(()) })
            .await
            .expect("head should answer status soon after starting");
        head
    }

    async fn status(&self) -> Option<Vec<NodeStatus>> {
        ipc::query_status(&config::uds_socket_path(&self.head_dir()))
            .await
            .ok()
    }

    /// Opens a TLS connection to the head with the certificate in
    /// `certs_dir`, as a worker would, and goes no further.
    async fn connect(&self, certs_dir: &Path) -> std::io::Result<ClientConn> {
        let identity = tls::load_identity(
            &config::node_cert_path(certs_dir),
            &config::node_key_path(certs_dir),
        )
        .unwrap();
        self.connect_as(identity).await
    }

    async fn connect_as(&self, identity: tls::Identity) -> std::io::Result<ClientConn> {
        let roots = tls::load_ca_root_store(&config::ca_cert_path(&self.head_dir())).unwrap();
        let connector = TlsConnector::from(tls::client_config(identity, roots).unwrap());
        let tcp = TcpStream::connect(self.head_addr).await?;
        let stream = connector.connect(tls::head_server_name(), tcp).await?;
        Ok(Framed::new(stream, message_codec()))
    }

    /// Connects and completes the handshake under `name`.
    async fn join(&self, certs_dir: &Path, name: &str) -> ClientConn {
        let mut conn = self.connect(certs_dir).await.unwrap();
        say(&mut conn, &hello(name, 1)).await;
        assert!(matches!(
            hear(&mut conn).await,
            Some(Message::HelloAck { accepted: true, .. })
        ));
        conn
    }

    /// Stands in for the head: listens on its address with its
    /// certificate, for tests that need a head which misbehaves.
    async fn impersonate_head(&self) -> (TcpListener, TlsAcceptor) {
        let dir = self.head_dir();
        let identity =
            tls::load_identity(&config::node_cert_path(&dir), &config::node_key_path(&dir))
                .unwrap();
        let roots = tls::load_ca_root_store(&config::ca_cert_path(&dir)).unwrap();
        let acceptor = TlsAcceptor::from(tls::server_config(identity, roots).unwrap());
        (TcpListener::bind(self.head_addr).await.unwrap(), acceptor)
    }
}

/// The validity of a certificate issued just now, for the default time.
fn fresh() -> Validity {
    Validity::starting_now(identity::DEFAULT_CERT_LIFETIME)
}

/// A validity given as offsets from now, in days.
fn window(from_days: i64, to_days: i64) -> Validity {
    let at = |days: i64| {
        let offset = Duration::from_secs(days.unsigned_abs() * 86_400);
        if days >= 0 {
            SystemTime::now() + offset
        } else {
            SystemTime::now() - offset
        }
    };
    Validity {
        not_before: at(from_days),
        not_after: at(to_days),
    }
}

/// The validity of the certificate now on disk in `dir`.
fn validity_on_disk(dir: &Path) -> Validity {
    tls::load_node_identity(dir).unwrap().validity
}

fn hello(name: &str, heartbeat_interval_secs: u64) -> Message {
    Message::Hello {
        protocol_version: PROTOCOL_VERSION,
        node_name: name.to_string(),
        heartbeat_interval_secs,
        probe: false,
    }
}

fn heartbeat() -> Message {
    Message::Heartbeat {
        cpu_free_pct: 75.0,
        cpu_count: 8,
        mem_total_bytes: 16_000_000_000,
        mem_free_bytes: 8_000_000_000,
        disk_free_bytes: 100_000_000_000,
        running_jobs: vec![],
        agent_version: "9.9.9".to_string(),
        timestamp: SystemTime::now(),
    }
}

/// Encodes `message` as it goes on the wire but *without* validating it,
/// which is what a peer that does not play by the rules can send.
fn unchecked(message: &Message) -> Bytes {
    Bytes::from(message.encode_unchecked())
}

async fn say<S: AsyncRead + AsyncWrite + Unpin>(conn: &mut Conn<S>, message: &Message) {
    conn.send(unchecked(message)).await.unwrap();
}

/// The next message from the peer, or `None` if it closed the connection.
/// Panics if neither happens in reasonable time.
async fn hear<S: AsyncRead + AsyncWrite + Unpin>(conn: &mut Conn<S>) -> Option<Message> {
    match tokio::time::timeout(PATIENCE, conn.next()).await {
        Err(_) => panic!("the peer neither answered nor closed the connection"),
        Ok(Some(Ok(frame))) => Some(
            Message::decode(&frame)
                .expect("peer sent a valid message")
                .expect("of a kind this version knows"),
        ),
        Ok(_) => None,
    }
}

/// Polls `f` every 50 ms until it returns `Some`, or gives up with `None`
/// after [`PATIENCE`].
async fn wait_for<F, Fut, T>(mut f: F) -> Option<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let deadline = Instant::now() + PATIENCE;
    loop {
        if let Some(value) = f().await {
            return Some(value);
        }
        if Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Stops an agent and waits until it has really stopped.
async fn stop(agent: JoinHandle<Result<(), Error>>) {
    agent.abort();
    let _ = agent.await;
}

fn find<'a>(statuses: &'a [NodeStatus], name: &str) -> Option<&'a NodeStatus> {
    statuses.iter().find(|s| s.node_name == name)
}

// ---------------------------------------------------------------------
// Real agents against each other
// ---------------------------------------------------------------------

#[tokio::test]
async fn worker_joins_pool_and_flips_down_after_it_stops() {
    let pool = Pool::new(1, 2);
    let head = pool.start_head().await;
    let (worker_dir, worker_node_id) = pool.worker_dir("worker-1", 1, 2);
    let worker = tokio::spawn(agent::run(worker_dir));

    let statuses = wait_for(|| async {
        let statuses = pool.status().await?;
        (statuses.len() == 2 && statuses.iter().all(|s| s.up)).then_some(statuses)
    })
    .await
    .expect("both nodes should be reporting and up");

    let worker_status = find(&statuses, "worker-1").unwrap();
    assert!(worker_status.mem_total_bytes > 0);
    assert!(worker_status.cpu_count >= 1);
    assert_eq!(worker_status.running_jobs, 0);
    // Each node is filed under the identifier in its certificate.
    assert_eq!(worker_status.node_id, worker_node_id);
    assert_eq!(
        find(&statuses, "head-1").unwrap().node_id,
        pool.head_node_id
    );

    stop(worker).await;

    let statuses = wait_for(|| async {
        let statuses = pool.status().await?;
        (!find(&statuses, "worker-1")?.up).then_some(statuses)
    })
    .await
    .expect("worker should flip to down after stopping");
    assert!(
        find(&statuses, "head-1").unwrap().up,
        "head should still be reporting itself as up"
    );

    stop(head).await;
}

/// Regression test: a second agent started on the same data directory used
/// to delete the running agent's control socket before failing on the
/// already-bound port, leaving `clusterd status` broken.
#[tokio::test]
async fn second_agent_on_same_data_dir_is_refused_and_first_keeps_serving() {
    let pool = Pool::new(1, 2);
    let head = pool.start_head().await;

    let second = tokio::time::timeout(PATIENCE, agent::run(pool.head_dir()))
        .await
        .expect("second agent should give up immediately, not keep running");
    assert!(
        matches!(second, Err(Error::AlreadyRunning { .. })),
        "expected AlreadyRunning, got {second:?}"
    );

    assert!(
        pool.status().await.is_some(),
        "first agent's control socket must still answer"
    );
    stop(head).await;
}

#[tokio::test]
async fn worker_rejoins_after_the_head_restarts() {
    let pool = Pool::new(1, 3);
    let head = pool.start_head().await;
    let (worker_dir, _) = pool.worker_dir("worker-1", 1, 3);
    let worker = tokio::spawn(agent::run(worker_dir));
    wait_for(|| async { find(&pool.status().await?, "worker-1")?.up.then_some(()) })
        .await
        .expect("worker should join");

    stop(head).await;
    assert!(
        !config::uds_socket_path(&pool.head_dir()).exists(),
        "a stopped head should take its control socket with it"
    );

    // Same data directory, same address, empty node table: the worker has
    // to notice the loss and come back by itself.
    let head = pool.start_head().await;
    wait_for(|| async { find(&pool.status().await?, "worker-1")?.up.then_some(()) })
        .await
        .expect("worker should rejoin the restarted head");

    stop(worker).await;
    stop(head).await;
}

/// A worker whose certificate files are missing used to retry for ever,
/// with the reason only in its log.
#[tokio::test]
async fn worker_without_certificates_stops_at_once_with_the_reason() {
    let pool = Pool::new(1, 2);
    let (worker_dir, _) = pool.worker_dir("worker-1", 1, 2);
    std::fs::remove_file(config::node_cert_path(&worker_dir)).unwrap();

    let outcome = tokio::time::timeout(PATIENCE, agent::run(worker_dir))
        .await
        .expect("a worker that cannot load its certificate should not keep running");
    assert!(
        matches!(
            outcome,
            Err(Error::ReadPem {
                what: "certificate",
                ..
            })
        ),
        "got {outcome:?}"
    );
}

/// Before the head answered heartbeats, a worker could not tell a head
/// that had lost power from one with nothing to say, and kept writing into
/// the dead connection until TCP gave up — about a quarter of an hour.
#[tokio::test]
async fn worker_gives_up_on_a_head_that_goes_silent_and_reconnects() {
    let pool = Pool::new(1, 2);
    let (listener, acceptor) = pool.impersonate_head().await;
    let (worker_dir, _) = pool.worker_dir("worker-1", 1, 2);
    let worker = tokio::spawn(agent::run(worker_dir));

    let accept = || async {
        let (tcp, _) = tokio::time::timeout(PATIENCE, listener.accept())
            .await
            .expect("worker should connect")
            .unwrap();
        let mut conn: ServerConn =
            Framed::new(acceptor.accept(tcp).await.unwrap(), message_codec());
        assert!(matches!(hear(&mut conn).await, Some(Message::Hello { .. })));
        let ack = Message::HelloAck {
            protocol_version: PROTOCOL_VERSION,
            accepted: true,
            reason: None,
        };
        say(&mut conn, &ack).await;
        conn
    };

    // Shake hands, then take heartbeats without ever answering one.
    let mut conn = accept().await;
    let silent_since = Instant::now();
    while let Some(message) = hear(&mut conn).await {
        assert!(matches!(message, Message::Heartbeat { .. }));
    }
    // The worker's timeout is 2 s: it must wait about that long, and no
    // longer than a few times that.
    let gave_up_after = silent_since.elapsed();
    assert!(
        gave_up_after >= Duration::from_millis(1500),
        "gave up after only {gave_up_after:?}"
    );

    // And it comes back by itself.
    let mut conn = accept().await;
    assert!(matches!(
        hear(&mut conn).await,
        Some(Message::Heartbeat { .. })
    ));

    stop(worker).await;
}

// ---------------------------------------------------------------------
// The real head against hand-driven peers
// ---------------------------------------------------------------------

#[tokio::test]
async fn head_answers_every_heartbeat() {
    let pool = Pool::new(1, 2);
    let head = pool.start_head().await;
    let (certs, node_id) = pool.worker_certs("worker-1");
    let mut conn = pool.join(&certs, "worker-1").await;

    for _ in 0..3 {
        say(&mut conn, &heartbeat()).await;
        assert_eq!(hear(&mut conn).await, Some(Message::HeartbeatAck));
    }
    let statuses = pool.status().await.unwrap();
    let status = find(&statuses, "worker-1").unwrap();
    assert_eq!(status.node_id, node_id);
    assert_eq!(status.cpu_count, 8);
    assert_eq!(status.agent_version, "9.9.9");

    stop(head).await;
}

/// Regression test: the head used to keep a connection open forever once
/// its peer went silent, leaking a task and a socket per vanished worker.
#[tokio::test]
async fn head_closes_a_connection_that_goes_silent() {
    let pool = Pool::new(1, 2);
    let head = pool.start_head().await;
    let (certs, _) = pool.worker_certs("silent");
    let mut conn = pool.join(&certs, "silent").await;

    // The head's heartbeat timeout is 2 s; it should hang up soon after.
    assert_eq!(hear(&mut conn).await, None);
    stop(head).await;
}

#[tokio::test]
async fn head_drops_a_peer_that_never_starts_the_handshake() {
    let pool = Pool::new(1, 2);
    let limits = Limits {
        handshake_timeout: Duration::from_secs(1),
        ..Limits::default()
    };
    let head = pool.start_head_with(limits).await;

    let mut tcp = TcpStream::connect(pool.head_addr).await.unwrap();
    let connected_at = Instant::now();
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(PATIENCE, tcp.read(&mut buf))
        .await
        .expect("head should close a connection that says nothing");
    assert!(matches!(read, Ok(0) | Err(_)), "got {read:?}");
    assert!(
        connected_at.elapsed() >= Duration::from_millis(800),
        "closed before the handshake timeout"
    );

    stop(head).await;
}

#[tokio::test]
async fn head_refuses_connections_beyond_its_limit_and_recovers() {
    let pool = Pool::new(1, 2);
    let limits = Limits {
        handshake_timeout: PATIENCE,
        max_connections: 2,
    };
    let head = pool.start_head_with(limits).await;
    let (certs, _) = pool.worker_certs("worker-1");

    // Two peers that connect and then say nothing hold both places for as
    // long as the handshake timeout allows.
    let idle_one = TcpStream::connect(pool.head_addr).await.unwrap();
    let _idle_two = TcpStream::connect(pool.head_addr).await.unwrap();

    // A third is turned away at once, not after the handshake timeout. The
    // head may not have counted the first two yet, so allow a few tries.
    wait_for(|| async {
        let mut tcp = TcpStream::connect(pool.head_addr).await.ok()?;
        let mut buf = [0u8; 16];
        let read = tokio::time::timeout(Duration::from_millis(300), tcp.read(&mut buf)).await;
        matches!(read, Ok(Ok(0)) | Ok(Err(_))).then_some(())
    })
    .await
    .expect("a connection beyond the limit should be closed at once");

    // A place that is given back can be taken again, here by a real node.
    drop(idle_one);
    let mut conn = wait_for(|| async {
        let mut conn = pool.connect(&certs).await.ok()?;
        conn.send(unchecked(&hello("worker-1", 1))).await.ok()?;
        let ack = tokio::time::timeout(Duration::from_millis(500), conn.next()).await;
        matches!(ack, Ok(Some(Ok(_)))).then_some(conn)
    })
    .await
    .expect("a freed place should be usable");
    say(&mut conn, &heartbeat()).await;
    assert_eq!(hear(&mut conn).await, Some(Message::HeartbeatAck));

    stop(head).await;
}

#[tokio::test]
async fn hello_of_another_protocol_version_is_refused_with_a_reason() {
    let pool = Pool::new(1, 2);
    let head = pool.start_head().await;
    let (certs, _) = pool.worker_certs("other-worker");
    let mut conn = pool.connect(&certs).await.unwrap();

    // A Hello of some later version, holding a name this version would not
    // accept: the answer must be about the version, not about the name.
    let later = Message::Hello {
        protocol_version: PROTOCOL_VERSION + 1,
        node_name: "names may allow spaces by then".to_string(),
        heartbeat_interval_secs: 1,
        probe: false,
    };
    say(&mut conn, &later).await;
    match hear(&mut conn).await {
        Some(Message::HelloAck {
            accepted: false,
            reason: Some(reason),
            protocol_version,
        }) => {
            assert_eq!(protocol_version, PROTOCOL_VERSION);
            assert_eq!(reason, "protocol version mismatch: head=4, node=5");
        }
        other => panic!("expected a refusal with a reason, got {other:?}"),
    }
    assert_eq!(hear(&mut conn).await, None, "then the head hangs up");

    stop(head).await;
}

/// A worker that was missed in the upgrade to Protocol Buffers still
/// speaks the old encoding, which this version cannot read. It must
/// nevertheless learn why it is turned away, in bytes *it* can read —
/// otherwise all it sees is a connection that closes.
#[tokio::test]
async fn worker_from_before_protocol_buffers_is_refused_in_its_own_encoding() {
    let pool = Pool::new(1, 2);
    let head = pool.start_head().await;
    let (certs, _) = pool.worker_certs("old-worker");
    let mut conn = pool.connect(&certs).await.unwrap();

    // A version 3 Hello, byte for byte as that version wrote it: variant 0,
    // the version, then the name with an 8-byte length, then the interval.
    let mut old_hello = Vec::new();
    old_hello.extend_from_slice(&0u32.to_le_bytes());
    old_hello.extend_from_slice(&3u16.to_le_bytes());
    old_hello.extend_from_slice(&10u64.to_le_bytes());
    old_hello.extend_from_slice(b"old-worker");
    old_hello.extend_from_slice(&3u64.to_le_bytes());
    conn.send(Bytes::from(old_hello)).await.unwrap();

    // The reply, read the way a version 3 worker reads a HelloAck:
    // variant 1, the head's version, accepted, then the optional reason.
    let reply = tokio::time::timeout(PATIENCE, conn.next())
        .await
        .expect("the head should answer")
        .expect("with a frame, not by just hanging up")
        .unwrap();
    assert_eq!(reply[0..4], 1u32.to_le_bytes(), "variant: HelloAck");
    assert_eq!(reply[4..6], 4u16.to_le_bytes(), "the head's version");
    assert_eq!(reply[6], 0, "not accepted");
    assert_eq!(reply[7], 1, "a reason is present");
    let reason_len = u64::from_le_bytes(reply[8..16].try_into().unwrap()) as usize;
    assert_eq!(reply.len(), 16 + reason_len);
    assert_eq!(
        std::str::from_utf8(&reply[16..]).unwrap(),
        "protocol version mismatch: head=4, node=3"
    );

    assert_eq!(pool.status().await.unwrap().len(), 1, "only the head");
    stop(head).await;
}

/// The point of Protocol Buffers: a message added by a later version does
/// not break a node that has not been upgraded yet. The head skips it and
/// the connection carries on.
#[tokio::test]
async fn message_of_a_kind_added_later_is_ignored_and_the_connection_carries_on() {
    let pool = Pool::new(1, 2);
    let head = pool.start_head().await;
    let (certs, _) = pool.worker_certs("worker-1");
    let mut conn = pool.join(&certs, "worker-1").await;

    // Field 100 of the envelope, which no message uses today.
    let from_the_future: &[u8] = &[0xa2, 0x06, 0x03, 1, 2, 3];
    assert!(matches!(Message::decode(from_the_future), Ok(None)));
    conn.send(Bytes::from_static(from_the_future))
        .await
        .unwrap();

    say(&mut conn, &heartbeat()).await;
    assert_eq!(hear(&mut conn).await, Some(Message::HeartbeatAck));
    assert!(find(&pool.status().await.unwrap(), "worker-1").unwrap().up);

    stop(head).await;
}

/// Regression test for the defect that let one connection break
/// `clusterd status` for good: a 5 MiB node name was accepted, stored for
/// ever, and made every status reply too large to send; a name with escape
/// sequences went straight to the operator's terminal.
#[tokio::test]
async fn hello_with_an_unacceptable_name_is_refused_and_status_keeps_working() {
    let pool = Pool::new(1, 2);
    let head = pool.start_head().await;
    let (certs, _) = pool.worker_certs("worker-1");

    // Escape sequences: refused, with the reason.
    let mut conn = pool.connect(&certs).await.unwrap();
    say(&mut conn, &hello("\x1b[2J\x1b[31mgotcha", 1)).await;
    match hear(&mut conn).await {
        Some(Message::HelloAck {
            accepted: false,
            reason: Some(reason),
            ..
        }) => assert!(reason.contains("node name"), "{reason}"),
        other => panic!("expected a refusal with a reason, got {other:?}"),
    }

    // Too long, but within one frame: refused the same way.
    let mut conn = pool.connect(&certs).await.unwrap();
    say(&mut conn, &hello(&"a".repeat(1000), 1)).await;
    assert!(matches!(
        hear(&mut conn).await,
        Some(Message::HelloAck {
            accepted: false,
            ..
        })
    ));

    // Megabytes: more than a frame may hold, so the head does not even
    // read it. It hangs up, possibly before this side has finished
    // writing — either way no acknowledgement arrives.
    let mut conn = pool.connect(&certs).await.unwrap();
    let huge = unchecked(&hello(&"a".repeat(5 * 1024 * 1024), 1));
    assert!(huge.len() > MAX_FRAME_LEN);
    let mut oversized_codec = LengthDelimitedCodec::builder()
        .max_frame_length(huge.len())
        .new_codec();
    std::mem::swap(conn.codec_mut(), &mut oversized_codec);
    let _ = conn.send(huge).await;
    assert!(matches!(
        tokio::time::timeout(PATIENCE, conn.next()).await,
        Ok(None | Some(Err(_)))
    ));

    // None of it left a trace, and status still answers.
    let statuses = pool.status().await.expect("status should still work");
    assert_eq!(statuses.len(), 1);
    assert_eq!(statuses[0].node_name, "head-1");

    stop(head).await;
}

#[tokio::test]
async fn heartbeat_with_impossible_figures_is_not_recorded() {
    let pool = Pool::new(1, 2);
    let head = pool.start_head().await;
    let (certs, _) = pool.worker_certs("worker-1");

    for spoil in [
        (|m: &mut Message| {
            if let Message::Heartbeat { cpu_free_pct, .. } = m {
                *cpu_free_pct = f32::NAN
            }
        }) as fn(&mut Message),
        |m| {
            if let Message::Heartbeat { mem_free_bytes, .. } = m {
                *mem_free_bytes = u64::MAX
            }
        },
        |m| {
            if let Message::Heartbeat { agent_version, .. } = m {
                *agent_version = "\x1b]0;owned\x07".to_string()
            }
        },
    ] {
        let mut conn = pool.join(&certs, "worker-1").await;
        let mut bad = heartbeat();
        spoil(&mut bad);
        say(&mut conn, &bad).await;
        assert_eq!(
            hear(&mut conn).await,
            None,
            "head should hang up on {bad:?}"
        );
    }

    let statuses = pool.status().await.unwrap();
    assert!(find(&statuses, "worker-1").is_none(), "{statuses:?}");
    stop(head).await;
}

/// A node is whoever its certificate says it is. Before, the head believed
/// the identifier announced in `Hello`, so any certificate holder could
/// report under another node's identity or invent as many nodes as it
/// liked.
#[tokio::test]
async fn node_identity_comes_from_the_certificate_not_from_the_peer() {
    let pool = Pool::new(1, 2);
    let head = pool.start_head().await;
    let (certs_a, id_a) = pool.worker_certs("a");
    let (certs_b, id_b) = pool.worker_certs("b");

    // Both announce the same name; they are still two nodes, each under
    // the identifier of its own certificate.
    let mut conn_a = pool.join(&certs_a, "twin").await;
    let mut conn_b = pool.join(&certs_b, "twin").await;
    for conn in [&mut conn_a, &mut conn_b] {
        say(conn, &heartbeat()).await;
        assert_eq!(hear(conn).await, Some(Message::HeartbeatAck));
    }

    let statuses = pool.status().await.unwrap();
    let mut twins: Vec<Uuid> = statuses
        .iter()
        .filter(|s| s.node_name == "twin")
        .map(|s| s.node_id)
        .collect();
    twins.sort();
    let mut expected = vec![id_a, id_b];
    expected.sort();
    assert_eq!(twins, expected);
    assert_eq!(statuses.len(), 3, "head and the two nodes: {statuses:?}");

    stop(head).await;
}

/// The same certificate on two connections is one node twice — a worker
/// reconnecting, or a cloned machine. The head keeps the newer connection.
#[tokio::test]
async fn newer_connection_of_a_node_replaces_its_older_one() {
    let pool = Pool::new(1, 5);
    let head = pool.start_head().await;
    let (certs, node_id) = pool.worker_certs("worker-1");

    let mut older = pool.join(&certs, "worker-1").await;
    say(&mut older, &heartbeat()).await;
    assert_eq!(hear(&mut older).await, Some(Message::HeartbeatAck));

    let mut newer = pool.join(&certs, "worker-1").await;
    // Well before the 5 s idle timeout would have closed it anyway.
    let replaced_at = Instant::now();
    assert_eq!(hear(&mut older).await, None, "older connection is closed");
    assert!(replaced_at.elapsed() < Duration::from_secs(3));

    say(&mut newer, &heartbeat()).await;
    assert_eq!(hear(&mut newer).await, Some(Message::HeartbeatAck));
    let statuses = pool.status().await.unwrap();
    let rows: Vec<_> = statuses.iter().filter(|s| s.node_id == node_id).collect();
    assert_eq!(rows.len(), 1, "still one node: {statuses:?}");
    assert!(rows[0].up);

    stop(head).await;
}

#[tokio::test]
async fn certificate_without_a_node_id_is_refused_with_a_remedy() {
    use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let pool = Pool::new(1, 2);
    let head = pool.start_head().await;

    // A certificate as the first version of clusterd issued them: signed by
    // the cluster CA, the shared name, no node id and no usage restriction.
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.distinguished_name = DistinguishedName::new();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "clusterd cluster CA");
    let ca_key = KeyPair::from_pem(&pool.ca.key_pem).unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["clusterd-node".to_string()])
        .unwrap()
        .signed_by(&key, &ca_cert, &ca_key)
        .unwrap();
    let old_identity = tls::Identity {
        cert_chain: vec![CertificateDer::from_pem_slice(cert.pem().as_bytes()).unwrap()],
        key: PrivateKeyDer::from_pem_slice(key.serialize_pem().as_bytes()).unwrap(),
        // Neither is used by the TLS configuration.
        node_id: Uuid::nil(),
        validity: fresh(),
    };

    let mut conn = pool.connect_as(old_identity).await.unwrap();
    say(&mut conn, &hello("old-worker", 1)).await;
    match hear(&mut conn).await {
        Some(Message::HelloAck {
            accepted: false,
            reason: Some(reason),
            ..
        }) => {
            assert!(reason.contains("no node id"), "{reason}");
            assert!(reason.contains("clusterd cert issue"), "{reason}");
        }
        other => panic!("expected a refusal with a reason, got {other:?}"),
    }
    assert_eq!(pool.status().await.unwrap().len(), 1);

    stop(head).await;
}

/// A worker that heartbeats no more often than the head's timeout would be
/// reported down between two heartbeats, and have its connection closed as
/// idle. Each machine checks its own settings; only the head can check the
/// combination.
#[tokio::test]
async fn worker_whose_interval_cannot_satisfy_the_head_timeout_is_refused() {
    let pool = Pool::new(1, 2);
    let head = pool.start_head().await;
    let (certs, _) = pool.worker_certs("slow");

    let mut conn = pool.connect(&certs).await.unwrap();
    say(&mut conn, &hello("slow", 2)).await;
    match hear(&mut conn).await {
        Some(Message::HelloAck {
            accepted: false,
            reason: Some(reason),
            ..
        }) => assert!(reason.contains("heartbeat interval of 2s"), "{reason}"),
        other => panic!("expected a refusal with a reason, got {other:?}"),
    }

    stop(head).await;
}

#[tokio::test]
async fn anything_but_a_heartbeat_after_the_handshake_closes_the_connection() {
    let pool = Pool::new(1, 2);
    let head = pool.start_head().await;
    let (certs, _) = pool.worker_certs("worker-1");

    for unexpected in [hello("worker-1", 1), Message::HeartbeatAck] {
        let mut conn = pool.join(&certs, "worker-1").await;
        say(&mut conn, &unexpected).await;
        assert_eq!(hear(&mut conn).await, None);
    }
    stop(head).await;
}

// ---------------------------------------------------------------------
// Certificates that expire, renew, and can be shut out
// ---------------------------------------------------------------------

/// A worker's certificate is replaced, with a new key, without anyone
/// doing anything — here a certificate issued forty days ago, past the
/// third of its ninety days at which renewal falls due.
#[tokio::test]
async fn worker_renews_its_certificate_by_itself_and_stays_the_same_node() {
    let pool = Pool::new(1, 3);
    let head = pool.start_head().await;
    let (worker_dir, node_id) = pool.worker_dir_valid("worker-1", 1, 3, window(-40, 50));
    let key_before = std::fs::read(config::node_key_path(&worker_dir)).unwrap();
    assert_eq!(
        validity_on_disk(&worker_dir).days_left(SystemTime::now()),
        49
    );

    let worker = tokio::spawn(agent::run(worker_dir.clone()));

    // The head comes to see the node with a certificate good for the full
    // ninety days — which it can only do once the worker has come back
    // with the new one.
    let status = wait_for(|| async {
        let statuses = pool.status().await?;
        let status = find(&statuses, "worker-1")?.clone();
        (status.up && status.cert_days_left >= 89).then_some(status)
    })
    .await
    .expect("worker should renew and reconnect with the new certificate");
    assert_eq!(status.node_id, node_id, "still the same node");

    assert_eq!(
        validity_on_disk(&worker_dir).days_left(SystemTime::now()),
        89
    );
    assert_ne!(
        std::fs::read(config::node_key_path(&worker_dir)).unwrap(),
        key_before,
        "a renewal comes with a new key"
    );
    let leftovers: Vec<_> = std::fs::read_dir(&worker_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.contains(".next") || name.contains(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");

    // It does not renew again: the new certificate is not due.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let statuses = pool.status().await.unwrap();
    assert!(find(&statuses, "worker-1").unwrap().up);

    stop(worker).await;
    stop(head).await;
}

/// The head renews its own certificate when it starts, whether renewal was
/// merely due or the certificate had run out while the head was off.
#[tokio::test]
async fn head_renews_its_own_certificate_even_after_it_expired() {
    for (case, stale) in [("due", window(-40, 50)), ("expired", window(-100, -10))] {
        let pool = Pool::with(1, 3, identity::generate_ca().unwrap(), stale);
        let head = pool.start_head().await;

        assert_eq!(
            validity_on_disk(&pool.head_dir()).days_left(SystemTime::now()),
            89,
            "{case}"
        );
        let statuses = pool.status().await.unwrap();
        let own = find(&statuses, "head-1").unwrap();
        assert_eq!(own.cert_days_left, 89, "{case}");
        assert_eq!(own.node_id, pool.head_node_id, "{case}: same identity");

        // And workers accept the renewed certificate.
        let (certs, _) = pool.worker_certs("worker-1");
        let mut conn = pool.join(&certs, "worker-1").await;
        say(&mut conn, &heartbeat()).await;
        assert_eq!(hear(&mut conn).await, Some(Message::HeartbeatAck), "{case}");

        stop(head).await;
    }
}

#[tokio::test]
async fn worker_with_an_expired_certificate_is_refused() {
    let pool = Pool::new(1, 2);
    let head = pool.start_head().await;
    let (certs, _) = pool.worker_certs_valid("worker-1", window(-100, -10));

    // TLS 1.3 lets the client finish its side before the server has
    // judged the client's certificate, so the refusal may only show at
    // the first read.
    match pool.connect(&certs).await {
        Err(_) => {}
        Ok(mut conn) => {
            let _ = conn.send(unchecked(&hello("worker-1", 1))).await;
            assert!(matches!(
                tokio::time::timeout(PATIENCE, conn.next()).await,
                Ok(None | Some(Err(_)))
            ));
        }
    }
    assert_eq!(pool.status().await.unwrap().len(), 1, "only the head");

    stop(head).await;
}

/// A head whose CA has expired cannot do anything useful — no node could
/// connect — and says so instead of starting.
#[tokio::test]
async fn head_refuses_to_start_once_the_ca_has_expired() {
    let ca = identity::generate_ca_valid(window(-3700, -50)).unwrap();
    let pool = Pool::with(1, 2, ca, fresh());

    let outcome = tokio::time::timeout(PATIENCE, agent::run(pool.head_dir()))
        .await
        .expect("should not keep running");
    match outcome {
        Err(e @ Error::CaExpired { .. }) => {
            assert!(e.to_string().contains("created again"), "{e}")
        }
        other => panic!("expected CaExpired, got {other:?}"),
    }
}

/// The renewal exchange, driven by hand: the head issues a certificate for
/// the key it is sent and for the identity of the connection, checks the
/// key, and does not let itself be kept busy.
#[tokio::test]
async fn head_renews_for_the_connected_node_only_and_checks_the_key() {
    let pool = Pool::new(1, 2);
    let head = pool.start_head().await;
    let (certs, node_id) = pool.worker_certs("worker-1");
    let mut conn = pool.join(&certs, "worker-1").await;

    // Not a key at all.
    let request = Message::CertRenewRequest {
        public_key: vec![4; 65],
    };
    say(&mut conn, &request).await;
    match hear(&mut conn).await {
        Some(Message::CertRenewRefused { reason }) => {
            assert!(reason.contains("P-256"), "{reason}")
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    // The connection is none the worse for it.
    say(&mut conn, &heartbeat()).await;
    assert_eq!(hear(&mut conn).await, Some(Message::HeartbeatAck));

    // A real key.
    let (_key_pem, public_key) = identity::generate_key().unwrap();
    let request = Message::CertRenewRequest {
        public_key: public_key.clone(),
    };
    say(&mut conn, &request).await;
    let cert_der = match hear(&mut conn).await {
        Some(Message::CertRenewed { cert_der }) => cert_der,
        other => panic!("expected a certificate, got {other:?}"),
    };
    let info = identity::cert_info(&cert_der).unwrap();
    assert_eq!(info.node_id, Some(node_id), "for the node that asked");
    assert_eq!(info.public_key, public_key, "for the key that was sent");
    assert_eq!(info.validity.days_left(SystemTime::now()), 89);
    let roots = tls::load_ca_root_store(&config::ca_cert_path(&certs)).unwrap();
    assert!(tls::verify_worker_cert(roots, &cert_der.clone().into()).is_ok());

    // Asking again straight away is turned down.
    say(&mut conn, &request).await;
    match hear(&mut conn).await {
        Some(Message::CertRenewRefused { reason }) => {
            assert!(reason.contains("already issued"), "{reason}")
        }
        other => panic!("expected a refusal, got {other:?}"),
    }

    stop(head).await;
}

/// Revoking a node closes the door on it while its certificate is still
/// perfectly valid: its connection is closed, it disappears from the
/// status, and it is turned away when it comes back.
#[tokio::test]
async fn revoked_node_is_dropped_and_refused_until_it_is_let_back_in() {
    let pool = Pool::new(1, 3);
    let head = pool.start_head().await;
    let list = config::revoked_path(&pool.head_dir());
    let (certs, node_id) = pool.worker_certs("worker-1");
    let (other_certs, _) = pool.worker_certs("worker-2");

    let mut conn = pool.join(&certs, "worker-1").await;
    let mut other = pool.join(&other_certs, "worker-2").await;
    for conn in [&mut conn, &mut other] {
        say(conn, &heartbeat()).await;
        assert_eq!(hear(conn).await, Some(Message::HeartbeatAck));
    }
    assert_eq!(pool.status().await.unwrap().len(), 3);

    // What `clusterd node revoke` does.
    assert!(revocation::revoke(&list, node_id, "worker-1 (revoked today)").unwrap());

    // The running head notices by itself and forgets the node...
    wait_for(|| async {
        find(&pool.status().await?, "worker-1")
            .is_none()
            .then_some(())
    })
    .await
    .expect("a revoked node should disappear from the status");
    // ...and hangs up on it at its next heartbeat, without recording it.
    say(&mut conn, &heartbeat()).await;
    assert_eq!(hear(&mut conn).await, None);
    assert!(find(&pool.status().await.unwrap(), "worker-1").is_none());

    // The other node is not affected.
    say(&mut other, &heartbeat()).await;
    assert_eq!(hear(&mut other).await, Some(Message::HeartbeatAck));

    // Coming back is refused, with the reason, and so is a renewal — the
    // node does not get as far as asking.
    let mut conn = pool.connect(&certs).await.unwrap();
    say(&mut conn, &hello("worker-1", 1)).await;
    match hear(&mut conn).await {
        Some(Message::HelloAck {
            accepted: false,
            reason: Some(reason),
            ..
        }) => assert!(reason.contains("revoked"), "{reason}"),
        other => panic!("expected a refusal with a reason, got {other:?}"),
    }

    // Let back in, it is welcome again at once.
    assert!(revocation::unrevoke(&list, node_id).unwrap());
    let mut conn = pool.join(&certs, "worker-1").await;
    say(&mut conn, &heartbeat()).await;
    assert_eq!(hear(&mut conn).await, Some(Message::HeartbeatAck));

    stop(head).await;
}

/// The list of revoked nodes is read when the head starts, too.
#[tokio::test]
async fn revocation_survives_a_restart_of_the_head() {
    let pool = Pool::new(1, 2);
    let (certs, node_id) = pool.worker_certs("worker-1");
    let list = config::revoked_path(&pool.head_dir());
    revocation::revoke(&list, node_id, "").unwrap();

    for _ in 0..2 {
        let head = pool.start_head().await;
        let mut conn = pool.connect(&certs).await.unwrap();
        say(&mut conn, &hello("worker-1", 1)).await;
        assert!(matches!(
            hear(&mut conn).await,
            Some(Message::HelloAck {
                accepted: false,
                ..
            })
        ));
        stop(head).await;
    }
}

#[tokio::test]
async fn head_does_not_start_with_a_list_of_revoked_nodes_it_cannot_read() {
    let pool = Pool::new(1, 2);
    std::fs::write(config::revoked_path(&pool.head_dir()), "worker-3\n").unwrap();

    let outcome = tokio::time::timeout(PATIENCE, agent::run(pool.head_dir()))
        .await
        .expect("should not keep running");
    assert!(
        matches!(outcome, Err(Error::ParseRevoked { line: 1, .. })),
        "got {outcome:?}"
    );
}

// ---------------------------------------------------------------------
// The trial handshake `clusterd join` makes from a machine it has enrolled
// ---------------------------------------------------------------------

/// Whether a freshly enrolled worker can really join is found out by
/// trying: the whole handshake, not just whether a connection opens.
#[tokio::test]
async fn trial_handshake_tells_a_worker_that_can_join_from_one_that_cannot() {
    let second = Duration::from_secs(1);
    let pool = Pool::new(1, 2);
    let (worker_dir, node_id) = pool.worker_dir("worker-1", 1, 2);

    // Nobody listening at the head's address: refused, at once.
    match agent::check_head(&worker_dir, second).await {
        Err(Error::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::ConnectionRefused),
        other => panic!("expected a refused connection, got {other:?}"),
    }

    // Something that lets the connection open and then says nothing, as a
    // firewall that swallows what is sent does. Only going beyond the TCP
    // connection shows it.
    let silent = TcpListener::bind(pool.head_addr).await.unwrap();
    assert!(TcpStream::connect(pool.head_addr).await.is_ok());
    assert!(matches!(
        agent::check_head(&worker_dir, second).await,
        Err(Error::HandshakeTimeout(_))
    ));
    drop(silent);

    // The real head: accepted. The trial leaves nothing behind — it is
    // not a heartbeat, so the worker is not listed.
    let head = pool.start_head().await;
    agent::check_head(&worker_dir, second).await.unwrap();
    assert!(find(&pool.status().await.unwrap(), "worker-1").is_none());

    // Nor does it disturb the connection the same node already has: a
    // machine that is joined again while its agent is running must not
    // have that agent knocked off, as a second real connection would.
    let mut live = pool.join(&worker_dir, "worker-1").await;
    agent::check_head(&worker_dir, second).await.unwrap();
    say(&mut live, &heartbeat()).await;
    assert_eq!(hear(&mut live).await, Some(Message::HeartbeatAck));
    drop(live);

    // The head can be reached and says no: the answer is the head's reason.
    revocation::revoke(&config::revoked_path(&pool.head_dir()), node_id, "").unwrap();
    match agent::check_head(&worker_dir, second).await {
        Err(Error::HandshakeRejected(reason)) => assert!(reason.contains("revoked"), "{reason}"),
        other => panic!("expected a refusal by the head, got {other:?}"),
    }

    stop(head).await;
}
