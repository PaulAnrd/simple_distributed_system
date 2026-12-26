//! End-to-end tests over real localhost TCP with real TLS: real agents
//! against each other, and real agents against hand-driven peers that
//! misbehave in the ways a broken or hostile node could. This is the
//! automated counterpart of `bin/dev-smoke-test.sh` — that script is still
//! useful as a manual, human-readable demo, but this is what guards
//! against regressions under `cargo test`.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use uuid::Uuid;

use clusterd_core::agent::{self, Limits, Restart};
use clusterd_core::config::{self, Config, Role};
use clusterd_core::heads::HeadState;
use clusterd_core::identity::{self, CertRole, PemPair, Validity};
use clusterd_core::ipc::{JobInfo, RunRequest};
use clusterd_core::jobs::archive::{self, Source};
use clusterd_core::jobs::launcher::Launcher;
use clusterd_core::jobs::replica;
use clusterd_core::jobs::store::Store;
use clusterd_core::jobs::{
    files_archive_path, input_archive_path, staging_dir, JobState, SlowDisk,
};
use clusterd_core::nodes::NodeStatus;
use clusterd_core::upgrade::{self, Executable, Order, State};
use clusterd_core::{ipc, revocation, tls, Error};
use clusterd_proto::{
    message_codec, FileKind, JobOutcome, JobResult, JobSpec, Message, MAX_FRAME_LEN,
    PROTOCOL_VERSION,
};

type Conn<S> = Framed<S, LengthDelimitedCodec>;
type ClientConn = Conn<tokio_rustls::client::TlsStream<TcpStream>>;
type ServerConn = Conn<tokio_rustls::server::TlsStream<TcpStream>>;

/// Long enough for anything that should happen "promptly" on a loaded
/// machine; tests that pass never wait this long.
const PATIENCE: Duration = Duration::from_secs(20);

/// A localhost address nothing is listening on.
///
/// Not one with a port that the system hands out by itself (which is what
/// asking it for "any" port gives): it also gives those to outgoing
/// connections, so that one which is free now can be taken before the agent
/// it is meant for has started. And from a stretch that this program has to
/// itself, listening on the first port of it for as long as it runs; the
/// tests of the `clusterd` command do the same (`tests/common/mod.rs`
/// there says why, and why a port is tried by connecting to it).
fn free_addr() -> SocketAddr {
    static STRETCH: OnceLock<(std::net::TcpListener, u16)> = OnceLock::new();
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let localhost = |port: u16| SocketAddr::from(([127, 0, 0, 1], port));
    let (_, first) = STRETCH.get_or_init(|| {
        let start = std::process::id() as u16 % 66;
        (0..66)
            .map(|n| 10_000 + (start + n) % 66 * 300)
            .find_map(|port| Some((std::net::TcpListener::bind(localhost(port)).ok()?, port)))
            .expect("a stretch of ports that nobody uses")
    });
    loop {
        let addr = localhost(first + 1 + NEXT.fetch_add(1, Ordering::Relaxed) % 299);
        if std::net::TcpStream::connect(addr).is_err() {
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
            accept_jobs: None,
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
            accept_jobs: None,
        }
        .save(&dir)
        .unwrap();
        (dir, node_id)
    }

    async fn start_head(&self) -> JoinHandle<Result<Restart, Error>> {
        self.start_head_with(Limits::default()).await
    }

    /// Starts the head agent and waits until it answers `status` and
    /// lists itself, which it does once it has taken its first sample.
    async fn start_head_with(&self, limits: Limits) -> JoinHandle<Result<Restart, Error>> {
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
        self.connect_to(self.head_addr, identity).await
    }

    async fn connect_to(
        &self,
        addr: SocketAddr,
        identity: tls::Identity,
    ) -> std::io::Result<ClientConn> {
        let roots = tls::load_ca_root_store(&config::ca_cert_path(&self.head_dir())).unwrap();
        let connector = TlsConnector::from(tls::client_config(identity, roots).unwrap());
        let tcp = TcpStream::connect(addr).await?;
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

impl Drop for Pool {
    /// The agents are still there when a test ends, and a thread of theirs
    /// may be writing while the directory is removed. One file that appears
    /// meanwhile makes that fail half-way: a `TempDir` leaves the rest then,
    /// and says nothing.
    fn drop(&mut self) {
        let root = self.root.path();
        let until = Instant::now() + Duration::from_secs(10);
        while std::fs::remove_dir_all(root).is_err() && root.exists() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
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
        accepts_jobs: false,
        heads: clusterd_proto::HelloHeads::default(),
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
        platform: "linux-x86_64".to_string(),
        build: Some([9; 32]),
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

/// What a head answers a `Hello` with. In a cluster with several heads its list
/// of them comes first.
async fn hear_answer<S: AsyncRead + AsyncWrite + Unpin>(conn: &mut Conn<S>) -> Option<Message> {
    match hear(conn).await {
        Some(Message::HeadList(_)) => hear(conn).await,
        answer => answer,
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
async fn stop(agent: JoinHandle<Result<Restart, Error>>) {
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
            forget_term: 0,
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_machine_given_many_jobs_at_once_goes_on_saying_that_it_is_alive() {
    // Regression test: a machine wrote down every job it had been given
    // before it did anything else. With its disk busy and enough of them,
    // it was not heard from for longer than a head waits.
    let pool = Pool::new(1, 30);
    let (listener, acceptor) = pool.impersonate_head().await;
    let (worker_dir, _) = pool.worker_dir("worker-1", 1, 30);
    let slow_disk = SlowDisk::for_tests();
    slow_disk.delay(Duration::from_millis(400));
    let limits = Limits {
        slow_disk,
        ..with_jobs()
    };
    let worker = tokio::spawn(agent::run_with_limits(worker_dir, limits));
    let (tcp, _) = tokio::time::timeout(PATIENCE, listener.accept())
        .await
        .expect("worker should connect")
        .unwrap();
    let mut conn: ServerConn = Framed::new(acceptor.accept(tcp).await.unwrap(), message_codec());
    assert!(matches!(hear(&mut conn).await, Some(Message::Hello { .. })));
    let ack = Message::HelloAck {
        protocol_version: PROTOCOL_VERSION,
        accepted: true,
        reason: None,
        forget_term: 0,
    };
    say(&mut conn, &ack).await;

    // Ten jobs, four seconds' worth of writing, in one go.
    let ids: Vec<Uuid> = (0..10).map(|_| Uuid::now_v7()).collect();
    for job_id in &ids {
        let spec = JobSpec {
            argv: vec!["true".to_string()],
            env: vec![],
            cwd: "/".to_string(),
            cwd_required: false,
            cpus: 1,
            mem_bytes: 16 << 20,
            max_output_bytes: 1 << 20,
            collect: false,
            input_len: 0,
            max_files_bytes: 0,
            time_limit_secs: 0,
        };
        conn.feed(unchecked(&Message::JobAssign {
            job_id: *job_id,
            spec,
        }))
        .await
        .unwrap();
    }
    SinkExt::<Bytes>::flush(&mut conn).await.unwrap();

    let mut started = std::collections::HashSet::new();
    let mut heard = Instant::now();
    let mut longest = Duration::ZERO;
    let deadline = Instant::now() + PATIENCE;
    while started.len() < ids.len() {
        assert!(Instant::now() < deadline, "started only {started:?}");
        match hear(&mut conn).await {
            Some(Message::Heartbeat { .. }) => {
                longest = longest.max(heard.elapsed());
                heard = Instant::now();
                say(&mut conn, &Message::HeartbeatAck).await;
            }
            Some(Message::JobStarted { job_id, .. }) => {
                started.insert(job_id);
            }
            Some(_) => {}
            None => panic!("the worker hung up"),
        }
    }
    // Every second, whatever its disk does.
    assert!(longest < Duration::from_millis(1800), "{longest:?}");
    stop(worker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jobs_that_arrived_just_before_the_connection_ended_are_held() {
    // What a machine does not list on its next connection, the head gives to
    // another. So a job that its disk is still busy with must be listed; and
    // one that it does not list must not be started here later.
    let pool = Pool::new(1, 30);
    let (listener, acceptor) = pool.impersonate_head().await;
    let (worker_dir, _) = pool.worker_dir("worker-1", 1, 30);
    let slow_disk = SlowDisk::for_tests();
    slow_disk.delay(Duration::from_millis(500));
    let limits = Limits {
        slow_disk,
        ..with_jobs()
    };
    let worker = tokio::spawn(agent::run_with_limits(worker_dir, limits));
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
            forget_term: 0,
        };
        say(&mut conn, &ack).await;
        conn
    };

    let mut conn = accept().await;
    let given: Vec<Uuid> = (0..6).map(|_| Uuid::now_v7()).collect();
    for job_id in &given {
        let spec = JobSpec {
            argv: vec!["sleep".to_string(), "30".to_string()],
            env: vec![],
            cwd: "/".to_string(),
            cwd_required: false,
            cpus: 1,
            mem_bytes: 16 << 20,
            max_output_bytes: 1 << 20,
            collect: false,
            input_len: 0,
            max_files_bytes: 0,
            time_limit_secs: 0,
        };
        let job = Message::JobAssign {
            job_id: *job_id,
            spec,
        };
        conn.feed(unchecked(&job)).await.unwrap();
    }
    SinkExt::<Bytes>::flush(&mut conn).await.unwrap();
    // Long enough for all of them to be read, and none to be on disk.
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(conn);

    let mut conn = accept().await;
    let listed = match hear(&mut conn).await {
        Some(Message::Heartbeat { running_jobs, .. }) => running_jobs,
        other => panic!("a heartbeat comes first, not {other:?}"),
    };
    let sorted = |mut ids: Vec<Uuid>| {
        ids.sort();
        ids
    };
    assert_eq!(sorted(listed), given);
    // And each is started, once.
    let mut started = Vec::new();
    while started.len() < given.len() {
        match hear(&mut conn).await {
            Some(Message::JobStarted { job_id, .. }) => started.push(job_id),
            Some(Message::Heartbeat { running_jobs, .. }) => {
                assert_eq!(sorted(running_jobs), given);
                say(&mut conn, &Message::HeartbeatAck).await;
            }
            Some(other) => panic!("not expected: {other:?}"),
            None => panic!("the worker hung up"),
        }
    }
    assert_eq!(sorted(started), given);
    for job_id in &given {
        let job_id = *job_id;
        say(&mut conn, &Message::JobCancel { job_id }).await;
    }
    // They would go on after this test otherwise.
    let mut over = Vec::new();
    while over.len() < given.len() {
        match hear(&mut conn).await {
            Some(Message::JobResult { job_id, .. }) => {
                say(&mut conn, &Message::JobResultAck { job_id }).await;
                over.push(job_id);
            }
            Some(Message::Heartbeat { .. }) => say(&mut conn, &Message::HeartbeatAck).await,
            Some(other) => panic!("not expected: {other:?}"),
            None => panic!("the worker hung up"),
        }
    }
    assert_eq!(sorted(over), given);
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

/// Whether the other side closes `tcp` before `within` is over.
async fn is_closed(tcp: &mut TcpStream, within: Duration) -> bool {
    let mut buf = [0u8; 16];
    let read = tokio::time::timeout(within, tcp.read(&mut buf)).await;
    matches!(read, Ok(Ok(0)) | Ok(Err(_)))
}

#[tokio::test]
async fn who_does_not_say_who_it_is_keeps_nobody_out() {
    // Regression test: whoever could reach the port, without any certificate,
    // could take all places with connections that said nothing. No worker got
    // through to a head then, nor to the standby when that was to take over.
    let pool = Pool::new(1, 2);
    let limits = Limits {
        handshake_timeout: PATIENCE,
        max_connections: 3,
        ..Limits::default()
    };
    let head = pool.start_head_with(limits).await;
    let standby_dir = pool.add_standby("head-2", false).await.unwrap();
    let standby_addr = Config::load(&standby_dir).unwrap().listen_addr.unwrap();
    let standby = tokio::spawn(agent::run_with_limits(standby_dir, limits));
    pool.in_step("head-2").await;
    let (certs, _) = pool.worker_certs("worker-1");

    // The standby has one of the places of the head already.
    for (addr, silent) in [(pool.head_addr, 2), (standby_addr, 3)] {
        let mut strangers = Vec::new();
        for _ in 0..silent {
            strangers.push(TcpStream::connect(addr).await.unwrap());
        }
        let (cert, key) = (
            config::node_cert_path(&certs),
            config::node_key_path(&certs),
        );
        let identity = tls::load_identity(&cert, &key).unwrap();
        let mut conn = pool.connect_to(addr, identity).await.unwrap();
        say(&mut conn, &hello("worker-1", 1)).await;
        let answer = tokio::time::timeout(PATIENCE / 2, hear_answer(&mut conn));
        let answer = answer.await.expect("it should be answered");
        let let_in = addr == pool.head_addr;
        assert!(matches!(answer, Some(Message::HelloAck { accepted, .. }) if accepted == let_in));
        // The one that had been there longest had to go, and no other.
        assert!(is_closed(&mut strangers[0], PATIENCE / 2).await);
        assert!(!is_closed(&mut strangers[1], Duration::from_millis(300)).await);
        // However many follow, whoever has been let in is not in their way.
        for _ in 0..if let_in { 10 } else { 0 } {
            strangers.push(TcpStream::connect(addr).await.unwrap());
        }
        for _ in 0..if let_in { 3 } else { 0 } {
            say(&mut conn, &heartbeat()).await;
            // (The list of heads comes in between, each time it changes.)
            while hear(&mut conn).await.expect("it is not to go") != Message::HeartbeatAck {}
        }
    }
    pool.in_step("head-2").await;
    stop(standby).await;
    stop(head).await;
}

#[tokio::test]
async fn head_refuses_connections_beyond_its_limit_and_recovers() {
    let pool = Pool::new(1, 2);
    let limits = Limits {
        handshake_timeout: PATIENCE,
        max_connections: 2,
        ..Limits::default()
    };
    let head = pool.start_head_with(limits).await;
    let (certs, _) = pool.worker_certs("worker-1");

    // Two nodes have both places.
    let (one, _) = pool.worker_dir("worker-2", 1, 2);
    let (two, _) = pool.worker_dir("worker-3", 1, 2);
    let one = pool.join(&one, "worker-2").await;
    let mut two = pool.join(&two, "worker-3").await;

    // A third is turned away at once, not after the handshake timeout.
    let mut tcp = TcpStream::connect(pool.head_addr).await.unwrap();
    let closed = is_closed(&mut tcp, PATIENCE / 2).await;
    assert!(closed, "it is beyond the limit");
    say(&mut two, &heartbeat()).await;
    assert_eq!(hear(&mut two).await, Some(Message::HeartbeatAck));

    // A place that is given back can be taken again.
    drop(one);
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
        accepts_jobs: false,
        heads: clusterd_proto::HelloHeads::default(),
    };
    say(&mut conn, &later).await;
    match hear(&mut conn).await {
        Some(Message::HelloAck {
            accepted: false,
            reason: Some(reason),
            protocol_version,
            forget_term: 0,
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
        // None is used by the TLS configuration.
        node_id: Uuid::nil(),
        validity: fresh(),
        client_auth: true,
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

/// What is logged on this thread, on which a test runs with all its agents.
///
/// While there is only one that listens, `tracing` asks the thread that comes to
/// a line first whether anybody there wants to know of it, and never again: in
/// the other tests, nobody does. With two it asks them all.
struct Logged {
    text: Arc<Mutex<Vec<u8>>>,
    _until_dropped: tracing::subscriber::DefaultGuard,
    _another: tracing::Dispatch,
}

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogWriter {
    fn write(&mut self, text: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(text);
        Ok(text.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Logged {
    fn from_now_on() -> Self {
        let text = Arc::<Mutex<Vec<u8>>>::default();
        let kept = text.clone();
        let log = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || LogWriter(kept.clone()))
            .finish();
        Self {
            text,
            _another: tracing::Dispatch::new(tracing_subscriber::fmt().finish()),
            _until_dropped: tracing::subscriber::set_default(log),
        }
    }

    /// The lines with `what` in them.
    fn with(&self, what: &str) -> Vec<String> {
        let text = String::from_utf8(self.text.lock().unwrap().clone()).unwrap();
        let lines = text.lines().filter(|line| line.contains(what));
        lines.map(str::to_string).collect()
    }
}

#[tokio::test]
async fn who_is_turned_away_again_and_again_is_not_logged_each_time() {
    // Regression test: a head that was replaced came back every second for as
    // long as its machine ran, and each time was a line in the log of the head
    // in charge, that did not even say who it was. So was every connection of
    // anybody at all.
    let logged = Logged::from_now_on();
    let pool = Pool::new(1, 2);
    let head = pool.start_head().await;
    let list = config::revoked_path(&pool.head_dir());
    for name in ["worker-1", "worker-2"] {
        let (dir, node_id) = pool.worker_dir(name, 1, 2);
        revocation::revoke(&list, node_id, name).unwrap();
        for _ in 0..4 {
            let refused = agent::check_head(&dir, Duration::from_secs(10)).await;
            assert!(matches!(refused, Err(Error::HandshakeRejected(_))));
        }
    }
    for _ in 0..4 {
        let mut stranger = TcpStream::connect(pool.head_addr).await.unwrap();
        stranger.write_all(b"GET / HTTP/1.0\r\n\r\n").await.unwrap();
        let _ = stranger.read_to_end(&mut Vec::new()).await;
    }
    // What becomes of a machine that is part of the cluster is, each time.
    let (dir, _) = pool.worker_dir("worker-3", 1, 2);
    for times in 1..=2 {
        drop(pool.join(&dir, "worker-3").await);
        wait_for(|| async { (logged.with("node 'worker-3' disc").len() == times).then_some(()) })
            .await
            .expect("it should be logged that it is gone");
    }
    for name in ["worker-1", "worker-2"] {
        let why = format!("refused node '{name}': this node has been revoked");
        assert_eq!(logged.with(&why).len(), 1, "{:?}", logged.with(name));
    }
    let of_strangers = logged.with("connection from").len() - 2;
    assert_eq!(of_strangers, 1, "{:?}", logged.with("connection from"));
    stop(head).await;
}

#[tokio::test]
async fn a_worker_that_reaches_no_head_does_not_log_that_each_time() {
    // Regression test: it tries every two seconds in a cluster with two heads,
    // and logged two lines each time: some ten megabytes a day while both were
    // switched off.
    let logged = Logged::from_now_on();
    let pool = Pool::new(1, 2);
    let (dir, _) = pool.worker_dir("worker-1", 1, 2);
    let nobody = TcpListener::bind(pool.head_addr).await.unwrap();
    let worker = tokio::spawn(agent::run_with_limits(dir, with_jobs()));
    let mut tries = 0;
    while tries < 3 {
        drop(nobody.accept().await.unwrap());
        tries += 1;
    }
    drop(nobody);
    assert_eq!(logged.with("could not connect to the head").len(), 1);
    assert_eq!(logged.with("looking for the head again").len(), 0);

    // It finds the head once there is one. When that is gone again, that is
    // something new.
    let head = pool.start_head().await;
    let is_up = || async { find(&pool.status().await?, "worker-1")?.up.then_some(()) };
    wait_for(is_up).await.expect("it should have connected");
    stop(head).await;
    let nobody = TcpListener::bind(pool.head_addr).await.unwrap();
    for _ in 0..2 {
        drop(nobody.accept().await.unwrap());
    }
    assert_eq!(logged.with("lost connection to head").len(), 1);
    assert_eq!(logged.with("looking for the head again").len(), 1);
    assert_eq!(logged.with("could not connect to the head").len(), 2);
    stop(worker).await;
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

// ---------------------------------------------------------------------
// Jobs: real agents against each other
// ---------------------------------------------------------------------

/// The limits of an agent that runs jobs in these tests: the supervisor
/// of each job is a thread of the test, there being no `clusterd`
/// executable here to start one from. A supervisor therefore lives on
/// when the agent that started it is stopped — as the real one does.
fn with_jobs() -> Limits {
    Limits {
        launcher: Some(Launcher::InProcess),
        ..Limits::default()
    }
}

impl Pool {
    fn socket(&self) -> PathBuf {
        config::uds_socket_path(&self.head_dir())
    }

    /// Starts a worker that runs jobs and waits until the head sees it.
    async fn start_worker(&self, name: &str) -> JoinHandle<Result<Restart, Error>> {
        let (dir, _) = self.worker_dir(name, 1, 3);
        self.restart_worker(name, dir).await
    }

    async fn restart_worker(&self, name: &str, dir: PathBuf) -> JoinHandle<Result<Restart, Error>> {
        let worker = tokio::spawn(agent::run_with_limits(dir, with_jobs()));
        // (An agent that was there a moment ago may show as up still; one
        // that did not even start is found out here.)
        tokio::time::sleep(Duration::from_millis(100)).await;
        wait_for(|| async { find(&self.status().await?, name)?.up.then_some(()) })
            .await
            .unwrap_or_else(|| panic!("{name} should join"));
        if worker.is_finished() {
            panic!("{name} stopped: {:?}", worker.await);
        }
        worker
    }

    /// Submits `sh -c script`, to run on `node` if one is named.
    async fn submit(&self, script: &str, node: Option<&str>) -> JobInfo {
        ipc::submit(&self.socket(), job_request(script, node))
            .await
            .expect("the head should accept the job")
    }

    async fn job(&self, number: u64) -> JobInfo {
        ipc::job(&self.socket(), number)
            .await
            .expect("job is known")
    }

    /// Waits until the job is in `state` and returns it.
    async fn job_in(&self, number: u64, state: JobState) -> JobInfo {
        let found = wait_for(|| async {
            let job = ipc::job(&self.socket(), number).await.ok()?;
            (job.state == state).then_some(job)
        })
        .await;
        match found {
            Some(job) => job,
            None => panic!(
                "job {number} should have become {state:?}; it is {:?}",
                self.job(number).await
            ),
        }
    }

    /// What the head has of the job's output.
    async fn output(&self, number: u64) -> String {
        let mut output = Vec::new();
        ipc::logs(
            &self.socket(),
            number,
            false,
            ipc::Seen::default(),
            |piece| {
                output.extend_from_slice(piece.data);
                Ok(())
            },
        )
        .await
        .expect("the head should send the job's output");
        String::from_utf8(output).unwrap()
    }
}

fn job_request(script: &str, node: Option<&str>) -> RunRequest {
    RunRequest {
        argv: vec!["sh".to_string(), "-c".to_string(), script.to_string()],
        env: vec![("GREETING".to_string(), "hello".to_string())],
        cwd: "/".to_string(),
        cwd_required: false,
        cpus: 1,
        mem_bytes: 32 << 20,
        node: node.map(str::to_string),
        collect: false,
        input_archive: None,
        time_limit_secs: 0,
        retries: 0,
        service: false,
        move_after_secs: 0,
        more_to_come: false,
    }
}

/// A script that prints `first` to `last`, one number per line, about
/// five lines a second.
fn count(first: u32, last: u32) -> String {
    format!("i={first}; while [ $i -le {last} ]; do echo line $i; i=$((i+1)); sleep 0.2; done")
}

fn lines(first: u32, last: u32) -> String {
    (first..=last).map(|i| format!("line {i}\n")).collect()
}

#[tokio::test]
async fn a_job_submitted_on_the_head_runs_on_a_worker_and_reports_back() {
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let worker = pool.start_worker("worker-1").await;

    let job = pool
        .submit(
            "echo $GREETING from job $CLUSTERD_JOB; echo oops >&2; exit 4",
            Some("worker-1"),
        )
        .await;
    assert_eq!(job.number, 1);

    let ended = pool.job_in(1, JobState::Failed).await;
    assert_eq!(ended.node_name.as_deref(), Some("worker-1"));
    assert_eq!(ended.exit_code, Some(4));
    assert_eq!(ended.cwd.as_deref(), Some("/"));
    assert_eq!(ended.limits_enforced, Some(false), "not in these tests");
    assert!(ended.started.is_some() && ended.finished.is_some());
    assert_eq!(pool.output(1).await, "hello from job 1\noops\n");
    assert_eq!(ended.output_bytes, 22);

    // Once the head has the result, the worker holds nothing.
    let worker_dir = pool.root.path().join("worker-1");
    wait_for(|| async {
        std::fs::read_dir(config::jobs_dir(&worker_dir))
            .ok()?
            .next()
            .is_none()
            .then_some(())
    })
    .await
    .expect("the worker should forget the job once the head has its result");
    wait_for(|| async {
        (find(&pool.status().await?, "worker-1")?.running_jobs == 0).then_some(())
    })
    .await
    .expect("and say so in its heartbeat");

    stop(worker).await;
    stop(head).await;
}

#[tokio::test]
async fn the_head_runs_jobs_like_any_other_machine() {
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;

    // Nobody else is there: it goes to the head itself.
    pool.submit(&count(1, 3), None).await;
    let ended = pool.job_in(1, JobState::Done).await;
    assert_eq!(ended.node_name.as_deref(), Some("head-1"));
    assert_eq!(pool.output(1).await, lines(1, 3));
    assert!(
        !config::jobs_dir(&pool.head_dir())
            .join(ended.job_id.to_string())
            .exists()
            || wait_for(|| async {
                (!config::jobs_dir(&pool.head_dir())
                    .join(ended.job_id.to_string())
                    .exists())
                .then_some(())
            })
            .await
            .is_some(),
        "the head's own executor forgets the job too"
    );

    stop(head).await;
}

#[tokio::test]
async fn a_worker_that_cannot_write_its_disk_costs_the_queue_no_job() {
    // Regression test: it had the most room, as it ran nothing, so it was
    // given every job there was, and each of them failed.
    use std::os::unix::fs::PermissionsExt;
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let (dir, _) = pool.worker_dir("worker-1", 1, 3);
    let jobs_dir = config::jobs_dir(&dir);
    std::fs::create_dir(&jobs_dir).unwrap();
    let mode = |mode| std::fs::set_permissions(&jobs_dir, PermissionsExt::from_mode(mode)).unwrap();
    mode(0o500);
    let worker = pool.restart_worker("worker-1", dir.clone()).await;

    // Pinned to it, so that it is tried for certain; the rest go where
    // they may.
    let mut on_it = Vec::new();
    for _ in 0..3 {
        on_it.push(pool.submit("echo here", Some("worker-1")).await.number);
    }
    for _ in 0..12 {
        let job = pool.submit("true", None).await;
        pool.job_in(job.number, JobState::Done).await;
    }
    let problem = wait_for(|| async { find(&pool.status().await?, "worker-1")?.problem.clone() })
        .await
        .expect("status should say what is the matter");
    assert!(
        problem.contains("could not be written to disk"),
        "{problem}"
    );
    for number in &on_it {
        let job = pool.job(*number).await;
        assert_eq!((job.state, job.attempt), (JobState::Queued, 1));
        assert!(job.note.contains("worker-1 could not"), "{}", job.note);
    }

    // Put right, and its agent started again: they run after all.
    mode(0o700);
    stop(worker).await;
    let worker = pool.restart_worker("worker-1", dir).await;
    for number in &on_it {
        pool.job_in(*number, JobState::Done).await;
        assert_eq!(pool.output(*number).await, "here\n");
    }
    assert_eq!(
        find(&pool.status().await.unwrap(), "worker-1")
            .unwrap()
            .problem,
        None
    );
    stop(worker).await;
    stop(head).await;
}

#[tokio::test]
async fn output_is_followed_as_it_is_written() {
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    pool.submit(&count(1, 8), None).await;

    // Following ends by itself when the job does, and has seen all of it
    // by then — in several pieces, since the job takes over a second.
    let mut pieces = 0;
    let mut output = Vec::new();
    let ended = tokio::time::timeout(
        PATIENCE,
        ipc::logs(&pool.socket(), 1, true, ipc::Seen::default(), |piece| {
            assert_eq!(piece.run, 1, "its first run and only");
            pieces += 1;
            output.extend_from_slice(piece.data);
            Ok(())
        }),
    )
    .await
    .expect("following should end when the job ends")
    .unwrap();
    assert_eq!(ended.state, JobState::Done);
    assert_eq!(String::from_utf8(output).unwrap(), lines(1, 8));
    assert!(pieces > 1, "it came as it was written, not all at the end");

    // Following a job that is over returns at once.
    let again = tokio::time::timeout(
        Duration::from_secs(2),
        ipc::logs(&pool.socket(), 1, true, ipc::Seen::default(), |_| Ok(())),
    )
    .await
    .expect("nothing to wait for")
    .unwrap();
    assert_eq!(again.state, JobState::Done);

    stop(head).await;
}

#[tokio::test]
async fn a_job_goes_on_while_its_workers_agent_is_stopped_and_nothing_of_it_is_lost() {
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let worker = pool.start_worker("worker-1").await;
    let worker_dir = pool.root.path().join("worker-1");

    pool.submit(&count(1, 20), Some("worker-1")).await;
    pool.job_in(1, JobState::Running).await;
    wait_for(|| async { pool.output(1).await.contains("line 3\n").then_some(()) })
        .await
        .expect("some output should have arrived");

    // The agent goes — an upgrade, a crash. The job is not its child and
    // carries on; the head cannot know that, and leaves the job be.
    stop(worker).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(pool.job(1).await.state, JobState::Running);

    // A new agent finds the job in its directory and takes it from there.
    let worker = pool.restart_worker("worker-1", worker_dir).await;
    let ended = pool.job_in(1, JobState::Done).await;
    assert_eq!(
        pool.output(1).await,
        lines(1, 20),
        "every line once, in order, including those written while no agent was there"
    );
    assert_eq!(ended.exit_code, Some(0));

    stop(worker).await;
    stop(head).await;
}

#[tokio::test]
async fn a_head_that_restarts_finds_its_jobs_and_they_end_as_they_would_have() {
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let worker = pool.start_worker("worker-1").await;

    pool.submit(&count(1, 15), Some("worker-1")).await;
    let waiting = pool
        .submit("echo never mind", Some("no-such-machine"))
        .await;
    pool.job_in(1, JobState::Running).await;
    wait_for(|| async { pool.output(1).await.contains("line 2\n").then_some(()) })
        .await
        .expect("some output should have arrived");

    stop(head).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let head = pool.start_head_with(with_jobs()).await;

    // Both are still there, as they were.
    assert_eq!(pool.job(1).await.state, JobState::Running);
    assert_eq!(pool.job(waiting.number).await.state, JobState::Queued);
    // The worker reconnects and goes on from where the head has the
    // output; the job ends as if nothing had happened.
    pool.job_in(1, JobState::Done).await;
    assert_eq!(pool.output(1).await, lines(1, 15));
    // And numbers go on from where they were.
    assert_eq!(pool.submit("true", Some("no-such-machine")).await.number, 3);

    stop(worker).await;
    stop(head).await;
}

#[tokio::test]
async fn a_running_job_is_stopped_on_request_and_a_waiting_one_never_starts() {
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let worker = pool.start_worker("worker-1").await;

    pool.submit("echo started; sleep 60", Some("worker-1"))
        .await;
    pool.submit("echo should never run", Some("no-such-machine"))
        .await;
    pool.job_in(1, JobState::Running).await;
    wait_for(|| async { (pool.output(1).await == "started\n").then_some(()) })
        .await
        .expect("the job should be running");

    let began = Instant::now();
    let (_, said) = ipc::cancel(&pool.socket(), 1).await.unwrap();
    assert!(said.contains("asked worker-1 to stop job 1"), "{said}");
    let ended = pool.job_in(1, JobState::Cancelled).await;
    assert!(began.elapsed() < Duration::from_secs(8), "promptly");
    assert_eq!(ended.signal, Some(15));

    let (waiting, said) = ipc::cancel(&pool.socket(), 2).await.unwrap();
    assert_eq!(waiting.state, JobState::Cancelled);
    assert!(said.contains("had not started"), "{said}");
    assert_eq!(pool.output(2).await, "");

    // A job nobody knows is an error that says so.
    match ipc::cancel(&pool.socket(), 9).await {
        Err(Error::LocalIpc(message)) => assert!(message.contains("no job 9"), "{message}"),
        other => panic!("expected an error, got {other:?}"),
    }
    assert!(ipc::job(&pool.socket(), 9).await.is_err());

    stop(worker).await;
    stop(head).await;
}

#[tokio::test]
async fn a_job_waits_for_room_and_takes_it_when_another_ends() {
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let worker = pool.start_worker("worker-1").await;
    let cpus = find(&pool.status().await.unwrap(), "worker-1")
        .unwrap()
        .cpu_count;

    // The first takes every processor of the worker.
    let whole_machine = |script: &str| RunRequest {
        cpus,
        ..job_request(script, Some("worker-1"))
    };
    ipc::submit(&pool.socket(), whole_machine("sleep 1.5; echo first"))
        .await
        .unwrap();
    let second = ipc::submit(&pool.socket(), whole_machine("echo second"))
        .await
        .unwrap();
    assert_eq!(second.state, JobState::Queued);
    assert_eq!(second.note, "waiting for a processor to be free");
    pool.job_in(1, JobState::Running).await;
    assert_eq!(pool.job(2).await.state, JobState::Queued);

    pool.job_in(1, JobState::Done).await;
    let second = pool.job_in(2, JobState::Done).await;
    assert!(
        second.started.unwrap() >= pool.job(1).await.finished.unwrap(),
        "only once the first had ended"
    );

    // One that asks for more than the machine has is told so at once.
    let too_large = ipc::submit(
        &pool.socket(),
        RunRequest {
            cpus: cpus + 1,
            ..job_request("true", Some("worker-1"))
        },
    )
    .await
    .unwrap();
    assert!(
        too_large.note.starts_with("no machine is large enough"),
        "{}",
        too_large.note
    );

    stop(worker).await;
    stop(head).await;
}

#[tokio::test]
async fn a_machine_set_not_to_run_jobs_is_given_none() {
    let pool = Pool::new(1, 3);
    // The head stays out of it...
    let mut config = Config::load(&pool.head_dir()).unwrap();
    config.accept_jobs = Some(false);
    config.save(&pool.head_dir()).unwrap();
    let head = pool.start_head_with(with_jobs()).await;

    let job = pool.submit("echo where", None).await;
    assert_eq!(job.state, JobState::Queued);
    assert_eq!(job.note, "no machine that runs jobs is connected");
    let pinned = pool.submit("echo where", Some("head-1")).await;
    assert_eq!(pinned.note, "head-1 is set not to run jobs");

    // ...and the job goes to the worker when one comes.
    let worker = pool.start_worker("worker-1").await;
    let ended = pool.job_in(1, JobState::Done).await;
    assert_eq!(ended.node_name.as_deref(), Some("worker-1"));
    assert_eq!(pool.job(2).await.state, JobState::Queued);

    stop(worker).await;
    stop(head).await;
}

#[tokio::test]
async fn the_jobs_of_a_revoked_worker_are_given_up() {
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let (worker_dir, worker_id) = pool.worker_dir("worker-1", 1, 3);
    let worker = pool.restart_worker("worker-1", worker_dir.clone()).await;

    pool.submit("echo started; sleep 60", Some("worker-1"))
        .await;
    pool.job_in(1, JobState::Running).await;

    revocation::revoke(
        &config::revoked_path(&pool.head_dir()),
        worker_id,
        "worker-1",
    )
    .unwrap();
    let given_up = pool.job_in(1, JobState::Failed).await;
    assert!(given_up.note.contains("shut out"), "{}", given_up.note);

    // The worker was told to stop the job before its connection was
    // closed, and did: no supervisor is left with it.
    let job_dir = config::jobs_dir(&worker_dir).join(given_up.job_id.to_string());
    wait_for(|| async {
        let lock = std::fs::File::open(job_dir.join("lock")).ok()?;
        lock.try_lock().is_ok().then_some(())
    })
    .await
    .expect("the job should have been stopped on the worker");

    stop(worker).await;
    stop(head).await;
}

#[tokio::test]
async fn a_job_cannot_be_refused_silently_a_bad_request_is_told_why() {
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;

    let refused = |request: RunRequest| async {
        match ipc::submit(&pool.socket(), request).await {
            Err(Error::LocalIpc(message)) => message,
            other => panic!("expected the job to be refused, got {other:?}"),
        }
    };
    let message = refused(RunRequest {
        argv: vec![],
        ..job_request("true", None)
    })
    .await;
    assert!(message.contains("needs a command"), "{message}");
    let message = refused(RunRequest {
        mem_bytes: 1,
        ..job_request("true", None)
    })
    .await;
    assert!(message.contains("at least 16 MiB"), "{message}");
    let message = refused(RunRequest {
        cwd: "not/absolute".to_string(),
        ..job_request("true", None)
    })
    .await;
    assert!(message.contains("absolute path"), "{message}");

    let (jobs, _) = ipc::list_jobs(&pool.socket(), true).await.unwrap();
    assert!(jobs.is_empty(), "nothing was recorded");
    stop(head).await;
}

// ---------------------------------------------------------------------
// Jobs: files that travel with them, time limits, and running again
// ---------------------------------------------------------------------

/// Puts `files` where `clusterd run` puts what is to go with a job, the
/// way it does: as one archive in the head's staging directory. Returns
/// the archive's name there.
fn stage(pool: &Pool, files: &[(&str, &[u8])]) -> String {
    let place = pool.root.path().join("to-send");
    for (name, contents) in files {
        let path = place.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    }
    let name = format!("{}.tar", Uuid::now_v7());
    let everything_in_it = Source {
        path: place,
        contents_only: true,
    };
    archive::pack_named(
        &[everything_in_it],
        &staging_dir(&pool.head_dir()).join(&name),
        u64::MAX,
    )
    .unwrap();
    name
}

#[tokio::test]
async fn files_go_with_a_job_to_its_machine_and_what_it_leaves_comes_back() {
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let worker = pool.start_worker("worker-1").await;
    let worker_dir = pool.root.path().join("worker-1");

    // More than fits in one message, each way.
    let data = vec![b'd'; 200_000];
    let staged = stage(
        &pool,
        &[
            ("data.bin", &data),
            ("sub/say.sh", b"echo said by the script\n"),
        ],
    );
    let request = RunRequest {
        collect: true,
        input_archive: Some(staged),
        ..job_request(
            "wc -c < data.bin | tr -d ' '; sh sub/say.sh > said.txt; mkdir out; \
             head -c 100000 /dev/zero > out/zeros.bin",
            Some("worker-1"),
        )
    };
    let job = ipc::submit(&pool.socket(), request).await.unwrap();
    assert!(job.collect);
    assert!(job.input_bytes > 200_000, "{}", job.input_bytes);

    let ended = pool.job_in(1, JobState::Done).await;
    assert_eq!(pool.output(1).await, "200000\n", "it ran among its files");
    // In a directory of its own, on the worker.
    let ran_in = ended.cwd.clone().expect("it says where it ran");
    assert!(
        ran_in.ends_with(&format!("jobs/{}/work", ended.job_id)),
        "{ran_in}"
    );

    // What it left is on the head, as one archive — without what it was
    // sent and did not touch.
    let left = files_archive_path(&pool.head_dir(), ended.job_id);
    assert_eq!(std::fs::metadata(&left).unwrap().len(), ended.files_bytes);
    assert_eq!(ended.files_note, None);
    let fetched = pool.root.path().join("fetched");
    let mut files = archive::unpack(&left, &fetched).unwrap();
    files.sort();
    assert_eq!(
        files,
        [
            (PathBuf::from("out/zeros.bin"), 100_000),
            (PathBuf::from("said.txt"), 19)
        ]
    );
    assert_eq!(
        std::fs::read_to_string(fetched.join("said.txt")).unwrap(),
        "said by the script\n"
    );

    // The head has no more use for what it sent, and the worker holds
    // nothing of the job: not its files, not its directory.
    assert!(!input_archive_path(&pool.head_dir(), ended.job_id).exists());
    wait_for(|| async {
        std::fs::read_dir(config::jobs_dir(&worker_dir))
            .ok()?
            .next()
            .is_none()
            .then_some(())
    })
    .await
    .expect("the worker should forget the job once the head has its result");

    stop(worker).await;
    stop(head).await;
}

#[tokio::test]
async fn a_job_that_runs_past_its_time_limit_is_stopped_and_says_so() {
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let request = RunRequest {
        time_limit_secs: 1,
        ..job_request("echo started; sleep 60", None)
    };
    ipc::submit(&pool.socket(), request).await.unwrap();

    let ended = pool.job_in(1, JobState::Failed).await;
    assert!(ended.timed_out);
    assert_eq!(ended.time_limit_secs, 1);
    assert_eq!(ended.signal, Some(15), "asked to stop, and it did");
    assert!(!ended.cancel_requested, "nobody asked");
    assert_eq!(pool.output(1).await, "started\n");
    stop(head).await;
}

#[tokio::test]
async fn a_job_that_may_be_run_again_is_when_its_machine_loses_it() {
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let worker = pool.start_worker("worker-1").await;
    let worker_dir = pool.root.path().join("worker-1");

    let request = RunRequest {
        retries: 1,
        ..job_request(&count(1, 6), Some("worker-1"))
    };
    let first = ipc::submit(&pool.socket(), request).await.unwrap();
    assert_eq!((first.attempt, first.retries), (1, 1));

    // Someone follows it from the start, through whatever happens to it.
    let socket = pool.socket();
    let follower = tokio::spawn(async move {
        let mut runs: Vec<(u32, Vec<u8>)> = Vec::new();
        let job = ipc::logs(&socket, 1, true, ipc::Seen::default(), |piece| {
            match runs.last_mut() {
                Some((last, output)) if *last == piece.run => output.extend_from_slice(piece.data),
                _ => runs.push((piece.run, piece.data.to_vec())),
            }
            Ok(())
        })
        .await;
        (job, runs)
    });
    wait_for(|| async { pool.output(1).await.contains("line 2\n").then_some(()) })
        .await
        .expect("some output should have arrived");

    // The worker's agent stops, and what it had written down about its
    // jobs is gone when it starts again: a disk that was replaced.
    stop(worker).await;
    std::fs::remove_dir_all(config::jobs_dir(&worker_dir)).unwrap();
    let worker = pool.restart_worker("worker-1", worker_dir).await;

    // The head finds out from the worker's next heartbeat, and gives the
    // job out again — as another job between machines, the same to
    // people.
    let ended = pool.job_in(1, JobState::Done).await;
    assert_eq!((ended.number, ended.attempt), (1, 2));
    assert_ne!(ended.job_id, first.job_id);
    let earlier = ended.earlier.clone().expect("it says what happened");
    assert!(
        earlier.starts_with("run 1, on worker-1, was lost:")
            && earlier.contains("no longer knows this job"),
        "{earlier}"
    );
    assert_eq!(
        pool.output(1).await,
        lines(1, 6),
        "what the head has is the second run, whole, and nothing of the first"
    );

    // Whoever was following saw the first run as far as it got, was told
    // when the second began, and saw all of that.
    let (job, runs) = tokio::time::timeout(PATIENCE, follower)
        .await
        .expect("following should end when the job ends")
        .unwrap();
    assert_eq!(job.unwrap().state, JobState::Done);
    let runs: Vec<(u32, String)> = runs
        .into_iter()
        .map(|(run, output)| (run, String::from_utf8(output).unwrap()))
        .collect();
    assert_eq!(runs.len(), 2, "{runs:?}");
    assert_eq!(runs[0].0, 1);
    assert!(runs[0].1.starts_with("line 1\nline 2\n"), "{runs:?}");
    assert_eq!(runs[1], (2, lines(1, 6)));

    stop(worker).await;
    stop(head).await;
}

#[tokio::test]
async fn a_job_that_may_be_run_again_moves_on_when_its_machine_is_shut_out() {
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let (worker_dir, worker_id) = pool.worker_dir("worker-1", 1, 3);
    let worker = pool.restart_worker("worker-1", worker_dir).await;

    // Something on the head, so that the worker is the machine with more
    // room; gone again once the other job is placed.
    pool.submit("sleep 60", Some("head-1")).await;
    pool.job_in(1, JobState::Running).await;
    let request = RunRequest {
        retries: 2,
        ..job_request("echo started; sleep 2; echo ended", None)
    };
    ipc::submit(&pool.socket(), request).await.unwrap();
    let running = pool.job_in(2, JobState::Running).await;
    assert_eq!(running.node_name.as_deref(), Some("worker-1"));
    ipc::cancel(&pool.socket(), 1).await.unwrap();
    pool.job_in(1, JobState::Cancelled).await;

    revocation::revoke(
        &config::revoked_path(&pool.head_dir()),
        worker_id,
        "worker-1",
    )
    .unwrap();

    let ended = pool.job_in(2, JobState::Done).await;
    assert_eq!(ended.node_name.as_deref(), Some("head-1"));
    assert_eq!(ended.attempt, 2);
    let earlier = ended.earlier.expect("it says what happened");
    assert!(earlier.contains("shut out"), "{earlier}");
    assert_eq!(pool.output(2).await, "started\nended\n");

    stop(worker).await;
    stop(head).await;
}

/// What the run before the present one of job `number` printed.
async fn previous_output(pool: &Pool, number: u64) -> String {
    let mut output = Vec::new();
    ipc::previous_logs(&pool.socket(), number, |piece| {
        output.extend_from_slice(piece.data);
        Ok(())
    })
    .await
    .expect("the head should send the output of the run before");
    String::from_utf8(output).unwrap()
}

#[tokio::test]
async fn a_service_moves_to_another_machine_when_its_own_stays_away() {
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let (worker_dir, _) = pool.worker_dir("worker-1", 1, 3);
    let worker = pool.restart_worker("worker-1", worker_dir.clone()).await;

    // Something on the head, so that the worker is the machine with more
    // room; gone again once the service is placed.
    pool.submit("sleep 60", Some("head-1")).await;
    pool.job_in(1, JobState::Running).await;
    let request = RunRequest {
        service: true,
        move_after_secs: 5,
        ..job_request("echo run $CLUSTERD_JOB_RUN; sleep 600", None)
    };
    ipc::submit(&pool.socket(), request).await.unwrap();
    let first = pool.job_in(2, JobState::Running).await;
    assert_eq!(first.node_name.as_deref(), Some("worker-1"));
    assert!(first.service);
    ipc::cancel(&pool.socket(), 1).await.unwrap();
    pool.job_in(1, JobState::Cancelled).await;
    wait_for(|| async { (pool.output(2).await == "run 1\n").then_some(()) })
        .await
        .expect("the first run should have printed");

    // The worker's agent goes and stays away. Its run goes on there (it
    // is not the agent's), but five seconds later the head starts the
    // service again, on the one machine left.
    stop(worker).await;
    let moved = wait_for(|| async {
        let job = ipc::job(&pool.socket(), 2).await.ok()?;
        (job.attempt == 2 && job.state == JobState::Running).then_some(job)
    })
    .await
    .expect("the service should have been started again on another machine");
    assert_eq!(moved.node_name.as_deref(), Some("head-1"));
    let earlier = moved.earlier.clone().unwrap();
    assert!(
        earlier.starts_with("run 1, on worker-1, was lost: worker-1 did not answer for 5 s"),
        "{earlier}"
    );
    wait_for(|| async { (pool.output(2).await == "run 2\n").then_some(()) })
        .await
        .expect("the second run should have printed");
    // What the first run printed is kept, as the run before's.
    assert!(moved.has_previous);
    assert_eq!(previous_output(&pool, 2).await, "run 1\n");

    // The worker comes back with the first run still going: it is told to
    // stop it, and is rid of it.
    let worker = pool.restart_worker("worker-1", worker_dir.clone()).await;
    wait_for(|| async {
        std::fs::read_dir(config::jobs_dir(&worker_dir))
            .ok()?
            .next()
            .is_none()
            .then_some(())
    })
    .await
    .expect("the worker should have stopped the run that was moved");
    assert_eq!(
        pool.job(2).await.state,
        JobState::Running,
        "the service runs on"
    );

    // Cancelled, it stops for good.
    ipc::cancel(&pool.socket(), 2).await.unwrap();
    pool.job_in(2, JobState::Cancelled).await;
    stop(worker).await;
    stop(head).await;
}

#[tokio::test]
async fn a_service_that_keeps_ending_is_started_again_and_waits_longer_each_time() {
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let request = RunRequest {
        service: true,
        ..job_request("echo run $CLUSTERD_JOB_RUN; exit 3", None)
    };
    ipc::submit(&pool.socket(), request).await.unwrap();

    // Runs 1 and 2 end at once; the third starts 1 + 2 seconds later.
    let third = wait_for(|| async {
        let job = ipc::job(&pool.socket(), 1).await.ok()?;
        (job.attempt >= 3).then_some(job)
    })
    .await
    .expect("the service should have been started a third time");
    let earlier = third.earlier.unwrap();
    assert!(earlier.ends_with("ended (exit code 3)"), "{earlier}");
    let previous = previous_output(&pool, 1).await;
    assert!(
        previous == format!("run {}\n", third.attempt - 1)
            || previous == format!("run {}\n", third.attempt),
        "{previous}"
    );

    // Between two runs it is waiting, and cancelling it then ends it.
    ipc::cancel(&pool.socket(), 1).await.unwrap();
    pool.job_in(1, JobState::Cancelled).await;
    let before = pool.job(1).await.attempt;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        pool.job(1).await.attempt,
        before,
        "and it is not started again"
    );
    stop(head).await;
}

// ---------------------------------------------------------------------
// Jobs: the head against a worker driven by hand
// ---------------------------------------------------------------------

/// The next message from the head that is about a job, skipping the
/// answers to heartbeats.
async fn hear_about_jobs(conn: &mut ClientConn) -> Message {
    loop {
        match hear(conn).await {
            Some(Message::HeartbeatAck) => continue,
            Some(message) => return message,
            None => panic!("the head closed the connection"),
        }
    }
}

fn heartbeat_holding(jobs: &[Uuid]) -> Message {
    match heartbeat() {
        Message::Heartbeat {
            cpu_free_pct,
            cpu_count,
            mem_total_bytes,
            mem_free_bytes,
            disk_free_bytes,
            agent_version,
            timestamp,
            platform,
            build,
            ..
        } => Message::Heartbeat {
            cpu_free_pct,
            cpu_count,
            mem_total_bytes,
            mem_free_bytes,
            disk_free_bytes,
            running_jobs: jobs.to_vec(),
            agent_version,
            timestamp,
            platform,
            build,
        },
        _ => unreachable!(),
    }
}

#[tokio::test]
async fn the_head_gives_a_job_to_a_worker_that_says_it_runs_jobs_and_takes_its_report() {
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let (certs, _) = pool.worker_certs("by-hand");
    let mut conn = pool.connect(&certs).await.unwrap();
    say(
        &mut conn,
        &Message::Hello {
            protocol_version: PROTOCOL_VERSION,
            node_name: "by-hand".to_string(),
            heartbeat_interval_secs: 1,
            probe: false,
            accepts_jobs: true,
            heads: clusterd_proto::HelloHeads::default(),
        },
    )
    .await;
    assert!(matches!(
        hear(&mut conn).await,
        Some(Message::HelloAck { accepted: true, .. })
    ));
    say(&mut conn, &heartbeat_holding(&[])).await;
    wait_for(|| async { find(&pool.status().await?, "by-hand")?.up.then_some(()) })
        .await
        .expect("the worker should be listed");

    let job = pool.submit("echo unused", Some("by-hand")).await;
    let job_id = job.job_id;
    match hear_about_jobs(&mut conn).await {
        Message::JobAssign { job_id: id, spec } => {
            assert_eq!(id, job_id);
            assert_eq!(spec.argv, ["sh", "-c", "echo unused"]);
            assert_eq!(spec.cpus, 1);
            assert!(spec
                .env
                .contains(&("GREETING".to_string(), "hello".to_string())));
        }
        other => panic!("expected the job, got {other:?}"),
    }

    // The worker reports, as the protocol has it: started, output piece
    // by piece, then the result.
    say(
        &mut conn,
        &Message::JobStarted {
            job_id,
            cwd: "/".to_string(),
            limits_enforced: true,
        },
    )
    .await;
    assert_eq!(
        pool.job_in(1, JobState::Running).await.limits_enforced,
        Some(true)
    );

    let output = |offset: u64, data: &[u8]| Message::JobOutput {
        job_id,
        offset,
        data: data.to_vec(),
        no_earlier: false,
    };
    say(&mut conn, &output(0, b"one\n")).await;
    assert_eq!(
        hear_about_jobs(&mut conn).await,
        Message::JobOutputAck { job_id, offset: 4 }
    );
    // The same piece again, and one that leaves a gap: neither is added.
    say(&mut conn, &output(0, b"one\n")).await;
    assert_eq!(
        hear_about_jobs(&mut conn).await,
        Message::JobOutputAck { job_id, offset: 4 }
    );
    say(&mut conn, &output(40, b"far\n")).await;
    assert_eq!(
        hear_about_jobs(&mut conn).await,
        Message::JobOutputAck { job_id, offset: 4 }
    );
    say(&mut conn, &output(4, b"two\n")).await;
    assert_eq!(
        hear_about_jobs(&mut conn).await,
        Message::JobOutputAck { job_id, offset: 8 }
    );

    // A heartbeat that lists the job changes nothing.
    say(&mut conn, &heartbeat_holding(&[job_id])).await;
    let result = JobResult {
        outcome: JobOutcome::Exited(0),
        output_len: 8,
        peak_mem_bytes: Some(5 << 20),
        ..JobResult::failed("")
    };
    say(&mut conn, &Message::JobResult { job_id, result }).await;
    assert_eq!(
        hear_about_jobs(&mut conn).await,
        Message::JobResultAck { job_id }
    );
    let ended = pool.job(1).await;
    assert_eq!(ended.state, JobState::Done);
    assert_eq!(ended.peak_mem_bytes, Some(5 << 20));
    assert_eq!(pool.output(1).await, "one\ntwo\n");

    stop(head).await;
}

#[tokio::test]
async fn a_worker_from_before_jobs_is_given_none_and_what_it_says_of_jobs_is_put_right() {
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let (certs, _) = pool.worker_certs("old-worker");
    // `hello` is the Hello of a worker that has never heard of jobs.
    let mut conn = pool.join(&certs, "old-worker").await;
    say(&mut conn, &heartbeat_holding(&[])).await;
    wait_for(|| async { find(&pool.status().await?, "old-worker")?.up.then_some(()) })
        .await
        .expect("the worker should be listed");

    let job = pool.submit("true", Some("old-worker")).await;
    assert_eq!(job.state, JobState::Queued);
    assert_eq!(job.note, "old-worker is set not to run jobs");

    // A job the head never gave it, which the worker claims to hold: it
    // is told to stop it, and its result is taken off its hands.
    let stray = Uuid::now_v7();
    say(&mut conn, &heartbeat_holding(&[stray])).await;
    assert_eq!(
        hear_about_jobs(&mut conn).await,
        Message::JobCancel { job_id: stray }
    );
    let result = JobResult::failed("stopped");
    say(
        &mut conn,
        &Message::JobResult {
            job_id: stray,
            result,
        },
    )
    .await;
    assert_eq!(
        hear_about_jobs(&mut conn).await,
        Message::JobResultAck { job_id: stray }
    );
    // The connection is none the worse for it.
    say(&mut conn, &heartbeat_holding(&[])).await;
    assert_eq!(hear(&mut conn).await, Some(Message::HeartbeatAck));

    stop(head).await;
}

#[tokio::test]
async fn a_worker_may_not_say_what_only_the_head_says() {
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let (certs, _) = pool.worker_certs("worker-1");
    let job_id = Uuid::now_v7();
    for forbidden in [
        Message::JobCancel { job_id },
        Message::JobInput {
            job_id,
            offset: 0,
            data: b"files".to_vec(),
        },
        Message::JobOutputAck { job_id, offset: 0 },
        Message::JobFilesAck { job_id, offset: 0 },
        Message::JobResultAck { job_id },
    ] {
        let mut conn = pool.join(&certs, "worker-1").await;
        say(&mut conn, &forbidden).await;
        assert_eq!(hear(&mut conn).await, None, "{forbidden:?}");
    }
    stop(head).await;
}

// ---------------------------------------------------------------------
// A standby head
// ---------------------------------------------------------------------

/// Longer than [`PATIENCE`], for what takes a takeover and then some.
const LONG_PATIENCE: Duration = Duration::from_secs(40);

/// [`wait_for`], for up to [`LONG_PATIENCE`].
async fn wait_long<F, Fut, T>(mut f: F) -> Option<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let deadline = Instant::now() + LONG_PATIENCE;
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

/// Stops these jobs and waits until they have ended: what a job runs goes on
/// without the agent, and would go on after the test.
async fn end_jobs(socket: &Path, numbers: &[u64]) {
    for &number in numbers {
        // It may have ended by itself.
        let _ = ipc::cancel(socket, number).await;
    }
    for &number in numbers {
        wait_long(|| async {
            let job = ipc::job(socket, number).await.ok()?;
            job.state.is_over().then_some(())
        })
        .await
        .unwrap_or_else(|| panic!("job {number} should have been stopped"));
    }
}

/// What the head with data directory `dir` says of the heads.
async fn heads_of(dir: &Path) -> Option<ipc::HeadsStatus> {
    ipc::query_cluster(&config::uds_socket_path(dir))
        .await
        .ok()?
        .1
}

/// Whether the head with data directory `dir` lists `name` as able to
/// take over.
async fn lists_eligible(dir: &Path, name: &str) -> Option<()> {
    let heads = heads_of(dir).await?;
    heads
        .heads
        .iter()
        .any(|head| head.name == name && head.eligible && !head.active)
        .then_some(())
}

impl Pool {
    /// A second head's data directory: a head's certificate, the CA's key,
    /// an address of its own. Returns it with its node id and address.
    fn standby_dir(&self, name: &str, accept_jobs: bool) -> (PathBuf, Uuid, SocketAddr) {
        let dir = self.root.path().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(config::ca_key_path(&dir), &self.ca.key_pem).unwrap();
        let node_id = self.write_identity(&dir, name, CertRole::Head, fresh());
        let addr = free_addr();
        Config {
            node_name: name.to_string(),
            role: Role::Head,
            listen_addr: Some(addr),
            head_addr: None,
            heartbeat_interval_secs: 1,
            heartbeat_timeout_secs: 2,
            cert_validity_days: None,
            accept_jobs: (!accept_jobs).then_some(false),
        }
        .save(&dir)
        .unwrap();
        (dir, node_id, addr)
    }

    /// Makes a new head `name` this pool's standby, as `clusterd join
    /// --standby` does. Returns its data directory, for an agent to run on.
    async fn add_standby(&self, name: &str, accept_jobs: bool) -> Result<PathBuf, Error> {
        let (dir, node_id, addr) = self.standby_dir(name, accept_jobs);
        let own = clusterd_proto::HeadEntry {
            node_id: self.head_node_id,
            name: "head-1".to_string(),
            addrs: vec![self.head_addr.to_string()],
            eligible: false,
        };
        let standby = clusterd_proto::HeadEntry {
            node_id,
            name: name.to_string(),
            addrs: vec![addr.to_string()],
            eligible: false,
        };
        let list = ipc::add_head(&self.socket(), own, standby).await?;
        HeadState {
            term: list.term,
            list: Some(list),
            ..Default::default()
        }
        .save(&dir)
        .unwrap();
        Ok(dir)
    }

    /// [`Pool::add_standby`], started, once it has caught up.
    async fn start_standby(
        &self,
        name: &str,
        accept_jobs: bool,
    ) -> (PathBuf, JoinHandle<Result<Restart, Error>>) {
        let dir = self.add_standby(name, accept_jobs).await.unwrap();
        let agent = tokio::spawn(agent::run_with_limits(dir.clone(), with_jobs()));
        self.in_step(name).await;
        (dir, agent)
    }

    /// Waits until the head in charge lists `name` as able to take over.
    async fn in_step(&self, name: &str) {
        let head_dir = self.head_dir();
        wait_for(|| lists_eligible(&head_dir, name))
            .await
            .expect("the standby should catch up with the head in charge");
    }

    /// Waits until `count` workers count in this cluster and are connected.
    async fn members(&self, count: u32) {
        wait_for(|| async {
            let heads = heads_of(&self.head_dir()).await?;
            (heads.members == count && heads.members_up == count).then_some(())
        })
        .await
        .expect("the workers should count");
    }

    /// Shuts the node with this id out, as `clusterd node revoke` does.
    fn revoke(&self, node_id: Uuid, name: &str) {
        revocation::revoke(&config::revoked_path(&self.head_dir()), node_id, name).unwrap();
    }
}

#[tokio::test]
async fn a_standby_takes_over_when_the_head_in_charge_is_lost_and_nothing_is_lost() {
    let pool = Pool::new(1, 2);
    let head = pool.start_head_with(with_jobs()).await;
    let (standby_dir, standby) = pool.start_standby("head-2", false).await;

    // A service on the head in charge, the one machine that runs jobs so
    // far; then a worker, and a job on it.
    let service = RunRequest {
        service: true,
        move_after_secs: 5,
        ..job_request("echo run $CLUSTERD_JOB_RUN; sleep 600", None)
    };
    ipc::submit(&pool.socket(), service).await.unwrap();
    let first = pool.job_in(1, JobState::Running).await;
    assert_eq!(first.node_name.as_deref(), Some("head-1"));
    let (worker_dir, _) = pool.worker_dir("worker-1", 1, 2);
    let worker = pool.restart_worker("worker-1", worker_dir).await;
    pool.submit(&count(1, 50), Some("worker-1")).await;
    pool.job_in(2, JobState::Running).await;
    // Once the worker counts, it can tell the standby that the head in
    // charge is gone.
    wait_for(|| async {
        let heads = heads_of(&pool.head_dir()).await?;
        (heads.members == 1 && heads.members_up == 1).then_some(())
    })
    .await
    .expect("the worker should count");
    let head_dir = pool.head_dir();
    wait_for(|| lists_eligible(&head_dir, "head-2"))
        .await
        .expect("the standby should be in step");

    // The head in charge goes, for good.
    let lost_at = Instant::now();
    stop(head).await;
    let taken_over = wait_long(|| async {
        let heads = heads_of(&standby_dir).await?;
        heads.in_charge.then(|| lost_at.elapsed())
    })
    .await
    .expect("the standby should have taken over");
    assert!(taken_over < Duration::from_secs(10), "took {taken_over:?}");

    // It knows every job, and where each is.
    let socket = config::uds_socket_path(&standby_dir);
    let job = ipc::job(&socket, 2).await.unwrap();
    assert_eq!(job.node_name.as_deref(), Some("worker-1"));
    // The service is started again, on the worker, within moments of the
    // five seconds it may be out of contact.
    let moved = wait_long(|| async {
        let job = ipc::job(&socket, 1).await.ok()?;
        (job.attempt == 2 && job.state == JobState::Running).then_some(job)
    })
    .await
    .expect("the service should have been started again elsewhere");
    let service_back = lost_at.elapsed();
    assert_eq!(moved.node_name.as_deref(), Some("worker-1"));
    assert!(
        service_back < Duration::from_secs(15),
        "took {service_back:?}"
    );
    // The job on the worker ends with the new head, all of its output too.
    let done = wait_long(|| async {
        let job = ipc::job(&socket, 2).await.ok()?;
        (job.state == JobState::Done).then_some(job)
    })
    .await
    .expect("the job on the worker should end");
    assert_eq!(done.exit_code, Some(0));
    let mut output = Vec::new();
    ipc::logs(&socket, 2, false, ipc::Seen::default(), |piece| {
        output.extend_from_slice(piece.data);
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(String::from_utf8(output).unwrap(), lines(1, 50));

    // The head that was lost comes back: as the standby of the new one.
    let head = tokio::spawn(agent::run_with_limits(pool.head_dir(), with_jobs()));
    wait_long(|| lists_eligible(&standby_dir, "head-1"))
        .await
        .expect("the head that was lost should catch up as the standby");
    let back = heads_of(&pool.head_dir()).await.unwrap();
    assert!(!back.in_charge);
    // Its own run of the service, which went on while it was away, is
    // stopped: the run on the worker is the one.
    wait_long(|| async {
        std::fs::read_dir(config::jobs_dir(&pool.head_dir()))
            .ok()?
            .next()
            .is_none()
            .then_some(())
    })
    .await
    .expect("the old head should have stopped the run that was moved");
    println!("taken over in {taken_over:?}; service running again after {service_back:?}");
    end_jobs(&socket, &[1]).await;
    stop(head).await;
    stop(standby).await;
    stop(worker).await;
}

#[tokio::test]
async fn a_standby_takes_over_as_soon_as_the_head_in_charge_is_lost() {
    // It took a second or two more: a worker waited before it looked at the
    // other head, and was sent away if it had lost the one in charge a moment
    // before the standby had.
    let pool = Pool::new(1, 2);
    let head = pool.start_head_with(with_jobs()).await;
    let (standby_dir, standby) = pool.start_standby("head-2", false).await;
    let (worker_dir, _) = pool.worker_dir("worker-1", 1, 2);
    let worker = pool.restart_worker("worker-1", worker_dir).await;
    pool.members(1).await;
    pool.in_step("head-2").await;
    wait_for(|| lists_eligible(&standby_dir, "head-2"))
        .await
        .expect("the standby should know");

    let lost_at = Instant::now();
    stop(head).await;
    let taken_over = wait_for(|| async {
        let heads = heads_of(&standby_dir).await?;
        heads.in_charge.then(|| lost_at.elapsed())
    })
    .await
    .expect("the standby should have taken over");
    println!("taken over in {taken_over:?}");
    assert!(
        taken_over < Duration::from_millis(2_800),
        "after {taken_over:?}, with a head that is lost after 2 s"
    );

    // With that one gone too there is nobody to go to. The worker looks for
    // both every other second, and not without a pause.
    stop(standby).await;
    let in_its_place = TcpListener::bind(pool.head_addr).await.unwrap();
    let mut looks: Vec<Instant> = Vec::new();
    let until = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::timeout_at(until, in_its_place.accept())
        .await
        .is_ok()
    {
        // It may know more than one address of the same head: one look.
        if looks
            .last()
            .is_none_or(|last| last.elapsed() > Duration::from_millis(100))
        {
            looks.push(Instant::now());
        }
    }
    assert!((1..=4).contains(&looks.len()), "{looks:?}");
    stop(worker).await;
}

#[tokio::test]
async fn a_worker_that_loses_the_head_in_charge_first_is_asked_once_the_standby_has_too() {
    let pool = Pool::new(1, 4);
    let head = pool.start_head_with(with_jobs()).await;
    let standby_dir = pool.add_standby("head-2", false).await.unwrap();
    let mut standby_config = Config::load(&standby_dir).unwrap();
    standby_config.heartbeat_timeout_secs = 4;
    standby_config.save(&standby_dir).unwrap();
    let standby_addr = standby_config.listen_addr.unwrap();
    let standby = tokio::spawn(agent::run_with_limits(standby_dir.clone(), with_jobs()));
    // One that counts, whose place is taken here.
    let (worker_dir, _) = pool.worker_dir("worker-1", 1, 4);
    let worker = pool.restart_worker("worker-1", worker_dir.clone()).await;
    pool.members(1).await;
    pool.in_step("head-2").await;
    wait_for(|| lists_eligible(&standby_dir, "head-2"))
        .await
        .expect("the standby should know");
    stop(worker).await;
    let comes_to_vote = || async {
        let identity = tls::load_node_identity(&worker_dir).unwrap();
        let mut conn = pool.connect_to(standby_addr, identity).await.unwrap();
        let mut hello = hello("worker-1", 1);
        if let Message::Hello { heads, .. } = &mut hello {
            heads.lost_active = true;
        }
        say(&mut conn, &hello).await;
        conn
    };

    // Seconds before that, it is told to look for the head in charge.
    let mut conn = comes_to_vote().await;
    match hear_answer(&mut conn).await {
        Some(Message::HelloAck {
            accepted: false,
            reason: Some(reason),
            ..
        }) => assert!(reason.contains("heard from the head in charge"), "{reason}"),
        other => panic!("unexpected: {other:?}"),
    }
    // The standby has lost that head three to four seconds from now: less
    // than one and a quarter after this one comes again.
    stop(head).await;
    tokio::time::sleep(Duration::from_millis(2_850)).await;
    let mut conn = comes_to_vote().await;
    assert!(matches!(
        hear_answer(&mut conn).await,
        Some(Message::HelloAck { accepted: true, .. })
    ));
    // It is asked whether it would vote, and then for its vote.
    let came = Instant::now();
    for asked_for_trial in [true, false] {
        let Some(Message::VoteRequest { term, trial }) = hear(&mut conn).await else {
            panic!("it should have been asked");
        };
        println!("asked after {:?}", came.elapsed());
        assert_eq!((term, trial), (2, asked_for_trial));
        let vote = Message::Vote {
            term,
            granted: true,
            reason: String::new(),
            trial,
        };
        say(&mut conn, &vote).await;
    }
    wait_for(|| async { heads_of(&standby_dir).await?.in_charge.then_some(()) })
        .await
        .expect("the standby should have taken over");
    stop(standby).await;
}

#[tokio::test]
async fn with_no_machine_but_the_two_heads_the_standby_does_not_take_over() {
    // Nobody can tell the standby that the head in charge is gone rather
    // than out of its reach, so it waits.
    let pool = Pool::new(1, 2);
    let head = pool.start_head_with(with_jobs()).await;
    let (standby_dir, standby) = pool.start_standby("head-2", false).await;
    stop(head).await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    let heads = heads_of(&standby_dir).await.unwrap();
    assert!(!heads.in_charge);
    assert!(
        heads.heard_ms_ago.unwrap() > 4_000,
        "{:?}",
        heads.heard_ms_ago
    );
    // And it turns job commands away, towards the head in charge.
    let refused = ipc::list_jobs(&config::uds_socket_path(&standby_dir), false)
        .await
        .unwrap_err()
        .to_string();
    assert!(refused.contains("standby head"), "{refused}");
    stop(standby).await;
}

#[tokio::test]
async fn the_head_in_charge_goes_on_alone_once_a_worker_knows_its_standby_is_gone() {
    let pool = Pool::new(1, 2);
    let head = pool.start_head_with(with_jobs()).await;
    let (_standby_dir, standby) = pool.start_standby("head-2", false).await;
    let worker = pool.start_worker("worker-1").await;
    wait_for(|| async {
        let heads = heads_of(&pool.head_dir()).await?;
        (heads.members_up == 1).then_some(())
    })
    .await
    .expect("the worker should count");

    stop(standby).await;
    // What it is asked waits until the worker knows; then it is done.
    let started = Instant::now();
    let job = pool.submit("echo alone", None).await;
    assert!(started.elapsed() < Duration::from_secs(5));
    pool.job_in(job.number, JobState::Done).await;
    assert_eq!(pool.output(job.number).await, "alone\n");
    let heads = heads_of(&pool.head_dir()).await.unwrap();
    assert!(heads.witnessed);
    assert!(
        !heads
            .heads
            .iter()
            .any(|head| head.name == "head-2" && head.eligible),
        "{heads:?}"
    );
    stop(head).await;
    stop(worker).await;
}

#[tokio::test]
async fn with_two_heads_only_the_head_in_charge_goes_on_without_its_standby() {
    // No worker, so nothing to wait for: the standby could never win a
    // vote without the head in charge.
    let pool = Pool::new(1, 2);
    let head = pool.start_head_with(with_jobs()).await;
    let (_standby_dir, standby) = pool.start_standby("head-2", false).await;
    stop(standby).await;
    let job = pool.submit("echo alone", None).await;
    pool.job_in(job.number, JobState::Done).await;
    // Nor after it restarts, with its standby still gone.
    stop(head).await;
    let head = pool.start_head_with(with_jobs()).await;
    let job = pool.submit("echo again", None).await;
    pool.job_in(job.number, JobState::Done).await;
    assert_eq!(pool.output(job.number).await, "again\n");
    stop(head).await;
}

#[tokio::test]
async fn the_standby_refuses_the_machines_the_head_in_charge_has_shut_out() {
    let pool = Pool::new(1, 2);
    let head = pool.start_head_with(with_jobs()).await;
    let (standby_dir, standby) = pool.start_standby("head-2", false).await;
    let shut_out = Uuid::now_v7();
    revocation::revoke(
        &config::revoked_path(&pool.head_dir()),
        shut_out,
        "worker-9 (revoked 2026-12-20)",
    )
    .unwrap();
    wait_for(|| async {
        let copy = std::fs::read_to_string(config::revoked_path(&standby_dir)).ok()?;
        copy.contains(&shut_out.to_string()).then_some(())
    })
    .await
    .expect("the standby should have the list of revoked machines");
    stop(standby).await;
    stop(head).await;
}

#[tokio::test]
async fn a_worker_joined_before_the_standby_knows_where_it_reaches_the_head_in_charge() {
    // The list holds the addresses the heads gave each other, which need
    // not be the one a worker uses; the one it used is where it looks
    // first, should that head be the one to take over.
    let pool = Pool::new(1, 2);
    let head = pool.start_head_with(with_jobs()).await;
    let (worker_dir, _) = pool.worker_dir("worker-1", 1, 2);
    let worker = pool.restart_worker("worker-1", worker_dir.clone()).await;
    let (_standby_dir, standby) = pool.start_standby("head-2", false).await;
    let reached = wait_for(|| async {
        let heads = HeadState::load(&worker_dir).ok()?;
        heads.reached.get(&pool.head_node_id).cloned()
    })
    .await
    .expect("the worker should have noted where it reached the head");
    assert_eq!(reached, format!("localhost:{}", pool.head_addr.port()));
    stop(standby).await;
    stop(worker).await;
    stop(head).await;
}

#[tokio::test]
async fn a_worker_finds_the_head_in_charge_though_it_knows_only_one_that_was() {
    // Regression test: joined to a cluster with one head, and away while that
    // got a second one, which has taken over since. The one it knows, a standby
    // by now, turned it away and did not say where the other is. Nor was the
    // other found by a worker that was told, and had voted before, in a later
    // term, for a standby that was replaced since: it did not listen.
    let pool = Pool::new(1, 2);
    let head = pool.start_head_with(with_jobs()).await;
    let (standby_dir, standby) = pool.start_standby("head-2", false).await;
    let voter = pool.start_worker("worker-1").await;
    pool.members(1).await;
    pool.in_step("head-2").await;
    stop(head).await;
    wait_long(|| async {
        let heads = heads_of(&standby_dir).await?;
        heads.in_charge.then_some(())
    })
    .await
    .expect("the standby should have taken over");
    let head = tokio::spawn(agent::run_with_limits(pool.head_dir(), with_jobs()));
    wait_long(|| lists_eligible(&standby_dir, "head-1"))
        .await
        .expect("the head that was lost should be the standby now");

    let (new_dir, _) = pool.worker_dir("worker-2", 1, 2);
    assert!(HeadState::load(&new_dir).unwrap().list.is_none());
    let (voted_dir, voted_id) = pool.worker_dir("worker-3", 1, 2);
    let entry = |node_id, addr: String, eligible| clusterd_proto::HeadEntry {
        node_id,
        name: "a head".to_string(),
        addrs: vec![addr],
        eligible,
    };
    let replaced = Uuid::now_v7();
    let state = HeadState {
        term: 9,
        voted_for: Some(replaced),
        list: Some(clusterd_proto::HeadList {
            term: 1,
            version: 1,
            active: pool.head_node_id,
            heads: vec![
                entry(pool.head_node_id, pool.head_addr.to_string(), false),
                entry(replaced, free_addr().to_string(), true),
            ],
            members: vec![voted_id],
        }),
        ..HeadState::load(&voted_dir).unwrap()
    };
    state.save(&voted_dir).unwrap();

    let since = Instant::now();
    let mut agents = vec![voter, head, standby];
    for (dir, there) in [(new_dir, 2), (voted_dir.clone(), 3)] {
        agents.push(tokio::spawn(agent::run_with_limits(dir, with_jobs())));
        wait_long(|| async {
            let heads = heads_of(&standby_dir).await?;
            (heads.members == there && heads.members_up == there).then_some(())
        })
        .await
        .expect("it should be told where the head in charge is, and go there");
        println!("{there} are there after {:?}", since.elapsed());
    }
    let now = HeadState::load(&voted_dir).unwrap();
    assert_eq!((now.term, now.voted_for), (2, None));
    for agent in agents {
        stop(agent).await;
    }
}

#[tokio::test]
async fn a_head_that_was_replaced_while_it_was_away_learns_that_and_keeps_no_worker() {
    // Regression test. While a head was cut off another took over, it was shut
    // out and a third put in its place, which is in charge by now. It is back,
    // takes itself for the head in charge, and knows only the one that is the
    // standby now; and that turned it away without a word on who is. It stayed
    // as it was, with a worker that had been away as well and knew no other.
    let pool = Pool::new(1, 2);
    let (standby_dir, standby_id, standby_addr) = pool.standby_dir("head-2", false);
    let (replaced_dir, replaced_id, replaced_addr) = pool.standby_dir("head-3", false);
    let (worker_dir, worker_id) = pool.worker_dir("worker-1", 1, 2);
    let entry = |node_id, name: &str, addr: SocketAddr| clusterd_proto::HeadEntry {
        node_id,
        name: name.to_string(),
        addrs: vec![addr.to_string()],
        eligible: false,
    };
    let as_it_was = HeadState {
        term: 1,
        list: Some(clusterd_proto::HeadList {
            term: 1,
            version: 3,
            active: replaced_id,
            heads: vec![
                entry(replaced_id, "head-3", replaced_addr),
                entry(standby_id, "head-2", standby_addr),
            ],
            members: vec![worker_id],
        }),
        ..Default::default()
    };
    for dir in [&replaced_dir, &worker_dir] {
        as_it_was.save(dir).unwrap();
    }
    let run = |dir: &PathBuf| tokio::spawn(agent::run_with_limits(dir.clone(), with_jobs()));
    let mut agents = vec![run(&replaced_dir), run(&worker_dir)];
    wait_long(|| async {
        let heads = heads_of(&replaced_dir).await?;
        (heads.in_charge && heads.members_up == 1).then_some(())
    })
    .await
    .expect("the head that was replaced should be in charge as far as it knows");

    let later = HeadState {
        term: 3,
        ..Default::default()
    };
    later.save(&pool.head_dir()).unwrap();
    pool.revoke(replaced_id, "head-3");
    agents.push(pool.start_head_with(with_jobs()).await);
    let own = entry(pool.head_node_id, "head-1", pool.head_addr);
    let standby = entry(standby_id, "head-2", standby_addr);
    let list = ipc::add_head(&pool.socket(), own, standby).await.unwrap();
    assert_eq!(list.term, 3);
    let known = HeadState {
        term: list.term,
        list: Some(list),
        ..Default::default()
    };
    known.save(&standby_dir).unwrap();
    agents.push(run(&standby_dir));
    pool.in_step("head-2").await;
    let since = Instant::now();
    pool.members(1).await;
    println!("the worker is there after {:?}", since.elapsed());
    let heads = heads_of(&replaced_dir).await.unwrap();
    assert!(!heads.in_charge, "{heads:?}");
    for agent in agents {
        stop(agent).await;
    }
}

#[tokio::test]
async fn a_head_that_was_shut_out_is_told_who_is_in_charge_and_what_it_says_counts_for_nothing() {
    // It may be in a later term, all by itself. A head that is one of the
    // cluster, and names one, makes the head in charge step down.
    let pool = Pool::new(1, 2);
    let head = pool.start_head_with(with_jobs()).await;
    let (standby_dir, standby) = pool.start_standby("head-2", false).await;
    let (out_dir, out_id, _) = pool.standby_dir("head-3", false);
    pool.revoke(out_id, "head-3");
    wait_for(|| async {
        let copy = std::fs::read_to_string(config::revoked_path(&standby_dir)).ok()?;
        copy.contains(&out_id.to_string()).then_some(())
    })
    .await
    .expect("the standby should know who is shut out");

    let standby_addr = Config::load(&standby_dir).unwrap().listen_addr.unwrap();
    for addr in [standby_addr, pool.head_addr] {
        let identity = tls::load_node_identity(&out_dir).unwrap();
        let mut conn = pool.connect_to(addr, identity).await.unwrap();
        let mut hello = hello("head-3", 1);
        if let Message::Hello { heads, .. } = &mut hello {
            heads.term = 50;
        }
        say(&mut conn, &hello).await;
        let Some(Message::HeadList(list)) = hear(&mut conn).await else {
            panic!("it should be told who is in charge");
        };
        assert_eq!((list.term, list.active), (1, pool.head_node_id));
        match hear(&mut conn).await {
            Some(Message::HelloAck {
                accepted: false,
                reason: Some(reason),
                ..
            }) => assert!(reason.contains("has been revoked"), "{reason}"),
            other => panic!("unexpected: {other:?}"),
        }
        assert_eq!(term_of(&standby_dir), 1);
    }
    let heads = heads_of(&pool.head_dir()).await.unwrap();
    assert!(heads.in_charge && heads.term == 1, "{heads:?}");
    pool.in_step("head-2").await;
    stop(standby).await;
    stop(head).await;
}

#[tokio::test]
async fn a_worker_that_remembers_a_term_nobody_reached_is_put_right_and_stops_no_head() {
    // Regression test: one worker with a term of 2^63 - 1 in its heads.toml
    // took both heads down, for good: each stepped down on its word, and no
    // later term was left to stand for election in.
    let pool = Pool::new(1, 2);
    let head = pool.start_head_with(with_jobs()).await;
    let (_, standby) = pool.start_standby("head-2", false).await;
    let first = pool.start_worker("worker-1").await;
    let (dir, _) = pool.worker_dir("worker-2", 1, 2);
    let mut second = pool.restart_worker("worker-2", dir.clone()).await;
    pool.members(2).await;
    pool.in_step("head-2").await;
    let mut standby = Some(standby);

    // Far ahead; a little ahead; and what no cluster can have reached —
    // with a standby in step, and with none.
    for (said, with_standby) in [
        (5_000, true),
        (3, true),
        (i64::MAX as u64, true),
        (7, false),
        (5_000, false),
    ] {
        if !with_standby {
            if let Some(standby) = standby.take() {
                stop(standby).await;
            }
        }
        stop(second).await;
        let state = HeadState {
            term: said,
            ..HeadState::load(&dir).unwrap()
        };
        state.save(&dir).unwrap();
        second = pool.restart_worker("worker-2", dir.clone()).await;
        let job = pool.submit("echo $CLUSTERD_JOB", Some("worker-2")).await;
        pool.job_in(job.number, JobState::Done).await;
        let heads = heads_of(&pool.head_dir()).await.unwrap();
        assert!(heads.in_charge, "{said}");
        assert_eq!(heads.term, 1, "{said}");
        assert_eq!(HeadState::load(&dir).unwrap().term, 1, "{said}");
    }
    stop(first).await;
    stop(second).await;
    stop(head).await;
}

#[tokio::test]
async fn a_standby_that_was_shut_out_does_not_keep_the_workers_from_their_head() {
    // Regression test: such a standby still runs. A worker that lost the
    // head in charge went to it, was held for its vote, let go, and went to
    // it again — and never looked for its head, which had long been back.
    let pool = Pool::new(1, 2);
    let head = pool.start_head_with(with_jobs()).await;
    let (standby_dir, standby) = pool.start_standby("head-2", false).await;
    let worker = pool.start_worker("worker-1").await;
    pool.members(1).await;
    pool.in_step("head-2").await;
    let standby_id = tls::load_node_identity(&standby_dir).unwrap().node_id;
    pool.revoke(standby_id, "head-2");
    wait_for(|| async {
        // One head, and a worker that knows it: nothing more to show.
        let (_, heads) = ipc::query_cluster(&pool.socket()).await.ok()?;
        heads.is_none().then_some(())
    })
    .await
    .expect("the standby should be off the list, and the worker know");

    stop(head).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let head = pool.start_head_with(with_jobs()).await;
    let back = Instant::now();
    wait_for(|| async { find(&pool.status().await?, "worker-1")?.up.then_some(()) })
        .await
        .expect("the worker should find its head again");
    println!("back after {:?}", back.elapsed());
    let job = pool.submit("echo here", Some("worker-1")).await;
    pool.job_in(job.number, JobState::Done).await;
    stop(standby).await;
    stop(worker).await;
    stop(head).await;
}

#[tokio::test]
async fn a_standby_that_is_gone_for_good_is_replaced_by_another_which_takes_over() {
    // Regression test: a second standby was refused for as long as the
    // cluster existed, the first having been one once.
    let pool = Pool::new(1, 2);
    let head = pool.start_head_with(with_jobs()).await;
    let (standby_dir, standby) = pool.start_standby("head-2", false).await;
    let worker = pool.start_worker("worker-1").await;
    pool.members(1).await;
    stop(standby).await;
    let refused = pool.add_standby("head-3", false).await.unwrap_err();
    assert!(
        refused.to_string().contains("clusterd node revoke head-2"),
        "{refused}"
    );
    let standby_id = tls::load_node_identity(&standby_dir).unwrap().node_id;
    pool.revoke(standby_id, "head-2");
    wait_for(|| async {
        let (_, heads) = ipc::query_cluster(&pool.socket()).await.ok()?;
        heads.is_none().then_some(())
    })
    .await
    .expect("the standby should be off the list");
    let job = pool.submit("echo before; sleep 1", Some("worker-1")).await;

    let (third_dir, third) = pool.start_standby("head-3", false).await;
    pool.job_in(job.number, JobState::Done).await;
    pool.in_step("head-3").await;
    stop(head).await;
    wait_long(|| async { heads_of(&third_dir).await?.in_charge.then_some(()) })
        .await
        .expect("the new standby should take over");
    let socket = config::uds_socket_path(&third_dir);
    let known = ipc::job(&socket, job.number).await.unwrap();
    assert_eq!(known.state, JobState::Done);
    stop(third).await;
    stop(worker).await;
}

#[tokio::test]
async fn a_standby_told_that_it_is_out_of_step_does_not_take_over_whoever_would_vote_for_it() {
    // Regression test. The head in charge has gone on alone, one of its two
    // workers knowing that the standby is out; that worker is then shut
    // out. The standby, back for a moment, learns that it is out of step,
    // and that one worker counts — one that has not heard, and gave it the
    // majority of the two that are left. It took over without the job.
    let pool = Pool::new(1, 2);
    let head = pool.start_head_with(with_jobs()).await;
    let (standby_dir, standby) = pool.start_standby("head-2", false).await;
    let (first_dir, first_id) = pool.worker_dir("worker-1", 1, 2);
    let first = pool.restart_worker("worker-1", first_dir).await;
    let (second_dir, _) = pool.worker_dir("worker-2", 1, 2);
    let second = pool.restart_worker("worker-2", second_dir.clone()).await;
    pool.members(2).await;
    pool.in_step("head-2").await;

    stop(second).await;
    wait_for(|| async { (!find(&pool.status().await?, "worker-2")?.up).then_some(()) })
        .await
        .unwrap();
    stop(standby).await;
    let job = pool.submit("echo accepted", Some("nowhere")).await;
    assert!(!job.unconfirmed, "one worker is enough to know");
    pool.revoke(first_id, "worker-1");
    wait_for(|| async { (heads_of(&pool.head_dir()).await?.members == 1).then_some(()) })
        .await
        .expect("the list without the worker that was shut out");
    // The standby is back for as long as it takes to be told the list.
    let mut conn = pool.connect(&standby_dir).await.unwrap();
    say(&mut conn, &hello("head-2", 1)).await;
    let list = loop {
        if let Some(Message::ReplicaHeads { list, .. }) = hear(&mut conn).await {
            break list;
        }
    };
    let mut state = HeadState::load(&standby_dir).unwrap();
    assert_eq!(state.take_list(list), Ok(true));
    state.save(&standby_dir).unwrap();
    drop(conn);
    stop(head).await;

    let standby = tokio::spawn(agent::run_with_limits(standby_dir.clone(), with_jobs()));
    let second = tokio::spawn(agent::run_with_limits(second_dir, with_jobs()));
    tokio::time::sleep(Duration::from_secs(7)).await;
    assert!(!heads_of(&standby_dir).await.unwrap().in_charge);

    // The head is back, with everything it accepted, and so is its worker.
    let head = pool.start_head_with(with_jobs()).await;
    assert_eq!(pool.job(job.number).await.state, JobState::Queued);
    wait_for(|| async { find(&pool.status().await?, "worker-2")?.up.then_some(()) })
        .await
        .expect("the worker should find its head again");
    assert!(heads_of(&pool.head_dir()).await.unwrap().in_charge);
    for agent in [head, standby, first, second] {
        stop(agent).await;
    }
}

#[tokio::test]
async fn a_standby_that_falls_silent_holds_the_head_in_charge_up_for_seconds_only() {
    // A head that takes 30 s to give up on a silent machine, and a standby
    // driven by hand: it catches up, may take over, and then acknowledges
    // nothing more, its connection still open.
    let pool = Pool::new(1, 30);
    let head = pool.start_head_with(with_jobs()).await;
    let (standby_dir, standby_id, standby_addr) = pool.standby_dir("head-2", false);
    let own = clusterd_proto::HeadEntry {
        node_id: pool.head_node_id,
        name: "head-1".to_string(),
        addrs: vec![pool.head_addr.to_string()],
        eligible: false,
    };
    let entry = clusterd_proto::HeadEntry {
        node_id: standby_id,
        name: "head-2".to_string(),
        addrs: vec![standby_addr.to_string()],
        eligible: false,
    };
    ipc::add_head(&pool.socket(), own, entry).await.unwrap();

    let mut conn = pool.connect(&standby_dir).await.unwrap();
    say(&mut conn, &hello("head-2", 1)).await;
    match hear_answer(&mut conn).await {
        Some(Message::HelloAck { accepted: true, .. }) => {}
        other => panic!("expected to be let in, got {other:?}"),
    }
    say(
        &mut conn,
        &Message::ReplicaHave {
            files: vec![],
            done: true,
        },
    )
    .await;
    let head_dir = pool.head_dir();
    let deadline = Instant::now() + PATIENCE;
    while lists_eligible(&head_dir, "head-2").await.is_none() {
        assert!(Instant::now() < deadline, "the standby should catch up");
        let frame = tokio::time::timeout(Duration::from_millis(100), conn.next()).await;
        let Ok(Some(Ok(frame))) = frame else { continue };
        let seq = match Message::decode(&frame).unwrap().unwrap() {
            Message::ReplicaSnapshot { seq, .. }
            | Message::ReplicaHeads { seq, .. }
            | Message::ReplicaRow { seq, .. }
            | Message::ReplicaForget { seq, .. }
            | Message::ReplicaRevoked { seq, .. } => seq,
            _ => continue,
        };
        say(&mut conn, &Message::ReplicaAck { seq }).await;
    }

    // From here on it hears nothing and says nothing. What the head in
    // charge is asked waits for it — but not for the 30 s it would take
    // to give up on it as on any silent machine.
    let started = Instant::now();
    let job = pool.submit("echo after", None).await;
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_secs(4) && waited < Duration::from_secs(10),
        "waited {waited:?}"
    );
    pool.job_in(job.number, JobState::Done).await;
    let heads = heads_of(&head_dir).await.unwrap();
    assert!(
        !heads.heads.iter().any(|h| h.name == "head-2" && h.eligible),
        "{heads:?}"
    );
    drop(conn);
    stop(head).await;
}

#[tokio::test]
async fn a_standby_whose_disk_is_busy_is_slow_and_stays_the_standby() {
    // Regression test: the standby wrote its copy between two heartbeats.
    // With its disk busy it could be neither heard nor told from one that
    // is gone.
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let standby_dir = pool.add_standby("head-2", false).await.unwrap();
    let slow_disk = SlowDisk::for_tests();
    let limits = Limits {
        slow_disk,
        ..with_jobs()
    };
    let standby = tokio::spawn(agent::run_with_limits(standby_dir.clone(), limits));
    wait_for(|| lists_eligible(&standby_dir, "head-2"))
        .await
        .expect("the standby should know that it is in step");

    // Each write takes longer than a standby may say nothing, and longer
    // than a machine may before it is taken for down.
    slow_disk.delay(Duration::from_secs(6));
    let head_dir = pool.head_dir();
    let watched = async {
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(lists_eligible(&head_dir, "head-2").await.is_some());
            assert!(find(&pool.status().await.unwrap(), "head-2").unwrap().up);
        }
    };
    let started = Instant::now();
    let job = tokio::select! {
        job = pool.submit("echo noted", None) => job,
        () = watched => unreachable!(),
    };
    let waited = started.elapsed();
    assert!(waited >= Duration::from_secs(5), "only {waited:?}");
    slow_disk.delay(Duration::ZERO);
    pool.job_in(job.number, JobState::Done).await;
    assert!(lists_eligible(&head_dir, "head-2").await.is_some());
    stop(standby).await;
    stop(head).await;
}

/// A cluster runs one short job after the other. When is a standby that joins in
/// step, if the disk of the head in charge takes this long over each write, and
/// its own this long?
async fn a_standby_joins_a_busy_cluster(of_head: Duration, of_standby: Duration) {
    let pool = Pool::new(1, 3);
    let [of_first, of_second] = [SlowDisk::for_tests(), SlowDisk::for_tests()];
    let with_disk = |slow_disk| Limits {
        slow_disk,
        ..with_jobs()
    };
    let head = pool.start_head_with(with_disk(of_first)).await;
    let worker = pool.start_worker("worker-1").await;
    let submits: Vec<_> = (0..3)
        .map(|_| {
            let socket = pool.socket();
            tokio::spawn(async move {
                loop {
                    let _ = ipc::submit(&socket, job_request("true", None)).await;
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
        })
        .collect();
    let standby_dir = pool.add_standby("head-2", false).await.unwrap();
    of_first.delay(of_head);
    of_second.delay(of_standby);
    let began = Instant::now();
    let standby = agent::run_with_limits(standby_dir, with_disk(of_second));
    let standby = tokio::spawn(standby);
    pool.in_step("head-2").await;
    let took = began.elapsed();
    let (jobs, _) = ipc::list_jobs(&pool.socket(), true).await.unwrap();
    println!("in step after {took:?}, with {} jobs", jobs.len());
    for submits in submits {
        submits.abort();
    }
    of_first.delay(Duration::ZERO);
    of_second.delay(Duration::ZERO);
    for agent in [standby, worker, head] {
        stop(agent).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standby_whose_disk_is_busy_catches_up_though_there_is_always_more() {
    // Regression test: there had to be a moment with nothing on its way to it,
    // and no more than 64 changes went with one write. It was never in step,
    // and would not have taken over.
    a_standby_joins_a_busy_cluster(Duration::ZERO, Duration::from_secs(1)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standby_catches_up_with_a_head_whose_disk_is_busy() {
    // Regression test: what it had written down was heard in its turn, after
    // all that was said about jobs before, and each of that waited for the
    // disk of the head.
    a_standby_joins_a_busy_cluster(Duration::from_secs(1), Duration::ZERO).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standby_is_in_step_though_a_job_prints_more_than_its_disk_takes() {
    // Regression test: it had to have what a job had printed so far, which was
    // always more, and there was never a standby that could take over. What
    // the machine that runs the job has still, a new head gets from there.
    let pool = Pool::new(1, 2);
    let head = pool.start_head_with(with_jobs()).await;
    let (worker_dir, _) = pool.worker_dir("worker-1", 1, 2);
    let worker = pool.restart_worker("worker-1", worker_dir).await;
    let feeder = "i=1; while :; do seq -f %.0f $i $((i+29999)); i=$((i+30000)); sleep 0.05; done";
    let feeder = pool.submit(feeder, Some("worker-1")).await.number;
    pool.job_in(feeder, JobState::Running).await;
    let standby_dir = pool.add_standby("head-2", false).await.unwrap();
    let slow_disk = SlowDisk::for_tests();
    let limits = Limits {
        slow_disk,
        ..with_jobs()
    };
    slow_disk.delay(Duration::from_millis(700));
    let began = Instant::now();
    let standby = tokio::spawn(agent::run_with_limits(standby_dir.clone(), limits));
    pool.in_step("head-2").await;
    pool.members(1).await;
    let printed = pool.job(feeder).await.output_bytes;
    println!(
        "in step after {:?}, with {printed} bytes printed",
        began.elapsed()
    );

    stop(head).await;
    wait_long(|| async {
        let heads = heads_of(&standby_dir).await?;
        heads.in_charge.then_some(())
    })
    .await
    .expect("the standby should have taken over");
    slow_disk.delay(Duration::ZERO);
    let socket = config::uds_socket_path(&standby_dir);
    let is_back = || async { ipc::job(&socket, feeder).await.ok()?.node_up.then_some(()) };
    wait_for(is_back).await.expect("the worker should be back");
    ipc::cancel(&socket, feeder).await.unwrap();
    let ended = wait_long(|| async {
        let job = ipc::job(&socket, feeder).await.ok()?;
        job.state.is_over().then_some(job)
    })
    .await
    .expect("the job should end");
    assert!(ended.output_bytes > printed);
    // Every number is there, to where it was stopped.
    let mut output = Vec::new();
    ipc::logs(&socket, feeder, false, ipc::Seen::default(), |piece| {
        output.extend_from_slice(piece.data);
        Ok(())
    })
    .await
    .unwrap();
    let output = String::from_utf8(output).unwrap();
    let whole = output
        .lines()
        .zip(1..)
        .take_while(|(line, n)| *line == n.to_string());
    let (whole, lines) = (whole.count(), output.lines().count());
    assert!(
        whole + 1 >= lines,
        "{whole} of {lines} lines, then something else"
    );
    stop(standby).await;
    stop(worker).await;
}

#[tokio::test]
async fn a_standby_renews_its_own_certificate_and_stays_the_standby() {
    // Regression test: a month after it had joined, the standby asked the
    // head in charge for a new certificate, like a worker, and was given a
    // worker's. With that it was no head to anyone any more.
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let standby_dir = pool.add_standby("head-2", false).await.unwrap();
    let node_id = tls::load_node_identity(&standby_dir).unwrap().node_id;

    // Nor is it given one if it asks.
    let mut conn = pool.connect(&standby_dir).await.unwrap();
    say(&mut conn, &hello("head-2", 1)).await;
    let (_, public_key) = identity::generate_key().unwrap();
    say(&mut conn, &Message::CertRenewRequest { public_key }).await;
    let reason = loop {
        match hear(&mut conn).await {
            Some(Message::CertRenewRefused { reason }) => break reason,
            Some(Message::CertRenewed { .. }) | None => panic!("it should be refused"),
            Some(_) => {}
        }
    };
    assert!(reason.contains("itself"), "{reason}");
    drop(conn);

    // One of ninety days that falls due in four seconds.
    let day = Duration::from_secs(86_400);
    let not_before = SystemTime::now() + Duration::from_secs(4) - 30 * day;
    let falls_due = Validity {
        not_before,
        not_after: not_before + 90 * day,
    };
    let pair = identity::issue_node_cert(&pool.ca, "head-2", node_id, CertRole::Head, falls_due);
    pool.write_pem(&standby_dir, &pair.unwrap());
    let standby = tokio::spawn(agent::run_with_limits(standby_dir.clone(), with_jobs()));
    pool.in_step("head-2").await;
    assert_eq!(
        validity_on_disk(&standby_dir).days_left(SystemTime::now()),
        60,
        "not due yet"
    );

    // The head in charge comes to see it with one that is good for the whole
    // ninety days: a head's, and the standby is in step.
    let head_dir = pool.head_dir();
    wait_for(|| async {
        let statuses = pool.status().await?;
        let there = find(&statuses, "head-2").filter(|status| status.up)?;
        assert_eq!(there.node_id, node_id);
        (there.cert_days_left >= 89).then_some(())?;
        lists_eligible(&head_dir, "head-2").await
    })
    .await
    .expect("the standby should renew its certificate and go on");
    let certificate = tls::load_cert(&config::node_cert_path(&standby_dir)).unwrap();
    assert!(identity::cert_info(&certificate).unwrap().is_head);
    stop(standby).await;
    stop(head).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_head_whose_disk_is_busy_answers_whoever_connects() {
    // Regression test: a connection was not served before the job manager had
    // heard of it, which waits for the disk of the head. A machine that lost
    // its connection meanwhile had no answer on the next one either, took the
    // head for lost, and voted for the standby.
    let pool = Pool::new(1, 3);
    let slow_disk = SlowDisk::for_tests();
    let limits = Limits {
        slow_disk,
        ..with_jobs()
    };
    let head = pool.start_head_with(limits).await;
    let (certs, _) = pool.worker_certs("worker-1");
    slow_disk.delay(Duration::from_millis(700));
    let submitting: Vec<_> = (0..6)
        .map(|_| {
            let socket = pool.socket();
            tokio::spawn(async move { ipc::submit(&socket, job_request("true", None)).await })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(300)).await;

    let began = Instant::now();
    let mut conn = pool.join(&certs, "worker-1").await;
    say(&mut conn, &heartbeat()).await;
    assert_eq!(hear(&mut conn).await, Some(Message::HeartbeatAck));
    let took = began.elapsed();
    let written = submitting.iter().filter(|job| job.is_finished()).count();
    assert!(took < Duration::from_millis(1500), "it took {took:?}");
    assert!(written < 6, "the disk was to be busy");

    // What it is told of jobs comes once the head is through with that.
    slow_disk.delay(Duration::ZERO);
    for job in submitting {
        job.await.unwrap().unwrap();
    }
    drop(conn);
    stop(head).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_head_that_has_no_room_for_what_it_is_told_says_that_it_is_there() {
    // Regression test: with its disk busy for a while and a great deal to
    // say, a machine waited for room in the queue of the job manager, heard
    // nothing, and left.
    let pool = Pool::new(1, 2);
    let slow_disk = SlowDisk::for_tests();
    let limits = Limits {
        slow_disk,
        ..with_jobs()
    };
    let head = pool.start_head_with(limits).await;
    let (certs, _) = pool.worker_certs("worker-1");
    let mut conn = pool.join(&certs, "worker-1").await;
    slow_disk.delay(Duration::from_secs(60));
    let submitting = {
        let socket = pool.socket();
        tokio::spawn(async move { ipc::submit(&socket, job_request("true", None)).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    for _ in 0..2_000 {
        let ended = Message::JobStarted {
            job_id: Uuid::now_v7(),
            cwd: "/".to_string(),
            limits_enforced: false,
        };
        conn.feed(unchecked(&ended)).await.unwrap();
    }
    say(&mut conn, &heartbeat()).await;

    // Without having been asked, for longer than a machine waits for it.
    let began = Instant::now();
    let mut last = began;
    while began.elapsed() < Duration::from_secs(4) {
        assert_eq!(hear(&mut conn).await, Some(Message::HeartbeatAck));
        let silence = last.elapsed();
        assert!(silence < Duration::from_millis(1500), "{silence:?}");
        last = Instant::now();
    }
    assert!(!submitting.is_finished());

    // It goes on where it was. (These are jobs that it is to stop.)
    slow_disk.delay(Duration::ZERO);
    submitting.await.unwrap().unwrap();
    let mut told = 0;
    while told < 2_000 {
        match hear(&mut conn).await {
            Some(Message::JobCancel { .. }) => told += 1,
            Some(Message::HeartbeatAck) => {}
            other => panic!("{other:?}"),
        }
    }
    drop(conn);
    stop(head).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_worker_whose_disk_is_busy_goes_on_saying_that_it_is_alive() {
    // Regression test: a worker wrote down the jobs it was given, and what it
    // was told of the heads, between two heartbeats. When that took longer
    // than a head waits, it was taken for down, and lost its jobs.
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let (worker_dir, _) = pool.worker_dir("worker-1", 1, 3);
    let slow_disk = SlowDisk::for_tests();
    let limits = Limits {
        slow_disk,
        ..with_jobs()
    };
    let worker = tokio::spawn(agent::run_with_limits(worker_dir.clone(), limits));
    let up = || async { find(&pool.status().await?, "worker-1")?.up.then_some(()) };
    wait_for(up).await.expect("worker-1 should join");

    // Each write takes longer than a machine may say nothing.
    slow_disk.delay(Duration::from_millis(3300));
    let job = pool.submit("echo hello", Some("worker-1")).await;
    pool.add_standby("head-2", false).await.unwrap();
    let watched = async {
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(up().await.is_some(), "it was taken for down");
        }
    };
    let written = async {
        pool.job_in(job.number, JobState::Done).await;
        let knows_both = || async {
            let known = HeadState::load(&worker_dir).ok()?;
            known.several_heads().then_some(())
        };
        wait_for(knows_both)
            .await
            .expect("the worker should know of both heads");
    };
    tokio::select! {
        () = written => {}
        () = watched => unreachable!(),
    }
    stop(worker).await;
    stop(head).await;
}

/// Puts a pipe in place of the file at `path`: reading it hangs, as on a disk
/// that is not there any more. After `time`, or once what this returns is
/// told to or dropped, the file is there again, with `text` in it, and that is
/// what whoever is reading it gets.
fn hangs_when_read(path: PathBuf, time: Duration, text: String) -> std::sync::mpsc::Sender<()> {
    let pipe = path.with_extension("pipe");
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());
    std::fs::rename(&pipe, &path).unwrap();
    let (answer, asked) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = asked.recv_timeout(time);
        let file = path.with_extension("file");
        std::fs::write(&file, &text).unwrap();
        // Returns once somebody reads it, if nobody did yet.
        let pipe = std::fs::OpenOptions::new().write(true).open(&path);
        std::fs::rename(&file, &path).unwrap();
        std::io::Write::write_all(&mut pipe.unwrap(), text.as_bytes()).unwrap();
    });
    answer
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_head_that_cannot_read_its_list_of_revoked_nodes_serves_the_others() {
    // Regression test: the head read the list again every second between
    // two answers, and whatever a node said was checked against it. While
    // the disk took its time over that, no node had an answer.
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let (worker_dir, worker_id) = pool.worker_dir("worker-1", 1, 3);
    let worker = tokio::spawn(agent::run_with_limits(worker_dir, with_jobs()));
    let worker_1 = || async { Some(find(&pool.status().await?, "worker-1")?.up) };
    wait_for(worker_1).await.expect("worker-1 should join");

    let list = config::revoked_path(&pool.head_dir());
    let answers = hangs_when_read(list, Duration::from_secs(20), format!("{worker_id}\n"));
    let begun = Instant::now();
    // Longer than a node may say nothing, and longer than it waits for an
    // answer.
    while begun.elapsed() < Duration::from_secs(5) {
        let asked = Instant::now();
        assert_eq!(worker_1().await, Some(true));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let took = asked.elapsed();
        assert!(
            took < Duration::from_secs(2),
            "nothing went on for {took:?}"
        );
    }
    let job = pool.submit("echo hello", Some("worker-1")).await;
    pool.job_in(job.number, JobState::Done).await;
    // Nor does one that joins now wait for it.
    let (late_dir, _) = pool.worker_dir("worker-2", 1, 3);
    let asked = Instant::now();
    agent::check_head(&late_dir, Duration::from_secs(10))
        .await
        .unwrap();
    let took = asked.elapsed();
    assert!(took < Duration::from_secs(2), "it took {took:?}");

    // What the list says counts once it has been read.
    drop(answers);
    let gone = || async { worker_1().await.is_none().then_some(()) };
    wait_for(gone).await.expect("it is revoked now");
    stop(worker).await;
    stop(head).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_standby_that_cannot_read_its_list_of_revoked_nodes_answers_the_others() {
    // Regression test: it read the list for each node that came to it, and
    // kept everybody waiting meanwhile. Those are the nodes whose votes it
    // needs.
    let pool = Pool::new(1, 3);
    let head = pool.start_head().await;
    let (standby_dir, standby) = pool.start_standby("head-2", false).await;
    pool.in_step("head-2").await;
    let addr = Config::load(&standby_dir)
        .unwrap()
        .listen_addr
        .unwrap()
        .to_string();
    let list = config::revoked_path(&standby_dir);
    let answers = hangs_when_read(list, Duration::from_secs(20), String::new());
    for _ in 0..3 {
        let asked = Instant::now();
        agent::check_peer(&pool.head_dir(), &addr, Duration::from_secs(10))
            .await
            .unwrap();
        let took = asked.elapsed();
        assert!(took < Duration::from_secs(2), "it took {took:?}");
    }
    drop(answers);
    stop(standby).await;
    stop(head).await;
}

#[tokio::test]
async fn a_node_that_cannot_read_its_certificate_keeps_nothing_else_waiting() {
    // Regression test: an agent read its certificate, each time it connected
    // to a head, between everything else that it does.
    let pool = Pool::new(1, 3);
    let (worker_dir, _) = pool.worker_dir("worker-1", 1, 3);
    let file = config::node_cert_path(&worker_dir);
    let text = std::fs::read_to_string(&file).unwrap();
    let answers = hangs_when_read(file, Duration::from_secs(10), text);
    let asked = Instant::now();
    let tried = agent::check_head(&worker_dir, Duration::from_secs(1)).await;
    let took = asked.elapsed();
    assert!(
        matches!(tried, Err(Error::HandshakeTimeout(_))),
        "{tried:?}"
    );
    assert!(
        took < Duration::from_secs(5),
        "nothing went on for {took:?}"
    );
    drop(answers);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_worker_whose_disk_hangs_leaves_the_cluster_until_it_does_not() {
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let (worker_dir, _) = pool.worker_dir("worker-1", 1, 3);
    let slow_disk = SlowDisk::for_tests();
    let limits = Limits {
        slow_disk,
        disk_patience: Duration::from_secs(1),
        ..with_jobs()
    };
    let worker = tokio::spawn(agent::run_with_limits(worker_dir, limits));
    let up = || async { Some(find(&pool.status().await?, "worker-1")?.up) };
    let is_up = || async { up().await?.then_some(()) };
    let is_down = || async { (!up().await?).then_some(()) };
    wait_for(is_up).await.expect("worker-1 should join");

    // It answers every heartbeat, and would for ever; but what it is given
    // does not start.
    slow_disk.delay(Duration::from_secs(8));
    let given = Instant::now();
    let job = pool.submit("echo hello", Some("worker-1")).await;
    wait_for(is_down).await.expect("it should be down");
    let after = given.elapsed();
    assert!(after < Duration::from_secs(8), "only after {after:?}");
    assert_eq!(pool.job(job.number).await.state, JobState::Starting);

    // Once the disk answers, it is back, with that job.
    pool.job_in(job.number, JobState::Done).await;
    wait_for(is_up).await.expect("it should be back");
    stop(worker).await;
    stop(head).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_in_charge_whose_disk_hangs_is_taken_over_from() {
    let pool = Pool::new(1, 2);
    let slow_disk = SlowDisk::for_tests();
    let limits = Limits {
        slow_disk,
        disk_patience: Duration::from_secs(1),
        ..with_jobs()
    };
    let head = pool.start_head_with(limits).await;
    let worker = pool.start_worker("worker-1").await;
    let (standby_dir, standby) = pool.start_standby("head-2", false).await;
    pool.members(1).await;
    pool.in_step("head-2").await;
    let first = pool.submit("echo before", Some("worker-1")).await;
    pool.job_in(first.number, JobState::Done).await;

    // Heartbeats need no disk, and it goes on answering them; but the next
    // job that someone submits is never written down.
    slow_disk.delay(Duration::from_secs(14));
    let hung_at = Instant::now();
    let submitting = tokio::spawn({
        let socket = pool.socket();
        async move { ipc::submit(&socket, job_request("echo during", None)).await }
    });
    let taken_over = wait_long(|| async {
        let heads = heads_of(&standby_dir).await?;
        heads.in_charge.then(|| hung_at.elapsed())
    })
    .await
    .expect("the standby should have taken over");
    assert!(taken_over < Duration::from_secs(12), "took {taken_over:?}");
    let socket = config::uds_socket_path(&standby_dir);
    let request = job_request("echo after", Some("worker-1"));
    let after = ipc::submit(&socket, request).await.unwrap();
    wait_long(|| async {
        let job = ipc::job(&socket, after.number).await.ok()?;
        (job.state == JobState::Done).then_some(())
    })
    .await
    .expect("the new head should run jobs");

    // Once its disk answers, the old head finds out, and is the standby.
    slow_disk.delay(Duration::ZERO);
    wait_long(|| lists_eligible(&standby_dir, "head-1"))
        .await
        .expect("the old head should catch up as the standby");
    assert!(!heads_of(&pool.head_dir()).await.unwrap().in_charge);
    submitting.abort();
    println!("taken over in {taken_over:?}");
    stop(head).await;
    stop(standby).await;
    stop(worker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_that_began_to_hang_while_its_worker_was_away_is_taken_over_from() {
    // Regression test: whether a standby could take over was looked up in what
    // the job manager had last seen, before it began to wait for the disk.
    // With a worker away at that moment, the head never stopped answering,
    // though nothing it was asked to do was ever done.
    let pool = Pool::new(1, 2);
    let slow_disk = SlowDisk::for_tests();
    let limits = Limits {
        slow_disk,
        disk_patience: Duration::from_secs(1),
        ..with_jobs()
    };
    let head = pool.start_head_with(limits).await;
    let (worker_dir, _) = pool.worker_dir("worker-1", 1, 2);
    let worker = pool.restart_worker("worker-1", worker_dir.clone()).await;
    let standby_dir = pool.add_standby("head-2", false).await.unwrap();
    let its_disk = SlowDisk::for_tests();
    let limits = Limits {
        slow_disk: its_disk,
        ..with_jobs()
    };
    let standby = tokio::spawn(agent::run_with_limits(standby_dir.clone(), limits));
    pool.members(1).await;
    pool.in_step("head-2").await;

    stop(worker).await;
    let head_dir = pool.head_dir();
    let is_away = || async { (heads_of(&head_dir).await?.members_up == 0).then_some(()) };
    wait_for(is_away).await.expect("the head should notice");
    slow_disk.delay(Duration::from_secs(60));
    let submitting = tokio::spawn({
        let socket = pool.socket();
        async move { ipc::submit(&socket, job_request("echo during", None)).await }
    });
    // For as long as nobody could take over it answers, for what that is
    // worth.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let asked = pool.status().await.unwrap();
    assert!(find(&asked, "head-2").unwrap().up, "{asked:?}");
    assert_eq!(heads_of(&head_dir).await.unwrap().disk_trouble, "");

    its_disk.delay(Duration::from_secs(1));
    let back_at = Instant::now();
    let worker = tokio::spawn(agent::run_with_limits(worker_dir, with_jobs()));
    // It then says to whoever comes why it is of no use, and lets nobody in:
    // a machine would wait there, and be missing from the vote.
    let (certs, _) = pool.worker_certs("worker-2");
    let refused = wait_for(|| async {
        let mut conn = pool.connect(&certs).await.unwrap();
        say(&mut conn, &hello("worker-2", 1)).await;
        match hear_answer(&mut conn).await {
            Some(Message::HelloAck { reason, .. }) => reason,
            other => panic!("{other:?}"),
        }
    });
    let refused = refused.await.expect("it should let nobody in");
    assert!(refused.contains("answers nobody for now"), "{refused}");
    // Nor does it once the worker has left it, and nobody is there any more
    // who would vote for the standby, which is still writing.
    let taken_over = wait_long(|| async {
        if let Ok(mut conn) = pool.connect(&certs).await {
            let _ = conn.send(unchecked(&hello("worker-2", 1))).await;
            let answer = hear_answer(&mut conn).await;
            let let_in = matches!(&answer, Some(Message::HelloAck { accepted: true, .. }));
            assert!(!let_in, "{:?} after the worker was back", back_at.elapsed());
        }
        let heads = heads_of(&standby_dir).await?;
        heads.in_charge.then(|| back_at.elapsed())
    })
    .await
    .expect("the standby should have taken over");
    assert!(taken_over < Duration::from_secs(15), "took {taken_over:?}");

    for disk in [slow_disk, its_disk] {
        disk.delay(Duration::ZERO);
    }
    submitting.abort();
    println!("taken over in {taken_over:?}");
    for agent in [head, standby, worker] {
        stop(agent).await;
    }
}

/// A head, its standby and a worker; then the head is lost, and each write of
/// the other two takes them `worker_waits` and `standby_waits`. Returns after
/// how long the standby has taken over.
async fn taken_over_with_busy_disks(
    worker_waits: Duration,
    standby_waits: Duration,
    voter_hold: Duration,
) -> Duration {
    let pool = Pool::new(1, 2);
    let head = pool.start_head_with(with_jobs()).await;
    let (of_worker, of_standby) = (SlowDisk::for_tests(), SlowDisk::for_tests());
    let limits = |slow_disk| Limits {
        slow_disk,
        voter_hold,
        ..with_jobs()
    };
    let (worker_dir, _) = pool.worker_dir("worker-1", 1, 2);
    let worker = tokio::spawn(agent::run_with_limits(worker_dir, limits(of_worker)));
    let standby_dir = pool.add_standby("head-2", false).await.unwrap();
    let standby = agent::run_with_limits(standby_dir.clone(), limits(of_standby));
    let standby = tokio::spawn(standby);
    pool.in_step("head-2").await;
    pool.members(1).await;
    // Both have on disk by now that they may take over, and who may.
    wait_for(|| lists_eligible(&standby_dir, "head-2"))
        .await
        .expect("the standby should know");
    tokio::time::sleep(Duration::from_millis(500)).await;

    of_worker.delay(worker_waits);
    of_standby.delay(standby_waits);
    stop(head).await;
    let lost_at = Instant::now();
    let taken_over = wait_long(|| async {
        let heads = heads_of(&standby_dir).await?;
        heads.in_charge.then(|| lost_at.elapsed())
    })
    .await
    .expect("the standby should have taken over");
    of_worker.delay(Duration::ZERO);
    of_standby.delay(Duration::ZERO);
    stop(worker).await;
    stop(standby).await;
    println!("taken over in {taken_over:?}");
    taken_over
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_worker_whose_disk_is_busy_has_a_vote() {
    // Regression test: votes were waited for for two seconds. One that took
    // longer to write down was too late, and so was the next, in the next
    // term: there was no head for as long as that disk was busy. Nor is that
    // worker let go meanwhile, for having been there a while.
    let hold = Duration::from_secs(1);
    let took = taken_over_with_busy_disks(Duration::from_secs(3), Duration::ZERO, hold);
    let took = took.await;
    assert!(took < Duration::from_secs(20), "took {took:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standby_whose_disk_is_busy_takes_over() {
    // With enough votes, it is a while before it has that on disk.
    let hold = Duration::from_secs(1);
    let took = taken_over_with_busy_disks(Duration::ZERO, Duration::from_secs(2), hold);
    let took = took.await;
    assert!(took < Duration::from_secs(20), "took {took:?}");
}

/// Two heads and two workers: for the standby to take over, both workers have
/// to vote for it.
struct TwoAndTwo {
    pool: Pool,
    head: Option<JoinHandle<Result<Restart, Error>>>,
    /// The directory of the standby, and what its disk is like.
    standby_dir: PathBuf,
    of_standby: SlowDisk,
    standby: Option<JoinHandle<Result<Restart, Error>>>,
    /// The directory of `worker-1`, and what its disk is like.
    first_dir: PathBuf,
    of_first: SlowDisk,
    first: Option<JoinHandle<Result<Restart, Error>>>,
    second_dir: PathBuf,
    second: JoinHandle<Result<Restart, Error>>,
}

/// The term the machine with this data directory has on disk.
fn term_of(dir: &Path) -> u64 {
    HeadState::load(dir).unwrap().term
}

/// Has the disk refuse what the machine with this data directory is to write
/// down of the heads, or take it again. Its `heads.toml` is not written in
/// place while it has a second name; and with a directory where its successor
/// is written first, it is not replaced either.
fn refuses_to_note_heads(dir: &Path, refuses: bool) {
    let (heads, second_name) = (dir.join("heads.toml"), dir.join("heads.toml.link"));
    let successor = dir.join("heads.toml.tmp");
    if refuses {
        // One may be written there at the moment.
        let began = Instant::now();
        while let Err(e) = std::fs::create_dir(&successor) {
            assert!(began.elapsed() < Duration::from_secs(5), "{e}");
        }
        if heads.exists() {
            std::fs::hard_link(heads, second_name).unwrap();
        }
    } else {
        std::fs::remove_dir(successor).unwrap();
        let _ = std::fs::remove_file(second_name);
    }
}

impl TwoAndTwo {
    async fn start() -> Self {
        let pool = Pool::new(1, 2);
        let head = pool.start_head_with(with_jobs()).await;
        let of_first = SlowDisk::for_tests();
        let limits = Limits {
            slow_disk: of_first,
            ..with_jobs()
        };
        let (first_dir, _) = pool.worker_dir("worker-1", 1, 3);
        let first = tokio::spawn(agent::run_with_limits(first_dir.clone(), limits));
        let (second_dir, _) = pool.worker_dir("worker-2", 1, 3);
        let second = pool.restart_worker("worker-2", second_dir.clone()).await;
        let standby_dir = pool.add_standby("head-2", false).await.unwrap();
        let mut all = Self {
            pool,
            head: Some(head),
            standby_dir,
            of_standby: SlowDisk::for_tests(),
            standby: None,
            first_dir,
            of_first,
            first: Some(first),
            second_dir,
            second,
        };
        all.standby_is_back();
        all.in_order().await;
        all
    }

    fn standby_is_back(&mut self) {
        let limits = Limits {
            slow_disk: self.of_standby,
            ..with_jobs()
        };
        let agent = agent::run_with_limits(self.standby_dir.clone(), limits);
        self.standby = Some(tokio::spawn(agent));
    }

    /// Waits until every machine is there and knows that the standby may
    /// take over.
    async fn in_order(&self) {
        self.pool.members(2).await;
        self.pool.in_step("head-2").await;
        wait_for(|| lists_eligible(&self.standby_dir, "head-2"))
            .await
            .expect("the standby should know");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    /// The head in charge goes.
    async fn head_goes(&mut self) {
        stop(self.head.take().unwrap()).await;
    }

    /// So does the standby.
    async fn standby_goes(&mut self) {
        stop(self.standby.take().unwrap()).await;
    }

    /// `worker-1` goes as it writes down its vote, and never gives it.
    async fn first_goes_before_its_vote(&mut self) {
        let first = self.first.take().unwrap();
        first.abort();
        self.of_first.delay(Duration::ZERO);
        let _ = first.await;
    }

    /// The head in charge goes, and both workers vote for the standby: its
    /// disk refuses to take down that it has won.
    async fn standby_wins_and_cannot_say_so(&mut self) {
        self.of_first.delay(Duration::from_secs(1));
        self.head_goes().await;
        self.second_has_voted().await;
        refuses_to_note_heads(&self.standby_dir, true);
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(term_of(&self.first_dir), 2);
        self.standby_waits().await;
        self.of_first.delay(Duration::ZERO);
    }

    /// Waits until `worker-2` has voted for the standby, which has not won.
    async fn second_has_voted(&self) {
        wait_long(|| async { (term_of(&self.second_dir) == 2).then_some(()) })
            .await
            .expect("worker-2 should have voted");
        self.standby_waits().await;
    }

    /// The standby is not in charge, and not in a new term.
    async fn standby_waits(&self) {
        let said = heads_of(&self.standby_dir).await.unwrap();
        assert_eq!((said.term, said.in_charge), (1, false));
    }

    /// Starts the head in charge again. It is to be in charge as it was
    /// before, at once and for good, with a worker that has run a job
    /// `within` this time.
    async fn head_is_back(&mut self, within: Duration) -> u64 {
        let pool = &self.pool;
        let back_at = Instant::now();
        self.head = Some(pool.start_head_with(with_jobs()).await);
        wait_for(|| async {
            let all = pool.status().await?;
            (find(&all, "worker-2")?.up && term_of(&self.second_dir) == 1).then_some(())
        })
        .await
        .expect("worker-2 should be back, and go by the term of its head");
        let there = back_at.elapsed();
        let job = pool.submit("echo here", Some("worker-2")).await;
        pool.job_in(job.number, JobState::Done).await;
        let acted = back_at.elapsed();
        while back_at.elapsed() < Duration::from_secs(8) {
            let said = heads_of(&pool.head_dir()).await.unwrap();
            assert_eq!((said.term, said.in_charge), (1, true));
            self.standby_waits().await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        println!("back after {there:?}, and has run a job after {acted:?}");
        assert!(acted < within, "only after {acted:?}");
        job.number
    }

    /// The head in charge goes for good, and the standby takes over, knowing
    /// `job`. Returns the term.
    async fn standby_takes_over(mut self, job: u64) -> u64 {
        self.head_goes().await;
        let term = wait_long(|| async {
            let said = heads_of(&self.standby_dir).await?;
            said.in_charge.then_some(said.term)
        })
        .await
        .expect("the standby should have taken over");
        let socket = config::uds_socket_path(&self.standby_dir);
        let known = ipc::job(&socket, job).await.unwrap();
        assert_eq!(known.state, JobState::Done);
        let others = self.first.into_iter().chain(self.standby);
        for agent in others.chain([self.second]) {
            stop(agent).await;
        }
        term
    }
}

/// Why the standby has not won a vote that it held.
#[derive(Clone, Copy, PartialEq)]
enum Unwon {
    /// `worker-1` never has its vote on disk.
    ItsDiskHangs,
    /// `worker-1` was lost before it gave it.
    ItIsGone,
    /// `worker-1` would have voted, and then had no room to write that down.
    ItHasNoRoom,
}

/// The head in charge is away for a while, and a vote is held meanwhile that
/// is not won.
async fn a_head_is_back_after_an_unwon_vote(why: Unwon) {
    // Regression test: the standby had taken the new term for its own before
    // it asked for votes, and said so. The head in charge stepped down for it
    // as soon as it was back. With both heads there, and neither with a vote
    // for the other, nobody could win any more: there was no head for as long
    // as `worker-1` was away.
    let mut all = TwoAndTwo::start().await;
    all.of_first.delay(match why {
        Unwon::ItsDiskHangs | Unwon::ItIsGone => Duration::from_secs(60),
        Unwon::ItHasNoRoom => Duration::from_secs(1),
    });
    all.head_goes().await;
    all.second_has_voted().await;
    match why {
        Unwon::ItsDiskHangs => {}
        // Its vote may be on disk by now, but was never given.
        Unwon::ItIsGone => all.first_goes_before_its_vote().await,
        Unwon::ItHasNoRoom => {
            refuses_to_note_heads(&all.first_dir, true);
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
    }
    all.standby_waits().await;
    let job = all.head_is_back(Duration::from_secs(8)).await;

    // With everything in order again, so are all machines; and the standby
    // takes over if it has to.
    match why {
        Unwon::ItsDiskHangs => all.of_first.delay(Duration::ZERO),
        Unwon::ItIsGone => {
            let dir = all.first_dir.clone();
            all.first = Some(all.pool.restart_worker("worker-1", dir).await);
        }
        Unwon::ItHasNoRoom => refuses_to_note_heads(&all.first_dir, false),
    }
    wait_long(|| async {
        let status = all.pool.status().await?;
        (find(&status, "worker-1")?.up && term_of(&all.first_dir) == 1).then_some(())
    })
    .await
    .expect("worker-1 should be back");
    all.in_order().await;
    let term = all.standby_takes_over(job).await;
    assert!(term > 2, "that vote was held before");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_is_back_in_charge_though_a_worker_was_still_writing_its_vote() {
    a_head_is_back_after_an_unwon_vote(Unwon::ItsDiskHangs).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_is_back_in_charge_though_a_worker_was_lost_before_its_vote() {
    a_head_is_back_after_an_unwon_vote(Unwon::ItIsGone).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_is_back_in_charge_though_a_worker_had_no_room_for_its_vote() {
    a_head_is_back_after_an_unwon_vote(Unwon::ItHasNoRoom).await;
}

/// The head in charge is away for a while, and `worker-1` or the standby has
/// had no room on its disk since before.
async fn no_vote_is_held_with_no_room(on_the_standby: bool) {
    // Regression test: a worker with a full disk said that it would vote, and
    // then could not; and a standby with one asked for votes that it had no
    // use for. Each time that was one more term, which the head in charge had
    // to do away with first when it was back.
    let mut all = TwoAndTwo::start().await;
    let dir = match on_the_standby {
        true => all.standby_dir.clone(),
        false => all.first_dir.clone(),
    };
    refuses_to_note_heads(&dir, true);
    all.head_goes().await;
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert_eq!(term_of(&all.second_dir), 1, "nobody was asked for a vote");
    all.standby_waits().await;
    // Whoever looks why there is no head in charge is told.
    let said = heads_of(&all.standby_dir).await.unwrap().takeover_trouble;
    assert!(said.contains("heads.toml"), "{said:?}");
    let by_the_worker = said.contains("worker-1 says: \"this machine cannot record its vote");
    assert_eq!(by_the_worker, !on_the_standby, "{said:?}");

    let job = all.head_is_back(Duration::from_secs(8)).await;
    refuses_to_note_heads(&dir, false);
    all.in_order().await;
    assert_eq!(all.standby_takes_over(job).await, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_worker_with_no_room_for_its_vote_is_not_asked_for_it() {
    no_vote_is_held_with_no_room(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standby_with_no_room_to_say_that_it_won_asks_for_no_vote() {
    no_vote_is_held_with_no_room(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_is_back_in_charge_though_its_standby_had_won_and_no_room_to_say_so() {
    // The workers are in a new term by then. The standby is not, and says so.
    let mut all = TwoAndTwo::start().await;
    all.standby_wins_and_cannot_say_so().await;
    let job = all.head_is_back(Duration::from_secs(8)).await;
    refuses_to_note_heads(&all.standby_dir, false);
    all.in_order().await;
    assert!(all.standby_takes_over(job).await > 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_is_back_in_charge_whatever_its_standby_has_to_write() {
    // Regression test: only once the standby had written down everything it
    // had missed was it known to follow the head that was back. With a busy
    // disk that took longer than the head waited before it believed a worker
    // that had voted: it stepped down, and then neither of the two could win,
    // for `worker-1` was gone. Nobody was in charge until that was back.
    let mut all = TwoAndTwo::start().await;
    all.of_first.delay(Duration::from_secs(60));
    all.head_goes().await;
    all.second_has_voted().await;
    all.first_goes_before_its_vote().await;
    all.of_standby.delay(Duration::from_secs(2));
    // Then the standby is in step again, and notes each thing that happens to
    // the job before anybody hears of it.
    let job = all.head_is_back(Duration::from_secs(25)).await;

    all.of_standby.delay(Duration::ZERO);
    let dir = all.first_dir.clone();
    all.first = Some(all.pool.restart_worker("worker-1", dir).await);
    all.in_order().await;
    assert!(all.standby_takes_over(job).await > 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_that_could_not_win_a_vote_stays_and_acts_once_its_standby_is_back() {
    // Regression test: it stepped down for a later term that a single worker
    // had seen. Nobody could win a vote then, not even once the standby was
    // back, for the two do not vote for each other.
    let mut all = TwoAndTwo::start().await;
    all.of_first.delay(Duration::from_secs(60));
    all.head_goes().await;
    all.second_has_voted().await;
    all.first_goes_before_its_vote().await;
    all.standby_goes().await;

    all.head = Some(all.pool.start_head_with(with_jobs()).await);
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(9) {
        let said = heads_of(&all.pool.head_dir()).await.unwrap();
        assert_eq!(
            (said.term, said.in_charge, said.witnessed),
            (1, true, false)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    all.standby_is_back();
    let back_at = Instant::now();
    let job = all.pool.submit("echo here", Some("worker-2")).await;
    all.pool.job_in(job.number, JobState::Done).await;
    let acted = back_at.elapsed();
    println!("has run a job {acted:?} after the standby was back");
    assert!(acted < Duration::from_secs(8), "only after {acted:?}");
    let said = heads_of(&all.pool.head_dir()).await.unwrap();
    assert_eq!((said.term, said.in_charge), (1, true));

    let dir = all.first_dir.clone();
    all.first = Some(all.pool.restart_worker("worker-1", dir).await);
    all.in_order().await;
    all.standby_takes_over(job.number).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_wins_a_vote_itself_if_its_standby_is_lost_when_it_has_just_won() {
    // The standby may have written down that it won, and be back any moment
    // as the head in charge: the head that is back does not act as if nothing
    // had been. But with both workers it has a majority that says who is in
    // charge.
    let mut all = TwoAndTwo::start().await;
    all.standby_wins_and_cannot_say_so().await;
    all.standby_goes().await;
    refuses_to_note_heads(&all.standby_dir, false);

    all.head = Some(all.pool.start_head_with(with_jobs()).await);
    let back_at = Instant::now();
    let job = wait_long(|| async {
        let said = heads_of(&all.pool.head_dir()).await?;
        if !said.in_charge || said.term == 1 {
            return None;
        }
        let request = job_request("echo here", Some("worker-1"));
        ipc::submit(&all.pool.socket(), request).await.ok()
    })
    .await
    .expect("the head should be in charge again");
    all.pool.job_in(job.number, JobState::Done).await;
    println!("in charge again after {:?}", back_at.elapsed());
    all.standby_is_back();
    all.in_order().await;
    all.standby_takes_over(job.number).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_that_stands_for_election_is_in_charge_again_if_the_other_is_back() {
    // Regression test: before it stood for election, the head noted the later
    // term that both workers had seen, and nobody had won. One of them was lost
    // before it had won it; and nobody was in charge then, with three of four
    // machines there, for the two heads do not vote for each other.
    let mut all = TwoAndTwo::start().await;
    all.standby_wins_and_cannot_say_so().await;
    all.standby_goes().await;
    refuses_to_note_heads(&all.standby_dir, false);

    let head_dir = all.pool.head_dir();
    all.head = Some(all.pool.start_head_with(with_jobs()).await);
    let stands = || async { heads_of(&head_dir).await?.stands_again().then_some(()) };
    wait_long(stands)
        .await
        .expect("it should stand for election");
    // Who asks it for anything else is told so.
    let request = job_request("echo here", None);
    let why = ipc::submit(&all.pool.socket(), request).await.unwrap_err();
    let why = why.chain().to_string();
    assert!(
        why.contains("head-1 was in charge of this cluster"),
        "{why}"
    );
    stop(all.first.take().unwrap()).await;
    all.standby_is_back();
    let back_at = Instant::now();
    let job = wait_long(|| async {
        let said = heads_of(&head_dir).await.filter(|said| said.in_charge)?;
        assert_eq!(said.term, 1, "it is in charge as it was");
        let request = job_request("echo here", Some("worker-2"));
        let job = ipc::submit(&all.pool.socket(), request).await.ok()?;
        (!job.unconfirmed).then_some(job)
    })
    .await
    .expect("one of the two heads should be in charge");
    all.pool.job_in(job.number, JobState::Done).await;
    let acted = back_at.elapsed();
    println!("has run a job {acted:?} after the standby was back");
    assert!(acted < Duration::from_secs(8), "only after {acted:?}");

    let dir = all.first_dir.clone();
    all.first = Some(all.pool.restart_worker("worker-1", dir).await);
    all.in_order().await;
    all.standby_takes_over(job.number).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_with_a_majority_acts_though_only_one_of_it_has_seen_a_later_term() {
    // Regression test: a head that could not act counted only those who had
    // named a later term, when it judged whether it would win a vote. Of five
    // machines three were there, and one of them had voted; the head never
    // acted, and never stood for election.
    let pool = Pool::new(1, 2);
    let head = pool.start_head_with(with_jobs()).await;
    let of_third = SlowDisk::for_tests();
    let [first_dir, second_dir, third_dir] =
        ["worker-1", "worker-2", "worker-3"].map(|name| pool.worker_dir(name, 1, 3).0);
    let first = pool.restart_worker("worker-1", first_dir.clone()).await;
    let second = pool.restart_worker("worker-2", second_dir.clone()).await;
    let limits = Limits {
        slow_disk: of_third,
        ..with_jobs()
    };
    let third = tokio::spawn(agent::run_with_limits(third_dir, limits));
    let (standby_dir, standby) = pool.start_standby("head-2", false).await;
    pool.members(3).await;
    wait_for(|| lists_eligible(&standby_dir, "head-2"))
        .await
        .expect("the standby should know");
    tokio::time::sleep(Duration::from_millis(500)).await;

    // The head in charge and worker-2 are cut off. Of the others, worker-1
    // votes for the standby; worker-3 is lost as it writes its vote down, and
    // so is the standby.
    of_third.delay(Duration::from_secs(60));
    stop(second).await;
    stop(head).await;
    wait_long(|| async { (term_of(&first_dir) == 2).then_some(()) })
        .await
        .expect("worker-1 should have voted");
    third.abort();
    of_third.delay(Duration::ZERO);
    let _ = third.await;
    stop(standby).await;

    // The head and worker-2 are back: with worker-1, three machines of five.
    let back_at = Instant::now();
    let head = pool.start_head_with(with_jobs()).await;
    let second = tokio::spawn(agent::run_with_limits(second_dir, with_jobs()));
    let job = wait_long(|| async {
        let request = job_request("echo here", None);
        let job = ipc::submit(&pool.socket(), request).await.ok()?;
        (!job.unconfirmed).then_some(job)
    })
    .await
    .expect("it has a majority");
    pool.job_in(job.number, JobState::Done).await;
    println!("has run a job {:?} after it was back", back_at.elapsed());
    let said = heads_of(&pool.head_dir()).await.unwrap();
    assert!(
        said.term > 2 && said.in_charge && said.witnessed,
        "{said:?}"
    );
    for agent in [head, first, second] {
        stop(agent).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_goes_on_once_the_worker_that_has_to_know_has_room_for_it() {
    // Regression test: a worker with a full disk could not take the list by
    // which the lost standby may not take over; and was never sent it again.
    // Everything waited until that worker connected anew.
    let pool = Pool::new(1, 2);
    let head = pool.start_head_with(with_jobs()).await;
    let (dir, _) = pool.worker_dir("worker-1", 1, 3);
    let worker = pool.restart_worker("worker-1", dir.clone()).await;
    let (_, standby) = pool.start_standby("head-2", false).await;
    pool.members(1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;

    refuses_to_note_heads(&dir, true);
    stop(standby).await;
    let is_certain = |certain| {
        let dir = pool.head_dir();
        async move {
            let said = heads_of(&dir).await?;
            (said.witnessed == certain).then_some(())
        }
    };
    wait_for(|| is_certain(false)).await.expect("it is lost");
    tokio::time::sleep(Duration::from_secs(4)).await;
    is_certain(false).await.expect("nobody knows yet");
    refuses_to_note_heads(&dir, false);
    let room_at = Instant::now();
    wait_for(|| is_certain(true))
        .await
        .expect("it is sent again");
    let after = room_at.elapsed();
    assert!(after < Duration::from_secs(5), "only after {after:?}");
    let job = pool.submit("echo here", Some("worker-1")).await;
    pool.job_in(job.number, JobState::Done).await;
    stop(worker).await;
    stop(head).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_worker_whose_filesystem_is_gone_is_down_until_it_is_back() {
    // Not one that is slow: a filesystem that does not say how much room it
    // has is on a network mount whose server has gone, for example.
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let (worker_dir, _) = pool.worker_dir("worker-1", 1, 3);
    let slow_disk = SlowDisk::for_tests();
    let limits = Limits {
        slow_disk,
        ..with_jobs()
    };
    let worker = tokio::spawn(agent::run_with_limits(worker_dir, limits));
    let up = || async { Some(find(&pool.status().await?, "worker-1")?.up) };
    let is_up = || async { up().await?.then_some(()) };
    let is_down = || async { (!up().await?).then_some(()) };
    wait_for(is_up).await.expect("worker-1 should join");

    slow_disk.delay_answers(Duration::from_secs(9));
    let gone_at = Instant::now();
    wait_for(is_down).await.expect("it should be down");
    let after = gone_at.elapsed();
    assert!(after < Duration::from_secs(8), "only after {after:?}");

    slow_disk.delay_answers(Duration::ZERO);
    wait_long(is_up).await.expect("it should be back");
    let job = pool.submit("echo hello", Some("worker-1")).await;
    pool.job_in(job.number, JobState::Done).await;
    stop(worker).await;
    stop(head).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_in_charge_whose_filesystem_is_gone_is_taken_over_from_at_once() {
    let pool = Pool::new(1, 2);
    let slow_disk = SlowDisk::for_tests();
    let limits = Limits {
        slow_disk,
        ..with_jobs()
    };
    let head = pool.start_head_with(limits).await;
    let worker = pool.start_worker("worker-1").await;
    let (standby_dir, standby) = pool.start_standby("head-2", false).await;
    pool.members(1).await;

    // It is not even waited for as long as a disk that is only busy may take
    // over one write, which is what the job manager is at from now on.
    slow_disk.delay(Duration::from_secs(14));
    slow_disk.delay_answers(Duration::from_secs(14));
    let gone_at = Instant::now();
    let submitting = tokio::spawn({
        let socket = pool.socket();
        async move { ipc::submit(&socket, job_request("echo during", None)).await }
    });
    let taken_over = wait_long(|| async {
        let heads = heads_of(&standby_dir).await?;
        heads.in_charge.then(|| gone_at.elapsed())
    })
    .await
    .expect("the standby should have taken over");
    assert!(taken_over < Duration::from_secs(12), "took {taken_over:?}");

    slow_disk.delay(Duration::ZERO);
    slow_disk.delay_answers(Duration::ZERO);
    wait_long(|| lists_eligible(&standby_dir, "head-1"))
        .await
        .expect("the old head should catch up as the standby");
    submitting.abort();
    println!("taken over in {taken_over:?}");
    stop(head).await;
    stop(standby).await;
    stop(worker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_in_charge_whose_disk_refuses_everything_is_taken_over_from() {
    // Full, or read-only: it answers, but can accept no job, and could run
    // none again.
    let pool = Pool::new(1, 2);
    let slow_disk = SlowDisk::for_tests();
    let limits = Limits {
        slow_disk,
        ..with_jobs()
    };
    let head = pool.start_head_with(limits).await;
    let worker = pool.start_worker("worker-1").await;
    let (standby_dir, standby) = pool.start_standby("head-2", false).await;
    pool.members(1).await;
    let lasts = pool.submit(&count(1, 1000), Some("worker-1")).await;
    pool.job_in(lasts.number, JobState::Running).await;

    slow_disk.refuse(true);
    let refused_at = loop {
        let asked = Instant::now();
        match ipc::submit(&pool.socket(), job_request("echo refused", None)).await {
            Err(refused) => {
                assert!(refused.to_string().contains("state.db"), "{refused}");
                break asked;
            }
            // It had begun before.
            Ok(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    };
    // Whoever asks it meanwhile is told what is going on.
    let says_why = || async {
        let trouble = heads_of(&pool.head_dir()).await?.disk_trouble;
        trouble.contains("refuses").then_some(())
    };
    wait_long(says_why)
        .await
        .expect("it should say what is wrong");
    let taken_over = wait_long(|| async {
        let heads = heads_of(&standby_dir).await?;
        heads.in_charge.then(|| refused_at.elapsed())
    })
    .await
    .expect("the standby should have taken over");
    assert!(taken_over < Duration::from_secs(12), "took {taken_over:?}");
    let socket = config::uds_socket_path(&standby_dir);
    let running = || async {
        let job = ipc::job(&socket, lasts.number).await.ok()?;
        assert_eq!((job.state, job.attempt), (JobState::Running, 1));
        (job.output_bytes > 0).then_some(())
    };
    wait_long(running).await.expect("the job should go on");
    let after = ipc::submit(&socket, job_request("echo after", None)).await;
    let after = after.expect("the new head should accept jobs");

    // The old head goes on as the standby, and says so, with its disk as it
    // is; and is in step once there is room again.
    let head_dir = pool.head_dir();
    let knows = || async {
        let heads = heads_of(&head_dir).await?;
        (!heads.in_charge && heads.disk_trouble.is_empty()).then_some(())
    };
    wait_long(knows)
        .await
        .expect("the old head should step down");
    slow_disk.refuse(false);
    wait_long(|| lists_eligible(&standby_dir, "head-1"))
        .await
        .expect("the old head should catch up as the standby");
    let done = || async {
        let job = ipc::job(&socket, after.number).await.ok()?;
        (job.state == JobState::Done).then_some(())
    };
    wait_long(done).await.expect("the new head should run jobs");
    println!("taken over in {taken_over:?}");
    end_jobs(&socket, &[lasts.number]).await;
    stop(head).await;
    stop(standby).await;
    stop(worker).await;
}

#[tokio::test]
async fn a_standby_whose_disk_refuses_its_copy_stays_connected_and_says_why() {
    // Regression test: it ended the connection, made it again a second later
    // and failed at once, for as long as that lasted; and nobody was told
    // that this cluster had no standby to rely on any more, nor why.
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let standby_dir = pool.add_standby("head-2", true).await.unwrap();
    let slow_disk = SlowDisk::for_tests();
    let limits = Limits {
        slow_disk,
        ..with_jobs()
    };
    let standby = tokio::spawn(agent::run_with_limits(standby_dir.clone(), limits));
    pool.in_step("head-2").await;
    let there = pool.submit(&count(1, 1000), Some("head-2")).await;
    pool.job_in(there.number, JobState::Running).await;

    slow_disk.refuse(true);
    // Something for it to note.
    pool.submit("echo here", Some("head-1")).await;
    let head_dir = pool.head_dir();
    for dir in [&head_dir, &standby_dir] {
        let says_why = || async {
            let heads = heads_of(dir).await?;
            let in_step = heads.heads.iter().all(|head| head.eligible || head.active);
            (!in_step && heads.copy_trouble.contains("state.db")).then_some(())
        };
        wait_long(says_why).await.expect("it should say why");
    }
    // It is there, as a machine like the others.
    let mut since = Instant::now();
    let given_up = Instant::now() + LONG_PATIENCE;
    while since.elapsed() < Duration::from_secs(3) {
        let heads = heads_of(&head_dir).await.unwrap();
        if !heads.heads.iter().all(|head| head.connected) {
            since = Instant::now();
        }
        assert!(Instant::now() < given_up, "it should stay connected");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    ipc::cancel(&pool.socket(), there.number).await.unwrap();
    pool.job_in(there.number, JobState::Cancelled).await;

    slow_disk.refuse(false);
    wait_long(|| lists_eligible(&head_dir, "head-2"))
        .await
        .expect("it should catch up once its disk takes something");
    let heads = heads_of(&head_dir).await.unwrap();
    assert_eq!(heads.copy_trouble, "");
    stop(standby).await;
    stop(head).await;
}

#[tokio::test]
async fn a_standby_given_a_job_while_its_disk_is_busy_stays_the_standby() {
    // Regression test: a standby that runs jobs wrote each down between two
    // heartbeats, and was let go for having said nothing.
    let pool = Pool::new(1, 30);
    let head = pool.start_head_with(with_jobs()).await;
    let standby_dir = pool.add_standby("head-2", true).await.unwrap();
    let slow_disk = SlowDisk::for_tests();
    let limits = Limits {
        slow_disk,
        ..with_jobs()
    };
    let standby = tokio::spawn(agent::run_with_limits(standby_dir, limits));
    pool.in_step("head-2").await;
    // Something for the standby to acknowledge all the time.
    let talks = pool.submit(&count(1, 1000), Some("head-1")).await;
    pool.job_in(talks.number, JobState::Running).await;

    // A write takes longer than a standby may say nothing.
    slow_disk.delay(Duration::from_millis(5500));
    let request = RunRequest {
        more_to_come: true,
        ..job_request("sleep 30", Some("head-2"))
    };
    let job = ipc::submit(&pool.socket(), request).await.unwrap();
    let head_dir = pool.head_dir();
    let watched = async {
        loop {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let eligible = lists_eligible(&head_dir, "head-2").await;
            assert!(eligible.is_some(), "it was let go");
        }
    };
    tokio::select! {
        _ = pool.job_in(job.number, JobState::Running) => {}
        () = watched => unreachable!(),
    }
    slow_disk.delay(Duration::ZERO);
    end_jobs(&pool.socket(), &[talks.number, job.number]).await;
    stop(standby).await;
    stop(head).await;
}

#[tokio::test]
async fn a_standby_with_many_jobs_to_start_goes_on_keeping_its_copy() {
    // Regression test: a standby came to its copy only once it had written
    // down every job it had been given.
    let pool = Pool::new(1, 30);
    let head = pool.start_head_with(with_jobs()).await;
    let standby_dir = pool.add_standby("head-2", true).await.unwrap();
    let slow_disk = SlowDisk::for_tests();
    let limits = Limits {
        slow_disk,
        ..with_jobs()
    };
    let standby = tokio::spawn(agent::run_with_limits(standby_dir, limits));
    pool.in_step("head-2").await;

    // Most of a second for each write, of which each job takes one.
    let write = Duration::from_millis(900);
    slow_disk.delay(write);
    let cpus = find(&pool.status().await.unwrap(), "head-2")
        .unwrap()
        .cpu_count;
    let jobs = cpus.min(10);
    for _ in 0..jobs {
        let request = RunRequest {
            more_to_come: true,
            ..job_request("sleep 30", Some("head-2"))
        };
        ipc::submit(&pool.socket(), request).await.unwrap();
    }
    // It has begun with them. What is accepted now is confirmed by it long
    // before it is done: once it has written what was on its way, and this.
    pool.job_in(1, JobState::Running).await;
    let started = Instant::now();
    let job = pool.submit("true", Some("head-1")).await;
    let waited = started.elapsed();
    assert!(!job.unconfirmed, "after {waited:?}");
    assert!(waited < Duration::from_secs(4), "{waited:?}");
    slow_disk.delay(Duration::ZERO);
    let numbers: Vec<u64> = (1..job.number).collect();
    end_jobs(&pool.socket(), &numbers).await;
    stop(standby).await;
    stop(head).await;
}

#[tokio::test]
async fn what_a_standby_was_sent_last_before_the_head_in_charge_went_is_kept() {
    // Regression test: what had arrived, and waited for what came before it
    // to be on disk, was dropped with the connection.
    let pool = Pool::new(1, 30);
    let head = pool.start_head_with(with_jobs()).await;
    let standby_dir = pool.add_standby("head-2", false).await.unwrap();
    let slow_disk = SlowDisk::for_tests();
    let limits = Limits {
        slow_disk,
        ..with_jobs()
    };
    let standby = tokio::spawn(agent::run_with_limits(standby_dir.clone(), limits));
    pool.in_step("head-2").await;

    // The first is being written when the others come, and the head goes.
    slow_disk.delay(Duration::from_secs(2));
    let mut numbers = Vec::new();
    for script in ["echo a", "echo b", "echo c"] {
        let request = RunRequest {
            more_to_come: true,
            ..job_request(script, Some("another-machine"))
        };
        let job = ipc::submit(&pool.socket(), request).await.unwrap();
        numbers.push(job.number);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    stop(head).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Which waits until all it was passed is on disk.
    stop(standby).await;
    let store = Store::open(&config::state_db_path(&standby_dir)).unwrap();
    assert_eq!(store.numbers().unwrap(), numbers);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_job_printed_and_left_outlives_a_head_that_went_before_its_standby_had_it() {
    // Regression test: that a job is over is with the standby long before all
    // that it printed is, if that is a lot and the disk of the standby busy. It
    // took over, and had the machine that still had all of that forget it.
    const PRINTS: u64 = 6_000_000;
    const LEAVES: u64 = 3_000_000;
    let pool = Pool::new(1, 2);
    let head = pool.start_head_with(with_jobs()).await;
    let standby_dir = pool.add_standby("head-2", false).await.unwrap();
    let slow_disk = SlowDisk::for_tests();
    let limits = Limits {
        slow_disk,
        ..with_jobs()
    };
    let standby = tokio::spawn(agent::run_with_limits(standby_dir.clone(), limits));
    let (worker_dir, _) = pool.worker_dir("worker-1", 1, 2);
    let worker = pool.restart_worker("worker-1", worker_dir.clone()).await;
    pool.in_step("head-2").await;
    pool.members(1).await;

    slow_disk.delay(Duration::from_millis(400));
    let request = RunRequest {
        collect: true,
        ..job_request(
            &format!("yes 0123456 | head -c {PRINTS}; yes result | head -c {LEAVES} > results"),
            Some("worker-1"),
        )
    };
    let job = ipc::submit(&pool.socket(), request).await.unwrap();
    pool.job_in(job.number, JobState::Done).await;
    let store = Store::open(&config::state_db_path(&standby_dir)).unwrap();
    wait_for(|| async {
        let job = store.get(job.number).unwrap()?;
        job.state.is_over().then_some(())
    })
    .await
    .expect("the standby should hear that it is over");
    stop(head).await;
    let has = |kind| replica::length_of(&standby_dir, job.job_id, kind);
    let (printed, left) = (has(FileKind::Output), has(FileKind::Files));
    assert!(printed < PRINTS || left < LEAVES, "it was to lack some");

    wait_long(|| async {
        let heads = heads_of(&standby_dir).await?;
        heads.in_charge.then_some(())
    })
    .await
    .expect("the standby should have taken over");
    slow_disk.delay(Duration::ZERO);
    // The machine that ran it is not rid of it before all of it is there.
    wait_long(|| async {
        let held = std::fs::read_dir(config::jobs_dir(&worker_dir)).ok()?;
        (held.count() == 0).then_some(())
    })
    .await
    .expect("the worker should be told that this is known");
    println!("{printed} bytes of its output and {left} of its files were there before");
    let log = std::fs::read(config::job_logs_dir(&standby_dir).join(format!("{}.log", job.job_id)));
    let log = log.unwrap();
    assert_eq!(log.len() as u64, PRINTS);
    assert!(log.chunks(8).all(|line| line == b"0123456\n"));
    let archive = files_archive_path(&standby_dir, job.job_id);
    let into = pool.root.path().join("fetched");
    archive::unpack(&archive, &into).unwrap();
    let results = std::fs::read(into.join("results")).unwrap();
    assert_eq!(results.len() as u64, LEAVES);
    let socket = config::uds_socket_path(&standby_dir);
    let known = ipc::job(&socket, job.number).await.unwrap();
    assert_eq!((known.state, known.output_bytes), (JobState::Done, PRINTS));
    stop(standby).await;
    stop(worker).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_only_a_lost_head_had_comes_from_it_when_it_is_back() {
    // Regression test: a standby had to have all that jobs had printed and left
    // before it could take over. With a lot of that, or a busy disk, there was
    // no head to take over for minutes, or never.
    const PRINTS: u64 = 6_000_000;
    const LEAVES: u64 = 3_000_000;
    let pool = Pool::new(1, 2);
    let head = pool.start_head_with(with_jobs()).await;
    let (worker_dir, _) = pool.worker_dir("worker-1", 1, 2);
    let worker = pool.restart_worker("worker-1", worker_dir.clone()).await;
    let request = RunRequest {
        collect: true,
        ..job_request(
            &format!("yes 0123456 | head -c {PRINTS}; yes result | head -c {LEAVES} > results"),
            Some("worker-1"),
        )
    };
    let job = ipc::submit(&pool.socket(), request).await.unwrap();
    pool.job_in(job.number, JobState::Done).await;
    let forgotten = || async {
        let held = std::fs::read_dir(config::jobs_dir(&worker_dir)).ok()?;
        (held.count() == 0).then_some(())
    };
    wait_for(forgotten)
        .await
        .expect("nobody is to have it but the head");

    let standby_dir = pool.add_standby("head-2", false).await.unwrap();
    let slow_disk = SlowDisk::for_tests();
    let limits = Limits {
        slow_disk,
        ..with_jobs()
    };
    slow_disk.delay(Duration::from_millis(400));
    let standby = tokio::spawn(agent::run_with_limits(standby_dir.clone(), limits));
    pool.in_step("head-2").await;
    pool.members(1).await;
    let has = |kind| replica::length_of(&standby_dir, job.job_id, kind);
    let there = (has(FileKind::Output), has(FileKind::Files));
    assert!(there.0 < PRINTS && there.1 < LEAVES, "{there:?}");
    stop(head).await;
    wait_long(|| async {
        let heads = heads_of(&standby_dir).await?;
        heads.in_charge.then_some(())
    })
    .await
    .expect("the standby should have taken over");
    slow_disk.delay(Duration::ZERO);
    // It knows what there should be, and has some of it.
    let socket = config::uds_socket_path(&standby_dir);
    let known = ipc::job(&socket, job.number).await.unwrap();
    assert_eq!((known.state, known.output_bytes), (JobState::Done, PRINTS));
    let there = (has(FileKind::Output), has(FileKind::Files));
    println!("{there:?} bytes of what it printed and left were there");
    assert!(there.0 < PRINTS && there.1 < LEAVES, "{there:?}");
    let archive = files_archive_path(&standby_dir, job.job_id);
    assert!(!archive.exists());

    let before = tokio::spawn(agent::run_with_limits(pool.head_dir(), with_jobs()));
    wait_long(|| async {
        let heads = heads_of(&standby_dir).await?;
        let in_step = heads.heads.iter().any(|head| head.eligible && !head.active);
        let all_here = has(FileKind::Output) == PRINTS && archive.exists();
        (in_step && all_here && heads.files_to_come == 0).then_some(())
    })
    .await
    .expect("the head before should be the standby, and send what is missing");
    let log = std::fs::read(config::job_logs_dir(&standby_dir).join(format!("{}.log", job.job_id)));
    assert!(log.unwrap().chunks(8).all(|line| line == b"0123456\n"));
    let into = pool.root.path().join("fetched");
    archive::unpack(&archive, &into).unwrap();
    let results = std::fs::read(into.join("results")).unwrap();
    assert_eq!(results.len() as u64, LEAVES);
    stop(before).await;
    stop(standby).await;
    stop(worker).await;
}

// ---------------------------------------------------------------------
// Upgrades: what `clusterd upgrade` asks the head for, over real
// connections. The agents here run a stand-in for clusterd — a script that
// says what it is when asked, as clusterd does — rather than this test,
// which an upgrade would otherwise replace.
// ---------------------------------------------------------------------

/// Writes a stand-in for clusterd at `path`, which says `said` when asked
/// what it is, made `padding` bytes longer than that takes. Returns its
/// bytes.
fn stand_in(path: &Path, said: &str, padding: usize) -> Vec<u8> {
    stand_in_that_first(path, "", said, padding)
}

/// [`stand_in`], for one that runs `first` before it says anything.
fn stand_in_that_first(path: &Path, first: &str, said: &str, padding: usize) -> Vec<u8> {
    use std::os::unix::fs::PermissionsExt;
    let mut bytes = format!("#!/bin/sh\n{first}\necho '{said}'\nexit 0\n#").into_bytes();
    bytes.extend(std::iter::repeat_n(b'#', padding));
    bytes.push(b'\n');
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, &bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    bytes
}

/// What `clusterd upgrade` asks for, for the executable at `path`.
fn order_for(path: &Path) -> Order {
    Order {
        path: path.to_path_buf(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        size: std::fs::metadata(path).unwrap().len(),
        sha256: upgrade::sha256_of(path).unwrap(),
    }
}

impl Pool {
    /// Has the head upgrade the machine called `name`, as `clusterd
    /// upgrade` would.
    async fn upgrade(&self, name: &str, order: &Order) -> Result<(), Error> {
        let node_id = wait_for(|| async { Some(find(&self.status().await?, name)?.node_id) })
            .await
            .expect("the head should list it");
        ipc::upgrade(&self.socket(), node_id, name, order).await
    }

    /// Where the head stands with the upgrade of `name`, once it has one.
    async fn upgrade_of(&self, name: &str) -> Option<upgrade::Progress> {
        find(&self.status().await?, name)?.upgrade.clone()
    }
}

#[tokio::test]
async fn a_worker_that_checks_a_new_executable_goes_on_saying_that_it_is_alive() {
    // Regression test: while it had a new executable say what it is, a
    // worker said nothing itself; on a slow machine, for longer than a head
    // waits.
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let (dir, _) = pool.worker_dir("worker-1", 1, 3);
    let exe = dir.join("bin/clusterd");
    stand_in(&exe, "clusterd 0.0.1 old-kind protocol 0", 10);
    let me = Executable::at(&exe).unwrap();
    let mut worker = tokio::spawn(agent::run_as(dir.clone(), with_jobs(), Some(me)));
    let release = pool.root.path().join("release/clusterd");
    stand_in_that_first(&release, "sleep 4", &upgrade::identity(), 10);
    pool.upgrade("worker-1", &order_for(&release))
        .await
        .unwrap();
    let watched = async {
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let statuses = pool.status().await.unwrap();
            assert!(find(&statuses, "worker-1").unwrap().up, "taken for down");
        }
    };
    let restart = tokio::select! {
        ended = &mut worker => ended.unwrap().unwrap(),
        () = watched => unreachable!(),
    };
    assert_eq!(restart, Restart { exe });
    stop(head).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_head_that_cannot_read_a_new_executable_goes_on_answering() {
    // Regression test: it was read between two answers to the machine that it
    // is for. When that took longer than a machine waits for one, it left.
    let pool = Pool::new(1, 3);
    let head = pool.start_head_with(with_jobs()).await;
    let worker = pool.start_worker("worker-1").await;
    let release = pool.root.path().join("release/clusterd");
    stand_in(&release, &upgrade::identity(), 10);
    let order = order_for(&release);
    let answers = hangs_when_read(release, Duration::from_secs(20), String::new());
    pool.upgrade("worker-1", &order).await.unwrap();
    let began = Instant::now();
    while began.elapsed() < Duration::from_secs(5) {
        let statuses = pool.status().await.unwrap();
        assert!(find(&statuses, "worker-1").unwrap().up, "it has left");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let job = pool.submit("echo hello", Some("worker-1")).await;
    pool.job_in(job.number, JobState::Done).await;

    // What it then reads is not what it was to send.
    drop(answers);
    let failed = || async {
        match pool.upgrade_of("worker-1").await?.state {
            State::Failed(why) => Some(why),
            _ => None,
        }
    };
    let why = wait_for(failed).await.expect("it should be given up");
    assert!(why.contains("0 bytes long now"), "{why}");
    stop(worker).await;
    stop(head).await;
}

#[tokio::test]
async fn a_worker_is_sent_a_new_executable_and_starts_again_from_it_its_jobs_going_on() {
    let pool = Pool::new(1, 5);
    let _head = pool.start_head_with(with_jobs()).await;
    let (dir, _) = pool.worker_dir("worker-1", 1, 5);
    let exe = dir.join("bin/clusterd");
    let old = stand_in(&exe, "clusterd 0.0.1 old-kind protocol 0", 10);
    let me = Executable::at(&exe).unwrap();
    let worker = tokio::spawn(agent::run_as(dir.clone(), with_jobs(), Some(me.clone())));
    // It says which build it runs, and on what kind of machine.
    let seen = wait_for(|| async {
        let statuses = pool.status().await?;
        let worker = find(&statuses, "worker-1")?;
        (worker.up && worker.build.is_some()).then(|| worker.clone())
    })
    .await
    .expect("worker-1 should join and say what it runs");
    assert_eq!(seen.build, me.build());
    assert_eq!(seen.platform, upgrade::platform());

    // A job on it, which is to go on through the upgrade.
    let job = pool
        .submit("sleep 2; echo survived", Some("worker-1"))
        .await;
    pool.job_in(job.number, JobState::Running).await;

    // The new version, where `clusterd upgrade` has it: long enough to be
    // sent in several windows.
    let release = pool.root.path().join("release/clusterd");
    let new = stand_in(&release, &upgrade::identity(), 1_500_000);
    let order = order_for(&release);
    pool.upgrade("worker-1", &order).await.unwrap();

    // The worker takes it, puts it in place of its own, and stops, to
    // start again from it.
    let restart = tokio::time::timeout(PATIENCE, worker)
        .await
        .expect("the worker should stop to start again")
        .unwrap()
        .unwrap();
    assert_eq!(restart, Restart { exe: exe.clone() });
    assert_eq!(std::fs::read(&exe).unwrap(), new);
    assert_eq!(std::fs::read(upgrade::previous_path(&exe)).unwrap(), old);
    // The head has seen all of it arrive; whether it heard the worker's
    // last word before the connection ended does not matter.
    let progress = pool.upgrade_of("worker-1").await.unwrap();
    assert!(
        matches!(progress.state, State::Restarting | State::Checking),
        "{progress:?}"
    );
    assert_eq!(progress.have, order.size);

    // Started again as the new version: the head sees the new build, and
    // the job ends as it would have.
    let me = Executable::at(&exe).unwrap();
    let _worker = tokio::spawn(agent::run_as(dir, with_jobs(), Some(me)));
    wait_for(|| async {
        let statuses = pool.status().await?;
        let worker = find(&statuses, "worker-1")?;
        (worker.up && worker.build == Some(order.sha256)).then_some(())
    })
    .await
    .expect("worker-1 should be back with the new build");
    pool.job_in(job.number, JobState::Done).await;
    assert_eq!(pool.output(job.number).await, "survived\n");
}

#[tokio::test]
async fn a_standby_is_upgraded_like_any_other_machine_and_is_in_step_again() {
    // Regression test: its agent waited for a task that had ended already,
    // which is a panic: the new version ran only where systemd started the
    // agent again.
    let pool = Pool::new(1, 5);
    let head = pool.start_head_with(with_jobs()).await;
    let dir = pool.add_standby("head-2", false).await.unwrap();
    let exe = dir.join("bin/clusterd");
    stand_in(&exe, "clusterd 0.0.1 old-kind protocol 0", 10);
    let me = Executable::at(&exe).unwrap();
    let standby = tokio::spawn(agent::run_as(dir.clone(), with_jobs(), Some(me)));
    pool.in_step("head-2").await;

    let release = pool.root.path().join("release/clusterd");
    let new = stand_in(&release, &upgrade::identity(), 100_000);
    pool.upgrade("head-2", &order_for(&release)).await.unwrap();
    let restart = tokio::time::timeout(PATIENCE, standby)
        .await
        .expect("the standby should stop to start again")
        .expect("in an orderly way")
        .unwrap();
    assert_eq!(restart, Restart { exe: exe.clone() });
    assert_eq!(std::fs::read(&exe).unwrap(), new);

    let me = Executable::at(&exe).unwrap();
    let standby = tokio::spawn(agent::run_as(dir, with_jobs(), Some(me.clone())));
    wait_for(|| async {
        let statuses = pool.status().await?;
        (find(&statuses, "head-2")?.build == me.build()).then_some(())
    })
    .await
    .expect("the standby should be back with the new build");
    pool.in_step("head-2").await;
    stop(standby).await;
    stop(head).await;
}

#[tokio::test]
async fn a_worker_refuses_an_executable_that_will_not_do_and_goes_on_as_it_was() {
    let pool = Pool::new(1, 5);
    let _head = pool.start_head_with(with_jobs()).await;
    let (dir, _) = pool.worker_dir("worker-1", 1, 5);
    let exe = dir.join("bin/clusterd");
    let old = stand_in(&exe, "clusterd 0.0.1 old-kind protocol 0", 10);
    let worker = tokio::spawn(agent::run_as(
        dir,
        with_jobs(),
        Some(Executable::at(&exe).unwrap()),
    ));
    wait_for(|| async { find(&pool.status().await?, "worker-1")?.up.then_some(()) })
        .await
        .expect("worker-1 should join");

    // One that speaks another protocol: the machines of a cluster cannot
    // change protocol one at a time.
    let release = pool.root.path().join("release/clusterd");
    let other = format!(
        "clusterd {} {} protocol 99",
        env!("CARGO_PKG_VERSION"),
        upgrade::platform()
    );
    stand_in(&release, &other, 100_000);
    let order = order_for(&release);
    pool.upgrade("worker-1", &order).await.unwrap();
    let reason = wait_for(|| async {
        match pool.upgrade_of("worker-1").await?.state {
            State::Failed(reason) => Some(reason),
            _ => None,
        }
    })
    .await
    .expect("the upgrade should fail");
    assert!(reason.contains("protocol 99"), "{reason}");
    assert_eq!(std::fs::read(&exe).unwrap(), old);
    assert!(!upgrade::previous_path(&exe).exists());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!worker.is_finished(), "the worker goes on as it was");
    assert!(find(&pool.status().await.unwrap(), "worker-1").unwrap().up);

    // A machine the head is not connected to cannot be sent anything.
    let unknown = ipc::upgrade(&pool.socket(), Uuid::now_v7(), "worker-9", &order)
        .await
        .unwrap_err();
    assert!(unknown.to_string().contains("not connected"), "{unknown}");
}

#[tokio::test]
async fn the_head_puts_a_new_executable_in_place_of_its_own_and_starts_again_from_it() {
    let pool = Pool::new(1, 5);
    let exe = pool.root.path().join("head-bin/clusterd");
    let old = stand_in(&exe, "clusterd 0.0.1 old-kind protocol 0", 10);
    let head = tokio::spawn(agent::run_as(
        pool.head_dir(),
        with_jobs(),
        Some(Executable::at(&exe).unwrap()),
    ));
    wait_for(|| async { (!pool.status().await?.is_empty()).then_some(()) })
        .await
        .expect("the head should answer");

    // One for another kind of machine is refused, and the head goes on.
    let elsewhere = pool.root.path().join("other-release/clusterd");
    let other_kind = format!(
        "clusterd {} plan9-mips protocol {PROTOCOL_VERSION}",
        env!("CARGO_PKG_VERSION")
    );
    stand_in(&elsewhere, &other_kind, 10);
    let refused = pool
        .upgrade("head-1", &order_for(&elsewhere))
        .await
        .unwrap_err();
    assert!(refused.to_string().contains("plan9-mips"), "{refused}");
    assert_eq!(std::fs::read(&exe).unwrap(), old);
    assert!(!head.is_finished());

    // One that will do is put in place, and the head stops, to start again
    // from it — its socket gone with it, for the agent it becomes.
    let release = pool.root.path().join("release/clusterd");
    let new = stand_in(&release, &upgrade::identity(), 1000);
    pool.upgrade("head-1", &order_for(&release)).await.unwrap();
    let restart = tokio::time::timeout(PATIENCE, head)
        .await
        .expect("the head should stop to start again")
        .unwrap()
        .unwrap();
    assert_eq!(restart, Restart { exe: exe.clone() });
    assert_eq!(std::fs::read(&exe).unwrap(), new);
    assert_eq!(std::fs::read(upgrade::previous_path(&exe)).unwrap(), old);
    assert!(!pool.socket().exists());
}

// ---------------------------------------------------------------------
// Anything may happen, at any moment
// ---------------------------------------------------------------------

/// Random numbers: the same ones for the same seed.
struct Dice(u64);

impl Dice {
    fn of(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 16) % n
    }

    fn one_of<T: Copy>(&mut self, all: &[T]) -> T {
        all[self.below(all.len() as u64) as usize]
    }

    /// A time between so many milliseconds and so many.
    fn ms(&mut self, from: u64, to: u64) -> Duration {
        Duration::from_millis(from + self.below(to - from))
    }
}

/// What a machine is connected to the network by. While it is cut nothing
/// arrives on either side, and nobody is told so; whoever connects to the
/// machine meanwhile gets no answer until it is mended.
struct Cable {
    addr: SocketAddr,
    cut: tokio::sync::watch::Sender<bool>,
}

impl Cable {
    async fn to(machine: SocketAddr) -> Self {
        let addr = free_addr();
        let listener = TcpListener::bind(addr).await.unwrap();
        let (cut, is_cut) = tokio::sync::watch::channel(false);
        tokio::spawn(async move {
            loop {
                let mut outer = match listener.accept().await {
                    Ok((outer, _)) => outer,
                    // One that was over before it was accepted: the next may
                    // not be.
                    Err(e) => {
                        println!("a connection to {machine} was not accepted: {e}");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };
                let mut is_cut = is_cut.clone();
                tokio::spawn(async move {
                    is_cut.wait_for(|cut| !cut).await.ok()?;
                    let mut inner = TcpStream::connect(machine).await.ok()?;
                    for stream in [&outer, &inner] {
                        stream.set_nodelay(true).ok()?;
                    }
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut outer, &mut inner) => {}
                        cut = is_cut.wait_for(|cut| *cut) => drop(cut.ok()?),
                    }
                    // Neither side hears that the connection is dead.
                    is_cut.wait_for(|cut| !cut).await.ok().map(drop)
                });
            }
        });
        Self { addr, cut }
    }

    fn is_cut(&self, cut: bool) {
        self.cut.send_replace(cut);
    }
}

/// What may be wrong with a machine.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Fault {
    /// Nobody reaches it.
    CutOff,
    /// Its agent is killed. What its jobs run goes on.
    Killed,
    /// Its disk takes this many milliseconds longer over each write.
    SlowDisk(u64),
    /// It has no room to write down what it learns of the heads.
    NoRoom,
}

/// A machine in a storm.
struct Exposed {
    name: String,
    id: Uuid,
    dir: PathBuf,
    disk: SlowDisk,
    /// What the others reach it by, if they have to: a head has one.
    cable: Option<Cable>,
    agent: Option<JoinHandle<Result<Restart, Error>>>,
}

impl Exposed {
    fn new(name: &str, (dir, id): (PathBuf, Uuid), cable: Option<Cable>) -> Self {
        Self {
            name: name.to_string(),
            id,
            dir,
            disk: SlowDisk::for_tests(),
            cable,
            agent: None,
        }
    }

    /// What the list of heads says of this one, before it is in step.
    fn entry(&self) -> clusterd_proto::HeadEntry {
        clusterd_proto::HeadEntry {
            node_id: self.id,
            name: self.name.clone(),
            addrs: self.cable.iter().map(|it| it.addr.to_string()).collect(),
            eligible: false,
        }
    }

    /// A worker that joins the cluster through this head.
    fn joins(pool: &Pool, name: &str, head: &Exposed) -> Self {
        let (dir, id) = pool.worker_dir(name, 1, 3);
        let mut config = Config::load(&dir).unwrap();
        config.head_addr = head.cable.as_ref().map(|cable| cable.addr.to_string());
        config.save(&dir).unwrap();
        Self::new(name, (dir, id), None)
    }

    /// Whom this machine refuses, if it is a head.
    fn refuses(&self) -> Vec<Uuid> {
        let refused = revocation::read(&config::revoked_path(&self.dir)).unwrap();
        refused.into_iter().map(|entry| entry.node_id).collect()
    }

    fn start(&mut self) {
        let limits = Limits {
            slow_disk: self.disk,
            ..with_jobs()
        };
        let agent = agent::run_with_limits(self.dir.clone(), limits);
        self.agent = Some(tokio::spawn(agent));
    }

    async fn suffers(&mut self, fault: Fault) {
        match fault {
            Fault::CutOff => self.cable.iter().for_each(|cable| cable.is_cut(true)),
            Fault::Killed => {
                if let Some(agent) = self.agent.take() {
                    stop(agent).await;
                }
            }
            Fault::SlowDisk(ms) => self.disk.delay(Duration::from_millis(ms)),
            Fault::NoRoom => refuses_to_note_heads(&self.dir, true),
        }
    }

    fn recovers(&mut self, fault: Fault) {
        match fault {
            Fault::CutOff => self.cable.iter().for_each(|cable| cable.is_cut(false)),
            Fault::Killed => self.start(),
            Fault::SlowDisk(_) => self.disk.delay(Duration::ZERO),
            Fault::NoRoom => refuses_to_note_heads(&self.dir, false),
        }
    }
}

impl Drop for Exposed {
    /// What waits for its disk would keep a test that has failed from ending.
    fn drop(&mut self) {
        self.disk.delay(Duration::ZERO);
    }
}

/// A job that a head has accepted.
#[derive(Debug, Clone)]
struct Accepted {
    /// Which head, and the term it was in charge in: both before and after, or
    /// it is not known.
    by: usize,
    term: Option<u64>,
    /// When it was asked, and when it answered.
    asked: Instant,
    answered: Instant,
    /// Whether it said that the standby has the job too, or need not.
    confirmed: bool,
    job_id: Uuid,
    /// The file that the job writes a line to.
    ran: PathBuf,
    /// The line that it prints, and how often.
    prints: (String, usize),
    /// Whether it leaves a file with the same in it.
    leaves: bool,
}

impl Accepted {
    /// Whether what it printed and left is with the head with data directory
    /// `dir`, whole.
    fn is_whole_in(&self, dir: &Path) -> bool {
        let log = config::job_logs_dir(dir).join(format!("{}.log", self.job_id));
        let (line, lines) = &self.prints;
        let whole = format!("{line}\n").repeat(*lines);
        let has_file = || {
            let archive = std::fs::read(files_archive_path(dir, self.job_id));
            // One file, as it is, after what says which it is.
            let archive = String::from_utf8_lossy(&archive.unwrap_or_default()).into_owned();
            archive.contains(&whole)
        };
        std::fs::read_to_string(log).is_ok_and(|log| log == whole) && (!self.leaves || has_file())
    }
}

/// A worker that somebody has shut out of the cluster.
struct ShutOut {
    machine: usize,
    /// When it is let in again, if it is.
    until: Duration,
    /// Whether that was said to last if the other head takes over.
    lasts: JoinHandle<bool>,
}

/// Two heads and some workers, to which anything may happen.
struct Storm {
    pool: Pool,
    /// Those with a cable are heads, or were.
    machines: Vec<Exposed>,
    dice: Dice,
    began: Instant,
    /// What is wrong now: until when, with which machine, and what.
    faults: Vec<(Duration, usize, Fault)>,
    shut_out: Vec<ShutOut>,
    /// The jobs of which only a head that was given up had what they printed
    /// and left.
    lost: HashSet<Uuid>,
    /// What has happened, for when something was not as it should be.
    log: Vec<String>,
    /// What submits jobs to each of the heads.
    submits: Vec<JoinHandle<()>>,
    accepted: Arc<Mutex<Vec<Accepted>>>,
}

impl Storm {
    async fn gathers(seed: u64) -> Self {
        let mut dice = Dice::of(seed);
        let pool = Pool::new(1, 2);
        let (standby_dir, standby_id, standby_addr) = pool.standby_dir("head-2", false);
        let cables = [
            Cable::to(pool.head_addr).await,
            Cable::to(standby_addr).await,
        ];
        let [first, second] = cables;
        let first_id = (pool.head_dir(), pool.head_node_id);
        let mut machines = vec![
            Exposed::new("head-1", first_id, Some(first)),
            Exposed::new("head-2", (standby_dir.clone(), standby_id), Some(second)),
        ];
        for n in 1..=2 + dice.below(2) {
            let worker = Exposed::joins(&pool, &format!("worker-{n}"), &machines[0]);
            machines.push(worker);
        }
        machines[0].start();
        wait_for(|| async { pool.status().await.filter(|nodes| !nodes.is_empty()) })
            .await
            .expect("the head should start");
        let (own, standby) = (machines[0].entry(), machines[1].entry());
        let list = ipc::add_head(&pool.socket(), own, standby).await.unwrap();
        let known = HeadState {
            term: list.term,
            list: Some(list),
            ..Default::default()
        };
        known.save(&standby_dir).unwrap();
        machines[1..].iter_mut().for_each(Exposed::start);
        pool.in_step("head-2").await;
        pool.members(machines.len() as u32 - 2).await;
        std::fs::create_dir(pool.root.path().join("ran")).unwrap();
        let mut storm = Self {
            pool,
            machines,
            dice,
            began: Instant::now(),
            faults: Vec::new(),
            shut_out: Vec::new(),
            lost: HashSet::new(),
            log: Vec::new(),
            submits: Vec::new(),
            accepted: Arc::default(),
        };
        storm.submits_to(0);
        storm.submits_to(1);
        storm
    }

    /// All that are heads, or were.
    fn heads(&self) -> Vec<usize> {
        let is_head = |n: &usize| self.machines[*n].cable.is_some();
        (0..self.machines.len()).filter(is_head).collect()
    }

    /// The standby of the head `by`, by what that says.
    async fn standby_of(&self, by: usize) -> Option<usize> {
        let said = heads_of(&self.machines[by].dir).await?;
        let standby = said.heads.into_iter().find(|head| !head.active)?;
        self.machines.iter().position(|it| it.name == standby.name)
    }

    fn note(&mut self, what: String) {
        let at = self.began.elapsed().as_secs_f32();
        self.log.push(format!("{at:6.2} s: {what}"));
    }

    async fn breaks(&mut self, machine: usize, fault: Fault, until: Duration) {
        self.note(format!("{}: {fault:?}", self.machines[machine].name));
        self.machines[machine].suffers(fault).await;
        self.faults.push((until, machine, fault));
    }

    /// What is wrong is over, if `is_over` says so of it: of until when it was
    /// to last, and of the machine.
    fn mends(&mut self, is_over: impl Fn(Duration, usize) -> bool) {
        for (until, machine, fault) in std::mem::take(&mut self.faults) {
            if is_over(until, machine) {
                let name = &self.machines[machine].name;
                self.note(format!("{name}: {fault:?} is over"));
                self.machines[machine].recovers(fault);
            } else {
                self.faults.push((until, machine, fault));
            }
        }
    }

    /// The head that is in charge. While one is cut off, two may say so: then
    /// it is the one in the later term.
    async fn in_charge(&self) -> Option<usize> {
        let mut in_charge = None;
        for by in self.heads() {
            let dir = &self.machines[by].dir;
            let term = match ipc::query_cluster(&config::uds_socket_path(dir)).await {
                Ok((_, Some(said))) if said.in_charge => said.term,
                // The only one.
                Ok((_, None)) => term_of(dir),
                _ => continue,
            };
            in_charge = in_charge.max(Some((term, by)));
        }
        in_charge.map(|(_, by)| by)
    }

    /// The workers that belong to the cluster, by what the head `by` knows.
    fn workers_of(&self, by: usize) -> Vec<usize> {
        let refused = self.machines[by].refuses();
        let is_worker = |it: &Exposed| it.cable.is_none() && !refused.contains(&it.id);
        let workers = (0..self.machines.len()).filter(|n| is_worker(&self.machines[*n]));
        workers.collect()
    }

    /// Another worker joins, through the head in charge, if there is one.
    async fn grows(&mut self) {
        let Some(by) = self.in_charge().await else {
            return;
        };
        let workers = self.machines.len() - self.heads().len();
        let name = format!("worker-{}", workers + 1);
        let mut worker = Exposed::joins(&self.pool, &name, &self.machines[by]);
        self.note(format!("{name} joins {}", self.machines[by].name));
        worker.start();
        self.machines.push(worker);
    }

    /// Somebody shuts a worker out, on the head in charge, if there is one: for
    /// some seconds, or for good. One is left at least.
    async fn shuts_one_out(&mut self) {
        let Some(by) = self.in_charge().await else {
            return;
        };
        let workers = self.workers_of(by);
        if workers.len() < 2 {
            return;
        }
        let machine = self.dice.one_of(&workers);
        let until = match self.dice.below(4) {
            0 => Duration::MAX,
            _ => self.began.elapsed() + self.dice.ms(0, 10_000) / self.dice.one_of(&[1, 1, 20]),
        };
        let (head, worker) = (&self.machines[by], &self.machines[machine]);
        revocation::revoke(&config::revoked_path(&head.dir), worker.id, &worker.name).unwrap();
        let socket = config::uds_socket_path(&head.dir);
        let lasts = async move { ipc::shut_out_lasts(&socket).await.unwrap_or(false) };
        let lasts = tokio::spawn(lasts);
        self.note(format!("{} is shut out on {}", worker.name, head.name));
        self.shut_out.push(ShutOut {
            machine,
            until,
            lasts,
        });
    }

    /// Who was shut out until now is let in again, on the head in charge, if
    /// there is one.
    async fn lets_in(&mut self) {
        let now = self.began.elapsed();
        if self.shut_out.iter().all(|out| out.until > now) {
            return;
        }
        let Some(by) = self.in_charge().await else {
            return;
        };
        let path = config::revoked_path(&self.machines[by].dir);
        for out in std::mem::take(&mut self.shut_out) {
            if out.until > now {
                self.shut_out.push(out);
                continue;
            }
            let worker = &self.machines[out.machine];
            revocation::unrevoke(&path, worker.id).unwrap();
            out.lasts.abort();
            self.note(format!(
                "{} is let in on {}",
                worker.name, self.machines[by].name
            ));
        }
    }

    /// Those that the head `by`, in charge now, does not refuse, though it was
    /// said that they were shut out for good.
    async fn has_let_in(&mut self, by: usize) -> Vec<String> {
        let refused = self.machines[by].refuses();
        let mut let_in = Vec::new();
        for out in std::mem::take(&mut self.shut_out) {
            let worker = &self.machines[out.machine];
            if out.lasts.await.unwrap() && !refused.contains(&worker.id) {
                let_in.push(format!("{} is not shut out any more", worker.name));
            }
        }
        let_in
    }

    /// The standby is given up, wherever it is and whatever it does, and another
    /// machine takes its place.
    async fn replaces_the_standby(&mut self) {
        let Some(active) = self.in_charge().await else {
            return;
        };
        let Some(standby) = self.standby_of(active).await else {
            return;
        };
        let Some(lost) = self.only_there(standby, active).await else {
            return;
        };
        let (head, given_up) = (&self.machines[active], &self.machines[standby]);
        let path = config::revoked_path(&head.dir);
        revocation::revoke(&path, given_up.id, &given_up.name).unwrap();
        self.note(format!(
            "{} is given up on {}, and what {} jobs printed or left with it",
            given_up.name,
            head.name,
            lost.len()
        ));
        self.lost.extend(lost);
        self.gets_a_standby().await;
    }

    /// The jobs that are over, of which the head `by`, in charge now, does not
    /// have what they printed and left, nor any machine but `there`.
    async fn only_there(&self, there: usize, by: usize) -> Option<Vec<Uuid>> {
        let accepted = self.accepted.lock().unwrap().clone();
        let head = &self.machines[by];
        let socket = config::uds_socket_path(&head.dir);
        let (jobs, _) = ipc::list_jobs(&socket, true).await.ok()?;
        let over = jobs.iter().filter(|job| job.state == JobState::Done);
        let over = HashSet::<Uuid>::from_iter(over.map(|job| job.job_id));
        let refused = head.refuses();
        let machines = self.machines.iter().enumerate();
        let others = machines.filter(|(n, it)| *n != there && !refused.contains(&it.id));
        let others = Vec::from_iter(others.map(|(_, it)| config::jobs_dir(&it.dir)));
        let is_held = |job: Uuid| others.iter().any(|dir| dir.join(job.to_string()).exists());
        let is_only_there = |job: &&Accepted| {
            over.contains(&job.job_id) && !is_held(job.job_id) && !job.is_whole_in(&head.dir)
        };
        let lost = accepted.iter().filter(is_only_there);
        Some(lost.map(|job| job.job_id).collect())
    }

    /// Another machine becomes the standby of the head in charge, that has none:
    /// by somebody who tries again until it has worked.
    async fn gets_a_standby(&mut self) {
        let name = format!("head-{}", self.heads().len() + 1);
        let (dir, id, addr) = self.pool.standby_dir(&name, false);
        let mut new = Exposed::new(&name, (dir, id), Some(Cable::to(addr).await));
        let deadline = Instant::now() + Duration::from_secs(60);
        let list = loop {
            let now = self.began.elapsed();
            self.mends(|until, _| until <= now);
            if let Some(by) = self.in_charge().await {
                let socket = config::uds_socket_path(&self.machines[by].dir);
                let added = ipc::add_head(&socket, self.machines[by].entry(), new.entry());
                match added.await {
                    Ok(list) => break list,
                    // The other head did not hear of it, and is in charge now:
                    // with a standby, the one that gave it up.
                    Err(e) if e.to_string().contains("clusterd node revoke") => {
                        return self.note(format!("{name} is not needed: {e}"));
                    }
                    Err(e) => self.note(format!("{name} is not taken yet: {e}")),
                }
            }
            assert!(
                Instant::now() < deadline,
                "no other standby is taken:\n{}",
                self.log.join("\n")
            );
            tokio::time::sleep(Duration::from_millis(300)).await;
        };
        let known = HeadState {
            term: list.term,
            list: Some(list),
            ..Default::default()
        };
        known.save(&new.dir).unwrap();
        self.note(format!("{name} is the standby"));
        new.start();
        self.machines.push(new);
        self.submits_to(self.machines.len() - 1);
    }

    /// Goes on submitting jobs to the head `by` while that is in charge.
    fn submits_to(&mut self, by: usize) {
        let runs = self.pool.root.path().join("ran");
        let dir = self.machines[by].dir.clone();
        let accepted = self.accepted.clone();
        self.submits.push(tokio::spawn(async move {
            let socket = config::uds_socket_path(&dir);
            let term = || async {
                let said = heads_of(&dir).await.filter(|said| said.in_charge)?;
                Some(said.term)
            };
            for n in 0.. {
                tokio::time::sleep(Duration::from_millis(120)).await;
                let Some(before) = term().await else { continue };
                let ran = runs.join(format!("{by}-{n}"));
                let line = format!("job {n} of head {by}");
                // Some print more than is sent in one go, or leave as much.
                let (lines, leaves) = match n % 8 {
                    0 => (50_000, false),
                    4 => (20_000, true),
                    _ => (1, false),
                };
                let print = format!("yes '{line}' | head -n {lines}");
                let leave = if leaves { "| tee result" } else { "" };
                let script = format!("echo ran >> {}; {print} {leave}", ran.display());
                let job = RunRequest {
                    collect: leaves,
                    ..job_request(&script, None)
                };
                let asked = Instant::now();
                let answer = ipc::submit(&socket, job);
                let answer = tokio::time::timeout(Duration::from_secs(20), answer).await;
                let answered = Instant::now();
                if let Ok(Ok(job)) = answer {
                    let term = term().await.filter(|after| *after == before);
                    accepted.lock().unwrap().push(Accepted {
                        by,
                        term,
                        asked,
                        answered,
                        confirmed: !job.unconfirmed,
                        job_id: job.job_id,
                        ran,
                        prints: (line, lines),
                        leaves,
                    });
                }
            }
        }));
    }

    /// Something goes wrong again and again, up to three things at a time,
    /// each for some seconds. Meanwhile machines join, and are shut out, and the
    /// standby is replaced.
    async fn rages(&mut self, lasts: Duration) {
        while self.began.elapsed() < lasts {
            tokio::time::sleep(self.dice.ms(50, 1500)).await;
            let now = self.began.elapsed();
            self.mends(|until, _| until <= now);
            self.lets_in().await;
            let heads = self.heads();
            match self.dice.below(24) {
                0 | 1 if self.machines.len() - heads.len() < 5 => self.grows().await,
                2 | 3 => self.shuts_one_out().await,
                4 if heads.len() < 4 => self.replaces_the_standby().await,
                _ => {}
            }
            if self.faults.len() == 3 || self.dice.below(3) == 0 {
                continue;
            }
            let head = self.dice.one_of(&self.heads());
            let any = self.dice.below(self.machines.len() as u64) as usize;
            let slow = self.dice.one_of(&[50, 200, 700, 1500, 3000, 5000]);
            let (machine, fault) = match self.dice.below(10) {
                0..=2 => (head, Fault::CutOff),
                3..=5 => (any, Fault::Killed),
                6..=8 => (any, Fault::SlowDisk(slow)),
                _ => (any, Fault::NoRoom),
            };
            let kind = |fault: &Fault| std::mem::discriminant(fault);
            let mut there = self.faults.iter();
            if there.any(|(_, m, other)| *m == machine && kind(other) == kind(&fault)) {
                continue;
            }
            // Now and then it is over almost at once.
            let long = self.dice.ms(300, 12_000) / self.dice.one_of(&[1, 1, 1, 10]);
            self.breaks(machine, fault, now + long).await;
        }
        self.mends(|_, _| true);
    }

    /// The hardest thing to recover from: the head in charge is gone; of those
    /// whose votes the standby needs, one is lost for good once another has
    /// voted; the disks are slow; and the head is back. Returns who was lost.
    async fn has_a_last_act(&mut self) -> usize {
        let (active, term, _) = self.settles(None).await;
        let standby = self.standby_of(active).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        let workers = self.workers_of(active);
        let lost = self.dice.one_of(&workers);
        let slow = [0, 100, 500, 1500, 3000];
        let of_lost = 1000 + self.dice.one_of(&slow);
        let of_standby = self.dice.one_of(&slow);
        let gone = self.dice.one_of(&[Fault::CutOff, Fault::Killed]);
        for (machine, fault) in [
            (lost, Fault::SlowDisk(of_lost)),
            (standby, Fault::SlowDisk(of_standby)),
            (active, gone),
        ] {
            self.breaks(machine, fault, Duration::MAX).await;
        }

        let deadline = Instant::now() + Duration::from_secs(20);
        // With no other left, once the standby stands for election.
        let others = workers.iter().filter(|n| **n != lost);
        let mut others = Vec::from_iter(others.map(|n| self.machines[*n].dir.clone()));
        if others.is_empty() {
            others.push(self.machines[standby].dir.clone());
        }
        while !others.iter().any(|dir| term_of(dir) > term) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(self.dice.ms(0, 800)).await;
        self.breaks(lost, Fault::Killed, Duration::MAX).await;
        tokio::time::sleep(self.dice.ms(0, 3000)).await;
        self.mends(|_, machine| machine == active);
        lost
    }

    /// Waits until everything is in order: one head in charge, the other in
    /// step, and all workers there that it does not refuse, but for one that is
    /// `lost` for good. That takes 45 s at most, and no more than 25 s until a
    /// head can act. If that turns out to be the only one, because the other was
    /// in charge for a moment when it was given up, it gets another standby.
    /// Returns which head it is, its term, and after how long it could act.
    async fn settles(&mut self, lost: Option<usize>) -> (usize, u64, Duration) {
        let calm = Instant::now();
        let mut acts_after = None;
        while calm.elapsed() < Duration::from_secs(if acts_after.is_some() { 45 } else { 25 }) {
            if let Some(by) = self.in_charge().await {
                if heads_of(&self.machines[by].dir).await.is_none() {
                    acts_after.get_or_insert(calm.elapsed());
                    self.gets_a_standby().await;
                }
            }
            for by in self.heads() {
                let said = heads_of(&self.machines[by].dir).await;
                let Some(said) = said.filter(|said| said.in_charge) else {
                    continue;
                };
                let in_step = said.heads.iter().any(|h| h.eligible && !h.active);
                if in_step || said.witnessed {
                    acts_after.get_or_insert(calm.elapsed());
                }
                let mut workers = self.workers_of(by);
                workers.retain(|n| Some(*n) != lost);
                if in_step && said.members_up as usize == workers.len() {
                    return (by, said.term, acts_after.unwrap());
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        for by in self.heads() {
            let said = heads_of(&self.machines[by].dir).await;
            self.note(format!("{}: {said:?}", self.machines[by].name));
        }
        panic!(
            "everything should be in order by now:\n{}",
            self.log.join("\n")
        );
    }

    /// What is not as it should be with the jobs that were accepted, now that
    /// the head `by` is in charge of a cluster that is in order.
    async fn has_broken(&self, by: usize) -> Vec<String> {
        let mut broken = Vec::new();
        let accepted = self.accepted.lock().unwrap().clone();
        let confirmed: Vec<&Accepted> = accepted.iter().filter(|job| job.confirmed).collect();
        // One head at a time says what counts.
        for (old, new) in confirmed
            .iter()
            .flat_map(|old| confirmed.iter().map(move |new| (old, new)))
        {
            let (Some(term), Some(later)) = (old.term, new.term) else {
                continue;
            };
            if (later > term && new.answered < old.asked) || (later == term && new.by != old.by) {
                broken.push(format!("two heads were in charge: {old:?} and {new:?}"));
            }
        }
        // Every job that was confirmed is known, and ends, or was given up with
        // the machine that it was on.
        let socket = config::uds_socket_path(&self.machines[by].dir);
        let deadline = Instant::now() + Duration::from_secs(300);
        let given_up = |job: &JobInfo| {
            job.state == JobState::Failed && job.note.contains("was shut out of the cluster")
        };
        let known = loop {
            let jobs = ipc::list_jobs(&socket, true).await.map(|(jobs, _)| jobs);
            let ended = |job: &JobInfo| job.state == JobState::Done || given_up(job);
            match jobs {
                Ok(jobs) if jobs.iter().all(ended) => break jobs,
                still if Instant::now() > deadline => {
                    broken.push(format!("not all jobs have ended: {still:?}"));
                    break still.unwrap_or_default();
                }
                _ => tokio::time::sleep(Duration::from_millis(200)).await,
            }
        };
        for job in &confirmed {
            if !known.iter().any(|known| known.job_id == job.job_id) {
                broken.push(format!("a job is lost: {job:?}"));
            }
        }
        let given_up = known.iter().filter(|job| given_up(job));
        let given_up = HashSet::<Uuid>::from_iter(given_up.map(|job| job.job_id));
        let mut confirmed = confirmed;
        confirmed.retain(|job| !given_up.contains(&job.job_id));
        // What it printed and left is there, whole; and soon on the standby too.
        let standby = self.standby_of(by).await.unwrap();
        for (head, name) in [(by, "the head in charge"), (standby, "the standby")] {
            let dir = &self.machines[head].dir;
            let lacks =
                |job: &&&Accepted| !self.lost.contains(&job.job_id) && !job.is_whole_in(dir);
            let all_there = || async { (!confirmed.iter().any(|job| lacks(&job))).then_some(()) };
            if wait_for(all_there).await.is_none() {
                let without = Vec::from_iter(confirmed.iter().filter(lacks));
                broken.push(format!(
                    "{name} lacks what jobs printed or left: {without:?}"
                ));
            }
        }
        // Then no machine holds it any more, but for a head that was replaced.
        let refused = self.machines[by].refuses();
        let there = self.machines.iter().filter(|m| !refused.contains(&m.id));
        let there = Vec::from_iter(there);
        let holds = |machine: &Exposed| {
            let held = std::fs::read_dir(config::jobs_dir(&machine.dir));
            held.map_or(0, Iterator::count)
        };
        let none_held = || async { there.iter().all(|m| holds(m) == 0).then_some(()) };
        if wait_for(none_held).await.is_none() {
            let held = there.iter().map(|m| (&m.name, holds(m)));
            broken.push(format!("jobs are held still: {:?}", Vec::from_iter(held)));
        }
        // And has run once. (One that was not confirmed may have been lost with
        // a head.)
        for job in &accepted {
            let runs = std::fs::read_to_string(&job.ran).map_or(0, |ran| ran.lines().count());
            let has_to = job.confirmed && !given_up.contains(&job.job_id);
            if runs > 1 || (runs == 0 && has_to) {
                broken.push(format!("a job has run {runs} times: {job:?}"));
            }
        }
        broken
    }

    /// The whole of it. Returns what it came to.
    async fn passes(seed: u64) -> String {
        let mut storm = Self::gathers(seed).await;
        storm.rages(Duration::from_secs(40)).await;
        let lost = match storm.dice.below(2) {
            0 => None,
            _ => Some(storm.has_a_last_act().await),
        };
        let calm = Instant::now();
        let (by, term, acts_after) = storm.settles(lost).await;
        let settled_after = calm.elapsed();
        storm.submits.iter().for_each(JoinHandle::abort);
        let workers = storm.workers_of(by).len();
        let mut broken = storm.has_let_in(by).await;
        // Now every worker is let in, and rid of what was given up.
        let path = config::revoked_path(&storm.machines[by].dir);
        for worker in storm.machines.iter().filter(|it| it.cable.is_none()) {
            revocation::unrevoke(&path, worker.id).unwrap();
        }
        storm.mends(|_, _| true);
        broken.extend(storm.has_broken(by).await);
        for machine in &mut storm.machines {
            if let Some(agent) = machine.agent.take() {
                if agent.is_finished() {
                    broken.push(format!("{} has stopped: {:?}", machine.name, agent.await));
                } else {
                    stop(agent).await;
                }
            }
        }
        assert!(
            broken.is_empty(),
            "{}\nin the storm of seed {seed}:\n{}",
            broken.join("\n"),
            storm.log.join("\n")
        );
        let accepted = storm.accepted.lock().unwrap();
        let confirmed = accepted.iter().filter(|job| job.confirmed).count();
        let heads = storm.heads().len();
        format!(
            "{} jobs accepted, {confirmed} of them confirmed; what {} printed or left was given up \
             with a head; up to term {term}; 2 heads of {heads} and {workers} workers of {} in the \
             end; once it was calm, a head that could act after {acts_after:.1?}, all in order \
             after {settled_after:.1?}",
            accepted.len(),
            storm.lost.len(),
            storm.machines.len() - heads
        )
    }
}

/// Two heads and two or three workers, for 40 s in which machines are cut off,
/// killed, slow, or without room on their disks, at random, while jobs are
/// submitted all the time, other machines join, some are shut out, and the
/// standby is replaced. Whatever happens: there is one head in charge at a time;
/// what it confirms is not lost, and runs once, and what it prints and leaves is
/// there, unless its machine was shut out, or the only head that had it was given
/// up; who was shut out, for certain, stays out; and once it is calm, all is in
/// order again, without anybody doing anything.
///
/// Each takes one to two minutes, so none is run unless asked for:
///
/// ```text
/// STORMS=8 cargo test -p clusterd-core --test integration -- --ignored storm --nocapture
/// ```
///
/// With `SEED` they are those from that number on, as another run named them.
/// What happens is the same then, but not at the same instant. With
/// `LOG=clusterd_core=debug`, or `info`, it shows what all of the agents log:
/// for one storm at a time, or nobody can tell who says what.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "takes minutes; see its documentation"]
async fn a_storm_of_failures_costs_no_job_and_ends_with_all_in_order() {
    if let Ok(what) = std::env::var("LOG") {
        let filter = tracing_subscriber::EnvFilter::new(what);
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .init();
    }
    let of = |name: &str| std::env::var(name).ok()?.parse::<u64>().ok();
    let since_1970 = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    let first = of("SEED").unwrap_or(since_1970.unwrap().as_secs());
    let mut seeds = first..first + of("STORMS").unwrap_or(4);
    // Four at a time: with more, this machine would be what is slow.
    let mut failed = 0;
    let mut under_way = tokio::task::JoinSet::new();
    loop {
        while under_way.len() < 4 {
            let Some(seed) = seeds.next() else { break };
            under_way.spawn(async move {
                let storm = tokio::spawn(Storm::passes(seed)).await;
                (seed, storm)
            });
        }
        match under_way.join_next().await {
            Some(Ok((seed, Ok(came_to)))) => println!("seed {seed}: {came_to}"),
            Some(_) => failed += 1,
            None => break,
        }
    }
    assert_eq!(failed, 0, "storms that broke something");
}
