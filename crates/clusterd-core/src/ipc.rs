//! Local control-socket protocol between the `clusterd` CLI and a running
//! agent. Deliberately separate from `clusterd-proto`'s `Message` type:
//! this never crosses a node boundary (see architecture doc — the CLI only
//! ever talks to the agent on the same machine over a Unix domain socket),
//! so it needs no authentication beyond the socket's file permissions and
//! has no reason to share a wire format with the cross-node protocol.
//!
//! It does need a version, though. The CLI and the agent are the same
//! binary, but not necessarily the same *build*: after the binary on disk
//! is replaced, the agent started from the old one keeps running until it
//! is restarted. Every frame therefore starts with
//! [`LOCAL_PROTOCOL_VERSION`], and a mismatch is reported as such instead
//! of being decoded into nonsense.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use clusterd_proto::pb::local as pb;
use futures_util::{SinkExt, StreamExt};
use tokio::net::{UnixListener, UnixStream};
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use uuid::Uuid;

use crate::error::Error;
use crate::nodes::{NodeStatus, NodeTable};

/// Sent as the first two bytes of every frame, big-endian, in both
/// directions. What follows it is Protocol Buffers (`proto/local.proto` in
/// `clusterd-proto`), so requests and fields can be added without changing
/// this number; it changes only if existing ones come to mean something
/// else. Version 4 is the first in Protocol Buffers.
pub const LOCAL_PROTOCOL_VERSION: u16 = 4;

const MAX_LOCAL_FRAME_LEN: usize = 4 * 1024 * 1024;

/// Longest path a Unix socket can be bound to: the size of
/// `sockaddr_un.sun_path` (108 bytes on Linux, 104 on macOS and the BSDs)
/// minus its terminating NUL.
#[cfg(target_os = "linux")]
pub const MAX_SOCKET_PATH_LEN: usize = 107;
#[cfg(not(target_os = "linux"))]
pub const MAX_SOCKET_PATH_LEN: usize = 103;

/// Pause after a failed `accept` before trying again; see `serve`.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(100);

/// How long the agent waits for a connected client to send its request,
/// and how long the client waits for the whole exchange. Both ends are on
/// one machine and the answer comes from memory, so this is generous; it
/// exists so that a stuck peer cannot hold the other for ever.
pub const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(5);

fn local_codec() -> LengthDelimitedCodec {
    LengthDelimitedCodec::builder()
        .max_frame_length(MAX_LOCAL_FRAME_LEN)
        .new_codec()
}

/// Encodes `body` behind the version prefix. `None` if the result would not
/// fit in one frame.
fn encode_frame(body: &impl clusterd_proto::prost::Message) -> Option<Bytes> {
    let mut frame = LOCAL_PROTOCOL_VERSION.to_be_bytes().to_vec();
    frame.extend_from_slice(&body.encode_to_vec());
    (frame.len() <= MAX_LOCAL_FRAME_LEN).then(|| Bytes::from(frame))
}

/// Checks the version prefix of `frame`, then decodes what follows it.
fn decode_frame<M: clusterd_proto::prost::Message + Default>(frame: &[u8]) -> Result<M, Error> {
    let Some((version, body)) = frame.split_first_chunk::<2>() else {
        return Err(Error::LocalVersionMismatch);
    };
    if u16::from_be_bytes(*version) != LOCAL_PROTOCOL_VERSION {
        return Err(Error::LocalVersionMismatch);
    }
    M::decode(body).map_err(|e| Error::LocalIpc(format!("decoding: {e}")))
}

fn error_response(message: String) -> pb::Response {
    pb::Response {
        body: Some(pb::response::Body::Error(message)),
    }
}

impl From<NodeStatus> for pb::NodeStatus {
    fn from(status: NodeStatus) -> Self {
        Self {
            node_id: status.node_id.as_bytes().to_vec(),
            node_name: status.node_name,
            up: status.up,
            last_seen_secs_ago: status.last_seen_secs_ago,
            cpu_free_pct: status.cpu_free_pct,
            cpu_count: status.cpu_count,
            mem_total_bytes: status.mem_total_bytes,
            mem_free_bytes: status.mem_free_bytes,
            disk_free_bytes: status.disk_free_bytes,
            running_jobs: status.running_jobs as u64,
            agent_version: status.agent_version,
            cert_days_left: status.cert_days_left,
        }
    }
}

impl TryFrom<pb::NodeStatus> for NodeStatus {
    type Error = Error;

    fn try_from(status: pb::NodeStatus) -> Result<Self, Error> {
        Ok(Self {
            node_id: Uuid::from_slice(&status.node_id)
                .map_err(|_| Error::LocalIpc("the agent sent a malformed node id".to_string()))?,
            node_name: status.node_name,
            up: status.up,
            last_seen_secs_ago: status.last_seen_secs_ago,
            cpu_free_pct: status.cpu_free_pct,
            cpu_count: status.cpu_count,
            mem_total_bytes: status.mem_total_bytes,
            mem_free_bytes: status.mem_free_bytes,
            disk_free_bytes: status.disk_free_bytes,
            running_jobs: usize::try_from(status.running_jobs).unwrap_or(usize::MAX),
            agent_version: status.agent_version,
            cert_days_left: status.cert_days_left,
        })
    }
}

/// Fails with a clear message if `socket_path` is too long to bind a Unix
/// socket to. Checked by `clusterd init` as well as at agent start-up, so a
/// too-deep data directory is reported before anything is written to it.
pub fn check_socket_path(socket_path: &Path) -> Result<(), Error> {
    let len = socket_path.as_os_str().len();
    if len > MAX_SOCKET_PATH_LEN {
        return Err(Error::SocketPathTooLong {
            path: socket_path.to_path_buf(),
            len,
            max: MAX_SOCKET_PATH_LEN,
        });
    }
    Ok(())
}

/// Removes the control socket's file when dropped, so that an agent which
/// stops in an orderly way leaves nothing behind. Keep it alive for as long
/// as the listener it came with is in use.
#[derive(Debug)]
pub struct SocketFile(PathBuf);

impl Drop for SocketFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Binds the local control socket. Called at start-up, before the agent
/// starts serving anything, so that a failure stops the agent with a clear
/// error instead of leaving a head running without `clusterd status`.
///
/// The socket is made accessible to its owner only, whatever the umask:
/// who may talk to the agent should not depend on the shell the agent
/// happened to be started from.
///
/// The caller must hold the data-directory lock (see `agent::run`): that
/// guarantees no other agent is using this socket, so a file already at the
/// path is a leftover from a crash and is safe to remove.
pub fn bind(socket_path: &Path) -> Result<(UnixListener, SocketFile), Error> {
    check_socket_path(socket_path)?;
    let bind_error = |source| Error::BindControlSocket {
        path: socket_path.to_path_buf(),
        source,
    };
    let _ = std::fs::remove_file(socket_path);
    let listener = UnixListener::bind(socket_path).map_err(bind_error)?;
    let socket_file = SocketFile(socket_path.to_path_buf());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
            .map_err(bind_error)?;
    }
    tracing::info!(
        "local control socket listening at {}",
        socket_path.display()
    );
    Ok((listener, socket_file))
}

/// Runs forever, accepting connections from `clusterd status` (or future
/// local subcommands) and answering from the live `node_table`. Only the
/// head runs this — workers have no local status to serve, since the CLI
/// experience is "SSH into the head and run commands there."
pub async fn serve(listener: UnixListener, node_table: Arc<Mutex<NodeTable>>) {
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _addr)) => stream,
            Err(e) => {
                // Transient (e.g. out of file descriptors): pause so a
                // persistent error doesn't spin, then keep serving.
                tracing::warn!("accepting a local control connection failed ({e}); retrying");
                tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
                continue;
            }
        };
        let node_table = node_table.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, node_table).await {
                tracing::debug!("local control connection ended: {}", e.chain());
            }
        });
    }
}

async fn handle_connection(
    stream: UnixStream,
    node_table: Arc<Mutex<NodeTable>>,
) -> Result<(), Error> {
    let mut framed = Framed::new(stream, local_codec());
    let frame = match tokio::time::timeout(EXCHANGE_TIMEOUT, framed.next()).await {
        Err(_) => return Err(Error::LocalTimeout(EXCHANGE_TIMEOUT)),
        Ok(None) => return Ok(()), // peer left without asking anything
        Ok(Some(frame)) => frame?,
    };

    let response = match decode_frame::<pb::Request>(&frame) {
        Ok(pb::Request {
            body: Some(pb::request::Body::Status(_)),
        }) => {
            let statuses = node_table
                .lock()
                .expect("node table mutex poisoned")
                .snapshot();
            pb::Response {
                body: Some(pb::response::Body::Status(pb::StatusResponse {
                    nodes: statuses.into_iter().map(Into::into).collect(),
                })),
            }
        }
        // A well-formed request of a kind this agent has no name for: one
        // added by a later version of the command.
        Ok(pb::Request { body: None }) => error_response(
            "the running agent does not know this request: it is older than this command. \
             Restart the agent so that both come from the same binary"
                .to_string(),
        ),
        // The client recognises a version mismatch from this reply's own
        // version prefix; the text is for a client that somehow does not.
        Err(e) => {
            tracing::debug!("unusable local request: {e}");
            error_response(e.to_string())
        }
    };

    let encoded = match encode_frame(&response) {
        Some(encoded) => encoded,
        // Say so, rather than fail to send and leave the client looking at
        // a closed connection.
        None => encode_frame(&error_response(format!(
            "the reply is larger than the {MAX_LOCAL_FRAME_LEN}-byte limit of the control socket"
        )))
        .expect("a short error message fits in a frame"),
    };
    framed.send(encoded).await?;
    Ok(())
}

/// Client side, used by the `clusterd status` subcommand.
pub async fn query_status(socket_path: &Path) -> Result<Vec<NodeStatus>, Error> {
    match tokio::time::timeout(EXCHANGE_TIMEOUT, exchange(socket_path)).await {
        Ok(result) => result,
        Err(_) => Err(Error::LocalTimeout(EXCHANGE_TIMEOUT)),
    }
}

async fn exchange(socket_path: &Path) -> Result<Vec<NodeStatus>, Error> {
    let stream = UnixStream::connect(socket_path)
        .await
        .map_err(|source| Error::UdsConnect {
            path: socket_path.to_path_buf(),
            source,
        })?;
    let mut framed = Framed::new(stream, local_codec());

    let request = pb::Request {
        body: Some(pb::request::Body::Status(pb::StatusRequest {})),
    };
    framed
        .send(encode_frame(&request).expect("a request fits in a frame"))
        .await?;

    let frame = framed.next().await.ok_or_else(|| {
        Error::LocalIpc("the agent closed the connection without answering".to_string())
    })??;
    match decode_frame::<pb::Response>(&frame)?.body {
        Some(pb::response::Body::Status(status)) => {
            status.nodes.into_iter().map(TryInto::try_into).collect()
        }
        Some(pb::response::Body::Error(message)) => Err(Error::LocalIpc(message)),
        None => Err(Error::LocalIpc(
            "the agent sent a kind of reply this command does not know: it is newer than \
             this command"
                .to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nodes::HeartbeatSnapshot;
    use std::time::SystemTime;
    use uuid::Uuid;

    fn empty_table() -> Arc<Mutex<NodeTable>> {
        Arc::new(Mutex::new(NodeTable::new(Duration::from_secs(15))))
    }

    fn expiry() -> SystemTime {
        SystemTime::now() + Duration::from_secs(60 * 86_400 + 3_600)
    }

    fn snapshot() -> HeartbeatSnapshot {
        HeartbeatSnapshot {
            cpu_free_pct: 80.0,
            cpu_count: 4,
            mem_total_bytes: 16_000_000_000,
            mem_free_bytes: 8_000_000_000,
            disk_free_bytes: 1_000,
            running_jobs: vec![],
            agent_version: "0.1.0".to_string(),
            reported_at: SystemTime::now(),
        }
    }

    #[test]
    fn socket_path_at_the_limit_is_accepted() {
        let path = format!("/{}", "a".repeat(MAX_SOCKET_PATH_LEN - 1));
        assert!(check_socket_path(Path::new(&path)).is_ok());
    }

    #[test]
    fn socket_path_over_the_limit_is_rejected_with_its_length() {
        let path = format!("/{}", "a".repeat(MAX_SOCKET_PATH_LEN));
        match check_socket_path(Path::new(&path)) {
            Err(Error::SocketPathTooLong { len, max, .. }) => {
                assert_eq!(len, MAX_SOCKET_PATH_LEN + 1);
                assert_eq!(max, MAX_SOCKET_PATH_LEN);
            }
            other => panic!("expected SocketPathTooLong, got {other:?}"),
        }
    }

    #[test]
    fn bind_refuses_a_too_long_path_instead_of_failing_later() {
        let path = format!("/{}", "a".repeat(MAX_SOCKET_PATH_LEN));
        assert!(matches!(
            bind(Path::new(&path)),
            Err(Error::SocketPathTooLong { .. })
        ));
    }

    #[tokio::test]
    async fn bind_replaces_a_stale_socket_file_and_serves_status() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        std::fs::write(&path, b"left over from a crash").unwrap();

        let (listener, _socket_file) = bind(&path).unwrap();
        tokio::spawn(serve(listener, empty_table()));

        let statuses = query_status(&path).await.unwrap();
        assert!(statuses.is_empty());
    }

    #[tokio::test]
    async fn status_round_trips_every_field() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let (listener, _socket_file) = bind(&path).unwrap();
        let table = empty_table();
        let node_id = Uuid::now_v7();
        table
            .lock()
            .unwrap()
            .record_heartbeat(node_id, "node-a".into(), expiry(), snapshot());
        tokio::spawn(serve(listener, table));

        let statuses = query_status(&path).await.unwrap();
        assert_eq!(statuses.len(), 1);
        let status = &statuses[0];
        assert_eq!(status.node_id, node_id);
        assert_eq!(status.node_name, "node-a");
        assert!(status.up);
        assert_eq!(status.cpu_count, 4);
        assert_eq!(status.mem_total_bytes, 16_000_000_000);
        assert_eq!(status.agent_version, "0.1.0");
        assert_eq!(status.cert_days_left, 60);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn socket_is_owner_only_and_removed_when_its_guard_is_dropped() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let (listener, socket_file) = bind(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        drop(listener);
        assert!(
            path.exists(),
            "closing the listener does not remove the file"
        );
        drop(socket_file);
        assert!(!path.exists());
    }

    /// Sends `frame` to the agent at `path` as-is and returns its reply.
    async fn raw_exchange(path: &Path, frame: Vec<u8>) -> Vec<u8> {
        let stream = UnixStream::connect(path).await.unwrap();
        let mut framed = Framed::new(stream, local_codec());
        framed.send(Bytes::from(frame)).await.unwrap();
        framed.next().await.unwrap().unwrap().to_vec()
    }

    fn error_of(reply: &[u8]) -> String {
        match decode_frame::<pb::Response>(reply).unwrap().body {
            Some(pb::response::Body::Error(message)) => message,
            other => panic!("expected an error reply, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn agent_answers_a_request_of_another_version_with_its_own_version() {
        // What a `clusterd` command from a build with another version of
        // this protocol would send.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let (listener, _socket_file) = bind(&path).unwrap();
        tokio::spawn(serve(listener, empty_table()));

        let mut other_version = (LOCAL_PROTOCOL_VERSION + 1).to_be_bytes().to_vec();
        other_version.extend_from_slice(&[0x0a, 0x00]);
        let reply = raw_exchange(&path, other_version).await;
        assert_eq!(reply[..2], LOCAL_PROTOCOL_VERSION.to_be_bytes());
        assert!(error_of(&reply).contains("different version"));

        // And the unprefixed request of the first version of all.
        let reply = raw_exchange(&path, vec![0, 0, 0, 0]).await;
        assert!(error_of(&reply).contains("different version"));
    }

    #[tokio::test]
    async fn client_reports_an_agent_of_another_version_as_such() {
        // An agent left running across an upgrade answers in the format of
        // its own version.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let (listener, _socket_file) = bind(&path).unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut framed = Framed::new(stream, local_codec());
            let _request = framed.next().await;
            let mut old_reply = (LOCAL_PROTOCOL_VERSION - 1).to_be_bytes().to_vec();
            old_reply.extend_from_slice(b"whatever that version said");
            framed.send(Bytes::from(old_reply)).await.unwrap();
        });

        assert!(matches!(
            query_status(&path).await,
            Err(Error::LocalVersionMismatch)
        ));
    }

    #[tokio::test]
    async fn request_added_by_a_later_version_gets_an_explanation() {
        // Same protocol version, but a request this agent has never heard
        // of (field 100): the command is newer than the agent.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let (listener, _socket_file) = bind(&path).unwrap();
        tokio::spawn(serve(listener, empty_table()));

        let mut frame = LOCAL_PROTOCOL_VERSION.to_be_bytes().to_vec();
        frame.extend_from_slice(&[0xa2, 0x06, 0x00]);
        let reply = raw_exchange(&path, frame).await;
        assert!(error_of(&reply).contains("older than this command"));
    }

    #[tokio::test]
    async fn oversized_reply_is_reported_instead_of_dropping_the_connection() {
        // Regression test: a status reply over the frame limit failed to
        // send, and `clusterd status` reported only a closed connection.
        // The protocol no longer lets a node name get this large, but the
        // control socket must not depend on that.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let (listener, _socket_file) = bind(&path).unwrap();
        let table = empty_table();
        table.lock().unwrap().record_heartbeat(
            Uuid::now_v7(),
            "n".repeat(MAX_LOCAL_FRAME_LEN + 1),
            expiry(),
            snapshot(),
        );
        tokio::spawn(serve(listener, table));

        match query_status(&path).await {
            Err(Error::LocalIpc(message)) => assert!(message.contains("larger than")),
            other => panic!("expected a too-large error, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn garbage_request_gets_an_error_reply() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let (listener, _socket_file) = bind(&path).unwrap();
        tokio::spawn(serve(listener, empty_table()));

        let mut frame = LOCAL_PROTOCOL_VERSION.to_be_bytes().to_vec();
        frame.extend_from_slice(&[0xff; 16]);
        let reply = raw_exchange(&path, frame).await;
        assert!(error_of(&reply).contains("decoding"));
    }
}
