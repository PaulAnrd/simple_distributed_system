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
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use clusterd_proto::pb::local as pb;
use clusterd_proto::JobSpec;
use futures_util::{SinkExt, StreamExt};
use tokio::net::{UnixListener, UnixStream};
use tokio_util::codec::{Framed, LengthDelimitedCodec};
use uuid::Uuid;

use crate::error::Error;
use crate::jobs::kept::Kept;
use crate::jobs::manager::{HeadsView, Jobs};
use crate::jobs::{JobState, JobView, Submission, DEFAULT_MAX_JOB_FILES, DEFAULT_MAX_JOB_OUTPUT};
use crate::nodes::{NodeStatus, NodeTable};
use crate::repeated::Repeated;
use crate::upgrade::{Order, Progress, State, Upgrades};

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
/// and how long the client waits for an answer that comes from memory,
/// which is that to `status`. Both ends are on one machine, so this is
/// generous; it exists so that a stuck peer cannot hold the other for ever.
pub const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long the client waits for anything that the head's record has a part
/// in: what is known of a job, a job accepted or cancelled, a standby head
/// added. One thing at a time is done with that record, and every change
/// is written to the head's disk first, which may be busy for seconds; and
/// with a standby, the head answers about a change once the standby has it,
/// too, whose disk may be busy, or which may just have been lost.
pub const RECORD_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the client waits for an upgrade to be under way: for the head
/// itself, until it has copied the new executable and checked it.
pub const UPGRADE_TIMEOUT: Duration = Duration::from_secs(60);

/// What the heads of a cluster with several look like, from one of them.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct HeadsStatus {
    pub term: u64,
    pub in_charge: bool,
    pub heads: Vec<HeadStatus>,
    pub members: u32,
    pub members_up: u32,
    pub majority: u32,
    pub witnessed: bool,
    pub heard_ms_ago: Option<u64>,
    pub standby_rows_left: u64,
    pub standby_bytes_left: u64,
    /// How many files that jobs printed or left are on the standby, which was
    /// in charge before, and not on the head in charge yet.
    pub files_to_come: u64,
    /// What is wrong with the disk of the head in charge, while it answers
    /// nobody for that reason; empty otherwise.
    pub disk_trouble: String,
    /// What keeps the standby from keeping its copy, as it says itself;
    /// empty if nothing does.
    pub copy_trouble: String,
    /// What keeps the standby from taking over, if it has lost the head in
    /// charge and something does; empty otherwise.
    pub takeover_trouble: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HeadStatus {
    pub node_id: Uuid,
    pub name: String,
    pub addrs: Vec<String>,
    pub active: bool,
    pub eligible: bool,
    pub connected: bool,
    pub this_one: bool,
}

impl HeadsStatus {
    /// What the head in charge shows of its view; `None` with one head —
    /// unless it had a standby, and has to wait still for enough workers to
    /// know that it may not take over.
    pub fn of_head_in_charge(view: &HeadsView) -> Option<Self> {
        let list = view.list.as_ref()?;
        if list.heads.len() < 2 && view.witnessed {
            return None;
        }
        Some(Self {
            term: view.term,
            in_charge: true,
            heads: list
                .heads
                .iter()
                .map(|head| HeadStatus {
                    node_id: head.node_id,
                    name: head.name.clone(),
                    addrs: head.addrs.clone(),
                    active: head.node_id == list.active,
                    eligible: head.eligible,
                    connected: head.node_id == view.me
                        || view
                            .standby
                            .as_ref()
                            .is_some_and(|standby| standby.node_id == head.node_id),
                    this_one: head.node_id == view.me,
                })
                .collect(),
            members: list.members.len() as u32,
            members_up: view.members_up as u32,
            majority: list.majority() as u32,
            witnessed: view.witnessed,
            heard_ms_ago: None,
            standby_rows_left: view.standby.as_ref().map_or(0, |s| s.rows_left as u64),
            standby_bytes_left: view.standby.as_ref().map_or(0, |s| s.bytes_left),
            files_to_come: view.standby.as_ref().map_or(0, |s| s.files_to_come as u64),
            disk_trouble: String::new(),
            copy_trouble: view
                .standby
                .as_ref()
                .and_then(|standby| standby.trouble.clone())
                .unwrap_or_default(),
            takeover_trouble: String::new(),
        })
    }

    /// The head in charge, as this view knows it.
    pub fn active(&self) -> Option<&HeadStatus> {
        self.heads.iter().find(|head| head.active)
    }

    /// Whether this head was in charge, and stands for election to know
    /// whether it still is.
    pub fn stands_again(&self) -> bool {
        !self.in_charge && self.active().is_some_and(|head| head.this_one)
    }
}

impl From<HeadsStatus> for pb::HeadsStatus {
    fn from(status: HeadsStatus) -> Self {
        Self {
            term: status.term,
            in_charge: status.in_charge,
            heads: status
                .heads
                .into_iter()
                .map(|head| pb::HeadStatus {
                    node_id: head.node_id.as_bytes().to_vec(),
                    name: head.name,
                    addrs: head.addrs,
                    active: head.active,
                    eligible: head.eligible,
                    connected: head.connected,
                    this_one: head.this_one,
                })
                .collect(),
            members: status.members,
            members_up: status.members_up,
            majority: status.majority,
            witnessed: status.witnessed,
            heard_ms_ago: status.heard_ms_ago,
            standby_rows_left: status.standby_rows_left,
            standby_bytes_left: status.standby_bytes_left,
            files_to_come: status.files_to_come,
            disk_trouble: status.disk_trouble,
            copy_trouble: status.copy_trouble,
            takeover_trouble: status.takeover_trouble,
        }
    }
}

impl TryFrom<pb::HeadsStatus> for HeadsStatus {
    type Error = Error;

    fn try_from(status: pb::HeadsStatus) -> Result<Self, Error> {
        Ok(Self {
            term: status.term,
            in_charge: status.in_charge,
            heads: status
                .heads
                .into_iter()
                .map(|head| {
                    Ok(HeadStatus {
                        node_id: Uuid::from_slice(&head.node_id).map_err(|_| {
                            Error::LocalIpc("the agent sent a malformed node id".to_string())
                        })?,
                        name: head.name,
                        addrs: head.addrs,
                        active: head.active,
                        eligible: head.eligible,
                        connected: head.connected,
                        this_one: head.this_one,
                    })
                })
                .collect::<Result<_, Error>>()?,
            members: status.members,
            members_up: status.members_up,
            majority: status.majority,
            witnessed: status.witnessed,
            heard_ms_ago: status.heard_ms_ago,
            standby_rows_left: status.standby_rows_left,
            standby_bytes_left: status.standby_bytes_left,
            files_to_come: status.files_to_come,
            disk_trouble: status.disk_trouble,
            copy_trouble: status.copy_trouble,
            takeover_trouble: status.takeover_trouble,
        })
    }
}

/// What a head says of the heads, when asked; `None` in a cluster with one.
pub type HeadsReport = Arc<dyn Fn() -> Option<HeadsStatus> + Send + Sync>;

/// How much of a list of jobs one frame carries, or a little more: a job
/// is not split, and may take up some tens of kilobytes.
const LIST_PIECE: usize = 1024 * 1024;
/// How much of a job's output one frame carries.
const LOG_PIECE: usize = 64 * 1024;
/// How often the agent looks for more output of a job that is being
/// followed.
const LOG_POLL: Duration = Duration::from_millis(200);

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
            platform: status.platform,
            build: status.build.map_or(Vec::new(), |build| build.to_vec()),
            upgrade: status.upgrade.map(|progress| pb::UpgradeProgress {
                state: progress.state.name().to_string(),
                have: progress.have,
                size: progress.size,
                sha256: progress.sha256.to_vec(),
                reason: match progress.state {
                    State::Failed(reason) => reason,
                    _ => String::new(),
                },
            }),
            problem: status.problem.unwrap_or_default(),
        }
    }
}

/// A SHA-256 the agent sent.
fn digest_in(bytes: &[u8]) -> Result<[u8; 32], Error> {
    bytes
        .try_into()
        .map_err(|_| Error::LocalIpc("a SHA-256 is not 32 bytes long".to_string()))
}

fn node_id_in(bytes: &[u8]) -> Result<Uuid, Error> {
    Uuid::from_slice(bytes).map_err(|_| Error::LocalIpc("a malformed node id".to_string()))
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
            platform: status.platform,
            build: match status.build.as_slice() {
                [] => None,
                build => Some(digest_in(build)?),
            },
            upgrade: match status.upgrade {
                None => None,
                Some(progress) => Some(Progress {
                    state: State::from_name(&progress.state, progress.reason).ok_or_else(|| {
                        Error::LocalIpc(format!(
                            "the agent says an upgrade is {:?}, which this command does \
                                 not know",
                            progress.state
                        ))
                    })?,
                    have: progress.have,
                    size: progress.size,
                    sha256: digest_in(&progress.sha256)?,
                }),
            },
            problem: Some(status.problem).filter(|problem| !problem.is_empty()),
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

fn job_info(view: JobView) -> pb::JobInfo {
    let JobView {
        record,
        waiting_for,
        node_up,
        confirmed,
    } = view;
    let ms = |time: SystemTime| {
        time.duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |since| {
                u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
            })
    };
    pb::JobInfo {
        number: record.number,
        job_id: record.id.as_bytes().to_vec(),
        state: record.state.as_str().to_string(),
        argv: record.spec.argv,
        cpus: record.spec.cpus,
        mem_bytes: record.spec.mem_bytes,
        pinned_node: record.pinned.unwrap_or_default(),
        node_name: record.node.map(|(_, name)| name).unwrap_or_default(),
        node_up,
        submitted_unix_ms: ms(record.submitted),
        started_unix_ms: record.started.map(ms),
        finished_unix_ms: record.finished.map(ms),
        exit_code: record.exit_code.map(u32::from),
        signal: record.signal.map(u32::from),
        // One or the other: a job that is waiting has not failed.
        note: record.reason.unwrap_or(waiting_for),
        cwd: record.cwd.unwrap_or_default(),
        limits_enforced: record.limits_enforced,
        cancel_requested: record.cancel_requested,
        out_of_memory: record.out_of_memory,
        output_truncated: record.output_truncated,
        output_bytes: record.output_bytes,
        peak_mem_bytes: record.peak_mem_bytes,
        cpu_time_ms: record.cpu_time_ms,
        wall_time_ms: record.wall_time_ms,
        requested_cwd: record.spec.cwd,
        collect: record.spec.collect,
        input_bytes: record.spec.input_len,
        files_bytes: record.files_bytes,
        files_note: record.files_note.unwrap_or_default(),
        timed_out: record.timed_out,
        time_limit_secs: record.spec.time_limit_secs,
        attempt: record.attempt,
        retries: record.retries,
        earlier: record.earlier.unwrap_or_default(),
        service: record.service,
        move_after_secs: record.move_after_secs,
        has_previous: record.previous_id.is_some(),
        unconfirmed: !confirmed,
    }
}

/// A job as the command line is told about it.
#[derive(Debug, Clone, PartialEq)]
pub struct JobInfo {
    pub number: u64,
    pub job_id: Uuid,
    pub state: JobState,
    pub argv: Vec<String>,
    pub cpus: u32,
    pub mem_bytes: u64,
    /// The machine it was asked to run on, if one was named.
    pub pinned_node: Option<String>,
    /// The machine it was given to.
    pub node_name: Option<String>,
    /// Whether that machine is answering the head at the moment.
    pub node_up: bool,
    pub submitted: SystemTime,
    pub started: Option<SystemTime>,
    pub finished: Option<SystemTime>,
    pub exit_code: Option<u32>,
    pub signal: Option<u32>,
    /// Why it failed, or what it is waiting for; may be empty.
    pub note: String,
    /// The directory it ran in.
    pub cwd: Option<String>,
    /// The directory it was asked to run in.
    pub requested_cwd: String,
    pub limits_enforced: Option<bool>,
    pub cancel_requested: bool,
    pub out_of_memory: bool,
    pub output_truncated: bool,
    pub output_bytes: u64,
    pub peak_mem_bytes: Option<u64>,
    pub cpu_time_ms: Option<u64>,
    pub wall_time_ms: Option<u64>,
    /// Whether it runs in a directory of its own, from which the files it
    /// leaves are brought back.
    pub collect: bool,
    /// How much was sent with it, as the length of the archive.
    pub input_bytes: u64,
    /// How much the head has of the archive of the files it left; once
    /// the job has ended, all of it.
    pub files_bytes: u64,
    /// Something to know about those files.
    pub files_note: Option<String>,
    /// It was stopped for running longer than its time limit.
    pub timed_out: bool,
    /// The limit, in seconds; 0 for none.
    pub time_limit_secs: u64,
    /// Which run of it this is, counting from 1.
    pub attempt: u32,
    /// How many times it may be run again in all if it is lost.
    pub retries: u32,
    /// For a job that was run again: how the run before this one ended,
    /// or why it was lost.
    pub earlier: Option<String>,
    /// Kept running until it is cancelled.
    pub service: bool,
    /// How long its machine may be out of contact before it is started on
    /// another, as asked for; 0 for the default.
    pub move_after_secs: u64,
    /// What the run before this one wrote is kept.
    pub has_previous: bool,
    /// In the answer to `clusterd run` and `clusterd cancel`: what was
    /// asked is on record at the head in charge, and not yet at its
    /// standby. Should the head in charge be lost for good before it is, it
    /// is as if it had not been asked.
    pub unconfirmed: bool,
}

impl TryFrom<pb::JobInfo> for JobInfo {
    type Error = Error;

    fn try_from(job: pb::JobInfo) -> Result<Self, Error> {
        let time = |ms: u64| SystemTime::UNIX_EPOCH + Duration::from_millis(ms);
        let text = |text: String| (!text.is_empty()).then_some(text);
        Ok(Self {
            number: job.number,
            job_id: Uuid::from_slice(&job.job_id)
                .map_err(|_| Error::LocalIpc("the agent sent a malformed job id".to_string()))?,
            state: JobState::parse(&job.state).ok_or_else(|| {
                Error::LocalIpc(format!(
                    "the agent says job {} is {:?}, which this command does not know: the \
                     agent is newer than this command",
                    job.number, job.state
                ))
            })?,
            argv: job.argv,
            cpus: job.cpus,
            mem_bytes: job.mem_bytes,
            pinned_node: text(job.pinned_node),
            node_name: text(job.node_name),
            node_up: job.node_up,
            submitted: time(job.submitted_unix_ms),
            started: job.started_unix_ms.map(time),
            finished: job.finished_unix_ms.map(time),
            exit_code: job.exit_code,
            signal: job.signal,
            note: job.note,
            cwd: text(job.cwd),
            requested_cwd: job.requested_cwd,
            limits_enforced: job.limits_enforced,
            cancel_requested: job.cancel_requested,
            out_of_memory: job.out_of_memory,
            output_truncated: job.output_truncated,
            output_bytes: job.output_bytes,
            peak_mem_bytes: job.peak_mem_bytes,
            cpu_time_ms: job.cpu_time_ms,
            wall_time_ms: job.wall_time_ms,
            collect: job.collect,
            input_bytes: job.input_bytes,
            files_bytes: job.files_bytes,
            files_note: text(job.files_note),
            timed_out: job.timed_out,
            time_limit_secs: job.time_limit_secs,
            // An agent from before jobs were run again does not say.
            attempt: job.attempt.max(1),
            retries: job.retries,
            earlier: text(job.earlier),
            service: job.service,
            move_after_secs: job.move_after_secs,
            has_previous: job.has_previous,
            unconfirmed: job.unconfirmed,
        })
    }
}

/// What `clusterd run` sends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRequest {
    pub argv: Vec<String>,
    pub env: Vec<(String, String)>,
    /// See `JobSpec::cwd` in `clusterd-proto`.
    pub cwd: String,
    pub cwd_required: bool,
    pub cpus: u32,
    pub mem_bytes: u64,
    /// Run it on the machine of this name and no other.
    pub node: Option<String>,
    /// Run it in a new directory of its own, and bring back the files it
    /// leaves there.
    pub collect: bool,
    /// The files to send with it: the name of an archive in the head's
    /// staging directory (see [`crate::jobs::staging_dir`]).
    pub input_archive: Option<String>,
    /// Stop it if it runs longer than this many seconds; 0 for no limit.
    pub time_limit_secs: u64,
    /// How many times to run it again if it is lost with its machine.
    pub retries: u32,
    /// Keep it running until it is cancelled.
    pub service: bool,
    /// How long its machine may be out of contact before it is started on
    /// another; 0 for the default.
    pub move_after_secs: u64,
    /// More jobs follow at once: the answer need not wait until the standby
    /// head has this one.
    pub more_to_come: bool,
}

/// Runs forever, accepting connections from the `clusterd` command and
/// answering them: `status` from the live `node_table`, everything about
/// jobs through `jobs`. Only the head runs this — workers have nothing of
/// their own to say, since the CLI experience is "SSH into the head and
/// run commands there."
///
/// A standby head serves `status` from `standby`, and turns everything
/// else away with where to go instead.
///
/// The head in charge also takes `clusterd upgrade`'s requests, with
/// `upgrades`.
pub async fn serve(
    listener: Arc<UnixListener>,
    node_table: Arc<Mutex<NodeTable>>,
    jobs: Option<Jobs>,
    heads: HeadsReport,
    upgrades: Option<Arc<Upgrades>>,
) {
    let mut failures = Repeated::default();
    loop {
        let stream = match listener.accept().await {
            Ok((stream, _addr)) => stream,
            Err(e) => {
                // Transient (e.g. out of file descriptors): pause so a
                // persistent error doesn't spin, then keep serving.
                if let Some(again) = failures.is_due(&e.to_string()) {
                    tracing::warn!(
                        "accepting a local control connection failed ({e}); retrying{again}"
                    );
                }
                tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
                continue;
            }
        };
        let node_table = node_table.clone();
        let jobs = jobs.clone();
        let heads = heads.clone();
        let upgrades = upgrades.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, node_table, jobs, heads, upgrades).await {
                tracing::debug!("local control connection ended: {}", e.chain());
            }
        });
    }
}

type Connection = Framed<UnixStream, LengthDelimitedCodec>;

/// Sends one reply. One that would not fit in a frame is replaced by an
/// error that says so, rather than fail to send and leave the client
/// looking at a closed connection.
async fn reply(connection: &mut Connection, body: pb::response::Body) -> Result<(), Error> {
    let response = pb::Response { body: Some(body) };
    let encoded = match encode_frame(&response) {
        Some(encoded) => encoded,
        None => encode_frame(&error_response(format!(
            "the reply is larger than the {MAX_LOCAL_FRAME_LEN}-byte limit of the control socket"
        )))
        .expect("a short error message fits in a frame"),
    };
    connection.send(encoded).await?;
    Ok(())
}

async fn handle_connection(
    stream: UnixStream,
    node_table: Arc<Mutex<NodeTable>>,
    jobs: Option<Jobs>,
    heads: HeadsReport,
    upgrades: Option<Arc<Upgrades>>,
) -> Result<(), Error> {
    use pb::request::Body as Asked;
    use pb::response::Body as Answer;

    let mut connection = Framed::new(stream, local_codec());
    let frame = match tokio::time::timeout(EXCHANGE_TIMEOUT, connection.next()).await {
        Err(_) => return Err(Error::LocalTimeout(EXCHANGE_TIMEOUT)),
        Ok(None) => return Ok(()), // peer left without asking anything
        Ok(Some(frame)) => frame?,
    };

    let asked = match decode_frame::<pb::Request>(&frame) {
        Ok(pb::Request { body: Some(asked) }) => asked,
        // A well-formed request of a kind this agent has no name for: one
        // added by a later version of the command.
        Ok(pb::Request { body: None }) => {
            let explanation = "the running agent does not know this request: it is older than \
                               this command. Restart the agent so that both come from the same \
                               binary";
            return reply(&mut connection, Answer::Error(explanation.to_string())).await;
        }
        // The client recognises a version mismatch from this reply's own
        // version prefix; the text is for a client that somehow does not.
        Err(e) => {
            tracing::debug!("unusable local request: {e}");
            return reply(&mut connection, Answer::Error(e.to_string())).await;
        }
    };

    // What went wrong is the answer, in the words of the error.
    let failed = |e: Error| Answer::Error(e.chain().to_string());
    let answer = match (asked, jobs) {
        (Asked::Status(_), _) => {
            let mut statuses = node_table
                .lock()
                .expect("node table mutex poisoned")
                .snapshot();
            if let Some(upgrades) = &upgrades {
                for status in &mut statuses {
                    status.upgrade = upgrades.progress(status.node_id);
                }
            }
            Answer::Status(pb::StatusResponse {
                nodes: statuses.into_iter().map(Into::into).collect(),
                heads: heads().map(Into::into),
            })
        }
        (_, None) => match heads() {
            // Everything but `status` is for the head in charge.
            Some(heads) => {
                let this = heads.heads.iter().find(|head| head.this_one);
                let this = this.map_or("this machine", |head| head.name.as_str());
                let active = heads.active();
                Answer::Error(if heads.stands_again() {
                    format!(
                        "{this} was in charge of this cluster, and cannot tell whether the other \
                         head has taken over since: it is asking the other machines for their \
                         votes. Try again in half a minute"
                    )
                } else {
                    format!(
                        "{this} is the standby head of this cluster, and keeps the jobs only as a \
                     copy. Run this on the head in charge: {}",
                        active.map_or_else(
                            || "none is known at the moment (see `clusterd status`)".to_string(),
                            |head| match head.addrs.first() {
                                Some(addr) => format!("{} ({addr})", head.name),
                                None => head.name.clone(),
                            }
                        )
                    )
                })
            }
            None => Answer::Error("this agent keeps no jobs".to_string()),
        },
        (Asked::AddHead(request), Some(jobs)) => {
            let entry = |info: Option<pb::HeadInfo>| -> Result<clusterd_proto::HeadEntry, Error> {
                let info = info.ok_or_else(|| Error::LocalIpc("a head is missing".to_string()))?;
                Ok(clusterd_proto::HeadEntry {
                    node_id: Uuid::from_slice(&info.node_id)
                        .map_err(|_| Error::LocalIpc("a malformed node id".to_string()))?,
                    name: info.name,
                    addrs: info.addrs,
                    eligible: false,
                })
            };
            let added = match (entry(request.own), entry(request.standby)) {
                (Ok(own), Ok(standby)) => jobs.add_head(own, standby).await,
                (Err(e), _) | (_, Err(e)) => Err(e),
            };
            match added.and_then(|list| {
                clusterd_proto::Message::HeadList(list)
                    .encode()
                    .map_err(Error::from)
            }) {
                Ok(head_list) => Answer::AddHead(pb::AddHeadResponse { head_list }),
                Err(e) => failed(e),
            }
        }
        (Asked::ShutOut(_), Some(jobs)) => match jobs.shut_out_lasts().await {
            Ok(lasts) => Answer::ShutOut(pb::ShutOutResponse { lasts }),
            Err(e) => failed(e),
        },
        (Asked::Submit(request), Some(jobs)) => {
            let input_archive =
                (!request.input_archive.is_empty()).then_some(request.input_archive);
            // Files that come with a job need somewhere of its own to go.
            let collect = request.collect || input_archive.is_some();
            let submission = Submission {
                spec: JobSpec {
                    argv: request.argv,
                    env: request
                        .env
                        .into_iter()
                        .map(|var| (var.name, var.value))
                        .collect(),
                    cwd: request.cwd,
                    cwd_required: request.cwd_required,
                    cpus: request.cpus,
                    mem_bytes: request.mem_bytes,
                    max_output_bytes: DEFAULT_MAX_JOB_OUTPUT,
                    collect,
                    // Found out by the head, from the archive itself.
                    input_len: 0,
                    max_files_bytes: if collect { DEFAULT_MAX_JOB_FILES } else { 0 },
                    time_limit_secs: request.time_limit_secs,
                },
                node: (!request.node.is_empty()).then_some(request.node),
                retries: request.retries,
                input_archive,
                service: request.service,
                move_after_secs: request.move_after_secs,
            };
            match jobs.submit(submission, !request.more_to_come).await {
                Ok(job) => Answer::Submit(pb::SubmitResponse {
                    job: Some(job_info(job)),
                }),
                Err(e) => failed(e),
            }
        }
        (Asked::Jobs(request), Some(jobs)) => {
            let found = if request.number == 0 {
                jobs.list(request.all).await
            } else {
                jobs.get(request.number)
                    .await
                    .and_then(|job| job.ok_or(Error::NoSuchJob(request.number)))
                    .map(|job| (vec![job], false))
            };
            match found {
                Ok((found, more_ended)) => {
                    return send_jobs(&mut connection, found, more_ended).await
                }
                Err(e) => failed(e),
            }
        }
        (Asked::Cancel(request), Some(jobs)) => match jobs.cancel(request.number).await {
            Ok((job, outcome)) => Answer::Cancel(pb::CancelResponse {
                job: Some(job_info(job)),
                outcome,
            }),
            Err(e) => failed(e),
        },
        (Asked::Logs(request), Some(jobs)) if request.previous => {
            return send_previous_logs(&mut connection, &jobs, request.number).await
        }
        (Asked::Logs(request), Some(jobs)) => {
            let seen = Seen {
                run: request.seen_run,
                up_to: request.seen,
            };
            return send_logs(&mut connection, &jobs, request.number, request.follow, seen).await;
        }
        (Asked::Upgrade(request), Some(_)) => {
            let Some(upgrades) = upgrades else {
                let refusal = "this agent does not take upgrades".to_string();
                return reply(&mut connection, Answer::Error(refusal)).await;
            };
            let named = (digest_in(&request.sha256), node_id_in(&request.node_id));
            let (order, node_id) = match named {
                (Ok(sha256), Ok(node_id)) => {
                    let order = Order {
                        path: PathBuf::from(&request.path),
                        version: request.version,
                        size: request.size,
                        sha256,
                    };
                    (order, node_id)
                }
                (Err(e), _) | (_, Err(e)) => return reply(&mut connection, failed(e)).await,
            };
            match upgrades.ask(node_id, &request.node_name, order).await {
                Ok(restart) => {
                    let replied =
                        reply(&mut connection, Answer::Upgrade(pb::UpgradeResponse {})).await;
                    // Once the command has its answer, as this head is
                    // about to start again, and its socket with it — and
                    // even if it has gone: the new executable is in place.
                    if let Some(exe) = restart {
                        tracing::info!("upgraded: starting again from {}", exe.display());
                        upgrades.restart(exe);
                    }
                    return replied;
                }
                Err(reason) => Answer::Error(reason),
            }
        }
    };
    reply(&mut connection, answer).await
}

/// Answers a `JobsRequest`: a list of any length, in as many frames as it
/// takes.
async fn send_jobs(
    connection: &mut Connection,
    found: Vec<JobView>,
    more_ended: bool,
) -> Result<(), Error> {
    use clusterd_proto::prost::Message as _;

    let answer = |jobs, more_to_come| {
        pb::response::Body::Jobs(pb::JobsResponse {
            jobs,
            more_ended,
            more_to_come,
        })
    };
    let mut piece = Vec::new();
    let mut len = 0;
    for info in found.into_iter().map(job_info) {
        if len >= LIST_PIECE {
            len = 0;
            reply(connection, answer(std::mem::take(&mut piece), true)).await?;
        }
        len += info.encoded_len();
        piece.push(info);
    }
    reply(connection, answer(piece, false)).await
}

/// Answers a `LogsRequest`: what the job has written, in pieces, and then
/// the job as it is. With `follow`, that is when the job is over. What
/// whoever asks has `seen` already is left out.
async fn send_logs(
    connection: &mut Connection,
    jobs: &Jobs,
    number: u64,
    follow: bool,
    seen: Seen,
) -> Result<(), Error> {
    use pb::response::Body as Answer;

    let job = match jobs.get(number).await {
        Ok(Some(job)) => job,
        Ok(None) => {
            let unknown = Error::NoSuchJob(number).to_string();
            return reply(connection, Answer::Error(unknown)).await;
        }
        Err(e) => {
            let why = e.chain().to_string();
            return reply(connection, Answer::Error(why)).await;
        }
    };
    // Which run of the job is being read, and how much of what it wrote
    // has been sent.
    let mut run = job.record.id;
    let mut sent = if job.record.attempt == seen.run {
        seen.up_to
    } else {
        0
    };

    loop {
        // What the job is like *before* reading: if it is over now, what
        // is read next is all there will ever be.
        let job = match jobs.get(number).await? {
            Some(job) => job,
            // Forgotten while it was being read. Unlikely; nothing to add.
            None => return Ok(()),
        };
        // Lost and being run again: what the new run writes is read from
        // its start.
        if job.record.id != run {
            (run, sent) = (job.record.id, 0);
        }
        sent = send_kept(connection, jobs.log(run), sent, job.record.attempt).await?;
        if job.record.state.is_over() || !follow {
            let end = pb::LogsEnd {
                job: Some(job_info(job)),
            };
            return reply(connection, Answer::LogsEnd(end)).await;
        }
        tokio::select! {
            _ = tokio::time::sleep(LOG_POLL) => {}
            // The command has nothing more to say on this connection, so
            // anything arriving on it is its end: whoever was following
            // has left.
            _ = connection.next() => return Ok(()),
        }
    }
}

/// Sends what is kept of what run `attempt` of a job wrote, from the
/// position `from` on, and returns where that ends.
async fn send_kept(
    connection: &mut Connection,
    kept: Kept,
    mut from: u64,
    attempt: u32,
) -> Result<u64, Error> {
    loop {
        let read = {
            let kept = kept.clone();
            tokio::task::spawn_blocking(move || kept.read_on(from, LOG_PIECE)).await
        };
        let (offset, data) = read.map_err(std::io::Error::other)??;
        if data.is_empty() {
            return Ok(from);
        }
        from = offset + data.len() as u64;
        let chunk = pb::LogsChunk {
            data,
            attempt,
            offset,
        };
        reply(connection, pb::response::Body::LogsChunk(chunk)).await?;
    }
}

/// Answers a `LogsRequest` for what the run before the present one of a
/// job wrote: all of it, then the job as it is.
async fn send_previous_logs(
    connection: &mut Connection,
    jobs: &Jobs,
    number: u64,
) -> Result<(), Error> {
    use pb::response::Body as Answer;

    let job = match jobs.get(number).await {
        Ok(Some(job)) => job,
        Ok(None) => {
            let unknown = Error::NoSuchJob(number).to_string();
            return reply(connection, Answer::Error(unknown)).await;
        }
        Err(e) => {
            let why = e.chain().to_string();
            return reply(connection, Answer::Error(why)).await;
        }
    };
    let Some(previous) = job.record.previous_id else {
        let none = format!("job {number} has had only one run: there is no run before it");
        return reply(connection, Answer::Error(none)).await;
    };
    // The run before is over: what is kept of it is all there is. That is
    // nothing if it wrote nothing, or once yet another run began.
    let run = job.record.attempt.saturating_sub(1);
    send_kept(connection, jobs.log(previous), 0, run).await?;
    let end = pb::LogsEnd {
        job: Some(job_info(job)),
    };
    reply(connection, Answer::LogsEnd(end)).await
}

/// Connects to the agent and sends it `asked`.
async fn ask(socket_path: &Path, asked: pb::request::Body) -> Result<Connection, Error> {
    let stream = UnixStream::connect(socket_path)
        .await
        .map_err(|source| Error::UdsConnect {
            path: socket_path.to_path_buf(),
            source,
        })?;
    let mut connection = Framed::new(stream, local_codec());
    let request = pb::Request { body: Some(asked) };
    let frame = encode_frame(&request).ok_or_else(|| {
        Error::LocalIpc(format!(
            "the request is larger than the {MAX_LOCAL_FRAME_LEN}-byte limit of the control socket"
        ))
    })?;
    connection.send(frame).await.map_err(or_gone)?;
    Ok(connection)
}

/// An error of the connection to the agent. That the agent has gone shows
/// in several ways, and is one thing.
fn or_gone(e: std::io::Error) -> Error {
    use std::io::ErrorKind::{BrokenPipe, ConnectionReset, UnexpectedEof};
    match e.kind() {
        BrokenPipe | ConnectionReset | UnexpectedEof => Error::AgentGone,
        _ => Error::Io(e),
    }
}

/// The agent's next reply. An error it reports is returned as an error.
async fn answer(connection: &mut Connection) -> Result<pb::response::Body, Error> {
    let frame = connection
        .next()
        .await
        .ok_or(Error::AgentGone)?
        .map_err(or_gone)?;
    match decode_frame::<pb::Response>(&frame)?.body {
        Some(pb::response::Body::Error(message)) => Err(Error::LocalIpc(message)),
        Some(body) => Ok(body),
        None => Err(newer_agent()),
    }
}

fn newer_agent() -> Error {
    Error::LocalIpc(
        "the agent sent a kind of reply this command does not know: it is newer than this command"
            .to_string(),
    )
}

/// Asks one thing and returns the one reply, if it comes `within` that.
async fn exchange_within(
    socket_path: &Path,
    asked: pb::request::Body,
    within: Duration,
) -> Result<pb::response::Body, Error> {
    let exchange = async {
        let mut connection = ask(socket_path, asked).await?;
        answer(&mut connection).await
    };
    match tokio::time::timeout(within, exchange).await {
        Ok(result) => result,
        Err(_) => Err(Error::LocalTimeout(within)),
    }
}

/// The job in a reply that must carry one.
fn job_in(job: Option<pb::JobInfo>) -> Result<JobInfo, Error> {
    job.ok_or_else(|| Error::LocalIpc("the agent's reply names no job".to_string()))?
        .try_into()
}

/// Client side, used by the `clusterd status` subcommand.
pub async fn query_status(socket_path: &Path) -> Result<Vec<NodeStatus>, Error> {
    Ok(query_cluster(socket_path).await?.0)
}

/// The machines, and with several heads what this head knows of them.
pub async fn query_cluster(
    socket_path: &Path,
) -> Result<(Vec<NodeStatus>, Option<HeadsStatus>), Error> {
    let asked = pb::request::Body::Status(pb::StatusRequest {});
    match exchange_within(socket_path, asked, EXCHANGE_TIMEOUT).await? {
        pb::response::Body::Status(status) => Ok((
            status
                .nodes
                .into_iter()
                .map(TryInto::try_into)
                .collect::<Result<_, _>>()?,
            status.heads.map(TryInto::try_into).transpose()?,
        )),
        _ => Err(newer_agent()),
    }
}

/// Client side of `clusterd join --standby`: makes `standby` the standby
/// head, `own` being the head in charge as the others are to know it.
/// Returns the head list the standby starts with.
pub async fn add_head(
    socket_path: &Path,
    own: clusterd_proto::HeadEntry,
    standby: clusterd_proto::HeadEntry,
) -> Result<clusterd_proto::HeadList, Error> {
    let info = |head: clusterd_proto::HeadEntry| pb::HeadInfo {
        node_id: head.node_id.as_bytes().to_vec(),
        name: head.name,
        addrs: head.addrs,
    };
    let asked = pb::request::Body::AddHead(pb::AddHeadRequest {
        own: Some(info(own)),
        standby: Some(info(standby)),
    });
    match exchange_within(socket_path, asked, RECORD_TIMEOUT).await? {
        pb::response::Body::AddHead(added) => {
            match clusterd_proto::Message::decode(&added.head_list) {
                Ok(Some(clusterd_proto::Message::HeadList(list))) => Ok(list),
                _ => Err(Error::LocalIpc(
                    "the agent's head list cannot be read".to_string(),
                )),
            }
        }
        _ => Err(newer_agent()),
    }
}

/// Client side of `clusterd upgrade`, for one machine, the one with this
/// node id, whose name is `node_name`: has the head send it the executable
/// of `order` — or, for the head itself, put it in place of its own and
/// start again from it. Returns once that is under way: follow it with
/// [`query_cluster`].
pub async fn upgrade(
    socket_path: &Path,
    node_id: Uuid,
    node_name: &str,
    order: &Order,
) -> Result<(), Error> {
    let path = order.path.to_str().ok_or_else(|| {
        Error::LocalIpc(format!(
            "{} is not a path the agent can be given (it is not UTF-8)",
            order.path.display()
        ))
    })?;
    let asked = pb::request::Body::Upgrade(pb::UpgradeRequest {
        node_name: node_name.to_string(),
        path: path.to_string(),
        version: order.version.clone(),
        size: order.size,
        sha256: order.sha256.to_vec(),
        node_id: node_id.as_bytes().to_vec(),
    });
    match exchange_within(socket_path, asked, UPGRADE_TIMEOUT).await? {
        pb::response::Body::Upgrade(_) => Ok(()),
        _ => Err(newer_agent()),
    }
}

/// Client side of `clusterd run`: submits a job and returns it as the head
/// recorded it.
pub async fn submit(socket_path: &Path, request: RunRequest) -> Result<JobInfo, Error> {
    let asked = pb::request::Body::Submit(pb::SubmitRequest {
        argv: request.argv,
        env: request
            .env
            .into_iter()
            .map(|(name, value)| pb::EnvVar { name, value })
            .collect(),
        cwd: request.cwd,
        cwd_required: request.cwd_required,
        cpus: request.cpus,
        mem_bytes: request.mem_bytes,
        node: request.node.unwrap_or_default(),
        collect: request.collect,
        input_archive: request.input_archive.unwrap_or_default(),
        time_limit_secs: request.time_limit_secs,
        retries: request.retries,
        service: request.service,
        move_after_secs: request.move_after_secs,
        more_to_come: request.more_to_come,
    });
    match exchange_within(socket_path, asked, RECORD_TIMEOUT).await? {
        pb::response::Body::Submit(submitted) => job_in(submitted.job),
        _ => Err(newer_agent()),
    }
}

/// Client side of `clusterd jobs`: the jobs that have not ended and the
/// most recent that have, or with `all` every job the head remembers;
/// and whether the head remembers jobs that this leaves out.
pub async fn list_jobs(socket_path: &Path, all: bool) -> Result<(Vec<JobInfo>, bool), Error> {
    let asked = pb::request::Body::Jobs(pb::JobsRequest { number: 0, all });
    let mut connection = ask(socket_path, asked).await?;
    let mut jobs = Vec::new();
    loop {
        // Each part of it in time, however many there are.
        let next = match tokio::time::timeout(RECORD_TIMEOUT, answer(&mut connection)).await {
            Ok(next) => next?,
            Err(_) => return Err(Error::LocalTimeout(RECORD_TIMEOUT)),
        };
        let pb::response::Body::Jobs(found) = next else {
            return Err(newer_agent());
        };
        for job in found.jobs {
            jobs.push(job.try_into()?);
        }
        if !found.more_to_come {
            return Ok((jobs, found.more_ended));
        }
    }
}

/// Client side of `clusterd jobs N`: one job.
pub async fn job(socket_path: &Path, number: u64) -> Result<JobInfo, Error> {
    let asked = pb::request::Body::Jobs(pb::JobsRequest { number, all: false });
    match exchange_within(socket_path, asked, RECORD_TIMEOUT).await? {
        pb::response::Body::Jobs(found) => job_in(found.jobs.into_iter().next()),
        _ => Err(newer_agent()),
    }
}

/// Client side of `clusterd cancel`: returns the job as it is afterwards
/// and a sentence on what was done.
pub async fn cancel(socket_path: &Path, number: u64) -> Result<(JobInfo, String), Error> {
    let asked = pb::request::Body::Cancel(pb::CancelRequest { number });
    match exchange_within(socket_path, asked, RECORD_TIMEOUT).await? {
        pb::response::Body::Cancel(cancelled) => Ok((job_in(cancelled.job)?, cancelled.outcome)),
        _ => Err(newer_agent()),
    }
}

/// Client side of `clusterd node revoke` and `clusterd node unrevoke`: whether
/// what they have changed lasts if another head takes over. The standby head
/// has to have noted it for that, which is waited for.
pub async fn shut_out_lasts(socket_path: &Path) -> Result<bool, Error> {
    let asked = pb::request::Body::ShutOut(pb::ShutOutRequest {});
    match exchange_within(socket_path, asked, RECORD_TIMEOUT).await? {
        pb::response::Body::ShutOut(answer) => Ok(answer.lasts),
        _ => Err(newer_agent()),
    }
}

/// How much of what a job wrote someone has seen: what its run number `run`
/// wrote, up to the position `up_to`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Seen {
    pub run: u32,
    pub up_to: u64,
}

/// A piece of what a job wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Piece<'a> {
    /// Which run of the job wrote it, counting from 1. A job that is lost
    /// and run again starts its output again: when this changes, what came
    /// before is the output of a run that is no more.
    pub run: u32,
    /// Where it starts in what that run wrote. If that is further on than
    /// where the piece before ended, what lies between is no longer kept.
    pub offset: u64,
    pub data: &'a [u8],
}

/// Client side of `clusterd logs`: hands what the job has written to
/// `write`, piece by piece, and returns the job as it is once everything
/// asked for has been handed over. With `follow`, that is when the job is
/// over, however long it takes. What was `seen` before is left out.
pub async fn logs(
    socket_path: &Path,
    number: u64,
    follow: bool,
    seen: Seen,
    write: impl FnMut(Piece) -> std::io::Result<()>,
) -> Result<JobInfo, Error> {
    let asked = pb::request::Body::Logs(pb::LogsRequest {
        number,
        follow,
        previous: false,
        seen_run: seen.run,
        seen: seen.up_to,
    });
    receive_logs(socket_path, asked, follow, write).await
}

/// Client side of `clusterd logs --previous`: what the run before the
/// present one of the job wrote, handed to `write`, and then the job.
pub async fn previous_logs(
    socket_path: &Path,
    number: u64,
    write: impl FnMut(Piece) -> std::io::Result<()>,
) -> Result<JobInfo, Error> {
    let asked = pb::request::Body::Logs(pb::LogsRequest {
        number,
        previous: true,
        ..pb::LogsRequest::default()
    });
    receive_logs(socket_path, asked, false, write).await
}

async fn receive_logs(
    socket_path: &Path,
    asked: pb::request::Body,
    follow: bool,
    mut write: impl FnMut(Piece) -> std::io::Result<()>,
) -> Result<JobInfo, Error> {
    let mut connection = ask(socket_path, asked).await?;
    loop {
        // A job may write nothing for hours, so there is no limit on how
        // long the next piece may take when following. An agent that
        // stops closes the connection, which ends the wait.
        let next = if follow {
            answer(&mut connection).await
        } else {
            match tokio::time::timeout(RECORD_TIMEOUT, answer(&mut connection)).await {
                Ok(next) => next,
                Err(_) => Err(Error::LocalTimeout(RECORD_TIMEOUT)),
            }
        };
        match next? {
            pb::response::Body::LogsChunk(chunk) => write(Piece {
                run: chunk.attempt.max(1),
                offset: chunk.offset,
                data: &chunk.data,
            })?,
            pb::response::Body::LogsEnd(end) => return job_in(end.job),
            _ => return Err(newer_agent()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jobs::kept::Keeping;
    use crate::nodes::HeartbeatSnapshot;
    use std::time::SystemTime;
    use uuid::Uuid;

    fn empty_table() -> Arc<Mutex<NodeTable>> {
        Arc::new(Mutex::new(NodeTable::new(Duration::from_secs(15))))
    }

    /// Serves `listener` for a head that is the only one, and keeps no jobs.
    fn serve_without_jobs(listener: UnixListener, table: Arc<Mutex<NodeTable>>) {
        let heads: HeadsReport = Arc::new(|| None);
        tokio::spawn(serve(Arc::new(listener), table, None, heads, None));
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
            platform: "linux-x86_64".to_string(),
            build: Some([5; 32]),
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
        serve_without_jobs(listener, empty_table());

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
        serve_without_jobs(listener, table);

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
    async fn what_the_record_of_jobs_has_a_part_in_is_waited_for_longer() {
        // Regression test: `clusterd jobs` and `clusterd logs` gave up after
        // 5 s, on a head whose disk was busy for seven.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let (listener, _socket_file) = bind(&path).unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut connection = Framed::new(stream, local_codec());
                    connection.next().await.unwrap().unwrap();
                    tokio::time::sleep(EXCHANGE_TIMEOUT + Duration::from_millis(500)).await;
                    let late = pb::response::Body::Error("late, but here".to_string());
                    let _ = reply(&mut connection, late).await;
                });
            }
        });
        let (jobs, job, logs, cancelled, shut_out, status) = tokio::join!(
            list_jobs(&path, false),
            job(&path, 1),
            logs(&path, 1, false, Seen::default(), |_| Ok(())),
            cancel(&path, 1),
            shut_out_lasts(&path),
            query_status(&path),
        );
        for outcome in [
            jobs.err(),
            job.err(),
            logs.err(),
            cancelled.err(),
            shut_out.err(),
        ] {
            let said = outcome.expect("an error is the answer").chain().to_string();
            assert!(said.contains("late, but here"), "{said}");
        }
        assert!(matches!(status, Err(Error::LocalTimeout(_))), "{status:?}");
    }

    #[tokio::test]
    async fn agent_answers_a_request_of_another_version_with_its_own_version() {
        // What a `clusterd` command from a build with another version of
        // this protocol would send.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let (listener, _socket_file) = bind(&path).unwrap();
        serve_without_jobs(listener, empty_table());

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
        serve_without_jobs(listener, empty_table());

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
        serve_without_jobs(listener, table);

        match query_status(&path).await {
            Err(Error::LocalIpc(message)) => assert!(message.contains("larger than")),
            other => panic!("expected a too-large error, got {other:?}"),
        }
    }

    // -- jobs ------------------------------------------------------------

    /// An agent's control socket with a job manager behind it, on a
    /// directory of its own. Nothing is connected to the manager, so jobs
    /// stay in the queue.
    async fn agent_with_jobs() -> (tempfile::TempDir, PathBuf, Jobs) {
        use crate::jobs::manager::Manager;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let (listener, socket_file) = bind(&path).unwrap();
        // Kept for as long as the test's runtime: the socket is in a
        // directory that goes with the test anyway.
        std::mem::forget(socket_file);
        let table = empty_table();
        let (manager, jobs) = Manager::open(dir.path(), table.clone()).unwrap();
        tokio::spawn(manager.run());
        tokio::spawn(serve(
            Arc::new(listener),
            table,
            Some(jobs.clone()),
            Arc::new(|| None),
            None,
        ));
        (dir, path, jobs)
    }

    fn run_request(argv: &[&str]) -> RunRequest {
        RunRequest {
            argv: argv.iter().map(|arg| arg.to_string()).collect(),
            env: vec![("SEED".to_string(), "41".to_string())],
            cwd: "~/sim".to_string(),
            cwd_required: true,
            cpus: 2,
            mem_bytes: 256 << 20,
            node: Some("pi".to_string()),
            collect: false,
            input_archive: None,
            time_limit_secs: 0,
            retries: 0,
            service: false,
            move_after_secs: 0,
            more_to_come: false,
        }
    }

    #[tokio::test]
    async fn a_job_is_submitted_listed_described_and_cancelled_over_the_socket() {
        let (_dir, path, jobs) = agent_with_jobs().await;

        let submitted = submit(&path, run_request(&["./sim", "--seed", "3"]))
            .await
            .unwrap();
        assert_eq!(submitted.number, 1);
        assert_eq!(submitted.state, JobState::Queued);
        assert_eq!(submitted.argv, ["./sim", "--seed", "3"]);
        assert_eq!((submitted.cpus, submitted.mem_bytes), (2, 256 << 20));
        assert_eq!(submitted.pinned_node.as_deref(), Some("pi"));
        assert_eq!(submitted.requested_cwd, "~/sim");
        assert_eq!(submitted.node_name, None);
        assert!(submitted.note.contains("pi"), "{}", submitted.note);
        // What the socket does not carry is not lost on the way in.
        let recorded = jobs.get(1).await.unwrap().unwrap().record;
        assert_eq!(recorded.id, submitted.job_id);
        assert_eq!(recorded.spec.env, [("SEED".to_string(), "41".to_string())]);
        assert!(recorded.spec.cwd_required);
        assert_eq!(recorded.spec.max_output_bytes, DEFAULT_MAX_JOB_OUTPUT);

        let (listed, more_ended) = list_jobs(&path, false).await.unwrap();
        assert_eq!(listed, vec![submitted.clone()]);
        assert!(!more_ended);
        assert_eq!(job(&path, 1).await.unwrap(), submitted);

        let (cancelled, said) = cancel(&path, 1).await.unwrap();
        assert_eq!(cancelled.state, JobState::Cancelled);
        assert!(cancelled.finished.is_some());
        assert!(said.contains("job 1 is cancelled"), "{said}");
        // There is no other head that would have to know.
        assert!(shut_out_lasts(&path).await.unwrap());
    }

    #[tokio::test]
    async fn what_is_wrong_with_a_request_about_jobs_is_the_answer() {
        let (_dir, path, _jobs) = agent_with_jobs().await;
        let error = |result: Result<JobInfo, Error>| match result {
            Err(Error::LocalIpc(message)) => message,
            other => panic!("expected an error from the agent, got {other:?}"),
        };

        assert!(error(job(&path, 5).await).contains("there is no job 5"));
        assert!(error(cancel(&path, 5).await.map(|(job, _)| job)).contains("there is no job 5"));
        let logs_of_unknown = logs(&path, 5, false, Seen::default(), |_| Ok(())).await;
        assert!(error(logs_of_unknown).contains("there is no job 5"));
        let no_command = submit(&path, run_request(&[])).await;
        assert!(error(no_command).contains("needs a command"));
    }

    #[tokio::test]
    async fn a_list_longer_than_a_frame_arrives_whole() {
        // Regression test: with some ten thousand jobs in it, `clusterd
        // jobs` said that the reply was too large, and `wait` could not be
        // used at all.
        let (_dir, path, _jobs) = agent_with_jobs().await;
        let long = "x".repeat(30_000);
        for _ in 0..150 {
            submit(&path, run_request(&["./sim", &long])).await.unwrap();
        }
        for all in [false, true] {
            let (listed, _) = list_jobs(&path, all).await.unwrap();
            let numbers: Vec<u64> = listed.iter().map(|job| job.number).collect();
            assert_eq!(numbers, (1..=150).collect::<Vec<u64>>());
            assert!(listed.iter().all(|job| job.argv[1] == long));
        }
    }

    #[tokio::test]
    async fn an_agent_without_a_job_manager_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let (listener, _socket_file) = bind(&path).unwrap();
        serve_without_jobs(listener, empty_table());
        match list_jobs(&path, false).await {
            Err(Error::LocalIpc(message)) => assert!(message.contains("keeps no jobs")),
            other => panic!("expected an explanation, got {other:?}"),
        }
        // Nor does it know of another head.
        assert!(shut_out_lasts(&path).await.is_err());
        // Status is still answered.
        assert!(query_status(&path).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn output_larger_than_a_frame_arrives_whole_in_pieces() {
        let (_dir, path, jobs) = agent_with_jobs().await;
        let submitted = submit(&path, run_request(&["./sim"])).await.unwrap();
        // Three and a half frames of it, written where the head keeps it.
        let written: Vec<u8> = (0..LOG_PIECE * 7 / 2).map(|i| (i % 251) as u8).collect();
        std::fs::write(jobs.log(submitted.job_id).path(), &written).unwrap();

        let mut pieces = Vec::new();
        let job = logs(&path, 1, false, Seen::default(), |piece| {
            pieces.push(piece.data.len());
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(job.state, JobState::Queued, "the job as it is");
        assert_eq!(pieces.iter().sum::<usize>(), written.len());
        assert!(pieces.len() >= 4, "{pieces:?}");
        assert!(pieces.iter().all(|&len| len <= LOG_PIECE));

        let mut read = Vec::new();
        logs(&path, 1, false, Seen::default(), |piece| {
            assert_eq!((piece.run, piece.offset), (1, read.len() as u64));
            read.extend_from_slice(piece.data);
            Ok(())
        })
        .await
        .unwrap();
        assert!(read == written, "byte for byte");

        // Whoever has seen some of it is sent the rest; unless that was
        // another run's.
        let seen = |run, up_to| Seen { run, up_to };
        for (seen, from) in [
            (seen(1, 100_000), 100_000),
            (seen(1, written.len() as u64), written.len()),
            (seen(2, 100_000), 0),
        ] {
            let mut read = Vec::new();
            logs(&path, 1, false, seen, |piece| {
                assert_eq!(piece.offset, (from + read.len()) as u64);
                read.extend_from_slice(piece.data);
                Ok(())
            })
            .await
            .unwrap();
            assert!(read == written[from..], "{seen:?}");
        }
    }

    #[tokio::test]
    async fn whoever_looks_at_the_output_is_told_what_is_no_longer_kept() {
        let (_dir, path, jobs) = agent_with_jobs().await;
        let submitted = submit(&path, run_request(&["./feeder"])).await.unwrap();
        let mut output = Keeping::open(jobs.log(submitted.job_id), 20).unwrap();
        output.add(b"0123456789abcdefghijKLM").unwrap();
        let look = |seen| {
            let path = path.clone();
            async move {
                let mut pieces = Vec::new();
                logs(&path, 1, false, seen, |piece| {
                    pieces.push((
                        piece.offset,
                        String::from_utf8(piece.data.to_vec()).unwrap(),
                    ));
                    Ok(())
                })
                .await
                .unwrap();
                pieces
            }
        };
        let kept = [(10, "abcdefghij".to_string()), (20, "KLM".to_string())];
        assert_eq!(look(Seen::default()).await, kept);
        assert_eq!(look(Seen { run: 1, up_to: 4 }).await, kept);
        let seen = Seen { run: 1, up_to: 21 };
        assert_eq!(look(seen).await, [(21, "LM".to_string())]);
    }

    #[tokio::test]
    async fn following_ends_when_the_job_does_and_stops_when_the_reader_fails() {
        let (_dir, path, jobs) = agent_with_jobs().await;
        let submitted = submit(&path, run_request(&["./sim"])).await.unwrap();
        std::fs::write(jobs.log(submitted.job_id).path(), b"so far\n").unwrap();

        // Followed while it is not over: what there is arrives, and then
        // the wait goes on. Cancelling the job ends it.
        let following = tokio::spawn({
            let path = path.clone();
            async move {
                let mut read = Vec::new();
                let job = logs(&path, 1, true, Seen::default(), |piece| {
                    read.extend_from_slice(piece.data);
                    Ok(())
                })
                .await;
                (job, read)
            }
        });
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!following.is_finished(), "the job is not over");
        cancel(&path, 1).await.unwrap();
        let (job, read) = tokio::time::timeout(Duration::from_secs(5), following)
            .await
            .expect("following should end with the job")
            .unwrap();
        assert_eq!(job.unwrap().state, JobState::Cancelled);
        assert_eq!(read, b"so far\n");

        // A reader that fails (a closed pipe) ends the reading with its
        // error, not with a hang.
        let failed = logs(&path, 1, true, Seen::default(), |_| {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        })
        .await;
        assert!(matches!(failed, Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::BrokenPipe));
    }

    #[test]
    fn a_job_is_told_to_the_command_line_field_for_field() {
        use crate::jobs::JobRecord;

        let at = |secs: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000 + secs);
        let record = JobRecord {
            number: 12,
            id: Uuid::now_v7(),
            spec: JobSpec {
                argv: vec!["./sim".to_string()],
                env: vec![],
                cwd: "~/sim".to_string(),
                cwd_required: false,
                cpus: 3,
                mem_bytes: 5 << 30,
                max_output_bytes: 1 << 20,
                collect: true,
                input_len: 4096,
                max_files_bytes: 1 << 30,
                time_limit_secs: 600,
            },
            pinned: Some("pi".to_string()),
            state: JobState::Failed,
            node: Some((Uuid::now_v7(), "pi".to_string())),
            submitted: at(0),
            started: Some(at(1)),
            finished: Some(at(42)),
            cancel_requested: true,
            exit_code: Some(255),
            signal: Some(9),
            reason: Some("why it failed".to_string()),
            cwd: Some("/home/ann/sim".to_string()),
            limits_enforced: Some(false),
            out_of_memory: true,
            output_truncated: true,
            output_bytes: 12_345,
            peak_mem_bytes: Some(3 << 30),
            cpu_time_ms: Some(0),
            wall_time_ms: Some(41_000),
            retries: 2,
            attempt: 3,
            files_bytes: 77_777,
            files_note: Some("something about its files".to_string()),
            timed_out: true,
            earlier: Some("run 2, on pi, was lost: why".to_string()),
            service: true,
            move_after_secs: 20,
            previous_id: Some(Uuid::now_v7()),
        };
        let view = JobView {
            record: record.clone(),
            waiting_for: String::new(),
            node_up: true,
            confirmed: false,
        };
        let told = JobInfo::try_from(job_info(view)).unwrap();
        assert_eq!(
            told,
            JobInfo {
                number: 12,
                job_id: record.id,
                state: JobState::Failed,
                argv: vec!["./sim".to_string()],
                cpus: 3,
                mem_bytes: 5 << 30,
                pinned_node: Some("pi".to_string()),
                node_name: Some("pi".to_string()),
                node_up: true,
                submitted: at(0),
                started: Some(at(1)),
                finished: Some(at(42)),
                exit_code: Some(255),
                signal: Some(9),
                note: "why it failed".to_string(),
                cwd: Some("/home/ann/sim".to_string()),
                requested_cwd: "~/sim".to_string(),
                limits_enforced: Some(false),
                cancel_requested: true,
                out_of_memory: true,
                output_truncated: true,
                output_bytes: 12_345,
                peak_mem_bytes: Some(3 << 30),
                cpu_time_ms: Some(0),
                wall_time_ms: Some(41_000),
                collect: true,
                input_bytes: 4096,
                files_bytes: 77_777,
                files_note: Some("something about its files".to_string()),
                timed_out: true,
                time_limit_secs: 600,
                attempt: 3,
                retries: 2,
                earlier: Some("run 2, on pi, was lost: why".to_string()),
                service: true,
                move_after_secs: 20,
                has_previous: true,
                unconfirmed: true,
            }
        );

        // A waiting job says what it waits for where a failed one says why.
        let waiting = JobView {
            record: JobRecord {
                state: JobState::Queued,
                node: None,
                reason: None,
                ..record
            },
            waiting_for: "waiting for room".to_string(),
            node_up: false,
            confirmed: true,
        };
        let told = JobInfo::try_from(job_info(waiting)).unwrap();
        assert_eq!(told.note, "waiting for room");
        assert_eq!(told.node_name, None);

        // A state this command has never heard of, from a newer agent.
        let mut from_the_future = job_info(JobView {
            record: JobRecord {
                number: 1,
                ..told_record()
            },
            waiting_for: String::new(),
            node_up: false,
            confirmed: true,
        });
        from_the_future.state = "suspended".to_string();
        match JobInfo::try_from(from_the_future) {
            Err(Error::LocalIpc(message)) => assert!(message.contains("newer than this command")),
            other => panic!("expected an error, got {other:?}"),
        }
    }

    /// Any job at all, for a test that changes one thing about it.
    fn told_record() -> crate::jobs::JobRecord {
        crate::jobs::JobRecord {
            number: 1,
            id: Uuid::now_v7(),
            spec: JobSpec {
                argv: vec!["true".to_string()],
                env: vec![],
                cwd: "/".to_string(),
                cwd_required: false,
                cpus: 1,
                mem_bytes: 1 << 30,
                max_output_bytes: 1 << 20,
                collect: false,
                input_len: 0,
                max_files_bytes: 0,
                time_limit_secs: 0,
            },
            pinned: None,
            state: JobState::Queued,
            node: None,
            submitted: SystemTime::UNIX_EPOCH,
            started: None,
            finished: None,
            cancel_requested: false,
            exit_code: None,
            signal: None,
            reason: None,
            cwd: None,
            limits_enforced: None,
            out_of_memory: false,
            output_truncated: false,
            output_bytes: 0,
            peak_mem_bytes: None,
            cpu_time_ms: None,
            wall_time_ms: None,
            retries: 0,
            attempt: 1,
            files_bytes: 0,
            files_note: None,
            timed_out: false,
            earlier: None,
            service: false,
            move_after_secs: 0,
            previous_id: None,
        }
    }

    #[tokio::test]
    async fn garbage_request_gets_an_error_reply() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let (listener, _socket_file) = bind(&path).unwrap();
        serve_without_jobs(listener, empty_table());

        let mut frame = LOCAL_PROTOCOL_VERSION.to_be_bytes().to_vec();
        frame.extend_from_slice(&[0xff; 16]);
        let reply = raw_exchange(&path, frame).await;
        assert!(error_of(&reply).contains("decoding"));
    }
}
