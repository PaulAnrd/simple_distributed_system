use std::time::{Duration, SystemTime};

use prost::Message as _;
use uuid::Uuid;

use crate::ha::{FileKind, HeadEntry, HeadList, MAX_HEADS, MAX_TERM};
use crate::job::{JobOutcome, JobResult, JobSpec, MAX_JOB_OUTPUT_CHUNK, MAX_JOB_PATH_LEN};
use crate::pb::wire as pb;

/// The most job numbers one `ReplicaForget` may carry.
pub const MAX_FORGET_NUMBERS: usize = 4096;
/// The most files one `ReplicaHave` may list.
pub const MAX_HAVE_FILES: usize = 1024;
/// Longest accepted piece of text in a replicated job row.
pub const MAX_ROW_TEXT: usize = 8 * 1024;
/// Longest accepted list of revoked machines sent to a standby head.
pub const MAX_REVOKED_TEXT: usize = 60_000;
/// Longest accepted name of a kind of machine, as `linux-aarch64`.
pub const MAX_PLATFORM_LEN: usize = 32;
/// Largest executable `clusterd upgrade` sends: far more than a release
/// (under 10 MB), and room for a build with its debugging information.
pub const MAX_EXECUTABLE_LEN: u64 = 512 * 1024 * 1024;

/// What a node says in its `Hello` about the heads of the cluster. All of
/// it is zero or empty in a cluster with one head.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HelloHeads {
    /// The highest term the node has seen.
    pub term: u64,
    /// The head it takes to be in charge, if it knows one.
    pub active_head: Option<Uuid>,
    /// It has not heard from that head for longer than its heartbeat
    /// timeout, and is looking for the head that is to take over.
    pub lost_active: bool,
    /// The heads it would vote for, were that head lost.
    pub voteable: Vec<Uuid>,
}

/// The version of the protocol's *meaning*. Two nodes must have the same
/// one; it is compared during the `Hello` handshake, so that a mismatch
/// fails loudly and immediately.
///
/// Since version 4 the messages are Protocol Buffers (see
/// `proto/wire.proto`), which changes what this number is for. Adding a
/// field or a message does not need a new version: a node that has not
/// been upgraded yet skips what it does not know, so the nodes of a
/// cluster can be upgraded one at a time. The number changes only when
/// existing fields come to mean something else, and then every node has to
/// be upgraded together, as before.
///
/// History: version 2 took the node's identity out of the messages and
/// into its certificate; version 3 added certificate renewal; version 4 is
/// version 3 in Protocol Buffers instead of bincode. The job messages were
/// added to version 4 without changing it: a worker says in its `Hello`
/// whether it runs jobs, and the head gives none to one that does not.
pub const PROTOCOL_VERSION: u32 = 4;

/// Upper bound on a single encoded message, enforced by both the frame codec
/// (see [`crate::codec::message_codec`]) and [`Message::decode`]. Without a
/// cap, a corrupt or hostile length prefix could trigger an unbounded
/// allocation before we ever get to parsing the payload. The largest
/// legitimate messages are a `JobAssign` with the longest command line and
/// environment it may have (about 56 KiB) and a `JobOutput` (32 KiB of
/// output); 64 KiB holds both without letting a peer park megabytes in
/// the head's memory.
pub const MAX_FRAME_LEN: usize = 64 * 1024;

/// Longest accepted node name, in bytes.
pub const MAX_NODE_NAME_LEN: usize = 64;
/// Longest accepted `agent_version` string, in bytes.
pub const MAX_AGENT_VERSION_LEN: usize = 32;
/// Longest accepted `HelloAck` rejection reason, in bytes.
pub const MAX_REASON_LEN: usize = 256;
/// Most job identifiers one heartbeat may list.
pub const MAX_RUNNING_JOBS: usize = 1024;
/// Longest accepted public key in a renewal request, in bytes. The keys in
/// use are 65 bytes; the head checks that it is one of those.
pub const MAX_PUBLIC_KEY_LEN: usize = 256;
/// Longest accepted certificate in a renewal reply, in bytes. Those issued
/// are under a kilobyte.
pub const MAX_CERT_LEN: usize = 8 * 1024;

/// Messages exchanged between a worker's agent and the head's agent over the
/// mTLS control connection.
///
/// This is the form the rest of the program works with: every value of it
/// satisfies the constraints of [`Message::validate`]. On the wire it is
/// the `Envelope` of `proto/wire.proto`; [`Message::encode`] and
/// [`Message::decode`] convert between the two and are the only places
/// that do.
#[derive(Debug, Clone, PartialEq)]
pub enum Message {
    /// First frame sent by the side that opened the connection (always the
    /// worker — see `clusterd-core::agent`). Carries no identity: the head
    /// takes the node's identifier from the certificate the worker
    /// presented during the TLS handshake.
    Hello {
        protocol_version: u32,
        /// Display name; see [`validate_node_name`] for what is accepted.
        node_name: String,
        /// How often this worker will heartbeat. The head refuses a worker
        /// whose interval is not shorter than the head's own timeout, since
        /// such a node would be reported down between two heartbeats.
        heartbeat_interval_secs: u64,
        /// Whether this is only a trial of the handshake: the head answers
        /// as it otherwise would and then closes the connection, without
        /// counting the node as connected.
        probe: bool,
        /// Whether this worker runs jobs. The head gives jobs only to
        /// workers that say so.
        accepts_jobs: bool,
        /// What it knows of the heads.
        heads: HelloHeads,
    },
    /// Response to `Hello`. If `accepted` is false the connection is closed
    /// immediately after this frame; `reason` is meant for a human reading
    /// logs, not for programmatic branching.
    HelloAck {
        protocol_version: u32,
        accepted: bool,
        reason: Option<String>,
        /// To a worker that is accepted although it said that it had seen
        /// a later term than the head's: that term. The head is certain
        /// that nobody is in charge in it, and the worker is to go back to
        /// the list it was sent just before. 0: nothing of the kind.
        forget_term: u64,
    },
    /// Sent by a worker on a fixed timer once the handshake completes; the
    /// head records its own resources in the same shape (see
    /// `clusterd-core::agent::housekeeping_loop`) so head and workers are
    /// reported identically by `clusterd status`.
    Heartbeat {
        cpu_free_pct: f32,
        /// Number of logical CPUs, so that `cpu_free_pct` can be compared
        /// between machines of different sizes.
        cpu_count: u32,
        mem_total_bytes: u64,
        mem_free_bytes: u64,
        disk_free_bytes: u64,
        /// The jobs this worker holds: those it was given and whose result
        /// the head has not acknowledged yet, whether they are still
        /// running or not.
        running_jobs: Vec<Uuid>,
        agent_version: String,
        /// The sender's wall clock, to the millisecond.
        timestamp: SystemTime,
        /// The kind of machine, as `linux-aarch64`; empty from versions
        /// before `clusterd upgrade`.
        platform: String,
        /// The SHA-256 of the executable the agent runs, once it has
        /// worked it out.
        build: Option<[u8; 32]>,
    },
    /// Head's reply to every `Heartbeat`. It carries nothing: its arrival
    /// is the information. A worker that stops receiving these knows the
    /// head is gone and reconnects, instead of writing heartbeats into a
    /// dead connection until TCP gives up many minutes later.
    HeartbeatAck,
    /// A worker asks for a new certificate, for the same identity, ahead
    /// of the expiry of the one it connected with. It sends the public
    /// half of a key pair it has just generated; the private half never
    /// leaves the worker.
    CertRenewRequest {
        /// The new public key, as a raw P-256 point.
        public_key: Vec<u8>,
    },
    /// Head's reply to `CertRenewRequest`: the new certificate, in DER.
    CertRenewed { cert_der: Vec<u8> },
    /// Head's reply to a `CertRenewRequest` it does not grant.
    CertRenewRefused { reason: String },
    /// Head to worker: run this job.
    JobAssign { job_id: Uuid, spec: JobSpec },
    /// Head to worker: stop this job if it is running. The worker still
    /// answers with a `JobResult`, as for any job it holds.
    JobCancel { job_id: Uuid },
    /// Worker to head: the job's command is running.
    JobStarted {
        job_id: Uuid,
        /// The directory it runs in, for a human to read.
        cwd: String,
        /// Whether the worker enforces the job's memory as a limit.
        limits_enforced: bool,
    },
    /// Worker to head: a piece of the job's output, starting at `offset`.
    /// The head acknowledges each piece with how much it then has; the
    /// worker keeps a few pieces on their way at once.
    ///
    /// With `no_earlier`, the worker no longer has what comes before
    /// `offset`, and a head that has not got that far goes on from there.
    JobOutput {
        job_id: Uuid,
        offset: u64,
        data: Vec<u8>,
        no_earlier: bool,
    },
    /// Head to worker: the head has the job's output up to `offset`, and
    /// the worker goes on from there.
    JobOutputAck { job_id: Uuid, offset: u64 },
    /// Worker to head: the job is over. Sent once the head has
    /// acknowledged all of its output and all of the files it left.
    JobResult { job_id: Uuid, result: JobResult },
    /// Head to worker: the result is recorded; the worker forgets the job.
    JobResultAck { job_id: Uuid },
    /// Head to worker: a piece of the archive of files that comes with a
    /// job, starting at `offset`. Sent in answer to a `JobInputAck`.
    JobInput {
        job_id: Uuid,
        offset: u64,
        data: Vec<u8>,
    },
    /// Worker to head: the worker has the job's input up to `offset`, and
    /// wants what follows.
    JobInputAck { job_id: Uuid, offset: u64 },
    /// Worker to head: a piece of the archive of files the job left,
    /// starting at `offset`. As `JobOutput`.
    JobFiles {
        job_id: Uuid,
        offset: u64,
        data: Vec<u8>,
    },
    /// Head to worker: the head has the job's files up to `offset`. As
    /// `JobOutputAck`.
    JobFilesAck { job_id: Uuid, offset: u64 },
    /// Active head to every node: the heads of the cluster. Kept on disk
    /// and acknowledged with `HeadListAck`.
    HeadList(HeadList),
    /// Node to active head: it has this head list on disk.
    HeadListAck { term: u64, version: u64 },
    /// A head that wants to take over asks for a vote in `term`.
    ///
    /// With `trial`, only whether it would: nothing is kept of the answer.
    VoteRequest { term: u64, trial: bool },
    /// The answer to `VoteRequest`, on disk before it is sent.
    Vote {
        term: u64,
        granted: bool,
        reason: String,
        /// As in the `VoteRequest` it answers.
        trial: bool,
    },
    /// Active head to standby head: a job as it is written down, but for
    /// its description.
    ReplicaRow { seq: u64, row: Box<pb::JobRow> },
    /// Active head to standby head: what a job is to run, before its first
    /// row.
    ReplicaSpec {
        number: u64,
        job_id: Uuid,
        spec: JobSpec,
    },
    /// Active head to standby head: these jobs are forgotten.
    ReplicaForget { seq: u64, numbers: Vec<u64> },
    /// Active head to standby head: the start, or the end, of a copy of
    /// every row.
    ReplicaSnapshot {
        seq: u64,
        end: bool,
        /// The highest job number the active head has given.
        last_number: u64,
    },
    /// Active head to standby head: the head list, in its place among the
    /// rest.
    ReplicaHeads { seq: u64, list: HeadList },
    /// Active head to standby head: a piece of one of a job's files; or the
    /// other way, of one that the active head has asked for. `no_earlier` is
    /// as in `JobOutput`, and for what the job wrote only.
    ReplicaFile {
        job_id: Uuid,
        kind: FileKind,
        offset: u64,
        data: Vec<u8>,
        no_earlier: bool,
    },
    /// Standby head to active head: it has the file up to `offset`. Or the
    /// other way: the active head has that much of a file that the standby has
    /// more of, and asks for the rest.
    ReplicaFileAck {
        job_id: Uuid,
        kind: FileKind,
        offset: u64,
    },
    /// Standby head to active head: files it has, and how long each is; later,
    /// that it has no more than this of one that it was asked for.
    ReplicaHave {
        files: Vec<(Uuid, FileKind, u64)>,
        done: bool,
    },
    /// Standby head to active head: everything up to `seq` is applied and
    /// on disk.
    ReplicaAck { seq: u64 },
    /// Standby head to active head: what keeps it from keeping its copy, for
    /// now.
    ReplicaTrouble { reason: String },
    /// Active head to standby head: the list of revoked machines, as the
    /// file holds it.
    ReplicaRevoked { seq: u64, text: String },
    /// Head to machine: take this executable in place of your own
    /// (`clusterd upgrade`).
    UpgradeOffer {
        version: String,
        size: u64,
        sha256: [u8; 32],
    },
    /// Head to machine: a piece of the executable offered, starting at
    /// `offset`.
    UpgradePiece { offset: u64, data: Vec<u8> },
    /// Machine to head: it has the executable offered up to `offset`.
    UpgradeAck { offset: u64 },
    /// Machine to head: whether it put the executable in place of its own
    /// and is starting again from it; why not, if it did not.
    UpgradeDone { installed: bool, reason: String },
}

#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    #[error("failed to decode message")]
    Decode(#[source] prost::DecodeError),
    #[error("frame exceeds maximum length of {max} bytes (got {got})")]
    FrameTooLarge { max: usize, got: usize },
    /// The bytes are a well-formed message whose content is not acceptable
    /// (a name with control characters, a CPU figure that is not a number,
    /// and so on).
    #[error("invalid message: {0}")]
    Invalid(&'static str),
}

/// Checks a node name: 1 to [`MAX_NODE_NAME_LEN`] characters, each an ASCII
/// letter, a digit, `.`, `_` or `-`.
///
/// Names arrive from other machines and end up in the operator's terminal
/// (`clusterd status`) and in logs, so anything that could alter what the
/// terminal shows — control characters, escape sequences — is refused, as
/// is anything long enough to push the rest of a line off screen.
pub fn validate_node_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() || name.len() > MAX_NODE_NAME_LEN {
        return Err("node name must be 1 to 64 characters long");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("node name may contain only ASCII letters, digits, '.', '_' and '-'");
    }
    Ok(())
}

fn validate_agent_version(version: &str) -> Result<(), &'static str> {
    if version.is_empty() || version.len() > MAX_AGENT_VERSION_LEN {
        return Err("agent version must be 1 to 32 characters long");
    }
    if !version.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("agent version may contain only printable ASCII characters without spaces");
    }
    Ok(())
}

/// Checks the name of a kind of machine: empty, for a node that does not
/// say, or up to [`MAX_PLATFORM_LEN`] printable ASCII characters without
/// spaces.
fn validate_platform(platform: &str) -> Result<(), &'static str> {
    if platform.len() > MAX_PLATFORM_LEN {
        return Err("the kind of machine must be at most 32 characters long");
    }
    if !platform.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(
            "the kind of machine may contain only printable ASCII characters without spaces",
        );
    }
    Ok(())
}

/// Checks a term a node says it has seen: see [`MAX_TERM`].
fn validate_term(term: u64) -> Result<(), &'static str> {
    if term > MAX_TERM {
        return Err("a term is out of range");
    }
    Ok(())
}

/// A SHA-256, which is 32 bytes long.
fn digest_from(bytes: &[u8]) -> Result<[u8; 32], CodecError> {
    bytes
        .try_into()
        .map_err(|_| CodecError::Invalid("a SHA-256 is not 32 bytes long"))
}

fn validate_reason(reason: &str) -> Result<(), &'static str> {
    if reason.len() > MAX_REASON_LEN {
        return Err("reason is too long");
    }
    if reason.chars().any(char::is_control) {
        return Err("reason contains control characters");
    }
    Ok(())
}

fn job_id_bytes(job_id: &Uuid) -> Vec<u8> {
    job_id.as_bytes().to_vec()
}

fn job_id_from(bytes: &[u8]) -> Result<Uuid, CodecError> {
    Uuid::from_slice(bytes)
        .map_err(|_| CodecError::Invalid("a job identifier is not 16 bytes long"))
}

impl Message {
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        self.validate()?;
        let bytes = self.encode_unchecked();
        if bytes.len() > MAX_FRAME_LEN {
            return Err(CodecError::FrameTooLarge {
                max: MAX_FRAME_LEN,
                got: bytes.len(),
            });
        }
        Ok(bytes)
    }

    /// The bytes of this message without checking that it is valid: what a
    /// peer that does not play by the rules could put on the wire. For
    /// tests of how such input is received; everything else uses
    /// [`Message::encode`].
    #[doc(hidden)]
    pub fn encode_unchecked(&self) -> Vec<u8> {
        pb::Envelope {
            body: Some(self.to_body()),
        }
        .encode_to_vec()
    }

    /// Decodes one frame.
    ///
    /// `Ok(Some(_))` is a message that passes [`Message::validate`], so
    /// callers never see out-of-range figures or unprintable names.
    /// `Ok(None)` is a well-formed frame carrying a kind of message this
    /// version does not know: one added by a later version, which the
    /// receiver is expected to ignore. That is what lets a cluster be
    /// upgraded one node at a time.
    pub fn decode(bytes: &[u8]) -> Result<Option<Self>, CodecError> {
        if bytes.len() > MAX_FRAME_LEN {
            return Err(CodecError::FrameTooLarge {
                max: MAX_FRAME_LEN,
                got: bytes.len(),
            });
        }
        let envelope = pb::Envelope::decode(bytes).map_err(CodecError::Decode)?;
        let Some(body) = envelope.body else {
            return Ok(None);
        };
        let message = Message::from_body(body)?;
        message.validate()?;
        Ok(Some(message))
    }

    /// If `frame` is a `Hello`, returns the protocol version it announces
    /// without looking at anything else in it. The head uses this before
    /// decoding the whole message, so that a `Hello` of another protocol
    /// version — whose other fields this version may not accept — still
    /// gets a clear "version mismatch" answer.
    pub fn peek_hello_version(frame: &[u8]) -> Option<u32> {
        match pb::Envelope::decode(frame).ok()?.body? {
            pb::envelope::Body::Hello(hello) => Some(hello.protocol_version),
            _ => None,
        }
    }

    fn to_body(&self) -> pb::envelope::Body {
        use pb::envelope::Body;
        match self.clone() {
            Message::Hello {
                protocol_version,
                node_name,
                heartbeat_interval_secs,
                probe,
                accepts_jobs,
                heads,
            } => Body::Hello(pb::Hello {
                protocol_version,
                node_name,
                heartbeat_interval_secs,
                probe,
                accepts_jobs,
                term: heads.term,
                active_head: heads.active_head.as_ref().map_or(Vec::new(), job_id_bytes),
                lost_active: heads.lost_active,
                voteable: heads.voteable.iter().map(job_id_bytes).collect(),
            }),
            Message::HelloAck {
                protocol_version,
                accepted,
                reason,
                forget_term,
            } => Body::HelloAck(pb::HelloAck {
                protocol_version,
                accepted,
                reason,
                forget_term,
            }),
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
            } => Body::Heartbeat(pb::Heartbeat {
                cpu_free_pct,
                cpu_count,
                mem_total_bytes,
                mem_free_bytes,
                disk_free_bytes,
                running_jobs: running_jobs.iter().map(job_id_bytes).collect(),
                agent_version,
                // A clock set before 1970 has no representation; it reads
                // as the epoch.
                timestamp_unix_ms: timestamp
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map_or(0, |since| {
                        u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
                    }),
                platform,
                build: build.map_or(Vec::new(), |build| build.to_vec()),
            }),
            Message::HeartbeatAck => Body::HeartbeatAck(pb::HeartbeatAck {}),
            Message::CertRenewRequest { public_key } => {
                Body::CertRenewRequest(pb::CertRenewRequest { public_key })
            }
            Message::CertRenewed { cert_der } => Body::CertRenewed(pb::CertRenewed { cert_der }),
            Message::CertRenewRefused { reason } => {
                Body::CertRenewRefused(pb::CertRenewRefused { reason })
            }
            Message::JobAssign { job_id, spec } => Body::JobAssign(job_assign_to_pb(job_id, spec)),
            Message::JobCancel { job_id } => Body::JobCancel(pb::JobCancel {
                job_id: job_id_bytes(&job_id),
            }),
            Message::JobStarted {
                job_id,
                cwd,
                limits_enforced,
            } => Body::JobStarted(pb::JobStarted {
                job_id: job_id_bytes(&job_id),
                cwd,
                limits_enforced,
            }),
            Message::JobOutput {
                job_id,
                offset,
                data,
                no_earlier,
            } => Body::JobOutput(pb::JobOutput {
                job_id: job_id_bytes(&job_id),
                offset,
                data,
                no_earlier,
            }),
            Message::JobOutputAck { job_id, offset } => Body::JobOutputAck(pb::JobOutputAck {
                job_id: job_id_bytes(&job_id),
                offset,
            }),
            Message::JobResult { job_id, result } => Body::JobResult(pb::JobResult {
                job_id: job_id_bytes(&job_id),
                outcome: Some(match result.outcome {
                    JobOutcome::Exited(code) => pb::job_result::Outcome::ExitCode(code.into()),
                    JobOutcome::Signaled(signal) => pb::job_result::Outcome::Signal(signal.into()),
                    JobOutcome::Failed(reason) => pb::job_result::Outcome::Failure(reason),
                }),
                output_len: result.output_len,
                output_truncated: result.output_truncated,
                cancelled: result.cancelled,
                out_of_memory: result.out_of_memory,
                peak_mem_bytes: result.peak_mem_bytes,
                cpu_time_ms: result.cpu_time_ms,
                wall_time_ms: result.wall_time_ms,
                files_len: result.files_len,
                files_note: result.files_note,
                timed_out: result.timed_out,
                lost: result.lost,
                refused: result.refused,
            }),
            Message::JobResultAck { job_id } => Body::JobResultAck(pb::JobResultAck {
                job_id: job_id_bytes(&job_id),
            }),
            Message::JobInput {
                job_id,
                offset,
                data,
            } => Body::JobInput(pb::JobInput {
                job_id: job_id_bytes(&job_id),
                offset,
                data,
            }),
            Message::JobInputAck { job_id, offset } => Body::JobInputAck(pb::JobInputAck {
                job_id: job_id_bytes(&job_id),
                offset,
            }),
            Message::JobFiles {
                job_id,
                offset,
                data,
            } => Body::JobFiles(pb::JobFiles {
                job_id: job_id_bytes(&job_id),
                offset,
                data,
            }),
            Message::JobFilesAck { job_id, offset } => Body::JobFilesAck(pb::JobFilesAck {
                job_id: job_id_bytes(&job_id),
                offset,
            }),
            Message::HeadList(list) => Body::HeadList(head_list_to_pb(list)),
            Message::HeadListAck { term, version } => {
                Body::HeadListAck(pb::HeadListAck { term, version })
            }
            Message::VoteRequest { term, trial } => {
                Body::VoteRequest(pb::VoteRequest { term, trial })
            }
            Message::Vote {
                term,
                granted,
                reason,
                trial,
            } => Body::Vote(pb::Vote {
                term,
                granted,
                reason,
                trial,
            }),
            Message::ReplicaRow { seq, row } => Body::ReplicaRow(pb::ReplicaRow {
                seq,
                row: Some(*row),
            }),
            Message::ReplicaSpec {
                number,
                job_id,
                spec,
            } => Body::ReplicaSpec(pb::ReplicaSpec {
                number,
                job: Some(job_assign_to_pb(job_id, spec)),
            }),
            Message::ReplicaForget { seq, numbers } => {
                Body::ReplicaForget(pb::ReplicaForget { seq, numbers })
            }
            Message::ReplicaSnapshot {
                seq,
                end,
                last_number,
            } => Body::ReplicaSnapshot(pb::ReplicaSnapshot {
                seq,
                end,
                last_number,
            }),
            Message::ReplicaHeads { seq, list } => Body::ReplicaHeads(pb::ReplicaHeads {
                seq,
                list: Some(head_list_to_pb(list)),
            }),
            Message::ReplicaFile {
                job_id,
                kind,
                offset,
                data,
                no_earlier,
            } => Body::ReplicaFile(pb::ReplicaFile {
                job_id: job_id_bytes(&job_id),
                kind: kind.code(),
                offset,
                data,
                no_earlier,
            }),
            Message::ReplicaFileAck {
                job_id,
                kind,
                offset,
            } => Body::ReplicaFileAck(pb::ReplicaFileAck {
                job_id: job_id_bytes(&job_id),
                kind: kind.code(),
                offset,
            }),
            Message::ReplicaHave { files, done } => Body::ReplicaHave(pb::ReplicaHave {
                files: files
                    .into_iter()
                    .map(|(job_id, kind, len)| pb::FileHave {
                        job_id: job_id_bytes(&job_id),
                        kind: kind.code(),
                        len,
                    })
                    .collect(),
                done,
            }),
            Message::ReplicaAck { seq } => Body::ReplicaAck(pb::ReplicaAck { seq }),
            Message::ReplicaTrouble { reason } => {
                Body::ReplicaTrouble(pb::ReplicaTrouble { reason })
            }
            Message::ReplicaRevoked { seq, text } => {
                Body::ReplicaRevoked(pb::ReplicaRevoked { seq, text })
            }
            Message::UpgradeOffer {
                version,
                size,
                sha256,
            } => Body::UpgradeOffer(pb::UpgradeOffer {
                version,
                size,
                sha256: sha256.to_vec(),
            }),
            Message::UpgradePiece { offset, data } => {
                Body::UpgradePiece(pb::UpgradePiece { offset, data })
            }
            Message::UpgradeAck { offset } => Body::UpgradeAck(pb::UpgradeAck { offset }),
            Message::UpgradeDone { installed, reason } => {
                Body::UpgradeDone(pb::UpgradeDone { installed, reason })
            }
        }
    }

    /// Converts what arrived into the form the program works with. This
    /// only fails for what has no such form at all; whether the content is
    /// acceptable is for [`Message::validate`].
    fn from_body(body: pb::envelope::Body) -> Result<Self, CodecError> {
        use pb::envelope::Body;
        Ok(match body {
            Body::Hello(m) => {
                // Checked here, before one `Uuid` per entry is allocated.
                if m.voteable.len() > MAX_HEADS {
                    return Err(CodecError::Invalid("too many heads listed as voteable"));
                }
                Message::Hello {
                    protocol_version: m.protocol_version,
                    node_name: m.node_name,
                    heartbeat_interval_secs: m.heartbeat_interval_secs,
                    probe: m.probe,
                    accepts_jobs: m.accepts_jobs,
                    heads: HelloHeads {
                        term: m.term,
                        active_head: optional_id_from(&m.active_head)?,
                        lost_active: m.lost_active,
                        voteable: m
                            .voteable
                            .iter()
                            .map(|id| job_id_from(id))
                            .collect::<Result<_, _>>()?,
                    },
                }
            }
            Body::HelloAck(m) => Message::HelloAck {
                protocol_version: m.protocol_version,
                accepted: m.accepted,
                reason: m.reason,
                forget_term: m.forget_term,
            },
            Body::Heartbeat(m) => {
                // Checked here, before one `Uuid` per entry is allocated.
                if m.running_jobs.len() > MAX_RUNNING_JOBS {
                    return Err(CodecError::Invalid("too many running jobs listed"));
                }
                let running_jobs = m
                    .running_jobs
                    .iter()
                    .map(|id| job_id_from(id))
                    .collect::<Result<Vec<_>, _>>()?;
                let timestamp = SystemTime::UNIX_EPOCH
                    .checked_add(Duration::from_millis(m.timestamp_unix_ms))
                    .ok_or(CodecError::Invalid("timestamp is out of range"))?;
                Message::Heartbeat {
                    cpu_free_pct: m.cpu_free_pct,
                    cpu_count: m.cpu_count,
                    mem_total_bytes: m.mem_total_bytes,
                    mem_free_bytes: m.mem_free_bytes,
                    disk_free_bytes: m.disk_free_bytes,
                    running_jobs,
                    agent_version: m.agent_version,
                    timestamp,
                    platform: m.platform,
                    build: if m.build.is_empty() {
                        None
                    } else {
                        Some(digest_from(&m.build)?)
                    },
                }
            }
            Body::HeartbeatAck(_) => Message::HeartbeatAck,
            Body::CertRenewRequest(m) => Message::CertRenewRequest {
                public_key: m.public_key,
            },
            Body::CertRenewed(m) => Message::CertRenewed {
                cert_der: m.cert_der,
            },
            Body::CertRenewRefused(m) => Message::CertRenewRefused { reason: m.reason },
            Body::JobAssign(m) => {
                let (job_id, spec) = job_assign_from_pb(m)?;
                Message::JobAssign { job_id, spec }
            }
            Body::JobCancel(m) => Message::JobCancel {
                job_id: job_id_from(&m.job_id)?,
            },
            Body::JobStarted(m) => Message::JobStarted {
                job_id: job_id_from(&m.job_id)?,
                cwd: m.cwd,
                limits_enforced: m.limits_enforced,
            },
            Body::JobOutput(m) => Message::JobOutput {
                job_id: job_id_from(&m.job_id)?,
                offset: m.offset,
                data: m.data,
                no_earlier: m.no_earlier,
            },
            Body::JobOutputAck(m) => Message::JobOutputAck {
                job_id: job_id_from(&m.job_id)?,
                offset: m.offset,
            },
            Body::JobResult(m) => {
                use pb::job_result::Outcome;
                let out_of_range = CodecError::Invalid("an exit code or signal is out of range");
                let outcome = match m.outcome {
                    Some(Outcome::ExitCode(code)) => {
                        JobOutcome::Exited(u8::try_from(code).map_err(|_| out_of_range)?)
                    }
                    Some(Outcome::Signal(signal)) => {
                        JobOutcome::Signaled(u8::try_from(signal).map_err(|_| out_of_range)?)
                    }
                    Some(Outcome::Failure(reason)) => JobOutcome::Failed(reason),
                    None => {
                        return Err(CodecError::Invalid(
                            "a job result says nothing of how the job ended",
                        ))
                    }
                };
                Message::JobResult {
                    job_id: job_id_from(&m.job_id)?,
                    result: JobResult {
                        outcome,
                        output_len: m.output_len,
                        output_truncated: m.output_truncated,
                        cancelled: m.cancelled,
                        out_of_memory: m.out_of_memory,
                        peak_mem_bytes: m.peak_mem_bytes,
                        cpu_time_ms: m.cpu_time_ms,
                        wall_time_ms: m.wall_time_ms,
                        files_len: m.files_len,
                        files_note: m.files_note,
                        timed_out: m.timed_out,
                        lost: m.lost,
                        refused: m.refused,
                    },
                }
            }
            Body::JobResultAck(m) => Message::JobResultAck {
                job_id: job_id_from(&m.job_id)?,
            },
            Body::JobInput(m) => Message::JobInput {
                job_id: job_id_from(&m.job_id)?,
                offset: m.offset,
                data: m.data,
            },
            Body::JobInputAck(m) => Message::JobInputAck {
                job_id: job_id_from(&m.job_id)?,
                offset: m.offset,
            },
            Body::JobFiles(m) => Message::JobFiles {
                job_id: job_id_from(&m.job_id)?,
                offset: m.offset,
                data: m.data,
            },
            Body::JobFilesAck(m) => Message::JobFilesAck {
                job_id: job_id_from(&m.job_id)?,
                offset: m.offset,
            },
            Body::HeadList(m) => Message::HeadList(head_list_from_pb(m)?),
            Body::HeadListAck(m) => Message::HeadListAck {
                term: m.term,
                version: m.version,
            },
            Body::VoteRequest(m) => Message::VoteRequest {
                term: m.term,
                trial: m.trial,
            },
            Body::Vote(m) => Message::Vote {
                term: m.term,
                granted: m.granted,
                reason: m.reason,
                trial: m.trial,
            },
            Body::ReplicaRow(m) => Message::ReplicaRow {
                seq: m.seq,
                row: Box::new(
                    m.row
                        .ok_or(CodecError::Invalid("a replicated row carries no job"))?,
                ),
            },
            Body::ReplicaSpec(m) => {
                let job = m.job.ok_or(CodecError::Invalid(
                    "a replicated description carries no job",
                ))?;
                let (job_id, spec) = job_assign_from_pb(job)?;
                Message::ReplicaSpec {
                    number: m.number,
                    job_id,
                    spec,
                }
            }
            Body::ReplicaForget(m) => {
                if m.numbers.len() > MAX_FORGET_NUMBERS {
                    return Err(CodecError::Invalid("too many jobs to forget at once"));
                }
                Message::ReplicaForget {
                    seq: m.seq,
                    numbers: m.numbers,
                }
            }
            Body::ReplicaSnapshot(m) => Message::ReplicaSnapshot {
                seq: m.seq,
                end: m.end,
                last_number: m.last_number,
            },
            Body::ReplicaHeads(m) => Message::ReplicaHeads {
                seq: m.seq,
                list: head_list_from_pb(
                    m.list
                        .ok_or(CodecError::Invalid("a replicated head list is missing"))?,
                )?,
            },
            Body::ReplicaFile(m) => Message::ReplicaFile {
                job_id: job_id_from(&m.job_id)?,
                kind: FileKind::from_code(m.kind)?,
                offset: m.offset,
                data: m.data,
                no_earlier: m.no_earlier,
            },
            Body::ReplicaFileAck(m) => Message::ReplicaFileAck {
                job_id: job_id_from(&m.job_id)?,
                kind: FileKind::from_code(m.kind)?,
                offset: m.offset,
            },
            Body::ReplicaHave(m) => {
                if m.files.len() > MAX_HAVE_FILES {
                    return Err(CodecError::Invalid("too many files listed at once"));
                }
                Message::ReplicaHave {
                    files: m
                        .files
                        .into_iter()
                        .map(|f| Ok((job_id_from(&f.job_id)?, FileKind::from_code(f.kind)?, f.len)))
                        .collect::<Result<_, CodecError>>()?,
                    done: m.done,
                }
            }
            Body::ReplicaAck(m) => Message::ReplicaAck { seq: m.seq },
            Body::ReplicaTrouble(m) => Message::ReplicaTrouble { reason: m.reason },
            Body::ReplicaRevoked(m) => Message::ReplicaRevoked {
                seq: m.seq,
                text: m.text,
            },
            Body::UpgradeOffer(m) => Message::UpgradeOffer {
                version: m.version,
                size: m.size,
                sha256: digest_from(&m.sha256)?,
            },
            Body::UpgradePiece(m) => Message::UpgradePiece {
                offset: m.offset,
                data: m.data,
            },
            Body::UpgradeAck(m) => Message::UpgradeAck { offset: m.offset },
            Body::UpgradeDone(m) => Message::UpgradeDone {
                installed: m.installed,
                reason: m.reason,
            },
        })
    }

    /// Checks everything about a message that its type alone does not
    /// guarantee. Applied on both encode and decode.
    pub fn validate(&self) -> Result<(), CodecError> {
        match self {
            Message::Hello {
                node_name,
                heartbeat_interval_secs,
                heads,
                ..
            } => {
                validate_node_name(node_name).map_err(CodecError::Invalid)?;
                if *heartbeat_interval_secs == 0 {
                    return Err(CodecError::Invalid(
                        "heartbeat interval must be at least 1 second",
                    ));
                }
                if heads.voteable.len() > MAX_HEADS {
                    return Err(CodecError::Invalid("too many heads listed as voteable"));
                }
                validate_term(heads.term).map_err(CodecError::Invalid)?;
            }
            Message::HelloAck {
                accepted,
                reason,
                forget_term,
                ..
            } => {
                if let Some(reason) = reason {
                    validate_reason(reason).map_err(CodecError::Invalid)?;
                }
                validate_term(*forget_term).map_err(CodecError::Invalid)?;
                if *forget_term > 0 && !accepted {
                    return Err(CodecError::Invalid(
                        "a machine that is turned away is not told to forget a term",
                    ));
                }
            }
            Message::Heartbeat {
                cpu_free_pct,
                cpu_count,
                mem_total_bytes,
                mem_free_bytes,
                running_jobs,
                agent_version,
                platform,
                ..
            } => {
                validate_platform(platform).map_err(CodecError::Invalid)?;
                // `contains` is false for NaN, so this also rejects it.
                if !(0.0..=100.0).contains(cpu_free_pct) {
                    return Err(CodecError::Invalid(
                        "free CPU percentage must be between 0 and 100",
                    ));
                }
                if *cpu_count == 0 {
                    return Err(CodecError::Invalid("CPU count must be at least 1"));
                }
                if mem_free_bytes > mem_total_bytes {
                    return Err(CodecError::Invalid("free memory exceeds total memory"));
                }
                if running_jobs.len() > MAX_RUNNING_JOBS {
                    return Err(CodecError::Invalid("too many running jobs listed"));
                }
                validate_agent_version(agent_version).map_err(CodecError::Invalid)?;
            }
            Message::HeartbeatAck => {}
            Message::CertRenewRequest { public_key } => {
                if public_key.is_empty() || public_key.len() > MAX_PUBLIC_KEY_LEN {
                    return Err(CodecError::Invalid(
                        "public key must be 1 to 256 bytes long",
                    ));
                }
            }
            Message::CertRenewed { cert_der } => {
                if cert_der.is_empty() || cert_der.len() > MAX_CERT_LEN {
                    return Err(CodecError::Invalid(
                        "certificate must be 1 to 8192 bytes long",
                    ));
                }
            }
            Message::CertRenewRefused { reason } => {
                validate_reason(reason).map_err(CodecError::Invalid)?;
            }
            Message::JobAssign { spec, .. } => spec.validate().map_err(CodecError::Invalid)?,
            Message::JobStarted { cwd, .. } => {
                if cwd.len() > MAX_JOB_PATH_LEN || cwd.chars().any(char::is_control) {
                    return Err(CodecError::Invalid(
                        "a job's directory must be at most 4096 bytes of printable text",
                    ));
                }
            }
            // The three streams of bytes a job has, piece by piece.
            Message::JobOutput { offset, data, .. }
            | Message::JobInput { offset, data, .. }
            | Message::JobFiles { offset, data, .. } => {
                if data.is_empty() || data.len() > MAX_JOB_OUTPUT_CHUNK {
                    return Err(CodecError::Invalid(
                        "a piece of a job's output or files must be 1 byte to 32 KiB long",
                    ));
                }
                if offset.checked_add(data.len() as u64).is_none() {
                    return Err(CodecError::Invalid("an offset is out of range"));
                }
            }
            Message::JobResult { result, .. } => result.validate().map_err(CodecError::Invalid)?,
            Message::HeadList(list) | Message::ReplicaHeads { list, .. } => list.validate()?,
            Message::Vote { term, reason, .. } => {
                validate_term(*term).map_err(CodecError::Invalid)?;
                validate_reason(reason).map_err(CodecError::Invalid)?;
            }
            Message::VoteRequest { term, .. } | Message::HeadListAck { term, .. } => {
                validate_term(*term).map_err(CodecError::Invalid)?;
            }
            Message::ReplicaRow { row, .. } => validate_row(row)?,
            Message::ReplicaSpec { spec, .. } => spec.validate().map_err(CodecError::Invalid)?,
            Message::ReplicaFile {
                kind,
                offset,
                data,
                no_earlier,
                ..
            } => {
                if data.is_empty() || data.len() > MAX_JOB_OUTPUT_CHUNK {
                    return Err(CodecError::Invalid(
                        "a piece of a job's file must be 1 byte to 32 KiB long",
                    ));
                }
                if *no_earlier && *kind != FileKind::Output {
                    return Err(CodecError::Invalid(
                        "the beginning of a job's files may not be left out",
                    ));
                }
                if offset.checked_add(data.len() as u64).is_none() {
                    return Err(CodecError::Invalid("an offset is out of range"));
                }
            }
            Message::ReplicaForget { numbers, .. } => {
                if numbers.len() > MAX_FORGET_NUMBERS {
                    return Err(CodecError::Invalid("too many jobs to forget at once"));
                }
            }
            Message::ReplicaHave { files, .. } => {
                if files.len() > MAX_HAVE_FILES {
                    return Err(CodecError::Invalid("too many files listed at once"));
                }
            }
            Message::ReplicaRevoked { text, .. } => {
                if text.len() > MAX_REVOKED_TEXT {
                    return Err(CodecError::Invalid(
                        "the list of revoked machines is too long",
                    ));
                }
            }
            Message::UpgradeOffer { version, size, .. } => {
                validate_agent_version(version).map_err(CodecError::Invalid)?;
                if *size == 0 || *size > MAX_EXECUTABLE_LEN {
                    return Err(CodecError::Invalid(
                        "an executable must be 1 byte to 512 MiB long",
                    ));
                }
            }
            Message::UpgradePiece { offset, data } => {
                if data.is_empty() || data.len() > MAX_JOB_OUTPUT_CHUNK {
                    return Err(CodecError::Invalid(
                        "a piece of an executable must be 1 byte to 32 KiB long",
                    ));
                }
                if offset
                    .checked_add(data.len() as u64)
                    .is_none_or(|end| end > MAX_EXECUTABLE_LEN)
                {
                    return Err(CodecError::Invalid(
                        "a piece of an executable lies beyond the largest one",
                    ));
                }
            }
            Message::UpgradeAck { offset } => {
                if *offset > MAX_EXECUTABLE_LEN {
                    return Err(CodecError::Invalid(
                        "an offset lies beyond the largest executable",
                    ));
                }
            }
            Message::UpgradeDone { reason, .. } | Message::ReplicaTrouble { reason } => {
                validate_reason(reason).map_err(CodecError::Invalid)?;
            }
            Message::JobCancel { .. }
            | Message::JobOutputAck { .. }
            | Message::JobResultAck { .. }
            | Message::JobInputAck { .. }
            | Message::JobFilesAck { .. }
            | Message::ReplicaSnapshot { .. }
            | Message::ReplicaFileAck { .. }
            | Message::ReplicaAck { .. } => {}
        }
        Ok(())
    }
}

fn job_assign_to_pb(job_id: Uuid, spec: JobSpec) -> pb::JobAssign {
    pb::JobAssign {
        job_id: job_id_bytes(&job_id),
        argv: spec.argv,
        env: spec
            .env
            .into_iter()
            .map(|(name, value)| pb::EnvVar { name, value })
            .collect(),
        cwd: spec.cwd,
        cwd_required: spec.cwd_required,
        cpus: spec.cpus,
        mem_bytes: spec.mem_bytes,
        max_output_bytes: spec.max_output_bytes,
        collect: spec.collect,
        input_len: spec.input_len,
        max_files_bytes: spec.max_files_bytes,
        time_limit_secs: spec.time_limit_secs,
    }
}

fn job_assign_from_pb(m: pb::JobAssign) -> Result<(Uuid, JobSpec), CodecError> {
    Ok((
        job_id_from(&m.job_id)?,
        JobSpec {
            argv: m.argv,
            env: m.env.into_iter().map(|var| (var.name, var.value)).collect(),
            cwd: m.cwd,
            cwd_required: m.cwd_required,
            cpus: m.cpus,
            mem_bytes: m.mem_bytes,
            max_output_bytes: m.max_output_bytes,
            collect: m.collect,
            input_len: m.input_len,
            max_files_bytes: m.max_files_bytes,
            time_limit_secs: m.time_limit_secs,
        },
    ))
}

fn head_list_to_pb(list: HeadList) -> pb::HeadList {
    pb::HeadList {
        term: list.term,
        version: list.version,
        active: job_id_bytes(&list.active),
        heads: list
            .heads
            .into_iter()
            .map(|head| pb::HeadEntry {
                node_id: job_id_bytes(&head.node_id),
                name: head.name,
                addrs: head.addrs,
                eligible: head.eligible,
            })
            .collect(),
        members: list.members.iter().map(job_id_bytes).collect(),
    }
}

fn head_list_from_pb(m: pb::HeadList) -> Result<HeadList, CodecError> {
    // Checked here, before anything per entry is allocated.
    if m.heads.len() > MAX_HEADS || m.members.len() > crate::ha::MAX_MEMBERS {
        return Err(CodecError::Invalid("a head list is too long"));
    }
    let id = |bytes: &[u8]| {
        Uuid::from_slice(bytes).map_err(|_| CodecError::Invalid("a node id is not 16 bytes long"))
    };
    Ok(HeadList {
        term: m.term,
        version: m.version,
        active: id(&m.active)?,
        heads: m
            .heads
            .into_iter()
            .map(|head| {
                Ok(HeadEntry {
                    node_id: id(&head.node_id)?,
                    name: head.name,
                    addrs: head.addrs,
                    eligible: head.eligible,
                })
            })
            .collect::<Result<_, CodecError>>()?,
        members: m
            .members
            .iter()
            .map(|member| id(member))
            .collect::<Result<_, _>>()?,
    })
}

/// An identifier that may be absent: no bytes at all, or 16.
fn optional_id_from(bytes: &[u8]) -> Result<Option<Uuid>, CodecError> {
    if bytes.is_empty() {
        return Ok(None);
    }
    Uuid::from_slice(bytes)
        .map(Some)
        .map_err(|_| CodecError::Invalid("a node id is not 16 bytes long"))
}

/// The states a job may be in, as a row names them.
const ROW_STATES: [&str; 6] = [
    "queued",
    "starting",
    "running",
    "done",
    "failed",
    "cancelled",
];

fn validate_row(row: &pb::JobRow) -> Result<(), CodecError> {
    let invalid = |why| Err(CodecError::Invalid(why));
    if row.number == 0 {
        return invalid("a job's number starts at 1");
    }
    if row.id.len() != 16 || ![0, 16].contains(&row.previous_id.len()) {
        return invalid("a job identifier is not 16 bytes long");
    }
    if !ROW_STATES.contains(&row.state.as_str()) {
        return invalid("a job's state is not one this version knows");
    }
    match row.node_id.len() {
        0 => {}
        16 => validate_node_name(&row.node_name).map_err(CodecError::Invalid)?,
        _ => return invalid("a node id is not 16 bytes long"),
    }
    if row.exit_code.is_some_and(|code| code > 255) || row.signal.is_some_and(|s| s > 255) {
        return invalid("an exit code or signal is out of range");
    }
    let texts = [
        &row.pinned,
        &row.reason,
        &row.cwd,
        &row.files_note,
        &row.earlier,
    ];
    if texts
        .iter()
        .any(|text| text.as_ref().is_some_and(|text| text.len() > MAX_ROW_TEXT))
    {
        return invalid("a piece of text in a job's row is too long");
    }
    Ok(())
}

/// Dealing with nodes that still speak the encoding used up to protocol
/// version 3 (bincode), which this version cannot decode and does not need
/// to: it only has to recognise such a node's `Hello` and tell it, in
/// words that node understands, why it is being turned away. Without this
/// a worker that was missed in an upgrade would see its connection closed
/// with no explanation.
pub mod legacy {
    /// If `frame` is a `Hello` in the old encoding, the protocol version it
    /// announces. In that encoding a `Hello` began with four zero bytes
    /// (the variant number) followed by the version as a little-endian
    /// `u16`. No Protocol Buffers message begins with a zero byte, so the
    /// two cannot be confused.
    pub fn hello_version(frame: &[u8]) -> Option<u16> {
        if frame.get(0..4)? != [0, 0, 0, 0] {
            return None;
        }
        Some(u16::from_le_bytes(frame.get(4..6)?.try_into().ok()?))
    }

    /// A `HelloAck` refusing the peer, in the old encoding: variant 1, the
    /// head's version as a little-endian `u16`, `accepted = false`, and
    /// the reason as a present optional string with an 8-byte length.
    pub fn refusal(head_version: u32, reason: &str) -> Vec<u8> {
        let mut frame = Vec::with_capacity(16 + reason.len());
        frame.extend_from_slice(&1u32.to_le_bytes());
        frame.extend_from_slice(
            &u16::try_from(head_version)
                .unwrap_or(u16::MAX)
                .to_le_bytes(),
        );
        frame.push(0); // accepted = false
        frame.push(1); // a reason follows
        frame.extend_from_slice(&(reason.len() as u64).to_le_bytes());
        frame.extend_from_slice(reason.as_bytes());
        frame
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::job::tests::sample_spec;
    use crate::job::{MAX_JOB_ARGS, MAX_JOB_ENV_VARS};

    fn sample_hello() -> Message {
        Message::Hello {
            protocol_version: PROTOCOL_VERSION,
            node_name: "node-a".to_string(),
            heartbeat_interval_secs: 3,
            probe: false,
            accepts_jobs: false,
            heads: HelloHeads::default(),
        }
    }

    fn sample_heartbeat() -> Message {
        Message::Heartbeat {
            cpu_free_pct: 42.5,
            cpu_count: 4,
            mem_total_bytes: 16_000_000_000,
            mem_free_bytes: 4_000_000_000,
            disk_free_bytes: 500_000_000_000,
            running_jobs: vec![Uuid::now_v7(), Uuid::now_v7()],
            agent_version: "0.1.0".to_string(),
            // Whole milliseconds, which is what the wire carries.
            timestamp: SystemTime::UNIX_EPOCH + Duration::from_millis(1_797_600_000_123),
            platform: "linux-aarch64".to_string(),
            build: Some([7; 32]),
        }
    }

    /// Returns `sample_heartbeat()` with one change applied.
    fn heartbeat_with(change: impl FnOnce(&mut Message)) -> Message {
        let mut heartbeat = sample_heartbeat();
        change(&mut heartbeat);
        heartbeat
    }

    fn decode_known(bytes: &[u8]) -> Message {
        Message::decode(bytes)
            .expect("decode should succeed")
            .expect("a known message")
    }

    fn sample_result(outcome: JobOutcome) -> JobResult {
        JobResult {
            outcome,
            output_len: 4111,
            output_truncated: false,
            cancelled: false,
            out_of_memory: false,
            peak_mem_bytes: Some(812 << 20),
            cpu_time_ms: Some(38_000),
            wall_time_ms: 41_000,
            files_len: 123_456,
            files_note: Some("3 entries that are not files were left out".to_string()),
            timed_out: true,
            lost: false,
            refused: false,
        }
    }

    #[test]
    fn round_trips_every_variant() {
        let job_id = Uuid::now_v7();
        let ack = Message::HelloAck {
            protocol_version: PROTOCOL_VERSION,
            accepted: true,
            reason: None,
            forget_term: 7,
        };
        for msg in [
            sample_hello(),
            ack,
            sample_heartbeat(),
            Message::HeartbeatAck,
            Message::CertRenewRequest {
                public_key: vec![4; 65],
            },
            Message::CertRenewed {
                cert_der: vec![0x30; 600],
            },
            Message::CertRenewRefused {
                reason: "renewed less than an hour ago".to_string(),
            },
            Message::JobAssign {
                job_id,
                spec: sample_spec(),
            },
            Message::JobCancel { job_id },
            Message::JobStarted {
                job_id,
                cwd: "/home/ann/sim".to_string(),
                limits_enforced: true,
            },
            Message::JobOutput {
                job_id,
                offset: 4096,
                data: b"step 12 done\n\xff\x00".to_vec(),
                no_earlier: false,
            },
            Message::JobOutput {
                job_id,
                offset: 1 << 40,
                data: b"a year later\n".to_vec(),
                no_earlier: true,
            },
            Message::JobOutputAck {
                job_id,
                offset: 4111,
            },
            Message::JobResult {
                job_id,
                result: sample_result(JobOutcome::Exited(0)),
            },
            Message::JobResult {
                job_id,
                result: sample_result(JobOutcome::Signaled(9)),
            },
            Message::JobResult {
                job_id,
                result: JobResult::failed("could not start: ./sim: No such file or directory"),
            },
            Message::JobResultAck { job_id },
            Message::JobAssign {
                job_id,
                spec: JobSpec {
                    collect: true,
                    input_len: 5 << 20,
                    max_files_bytes: 4 << 30,
                    time_limit_secs: 7_200,
                    ..sample_spec()
                },
            },
            Message::JobInput {
                job_id,
                offset: 32_768,
                data: vec![0x1f, 0x8b, 0x00],
            },
            Message::JobInputAck {
                job_id,
                offset: 32_771,
            },
            Message::JobFiles {
                job_id,
                offset: 0,
                data: b"results.csv\0".to_vec(),
            },
            Message::JobFilesAck { job_id, offset: 12 },
            Message::UpgradeOffer {
                version: "0.3.0".to_string(),
                size: 9_912_344,
                sha256: [0xab; 32],
            },
            Message::UpgradePiece {
                offset: 65_536,
                data: b"\x7fELF".to_vec(),
            },
            Message::UpgradeAck { offset: 65_540 },
            Message::UpgradeDone {
                installed: false,
                reason: "it does not run on this machine".to_string(),
            },
        ] {
            let encoded = msg.encode().expect("encode should succeed");
            assert_eq!(decode_known(&encoded), msg);
        }
    }

    #[test]
    fn a_heartbeat_says_which_build_runs_on_which_kind_of_machine() {
        // Without either, as from a version before `clusterd upgrade`, or
        // before the agent has worked its build out: still a heartbeat.
        let older = heartbeat_with(|m| {
            if let Message::Heartbeat {
                platform, build, ..
            } = m
            {
                platform.clear();
                *build = None;
            }
        });
        assert_eq!(decode_known(&older.encode().unwrap()), older);

        // A build that is not a SHA-256 is refused...
        let mut body = sample_heartbeat().to_body();
        if let pb::envelope::Body::Heartbeat(heartbeat) = &mut body {
            heartbeat.build = vec![1; 20];
        }
        let frame = pb::Envelope { body: Some(body) }.encode_to_vec();
        assert!(Message::decode(&frame).is_err());
        // ... and so is a kind of machine that would not print as one word.
        let too_long = "x".repeat(MAX_PLATFORM_LEN + 1);
        for wrong in ["linux aarch64", "linux-\u{1b}[31m", too_long.as_str()] {
            let heartbeat = heartbeat_with(|m| {
                if let Message::Heartbeat { platform, .. } = m {
                    *platform = wrong.to_string();
                }
            });
            assert!(heartbeat.validate().is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn the_messages_of_an_upgrade_are_checked() {
        let offer = |version: &str, size| Message::UpgradeOffer {
            version: version.to_string(),
            size,
            sha256: [1; 32],
        };
        assert!(offer("0.3.0", 9_000_000).validate().is_ok());
        assert!(offer("0.3.0", MAX_EXECUTABLE_LEN).validate().is_ok());
        assert!(offer("0.3.0", 0).validate().is_err());
        assert!(offer("0.3.0", MAX_EXECUTABLE_LEN + 1).validate().is_err());
        assert!(offer("0.3 beta", 10).validate().is_err());

        let piece = |offset, len| Message::UpgradePiece {
            offset,
            data: vec![0; len],
        };
        assert!(piece(0, MAX_JOB_OUTPUT_CHUNK).validate().is_ok());
        assert!(piece(MAX_EXECUTABLE_LEN - 1, 1).validate().is_ok());
        assert!(piece(0, 0).validate().is_err());
        assert!(piece(0, MAX_JOB_OUTPUT_CHUNK + 1).validate().is_err());
        assert!(piece(MAX_EXECUTABLE_LEN - 1, 2).validate().is_err());
        assert!(piece(u64::MAX, 1).validate().is_err());

        assert!(Message::UpgradeAck {
            offset: MAX_EXECUTABLE_LEN
        }
        .validate()
        .is_ok());
        assert!(Message::UpgradeAck {
            offset: MAX_EXECUTABLE_LEN + 1
        }
        .validate()
        .is_err());
        assert!(Message::UpgradeDone {
            installed: false,
            reason: "x".repeat(MAX_REASON_LEN + 1),
        }
        .validate()
        .is_err());

        // A SHA-256 of another length is refused as the offer arrives.
        let frame = pb::Envelope {
            body: Some(pb::envelope::Body::UpgradeOffer(pb::UpgradeOffer {
                version: "0.3.0".to_string(),
                size: 10,
                sha256: vec![1; 31],
            })),
        }
        .encode_to_vec();
        assert!(Message::decode(&frame).is_err());
    }

    #[test]
    fn timestamp_is_carried_to_the_millisecond() {
        let sent = SystemTime::UNIX_EPOCH + Duration::new(1_797_600_000, 123_456_789);
        let msg = heartbeat_with(|m| {
            if let Message::Heartbeat { timestamp, .. } = m {
                *timestamp = sent
            }
        });
        match decode_known(&msg.encode().unwrap()) {
            Message::Heartbeat { timestamp, .. } => assert_eq!(
                timestamp,
                SystemTime::UNIX_EPOCH + Duration::new(1_797_600_000, 123_000_000)
            ),
            other => panic!("expected a heartbeat, got {other:?}"),
        }
    }

    #[test]
    fn decode_rejects_truncated_bytes() {
        let encoded = sample_heartbeat().encode().unwrap();
        // A frame cut short anywhere inside the message is an error, never
        // a panic and never a shorter message. (Cut to nothing it is an
        // empty frame, which is the next test.)
        for cut in 1..encoded.len() {
            assert!(
                Message::decode(&encoded[..cut]).is_err(),
                "cut at {cut} of {}",
                encoded.len()
            );
        }
    }

    #[test]
    fn frame_with_no_known_message_is_reported_as_unknown_not_as_an_error() {
        // An empty frame, and a frame holding only a field this version
        // has no name for — which is what a message added by a later
        // version looks like to this one.
        assert!(matches!(Message::decode(&[]), Ok(None)));
        // Field 100, length-delimited, three bytes.
        let from_the_future = [0xa2, 0x06, 0x03, 1, 2, 3];
        assert!(matches!(Message::decode(&from_the_future), Ok(None)));
    }

    #[test]
    fn fields_added_by_a_later_version_are_skipped() {
        // A Hello as a later version might send it: the fields this
        // version knows, plus field 15 inside Hello and field 100 in the
        // envelope, neither of which it has heard of.
        let hello = pb::Hello {
            protocol_version: PROTOCOL_VERSION,
            node_name: "node-a".to_string(),
            heartbeat_interval_secs: 3,
            probe: false,
            accepts_jobs: false,
            ..Default::default()
        };
        let mut inner = hello.encode_to_vec();
        inner.extend_from_slice(&[0x78, 0x2a]); // field 15, varint 42
        let mut frame = vec![0x0a, inner.len() as u8]; // field 1, length-delimited
        frame.extend_from_slice(&inner);
        frame.extend_from_slice(&[0xa2, 0x06, 0x01, 0xff]); // field 100
        assert_eq!(decode_known(&frame), sample_hello());
    }

    #[test]
    fn decode_rejects_garbage() {
        let garbage = vec![0xFFu8; 64];
        assert!(Message::decode(&garbage).is_err());
    }

    #[test]
    fn decode_rejects_oversized_claim() {
        // A buffer larger than MAX_FRAME_LEN must be rejected before the
        // decoder ever touches it.
        let oversized = vec![0u8; MAX_FRAME_LEN + 1];
        match Message::decode(&oversized) {
            Err(CodecError::FrameTooLarge { .. }) => {}
            other => panic!("expected FrameTooLarge, got {other:?}"),
        }
    }

    #[test]
    fn decode_rejects_a_length_prefix_larger_than_the_frame() {
        // A Hello that claims to be 4 GiB long, in a 12-byte frame: must
        // fail without trying to allocate anything like that.
        let mut frame = vec![0x0a]; // field 1 (hello), length-delimited
        frame.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x0f]); // length 2^32 - 1
        frame.extend_from_slice(b"short");
        assert!(matches!(
            Message::decode(&frame),
            Err(CodecError::Decode(_))
        ));
    }

    #[test]
    fn node_names_are_restricted_to_a_safe_alphabet() {
        for good in [
            "a",
            "worker-1",
            "head_1.lab",
            &"n".repeat(MAX_NODE_NAME_LEN),
        ] {
            assert!(validate_node_name(good).is_ok(), "{good:?} should pass");
        }
        for bad in [
            "",
            "two words",
            "tab\there",
            "line\nbreak",
            "\x1b[2Jcleared",
            "caf\u{e9}",
            &"n".repeat(MAX_NODE_NAME_LEN + 1),
        ] {
            assert!(validate_node_name(bad).is_err(), "{bad:?} should fail");
        }
    }

    #[test]
    fn hello_with_an_unprintable_or_oversized_name_is_rejected_both_ways() {
        // Regression test: a 5 MiB name used to be accepted and stored,
        // which then made every `clusterd status` reply too large to send.
        for name in ["\x1b[31mred".to_string(), "a".repeat(5 * 1024 * 1024)] {
            let hello = Message::Hello {
                protocol_version: PROTOCOL_VERSION,
                node_name: name,
                heartbeat_interval_secs: 3,
                probe: false,
                accepts_jobs: false,
                heads: HelloHeads::default(),
            };
            assert!(matches!(hello.encode(), Err(CodecError::Invalid(_))));
            // What a peer that skips its own validation would put on the wire.
            assert!(Message::decode(&hello.encode_unchecked()).is_err());
        }
    }

    #[test]
    fn heartbeat_figures_are_validated() {
        let invalid = [
            heartbeat_with(|m| {
                if let Message::Heartbeat { cpu_free_pct, .. } = m {
                    *cpu_free_pct = f32::NAN
                }
            }),
            heartbeat_with(|m| {
                if let Message::Heartbeat { cpu_free_pct, .. } = m {
                    *cpu_free_pct = 100.5
                }
            }),
            heartbeat_with(|m| {
                if let Message::Heartbeat { cpu_free_pct, .. } = m {
                    *cpu_free_pct = -1.0
                }
            }),
            heartbeat_with(|m| {
                if let Message::Heartbeat { cpu_count, .. } = m {
                    *cpu_count = 0
                }
            }),
            heartbeat_with(|m| {
                if let Message::Heartbeat {
                    mem_free_bytes,
                    mem_total_bytes,
                    ..
                } = m
                {
                    *mem_free_bytes = *mem_total_bytes + 1
                }
            }),
            heartbeat_with(|m| {
                if let Message::Heartbeat { running_jobs, .. } = m {
                    *running_jobs = vec![Uuid::nil(); MAX_RUNNING_JOBS + 1]
                }
            }),
            heartbeat_with(|m| {
                if let Message::Heartbeat { agent_version, .. } = m {
                    *agent_version = "1.0\x1b[0m".to_string()
                }
            }),
            heartbeat_with(|m| {
                if let Message::Heartbeat { agent_version, .. } = m {
                    *agent_version = String::new()
                }
            }),
        ];
        for msg in invalid {
            assert!(
                matches!(msg.validate(), Err(CodecError::Invalid(_))),
                "{msg:?} should be invalid"
            );
            assert!(matches!(
                Message::decode(&msg.encode_unchecked()),
                Err(CodecError::Invalid(_))
            ));
        }
    }

    #[test]
    fn heartbeat_missing_its_fields_is_invalid_not_filled_in() {
        // Protocol Buffers has no required fields: a Heartbeat with
        // nothing in it decodes, as zeros and empty strings. The
        // validation is what stops that from being taken for a real one.
        let empty = pb::Envelope {
            body: Some(pb::envelope::Body::Heartbeat(pb::Heartbeat::default())),
        }
        .encode_to_vec();
        assert!(matches!(
            Message::decode(&empty),
            Err(CodecError::Invalid(_))
        ));

        let empty_hello = pb::Envelope {
            body: Some(pb::envelope::Body::Hello(pb::Hello::default())),
        }
        .encode_to_vec();
        assert!(matches!(
            Message::decode(&empty_hello),
            Err(CodecError::Invalid(_))
        ));
    }

    #[test]
    fn job_identifier_of_the_wrong_length_is_rejected() {
        let mut heartbeat = match sample_heartbeat().to_body() {
            pb::envelope::Body::Heartbeat(h) => h,
            _ => unreachable!(),
        };
        heartbeat.running_jobs = vec![vec![1, 2, 3]];
        let frame = pb::Envelope {
            body: Some(pb::envelope::Body::Heartbeat(heartbeat)),
        }
        .encode_to_vec();
        assert!(matches!(
            Message::decode(&frame),
            Err(CodecError::Invalid(_))
        ));
    }

    #[test]
    fn a_full_running_jobs_list_fits_in_one_frame() {
        let msg = heartbeat_with(|m| {
            if let Message::Heartbeat { running_jobs, .. } = m {
                *running_jobs = vec![Uuid::now_v7(); MAX_RUNNING_JOBS]
            }
        });
        let encoded = msg.encode().unwrap();
        assert!(encoded.len() < MAX_FRAME_LEN);
        assert_eq!(decode_known(&encoded), msg);
    }

    #[test]
    fn rejection_reason_is_bounded_and_printable() {
        let ack = |reason: &str| Message::HelloAck {
            protocol_version: PROTOCOL_VERSION,
            accepted: false,
            reason: Some(reason.to_string()),
            forget_term: 0,
        };
        assert!(ack("protocol version mismatch: head=4, node=3")
            .validate()
            .is_ok());
        assert!(ack(&"x".repeat(MAX_REASON_LEN + 1)).validate().is_err());
        assert!(ack("bell\x07").validate().is_err());
    }

    #[test]
    fn renewal_messages_are_bounded() {
        let invalid = [
            Message::CertRenewRequest { public_key: vec![] },
            Message::CertRenewRequest {
                public_key: vec![4; MAX_PUBLIC_KEY_LEN + 1],
            },
            Message::CertRenewed { cert_der: vec![] },
            Message::CertRenewed {
                cert_der: vec![0x30; MAX_CERT_LEN + 1],
            },
            Message::CertRenewRefused {
                reason: "x".repeat(MAX_REASON_LEN + 1),
            },
            Message::CertRenewRefused {
                reason: "bell\x07".to_string(),
            },
        ];
        for msg in invalid {
            assert!(
                matches!(msg.validate(), Err(CodecError::Invalid(_))),
                "{msg:?} should be invalid"
            );
            assert!(matches!(
                Message::decode(&msg.encode_unchecked()),
                Err(CodecError::Invalid(_))
            ));
        }
        let largest = Message::CertRenewed {
            cert_der: vec![0x30; MAX_CERT_LEN],
        };
        assert!(largest.encode().unwrap().len() < MAX_FRAME_LEN);
    }

    #[test]
    fn peek_hello_version_reads_the_version_and_nothing_else() {
        let encoded = sample_hello().encode().unwrap();
        assert_eq!(
            Message::peek_hello_version(&encoded),
            Some(PROTOCOL_VERSION)
        );

        // A Hello of some later version, with a name this version would
        // refuse: the version is still read, so the refusal can say
        // "version mismatch" rather than "bad name".
        let later = Message::Hello {
            protocol_version: 9,
            node_name: "names may allow spaces by then".to_string(),
            heartbeat_interval_secs: 0,
            probe: false,
            accepts_jobs: false,
            heads: HelloHeads::default(),
        };
        assert_eq!(
            Message::peek_hello_version(&later.encode_unchecked()),
            Some(9)
        );

        assert_eq!(Message::peek_hello_version(&[]), None);
        let heartbeat = sample_heartbeat().encode().unwrap();
        assert_eq!(Message::peek_hello_version(&heartbeat), None);
    }

    #[test]
    fn handshake_bytes_are_frozen() {
        // The handshake is how two nodes of *different* protocol versions
        // tell each other so, so these bytes must never change. If this
        // test fails, the change breaks that, whatever PROTOCOL_VERSION
        // says.
        let hello = Message::Hello {
            protocol_version: 0x0102,
            node_name: "n".to_string(),
            heartbeat_interval_secs: 3,
            probe: false,
            accepts_jobs: false,
            heads: HelloHeads::default(),
        };
        let expected_hello: Vec<u8> = [
            &[0x0a, 0x08][..],   // envelope field 1 (hello), 8 bytes
            &[0x08, 0x82, 0x02], // field 1: protocol_version = 258
            &[0x12, 0x01, b'n'], // field 2: node_name
            &[0x18, 0x03],       // field 3: heartbeat_interval_secs
        ]
        .concat();
        assert_eq!(hello.encode().unwrap(), expected_hello);

        let ack = Message::HelloAck {
            protocol_version: 0x0102,
            accepted: false,
            reason: Some("no".to_string()),
            forget_term: 0,
        };
        let expected_ack: Vec<u8> = [
            &[0x12, 0x07][..],   // envelope field 2 (hello_ack), 7 bytes
            &[0x08, 0x82, 0x02], // field 1: protocol_version = 258
            // field 2 (accepted) is false, which is not written
            &[0x1a, 0x02, b'n', b'o'], // field 3: reason
        ]
        .concat();
        assert_eq!(ack.encode().unwrap(), expected_ack);

        let accepted = Message::HelloAck {
            protocol_version: 4,
            accepted: true,
            reason: None,
            forget_term: 0,
        };
        assert_eq!(
            accepted.encode().unwrap(),
            [0x12, 0x04, 0x08, 0x04, 0x10, 0x01]
        );
    }

    #[test]
    fn legacy_hello_is_recognised_and_answered_in_its_own_encoding() {
        // A version 3 Hello, byte for byte as bincode wrote it: variant 0,
        // version 3, then an 8-byte length and the name, then the interval.
        let mut old_hello = Vec::new();
        old_hello.extend_from_slice(&0u32.to_le_bytes());
        old_hello.extend_from_slice(&3u16.to_le_bytes());
        old_hello.extend_from_slice(&6u64.to_le_bytes());
        old_hello.extend_from_slice(b"node-a");
        old_hello.extend_from_slice(&3u64.to_le_bytes());

        assert_eq!(legacy::hello_version(&old_hello), Some(3));
        assert!(Message::decode(&old_hello).is_err(), "not Protocol Buffers");

        // Nothing this version sends can be mistaken for one.
        for msg in [sample_hello(), sample_heartbeat(), Message::HeartbeatAck] {
            assert_eq!(legacy::hello_version(&msg.encode().unwrap()), None);
        }
        assert_eq!(legacy::hello_version(&[0, 0, 0, 0, 3]), None);
        assert_eq!(legacy::hello_version(&[]), None);

        // The refusal, as an old node decodes it: variant 1, version, not
        // accepted, a reason present, its length, the reason.
        let expected: Vec<u8> = [
            &[1, 0, 0, 0][..],
            &[4, 0],
            &[0],
            &[1],
            &[2, 0, 0, 0, 0, 0, 0, 0],
            b"no",
        ]
        .concat();
        assert_eq!(legacy::refusal(4, "no"), expected);
    }

    #[test]
    fn trial_flag_of_hello_is_carried_and_is_not_there_by_default() {
        let trial = Message::Hello {
            protocol_version: PROTOCOL_VERSION,
            node_name: "node-a".to_string(),
            heartbeat_interval_secs: 3,
            probe: true,
            accepts_jobs: false,
            heads: HelloHeads::default(),
        };
        assert_eq!(decode_known(&trial.encode().unwrap()), trial);
        // A Hello from a worker that has never heard of the field decodes
        // as an ordinary one: that is the field's absence, not an error.
        assert_eq!(
            decode_known(&sample_hello().encode().unwrap()),
            sample_hello()
        );
        assert_ne!(trial, sample_hello());
        // And the field adds two bytes to the ordinary Hello, at its end,
        // leaving the frozen part of the handshake as it was.
        let (ordinary, with_flag) = (sample_hello().encode().unwrap(), trial.encode().unwrap());
        assert_eq!(with_flag.len(), ordinary.len() + 2);
        assert_eq!(with_flag[2..ordinary.len()], ordinary[2..]);
    }

    #[test]
    fn a_worker_that_runs_jobs_says_so_and_one_from_before_them_does_not() {
        let hello = |accepts_jobs| Message::Hello {
            protocol_version: PROTOCOL_VERSION,
            node_name: "node-a".to_string(),
            heartbeat_interval_secs: 3,
            probe: false,
            accepts_jobs,
            heads: HelloHeads::default(),
        };
        assert_eq!(decode_known(&hello(true).encode().unwrap()), hello(true));
        // The Hello of a worker that has never heard of the field is the
        // frozen one, and reads as "does not run jobs".
        assert_eq!(
            hello(false).encode().unwrap(),
            sample_hello().encode().unwrap()
        );
        assert_eq!(
            hello(true).encode().unwrap().len(),
            hello(false).encode().unwrap().len() + 2
        );
    }

    #[test]
    fn the_largest_job_fits_in_one_frame() {
        let spec = JobSpec {
            argv: vec!["a".repeat(31); MAX_JOB_ARGS],
            env: vec![("N".repeat(31), "v".repeat(31)); MAX_JOB_ENV_VARS],
            cwd: format!("/{}", "d".repeat(MAX_JOB_PATH_LEN - 1)),
            ..sample_spec()
        };
        let assign = Message::JobAssign {
            job_id: Uuid::now_v7(),
            spec,
        };
        let encoded = assign.encode().unwrap();
        assert!(encoded.len() < MAX_FRAME_LEN, "{} bytes", encoded.len());
        assert_eq!(decode_known(&encoded), assign);

        // The same number of bytes spread over the most arguments there
        // can be, which costs the most framing.
        let many_short = Message::JobAssign {
            job_id: Uuid::now_v7(),
            spec: JobSpec {
                argv: vec!["a".to_string(); MAX_JOB_ARGS],
                env: vec![("N".to_string(), String::new()); MAX_JOB_ENV_VARS],
                ..sample_spec()
            },
        };
        assert!(many_short.encode().unwrap().len() < MAX_FRAME_LEN);

        let output = Message::JobOutput {
            job_id: Uuid::now_v7(),
            offset: u64::MAX - MAX_JOB_OUTPUT_CHUNK as u64,
            data: vec![0xff; MAX_JOB_OUTPUT_CHUNK],
            no_earlier: true,
        };
        assert!(output.encode().unwrap().len() < MAX_FRAME_LEN);
    }

    #[test]
    fn job_messages_are_validated_both_ways() {
        let job_id = Uuid::now_v7();
        let invalid = [
            Message::JobAssign {
                job_id,
                spec: JobSpec {
                    argv: vec![],
                    ..sample_spec()
                },
            },
            Message::JobAssign {
                job_id,
                spec: JobSpec {
                    cpus: 0,
                    ..sample_spec()
                },
            },
            Message::JobStarted {
                job_id,
                cwd: "/tmp/\x1b[2J".to_string(),
                limits_enforced: false,
            },
            Message::JobOutput {
                job_id,
                offset: 0,
                data: vec![],
                no_earlier: false,
            },
            Message::JobOutput {
                job_id,
                offset: 0,
                data: vec![0; MAX_JOB_OUTPUT_CHUNK + 1],
                no_earlier: false,
            },
            Message::JobOutput {
                job_id,
                offset: u64::MAX,
                data: vec![0; 2],
                no_earlier: false,
            },
            Message::JobInput {
                job_id,
                offset: 0,
                data: vec![],
            },
            Message::JobInput {
                job_id,
                offset: u64::MAX,
                data: vec![0; 2],
            },
            Message::JobFiles {
                job_id,
                offset: 0,
                data: vec![0; MAX_JOB_OUTPUT_CHUNK + 1],
            },
            Message::JobAssign {
                job_id,
                spec: JobSpec {
                    input_len: 1,
                    ..sample_spec()
                },
            },
            Message::JobResult {
                job_id,
                result: JobResult {
                    files_note: Some("bell\x07".to_string()),
                    ..sample_result(JobOutcome::Exited(0))
                },
            },
            Message::JobResult {
                job_id,
                result: sample_result(JobOutcome::Signaled(0)),
            },
            Message::JobResult {
                job_id,
                result: sample_result(JobOutcome::Failed("two\nlines".to_string())),
            },
        ];
        for msg in invalid {
            assert!(
                matches!(msg.validate(), Err(CodecError::Invalid(_))),
                "{msg:?} should be invalid"
            );
            assert!(matches!(
                Message::decode(&msg.encode_unchecked()),
                Err(CodecError::Invalid(_))
            ));
        }
    }

    #[test]
    fn job_messages_that_cannot_be_what_they_claim_are_rejected() {
        let frame = |body| pb::Envelope { body: Some(body) }.encode_to_vec();
        use pb::envelope::Body;

        // A job identifier of the wrong length, in each message that has one.
        let short = vec![1, 2, 3];
        for body in [
            Body::JobCancel(pb::JobCancel {
                job_id: short.clone(),
            }),
            Body::JobOutputAck(pb::JobOutputAck {
                job_id: short.clone(),
                offset: 0,
            }),
            Body::JobResultAck(pb::JobResultAck {
                job_id: short.clone(),
            }),
            Body::JobStarted(pb::JobStarted {
                job_id: short.clone(),
                ..Default::default()
            }),
        ] {
            assert!(matches!(
                Message::decode(&frame(body)),
                Err(CodecError::Invalid(_))
            ));
        }

        // A result with no outcome, and one whose exit code is no exit code.
        let id = Uuid::now_v7().as_bytes().to_vec();
        let no_outcome = pb::JobResult {
            job_id: id.clone(),
            ..Default::default()
        };
        assert!(matches!(
            Message::decode(&frame(Body::JobResult(no_outcome))),
            Err(CodecError::Invalid(_))
        ));
        let impossible = pb::JobResult {
            job_id: id.clone(),
            outcome: Some(pb::job_result::Outcome::ExitCode(256)),
            ..Default::default()
        };
        assert!(matches!(
            Message::decode(&frame(Body::JobResult(impossible))),
            Err(CodecError::Invalid(_))
        ));

        // An empty JobAssign: nothing is filled in for it.
        let empty = pb::JobAssign {
            job_id: id,
            ..Default::default()
        };
        assert!(matches!(
            Message::decode(&frame(Body::JobAssign(empty))),
            Err(CodecError::Invalid(_))
        ));
    }

    #[test]
    fn exit_code_zero_is_an_outcome_and_unknown_figures_stay_unknown() {
        // Zero is the default of the type on the wire; it must still be
        // told apart from "no outcome", and "not known" from "zero".
        let result = JobResult {
            outcome: JobOutcome::Exited(0),
            output_len: 0,
            output_truncated: false,
            cancelled: false,
            out_of_memory: false,
            peak_mem_bytes: None,
            cpu_time_ms: Some(0),
            wall_time_ms: 0,
            files_len: 0,
            files_note: None,
            timed_out: false,
            lost: false,
            refused: false,
        };
        let msg = Message::JobResult {
            job_id: Uuid::now_v7(),
            result,
        };
        assert_eq!(decode_known(&msg.encode().unwrap()), msg);
    }

    // -- heads -------------------------------------------------------------

    #[test]
    fn what_a_node_says_of_the_heads_is_carried_and_adds_nothing_when_there_is_one() {
        let mut hello = sample_hello();
        let ordinary = hello.encode().unwrap();
        if let Message::Hello { heads, .. } = &mut hello {
            *heads = HelloHeads {
                term: 7,
                active_head: Some(Uuid::now_v7()),
                lost_active: true,
                voteable: vec![Uuid::now_v7(), Uuid::now_v7()],
            };
        }
        assert_eq!(decode_known(&hello.encode().unwrap()), hello);
        // A node of a cluster with one head says nothing new: its Hello is
        // the one a node from before standby heads sends.
        assert_eq!(ordinary, sample_hello().encode().unwrap());
        assert!(!ordinary.is_empty());
    }

    #[test]
    fn head_lists_and_votes_round_trip_and_nonsense_is_refused() {
        let list = crate::ha::tests::list_of(2, 3);
        for message in [
            Message::HeadList(list.clone()),
            Message::HeadListAck {
                term: 3,
                version: 9,
            },
            Message::VoteRequest {
                term: 4,
                trial: false,
            },
            Message::Vote {
                term: 4,
                granted: false,
                reason: "this machine still hears its head".to_string(),
                trial: false,
            },
            Message::VoteRequest {
                term: 5,
                trial: true,
            },
            Message::ReplicaHeads { seq: 12, list },
        ] {
            assert_eq!(decode_known(&message.encode().unwrap()), message);
        }
        let mut wrong = crate::ha::tests::list_of(2, 0);
        wrong.active = Uuid::now_v7();
        assert!(Message::HeadList(wrong.clone()).encode().is_err());
        assert!(Message::decode(&Message::HeadList(wrong).encode_unchecked()).is_err());
        let rude = Message::Vote {
            term: 1,
            granted: false,
            reason: "\x1b[2J".to_string(),
            trial: false,
        };
        assert!(rude.encode().is_err());
    }

    #[test]
    fn a_term_nobody_can_have_reached_is_refused_wherever_it_arrives() {
        // Regression test: a worker that said it had seen term 2^63 - 1
        // was believed. No election could follow it — the next term could
        // not be written down — and both heads were out for good.
        for beyond in [MAX_TERM + 1, i64::MAX as u64, u64::MAX] {
            let mut list = crate::ha::tests::list_of(2, 1);
            list.term = beyond;
            let said = [
                Message::Hello {
                    protocol_version: PROTOCOL_VERSION,
                    node_name: "node-a".to_string(),
                    heartbeat_interval_secs: 1,
                    probe: false,
                    accepts_jobs: true,
                    heads: HelloHeads {
                        term: beyond,
                        ..HelloHeads::default()
                    },
                },
                Message::HeadList(list),
                Message::HeadListAck {
                    term: beyond,
                    version: 0,
                },
                Message::VoteRequest {
                    term: beyond,
                    trial: false,
                },
                Message::HelloAck {
                    protocol_version: PROTOCOL_VERSION,
                    accepted: true,
                    reason: None,
                    forget_term: beyond,
                },
                Message::Vote {
                    term: beyond,
                    granted: true,
                    reason: String::new(),
                    trial: false,
                },
            ];
            for message in said {
                assert!(message.validate().is_err(), "{message:?}");
                let frame = message.encode_unchecked();
                assert!(Message::decode(&frame).is_err(), "{message:?}");
            }
        }
        let highest = Message::VoteRequest {
            term: MAX_TERM,
            trial: false,
        };
        assert!(highest.validate().is_ok());
    }

    fn sample_row() -> pb::JobRow {
        pb::JobRow {
            number: 12,
            id: Uuid::now_v7().as_bytes().to_vec(),
            state: "running".to_string(),
            node_id: Uuid::now_v7().as_bytes().to_vec(),
            node_name: "worker-1".to_string(),
            submitted_ms: 1_797_600_000_000,
            started_ms: Some(1_797_600_001_000),
            attempt: 2,
            retries: 3,
            earlier: Some("run 1, on pi, was lost".to_string()),
            previous_id: Uuid::now_v7().as_bytes().to_vec(),
            ..Default::default()
        }
    }

    #[test]
    fn what_the_active_head_sends_its_standby_round_trips() {
        let job_id = Uuid::now_v7();
        for message in [
            Message::ReplicaRow {
                seq: 1,
                row: Box::new(sample_row()),
            },
            Message::ReplicaSpec {
                number: 12,
                job_id,
                spec: sample_spec(),
            },
            Message::ReplicaForget {
                seq: 2,
                numbers: vec![1, 2, 3],
            },
            Message::ReplicaSnapshot {
                seq: 3,
                end: true,
                last_number: 40,
            },
            Message::ReplicaFile {
                job_id,
                kind: FileKind::Files,
                offset: 64,
                data: vec![1, 2, 3],
                no_earlier: false,
            },
            Message::ReplicaFile {
                job_id,
                kind: FileKind::Output,
                offset: 1 << 40,
                data: vec![1, 2, 3],
                no_earlier: true,
            },
            Message::ReplicaFileAck {
                job_id,
                kind: FileKind::Input,
                offset: 67,
            },
            Message::ReplicaHave {
                files: vec![(job_id, FileKind::Output, 5)],
                done: true,
            },
            Message::ReplicaAck { seq: 3 },
            Message::ReplicaTrouble {
                reason: "writing heads.toml: No space left on device".to_string(),
            },
            Message::ReplicaRevoked {
                seq: 4,
                text: format!("{job_id} worker-9 (revoked 2026-12-20)\n"),
            },
        ] {
            assert_eq!(decode_known(&message.encode().unwrap()), message);
        }
        let too_long = Message::ReplicaRevoked {
            seq: 5,
            text: "x".repeat(MAX_REVOKED_TEXT + 1),
        };
        assert!(too_long.encode().is_err());
        for reason in ["x".repeat(MAX_REASON_LEN + 1), "two\nlines".to_string()] {
            assert!(Message::ReplicaTrouble { reason }.encode().is_err());
        }
        // An archive without its beginning is none.
        let headless = Message::ReplicaFile {
            job_id,
            kind: FileKind::Files,
            offset: 64,
            data: vec![1],
            no_earlier: true,
        };
        assert!(headless.encode().is_err());
        assert!(Message::decode(&headless.encode_unchecked()).is_err());
    }

    #[test]
    fn a_replicated_row_that_cannot_be_a_job_is_refused() {
        let bad = |change: fn(&mut pb::JobRow)| {
            let mut row = sample_row();
            change(&mut row);
            let message = Message::ReplicaRow {
                seq: 1,
                row: Box::new(row),
            };
            message.encode().is_err() && Message::decode(&message.encode_unchecked()).is_err()
        };
        assert!(bad(|row| row.id.truncate(3)));
        assert!(bad(|row| row.number = 0));
        assert!(bad(|row| row.state = "resting".to_string()));
        assert!(bad(|row| row.node_name = "two words".to_string()));
        assert!(bad(|row| row.previous_id = vec![1]));
        assert!(bad(|row| row.exit_code = Some(256)));
        assert!(bad(|row| row.reason = Some("x".repeat(MAX_ROW_TEXT + 1))));
        // A queued job has no machine, and needs no name for one.
        assert!(!bad(|row| {
            row.node_id.clear();
            row.node_name.clear();
        }));
    }
}
