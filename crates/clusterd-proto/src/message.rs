use std::time::{Duration, SystemTime};

use prost::Message as _;
use uuid::Uuid;

use crate::pb::wire as pb;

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
/// version 3 in Protocol Buffers instead of bincode.
pub const PROTOCOL_VERSION: u32 = 4;

/// Upper bound on a single encoded message, enforced by both the frame codec
/// (see [`crate::codec::message_codec`]) and [`Message::decode`]. Without a
/// cap, a corrupt or hostile length prefix could trigger an unbounded
/// allocation before we ever get to parsing the payload. The largest
/// legitimate message today is a heartbeat of a few hundred bytes (about
/// 18 KiB with a full `running_jobs` list), so 64 KiB leaves ample room
/// without letting a peer park megabytes in the head's memory.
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
    },
    /// Response to `Hello`. If `accepted` is false the connection is closed
    /// immediately after this frame; `reason` is meant for a human reading
    /// logs, not for programmatic branching.
    HelloAck {
        protocol_version: u32,
        accepted: bool,
        reason: Option<String>,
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
        running_jobs: Vec<Uuid>,
        agent_version: String,
        /// The sender's wall clock, to the millisecond.
        timestamp: SystemTime,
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

fn validate_reason(reason: &str) -> Result<(), &'static str> {
    if reason.len() > MAX_REASON_LEN {
        return Err("reason is too long");
    }
    if reason.chars().any(char::is_control) {
        return Err("reason contains control characters");
    }
    Ok(())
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
            } => Body::Hello(pb::Hello {
                protocol_version,
                node_name,
                heartbeat_interval_secs,
                probe,
            }),
            Message::HelloAck {
                protocol_version,
                accepted,
                reason,
            } => Body::HelloAck(pb::HelloAck {
                protocol_version,
                accepted,
                reason,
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
            } => Body::Heartbeat(pb::Heartbeat {
                cpu_free_pct,
                cpu_count,
                mem_total_bytes,
                mem_free_bytes,
                disk_free_bytes,
                running_jobs: running_jobs
                    .iter()
                    .map(|id| id.as_bytes().to_vec())
                    .collect(),
                agent_version,
                // A clock set before 1970 has no representation; it reads
                // as the epoch.
                timestamp_unix_ms: timestamp
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map_or(0, |since| {
                        u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
                    }),
            }),
            Message::HeartbeatAck => Body::HeartbeatAck(pb::HeartbeatAck {}),
            Message::CertRenewRequest { public_key } => {
                Body::CertRenewRequest(pb::CertRenewRequest { public_key })
            }
            Message::CertRenewed { cert_der } => Body::CertRenewed(pb::CertRenewed { cert_der }),
            Message::CertRenewRefused { reason } => {
                Body::CertRenewRefused(pb::CertRenewRefused { reason })
            }
        }
    }

    /// Converts what arrived into the form the program works with. This
    /// only fails for what has no such form at all; whether the content is
    /// acceptable is for [`Message::validate`].
    fn from_body(body: pb::envelope::Body) -> Result<Self, CodecError> {
        use pb::envelope::Body;
        Ok(match body {
            Body::Hello(m) => Message::Hello {
                protocol_version: m.protocol_version,
                node_name: m.node_name,
                heartbeat_interval_secs: m.heartbeat_interval_secs,
                probe: m.probe,
            },
            Body::HelloAck(m) => Message::HelloAck {
                protocol_version: m.protocol_version,
                accepted: m.accepted,
                reason: m.reason,
            },
            Body::Heartbeat(m) => {
                // Checked here, before one `Uuid` per entry is allocated.
                if m.running_jobs.len() > MAX_RUNNING_JOBS {
                    return Err(CodecError::Invalid("too many running jobs listed"));
                }
                let running_jobs = m
                    .running_jobs
                    .iter()
                    .map(|id| Uuid::from_slice(id))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| CodecError::Invalid("a job identifier is not 16 bytes long"))?;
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
        })
    }

    /// Checks everything about a message that its type alone does not
    /// guarantee. Applied on both encode and decode.
    pub fn validate(&self) -> Result<(), CodecError> {
        match self {
            Message::Hello {
                node_name,
                heartbeat_interval_secs,
                ..
            } => {
                validate_node_name(node_name).map_err(CodecError::Invalid)?;
                if *heartbeat_interval_secs == 0 {
                    return Err(CodecError::Invalid(
                        "heartbeat interval must be at least 1 second",
                    ));
                }
            }
            Message::HelloAck { reason, .. } => {
                if let Some(reason) = reason {
                    validate_reason(reason).map_err(CodecError::Invalid)?;
                }
            }
            Message::Heartbeat {
                cpu_free_pct,
                cpu_count,
                mem_total_bytes,
                mem_free_bytes,
                running_jobs,
                agent_version,
                ..
            } => {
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
        }
        Ok(())
    }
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

    fn sample_hello() -> Message {
        Message::Hello {
            protocol_version: PROTOCOL_VERSION,
            node_name: "node-a".to_string(),
            heartbeat_interval_secs: 3,
            probe: false,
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

    #[test]
    fn round_trips_every_variant() {
        let ack = Message::HelloAck {
            protocol_version: PROTOCOL_VERSION,
            accepted: true,
            reason: None,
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
        ] {
            let encoded = msg.encode().expect("encode should succeed");
            assert_eq!(decode_known(&encoded), msg);
        }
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
}
