//! Wire protocol shared by every `clusterd` node: the [`Message`] enum sent
//! between agents, and the framing ([`codec::message_codec`]) used to carry
//! it over a TCP+TLS stream. This crate has no async runtime opinions of its
//! own beyond `tokio_util`'s codec trait — connection handling lives in
//! `clusterd-core`.
//!
//! The bytes are Protocol Buffers, defined in `proto/wire.proto` (between
//! nodes) and `proto/local.proto` (between the `clusterd` command and the
//! agent on the same machine). The types generated from those files are in
//! [`pb`]; the program itself works with [`Message`], which adds the
//! checks that Protocol Buffers cannot express.

mod codec;
pub mod ha;
mod job;
mod message;

/// The types generated from `proto/*.proto`. Field numbers, names and
/// types are defined there and nowhere else.
pub mod pb {
    /// `proto/wire.proto`: between nodes.
    // A replicated job row makes one kind of message much larger than the
    // others. An envelope lives only from a frame to a `Message`, so the
    // room this takes is of no consequence.
    #[allow(clippy::large_enum_variant)]
    pub mod wire {
        include!(concat!(env!("OUT_DIR"), "/clusterd.wire.rs"));
    }
    /// `proto/local.proto`: between the command and the local agent.
    pub mod local {
        include!(concat!(env!("OUT_DIR"), "/clusterd.local.rs"));
    }
}

pub use codec::message_codec;
pub use ha::{FileKind, HeadEntry, HeadList, MAX_TERM};
pub use job::{
    printable, JobOutcome, JobResult, JobSpec, MAX_JOB_ARGS, MAX_JOB_ARGV_BYTES, MAX_JOB_CPUS,
    MAX_JOB_ENV_BYTES, MAX_JOB_ENV_VARS, MAX_JOB_FAILURE_LEN, MAX_JOB_INPUT_BYTES,
    MAX_JOB_OUTPUT_CHUNK, MAX_JOB_PATH_LEN, MIN_JOB_MEM_BYTES,
};
pub use message::{
    legacy, validate_node_name, CodecError, HelloHeads, Message, MAX_AGENT_VERSION_LEN,
    MAX_CERT_LEN, MAX_EXECUTABLE_LEN, MAX_FORGET_NUMBERS, MAX_FRAME_LEN, MAX_HAVE_FILES,
    MAX_NODE_NAME_LEN, MAX_PLATFORM_LEN, MAX_PUBLIC_KEY_LEN, MAX_REASON_LEN, MAX_REVOKED_TEXT,
    MAX_ROW_TEXT, MAX_RUNNING_JOBS, PROTOCOL_VERSION,
};
/// Re-exported for the code that encodes and decodes the types in [`pb`].
pub use prost;

/// Property-based tests of the decoder: the one function in the whole
/// system that parses bytes the other end of a connection fully controls.
///
/// Three kinds of input are thrown at it: valid messages, which must come
/// back unchanged; valid messages that have been damaged — bytes
/// overwritten, the end cut off, bytes appended — which reach every field
/// of every message; and arbitrary bytes. Whatever it is given, it must
/// not panic, and whatever it accepts must be a valid message.
#[cfg(test)]
mod fuzz_tests {
    use crate::ha::{FileKind, HeadEntry, HeadList, MAX_TERM};
    use crate::job::{JobOutcome, JobResult, JobSpec};
    use crate::message::{HelloHeads, Message, MAX_FRAME_LEN};
    use crate::pb;
    use proptest::prelude::*;
    use proptest::sample::Index;
    use std::time::{Duration, SystemTime};
    use uuid::Uuid;

    fn arb_message() -> impl Strategy<Value = Message> {
        let hello_heads = (
            0u64..=MAX_TERM,
            proptest::option::of(any::<u128>()),
            any::<bool>(),
            prop::collection::vec(any::<u128>(), 0..=8),
        )
            .prop_map(|(term, active, lost_active, voteable)| HelloHeads {
                term,
                active_head: active.map(Uuid::from_u128),
                lost_active,
                voteable: voteable.into_iter().map(Uuid::from_u128).collect(),
            });
        let hello = (
            any::<u32>(),
            "[A-Za-z0-9._-]{1,64}",
            1u64..=86_400,
            any::<bool>(),
            any::<bool>(),
            hello_heads,
        )
            .prop_map(
                |(
                    protocol_version,
                    node_name,
                    heartbeat_interval_secs,
                    probe,
                    accepts_jobs,
                    heads,
                )| {
                    Message::Hello {
                        protocol_version,
                        node_name,
                        heartbeat_interval_secs,
                        probe,
                        accepts_jobs,
                        heads,
                    }
                },
            );
        let hello_ack = (
            any::<u32>(),
            any::<bool>(),
            proptest::option::of("[ -~]{0,256}"),
            0u64..=MAX_TERM,
        )
            .prop_map(
                |(protocol_version, accepted, reason, term)| Message::HelloAck {
                    protocol_version,
                    accepted,
                    reason,
                    // Only of a machine that is let in.
                    forget_term: if accepted { term } else { 0 },
                },
            );
        let heartbeat = (
            0.0f32..=100.0,
            1u32..=4096,
            (any::<u64>(), any::<u64>()),
            any::<u64>(),
            prop::collection::vec(any::<u128>(), 0..16),
            "[!-~]{1,32}",
            0u64..=4_000_000_000_000,
            ("[!-~]{0,32}", proptest::option::of(any::<[u8; 32]>())),
        )
            .prop_map(
                |(
                    cpu_free_pct,
                    cpu_count,
                    (a, b),
                    disk_free_bytes,
                    jobs,
                    agent_version,
                    ms,
                    (platform, build),
                )| {
                    Message::Heartbeat {
                        cpu_free_pct,
                        cpu_count,
                        mem_total_bytes: a.max(b),
                        mem_free_bytes: a.min(b),
                        disk_free_bytes,
                        running_jobs: jobs.into_iter().map(Uuid::from_u128).collect(),
                        agent_version,
                        timestamp: SystemTime::UNIX_EPOCH + Duration::from_millis(ms),
                        platform,
                        build,
                    }
                },
            );
        let renew_request = prop::collection::vec(any::<u8>(), 1..=256)
            .prop_map(|public_key| Message::CertRenewRequest { public_key });
        let renewed = prop::collection::vec(any::<u8>(), 1..=2048)
            .prop_map(|cert_der| Message::CertRenewed { cert_der });
        let renew_refused = "[ -~]{0,256}".prop_map(|reason| Message::CertRenewRefused { reason });

        let job_id = || any::<u128>().prop_map(Uuid::from_u128);
        let spec = (
            prop::collection::vec("[ -~]{0,40}", 0..6),
            prop::collection::vec(("[A-Z_]{1,12}", "[ -~]{0,40}"), 0..4),
            prop_oneof![Just("~".to_string()), "~/[a-z/]{0,20}", "/[a-z/]{0,20}"],
            any::<bool>(),
            1u32..=4096,
            (16u64 << 20)..=(1u64 << 40),
            1u64..=(1u64 << 40),
            // Whether it has a directory of its own, and if so how much
            // comes with it and may come back.
            proptest::option::of((0u64..=(1u64 << 30), 1u64..=(1u64 << 40))),
            0u64..=1_000_000,
        )
            .prop_map(
                |(
                    args,
                    env,
                    cwd,
                    cwd_required,
                    cpus,
                    mem_bytes,
                    max_output_bytes,
                    collected,
                    time_limit_secs,
                )| JobSpec {
                    argv: std::iter::once("cmd".to_string()).chain(args).collect(),
                    env,
                    cwd,
                    cwd_required,
                    cpus,
                    mem_bytes,
                    max_output_bytes,
                    collect: collected.is_some(),
                    input_len: collected.map_or(0, |(input_len, _)| input_len),
                    max_files_bytes: collected.map_or(0, |(_, max_files_bytes)| max_files_bytes),
                    time_limit_secs,
                },
            );
        let assign =
            (job_id(), spec.clone()).prop_map(|(job_id, spec)| Message::JobAssign { job_id, spec });
        let cancel = job_id().prop_map(|job_id| Message::JobCancel { job_id });
        let started =
            (job_id(), "[ -~]{0,100}", any::<bool>()).prop_map(|(job_id, cwd, limits_enforced)| {
                Message::JobStarted {
                    job_id,
                    cwd,
                    limits_enforced,
                }
            });
        let output = (
            job_id(),
            0u64..=(1u64 << 50),
            prop::collection::vec(any::<u8>(), 1..=512),
            any::<bool>(),
        )
            .prop_map(|(job_id, offset, data, no_earlier)| Message::JobOutput {
                job_id,
                offset,
                data,
                no_earlier,
            });
        let output_ack = (job_id(), any::<u64>())
            .prop_map(|(job_id, offset)| Message::JobOutputAck { job_id, offset });
        let outcome = prop_oneof![
            any::<u8>().prop_map(JobOutcome::Exited),
            (1u8..=64).prop_map(JobOutcome::Signaled),
            "[ -~]{0,200}".prop_map(JobOutcome::Failed),
        ];
        let result = (
            job_id(),
            outcome,
            any::<(u64, u64, u64)>(),
            any::<(bool, bool, bool, bool, bool)>(),
            proptest::option::of(any::<u64>()),
            proptest::option::of(any::<u64>()),
            proptest::option::of("[ -~]{0,200}"),
        )
            .prop_map(
                |(job_id, outcome, lengths, flags, peak_mem_bytes, cpu_time_ms, files_note)| {
                    let refused = matches!(outcome, JobOutcome::Failed(_)) && lengths.0 % 2 == 0;
                    Message::JobResult {
                        job_id,
                        result: JobResult {
                            outcome,
                            output_len: lengths.0,
                            output_truncated: flags.0,
                            cancelled: flags.1,
                            out_of_memory: flags.2,
                            peak_mem_bytes,
                            cpu_time_ms,
                            wall_time_ms: lengths.1,
                            files_len: lengths.2,
                            files_note,
                            timed_out: flags.3,
                            lost: flags.4,
                            // Only of a job that never ran.
                            refused,
                        },
                    }
                },
            );
        let result_ack = job_id().prop_map(|job_id| Message::JobResultAck { job_id });
        let piece = || {
            (
                job_id(),
                0u64..=(1u64 << 50),
                prop::collection::vec(any::<u8>(), 1..=512),
            )
        };
        let input = piece().prop_map(|(job_id, offset, data)| Message::JobInput {
            job_id,
            offset,
            data,
        });
        let input_ack = (job_id(), any::<u64>())
            .prop_map(|(job_id, offset)| Message::JobInputAck { job_id, offset });
        let files = piece().prop_map(|(job_id, offset, data)| Message::JobFiles {
            job_id,
            offset,
            data,
        });
        let files_ack = (job_id(), any::<u64>())
            .prop_map(|(job_id, offset)| Message::JobFilesAck { job_id, offset });

        // Heads, and what the active head sends its standby.
        let head = (
            any::<u128>(),
            "[a-z][a-z0-9-]{0,10}",
            prop::collection::vec("[a-z]{1,8}(\\.[a-z]{1,5})?:[1-9][0-9]{0,4}", 0..=3),
            any::<bool>(),
        )
            .prop_map(|(id, name, addrs, eligible)| HeadEntry {
                node_id: Uuid::from_u128(id),
                name,
                addrs: addrs
                    .into_iter()
                    .filter(|addr| {
                        addr.rsplit_once(':')
                            .is_some_and(|(_, port)| port.parse::<u16>().is_ok())
                    })
                    .collect(),
                eligible,
            });
        let head_list = (
            1u64..=MAX_TERM,
            1u64..=MAX_TERM,
            prop::collection::vec(head, 1..=3),
            any::<Index>(),
            prop::collection::vec(any::<u128>(), 0..10),
        )
            .prop_map(|(term, version, mut heads, active, members)| {
                heads.dedup_by_key(|head| head.node_id);
                let active = heads[active.index(heads.len())].node_id;
                let members = members
                    .into_iter()
                    .map(Uuid::from_u128)
                    .filter(|id| !heads.iter().any(|head| head.node_id == *id))
                    .collect();
                HeadList {
                    term,
                    version,
                    active,
                    heads,
                    members,
                }
            });
        let list = head_list.clone().prop_map(Message::HeadList);
        let list_ack = (0u64..=MAX_TERM, any::<u64>())
            .prop_map(|(term, version)| Message::HeadListAck { term, version });
        let vote_request = (0u64..=MAX_TERM, any::<bool>())
            .prop_map(|(term, trial)| Message::VoteRequest { term, trial });
        let vote = (
            0u64..=MAX_TERM,
            any::<bool>(),
            "[ -~]{0,256}",
            any::<bool>(),
        )
            .prop_map(|(term, granted, reason, trial)| Message::Vote {
                term,
                granted,
                reason,
                trial,
            });
        let text = || proptest::option::of("[ -~]{0,100}");
        let row = (
            (1u64..=u64::MAX, any::<u128>(), any::<Index>()),
            proptest::option::of((any::<u128>(), "[a-z][a-z0-9-]{0,10}")),
            (
                any::<u64>(),
                proptest::option::of(any::<u64>()),
                proptest::option::of(0u32..=255),
            ),
            (text(), text(), text(), text(), text()),
            (
                any::<(bool, bool, bool, bool, bool)>(),
                any::<(u64, u64, u32, u32)>(),
            ),
            proptest::option::of(any::<u128>()),
        )
            .prop_map(
                |(
                    (number, id, state),
                    node,
                    times,
                    (pinned, reason, cwd, files_note, earlier),
                    (flags, figures),
                    previous,
                )| {
                    const STATES: [&str; 6] = [
                        "queued",
                        "starting",
                        "running",
                        "done",
                        "failed",
                        "cancelled",
                    ];
                    let (node_id, node_name) = match node {
                        Some((node_id, name)) => {
                            (Uuid::from_u128(node_id).as_bytes().to_vec(), name)
                        }
                        None => (Vec::new(), String::new()),
                    };
                    Message::ReplicaRow {
                        seq: times.0,
                        row: Box::new(pb::wire::JobRow {
                            number,
                            id: Uuid::from_u128(id).as_bytes().to_vec(),
                            state: STATES[state.index(STATES.len())].to_string(),
                            pinned,
                            node_id,
                            node_name,
                            submitted_ms: times.0,
                            started_ms: times.1,
                            finished_ms: None,
                            cancel_requested: flags.0,
                            exit_code: times.2,
                            signal: None,
                            reason,
                            cwd,
                            limits_enforced: Some(flags.1),
                            out_of_memory: flags.2,
                            output_truncated: flags.3,
                            output_bytes: figures.0,
                            peak_mem_bytes: None,
                            cpu_time_ms: Some(figures.1),
                            wall_time_ms: None,
                            retries: figures.2,
                            attempt: figures.3,
                            files_bytes: figures.1,
                            files_note,
                            timed_out: flags.4,
                            earlier,
                            service: flags.0,
                            move_after_secs: figures.0,
                            previous_id: previous
                                .map_or(Vec::new(), |id| Uuid::from_u128(id).as_bytes().to_vec()),
                        }),
                    }
                },
            );
        let replica_spec =
            (any::<u64>(), job_id(), spec.clone()).prop_map(|(number, job_id, spec)| {
                Message::ReplicaSpec {
                    number,
                    job_id,
                    spec,
                }
            });
        let forget = (any::<u64>(), prop::collection::vec(any::<u64>(), 0..50))
            .prop_map(|(seq, numbers)| Message::ReplicaForget { seq, numbers });
        let snapshot = any::<(u64, bool, u64)>().prop_map(|(seq, end, last_number)| {
            Message::ReplicaSnapshot {
                seq,
                end,
                last_number,
            }
        });
        let replica_heads =
            (any::<u64>(), head_list).prop_map(|(seq, list)| Message::ReplicaHeads { seq, list });
        let kind = || {
            prop_oneof![
                Just(FileKind::Output),
                Just(FileKind::Input),
                Just(FileKind::Files)
            ]
        };
        let replica_file = (piece(), kind(), any::<bool>()).prop_map(
            |((job_id, offset, data), kind, no_earlier)| Message::ReplicaFile {
                job_id,
                kind,
                offset,
                data,
                no_earlier: no_earlier && kind == FileKind::Output,
            },
        );
        let replica_file_ack =
            (job_id(), kind(), any::<u64>()).prop_map(|(job_id, kind, offset)| {
                Message::ReplicaFileAck {
                    job_id,
                    kind,
                    offset,
                }
            });
        let have = (
            prop::collection::vec((job_id(), kind(), any::<u64>()), 0..20),
            any::<bool>(),
        )
            .prop_map(|(files, done)| Message::ReplicaHave { files, done });
        let replica_ack = any::<u64>().prop_map(|seq| Message::ReplicaAck { seq });
        let replica_trouble = "[ -~]{0,256}".prop_map(|reason| Message::ReplicaTrouble { reason });
        let revoked = (any::<u64>(), "[ -~\n]{0,200}")
            .prop_map(|(seq, text)| Message::ReplicaRevoked { seq, text });

        let upgrade_offer = (
            "[!-~]{1,32}",
            1u64..=crate::MAX_EXECUTABLE_LEN,
            any::<[u8; 32]>(),
        )
            .prop_map(|(version, size, sha256)| Message::UpgradeOffer {
                version,
                size,
                sha256,
            });
        let upgrade_piece = (
            0u64..=(crate::MAX_EXECUTABLE_LEN - 32 * 1024),
            prop::collection::vec(any::<u8>(), 1..=512),
        )
            .prop_map(|(offset, data)| Message::UpgradePiece { offset, data });
        let upgrade_ack =
            (0u64..=crate::MAX_EXECUTABLE_LEN).prop_map(|offset| Message::UpgradeAck { offset });
        let upgrade_done = (any::<bool>(), "[ -~]{0,256}")
            .prop_map(|(installed, reason)| Message::UpgradeDone { installed, reason });

        prop_oneof![
            upgrade_offer,
            upgrade_piece,
            upgrade_ack,
            upgrade_done,
            list,
            list_ack,
            vote_request,
            vote,
            row,
            replica_spec,
            forget,
            snapshot,
            replica_heads,
            replica_file,
            replica_file_ack,
            have,
            replica_ack,
            replica_trouble,
            revoked,
            hello,
            hello_ack,
            heartbeat,
            Just(Message::HeartbeatAck),
            renew_request,
            renewed,
            renew_refused,
            assign,
            cancel,
            started,
            output,
            output_ack,
            result,
            result_ack,
            input,
            input_ack,
            files,
            files_ack,
        ]
    }

    /// The bytes that announce field number `field` of the envelope as a
    /// length-delimited value: its tag, which takes two bytes from field
    /// 16 on.
    fn tag(field: u32) -> Vec<u8> {
        let mut value = (field << 3) | 2;
        let mut bytes = Vec::new();
        while value >= 0x80 {
            bytes.push((value as u8 & 0x7f) | 0x80);
            value >>= 7;
        }
        bytes.push(value as u8);
        bytes
    }

    /// How many kinds of message the envelope has.
    const KINDS: u32 = 37;

    /// Whatever `decode` accepts must be a valid message that encodes again.
    fn check_decode(bytes: &[u8]) -> Result<(), TestCaseError> {
        if let Ok(Some(message)) = Message::decode(bytes) {
            prop_assert!(message.validate().is_ok());
            prop_assert!(message.encode().is_ok());
        }
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2_000))]

        #[test]
        fn valid_messages_round_trip(message in arb_message()) {
            let encoded = message.encode().unwrap();
            prop_assert!(encoded.len() <= MAX_FRAME_LEN);
            prop_assert_eq!(Message::decode(&encoded).unwrap(), Some(message));
        }

        /// A valid message with some bytes overwritten, then possibly cut
        /// short or extended: reaches every field of every message.
        #[test]
        fn damaged_valid_messages_never_panic(
            message in arb_message(),
            overwrites in prop::collection::vec((any::<Index>(), any::<u8>()), 0..8),
            cut in proptest::option::of(any::<Index>()),
            extra in prop::collection::vec(any::<u8>(), 0..16),
        ) {
            let mut bytes = message.encode().unwrap();
            for (at, value) in overwrites {
                let at = at.index(bytes.len());
                bytes[at] = value;
            }
            if let Some(cut) = cut {
                bytes.truncate(cut.index(bytes.len() + 1));
            }
            bytes.extend_from_slice(&extra);
            check_decode(&bytes)?;
        }

        /// Arbitrary bytes behind the tag of each known message: gets past
        /// the envelope into that message's own fields.
        #[test]
        fn arbitrary_payload_behind_a_known_tag_never_panics(
            field in 1..=KINDS,
            payload in prop::collection::vec(any::<u8>(), 0..120),
        ) {
            // Tag of a length-delimited field, then the payload's length.
            let mut bytes = tag(field);
            bytes.push(payload.len() as u8);
            bytes.extend_from_slice(&payload);
            check_decode(&bytes)?;
        }

        #[test]
        fn random_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
            check_decode(&bytes)?;
            let _ = Message::peek_hello_version(&bytes);
            let _ = crate::legacy::hello_version(&bytes);
        }
    }

    /// The count of message kinds the test above assumes. Fails when a
    /// message is added to `proto/wire.proto`, as a reminder to extend
    /// `arb_message` and the range of `field` above.
    #[test]
    fn every_message_kind_is_covered() {
        // Each known kind, empty, behind its own tag: all of them decode
        // to a message or fail validation, and the next number does not.
        let kind = |field: u32| {
            let mut frame = tag(field);
            frame.push(0);
            Message::decode(&frame)
        };
        for field in 1..=KINDS {
            assert!(!matches!(kind(field), Ok(None)), "field {field} is unknown");
        }
        assert!(
            matches!(kind(KINDS + 1), Ok(None)),
            "field {} is now a message",
            KINDS + 1
        );
        // The tags themselves: one byte up to field 15, two from 16.
        assert_eq!(tag(1), [0x0a]);
        assert_eq!(tag(15), [0x7a]);
        assert_eq!(tag(16), [0x82, 0x01]);
    }
}
