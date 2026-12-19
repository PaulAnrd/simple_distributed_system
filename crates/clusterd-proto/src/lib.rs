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
mod message;

/// The types generated from `proto/*.proto`. Field numbers, names and
/// types are defined there and nowhere else.
pub mod pb {
    /// `proto/wire.proto`: between nodes.
    pub mod wire {
        include!(concat!(env!("OUT_DIR"), "/clusterd.wire.rs"));
    }
    /// `proto/local.proto`: between the command and the local agent.
    pub mod local {
        include!(concat!(env!("OUT_DIR"), "/clusterd.local.rs"));
    }
}

pub use codec::message_codec;
pub use message::{
    legacy, validate_node_name, CodecError, Message, MAX_AGENT_VERSION_LEN, MAX_CERT_LEN,
    MAX_FRAME_LEN, MAX_NODE_NAME_LEN, MAX_PUBLIC_KEY_LEN, MAX_REASON_LEN, MAX_RUNNING_JOBS,
    PROTOCOL_VERSION,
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
    use crate::message::{Message, MAX_FRAME_LEN};
    use proptest::prelude::*;
    use proptest::sample::Index;
    use std::time::{Duration, SystemTime};
    use uuid::Uuid;

    fn arb_message() -> impl Strategy<Value = Message> {
        let hello = (
            any::<u32>(),
            "[A-Za-z0-9._-]{1,64}",
            1u64..=86_400,
            any::<bool>(),
        )
            .prop_map(
                |(protocol_version, node_name, heartbeat_interval_secs, probe)| Message::Hello {
                    protocol_version,
                    node_name,
                    heartbeat_interval_secs,
                    probe,
                },
            );
        let hello_ack = (
            any::<u32>(),
            any::<bool>(),
            proptest::option::of("[ -~]{0,256}"),
        )
            .prop_map(|(protocol_version, accepted, reason)| Message::HelloAck {
                protocol_version,
                accepted,
                reason,
            });
        let heartbeat = (
            0.0f32..=100.0,
            1u32..=4096,
            (any::<u64>(), any::<u64>()),
            any::<u64>(),
            prop::collection::vec(any::<u128>(), 0..16),
            "[!-~]{1,32}",
            0u64..=4_000_000_000_000,
        )
            .prop_map(
                |(cpu_free_pct, cpu_count, (a, b), disk_free_bytes, jobs, agent_version, ms)| {
                    Message::Heartbeat {
                        cpu_free_pct,
                        cpu_count,
                        mem_total_bytes: a.max(b),
                        mem_free_bytes: a.min(b),
                        disk_free_bytes,
                        running_jobs: jobs.into_iter().map(Uuid::from_u128).collect(),
                        agent_version,
                        timestamp: SystemTime::UNIX_EPOCH + Duration::from_millis(ms),
                    }
                },
            );
        let renew_request = prop::collection::vec(any::<u8>(), 1..=256)
            .prop_map(|public_key| Message::CertRenewRequest { public_key });
        let renewed = prop::collection::vec(any::<u8>(), 1..=2048)
            .prop_map(|cert_der| Message::CertRenewed { cert_der });
        let renew_refused = "[ -~]{0,256}".prop_map(|reason| Message::CertRenewRefused { reason });
        prop_oneof![
            hello,
            hello_ack,
            heartbeat,
            Just(Message::HeartbeatAck),
            renew_request,
            renewed,
            renew_refused,
        ]
    }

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
            field in 1u8..=7,
            payload in prop::collection::vec(any::<u8>(), 0..120),
        ) {
            // Tag of a length-delimited field, then the payload's length.
            let mut bytes = vec![(field << 3) | 2, payload.len() as u8];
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
        // Each known kind, empty, behind its own tag: 1..=7 are known
        // (they decode to a message or fail validation), 8 is not.
        let kind = |field: u8| Message::decode(&[(field << 3) | 2, 0]);
        for field in 1..=7 {
            assert!(!matches!(kind(field), Ok(None)), "field {field} is unknown");
        }
        assert!(matches!(kind(8), Ok(None)), "field 8 is now a message");
    }
}
