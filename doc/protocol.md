# Wire protocol reference

Defined in `crates/clusterd-proto/proto/wire.proto`: Protocol Buffers
messages, one `Envelope` per frame, carried over a length-delimited frame
(`tokio_util::codec::LengthDelimitedCodec`, max 64 KiB/frame — see
`clusterd_proto::MAX_FRAME_LEN`) inside a TLS 1.3 connection authenticated
by the cluster's self-issued CA (see `doc/architecture.md`). The program
itself works with `clusterd_proto::Message`, which is the same messages
with the checks Protocol Buffers cannot express (`message.rs`).

The TLS key exchange is X25519MLKEM768, a hybrid of a classical exchange
and a post-quantum one, and it is the only one either side offers or
accepts: there is no classical-only fallback to be downgraded to. Traffic
recorded today therefore stays confidential even against a quantum
computer built later. (Authentication uses classical ECDSA P-256
certificates; forging one needs a quantum computer at the time of the
connection.)

Transport: one persistent TCP+TLS connection per worker, **worker-initiated**
— the worker dials the head, not the reverse. This means only the worker
needs to know the head's address; the head never needs to track or dial out
to worker IPs, which also survives a worker's IP changing (e.g. DHCP
lease renewal) since it's the worker reconnecting, not the head reaching in.
The head's address may be a host name; it is resolved again on every
connection attempt.

Current `PROTOCOL_VERSION`: **4**. Version 4 is version 3 in Protocol
Buffers instead of bincode; see "Changing the protocol" for what the
number means now.

## Identity

A node's identifier (`node_id`, a UUID) is **not** in any message. It is in
the node's certificate, as a `urn:uuid:` URI in the subject alternative
name, put there when the certificate is issued. The head files a connection
under the identifier of the certificate the peer proved possession of
during the TLS handshake. Nothing a peer says can change which node it is.

The head's certificate is a TLS server certificate for the fixed name
`clusterd-head`; a worker's is a TLS client certificate with no server
name. A worker's certificate therefore cannot be used to impersonate the
head, and the head's cannot be used to join as a worker.

## Handshake

1. Worker connects, completes the TLS handshake (mutual — both sides
   present a cert signed by the cluster CA; the worker requires the name
   `clusterd-head`), then sends `Hello` as the first frame.
2. Head replies `HelloAck`. If it refuses the node, `accepted` is `false`,
   `reason` explains why, and the head closes the connection right after
   sending it. The head refuses when:
   - `protocol_version` differs from its own;
   - `node_name` is not acceptable (see below);
   - the peer's certificate carries no node id (issued by a version of
     clusterd that predates them), or carries the head's own;
   - the node has been revoked (see "Certificates" below);
   - `heartbeat_interval_secs` is not shorter than the head's
     `heartbeat_timeout_secs` (such a node would be reported down between
     two of its heartbeats).
3. On `accepted: true`, the worker starts sending `Heartbeat` on a timer
   (`heartbeat_interval_secs` from config, default 3s). The head answers
   each one with `HeartbeatAck`.

TCP connect, TLS and the `Hello`/`HelloAck` exchange must complete within
10 s on both sides.

### What stays the same across protocol versions

Three things can never change, because they are how two agents of
*different* versions tell each other so: `Envelope.hello = 1`,
`Hello.protocol_version = 1`, and the whole of `HelloAck`. The head reads
the version of a `Hello` before looking at anything else in it, so a
`Hello` of another version — which may hold things this version would not
accept — is still answered with `protocol version mismatch: head=X,
node=Y`. A test (`handshake_bytes_are_frozen`) pins the bytes.

A worker from before Protocol Buffers (protocol version 3 or earlier)
cannot read any of this. The head recognises such a worker's `Hello` — it
begins with four zero bytes, which no Protocol Buffers message does — and
answers it in *that* encoding, so that a worker missed in an upgrade logs
the reason instead of seeing its connection close.

## Messages

### `Hello` (worker → head, first frame only)

| Field | Type | Notes |
|---|---|---|
| `protocol_version` | `uint32` | Must match the head's `PROTOCOL_VERSION` |
| `node_name` | `string` | Display name. 1–64 characters: ASCII letters, digits, `.`, `_`, `-` |
| `heartbeat_interval_secs` | `uint64` | The worker's heartbeat interval; at least 1, and shorter than the head's timeout |
| `probe` | `bool` | True for a trial of the handshake: the head answers with `HelloAck` as it otherwise would, then closes the connection without counting the node as connected. `clusterd join` uses it on a machine it has just enrolled. Added without a version change; a head that does not know it treats the trial as a real connection |

### `HelloAck` (head → worker, reply to `Hello`)

| Field | Type | Notes |
|---|---|---|
| `protocol_version` | `uint32` | Head's own version, so a mismatched worker can log what it expected vs. got |
| `accepted` | `bool` | See "Handshake" for when it is `false` |
| `reason` | `optional string` | Human-readable, at most 256 bytes, no control characters; not meant for programmatic branching |

### `Heartbeat` (worker → head, on a timer; head also records its own in the same shape)

| Field | Type | Notes |
|---|---|---|
| `cpu_free_pct` | `float` | `0.0..=100.0` (a value outside it, or not a number, is refused), see `resources::ResourceSampler` |
| `cpu_count` | `uint32` | Logical CPUs, at least 1 — what makes `cpu_free_pct` comparable between machines |
| `mem_total_bytes` / `mem_free_bytes` | `uint64` | From `sysinfo`; free may not exceed total |
| `disk_free_bytes` | `uint64` | Free space on the filesystem containing this node's data directory (Phase 1; Phase 4 will report the dedicated storage-volume path instead) |
| `running_jobs` | `repeated bytes` | Job ids, 16 bytes each. Always empty until Phase 2; at most 1024 entries |
| `agent_version` | `string` | `CARGO_PKG_VERSION` of the sending binary. 1–32 printable ASCII characters, no spaces |
| `timestamp_unix_ms` | `uint64` | Wall-clock time the sample was taken, in milliseconds since the Unix epoch; **not** used for timeout math (see below) |

### `HeartbeatAck` (head → worker, reply to every `Heartbeat`)

No fields. Its arrival is the information: a worker that has heard nothing
from the head for its own `heartbeat_timeout_secs` concludes the head is
gone and reconnects.

### `CertRenewRequest` (worker → head, when the worker's certificate is due for renewal)

| Field | Type | Notes |
|---|---|---|
| `public_key` | `bytes` | The public half of a key pair the worker has just generated, as a raw P-256 point (65 bytes; at most 256 accepted on the wire). The private half never leaves the worker |

### `CertRenewed` (head → worker, reply to `CertRenewRequest`)

| Field | Type | Notes |
|---|---|---|
| `cert_der` | `bytes` | The new certificate, DER, at most 8 KiB: for the node id of the *connection* — the request names no identity — and the key that was sent |

### `CertRenewRefused` (head → worker, reply to a `CertRenewRequest` it does not grant)

| Field | Type | Notes |
|---|---|---|
| `reason` | `string` | Same rules as `HelloAck.reason`. The key was not a P-256 point, or a certificate was already issued on this connection within the last hour |

## Certificates: validity, renewal, revocation

- **Validity.** A node certificate is valid for 90 days unless the head's
  `cert_validity_days` says otherwise; the CA certificate for 10 years.
  TLS refuses a certificate outside its validity on both sides, and the
  head closes a connection whose certificate expires while it is open.
- **Renewal.** Once a third of its certificate's lifetime has passed, a
  worker generates a new key pair and sends `CertRenewRequest`. It checks
  the reply before using it — right node id, right key, longer-lived than
  the current one, accepted by the cluster CA as a worker certificate —
  then replaces its files and reconnects with the new certificate. A reply
  that fails a check leaves the current certificate in place; the worker
  asks again an hour later. The head renews its own certificate the same
  way from the CA key it holds, at start-up and while running, and serves
  new connections with it.
- **Revocation.** The head keeps a list of revoked node ids (`revoked` in
  its data directory, edited by `clusterd node revoke` / `unrevoke`). A
  revoked node is refused at the handshake with a reason, its open
  connection is closed at its next message, it is dropped from the node
  table, and it cannot renew, so its certificate runs out. The running
  head picks up a change to the list within one heartbeat interval.

## Validation

Protocol Buffers has no required fields and no ranges: a `Heartbeat` with
nothing in it decodes, as zeros and empty strings. `Message::decode`
therefore returns only messages that satisfy every constraint in the
tables above, and `Message::encode` applies the same checks, so a node
cannot send what it would not accept. On the head, a frame that fails to
decode or validate after the handshake closes the connection, as does a
message that has no business there (a `Hello`, say).

A well-formed frame carrying a kind of message this version does not know
is neither: it is ignored, on both sides. See the next section but one.

## Up/down detection

The head's `NodeTable` (`clusterd-core/src/nodes.rs`) tracks the
`std::time::Instant` each node's heartbeat was *received*, not the
`SystemTime` it claims to have been sent — `Instant` is monotonic and
immune to clock skew/adjustment between machines, which wall-clock
timestamps are not. A node is `up` as long as a heartbeat arrived within
`heartbeat_timeout_secs` (default 15s) of "now"; past that, `clusterd
status` reports it `DOWN`. There's no separate "node left" message — a
dropped connection and a silently-stalled one look the same from the head's
perspective, and both are handled by the same timeout.

The same timeout bounds each side's patience with the other:

- The head closes a connection on which no frame has arrived for its
  `heartbeat_timeout_secs`.
- A worker closes a connection on which the head has sent nothing for the
  worker's `heartbeat_timeout_secs`, then reconnects with backoff.

A node has one connection at a time: when a node connects while an earlier
connection of the same node is still open, the head closes the earlier one.

## Local CLI protocol (not cross-node — separate from the above)

`crates/clusterd-proto/proto/local.proto` defines `Request`/`Response`,
used only between the `clusterd` CLI and the agent running on the *same*
machine, over a Unix domain socket (`clusterd.sock` in the data directory,
mode `0600`). Same length-delimited framing primitive (4 MiB limit),
deliberately not the same messages or even the same codec instance as the
cross-node protocol — this traffic never crosses a node boundary, so access
is governed by the socket's file permissions.

Every frame, in both directions, starts with a 2-byte big-endian
`LOCAL_PROTOCOL_VERSION` (currently 4), followed by the Protocol Buffers
message. The CLI and the agent are the same binary but not necessarily the
same build — an agent keeps running across an upgrade of the binary on
disk — and a mismatch is reported as "restart the agent" rather than
decoded into nonsense. A request of a kind the agent does not know (from a
newer CLI) is answered with an error saying so.

| Request | Response | Notes |
|---|---|---|
| `status` | `status` (a list of `NodeStatus`) or `error` (a string) | Backs `clusterd status`; answered from the head's already-accumulated `NodeTable`, no network round trip |

Each side gives the other 5 s to complete the exchange.

## Changing the protocol

The messages are Protocol Buffers so that a cluster can be upgraded one
machine at a time. The rules, also at the top of `wire.proto`:

- **Adding is free.** A new field, or a new message, with a number never
  used before, needs no version change. A node that does not know a field
  skips it; a node that does not know a message ignores it (the head logs
  it at debug level and carries on; so does the worker). Old and new
  nodes therefore keep working with each other while the new version is
  rolled out — as long as the new version does not *depend* on the old
  nodes understanding what it added.
- **Never reuse.** A field number, once used, is never given another
  meaning, and a field never changes type. A field that is no longer
  wanted is retired with `reserved`.
- **`PROTOCOL_VERSION` is for changes of meaning.** If existing fields
  come to mean something else, or a node can no longer work with one that
  lacks a new message, the version changes. Versions must match exactly,
  so such a release has to be installed on every machine together — and a
  machine that was missed is told so at the handshake.

The move from version 3 to version 4 was the last of the second kind that
the encoding itself forced.

## Planned additions (not yet implemented)

- **Phase 2**: `JobAssign`, `JobCancel`, `JobStarted`, `JobLogChunk`,
  `JobResult` — job dispatch and log streaming.
- **Phase 3**: `NodeJoin`/`NodeJoinAck` — currently node registration
  happens implicitly via `Hello` against a manually-provisioned cert; these
  formalize the SSH-driven join flow.
