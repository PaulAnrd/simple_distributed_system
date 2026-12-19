# clusterd architecture

## Why this exists

Bundle several under-powered Linux machines into one pooled system: submit
simulation jobs from one place and have them load-balanced onto whichever
node has free capacity, and pool disk space across nodes with parity-based
redundancy ("RAID 5" — tolerate losing a disk/node without losing data).
Zero changes to the simulation code. Administered entirely over SSH, and
must feel like one system, not a fleet of machines to manage individually.

This started as a prototype but is intended to grow into a production
system in a critical environment where failure carries real cost. That
doesn't change the phased approach — a small, well-tested foundation *is*
the stable way to start — but it does raise the bar within each phase:
thorough test coverage from Phase 1 onward, careful handling of
untrusted/network input, and avoiding privilege or assumptions that would
be hard to walk back later (see "Security posture" below). This is a solid
engineering foundation, not a security audit or certification — before this
carries real critical-environment weight, it needs a dedicated
security/reliability review beyond what's been done here.

We explicitly do **not** attempt transparent distributed shared memory or
CPU pooling for a single unmodified process across machines. That was the
original ask; after digging into the actual workload (CPU-bound *and* a
memory gap needing several machines' worth, in a managed runtime), the
honest technical answer was that no minimal/lightweight system can deliver
it — the real "make N machines look like one" technology is either
proprietary hypervisor-level tooling needing specialized RDMA hardware
(ScaleMP, TidalScale), or old research systems (Kerrighed, openMosix) that
are abandoned and were never fast. The goal was reframed to what's actually
tractable: job-level parallelism (many independent simulation runs,
load-balanced across nodes) plus pooled redundant storage. Both are
solvable with zero changes to the simulation code, which was the hard
constraint that made the original ask infeasible in the first place.

## Guiding principle

Delegate to proven tools wherever one already solves the problem correctly;
write from-scratch Rust only for the coordination logic specific to this
project.

| Problem | Delegate to | Our code's job |
|---|---|---|
| Redundant distributed storage (Phase 4) | SeaweedFS (`weed`) | generate its config, drive it via systemd, pick redundancy ratios |
| Process supervision / boot-start | systemd, as a user service | write the unit, enable and start it (`clusterd service install`); no root |
| Remote auth + first contact with a new node | system `ssh` | shell out (`clusterd join`); never reimplement SSH |
| Message encoding | Protocol Buffers (`prost`) | define the messages in `.proto` files; check what the format cannot |
| Encryption + mutual auth for our own protocol (Phase 1) | rustls with aws-lc-rs | tiny self-issued cluster CA, one leaf cert per node, carrying the node's identity and role; issuing, renewing and revoking |
| CPU/RAM telemetry (Phase 1) | `sysinfo` crate | sample every heartbeat, feed the scheduler |
| Disk telemetry (Phase 1) | the kernel (`statvfs`) | ask about the one filesystem that holds the data directory |

## Status: what's built vs. roadmap

| Phase | Status | Delivers |
|---|---|---|
| 0 — workspace skeleton | **Done** | Cargo workspace, `clusterd-proto`/`clusterd-core`/`clusterd` |
| 1 — heartbeat/status | **Done** | Agent runtime, mTLS, live node table, `clusterd status`, `clusterd init`/`cert issue` |
| 2 — job submission & scheduling | Not started | `clusterd run`, placement, log streaming, job persistence |
| 3 — SSH `join` automation | **Done**, without root | `clusterd join user@host`: one-command onboarding over SSH; agent installed as a systemd user service |
| 4 — SeaweedFS storage orchestration | Not started | Pooled redundant storage, FUSE mount |

Each phase is scoped to land as a complete, working increment rather than
one large partially-working system — distributed systems don't work as one
giant first commit.

## Topology

Every node — head included — runs the same `clusterd agent run` binary.
Role (`Head`/`Worker`) is a config toggle, not a different binary. Head is a
superset: it does everything a worker does (contributes its own CPU/RAM/disk
to the pool — see `agent::self_heartbeat_loop`), plus runs the scheduler
(Phase 2) and the CLI's local control socket.

```
crates/
  clusterd-proto/    wire Message enum + framing — the cross-node contract
  clusterd-core/      agent runtime, TLS/identity, node table, resource
                       sampling, local IPC — everything as a library
  clusterd/            clap CLI; thin wiring over clusterd-core
```

`clusterd-core` modules, Phase 1:

- `config` — TOML config (name, role, addresses, heartbeat timing), plus
  the data directory's file layout (`config.toml`, `ca.crt`/`ca.key`,
  `node.crt`/`node.key`, `clusterd.sock`, `clusterd.lock`).
- `identity` — CA and per-node certificate generation (`rcgen`), reading
  a node's identifier and validity back out of a certificate, and
  replacing a node's certificate on disk so that a crash at any moment
  leaves one whole pair.
- `tls` — builds rustls `ServerConfig`/`ClientConfig` for mutual TLS from
  loaded PEM material, with the aws-lc-rs crypto provider, restricted to
  the hybrid post-quantum key exchange, passed explicitly.
- `revocation` — the head's list of nodes it refuses whatever certificate
  they hold.
- `nodes` — the live node table: heartbeat recording, up/down timeout
  logic. Pure and synchronous by design — no networking, so it's trivially
  unit-testable against a fabricated clock instead of real sleeps.
- `resources` — CPU/RAM sampling via `sysinfo`, disk space via `statvfs`.
- `agent` — the actual runtime: head's TLS listener + connection handling,
  worker's connect-and-heartbeat loop with reconnect/backoff.
- `enroll` — the exchange behind `clusterd join`: the new machine sends
  the public half of a key it generated, the head answers with a
  certificate for it. Knows nothing of SSH, which carries it.
- `ipc` — local Unix-domain-socket protocol between the CLI and a running
  agent (`clusterd status`). Deliberately separate from the cross-node wire
  protocol — this never leaves the machine, so file permissions on the
  socket are its access control. It carries its own version number,
  because the CLI and a long-running agent can come from different builds.

No database yet: Phase 1 has no state worth persisting beyond config and
certs (the node table is live telemetry that correctly rebuilds itself from
incoming heartbeats after a restart). `rusqlite` arrives with Phase 2 for
job history/queue state — adding it now would mean an unused dependency
with nothing to persist.

## Protocol

Custom TCP + TLS + Protocol Buffers messages, not gRPC and not QUIC.
gRPC/tonic pulls in a large dependency tree (tonic/hyper/h2/tower) built
for many-service, load-balanced-microservice problems this system doesn't
have; what it shares with gRPC is only the message encoding, which is what
lets a cluster be upgraded one machine at a time: a node skips the fields
and ignores the messages it does not know yet. QUIC/quinn's value is
surviving packet loss and connection migration on unstable networks — this
is a trusted LAN, so that complexity buys nothing here. See
`doc/protocol.md` for the full message reference and
`crates/clusterd-proto/proto/` for the definitions.

Worker dials head (not the other way around), sends a `Hello`, and on
`HelloAck{accepted: true}` starts heartbeating on a timer; the head answers
every heartbeat, which is how a worker notices a head that has gone.
Every node is identified by a stable `node_id` (UUID v7) that lives in its
certificate: generated by `clusterd init` for the head and by `clusterd
cert issue` for a worker, and written into the certificate as a
`urn:uuid:` URI. The head files a connection under the identifier of the
certificate the peer presented — never under anything the peer says — so
identity is exactly as strong as the TLS handshake. The name is separate:
a human may change it without changing which node it is. Certificates also
say what their holder may do: the head's is a server certificate for the
fixed name `clusterd-head` (a label, not a real hostname — see
`identity::HEAD_SAN`), a worker's is a client certificate, and neither can
be used in the other role. They are valid for 90 days and renew
themselves: a worker asks the head for a new one over its connection once
a third of the lifetime has passed, and the head reissues its own.

The CLI never talks over the network: `clusterd status` connects to the
local agent's Unix domain socket only, so running it after SSHing into the
head needs no network-auth setup of its own, and it answers from the head's
already-accumulated heartbeat data with no round trip.

## Data directory layout

Each node's data directory — `~/.local/share/clusterd` unless `--data-dir`
or `CLUSTERD_DATA_DIR` says otherwise, so that no command needs the
option — holds:

```
config.toml       name, role, addresses, heartbeat timing
ca.crt            cluster CA certificate (head only generates ca.key too)
ca.key            cluster CA private key — 0600, head only
node.crt          this node's leaf certificate, signed by the cluster CA;
                  carries the node's id and its role (head or worker)
node.key          this node's private key — 0600
clusterd.sock     local control socket — 0600, head only; exists while the
                  agent runs
clusterd.lock     locked by the running agent, so that only one agent at a
                  time uses the directory
revoked           head only, once a node has been revoked: the node ids
                  the head refuses, one per line with a note
```

`clusterd init` creates the directory with mode `0700`.

## Onboarding

`clusterd init` on the head, `clusterd join user@host` for every other
machine. `join` runs on the head and does everything on the other machine
over the operator's own `ssh`: it looks at the machine (its platform, its
name, and the address the SSH connection comes from, which is the address
at which that machine sees the head), copies the `clusterd` executable
there, runs the enrolment exchange — the machine generates a key pair and
sends the public half, the head returns a certificate, so the private key
never leaves the machine — and installs the agent as a systemd *user*
service with lingering enabled, so that it restarts by itself and starts
at boot. No step needs root. Run again on a worker, it repairs it under
the same identity.

The enrolment is as trustworthy as the SSH connection it runs over; that
is why `join` uses `ssh` itself, host-key checking included, rather than a
channel of its own.

The manual path remains for machines the head cannot reach over SSH:
`clusterd cert issue` on the head produces a `ca.crt`/`node.crt`/`node.key`
triple to copy into a worker's data directory after `clusterd init --role
worker` there.

## Security posture (current, and what's deliberately deferred)

- Mutual TLS rooted in a small self-issued cluster CA — not a bare shared
  secret, not the system trust store. Both ends of every connection
  present and verify a certificate.
- A node is who its certificate says it is. The node id is in the
  certificate; no message carries one. Holding one node's certificate does
  not let anyone report as another node or invent nodes.
- Certificates are tied to a role. Only the head's certificate is accepted
  by workers as the head; a worker's certificate is a client certificate
  only. The CA may sign node certificates and nothing else (path length 0).
- Certificates expire and renew themselves. Node certificates last 90 days
  (configurable on the head) and are replaced, with a new key, from a
  third of the way through, with no operator action; a leaked certificate
  is of use for a bounded time. The private key of a worker never leaves
  it: the worker sends only the public half of a new key pair.
- A node can be shut out at once: `clusterd node revoke` puts it on a list
  the head refuses, closes its connection and stops its renewals.
- The key exchange is post-quantum: X25519MLKEM768, a hybrid, and the only
  group either side accepts, so there is nothing to downgrade to.
- Private key files are written with `0600` permissions from creation, not
  tightened after the fact. The data directory is created `0700` and the
  control socket is `0600`.
- The agent runs unprivileged, and is installed without privilege too: a
  systemd user service, in the user's own directories. Root becomes
  necessary only in Phase 4 (FUSE mount management); when we get there,
  evaluate narrow Linux capabilities or a sudo-scoped helper rather than
  defaulting the whole agent to root.
- Everything read from the network is bounded and checked before it is
  used: frames are at most 64 KiB; names and version strings are short and
  limited to a printable ASCII alphabet (they end up in the operator's
  terminal); figures must be in range. The decoder returns only messages
  that pass these checks.
- The frame decoder — the one piece of code parsing bytes an attacker or a
  corrupted connection fully controls — has property-based tests
  (`clusterd-proto/src/lib.rs`'s `fuzz_tests` module): valid messages must
  come back unchanged; valid messages that have been damaged, arbitrary
  bytes behind each message's tag, and fully random bytes must never make
  it panic, and whatever it accepts must be a valid message.
- The head bounds what a peer can hold: 256 connections in total, one per
  node, 10 s to complete a handshake, and a connection silent for the
  heartbeat timeout is closed.
- Head node is an accepted single point of failure for now (scheduler in
  Phase 2, storage master in Phase 4 both live there).
- Still open: the CA key sits unencrypted on the head, and the CA
  certificate itself (10 years) is not renewed; authentication is by
  classical signatures. See the Limitations section of `doc/doc.pdf`.
- **This is not a security audit.** Before this carries real
  critical-environment weight, it needs a dedicated security/reliability
  review beyond what's been done here.

## Verification

- `cargo build --workspace` / `cargo test --workspace` / `cargo clippy
  --workspace --all-targets -- -D warnings` / `cargo fmt --all -- --check`
  / `cargo audit` — all clean; the tests also pass natively on Ubuntu
  24.04 (aarch64). `.github/workflows/ci.yml` runs the same on every push.
- `clusterd join` and the service were run for real between a Mac and a
  Raspberry Pi, in both directions; see the Verification section of
  `doc/doc.pdf` for what that covered and what it did not.
- `bin/dev-smoke-test.sh` — manual, human-readable local demo: spins up one
  head and two workers as separate localhost processes, shows `clusterd
  status` reporting all three live, kills a worker, confirms it flips to
  `DOWN` after the heartbeat timeout.
- `crates/clusterd/tests/join.rs` — `clusterd join` end to end with the
  real executable on both sides and a stand-in for `ssh` that runs the
  other machine's half locally under another home directory.
- `crates/clusterd-core/tests/integration.rs` — the automated equivalent,
  run by `cargo test`: real TCP+TLS between a head and worker agent (not
  just in-process function calls), asserting the same join/timeout
  behavior the shell script demonstrates, plus what the script cannot
  show: reconnection after a head restart, a head that goes silent, and a
  head faced with peers that break the rules (wrong version, unacceptable
  name, impossible figures, no handshake, too many connections).
- `doc/testing-vms.md` — runbook for validating on real, separate Ubuntu
  machines rather than localhost processes.
