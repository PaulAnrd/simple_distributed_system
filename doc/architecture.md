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
| Holding a job to its memory and CPUs, measuring what it used, stopping all of it (Phase 2) | systemd (one transient scope per job) and the kernel's control groups | start each job's supervisor in a scope with the limits the job was promised; read the figures; report what happened |
| The record of jobs (Phase 2) | SQLite (`rusqlite`, compiled in) | one table; write every step down before acting on it, and wait for no more of the disk than that (`.cargo/config.toml`, `Store::lay_out_log`) |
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
| 2 — job submission & scheduling | **Done** | `clusterd run`/`jobs`/`logs`/`wait`/`fetch`/`cancel`; placement by what jobs were promised; memory and CPU limits enforced by the kernel; output kept on the head; jobs that outlive the agents; files sent with a job and brought back from it; time limits, job arrays, lost jobs run again when asked |
| 3 — SSH `join` automation | **Done**, without root | `clusterd join user@host`: one-command onboarding over SSH; agent installed as a systemd user service |
| — standby head | **Done** | `clusterd join --standby user@host`: a second head with a copy of everything, that takes over by a majority vote of the machines when the head in charge is lost |
| — upgrades | **Done** | `clusterd upgrade`: a new version on every machine, one at a time, over the cluster's own connections; each machine checks it and starts again from it in the same process, its jobs going on |
| 4 — SeaweedFS storage orchestration | Not started | Pooled redundant storage, FUSE mount |

Each phase is scoped to land as a complete, working increment rather than
one large partially-working system — distributed systems don't work as one
giant first commit.

## Topology

Every node — head included — runs the same `clusterd agent run` binary.
Role (`Head`/`Worker`) is a config toggle, not a different binary. Head is a
superset: it does everything a worker does (contributes its own CPU/RAM/disk
to the pool and runs jobs itself — see `agent::housekeeping_loop` and
`agent::run_own_executor`), plus keeps the queue of jobs, decides where each
one runs, and serves the CLI's local control socket.

```
crates/
  clusterd-proto/    wire Message enum + framing — the cross-node contract
  clusterd-core/      agent runtime, TLS/identity, node table, resource
                       sampling, local IPC — everything as a library
  clusterd/            clap CLI; thin wiring over clusterd-core
```

`clusterd-core` modules:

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
  worker's connect-and-heartbeat loop with reconnect/backoff. A head runs
  in one of two roles, decided again each time it starts one: in charge,
  or (`agent/standby.rs`) the standby — see "Heads" below. What waits for
  the disk on a worker or a standby is kept away from its connection:
  `agent/held.rs` has the jobs it holds on a thread of their own,
  `agent/chores.rs` does whatever else the head asks for, one thing after
  the other.
- `heads` — what every node knows of the heads (`heads.toml`): the head
  list, the highest term seen, its vote; and the rules for voting and for
  taking a list.
- `in_place` — the file in which a node keeps that. It is written in place,
  by turns in two places: others wait for it, and to replace a file takes the
  disk several waits instead of one.
- `enroll` — the exchange behind `clusterd join`: the new machine sends
  the public half of a key it generated, the head answers with a
  certificate for it. Knows nothing of SSH, which carries it.
- `ipc` — local Unix-domain-socket protocol between the CLI and a running
  agent (`clusterd status`, and everything about jobs). Deliberately
  separate from the cross-node wire protocol — this never leaves the
  machine, so file permissions on the socket are its access control. It
  carries its own version number, because the CLI and a long-running agent
  can come from different builds.
- `upgrade` — what `clusterd upgrade` needs on every machine: the build an
  agent runs (the SHA-256 of its executable, worked out as it starts;
  builds for different kinds of machine are known to be of the same
  sources by a hash of these, which `clusterd --version` shows), the
  checks a machine makes of an executable it is sent before it takes it,
  putting it in place with the old one kept as `clusterd.previous`, the
  sending and receiving of it piece by piece, and the head's record of
  where each upgrade stands. The agent stops with the executable to start
  again from (`agent::Restart`), and `clusterd agent run` replaces itself
  with it (`exec`): the same process, whose children the supervisors of
  the jobs stay.
- `oom` — who goes first when a machine runs out of memory: a job's
  command, not its supervisor or the agent, as far as an account may say so
  (`oom_score_adj`).
- `jobs` — see "Jobs" below. On the machine that runs a job: `dir` (the job
  as a directory on disk), `supervisor` (the small process that stays with
  one job), `kept` (what a job wrote, or its end), `launcher` (how a
  supervisor is started: in a systemd scope where there is one), `executor` (what an agent does with the jobs it
  holds, and what it tells the head). On the head: `scheduler` (which
  machine a waiting job goes to — pure arithmetic), `store` (the record of
  every job, in `state.db`), `manager` (the queue, and the conversation
  with every machine about its jobs; `manager/ha.rs`, what it sends the
  standby and what it waits for). On a standby: `replica` (the copy of
  the record and the files of the head in charge).

What waits for the disk as a matter of course has a thread of its own: the
manager and the head's own executor (`agent::AbortOnDrop::thread`), the
jobs of a worker or a standby (`agent/held.rs`), and a standby's copy
(`jobs::replica::Copying`); named `job-manager`, `job-executor` and `copy`
where the system lists them. What is promised is on disk before it is said,
and a disk that something else keeps busy — one job that fills an SD card
is enough — takes seconds over each small write. The task that serves a
connection waits for none of it, so that the heartbeats go on: a machine
with a slow disk is to be slow, not gone. Two rules follow. A job counts
as held, in the heartbeats, from the moment the connection has read it;
and what has been read is done, in order, also if the connection has ended
meanwhile. What is only read now and then — the list of revoked nodes, a
node's certificate when it connects — is read on the blocking pool
(`agent::aside`), with no lock held that a connection takes.

A machine whose disk is of no use does not go on as if nothing were wrong.
There are three ways to be of no use:

- *It refuses what is written*: it is full, or has gone read-only, or
  fails. A worker hands back the jobs it cannot write down; those it runs go
  on, and can be stopped (over the socket `ask` in the job's directory, for
  want of a file). A head in charge with a standby in step does nothing more
  until the disk takes something again, another head has taken over, or it is
  clear that nobody does (`Manager::ha_give_way`): if the disk refuses the
  record of the jobs, and also if it only refuses what they print and leave
  (`Manager::disk_refuses`), for a full disk takes the record, which is
  written over in place. Once replaced, it goes on
  as the standby with the disk as it is. A standby that cannot keep its copy
  stays connected, says why (`ReplicaTrouble`), and begins the copy anew
  after 1, 2, 4, 8 and then every 15 s (`jobs::replica::Copying`).
- *Its filesystem does not answer*, as a network mount whose server has
  gone. One on a disk of the machine itself says how much room it has from
  memory, however busy that disk is; so no heartbeat leaves without that
  answer (`ResourceSampler::room`).
- *One write is not done after 60 s* (`agent::DISK_PATIENCE`). Each thread
  that waits for the disk shows since when it has been at one and the same
  thing (`jobs::Working`). A worker or a standby then ends its connection,
  and makes no other until the thread is through.

In each case a head in charge that has a standby in step stops answering
heartbeats (`Head::no_use`), and lets no node in, saying why. To the others
that is a head they have lost, and the standby takes over. Whether it could
is judged by who is connected, not by what the job manager last noted: that
may be what is stuck.

For a disk that hangs to be told from one that is busy, no step may be long
by itself: a head has the files that arrive put on disk 8 MiB at a time, and
forgets old jobs 200 at a time; an executor starts jobs for a quarter of a
second at a time.

And a disk that is only busy is to cost as little as it can. The manager has
two queues. What it waits for itself — which machines are there, what they
have on disk of the list of heads and of the copy — and what only reads comes
by the first, and is heard before what is said about jobs, each of which is a
write (`Jobs::first`). What happens to many jobs at once, such as those of a
machine that is gone, is one write (`Manager::change_to`).

The node table is live telemetry that correctly rebuilds itself from
incoming heartbeats after a restart, so it is not persisted. Jobs are:
`rusqlite` arrived with Phase 2, as planned, when there was a queue and a
history worth keeping.

## Heads

The head is the one machine the cluster cannot do without, so it may have
a standby (`clusterd join --standby user@host`): a second head, enrolled
with a head's certificate and the cluster CA, that connects to the head in
charge like a worker and keeps a copy of all it has — the record of jobs
row by row, each job's output and files — in its own data directory, in
the same form, so that it can open it as its own. It may take over as soon as it
has the record, and the files sent with jobs that are not over. What jobs printed
and left follows in the background: that can be more than its disk or the line to
it takes, and is not needed to go on. A new head that lacks some of it gets it
from the machine that ran the job, or from the head before it once that is back
(`Manager::take_rest`, `Manager::ha_ask_for_files`).

The difficulty is the one every such design has: a standby that has lost
sight of the head in charge cannot tell whether that head is gone or only
out of its reach, and two heads in charge would give out the same jobs.
So the other machines decide, by majority. Each node keeps the highest
*term* it has seen and its vote in it on disk. A worker that has lost the
head in charge goes to the standby; once the standby has lost it too and
holds enough such workers to make a majority with itself, it asks for
their votes in a new term, and with a majority takes over. A worker votes
once a term, only after losing the head in charge itself, and only for a
head that its list says is in step. A vote counts once it is on disk, so
the standby waits for it for as long as a disk may take.

That a standby that wins knows everything rests on one rule on the head
in charge: it says nothing that follows from a change of its record — a
job accepted, a job given out or stopped, a result acknowledged — before
its standby has acknowledged the change. When it has no standby in step,
it acts alone only once the standby itself has said that it knows that it may
not take over, or so many workers know it that none could win a vote; any two
majorities share a machine, and
that machine is what keeps two heads from being in charge at once. A head
that learns of a later term steps down and becomes the standby — from
another head at once. On the word of workers it only stands for election,
keeping its place meanwhile, and that only if it cannot act, cannot ask the
standby, and would win with those that are there: one machine with a wrong
idea of the term is told to forget it, and does not stop the cluster.

Two majorities share a machine only if both are of the same machines, so who
counts changes with care (`Manager::ha_update_list` in `jobs/manager/ha.rs`,
`HeadState::by_which_another_may_win` in `heads.rs`): one machine at a time
while a standby may take over, not at all while the head cannot act; and a head
remembers each list by which another might still win a vote, until enough
machines know better. These rules are easy to get wrong. After any change to
them, run the simulation: `COURSES=20000 cargo test --release -p clusterd-core
--lib whatever_happens -- --nocapture`. It plays random courses of events with
the real job manager, copy, votes and files, and says in which one two heads
could act, an accepted job was missing, or the cluster did not come to order.

A standby that is gone for good is given up with `clusterd node revoke`,
and another machine made the standby in its place.

This needs a third machine to vote: with only two heads, takeover is not
automatic. It survives the loss of any one machine, and waits — losing
nothing — when too many are gone for a majority.

## Jobs

`clusterd run -- COMMAND`, on the head, queues a command. The head gives it
to a machine that has the CPUs and memory it asks for (`--cpus`, 1 by
default; `--mem`, 1 GiB by default), that machine runs it, and what it
prints comes back to the head (`clusterd logs`).

With `--copy PATH` the files named go with the job, and with `--collect`
(which `--copy` implies) the job runs in a new directory of its own and
the files it leaves there come back to the head, where `clusterd fetch`
unpacks them. Without either, nothing is copied: the job runs in a
directory that must already be on the machine, and what it writes stays
there.

The design is mostly about what happens when something stops in the middle.

- **A job does not belong to the agent that started it.** For each job the
  agent starts one small *supervisor* process (`clusterd internal job-run`),
  which starts the command, records its output and its result in the job's
  directory (`jobs/<id>/` in the data directory), and stops it when asked.
  Agent and supervisor share nothing but that directory. An agent can
  therefore stop, crash or be upgraded while jobs run: the next agent reads
  the directories and carries on.
- **Limits are the kernel's.** Where there is systemd, the supervisor is
  started in a transient scope of the user's own systemd (`systemd-run
  --user --scope`), with the job's memory as a hard limit and its CPUs as a
  quota. That needs no root. It also gives a measurement (peak memory, CPU
  time — shown by `clusterd jobs N`), a clean end (everything the command
  left behind is killed with the scope), and independence from the agent's
  own service. An agent finds out what its machine can do by starting
  itself once the way it would start a job. Where limits cannot be enforced
  the job runs without them, and that is recorded with the job. A job that
  the kernel kills at its own limit has run out of memory; one that it
  kills because the machine had none left is lost, as if the machine had
  gone down, and is run again where that is allowed.
- **Placement is by what was promised, not by what machines report.** The
  head keeps its own account of the CPUs and memory it has given away on
  each machine. Reported figures are seconds old; placing by them would
  give the same free memory to two jobs. Memory in use on a machine when
  it runs no jobs is taken as not there for jobs. Jobs go in the order
  they were submitted, and a job waits for room rather than being
  overtaken for ever; but one that no machine can hold beside the services
  that run there, which never end, does not hold up the others, and says
  so in `clusterd jobs`.
- **A machine that cannot start jobs does not fail them.** A job that a
  machine certainly never started — its disk is full, say — goes back into
  the queue and to another machine. A machine that hands back one job
  after another is left alone for a while, longer each time, up to five
  minutes, and then tried with one job; `clusterd status` says what is
  wrong with it.
- **Nothing is run twice, unless its owner said it may be.** A machine that
  stops answering has not been shown to have stopped: its jobs stay as
  they are until it comes back and says what became of them. A job is
  given out a second time only when it is certain that the first machine
  never received it. A job that is *lost* — its machine restarted under
  it, forgot it, or was shut out — has failed. `clusterd run --retry N`
  changes both rules for that job: lost, it is put back into the queue,
  up to N times; and a machine with no connection for 30 seconds
  (`--move-after`) counts as having lost it, although it may still be
  running it. Each run goes
  by a new identifier between machines, so that what the machine of an
  earlier run still says is about a job the head no longer has, and is
  answered with an order to stop it. What the run before printed is kept
  (`clusterd logs --previous`) until the next run begins.
- **A service runs until it is cancelled.** `clusterd run --service` is
  for programs meant to run until stopped: it is started again whenever
  it ends — after a wait that doubles, from a second up to a minute,
  while its runs keep ending within a minute — and moved when its machine
  has had no connection for 30 seconds (`--move-after`). The head does all
  of this; the machines know nothing of services. Nothing stops a cut-off
  machine from running its copy until it is back and told to: preventing
  two copies at once needs the machine to stop by itself when it loses
  the head, which is only safe once the head is not a single machine.
- **What a job printed is kept whole up to 64 MiB, and of more, the end** —
  the last 32 to 64 MiB, on its machine and on the heads: the reason a
  program died is the last thing it says. It is kept in two parts, the
  older of which goes when a third is needed (`jobs/kept.rs`), and
  positions in it count from the first byte the job wrote, so that a
  command that was following it knows where it was. While a job runs,
  what it prints beyond the first 64 MiB travels at 1 MiB/s at most.
- **A command that waits for a job waits across a restart of the head.**
  `clusterd run`, `logs --follow` and `wait` go on for up to 30 s while
  the agent on the head stops and starts again, as in an upgrade, and
  take up the output where they were.
- **A job's files are one archive each way.** `clusterd run --copy` packs
  what was named into a tar archive and leaves it in the head's data
  directory, where the head's agent takes it (they are the same account
  on the same machine, so it does not go through the control socket).
  The worker asks for it before it starts the job, and is sent it in
  pieces, several of them on their way at once; the
  job's supervisor unpacks it into the job's own directory, notes what is
  there, runs the command, and packs what is new or changed afterwards.
  That archive goes back the way output does: in pieces acknowledged by
  position, all of it before the result. Only files and directories under
  relative, downward paths are ever unpacked, and no file is written over:
  an archive is the word of another machine.
- **Every step is on disk before it is acted on**, on both sides: the head
  writes a job to `state.db` before it says it was accepted, and a result
  before it tells the worker to forget the job; a worker writes a job down
  before it starts it and keeps it, with all of its output, until the head
  has acknowledged the result. The one thing that may be written later is
  what a head in charge finds out anew whenever it starts: that its standby
  is lost, and that enough workers know (`Ha::save_later`).

`doc/protocol.md` has the messages and the rules; Section "Jobs" of
`doc/doc.pdf` has the reasoning and a table of what happens to jobs when
each thing fails.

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

Jobs travel on the same connection: the head sends `JobAssign` and
`JobCancel`; the worker answers with `JobStarted`, `JobOutput` (in
pieces, each acknowledged by position) and `JobResult` (acknowledged
once it is on the head's disk). The files that go with a job are asked for
by the worker (`JobInputAck`, answered with `JobInput`) before it starts
the job, and those the job leaves are sent like output (`JobFiles`,
`JobFilesAck`) before the result. All of these were added without a new
protocol version: a worker says in its `Hello` whether it runs jobs, so
old and new machines keep working together.

The CLI never talks over the network: `clusterd status`, `run`, `jobs`,
`logs`, `wait`, `fetch` and `cancel` connect to the local agent's Unix
domain socket only, so running them after SSHing into the head needs no
network-auth setup of their own, and they are answered from what the head
already has, with no round trip.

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
adopted           for a moment, as an upgraded agent starts again: the
                  supervisors the version before it started, for it to
                  collect
revoked           head only, once a node has been revoked: the node ids
                  the head refuses, one per line with a note
state.db          head only: the record of every job (SQLite; state.db-wal,
                  1.2 MB from the start, and state.db-shm beside it belong
                  to it, also while no agent runs)
job-logs/         head only: what each job printed, kept for 30 days after
                  the job ends: <id>.log, and <id>.log.more/ with the rest
                  if that is more than 32 MiB
heads.toml        with more than one head: the heads, the latest term, the
                  vote given in it, and the cluster all of that is about.
                  There are two records in it, written by turns: the one with
                  the higher number counts
job-files/        head only: the files that travel with jobs, one directory
                  per job — input.tar, what goes with it, until the job has
                  ended; files.tar, what it left, kept as long as its
                  output — and incoming/, where `clusterd run --copy`
                  leaves an archive for the agent to take
jobs/             the jobs this machine holds, one directory each: what was
                  asked (spec), the files sent with it (input) and its own
                  directory (work/) if it has one, what the command wrote
                  (output, and output.more/ if it is a great deal), the
                  files it left (files), how it ended (result); gone once
                  the head has the result
kept/             what a job left that could not be sent to the head (more
                  than 4 GiB of it), one directory per such job; never
                  removed by clusterd
bin/              head only: clusterd for other kinds of machine, which
                  `join` copies to them — kept there by `init` and
                  `service install` from beside the executable of a
                  release, as clusterd-<version>-linux-<arch>
```

`clusterd init` creates the directory with mode `0700`.

## Onboarding

`clusterd init` on the head, `clusterd join user@host` for every other
machine. `join` runs on the head and does everything on the other machine
over the operator's own `ssh`: it looks at the machine (its platform, its
name, and the address the SSH connection comes from, which is the address
at which that machine sees the head), copies a `clusterd` executable that
runs there — the head's own for a machine of the same kind, otherwise the
one for that kind (x86_64 or aarch64 Linux, linked statically) that a
release brought and the head keeps in `bin/` — runs the enrolment exchange — the machine generates a key pair and
sends the public half, the head returns a certificate, so the private key
never leaves the machine — and installs the agent as a systemd *user*
service with lingering enabled, so that it restarts by itself and starts
at boot. No step needs root. Run again on a worker, it repairs it under
the same identity. The executable that was there before is kept as
`clusterd.previous`, as an upgrade does.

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
  heartbeat timeout is closed. If there is no room for another, one that has
  not said yet who it is has to go: of those from the address that most of them
  are from, the one that came first. So connections that say nothing keep no
  node out, neither at the head in charge nor at the standby.
- A job is held to the memory and CPUs it asked for by the kernel, in a
  control group of its own, where the machine's systemd lets a user do
  that; one run cannot take the machine, the other runs or the agent down
  with it. There is no other sandbox: a job runs as the account the agent
  runs as, with everything that account can do.
- A worker runs what the head tells it to. Whoever can submit a job on the
  head — the account that runs the head's agent, which already holds the
  CA key — can run a command on every machine of the pool. Join a machine
  only to a head whose operator may have a shell on it.
- A job that runs on a head can read the CA key, for it runs as the same
  account. That gives it nothing its submitter did not have; but code that
  its submitter does not trust either is better kept off the heads, with
  `clusterd init --no-jobs` (or `accept_jobs = false` in `config.toml`),
  and `clusterd join --standby --no-jobs`.
- A machine can report only on its own jobs, and cannot make the head
  store more output than a job was allowed.
- A cluster with one head stops accepting and starting jobs while that head
  is down; jobs already running carry on without it and report when it is
  back. With a standby head and at least one worker, the standby takes
  over (see "Heads").
- One machine that is wrong or hostile cannot stop the others: it cannot
  make the head step down, use up the terms, draw the queue to itself, or
  have the head store or send more than its jobs were allowed.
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
  24.04 (aarch64), where four more of them run that need what only Linux has,
  its control groups above all. `.github/workflows/ci.yml` runs the same on
  every push.
- `clusterd join`, the service and jobs were run for real between a Mac
  and a Raspberry Pi; see the Verification section of `doc/doc.pdf` for
  what that covered and what it did not.
- `bin/dev-smoke-test.sh` — manual, human-readable local demo: spins up one
  head and two workers as separate localhost processes, shows `clusterd
  status` reporting all three live, runs jobs on them, kills a worker,
  confirms it flips to `DOWN` after the heartbeat timeout.
- `crates/clusterd/tests/jobs.rs` — jobs end to end with the real
  executable: agents as separate processes, a real supervisor per job (in
  a systemd scope where there is one), agents and the head killed outright
  under running jobs, and — on Linux — a job stopped for using more memory
  than it asked for.
- `crates/clusterd/tests/join.rs` — `clusterd join` end to end with the
  real executable on both sides and a stand-in for `ssh` that runs the
  other machine's half locally under another home directory.
- `crates/clusterd-core/tests/integration.rs` — the automated equivalent,
  run by `cargo test`: real TCP+TLS between a head and worker agent (not
  just in-process function calls), asserting the same join/timeout
  behavior the shell script demonstrates, plus what the script cannot
  show: reconnection after a head restart, a head that goes silent, and a
  head faced with peers that break the rules (wrong version, unacceptable
  name, impossible figures, no handshake, too many connections). One test in
  it is only run on request, and once a week by the workflow: storms of random
  failures, chosen by a seed, with jobs submitted all the time
  (`STORMS=8 cargo test -p clusterd-core --test integration -- --ignored storm
  --nocapture`).
- **Who is in charge**, in courses of events that chance decides on
  (`jobs/manager/ha/chance.rs`): three heads and up to five workers, run by the
  code of the agent, without a network and without waiting. A few run with the
  unit tests; `COURSES=n` runs more.
- `doc/testing-vms.md` — runbook for validating on real, separate Ubuntu
  machines rather than localhost processes.
