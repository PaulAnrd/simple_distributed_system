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
number means now. The job messages (see "Jobs") and those of standby
heads (see "Heads") were added to version 4 without changing it.

## Identity

A node's identifier (`node_id`, a UUID) is **not** in any message. It is in
the node's certificate, as a `urn:uuid:` URI in the subject alternative
name, put there when the certificate is issued. The head files a connection
under the identifier of the certificate the peer proved possession of
during the TLS handshake. Nothing a peer says can change which node it is.

A head's certificate is a TLS server certificate for the fixed name
`clusterd-head`, and a client certificate too, so that a standby head can
connect to the head in charge; a worker's is a TLS client certificate
with no server name. A worker's certificate therefore cannot be used to
impersonate a head, and a head knows a peer for another head by its
certificate — which it accepts only from a head of its own list.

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
     two of its heartbeats);
   - the peer holds a head's certificate and is not a head of this
     cluster's list;
   - the peer has seen a later term than this head's, and this head
     cannot tell that no other is in charge in it (see "Heads", "A term
     nobody is in charge of").
   A head of a cluster with several sends its `HeadList` before the
   `HelloAck`, whether it accepts or refuses: a node turned away learns
   from it where to go. So does a standby. A node that was revoked is sent it
   as well: it may be a head that was replaced while it was cut off, and has to
   know that it is no longer in charge.
3. On `accepted: true`, the worker starts sending `Heartbeat` on a timer
   (`heartbeat_interval_secs` from config, default 1 s; 3 s before
   standby heads). The head answers each one with `HeartbeatAck` — but for
   a head whose disk hangs: see `HeartbeatAck`.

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
| `accepts_jobs` | `bool` | True if this worker runs jobs. The head gives jobs only to workers that say so. Added with the job messages, without a version change: a worker from before them does not set it and is given none, and a head from before them never sends any |
| `term` | `uint64` | The highest term the node has seen; 0 in a cluster with one head. See "Heads" |
| `active_head` | `bytes` | The head it takes to be in charge, 16 bytes, if it knows one |
| `lost_active` | `bool` | True if it has not heard from that head for longer than its heartbeat timeout, and is looking for the head that is to take over |
| `voteable` | `repeated bytes` | The heads it would vote for, were that head lost: the one in charge and those its list says are in step with it; at most 8 |

The last four were added with standby heads, without a version change.
A node of a cluster with one head leaves them all empty, so its `Hello`
is byte for byte the one a node from before them sends.

### `HelloAck` (head → worker, reply to `Hello`)

| Field | Type | Notes |
|---|---|---|
| `protocol_version` | `uint32` | Head's own version, so a mismatched worker can log what it expected vs. got |
| `accepted` | `bool` | See "Handshake" for when it is `false` |
| `reason` | `optional string` | Human-readable, at most 256 bytes, no control characters; not meant for programmatic branching |
| `forget_term` | `uint64` | To a worker that is accepted although it has seen a later term than this head's: that term, in which no head is in charge, and which the worker is to forget. 0 otherwise. See "Heads" |

### `Heartbeat` (worker → head, on a timer; head also records its own in the same shape)

| Field | Type | Notes |
|---|---|---|
| `cpu_free_pct` | `float` | `0.0..=100.0` (a value outside it, or not a number, is refused), see `resources::ResourceSampler` |
| `cpu_count` | `uint32` | Logical CPUs, at least 1 — what makes `cpu_free_pct` comparable between machines |
| `mem_total_bytes` / `mem_free_bytes` | `uint64` | From `sysinfo`; free may not exceed total |
| `disk_free_bytes` | `uint64` | Free space on the filesystem containing this node's data directory (Phase 1; Phase 4 will report the dedicated storage-volume path instead) |
| `running_jobs` | `repeated bytes` | The jobs this worker *holds*, 16 bytes each, at most 1024: those it was given and whose result the head has not acknowledged yet, whether still running or not. The head compares the list with its own account; see "Jobs" |
| `agent_version` | `string` | `CARGO_PKG_VERSION` of the sending binary. 1–32 printable ASCII characters, no spaces |
| `timestamp_unix_ms` | `uint64` | Wall-clock time the sample was taken, in milliseconds since the Unix epoch; **not** used for timeout math (see below) |
| `platform` | `string` | The kind of machine, as `linux-aarch64`: `std::env::consts::OS` and `ARCH`. At most 32 printable ASCII characters, no spaces; empty from versions before `clusterd upgrade` |
| `build` | `bytes` | The SHA-256 of the executable the agent runs: 32 bytes, or none until the agent has worked it out, a moment after it starts (and from versions before `clusterd upgrade`). Any other length is refused |

### `HeartbeatAck` (head → worker, reply to every `Heartbeat`, and at times unasked)

No fields. Its arrival is the information: a worker that has heard nothing
from the head for its own `heartbeat_timeout_secs` concludes the head is
gone and reconnects.

A head whose job manager is busy, and has no room for more of what a worker
says, does not read on until it has, and the worker's heartbeats wait behind
the rest. It then sends the worker one of these every fifth of its own
heartbeat timeout, unasked.

A head in charge that lists an eligible standby sends none while its own
disk is of no use: while it refuses the record of the jobs or what they print
and leave, while its
filesystem does not say how much room it has, or once it has not been done
with one write for 60 s. Without its disk it can record nothing, give out
nothing and answer nobody, and silence is what lets the standby take over
(see "Heads"). If its disk only refuses, and nobody has taken over after a
minute, it answers again.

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
| `reason` | `string` | Same rules as `HelloAck.reason`. The key was not a P-256 point; a certificate was already issued on this connection within the last hour; or the one that asks is a head, which issues its own |

### Job messages

Field by field in `wire.proto`; what they are for is under "Jobs" below.

| Message | Direction | Carries |
|---|---|---|
| `JobAssign` | head → worker | The job's id; its command line (1–1024 arguments, 32 KiB in all, run without a shell); environment variables to add (at most 256, 16 KiB); the directory to run in (absolute, or `~/...` for a path under the home directory of the account the worker runs as) and whether its absence is fatal; the CPUs and memory it was promised (at least 1 and 16 MiB); how much of its output is kept (at least 1 byte; the head asks for 64 MiB): all of it up to there, and of more, the end. Also whether it runs in a new directory of its own from which its files are brought back (`collect`), the length of the archive of files that comes with it (at most 1 GiB; 0 for none), the most that is brought back of what it leaves, and a time limit in seconds (0 for none) |
| `JobCancel` | head → worker | The id of a job to stop |
| `JobInputAck` | worker → head | The job's id and how much of the archive that comes with it the worker has: a request for what follows |
| `JobInput` | head → worker | The job's id, an offset, and 1 byte to 32 KiB of that archive from that offset on |
| `JobStarted` | worker → head | The job's id, the directory it runs in, whether its memory is enforced as a limit |
| `JobOutput` | worker → head | The job's id, an offset counted from the first byte the job wrote, and 1 byte to 32 KiB of what it wrote from that offset on. `no_earlier` if the worker no longer has what came before |
| `JobOutputAck` | head → worker | The job's id and how much of its output the head has |
| `JobFiles` | worker → head | The job's id, an offset, and 1 byte to 32 KiB of the archive of the files it left |
| `JobFilesAck` | head → worker | The job's id and how much of that archive the head has |
| `JobResult` | worker → head | The job's id and how it ended: an exit code (0–255), a signal (1–64), or — if it never ran, or was lost — a reason (at most 1024 bytes, no control characters). Also how much it wrote in all, whether not all of that is kept, whether it was stopped on request, whether it ran out of memory, whether it was stopped for running past its time limit, whether nobody saw it end (`lost`), whether the machine could not take it and it certainly never ran (`refused`), the length of the archive of files it left (0 for none) with a note about them if there is something to say, and, where known, its peak memory and processor time, and how long it ran |
| `JobResultAck` | head → worker | The id of a job whose result the head has recorded |

### Upgrade messages

What they are for is under "Upgrades" below.

| Message | Direction | Carries |
|---|---|---|
| `UpgradeOffer` | head → machine | The version of an executable (as `agent_version`), its length (1 byte to 512 MiB) and its SHA-256 (32 bytes) |
| `UpgradeAck` | machine → head | How much of it the machine has (at most 512 MiB): a request for what follows |
| `UpgradePiece` | head → machine | An offset, and 1 byte to 32 KiB of the executable from that offset on, ending within 512 MiB |
| `UpgradeDone` | machine → head | Whether the machine put it in place of its own and is starting again from it, and if not, why (at most 256 bytes, no control characters) |

## Jobs

A job is a command the head gives to one machine to run. The head's own
agent runs jobs too, by the same rules, without a connection.

```
head                              worker
 | -- JobAssign -----------------> |   writes it down
 | <--------------- JobInputAck -- |   if files come with it: says how
 | -- JobInput ------------------> |   much it has and is sent the next
 |              ...                |   piece, until it has all of them
 |                                 |   then starts it
 | <---------------- JobStarted -- |
 | <----------------- JobOutput -- |   in pieces, each acknowledged with
 | -- JobOutputAck --------------> |   how much of it the head then has
 | <------------------ JobFiles -- |   the files it left, the same way,
 | -- JobFilesAck ---------------> |   once it has ended
 | <----------------- JobResult -- |   once all of both is acknowledged
 | -- JobResultAck --------------> |   the worker forgets the job
```

The rules are about what each side may conclude when the other goes
quiet, since neither can tell a machine that is slow from one that is
gone.

**A worker holds a job from `JobAssign` until `JobResultAck`**, and lists
every job it holds in every heartbeat. It writes a job to disk before it
starts it and keeps it there until the head has acknowledged the result,
so a worker's agent may stop, crash or be replaced by a newer version at
any point: the job itself runs under a supervisor process of its own and
is not affected, and the agent that comes next finds the job on disk and
carries on. A job whose supervisor is gone without having recorded a
result — the machine lost power, usually — is reported with a
`JobResult` that says so.

**Everything a worker says about a job, it says again after a
reconnection until the head has taken it:** `JobInputAck` for each job
that is waiting for its files, `JobStarted` for each job that is running,
the piece of output — and of the files a job left — that follows what
the head last acknowledged, and the result of each job that has ended.
All of it is harmless to hear twice.

**A job's files arrive before it starts, at the worker's asking.** If
`JobAssign` announces an archive (`input_len` > 0), the worker does not
start the job. It sends `JobInputAck` with how much of the archive it has
— nothing, at first — and the head answers with the piece that starts
there. The worker stores it and asks again, and starts the job when it
has all `input_len` bytes. A piece that starts before what the worker has
is a repeat and is dropped unanswered; one that starts beyond it is not
kept, and the worker says again where it is — on which the head sends
everything from there again. A worker says where it is after each piece
it stores and again after a reconnection. The head keeps up to sixteen
pieces (half a megabyte) on their way beyond what the worker has said it
has, and sends the files of one job at a time to a machine, the oldest
job first: the connection carries what it carries, and this way the jobs
start one after the other and not all at the end.
The archive is the head's to keep until the job is over; if it can no
longer be read there, the job has failed. A job that is cancelled while
its files arrive never starts, and reports that. A worker whose *machine*
restarted while an archive was arriving throws away what it has of it and
asks from the start, since the end of a file that was being written when
a machine went down may not be what was sent.

**A job is only ever started on the head's word:** when it is given, or
when the last of its files arrives. An agent that starts and finds a job
that was taken and not started, with nothing missing — the agent before
it stopped in between — does not start it, however long ago that was. It
hands it back.

**A job that certainly never ran is handed back, not failed.** A worker
that cannot take a job for a reason that is not the job's own — its disk
is full, it cannot start a supervisor, or the case above — answers with a
`JobResult` that says `refused`, and why. The head puts the job back into
the queue, under a new id. It gives *that job* to *that machine* again
only after 10 s, then 20 s, and so on up to 5 minutes. One job handed
back may be that job's doing; when a second one comes back too, the
machine is given nothing at all for 10 s, 20 s, and so on, and then one
job, as a trial: if that one starts, the machine is as good as any other
again. A broken machine that is always free, because it hands everything
back, would otherwise draw the whole queue to itself. What a machine is in trouble with is in
`clusterd status`, and why a job waits, in `clusterd jobs`. A job that
only this machine can run waits for it.

**Output is acknowledged by position.** `JobOutputAck` carries how much
of the job's output the head has, and the worker continues from there. In
the usual case that is the end of the piece just sent. After a
reconnection it may be further on (the worker's agent restarted and
starts from zero; the head already has more) or not as far (the head lost
what it had not yet written to disk); either way the next piece starts
exactly where the head's copy ends. A piece that starts beyond that point
is not taken; one that overlaps is taken from that point. So no byte is
stored twice and none is skipped.

**Of a job that writes a great deal, the end is kept.** Up to
`max_output_bytes` (64 MiB) nothing is lost. Beyond, the machine and the
heads keep the last part of it, between half as much and all of that:
what a program says before it dies is at the end. Offsets go on counting
from the first byte the job wrote. A worker whose head has not got as far
as what the worker still has goes on from there, and says so with
`no_earlier`: only then does the head take a piece that does not follow
on from what it has, and it drops what it had, which is no longer of any
use. While a job runs, a worker sends the first `max_output_bytes` as
fast as the network takes them, and after that 1 MiB per second for each
job, so that a job that prints without end does not take the network from
the others; once the job has ended, all that is still kept is sent.

**A few pieces are on their way at once.** A worker does not wait for
the acknowledgement of one piece before it sends the next: it keeps up
to sixteen pieces (half a megabyte) of each stream on their way. Sending
one piece per acknowledgement would make the speed of a transfer one
piece per round trip of the network, which on a slow link is a fraction
of what the link carries; the pieces being small is what keeps
heartbeats moving between them. If the head answers a piece with a
position no further than before — it could not store it — the worker
takes everything from that position as not sent, and sends it again a
quarter of a second later; the acknowledgements of the pieces that were
behind that one say the same and change nothing. A worker hands over at
most a megabyte to be sent in one go, for all its jobs together, and
then listens again, and jobs with much to send take turns.

**The files a job left travel like its output.** For a job that runs in
a directory of its own (`collect`), the worker packs what the job left
there — what is new or changed since the job started, so not the files
that came with it and that it did not touch — into one archive once the
job has ended, and sends it in `JobFiles` pieces under the rules of
`JobOutput`, acknowledged with `JobFilesAck`. If the archive would be
longer than the job was allowed (`max_files_bytes`), none is sent: the
directory is moved aside on the worker, and the result says where it is.
A head that restarted with its machine while an archive was arriving
starts that archive again from nothing, for the reason given for the
worker above; the worker has all of it until the result is acknowledged.

**The result comes last and is durable first.** A worker sends `JobResult`
only once the head has acknowledged all of the job's output and all of
the files it left. The head writes both to disk, gives the archive its
final name, then writes the result to its database, and only then sends
`JobResultAck`; if it cannot (its disk is full), or does not yet have all
that the result speaks of, it answers with a `JobOutputAck` — and a
`JobFilesAck`, for a job that leaves files — saying where it stands, and
the worker goes on from there a moment later. A worker that never hears
the acknowledgement sends the result again after reconnecting; a result
for a job that is already over is acknowledged again, if all of it is there
(below).

**The head believes the list of held jobs.** On every heartbeat:

- A job the head *gave* to the worker on an earlier connection, which the
  worker has not confirmed and does not list, never arrived. Only then is
  it certain that it was never started, and it goes back into the queue.
  (Given on the *current* connection, it may simply not have arrived
  yet.)
- A job the worker had confirmed as running and no longer lists is lost:
  the worker's records are gone. It is recorded as failed, or run again
  (below).
- A job the worker lists that the head does not have on that worker — one
  that was cancelled while the worker was away, or left over from another
  cluster — is answered with `JobCancel`. The worker stops it and reports
  a result, which is acknowledged, and then it is gone.
- A job that was asked to be stopped and is still listed is sent
  `JobCancel` again.

**A machine that stops answering has not been shown to have stopped.**
Its jobs stay as they are until it comes back and says what became of
them. They are not started elsewhere: a job is started twice only if
someone submits it twice — or said, when submitting it, that it may be.

**A lost job is run again only if its owner allowed it** (`clusterd run
--retry N` or `--service`, which never leave the head: workers know
nothing of them; a service is also run again whenever it ends by
itself, as a new run in the same way). A
job is *lost* when it did not end by itself: its result says so (`lost` —
the supervisor was gone, as after a restart of the machine, so that nobody
saw it end; or the machine had run out of memory, and its kernel killed
the job for what others had used), the worker no
longer lists it, or the worker was revoked. Without `--retry` that is a
failure. With it, the head puts the job back into the queue as a new run,
up to N times, **under a new job id**: to machines it is another job, to
people the same one, with the same number. Whatever the machine of the
earlier run still says is then about a job the head does not have on it,
and is handled as the next paragraph says — so the output, files and
result of an earlier run can never be taken for those of a later one. For
a job that may be run again, and only for such a job, a worker that has
had no connection for the job's `move_after` — 30 s unless it was given
another — also counts as having lost it. That is
the one place where the head gives up on a machine without knowing that
it stopped; the job may then run twice, which is what its owner accepted.
A job that someone has asked to stop is never run again.

**A message about a job the head does not have on that worker is taken
off the worker's hands:** `JobStarted` is answered with `JobCancel`,
`JobOutput` and `JobFiles` with an acknowledgement of everything in them,
`JobResult` with `JobResultAck`; `JobInputAck` is not answered, and the
worker's next heartbeat, which lists the job, is answered with
`JobCancel`. A worker cannot affect a job that is not its own, and is
never left holding something the head will not take.

**Unless the head has yet to receive it.** A head that has taken over may know
that a job is over, and how much it wrote and left, and not have all of that:
the standby gets the row at once, and the files as fast as they come. The
worker still has everything, since `JobResultAck` waits for the standby to
have it too. When it sends the `JobResult` again, the head compares what is on
its disk with what its record says. If that is less, and the job was that
worker's, it answers with a `JobOutputAck` and a `JobFilesAck` that say where
it stands, which may be before what the head that is lost had acknowledged; the
worker goes on from there, and sends the result again. For the run before the
present one of a job, of which only the output is kept, the head goes by the
length that the result names. If the worker can no longer read what is asked
for, its result says so, and the record is corrected.

`JobCancel`, `JobInput`, `JobOutputAck`, `JobFilesAck` and `JobResultAck`
are for the head to send; a worker that sends one has its connection
closed, like any other message with no business there.

When a node is revoked, the head sends `JobCancel` for each of its jobs
before it closes the connection — which a machine that is merely being
retired obeys — and records the jobs as failed, or runs them again
elsewhere if they may be, either way.

**An archive is the word of another machine**, and is unpacked as that —
by a worker into a job's directory, by `clusterd fetch` into a directory
of the person who asked. It is a plain `tar` file, of which only regular
files and directories under relative paths that lead nowhere but down are
accepted; an archive that holds anything else — a link of either kind, a
device, a path with `..` or a leading `/` — is refused whole. No file
that exists is written over, and `clusterd fetch` unpacks only into a
directory that does not exist yet or is empty.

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
  asks again an hour later. A head renews its own certificate the same
  way from the CA key it holds, at start-up and while running, and serves
  new connections with it. A standby does so too, and then connects to the
  head in charge again. It never asks that head for one: what a head issues
  on request is a worker's certificate, and the standby would be no head any
  more.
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
`heartbeat_timeout_secs` (default 15 s) of
"now"; past that, `clusterd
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

## Heads

A cluster may have a standby head besides the one in charge (`clusterd
join --standby`). The standby connects to the head in charge like a
worker, runs jobs like one, and keeps a copy of all the head in charge
has; it takes over when the head in charge is lost and a majority of the
cluster's machines agree. All of it is in `wire.proto` from `HeadList` on;
the rules are in `clusterd-core/src/heads.rs` (every node),
`jobs/manager/ha.rs` (the head in charge), `jobs/replica.rs` and
`agent/standby.rs` (the standby).

**Terms.** Who is in charge is counted in terms: 1, 2, 3... A head takes
over by winning the vote of a new term. Every node keeps the highest term
it has seen on disk (`heads.toml`), with its vote in that term and the
latest head list. A head that learns of a later term than its own — from
a `Hello`, from a `HeadListAck`, or from another head it asks — is no
longer in charge, and starts again as the standby.

**The head list** (`HeadList`), which the head in charge sends every node
after `HelloAck` and whenever it changes, and each node acknowledges
(`HeadListAck`) once it has it on disk: the term and a version within
it; the head in charge; every head, with its addresses and whether it is
*eligible* — holds everything the head in charge has written down, and
so may take over; and the *members*, the workers that count. A majority
is of the heads and the members together. A node takes any list of a
term at least its own that is more recent than the one it has; one of an
earlier term it answers with its own term and version 0, which tells the
head that sent it that it is behind; and if it cannot tell what is on its
disk, because that takes nothing, with 0 for both. Of all lists that it was
sent when it connected somewhere, it also keeps the latest in mind, to look for
the head in charge there too: it may have voted since, in a later term, which
nobody has won.

**Who counts** changes one node at a time while there is a standby that may
take over: the head in charge first sends that one the new list
(`ReplicaHeads`), and goes by it, and sends it to the others, once the standby
has acknowledged it. While the head in charge has no such standby, and is not
certain yet that no other head can win a vote, the members and the heads stay
as they are, whoever joins or is shut out. Once it is certain, all that is done
in one new list. The list that says that the standby is lost is the present one,
not the proposed one, with a version later than both.

**Voting.** A worker that has not heard from the head in charge for its
heartbeat timeout looks at the other heads at once, saying `lost_active`
and which heads it would vote for. A standby that has lost the head in
charge too holds on to such workers (for 10 s, and for as long as it stands
for election), answering their heartbeats; one that has not turns them
away, and lets go of those it has once the head in charge is back. If it
will have lost that head within the time between two heartbeats (and 250 ms),
it accepts them and asks them nothing until then: each machine hears from the
head at its own moments, so one loses it a little before another. When it
holds enough of them that, with itself, they make a majority of the members,
it asks for their votes in a term after any that it or they have seen
(`VoteRequest`). A worker
grants it (`Vote`) only once a term, only if it has lost the head in charge
itself, and only to a head that is eligible by the later of two lists: its own,
and the one this head sent it when it connected. It has the vote on
disk before it answers. With a majority, the standby writes down a list of
the new term in which it is in charge and no other head is eligible, and
starts again as the head in charge; the workers that voted connect to it
at once.

**Votes take as long as disks do.** The standby waits for the votes for up to
60 s, as long as a disk may take over one write, and asks whoever comes to it
meanwhile. It gives up sooner if those who are there make no majority any
more, if it learns of a head in that term or a later one, or if the head in
charge is back. (To give up on a slow vote and ask again in the next term
would only have the same machine write once more.)

**A term is named once it is won.** Until then the standby speaks of it only
to those it asks, and writes nothing down. Its own vote is part of the record
that it has won, which is on disk before it is in charge; nobody else could
ask for that vote. (What the head in charge notes for itself after that — that
its standby is lost, that enough workers know — may be on disk later, within
30 s: a head that starts again takes its standby for lost, and asks again.) So if the head in charge is back before that, it finds
its standby in its own term, and stays in charge. The workers that have voted
name the new term to it. It then has the standby acknowledge its list of
heads once more: with that, no vote counts that was given before, and the
workers can be told to forget that term (below).

For the same reason nobody is asked for what would come to nothing. Before
it asks for the votes, the standby asks what they would be (`trial`), and a
worker says no if it has no room to write one down. A standby that has no
room to write down that it won asks nobody.

**Asked first on trial.** Before it asks for votes, a standby asks the
same workers whether they *would* vote for it (`VoteRequest.trial`); they
answer as they would (`Vote.trial`) and write nothing down. Only when a
majority says yes does it ask in earnest. An election that cannot be won
would use up a term, and leave the workers that voted in one that no head
is in charge of.

**A term nobody is in charge of.** It can still come about: a standby
that asked for votes and was itself lost before it had them all; a
machine restored from a backup, or a file put there by hand. A worker
that says it has seen a later term is not believed for that alone — one
machine that is wrong, or that lies, could otherwise stop the cluster as
often as it liked. The head first makes certain that it is in charge, *after*
it was told: its standby answers a question asked from then on, and so
follows it still, or enough members know that no standby may take over.
The question is the head list once more, sent past whatever of the copy is
still on its way, and at most one is unanswered at a time; the answer,
`HeadListAck`, says what the standby has on disk, whether it is in step or
not. That takes a round trip. It then accepts the worker with
`forget_term`, and the worker goes back to the list it has just been sent.
If it is not certain within 1 s, it refuses the worker, which tries
again. And it has the question settled by a vote if all of this holds: it has
been unable to act for 5 s; the standby is not there and about to answer;
and the workers that named a later term in the last 30 s and those that are
connected would, with itself, be a majority. It then stands for election as a
standby does, in a term after those they named, and refuses connections
meanwhile like one, except to vote. It gives nothing up for that: its own term
and list stay as they are until it has won. If it has not within 25 s, or the
other head connects in its term, it is in charge again as it was. (If it
stepped down first, no head might be elected from then on: the two heads do not
vote for each other.) A term
more than 1000 ahead of its own is never believed, and none beyond 2^62
is accepted from anyone or used, so that there is always a next one.

A file `heads.toml` says which cluster it is about, by the fingerprint of
the cluster's certificate authority. A machine that finds one about
another cluster, or one that does not say, ignores it. The file holds two
records, each in a half of its own, that are written over by turns (see
`in_place.rs`). The first line of each is `# record NUMBER of LENGTH bytes,
sha256 SUM`, and what follows is TOML. Of those that are whole, the one with the
higher number counts; so a power cut while one is written leaves the one before
it, and nobody has been told of the one that is lost.

**What the head in charge waits for.** It tells nobody anything that
depends on a change of its record — that a job is accepted, the job
itself to a machine, an order to stop one, the acknowledgement of a
result (with which the machine forgets the job) — before its eligible
standby has acknowledged that change, and for a result, the job's output
and files too. A standby that takes over therefore knows everything that
anybody was told. When its standby is not eligible — gone, or catching up
— the head in charge acts on its own, but only once no other head can win a
vote. That is so once the standby itself has acknowledged a list that says
that it may not take over: with that on its disk it does not stand for
election, whoever would vote for it. Or once enough members have, that no head
could win a vote without one of them: every voter but a majority. That must be
so by each list that another head may go by: the one the standby had; one that
was proposed to it; for a head that has just won a vote, the last list of the
head before it, and the one before that in the same term; and those that it
still had to mind when it was last in charge itself. They are in `heads.toml`
(`witness_lists`) until then. Every 3 s it sends the list again to those that
are connected and have not acknowledged it. From the
loss of an eligible standby until then, everything it would say waits. With only the two
heads, that is nobody, and the standby can never win a vote.

What waits is a message to a machine, and it is sent when the wait is
over, not dropped: a job given to a machine that has since been gone and
come back is sent once, and nothing is counted as lost that has not been
sent. A person who waits gets an answer after 10 s at the latest: that
the job is written down on this head (with its number), but not yet
confirmed by the other machines (`JobInfo.unconfirmed`), and that it
starts once it is.

A standby that has been revoked may not take over from then on, and
another may take its place (`clusterd join --standby` on another machine).
The rule stays: until enough members have a list that says so, or it has said
itself that it knows, the head in charge waits, and so does whoever adds the
other, for up to 10 s.

Whoever is revoked on the head in charge is so for the standby once that has
acknowledged the list of them (`ReplicaRevoked`). `clusterd node revoke` and
`unrevoke` ask whether it has (`ShutOutRequest`, on the control socket), or
whether a standby that was itself revoked cannot take over any more, and say so.

**The copy.** On connecting, the standby says which files it has
(`ReplicaHave`, as many as it takes, the last one `done`). The head in
charge sends a copy of every row of its record between two
`ReplicaSnapshot` (each row's description first, in `ReplicaSpec`), the
head list (`ReplicaHeads`), the list of revoked machines
(`ReplicaRevoked`), and then whatever it has of every file that the
standby lacks or has only part of (`ReplicaFile`). From then on, every
change is sent as it is made, and every piece of a file as it is written.
Rows, forgets, lists are numbered (`seq`), and the standby acknowledges
the highest it has applied and has on disk (`ReplicaAck`). A head list that
it does not take, because it has seen a later term, it does not acknowledge:
it ends the connection, and says which term that was on the next. File pieces
are acknowledged with how much it has of the file (`ReplicaFileAck`),
and the sender goes on from there — the rule of the other streams,
`no_earlier` included, for what a job printed. All rows
of the copy go before any file; of the files, those that were sent with jobs
go first. The others follow a piece at a time, by turns of what a machine waits to
be told that it may forget, what running jobs print, and what was there before
the standby connected; the last of these goes one whole file after the other,
the newest job's first, and of the first two it is a piece of each in turn. Once
the standby has all rows and the files sent with jobs that are not over, the head in charge
makes it eligible. For that it does not wait until nothing is on its way: when
no more than 512 messages are, and no more than half a megabyte of 32 such
files, it begins to hold back what it says until the standby has it, as it will
from then on, and once the standby has all that was sent before, it has all it
needs. What jobs printed and left may follow later.

**What only the standby has.** A head that took over before it had all that
jobs had printed and left gets the rest from the machine that ran the job, as
long as that has not been told to forget it (see "Jobs"). Of jobs that ended
while the head before it was on its own, only that head has it, which comes
back as the standby and says how much it has of each file (`ReplicaHave`). For
a file of a job that is over, and of which it has less, the head in charge
then sends a `ReplicaFileAck` of its own: it has this much. The standby
answers with what follows, up to half a megabyte in pieces (`ReplicaFile`),
or, if there is no more, with a `ReplicaHave` that says so. One file is asked
for at a time, those of the newest jobs first, and again after 30 s if nothing
came of it. (An earlier build, which does not know this, does not answer.) An
archive that does not come whole is not given out as what the job left.

A standby that cannot keep something, because its disk is full, say, ends
the connection: the copy has to be begun anew. On the next one it says what
is in the way (`ReplicaTrouble`, for `clusterd status` on the head in
charge), and which files it has only after a while: 1 s after it last
failed, then 2, 4, 8, and 15 s from then on. Until then it acknowledges
nothing, and is a machine like the others.

512 numbered messages, and half a megabyte of at most 32 files, may be on
their way to the standby at once; it writes down together all that it finds.
A standby that falls more than 50 000 messages behind is let go, and starts
again from a copy.

**Timing.** With the default heartbeat of 1 s and timeout of 15 s: the
head in charge is taken for lost 15 s after it was last heard from, the
vote takes a fraction of a second, and the workers that voted are the
new head's at once — about 15 s in all. A worker that has lost its head
tries again every 2 s: always, in a cluster with several heads; in one
with a single head, for the first 30 s (the default `move_after`, while
its jobs may still be waiting for it), and after that with a backoff of
up to 30 s. A service, or a job with retries left, on a
machine that is not heard from is started elsewhere 30 s after the
machine was last heard from: 15 s for it to be taken for down, 15 s more
in which it may come back and keep its jobs. An eligible standby that
leaves a change unacknowledged for 5 s, and says nothing else meanwhile, is
taken for lost, so that the head in charge waits on it no longer than that.
One that goes on sending heartbeats is slow, not gone — each
acknowledgement waits for its disk, which something else may keep busy —
and is given 15 s. The head in charge counts only the time in which it was
listening: while it waits for its own disk, answers pile up unread. A head
in charge whose standby is not connected asks the other heads every 3 s
which term they are in.
A head that was in charge and has stepped down waits the whole 15 s, as a
standby, before it looks for votes: the head that took over from it may
still be starting.

## Upgrades

`clusterd upgrade`, run on the head in charge from a new version, has the
head send each machine an executable for its kind (heartbeats say which
kind each is, and which build it runs), one machine at a time: the
standby first, then the workers. Over the machine's own connection:

1. The head sends `UpgradeOffer`. The machine opens a file beside its own
   executable — `.clusterd.upgrade` in the same directory, so that it can
   be renamed into place — and answers `UpgradeAck` with offset 0; a
   machine that cannot take it answers `UpgradeDone` with why. Only the
   head in charge is listened to.
2. The head sends `UpgradePiece`s, at most 512 KiB beyond what the
   machine has acknowledged, and the machine acknowledges each one it has
   written: the rule of every stream here. A piece that does not follow
   on from what the machine has is not taken.
3. Once it has all of it, the machine says so (`UpgradeAck` with the
   whole length), then checks it: that its SHA-256 is the one offered,
   and that it runs here — it is started with `internal identify`, and
   must say, within 10 s, that it is clusterd of the version offered,
   for this kind of machine, speaking this protocol. It is then put in
   place of the machine's own executable, which is kept beside it as
   `clusterd.previous`, by a rename: there is a whole executable at that
   path at every moment.
4. The machine answers `UpgradeDone`. If it took the executable, it then
   stops, as if it had been asked to, and starts again from the new one
   in the same process (`exec`, by `clusterd agent run`), its jobs going
   on; it writes down the supervisors it had started, which stay its
   children, for the agent it becomes to collect.

An upgrade is of one connection: if it ends first, the machine forgets
what it had of it. That a machine took the executable shows once it is
back, in its heartbeats, which carry the new build; `UpgradeDone` may be
lost with the connection, as the machine starts again. The head itself
is upgraded last, through its control socket: it checks the new
executable in the same way, puts it in place of its own, answers, and
starts again from it.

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
| `status` | `status` (a list of `NodeStatus`, and with several heads a `HeadsStatus`) | Backs `clusterd status`; a machine that keeps handing jobs back says why (`problem`). Answered from the head's already-accumulated `NodeTable`, no network round trip. A standby answers this and nothing else: every other request is refused with where the head in charge is |
| `submit` | `submit` (the job as recorded) | Backs `clusterd run`, once for each job of an array; `more_to_come` for all but the last, so that the head shares the machines out once, for all of them. The job is in the head's database before the reply is sent, and with a standby head in its database too — or, if that takes longer than 10 s, `unconfirmed` is set |
| `jobs` | one or more `jobs` (each a list of `JobInfo`, `more_to_come` for all but the last) | Backs `clusterd jobs`, `wait` and `fetch`: one job by number, or the jobs that have not ended with the latest that have, or all of them, however many: a list is split into pieces of about 1 MiB |
| `cancel` | `cancel` (the job afterwards, and a sentence on what was done) | Backs `clusterd cancel` |
| `logs` | any number of `logs_chunk`, then one `logs_end` (the job as it then is) | Backs `clusterd logs`. With `follow`, `logs_end` is not sent before the job is over. Each chunk says which run of the job wrote it: when that changes, the job is being run again, and its output starts again; and where in the output it starts, counted from the first byte the job wrote, so that a gap — what is no longer kept — can be shown. A command that has lost the agent asks again with the run and the position it has shown (`seen_run`, `seen`), and is sent what follows. With `previous`, what the run before the present one wrote, which is kept until the next run begins |
| `add_head` | `add_head` (the head list the standby is to start with) | Backs `clusterd join --standby`: makes a machine the standby head |
| `upgrade` | `upgrade` (empty) | Backs `clusterd upgrade`, for one machine: the path of an executable on this machine, which the command has put there, with its version, length and SHA-256, and the machine, by name and by `node_id`: two machines may have the same name. For another machine, the head starts sending it, and `status` follows it (`NodeStatus.upgrade`: sending, checking, restarting or failed, with how much the machine has); for this head, the agent checks the executable, puts it in place of its own, answers, and starts again from it |

Any request may be answered with `error` (a string) instead.

The files that travel with a job do not go through this socket, which is
for requests and not for gigabytes. `clusterd run --copy` writes their
archive into `job-files/incoming/` in the head's data directory and names
it in its `submit` request; the agent gives the file a second name in
the job's own directory (a hard link, so nothing is copied), and the
command removes the first. `clusterd fetch` asks for the job with a
`jobs` request and then unpacks `job-files/<job id>/files.tar` itself.
Both rely on what the socket's permissions already require: that the
command runs as the account the agent runs as, on the same machine.

Each side gives the other 5 s to complete an exchange — 30 s for
anything the head's record of jobs has a part in (`jobs`, `logs`,
`submit`, `cancel`, `add_head`): one thing at a time is done with it, and
a change is answered once it is on disk, which may be busy, and with a
standby head once the standby has it too, and 60 s
for `upgrade`, which for the head itself is answered once the new
executable is checked and in place — except for a `logs` request that
follows a job: a job may print nothing for hours, so the command waits for
as long as the agent keeps the connection open, and the agent stops
sending when the command closes it.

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

## What was planned and turned out otherwise

- The job messages were planned as `JobAssign`, `JobCancel`, `JobStarted`,
  `JobLogChunk` and `JobResult`. They are there, with `JobLogChunk`
  called `JobOutput`, and with two the plan did not have: `JobOutputAck`
  and `JobResultAck`, without which neither side could know what the
  other had really received.
- `NodeJoin`/`NodeJoinAck` were planned for joining a machine. They were
  not needed: a machine is enrolled before it has a certificate to speak
  this protocol with, over SSH (`doc/architecture.md`, "Onboarding").
