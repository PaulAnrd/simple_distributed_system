# clusterd

clusterd pools a handful of modest Linux machines so that independent
simulation runs can be submitted from one place and placed on whichever
machine has free capacity, and so that their disks can later be combined
into redundant shared storage.

**What exists today: the pool, and jobs on it** (Phases 1 to 3). Every
machine runs the same agent, which `clusterd join` puts there; workers
report their CPU, memory and disk to a head over mutual TLS; `clusterd
status` on the head shows which machines are up; and `clusterd run` gives
a command to a machine that has room for it, holds it to the memory and
processors it asked for, and brings back what it prints — and, when asked,
takes the job's files to that machine and brings back the files it leaves.
Pooled storage (Phase 4) is planned and not built, so data too large to
send with each job must already be on the machines. A single run is, by
design, limited to the CPU and memory of the one machine it runs on.

```
$ clusterd status
NAME       UP     CPUS  CPU FREE  MEM TOTAL   MEM FREE  DISK FREE  JOBS VERSION       CERT  LAST SEEN
head-1     up        4     99.8%      3.9GB      3.6GB     45.2GB     0 0.2.0          89d     0s ago
worker-1   up       10     41.4%     16.0GB      9.1GB     82.1GB     2 0.2.0          89d     2s ago
worker-2   DOWN      4     97.0%      3.9GB      3.5GB     12.0GB     0 0.2.0          61d    19s ago

$ clusterd jobs
  JOB  STATE      MACHINE   CPUS       MEM        TIME  COMMAND                           NOTE
   11  done       head-1       1     1.0GB        0:41  ./sim --seed 7
   12  failed     worker-1     1     1.0GB        0:02  ./sim --seed 8                    exit code 2
   13  running    worker-1     4     8.0GB        3:12  ./sim --seed 9 --large
   14  running    worker-1     1     1.0GB        0:05  ./sim --seed 10
   15  queued     -            8    12.0GB           -  ./sim --seed 11 --huge            waiting for memory: what the machines have is promised to other jobs
```

The connection between machines is encrypted with a post-quantum key
exchange and authenticated in both directions with certificates that the
cluster issues, renews and can revoke by itself. None of that needs
configuring.

## Use it

Put the `clusterd` executable on the machine that is to be the head, and
then:

```bash
clusterd init                 # this machine becomes the head
clusterd join ann@worker-1    # once for each other machine
clusterd status

clusterd run -- ./sim --seed 3            # run a command where there is room
clusterd run --cpus 4 --mem 8G -- ./sim   # ...saying what it needs
clusterd jobs                             # what is waiting, running, ended
clusterd logs 2                           # what job 2 printed

clusterd run --copy sim.py --copy data -- python3 sim.py data
                                          # ...taking these files along
clusterd fetch 3                          # what job 3 left, into ./job-3
clusterd run --array 1-20 --collect -- ./sim --seed {}
                                          # twenty jobs, one for each number
clusterd wait                             # until they have all ended

clusterd run --service -- ./feeder        # keep it running, on any machine
clusterd logs --previous 5                # what its run before printed

clusterd join --standby ann@head-2        # a second head, to take over
```

That is all. `init` creates the cluster and starts the head's agent as a
service. `join` needs nothing on the other machine but an account you can
`ssh` into: it copies clusterd there, gives the machine its certificate,
and starts its agent as a service. Neither needs root.

`run` queues a command and gives it to a machine with the processors and
memory it asks for (one processor and 1 GiB unless told otherwise). There
it is held to them — a job that uses more memory than it asked for is
stopped, and told so — and what it prints is kept on the head: all of it
up to 64 MB, and of more, the end. `run --follow` stays, prints the job's
output as it comes and exits with the job's exit code (124 if it ran
into its time limit); `clusterd jobs 2` says everything about job 2,
including how much memory and processor time it really used; `clusterd
cancel 2` stops it. Jobs carry on when an agent is restarted or upgraded,
or when the head is: nothing is lost and nothing is run twice, and a
command that is waiting for a job goes on waiting.

A machine that cannot start jobs — its disk is full, say — does not fail
them: they go to another machine, that one is left alone for a while and
tried again, and `clusterd status` says what is wrong with it.

`run --copy PATH` sends a file or a directory with the job (up to 1 GiB
in all). The job then runs in a new directory of its own that holds them,
on whichever machine it is given to, and when it has ended the files it
made or changed there are brought back to the head; `clusterd fetch 3`
unpacks them into `./job-3`. `--collect` does the same for a job that
needs nothing sent. `--array 1-20` submits one job for each number, with
`{}` in the command replaced by it; `clusterd wait` stays until jobs have
ended and says how each did. `--time-limit 2h` stops a job that runs
longer.

A job whose machine restarts under it, or disappears, has failed, and
says so. With `--retry 2` it is instead run again, up to twice, on
whichever machine then has room. Use that only for a job that does no
harm if it runs twice: a machine that has merely lost its connection for
30 seconds is treated as gone, and may still be running the job
(`--move-after 5m` gives it longer).

A machine that has not been heard from for 15 seconds is shown as down.
The jobs on it that may move wait 15 seconds more, in case it is back,
and then start elsewhere: 30 seconds in all. A machine that is back
within that time keeps its jobs, and nothing moves.

A program that is meant to run until it is stopped — a feeder of market
data, a small server — is a *service*: `clusterd run --service`. It is
started again whenever it ends, after a wait that grows from a second to
a minute if it keeps ending quickly, and on another machine when its own
has not been heard from for 30 seconds (`--move-after 1m` to choose; never,
if `--on` ties it to one), until `clusterd cancel` stops it. It is started
afresh each time, not carried over: what it held in memory is gone, and it has to reconnect to whatever
it reads from. While a machine is only cut off from the head rather than
down, the service may run there and on its new machine at once, until
the machine is back and is told to stop its copy. Wherever it moved,
`clusterd jobs N` says where it runs now; the program itself should
publish to a place that does not depend on the machine it runs on.

The head is the one machine the cluster cannot do without: while it is
gone, jobs already running carry on, but nothing new is started, nothing
that ends is recorded and no `clusterd` command has anywhere to go.
`clusterd join --standby ann@head-2` gives it a *standby*: a second head
that holds a copy of everything the head in charge has — every job, what
each printed, the files sent with it and those it left — kept up to date
as they change, and that runs jobs like any other machine meanwhile. If
the head in charge stops answering for 15 seconds and a majority of the
cluster's machines agree that it is gone, the standby takes over at once:
the workers are its own from then on, the jobs that were
running carry on and report to it, nothing that had been accepted is
lost or run twice, and the services that were on the lost head run again
elsewhere, about 30 seconds after it went. Commands are then typed on
the new head; `clusterd status` on either one says which is in charge, and
on a standby that does not take over, what keeps it from that.
A head whose disk is full, has gone read-only or no longer answers is
replaced as well, though the machine itself is still there.
When the old head comes back, it becomes the standby. If it never does,
give it up with `clusterd node revoke head-1`, and make another machine
the standby with `join --standby`.

A standby takes over only with the votes of a majority of the machines —
the two heads and the workers — because the head in charge may be alive
and merely out of the standby's reach, and two heads in charge would give
out the same jobs twice. For the same reason the head in charge, when its
standby is gone, waits until enough workers know before it acts alone.
That takes at least one worker besides the two heads; with an odd number
of machines in all, any one of them can fail. With only the two heads,
the standby never takes over by itself.

After that there is nothing to look after: agents restart if they stop and
start again at boot, certificates renew themselves, workers reconnect by
themselves. What is left to do by hand:

```bash
clusterd node revoke worker-1     # remove a machine from the cluster for good
clusterd join ann@worker-1        # again: repairs a worker
clusterd join --standby ann@pc-3  # a new standby, once the old is revoked
journalctl -t clusterd -f         # logs, on any machine
```

A new version is put on every machine with one command, run on the head
from the new version — from the release you unpacked:

```bash
./clusterd upgrade                # --dry-run first, to see what it would do
```

It upgrades one machine at a time: the standby head first, then the
workers, then the head itself. Each is sent the new executable over the
cluster's own connections — no SSH — checks that it runs there and speaks
the same protocol, puts it in place of its own, keeping the old one as
`clusterd.previous`, and starts again from it in the same process: its
jobs go on, and none of the machines is away long enough to be taken for
down. It stops at the first machine that does not take it; run again, it
takes up where it stopped. Machines from before `clusterd upgrade` are
brought up to it once with `clusterd join`.

Three things clusterd cannot do for you:

- **A job's program and large data.** `--copy` sends what you name, up
  to 1 GiB, once for each job; there is no shared storage yet. The
  interpreter or libraries a job needs, and data too large to send, must
  already be on the machine that runs it, at the same place on each. A
  job that is sent nothing runs in the directory `clusterd run` was
  typed in, if the machine has it, and what it writes stays on that
  machine. A job gets the environment of that machine's agent, not of
  your shell: pass what it needs with `--env`, or run it through `bash
  -lc '...'`.
- **The head's firewall.** Workers connect to the head on port 7700. If the
  head has a firewall, open that port (on Ubuntu: `sudo ufw allow
  7700/tcp`). `join` tells you when this is what is missing.
- **Another kind of machine, from a build of your own.** `join` copies to
  each machine an executable that runs there: the head's own for a
  machine of the same kind, and for another kind (x86_64 or aarch64
  Linux) the one of a release, which `init` keeps on the head — see
  *Building*. With a head built from source and no release, put an
  executable built for that kind in `~/.local/share/clusterd/bin/`, named
  as a release names it (`clusterd-0.2.0-linux-aarch64`), or pass it with
  `--binary PATH`.

`doc/testing-vms.md` has the same in more detail, and how to set a worker
up by hand instead.

## Try it on one machine

```bash
cargo build
bin/dev-smoke-test.sh
```

The script starts a head and two workers as separate processes on
localhost, prints the status, runs a few jobs on them, stops one worker
and prints the status again once it has been reported down, then shuts
the other worker out with `node revoke`. It takes about a minute.

## Building

```bash
cargo build --release          # the executable is target/release/clusterd
```

Rust 1.89 or newer and a C compiler (for the crypto library, aws-lc);
nothing else has to be installed. Run `cargo` in the project's own folder:
`.cargo/config.toml` there says how SQLite is to be built, and without it a
head whose disk is busy is slower to answer. The target platform is Linux; macOS
works for development. The binary is linked against the system C library,
so build it on a machine whose glibc is no newer than that of the machines
it will run on — in practice, on one of them.

A release is built differently, by `bin/build-release.sh`: executables
for x86_64 and aarch64 Linux machines, linked statically so that each
runs on any distribution of its kind, unpacked as one folder. From that
folder, on the head, `./clusterd init` keeps both, and `clusterd join`
then needs no `--binary` for either kind of machine. The script runs on
Linux or macOS and needs zig (https://ziglang.org) and the two Rust
targets, and says so if they are missing; it builds both executables
from either kind of machine. `.github/workflows/release.yml` runs it for
each version tag and offers the result for download; it has not run yet.
A static executable resolves host names through `/etc/hosts` and DNS
only: give the head by address, or by a DNS name, rather than by a name
that only mDNS knows (`host.local`).

## Repository layout

```
crates/clusterd-proto/   the messages nodes exchange (proto/*.proto) and
                         their framing
crates/clusterd-core/    agent, TLS and certificates, node table, sampling,
                         jobs (src/jobs/), local control socket — as a
                         library
crates/clusterd/         the command-line program
bin/dev-smoke-test.sh    one-machine demonstration
bin/build-release.sh     static executables for x86_64 and aarch64 Linux
.cargo/config.toml       how SQLite is built: to wait for the disk as briefly
                         as is safe
doc/doc.pdf              design, protocol, operations, limitations (doc.tex)
doc/architecture.md      the design in brief
doc/protocol.md          wire-protocol reference
doc/testing-vms.md       deploying on separate machines
website/index.html       the product page, one self-contained file
```

## Checks

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo audit            # cargo install cargo-audit

COURSES=20000 cargo test --release -p clusterd-core --lib whatever_happens -- --nocapture
STORMS=8 cargo test -p clusterd-core --test integration -- --ignored storm --nocapture
```

`.github/workflows/ci.yml` runs these on every push, and the last two once a
week. They take some minutes, and are for any change to how a head takes over or
to what a standby copies. The one plays random courses of events, thousands of
them, with the code that decides who is in charge, and looks after each step
whether two heads could act. In the other, machines are cut off, killed, slow or
full at random while jobs are submitted all the time, and afterwards nothing may
be lost, have run twice, or be out of order.

## Status and limits

This is an early foundation, not a finished or audited system. Without a
standby head, the head is a single point of failure: if it stops, jobs
and services keep running where they are, but nothing new is placed and
nothing is moved until it is back. With one, the cluster survives the
loss of any one machine — not of the head and its standby together, nor
of so many machines that no majority is left, in which case it waits.
Commands are typed on the head in charge; the standby only says where
that is. It runs
commands, takes their files along and brings back what they print and
leave; it does not share storage between machines, give one job several
machines, or know about anything but memory and processors. A job's files
travel over the connection that carries the heartbeats, at the speed of
the network between the two machines, and are sent again for every job
that needs them: fine for megabytes, tedious for gigabytes.
Limits are enforced where the machine's systemd lets a user
limit their own processes, which current Linux distributions do. Each
head holds the cluster's CA key, and whoever controls one can run
commands on every machine. A job runs as the account the agent runs as,
so one that runs on a head can read that key: if you run code you do not
trust, set the heads up with `--no-jobs`. The Limitations section of
`doc/doc.pdf` lists what the current design does not do or does poorly,
and what would address each item.
