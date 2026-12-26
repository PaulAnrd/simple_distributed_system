# Running clusterd on real machines

The localhost smoke test (`bin/dev-smoke-test.sh`) and the automated tests
prove the logic. Only separate machines prove real TCP, real TLS between
hosts and real resource figures on Linux. This is the procedure, for
Ubuntu Server machines; it is also simply how to set a cluster up.

## 1. Build the executable

With a release of clusterd (see `bin/build-release.sh`), there is nothing
to build: unpack it on the head and run `./clusterd init` from its folder
in step 2. It has executables for x86_64 and aarch64 machines, linked
statically, and `join` copies to each machine the one that runs there.

Without one, the reliable path is to **build natively on one of the
Linux machines** — the one that will be the head is the obvious choice. A
Mac has no cross-compilation toolchain for Linux (`aws-lc`, the crypto
library, needs a C cross-compiler targeting Linux, and matching the target
machines' C library is its own rabbit hole).

Copy the source there, from the repository's root on the Mac:

```bash
rsync -avz --exclude target --exclude data --exclude log --exclude .git \
  ./ <user>@<head>:~/clusterd-src/
```

On that machine, install Rust (1.89 or newer; the `rustc` packaged by
Ubuntu 24.04 is too old) and build:

```bash
sudo apt update && sudo apt install -y build-essential   # skip if `gcc --version` works
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
cd ~/clusterd-src && cargo build --release
```

`target/release/clusterd` is the one file everything else needs. Nothing
has to be built or installed on the other machines.

## 2. Create the cluster

On the head:

```bash
~/clusterd-src/target/release/clusterd init
```

This creates the cluster (its CA and the head's certificate), installs
clusterd as `~/.local/bin/clusterd`, and starts the head's agent as a
service that restarts by itself and starts at boot. It needs no root. The
head is named after the machine and listens on port 7700; `--node-name`
and `--listen` change that.

If the head has a firewall, let the workers in:

```bash
sudo ufw allow 7700/tcp
```

From here on the command is just `clusterd` (log in again if your shell
does not find it yet: `~/.local/bin` joins the `PATH` at login).

## 3. Add each machine

Still on the head, once per machine:

```bash
clusterd join <user>@<worker-1>
clusterd join <user>@<worker-2>
```

`join` works over your own `ssh` — whatever lets you log in to that
machine works here, and you are asked for a password at most once. It
copies clusterd there, gives the machine its certificate, starts its agent
as a service, and waits until the machine shows up:

```
Joining ann@worker-1 to this cluster.
  ann@worker-1 is a linux x86_64 machine; it will be 'worker-1' and reach this head at 192.168.1.10:7700
  installed clusterd 0.2.0
  enrolled as node 01a2...; its certificate is valid until 2027-03-19 and renews by itself
  The agent is running as a service (clusterd.service), from /home/ann/.local/bin/clusterd.
  It restarts by itself and starts when this machine boots.
  Logs: journalctl -t clusterd -f

'worker-1' has joined: 2 of 2 machines are up. See `clusterd status`.
```

The machine is named after its host name (`--node-name` to choose), and
told to reach the head at the address its SSH connection came from
(`--head-addr HOST:PORT` to choose, for a head with several addresses).

If the machine is of another kind than the head — another processor
architecture — the head's executable does not run there. `join` then
copies the one for that kind that it keeps in
`~/.local/share/clusterd/bin/` (`init` keeps there those of the release
it was run from) or finds beside its own executable. If there is none,
it says so: build clusterd on a machine of that kind and put it there
under the name `join` gives, or pass it:
`clusterd join <user>@<host> --binary <path>` (a file, or a folder with
the executables of a release in it).

## 4. Look at the cluster

```bash
clusterd status
```

Every machine should be listed as `up`, with live figures. The `CERT`
column is the days left on each machine's certificate; it needs no
attention, every machine renews its own long before it runs out.

## 5. Run something

```bash
clusterd run --follow -- hostname
```

prints the name of whichever machine the job ran on, and exits when the
job does, with its exit code (or 124 if it ran into a `--time-limit`, as
`timeout` does). A real run is the same, with what it needs:

```bash
cd ~/sim
clusterd run --cpus 4 --mem 8G -- ./simulate --seed 3
clusterd jobs               # what is waiting, running, and lately ended
clusterd logs 2             # what job 2 has printed so far (-f to follow)
clusterd jobs 2             # everything about job 2
clusterd cancel 2           # stop it
```

If the machines do not all have the program and its files, send them
along, and get back what the job made:

```bash
clusterd run --copy simulate.py --copy params -- python3 simulate.py params/a.json
clusterd wait 3             # until job 3 has ended; exits with its exit code
clusterd fetch 3            # what it left, into ./job-3

clusterd run --array 1-20 --copy simulate.py -- python3 simulate.py --seed {}
clusterd wait               # until every job has ended
clusterd fetch 4-23         # ./job-4 ... ./job-23
```

What to know:

- **Either a job's files are sent with it, or they must be there.**
  - With `--copy PATH` (as often as needed, 1 GiB in all) the files and
    directories named go with the job. It runs in a new, empty directory
    of its own with each of them in it under its own name — `--copy
    ../shared/params` arrives as `params`; `--copy data/.` puts what is
    in `data` there rather than `data` itself. When the job has ended,
    what it made or changed in that directory is brought back to the
    head, and `clusterd fetch N` unpacks it into `./job-N` (or `--to
    DIR`): its results, not another copy of what you sent. `--collect`
    alone gives a job such a directory with nothing sent. Up to 4 GiB
    come back; if a job leaves more, nothing is brought back, its
    directory is kept on the machine that ran it, and `clusterd jobs N`
    says where. The head keeps what a job left for as long as it
    remembers the job, 30 days. Links and other things that are not files
    or directories are not sent either way, and that is said.
  - Without it, clusterd copies nothing: the job runs in the directory
    you typed `clusterd run` in, if the machine has it — a directory
    under your home directory is looked for under the home directory
    there — and in the home directory if not; with `--dir DIR`, in that
    directory, which must then exist. Keep the directory the same on
    every machine (`rsync`, a checkout of the same repository), or name
    the one machine that has it with `--on NAME`. What such a job writes
    stays on the machine it ran on; only what it prints comes back.
    `clusterd jobs N` says where a job ran.
  - What a job needs installed — Python, libraries, your compiled
    program's shared libraries — is not sent in either case. Data in the
    gigabytes is better kept on the machines than sent with every job.
- **Many runs of one thing.** `--array A-B` submits one job for each
  number; `{}` in the command and in `--env` values is replaced by the
  number, which the job also finds in `CLUSTERD_ARRAY_INDEX`. `clusterd
  wait`, `fetch` and `cancel` take ranges of job numbers, such as
  `4-23`.
- **Its environment is the agent's, not your shell's.** A `PATH` set in
  your `~/.profile` is not there. Give full paths, pass variables with
  `--env NAME=VALUE`, or run the job through a login shell: `clusterd run
  -- bash -lc './simulate --seed 3'`.
- **Say what it needs.** `--cpus` (1 by default) and `--mem` (`1G` by
  default; write sizes like `500M` or `8G`). The head gives a job to a
  machine only if both fit in what it has not promised to other jobs, and
  the machine holds the job to them: a job that uses more memory than it
  asked for is stopped, and `clusterd jobs` says "out of memory". After a
  run, `clusterd jobs N` shows what it really used — ask for that, with
  some margin, next time. Jobs that need little should say so (`--mem
  100M`), or they take a gigabyte each of what the head will promise.
- **How long it may take.** `--time-limit 2h` (or `90s`, `30m`, `1.5d`)
  stops a job that runs longer, the way `cancel` does, and `clusterd jobs`
  says that this is why it failed.
- **Nothing is run twice, unless you say it may be.** If a machine goes
  down with jobs on it, the head leaves them as they are — it cannot tell
  a machine that is cut off from one that is off — and when the machine
  is back its agent reports them as failed: "the machine restarted while
  the job was running". Submit them again. If the machine will not be
  back, `clusterd cancel` them or `clusterd node revoke` it.

  For jobs that do no harm if they run twice — most simulations — `--retry
  N` has the head do that for you: a job that is lost with its machine is
  put back into the queue, up to N times, and runs on whichever machine
  then has room (the same one, if `--on` named it). With `--retry`, a
  machine that has not answered for 30 seconds also counts as lost — 15
  to be taken for down, 15 more in case it is back — although it may only
  be cut off and still running the job: that is the risk you accept by
  asking (`--move-after 5m` gives it longer). `clusterd jobs N` shows which run a job is
  on and what became of the one before, and the job itself finds its run
  in `CLUSTERD_JOB_RUN` (1, 2, ...) — a job that keeps state of its own
  can start over, or carry on, as it sees fit. A job that fails by itself — a
  non-zero exit, more memory than it was given, past its time limit — is
  not run again: it would fail again.
- **Programs that should never stop: `--service`.** A feeder, a small
  server, anything meant to run until it is stopped:

  ```bash
  clusterd run --service --mem 512M --copy feeder.py -- python3 feeder.py
  ```

  It is started again whenever it ends — at once after a run that lasted
  a minute or more, otherwise after 1 s, 2 s, 4 s ... up to a minute, so
  that one that cannot start does not spin — and on another machine when
  its own has not been heard from for 30 seconds (`--move-after 1m` for
  later; 5 s at the soonest, though a machine that only goes silent is
  taken for down after 15 s), until `clusterd cancel N`. With `--on` it stays
  on that machine, and does not move if it is lost. Things to design the
  program for:
  - It is **started afresh**, not carried over. What it had in memory is
    gone; it reconnects to its sources and goes on. `CLUSTERD_JOB_RUN`
    tells it which run it is.
  - **Where it runs changes.** Programs that read from it should not
    depend on its machine: have it publish to something every machine can
    reach (a message broker, a database, a shared directory), or look it
    up with `clusterd jobs N`.
  - **A machine that is cut off, not down, may still be running it** while
    its new copy starts elsewhere — until the machine is back and is told
    to stop its copy. If two copies at once would do harm, the program
    has to guard against it itself (a lock in the database it writes to,
    say).
  - **The head moves it.** While the head is down, services keep running
    where they are; one whose machine also goes down meanwhile is moved
    only once a head is back — or at once, with a standby head (section
    6), which takes over in about 15 seconds.
  - **What it printed before it ended** is kept for one run:
    `clusterd logs --previous N` shows why the last run stopped. Of a run
    that prints more than 64 MiB, the end is kept, 32 MiB of it at least;
    a service whose whole log matters should log elsewhere.

  How long a move takes is `--move-after`, counted from when the head
  last heard from the machine, plus the time the program takes to start:
  about 30 seconds. In a test on two machines, two services were running
  again 30.8 s after the worker they were on froze; a worker cut off for
  20 seconds, and then back, kept both of its services, and nothing moved.

To see the limits and the staying power for yourself:

```bash
# Held to its memory: 200 MB in a shell that was given 64.
clusterd run -f --mem 64M -- sh -c 'x=$(head -c 200000000 /dev/zero | tr "\0" a); echo ${#x}'
#   Job N failed: out of memory: it used more than the 64.0MB it was given. ...

# Still there after its agent is gone: start a long job on a worker...
clusterd run --on worker-1 -- sh -c 'for i in $(seq 60); do echo line $i; sleep 1; done'
# ...restart that worker's agent, or kill it (systemd starts another)...
ssh <user>@<worker-1> systemctl --user restart clusterd
# ...and follow the job to its end: every line, once.
clusterd logs -f N

# Files there and back: a script and its data go to a worker that has
# neither, and what the script writes comes back.
mkdir -p /tmp/try && cd /tmp/try
printf '1\n2\n3\n' > numbers.txt
printf 'while read n; do echo $((n * n)); done < numbers.txt > squares.txt\n' > square.sh
clusterd run --on worker-1 --copy square.sh --copy numbers.txt -f -- sh square.sh
clusterd fetch N && cat job-N/squares.txt

# Run again when its machine is lost: start a job that may be...
clusterd run --on worker-1 --retry 1 -- sh -c 'date; sleep 120; echo done'
# ...restart that machine (or kill the job's supervisor process there)...
# ...and the job is given out again when the machine is back:
clusterd jobs N        #   run        2 of at most 2; ...
                       #   earlier    run 1, on worker-1, was lost: the machine restarted ...

# A service moves: start one, and follow it...
clusterd run --service --move-after 10s -- sh -c 'while :; do echo "$(uname -n) $(date +%T)"; sleep 1; done'
clusterd logs -f N
# ...then, on its machine, stop the agent and the job (as if it died)...
ssh <user>@<that machine> 'systemctl --user stop clusterd "clusterd-job-*.scope"'
# ...and about ten seconds later it prints from another machine.
```

## 6. A standby head

The head is the one machine the cluster cannot do without. Give it a
standby, a second head that keeps a copy of everything and takes over if
the head is lost:

```bash
clusterd join --standby <user>@<head-2>
```

Like `join`, it needs nothing on that machine but an account you can ssh
into. It makes the machine a head of this cluster — a head's
certificate, and a copy of the cluster CA and its key — starts its agent
as a service, and waits until it may take over, which takes a second or two.
If jobs have printed or left a lot by then, that is copied afterwards, in the
background; `clusterd status` says how much is on its way. The standby listens on the head's port: open it
there too if it has a firewall (`sudo ufw allow 7700/tcp`), since the
workers connect to it once it is in charge; `join` says if this head
cannot reach it. `--standby-addr HOST:PORT` gives the address the
others reach it at, if it is not the one ssh used.

Then `clusterd status` on the head shows the heads:

```
Heads: head-1 is in charge (term 1).
       head-2 (192.168.1.21:7700) is the standby, in step: it takes over if this head is lost.
       A takeover needs 2 of the 3 machines; 3 are connected to this head.
```

**How it takes over.** When the head in charge has not been heard from
for 15 seconds, the workers come to the standby, and once a majority of
the machines — the two heads and the workers together — agree that it is
gone, the standby takes over: about 15 seconds after the head went (15.2
and 15.0 s, measured one way and then the other on two machines). The
jobs that were running carry on and report to it; nothing that had been
accepted is lost or run twice; the services that were on the lost head
run again elsewhere about 30 seconds after it went. Type commands
on the new head from then on; on the standby they are turned away with
where the head in charge is. When the old head comes back it becomes the
standby, and catches up. If it was lost before the standby had all that jobs
had printed and left, the new head takes the rest from it then.

**Why a majority.** The standby cannot tell a head that is gone from one
it has only lost sight of, and two heads in charge would give out the
same jobs. So it needs at least one worker besides the two heads, and an
odd number of machines in all is best. With only the two heads, the
standby never takes over by itself.

**What to know.**
- `clusterd status` on the standby says which head is in charge and when
  it was last heard from; and once that head is lost, what keeps this one
  from taking over, if something does. On the head in charge it names the
  workers whose disk is full: such a machine may be unable to vote, for a vote
  is written down before it is given.
- `clusterd upgrade` (section 7) upgrades the standby first and the head
  in charge last, and waits for the standby to be in step again before
  it goes on. An agent that starts again — after an upgrade, or a restart
  under systemd — is away for a fraction of a second, which the standby
  does not take for a loss; anything that keeps the head in charge away
  for more than 15 seconds does hand over to the standby.
- Revoke a machine retired for good (`clusterd node revoke`): until then
  it still counts towards the majority, as a machine that does not
  answer.
- **A standby that is gone for good** is replaced: on the head in charge,
  `clusterd node revoke head-2`, then `clusterd join --standby` with
  another machine. A cluster has one standby at a time, and without the
  first command the second is refused, saying so. The same goes for a head
  that was in charge, was lost, and does not come back. If it does after
  all, it finds out from the others that it is not in charge any more, and
  that it is shut out.
- **`run` or `cancel` notes that "the standby head does not have it yet"**
  when the standby has not acknowledged the change within 10 seconds, or
  is gone and too few workers know that yet. The job is written down and
  has its number, and starts once the head may act again: do not submit
  it a second time.
- Machines joined with a clusterd from before standby heads send a
  heartbeat every 3 s rather than every second; `clusterd join` each
  again, and the head knows of their silence to within a second.

To see a takeover for yourself, with a worker and the standby up:

```bash
# A service on the head in charge, printing the time...
clusterd run --service -- sh -c 'while :; do date +%T; sleep 0.2; done'
# ...then, on the head in charge, freeze its agent (as if the machine hung)...
kill -STOP $(systemctl --user show -p MainPID --value clusterd)
# ...and on the standby, about 15 seconds later:
clusterd status          # Heads: head-2 is in charge (term 2).
clusterd jobs            # the service runs again elsewhere, about 30 s after
# Back on the old head, let it go on: it becomes the standby.
kill -CONT $(systemctl --user show -p MainPID --value clusterd)
```

## 7. Day to day

- **Logs**, on any machine: `journalctl -t clusterd -f`. (An agent started
  by hand with its error output redirected logs there too, not to where that
  goes, unless it is started with `CLUSTERD_LOG=stderr`.) What goes on and
  on, such as a machine that is turned away every second, is logged when it
  begins and then every ten minutes, with how often it has happened since.
- **Down detection.** Stop a worker's agent (`systemctl --user stop
  clusterd` on it), wait about 15 seconds, and `status` shows it `DOWN`.
  `systemctl --user start clusterd` brings it back.
- **Remove a machine for good**, on the head: `clusterd node revoke
  worker-2`. The head refuses it from then on, closes its connection
  within a few seconds and drops it from `status`; the jobs it had are
  recorded as failed — or run again elsewhere, if they were submitted
  with `--retry` — and it is told to stop them. Its agent goes on trying to
  connect until it is stopped there, with `clusterd service uninstall` on
  `worker-2`. `clusterd node unrevoke` lets it back in. With a standby head,
  both are done on the head in charge,
  and end by saying whether that lasts if the other head takes over; if it
  does not yet, run the command again a little later.
- **Repair a machine** whose certificate ran out because it was switched
  off for more than two months, or that lost its files: `clusterd join`
  it again. It keeps its identity.
- **Upgrade.** Unpack the new release on the head (or build it), and run
  `clusterd upgrade` from it, `--dry-run` first to see the plan:

  ```bash
  ./clusterd upgrade --dry-run
  #   Upgrading to clusterd 0.3.0, one machine at a time:
  #     pi-2  standby head  linux-aarch64    build 81c0d2e4a9f1 -> 3f9a01c2b7e4
  #     pi-3  worker        linux-aarch64    build 81c0d2e4a9f1 -> 3f9a01c2b7e4
  #     nuc   this head     linux-x86_64     build 77ab02c1d3e9 -> 5b2c90d1e8f7
  #   Nothing was changed (--dry-run).
  ./clusterd upgrade
  ```

  One machine at a time, standby first and this head last, each is sent
  the executable for its kind over the cluster's connection, checks that
  it runs there and speaks this protocol, keeps the one it replaces as
  `clusterd.previous` beside it, and starts again from the new one in the
  same process. Jobs go on, and so do commands that wait for one
  (`run --follow`, `logs --follow`, `wait`). A machine of
  another kind than the head needs the release's executable for its kind
  (`clusterd-<version>-linux-aarch64`, say) beside the one you run, or in
  the head's `bin/`; the command says which are missing before it
  changes anything. It stops at the first machine that does not take the
  new version, saying why; machines of both versions work together
  meanwhile, and run again, it takes up where it stopped. A machine whose
  new executable would not start: on it, `mv ~/.local/bin/clusterd.previous
  ~/.local/bin/clusterd`, then `systemctl --user restart clusterd`.
  Machines set up with a clusterd from before `clusterd upgrade` are
  brought up to it once with `clusterd join` (and `join --standby`),
  the head with `clusterd service install` run from the new version.
- **Keep a machine in the pool without giving it work** — a head that
  should stay responsive, say, or one that is to run no code you do not
  trust (a job runs as the account of the agent, and on a head that
  account can read the cluster's CA key): `--no-jobs` with `clusterd
  init` or `clusterd join`; later, add `accept_jobs = false` to its
  `~/.local/share/clusterd/config.toml` and restart its agent
  (`systemctl --user restart clusterd`).
- **Stop running clusterd on a machine**: `clusterd service uninstall`
  there. Its data stays in `~/.local/share/clusterd`. Jobs it is running
  are not stopped by this; cancel them on the head first if they should
  be.

## If something goes wrong

`join` and the agents say what is wrong and usually what to do. The common
cases:

- **`join`: "this head cannot be joined at …: handshake not completed"**,
  or a worker's log shows "handshake not completed within 10s" — the
  head's firewall drops the connection. Open the port (step 2); the worker
  then joins by itself, there is no need to `join` it again.
- **`join`: "this head cannot be joined at …: Connection refused"** —
  nothing answers at that address. If the head has several addresses,
  `join` again with `--head-addr HOST:PORT`.
- **`join`: "… is a linux aarch64 machine and this head is linux x86_64 …
  there is no clusterd-0.2.0-linux-aarch64"** — see step 3.
- **`join`: the executable "does not run there as expected"**, with a
  message about `GLIBC` — that machine's C library is older than the one
  the executable was built with. Use a release, whose executables need no
  C library, or build on the oldest machine.
- **`join`: "no agent could be started on it as a service"** — the machine
  has no systemd, or none for your user. It is set up all the same; start
  the agent there yourself with `~/.local/bin/clusterd agent run`.
- **"will not start at boot until someone logs in"** — the machine does not
  let you keep services running while logged out. Once, with root:
  `sudo loginctl enable-linger <user>`.
- **`status`: "is a worker"** — only the head keeps the pool's status; run
  it there.
- **`status`: the agent "is a different version of clusterd"** — the
  executable was replaced while the agent kept running; `clusterd service
  install` restarts it.
- **"head rejected connection: …"** in a worker's log — the head says why:
  a different protocol version (upgrade that worker: `join` it again), a
  name it does not accept, or that the machine has been revoked.
- **"certificate expired"** — the machine was off for too long; `join` it
  again. Also check its clock: a certificate looks expired, or not valid
  yet, to a machine whose date is wrong.
- **A machine keeps disconnecting and the head logs "connected again while
  its earlier connection was still open"** — two machines run with the
  same certificate (a cloned disk). `join` one of them again under another
  name after deleting its `~/.local/share/clusterd`.
- **A job failed: "could not start …: No such file or directory"** — the
  program is not on the machine the job went to, or not at that place.
  The message names the directory it was looked for in. Send it with the
  job (`--copy`), and run it by its name in the job's directory:
  `--copy sim -- ./sim`.
- **`run --copy`: "… is more than the 1.0GB that can be sent with a
  job"** — keep large data on the machines and give the job its path.
- **`fetch`: "… is there already, and is not empty"** — `fetch` never
  writes into a directory that holds something. Name another with `--to`.
- **`fetch`: "the files it left were not brought back: … they are kept on
  the machine that ran it, in …"** — the job left more than 4 GiB, or
  there was no room on that machine to pack what it left. Its directory is
  there, under `kept/` in clusterd's data directory, until you remove it.
- **A job failed in a shell with "command not found"**, though the command
  works when you type it — a job has the agent's environment, not a login
  shell's. See step 5.
- **A job stays `queued`** — `clusterd jobs` says what it is waiting for.
  "Waiting for memory" while machines look idle means their memory is
  promised to other jobs: each is promised 1 GiB unless it says otherwise.
- **A job is `running` on a machine that "is not answering"** — the head
  does not know whether the machine is cut off or off, and leaves the job
  alone. If the machine will not be back, `clusterd cancel` the job. (A
  job submitted with `--retry` is given to another machine after 30
  seconds of this, or after its `--move-after`.)
- **`status`: a machine "could not start the last jobs it was given: …"**
  — the reason follows: most often its disk is full. Its jobs went back
  into the queue and to other machines; it is given one again after 10
  seconds, and less often each time that fails, up to every five minutes.
  Once it starts one, it is given jobs as before: there is nothing to
  reset.
- **A job says "no machine has room for it beside the services that run
  there"** — services never end, so it would wait for ever. Give it less
  (`--cpus`, `--mem`), cancel a service, or join another machine. Other
  jobs go on meanwhile.
- **A job failed: "the machine ran out of memory, and its kernel killed the
  job, which had not used more than it was given"** — something else on that
  machine used up its memory; asking for more with `--mem` does not help.
  Submit it again, with `--retry` to have that done by itself (a `--service`
  is started again anyway). If it happens often, run less beside clusterd
  there, or keep jobs off the machine with `--no-jobs`.
- **`run`, `cancel` and `jobs` take seconds** — the disk of a head is busy,
  usually with what a job there writes: every change waits until both heads
  have it on disk. If it is the standby's, the log of the head in charge
  says "the standby head is slow to note what it is sent". Keep such jobs
  off the heads: `--on` for the job, or `--no-jobs` for the machine.
- **`status` on a head: "Its disk refuses what is to be recorded"**, "… has
  kept it waiting for a minute with one write" or "… does not say how much
  room it has"; or a worker's log says "this head answers nobody for now" —
  that head's disk is full, has gone read-only, or does not answer. The
  standby takes over, usually within 20 seconds, and that head becomes its
  standby. Make room on the disk, or repair it: the head then catches up by
  itself. If it hangs altogether, switch the machine off.
- **`status` says that the head "cannot keep what jobs print and leave" or
  "cannot record anything"; `jobs` says of a job "its output cannot be
  kept"** — the head's disk is full or has gone read-only, and there is no
  standby that could take over. A job that has printed something stays
  `running`, also if it has ended: the machine that ran it has its output and
  goes on trying. Nothing is lost. Make room on that disk, at least 2 MB.
- **`status`: the standby "cannot keep its copy: …"** — the reason follows,
  most often that its disk is full. Until that is put right nobody would take
  over. The standby tries again by itself, every 15 seconds at most.
- **The head in charge is gone, and the standby does not take over** — run
  `clusterd status` on the standby: it says why. It was not in step when the
  head went; or too few of the other machines agree, because they are off or
  cannot reach the standby on its port; or one of them would not vote, with
  what it says, for example that its disk has gone read-only. The standby takes
  over by itself as soon as enough of them agree.
- **`logs` or `fetch` says that something "had not arrived when this head took
  over"** — the job ended just before the head was lost, or while there was no
  standby. It arrives by itself as soon as the machine that ran the job, or the
  head that was in charge before, is connected again; `clusterd status` says how
  many files are still to come. Switch that head on again before you give it up
  with `clusterd node revoke`: what only it has is lost with it.
- **A job is `starting` for a long time** — the files sent with it are on
  their way to its machine, at the speed of the network between the two:
  seconds for a gigabyte on a wired network, minutes over a slow
  wireless one. Copying the same file with `ssh` between the same
  machines takes as long.
- **A job's output comes late, or all at the end** — the program holds it
  back because its output is not a terminal. clusterd already asks Python
  not to; for others, flush after printing or use `stdbuf -oL`.
- **A machine's log says "jobs run without an enforced memory limit on
  this machine"** — its systemd does not let users limit their own
  processes, or it has none. Jobs run there all the same, unlimited.

## Setting a worker up by hand

`join` is a convenience; everything it does can be done by hand, for a
machine the head cannot reach over SSH.

On the head:

```bash
clusterd cert issue --name worker-1 --out ~/worker-1-certs
scp -r ~/worker-1-certs <user>@<worker-1>:~/
```

On the worker, with the `clusterd` executable copied there:

```bash
./clusterd init --role worker --node-name worker-1 --head <head>:7700
cp ~/worker-1-certs/* ~/.local/share/clusterd/
./clusterd service install        # or, in the foreground: ./clusterd agent run
```

Give every machine its own certificate.

All commands take `--data-dir DIR` (or the environment variable
`CLUSTERD_DATA_DIR`) to keep a machine's files somewhere other than
`~/.local/share/clusterd`.
