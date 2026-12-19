# Running clusterd on real machines

The localhost smoke test (`bin/dev-smoke-test.sh`) and the automated tests
prove the logic. Only separate machines prove real TCP, real TLS between
hosts and real resource figures on Linux. This is the procedure, for
Ubuntu Server machines; it is also simply how to set a cluster up.

## 1. Build the executable

This Mac has no cross-compilation toolchain for Linux (`aws-lc`, the
crypto library, needs a C cross-compiler targeting Linux, and matching
the target machines' C library is its own rabbit hole). The reliable path
is to **build natively on one of the Linux machines** — the one that will
be the head is the obvious choice.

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
  installed clusterd 0.1.0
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
architecture — the head's executable does not run there, and `join` says
so. Build clusterd on a machine of that kind and pass it:
`clusterd join <user>@<host> --binary <path>`.

## 4. Look at the cluster

```bash
clusterd status
```

Every machine should be listed as `up`, with live figures. The `CERT`
column is the days left on each machine's certificate; it needs no
attention, every machine renews its own long before it runs out.

## 5. Day to day

- **Logs**, on any machine: `journalctl -t clusterd -f`.
- **Down detection.** Stop a worker's agent (`systemctl --user stop
  clusterd` on it), wait about 15 seconds, and `status` shows it `DOWN`.
  `systemctl --user start clusterd` brings it back.
- **Remove a machine for good**, on the head: `clusterd node revoke
  worker-2`. The head refuses it from then on, closes its connection
  within a few seconds and drops it from `status`. `clusterd node unrevoke`
  lets it back in.
- **Repair a machine** whose certificate ran out because it was switched
  off for more than two months, or that lost its files: `clusterd join`
  it again. It keeps its identity.
- **Upgrade.** Build the new version, then on the head `clusterd service
  install` (run from the new executable) and `clusterd join` each worker
  again. Machines can be upgraded one at a time; they keep working with
  each other meanwhile, unless the release notes say the protocol version
  changed.
- **Stop running clusterd on a machine**: `clusterd service uninstall`
  there. Its data stays in `~/.local/share/clusterd`.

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
- **`join`: "… is a linux aarch64 machine and this head is linux x86_64"**
  — see `--binary` in step 3.
- **`join`: the executable "does not run there as expected"**, with a
  message about `GLIBC` — that machine's C library is older than the one
  the executable was built with. Build on the oldest machine.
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
