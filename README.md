# clusterd

clusterd pools a handful of modest Linux machines so that independent
simulation runs can be submitted from one place and placed on whichever
machine has free capacity, and so that their disks can later be combined
into redundant shared storage.

**What exists today is monitoring (Phase 1) and one-command onboarding
(Phase 3).** Every machine runs the same agent, which `clusterd join` puts
there; workers report their CPU, memory and disk to a head over mutual
TLS, and `clusterd status` on the head shows which machines are up. Job
submission (Phase 2) and pooled storage (Phase 4) are planned and not
built. A single run is, by design, limited to the CPU and memory of the
one machine it runs on.

```
NAME       UP     CPUS  CPU FREE  MEM TOTAL   MEM FREE  DISK FREE  JOBS VERSION       CERT  LAST SEEN
head-1     up        4     99.8%      3.9GB      3.6GB     45.2GB     0 0.1.0          89d     0s ago
worker-1   up       10     41.4%     16.0GB      9.1GB     82.1GB     0 0.1.0          89d     2s ago
worker-2   DOWN      4     97.0%      3.9GB      3.5GB     12.0GB     0 0.1.0          61d    19s ago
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
```

That is all. `init` creates the cluster and starts the head's agent as a
service. `join` needs nothing on the other machine but an account you can
`ssh` into: it copies clusterd there, gives the machine its certificate,
and starts its agent as a service. Neither needs root.

After that there is nothing to look after: agents restart if they stop and
start again at boot, certificates renew themselves, workers reconnect by
themselves. What is left to do by hand:

```bash
clusterd node revoke worker-1     # remove a machine from the cluster for good
clusterd join ann@worker-1        # again: repairs a worker, or brings it up
                                  # to this head's version of clusterd
journalctl -t clusterd -f         # logs, on any machine
```

Two things clusterd cannot do for you:

- **The head's firewall.** Workers connect to the head on port 7700. If the
  head has a firewall, open that port (on Ubuntu: `sudo ufw allow
  7700/tcp`). `join` tells you when this is what is missing.
- **Another kind of machine.** `join` copies the head's own executable,
  which runs on machines like the head. For a worker with another
  processor architecture, build clusterd on a machine like it and pass
  `--binary PATH`.

`doc/testing-vms.md` has the same in more detail, and how to set a worker
up by hand instead.

## Try it on one machine

```bash
cargo build
bin/dev-smoke-test.sh
```

The script starts a head and two workers as separate processes on
localhost, prints the status, stops one worker and prints the status again
once it has been reported down, then shuts the other worker out with
`node revoke`. It takes about three quarters of a minute.

## Building

```bash
cargo build --release          # the executable is target/release/clusterd
```

Rust 1.89 or newer and a C compiler (for the crypto library, aws-lc);
nothing else has to be installed. The target platform is Linux; macOS
works for development. The binary is linked against the system C library,
so build it on a machine whose glibc is no newer than that of the machines
it will run on — in practice, on one of them.

## Repository layout

```
crates/clusterd-proto/   the messages nodes exchange (proto/*.proto) and
                         their framing
crates/clusterd-core/    agent, TLS and certificates, node table, sampling,
                         local control socket — as a library
crates/clusterd/         the command-line program
bin/dev-smoke-test.sh    one-machine demonstration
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
```

`.github/workflows/ci.yml` runs these on every push.

## Status and limits

This is an early foundation, not a finished or audited system. It only
monitors: running jobs on the pool is the next phase. The head is a single
point of failure and holds the cluster's CA key. The
Limitations section of `doc/doc.pdf` lists what the current design does
not do or does poorly, and what would address each item.
