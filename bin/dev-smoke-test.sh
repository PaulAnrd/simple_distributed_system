#!/usr/bin/env bash
# Local, single-machine smoke test: spins up one head and two workers as
# separate processes on localhost, confirms `clusterd status` shows a live
# combined view, runs a few jobs on them (one of them with files sent along
# and fetched back), then kills a worker and confirms
# it flips to DOWN after the heartbeat timeout, then revokes the other
# worker and confirms it is shut out. Not a substitute for real
# multi-machine validation (see doc/testing-vms.md) — this only proves the
# logic, not real networking/TLS-between-hosts/systemd integration.
#
# Agent logs go to data/smoke-test/<node>.log rather than to this terminal,
# so that the two status tables are easy to read.
#
# Everything here is done by hand, on purpose: explicit data directories,
# certificates copied as files, agents started as plain processes. On real
# machines none of that is needed: `clusterd init` on the head, then
# `clusterd join user@host` for each worker.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA_ROOT="$ROOT_DIR/data/smoke-test"
BIN="$ROOT_DIR/target/debug/clusterd"
HEAD_ADDR="127.0.0.1:17700"

PIDS=()
cleanup() {
  echo "--- cleaning up agent processes ---"
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
}
trap cleanup EXIT

start_agent() {
  "$BIN" --data-dir "$DATA_ROOT/$1" agent run >"$DATA_ROOT/$1.log" 2>&1 &
  PIDS+=($!)
}

echo "--- building ---"
(cd "$ROOT_DIR" && cargo build --quiet)

rm -rf "$DATA_ROOT"
mkdir -p "$DATA_ROOT"

echo "--- init head ---"
"$BIN" --data-dir "$DATA_ROOT/head" init --node-name head-1 --listen "$HEAD_ADDR" --no-service

for w in worker-1 worker-2; do
  echo "--- issuing cert + init config for $w ---"
  "$BIN" --data-dir "$DATA_ROOT/head" cert issue --name "$w" --out "$DATA_ROOT/$w-certs"
  "$BIN" --data-dir "$DATA_ROOT/$w" init --node-name "$w" --role worker --head "$HEAD_ADDR"
  cp "$DATA_ROOT/$w-certs/ca.crt" "$DATA_ROOT/$w-certs/node.crt" "$DATA_ROOT/$w-certs/node.key" "$DATA_ROOT/$w/"
done

echo "--- starting agents ---"
start_agent head
sleep 1
start_agent worker-1
start_agent worker-2
WORKER2_PID=${PIDS[2]}

echo "--- waiting for heartbeats to arrive ---"
sleep 5

echo "--- status (expect head-1, worker-1, worker-2 all up) ---"
"$BIN" --data-dir "$DATA_ROOT/head" status

echo "--- status asked of a worker (expect a pointer to the head, exit code 1) ---"
"$BIN" --data-dir "$DATA_ROOT/worker-1" status || echo "(exit code $?)"

echo "--- a job on worker-1, followed to its end (expect two lines, then 'Job 1 is done.') ---"
"$BIN" --data-dir "$DATA_ROOT/head" run --on worker-1 --follow -- \
  sh -c 'echo "job $CLUSTERD_JOB, running in $(pwd)"; sleep 1; echo finished'

echo "--- four jobs at once, one of which fails (expect them spread over the machines) ---"
for seed in 1 2 3; do
  "$BIN" --data-dir "$DATA_ROOT/head" run -- sh -c "sleep 3; echo result of run $seed"
done
"$BIN" --data-dir "$DATA_ROOT/head" run -- sh -c "echo about to fail; exit 3"
sleep 1
"$BIN" --data-dir "$DATA_ROOT/head" jobs

echo "--- a job that is cancelled (expect 'cancelled' below) ---"
"$BIN" --data-dir "$DATA_ROOT/head" run -- sleep 300
"$BIN" --data-dir "$DATA_ROOT/head" cancel 6
sleep 4

echo "--- jobs (expect 1 to 4 done, 5 failed with exit code 3, 6 cancelled) ---"
"$BIN" --data-dir "$DATA_ROOT/head" jobs
if [ "$("$BIN" --data-dir "$DATA_ROOT/head" logs 3)" != "result of run 2" ]; then
  echo "FAILED: job 3 did not print what it should have"
  exit 1
fi
echo "--- everything about job 5 ---"
"$BIN" --data-dir "$DATA_ROOT/head" jobs 5

echo "--- a job that is sent files and leaves one (expect 'Job 7 left files', then the doubled numbers) ---"
SEND="$DATA_ROOT/to-send"
mkdir -p "$SEND/data"
printf '1\n2\n3\n' >"$SEND/data/numbers.txt"
printf 'while read n; do echo $((n * 2)); done < data/numbers.txt > doubled.txt\n' >"$SEND/double.sh"
(cd "$SEND" && "$BIN" --data-dir "$DATA_ROOT/head" run --on worker-1 --copy double.sh --copy data --follow -- sh double.sh)
(cd "$DATA_ROOT" && "$BIN" --data-dir "$DATA_ROOT/head" fetch 7)
if [ "$(tr '\n' ' ' <"$DATA_ROOT/job-7/doubled.txt")" != "2 4 6 " ]; then
  echo "FAILED: job 7 did not leave what it should have"
  exit 1
fi
cat "$DATA_ROOT/job-7/doubled.txt"

echo "--- three jobs submitted as one, and waited for (expect jobs 8 to 10 done) ---"
"$BIN" --data-dir "$DATA_ROOT/head" run --array 1-3 -- sh -c 'echo "this is number {}"'
"$BIN" --data-dir "$DATA_ROOT/head" wait 8-10

echo "--- killing worker-2, waiting past the 15s heartbeat timeout ---"
kill "$WORKER2_PID"
sleep 17

echo "--- status (expect worker-2 DOWN, others still up) ---"
"$BIN" --data-dir "$DATA_ROOT/head" status

echo "--- revoking worker-1 by name (expect it gone from the status within a few seconds) ---"
"$BIN" --data-dir "$DATA_ROOT/head" node revoke worker-1 --note "smoke test"
sleep 5
"$BIN" --data-dir "$DATA_ROOT/head" status --ids
if "$BIN" --data-dir "$DATA_ROOT/head" status | grep -q '^worker-1 '; then
  echo "FAILED: worker-1 is still listed after being revoked"
  exit 1
fi
echo "--- worker-1's log (expect the head's refusal, with the reason) ---"
grep -i 'revoked' "$DATA_ROOT/worker-1.log" | tail -1 | cut -c1-200

echo "--- stopping the head; expect its control socket to be removed ---"
kill "${PIDS[0]}"
sleep 1
if [ -e "$DATA_ROOT/head/clusterd.sock" ]; then
  echo "FAILED: $DATA_ROOT/head/clusterd.sock is still there"
  exit 1
fi
echo "control socket removed"

echo "--- smoke test complete ---"
