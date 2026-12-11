#!/bin/bash
# Midnight's proof server (the container) against this library's pnp-proof-server, the same
# requests over HTTP, as a wallet sends them:
#
#   bench/native/run-servers.sh <out.jsonl> <runs> <mode> <input> [<input> ...]
#
# <mode> is check-prove (the wallet's /check + /prove per proof) or prove-tx. Per input, one leg
# per server ($BENCH_SERVERS, default "container shim"; legs alternate their order per input):
#   container  a fresh `docker run` of $BENCH_CONTAINER_IMAGE (default
#              midnightntwrk/proof-server:9.0.2) with the parameter cache mounted read-only,
#              --no-fetch-params, $BENCH_CONTAINER_MEMORY as its --memory if set (a cgroup
#              ceiling); memory from `docker stats` every ~1 s and the cgroup's memory.peak
#              at the end of the leg; its state (OOMKilled, exit code) from `docker inspect`.
#   shim       a fresh pnp-proof-server (this worktree's build) on a free port, its RSS by
#              `ps` every second.
# Each leg sends <runs> transactions one after another; run 0 is the cold one (the server's
# first request: keys and SRS read), the rest warm. One JSON line per run (pass-through.mjs's)
# with the leg's memory samples reduced to the run's peak. Docker's VM (colima / Docker
# Desktop) has its own CPU and memory limits: env.sh records them. Each server's leg is one hold
# of the machine lock (server-leg.sh: the quiet gate, then the leg).
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
bench_awake
out="$1"; runs="$2"; mode="$3"; shift 3
# shellcheck disable=SC2206 # BENCH_SERVERS is a space-separated list
servers=(${BENCH_SERVERS:-container shim})
mkdir -p "$(dirname "$out")" "$BENCH_WORK/samples"
i=0
for input in "$@"; do
  order=("${servers[@]}")
  # shellcheck disable=SC2207 # one server name per line, no spaces in a name
  if (( i % 2 == 1 )); then order=($(printf '%s\n' "${servers[@]}" | tail -r 2>/dev/null || printf '%s\n' "${servers[@]}" | tac)); fi
  i=$((i + 1))
  for srv in "${order[@]}"; do
    bench_locked "bench server $srv $input" bash "$BENCH_ROOT/native/server-leg.sh" "$out" "$runs" "$mode" "$input" "$srv"
  done
done
