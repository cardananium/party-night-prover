#!/bin/bash
# In-process provers on this machine, one transaction per fresh process:
#
#   bench/native/run-native.sh <out.jsonl> <rounds> <input> [<input> ...]
#
# Each input is a name under $BENCH_WORK/inputs (a "pnp-unproven-tx/1" directory). Arms
# ($BENCH_ARMS, default all four):
#   midnight    bench/upstream's upstream-prove: midnight-ledger-v9 1.0.2's Transaction::prove with
#               the in-process provider proof-server 9.0.2 runs, unpatched crates, all cores
#   ours-cpu    pnp-ffi's bench_tx through the C ABI: CPU, the device's own memory budget (memory 0)
#   ours-1g     the same under a 1 GiB memory budget (PnpTxConfig.memory_bytes = 1 GiB)
#   ours-gpu    the same with pnp_gpu_auto(1, ...) first: the GPU where it wins the probe
# A round runs every arm once, in ABBA order (odd rounds reversed). Round 0 is the warm-up
# (the page cache, a supplied key's index installed into the arm's scratch dir); the report
# marks it and leaves it out of the warm statistics. Every BENCH_ROUNDS_PER_LEG rounds of an
# input (default: all of them) are one leg under the machine lock (step.sh: the quiet gate,
# then native-input.sh), so the arms of a round run back to back and a hold stays short; each
# run's JSON line gets the load it started with and the round.
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
bench_awake
out="$1"; rounds="$2"; shift 2
mkdir -p "$(dirname "$out")" "$BENCH_WORK/scratch"
for input in "$@"; do
  [ -f "$BENCH_WORK/inputs/$input/request.json" ] || { echo "no input $input" >&2; exit 2; }
done
per="${BENCH_ROUNDS_PER_LEG:-$rounds}"
for input in "$@"; do
  for ((from = 0; from < rounds; from += per)); do
    to=$((from + per < rounds ? from + per : rounds))
    bench_locked "bench native $input r$from-$((to - 1))" bash "$BENCH_ROOT/step.sh" \
      bash "$BENCH_ROOT/native/native-input.sh" "$out" "$from" "$to" "$input"
  done
done
