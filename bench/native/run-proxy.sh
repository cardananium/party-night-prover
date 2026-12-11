#!/bin/bash
# This library alone past k = 20: pnp-selfcheck's synthetic circuit (the 0.8 proof line) through
# the paged prover under a memory budget, one proof per fresh process:
#
#   bench/native/run-proxy.sh <out.jsonl> <runs> <budget MiB> <k> [<k> ...]
#
# The key of each k is made once into $BENCH_WORK/proxy-keys (`--write-key`, not timed) and kept;
# the scratch goes to $BENCH_WORK/scratch/proxy, sealed as the hosts run it. Run 0 of each k is
# its warm-up (the key index installed) and is reported as the cold figure. Midnight's prover has
# no such circuit and no budget: there is nothing to put beside these rows but the extrapolation of
# its measured memory (docs/benchmarks.md). The key of a k is one hold of the machine lock, and
# its proofs another (step.sh: the quiet gate, then proxy-leg.sh per proof).
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
bench_awake
out="$1"; runs="$2"; budget="$3"; shift 3
mkdir -p "$(dirname "$out")" "$BENCH_WORK/proxy-keys" "$BENCH_WORK/scratch/proxy"
SC="$BENCH_WORK/target/release/pnp-selfcheck"
for k in "$@"; do
  if [ ! -f "$BENCH_WORK/proxy-keys/selfcheck-k$k.key" ]; then
    bench_locked "bench proxy key k$k" "$SC" --synthetic-k "$k" --write-key --key-dir "$BENCH_WORK/proxy-keys" 2>&1 | tail -1
  fi
  bench_locked "bench proxy k$k" bash "$BENCH_ROOT/step.sh" bash -c '
    out="$1"; runs="$2"; budget="$3"; k="$4"
    for ((r = 0; r < runs; r++)); do bash "$BENCH_ROOT/native/proxy-leg.sh" "$out" "$budget" "$k" "$r"; done' \
    _ "$out" "$runs" "$budget" "$k"
done
