#!/bin/bash
# The benchmark's large-k workload: the `heavy` contract (heavy.compact, a real Compact contract,
# all Poseidon, k = 20 as written) at k = 16..20, compiled and called on a LOCAL ledger-9 network,
# its unproven call captured as a "pnp-unproven-tx/1" input.
#
#   bench/inputs/heavy-variant.sh <k>      (16, 17, 18, 19, 20, 22, 23 or 24)
#
# Rows = 206 + 723 x rounds + 518 x paths; the variants keep the contract and change the two
# literals: k=16 80 rounds / 4 paths (60 118 rows), k=17 150 / 4 (110 728), k=18 330 / 8
# (242 940), k=19 650 / 16 (478 444), k=20 1080 / 32 (797 622), k=22 4000 / 32 (2 908 782),
# k=23 8000 / 32 (5 800 782), k=24 16000 / 32 (11 584 782).
#
# Needs a Midnight dApp scenario that deploys and calls this contract and hands each unproven
# transaction to an external prover command (the "pnp-unproven-tx/1" hook): $BENCH_SCENARIO
# names it (a copy is made under $BENCH_WORK/dapps/heavy-k<k>; it must take `--only heavy`,
# `--external-prover-cmd`, `--external-prover-dir`, and read PATHS / ROUNDS from
# src/heavy-model.ts), with Compact 0.36.1 (the `compact` tool) on PATH and a local
# ledger-9 stack up. The external prover proves through $BENCH_PROVER_URL (a proof server;
# the scenario's own pass-through script). $BENCH_SCENARIO_LOCK, if set, is taken around the
# run (one scenario at a time on the network); the compile and the run are one step under the
# machine lock.
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
bench_awake
k="$1"
case "$k" in
  16) R=80;   P=4 ;;
  17) R=150;  P=4 ;;
  18) R=330;  P=8 ;;
  19) R=650;  P=16 ;;
  20) R=1080; P=32 ;;
  # k = 22: 2 908 782 rows; captured, not proved (BENCH_CAPTURE_MAX_K): its prover key is ~3.6 GB
  22) R=4000; P=32; export BENCH_CAPTURE_MAX_K=21 ;;
  # k = 23 and 24, for this library alone on a phone (memory against k): 5 800 782 and
  # 11 584 782 rows, captured likewise; prover keys of ~7.3 and ~14.6 GB
  23) R=8000;  P=32; export BENCH_CAPTURE_MAX_K=21 ;;
  24) R=16000; P=32; export BENCH_CAPTURE_MAX_K=21 ;;
  *) echo "k = 16..20, 22, 23 or 24" >&2; exit 2 ;;
esac
: "${BENCH_SCENARIO:?the dApp scenario directory}" "${BENCH_PROVER_URL:?a proof server for the capture run}"
dir="$BENCH_WORK/dapps/heavy-k$k"
mkdir -p "$dir/contracts/managed" "$dir/logs" "$dir/results"
rm -rf "$dir/src" "$dir/scripts"
for f in package.json package-lock.json tsconfig.json src scripts; do cp -R "$BENCH_SCENARIO/$f" "$dir/"; done
[ -e "$dir/node_modules" ] || ln -s "$BENCH_SCENARIO/node_modules" "$dir/node_modules"
# The scenario imports every contract it knows; only heavy changes, the others are the scenario's own.
for c in "$BENCH_SCENARIO"/contracts/managed/*; do
  [ "$(basename "$c")" = heavy ] || ln -sfn "$c" "$dir/contracts/managed/$(basename "$c")"
done
sed -e "s/Vector<32, PathF>/Vector<$P, PathF>/" -e "s/default<Vector<1080, Field>>/default<Vector<$R, Field>>/" \
  "$BENCH_ROOT/inputs/heavy.compact" > "$dir/heavy.compact.new"
# A contract compiled from the same source is kept (the k = 19 and 20 compiles take minutes).
if ! cmp -s "$dir/heavy.compact.new" "$dir/contracts/heavy.compact" || [ ! -f "$dir/contracts/managed/heavy/keys/heavy.prover" ]; then
  mv "$dir/heavy.compact.new" "$dir/contracts/heavy.compact"
  rm -rf "$dir/contracts/managed/heavy"
  compile=1
else
  rm -f "$dir/heavy.compact.new"
  compile=0
fi
sed -i.bak -e "s/^export const PATHS = .*/export const PATHS = $P;/" -e "s/^export const ROUNDS = .*/export const ROUNDS = $R;/" "$dir/src/heavy-model.ts"
# Alice's paths are 0 and 2..P, Bob's 1 and P+1..2P-1.
sed -i.bak -E "s/\[0, \.\.\.range\(2, [0-9]+\)\]/[0, ...range(2, $((P + 1)))]/; s/\[1, \.\.\.range\([0-9]+, [0-9]+\)\]/[1, ...range($((P + 1)), $((2 * P)))]/" "$dir/src/scenario.ts"
rm -f "$dir"/src/*.bak
grep -q "Vector<$P, PathF>" "$dir/contracts/heavy.compact" && grep -q "Vector<$R, Field>" "$dir/contracts/heavy.compact"
grep -q "PATHS = $P;" "$dir/src/heavy-model.ts" && grep -q "range(2, $((P + 1)))" "$dir/src/scenario.ts"
if [ -n "${BENCH_SCENARIO_LOCK:-}" ]; then
  until mkdir "$BENCH_SCENARIO_LOCK" 2>/dev/null; do sleep 15; done
  trap 'rmdir "$BENCH_SCENARIO_LOCK" 2>/dev/null' EXIT
fi
reqs="$BENCH_WORK/captures/heavy-k$k"
rm -rf "$reqs"
# The compile and the network run are one step under the machine lock.
export dir k R P compile reqs BENCH_SCENARIO_DIR="$dir"
bench_locked "bench heavy k$k" bash -c '
  source "$BENCH_ROOT/lib.sh"
  echo "== heavy k=$k: $R rounds, $P paths; load $(load1)"
  if [ "$compile" = 1 ] && ! (cd "$dir" && node "$dir/scripts/compile.mjs" heavy) > "$dir/logs/compile-heavy.log" 2>&1; then
    # Compact 0.36.1 writes a prover key over 4 GiB (k = 23, 24) and then fails to hash it for
    # its manifest ("invalid foreign-procedure argument" to sha256: a 32-bit length), before it
    # writes the contract code: the code is compiled again without keys and laid beside them,
    m="$dir/contracts/managed/heavy"
    [ "$(stat -f %z "$m/keys/heavy.prover" 2>/dev/null || echo 0)" -gt 4294967295 ] && grep -q "invalid foreign-procedure argument" "$dir/logs/compile-heavy.log" || exit 1
    t=$(mktemp -d "$BENCH_WORK/skipzk.XXXX")
    (cd "$dir" && PATH="$HOME/.local/bin:$PATH" compact compile +0.36.1 --skip-zk contracts/heavy.compact "$t") >> "$dir/logs/compile-heavy.log" 2>&1 || exit 1
    cp -R "$t/contract" "$t/compiler" "$m/" && cp "$t"/zkir/*.zkir "$m/zkir/" && rm -rf "$t"
    # ...and its manifest completed with the keys and the binary IR, which midnight-js checks.
    node "$BENCH_ROOT/inputs/complete-manifest.mjs" "$m" >> "$dir/logs/compile-heavy.log" 2>&1 || exit 1
  fi
  [ -f "$dir/contracts/managed/heavy/keys/heavy.prover" ] || { echo "the compile left no prover key" >&2; exit 1; }
  cd "$dir" && npx tsx src/scenario.ts --only heavy --proof-server "$BENCH_PROVER_URL" --server-log none --label "bench-k$k" \
    --external-prover-cmd "bash $BENCH_ROOT/inputs/capture-prover.sh" --external-prover-dir "$reqs" \
    > "$dir/logs/scenario.log" 2>&1' || echo "the scenario stopped (exit $?): a capture-only call ends it"
grep -E "transactions OK" "$dir/logs/scenario.log" | tail -1
call=$(ls -d "$reqs"/*Alice-003* 2>/dev/null | head -1)
[ -n "$call" ] && [ -f "$call/tx.unproven.bin" ] || { echo "no captured heavy call; see $dir/logs/scenario.log" >&2; exit 1; }
if [ -f "$call/request.json" ]; then
  bash "$BENCH_ROOT/inputs/import-request.sh" "$call" "heavy-k$k"
else
  # The hook wrote the transaction but not its manifest (a key too large for it to hash):
  # the manifest is assembled from the same files.
  address=$(sed -n 's/.*INFO: heavy at \([0-9a-f]*\).*/\1/p' "$dir/logs/scenario.log" | tail -1)
  node "$BENCH_ROOT/inputs/assemble-request.mjs" "$BENCH_WORK/inputs/heavy-k$k" "$call/tx.unproven.bin" \
    "$dir/contracts/managed/heavy" "$address" "$k"
fi
