#!/bin/bash
# One native run, the step run-native.sh takes under the machine lock: the quiet gate, then
# one transaction in a fresh process of the arm, then its JSON line appended to <out>.
#
#   bench/native/native-leg.sh <out.jsonl> <arm> <input> <round>
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
out="$1"; arm="$2"; input="$3"; r="$4"
UP="$BENCH_WORK/target-upstream/release/upstream-prove"
OURS="$BENCH_WORK/target/release/examples/bench_tx"
req="$BENCH_WORK/inputs/$input/request.json"
gate=$(bench_gate)
case "$arm" in
  midnight) line=$("$UP" "$req" --label "$input") ;;
  ours-cpu) line=$("$OURS" "$req" --gpu cpu --memory-mib 0 --scratch-dir "$BENCH_WORK/scratch/cpu" --label "$input") ;;
  ours-1g)  line=$("$OURS" "$req" --gpu cpu --memory-mib 1024 --scratch-dir "$BENCH_WORK/scratch/1g" --label "$input") ;;
  ours-gpu) line=$("$OURS" "$req" --gpu auto --memory-mib 0 --scratch-dir "$BENCH_WORK/scratch/gpu" --label "$input") ;;
  *) echo "unknown arm $arm" >&2; exit 2 ;;
esac
rc=$?
after="load=$(load1) thermal=$(thermal)"
[ -n "$line" ] || line="{\"ok\":false,\"error\":\"no output, exit $rc\"}"
node -e 'const [l, arm, input, round, gate, after, rc] = process.argv.slice(1); const o = JSON.parse(l); Object.assign(o, { bench: "native", armName: arm, input, round: +round, warm: +round > 0, gate, after, exit: +rc, at: new Date().toISOString() }); console.log(JSON.stringify(o));' \
  "$line" "$arm" "$input" "$r" "$gate" "$after" "$rc" | tee -a "$out" | cut -c1-260
