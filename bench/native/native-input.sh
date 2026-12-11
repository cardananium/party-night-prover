#!/bin/bash
# Every arm of one input for rounds <from> .. <to>-1, in ABBA order (odd rounds reversed), one
# fresh process per run (native-leg.sh): one leg of run-native.sh.
#
#   bench/native/native-input.sh <out.jsonl> <from> <to> <input>
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
out="$1"; from="$2"; to="$3"; input="$4"
# shellcheck disable=SC2206 # BENCH_ARMS is a space-separated list
arms=(${BENCH_ARMS:-midnight ours-cpu ours-1g ours-gpu})
for ((r = from; r < to; r++)); do
  order=("${arms[@]}")
  # shellcheck disable=SC2207 # one arm name per line, no spaces in a name
  if (( r % 2 == 1 )); then order=($(printf '%s\n' "${arms[@]}" | tail -r 2>/dev/null || printf '%s\n' "${arms[@]}" | tac)); fi
  for arm in "${order[@]}"; do
    bash "$BENCH_ROOT/native/native-leg.sh" "$out" "$arm" "$input" "$r"
  done
done
