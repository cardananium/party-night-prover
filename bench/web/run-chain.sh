#!/bin/bash
# A chain of browser sessions from a plan file:
#
#   bench/web/run-chain.sh <plan> <out.jsonl>
#
# The plan has one session per line: `<arm> <input> <runs> [<options JSON>] [<timeout min>]`
# (blank lines and # comments skipped), e.g.
#
#   ours      heavy-k20 6
#   ours      heavy-k20 6 {"gpu":false}
#   midnight  heavy-k20 2 null 90
#   ours-ext  fx-shielded-transfer 6
#
# Inputs are names under $BENCH_WORK/inputs; the bundle is $BENCH_WORK/bundle/pnp.
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
bench_awake
plan="$1"; out="$2"
# Each session is one hold of the machine lock (web-leg.sh: the quiet gate, then the session).
grep -vE '^\s*(#|$)' "$plan" | while read -r arm input runs opts timeout; do
  bench_locked "bench web $arm $input" bash "$BENCH_ROOT/web/web-leg.sh" "$out" "$arm" "$input" "$runs" "${opts:-}" "${timeout:-60}" < /dev/null
done
