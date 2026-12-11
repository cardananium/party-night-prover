#!/bin/bash
# One proof of the synthetic circuit, the step run-proxy.sh takes under the machine lock: the quiet
# gate, then pnp-selfcheck in a fresh process, its PNP_RUN record appended to <out>.
#
#   bench/native/proxy-leg.sh <out.jsonl> <budget MiB> <k> <round>
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
out="$1"; budget="$2"; k="$3"; r="$4"
SC="$BENCH_WORK/target/release/pnp-selfcheck"
gate=$(bench_gate)
line=$("$SC" --synthetic-k "$k" --paged --sealed --budget-mib "$budget" --key-dir "$BENCH_WORK/proxy-keys" \
  --scratch-dir "$BENCH_WORK/scratch/proxy" --json 2>/dev/null | sed -n 's/^PNP_RUN //p' | tail -1)
after="load=$(load1) thermal=$(thermal)"
[ -n "$line" ] || line='{"ok":false,"error":"no PNP_RUN line"}'
node -e 'const [l, k, round, gate, after] = process.argv.slice(1); const o = JSON.parse(l); Object.assign(o, { bench: "proxy", input: `proxy-k${k}`, armName: "ours-selfcheck", round: +round, warm: +round > 0, gate, after, at: new Date().toISOString() }); console.log(JSON.stringify(o));' \
  "$line" "$k" "$r" "$gate" "$after" | tee -a "$out" | cut -c1-300
