#!/bin/bash
# One browser session, the step run-chain.sh takes under the machine lock: the quiet gate, then
# run-web.mjs, with a watchdog for a Node that does not exit after its report (Node can hang at
# exit under load once its line is written: it is ended 60 s after the line reached <out>).
#
#   bench/web/web-leg.sh <out.jsonl> <arm> <input> <runs> [<options JSON>|null] [<timeout min>]
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
out="$1"; arm="$2"; input="$3"; runs="$4"; opts="${5:-}"; timeout="${6:-60}"
mkdir -p "$(dirname "$out")" "$BENCH_WORK/logs"
gate=$(bench_gate)
echo "=== $(date '+%F %T') $arm $input x$runs ${opts:-} | $gate"
args=(--arm "$arm" --request "$BENCH_WORK/inputs/$input/request.json" --runs "$runs" --bundle "$BENCH_WORK/bundle/pnp"
      --work "$BENCH_WORK/web" --out "$out" --timeout-min "$timeout")
[ -n "$opts" ] && [ "$opts" != null ] && args+=(--options "$opts")
lines=$(wc -l < "$out" 2>/dev/null || echo 0)
node "$BENCH_ROOT/web/run-web.mjs" "${args[@]}" > "$BENCH_WORK/logs/web-$arm-$input-$(date +%H%M%S).log" 2>&1 &
pid=$!
while kill -0 "$pid" 2>/dev/null; do
  if [ "$(wc -l < "$out" 2>/dev/null || echo 0)" -gt "$lines" ]; then
    for _ in $(seq 60); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
    kill -9 "$pid" 2>/dev/null
    break
  fi
  sleep 2
done
echo "=== $(date '+%F %T') done: $(tail -1 "$out" | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{try{const o=JSON.parse(s);console.log(o.ok?"ok":"FAILED", (o.page?.runs??[]).map(r=>r.ms+(r.ok?"":"!")).join(" "), JSON.stringify(o.memory?.peak??{}), (o.error??"").slice(0,200))}catch{console.log("?")}})') | load $(load1) thermal $(thermal)"
