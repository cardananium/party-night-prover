#!/bin/bash
# One server leg, the step run-servers.sh takes under the machine lock: the quiet gate, a fresh
# server (the container or the shim), <runs> transactions through it one after another, its
# memory sampled, then the server stopped. Lines appended to <out>.
#
#   bench/native/server-leg.sh <out.jsonl> <runs> <mode> <input> <container|shim>
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
out="$1"; runs="$2"; mode="$3"; input="$4"; srv="$5"
IMAGE="${BENCH_CONTAINER_IMAGE:-midnightntwrk/proof-server:9.0.2}"
SHIM="$BENCH_WORK/target/release/pnp-proof-server"
PP="${MIDNIGHT_PP:-$HOME/.cache/midnight/zk-params}"
req="$BENCH_WORK/inputs/$input/request.json"
mkdir -p "$BENCH_WORK/samples"
freeport() { node -e 'const s=require("net").createServer();s.listen(0,"127.0.0.1",()=>{console.log(s.address().port);s.close()})'; }
now_ms() { perl -MTime::HiRes=time -e 'printf "%d\n", time*1000'; }
gate=$(bench_gate)
port=$(freeport)
samples="$BENCH_WORK/samples/$srv-$input-$(date +%s).tsv"
: > "$samples"
if [ "$srv" = container ]; then
  name="bench-ps-$$"
  docker run -d --name "$name" ${BENCH_CONTAINER_MEMORY:+--memory "$BENCH_CONTAINER_MEMORY" --memory-swap "$BENCH_CONTAINER_MEMORY"} \
    -p "127.0.0.1:$port:6300" -v "$PP:/var/cache/midnight/zk-params:ro" "$IMAGE" midnight-proof-server --no-fetch-params >/dev/null
  ( docker stats --format '{{.MemUsage}}' "$name" 2>/dev/null | while IFS= read -r l; do printf '%s\t%s\n' "$(perl -MTime::HiRes=time -e 'printf "%d\n", time*1000')" "$l"; done >> "$samples" ) &
  sampler=$!
  what="$IMAGE$( [ -n "${BENCH_CONTAINER_MEMORY:-}" ] && echo " --memory $BENCH_CONTAINER_MEMORY")"
else
  "$SHIM" --port "$port" --ledger 9 --prove-tx-zkir3 > "$BENCH_WORK/samples/shim-$port.log" 2>&1 &
  pid=$!
  ( while kill -0 "$pid" 2>/dev/null; do printf '%s\t%s\n' "$(perl -MTime::HiRes=time -e 'printf "%d\n", time*1000')" "$(ps -o rss= -p "$pid" | tr -d ' ')KiB"; sleep 1; done >> "$samples" ) &
  sampler=$!
  what="pnp-proof-server (this tree) --prove-tx-zkir3"
fi
for _ in $(seq 120); do curl -sf "http://127.0.0.1:$port/health" >/dev/null && break; sleep 0.5; done
for ((r = 0; r < runs; r++)); do
  t0=$(now_ms)
  line=$(node "$BENCH_ROOT/native/pass-through.mjs" "$req" --server "http://127.0.0.1:$port" --mode "$mode" --label "$input")
  t1=$(now_ms)
  [ -n "$line" ] || line='{"ok":false,"error":"no output"}'
  node -e '
    const fs = require("fs");
    const [l, srv, what, input, round, gate, samples, t0, t1] = process.argv.slice(1);
    const o = JSON.parse(l);
    const unit = { B: 1, KiB: 1024, KB: 1e3, MiB: 1048576, MB: 1e6, GiB: 1073741824, GB: 1e9 };
    const bytes = (s) => { const m = /([\d.]+)\s*([KMG]i?B|B)/.exec(s); return m ? Number(m[1]) * unit[m[2]] : NaN; };
    const xs = fs.readFileSync(samples, "utf8").trim().split("\n").filter(Boolean).map((x) => x.split("\t")).filter(([t]) => +t >= +t0 - 500 && +t <= +t1 + 1500).map(([, v]) => bytes(v.split("/")[0])).filter(Number.isFinite);
    Object.assign(o, { armName: srv, server_what: what, input, round: +round, warm: +round > 0, gate, peak_mib: xs.length ? Math.max(...xs) / 1048576 : null, mem_samples: xs.length, at: new Date().toISOString() });
    console.log(JSON.stringify(o));' "$line" "$srv" "$what" "$input" "$r" "$gate" "$samples" "$t0" "$t1" | tee -a "$out" | cut -c1-300
done
if [ "$srv" = container ]; then
  peak=$(docker exec "$name" cat /sys/fs/cgroup/memory.peak 2>/dev/null || echo null)
  state=$(docker inspect "$name" --format '{{.State.Status}} oom={{.State.OOMKilled}} exit={{.State.ExitCode}}' 2>/dev/null || echo gone)
  echo "{\"bench\":\"server-leg\",\"armName\":\"container\",\"input\":\"$input\",\"cgroup_memory_peak\":$peak,\"state\":\"$state\",\"container_memory\":\"${BENCH_CONTAINER_MEMORY:-}\"}" | tee -a "$out"
  docker rm -f "$name" >/dev/null 2>&1
else
  kill "$pid" 2>/dev/null
fi
kill "$sampler" 2>/dev/null
