#!/bin/bash
# The whole comparison of docs/benchmarks.md on this machine, leg by leg:
#
#   bench/run-all.sh <results dir> [web] [native] [servers] [constrained] [proxy]   (default: web)
#
# docs/benchmarks.md reports the browser (web) and a phone (bench/android, run inside a device
# session: run-rn.mjs and run-upstream.sh). The native legs (native, servers, constrained,
# proxy) compare the same provers on the Mac itself and are kept for a run that wants them.
#
# Every driver takes the machine lock for one short leg at a time (about ten minutes at most:
# a browser session, a few ABBA rounds of one input, one server's runs, one k's proofs) and
# passes the quiet gate inside it. The inputs must be laid out first (bench/README.md,
# "Inputs"). Raw JSON lines and env.json go to <results dir>; `node bench/report.mjs <results
# dir>` makes the tables (written to tables.md at the end).
set -uo pipefail
source "$(dirname "$0")/lib.sh"
bench_awake
R="$1"; shift
legs=("$@"); [ ${#legs[@]} -eq 0 ] && legs=(web)
mkdir -p "$R"
[ -f "$R/env.json" ] || bash "$BENCH_ROOT/env.sh" > "$R/env.json"
N="$BENCH_ROOT/native"
for leg in "${legs[@]}"; do
  echo "##### $(date '+%F %T') $leg"
  case "$leg" in
    web)         bash "$BENCH_ROOT/web/run-chain.sh" "${BENCH_WEB_PLAN:-$BENCH_ROOT/plans/web.txt}" "$R/web.jsonl" ;;
    native)      bash "$N/run-native.sh" "$R/native.jsonl" 6 fx-shielded-transfer fx-contract-call heavy-k16 heavy-k17 heavy-k18
                 BENCH_ROUNDS_PER_LEG=2 bash "$N/run-native.sh" "$R/native.jsonl" 6 heavy-k19 heavy-k20 ;;
    servers)     bash "$N/run-servers.sh" "$R/servers.jsonl" 6 check-prove fx-shielded-transfer heavy-k17
                 BENCH_SERVERS=shim bash "$N/run-servers.sh" "$R/servers.jsonl" 6 check-prove heavy-k20
                 # the container needs minutes a k = 20 proof: 1 cold and 3 warm runs keep the leg short
                 BENCH_SERVERS=container bash "$N/run-servers.sh" "$R/servers.jsonl" 4 check-prove heavy-k20
                 bash "$N/run-servers.sh" "$R/servers-prove-tx.jsonl" 6 prove-tx fx-shielded-transfer ;;
    # Midnight's container under a 4 GiB cgroup ceiling, as on a machine or VM with 4 GiB to give.
    constrained) BENCH_SERVERS=container BENCH_CONTAINER_MEMORY=4g \
                   bash "$N/run-servers.sh" "$R/servers-4g.jsonl" 2 check-prove heavy-k16 heavy-k17 heavy-k18 heavy-k19 heavy-k20 ;;
    proxy)       bash "$N/run-proxy.sh" "$R/proxy.jsonl" 3 1024 20 22 ;;
    *) echo "unknown leg $leg" >&2; exit 2 ;;
  esac
done
node "$BENCH_ROOT/report.mjs" "$R" > "$R/tables.md"
echo "##### $(date '+%F %T') done: $R/tables.md"
