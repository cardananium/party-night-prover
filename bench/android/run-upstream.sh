#!/bin/bash
# Midnight's prover on the phone: bench/upstream built for aarch64-linux-android (bench/build.sh
# upstream-android), run as a command-line binary under adb, one transaction per process:
#
#   bench/android/run-upstream.sh <out.jsonl> <runs> <input> [<input> ...]
#
# Pushes the binary, each input's request directory (the transaction and the dApp's key files)
# and the SRS of its k (MIDNIGHT_PP on the phone) to /data/local/tmp/bench-vs-midnight, then runs the
# binary <runs> times per input. Its JSON line has the wall, the CPU time and VmHWM, the
# process's peak resident size, and its ledger check (the proven transaction pulled back and
# read by bench/android/ledger-check.mjs); the exit status of a process the kernel killed is 137. A
# process started by adb's shell runs with oom_score_adj -1000, so Android's low-memory killer
# leaves it alone where it would end an app: only the kernel's own out-of-memory killer or a
# failed allocation stops it. That is more room than an app gets, and docs/benchmarks.md says
# so beside its rows. ANDROID_SERIAL picks the device.
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
out="$1"; runs="$2"; shift 2
ADB="${ADB:-${ANDROID_HOME:-$HOME/Library/Android/sdk}/platform-tools/adb}"
BIN="$BENCH_WORK/target-upstream-android/aarch64-linux-android/release/upstream-prove"
PP="${MIDNIGHT_PP:-$HOME/.cache/midnight/zk-params}"
D=/data/local/tmp/bench-vs-midnight
mkdir -p "$(dirname "$out")"
"$ADB" shell mkdir -p "$D/pp" "$D/in" >/dev/null
"$ADB" push "$BIN" "$D/upstream-prove" >/dev/null && "$ADB" shell chmod 755 "$D/upstream-prove"
model=$("$ADB" shell getprop ro.product.model | tr -d '\r'); android=$("$ADB" shell getprop ro.build.version.release | tr -d '\r')
memtotal=$("$ADB" shell cat /proc/meminfo | awk '/MemTotal/{print $2}' | tr -d '\r')
for input in "$@"; do
  src="$BENCH_WORK/inputs/$input"
  k=$(node -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).calls?.[0]?.k ?? "")' "$src/request.json")
  t=$(date +%s)
  "$ADB" shell rm -rf "$D/in/$input" >/dev/null
  "$ADB" push "$src" "$D/in/" >/dev/null
  [ -n "$k" ] && "$ADB" push "$PP/bls_midnight_2p$k" "$D/pp/" >/dev/null
  # A transaction of the built-in circuits only (a shielded transfer: no contract call) needs
  # the generation-10 zswap and dust keys and the SRS of k = 13, 14 and 15 from the parameter
  # cache, laid out as the proof server reads them.
  if [ -z "$k" ]; then
    for g in zswap/10 dust/10; do
      "$ADB" shell mkdir -p "$D/pp/$g" >/dev/null
      for f in "$PP/$g"/*.prover "$PP/$g"/*.verifier "$PP/$g"/*.bzkir; do "$ADB" push "$f" "$D/pp/$g/" >/dev/null; done
    done
    for kk in 13 14 15; do "$ADB" push "$PP/bls_midnight_2p$kk" "$D/pp/" >/dev/null; done
    k="13-15"
  fi
  echo "pushed $input (k=$k) in $(( $(date +%s) - t )) s"
  for ((r = 0; r < runs; r++)); do
    before=$("$ADB" shell cat /proc/meminfo | awk '/MemAvailable/{print $2}' | tr -d '\r')
    "$ADB" shell rm -f "$D/proven.bin" >/dev/null
    # The process's memory from outside, once a second (its peak and resident size, in the order
    # /proc/<pid>/status lists them, then the phone's available memory and free swap): a run that
    # takes the phone down leaves its last sample.
    samples=$(mktemp "${TMPDIR:-/tmp}/bench-samples.XXXXXX")
    "$ADB" shell 'while true; do p=$(pidof upstream-prove); if [ -n "$p" ]; then echo "$(date +%s) $(grep -E "^(VmRSS|VmHWM):" /proc/$p/status | tr -s " \t" " " | cut -d" " -f2 | tr "\n" " ")$(grep -E "^(MemAvailable|SwapFree):" /proc/meminfo | tr -s " " | cut -d" " -f2 | tr "\n" " ")"; fi; sleep 1; done' > "$samples" 2>/dev/null &
    sampler=$!
    line=$("$ADB" shell "cd $D && MIDNIGHT_PP=$D/pp ./upstream-prove in/$input/request.json --out $D/proven.bin --label $input; echo EXIT=\$?" 2>&1 | tr -d '\r')
    kill $sampler 2>/dev/null
    rc=$(echo "$line" | sed -n 's/^EXIT=//p' | tail -1)
    # No exit status at all: the adb connection was lost during the run (the phone went offline).
    lost=0; [ -z "$rc" ] && { lost=1; rc=255; }
    json=$(echo "$line" | grep '^{' | tail -1)
    [ -n "$json" ] || json="{\"ok\":false,\"error\":\"no output, exit ${rc:-?}: $(echo "$line" | grep -v '^EXIT=' | tail -3 | tr '"\n' "' " | cut -c1-300)\"}"
    # Every proven transaction is pulled back and read by the ledger's deserializer, as the
    # other arms' are.
    check='{"ledgerCheck":null}'
    if [ "${rc:-0}" = 0 ]; then
      local_bin=$(mktemp "${TMPDIR:-/tmp}/bench-proven.XXXXXX")
      "$ADB" pull "$D/proven.bin" "$local_bin" >/dev/null 2>&1 && check=$(node "$(dirname "$0")/ledger-check.mjs" "$local_bin")
      rm -f "$local_bin"
    fi
    node -e 'const fs = require("fs"); const [l, input, round, rc, model, android, memtotal, before, check, lost, sf] = process.argv.slice(1); const o = JSON.parse(l); const c = JSON.parse(check);
      const xs = fs.readFileSync(sf, "utf8").trim().split("\n").map((s) => s.trim().split(/\s+/).map(Number)).filter((a) => a.length >= 5 && a.every(Number.isFinite));
      const mib = (k) => Math.round(k / 1024);
      const sampled = xs.length ? { n: xs.length, seconds: xs[xs.length - 1][0] - xs[0][0], maxRssMiB: mib(Math.max(...xs.map((a) => a[2]))), lastRssMiB: mib(xs[xs.length - 1][2]), lastHwmMiB: mib(xs[xs.length - 1][1]), lastMemAvailableMiB: mib(xs[xs.length - 1][3]), lastSwapFreeMiB: mib(xs[xs.length - 1][4]) } : null;
      Object.assign(o, { bench: "android-upstream", armName: "midnight-android-cli", input, round: +round, warm: +round > 0, exit: +rc, killed: +rc === 137, lost: lost === "1", ...(lost === "1" ? { ok: false, error: "the adb connection was lost during the run: the phone went offline" } : {}), ledgerCheck: c.ledgerCheck, ...(c.error ? { ledgerCheckError: c.error } : {}), sampled, device: { model, android, memTotalKiB: +memtotal }, memAvailableBeforeKiB: +before, at: new Date().toISOString() });
      if (o.ok && c.ledgerCheck === false) o.ok = false; if (!o.peak_mib && sampled) o.peak_mib = Math.max(sampled.maxRssMiB, sampled.lastHwmMiB); console.log(JSON.stringify(o));' \
      "$json" "$input" "$r" "${rc:-0}" "$model" "$android" "$memtotal" "$before" "$check" "$lost" "$samples" | tee -a "$out" | cut -c1-260
    rm -f "$samples"
    [ "${rc:-0}" = 0 ] || break   # a failure is the measurement; it is not repeated
  done
done
