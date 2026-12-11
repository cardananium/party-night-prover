#!/usr/bin/env bash
#
# The React Native iOS example, end to end:
# `cd packages/react-native && npm run smoke:ios`.
#
#   0. the box: a licensed Xcode with the iOS SDK (xcodebuild, simctl), pod
#      (brew install cocoapods), node >= 22, the deployed set in the artefact
#      cache (~/.cache/midnight/zk-params; node packages/scripts/sync-artefacts.mjs)
#   1. the package: dist/ (tsc); ios/Pnp.xcframework rebuilt through
#      packages/react-native/ios/build-rust.sh (PNP_BENCH=1: the golden smoke
#      proves an embedded fixture, an entry of pnp_bench.h) when it is missing
#      or does not export pnp_fixture_prove_tx (PNP_IOS_SKIP_RUST=1 never
#      rebuilds)
#   2. the example: npm install (packages/react-native/example/node_modules —
#      the package linked by `file:..`), pod install (autolinking the podspec,
#      the codegen of src/spec into ios/build/generated)
#   3. the fixture server on the Mac (ios-fixture-server.mjs: the twelve files
#      of the deployed set with Range, and POST /report), its address baked
#      into the app by tools/generate.mjs with the fixture and its golden line
#   4. xcodebuild, Release, the simulator: the JS bundled into the app
#      (main.jsbundle) — no Metro at run time; the wall is printed
#   5. the simulator: boot, (uninstall,) install, launch; the app's os_log
#      (subsystem com.facebook.react.log, where a release build's console.log
#      goes) streamed to a file; the app's RSS sampled from outside every
#      250 ms; wait for POST /report. Two launches: `fresh` (the cache empty —
#      Prover.create fetches the set) and `warm` (the cache present — verified
#      in place, nothing transferred)
#   6. the verdict: report.ok and golden.sha256 == goldens/tx.txt in both;
#      the table; exit 0 / 1
#
# Environment:
#   PNP_IOS_SIM="iPhone 17 Pro"     the simulator by name (default: that one, else the newest iPhone; the newest runtime of
#                                   that name; a booted one is reused)
#   PNP_IOS_SIM_UDID=<udid>         … or by UDID (when another session has a
#                                   device of the same name booted)
#   PNP_IOS_RUNS=3                  production proveTransaction runs per launch
#   PNP_IOS_THREADS=0               Prover.create({threads}); 0 = the profile
#   PNP_IOS_TOTAL_MIB=0             Prover.create({totalBytes}); 0 = the device
#   PNP_IOS_LAUNCHES=fresh,warm     which launches (fresh uninstalls first)
#   PNP_IOS_TIMEOUT=900             seconds to wait for each report
#   PNP_IOS_SKIP_RUST=1             never rebuild the xcframework
#   PNP_IOS_SKIP_PODS=1             never run pod install
#   PNP_IOS_SKIP_BUILD=1            reuse the app built last time (the config
#                                   baked into its bundle must still be current:
#                                   the server's port changes, so this is for
#                                   PNP_IOS_PORT=<fixed> runs)
#   PNP_IOS_PORT=0                  the fixture server's port (0 = any free)
#   PNP_IOS_DEBUG=1                 the server logs every request (server.log)
#   PNP_IOS_SHUTDOWN=1              shut the simulator down at the end
#   PNP_IOS_OUT=<dir>               logs and reports (default
#                                   packages/react-native/example/ios/build/smoke)
#   CARGO_TARGET_DIR                for the Rust build
#   PNP_EXAMPLE_DIR=<dir>           the example app (default packages/react-native/example)
#   PNP_EXAMPLE_PROVER=prebuilt     where the prover comes from: `prebuilt`, the
#                                   package's ios/Pnp.xcframework above; `source`, an
#                                   example that installs @cardananium/prover-react-native-src
#                                   (packages/scripts/react-native-src-example.sh --bench),
#                                   whose pod builds the measurement library from the
#                                   package's sources while xcodebuild builds the app
#                                   (PNP_BENCH=1 and PNP_CARGO_TARGET_DIR, when set, are
#                                   passed to it as build settings)
#
# A simulator's numbers are the Mac's: the CPU, the memory (and
# os_proc_available_memory answers 0 there, so `availableMemory()` is 0 and
# the estimate's memory budget is the runtime's assumed one). What a simulator
# run says is that the package compiles, autolinks, codegens and links, that
# the TurboModule answers, and that the bytes are the goldens'. A phone's
# numbers need a signing identity (PNP_IOS_TEAM, below) — not taken here.
#
# A device (PNP_IOS_DEVICE_UDID=<udid from `xcrun devicectl list devices`>,
# PNP_IOS_TEAM=<Apple developer team id>): the same app built for iphoneos
# with automatic signing (-allowProvisioningUpdates: Xcode must hold an
# Apple ID that is in the team; `security find-identity -v -p codesigning`
# must list a certificate afterwards), installed and launched through
# devicectl, the fixture server reached at the Mac's LAN address
# (PNP_IOS_HOST). This path needs a signing identity and has not been exercised.

set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
PKG="$ROOT/packages/react-native"
EXAMPLE="${PNP_EXAMPLE_DIR:-$PKG/example}"
PROVER="${PNP_EXAMPLE_PROVER:-prebuilt}"
case "$PROVER" in prebuilt|source) ;; *) echo "error: PNP_EXAMPLE_PROVER is prebuilt or source" >&2; exit 2 ;; esac
MODULE="@cardananium/prover-react-native"
[ "$PROVER" = source ] && MODULE="@cardananium/prover-react-native-src"
PODSPEC="$PKG/PartyNightProver.podspec"
[ "$PROVER" = source ] && PODSPEC="$EXAMPLE/node_modules/$MODULE/PartyNightProver.podspec"
CONFORMANCE="$ROOT/rust/crates/test/pnp-conformance"
BUNDLE_ID="com.cardananium.example"
SCHEME="PnpExample"
OUT="${PNP_IOS_OUT:-$EXAMPLE/ios/build/smoke}"
RUNS="${PNP_IOS_RUNS:-3}"
THREADS="${PNP_IOS_THREADS:-0}"
TOTAL_MIB="${PNP_IOS_TOTAL_MIB:-0}"
LAUNCHES="${PNP_IOS_LAUNCHES:-fresh,warm}"
TIMEOUT="${PNP_IOS_TIMEOUT:-900}"
PORT="${PNP_IOS_PORT:-0}"
DEVICE_UDID="${PNP_IOS_DEVICE_UDID:-}"
TEAM="${PNP_IOS_TEAM:-}"
HOST_ADDR="${PNP_IOS_HOST:-127.0.0.1}"
DERIVED="${PNP_IOS_DERIVED:-$EXAMPLE/ios/build/DerivedData}"

say() { printf '\n== %s\n' "$*"; }
die() { echo "error: $*" >&2; exit 1; }
stamp() { printf '%s load %s\n' "$(date '+%H:%M:%S')" "$(uptime | sed 's/.*load averages*: //')"; }

mkdir -p "$OUT"
cd "$EXAMPLE"

# ---- 0. the box -----------------------------------------------------------
say "the box"
command -v node >/dev/null || die "node is not on PATH"
NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]')"
[ "$NODE_MAJOR" -ge 22 ] || die "node >= 22 (react-native 0.87's engines); found $(node --version)"
command -v xcodebuild >/dev/null || die "xcodebuild not found: install Xcode and sudo xcode-select -s /Applications/Xcode.app/Contents/Developer"
if ! xcrun --sdk iphonesimulator --show-sdk-version >/dev/null 2>&1; then
    die "xcrun has no iOS SDK: $(xcrun --sdk iphonesimulator --show-sdk-version 2>&1 | head -1) (the Xcode licence: sudo xcodebuild -license accept)"
fi
command -v pod >/dev/null || die "pod not found: brew install cocoapods (no sudo), or gem install --user-install cocoapods and put ~/.gem/ruby/*/bin on PATH"
CACHE="${PNP_ARTEFACT_CACHE:-$HOME/.cache/midnight/zk-params}"
[ -f "$CACHE/zswap/9/spend.prover" ] || die "$CACHE lacks the deployed set: node $ROOT/packages/scripts/sync-artefacts.mjs"
echo "xcodebuild $(xcodebuild -version | tr '\n' ' ')(xcode-select: $(xcode-select -p)); iOS SDK $(xcrun --sdk iphoneos --show-sdk-version 2>/dev/null || echo '?') / simulator $(xcrun --sdk iphonesimulator --show-sdk-version)"
echo "pod $(pod --version) ($(command -v pod)); node $(node --version); npm $(npm --version)"
echo "artefact cache $CACHE"
stamp

# ---- the simulator or the device ------------------------------------------
UDID=""
if [ -n "$DEVICE_UDID" ]; then
    [ -n "$TEAM" ] || die "PNP_IOS_DEVICE_UDID needs PNP_IOS_TEAM (automatic signing)"
    SDK=iphoneos
    DEST="id=$DEVICE_UDID"
    PRODUCTS="Release-iphoneos"
else
    SDK=iphonesimulator
    if [ -n "${PNP_IOS_SIM_UDID:-}" ]; then
        UDID="$PNP_IOS_SIM_UDID"
    else
        # Without PNP_IOS_SIM: iPhone 17 Pro when the machine has it, else the
        # newest iPhone it has (a CI image carries its own set of simulators).
        NAME="${PNP_IOS_SIM:-iPhone 17 Pro}"
        ANY_IPHONE=$([ -z "${PNP_IOS_SIM:-}" ] && echo 1 || echo 0)
        UDID="$(xcrun simctl list devices available -j | node -e '
            let s = ""; process.stdin.on("data", (d) => s += d).on("end", () => {
              const [want, anyIphone] = [process.argv[1], process.argv[2] === "1"];
              const all = [];
              for (const [rt, devs] of Object.entries(JSON.parse(s).devices)) for (const d of devs) if (d.isAvailable !== false) all.push({ rt, ...d });
              const order = (a, b) => (b.state === "Booted") - (a.state === "Booted") || b.rt.localeCompare(a.rt, undefined, { numeric: true }) || b.name.localeCompare(a.name, undefined, { numeric: true });
              let rows = all.filter((d) => d.name === want).sort(order);
              if (!rows.length && anyIphone) rows = all.filter((d) => d.name.startsWith("iPhone")).sort(order);
              if (rows[0]) process.stdout.write(rows[0].udid);
            });' "$NAME" "$ANY_IPHONE")"
        [ -n "$UDID" ] || die "no available simulator named '$NAME' (xcrun simctl list devices available; PNP_IOS_SIM or PNP_IOS_SIM_UDID)"
    fi
    DEST="id=$UDID"
    PRODUCTS="Release-iphonesimulator"
    SIM_LINE="$(xcrun simctl list devices | grep "$UDID" | sed 's/^ *//')"
    SIM_RUNTIME="$(xcrun simctl list devices -j | node -e '
        let s = ""; process.stdin.on("data", (d) => s += d).on("end", () => {
          for (const [rt, devs] of Object.entries(JSON.parse(s).devices)) for (const d of devs) if (d.udid === process.argv[1]) process.stdout.write(rt.replace("com.apple.CoreSimulator.SimRuntime.", ""));
        });' "$UDID")"
    echo "simulator: $SIM_LINE, runtime $SIM_RUNTIME (a SIMULATOR — the Mac's CPU and memory; correctness, not a measurement)"
fi

# ---- 1. the package ---------------------------------------------------------
if [ "$PROVER" = source ]; then
say "the package: $MODULE from its tarball; libpnp.a is built from its sources by the pod (step 4)"
[ -f "node_modules/$MODULE/prover-src/pnp/rust/Cargo.toml" ] || die "$EXAMPLE has no $MODULE installed: packages/scripts/react-native-src-example.sh --out DIR --bench"
[ -d "node_modules/$MODULE/prover-src/pnp/rust/crates/test/pnp-workload" ] || die "$MODULE in $EXAMPLE was packed without --bench; the golden check needs the measurement build"
else
say "the package: dist/ and the xcframework"
if [ ! -d "$ROOT/packages/node_modules/typescript" ]; then
    (cd "$ROOT/packages" && npm install --no-audit --no-fund)
fi
# The package's declarations import core's: core first (as android-example.sh does).
(cd "$ROOT/packages" && npm run --silent build --workspace @cardananium/prover-core)
(cd "$PKG" && npm run --silent build)
XCF="$PKG/ios/Pnp.xcframework"
need_rust=0
for slice in ios-arm64 ios-arm64-simulator; do
    lib="$XCF/$slice/libpnp.a"
    if [ ! -f "$lib" ]; then need_rust=1; echo "$lib: missing"; continue; fi
    if ! grep -q " T _pnp_fixture_prove_tx$" <<< "$(nm -g "$lib" 2>/dev/null || true)"; then need_rust=1; echo "$lib: no _pnp_fixture_prove_tx (not a PNP_BENCH=1 build)"; fi
done
if [ "$need_rust" = "1" ]; then
    [ "${PNP_IOS_SKIP_RUST:-0}" = "1" ] && die "the xcframework is missing or stale and PNP_IOS_SKIP_RUST=1"
    echo "building the xcframework: $PKG/ios/build-rust.sh (CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$ROOT/rust/target})"
    T0=$(date +%s)
    PNP_BENCH=1 "$PKG/ios/build-rust.sh" 2>&1 | tee "$OUT/build-rust.log" | grep -E "^==>|SDK:|Finished|libpnp.a|exports|^ok|error" || true
    echo "xcframework built in $(( $(date +%s) - T0 )) s"
fi
for slice in ios-arm64 ios-arm64-simulator; do
    lib="$XCF/$slice/libpnp.a"
    printf '    %-22s %11d bytes  %s pnp_* exports\n' "$slice" "$(wc -c < "$lib")" "$( (nm -g "$lib" 2>/dev/null || true) | awk '$2 == "T" && $3 ~ /^_pnp_/ {print $3}' | sort -u | grep -c .)"
done
fi
stamp

# ---- 2. the example: node_modules, pods ------------------------------------
say "the example: npm install, pod install"
if [ ! -d node_modules/react-native ] || [ ! -e "node_modules/$MODULE" ]; then
    T0=$(date +%s)
    npm install --no-audit --no-fund 2>&1 | tail -3
    echo "npm install in $(( $(date +%s) - T0 )) s"
else
    echo "node_modules present (react-native $(node -p 'require("react-native/package.json").version'); $MODULE → $(readlink "node_modules/$MODULE" || echo 'its tarball'))"
fi
echo "export NODE_BINARY=$(command -v node)" > ios/.xcode.env.local
if [ "${PNP_IOS_SKIP_PODS:-0}" != "1" ]; then
    if [ ! -f ios/Pods/Manifest.lock ] || ! cmp -s ios/Podfile.lock ios/Pods/Manifest.lock || [ "$PODSPEC" -nt ios/Pods/Manifest.lock ] || [ "$PKG/src/spec/NativePartyNightProver.ts" -nt ios/Pods/Manifest.lock ]; then
        T0=$(date +%s)
        (cd ios && { pod install 2>&1 | tee "$OUT/pod-install.log" | grep -E "Auto-linking|Codegen|Installing PartyNightProver|Installing React-Core |Installing hermes-engine|Pod installation complete|error|\[!\]" || true; })
        echo "pod install in $(( $(date +%s) - T0 )) s"
    else
        echo "pods up to date (Podfile.lock == Pods/Manifest.lock)"
    fi
fi
echo "pods: $(grep -E '^  - (React-Core|hermes-engine|PartyNightProver|ReactCodegen|React-RCTAppDelegate) \(' ios/Podfile.lock | sed 's/^  - //' | tr '\n' ' ')"
GEN="ios/build/generated/ios/ReactCodegen/RNPartyNightProverSpecJSI.h"
[ -f "$GEN" ] && echo "codegen: $GEN ($(wc -l < "$GEN") lines, $(grep -c 'callFromJs\|invokeJavaScript\|bridging::callFromJs' "$GEN") bridged calls)"
stamp

# ---- 3. the fixture server, the generated sources --------------------------
say "the fixture server and the generated sources"
SERVER_LOG="$OUT/server.log"
REPORT="$OUT/report.json"
rm -f "$REPORT"
SERVER_ARGS=(--out "$REPORT" --port "$PORT" --host "$HOST_ADDR" --cache "$CACHE")
[ "${PNP_IOS_DEBUG:-0}" = "1" ] && SERVER_ARGS+=(--debug)
node "$HERE/ios-fixture-server.mjs" "${SERVER_ARGS[@]}" > "$SERVER_LOG" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 50); do grep -q LISTENING "$SERVER_LOG" 2>/dev/null && break; sleep 0.1; done
BASE="$(grep LISTENING "$SERVER_LOG" | awk '{print $2}')"
[ -n "$BASE" ] || { cat "$SERVER_LOG"; die "the fixture server did not start"; }
echo "fixture server $BASE (pid $SERVER_PID), reachable from a simulator as-is"
LOG_PID=""
# shellcheck disable=SC2317  # the EXIT trap below runs it; the script ends in `exit`, which shellcheck reads as nothing following
cleanup() {
    if [ -n "$LOG_PID" ]; then kill "$LOG_PID" 2>/dev/null || true; fi
    kill "$SERVER_PID" 2>/dev/null || true
    if [ -n "$UDID" ]; then
        xcrun simctl terminate "$UDID" "$BUNDLE_ID" >/dev/null 2>&1 || true
        if [ "${PNP_IOS_SHUTDOWN:-0}" = "1" ]; then xcrun simctl shutdown "$UDID" >/dev/null 2>&1 || true; fi
    fi
}
trap cleanup EXIT
GEN_ARGS=(--source "$BASE" --report "$BASE/report" --runs "$RUNS" --threads "$THREADS" --total-bytes "$(( TOTAL_MIB * 1048576 ))"
          --conformance "$CONFORMANCE")
[ -n "$DEVICE_UDID" ] && GEN_ARGS+=(--device)
node --no-warnings tools/generate.mjs "${GEN_ARGS[@]}"

# ---- 4. xcodebuild -----------------------------------------------------------
say "xcodebuild ($SDK, Release, the JS bundled)"
APP="$DERIVED/Build/Products/$PRODUCTS/$SCHEME.app"
if [ "${PNP_IOS_SKIP_BUILD:-0}" = "1" ] && [ -d "$APP" ]; then
    echo "reusing $APP (PNP_IOS_SKIP_BUILD=1)"
else
    XCARGS=(-workspace "ios/$SCHEME.xcworkspace" -scheme "$SCHEME" -configuration Release -sdk "$SDK" -destination "$DEST" -derivedDataPath "$DERIVED" COMPILER_INDEX_STORE_ENABLE=NO ONLY_ACTIVE_ARCH=YES)
    if [ -n "$DEVICE_UDID" ]; then
        XCARGS+=(-allowProvisioningUpdates DEVELOPMENT_TEAM="$TEAM" CODE_SIGN_STYLE=Automatic)
    else
        XCARGS+=(CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO)
    fi
    if [ "$PROVER" = source ]; then
        XCARGS+=(PNP_BENCH=1)
        [ -n "${PNP_CARGO_TARGET_DIR:-}" ] && XCARGS+=(PNP_CARGO_TARGET_DIR="$PNP_CARGO_TARGET_DIR")
    fi
    stamp
    T0=$(date +%s)
    if ! xcodebuild "${XCARGS[@]}" build > "$OUT/xcodebuild.log" 2>&1; then
        grep -n "error:\|Undefined symbol\|ld: " "$OUT/xcodebuild.log" | head -20
        die "xcodebuild failed (exit $?): $OUT/xcodebuild.log"
    fi
    echo "xcodebuild ok in $(( $(date +%s) - T0 )) s ($(grep -c '^CompileC\|^SwiftCompile\|^CompileSwift' "$OUT/xcodebuild.log") compiles; warnings in the package's files: $(grep -c "\(packages/react-native\|prover-react-native-src\)/\(cpp\|ios\)/.*warning:" "$OUT/xcodebuild.log"))"
    stamp
fi
[ -d "$APP" ] || die "$APP missing"
echo "app: $APP ($(wc -c < "$APP/$SCHEME") B binary, $(wc -c < "$APP/main.jsbundle") B main.jsbundle)"

# ---- 5. the launches ---------------------------------------------------------
if [ -n "$DEVICE_UDID" ]; then
    say "the device $DEVICE_UDID (the app's report at $BASE/report; the phone must reach $HOST_ADDR)"
    xcrun devicectl device install app --device "$DEVICE_UDID" "$APP"
    xcrun devicectl device process launch --device "$DEVICE_UDID" --console "$BUNDLE_ID" 2>&1 | tee "$OUT/device-console.log" | grep "PNP-" &
    LOG_PID=$!
    T0=$(date +%s)
    while [ ! -f "$REPORT" ]; do
        [ $(( $(date +%s) - T0 )) -ge "$TIMEOUT" ] && die "no report from the device within $TIMEOUT s"
        sleep 1
    done
    node -e 'const r = require(process.argv[1]); console.log(JSON.stringify(r, null, 1));' "$REPORT"
    exit 0
fi

say "the simulator"
if ! grep -q "$UDID" <<< "$(xcrun simctl list devices booted)"; then
    echo "booting $UDID"
    xcrun simctl boot "$UDID"
    xcrun simctl bootstatus "$UDID" -b >/dev/null 2>&1 || true
fi
FAILED=0
VERDICTS=()
for LAUNCH in $(echo "$LAUNCHES" | tr ',' ' '); do
    say "launch: $LAUNCH ($RUNS production runs)"
    rm -f "$REPORT"
    if [ "$LAUNCH" = "fresh" ]; then
        xcrun simctl uninstall "$UDID" "$BUNDLE_ID" >/dev/null 2>&1 || true
    else
        xcrun simctl terminate "$UDID" "$BUNDLE_ID" >/dev/null 2>&1 || true
    fi
    xcrun simctl install "$UDID" "$APP"
    APP_LOG="$OUT/app-$LAUNCH.log"
    xcrun simctl spawn "$UDID" log stream --level info --style compact --predicate "subsystem == \"com.facebook.react.log\" OR process == \"$SCHEME\"" > "$APP_LOG" 2>&1 &
    LOG_PID=$!
    sleep 1
    stamp
    T0=$(date +%s)
    PID="$(xcrun simctl launch "$UDID" "$BUNDLE_ID" | awk -F': ' '{print $2}')"
    echo "launched pid $PID"
    PEAK=0
    SAMPLES=0
    while [ ! -f "$REPORT" ]; do
        R="$(ps -o rss= -p "$PID" 2>/dev/null | tr -d ' ')"
        if [ -z "$R" ]; then
            echo "the app process is gone before its report — the log's tail:"
            tail -20 "$APP_LOG"
            FAILED=1
            break
        fi
        [ "$R" -gt "$PEAK" ] && PEAK="$R"
        SAMPLES=$(( SAMPLES + 1 ))
        if [ $(( $(date +%s) - T0 )) -ge "$TIMEOUT" ]; then
            echo "no report within $TIMEOUT s — the log's tail:"
            tail -20 "$APP_LOG"
            FAILED=1
            break
        fi
        sleep 0.25
    done
    WALL=$(( $(date +%s) - T0 ))
    sleep 0.5
    kill "$LOG_PID" 2>/dev/null || true
    LOG_PID=""
    xcrun simctl terminate "$UDID" "$BUNDLE_ID" >/dev/null 2>&1 || true
    cp "$APP_LOG" "$OUT/app-$LAUNCH.log" 2>/dev/null || true
    grep -o "PNP-[A-Z-]* .*" "$APP_LOG" | grep -v "^PNP-REPORT" | cut -c1-200
    if [ -f "$REPORT" ]; then
        cp "$REPORT" "$OUT/report-$LAUNCH.json"
        echo "report: $OUT/report-$LAUNCH.json; launch → report $WALL s; the app's peak RSS from outside $(( PEAK / 1024 )) MiB over $SAMPLES samples (a Mac process: the simulator's caveat)"
        # shellcheck disable=SC2016  # the single quotes carry JavaScript, which has no shell expansions in it
        V="$(node -e '
            const r = require(process.argv[1]); const launch = process.argv[2]; const peak = Number(process.argv[3]);
            const ms = r.production.map((p) => p.ms).sort((a, b) => a - b);
            const mean = ms.length ? ms.reduce((a, b) => a + b, 0) / ms.length : NaN;
            const median = ms.length ? (ms.length % 2 ? ms[(ms.length - 1) / 2] : (ms[ms.length / 2 - 1] + ms[ms.length / 2]) / 2) : NaN;
            const g = r.golden || {}; const f = r.fetch || {}; const e = r.estimate || {};
            const ok = r.ok && g.ok;
            console.log(`| ${launch} | ${r.platform.reactNative} / ${r.platform.systemName} ${r.platform.version}${r.platform.simulator ? " (simulator)" : ""} | ${f.files} files ${f.bytes} B ${Math.round(f.ms)} ms native / ${f.wallMs} ms create, ${f.reports} reports | ${r.check ? r.check.proofs + " proofs k " + r.check.kMin + "…" + r.check.kMax + " " + r.check.checkMs + " ms" : "-"} | ${e.concurrency} at once, ${e.threads} threads, peak ${(e.peakBytes / 1048576).toFixed(0)} of ${(e.totalBytes / 1048576).toFixed(0)} MiB, ${e.wallMs} ms [${e.wallMsLo}, ${e.wallMsHi}] | ${g.len} B ${g.ms} ms sha256 ${String(g.sha256).slice(0, 12)}… ${g.ok ? "== golden" : "!= golden " + String(g.expected).slice(0, 12)}; ${g.proofsDone}/${g.proofsTotal} proofs, ${g.progressTicks} ticks, ${g.txProofEvents} TxProof of ${g.events} events | ${ms.length} runs: ${mean.toFixed(0)} / ${median} / ${ms[0]}–${ms[ms.length - 1]} ms, ${r.production.every((p) => p.distinct && p.sameLengthAsGolden) ? "all distinct, all " + g.len + " B" : "NOT distinct"} | availableMemory ${(r.availableMemory.atStart / 1048576).toFixed(1)} → ${(r.availableMemory.afterProduction / 1048576).toFixed(1)} MiB${r.platform.simulator ? " (0 on a simulator: os_proc_available_memory answers nothing there)" : ""}; RSS peak ${(peak / 1024).toFixed(0)} MiB from outside | ${r.totalMs} ms | ${ok ? "OK" : "FAILED " + (r.error || "")} |`);
            process.exit(ok ? 0 : 1);' "$REPORT" "$LAUNCH" "$PEAK")" || FAILED=1
        VERDICTS+=("$V")
    else
        FAILED=1
        VERDICTS+=("| $LAUNCH | no report | | | | | | | | FAILED |")
    fi
done

# ---- 6. the verdict --------------------------------------------------------------
say "the table (every number a simulator's = the Mac's)"
echo "| launch | RN / OS | Prover.create: the fetch | check | estimate | proveFixture(shielded-transfer, 42) | proveTransaction ×N wall mean / median / min–max | memory | total | verdict |"
echo "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"
for v in "${VERDICTS[@]}"; do echo "$v"; done
echo
echo "golden line: $(grep '^shielded-transfer ' "$CONFORMANCE/goldens/tx.txt")"
echo "logs and reports: $OUT"
stamp
if [ "$FAILED" = "0" ]; then
    echo "IOS EXAMPLE SMOKE PASSED"
    exit 0
fi
echo "IOS EXAMPLE SMOKE FAILED" >&2
exit 1
