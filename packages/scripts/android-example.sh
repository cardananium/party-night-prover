#!/usr/bin/env bash
#
# The React Native Android example, end to end:
# `cd packages/react-native && npm run smoke:android-example`.
#
#   0. the box: JDK 17 or newer (JAVA_HOME), the Android SDK (adb, the
#      emulator, an AVD), the NDK, cargo, node >= 22, the deployed set in the
#      artefact cache (~/.cache/midnight/zk-params; node
#      packages/scripts/sync-artefacts.mjs)
#   1. the prover: bindings/android's AAR as a measurement build
#      (-Ppnp.bench=true: the golden check proves an embedded fixture, an
#      entry of pnp_bench.h), prover-android-<version>-bench.aar, for the
#      device's ABI; the example's Gradle build takes it through
#      PNP_PREBUILT_DIR, the way an app takes a local AAR
#   2. the package's dist/ and the example's node_modules
#   3. the device: the attached one (ANDROID_SERIAL to choose), or the first
#      AVD booted headless (PNP_AVD to choose) and shut down at the end
#   4. the fixture server on the host (ios-fixture-server.mjs: the twelve
#      files of the deployed set with Range, and POST /report), reached from
#      the device as 127.0.0.1 through `adb reverse`; its address baked into
#      the app by tools/generate.mjs with the fixture and its golden line
#   5. Gradle, the example's app:assembleRelease for the device's ABI: the JS
#      bundled into the APK (no Metro at run time), the module's pnpProver
#      task extracting the AAR, the TurboModule compiled into
#      libappmodules.so against it
#   6. install, launch, the app's log (logcat) to a file, wait for POST
#      /report. Two launches: `fresh` (installed anew: Prover.create fetches
#      the set) and `warm` (the cache present: verified in place)
#   7. the verdict: report.ok and golden.sha256 == goldens/tx.txt in both;
#      exit 0 / 1
#
# Environment:
#   ANDROID_SERIAL=<serial>          the device (default: the first attached)
#   PNP_AVD=<name>                   the AVD to boot when none is attached
#   PNP_ANDROID_RUNS=3               production proveTransaction runs per launch
#   PNP_ANDROID_THREADS=0            Prover.create({threads}); 0 = the profile
#   PNP_ANDROID_TOTAL_MIB=0          Prover.create({totalBytes}); 0 = the device
#   PNP_ANDROID_LAUNCHES=fresh,warm  which launches
#   PNP_ANDROID_TIMEOUT=900          seconds to wait for each report
#   PNP_ANDROID_AAR_DIR=<dir>        take prover-android-<version>[-bench].aar
#                                    from here instead of building it
#   PNP_ANDROID_SKIP_BUILD=1         reuse the APK built last time (the port
#                                    baked into it must still be current: for
#                                    PNP_ANDROID_PORT=<fixed> runs)
#   PNP_ANDROID_PORT=0               the fixture server's port (0 = any free)
#   PNP_ANDROID_NETWORK=testnet-02   Prover.create's network (ledger-9: the
#                                    golden check, a ledger 8 fixture, then fails
#                                    after the fetch, by design)
#   PNP_ANDROID_SOURCE=fixture       where Prover.create fetches from: `fixture`,
#                                    the host's fixture server over plain HTTP;
#                                    `bucket`, the network's own HTTPS bucket (the
#                                    device's TLS trust, as a wallet's first start)
#   PNP_ANDROID_DEBUG=1              the server logs every request
#   PNP_ANDROID_OUT=<dir>            logs and reports (default
#                                    packages/react-native/example/android/build/smoke)
#   CARGO_TARGET_DIR                 for the Rust build
#   PNP_EXAMPLE_DIR=<dir>            the example app (default packages/react-native/example)
#   PNP_EXAMPLE_PROVER=prebuilt      where the prover comes from: `prebuilt`, the AAR
#                                    above through PNP_PREBUILT_DIR; `source`, an
#                                    example that installs @cardananium/prover-react-native-src
#                                    (packages/scripts/react-native-src-example.sh --bench),
#                                    whose Gradle task builds the measurement library from
#                                    the package's sources (PartyNightProver_bench=true;
#                                    PNP_CARGO_TARGET_DIR is passed on)
#
# An emulator runs the host's CPU through a hypervisor and gives the app
# what the AVD says: what its run establishes is that the AAR, the module's
# Gradle build, the codegen and the TurboModule link and answer, and that
# the bytes are the goldens'. It is not a phone's speed or footprint.

set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
PKG="$ROOT/packages/react-native"
EXAMPLE="${PNP_EXAMPLE_DIR:-$PKG/example}"
PROVER="${PNP_EXAMPLE_PROVER:-prebuilt}"
MODULE="@cardananium/prover-react-native"
[ "$PROVER" = source ] && MODULE="@cardananium/prover-react-native-src"
BINDINGS="$ROOT/bindings/android"
APP_ID="com.cardananium.example"
OUT="${PNP_ANDROID_OUT:-$EXAMPLE/android/build/smoke}"
RUNS="${PNP_ANDROID_RUNS:-3}"
THREADS="${PNP_ANDROID_THREADS:-0}"
TOTAL_MIB="${PNP_ANDROID_TOTAL_MIB:-0}"
LAUNCHES="${PNP_ANDROID_LAUNCHES:-fresh,warm}"
TIMEOUT="${PNP_ANDROID_TIMEOUT:-900}"
PORT="${PNP_ANDROID_PORT:-0}"
NETWORK="${PNP_ANDROID_NETWORK:-testnet-02}"
SOURCE_KIND="${PNP_ANDROID_SOURCE:-fixture}"
case "$SOURCE_KIND" in fixture|bucket) ;; *) echo "error: PNP_ANDROID_SOURCE is fixture or bucket" >&2; exit 2 ;; esac
case "$PROVER" in prebuilt|source) ;; *) echo "error: PNP_EXAMPLE_PROVER is prebuilt or source" >&2; exit 2 ;; esac

say() { printf '\n== %s\n' "$*"; }
die() { echo "error: $*" >&2; exit 1; }
stamp() { printf '%s load %s\n' "$(date '+%H:%M:%S')" "$(uptime | sed 's/.*load averages*: //')"; }

mkdir -p "$OUT"

# ---- 0. the box -------------------------------------------------------------
say "the box"
command -v node >/dev/null || die "node is not on PATH"
NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]')"
[ "$NODE_MAJOR" -ge 22 ] || die "node >= 22 (react-native 0.87's engines); found $(node --version)"
JAVA="${JAVA_HOME:+$JAVA_HOME/bin/}java"
JAVA_MAJOR="$("$JAVA" -XshowSettings:properties -version 2>&1 | sed -n 's/^ *java\.specification\.version = \([0-9]*\).*/\1/p')"
[ -n "$JAVA_MAJOR" ] && [ "$JAVA_MAJOR" -ge 17 ] || die "a JDK 17 or newer is needed (JAVA_HOME); $JAVA says '${JAVA_MAJOR:-nothing}'"
SDK=""
for c in "${ANDROID_SDK_ROOT:-}" "${ANDROID_HOME:-}" "$HOME/Library/Android/sdk" "$HOME/Android/Sdk"; do
    if [ -n "$c" ] && [ -x "$c/platform-tools/adb" ]; then SDK="$c"; break; fi
done
[ -n "$SDK" ] || die "no Android SDK (platform-tools/adb): set ANDROID_SDK_ROOT"
export ANDROID_HOME="$SDK"
ADB="$SDK/platform-tools/adb"
EMULATOR="$SDK/emulator/emulator"
CACHE="${PNP_ARTEFACT_CACHE:-$HOME/.cache/midnight/zk-params}"
[ -f "$CACHE/zswap/9/spend.prover" ] || die "$CACHE lacks the deployed set: node $ROOT/packages/scripts/sync-artefacts.mjs"
VERSION="$(node -p "require('$PKG/package.json').version")"
echo "java $JAVA_MAJOR ($JAVA); Android SDK $SDK; node $(node --version); package $VERSION"
echo "artefact cache $CACHE"
stamp

# ---- 3 (first: the ABI decides the build). the device --------------------
say "the device"
STARTED=""
SERIAL="${ANDROID_SERIAL:-$("$ADB" devices | awk 'NR > 1 && $2 == "device" { print $1; exit }')}"
if [ -z "$SERIAL" ]; then
    AVD="${PNP_AVD:-$("$EMULATOR" -list-avds | head -1)}"
    [ -n "$AVD" ] || die "no device attached and no AVD to boot (emulator -list-avds is empty)"
    echo "booting AVD $AVD headless"
    "$EMULATOR" -avd "$AVD" -no-window -no-audio -no-boot-anim -no-snapshot-save -gpu swiftshader_indirect > "$OUT/emulator.log" 2>&1 &
    STARTED=1
    T0=$(date +%s)
    while :; do
        SERIAL="$("$ADB" devices | awk 'NR > 1 && $2 == "device" && $1 ~ /^emulator-/ { print $1; exit }')"
        if [ -n "$SERIAL" ] && [ "$("$ADB" -s "$SERIAL" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ]; then break; fi
        [ $(( $(date +%s) - T0 )) -lt 300 ] || die "the emulator did not boot within 300 s ($OUT/emulator.log)"
        sleep 3
    done
    echo "booted $SERIAL in $(( $(date +%s) - T0 )) s"
fi
adb_() { "$ADB" -s "$SERIAL" "$@"; }
prop() { adb_ shell getprop "$1" | tr -d '\r'; }
ABI="$(prop ro.product.cpu.abi)"
case "$ABI" in arm64-v8a|x86_64) ;; *) die "the device's ABI is $ABI; the prover ships arm64-v8a and x86_64" ;; esac
EMU=0
if [ "$(prop ro.kernel.qemu)" = "1" ] || [ "$(prop ro.boot.qemu)" = "1" ]; then EMU=1; fi
echo "device $SERIAL: $(prop ro.product.model), Android $(prop ro.build.version.release) (API $(prop ro.build.version.sdk)), $ABI$([ "$EMU" = 1 ] && echo ', EMULATOR: bytes, not a measurement')"

SERVER_PID=""
LOG_PID=""
REVERSED=""
# shellcheck disable=SC2317  # the EXIT trap below runs it
cleanup() {
    if [ -n "$LOG_PID" ]; then kill "$LOG_PID" 2>/dev/null || true; fi
    if [ -n "$SERVER_PID" ]; then kill "$SERVER_PID" 2>/dev/null || true; fi
    if [ -n "$REVERSED" ]; then adb_ reverse --remove "tcp:$REVERSED" >/dev/null 2>&1 || true; fi
    adb_ shell am force-stop "$APP_ID" >/dev/null 2>&1 || true
    if [ -n "$STARTED" ]; then adb_ emu kill >/dev/null 2>&1 || true; echo "emulator stopped"; fi
}
trap cleanup EXIT

# ---- 1. the prover ----------------------------------------------------------
AAR=""
if [ "$PROVER" = source ]; then
    say "the prover: built from $MODULE's sources by its Gradle task (step 5), measurement build, $ABI"
elif [ -n "${PNP_ANDROID_AAR_DIR:-}" ]; then
    say "the prover: prover-android-${VERSION}[-bench].aar for $ABI"
    AAR_DIR="$PNP_ANDROID_AAR_DIR"
else
    say "the prover: prover-android-${VERSION}[-bench].aar for $ABI"
    AAR_DIR="$BINDINGS/prover-android/build/outputs/pnp/bench"
    if [ "${PNP_ANDROID_SKIP_BUILD:-0}" != "1" ] || [ ! -f "$AAR_DIR/prover-android-$VERSION-bench.aar" ]; then
        T0=$(date +%s)
        if ! "$BINDINGS/gradlew" -p "$BINDINGS" --console=plain assembleRelease -Ppnp.bench=true -Ppnp.abis="$ABI" > "$OUT/aar.log" 2>&1; then
            tail -30 "$OUT/aar.log"
            die "the AAR build failed: $OUT/aar.log"
        fi
        echo "AAR built in $(( $(date +%s) - T0 )) s"
        grep -E "^ +(arm64-v8a|x86_64) +libpnp.so|^pnp: " "$OUT/aar.log" || true
    fi
fi
if [ "$PROVER" = prebuilt ]; then
    AAR="$(ls "$AAR_DIR/prover-android-$VERSION.aar" "$AAR_DIR/prover-android-$VERSION-bench.aar" 2>/dev/null | head -1 || true)"
    [ -n "$AAR" ] || die "no prover-android-${VERSION}.aar or prover-android-${VERSION}-bench.aar in $AAR_DIR"
    echo "AAR $AAR ($(wc -c < "$AAR") bytes, sha256 $(shasum -a 256 "$AAR" | cut -c1-16)…)"
fi
stamp

# ---- 2. the package and the example's node_modules ---------------------------
say "the package: dist/, the example's node_modules"
if [ "$PROVER" = prebuilt ]; then
    if [ ! -d "$ROOT/packages/node_modules/typescript" ]; then
        (cd "$ROOT/packages" && npm install --no-audit --no-fund)
    fi
    # The package's declarations import core's: core first.
    (cd "$ROOT/packages" && npm run --silent build --workspace @cardananium/prover-core --workspace @cardananium/prover-react-native)
fi
cd "$EXAMPLE"
if [ "$PROVER" = source ]; then
    [ -f "node_modules/$MODULE/prover-src/pnp/rust/Cargo.toml" ] || die "$EXAMPLE has no $MODULE installed: packages/scripts/react-native-src-example.sh --out DIR --bench"
    [ -d "node_modules/$MODULE/prover-src/pnp/rust/crates/test/pnp-workload" ] || die "$MODULE in $EXAMPLE was packed without --bench; the golden check needs the measurement build"
    echo "$MODULE $(node -p "require('./node_modules/$MODULE/package.json').version") from its tarball"
elif [ ! -d node_modules/react-native ] || [ ! -e node_modules/@cardananium/prover-react-native ]; then
    npm install --no-audit --no-fund 2>&1 | tail -3
else
    echo "node_modules present (react-native $(node -p 'require("react-native/package.json").version'))"
fi

# ---- 4. the fixture server, the generated sources ---------------------------
say "the fixture server and the generated sources"
REPORT="$OUT/report.json"
rm -f "$REPORT"
SERVER_ARGS=(--out "$REPORT" --port "$PORT" --host 127.0.0.1 --cache "$CACHE")
[ "${PNP_ANDROID_DEBUG:-0}" = "1" ] && SERVER_ARGS+=(--debug)
node "$HERE/ios-fixture-server.mjs" "${SERVER_ARGS[@]}" > "$OUT/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 50); do grep -q LISTENING "$OUT/server.log" 2>/dev/null && break; sleep 0.1; done
BASE="$(grep LISTENING "$OUT/server.log" | awk '{print $2}')"
[ -n "$BASE" ] || { cat "$OUT/server.log"; die "the fixture server did not start"; }
BOUND="${BASE##*:}"
adb_ reverse "tcp:$BOUND" "tcp:$BOUND" >/dev/null
REVERSED="$BOUND"
echo "fixture server $BASE (pid $SERVER_PID), reached from the device as $BASE through adb reverse"
FETCH_FROM="$BASE"
[ "$SOURCE_KIND" = bucket ] && FETCH_FROM=""
GEN_ARGS=(--network "$NETWORK" --source "$FETCH_FROM" --report "$BASE/report" --runs "$RUNS" --threads "$THREADS" --total-bytes "$(( TOTAL_MIB * 1048576 ))"
          --conformance "$ROOT/rust/crates/test/pnp-conformance")
[ "$EMU" = 0 ] && GEN_ARGS+=(--device)
node --no-warnings tools/generate.mjs "${GEN_ARGS[@]}"

# ---- 5. Gradle ---------------------------------------------------------------
say "Gradle: app:assembleRelease for $ABI (the JS bundled)"
APK="$EXAMPLE/android/app/build/outputs/apk/release/app-release.apk"
if [ "${PNP_ANDROID_SKIP_BUILD:-0}" = "1" ] && [ -f "$APK" ]; then
    echo "reusing $APK (PNP_ANDROID_SKIP_BUILD=1)"
else
    stamp
    T0=$(date +%s)
    if [ "$PROVER" = source ]; then
        GRADLE=(./gradlew --console=plain app:assembleRelease -PreactNativeArchitectures="$ABI" -PPartyNightProver_bench=true)
    else
        GRADLE=(env PNP_PREBUILT_DIR="$(dirname "$AAR")" ./gradlew --console=plain app:assembleRelease -PreactNativeArchitectures="$ABI")
    fi
    if ! (cd android && "${GRADLE[@]}") > "$OUT/gradle.log" 2>&1; then
        grep -n "error:\|FAILED" "$OUT/gradle.log" | head -20
        sed -n '/What went wrong/,/^\* Try/p' "$OUT/gradle.log" | head -80
        die "the example's Gradle build failed: $OUT/gradle.log"
    fi
    echo "Gradle ok in $(( $(date +%s) - T0 )) s"
    grep "PartyNightProver:" "$OUT/gradle.log" || true
    stamp
fi
[ -f "$APK" ] || die "$APK missing"
echo "APK $APK ($(wc -c < "$APK") bytes): $(unzip -l "$APK" | awk '$4 ~ /^lib\// { printf "%s %d B; ", $4, $1 }')"
grep -q "lib/$ABI/libpnp.so" <<< "$(unzip -l "$APK")" || die "the APK has no lib/$ABI/libpnp.so"

# ---- 6. the launches -----------------------------------------------------------
FAILED=0
VERDICTS=()
for LAUNCH in $(echo "$LAUNCHES" | tr ',' ' '); do
    say "launch: $LAUNCH ($RUNS production runs)"
    rm -f "$REPORT"
    if [ "$LAUNCH" = "fresh" ]; then
        adb_ uninstall "$APP_ID" >/dev/null 2>&1 || true
        adb_ install "$APK" >/dev/null
    else
        adb_ shell am force-stop "$APP_ID"
    fi
    adb_ logcat -c
    APP_LOG="$OUT/app-$LAUNCH.log"
    adb_ logcat -v time ReactNativeJS:V ReactNative:V AndroidRuntime:E DEBUG:V libc:F '*:S' > "$APP_LOG" 2>&1 &
    LOG_PID=$!
    stamp
    T0=$(date +%s)
    adb_ shell am start -W -n "$APP_ID/.MainActivity" >/dev/null
    PID="$(adb_ shell pidof "$APP_ID" | tr -d '\r' || true)"
    echo "launched pid ${PID:-?}"
    PEAK=0
    while [ ! -f "$REPORT" ]; do
        if [ -z "$(adb_ shell pidof "$APP_ID" | tr -d '\r' || true)" ]; then
            echo "the app process is gone before its report; the log's tail:"
            tail -30 "$APP_LOG"
            FAILED=1
            break
        fi
        HWM="$(adb_ shell "grep VmHWM /proc/$PID/status 2>/dev/null" | awk '{print $2}' | tr -d '\r' || true)"
        if [ -n "$HWM" ] && [ "$HWM" -gt "$PEAK" ]; then PEAK="$HWM"; fi
        if [ $(( $(date +%s) - T0 )) -ge "$TIMEOUT" ]; then
            echo "no report within $TIMEOUT s; the log's tail:"
            tail -30 "$APP_LOG"
            FAILED=1
            break
        fi
        sleep 1
    done
    WALL=$(( $(date +%s) - T0 ))
    sleep 1
    kill "$LOG_PID" 2>/dev/null || true
    wait "$LOG_PID" 2>/dev/null || true
    LOG_PID=""
    grep -o "PNP-[A-Z-]* .*" "$APP_LOG" | grep -v "^PNP-REPORT" | cut -c1-200 || true
    if [ -f "$REPORT" ]; then
        cp "$REPORT" "$OUT/report-$LAUNCH.json"
        echo "report: $OUT/report-$LAUNCH.json; launch to report $WALL s; the app's VmHWM $(( PEAK / 1024 )) MiB"
        # shellcheck disable=SC2016  # the single quotes carry JavaScript
        V="$(node -e '
            const r = require(process.argv[1]); const launch = process.argv[2];
            const ms = r.production.map((p) => p.ms).sort((a, b) => a - b);
            const mean = ms.length ? ms.reduce((a, b) => a + b, 0) / ms.length : NaN;
            const median = ms.length ? (ms.length % 2 ? ms[(ms.length - 1) / 2] : (ms[ms.length / 2 - 1] + ms[ms.length / 2]) / 2) : NaN;
            const g = r.golden || {}; const f = r.fetch || {};
            const ok = r.ok && g.ok;
            console.log(`| ${launch} | ${r.platform.reactNative} / Android ${r.platform.version} | ${f.files} files ${f.bytes} B in ${f.wallMs} ms | ${g.name} seed ${g.seed}: ${g.len} B, sha256 ${String(g.sha256).slice(0, 16)}… ${g.ok ? "== golden" : "!= golden " + String(g.expected).slice(0, 16)} | ${ms.length} runs ${mean.toFixed(0)} / ${median} / ${ms[0]}–${ms[ms.length - 1]} ms, ${r.production.every((p) => p.distinct && p.sameLengthAsGolden) ? "all distinct, all " + g.len + " B" : "NOT distinct"} | ${ok ? "OK" : "FAILED " + (r.error || "")} |`);
            process.exit(ok ? 0 : 1);' "$REPORT" "$LAUNCH")" || FAILED=1
        VERDICTS+=("$V")
    else
        FAILED=1
        VERDICTS+=("| $LAUNCH | no report | | | | FAILED |")
    fi
done

say "verdict"
echo "| launch | RN / OS | create (fetch) | golden | production (mean / median / min–max) | result |"
echo "|---|---|---|---|---|---|"
for v in "${VERDICTS[@]}"; do echo "$v"; done
stamp
exit "$FAILED"
