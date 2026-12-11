#!/bin/bash
# The phone arm's app: the React Native example in its benchmark mode, built in release form
# against the release AAR (the library as it ships, not the measurement build):
#
#   bench/android/build-apk.sh [port]          -> $BENCH_WORK/android/app-bench.apk
#
# 1. bindings/android's release AAR for arm64-v8a (prover-android-<version>.aar);
# 2. the packages' dist/ and the example's node_modules;
# 3. tools/generate.mjs --bench http://127.0.0.1:<port> (bench/android/run-rn.mjs serves there,
#    reached from the phone through adb reverse; default port 8790), network ledger-9;
# 4. the example's app:assembleRelease with PNP_PREBUILT_DIR naming the AAR.
# Needs a JDK 17 (JAVA_HOME), the Android SDK and NDK (ANDROID_HOME), Node 22 and cargo.
# Each of the two Gradle builds is one step under the machine lock (BENCH_LOCK_CMD).
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
bench_awake
PORT="${1:-8790}"
ABI=arm64-v8a
BINDINGS="$REPO_ROOT/bindings/android"
EXAMPLE="$REPO_ROOT/packages/react-native/example"
OUT="$BENCH_WORK/android"
mkdir -p "$OUT"
VERSION="$(node -p "require('$REPO_ROOT/packages/react-native/package.json').version")"
AAR_DIR="$BINDINGS/prover-android/build/outputs/pnp/release"
# The AAR's cargo build: its own target directory under BENCH_WORK, at most BENCH_JOBS jobs.
export CARGO_TARGET_DIR="$BENCH_WORK/target-android" CARGO_BUILD_JOBS="${BENCH_JOBS:-4}"
export JAVA_HOME="${JAVA_HOME:?a JDK 17}"
# BENCH_APK_SKIP_AAR=1 reuses the AAR already built (a change to the app's JavaScript only).
[ -n "${BENCH_APK_SKIP_AAR:-}" ] && [ -f "$AAR_DIR/prover-android-$VERSION.aar" ] || bench_locked "bench android aar" bash -c "\"$BINDINGS/gradlew\" -p \"$BINDINGS\" --console=plain --max-workers=${BENCH_JOBS:-4} assembleRelease -Ppnp.abis=$ABI > \"$OUT/aar.log\" 2>&1" \
  || { tail -30 "$OUT/aar.log"; exit 1; }
AAR="$AAR_DIR/prover-android-$VERSION.aar"
[ -f "$AAR" ] || { echo "no $AAR" >&2; exit 1; }
echo "AAR $AAR ($(wc -c < "$AAR") bytes)"
(cd "$REPO_ROOT/packages" && { [ -d node_modules/typescript ] || npm install --no-audit --no-fund; } && npm run --silent build --workspace @cardananium/prover-core --workspace @cardananium/prover-react-native)
cd "$EXAMPLE"
[ -d node_modules/react-native ] || npm install --no-audit --no-fund 2>&1 | tail -3
node --no-warnings tools/generate.mjs --network ledger-9 --bench "http://127.0.0.1:$PORT" --device --runs 3
bench_locked "bench android apk" bash -c "cd android && PNP_PREBUILT_DIR=\"$AAR_DIR\" ./gradlew --console=plain --max-workers=${BENCH_JOBS:-4} app:assembleRelease -PreactNativeArchitectures=$ABI > \"$OUT/gradle.log\" 2>&1" \
  || { grep -n "error:\|FAILED\|What went wrong" -A3 "$OUT/gradle.log" | head -40; exit 1; }
cp "$EXAMPLE/android/app/build/outputs/apk/release/app-release.apk" "$OUT/app-bench.apk"
echo "APK $OUT/app-bench.apk ($(wc -c < "$OUT/app-bench.apk") bytes): $(unzip -l "$OUT/app-bench.apk" | awk '$4 ~ /^lib\// { printf "%s; ", $4 }')"
