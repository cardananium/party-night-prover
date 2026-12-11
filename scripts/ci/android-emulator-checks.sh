#!/usr/bin/env bash
#
# The nightly's Android checks on an emulator (or a device) that is already up,
# over the AARs bindings/android built for its ABI:
#
#   bindings/android/gradlew -p bindings/android assembleRelease -Ppnp.abis=<abi>
#   bindings/android/gradlew -p bindings/android assembleRelease -Ppnp.abis=<abi> -Ppnp.bench=true
#   scripts/ci/android-emulator-checks.sh
#
#   1. prefab-check's instrumented tests: an app linking the release AAR through
#      prefab loads libpnp.so and calls pnp_version(), and its Kotlin API loads
#      libpnp_jni.so from the AAR file, with the dependencies the POM beside the
#      AAR names, and maps a code of the library to its exception; and the same
#      test again in an app that R8 shrinks and obfuscates, with only the Kotlin
#      API's entry points kept by the app's own rules, which holds the AAR's
#      consumer rules to keeping the JNI layer;
#   2. packages/scripts/android-smoke.mjs over the release AAR's libpnp.so: a
#      paged proof and the transaction entries with fresh entropy;
#   3. the same smoke over the measurement AAR: the embedded transactions at
#      the goldens' seed, compared with goldens/tx.txt;
#   4. packages/scripts/android-example.sh over the measurement AAR: the React
#      Native example built, installed and run, its digest compared too;
#   5. the Kotlin API's instrumented tests (bindings/android/prover-android/src/
#      androidTest) on the measurement build, strict: proofs on both ledgers and
#      a contract call, cancelling mid-proof and the next call, calls queued one
#      at a time, progress, the pause in the background through a lifecycle and
#      through the process's, the artefact fetch over HTTPS, and the embedded
#      fixtures at seed 42 against the goldens. It needs the fixture cache
#      (ci/fetch-fixtures.sh) for the transactions it proves and, as step 3,
#      the device's own ABI. The accelerator's tests (pnpGpu=1) are for a phone.
#      The JVM unit tests of the Kotlin parts do not need a device:
#      bindings/android/gradlew -p bindings/android :prover-android:testDebugUnitTest
#
# ANDROID_SERIAL chooses the device when more than one is attached. An
# emulator checks bytes, not speed.

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ADB="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}/platform-tools/adb"
command -v "$ADB" >/dev/null || ADB=adb
version="$("$ROOT/scripts/ci/release-version.sh")"
abi="$("$ADB" shell getprop ro.product.cpu.abi | tr -d '\r')"
out="$ROOT/bindings/android/prover-android/build/outputs/pnp"
release="$out/release/prover-android-$version.aar"
bench="$out/bench/prover-android-$version-bench.aar"
for f in "$release" "$bench"; do
    [ -f "$f" ] || { echo "error: $f missing; build it first (see the header)" >&2; exit 1; }
done
echo "device ABI $abi; $release; $bench"

echo "== 1. the prefab package, loaded by an app"
"$ROOT/bindings/android/gradlew" -p "$ROOT/bindings/android" --no-daemon --console=plain \
    -Ppnp.prefabCheck=true -Ppnp.prefabCheckAar="$release" -Ppnp.abis="$abi" \
    :prefab-check:connectedDebugAndroidTest

echo "== 1b. the Kotlin consumer test, shrunk and obfuscated by R8"
"$ROOT/bindings/android/gradlew" -p "$ROOT/bindings/android" --no-daemon --console=plain \
    -Ppnp.prefabCheck=true -Ppnp.prefabCheckMinified=true -Ppnp.prefabCheckAar="$release" -Ppnp.abis="$abi" \
    :prefab-check:connectedMinifiedAndroidTest

echo "== 2. the release library through the C ABI"
(cd "$ROOT" && PNP_ANDROID_LIBRARY="$release" node packages/scripts/android-smoke.mjs)

echo "== 3. the goldens, through the measurement library"
(cd "$ROOT" && PNP_ANDROID_LIBRARY="$bench" PNP_SMOKE_LEGS=tx PNP_SMOKE_RUNS=1 node packages/scripts/android-smoke.mjs)

echo "== 4. the React Native example"
PNP_ANDROID_AAR_DIR="$out/bench" PNP_ANDROID_LAUNCHES=fresh PNP_ANDROID_RUNS=1 \
    "$ROOT/packages/scripts/android-example.sh"

echo "== 5. the Kotlin API"
"$ROOT/bindings/android/gradlew" -p "$ROOT/bindings/android" --no-daemon --console=plain \
    -Ppnp.abis="$abi" -Ppnp.bench=true \
    -Pandroid.testInstrumentationRunnerArguments.pnpStrict=1 \
    :prover-android:connectedDebugAndroidTest
