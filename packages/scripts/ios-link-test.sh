#!/usr/bin/env bash
# Link the packaged device and simulator slices against their real SDKs.
# This catches archive corruption which an exported-symbol check cannot see.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FRAMEWORK="${1:-$ROOT/packages/react-native/ios/Pnp.xcframework}"

if ! xcrun --sdk iphoneos --show-sdk-path >/dev/null 2>&1; then
    for candidate in /Applications/Xcode*.app; do
        if [ -d "$candidate/Contents/Developer/Platforms/iPhoneOS.platform" ]; then
            export DEVELOPER_DIR="$candidate/Contents/Developer"
            break
        fi
    done
fi

LINK_TMP="$(mktemp -d)"
trap 'rm -rf "$LINK_TMP"' EXIT
cat > "$LINK_TMP/link.c" <<'C'
#include "pnp.h"
uintptr_t ledger9_required_exports[] = {
    (uintptr_t)&pnp_prove_tx,
    (uintptr_t)&pnp_check_tx,
    (uintptr_t)&pnp_estimate_tx,
    (uintptr_t)&pnp_prove_tx_files,
    (uintptr_t)&pnp_check_tx_files,
    (uintptr_t)&pnp_estimate_tx_files,
    (uintptr_t)&pnp_artefacts_fetch_srs,
    (uintptr_t)&pnp_gpu_auto,
    (uintptr_t)&pnp_gpu_status,
    (uintptr_t)&pnp_version,
};
int main(void) { return ledger9_required_exports[0] == 0; }
C

for entry in ios-arm64:iphoneos:arm64-apple-ios16.0 ios-arm64-simulator:iphonesimulator:arm64-apple-ios16.0-simulator; do
    slice="${entry%%:*}"
    rest="${entry#*:}"
    sdk="${rest%%:*}"
    triple="${rest#*:}"
    xcrun --sdk "$sdk" clang -target "$triple" \
        -I "$FRAMEWORK/$slice/Headers" "$LINK_TMP/link.c" "$FRAMEWORK/$slice/libpnp.a" \
        -framework Metal -framework MetalPerformanceShaders -framework Security \
        -framework Foundation -lc++ -o "$LINK_TMP/$slice"
    echo "ledger9 native link passed: $slice (transaction API, SRS fetch, GPU policy, version)"
done
