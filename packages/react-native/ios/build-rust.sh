#!/usr/bin/env bash
#
# The iOS build of the prover, for this package: the device and simulator
# slices of libpnp.a through the repository's scripts/build-rust.sh (`libs`
# mode: `cargo rustc --crate-type staticlib`, fat LTO), then ONE xcframework
# with pnp.h and its module map assembled here, into
# packages/react-native/ios/Pnp.xcframework — which the podspec vendors.
#
#   packages/react-native/ios/build-rust.sh            build + assemble + strip
#   packages/react-native/ios/build-rust.sh --copy     copy the root ios/Pnp.xcframework
#                                                      (an existing ./scripts/build-rust.sh build)
#                                                      instead of building
#   packages/react-native/ios/build-rust.sh --libs     the two static libraries only
#                                                      (scripts/build-rust.sh libs): what
#                                                      a box without Xcode can do —
#                                                      no xcframework, nothing copied
#                                                      into the package
#
# The default mode assembles from CARGO_TARGET_DIR (rust/target when unset)
# and never writes the repository root's ios/Pnp.xcframework (the one
# scripts/build-rust.sh builds, with its Metal step; the two are different
# archives, and two sessions building both at once must not race on one
# path). The unstripped archives stay in the cargo target directory for
# symbolised crashes.
#
# Two things differ from the root script's build, both for the tarball's size
# (measured on aarch64-apple-ios-sim, see README):
#
#   PNP_LTO_STATICLIB=1   fat LTO over the staticlib (`cargo rustc
#                         --crate-type staticlib`): 146 MB per slice instead
#                         of 584 MB, one Rust object instead of 658 members.
#   llvm-strip --strip-debug   the copy in the package loses its debug info:
#                         23.7 MB per slice instead of 146 MB.
#                         PNP_IOS_KEEP_DEBUG=1 keeps it. PNP_IOS_LLVM_STRIP
#                         names llvm-strip explicitly when it is not found.
#
# PNP_BENCH=1 builds the measurement library instead (pnp-ffi's `bench`
# feature): the xcframework then also carries pnp_bench.h and its `PnpBench`
# module, which the module's `proveFixture` and the example's golden smoke
# (`npm run smoke:ios`) need. The package that is published is built without it.
#
# The Metal library bundling step of the root script is not run here: the
# metallibs are an app's resources, not the package's. RN gpu:auto
# uses pnp-metal's source compilation and in-process pipeline cache.
#
# `xcodebuild -create-xcframework` needs Xcode (the licence accepted);
# `--libs` does not (PNP_IOS_SYSROOT=clt, the root script's header).

set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
RUST="$ROOT/rust"
OUT="$HERE/Pnp.xcframework"

if [ "${1:-}" = "--libs" ]; then
    # The same LTO staticlib the package ships, without the assembly step;
    # PNP_IOS_SYSROOT=clt when xcrun has no iOS SDK (the root script's header).
    PNP_LTO_STATICLIB="${PNP_LTO_STATICLIB:-1}" exec "$ROOT/scripts/build-rust.sh" libs
fi
BENCH="${PNP_BENCH:-0}"

find_llvm_strip() {
    local candidate
    for candidate in "${PNP_IOS_LLVM_STRIP:-}" "$(command -v llvm-strip 2>/dev/null || true)" \
                     /opt/homebrew/opt/llvm/bin/llvm-strip /usr/local/opt/llvm/bin/llvm-strip; do
        [ -n "$candidate" ] && [ -x "$candidate" ] && { echo "$candidate"; return 0; }
    done
    return 1
}

strip_slices() {
    local ios_llvm_strip
    ios_llvm_strip="$(find_llvm_strip || true)"
    for slice in "$OUT"/*/; do
        lib="$slice/libpnp.a"
        [ -f "$lib" ] || continue
        built="$(wc -c < "$lib")"
        if [ "${PNP_IOS_KEEP_DEBUG:-0}" != "1" ]; then
            # Apple's strip -S corrupts some AWS-LC arm64 assembly objects:
            # the archive retains exports but the consumer's link fails with
            # negative section addresses. LLVM strip preserves their relocations.
            if [ -n "$ios_llvm_strip" ]; then
                "$ios_llvm_strip" --strip-debug -o "$lib.stripped" "$lib"
                mv "$lib.stripped" "$lib"
            else
                echo "note: llvm-strip not found; keeping the valid unstripped archive (set PNP_IOS_LLVM_STRIP)"
            fi
        fi
        exports="$( (nm -g "$lib" 2>/dev/null || true) | awk '$2 == "T" && $3 ~ /^_pnp_/ {print $3}' | sort -u | grep -c .)"
        printf '    %-22s libpnp.a  %11d bytes built  %11d bytes in the package  %s pnp_* exports\n' "$(basename "$slice")" "$built" "$(wc -c < "$lib")" "$exports"
    done
}

check_slices() {
    local framework="$1" found=0
    for slice in "$framework"/*/; do
        [ -f "$slice/libpnp.a" ] || continue
        node "$ROOT/packages/scripts/check-native-exports.mjs" \
            "$slice/libpnp.a" "$slice/Headers/pnp.h"
        found=$((found + 1))
    done
    [ "$found" -ge 2 ] || { echo "error: $framework needs device and simulator slices" >&2; exit 1; }
}

if [ "${1:-}" = "--copy" ]; then
    SRC="$ROOT/ios/Pnp.xcframework"
    [ -d "$SRC" ] || { echo "error: $SRC missing — run ./scripts/build-rust.sh first, or this script without --copy" >&2; exit 1; }
    check_slices "$SRC"
    rm -rf "$OUT"
    cp -R "$SRC" "$OUT"
    strip_slices
    echo
    echo "ok — $OUT (copied from $SRC)"
    exit 0
fi

# 1. The two archives (the root script's `libs` mode: the nm table, the
#    sysroot fallback when asked for; PNP_LTO_STATICLIB=1 by default there).
PNP_LTO_STATICLIB="${PNP_LTO_STATICLIB:-1}" PNP_BENCH="$BENCH" "$ROOT/scripts/build-rust.sh" libs

# 2. The xcframework, from wherever cargo put them.
TARGET_DIR="${CARGO_TARGET_DIR:-$RUST/target}"
# The headers the framework carries: pnp.h and the Pnp module's map; a bench
# build adds pnp_bench.h and the PnpBench module.
INCLUDE="$RUST/crates/host/pnp-ffi/include"
HEADERS="$TARGET_DIR/pnp-xcframework-headers"
rm -rf "$HEADERS"
mkdir -p "$HEADERS"
cp "$INCLUDE/pnp.h" "$HEADERS/"
if [ "$BENCH" = "1" ]; then
    cp "$INCLUDE/pnp_bench.h" "$INCLUDE/module.modulemap" "$HEADERS/"
else
    printf 'module Pnp {\n    header "pnp.h"\n    export *\n}\n' > "$HEADERS/module.modulemap"
fi
ARGS=()
for target in aarch64-apple-ios aarch64-apple-ios-sim; do
    lib="$TARGET_DIR/$target/release/libpnp.a"
    [ -f "$lib" ] || { echo "error: $lib missing" >&2; exit 1; }
    ARGS+=(-library "$lib" -headers "$HEADERS")
done
rm -rf "$OUT"
xcodebuild -create-xcframework "${ARGS[@]}" -output "$OUT"
check_slices "$OUT"

# 3. Stripped for the tarball.
strip_slices
echo
echo "ok — $OUT"
