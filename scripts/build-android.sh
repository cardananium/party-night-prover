#!/usr/bin/env bash
#
# The Android prover library, ready to package: libpnp.so per ABI and the C
# header, in the layout bindings/android's AAR build reads.
#
#   scripts/build-android.sh --out DIR [--abis arm64-v8a,x86_64] [--copy]
#
# writes
#
#   DIR/jniLibs/<abi>/libpnp.so    stripped: no symbol table, no debug info
#   DIR/symbols/<abi>/libpnp.so    the same library unstripped (the release
#                                  profile keeps its symbol table, not DWARF),
#                                  for symbolising a native crash
#   DIR/include/pnp.h              the C ABI (and pnp_bench.h for PNP_BENCH=1)
#
# The build is `ci/cross-build.sh android-ffi`: pnp-ffi as a cdylib with fat
# LTO, the Vulkan backend (PNP_ANDROID_GPU=0 leaves it out), 16 KiB page
# alignment and the soname `libpnp.so`. `--copy` skips it and packages what
# the cargo target directory already holds.
#
# PNP_BENCH=1 builds the measurement library instead (pnp-ffi's `bench`
# feature: the embedded conformance fixtures behind pnp_bench.h, which the
# golden checks on a device prove). It is for tests only and never shipped.
#
# Each library is checked before it is written: the exports a ledger 9
# package needs (packages/scripts/check-native-exports.mjs), none of
# pnp_bench.h's in a release build, every LOAD segment aligned to 16 KiB, no
# symbol table or debug section left after stripping, a GNU build ID, and no
# path of the build machine in it (packages/scripts/check-no-home-paths.mjs;
# ci/cross-build.sh remaps them with scripts/path-remap.sh).
#
# The NDK must be the one releases are built with, r27c (27.2.12479018), which
# rust/crates/gpu/pnp-vulkan/android-build.sh finds first when the SDK has it;
# PNP_ANDROID_NDK_REVISION names another on purpose.

set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
# rustup picks a toolchain by the working directory, not by --manifest-path, and a
# Gradle build runs from the app's directory, outside these sources: name the
# toolchain their rust-toolchain.toml pins, or the machine's default (on a CI image,
# a stable without the Android targets) would build.
if [ -z "${RUSTUP_TOOLCHAIN:-}" ] && [ -f "$ROOT/rust-toolchain.toml" ]; then
    RUSTUP_TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" | head -1)"
    if [ -n "$RUSTUP_TOOLCHAIN" ]; then export RUSTUP_TOOLCHAIN; else unset RUSTUP_TOOLCHAIN; fi
fi
RUST="$ROOT/rust"
TARGET_DIR="${CARGO_TARGET_DIR:-$RUST/target}"

OUT=""
ABIS="arm64-v8a,x86_64"
COPY=0
while [ $# -gt 0 ]; do
    case "$1" in
        --out) OUT="${2:?--out needs a directory}"; shift 2 ;;
        --abis) ABIS="${2:?--abis needs a list}"; shift 2 ;;
        --copy) COPY=1; shift ;;
        *) echo "usage: build-android.sh --out DIR [--abis arm64-v8a,x86_64] [--copy]" >&2; exit 2 ;;
    esac
done
[ -n "$OUT" ] || { echo "usage: build-android.sh --out DIR [--abis arm64-v8a,x86_64] [--copy]" >&2; exit 2; }

rust_target() {
    case "$1" in
        arm64-v8a) echo aarch64-linux-android ;;
        x86_64) echo x86_64-linux-android ;;
        *) echo "error: ABI $1 is not built; the library ships arm64-v8a and x86_64" >&2; return 1 ;;
    esac
}

abis=()
targets=()
IFS=', ' read -ra abis <<< "$ABIS"
[ "${#abis[@]}" -gt 0 ] || { echo "error: --abis is empty" >&2; exit 2; }
for abi in "${abis[@]}"; do
    targets+=("$(rust_target "$abi")")
done

# One build at a time per cargo target directory, from cargo through the copies
# below: cargo's own lock ends when cargo does, and another build sharing the
# directory (a second app, or a measurement build beside a release one) would
# replace the uplifted libpnp.so and libpnp-alloc.so before this one copies them.
# A kernel lock (flock, through perl, which macOS and Linux have) on a file in the
# directory, held by this shell's descriptor 9 until the script exits, so a killed
# build leaves nothing behind.
mkdir -p "$TARGET_DIR"
exec 9>>"$TARGET_DIR/.pnp-build.lock"
if ! perl -MFcntl=:flock -e 'open(my $f, ">&=", 9) or die "fd 9: $!"; exit(flock($f, LOCK_EX | LOCK_NB) ? 0 : 1)'; then
    echo "waiting for another build in $TARGET_DIR to finish"
    perl -MFcntl=:flock -e 'open(my $f, ">&=", 9) or die "fd 9: $!"; flock($f, LOCK_EX) or die "flock: $!"'
fi

if [ "$COPY" = "0" ]; then
    # Without descriptor 9, so nothing cargo starts (a compiler cache's server under
    # RUSTC_WRAPPER) can keep the lock after this script.
    PNP_ANDROID_TARGETS="${targets[*]}" "$ROOT/ci/cross-build.sh" android-ffi 9>&-
fi

# The NDK's binutils, from the one discovery android-build.sh does.
eval "$("$RUST/crates/gpu/pnp-vulkan/android-build.sh" --env aarch64-linux-android)"
# shellcheck disable=SC2154  # CC_aarch64_linux_android is one of the exports the eval above defines
TOOLS="$(dirname "$CC_aarch64_linux_android")"
STRIP="$TOOLS/llvm-strip"
READELF="$TOOLS/llvm-readelf"
NDK_REVISION="$(sed -n 's/^Pkg\.Revision *= *//p' "$TOOLS/../../../../../source.properties" 2>/dev/null || true)"
if [ "$NDK_REVISION" != "${PNP_ANDROID_NDK_REVISION:-27.2.12479018}" ]; then
    echo "error: the NDK at $TOOLS is ${NDK_REVISION:-of no known revision}, not ${PNP_ANDROID_NDK_REVISION:-27.2.12479018} (r27c);" >&2
    echo "       set ANDROID_NDK_HOME to an r27c NDK, or PNP_ANDROID_NDK_REVISION to build with this one" >&2
    exit 1
fi

# The functions pnp_bench.h declares beyond pnp.h: a release library exports none.
fn_names() { grep -oE '\bpnp_[a-z0-9_]+[[:space:]]*\(' "$1" | tr -d ' (\t' | sort -u; }
BENCH_ONLY="$(comm -23 <(fn_names "$RUST/crates/host/pnp-ffi/include/pnp_bench.h") <(fn_names "$RUST/crates/host/pnp-ffi/include/pnp.h"))"

rm -rf "$OUT/jniLibs" "$OUT/symbols" "$OUT/include"
mkdir -p "$OUT/include"
cp "$RUST/crates/host/pnp-ffi/include/pnp.h" "$OUT/include/pnp.h"
if [ "${PNP_BENCH:-0}" = "1" ]; then
    cp "$RUST/crates/host/pnp-ffi/include/pnp_bench.h" "$OUT/include/pnp_bench.h"
fi
node "$ROOT/packages/scripts/check-native-exports.mjs" "$OUT/include/pnp.h"

status=0
for abi in "${abis[@]}"; do
    target="$(rust_target "$abi")"
    # cross-build.sh keeps the package build under this name as well, because
    # the other variants it can build write the same libpnp.so.
    src="$TARGET_DIR/$target/release/libpnp-alloc.so"
    [ -f "$src" ] || { echo "error: $src missing; run without --copy" >&2; exit 1; }
    if [ "${PNP_BENCH:-0}" = "1" ] && ! grep -q " T pnp_fixture_prove_tx$" <<< "$("$TOOLS/llvm-nm" -D --defined-only "$src")"; then
        echo "error: $src has no pnp_fixture_prove_tx; PNP_BENCH=1 with --copy needs a bench build" >&2
        exit 1
    fi
    PNP_NM="$TOOLS/llvm-nm" node "$ROOT/packages/scripts/check-native-exports.mjs" "$src"
    if [ "${PNP_BENCH:-0}" != "1" ]; then
        leaked="$(comm -12 <(echo "$BENCH_ONLY") <("$TOOLS/llvm-nm" -D --defined-only "$src" | awk '{ print $NF }' | sort -u))"
        [ -z "$leaked" ] || { echo "error: $src is a measurement build (it exports $(echo "$leaked" | tr '\n' ' ')); build without PNP_BENCH" >&2; exit 1; }
    fi

    mkdir -p "$OUT/jniLibs/$abi" "$OUT/symbols/$abi"
    cp "$src" "$OUT/symbols/$abi/libpnp.so"
    dst="$OUT/jniLibs/$abi/libpnp.so"
    "$STRIP" --strip-all -o "$dst" "$src"

    while read -r align; do
        if (( align % 16384 != 0 )); then
            echo "error: $dst: LOAD segment alignment $align is not a multiple of 16 KiB" >&2
            status=1
        fi
    done < <("$READELF" -lW "$dst" | awk '$1 == "LOAD" { print $NF }')
    if grep -Eq '\.(symtab|debug_[a-z_]+)[[:space:]]' <<< "$("$READELF" -SW "$dst")"; then
        echo "error: $dst still has a symbol table or debug sections" >&2
        status=1
    fi
    grep -q "Build ID" <<< "$("$READELF" -nW "$dst")" || { echo "error: $dst has no GNU build ID" >&2; status=1; }
    node "$ROOT/packages/scripts/check-no-home-paths.mjs" "$dst" "$OUT/symbols/$abi/libpnp.so" >/dev/null || status=1
    soname="$("$READELF" -dW "$dst" | sed -n 's/.*(SONAME).*\[\(.*\)\]/\1/p')"
    if [ "$soname" != "libpnp.so" ]; then
        echo "error: $dst has soname '$soname', not libpnp.so" >&2
        status=1
    fi
    printf '    %-10s libpnp.so  %10d bytes built  %10d bytes stripped  needs %s\n' \
        "$abi" "$(wc -c < "$src")" "$(wc -c < "$dst")" \
        "$("$READELF" -dW "$dst" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' | tr '\n' ' ')"
done
[ "$status" = "0" ] || exit 1

# What the libraries were built against, for the prefab metadata: the API
# level of the clang wrapper and the NDK's major version.
api="$(basename "$CC_aarch64_linux_android" | sed -n 's/^aarch64-linux-android\([0-9]*\)-clang$/\1/p')"
ndk_major="${NDK_REVISION%%.*}"
[ -n "$api" ] && [ -n "$ndk_major" ] || { echo "error: cannot tell the API level ($api) or the NDK version ($ndk_major) from $TOOLS" >&2; exit 1; }
printf 'android.api=%s\nndk.major=%s\nbench=%s\n' "$api" "$ndk_major" "${PNP_BENCH:-0}" > "$OUT/native.properties"
echo "    include/$(cd "$OUT/include" && ls | tr '\n' ' ')"
echo "    API $api, NDK $ndk_major"
echo
echo "ok: $OUT"
