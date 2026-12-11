#!/usr/bin/env bash
#
# Build pnp-vulkan for the Android ABIs. This is the regression gate for the
# Android build failure (`c_char` is `u8` there, not `i8`).
#
#   ./android-build.sh                 both ABIs
#   ./android-build.sh aarch64-linux-android
#   ./android-build.sh --tests aarch64-linux-android    test binaries too
#
# Builds the EXAMPLES as well as the library: a library that nothing can run
# proves nothing on a device.
#
# The NDK is auto-discovered; set ANDROID_NDK_HOME to override. Three separate
# consumers need to be told about the toolchain and they do not read each
# other's variables:
#
#   CARGO_TARGET_<T>_LINKER   cargo, for the final link
#   CC_<t> / AR_<t>           the `cc` crate, which compiles blst's C and its
#                             aarch64 assembly
#   CFLAGS_<t>                anything that reads flags directly
#
# Using the api-versioned clang wrapper (…android24-clang) rather than bare
# clang is what supplies --target and the sysroot; bare clang links against the
# host.
#
# `glslc` runs on the HOST, always: build.rs is a build dependency, so the
# shader compiler never enters the Android artefact. That is the point of
# moving it out of the runtime — the prototype's `shaderc` runtime dependency
# is why this build did not exist.

set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

discover_ndk() {
    local c
    for c in "${ANDROID_NDK_HOME:-}" "${ANDROID_NDK_ROOT:-}" "${NDK_HOME:-}" "${ANDROID_NDK:-}"; do
        [ -n "$c" ] && [ -d "$c/toolchains/llvm/prebuilt" ] && { echo "$c"; return 0; }
    done
    local sdk versioned pinned
    for sdk in "${ANDROID_SDK_ROOT:-}" "${ANDROID_HOME:-}" "$HOME/Library/Android/sdk" \
               "$HOME/Android/Sdk" "/usr/local/lib/android/sdk" "/opt/android-sdk"; do
        [ -n "$sdk" ] || continue
        # The NDK a release is built with (r27c) when the SDK has it, else the
        # newest; scripts/build-android.sh refuses any other for the AAR.
        pinned="$sdk/ndk/${PNP_ANDROID_NDK_REVISION:-27.2.12479018}"
        [ -d "$pinned/toolchains/llvm/prebuilt" ] && { echo "$pinned"; return 0; }
        if [ -d "$sdk/ndk" ]; then
            while IFS= read -r versioned; do
                [ -d "$versioned/toolchains/llvm/prebuilt" ] || continue
                echo "$versioned"; return 0
            done < <(find "$sdk/ndk" -maxdepth 1 -mindepth 1 -type d | sort -Vr)
        fi
    done
    return 1
}

NDK="$(discover_ndk)" || { echo "error: no Android NDK found; set ANDROID_NDK_HOME" >&2; exit 1; }
PREBUILT=""
for c in "$NDK"/toolchains/llvm/prebuilt/*/; do
    [ -x "${c}bin/clang" ] && { PREBUILT="${c%/}"; break; }
done
[ -n "$PREBUILT" ] || { echo "error: $NDK has no usable toolchain" >&2; exit 1; }
TOOLS="$PREBUILT/bin"
API="${PNP_ANDROID_API:-24}"

# `--tests` builds the test binaries as well, for pushing to a device with adb.
# Same NDK environment either way, which is the reason it is a flag here rather
# than a command someone has to reconstruct by hand.
WHAT=build
case "${1:-}" in
    --tests) WHAT=tests; shift ;;
    --env)   WHAT="env"; shift ;;
esac

TARGETS=("${@:-aarch64-linux-android x86_64-linux-android}")
read -ra TARGETS <<< "${TARGETS[*]}"

# `--env` prints the toolchain environment and exits, so anything else that
# cross-builds for Android uses THIS discovery rather than a second copy of it.
# The second copy is how a build script and a CI job drift apart.
if [ "$WHAT" = "env" ]; then
    for target in "${TARGETS[@]}"; do
        suffix="$(echo "$target" | tr 'a-z-' 'A-Z_')"
        # Underscores, not the hyphenated spelling this script uses inline. Both
        # are honoured by the `cc` crate, but only one is a valid shell
        # identifier: `export CC_aarch64-linux-android=...` is a syntax error,
        # and `env CC_aarch64-linux-android=...` is not, which is why the
        # difference does not show up until something tries to `eval` this.
        under="$(echo "$target" | tr '-' '_')"
        cc="$TOOLS/${target}${API}-clang"
        echo "export CARGO_TARGET_${suffix}_LINKER=$cc"
        echo "export CC_${under}=$cc"
        echo "export CXX_${under}=$TOOLS/${target}${API}-clang++"
        echo "export AR_${under}=$TOOLS/llvm-ar"
        echo "export RANLIB_${under}=$TOOLS/llvm-ranlib"
        echo "export CFLAGS_${under}='-fPIC -O3'"
    done
    exit 0
fi

echo "NDK        $NDK"
echo "API level  $API"
echo "targets    ${TARGETS[*]}"
echo

if [ "$WHAT" = "tests" ]; then
    CARGO_CMD=(test)
    CARGO_ARGS=(--no-run)
else
    CARGO_CMD=(build)
    CARGO_ARGS=(--examples)
fi

for target in "${TARGETS[@]}"; do
    suffix="$(echo "$target" | tr 'a-z-' 'A-Z_')"
    cc="$TOOLS/${target}${API}-clang"
    [ -x "$cc" ] || { echo "error: $cc missing" >&2; exit 1; }
    echo "==> $target"
    # Non-fatal: an offline CI image has the target preinstalled and
    # `rustup target add` would be the only thing in this script that
    # needs the network.
    rustup target add "$target" >/dev/null 2>&1 || true
    env \
        "CARGO_TARGET_${suffix}_LINKER=$cc" \
        "CC_${target}=$cc" \
        "CXX_${target}=$TOOLS/${target}${API}-clang++" \
        "AR_${target}=$TOOLS/llvm-ar" \
        "RANLIB_${target}=$TOOLS/llvm-ranlib" \
        "CFLAGS_${target}=-fPIC -O3" \
        cargo "${CARGO_CMD[@]}" --release -p pnp-vulkan --target "$target" \
            --manifest-path "$HERE/Cargo.toml" "${CARGO_ARGS[@]}"
done
echo
[ "$WHAT" = "tests" ] && { echo "ok — the test binaries are under target/<target>/release/deps; push them to a device with adb and run them there"; exit 0; }
for target in "${TARGETS[@]}"; do
    bin="$HERE/../../../target/$target/release/examples/vulkan_vs_blst"
    [ -f "$bin" ] && printf '    %-28s %8.2f MiB\n' \
        "$target/vulkan_vs_blst" "$(echo "scale=2; $(wc -c < "$bin") / 1048576" | bc)"
done
echo "ok"
