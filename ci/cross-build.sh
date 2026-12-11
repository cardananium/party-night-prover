#!/usr/bin/env bash
#
# Build the crates that actually ship on a phone, for that phone's targets.
#
#   ./ci/cross-build.sh android
#   ./ci/cross-build.sh android-ffi     # only libpnp.so per ABI, for packages/react-native
#   ./ci/cross-build.sh ios
#   ./ci/cross-build.sh linux-musl      # aarch64, static: the cgroup ceiling run
#
# WHY THIS EXISTS
#
# `pnp-caps` did not COMPILE for Android for an unknown length of time. `GpuCaps`
# grew three fields, the Linux probe was never updated, and CI was green
# throughout — because the only Android job built `-p pnp-vulkan`, which does not
# depend on `pnp-caps`. Every memory decision on a phone runs through
# `Capabilities::probe`, so the entire policy layer was absent on the target and
# nothing said so.
#
# The lesson is not "add pnp-caps". It is that the SET of crates a phone runs is
# a fact worth writing down, because deriving it from one backend's dependency
# graph is how a crate falls out of it silently.

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUST="$ROOT/rust"
WHAT="${1:?usage: cross-build.sh android|android-ffi|ios|linux-musl}"

# The list. Everything here is reachable from a mobile embedder at runtime.
# `pnp-selfcheck` is last because it depends on most of the others and is the
# thing CI then RUNS in a simulator.
PKGS=(
  pnp-metrics       # the memory instrument
  pnp-alloc         # the allocator that gives memory back
  pnp-caps          # what the device is
  pnp-policy        # what to do about it
  pnp-admit         # whether it can prove this key at all, and what is missing
  pnp-accel         # the MSM seam
  pnp-conformance   # the prover, and the goldens it is checked against
  pnp-selfcheck     # all of the above, exercised
)

# The rustc flags every Android build gets, composed for each target after
# whatever the caller set in CARGO_TARGET_<T>_RUSTFLAGS (RN-ANDROID-FFI below
# says why the first two exist):
#
#   max-page-size=16384    every Android ELF this script links — the shipped
#                          cdylib, the measurement binaries and the test
#                          binaries alike; a 16 KiB-page device (Android 15)
#                          refuses a 4 KiB-aligned one;
#   soname=libpnp.so       so a consumer linking the file by path records the
#                          name, not the path (harmless on an executable:
#                          one DT_SONAME entry the loader ignores — set for
#                          every Android build so that nothing is recompiled
#                          between the binaries and the cdylib);
#   build-id=sha1          a GNU build ID, so a tombstone's frames and the
#                          release's native-symbols zip match by BuildId;
#   path-remap.sh          the build machine's paths out of the panic
#                          locations (the registry, the forks, std's sources):
#                          scripts/path-remap.sh, which says why; its --cflags
#                          pairs go into CFLAGS_<target> for the C objects;
#   chacha20_force_neon    aarch64 only. chacha20 0.9.1, the sealed scratch's
#                          cipher (pnp-store), compiles its NEON backend only
#                          under this cfg and runs the portable one otherwise.
#                          Same keystream, same bytes; the scratch never
#                          leaves the process.
#
# No `+lse`: minSdk 24 admits ARMv8.0 cores (Cortex-A53/A72), where an LSE
# instruction is SIGILL. `+outline-atomics` is not added either: two
# questions are open, whether rustc's aarch64-linux-android
# spec already carries it (`rustc --print cfg --target aarch64-linux-android
# | grep outline`) and whether the NDK's compiler-rt resolves the
# `__aarch64_*` helpers in a cargo link (compiler_builtins has them for
# target_os = "linux" only).
android_rustflags() {
    local target="$1" suffix var cvar cflags cremap remap enc
    local words=()
    local US=$'\x1f'
    suffix="$(echo "$target" | tr 'a-z-' 'A-Z_')"
    # The same pairs for the C compiler (the cc crate reads CFLAGS_<target>,
    # which android-build.sh --env sets): the C and assembly objects' __FILE__
    # and debug information are remapped by construction, not only stripped. As
    # shell words, with CC_SHELL_ESCAPED_FLAGS=1 only when a path needs quoting
    # (a source tree under a directory with a space in its name): otherwise the
    # variable is exactly the plain form.
    cvar="CFLAGS_$(echo "$target" | tr '-' '_')"
    cflags="${!cvar:-}"
    case "$cflags" in
        *-ffile-prefix-map=*) ;;
        *) cremap="$("$ROOT/scripts/path-remap.sh" --cflags-shell)"
           case "$cremap" in *"'"*) export CC_SHELL_ESCAPED_FLAGS=1 ;; esac
           export "$cvar=${cflags:+$cflags }$cremap" ;;
    esac
    # One list for the target, in CARGO_ENCODED_RUSTFLAGS (words joined by 0x1f,
    # so a path with whitespace passes; with --target it reaches the target's
    # crates only, as the target's RUSTFLAGS do): whatever the caller set in
    # CARGO_TARGET_<T>_RUSTFLAGS first, then these, in the order the target's
    # RUSTFLAGS had them. Composed afresh for every target and every call; the
    # caller's variable is read, never changed, so a flag already in it (a
    # max-page-size an Android developer sets for their own builds) no longer
    # stands in for the rest.
    var="CARGO_TARGET_${suffix}_RUSTFLAGS"
    read -ra words <<< "${!var:-}"
    words+=("-C" "link-arg=-Wl,-z,max-page-size=16384" "-C" "link-arg=-Wl,-soname,libpnp.so" "-C" "link-arg=-Wl,--build-id=sha1")
    remap="$("$ROOT/scripts/path-remap.sh" --encoded)"
    enc="$(IFS="$US"; echo "${words[*]}")$US$remap"
    case "$target" in aarch64-*) enc="$enc${US}--cfg${US}chacha20_force_neon" ;; esac
    export CARGO_ENCODED_RUSTFLAGS="$enc"
}

# RUSTFLAGS and its variants would replace (or be replaced by) the flags above
# without a word; an Android build refuses them.
refuse_global_rustflags() {
    local v
    for v in RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS; do
        if [ -n "${!v:-}" ]; then
            echo "error: $v is set; it would replace the Android flags this build sets (16 KiB pages, the soname, the path remaps). Unset it; CARGO_TARGET_<triple>_RUSTFLAGS is added to them instead." >&2
            exit 2
        fi
    done
}

# pnp-ffi on its own, the way an embedder links it.
build_ffi_variants() {
    local target="$1" only="${2:-all}"
    local extra=()
    [ "$only" = "lib" ] && extra+=(--lib)
    echo "==> $target  pnp-ffi, default (pnp-alloc)"
    cargo build --release --target "$target" --manifest-path "$RUST/Cargo.toml" \
        -p pnp-ffi ${extra[@]+"${extra[@]}"}
}

# `$2` is "lib" to build only library targets.
#
# The iOS DEVICE target needs that. A plain command-line executable cannot be
# linked for aarch64-apple-ios at all — the link fails with "symbol(s) not found
# for architecture arm64", because there is no CLI runtime environment on a
# device; code ships as a static library inside an app, which is exactly what
# scripts/build-rust.sh produces. The simulator has no such restriction, which is why
# it is the target CI actually runs.
build_for() {
    local target="$1" only="${2:-all}"
    echo "==> $target${2:+ ($2 only)}"
    local args=()
    for p in "${PKGS[@]}"; do
        # pnp-selfcheck is a binary and has no library target: a lib-only build
        # leaves it out.
        [ "$only" = "lib" ] && [ "$p" = "pnp-selfcheck" ] && continue
        args+=(-p "$p")
    done
    [ "$only" = "lib" ] && args+=(--lib)
    cargo build --release --target "$target" --manifest-path "$RUST/Cargo.toml" "${args[@]}"
}

# The Linux ceiling build: a static
# aarch64-unknown-linux-musl binary that runs in Alpine under Docker's
# cgroup (`--memory=1g --memory-swap=1g`), which is the only hard RAM
# ceiling a Mac can impose. The recipe is verified on blst (fork) and ring,
# the two C-compiling crates in the closure:
#
#   * Homebrew's clang, because Apple's has no aarch64-linux target;
#   * `-ffreestanding`, because that clang has no musl sysroot and blst's
#     vect.h includes <stdlib.h> only when hosted (`__STDC_HOSTED__`), while
#     its aarch64 assembly needs nothing;
#   * `rust-lld` with `link-self-contained=yes` and `+crt-static`, so the
#     toolchain's own musl crt1/libc.a link the binary and no cross gcc is
#     needed.
#
# Builds pnp-selfcheck (what the ceiling run executes) and, when `TESTS=1`,
# pnp-ffi's test binaries (`cargo test --no-run`), which the same Docker run
# can execute for the paged context's deployed-golden gate under the ceiling.
# The full LTO build of pnp-selfcheck is minutes.
build_linux_musl() {
    local target=aarch64-unknown-linux-musl
    local llvm="${LLVM_BIN:-/opt/homebrew/opt/llvm/bin}"
    [ -x "$llvm/clang" ] || {
        echo "error: no clang at $llvm — brew install llvm, or set LLVM_BIN" >&2
        exit 1
    }
    grep -qx "$target" <<< "$(rustup target list --installed)" || {
        echo "error: rustup target add $target" >&2
        exit 1
    }
    export CC_aarch64_unknown_linux_musl="$llvm/clang"
    export AR_aarch64_unknown_linux_musl="$llvm/llvm-ar"
    export CFLAGS_aarch64_unknown_linux_musl="--target=$target -ffreestanding"
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
    # `--cfg chacha20_force_neon`: see android_rustflags; the same cipher,
    # the same reason, on this aarch64 build.
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C link-self-contained=yes -C target-feature=+crt-static --cfg chacha20_force_neon"
    echo "==> $target  pnp-selfcheck (release, static)"
    cargo build --release --target "$target" --manifest-path "$RUST/Cargo.toml" -p pnp-selfcheck
    if [ "${TESTS:-0}" = "1" ]; then
        echo "==> $target  pnp-ffi test binaries (release, static, not run here)"
        cargo test --release --no-run --target "$target" --manifest-path "$RUST/Cargo.toml" -p pnp-ffi
    fi
    local out="${CARGO_TARGET_DIR:-$RUST/target}/$target/release"
    echo "    $out/pnp-selfcheck"
    echo "    run: docker run --rm --memory=1g --memory-swap=1g --cpus=8 \\"
    echo "           -v $out/pnp-selfcheck:/pnp-selfcheck:ro -v ~/.cache/midnight/zk-params:/zk:ro -e MIDNIGHT_PP=/zk \\"
    echo "           -v <scratch on overlay or bind, never --tmpfs>:/scratch alpine /pnp-selfcheck ...   # exit 137 = cgroup kill"
}

# RN-ANDROID-FFI: the two shared objects the Android library ships
# (scripts/build-android.sh calls this mode for bindings/android's AAR, which
# the React Native package consumes). Only
# `pnp-ffi`, only the cdylib, for the two ABIs the package declares —
# `arm64-v8a` (every phone) and `x86_64` (the emulator CI runs). The package
# build comes LAST, so that `libpnp.so` in the target directory is the one the
# package links; each variant is also kept under its own name beside it,
# because the builds write the same file and a later one silently replaces an
# earlier one.
#
# `max-page-size=16384`: Android 15 devices boot with 16 KiB pages and Play
# requires every native library of an API-35 app to load there; NDK r27's
# linker still emits 4 KiB segments unless told otherwise (r28 flips the
# default). `-soname,libpnp.so`: a Rust cdylib carries no DT_SONAME, and a
# consumer that links the file by path (CMake's IMPORTED_LOCATION, which is
# what the React Native package's CMakeLists does) then records that
# absolute path as DT_NEEDED and fails to load on the device. Both set
# through the target's flags so nothing else changes (android_rustflags).
#
# `cargo rustc --lib --crate-type cdylib`, not `cargo build --lib`: pnp-ffi
# declares staticlib, cdylib and rlib, and with an rlib among them cargo
# does not apply the release profile's fat LTO to the cdylib (the archive
# scripts/build-rust.sh measured: 658 objects instead of one). Restricting the
# crate type on the command line lets LTO run — the same file name, the
# same exports. Without it the shipped .so would have no LTO while the
# measurement binaries do, and the measured and the shipped builds would
# differ.
#
# PNP_VULKAN=1 adds a third variant, `libpnp-vulkan.so` (`--features
# vulkan`, pnp-alloc), for a whole-prover sweep arm on a phone.
# Built FIRST so the file the package copies (libpnp.so = libpnp-alloc.so)
# keeps its package allocator. The RN package includes Vulkan for its
# correctness-checked gpu:auto path; PNP_ANDROID_GPU=0 makes a CPU-only
# package. The optional sweep variant keeps its existing behavior.
#
# PNP_BENCH=1 adds pnp-ffi's `bench` feature (include/pnp_bench.h: the embedded
# proof fixtures, the legacy runners, explicit arm selection) to the package
# build, for the Android smoke's golden leg; never for a shipped package.
#
# PNP_ANDROID_TARGETS (space- or comma-separated Rust targets) builds a subset
# of the two, for an AAR restricted to one ABI (scripts/build-android.sh).
build_android_ffi() {
    local out="${CARGO_TARGET_DIR:-$RUST/target}"
    local variants="libpnp-alloc.so"
    local targets=()
    read -ra targets <<< "${PNP_ANDROID_TARGETS:-aarch64-linux-android x86_64-linux-android}"
    targets=("${targets[@]//,/ }")
    read -ra targets <<< "${targets[*]}"
    for t in "${targets[@]}"; do
        case "$t" in
            aarch64-linux-android|x86_64-linux-android) ;;
            *) echo "error: PNP_ANDROID_TARGETS names $t; the package ABIs are aarch64-linux-android and x86_64-linux-android" >&2; exit 2 ;;
        esac
    done
    for t in "${targets[@]}"; do
        eval "$("$RUST/crates/gpu/pnp-vulkan/android-build.sh" --env "$t")"
        android_rustflags "$t"
        if [ "${PNP_VULKAN:-0}" = "1" ]; then
            echo "==> $t  pnp-ffi cdylib, --features vulkan (pnp-alloc; the sweep's, never the package's)"
            cargo rustc --release --target "$t" --manifest-path "$RUST/Cargo.toml" \
                -p pnp-ffi --lib --features vulkan --crate-type cdylib
            cp "$out/$t/release/libpnp.so" "$out/$t/release/libpnp-vulkan.so"
            variants="$variants libpnp-vulkan.so"
        fi
        local package_features=()
        if [ "${PNP_ANDROID_GPU:-1}" = "1" ]; then package_features+=(--features vulkan); fi
        if [ "${PNP_BENCH:-0}" = "1" ]; then package_features+=(--features bench); fi
        echo "==> $t  pnp-ffi cdylib, package (pnp-alloc, GPU=${PNP_ANDROID_GPU:-1})"
        cargo rustc --release --target "$t" --manifest-path "$RUST/Cargo.toml" \
            -p pnp-ffi --lib ${package_features[@]+"${package_features[@]}"} --crate-type cdylib
        cp "$out/$t/release/libpnp.so" "$out/$t/release/libpnp-alloc.so"
        unset CARGO_ENCODED_RUSTFLAGS
    done
    echo
    for t in "${targets[@]}"; do
        for v in $variants; do
            printf '    %-22s %-18s %10d bytes\n' "$t" "$v" "$(wc -c < "$out/$t/release/$v")"
        done
    done
}

case "$WHAT" in
    linux-musl)
        build_linux_musl
        ;;
    android-ffi)
        refuse_global_rustflags
        build_android_ffi
        ;;
    android)
        # One discovery of the NDK, in android-build.sh, printed by `--env`. A
        # second copy here is how a build script and a CI job drift apart.
        # The same flags as the shipped cdylib on every binary (16 KiB pages,
        # the cipher's NEON backend): android_rustflags.
        refuse_global_rustflags
        for t in aarch64-linux-android x86_64-linux-android; do
            eval "$("$RUST/crates/gpu/pnp-vulkan/android-build.sh" --env "$t")"
            android_rustflags "$t"
            build_for "$t"
            build_ffi_variants "$t"
        done
        ;;
    ios)
        # The iOS SDK lives in Xcode, not the Command Line Tools, and
        # xcode-select points at the CLT by default on a machine with both.
        # Same discovery scripts/build-rust.sh does, and no `sudo xcode-select`.
        if ! xcrun --sdk iphonesimulator --show-sdk-path >/dev/null 2>&1; then
            for c in /Applications/Xcode*.app; do
                if [ -d "$c/Contents/Developer/Platforms/iPhoneSimulator.platform" ]; then
                    export DEVELOPER_DIR="$c/Contents/Developer"
                    break
                fi
            done
        fi
        xcrun --sdk iphonesimulator --show-sdk-path >/dev/null 2>&1 || {
            echo "error: no iOS SDK — this needs full Xcode, not just the CLT" >&2
            exit 1
        }
        # The deployment target the shipped library is built for
        # (scripts/build-ios-staticlib.sh; the podspec and Package.swift declare
        # 16.0): blst's C objects call ___chkstk_darwin, which a link at rustc's
        # default floor (iOS 10) cannot resolve against a current SDK.
        export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-16.0}"
        # Simulator first: it is the one CI can actually run. The device target
        # is built too, because it is the one that ships and it has a different
        # `target_os`-adjacent cfg surface.
        build_for aarch64-apple-ios-sim
        build_ffi_variants aarch64-apple-ios-sim
        build_for aarch64-apple-ios lib
        build_ffi_variants aarch64-apple-ios lib
        ;;
    *)
        echo "usage: cross-build.sh android|android-ffi|ios|linux-musl" >&2
        exit 2
        ;;
esac
echo
echo "ok"
