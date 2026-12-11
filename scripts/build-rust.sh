#!/usr/bin/env bash
#
# Build the prover static library for iOS and wrap it in an XCFramework.
#
#   ./scripts/build-rust.sh              device + simulator (Apple Silicon)
#   ./scripts/build-rust.sh device       device only, for a faster edit loop
#   ./scripts/build-rust.sh libs         the two static libraries ONLY — no xcframework,
#                                        no Metal step: what a box without Xcode can do.
#                                        Prints each archive's path,
#                                        size and pnp_* exports (nm), the tx entries named.
#
#   PNP_LTO_STATICLIB=0 ./scripts/build-rust.sh
#                                    the plain `cargo build` archive (no LTO, 658
#                                    members) instead of the default `cargo rustc
#                                    --crate-type staticlib` one — for an A/B only;
#                                    see the loop below. `libs` ignores it.
#
#   PNP_IOS_SYSROOT=<dir|clt>        `libs` only. The sysroot to compile the C objects
#                                    (blst, ring) against when `xcrun --sdk iphoneos`
#                                    does not answer — Xcode absent, or installed but
#                                    its licence not yet accepted (`sudo xcodebuild
#                                    -license accept`). A directory is used as SDKROOT
#                                    as is; `clt` is the Command Line Tools' macOS SDK.
#                                    That works because those C files are freestanding
#                                    (no framework, no libc call the two SDKs disagree
#                                    on) and the Rust objects need no SDK at all — the
#                                    archives are tagged for iOS / the simulator by the
#                                    `-target`, not the sysroot (otool -l: platform 2 /
#                                    7, minos 16.0).
#                                    Never the default: the script says when it did it.
#
#   PNP_BENCH=1 ./scripts/build-rust.sh
#                                    the measurement build, for a measurement app only:
#                                    pnp-ffi's `bench` feature adds the entries of
#                                    pnp_bench.h (the embedded fixtures, the legacy
#                                    runners, explicit arm selection), and the
#                                    xcframework carries that header and its
#                                    `PnpBench` module. A shipped library is built
#                                    without it and carries pnp.h alone.
#
# The allocator is a BUILD choice: `pnp-ffi`'s default `alloc` feature
# installs `pnp_alloc::Mmap` as the `#[global_allocator]`.
#
# Requires full Xcode, not just Command Line Tools: the iOS SDK ships with
# Xcode. Check with `xcode-select -p` — it must point inside Xcode.app.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUST="$ROOT/rust"
WHAT="${1:-all}"
if [ "$WHAT" != "all" ] && [ "$WHAT" != "device" ] && [ "$WHAT" != "libs" ]; then
  echo "usage: $0 [all|device|libs]" >&2
  exit 2
fi

# The iOS SDK lives in Xcode, not the Command Line Tools. If xcode-select points
# at the CLT — which is the default on a machine that has both — point this
# build at Xcode explicitly rather than demanding `sudo xcode-select -s`.
if ! xcrun --sdk iphoneos --show-sdk-path >/dev/null 2>&1; then
  for candidate in /Applications/Xcode*.app; do
    if [ -d "$candidate/Contents/Developer/Platforms/iPhoneOS.platform" ]; then
      export DEVELOPER_DIR="$candidate/Contents/Developer"
      break
    fi
  done
fi

# `libs` without an answering SDK: the sysroot fallback (header), else the
# same error as every other mode.
SYSROOT_NOTE=""
if [ "$WHAT" = "libs" ] && ! xcrun --sdk iphoneos --show-sdk-path >/dev/null 2>&1; then
  unset DEVELOPER_DIR
  case "${PNP_IOS_SYSROOT:-}" in
    "") ;;
    clt) SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"; export SDKROOT ;;
    *) export SDKROOT="$PNP_IOS_SYSROOT" ;;
  esac
  if [ -n "${SDKROOT:-}" ]; then
    SYSROOT_NOTE="SDKROOT=$SDKROOT (PNP_IOS_SYSROOT=${PNP_IOS_SYSROOT}: the C objects were compiled against this sysroot, not an iOS SDK — see the header)"
    echo "note: $SYSROOT_NOTE"
  fi
fi

if [ -z "${SDKROOT:-}" ] && ! xcrun --sdk iphoneos --show-sdk-path >/dev/null 2>&1; then
  cat >&2 <<'EOF'
error: the iOS SDK is not available.

  Install Xcode from the App Store. If it is already installed, this script
  looks for it in /Applications; set DEVELOPER_DIR by hand otherwise:

      export DEVELOPER_DIR=/path/to/Xcode.app/Contents/Developer

  If xcrun answers "You have not agreed to the Xcode license agreements",
  accept it once: sudo xcodebuild -license accept.

  For the static libraries alone, without any iOS SDK:

      PNP_IOS_SYSROOT=clt ./scripts/build-rust.sh libs

EOF
  exit 1
fi

# Rust defaults to iOS 10.0, while blst's C objects are compiled against the
# installed SDK. Linking the two leaves `___chkstk_darwin` undefined; pinning a
# modern floor for both fixes it. Keep this in step with the deployment
# target of the app that links the library.
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-16.0}"
if [ -n "${SDKROOT:-}" ]; then
  echo "SDK: none (sysroot fallback), deployment target $IPHONEOS_DEPLOYMENT_TARGET"
else
  echo "SDK: $(xcrun --sdk iphoneos --show-sdk-version), deployment target $IPHONEOS_DEPLOYMENT_TARGET"
fi

TARGETS=(aarch64-apple-ios)
if [ "$WHAT" != "device" ]; then
  TARGETS+=(aarch64-apple-ios-sim)
fi

# Every mode builds the staticlib alone (`cargo rustc --crate-type staticlib`,
# fat LTO — the comment at the loop below); PNP_LTO_STATICLIB=0 is the plain
# `cargo build` archive for an A/B. `libs` cannot take the opt-out: a plain
# `cargo build` would also link the cdylib, which needs an iOS SDK to link
# against — the one thing that mode is for doing without.
PNP_LTO_STATICLIB="${PNP_LTO_STATICLIB:-1}"
if [ "$WHAT" = "libs" ] && [ "$PNP_LTO_STATICLIB" != "1" ]; then
  echo "note: libs builds the staticlib alone; PNP_LTO_STATICLIB=$PNP_LTO_STATICLIB ignored"
  PNP_LTO_STATICLIB=1
fi

FEATURES=()
echo "allocator: pnp-alloc (anonymous mmap)"

# PNP_BENCH=1: the measurement entries (include/pnp_bench.h: the embedded proof
# fixtures, the legacy proof runners, explicit arm selection, stage diagnostics)
# for the measurement harness only. Not in a shipped library: pnp-ffi's `bench`
# feature pulls the test crates in. The xcframework's headers then carry
# pnp_bench.h and its module (`import PnpBench`); without it they carry pnp.h
# alone.
BENCH="${PNP_BENCH:-0}"
if [ "$BENCH" = "1" ]; then
  FEATURES+=(--features bench)
  echo "bench: the measurement entries are included (harness build, not for shipping)"
fi

for target in "${TARGETS[@]}"; do
  echo "==> $target"
  rustup target add "$target" >/dev/null
  # `${FEATURES[@]+"${FEATURES[@]}"}`, not `"${FEATURES[@]}"`: an empty array
  # under `set -u` is "unbound variable" on the bash 3.2 macOS ships, which
  # made the default (pnp-alloc) build fail before it compiled anything.
  #
  # PNP_LTO_STATICLIB=1 (the default): `cargo rustc --crate-type staticlib`
  # instead of `cargo build`. pnp-ffi declares three crate types, and with
  # an rlib among them cargo does not apply the release profile's fat LTO to
  # the staticlib — the archive is every dependency's own objects, 658
  # members and 584 MB per slice (369 MB without debug info). Restricting
  # the crate type on the command line lets LTO run: one object, 146 MB with
  # debug info and 23.7 MB without (measured on
  # aarch64-apple-ios-sim), and an app links the same ~7 MB from either.
  # The default, so that the measured and the shipped builds are the same
  # archive. PNP_LTO_STATICLIB=0 is the plain archive, for an A/B; the time
  # difference between the two is not measured on any target.
  #
  # `--cfg chacha20_force_neon`: chacha20 0.9.1, the sealed
  # scratch's cipher (pnp-store), compiles its NEON backend only under this
  # cfg and runs the portable one on every aarch64 build otherwise. The
  # keystream is the same, so the bytes are; the scratch never leaves the
  # process anyway. Appended to whatever the caller set for the target.
  rustflags_var="CARGO_TARGET_$(echo "$target" | tr 'a-z-' 'A-Z_')_RUSTFLAGS"
  rustflags_prev="${!rustflags_var:-}"
  # scripts/path-remap.sh: the build machine's paths out of the archive's
  # panic locations. Assigned before the export, so that its failure stops the
  # script under `set -e` (inside `export` its status would be lost).
  remap="$("$ROOT/scripts/path-remap.sh")"
  export "$rustflags_var=${rustflags_prev:+$rustflags_prev }--cfg chacha20_force_neon $remap"
  # The C and assembly objects (blst, ring) keep their debug information in a
  # static library, with the paths they were compiled from: the same pairs for
  # the C compiler, which the `cc` crate reads from CFLAGS_<target>.
  cflags_var="CFLAGS_$(echo "$target" | tr '-' '_')"
  cflags_prev="${!cflags_var:-}"
  cremap="$("$ROOT/scripts/path-remap.sh" --cflags)"
  export "$cflags_var=${cflags_prev:+$cflags_prev }$cremap"
  if [ "${PNP_LTO_STATICLIB:-1}" = "1" ]; then
    cargo rustc --release -p pnp-ffi --lib --target "$target" --manifest-path "$RUST/Cargo.toml" ${FEATURES[@]+"${FEATURES[@]}"} --crate-type staticlib
  else
    cargo build --release -p pnp-ffi --target "$target" --manifest-path "$RUST/Cargo.toml" ${FEATURES[@]+"${FEATURES[@]}"}
  fi
done

# RN-XCFRAMEWORK-OUT (below) reads the same variable; `libs` stops here.
TARGET_DIR="${CARGO_TARGET_DIR:-$RUST/target}"

# No path of the build machine in what ships (packages/scripts/check-no-home-paths.mjs).
for target in "${TARGETS[@]}"; do
  node "$ROOT/packages/scripts/check-no-home-paths.mjs" "$TARGET_DIR/$target/release/libpnp.a"
done

# The archive's path, size, member count and pnp_* exports, the application-API
# entries named (`ok` / `MISSING`). `--no-llvm-bc`: the objects of a
# `cargo build` archive (the PNP_LTO_STATICLIB=0 archive) carry an `__LLVM,__bitcode`
# section — rustc embeds bitcode for a downstream LTO when an rlib is among
# the crate types — written by rustc's LLVM (22 for rustc 1.98), which
# Xcode's older nm cannot parse ("Unknown attribute kind (105)"): with the
# reader on, nm lists NOTHING for those members and the table would say
# every entry is missing. The linker ignores the section. nm also exits 1
# on a member without a symbol table (the LTO archive's __.SYMDEF) while
# listing the rest; under pipefail that would be the script's exit.
print_exports() {
  local target="$1" lib="$2" exports
  exports="$( (nm --no-llvm-bc -g "$lib" 2>/dev/null || true) | awk '$2 == "T" && $3 ~ /^_pnp_/ {print $3}' | sort -u)"
  printf '%-22s %s  %d bytes  %d members  %d pnp_* exports\n' "$target" "$lib" "$(wc -c < "$lib")" \
    "$(ar t "$lib" 2>/dev/null | grep -vc '^__.SYMDEF')" "$(echo "$exports" | grep -c .)"
  local syms=(_pnp_version _pnp_prove_tx _pnp_check_tx _pnp_estimate_tx _pnp_prove_tx_files
              _pnp_check_tx_files _pnp_estimate_tx_files _pnp_tx_last_error
              _pnp_pause _pnp_resume _pnp_estimate _pnp_progress _pnp_events _pnp_artefacts_fetch)
  [ "$BENCH" = "1" ] && syms+=(_pnp_fixture_prove_tx)
  for sym in "${syms[@]}"; do
    if grep -qx "$sym" <<< "$exports"; then printf '    %-24s ok\n' "$sym"; else printf '    %-24s MISSING\n' "$sym"; fi
  done
}

# `libs`: the archives and what they export, then out — the xcframework and
# the Metal profiles are Xcode's (`xcodebuild -create-xcframework`, the Metal
# toolchain), so they are what waits for a full Xcode.
if [ "$WHAT" = "libs" ]; then
  echo
  for target in "${TARGETS[@]}"; do
    print_exports "$target" "$TARGET_DIR/$target/release/libpnp.a"
  done
  echo
  [ -n "$SYSROOT_NOTE" ] && echo "note: $SYSROOT_NOTE"
  echo "built the static libraries only; the xcframework needs Xcode: ./scripts/build-rust.sh"
  exit 0
fi

# Optional bundled immutable Metal programs. Device libraries are validated at
# load time; a simulator or incompatible device compiles the source fallback.
# Set PNP_BUNDLE_METAL=0 when the optional Xcode Metal toolchain is unavailable
# — since Xcode 26 it is a separate download (`xcodebuild -downloadComponent
# MetalToolchain`), and without it `xcrun -sdk iphoneos metal` answers "cannot
# execute tool 'metal' due to missing Metal Toolchain"; the step is skipped
# with a note then, and any profiles already under MetalProfiles/ stay.
if [ "${PNP_BUNDLE_METAL:-1}" = "1" ]; then
  if xcrun -sdk iphoneos -f metal >/dev/null 2>&1 && xcrun -sdk iphoneos metal --version >/dev/null 2>&1; then
    python3 "$RUST/crates/gpu/pnp-metal/tools/build_metallibs.py" \
      --sdk iphoneos --output "$ROOT/ios/PnpHarness/MetalProfiles" --scan 512 1024
  else
    echo "note: the Metal toolchain is not installed (xcodebuild -downloadComponent MetalToolchain); the Metal profiles were not rebuilt"
  fi
fi

OUT="$ROOT/ios/Pnp.xcframework"
rm -rf "$OUT"

# RN-XCFRAMEWORK-OUT: the libraries come from wherever cargo put them. With
# CARGO_TARGET_DIR set (packages/react-native/ios/build-rust.sh, CI) they are
# not under rust/target, and an xcframework assembled from a stale
# rust/target would be a build of some earlier tree. (TARGET_DIR: above.)

# The headers the framework carries: pnp.h and the module map of the Pnp
# module; a bench build adds pnp_bench.h and the PnpBench module, which a shipped
# library must not name.
HEADERS="$TARGET_DIR/pnp-xcframework-headers"
INCLUDE="$RUST/crates/host/pnp-ffi/include"
rm -rf "$HEADERS"
mkdir -p "$HEADERS"
cp "$INCLUDE/pnp.h" "$HEADERS/"
if [ "$BENCH" = "1" ]; then
  cp "$INCLUDE/pnp_bench.h" "$INCLUDE/module.modulemap" "$HEADERS/"
else
  printf 'module Pnp {\n    header "pnp.h"\n    export *\n}\n' > "$HEADERS/module.modulemap"
fi

ARGS=()
for target in "${TARGETS[@]}"; do
  ARGS+=(-library "$TARGET_DIR/$target/release/libpnp.a" -headers "$HEADERS")
done

xcodebuild -create-xcframework "${ARGS[@]}" -output "$OUT"

echo
for target in "${TARGETS[@]}"; do
  case "$target" in
    aarch64-apple-ios) slice=ios-arm64 ;;
    aarch64-apple-ios-sim) slice=ios-arm64-simulator ;;
  esac
  print_exports "$target" "$OUT/$slice/libpnp.a"
done
echo
echo "built $OUT"
echo "next: (cd ios && xcodegen generate && open PnpHarness.xcodeproj)"
