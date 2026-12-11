#!/bin/bash
#
# The Xcode build phase of the source build (ios/pnp-source.rb): libpnp.a for the
# platform Xcode is building, into the pod's build directory, where the
# application's link finds it (-lpnp), and pnp.h into pnp-include/ beside it. Run by the pod's script phase, before the
# module's C++ compiles; never by hand.
#
#   iphoneos         -> aarch64-apple-ios
#   iphonesimulator  -> aarch64-apple-ios-sim (arm64; the podspec excludes x86_64)
#
# The build is the sources' scripts/build-ios-staticlib.sh, the build step of the
# release's Pnp.xcframework: the pinned toolchain, fat LTO, the release's path
# remaps and NEON cfg, IPHONEOS_DEPLOYMENT_TARGET 16.0, llvm-strip --strip-debug.
# It runs in an environment of its own (Xcode's SDKROOT, PLATFORM_NAME, ARCHS and
# compiler variables would reach the host build scripts cargo compiles for macOS,
# and change the flags), with HOME, USER, TMPDIR, DEVELOPER_DIR (the Xcode that
# builds the app), CARGO_HOME, RUSTUP_HOME, the network's proxies and certificates
# and the fixture cache passed on, and PATH reduced to cargo's directory and the
# system's. cargo's configuration files (~/.cargo/config.toml) still apply. Like
# React Native's own phases it reads the app's ios/.xcode.env and .xcode.env.local
# first, so a PATH set there counts.
#
# Settings (environment, or build settings of the same name):
#   PNP_BENCH=1               the measurement build (pnp-ffi's `bench` feature:
#                             pnp_bench.h's entries, the embedded fixtures the
#                             golden checks prove); only a -src package packed
#                             with --bench carries its sources. Never for an app
#                             that ships.
#   PNP_CARGO_TARGET_DIR      cargo's target directory (default: the user cache,
#                             ~/Library/Caches/cardananium-prover/cargo-target/<version>,
#                             shared with the Android build, kept across clean builds
#                             and reinstalls, so only a changed source is rebuilt)
#   PNP_IOS_DEPLOYMENT_TARGET the oldest iOS the library links for (default 16.0)

set -euo pipefail

say() { echo "PartyNightProver: $*"; }
die() { echo "error: PartyNightProver: $*" >&2; exit 1; }

PKG="${PODS_TARGET_SRCROOT:?set by the pod script phase}"
# The sources' absolute path, which pod install resolved (ios/pnp-source.rb): a path
# relative to the pod's directory would break when that directory is a symbolic link.
SRC="${PNP_PROVER_SOURCE:?set by the pod script phase; run pod install again}"
[ -d "$SRC" ] || die "the sources are not at $SRC; run pod install again"
[ -f "$SRC/scripts/build-ios-staticlib.sh" ] || die "$SRC has no scripts/build-ios-staticlib.sh; run pod install again"

case "${PLATFORM_NAME:-}" in
  iphoneos) TARGET=aarch64-apple-ios ;;
  iphonesimulator) TARGET=aarch64-apple-ios-sim ;;
  *) die "the prover is built for iOS devices and the arm64 simulator, not for '${PLATFORM_NAME:-}'" ;;
esac
# The architectures built, less the excluded ones (the podspec excludes x86_64 for the
# simulator, on the pod and on the app).
for arch in ${ARCHS:-arm64}; do
  case " ${EXCLUDED_ARCHS:-} " in *" $arch "*) continue ;; esac
  [ "$arch" = arm64 ] || die "the prover is built for arm64 only; this build asks for $arch (ARCHS=$ARCHS): set EXCLUDED_ARCHS[sdk=iphonesimulator*]=x86_64 or ONLY_ACTIVE_ARCH=YES"
done

# The app's Xcode environment files, as React Native's phases read them (NODE_BINARY,
# a PATH of its own).
APP_IOS="${PODS_ROOT:+$PODS_ROOT/..}"
if [ -n "$APP_IOS" ]; then
  set +u
  for f in "$APP_IOS/.xcode.env" "$APP_IOS/.xcode.env.local"; do
    # shellcheck disable=SC1090
    [ -f "$f" ] && . "$f"
  done
  set -u
fi

VERSION="$(plutil -extract version raw -o - "$PKG/package.json" 2>/dev/null || true)"
[ -n "$VERSION" ] || die "cannot read the version of $PKG/package.json"
CACHE_TARGET="$HOME/Library/Caches/cardananium-prover/cargo-target/$VERSION"
TARGET_DIR="${PNP_CARGO_TARGET_DIR:-$CACHE_TARGET}"
case "$TARGET_DIR" in /*) ;; *) die "PNP_CARGO_TARGET_DIR must be an absolute path: $TARGET_DIR" ;; esac

OUT="${CONFIGURATION_BUILD_DIR:?}/libpnp.a"
ARGS=(--target "$TARGET" --out "$OUT" --log "$TARGET_DIR/pnp-ios-$TARGET.log")
if [ "${PNP_BENCH:-0}" = 1 ]; then
  [ -d "$SRC/rust/crates/test/pnp-workload" ] || die "PNP_BENCH=1 asks for the measurement build, whose sources this package does not carry (a -src package packed with --bench does)"
  ARGS+=(--bench)
fi

# The headers the module compiles against (the podspec's HEADER_SEARCH_PATHS): pnp.h,
# and pnp_bench.h only for a measurement build, as the xcframework carries them, since
# cpp/ calls the measurement entries when __has_include(<pnp_bench.h>) and a release
# library does not export them. A header is rewritten only when it changes, so the
# module is not recompiled for nothing.
INCLUDE="$CONFIGURATION_BUILD_DIR/pnp-include"
mkdir -p "$INCLUDE"
put_header() {
  cmp -s "$1" "$INCLUDE/$(basename "$1")" || cp "$1" "$INCLUDE/$(basename "$1")"
}
put_header "$SRC/rust/crates/host/pnp-ffi/include/pnp.h"
if [ "${PNP_BENCH:-0}" = 1 ]; then
  put_header "$SRC/rust/crates/host/pnp-ffi/include/pnp_bench.h"
else
  rm -f "$INCLUDE/pnp_bench.h"
fi

# cargo's directory first (rustup's, or the first on Xcode's PATH that has cargo),
# then the system's: /usr/bin's clang and xcrun are Xcode's through DEVELOPER_DIR,
# as in a terminal; Xcode's own toolchain and platform directories stay out.
CARGO_DIR=""
IFS=: read -r -a PATH_DIRS <<< "${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
for d in "${PATH_DIRS[@]}"; do
  if [ -n "$d" ] && [ -x "$d/cargo" ] && [ -x "$d/rustup" ]; then CARGO_DIR="$d"; break; fi
done
[ -n "$CARGO_DIR" ] || die "rustup and cargo are not installed (not in ${CARGO_HOME:-$HOME/.cargo}/bin nor on Xcode's PATH): install rustup from https://rustup.rs, or name their directory in PATH in the app's .xcode.env.local"
CLEAN_PATH="$CARGO_DIR:/usr/bin:/bin:/usr/sbin:/sbin"
KEEP=(HOME="$HOME" USER="${USER:-}" LOGNAME="${LOGNAME:-${USER:-}}" TMPDIR="${TMPDIR:-/tmp}" LANG="${LANG:-en_US.UTF-8}"
      PATH="$CLEAN_PATH" CARGO_TARGET_DIR="$TARGET_DIR"
      IPHONEOS_DEPLOYMENT_TARGET="${PNP_IOS_DEPLOYMENT_TARGET:-16.0}" CARGO_TERM_COLOR=never)
[ -n "${DEVELOPER_DIR:-}" ] && KEEP+=(DEVELOPER_DIR="$DEVELOPER_DIR")
[ -n "${CARGO_HOME:-}" ] && KEEP+=(CARGO_HOME="$CARGO_HOME")
[ -n "${RUSTUP_HOME:-}" ] && KEEP+=(RUSTUP_HOME="$RUSTUP_HOME")
# What else passes, as in the Android task's list: the network's proxies and
# certificates (crates.io and the two forks on GitHub), cargo's network
# settings and job count (parallelism only), the measurement build's fixture cache,
# llvm-strip named on purpose.
for v in PNP_IOS_LLVM_STRIP PNP_FIXTURES XDG_CACHE_HOME \
         HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy \
         SSL_CERT_FILE SSL_CERT_DIR GIT_SSL_CAINFO SSH_AUTH_SOCK \
         CARGO_HTTP_PROXY CARGO_HTTP_CAINFO CARGO_HTTP_TIMEOUT CARGO_HTTP_CHECK_REVOKE \
         CARGO_NET_OFFLINE CARGO_NET_RETRY CARGO_NET_GIT_FETCH_WITH_CLI CARGO_REGISTRIES_CRATES_IO_PROTOCOL \
         CARGO_BUILD_JOBS; do
  [ -n "${!v:-}" ] && KEEP+=("$v=${!v}")
done

say "libpnp.a for $TARGET$([ "${PNP_BENCH:-0}" = 1 ] && echo ' (measurement build)') from $SRC, cargo target directory $TARGET_DIR"
mkdir -p "$TARGET_DIR"
T0=$(date +%s)
env -i "${KEEP[@]}" /bin/bash "$SRC/scripts/build-ios-staticlib.sh" "${ARGS[@]}"
say "done in $(( $(date +%s) - T0 )) s: $OUT"
