#!/usr/bin/env bash
#
# One iOS slice of the prover's C library: rust/crates/host/pnp-ffi as a static
# library for one target, with the flags every shipped iOS build uses. It is the
# build step of scripts/build-xcframework.sh (both slices, then the release
# archive) and of the React Native -src package's Xcode build phase (the slice
# of the platform being built), so the two cannot drift apart.
#
#   scripts/build-ios-staticlib.sh --target aarch64-apple-ios|aarch64-apple-ios-sim
#                                  [--bench] [--out FILE] [--native-libs FILE] [--log FILE]
#
#   --bench             pnp-ffi's `bench` feature: the measurement entries of
#                       pnp_bench.h (the embedded fixtures the golden checks prove).
#                       Never shipped.
#   --out FILE          also write the slice there, through llvm-strip --strip-debug,
#                       replacing FILE only when its bytes change (an application's
#                       link is then not redone for nothing)
#   --native-libs FILE  write "<target> <flags>" there: the system libraries the
#                       archive needs, as rustc reports them (--print
#                       native-static-libs); cargo prints them only when it compiles
#                       the crate, so an up-to-date build keeps the file of the build
#                       that did
#   --log FILE          cargo's output (default: beside the archive in the target
#                       directory)
#
# The build:
#   * `cargo rustc --release --locked -p pnp-ffi --lib --crate-type staticlib`: pnp-ffi
#     declares several crate types, and with an rlib among them cargo does not apply
#     the release profile's fat LTO to the static library; naming the crate type on
#     the command line does, which leaves one object instead of hundreds.
#   * the remaps of scripts/path-remap.sh in CARGO_ENCODED_RUSTFLAGS (a path with
#     whitespace passes), and the same pairs as -ffile-prefix-map in CFLAGS_<target>
#     for the C and assembly objects (cc-rs reads it, shell-quoted under
#     CC_SHELL_ESCAPED_FLAGS=1 when a path needs it): no path of the build machine in
#     the archive;
#   * one build at a time in a target directory, through the copy of the library;
#   * `--cfg chacha20_force_neon`: the scratch cipher's NEON backend, which chacha20
#     compiles only under this cfg on aarch64; the keystream, and so the proof
#     bytes, are the same either way;
#   * IPHONEOS_DEPLOYMENT_TARGET 16.0 unless set (blst's ___chkstk_darwin needs a
#     modern floor; the podspec and Package.swift declare 16.0).
# RUSTFLAGS, CARGO_ENCODED_RUSTFLAGS, CARGO_BUILD_RUSTFLAGS and the target's
# CARGO_TARGET_<triple>_RUSTFLAGS are refused: cargo would let them replace these
# flags without a word.
#
# Environment: CARGO_TARGET_DIR (default rust/target), IPHONEOS_DEPLOYMENT_TARGET,
# PNP_IOS_LLVM_STRIP (default: the toolchain's llvm-tools component).
#
# Requires Xcode (the iOS SDK) and the toolchain of rust-toolchain.toml with the
# target installed; with --out, rustup's llvm-tools component. Nothing is installed
# here: what is missing is named, with the command that installs it.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUST="$ROOT/rust"

TARGET=""
BENCH=0
OUT=""
NATIVE_LIBS=""
LOG=""
usage() { echo "usage: build-ios-staticlib.sh --target aarch64-apple-ios|aarch64-apple-ios-sim [--bench] [--out FILE] [--native-libs FILE] [--log FILE]" >&2; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    --target) [ $# -ge 2 ] || usage; TARGET="$2"; shift ;;
    --bench) BENCH=1 ;;
    --out) [ $# -ge 2 ] || usage; OUT="$2"; shift ;;
    --native-libs) [ $# -ge 2 ] || usage; NATIVE_LIBS="$2"; shift ;;
    --log) [ $# -ge 2 ] || usage; LOG="$2"; shift ;;
    -h|--help) sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) usage ;;
  esac
  shift
done
case "$TARGET" in
  aarch64-apple-ios) SDK=iphoneos ;;
  aarch64-apple-ios-sim) SDK=iphonesimulator ;;
  *) usage ;;
esac
SUFFIX="$(echo "$TARGET" | tr 'a-z-' 'A-Z_')"
for var in RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS "CARGO_TARGET_${SUFFIX}_RUSTFLAGS"; do
  if [ -n "${!var:-}" ]; then
    echo "error: $var is set; it would replace the flags this build sets (the path remaps, the NEON cfg). Unset it." >&2
    exit 2
  fi
done

# The iOS SDK is Xcode's. When xcode-select points at the Command Line Tools, use the
# first Xcode in /Applications rather than asking for `sudo xcode-select -s`.
if ! xcrun --sdk "$SDK" --show-sdk-path >/dev/null 2>&1; then
  for candidate in /Applications/Xcode*.app; do
    if [ -d "$candidate/Contents/Developer/Platforms/iPhoneOS.platform" ]; then
      export DEVELOPER_DIR="$candidate/Contents/Developer"
      break
    fi
  done
fi
if ! xcrun --sdk "$SDK" --show-sdk-path >/dev/null 2>&1; then
  echo "error: the $SDK SDK is not available: install Xcode (and accept its licence once with sudo xcodebuild -license accept)" >&2
  exit 1
fi

# The pinned toolchain and the target, named rather than installed.
PINNED="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml")"
command -v rustup >/dev/null 2>&1 || { echo "error: rustup is not on PATH: install it from https://rustup.rs" >&2; exit 1; }
# grep reads a here-string, not a pipe: under pipefail, grep -q leaving a pipe early can
# fail the pipeline with rustup's SIGPIPE and report an installed tool as missing.
if ! grep -q "^$PINNED-" <<< "$(rustup toolchain list 2>/dev/null)"; then
  echo "error: the Rust toolchain $PINNED (rust-toolchain.toml) is not installed: rustup toolchain install $PINNED --profile minimal --target $TARGET" >&2
  exit 1
fi
if ! grep -qx "$TARGET" <<< "$(rustup target list --installed --toolchain "$PINNED" 2>/dev/null)"; then
  echo "error: the Rust target $TARGET is not installed for $PINNED: rustup target add --toolchain $PINNED $TARGET" >&2
  exit 1
fi

export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-16.0}"
TARGET_DIR="${CARGO_TARGET_DIR:-$RUST/target}"
mkdir -p "$TARGET_DIR"
TARGET_DIR="$(cd "$TARGET_DIR" && pwd)"
export CARGO_TARGET_DIR="$TARGET_DIR"
LOG="${LOG:-$TARGET_DIR/pnp-ios-staticlib-$TARGET.log}"
mkdir -p "$(dirname "$LOG")"

# The remaps (CARGO_TARGET_DIR is exported above, so the target directory's is this
# build's). Assigned before the export, so that a failure stops the script.
# CARGO_ENCODED_RUSTFLAGS (its words joined by 0x1f) takes a path with whitespace, an
# application under "My Wallet" for instance; with --target it reaches the target's
# crates only, as the target's RUSTFLAGS did, and the words are those, in that order.
# The C pairs go to cc-rs as shell words, with CC_SHELL_ESCAPED_FLAGS=1 only when a
# path needs quoting; without one the variables are exactly what they were.
RUST_REMAP="$(cd "$RUST" && "$ROOT/scripts/path-remap.sh" --encoded)"
C_REMAP="$(cd "$RUST" && "$ROOT/scripts/path-remap.sh" --cflags-shell)"
US=$'\x1f'
export CARGO_ENCODED_RUSTFLAGS="--cfg${US}chacha20_force_neon${US}$RUST_REMAP"
case "$C_REMAP" in *"'"*) export CC_SHELL_ESCAPED_FLAGS=1 ;; esac
cflags_var="CFLAGS_$(echo "$TARGET" | tr '-' '_')"
export "$cflags_var=${!cflags_var:+${!cflags_var} }$C_REMAP"

# One build at a time per cargo target directory, from cargo through the copy of the
# library: cargo's own lock ends when cargo does, and another build sharing the
# directory (a second app, or a measurement build beside a release one) would replace
# the uplifted libpnp.a before this one copies it. A kernel lock (flock, through perl,
# which macOS has) on a file in the directory, held by this shell's descriptor 9 until
# the script exits, so a killed build leaves nothing behind.
exec 9>>"$TARGET_DIR/.pnp-build.lock"
if ! perl -MFcntl=:flock -e 'open(my $f, ">&=", 9) or die "fd 9: $!"; exit(flock($f, LOCK_EX | LOCK_NB) ? 0 : 1)'; then
  echo "waiting for another build in $TARGET_DIR to finish"
  perl -MFcntl=:flock -e 'open(my $f, ">&=", 9) or die "fd 9: $!"; flock($f, LOCK_EX) or die "flock: $!"'
fi

FEATURES=()
[ "$BENCH" = 1 ] && FEATURES=(--features bench)
echo "==> $TARGET (pnp-ffi staticlib$([ "$BENCH" = 1 ] && echo ', bench'); deployment target $IPHONEOS_DEPLOYMENT_TARGET; $(cd "$RUST" && rustc --version))"
# cargo runs without descriptor 9, so nothing it starts (a compiler cache's server
# under RUSTC_WRAPPER) can keep the lock after this script.
# --color never: the line below is read back from the log, and CI's
# CARGO_TERM_COLOR=always wraps rustc's "note" in escape codes.
(cd "$RUST" && cargo rustc --color never --release --locked -p pnp-ffi --lib --target "$TARGET" \
    ${FEATURES[@]+"${FEATURES[@]}"} --crate-type staticlib -- --print native-static-libs) 9>&- 2>&1 | tee "$LOG"

LIB="$TARGET_DIR/$TARGET/release/libpnp.a"
[ -f "$LIB" ] || { echo "error: $LIB missing after the build" >&2; exit 1; }

if [ -n "$NATIVE_LIBS" ]; then
  line="$(sed -n 's/^.*note: native-static-libs: //p' "$LOG" | tail -1)"
  if [ -n "$line" ]; then
    echo "$TARGET $line" > "$NATIVE_LIBS"
  elif [ ! -f "$NATIVE_LIBS" ]; then
    echo "error: rustc reported no native-static-libs for $TARGET (remove $LIB and build again)" >&2
    exit 1
  fi
fi

if [ -n "$OUT" ]; then
  STRIP="${PNP_IOS_LLVM_STRIP:-}"
  if [ -z "$STRIP" ]; then
    host="$(cd "$RUST" && rustc -vV | sed -n 's/^host: //p')"
    STRIP="$(cd "$RUST" && rustc --print sysroot)/lib/rustlib/$host/bin/llvm-strip"
  fi
  if [ ! -x "$STRIP" ]; then
    echo "error: no llvm-strip at $STRIP: rustup component add llvm-tools --toolchain $PINNED (or set PNP_IOS_LLVM_STRIP)" >&2
    exit 1
  fi
  # Apple's `strip -S` is not used: it corrupts some of the AWS-LC assembly objects
  # (the archive keeps its exports, the application's link then fails).
  mkdir -p "$(dirname "$OUT")"
  tmp="$OUT.tmp.$$"
  "$STRIP" --strip-debug -o "$tmp" "$LIB"
  if [ -f "$OUT" ] && cmp -s "$tmp" "$OUT"; then
    rm -f "$tmp"
    echo "$OUT unchanged ($(wc -c < "$OUT" | tr -d ' ') bytes)"
  else
    mv -f "$tmp" "$OUT"
    echo "$OUT ($(wc -c < "$OUT" | tr -d ' ') bytes, stripped of debug information)"
  fi
fi
