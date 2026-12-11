#!/usr/bin/env bash
#
# Build Pnp.xcframework: the C library of the prover (rust/crates/host/pnp-ffi as
# a static library) for iOS devices (ios-arm64) and the iOS simulator on Apple
# silicon (ios-arm64-simulator), with pnp.h and the module map of the `Pnp`
# clang module. It is the binary target of the Swift package (Package.swift at
# the repository root) and the same archive a release publishes as
# Pnp.xcframework.zip.
#
#   scripts/build-xcframework.sh            both slices into bindings/swift/Pnp.xcframework
#   scripts/build-xcframework.sh --zip      also Pnp.xcframework.zip beside it (deterministic:
#                                           the same slices give the same bytes), with
#                                           its SHA-256 for SHA256SUMS and Package.swift
#   scripts/build-xcframework.sh --bench    the measurement build: pnp-ffi's `bench`
#                                           feature, pnp_bench.h and the `PnpBench` module
#                                           (the embedded conformance fixtures the
#                                           package's golden tests prove). Never released.
#   --out DIR                               write the xcframework (and the zip) into DIR
#                                           instead of bindings/swift
#   --no-build                              assemble from the archives cargo already built
#   --metallibs                             first rebuild the Metal libraries the Swift
#                                           package carries
#                                           (bindings/swift/Sources/PartyNightProver/
#                                           MetalProfiles) with Xcode's Metal compiler;
#                                           every run checks them against the shader
#                                           sources and fails on a stale one
#
# Point Package.swift at the result with PNP_PREBUILT_DIR=<the --out directory>
# (an absolute path); scripts/test-swift-package.sh does.
#
# Environment:
#   CARGO_TARGET_DIR             where cargo builds (default rust/target; a --bench build
#                                defaults to rust/target/xcframework-bench, so the two
#                                builds do not overwrite each other's libpnp.a)
#   IPHONEOS_DEPLOYMENT_TARGET   the oldest iOS the library links for (default 16.0, the
#                                package's platform in Package.swift)
#   PNP_IOS_LLVM_STRIP           the llvm-strip to use (default: the pinned toolchain's
#                                llvm-tools component, installed when missing)
# RUSTFLAGS, CARGO_ENCODED_RUSTFLAGS, CARGO_BUILD_RUSTFLAGS and the two iOS targets'
# CARGO_TARGET_<triple>_RUSTFLAGS are refused: cargo would let them replace the flags
# below (the path remaps and the NEON cfg) without a word.
#
# What the build is (each slice by scripts/build-ios-staticlib.sh, which the React
# Native -src package's Xcode phase runs too):
#   * `cargo rustc --release --crate-type staticlib`: pnp-ffi declares several crate
#     types, and with an rlib among them cargo does not apply the release profile's
#     fat LTO to the static library; naming the crate type on the command line does,
#     which leaves one object per slice instead of hundreds.
#   * No debug information: the release profile has none (rust/Cargo.toml, debug = 0),
#     and every slice goes through llvm-strip --strip-debug for what the standard
#     library's and the C dependencies' objects still carry. Apple's `strip -S` is not
#     used: it corrupts some of the AWS-LC assembly objects (the archive keeps its
#     exports, the application's link then fails). Symbols for crash reports come
#     from a build with `--profile profiling`, which this script does not make.
#   * No path of the machine that built it: rustc writes the source path of every
#     panic location into the library. scripts/path-remap.sh names the remaps every
#     shipped build uses (CARGO_HOME to /cargo, which holds the registry's crates and
#     the two forks' git checkouts, the standard library's sources to
#     /rustc/<commit>, the repository to /pnp, the target directory to /pnp/target);
#     the C and assembly objects get the same pairs as
#     -ffile-prefix-map (path-remap.sh --cflags). The script fails when
#     packages/scripts/check-no-home-paths.mjs finds a path of the build machine
#     (a home directory, a build root such as /tmp or /private, a source path
#     outside the remapped roots) in cargo's archive before stripping or in a
#     slice of the xcframework, or when a slice names a root of the build as
#     written or as the file system resolves it, $HOME, /Volumes/,
#     /private/var/folders, /opt/ or /tmp/.
#   * `--cfg chacha20_force_neon`: the scratch cipher's NEON backend, which chacha20
#     compiles only under this cfg on aarch64. The keystream, and so the proof
#     bytes, are the same either way.
#   * The libraries the archive needs from the system, as rustc reports them
#     (`--print native-static-libs`), must be named in the Swift target's
#     linkerSettings in Package.swift; the script fails when one is missing.
#   * --zip asserts that rustc is the release of rust-toolchain.toml.
#
# Requires Xcode (the iOS SDK and xcodebuild), the Rust toolchain of
# rust-toolchain.toml with the aarch64-apple-ios and aarch64-apple-ios-sim targets,
# python3 and node. There is no macOS slice: the package is for iOS.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUST="$ROOT/rust"
INCLUDE="$RUST/crates/host/pnp-ffi/include"
PACKAGE="$ROOT/Package.swift"
METALLIBS="$ROOT/bindings/swift/Sources/PartyNightProver/MetalProfiles"
METAL_TOOL="$RUST/crates/gpu/pnp-metal/tools/build_metallibs.py"

BENCH=0
ZIP=0
BUILD=1
REBUILD_METALLIBS=0
OUT_DIR="$ROOT/bindings/swift"
while [ $# -gt 0 ]; do
  case "$1" in
    --bench) BENCH=1 ;;
    --zip) ZIP=1 ;;
    --no-build) BUILD=0 ;;
    --metallibs) REBUILD_METALLIBS=1 ;;
    --out) [ $# -ge 2 ] || { echo "error: --out needs a directory" >&2; exit 2; }; OUT_DIR="$2"; shift ;;
    -h|--help) sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "error: unknown argument $1 (try --help)" >&2; exit 2 ;;
  esac
  shift
done
if [ "$BENCH" = 1 ] && [ "$ZIP" = 1 ]; then
  echo "error: a --bench build carries the measurement entries and is never released; --zip is for the release build" >&2
  exit 2
fi
for var in RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS \
           CARGO_TARGET_AARCH64_APPLE_IOS_RUSTFLAGS CARGO_TARGET_AARCH64_APPLE_IOS_SIM_RUSTFLAGS; do
  if [ -n "${!var:-}" ]; then
    echo "error: $var is set; it would replace the flags this build sets (the path remaps, the NEON cfg). Unset it." >&2
    exit 2
  fi
done

# The iOS SDK is Xcode's. When xcode-select points at the Command Line Tools, use the
# first Xcode in /Applications rather than asking for `sudo xcode-select -s`.
if ! xcrun --sdk iphoneos --show-sdk-path >/dev/null 2>&1; then
  for candidate in /Applications/Xcode*.app; do
    if [ -d "$candidate/Contents/Developer/Platforms/iPhoneOS.platform" ]; then
      export DEVELOPER_DIR="$candidate/Contents/Developer"
      break
    fi
  done
fi
if ! xcrun --sdk iphoneos --show-sdk-path >/dev/null 2>&1; then
  echo "error: the iOS SDK is not available: install Xcode (and accept its licence once with sudo xcodebuild -license accept)" >&2
  exit 1
fi

export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-16.0}"
if [ "$BENCH" = 1 ]; then
  TARGET_DIR="${CARGO_TARGET_DIR:-$RUST/target/xcframework-bench}"
else
  TARGET_DIR="${CARGO_TARGET_DIR:-$RUST/target}"
fi
mkdir -p "$TARGET_DIR"
TARGET_DIR="$(cd "$TARGET_DIR" && pwd)"
export CARGO_TARGET_DIR="$TARGET_DIR"
TARGETS="aarch64-apple-ios aarch64-apple-ios-sim"

RUSTC_VERSION="$(cd "$RUST" && rustc --version)"
PINNED="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml")"
if [ "$ZIP" = 1 ] && [[ "$RUSTC_VERSION" != "rustc $PINNED "* ]]; then
  echo "error: a release archive is built with the pinned toolchain ($PINNED, rust-toolchain.toml); rustc here is: $RUSTC_VERSION" >&2
  exit 1
fi

echo "SDK: iphoneos $(xcrun --sdk iphoneos --show-sdk-version), deployment target $IPHONEOS_DEPLOYMENT_TARGET"
echo "Xcode: $(xcodebuild -version | tr '\n' ' ')"
echo "rustc: $RUSTC_VERSION"
echo "build: $([ "$BENCH" = 1 ] && echo "measurement (bench feature; not for release)" || echo release)"
echo "cargo target directory: $TARGET_DIR"

# ---------------------------------------------------------------------------
# 0. The Metal libraries the Swift package carries
# ---------------------------------------------------------------------------
if [ "$REBUILD_METALLIBS" = 1 ]; then
  python3 "$METAL_TOOL" --sdk iphoneos --output "$METALLIBS" --scan 512 1024
fi
python3 "$METAL_TOOL" --check "$METALLIBS"

# ---------------------------------------------------------------------------
# 1. The two static libraries
# ---------------------------------------------------------------------------
# scripts/build-ios-staticlib.sh builds each slice with the flags of every shipped
# iOS build (the React Native -src package's Xcode phase runs the same script): the
# remaps of scripts/path-remap.sh for rustc and, with --cflags, the same pairs as
# -ffile-prefix-map for the C and assembly objects of the dependencies (their
# __FILE__ strings and debug information, which the archive keeps until it is
# stripped), and the NEON cfg. RUST_REMAP names the roots the check below looks for.
RUST_REMAP="$(cd "$RUST" && "$ROOT/scripts/path-remap.sh")"

NATIVE_LIBS="$TARGET_DIR/pnp-xcframework-native-libs.txt"
if [ "$BUILD" = 1 ]; then
  rm -f "$NATIVE_LIBS.new"
  for target in $TARGETS; do
    BENCH_ARG=()
    [ "$BENCH" = 1 ] && BENCH_ARG=(--bench)
    "$ROOT/scripts/build-ios-staticlib.sh" --target "$target" ${BENCH_ARG[@]+"${BENCH_ARG[@]}"} \
        --native-libs "$NATIVE_LIBS.$target" --log "$TARGET_DIR/pnp-xcframework-$target.log"
    cat "$NATIVE_LIBS.$target" >> "$NATIVE_LIBS.new"
  done
  mv "$NATIVE_LIBS.new" "$NATIVE_LIBS"
fi

for target in $TARGETS; do
  [ -f "$TARGET_DIR/$target/release/libpnp.a" ] || { echo "error: $TARGET_DIR/$target/release/libpnp.a missing (build without --no-build)" >&2; exit 1; }
done

# ---------------------------------------------------------------------------
# 2. What the archive needs from the system must be in Package.swift
# ---------------------------------------------------------------------------
if [ -f "$NATIVE_LIBS" ]; then
  python3 - "$NATIVE_LIBS" "$PACKAGE" <<'PY'
import re, sys
libs_file, package = sys.argv[1], sys.argv[2]
manifest = open(package, encoding="utf-8").read()
frameworks = set(re.findall(r'\.linkedFramework\("([^"]+)"', manifest))
libraries = set(re.findall(r'\.linkedLibrary\("([^"]+)"', manifest))
# Linked into every Apple program without being named.
implicit = {"System", "c", "m", "objc"}
missing = []
for line in open(libs_file, encoding="utf-8"):
    target, _, flags = line.strip().partition(" ")
    tokens = flags.split()
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if token == "-framework" and i + 1 < len(tokens):
            if tokens[i + 1] not in frameworks:
                missing.append(f"{target}: .linkedFramework(\"{tokens[i + 1]}\")")
            i += 2
            continue
        if token.startswith("-l"):
            name = token[2:]
            if name not in libraries and name not in implicit:
                missing.append(f"{target}: .linkedLibrary(\"{name}\")")
        i += 1
    print(f"native libraries ({target}): {flags}")
if missing:
    print("error: Package.swift's linkerSettings do not name what the archive needs:", file=sys.stderr)
    for m in sorted(set(missing)):
        print("    " + m, file=sys.stderr)
    sys.exit(1)
print("Package.swift links every one of them")
PY
fi

# ---------------------------------------------------------------------------
# 3. Strip, assemble, check
# ---------------------------------------------------------------------------
LLVM_STRIP="${PNP_IOS_LLVM_STRIP:-}"
if [ -z "$LLVM_STRIP" ]; then
  # The pinned toolchain's own LLVM tools (rustup's llvm-tools component).
  host="$(cd "$RUST" && rustc -vV | sed -n 's/^host: //p')"
  LLVM_STRIP="$(cd "$RUST" && rustc --print sysroot)/lib/rustlib/$host/bin/llvm-strip"
  if [ ! -x "$LLVM_STRIP" ]; then
    echo "installing the toolchain's llvm-tools component (llvm-strip)"
    (cd "$RUST" && rustup component add llvm-tools)
  fi
fi
[ -x "$LLVM_STRIP" ] || { echo "error: no llvm-strip at $LLVM_STRIP (rustup component add llvm-tools, or set PNP_IOS_LLVM_STRIP)" >&2; exit 1; }
echo "llvm-strip: $("$LLVM_STRIP" --version | sed -n 's/.*LLVM version /LLVM /p' | head -1)"

STAGE="$TARGET_DIR/pnp-xcframework-stage"
rm -rf "$STAGE"
mkdir -p "$STAGE/headers"
cp "$INCLUDE/pnp.h" "$STAGE/headers/"
if [ "$BENCH" = 1 ]; then
  cp "$INCLUDE/pnp_bench.h" "$INCLUDE/module.modulemap" "$STAGE/headers/"
else
  printf 'module Pnp {\n    header "pnp.h"\n    export *\n}\n' > "$STAGE/headers/module.modulemap"
fi

ARGS=()
for target in $TARGETS; do
  mkdir -p "$STAGE/$target"
  "$LLVM_STRIP" --strip-debug -o "$STAGE/$target/libpnp.a" "$TARGET_DIR/$target/release/libpnp.a"
  ARGS+=(-library "$STAGE/$target/libpnp.a" -headers "$STAGE/headers")
done

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
OUT="$OUT_DIR/Pnp.xcframework"
rm -rf "$OUT"
xcodebuild -create-xcframework "${ARGS[@]}" -output "$OUT" >/dev/null
# xcodebuild lists the slices in Info.plist in no fixed order; sorted, the same
# slices give the same file (and the release archive the same checksum).
python3 - "$OUT/Info.plist" <<'PY'
import plistlib, sys
with open(sys.argv[1], "rb") as f:
    info = plistlib.load(f)
info["AvailableLibraries"].sort(key=lambda library: library["LibraryIdentifier"])
with open(sys.argv[1], "wb") as f:
    plistlib.dump(info, f, fmt=plistlib.FMT_XML, sort_keys=True)
PY
echo "built $OUT"

# Every function pnp.h declares is exported by both slices (and, in a release
# build, nothing of pnp_bench.h is); no slice carries debug sections.
python3 - "$OUT" "$INCLUDE" "$BENCH" <<'PY'
import os, re, subprocess, sys
out, include, bench = sys.argv[1], sys.argv[2], sys.argv[3] == "1"
def declared(header):
    text = open(os.path.join(include, header), encoding="utf-8").read()
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return set(re.findall(r"\b(pnp_[a-z0-9_]+)\s*\(", text))
public = declared("pnp.h")
measurement = declared("pnp_bench.h") - public
failed = False
for slice_ in sorted(os.listdir(out)):
    lib = os.path.join(out, slice_, "libpnp.a")
    if not os.path.isfile(lib):
        continue
    nm = subprocess.run(["nm", "-g", "-U", lib], capture_output=True, text=True).stdout
    exported = {f[-1].lstrip("_") for f in (l.split() for l in nm.splitlines()) if len(f) >= 3 and f[-2] in ("T", "W")}
    pnp = {s for s in exported if s.startswith("pnp_")}
    missing = sorted(public - pnp)
    extra = sorted(measurement & pnp) if not bench else []
    absent = sorted(measurement - pnp) if bench else []
    sections = subprocess.run(["otool", "-l", lib], capture_output=True, text=True).stdout
    debug = sorted(set(re.findall(r"sectname (__debug_[a-z_]+)", sections)))
    print(f"{slice_:24s} libpnp.a {os.path.getsize(lib):>11,d} bytes  {len(pnp)} pnp_* exports  debug sections: {', '.join(debug) or 'none'}")
    for name in missing:
        print(f"    error: pnp.h declares {name}, the archive does not export it"); failed = True
    for name in extra:
        print(f"    error: the release archive exports {name} of pnp_bench.h"); failed = True
    for name in absent:
        print(f"    error: the measurement archive lacks {name}"); failed = True
    if debug:
        print("    error: debug sections left in the archive"); failed = True
sys.exit(1 if failed else 0)
PY

# No path of the build machine: the shared check, on cargo's archives as built
# (the remaps must hold before stripping too) and on the xcframework's slices; then
# every root the build had, as written and as the file system resolves it, and the
# places a Mac keeps other people's or temporary files.
UNSTRIPPED=()
for target in $TARGETS; do UNSTRIPPED+=("$TARGET_DIR/$target/release/libpnp.a"); done
node "$ROOT/packages/scripts/check-no-home-paths.mjs" "${UNSTRIPPED[@]}" "$OUT"
ROOTS=("$ROOT" "${CARGO_HOME:-$HOME/.cargo}" "$(cd "$RUST" && rustc --print sysroot)" "$TARGET_DIR" "$HOME")
while IFS= read -r map; do
  ROOTS+=("${map%=*}")
done < <(tr ' ' '\n' <<< "$RUST_REMAP" | sed -n 's/^--remap-path-prefix=//p')
python3 - "$OUT" "${ROOTS[@]}" <<'PY'
import os, subprocess, sys
out, roots = sys.argv[1], sys.argv[2:]
needles = {"/Volumes/", "/private/var/folders/", "/var/folders/", "/opt/", "/tmp/"}
for root in roots:
    for form in (root, os.path.realpath(root)):
        if form and form != "/":
            needles.add(form.rstrip("/") + "/")
failed = False
for slice_ in sorted(os.listdir(out)):
    lib = os.path.join(out, slice_, "libpnp.a")
    if not os.path.isfile(lib):
        continue
    text = subprocess.run(["strings", "-a", lib], capture_output=True, text=True, errors="replace").stdout
    hits = sorted({n for n in needles if n in text})
    print(f"{slice_:24s} machine paths: {len(hits)}")
    for needle in hits:
        line = next(l for l in text.splitlines() if needle in l)
        print(f"    error: the archive names {needle!r}, e.g. {line[:120]!r}"); failed = True
sys.exit(1 if failed else 0)
PY

# ---------------------------------------------------------------------------
# 4. The release archive
# ---------------------------------------------------------------------------
if [ "$ZIP" = 1 ]; then
  zip="$OUT_DIR/Pnp.xcframework.zip"
  rm -f "$zip"
  # Deterministic: every entry dated 2000-01-01 UTC with fixed permissions, the
  # entries in byte order, no extra attributes (-X), so the same slices give the
  # same archive and the same checksum on any machine. Pnp.xcframework is at the
  # archive's root, as SwiftPM expects of a binary target named Pnp.
  (
    cd "$OUT_DIR"
    TZ=UTC find Pnp.xcframework -exec touch -h -t 200001010000 {} +
    chmod -R u=rwX,go=rX Pnp.xcframework
    find Pnp.xcframework | LC_ALL=C sort | TZ=UTC zip -X -q -9 -@ Pnp.xcframework.zip
  )
  sum="$(shasum -a 256 "$zip" | awk '{print $1}')"
  echo "$sum  Pnp.xcframework.zip" > "$OUT_DIR/Pnp.xcframework.zip.sha256"
  echo
  echo "built $zip ($(wc -c < "$zip" | tr -d ' ') bytes)"
  echo "SHA256SUMS line:   $sum  Pnp.xcframework.zip"
  echo "SwiftPM checksum:  $sum   (swift package compute-checksum gives the same digest)"
  echo "In Package.swift, for the release that uploads this archive:"
  echo "    let releaseChecksum = \"$sum\""
fi
