#!/usr/bin/env bash
#
# `test:cpp`: compile packages/react-native/cpp/*.cpp —
# the TurboModule itself, not only its codec — with the host clang++ against
# a stand-in for React Native's codegen and headers, so a signature that
# drifts from the spec, or a typo in the module, is caught here and not at
# the first app build (this box has no RN toolchain: no codegen, no
# gradle, no Xcode).
#
#   packages/scripts/cpp-build-test.sh              # compile; link and run when a libpnp is found
#   PNP_LIB_DIR=…/release packages/scripts/cpp-build-test.sh
#   PNP_LIB_DIR=…/debug PNP_LEDGER9_ARTEFACTS=… packages/scripts/cpp-build-test.sh
#
# A ledger9 cache and the checked-in contract-call fixture enable the real
# check/estimate/prove case, from the fixture cache's ledger9 set (PNP_FIXTURES,
# made by ci/fetch-fixtures.sh). PNP_LEDGER9_FIXTURES overrides its directory;
# PNP_LEDGER9_VERIFY can name the pnp-ledger9-fixtures `verify` executable.
#
# 1. packages/scripts/cpp-spec-stub.mjs reads src/spec/NativePartyNightProver.ts
#    and writes RNPartyNightProverSpecJSI.h the way react-native-codegen
#    shapes it: a struct template per `NativeX` type with one parameter per
#    field (the module's `using PartyNightX = …<double, …>` must match the
#    arity), its Bridging, and `NativePartyNightProverCxxSpec<T>` whose
#    Delegate calls every spec method on T through `bridging::callFromJs`
#    with the spec's JS types and a static_assert on the parameter count.
# 2. packages/react-native/test/stubs/{jsi/jsi.h, ReactCommon/*.h,
#    react/bridging/Bridging.h} stand in for RN's headers — enough to
#    compile the module and to RUN it: a Value is a variant, an Object a
#    map, the CallInvoker a queue the test drains, an AsyncPromise records
#    its outcome.
# 3. Every cpp/*.cpp is compiled to an object (-std=c++20 -Wall -Wextra).
# 4. When a native libpnp is found (PNP_LIB_DIR, else CARGO_TARGET_DIR or
#    rust/target, release), cpp-build-test.cpp is linked against it and
#    RUN: the module constructed as the app's runtime constructs it, its
#    methods reached through the generated host functions, the executor and
#    the promises exercised (checkTx on garbage → Format, fetchArtefacts
#    from an empty source → Artefacts, from the zk-params cache → the
#    report and the PartyNightProverFetch events, cancelFetch). A ledger9
#    cache also exercises fetchSrs plus a real mixed contract's check,
#    estimate and proof through the module and the base64 result codec.
#    An available fixture verifier independently applies its output. Without a
#    library the script says so and the compile alone is the result.
#
# What only a real React Native build catches: the real jsi / bridging
# headers' exact overload sets, the codegen version's naming of nullable
# returns, RCTTurboModuleManager and the Android autolinking generator, and
# the link into an app.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
PKG="$ROOT/packages/react-native"
OUT="${TMPDIR:-/tmp}/pnp-cpp-build-test.$$"
mkdir -p "$OUT/gen" "$OUT/obj"
trap 'rm -rf "$OUT"' EXIT

CXX="${CXX:-c++}"
node "$HERE/cpp-spec-stub.mjs" "$PKG/src/spec/NativePartyNightProver.ts" "$OUT/gen"

# The library: a cdylib beside the build (libpnp.dylib / libpnp.so) that
# exports the current entries (`pnp_version` marks a build with the merged
# transaction entries and the ledger field) — a stale build without them is
# skipped by name, not linked against.
has_entries() {
    local f
    for f in "$1/libpnp.dylib" "$1/libpnp.so"; do
        # Apple nm reads a dylib's table with -g; a stripped Linux .so needs -D.
        [ -f "$f" ] && grep -q " T _\{0,1\}pnp_version$" < <(nm -g "$f" 2>/dev/null || true; nm -gD "$f" 2>/dev/null || true) && return 0
    done
    return 1
}
LIB_DIR="${PNP_LIB_DIR:-}"
if [ -z "$LIB_DIR" ]; then
    for c in "${CARGO_TARGET_DIR:-}/release" "$ROOT/rust/target/release"; do
        [ -n "$c" ] || continue
        if has_entries "$c"; then LIB_DIR="$c"; break; fi
        { [ -f "$c/libpnp.dylib" ] || [ -f "$c/libpnp.so" ]; } && echo "skipping $c: its libpnp predates pnp_version"
    done
fi

# The headers the module compiles against: pnp.h always; pnp_bench.h only when
# the library under test has the measurement entries (pnp_fixture_prove_tx),
# which is what makes the module call them (`__has_include`). A shipped
# library, without them, answers proveFixtureTx UnsupportedSize.
HDR="$OUT/include"
mkdir -p "$HDR"
cp "$ROOT/rust/crates/host/pnp-ffi/include/pnp.h" "$HDR/"
lib_has_bench() {
    local f
    for f in "$LIB_DIR/libpnp.dylib" "$LIB_DIR/libpnp.so"; do
        [ -f "$f" ] && grep -q " T _\{0,1\}pnp_fixture_prove_tx$" < <(nm -g "$f" 2>/dev/null || true; nm -gD "$f" 2>/dev/null || true) && return 0
    done
    return 1
}
if [ -n "$LIB_DIR" ] && lib_has_bench; then
    cp "$ROOT/rust/crates/host/pnp-ffi/include/pnp_bench.h" "$HDR/"
    echo "headers: pnp.h and pnp_bench.h (the library has the measurement entries)"
else
    echo "headers: pnp.h only"
fi

FLAGS=(-std=c++20 -O1 -Wall -Wextra
    -I"$OUT/gen" -I"$PKG/test/stubs" -I"$HDR" -I"$PKG/cpp")
objs=()
for src in "$PKG"/cpp/*.cpp; do
    obj="$OUT/obj/$(basename "${src%.cpp}").o"
    echo "compile $(basename "$src")"
    "$CXX" "${FLAGS[@]}" -c "$src" -o "$obj"
    objs+=("$obj")
done
echo "compile cpp-build-test.cpp"
"$CXX" "${FLAGS[@]}" -c "$HERE/cpp-build-test.cpp" -o "$OUT/obj/cpp-build-test.o"
echo "compiled: ${#objs[@]} module sources + the test against the stub headers"

if [ -z "$LIB_DIR" ]; then
    echo "not linked: no current libpnp.{dylib,so} under CARGO_TARGET_DIR/release or rust/target/release (cargo build --release -p pnp-ffi --lib), and PNP_LIB_DIR unset"
    exit 0
fi
echo "link against $LIB_DIR"
"$CXX" -o "$OUT/cpp-build-test" "${objs[@]}" "$OUT/obj/cpp-build-test.o" -L"$LIB_DIR" -lpnp -Wl,-rpath,"$LIB_DIR" -lpthread
ARTEFACTS="${MIDNIGHT_PP:-$HOME/.cache/midnight/zk-params}"
LEDGER9_ARTEFACTS="${PNP_LEDGER9_ARTEFACTS:-$ARTEFACTS}"
# The ledger 9 fixtures are Midnight-derived: the fixture cache's (ci/fetch-fixtures.sh).
if [ -n "${PNP_FIXTURES:-}" ]; then FIXTURE_CACHE="$PNP_FIXTURES"
elif [ -n "${XDG_CACHE_HOME:-}" ]; then FIXTURE_CACHE="$XDG_CACHE_HOME/party-night/fixtures"
else FIXTURE_CACHE="$HOME/.cache/party-night/fixtures"; fi
LEDGER9_FIXTURES="${PNP_LEDGER9_FIXTURES:-$FIXTURE_CACHE/ledger9}"
LEDGER9_PROVEN="$OUT/contract-call-v9.proven"
"$OUT/cpp-build-test" "$ARTEFACTS" "$LEDGER9_ARTEFACTS" "$LEDGER9_FIXTURES" "$LEDGER9_PROVEN"

# Check the bytes returned through the TurboModule's base64 result against
# the fixture's independent current-ledger verifier and application state.
if [ -s "$LEDGER9_PROVEN" ]; then
    VERIFY="${PNP_LEDGER9_VERIFY:-}"
    if [ -z "$VERIFY" ]; then
        for c in "$LIB_DIR/examples/verify" "${CARGO_TARGET_DIR:-$ROOT/rust/target}/debug/examples/verify" "$ROOT/rust/target/release/examples/verify"; do
            if [ -x "$c" ]; then VERIFY="$c"; break; fi
        done
    fi
    if [ -n "$VERIFY" ] && [ -x "$VERIFY" ]; then
        MIDNIGHT_PP="$LEDGER9_ARTEFACTS" "$VERIFY" contract-call "$LEDGER9_PROVEN"
    else
        echo "ledger9 state verification: SKIPPED (build pnp-ledger9-fixtures --example verify or set PNP_LEDGER9_VERIFY)"
    fi
fi
