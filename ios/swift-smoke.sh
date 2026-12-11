#!/usr/bin/env bash
#
# The Swift surface on the Mac: build pnp-ffi as a static
# library for the HOST, compile the Swift package's sources
# (bindings/swift/Sources/PartyNightProver) and ios/swift-smoke/main.swift
# against it with the Command Line Tools' swiftc,
# and run the transaction goldens through the Swift types — the same source
# the iOS app links, on the one Apple platform this box can execute. Needs
# no Xcode: the CLT's Swift, clang and macOS SDK are enough.
#
#   ./ios/swift-smoke.sh                 build + run (artefacts: ~/.cache/midnight/zk-params or MIDNIGHT_PP)
#   ./ios/swift-smoke.sh --no-build      run the last build
#
# CARGO_TARGET_DIR is honoured (the host build lands under it).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUST="$ROOT/rust"
TARGET_DIR="${CARGO_TARGET_DIR:-$RUST/target}"
OUT="$TARGET_DIR/swift-smoke"
PP="${MIDNIGHT_PP:-$HOME/.cache/midnight/zk-params}"
CONF="$RUST/crates/test/pnp-conformance"
# The transaction fixtures are Midnight-derived: the fixture cache's (ci/fetch-fixtures.sh).
if [ -n "${PNP_FIXTURES:-}" ]; then TX_FIXTURES="$PNP_FIXTURES/conformance/tx"
elif [ -n "${XDG_CACHE_HOME:-}" ]; then TX_FIXTURES="$XDG_CACHE_HOME/party-night/fixtures/conformance/tx"
else TX_FIXTURES="$HOME/.cache/party-night/fixtures/conformance/tx"; fi

if [ "${1:-}" != "--no-build" ]; then
  echo "==> pnp-ffi for the host, staticlib (fat LTO), with the measurement entries (the seeded fixtures)"
  # `--print native-static-libs` lists what the archive needs from the system
  # (the frameworks pnp-metal and the ledger's deps pull in).
  LIBS="$(cd "$RUST" && cargo rustc --release -p pnp-ffi --features bench --lib --crate-type staticlib -- --print native-static-libs 2>&1 \
          | sed -n 's/^.*note: native-static-libs: //p' | tail -1)"
  [ -n "$LIBS" ] || { echo "error: cargo did not report native-static-libs" >&2; exit 1; }
  mkdir -p "$OUT"
  echo "==> swiftc (the CLT's: $(swiftc --version 2>&1 | head -1))"
  # shellcheck disable=SC2086
  swiftc -O -I "$RUST/crates/host/pnp-ffi/include" \
    "$ROOT"/bindings/swift/Sources/PartyNightProver/*.swift "$ROOT/ios/swift-smoke/main.swift" \
    -o "$OUT/swift-smoke" "$TARGET_DIR/release/libpnp.a" $LIBS
fi

[ -x "$OUT/swift-smoke" ] || { echo "error: $OUT/swift-smoke missing — run without --no-build" >&2; exit 1; }
echo "==> run (artefacts: $PP; load $(uptime | sed 's/.*load averages: //'))"
[ -f "$TX_FIXTURES/shielded-transfer.unproven" ] || { echo "error: no $TX_FIXTURES/shielded-transfer.unproven — run ci/fetch-fixtures.sh" >&2; exit 1; }
exec "$OUT/swift-smoke" "$PP" "$CONF/goldens/tx.txt" "$TX_FIXTURES" "$PP"
