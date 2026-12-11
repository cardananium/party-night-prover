#!/usr/bin/env bash
#
# Prove in the iOS Simulator and check the bytes against the committed golden;
# with `--deployed [loc]`, the deployed circuit through the shipped key.
#
# This is the only thing in CI that RUNS on an Apple mobile target. It is a
# simulator, so it says nothing about jetsam, about a device's memory budget, or
# about performance — `os_proc_available_memory()` returns 0 there and
# `hw.memsize` reports the host Mac's RAM. What it does say is that the code
# compiles for arm64-apple-ios, runs, and emits the same proof bytes as every
# other host. That is the invariant this repository is built around.

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUST="$ROOT/rust"
# CARGO_TARGET_DIR is honoured, as ci/cross-build.sh honours it: a build that
# went to its own target directory is run from there, not from a stale
# rust/target.
BIN="${CARGO_TARGET_DIR:-$RUST/target}/aarch64-apple-ios-sim/release/pnp-selfcheck"

if ! xcrun simctl help >/dev/null 2>&1; then
    for c in /Applications/Xcode*.app; do
        [ -d "$c/Contents/Developer" ] && export DEVELOPER_DIR="$c/Contents/Developer" && break
    done
fi
xcrun simctl help >/dev/null 2>&1 || { echo "error: simctl unavailable (needs full Xcode)" >&2; exit 1; }

[ -f "$BIN" ] || { echo "error: $BIN missing — run ./ci/cross-build.sh ios first" >&2; exit 1; }

# Any booted device will do; otherwise take the first available iPhone and boot
# it. Named devices drift between Xcode releases, so nothing here hard-codes one.
UDID="$(xcrun simctl list devices booted -j 2>/dev/null \
        | grep -oE '"udid" : "[^"]+"' | head -1 | cut -d'"' -f4 || true)"
BOOTED_BY_US=0
if [ -z "$UDID" ]; then
    UDID="$(xcrun simctl list devices available | grep -oE 'iPhone[^(]*\(([0-9A-F-]{36})\)' \
            | head -1 | grep -oE '[0-9A-F-]{36}' || true)"
    [ -n "$UDID" ] || { echo "error: no available iPhone simulator" >&2; exit 1; }
    echo "booting $UDID"
    xcrun simctl boot "$UDID"
    BOOTED_BY_US=1
    # `bootstatus -b` waits for the boot to finish instead of guessing at a
    # sleep, which is the difference between a flaky CI job and a slow one.
    xcrun simctl bootstatus "$UDID" -b || true
fi

# shellcheck disable=SC2317  # the EXIT trap below runs it; the script ends in `exit`, which shellcheck reads as nothing following
cleanup() {
    if [ "$BOOTED_BY_US" = "1" ]; then xcrun simctl shutdown "$UDID" >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT

# `--deployed <loc>`: prove one of the circuits the network runs
# through the shipped key inside the simulator. The spawned process sees the
# host filesystem, so the zk-params cache is handed over as the artefact
# directory through simctl's SIMCTL_CHILD_ environment passthrough.
if [ "${1:-}" = "--deployed" ]; then
    LOC="${2:-midnight/zswap/spend}"
    PP="${MIDNIGHT_PP:-$HOME/.cache/midnight/zk-params}"
    OUT="$(SIMCTL_CHILD_MIDNIGHT_PP="$PP" xcrun simctl spawn "$UDID" "$BIN" --deployed "$LOC" 2>&1)"
    echo "$OUT"
    if grep -q "MATCHES the committed golden" <<< "$OUT" && grep -q "shipped verifying key: ACCEPTS" <<< "$OUT"; then
        echo
        echo "ok — the simulator reproduced the committed $LOC proof and the shipped key accepts it"
        exit 0
    fi
    echo
    echo "FAILED — the deployed proof in the simulator is not the committed one" >&2
    exit 1
fi
OUT="$(xcrun simctl spawn "$UDID" "$BIN" 2>&1)"
echo "$OUT"

# The gate. `pnp-selfcheck` prints this line only when the proof it made is the
# committed one.
if grep -q "MATCHES the committed golden" <<< "$OUT"; then
    echo
    echo "ok — the simulator reproduced the committed proof bytes"
    exit 0
fi
echo
echo "FAILED — the proof in the simulator is not the committed one" >&2
exit 1
