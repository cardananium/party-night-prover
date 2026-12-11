#!/usr/bin/env bash
#
# Host test of packages/react-native/cpp/PartyNightCodec.cpp — the base64
# that carries the witness and the proof across the bridge, the
# `pnp:<code>:<NAME>` message a rejected promise carries, and the zeroing —
# against a naive reference, for every length 0..299. Needs only a C++20
# compiler and pnp.h; no React Native.
#
#   packages/scripts/cpp-codec-test.sh
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
OUT="${TMPDIR:-/tmp}/pnp-codec-test.$$"
trap 'rm -f "$OUT"' EXIT
"${CXX:-c++}" -std=c++20 -O1 -Wall -Wextra \
    -I"$ROOT/rust/crates/host/pnp-ffi/include" -I"$ROOT/packages/react-native/cpp" \
    "$ROOT/packages/react-native/cpp/PartyNightCodec.cpp" "$HERE/cpp-codec-test.cpp" -o "$OUT"
"$OUT"
