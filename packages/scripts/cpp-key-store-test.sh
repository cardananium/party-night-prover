#!/usr/bin/env bash
set -euo pipefail
TASK_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TASK_OUT="$(mktemp -d "${TMPDIR:-/tmp}/pnp-key-store.XXXXXX")"
trap 'rm -rf "$TASK_OUT"' EXIT
"${CXX:-c++}" -std=c++20 -O1 -Wall -Wextra \
  -I"$TASK_ROOT/packages/react-native/cpp" -I"$TASK_ROOT/rust/crates/host/pnp-ffi/include" \
  "$TASK_ROOT/packages/react-native/cpp/PartyNightPublicKeys.cpp" \
  "$TASK_ROOT/packages/react-native/cpp/PartyNightCodec.cpp" \
  "$TASK_ROOT/packages/react-native/test/key-store.cpp" \
  -o "$TASK_OUT/key-store-test"
"$TASK_OUT/key-store-test" "$TASK_OUT/cache"
