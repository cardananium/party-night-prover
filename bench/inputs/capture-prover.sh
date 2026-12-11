#!/bin/bash
# The capture run's external prover (heavy-variant.sh): proves a "pnp-unproven-tx/1" request
# through the proof server at BENCH_PROVER_URL with the scenario's own pass-through script,
# except a request with a call at k >= BENCH_CAPTURE_MAX_K, which is only captured: it exits 1,
# the scenario stops at that call, and the request directory is already on disk.
#
#   capture-prover.sh <request.json>        (the hook appends the path)
req="$1"
kmax=$(node -e 'const m = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")); console.log(Math.max(0, ...(m.calls ?? []).map((c) => c.k ?? 0)))' "$req")
if [ "$kmax" -ge "${BENCH_CAPTURE_MAX_K:-99}" ]; then
  echo "captured, not proved (k = $kmax)"
  exit 1
fi
exec node "$BENCH_SCENARIO_DIR/scripts/prove-unproven-tx.mjs" --server "$BENCH_PROVER_URL" "$req"
