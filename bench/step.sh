#!/bin/bash
# One locked step made of several legs of the same comparison (the arms of one input, back to
# back, so nothing else runs between A and B): the quiet gate once, at the start, then the
# legs with the gate's wait off, each still recording the load it starts with.
#
#   bench_locked <label> bash bench/step.sh <command> [args...]
source "$(dirname "$0")/lib.sh"
echo "== step $(date '+%F %T'): $(bench_gate)"
export BENCH_GATE_WAIT=0
"$@"
