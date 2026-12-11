# shellcheck shell=bash
# Shared shell helpers of the benchmark scripts. Source it; it sets nothing
# machine-specific itself: every path comes from the environment.
#
#   BENCH_WORK      where targets, the bundle, inputs, profiles and raw results go
#                   (default: $TMPDIR/bench-vs-midnight). Put it on a volume with room: the
#                   k = 20 inputs are ~2 GB, the browser profiles grow to a few GB.
#   BENCH_LOCK_CMD  a command that runs one step under a machine-wide lock, first come
#                   first served: `$BENCH_LOCK_CMD <label> <command> [args...]`.
#   BENCH_LOCK      without BENCH_LOCK_CMD: a directory used as the lock (mkdir to take
#                   it, rmdir to release). Neither set: no lock.
#                   Every build step and every timed leg (the quiet gate and the leg
#                   together) is one step under the lock, so other jobs that honour it
#                   do not run beside it, and the lock is let go between steps.
#   BENCH_LOAD_MAX  the quiet-box gate: the 1-minute load average a leg waits to
#                   drop under before it starts (default 3.0).
#   BENCH_GATE_WAIT the most seconds the gate waits (default 1800); a leg that
#                   starts above the gate says so in its record.
#   MIDNIGHT_PP     the parameter cache (keys and SRS), as the proof server reads it.

BENCH_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$BENCH_ROOT/.." && pwd)"
BENCH_WORK="${BENCH_WORK:-${TMPDIR:-/tmp}/bench-vs-midnight}"
BENCH_LOAD_MAX="${BENCH_LOAD_MAX:-3.0}"
BENCH_GATE_WAIT="${BENCH_GATE_WAIT:-1800}"
export BENCH_ROOT REPO_ROOT BENCH_WORK BENCH_LOAD_MAX BENCH_GATE_WAIT
mkdir -p "$BENCH_WORK"

# Keep the machine awake for as long as the calling script runs (macOS).
bench_awake() {
  if command -v caffeinate >/dev/null 2>&1; then
    caffeinate -dims -w $$ &
  fi
}

load1() { if [ "$(uname)" = Darwin ]; then sysctl -n vm.loadavg | awk '{print $2}'; else cut -d' ' -f1 /proc/loadavg; fi; }
thermal() { if command -v notifyutil >/dev/null 2>&1; then notifyutil -g com.apple.system.thermalpressurelevel | awk '{print $2}'; else echo null; fi; }
top_procs() { ps -Aro pcpu=,comm= | head -5 | awk '{$1=$1; print}' | tr '\n' ';'; }

# Run one step under the machine lock: `bench_locked <label> <command> [args...]`.
# Returns the command's status; the lock is released when the command ends.
bench_locked() {
  local label="$1"; shift
  if [ -n "${BENCH_LOCK_CMD:-}" ]; then
    "$BENCH_LOCK_CMD" "$label" "$@"
  elif [ -n "${BENCH_LOCK:-}" ]; then
    (
      until mkdir "$BENCH_LOCK" 2>/dev/null; do sleep 2; done
      trap 'rm -f "$BENCH_LOCK/owner"; rmdir "$BENCH_LOCK" 2>/dev/null' EXIT
      trap 'exit 130' INT TERM
      echo "$label pid $$ since $(date '+%T')" > "$BENCH_LOCK/owner" 2>/dev/null
      "$@"
    )
  else
    "$@"
  fi
}

# The quiet-box gate: wait (at most BENCH_GATE_WAIT s) for the load to drop under
# BENCH_LOAD_MAX, no process to use more than BENCH_TOP_MAX % of a core (default 25) and
# the thermal pressure level to be 0, then print one line of what the leg starts with:
# "load=<1m> thermal=<level> waited=<s> quiet=<yes|no> top=<procs>". Call it inside the
# locked step, right before the leg.
bench_gate() {
  local waited=0 quiet=no
  while :; do
    local l t p
    l=$(load1); t=$(thermal); p=$(ps -Aro pcpu= | head -1 | awk '{print int($1)}')
    if awk -v l="$l" -v m="$BENCH_LOAD_MAX" 'BEGIN{exit !(l < m)}' && [ "$p" -lt "${BENCH_TOP_MAX:-25}" ] && { [ "$t" = 0 ] || [ "$t" = null ]; }; then quiet=yes; break; fi
    [ "$waited" -ge "$BENCH_GATE_WAIT" ] && break
    sleep 15; waited=$((waited + 15))
  done
  echo "load=$(load1) thermal=$(thermal) waited=$waited quiet=$quiet top=$(top_procs)"
}
