#!/usr/bin/env bash
#
# Run the Swift package's tests (bindings/swift/Tests) on an iOS simulator or on a
# connected iPhone, against the Pnp.xcframework Package.swift resolves (build one
# first with scripts/build-xcframework.sh; the byte gate needs the measurement
# build, --bench, whose embedded fixtures it proves at the goldens' seed).
#
#   scripts/test-swift-package.sh                       the first available iPhone simulator
#   scripts/test-swift-package.sh --simulator "iPhone 17"
#   scripts/test-swift-package.sh --device [UDID]       a paired iPhone (the first one when no UDID)
#   scripts/test-swift-package.sh --device [UDID] --pause-check
#                                                       the UI test of the pause in the background
#                                                       on a paired iPhone, instead of the package's tests
#
# Options:
#   --prebuilt DIR   the directory holding Pnp.xcframework (sets PNP_PREBUILT_DIR for
#                    Package.swift); default: what Package.swift finds
#   --strict         a test that cannot run (no artefacts, no embedded fixtures, the
#                    repository not readable) fails instead of skipping: the gate
#   --output DIR     where the tests write the proven ledger 9 transaction and the record
#                    of FetchTests (fetch-beside-urlsession.txt), and where the result
#                    bundle goes (default: a new temporary directory)
#   --only TEST      run one test or class (PartyNightProverTests/TransactionTests)
#   --build-only     build the tests and stop (xcodebuild build-for-testing): for a device, for
#                    the generic iOS destination, so no phone is needed and none is touched
#   --no-build       run the tests built by an earlier --build-only into the same --output
#                    directory (xcodebuild test-without-building); on a device it first
#                    checks that the phone is unlocked and fails at once when it is not
#   --pause-check    with --device: run bindings/swift/DeviceTestHost/PauseCheckUITests instead of
#                    the package's tests. It starts a proof in the pause-check app, presses Home,
#                    waits six seconds, brings the app back and reads the app's verdict (the
#                    library's progress state sampled while the app was in the background, the
#                    bytes of every proof against the golden digest at seed 42). The phone must
#                    be unlocked and stay so; the artefacts come as for the package's tests
#
# Environment:
#   PNP_ARTEFACT_SOURCE  where the tests fetch the artefacts from: a directory laid out
#                        like the networks' sources, an http(s):// base, or "network" for
#                        each network's own source. Default in the simulator: the Mac's
#                        artefact cache (MIDNIGHT_PP, else ~/.cache/midnight/zk-params)
#                        when it exists. On a device, the default is a copy of both
#                        networks' deployed sets taken from that cache into the test
#                        host's bundle (about 50 MB), so the run needs no network on the
#                        phone; a directory here is copied the same way. With an
#                        http(s):// base or "network" the host carries no artefacts and
#                        the tests fetch over the network into an emptied cache.
#   PNP_TEST_NETWORK     0 leaves out FetchTests' live HTTPS check (it fetches one small
#                        SRS file from both networks' hosts, srs.midnight.network and the
#                        S3 bucket, through the library and through URLSession, about
#                        0.8 MB); an outage of both hosts is a skip with its reason, never a
#                        failure, --strict or not. Default: the check runs.
#   PNP_FIXTURES         the fixture cache ci/fetch-fixtures.sh made (default
#                        $XDG_CACHE_HOME/party-night/fixtures, else
#                        ~/.cache/party-night/fixtures). The two transaction fixtures the
#                        tests prove (the ledger 9 and the ledger 8 shielded transfer) are
#                        Midnight-derived and not in the repository: this script copies
#                        them from there into the test target's Fixtures directory (git
#                        ignores them) before it builds. Without them those tests skip,
#                        or fail under --strict.
#   PNP_TEAM             the development team that signs the test runner for a device
#                        (default: read off the first Apple Development certificate)
#   PNP_BUNDLE_PREFIX    the prefix of the device host's bundle identifiers
#                        (default com.cardananium.prover: <prefix>.testhost and
#                        <prefix>.testhost.tests), for a team that registers its own
#
# The script always hands Package.swift the xcframework by PNP_PREBUILT_DIR, an
# absolute path: SwiftPM caches a manifest's evaluation by its text and environment,
# so a file appearing at bindings/swift/Pnp.xcframework would not be seen.
# A device run signs the test bundle and its runner with automatic signing for the
# team; nothing of the team is written to the repository.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SIMULATOR=""
DEVICE=""
ON_DEVICE=0
STRICT=0
OUTPUT=""
ONLY=""
PAUSE_CHECK=0
ACTION="test"
while [ $# -gt 0 ]; do
  case "$1" in
    --simulator) [ $# -ge 2 ] || { echo "error: --simulator needs a name or UDID" >&2; exit 2; }; SIMULATOR="$2"; shift ;;
    --device)
      ON_DEVICE=1
      if [ $# -ge 2 ] && [[ "$2" != --* ]]; then DEVICE="$2"; shift; fi ;;
    --prebuilt)
      [ $# -ge 2 ] || { echo "error: --prebuilt needs a directory" >&2; exit 2; }
      PNP_PREBUILT_DIR="$(cd "$2" && pwd)"
      export PNP_PREBUILT_DIR
      shift ;;
    --strict) STRICT=1 ;;
    --output) [ $# -ge 2 ] || { echo "error: --output needs a directory" >&2; exit 2; }; OUTPUT="$2"; shift ;;
    --pause-check) PAUSE_CHECK=1 ;;
    --build-only) ACTION=build-for-testing ;;
    --no-build) ACTION=test-without-building ;;
    --only) [ $# -ge 2 ] || { echo "error: --only needs a test" >&2; exit 2; }; ONLY="$2"; shift ;;
    -h|--help) sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "error: unknown argument $1 (try --help)" >&2; exit 2 ;;
  esac
  shift
done

if [ "$PAUSE_CHECK" = 1 ] && [ "$ON_DEVICE" != 1 ]; then
  echo "error: --pause-check needs --device: the pause follows the app's life cycle on a phone" >&2
  exit 2
fi

if [ -z "${PNP_PREBUILT_DIR:-}" ] && [ -d "$ROOT/bindings/swift/Pnp.xcframework" ]; then
  PNP_PREBUILT_DIR="$ROOT/bindings/swift"
fi
if [ -z "${PNP_PREBUILT_DIR:-}" ]; then
  echo "error: no local Pnp.xcframework: run scripts/build-xcframework.sh (--bench for the byte gate) or pass --prebuilt" >&2
  exit 1
fi
PNP_PREBUILT_DIR="$(cd "$PNP_PREBUILT_DIR" && pwd)"
export PNP_PREBUILT_DIR
[ -d "$PNP_PREBUILT_DIR/Pnp.xcframework" ] || { echo "error: $PNP_PREBUILT_DIR/Pnp.xcframework missing" >&2; exit 1; }
echo "xcframework: $PNP_PREBUILT_DIR/Pnp.xcframework"

if [ -z "$OUTPUT" ]; then
  OUTPUT="$(mktemp -d "${TMPDIR:-/tmp}/pnp-swift-tests.XXXXXX")"
fi
mkdir -p "$OUTPUT"
OUTPUT="$(cd "$OUTPUT" && pwd)"
RESULT="$OUTPUT/tests.xcresult"
rm -rf "$RESULT"

ARGS=(-derivedDataPath "$OUTPUT/DerivedData" -resultBundlePath "$RESULT")
# Where the tests write the proven ledger 9 transaction: this directory on the Mac,
# which the simulator shares; on a device, Documents/ of the host app's container,
# copied here after the run.
TEST_OUTPUT="$OUTPUT"
BUNDLE_PREFIX="${PNP_BUNDLE_PREFIX:-com.cardananium.prover}"
HOST_ID="$BUNDLE_PREFIX.testhost"

if [ "$ON_DEVICE" = 1 ]; then
  # Xcode runs a package's tests on a device only inside a host application:
  # bindings/swift/DeviceTestHost is one, generated with XcodeGen.
  command -v xcodegen >/dev/null || { echo "error: a device run needs XcodeGen (brew install xcodegen)" >&2; exit 1; }
  # Both networks' deployed sets, from the Mac's artefact cache into the host's
  # bundle (bindings/swift/DeviceTestHost/Artefacts, ignored by git): the tests
  # fetch from there (PNP_ARTEFACT_SOURCE=bundle:Artefacts), verified against the
  # pins as from any source, and the phone needs no network.
  staged="$ROOT/bindings/swift/DeviceTestHost/Artefacts"
  if [[ "${PNP_ARTEFACT_SOURCE:-}" == http://* || "${PNP_ARTEFACT_SOURCE:-}" == https://* \
        || "${PNP_ARTEFACT_SOURCE:-}" == network ]]; then
    # Over the network: the host carries no artefacts (a copy left by an
    # earlier run would be bundled again); the folder the project names stays,
    # empty.
    rm -rf "$staged"
    mkdir -p "$staged"
  else
    cache="${PNP_ARTEFACT_SOURCE:-${MIDNIGHT_PP:-$HOME/.cache/midnight/zk-params}}"
    python3 - "$ROOT/rust/crates/tx/pnp-artefacts/manifests" "$cache" "$staged" <<'PY'
import json, os, shutil, sys
manifests, cache, staged = sys.argv[1:]
wanted = []
for network in ("ledger-9", "testnet-02"):
    m = json.load(open(os.path.join(manifests, f"{network}.json")))
    proving = [k for k in m["keys"] if isinstance(k.get("k"), int)]
    for k in sorted({k["k"] for k in proving}):
        wanted += [s["path"] for s in m["srs"] if s["k"] == k]
    for key in proving:
        wanted += [key["files"][part]["path"] for part in ("prover", "verifier", "bzkir")]
shutil.rmtree(staged, ignore_errors=True)
missing = [p for p in dict.fromkeys(wanted) if not os.path.isfile(os.path.join(cache, p))]
if missing:
    sys.exit(f"error: {cache} lacks {', '.join(missing)}: fetch both networks first "
             "(cargo run --release -p pnp-artefacts --example fetch -- --network <ledger-9|testnet-02> --keys --k 13,14,15)")
size = 0
for p in dict.fromkeys(wanted):
    os.makedirs(os.path.dirname(os.path.join(staged, p)) or staged, exist_ok=True)
    shutil.copyfile(os.path.join(cache, p), os.path.join(staged, p))
    size += os.path.getsize(os.path.join(staged, p))
print(f"artefacts for the device: {len(dict.fromkeys(wanted))} files, {size} bytes, from {cache}")
PY
    PNP_ARTEFACT_SOURCE="bundle:Artefacts"
  fi
  (cd "$ROOT/bindings/swift/DeviceTestHost" && xcodegen generate --quiet)
  if [ "$PAUSE_CHECK" = 1 ]; then
    HOST_ID="$BUNDLE_PREFIX.testhost"
    ARGS+=(-project "$ROOT/bindings/swift/DeviceTestHost/PnpDeviceTests.xcodeproj" -scheme PartyNightProverPauseCheck)
  else
    ARGS+=(-project "$ROOT/bindings/swift/DeviceTestHost/PnpDeviceTests.xcodeproj" -scheme PartyNightProverDeviceTests)
    [ -n "$ONLY" ] && ARGS+=("-only-testing:PartyNightProverDeviceTests/${ONLY#*/}")
  fi
  TEST_OUTPUT="Documents/pnp-swift-tests"
  if [ -z "$DEVICE" ] && [ "$ACTION" != build-for-testing ]; then
    json="$OUTPUT/devices.json"
    xcrun devicectl list devices --json-output "$json" >/dev/null
    DEVICE="$(python3 -c '
import json, sys
for d in json.load(open(sys.argv[1]))["result"]["devices"]:
    hw = d.get("hardwareProperties", {})
    if hw.get("reality") == "physical" and hw.get("deviceType") == "iPhone":
        print(hw.get("udid")); break
' "$json")"
  fi
  if [ "$ACTION" != build-for-testing ]; then
    [ -n "$DEVICE" ] || { echo "error: no paired iPhone (xcrun devicectl list devices)" >&2; exit 1; }
    # The pause in the background follows the app's life cycle, and a locked phone
    # sends the app there: a run on a locked phone would stall, so it does not start.
    lock_json="$OUTPUT/lockstate.json"
    if xcrun devicectl device info lockState --device "$DEVICE" --json-output "$lock_json" >/dev/null 2>&1; then
      if python3 -c '
import json, sys
r = json.load(open(sys.argv[1])).get("result", {})
sys.exit(0 if r.get("passcodeRequired") else 1)
' "$lock_json"; then
        echo "error: the phone is locked: unlock it, keep it unlocked for the run, and run again" >&2
        exit 3
      fi
    else
      echo "error: cannot read the phone's lock state (is it connected and trusted?)" >&2
      exit 3
    fi
  fi
  TEAM="${PNP_TEAM:-}"
  if [ -z "$TEAM" ]; then
    TEAM="$(security find-certificate -c "Apple Development" -p 2>/dev/null \
      | openssl x509 -noout -subject 2>/dev/null \
      | sed -n 's/.*OU *= *\([A-Z0-9]\{10\}\).*/\1/p' | head -1 || true)"
  fi
  [ -n "$TEAM" ] || { echo "error: no development team: set PNP_TEAM or add an Apple Development identity in Xcode" >&2; exit 1; }
  if [ "$ACTION" = build-for-testing ]; then
    # Signing for the devices the team has registered; no phone is needed to build.
    DESTINATION="generic/platform=iOS"
  else
    DESTINATION="id=$DEVICE"
  fi
  echo "destination: device ${DEVICE:-(generic iOS)}"
  ARGS+=(-destination "$DESTINATION" -allowProvisioningUpdates -allowProvisioningDeviceRegistration
         "DEVELOPMENT_TEAM=$TEAM" "PNP_TEAM=$TEAM" "PNP_BUNDLE_PREFIX=$BUNDLE_PREFIX" CODE_SIGN_STYLE=Automatic)
else
  ARGS+=(-scheme PartyNightProver)
  [ -n "$ONLY" ] && ARGS+=("-only-testing:$ONLY")
  if [ -z "$SIMULATOR" ]; then
    # The newest iOS runtime this Xcode's simulator SDK can run (a runtime newer
    # than the SDK, installed for another Xcode, cannot host the build), and an
    # iPhone in it.
    SIMULATOR="$(xcrun simctl list devices available -j | python3 -c '
import json, re, sys
sdk = tuple(int(x) for x in sys.argv[1].split("."))
devices = json.load(sys.stdin)["devices"]
def version(runtime):
    m = re.search(r"iOS-(\d+(?:-\d+)*)$", runtime)
    return tuple(int(x) for x in m.group(1).split("-")) if m else None
runtimes = sorted((v, r) for r in devices for v in [version(r)] if v is not None and v <= sdk)
for _, runtime in reversed(runtimes):
    for d in devices[runtime]:
        if d["name"].startswith("iPhone"):
            print(d["udid"]); sys.exit(0)
' "$(xcrun --sdk iphonesimulator --show-sdk-version)")"
  fi
  [ -n "$SIMULATOR" ] || { echo "error: no iPhone simulator available (xcrun simctl list devices available)" >&2; exit 1; }
  if [[ "$SIMULATOR" =~ ^[0-9A-F-]{36}$ ]]; then
    ARGS+=(-destination "platform=iOS Simulator,id=$SIMULATOR")
  else
    ARGS+=(-destination "platform=iOS Simulator,name=$SIMULATOR")
  fi
  echo "destination: simulator $SIMULATOR"
  if [ -z "${PNP_ARTEFACT_SOURCE:-}" ]; then
    cache="${MIDNIGHT_PP:-$HOME/.cache/midnight/zk-params}"
    [ -d "$cache" ] && export PNP_ARTEFACT_SOURCE="$cache"
  fi
fi

# The fixtures the tests prove, from the fixture cache into the bundle's Fixtures.
if [ -n "${PNP_FIXTURES:-}" ]; then fixtures="$PNP_FIXTURES"
elif [ -n "${XDG_CACHE_HOME:-}" ]; then fixtures="$XDG_CACHE_HOME/party-night/fixtures"
else fixtures="$HOME/.cache/party-night/fixtures"; fi
bundle_fixtures="$ROOT/bindings/swift/Tests/PartyNightProverTests/Fixtures"
for pair in "ledger9/shielded-transfer.unproven:ledger9-shielded-transfer.unproven" \
            "conformance/tx/shielded-transfer.unproven:ledger8-shielded-transfer.unproven"; do
  src="$fixtures/${pair%%:*}"; dst="$bundle_fixtures/${pair#*:}"
  if [ -f "$src" ]; then
    cp "$src" "$dst"
  else
    rm -f "$dst"
    echo "fixtures: $src is not there (ci/fetch-fixtures.sh); the tests that prove it skip, or fail under --strict"
  fi
done

# xcodebuild hands TEST_RUNNER_<name> to the test process as <name>.
export TEST_RUNNER_PNP_TEST_OUTPUT_DIR="$TEST_OUTPUT"
export TEST_RUNNER_PNP_TEST_STRICT="$STRICT"
export TEST_RUNNER_PNP_TEST_NETWORK="${PNP_TEST_NETWORK:-1}"
export TEST_RUNNER_PNP_ARTEFACT_SOURCE="${PNP_ARTEFACT_SOURCE:-}"
# PNP_TEST_CPU_ONLY=1: every prover on the CPU and the GPU-selection tests skipped, for a
# simulator with no real GPU behind it (CI's paravirtual one crashed the Metal host).
export TEST_RUNNER_PNP_TEST_CPU_ONLY="${PNP_TEST_CPU_ONLY:-}"
echo "artefacts: ${PNP_ARTEFACT_SOURCE:-the source of each network}"
[ "${PNP_TEST_CPU_ONLY:-}" = 1 ] && echo "gpu: PNP_TEST_CPU_ONLY, every prover on the CPU"
echo "output: $OUTPUT"

cd "$ROOT"
set +e
xcodebuild "$ACTION" "${ARGS[@]}" 2>&1 | tee "$OUTPUT/xcodebuild.log" \
  | grep -E '^(Test (Suite|Case)|.*error:|.*: (ok|FAIL)|\*\* TEST|ledger|testnet|  (URLSession|ArtefactFetch)|artefacts|libpnp|gpu|shielded|fallible|claim|empty|guaranteed|wrote|pause-check|RESULT|Testing failed)'
rc=${PIPESTATUS[0]}
set -e
if [ "$ON_DEVICE" = 1 ] && [ "$ACTION" != build-for-testing ]; then
  # What the tests wrote into the host's container: the proven ledger 9
  # transaction, FetchTests' record of the two fetches.
  for name in ledger9-shielded-transfer.proven fetch-beside-urlsession.txt pause-check.txt; do
    xcrun devicectl device copy from --device "$DEVICE" --domain-type appDataContainer \
      --domain-identifier "$HOST_ID" --source "$TEST_OUTPUT/$name" \
      --destination "$OUTPUT/$name" >/dev/null 2>&1 \
      && echo "copied $name to $OUTPUT/$name"
  done
fi
echo "xcodebuild exit $rc; log $OUTPUT/xcodebuild.log, results $RESULT"
exit "$rc"
