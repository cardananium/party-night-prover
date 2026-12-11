#!/usr/bin/env bash
#
# Record in @cardananium/prover-react-native which Pnp.xcframework.zip it takes.
#
#   scripts/ci/write-xcframework-checksum.sh <Pnp.xcframework.zip>
#
# writes packages/react-native/ios/Pnp.xcframework.zip.sha256 as
# "<sha256>  Pnp.xcframework.zip": the line the package's podspec checks the
# release's archive against before it unpacks it (ios/pnp-prebuilt.rb), and the
# one its prepack (packages/scripts/check-prebuilt.mjs) requires. The archive is
# the one the release uploads under v<version> (scripts/build-xcframework.sh
# --zip); a release writes this before `npm pack`, as write-aar-checksum.sh does
# for the AAR.

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ZIP="${1:?usage: write-xcframework-checksum.sh <Pnp.xcframework.zip>}"
[ -f "$ZIP" ] || { echo "error: $ZIP does not exist" >&2; exit 1; }
[ "$(basename "$ZIP")" = "Pnp.xcframework.zip" ] || { echo "error: $ZIP is not Pnp.xcframework.zip" >&2; exit 1; }
grep -qx 'Pnp.xcframework/Info.plist' < <(unzip -Z1 "$ZIP") \
    || { echo "error: $ZIP does not hold Pnp.xcframework/Info.plist at its root" >&2; exit 1; }
if command -v sha256sum >/dev/null; then
    sum="$(sha256sum "$ZIP" | cut -d' ' -f1)"
else
    sum="$(shasum -a 256 "$ZIP" | cut -d' ' -f1)"
fi
out="$ROOT/packages/react-native/ios/Pnp.xcframework.zip.sha256"
printf '%s  %s\n' "$sum" "Pnp.xcframework.zip" > "$out"
echo "$out: $sum  Pnp.xcframework.zip"
