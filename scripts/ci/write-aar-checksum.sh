#!/usr/bin/env bash
#
# Record in @cardananium/prover-react-native which prover-android AAR it takes.
#
#   scripts/ci/write-aar-checksum.sh <prover-android-<version>.aar>
#
# writes packages/react-native/android/prover-android.aar.sha256 as
# "<sha256>  prover-android-<version>.aar": the line the package's Gradle module
# checks the release's AAR against before it uses it, and the one its prepack
# (packages/scripts/check-prebuilt.mjs) requires. The AAR must be named for the
# package's own version; a release writes this from the AAR it uploads, before
# `npm pack`.

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
AAR="${1:?usage: write-aar-checksum.sh <prover-android-<version>.aar>}"
[ -f "$AAR" ] || { echo "error: $AAR does not exist" >&2; exit 1; }

version="$(node -p "require('$ROOT/packages/react-native/package.json').version")"
name="prover-android-$version.aar"
[ "$(basename "$AAR")" = "$name" ] || {
    echo "error: $AAR is not $name, the AAR of @cardananium/prover-react-native $version" >&2
    exit 1
}
if command -v sha256sum >/dev/null; then
    sum="$(sha256sum "$AAR" | cut -d' ' -f1)"
else
    sum="$(shasum -a 256 "$AAR" | cut -d' ' -f1)"
fi
out="$ROOT/packages/react-native/android/prover-android.aar.sha256"
printf '%s  %s\n' "$sum" "$name" > "$out"
echo "$out: $sum  $name"
