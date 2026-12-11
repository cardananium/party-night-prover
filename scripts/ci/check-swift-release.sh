#!/usr/bin/env bash
#
# The Swift package's release guard: the archive a release uploads is the one
# Package.swift names.
#
#   scripts/ci/check-swift-release.sh v0.1.0 path/to/Pnp.xcframework.zip
#
# Package.swift, as committed at the tag, must name the tag's version
# (`releaseVersion`, without the v), download the archive from
# releases/download/v<releaseVersion>/Pnp.xcframework.zip, and record the
# archive's SHA-256 as `releaseChecksum`; the archive must hold
# Pnp.xcframework at its root. A checksum that differs means the archive was not
# reproduced from the tagged tree (scripts/build-xcframework.sh --zip is
# deterministic for the same Xcode and the pinned Rust toolchain): the release
# stops before anything is uploaded. Every disagreement is listed.

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TAG="${1:?usage: check-swift-release.sh <tag v<version>> <Pnp.xcframework.zip>}"
ZIP="${2:?usage: check-swift-release.sh <tag v<version>> <Pnp.xcframework.zip>}"
PACKAGE="$ROOT/Package.swift"

status=0
bad() { echo "error: $*" >&2; status=1; }

[[ "$TAG" =~ ^v([0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?)$ ]] || { echo "error: the tag '$TAG' is not v<major>.<minor>.<patch>" >&2; exit 1; }
version="${BASH_REMATCH[1]}"

swift_version="$(sed -n 's/^let releaseVersion = "\(.*\)"$/\1/p' "$PACKAGE")"
checksum="$(sed -n 's/^let releaseChecksum = "\([0-9a-f]*\)"$/\1/p' "$PACKAGE")"
[ "$swift_version" = "$version" ] || bad "Package.swift has releaseVersion '$swift_version', the tag is $TAG"
grep -q 'releases/download/v\\(releaseVersion)/Pnp.xcframework.zip' "$PACKAGE" \
    || bad "Package.swift's releaseURL is not releases/download/v\\(releaseVersion)/Pnp.xcframework.zip"

if [ -f "$ZIP" ]; then
    actual="$(shasum -a 256 "$ZIP" | awk '{print $1}')"
    [ "$checksum" = "$actual" ] || bad "Package.swift has releaseChecksum '$checksum'; $(basename "$ZIP") is $actual"
    grep -qx 'Pnp.xcframework/Info.plist' < <(unzip -Z1 "$ZIP") \
        || bad "$(basename "$ZIP") does not hold Pnp.xcframework/Info.plist at its root"
else
    bad "no archive at $ZIP"
fi

[ "$status" = 0 ] || exit 1
echo "Package.swift names v$version's Pnp.xcframework.zip ($checksum)"
