#!/usr/bin/env bash
#
# The one version of a release, and the check that everything carries it.
#
#   scripts/ci/release-version.sh v0.1.0    the tag a release runs for: prints 0.1.0
#   scripts/ci/release-version.sh           no tag: prints the version the tree carries
#
# One version covers every package of the project, and a release tag is
# v<version>. Refused, with every disagreement listed: a tag that is not
# v<major>.<minor>.<patch>[-pre], or any of these not at that version:
#
#   packages/{core,web,chrome,react-native}/package.json   "version"
#   their @cardananium/prover-* dependencies                 ^<version> or <version>
#   bindings/android/gradle.properties                      pnp.version (the AAR)
#   rust/crates/host/pnp-ffi/Cargo.toml                     version (pnp_version())
#   Package.swift, when the tree has it                     releaseVersion

set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TAG="${1:-}"

version="$(node -p "require('$ROOT/packages/core/package.json').version")"
if [ -n "$TAG" ]; then
    if ! [[ "$TAG" =~ ^v([0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?)$ ]]; then
        echo "error: the tag '$TAG' is not v<major>.<minor>.<patch>" >&2
        exit 1
    fi
    version="${BASH_REMATCH[1]}"
fi

status=0
bad() { echo "error: $*" >&2; status=1; }

for pkg in core web chrome react-native; do
    file="$ROOT/packages/$pkg/package.json"
    got="$(node -p "require('$file').version")"
    [ "$got" = "$version" ] || bad "packages/$pkg/package.json is $got, not $version"
    while IFS='=' read -r dep range; do
        [ -n "$dep" ] || continue
        case "$range" in
            "^$version"|"$version") ;;
            *) bad "packages/$pkg/package.json depends on $dep $range, not ^$version" ;;
        esac
    done < <(node -e '
        const p = require(process.argv[1]);
        for (const [n, r] of Object.entries({ ...p.dependencies, ...p.peerDependencies }))
            if (n.startsWith("@cardananium/prover-")) console.log(`${n}=${r}`);' "$file")
done

aar="$(sed -n 's/^pnp\.version=//p' "$ROOT/bindings/android/gradle.properties")"
[ "$aar" = "$version" ] || bad "bindings/android/gradle.properties has pnp.version=$aar, not $version"

crate="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$ROOT/rust/crates/host/pnp-ffi/Cargo.toml" | head -1)"
[ "$crate" = "$version" ] || bad "rust/crates/host/pnp-ffi/Cargo.toml is $crate, not $version"

if [ -f "$ROOT/Package.swift" ]; then
    swift="$(sed -n 's/^let releaseVersion = "\(.*\)"$/\1/p' "$ROOT/Package.swift")"
    [ "$swift" = "$version" ] || bad "Package.swift has releaseVersion $swift, not $version"
fi

[ "$status" = 0 ] || exit 1
echo "$version"
