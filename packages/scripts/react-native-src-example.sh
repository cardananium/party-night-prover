#!/usr/bin/env bash
#
# The React Native example as an application that installs
# @cardananium/prover-react-native-src from its tarball: what CI builds from source,
# and what the example smokes run with PNP_EXAMPLE_PROVER=source.
#
#   packages/scripts/react-native-src-example.sh --out DIR [--bench]
#
#   1. packs @cardananium/prover-core (npm pack) and @cardananium/prover-react-native-src
#      (packages/scripts/pack-react-native-src.mjs; --bench adds the measurement
#      build's sources, which the golden smoke proves) into DIR;
#   2. copies the example's tracked files to DIR/example and makes it a consumer of
#      those two tarballs: package.json depends on them by file: (the -src package by
#      its own name), the imports name @cardananium/prover-react-native-src,
#      react-native.config.js and metro.config.js are the template's (no link into
#      the checkout), and android/gradle.properties names no prebuilt AAR;
#   3. npm install there, against the example's package-lock.json for everything
#      else.
#
# The packages' dist/ must be built (npm run build in packages/). Prints the example's
# directory last. Then, from DIR/example:
#
#   android:  ./gradlew app:assembleRelease          (in android/; the Gradle task
#                                                     pnpProverSource builds libpnp.so)
#   ios:      pod install && xcodebuild ...          (in ios/; the pod's script phase
#                                                     builds libpnp.a)
#   smokes:   PNP_EXAMPLE_DIR=DIR/example PNP_EXAMPLE_PROVER=source \
#               packages/scripts/{android,ios}-example.sh
#
# The tools the build needs are the package's to check (README, "Building the prover
# from source"): rustup with the pinned toolchain and the targets, the NDK r27c for
# Android, Xcode and llvm-tools for iOS.

set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
PKGS="$ROOT/packages"
EXAMPLE_SRC="$PKGS/react-native/example"

OUT=""
BENCH=()
while [ $# -gt 0 ]; do
    case "$1" in
        --out) OUT="${2:?--out needs a directory}"; shift 2 ;;
        --bench) BENCH=(--bench); shift ;;
        *) echo "usage: react-native-src-example.sh --out DIR [--bench]" >&2; exit 2 ;;
    esac
done
[ -n "$OUT" ] || { echo "usage: react-native-src-example.sh --out DIR [--bench]" >&2; exit 2; }
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

say() { printf '\n== %s\n' "$*"; }

# ---- 1. the tarballs -------------------------------------------------------------
say "the tarballs"
rm -f "$OUT"/cardananium-prover-core-*.tgz "$OUT"/cardananium-prover-react-native-src-*.tgz
CORE="$(cd "$PKGS" && npm pack --json --ignore-scripts --pack-destination "$OUT" --workspace @cardananium/prover-core | node -e '
    let s = ""; process.stdin.on("data", (d) => s += d).on("end", () => process.stdout.write(JSON.parse(s)[0].filename));')"
CORE="$OUT/$CORE"
SRC="$(node "$HERE/pack-react-native-src.mjs" --out "$OUT" ${BENCH[@]+"${BENCH[@]}"} --json | node -e '
    let s = ""; process.stdin.on("data", (d) => s += d).on("end", () => process.stdout.write(JSON.parse(s).tarball));')"
echo "$CORE ($(wc -c < "$CORE" | tr -d ' ') bytes)"
echo "$SRC ($(wc -c < "$SRC" | tr -d ' ') bytes)"

# ---- 2. the example, as a consumer -------------------------------------------------
say "the example in $OUT/example"
APP="$OUT/example"
rm -rf "$APP"
mkdir -p "$APP"
(cd "$EXAMPLE_SRC" && git ls-files -z) | (cd "$EXAMPLE_SRC" && xargs -0 tar -cf - --) | (cd "$APP" && tar -xf -)

node - "$APP" "$CORE" "$SRC" <<'JS'
const fs = require("node:fs");
const path = require("node:path");
const [app, core, src] = process.argv.slice(2);
const pkgFile = path.join(app, "package.json");
const pkg = JSON.parse(fs.readFileSync(pkgFile, "utf8"));
delete pkg.dependencies["@cardananium/prover-react-native"];
pkg.dependencies["@cardananium/prover-react-native-src"] = `file:${src}`;
pkg.dependencies["@cardananium/prover-core"] = `file:${core}`;
delete pkg.scripts["smoke:ios"];
delete pkg.scripts["smoke:android"];
fs.writeFileSync(pkgFile, `${JSON.stringify(pkg, null, 2)}\n`);
// The package by its -src name, as an application that installs it imports it.
for (const rel of ["App.tsx", "index.js", ...fs.readdirSync(path.join(app, "src")).filter((f) => /\.tsx?$/.test(f)).map((f) => `src/${f}`)]) {
  const file = path.join(app, rel);
  const text = fs.readFileSync(file, "utf8");
  fs.writeFileSync(file, text.replace(/(['"])@cardananium\/prover-react-native(?=['"/])/g, "$1@cardananium/prover-react-native-src"));
}
fs.writeFileSync(path.join(app, "react-native.config.js"), "module.exports = {\n  project: {\n    ios: {},\n    android: {},\n  },\n};\n");
fs.writeFileSync(path.join(app, "metro.config.js"),
  "const { getDefaultConfig, mergeConfig } = require('@react-native/metro-config');\n\nmodule.exports = mergeConfig(getDefaultConfig(__dirname), {});\n");
const props = path.join(app, "android", "gradle.properties");
fs.writeFileSync(props, fs.readFileSync(props, "utf8").replace(/^PartyNightProver_prebuiltDir=.*\n/m, ""));
JS
grep -rn "@cardananium/prover-react-native['\"/]" "$APP/App.tsx" "$APP/index.js" "$APP/src" && { echo "error: an import still names @cardananium/prover-react-native" >&2; exit 1; }

# ---- 3. npm install -------------------------------------------------------------------
say "npm install"
(cd "$APP" && npm install --no-audit --no-fund 2>&1 | tail -3)
INSTALLED="$APP/node_modules/@cardananium/prover-react-native-src"
[ -f "$INSTALLED/prover-src/pnp/rust/Cargo.toml" ] || { echo "error: $INSTALLED has no prover-src" >&2; exit 1; }
[ "$(node -p "require('$INSTALLED/package.json').partyNightProver.build")" = source ] || { echo "error: $INSTALLED is not the source variant" >&2; exit 1; }
echo "installed: $INSTALLED ($(du -sk "$INSTALLED" | awk '{print $1}') KiB)"
echo
echo "$APP"
