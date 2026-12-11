#!/usr/bin/env node
/**
 * `prepack` of @cardananium/prover-react-native: refuse to pack a tarball that
 * cannot be installed and linked. The native outputs are never committed
 * (packages/.gitignore, packages/react-native/.gitignore), so a checkout has
 * none until the build scripts have run; `npm pack` on such a checkout would
 * produce a package whose Android Gradle module and iOS podspec fail at the
 * consumer's first build, which is the worst place to find out.
 *
 * Android: the tarball carries no library, only
 * android/prover-android.aar.sha256, the SHA-256 of the
 * prover-android-<version>.aar the release hosts and the Gradle module
 * downloads (`npm run build:android` builds the AAR and writes it). The
 * line must name this package's version.
 *
 * iOS: the tarball carries no library either, only
 * ios/Pnp.xcframework.zip.sha256, the SHA-256 of the Pnp.xcframework.zip the
 * release hosts under v<version> and the podspec downloads at `pod install`
 * (ios/pnp-prebuilt.rb); scripts/ci/write-xcframework-checksum.sh writes it
 * from the release's archive. A local ios/Pnp.xcframework is not packed.
 *
 * Prints the sizes it found (the README's table comes from here) and the
 * command that produces anything missing, on stderr, so that `npm pack --json`
 * keeps stdout to its JSON. PNP_PACK_WITHOUT_BINARIES=1 packs
 * anyway, for a source-only tarball someone builds themselves.
 */
import { existsSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkNativeExports } from './check-native-exports.mjs';

const PKG = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../react-native');
const { version } = JSON.parse(readFileSync(path.join(PKG, 'package.json'), 'utf8'));

const wanted = [
  ['android/prover-android.aar.sha256', 'npm run build:android'],
  ['ios/Pnp.xcframework.zip.sha256', 'scripts/ci/write-xcframework-checksum.sh <the release\'s Pnp.xcframework.zip>'],
  ['dist/index.js', 'npm run build'],
];

let missing = 0;
let invalid = 0;
let total = 0;
for (const [rel, how] of wanted) {
  const p = path.join(PKG, rel);
  if (existsSync(p)) {
    const size = statSync(p).size;
    total += size;
    console.error(`  ${rel.padEnd(48)} ${String(size).padStart(11)} bytes`);
    if (rel.endsWith('.so') || rel.endsWith('.a') || rel.endsWith('.h')) {
      try { checkNativeExports(p); }
      catch (error) { console.error(`  ${error.message} — ${how}`); invalid++; }
    }
    if (rel.endsWith('.sha256')) {
      const line = readFileSync(p, 'utf8').trim();
      const named = rel.startsWith('ios/') ? 'Pnp.xcframework.zip' : `prover-android-${version}.aar`;
      if (!new RegExp(`^[0-9a-f]{64}  ${named.replace(/\./g, '\\.')}$`).test(line)) {
        console.error(`  ${rel}: expected '<sha256>  ${named}', found '${line}' — ${how}`);
        invalid++;
      }
    }
  } else {
    console.error(`  ${rel.padEnd(48)} MISSING — ${how}`);
    missing++;
  }
}
console.error(`  binaries in the tarball, uncompressed: ${(total / 1048576).toFixed(1)} MiB`);
if (invalid > 0) {
  console.error(`\nerror: ${invalid} stale or unverifiable native build output(s); rebuild before packing ledger9 support. PNP_PACK_WITHOUT_BINARIES only permits absent outputs.`);
  process.exit(1);
}
if (missing > 0 && !process.env.PNP_PACK_WITHOUT_BINARIES) {
  console.error(`\nerror: ${missing} build output(s) missing; the tarball would not link. Run the commands above, or PNP_PACK_WITHOUT_BINARIES=1 for a source-only tarball.`);
  process.exit(1);
}
