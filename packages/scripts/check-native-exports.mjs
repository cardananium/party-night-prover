#!/usr/bin/env node
/** Reject stale native builds before they enter a ledger9 package. */
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// What a library needs to serve a ledger 9 package: the transaction entries
// (one set for both ledger epochs, the epoch being `PnpTxConfig.ledger`) and
// their key-file forms (a dApp's keys by path, which the React Native module
// calls), the SRS fetch, the GPU policy, and `pnp_version`, which a build from
// before the epochs were merged lacks: a library that still has the former
// `_v9` entries is refused for it.
export const LEDGER9_EXPORTS = Object.freeze([
  'pnp_prove_tx', 'pnp_check_tx', 'pnp_estimate_tx',
  'pnp_prove_tx_files', 'pnp_check_tx_files', 'pnp_estimate_tx_files',
  'pnp_artefacts_fetch_srs',
  'pnp_gpu_auto', 'pnp_gpu_status',
  'pnp_version',
]);

export function parseDefinedExports(text) {
  const symbols = new Set();
  for (const line of text.split('\n')) {
    const fields = line.trim().split(/\s+/);
    if (fields.length >= 3 && /^[TW]$/.test(fields.at(-2))) {
      symbols.add(fields.at(-1).replace(/^_/, ''));
    }
  }
  return symbols;
}

export function checkNativeExports(file) {
  if (file.endsWith('.h')) {
    const header = readFileSync(file, 'utf8');
    const missing = LEDGER9_EXPORTS.filter((name) => !new RegExp(`\\b${name}\\s*\\(`).test(header));
    if (missing.length) throw new Error(`${file}: stale C header; missing ${missing.join(', ')}`);
    return;
  }
  const candidates = [...new Set([
    process.env.PNP_NM, process.env.LLVM_NM,
    '/opt/homebrew/opt/llvm/bin/llvm-nm', '/usr/local/opt/llvm/bin/llvm-nm',
    'llvm-nm', 'nm',
  ].filter(Boolean))];
  const options = file.endsWith('.so')
    ? [['-D', '--defined-only', '-g']]
    : [['--no-llvm-bc', '--defined-only', '-g'], ['--no-llvm-bc', '-g'], ['-g']];
  let inspected = false;
  for (const command of candidates) {
    for (const flags of options) {
      const result = spawnSync(command, [...flags, file], { encoding: 'utf8', maxBuffer: 64 << 20 });
      if (result.error || result.status !== 0) continue;
      const symbols = parseDefinedExports(result.stdout);
      if (!symbols.size) continue;
      inspected = true;
      const missing = LEDGER9_EXPORTS.filter((name) => !symbols.has(name));
      if (missing.length) throw new Error(`${file}: stale native build; missing ledger9 exports ${missing.join(', ')}`);
      return;
    }
  }
  if (!inspected) throw new Error(`${file}: cannot inspect native exports; install llvm-nm or set PNP_NM`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const files = process.argv.slice(2);
  if (!files.length) {
    console.error('usage: check-native-exports.mjs <libpnp.so|libpnp.a|pnp.h> [...]');
    process.exitCode = 2;
  }
  for (const file of files) {
    try {
      checkNativeExports(file);
      console.log(`  ledger9 API verified: ${file}`);
    } catch (error) {
      const platform = file.endsWith('.so') || /[\\/]android[\\/]/.test(file) ? 'android' : 'ios';
      console.error(`error: ${error.message}; rebuild with packages/react-native/${platform}/build-rust.sh`);
      process.exitCode = 1;
    }
  }
}
