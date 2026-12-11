import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { checkNativeExports, LEDGER9_EXPORTS, parseDefinedExports } from './check-native-exports.mjs';

test('only a defined function satisfies a required native export', () => {
  assert.deepEqual([...parseDefinedExports('                 U _pnp_prove_tx\n00000000 T _pnp_check_tx\n')], ['pnp_check_tx']);
});

test('a freshly linked native library passes and one missing a ledger 9 export is refused', () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'pnp-native-exports-'));
  try {
    // `stale` is a library of the era of the per-epoch entries: it has the old
    // `_v9` triple and none of `pnp_version`, `pnp_gpu_*` or the SRS fetch.
    const stale = ['pnp_prove_tx', 'pnp_check_tx', 'pnp_estimate_tx', 'pnp_prove_tx_v9', 'pnp_check_tx_v9', 'pnp_estimate_tx_v9'];
    for (const [name, symbols] of [['current', LEDGER9_EXPORTS], ['stale', stale]]) {
      const source = path.join(dir, `${name}.c`);
      const library = path.join(dir, `${name}.${process.platform === 'darwin' ? 'dylib' : 'so'}`);
      writeFileSync(source, symbols.map((symbol) => `int ${symbol}(void) { return 0; }`).join('\n'));
      const flags = process.platform === 'darwin' ? ['-dynamiclib'] : ['-shared', '-fPIC'];
      const compiled = spawnSync(process.env.CC || 'cc', [...flags, source, '-o', library], { encoding: 'utf8' });
      assert.equal(compiled.status, 0, compiled.error?.message || compiled.stderr);
      if (name === 'current') assert.doesNotThrow(() => checkNativeExports(library));
      else assert.throws(() => checkNativeExports(library), /missing ledger9 exports pnp_prove_tx_files, pnp_check_tx_files, pnp_estimate_tx_files, pnp_artefacts_fetch_srs, pnp_gpu_auto, pnp_gpu_status, pnp_version/);
    }
    const header = path.join(dir, 'pnp.h');
    writeFileSync(header, 'int pnp_prove_tx(void);\n');
    assert.throws(() => checkNativeExports(header), /stale C header/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('the C header of this tree declares every required export and none of the retired ones', () => {
  const header = fileURLToPath(new URL('../../rust/crates/host/pnp-ffi/include/pnp.h', import.meta.url));
  assert.doesNotThrow(() => checkNativeExports(header));
  const text = readFileSync(header, 'utf8');
  for (const retired of ['pnp_prove_tx_v9', 'pnp_check_tx_v9', 'pnp_estimate_tx_v9', 'pnp_fixture_prove_tx', 'pnp_select_backend', 'pnp_run']) {
    assert.doesNotMatch(text, new RegExp(`\\b${retired}\\s*\\(`), `${retired} is not a product entry`);
  }
});
