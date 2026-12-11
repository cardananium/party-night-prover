/**
 * A host that registers only the prover module: `PartyNightProverDirs` is
 * absent, so there are no default directories and `prepare` needs them
 * spelled out. Its own file because the spec binds the module at import
 * (`TurboModuleRegistry.get` at module load, React Native's convention),
 * so the fake must say "not registered" before dist/index.js is imported.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { calls, dirs } from './fake-react-native.mjs';

dirs.registered = false;
const { appDirs, effectiveDirs, fetchArtefacts, fetchSrs, prepare, toNativeConfig, Prover } = await import('../dist/index.js');

test('without the directories module there are no defaults', async () => {
  assert.equal(appDirs(), undefined);
  const bare = { keyLocation: 'midnight/dust/spend', k: 13, proverKeyPath: 'dust/9/spend.prover', srsPath: 'bls_midnight_2p13', residentBudgetBytes: 256 << 20 };
  assert.deepEqual(effectiveDirs(bare), { artefactDir: undefined, scratchDir: undefined });
  assert.throws(() => toNativeConfig(bare), /scratchDir/);
  // The auto context (no budget) still prepares without a scratch
  // directory: the empty string is NULL on the C side, and the native side
  // takes the process's temp directory.
  assert.equal(toNativeConfig({ ...bare, residentBudgetBytes: undefined }).scratchDir, '');
  const c = toNativeConfig({ ...bare, scratchDir: '/tmp/s' });
  assert.equal(c.proverKeyPath, 'dust/9/spend.prover', 'relative paths stay relative');
  await prepare({ ...bare, scratchDir: '/tmp/s' });
  assert.deepEqual(calls.filter((x) => x[0] === 'setArtefactDir'), [], 'no artefact dir, no setArtefactDir');
});

test('without the directories module the native fetch needs a cacheDir spelled out', async () => {
  await assert.rejects(Prover.create({}), RangeError);
  await assert.rejects(fetchArtefacts({}), RangeError);
  await assert.rejects(fetchSrs(11), RangeError);
  assert.equal(calls.some(c => c[0] === 'fetchSrs'), false);
  assert.deepEqual(calls.filter((x) => x[0] === 'fetchArtefacts'), [], 'refused before the module');
  const prover = await Prover.create({ cacheDir: '/mnt/keys' });
  assert.deepEqual(calls.filter((x) => x[0] === 'fetchArtefacts'), [['fetchArtefacts', 'ledger-9', '/mnt/keys', '']]);
  assert.equal(prover.fetched.files, 12);
  // No cache directory and no fetch: a prover over whatever the native side's default cache holds.
  const bare = await Prover.create({ fetch: false });
  assert.equal(bare.cacheDir, undefined);
});

test('without a scratch directory a key given as files is refused: its index is never written beside the app\'s file', async () => {
  const prover = await Prover.create({ fetch: false });
  assert.equal(prover.scratchDir, undefined);
  const dir = mkdtempSync(join(tmpdir(), 'pnp-rn-keys-'));
  try {
    const files = { proverKey: join(dir, 'c.prover'), verifierKey: join(dir, 'c.verifier'), irSource: join(dir, 'c.bzkir') };
    for (const p of Object.values(files)) writeFileSync(p, new Uint8Array([1, 2, 3]));
    const tx = new Uint8Array(64).fill(3);
    const before = calls.length;
    for (const call of [() => prover.proveTransaction(tx, { keys: { 'app/large': files } }), () => prover.checkTransaction(tx, { keys: { 'app/large': files } }), () => prover.estimateTransaction(tx, { keys: { 'app/large': files } })]) {
      await assert.rejects(call(), (e) => e instanceof RangeError && /scratchDir/.test(e.message));
    }
    assert.deepEqual(calls.slice(before).filter((c) => /Tx$/.test(c[0])), [], 'refused before the native module');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
