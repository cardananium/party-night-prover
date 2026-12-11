// Real ledger9 mixed-proof transaction on shared WASM memory and Rayon workers.
// MIDNIGHT_PP=<generation10 cache> node e2e/node/ledger9-threads-gate.mjs
//   --wasm web/out/pnp_wasm_threads_stand.wasm --threads 4 --out /tmp/ledger9-shared.proven
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';
import { load } from '../../packages/core/src/pnp-loader.mjs';
import { fileStore } from '../../packages/core/test/support/blob-store.mjs';
import { fixtureDir } from '../../packages/core/test/support/fixtures.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const arg = (name, fallback) => { const at = process.argv.indexOf(name); return at < 0 ? fallback : process.argv[at + 1]; };
const wasmPath = resolve(arg('--wasm', join(root, 'web/out/pnp_wasm_threads_stand.wasm')));
const threads = Number(arg('--threads', '4'));
assert.ok(Number.isInteger(threads) && threads > 1, 'the gate needs at least two real threads');
const cache = resolve(process.env.MIDNIGHT_PP ?? '/tmp/pnp-ledger9-artefacts');
// The ledger 9 fixtures are Midnight-derived: the fixture cache's (ci/fetch-fixtures.sh);
// their pins (manifest.json) stay in the tree.
const fixtures = fixtureDir('ledger9');
const pins = join(root, 'rust/crates/test/pnp-ledger9-fixtures/fixtures');
const output = resolve(arg('--out', join(tmpdir(), 'pnp-ledger9-shared.proven')));
const verifier = resolve(arg('--verify', join(root, 'rust/target/debug/examples/verify')));
const manifest = JSON.parse(readFileSync(join(pins, 'manifest.json'), 'utf8'));
const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
const transaction = readFileSync(join(fixtures, 'contract-call.unproven'));
assert.equal(hash(transaction), manifest.transactions.find((tx) => tx.name === 'contract-call').sha256);

const bytes = readFileSync(wasmPath);
const module = await WebAssembly.compile(bytes);
const names = new Set(WebAssembly.Module.exports(module).map((entry) => entry.name));
// One export per call, the ledger epoch its first argument: the seeded entry point is the stand's.
for (const name of ['pnpw_prove_tx', 'pnpw_prove_tx_seeded', 'pnpw_check_tx', 'pnpw_estimate_tx']) {
  assert.ok(names.has(name), `${wasmPath}: missing ${name}`);
}
const store = fileStore(mkdtempSync(join(tmpdir(), 'pnp-ledger9-shared-store-')));
const workers = [];
let ready = 0;
let workerError = null;
const spawn = (message) => {
  const worker = new Worker(new URL('./tests/fixtures/browser-thread.mjs', import.meta.url), { workerData: message });
  worker.on('message', (message) => {
    if (message.pnpThreadReady) ready++;
    if (message.pnpThreadError) workerError = new Error(message.pnpThreadError);
  });
  worker.on('error', (error) => { workerError = error; });
  worker.unref();
  workers.push(worker);
};

try {
  const pnp = await load(bytes, store, null, { spawn, maxPages: 16384 });
  assert.equal(pnp.builtWithAtomics(), true);
  assert.equal(pnp.sharedMemory(), true);
  assert.equal(pnp.selfTest(), 0);
  const sealing = pnp.sealSelfTest();
  assert.ok(sealing == null || sealing === 0, 'the SIMD scratch cipher agrees with its reference');
  pnp.setLedgerVersion(9);
  pnp.journalAttachMemory();
  assert.equal(pnp.threadsStart(threads), threads);
  const started = Date.now();
  while (ready < threads - 1 && !workerError && Date.now() - started < 30000) {
    await new Promise((done) => setTimeout(done, 10));
  }
  if (workerError) throw workerError;
  assert.equal(ready, threads - 1, 'all Rayon workers started');
  assert.equal(pnp.threads(), threads);

  for (const [id, file] of [[100, 'dust/10/spend.prover'], [101, 'dust/10/spend.verifier'], [102, 'dust/10/spend.bzkir'], [108, 'bls_midnight_2p13'], [109, 'bls_midnight_2p11']]) {
    copyFileSync(join(cache, file), store.path(id));
  }
  for (const [id, suffix] of [[104, 'prover'], [105, 'verifier'], [106, 'bzkir']]) {
    const file = `keys/count.${suffix}`;
    assert.equal(hash(readFileSync(join(fixtures, file))), manifest.externalCircuits[0].files.find((entry) => entry.path === file).sha256);
    copyFileSync(join(fixtures, file), store.path(id));
  }
  const totalBytes = 256 * 1048576;
  pnp.attachTxKeys({
    keys: { 'midnight/dust/spend': { prover: 100, verifier: 101, ir: 102 }, count: { prover: 104, verifier: 105, ir: 106 } },
    indexes: { 'midnight/dust/spend': 103, count: 107 },
    srs: { 13: 108, 11: 109 }, threads, totalBytes,
  });
  const check = pnp.checkTransaction({ tx: transaction });
  assert.equal(check.proofs, 2);
  assert.deepEqual(new Set(check.walk.map((entry) => entry.location)), new Set(['count', 'midnight/dust/spend']));
  const estimate = pnp.estimateTransaction({ tx: transaction, threads, totalBytes });
  assert.equal(estimate.fits, true);
  assert.equal(estimate.concurrency, 1);
  const first = pnp.proveTransaction({ tx: transaction, seed: 42 });
  writeFileSync(output, first.bytes);
  const verified = spawnSync(verifier, ['contract-call', output], { encoding: 'utf8', env: { ...process.env, MIDNIGHT_PP: cache, RAYON_NUM_THREADS: '4' } });
  assert.equal(verified.status, 0, verified.error?.message || verified.stderr);
  process.stdout.write(verified.stdout);
  const indexHashes = [103, 107].map((id) => {
    assert.ok(store.size(id) > 65536, `persistent index ${id} exists`);
    return hash(readFileSync(store.path(id)));
  });
  assert.equal(pnp.e.pnpw_tx_host(0, 0, totalBytes), 0, 'clear warm contexts');
  const second = pnp.proveTransaction({ tx: transaction, seed: 42 });
  assert.deepEqual(second.bytes, first.bytes, 'index reopen preserves deterministic proof bytes');
  assert.deepEqual([103, 107].map((id) => hash(readFileSync(store.path(id)))), indexHashes, 'both persisted indexes were reopened unchanged');
  console.log(JSON.stringify({ wasm: wasmPath, ledger: 9, threads, workersReady: ready, shared: pnp.sharedMemory(), proofs: check.proofs, bytes: first.len, sha256: first.digest, firstMs: first.ms, reopenMs: second.ms, peakMiB: pnp.memMiB(), output }));
} finally {
  await Promise.all(workers.map((worker) => worker.terminate()));
  store.close();
  rmSync(store.dir, { recursive: true, force: true });
}
