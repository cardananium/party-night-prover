/**
 * The transaction surface of dist/index.js against the
 * fake native module: `Prover.create` resolves the cache directory, runs
 * the app's fetcher once and points the native side at the cache;
 * `proveTransaction` frames the dApp's keys as `pnp.h`'s keys blob, crosses
 * the module as base64 with the config, and hands the proven bytes back;
 * `signal` cancels through `cancel(0)` and rejects `Cancelled`; a native
 * `Deadline` rejection surfaces as such; `onProgress` carries `proofs:
 * {done, total}` from the `TxProof` (9) events and the snapshot's two
 * counters; `checkTransaction` / `estimateTransaction` pass the C structs
 * through; a rejected native call becomes a ProverError with its code and
 * `lastError()` names the location; a released prover refuses every call.
 * `Prover.create` runs the native fetch (`fetchArtefacts` ->
 * `pnp_artefacts_fetch`) unless told `fetch: false` or given the app's
 * own; `onFetchProgress` sees the `PartyNightProverFetch` events; `signal`
 * cancels through `cancelFetch()`; a native rejection is a ProverError and
 * `fetchLastError()` names the file.
 */
import assert from 'node:assert/strict';
import { test, beforeEach } from 'node:test';

import { ErrorCode, EventKind, Prover, ProverError, ARTEFACTS_SUBDIR, MAX_INLINE_KEY_BYTES, TX_FLAG_PLAIN_SCRATCH, configureGpu, gpuStatus, fetchArtefacts, fetchSrs, frameTxKeys, fromBase64, keyFilePath, splitTxKeys, toBase64 } from '../dist/index.js';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { TX_FIXTURES, proveFixture } from '../dist/testing.js';
import { appState, calls, fake } from './fake-react-native.mjs';

beforeEach(() => fake.reset());

const unproven = new Uint8Array(64).map((_, i) => (i * 7 + 3) & 0xff);
const material = {
  proverKey: new Uint8Array([1, 2, 3, 4, 5]),
  verifierKey: new Uint8Array([9, 9]),
  irSource: new Uint8Array([7]),
};

test('RN defaults to a native auto probe and exposes CPU fallback without failing creation', async () => {
  const prover = await Prover.create({ network: 'ledger-9', fetch: false, totalBytes: 512 * 1048576, threads: 4 });
  assert.deepEqual(calls.find(c => c[0] === 'configureGpu'), ['configureGpu', 1, 512 * 1048576, 0, 4]);
  assert.equal(prover.gpu, 'auto');
  assert.equal(prover.gpuStatus().enabled, false);
  assert.equal(prover.gpuStatus().reason, 'not-compiled');
  const names = calls.map(c => c[0]);
  assert.ok(names.indexOf('setArtefactDir') < names.indexOf('configureGpu'));
});

test('explicit CPU and GPU policies survive every transaction call and share current native status', async () => {
  fake.gpuResult = { mode: 2, backend: 1, reason: 1, totalBytes: 512 * 1048576, gpuMemoryBytes: 64 * 1048576, threads: 4, probePoints: 32768, cpuMs: 10, gpuMs: 5, cached: 1, gpuCalls: 4, cpuCalls: 0, recoveredCalls: 0 };
  const gpu = await Prover.create({ fetch: false, gpu: true, gpuMemoryBytes: 64 * 1048576 });
  assert.equal(gpu.gpuStatus().backend, 'metal');
  assert.equal(gpu.gpuStatus().cached, true);
  assert.equal(gpu.nativeConfig().gpuMode, 2);
  const cpu = await Prover.create({ fetch: false, gpu: false });
  await gpu.proveTransaction(unproven);
  await cpu.proveTransaction(unproven);
  const proofs = calls.filter(c => c[0] === 'proveTx');
  assert.equal(proofs[0][1].gpuMode, 2);
  assert.equal(proofs[0][1].gpuMemoryBytes, 64 * 1048576);
  assert.equal(proofs[1][1].gpuMode, 0);
  fake.gpuSelection = { ...fake.gpuResult, backend: 0, reason: 8, recoveredCalls: 1 };
  assert.equal(gpuStatus().reason, 'runtime-fallback');
  assert.equal(gpuStatus().enabled, false);
});

test('GPU options are checked before native work; native configuration errors retain their code', async () => {
  for (const gpu of ['invalid', 1, null]) assert.throws(() => new Prover({ gpu }), RangeError);
  for (const gpuMemoryBytes of [-1, NaN, 0.5]) assert.throws(() => new Prover({ gpuMemoryBytes }), RangeError);
  await assert.rejects(configureGpu({ threads: 2 ** 32 }), RangeError);
  fake.gpuReject = ErrorCode.Busy;
  await assert.rejects(Prover.create({ fetch: false }), e => e instanceof ProverError && e.code === ErrorCode.Busy);
});

test('registered keys persist across Prover instances and keyIds feed check, estimate and prove', async () => {
  const prover = await Prover.create({ fetch: false });
  await prover.keys.register({ id: 'counter:v1', location: 'app/counter', version: '1', material });
  prover.release();
  const reopened = await Prover.create({ fetch: false });
  assert.equal((await reopened.keys.list())[0].id, 'counter:v1');
  const options = { keyIds: ['counter:v1'] };
  await reopened.checkTransaction(unproven, options);
  await reopened.estimateTransaction(unproven, options);
  await reopened.proveTransaction(unproven, options);
  // A registered key crosses by the paths of its stored files (read natively,
  // in place), never as bytes: the blob is empty, the config names the files.
  for (const method of ['checkTx', 'estimateTx', 'proveTx']) {
    const call = calls.find(c => c[0] === method);
    assert.deepEqual(fromBase64(call[3]), frameTxKeys({}), method);
    assert.equal(call[1].keyFiles.length, 5, method);
    assert.equal(call[1].keyFiles[4], '1', `${method}: the key store's key keeps its index beside it (PNP_TX_KEY_FILE_BESIDE)`);
    assert.equal(call[1].keyFiles[0], 'app/counter', method);
    assert.match(call[1].keyFiles[1], /pnp-managed-keys\/key-[0-9a-f]{64}-[0-9a-f]{64}\.d\/key\.bzkir$/, method);
    assert.match(call[1].keyFiles[2], /\.d\/key\.prover$/, method);
    assert.match(call[1].keyFiles[3], /\.d\/key\.verifier$/, method);
  }
  // The record crossed with its length and its small parts' digests, checked natively.
  const asked = calls.find(c => c[0] === 'keyStoreFiles');
  assert.equal(asked[2].split('\n')[0], String(material.proverKey.length + material.verifierKey.length + material.irSource.length));
  for (const value of fake.keyFiles.values()) assert.equal(Buffer.from(value, 'base64').includes(Buffer.from(unproven)), false, 'no transaction is persisted with public keys');
  assert.equal(await reopened.keys.remove('counter:v1'), true);
  assert.equal((await reopened.keys.stats()).bytes, 0);
  assert.equal([...fake.keyFiles.keys()].some(name => name.endsWith('.bin')), false);
  await assert.rejects(reopened.proveTransaction(unproven, options), /unknown key/);
});

test('ledger9 selects current native entry points for check, estimate and prove', async () => {
  const prover = await Prover.create({ network: 'ledger-9', fetch: false });
  assert.equal(prover.ledgerVersion, 9);
  await prover.checkTransaction(unproven);
  await prover.estimateTransaction(unproven);
  await prover.proveTransaction(unproven);
  for (const method of ['checkTx', 'estimateTx', 'proveTx']) {
    const call = calls.find(c => c[0] === method);
    assert.equal(call[1].ledgerVersion, 9, method);
  }
  assert.throws(() => new Prover({ network: 'unknown' }), /unknown/);
});

test('ledger 9 is the default network; ledger 8 (testnet-02) is named, and the native side is told so', async () => {
  const byDefault = await Prover.create({ fetch: false });
  assert.equal(byDefault.network, 'ledger-9');
  assert.equal(byDefault.ledgerVersion, 9);
  assert.equal(byDefault.nativeConfig().ledgerVersion, 9);
  const legacy = await Prover.create({ network: 'testnet-02', fetch: false });
  assert.equal(legacy.ledgerVersion, 8);
  await legacy.checkTransaction(unproven);
  await legacy.estimateTransaction(unproven);
  await legacy.proveTransaction(unproven);
  for (const method of ['checkTx', 'estimateTx', 'proveTx']) {
    assert.equal(calls.filter(c => c[0] === method).at(-1)[1].ledgerVersion, 8, method);
  }
});

test('RN key quota and pinning persist; removing a key waits for its running proof', async () => {
  const prover = await Prover.create({ fetch: false });
  const record = await prover.keys.register({ id: 'counter:v1', location: 'app/counter', material, pinned: true });
  await prover.keys.setQuota(record.bytes);
  await assert.rejects(prover.keys.register({ id: 'other', location: 'app/other', material }), /quota/);
  await assert.rejects(prover.keys.remove(record.id), /pinned/);
  await prover.keys.pin(record.id, false);
  fake.proveTxDelayMs = 60;
  const proof = prover.proveTransaction(unproven, { keyIds: [record.id] });
  await new Promise(resolve => setTimeout(resolve, 15));
  let removed = false;
  const removal = prover.keys.remove(record.id).then(() => { removed = true; });
  await new Promise(resolve => setTimeout(resolve, 10));
  assert.equal(removed, false);
  await proof; await removal;
  assert.equal((await prover.keys.stats()).quotaBytes, record.bytes);
});

test('cancelling a transaction waiting for the key cache does not cancel another active transaction', async () => {
  const first = await Prover.create({ fetch: false });
  const second = await Prover.create({ fetch: false });
  fake.proveTxDelayMs = 40;
  const running = first.proveTransaction(unproven);
  const ac = new AbortController();
  const queued = second.proveTransaction(unproven, { signal: ac.signal });
  ac.abort();
  await running;
  await assert.rejects(queued, e => e instanceof ProverError && e.code === ErrorCode.Cancelled);
  assert.equal(calls.filter(c => c[0] === 'proveTx').length, 1);
  assert.equal(calls.filter(c => c[0] === 'cancel').length, 0);
});

test('frameTxKeys builds the keys blob pnp.h reads: count, then location / ir / prover / verifier with u32 LE lengths', () => {
  assert.deepEqual([...frameTxKeys()], [0, 0, 0, 0]);
  const blob = frameTxKeys({ 'midnight/dapp/count': material });
  const dv = new DataView(blob.buffer);
  assert.equal(dv.getUint32(0, true), 1);
  const loc = 'midnight/dapp/count';
  assert.equal(dv.getUint32(4, true), loc.length);
  assert.equal(new TextDecoder().decode(blob.subarray(8, 8 + loc.length)), loc);
  let at = 8 + loc.length;
  for (const part of [material.irSource, material.proverKey, material.verifierKey]) {
    assert.equal(dv.getUint32(at, true), part.length);
    assert.deepEqual([...blob.subarray(at + 4, at + 4 + part.length)], [...part]);
    at += 4 + part.length;
  }
  assert.equal(at, blob.length, 'no trailing bytes');
  assert.throws(() => frameTxKeys({ x: { ...material, proverKey: new Uint8Array() } }), TypeError);
});

test('Prover.create({scratchSealing}) carries the policy in every call\'s config', async () => {
  const sealed = await Prover.create({ fetch: false });
  assert.equal(sealed.nativeConfig().flags, 0);
  assert.equal('scratchKeyBase64' in sealed.nativeConfig(), false);
  const plain = await Prover.create({ fetch: false, scratchSealing: 'plain' });
  assert.equal(plain.nativeConfig().flags, TX_FLAG_PLAIN_SCRATCH);
  const key = new Uint8Array(32).map((_, i) => i * 3);
  const keyed = await Prover.create({ fetch: false, scratchSealing: { key } });
  assert.deepEqual([keyed.nativeConfig().flags, keyed.nativeConfig().scratchKeyBase64], [0, toBase64(key)]);
  assert.throws(() => new Prover({ scratchSealing: { key: new Uint8Array(16) } }), RangeError);
});

test('Prover.create resolves the cache under the files dir, runs the app\'s fetcher once when given, and points the module at it', async () => {
  const fetched = [];
  const prover = await Prover.create({ network: 'testnet-02', source: 'https://cdn.example/zk', fetch: async (dir, network, source) => { fetched.push([dir, network, source]); } });
  assert.equal(prover.cacheDir, `/data/user/0/app/files/${ARTEFACTS_SUBDIR}`);
  assert.equal(prover.scratchDir, '/data/user/0/app/cache/pnp-scratch');
  assert.deepEqual(fetched, [[`/data/user/0/app/files/${ARTEFACTS_SUBDIR}`, 'testnet-02', 'https://cdn.example/zk']]);
  assert.equal(calls.filter((c) => c[0] === 'fetchArtefacts').length, 0, 'the app\'s fetcher replaces the native one');
  assert.equal(prover.fetched, undefined);
  assert.deepEqual(calls.filter((c) => c[0] === 'setArtefactDir'), [['setArtefactDir', `/data/user/0/app/files/${ARTEFACTS_SUBDIR}`]]);
  assert.deepEqual(prover.nativeConfig(), { threads: 0, memoryBytes: 0, deadlineMs: 0, artefactDir: `/data/user/0/app/files/${ARTEFACTS_SUBDIR}`, scratchDir: '/data/user/0/app/cache/pnp-scratch', flags: 0, ledgerVersion: 8 });
  const pinned = await Prover.create({ cacheDir: '/mnt/keys', totalBytes: 1 << 30, threads: 4, fetch: false });
  assert.equal(pinned.nativeConfig(250).memoryBytes, 1 << 30);
  assert.equal(pinned.nativeConfig(250).deadlineMs, 250);
  assert.equal(pinned.nativeConfig().threads, 4);
  assert.equal(calls.filter((c) => c[0] === 'fetchArtefacts').length, 0, 'fetch: false skips the native fetch');
  assert.rejects(Prover.create({ totalBytes: -1 }), RangeError);
});

test('Prover.create runs the native fetch by default: pnp_artefacts_fetch of the network\'s set into the cache from the source, the report kept', async () => {
  const prover = await Prover.create({ cacheDir: '/mnt/keys', source: 'http://10.0.2.2:6399' });
  // No network named: ledger 9's deployed set.
  assert.deepEqual(calls.filter((c) => c[0] === 'fetchArtefacts'), [['fetchArtefacts', 'ledger-9', '/mnt/keys', 'http://10.0.2.2:6399']]);
  assert.deepEqual(prover.fetched, { files: 12, bytes: 29947618, ms: 42 });
  // The fetch runs before the native side is pointed at the cache.
  const order = calls.map((c) => c[0]).filter((n) => n === 'fetchArtefacts' || n === 'setArtefactDir');
  assert.deepEqual(order, ['fetchArtefacts', 'setArtefactDir']);
  // No source: the empty string crosses (the native side takes the bucket).
  await Prover.create({ cacheDir: '/mnt/keys', network: 'testnet-02' });
  assert.equal(calls.filter((c) => c[0] === 'fetchArtefacts').at(-1)[3], '');
  // A native rejection: a ProverError with the code, the file in fetchLastError.
  fake.fetchReject = [-5, 'PNP_ERR_ARTEFACTS'];
  await assert.rejects(Prover.create({ cacheDir: '/mnt/keys' }), (e) => e instanceof ProverError && e.code === ErrorCode.Artefacts);
  assert.match(new Prover({ cacheDir: '/mnt/keys' }).fetchLastError(), /zswap\/10\/spend\.prover/);
  // The error itself carries that text (Prover.create leaves no prover to ask).
  await assert.rejects(Prover.create({ cacheDir: '/mnt/keys' }), (e) => e instanceof ProverError && e.detail === 'zswap/10/spend.prover: PNP_ERR_ARTEFACTS'
    && e.message === 'fetchArtefacts: Artefacts (-5): zswap/10/spend.prover: PNP_ERR_ARTEFACTS');
  await assert.rejects(Prover.create({ cacheDir: '/mnt/keys', network: 'testnet-02' }), (e) => e instanceof ProverError && e.code === ErrorCode.Artefacts);
  assert.match(new Prover({ cacheDir: '/mnt/keys' }).fetchLastError(), /zswap\/9\/spend\.prover/, 'ledger 8 (named) fetches its own set');
  fake.fetchReject = [-4, 'PNP_ERR_IO'];
  await assert.rejects(fetchArtefacts({ cacheDir: '/mnt/keys' }), (e) => e instanceof ProverError && e.code === ErrorCode.Io);
  fake.fetchReject = undefined;
});

test('onFetchProgress sees every PartyNightProverFetch report, and signal cancels the fetch through cancelFetch()', async () => {
  fake.fetchReports = [
    { path: 'bls_midnight_2p13', done: 1048576, total: 1573252, setDone: 1048576, setTotal: 29947382, file: 0, files: 12 },
    { path: 'bls_midnight_2p13', done: 1573252, total: 1573252, setDone: 1573252, setTotal: 29947382, file: 0, files: 12 },
  ];
  const seen = [];
  const prover = await Prover.create({ cacheDir: '/mnt/keys', onFetchProgress: (p) => seen.push(p) });
  assert.deepEqual(seen, fake.fetchReports);
  assert.equal(fake.listeners, 0, 'the fetch listener is removed when the call settles');
  assert.equal(prover.fetched.files, 12);
  // Cancel: the transfer in flight, the promise rejects Cancelled, the part is kept (the text says resumable).
  fake.fetchReports = [];
  fake.fetchDelayMs = 200;
  const ac = new AbortController();
  const p = Prover.create({ cacheDir: '/mnt/keys', signal: ac.signal });
  setTimeout(() => ac.abort(), 20);
  await assert.rejects(p, (e) => e instanceof ProverError && e.code === ErrorCode.Cancelled);
  assert.ok(calls.some((c) => c[0] === 'cancelFetch'));
  assert.match(new Prover({ cacheDir: '/mnt/keys' }).fetchLastError(), /resumable/);
  // An aborted signal never reaches the module.
  const done = new AbortController();
  done.abort();
  const before = calls.filter((c) => c[0] === 'fetchArtefacts').length;
  await assert.rejects(fetchArtefacts({ cacheDir: '/mnt/keys', signal: done.signal }), (e) => e instanceof ProverError && e.code === ErrorCode.Cancelled);
  assert.equal(calls.filter((c) => c[0] === 'fetchArtefacts').length, before);
});

test('fetchSrs uses the selected network, cache and source, and rejects invalid or unpinned k', async () => {
  const prover = await Prover.create({ network: 'ledger-9', cacheDir: '/mnt/ledger9', source: '/mirror', fetch: false });
  assert.deepEqual(await prover.fetchSrs(11), { files: 1, bytes: 393604, ms: 42 });
  assert.deepEqual(calls.filter(c => c[0] === 'fetchSrs'), [['fetchSrs', 'ledger-9', 11, '/mnt/ledger9', '/mirror']]);
  await prover.fetchSrs(12, { source: 'https://cdn.example/params' });
  assert.deepEqual(calls.filter(c => c[0] === 'fetchSrs').at(-1), ['fetchSrs', 'ledger-9', 12, '/mnt/ledger9', 'https://cdn.example/params']);
  await fetchSrs(11);
  assert.deepEqual(calls.filter(c => c[0] === 'fetchSrs').at(-1), ['fetchSrs', 'ledger-9', 11, `/data/user/0/app/files/${ARTEFACTS_SUBDIR}`, ''], 'no network named: ledger 9');
  await fetchSrs(11, { network: 'testnet-02' });
  assert.deepEqual(calls.filter(c => c[0] === 'fetchSrs').at(-1), ['fetchSrs', 'testnet-02', 11, `/data/user/0/app/files/${ARTEFACTS_SUBDIR}`, '']);
  const before = calls.length;
  for (const k of [-1, 1.5, NaN, Infinity, 2 ** 32]) await assert.rejects(fetchSrs(k), RangeError);
  assert.equal(calls.length, before);
  await assert.rejects(fetchSrs(9), e => e instanceof ProverError && e.code === ErrorCode.Format);
  prover.release();
  await assert.rejects(prover.fetchSrs(11), e => e instanceof ProverError && e.code === ErrorCode.Handle);
});

test('fetchSrs shares progress, cancellation and native error translation with fetchArtefacts', async () => {
  fake.fetchReports = [{ path: 'bls_midnight_2p11', done: 393604, total: 393604, setDone: 393604, setTotal: 393604, file: 0, files: 1 }];
  const seen = [];
  await fetchSrs(11, { onProgress: p => seen.push(p) });
  assert.deepEqual(seen, fake.fetchReports);
  assert.equal(fake.listeners, 0);
  fake.fetchDelayMs = 200;
  const cancel = new AbortController();
  const result = fetchSrs(11, { signal: cancel.signal });
  setTimeout(() => cancel.abort(), 20);
  await assert.rejects(result, e => e instanceof ProverError && e.code === ErrorCode.Cancelled);
  assert.match(new Prover({}).fetchLastError(), /bls_midnight_2p11.*resumable/);
  assert.equal(fake.listeners, 0);
  fake.fetchDelayMs = undefined;
  fake.fetchReject = [-5, 'PNP_ERR_ARTEFACTS'];
  await assert.rejects(fetchSrs(11), e => e instanceof ProverError && e.code === ErrorCode.Artefacts);
});

test('aborting a queued SRS fetch does not cancel a transfer to another cache', async () => {
  fake.fetchDelayMs = 50;
  const first = fetchArtefacts({ cacheDir: '/first' });
  const cancel = new AbortController();
  const next = fetchSrs(11, { cacheDir: '/second', signal: cancel.signal });
  const rejected = assert.rejects(next, e => e instanceof ProverError && e.code === ErrorCode.Cancelled);
  cancel.abort();
  await Promise.all([first, rejected]);
  assert.equal(calls.some(c => c[0] === 'cancelFetch'), false);
  assert.equal(calls.some(c => c[0] === 'fetchSrs'), false);
});

test('proveTransaction: bytes in, the config and the keys blob across the module, the proven bytes out', async () => {
  const prover = await Prover.create({ cacheDir: '/mnt/keys' });
  const proven = await prover.proveTransaction(unproven, { keys: { 'midnight/dapp/count': material } });
  const call = calls.find((c) => c[0] === 'proveTx');
  assert.ok(call, 'proveTx was called');
  assert.equal(call[1].artefactDir, '/mnt/keys');
  assert.equal(call[1].deadlineMs, 0);
  assert.deepEqual([...fromBase64(call[2])], [...unproven], 'the transaction crossed as base64');
  assert.deepEqual([...fromBase64(call[3])], [...frameTxKeys({ 'midnight/dapp/count': material })], 'the keys crossed framed');
  assert.ok(proven instanceof Uint8Array && proven.length > unproven.length);
  assert.deepEqual([...proven.subarray(0, unproven.length)], [...unproven]);
  // No keys: the empty blob (count 0), and a smaller answer.
  const bare = await prover.proveTransaction(unproven);
  assert.deepEqual([...fromBase64(calls.filter((c) => c[0] === 'proveTx')[1][3])], [0, 0, 0, 0]);
  assert.ok(bare.length < proven.length);
  await assert.rejects(prover.proveTransaction(new Uint8Array()), (e) => e instanceof ProverError && e.code === ErrorCode.Format);
  assert.equal(calls.filter((c) => c[0] === 'proveTx').length, 2, 'the empty transaction never reached the module');
});

test('proveFixture (testing entry): the name and the seed cross, the bytes are deterministic in both, a name not embedded is UnsupportedSize', async () => {
  // The embedded fixtures are ledger 8 transactions: the prover names testnet-02.
  const prover = await Prover.create({ cacheDir: '/mnt/keys', network: 'testnet-02' });
  const a = await proveFixture(prover, 'shielded-transfer');
  const call = calls.find((c) => c[0] === 'proveFixtureTx');
  assert.ok(call, 'proveFixtureTx was called');
  assert.equal(call[1].artefactDir, '/mnt/keys');
  assert.equal(call[1].ledgerVersion, 8);
  assert.equal(call[2], 'shielded-transfer');
  assert.equal(call[3], 42, 'the goldens\' seed by default');
  const b = await proveFixture(prover, 'shielded-transfer', 42);
  assert.deepEqual([...a], [...b], 'the same name and seed give the same bytes');
  const c = await proveFixture(prover, 'shielded-transfer', 43);
  assert.notDeepEqual([...a], [...c], 'another seed gives other bytes');
  assert.ok(TX_FIXTURES.includes('shielded-transfer') && !TX_FIXTURES.includes('contract-call'));
  await assert.rejects(proveFixture(prover, 'contract-call'), (e) => e instanceof ProverError && e.code === ErrorCode.UnsupportedSize);
  assert.match(prover.lastError(), /contract-call/);
  await assert.rejects(proveFixture(prover, ''), (e) => e instanceof ProverError && e.code === ErrorCode.Format);
  await assert.rejects(proveFixture(prover, 'empty-offer', -1), RangeError);
  await assert.rejects(proveFixture(prover, 'empty-offer', 1.5), RangeError);
  // The channels are proveTransaction's: an aborted signal never reaches the module.
  const done = new AbortController();
  done.abort();
  const before = calls.filter((c) => c[0] === 'proveFixtureTx').length;
  await assert.rejects(proveFixture(prover, 'empty-offer', 42, { signal: done.signal }), (e) => e instanceof ProverError && e.code === ErrorCode.Cancelled);
  assert.equal(calls.filter((c) => c[0] === 'proveFixtureTx').length, before);
});

test('a native rejection is a ProverError with the code, and lastError names the location', async () => {
  const prover = await Prover.create({ cacheDir: '/mnt/keys' });
  fake.proveTxReject = [-5, 'PNP_ERR_ARTEFACTS'];
  await assert.rejects(prover.proveTransaction(unproven), (e) => e instanceof ProverError && e.code === ErrorCode.Artefacts && e.codeName === 'Artefacts');
  assert.match(prover.lastError(), /midnight\/zswap\/spend/);
  fake.proveTxReject = [-17, 'PNP_ERR_DEADLINE'];
  await assert.rejects(prover.proveTransaction(unproven, { deadlineMs: 5 }), (e) => e instanceof ProverError && e.code === ErrorCode.Deadline);
  assert.equal(calls.filter((c) => c[0] === 'proveTx').at(-1)[1].deadlineMs, 5, 'the deadline is the native watchdog\'s');
  // An async method: the RangeError arrives as a rejection.
  await assert.rejects(prover.proveTransaction(unproven, { deadlineMs: -1 }), RangeError);
});

test('signal cancels the transaction in flight through cancel(0) and rejects Cancelled; an aborted signal refuses before the module', async () => {
  const prover = await Prover.create({ cacheDir: '/mnt/keys' });
  fake.proveTxDelayMs = 200;
  const ac = new AbortController();
  const p = prover.proveTransaction(unproven, { signal: ac.signal });
  assert.equal(prover.busy, true);
  setTimeout(() => ac.abort(), 20);
  await assert.rejects(p, (e) => e instanceof ProverError && e.code === ErrorCode.Cancelled);
  assert.ok(calls.some((c) => c[0] === 'cancel' && c[1] === 0), 'cancel(0): the runtime\'s active job');
  assert.equal(prover.busy, false);
  const done = new AbortController();
  done.abort();
  await assert.rejects(prover.proveTransaction(unproven, { signal: done.signal }), (e) => e instanceof ProverError && e.code === ErrorCode.Cancelled);
  assert.equal(calls.filter((c) => c[0] === 'proveTx').length, 1, 'an aborted signal never reaches the module');
  // cancel / pause / resume address handle 0.
  prover.cancel();
  prover.pause();
  prover.resume();
  assert.deepEqual(calls.filter((c) => ['pause', 'resume'].includes(c[0])), [['pause', 0], ['resume', 0]]);
});

test('onProgress carries proofs {done, total} from the TxProof events and the snapshot counters; onEvent sees every event', async () => {
  const prover = await Prover.create({ cacheDir: '/mnt/keys' });
  fake.proveTxDelayMs = 60;
  const progress = [];
  const events = [];
  const p = prover.proveTransaction(unproven, { onProgress: (x) => progress.push(x), onEvent: (e) => events.push(e) });
  // The key-store lock is acquired asynchronously before the native job starts.
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.equal(fake.listeners, 2, 'two device-event subscriptions for the call');
  // The plan, then two proofs, as the C side emits them (kind 9: a = done, b = total).
  fake.emit('PartyNightProverEvent', { kind: EventKind.TxProof, a: 0, b: 4, ms: 0 });
  fake.emit('PartyNightProverEvent', { kind: EventKind.TxProof, a: 1, b: 4, ms: 700 });
  fake.emit('PartyNightProverProgress', { phase: 4, phases: 14, bytesDone: 1, bytesPlanned: 2, blocksDone: 1, gpuBlocksDone: 0, msElapsed: 800, msPaused: 0, state: 1, job: 0, phaseName: 'advice.done', proofsDone: 1, proofsTotal: 4 });
  fake.emit('PartyNightProverProgress', { phase: 1, phases: 14, bytesDone: 1, bytesPlanned: 2, blocksDone: 1, gpuBlocksDone: 0, msElapsed: 800, msPaused: 0, state: 1, job: 7, phaseName: 'advice.start' });
  fake.emit('PartyNightProverEvent', { kind: EventKind.TxProof, a: 2, b: 4, ms: 1400 });
  fake.emit('PartyNightProverEvent', { kind: EventKind.Phase, a: 4, b: 5, ms: 1500 });
  await p;
  assert.deepEqual(progress.map((x) => x.proofs), [{ done: 0, total: 4 }, { done: 1, total: 4 }, { done: 1, total: 4 }, { done: 2, total: 4 }]);
  assert.equal(progress[2].phaseName, 'advice.done', 'the snapshot the progress tick carried');
  assert.ok(!progress.some((x) => x.job === 7), 'another job\'s tick is not this transaction\'s');
  assert.deepEqual(events.map((e) => [e.kind, e.name]), [[9, 'TxProof'], [9, 'TxProof'], [9, 'TxProof'], [5, 'Phase']]);
  assert.equal(fake.listeners, 0, 'unsubscribed at the end of the call');
  // The polled snapshot has the two counters.
  fake.txPending = {};
  assert.deepEqual([prover.progress().proofsDone, prover.progress().proofsTotal], [2, 4]);
  fake.txPending = undefined;
});

test('checkTransaction and estimateTransaction pass the C structs through, with the keys framed', async () => {
  const prover = await Prover.create({ cacheDir: '/mnt/keys', threads: 4, totalBytes: 1 << 30 });
  const check = await prover.checkTransaction(unproven);
  assert.deepEqual(check, { proofs: 4, kMax: 15, kMin: 13, external: 0, bytesIn: unproven.length, checkMs: 20 });
  const withKey = await prover.checkTransaction(unproven, { keys: { count: material } });
  assert.deepEqual([withKey.proofs, withKey.external, withKey.kMin], [5, 1, 12]);
  const est = await prover.estimateTransaction(unproven);
  assert.equal(est.proofs, 4);
  assert.ok(est.wallMsLo <= est.wallMs && est.wallMs <= est.wallMsHi);
  assert.deepEqual([est.bandLo, est.bandHi, est.concurrency, est.fits], [0.77, 1.33, 4, 1]);
  assert.equal(calls.find((c) => c[0] === 'estimateTx')[1].memoryBytes, 1 << 30);
  fake.checkTxReject = [-13, 'PNP_ERR_WITNESS'];
  await assert.rejects(prover.checkTransaction(unproven), (e) => e instanceof ProverError && e.code === ErrorCode.Witness);
  assert.match(prover.lastError(), /count/);
});

test('the scratch ceiling: Prover.create({scratchLimitBytes}) and a call\'s own cross in the config, none is absent from it', async () => {
  const none = await Prover.create({ fetch: false });
  assert.equal(none.scratchLimitBytes, 0);
  assert.equal('scratchLimitBytes' in none.nativeConfig(), false, 'no ceiling: the config is what it was');
  const capped = await Prover.create({ fetch: false, scratchLimitBytes: 8 * 2 ** 30 });
  assert.equal(capped.scratchLimitBytes, 8 * 2 ** 30);
  assert.equal(capped.nativeConfig().scratchLimitBytes, 8 * 2 ** 30);
  assert.equal(capped.nativeConfig(0, 1 << 20).scratchLimitBytes, 1 << 20, 'a call\'s own wins');
  assert.equal('scratchLimitBytes' in capped.nativeConfig(0, 0), false, '0 is none, and a call may lift the prover\'s');
  await capped.proveTransaction(unproven, { scratchLimitBytes: 1 << 20 });
  await capped.proveTransaction(unproven);
  await capped.estimateTransaction(unproven, { scratchLimitBytes: 2 << 20 });
  await capped.estimateTransaction(unproven);
  const sent = (name) => calls.filter((c) => c[0] === name).map((c) => c[1].scratchLimitBytes);
  assert.deepEqual(sent('proveTx'), [1 << 20, 8 * 2 ** 30]);
  assert.deepEqual(sent('estimateTx'), [2 << 20, 8 * 2 ** 30]);
  // A bad ceiling is a RangeError before the module is called.
  for (const bad of [-1, 1.5, Number.NaN, Number.MAX_SAFE_INTEGER + 2]) {
    assert.throws(() => new Prover({ scratchLimitBytes: bad }), RangeError, String(bad));
  }
  const before = calls.length;
  await assert.rejects(capped.proveTransaction(unproven, { scratchLimitBytes: -5 }), RangeError);
  await assert.rejects(capped.estimateTransaction(unproven, { scratchLimitBytes: 0.5 }), RangeError);
  assert.equal(calls.length, before, 'refused before the native side');
});

test('ErrorCode.ScratchLimit is -18 and names itself; a ceiling the transaction does not fit rejects it, distinct from Budget', async () => {
  assert.equal(ErrorCode.ScratchLimit, -18);
  assert.notEqual(ErrorCode.ScratchLimit, ErrorCode.Budget);
  assert.equal(new ProverError(-18, 'x').codeName, 'ScratchLimit');
  const prover = await Prover.create({ cacheDir: '/mnt/keys', scratchLimitBytes: 1 << 20 });
  fake.estimateScratchBytes = 96 << 20;
  assert.equal((await prover.estimateTransaction(unproven, { scratchLimitBytes: 0 })).scratchBytes, 96 << 20, 'the prediction crosses');
  fake.estimateTxReject = [-18, 'PNP_ERR_SCRATCH_LIMIT'];
  await assert.rejects(prover.estimateTransaction(unproven), (e) => e instanceof ProverError && e.code === ErrorCode.ScratchLimit && e.codeName === 'ScratchLimit');
  assert.match(prover.lastError(), /midnight\/zswap\/spend/);
  fake.proveTxReject = [-18, 'PNP_ERR_SCRATCH_LIMIT'];
  await assert.rejects(prover.proveTransaction(unproven), (e) => e instanceof ProverError && e.code === ErrorCode.ScratchLimit && e.codeName === 'ScratchLimit');
  assert.equal(calls.filter((c) => c[0] === 'proveTx').at(-1)[1].scratchLimitBytes, 1 << 20);
  // The memory budget's refusal stays its own.
  fake.proveTxReject = [-10, 'PNP_ERR_BUDGET'];
  await assert.rejects(prover.proveTransaction(unproven), (e) => e instanceof ProverError && e.code === ErrorCode.Budget);
});

test('release is idempotent and a released prover refuses every call', async () => {
  const prover = await Prover.create({ cacheDir: '/mnt/keys' });
  prover.release();
  prover.release();
  await assert.rejects(prover.proveTransaction(unproven), (e) => e instanceof ProverError && e.code === ErrorCode.Handle);
  await assert.rejects(prover.checkTransaction(unproven), (e) => e instanceof ProverError && e.code === ErrorCode.Handle);
  assert.throws(() => prover.cancel(), (e) => e instanceof ProverError && e.code === ErrorCode.Handle);
  assert.equal(toBase64(new Uint8Array([1, 2])), 'AQI=');
});

/** Three key files in a fresh temp directory: what a dApp downloaded. */
function keyDir(parts = { proverKey: new Uint8Array(4096).map((_, i) => i & 0xff), verifierKey: new Uint8Array([5, 6, 7]), irSource: new Uint8Array([8, 9]) }) {
  const dir = mkdtempSync(join(tmpdir(), 'pnp-rn-keys-'));
  const files = { proverKey: join(dir, 'c.prover'), verifierKey: join(dir, 'c.verifier'), irSource: join(dir, 'c.bzkir') };
  for (const p of ['proverKey', 'verifierKey', 'irSource']) writeFileSync(files[p], parts[p]);
  return { dir, files, parts, done: () => rmSync(dir, { recursive: true, force: true }) };
}

test('a key given as files crosses as paths (file:// URIs made paths); bytes stay in the blob', async () => {
  const prover = await Prover.create({ fetch: false });
  const k = keyDir();
  const uri = { proverKey: 'file://' + encodeURI(k.files.proverKey), verifierKey: 'file:///' + k.files.verifierKey.slice(1), irSource: k.files.irSource };
  await prover.checkTransaction(unproven, { keys: { 'app/large': uri, 'app/small': material } });
  await prover.estimateTransaction(unproven, { keys: { 'app/large': uri, 'app/small': material } });
  await prover.proveTransaction(unproven, { keys: { 'app/large': uri, 'app/small': material } });
  for (const method of ['checkTx', 'estimateTx', 'proveTx']) {
    const call = calls.find(c => c[0] === method);
    // '0': an app's file keeps nothing beside it; its index and digest record go under scratchDir.
    assert.deepEqual(call[1].keyFiles, ['app/large', k.files.irSource, k.files.proverKey, k.files.verifierKey, '0'], method);
    assert.ok(call[1].scratchDir, `${method}: a call with key files always names its scratch directory`);
    assert.deepEqual(fromBase64(call[3]), frameTxKeys({ 'app/small': material }), method);
  }
  // No call without files carries the field (the config is what it was).
  await prover.proveTransaction(unproven, { keys: { 'app/small': material } });
  assert.equal(calls.filter(c => c[0] === 'proveTx').at(-1)[1].keyFiles, undefined);
  k.done();
});

test("a key's parts are all bytes or all paths, and a path is absolute or a file:// URI", async () => {
  const prover = await Prover.create({ fetch: false });
  const mixed = { proverKey: '/data/k.prover', verifierKey: new Uint8Array([1]), irSource: new Uint8Array([2]) };
  await assert.rejects(prover.proveTransaction(unproven, { keys: { 'app/x': mixed } }), TypeError);
  for (const bad of ['k.prover', 'content://media/k.prover', 'https://example.org/k.prover', '/a\nb']) {
    await assert.rejects(prover.proveTransaction(unproven, { keys: { 'app/x': { proverKey: bad, verifierKey: '/v', irSource: '/i' } } }), TypeError, bad);
  }
  assert.equal(keyFilePath('file:///data/user/0/app/files/My%20Key.prover'), '/data/user/0/app/files/My Key.prover');
  assert.equal(keyFilePath('file://localhost/var/k.prover'), '/var/k.prover');
  assert.equal(keyFilePath('/var/k.prover'), '/var/k.prover');
  assert.equal(calls.filter(c => c[0] === 'proveTx').length, 0, 'nothing reached the native side');
});

test('more than MAX_INLINE_KEY_BYTES of key material as bytes is refused before anything is encoded', async () => {
  assert.equal(MAX_INLINE_KEY_BYTES, 64 * 1048576);
  const prover = await Prover.create({ fetch: false });
  const big = { proverKey: new Uint8Array(MAX_INLINE_KEY_BYTES - 2), verifierKey: new Uint8Array(2), irSource: new Uint8Array(1) };
  await assert.rejects(prover.proveTransaction(unproven, { keys: { 'app/big': big } }), e => e instanceof RangeError && /as files/.test(e.message));
  await assert.rejects(prover.checkTransaction(unproven, { keys: { 'app/big': big } }), RangeError);
  await assert.rejects(prover.estimateTransaction(unproven, { keys: { 'app/big': big } }), RangeError);
  await assert.rejects(prover.keys.register({ id: 'big', location: 'app/big', material: big }), e => e instanceof RangeError && /from files/.test(e.message));
  assert.equal(calls.filter(c => ['proveTx', 'checkTx', 'estimateTx'].includes(c[0])).length, 0, 'nothing reached the native side');
  // Exactly at the limit is bytes as before.
  const { bytes, keyFiles } = splitTxKeys({ 'app/edge': { proverKey: new Uint8Array(MAX_INLINE_KEY_BYTES - 3), verifierKey: new Uint8Array(2), irSource: new Uint8Array(1) } });
  assert.deepEqual(Object.keys(bytes), ['app/edge']);
  assert.deepEqual(keyFiles, []);
});

test('keys.register from files is imported natively, recorded as bytes would be, and proved by path', async () => {
  const prover = await Prover.create({ fetch: false });
  const k = keyDir();
  const record = await prover.keys.register({ id: 'large:v1', location: 'app/large', material: { proverKey: 'file://' + k.files.proverKey, verifierKey: k.files.verifierKey, irSource: k.files.irSource } });
  const sha = b => createHash('sha256').update(b).digest('hex');
  assert.deepEqual(record.sha256, { proverKey: sha(k.parts.proverKey), verifierKey: sha(k.parts.verifierKey), irSource: sha(k.parts.irSource) });
  assert.equal(record.bytes, 4096 + 3 + 2);
  // The import crossed as paths, never as bytes.
  const imported = calls.find(c => c[0] === 'keyStoreImport');
  assert.deepEqual(imported[2].split('\n'), [k.files.proverKey, k.files.verifierKey, k.files.irSource]);
  // The same key from bytes is the same record (one digest for both forms).
  assert.deepEqual(await prover.keys.register({ id: 'large:v1', location: 'app/large', material: k.parts }), record);
  // The same id with other files is refused, and the other files are not kept.
  const other = keyDir({ proverKey: new Uint8Array([1, 1]), verifierKey: new Uint8Array([2]), irSource: new Uint8Array([3]) });
  await assert.rejects(prover.keys.register({ id: 'large:v1', location: 'app/large', material: other.files }), /another key/);
  assert.equal([...fake.keyFiles.keys()].filter(n => /\/key-[0-9a-f]{64}-[0-9a-f]{64}\.bin$/.test(n)).length, 1);
  // A digest the app pinned that the files do not match is refused.
  await assert.rejects(prover.keys.register({ id: 'large:v2', location: 'app/large', material: k.files, sha256: { proverKey: '0'.repeat(64) } }), /SHA-256 mismatch/);
  await prover.proveTransaction(unproven, { keyIds: ['large:v1'] });
  const call = calls.filter(c => c[0] === 'proveTx').at(-1);
  assert.equal(call[1].keyFiles[0], 'app/large');
  assert.match(call[1].keyFiles[2], /\.d\/key\.prover$/);
  assert.equal(call[1].keyFiles[4], '1');
  assert.deepEqual(fromBase64(call[3]), frameTxKeys({}));
  assert.equal(await prover.keys.remove('large:v1'), true);
  k.done();
  other.done();
});

// ---- pauseInBackground ----------

const appStateCalls = name => calls.filter(c => c[0] === name).length;
const nativeCalls = () => calls.filter(c => c[0] === 'pause' || c[0] === 'resume');

/** Starts a transaction and resolves, with the call's promise in an object, once the fake native side holds it. */
async function inFlight(prover) {
  fake.proveTxDelayMs = 60_000;
  const proof = prover.proveTransaction(unproven);
  proof.catch(() => {});
  while (fake.txPending === undefined) await new Promise(resolve => setImmediate(resolve));
  return { proof };
}

/** Ends the transaction that `inFlight` started, as a cancel does. */
async function endInFlight(prover, proof) {
  prover.cancel();
  await assert.rejects(proof, e => e instanceof ProverError && e.code === ErrorCode.Cancelled);
}

test('pauseInBackground defaults to true on the Prover and installs one AppState listener', async () => {
  const prover = await Prover.create({ fetch: false });
  assert.equal(prover.pauseInBackground, true);
  assert.deepEqual(calls.filter(c => c[0] === 'AppState.addEventListener'), [['AppState.addEventListener', 'change']]);
  assert.equal(appState.listeners.length, 1);
  assert.throws(() => new Prover({ pauseInBackground: 'no' }), TypeError);
  assert.throws(() => new Prover({ pauseInBackground: null }), TypeError);
  assert.equal(appState.listeners.length, 1, 'a constructor that throws leaves no listener');
});

test('the Prover pauses the transaction in flight on background and resumes it on active', async () => {
  const prover = await Prover.create({ fetch: false });
  const { proof } = await inFlight(prover);
  calls.length = 0;
  appState.emit('inactive');
  assert.deepEqual(nativeCalls(), [], 'inactive is left alone');
  appState.emit('background');
  assert.deepEqual(nativeCalls(), [['pause', 0]], 'the transaction is the active job of the runtime, handle 0');
  appState.emit('active');
  assert.deepEqual(nativeCalls(), [['pause', 0], ['resume', 0]]);
  // A second round pauses and resumes again.
  appState.emit('background');
  appState.emit('active');
  assert.deepEqual(nativeCalls().map(c => c[0]), ['pause', 'resume', 'pause', 'resume']);
  await endInFlight(prover, proof);
});

test('with no transaction in flight the background hook calls nothing, and a Handle from the runtime is no error', async () => {
  const prover = await Prover.create({ fetch: false });
  calls.length = 0;
  appState.emit('background');
  appState.emit('active');
  assert.deepEqual(nativeCalls(), [], 'nothing in flight: the native side is not asked');
  // A transaction that ended between the check and the call: the runtime answers Handle.
  const { proof } = await inFlight(prover);
  fake.pauseResult = ErrorCode.Handle;
  calls.length = 0;
  appState.emit('background');
  assert.deepEqual(nativeCalls(), [['pause', 0]]);
  fake.pauseResult = 0;
  appState.emit('active');
  assert.deepEqual(nativeCalls(), [['pause', 0]], 'a refused pause is not held, so it is not resumed');
  await endInFlight(prover, proof);
  // A pause of the hook that the job outlives: the runtime answers Handle to the resume.
  const { proof: next } = await inFlight(prover);
  appState.emit('background');
  fake.resumeResult = ErrorCode.Handle;
  appState.emit('active');
  assert.equal(nativeCalls().filter(c => c[0] === 'resume').length, 1);
  fake.resumeResult = 0;
  calls.length = 0;
  appState.emit('active');
  assert.deepEqual(nativeCalls(), [], 'Handle ended the hook\'s hold');
  await endInFlight(prover, next);
  // The transaction ended, then the app comes back: nothing to resume.
  calls.length = 0;
  appState.emit('background');
  appState.emit('active');
  assert.deepEqual(nativeCalls(), []);
});

test('pauseInBackground: false installs no listener and leaves the transaction running', async () => {
  const prover = await Prover.create({ fetch: false, pauseInBackground: false });
  assert.equal(prover.pauseInBackground, false);
  assert.equal(appStateCalls('AppState.addEventListener'), 0);
  assert.equal(appState.listeners.length, 0);
  const { proof } = await inFlight(prover);
  calls.length = 0;
  appState.emit('background');
  appState.emit('active');
  assert.deepEqual(nativeCalls(), []);
  // The app's own calls still work.
  prover.pause();
  prover.resume();
  assert.deepEqual(nativeCalls(), [['pause', 0], ['resume', 0]]);
  await endInFlight(prover, proof);
  prover.release();
  assert.equal(appStateCalls('AppState.remove'), 0);
});

test('the active hook does not resume a pause that the app made itself', async () => {
  const prover = await Prover.create({ fetch: false });
  const { proof } = await inFlight(prover);
  prover.pause();
  calls.length = 0;
  appState.emit('background');
  appState.emit('active');
  assert.deepEqual(nativeCalls(), [], 'the app\'s pause is neither taken over nor resumed');
  prover.resume();
  assert.deepEqual(nativeCalls(), [['resume', 0]]);
  // The hook pauses a transaction that the app has resumed.
  calls.length = 0;
  appState.emit('background');
  appState.emit('active');
  assert.deepEqual(nativeCalls().map(c => c[0]), ['pause', 'resume']);
  // The app takes over a pause of the hook: it stays until the app resumes it.
  calls.length = 0;
  appState.emit('background');
  prover.pause();
  appState.emit('active');
  assert.deepEqual(nativeCalls().map(c => c[0]), ['pause', 'pause']);
  prover.resume();
  // The app resumes what the hook paused: the active hook does not resume it again.
  calls.length = 0;
  appState.emit('background');
  prover.resume();
  appState.emit('active');
  assert.deepEqual(nativeCalls().map(c => c[0]), ['pause', 'resume']);
  await endInFlight(prover, proof);
  // A pause of the app does not outlive its transaction: the next one is paused by the hook.
  const { proof: next } = await inFlight(prover);
  prover.pause();
  prover.cancel();
  await assert.rejects(next, e => e instanceof ProverError && e.code === ErrorCode.Cancelled);
  const { proof: third } = await inFlight(prover);
  calls.length = 0;
  appState.emit('background');
  appState.emit('active');
  assert.deepEqual(nativeCalls().map(c => c[0]), ['pause', 'resume']);
  await endInFlight(prover, third);
});

test('release() removes the AppState listener, and a prover that create did not make holds none', async () => {
  const prover = await Prover.create({ fetch: false });
  const { proof } = await inFlight(prover);
  assert.equal(appState.listeners.length, 1);
  prover.release();
  assert.equal(appState.listeners.length, 0);
  assert.equal(appStateCalls('AppState.remove'), 1);
  calls.length = 0;
  appState.emit('background');
  appState.emit('active');
  assert.deepEqual(nativeCalls(), [], 'a released prover reaches nothing');
  prover.release();
  assert.equal(appStateCalls('AppState.remove'), 0, 'a second release does nothing');
  fake.txPending.reject(new Error('pnp:-7:PNP_ERR_CANCELLED'));
  await assert.rejects(proof);
  // create() fails after the constructor: no listener is left behind.
  fake.reset();
  fake.gpuReject = ErrorCode.Busy;
  await assert.rejects(Prover.create({ fetch: false }), e => e instanceof ProverError && e.code === ErrorCode.Busy);
  assert.equal(appState.listeners.length, 0);
  assert.equal(appStateCalls('AppState.addEventListener'), 1);
  assert.equal(appStateCalls('AppState.remove'), 1);
  const ac = new AbortController();
  ac.abort();
  fake.reset();
  await assert.rejects(Prover.create({ fetch: false, signal: ac.signal }), e => e instanceof ProverError && e.code === ErrorCode.Cancelled);
  assert.equal(appState.listeners.length, 0);
});
