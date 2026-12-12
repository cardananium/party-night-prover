/**
 * The TS surface (dist/index.js, built from src/) against a fake native
 * module (test/fake-react-native.mjs), run with `node --test` and the
 * resolution hook in test/register.mjs. What it pins:
 *
 *   - `toNativeConfig`: path resolution against artefactDir, the .bzkir /
 *     .verifier defaults, memoryBytes defaulting to the budget, and the
 *     RangeErrors for a budget without scratchDir or a non-integer.
 *   - `prepare` → setArtefactDir then prepare, in that order, with the
 *     resolved config; the handle comes back in a ProverContext.
 *   - `prove`: bytes in, base64 across the module, bytes out; an empty
 *     witness is refused before the module is called.
 *   - Errors: a promise rejected with `pnp:<code>:<NAME>` (what
 *     cpp/PartyNightProver.cpp produces) and a `{ code }` throw from a
 *     synchronous getter both become ProverError with that code and name.
 *   - release is idempotent and a released context refuses every call.
 *   - cancel / setProfile / trim / availableMemory / linkedAllocator /
 *     forceCpuBackend / pagedStats pass through.
 *   - estimate passes PnpEstimate through, field for field, with the band
 *     around the wall, and a `{ code }` throw becomes ProverError.
 *   - base64 agrees with Buffer for every length 0..299.
 */
import assert from 'node:assert/strict';
import { test, beforeEach } from 'node:test';

import {
  ErrorCode,
  EventKind,
  PHASE_NAMES,
  ProgressState,
  PROOF_CAPACITY,
  PowerMode,
  ProverContext,
  ProverError,
  SCRATCH_SUBDIR,
  appDirs,
  availableMemory,
  effectiveDirs,
  fromBase64,
  FLAG_PLAIN_SCRATCH,
  FLAG_RESUMABLE,
  nativeErrorCode,
  prepare,
  setProfile,
  toBase64,
  toNativeConfig,
  trim,
} from '../dist/index.js';
import * as index from '../dist/index.js';
import { forceCpuBackend, linkedAllocator } from '../dist/testing.js';
import { appState, calls, fake } from './fake-react-native.mjs';

const options = {
  keyLocation: 'midnight/zswap/spend',
  k: 15,
  proverKeyPath: 'zswap/9/spend.prover',
  srsPath: 'bls_midnight_2p15',
  artefactDir: '/data/user/0/app/files/zk-params',
  scratchDir: '/data/user/0/app/cache/pnp-scratch',
  residentBudgetBytes: 1 << 30,
  threads: 4,
};

beforeEach(() => fake.reset());

test('toNativeConfig resolves relative artefacts and defaults the sidecars', () => {
  const c = toNativeConfig(options);
  assert.equal(c.keyLocation, 'midnight/zswap/spend');
  assert.equal(c.k, 15);
  assert.equal(c.proverKeyPath, '/data/user/0/app/files/zk-params/zswap/9/spend.prover');
  assert.equal(c.irPath, '/data/user/0/app/files/zk-params/zswap/9/spend.bzkir');
  assert.equal(c.verifierKeyPath, '/data/user/0/app/files/zk-params/zswap/9/spend.verifier');
  assert.equal(c.srsPath, '/data/user/0/app/files/zk-params/bls_midnight_2p15');
  assert.equal(c.scratchDir, '/data/user/0/app/cache/pnp-scratch');
  assert.equal(c.residentBudgetBytes, 1 << 30);
  assert.equal(c.memoryBytes, 0, 'memoryBytes defaults to 0: the device\'s own reading is the ceiling');
  assert.equal(c.flags, 0);
  assert.equal(c.scratchBudgetBytes, 0);
  assert.equal(c.threads, 4);
  assert.equal(c.maxWitnessBytes, 1 << 20);
});

test('toNativeConfig leaves absolute paths alone and honours explicit sidecars', () => {
  const c = toNativeConfig({
    ...options,
    proverKeyPath: '/abs/spend.prover',
    irPath: 'ir/spend.bzkir',
    verifierKeyPath: '/abs/spend.verifier',
    memoryBytes: 2 * 2 ** 30,
    scratchBudgetBytes: 50 * 2 ** 30,
    maxWitnessBytes: 4 << 20,
  });
  assert.equal(c.proverKeyPath, '/abs/spend.prover');
  assert.equal(c.irPath, '/data/user/0/app/files/zk-params/ir/spend.bzkir');
  assert.equal(c.verifierKeyPath, '/abs/spend.verifier');
  assert.equal(c.memoryBytes, 2 * 2 ** 30);
  assert.equal(c.scratchBudgetBytes, 50 * 2 ** 30);
  assert.equal(c.maxWitnessBytes, 4 << 20);
});

test('toNativeConfig: no budget is the auto context; the resident prover is a flag that needs memoryBytes; an explicit budget needs scratchDir', () => {
  // The default: residentBudgetBytes 0 (auto), memoryBytes 0 (the device's
  // reading), the scratch directory passed through for the tier's files.
  const auto = toNativeConfig({ ...options, residentBudgetBytes: undefined, memoryBytes: undefined });
  assert.equal(auto.residentBudgetBytes, 0);
  assert.equal(auto.memoryBytes, 0);
  assert.equal(auto.scratchDir, options.scratchDir, 'the auto context scratches in scratchDir');
  assert.equal(auto.flags, 0);
  // The A/B: the resident prover needs a memory budget and scratches nowhere.
  const resident = toNativeConfig({ ...options, residentBudgetBytes: undefined, residentProver: true, memoryBytes: 512 << 20 });
  assert.equal(resident.residentBudgetBytes, 0);
  assert.equal(resident.flags, 1, 'PNP_CONTEXT_FLAG_RESIDENT_PROVER');
  assert.equal(resident.scratchDir, '', 'the empty string maps to NULL on the C side');
  assert.throws(() => toNativeConfig({ ...options, residentBudgetBytes: undefined, residentProver: true, memoryBytes: undefined }), RangeError);
  assert.equal(toNativeConfig({ ...options, scratchDir: undefined }).scratchDir, '/data/user/0/app/cache/pnp-scratch', 'the app cache dir stands in');
  assert.throws(() => toNativeConfig({ ...options, residentBudgetBytes: 1.5 }), RangeError);
  assert.throws(() => toNativeConfig({ ...options, residentBudgetBytes: -1 }), RangeError);
  assert.throws(() => toNativeConfig({ ...options, memoryBytes: -1 }), RangeError);
});

test('the app directories are the defaults: files for artefacts, cache/pnp-scratch for scratch', () => {
  assert.deepEqual(appDirs(), { cacheDir: '/data/user/0/app/cache', filesDir: '/data/user/0/app/files' });
  const bare = { keyLocation: 'midnight/dust/spend', k: 13, proverKeyPath: 'dust/9/spend.prover', srsPath: 'bls_midnight_2p13', residentBudgetBytes: 256 << 20 };
  assert.deepEqual(effectiveDirs(bare), { artefactDir: '/data/user/0/app/files', scratchDir: `/data/user/0/app/cache/${SCRATCH_SUBDIR}` });
  const c = toNativeConfig(bare);
  assert.equal(c.proverKeyPath, '/data/user/0/app/files/dust/9/spend.prover');
  assert.equal(c.irPath, '/data/user/0/app/files/dust/9/spend.bzkir');
  assert.equal(c.srsPath, '/data/user/0/app/files/bls_midnight_2p13');
  assert.equal(c.scratchDir, '/data/user/0/app/cache/pnp-scratch');
  // Explicit options win over the defaults.
  assert.deepEqual(effectiveDirs(options), { artefactDir: options.artefactDir, scratchDir: options.scratchDir });
  // The auto context scratches in the app's cache directory too; only the
  // resident prover (the A/B) scratches nowhere.
  assert.equal(toNativeConfig({ ...bare, residentBudgetBytes: undefined }).scratchDir, '/data/user/0/app/cache/pnp-scratch');
  assert.equal(toNativeConfig({ ...bare, residentBudgetBytes: undefined, residentProver: true, memoryBytes: 256 << 20 }).scratchDir, '');
});

test('prepare points the module at the artefact dir, then prepares with the resolved config', async () => {
  fake.prepareResult = 42;
  const ctx = await prepare(options);
  assert.ok(ctx instanceof ProverContext);
  assert.equal(ctx.handle, 42);
  assert.deepEqual(calls.map((c) => c[0]).filter((n) => n !== 'dirs.getConstants'), ['setArtefactDir', 'prepare', 'AppState.addEventListener']);
  assert.equal(calls.find((c) => c[0] === 'setArtefactDir')[1], options.artefactDir);
  assert.deepEqual(calls.find((c) => c[0] === 'prepare')[1], toNativeConfig(options));
});

test('prepare with defaults points the module at the files dir', async () => {
  await prepare({ keyLocation: 'midnight/dust/spend', k: 13, proverKeyPath: 'dust/9/spend.prover', srsPath: 'bls_midnight_2p13', residentBudgetBytes: 256 << 20 });
  assert.equal(calls.find((c) => c[0] === 'setArtefactDir')[1], '/data/user/0/app/files');
  assert.equal(calls.find((c) => c[0] === 'prepare')[1].scratchDir, '/data/user/0/app/cache/pnp-scratch');
});

test('prepare refused by the budget is a ProverError.Budget', async () => {
  fake.prepareReject = [ErrorCode.Budget, 'PNP_ERR_BUDGET'];
  await assert.rejects(prepare(options), (e) => {
    assert.ok(e instanceof ProverError);
    assert.equal(e.code, -10);
    assert.equal(e.codeName, 'Budget');
    assert.match(e.message, /prepare: Budget \(-10\)/);
    return true;
  });
});

test('prove carries the witness across as base64 and returns the proof bytes', async () => {
  const ctx = await prepare(options);
  const witness = new Uint8Array(1000);
  for (let i = 0; i < witness.length; i++) {
    witness[i] = (i * 7 + 3) & 0xff;
  }
  const proof = await ctx.prove(witness);
  const sent = calls.find((c) => c[0] === 'prove');
  assert.equal(sent[1], ctx.handle);
  assert.equal(sent[2], Buffer.from(witness).toString('base64'));
  assert.deepEqual(Buffer.from(proof), Buffer.from(witness).reverse());
});

test('prove refuses an empty witness without touching the module', async () => {
  const ctx = await prepare(options);
  calls.length = 0;
  await assert.rejects(ctx.prove(new Uint8Array(0)), (e) => e instanceof ProverError && e.code === ErrorCode.Budget);
  assert.equal(calls.length, 0);
});

test('a rejected prove names the C error', async () => {
  const ctx = await prepare(options);
  for (const [code, name, expect] of [
    [ErrorCode.Witness, 'PNP_ERR_WITNESS', 'Witness'],
    [ErrorCode.Cancelled, 'PNP_ERR_CANCELLED', 'Cancelled'],
    [ErrorCode.Busy, 'PNP_ERR_BUSY', 'Busy'],
    [ErrorCode.Io, 'PNP_ERR_IO', 'Io'],
  ]) {
    fake.proveReject = [code, name];
    await assert.rejects(ctx.prove(new Uint8Array([1])), (e) => e instanceof ProverError && e.code === code && e.codeName === expect);
  }
});

test('nativeErrorCode reads both error shapes the module produces', () => {
  assert.equal(nativeErrorCode(new Error('pnp:-12:PNP_ERR_FORMAT')), -12);
  assert.equal(nativeErrorCode(new Error('prepare: pnp:-10:PNP_ERR_BUDGET')), -10);
  assert.equal(nativeErrorCode(Object.assign(new Error('x'), { code: -9 })), -9);
  assert.equal(nativeErrorCode(new Error('something else')), undefined);
  assert.equal(nativeErrorCode('pnp:-3:PNP_ERR_PANIC'), -3);
  assert.equal(nativeErrorCode(null), undefined);
});

test('a synchronous getter throwing { code } becomes ProverError', async () => {
  const ctx = await prepare(options);
  assert.deepEqual(ctx.info(), { k: 15, reservedBytes: 1234, maxWitnessBytes: 1 << 20, proofCapacity: PROOF_CAPACITY });
  fake.infoThrow = ErrorCode.Handle;
  assert.throws(() => ctx.info(), (e) => e instanceof ProverError && e.codeName === 'Handle');
});

test('pagedStats passes PnpPagedStats through, field for field', async () => {
  const ctx = await prepare(options);
  const s = ctx.pagedStats();
  assert.equal(Object.keys(s).length, 18);
  assert.equal(s.residentBudgetBytes, 1 << 30);
  assert.equal(s.blockRows, 32768);
  assert.equal(s.indexReused, 1);
  assert.equal(s.proveMs, 7555);
  assert.equal(s.proofs, 1);
});

test('estimate passes PnpEstimate through, field for field, with the band around the wall', async () => {
  const ctx = await prepare(options);
  const e = ctx.estimate();
  assert.deepEqual(calls.at(-1), ['estimate', ctx.handle]);
  assert.equal(Object.keys(e).length, 27, 'pnp.h: 27 words');
  assert.equal(e.route, 1, 'in core (tiered): the tier holds the scratch');
  assert.equal(e.backend, 0);
  assert.equal(e.regime, 0);
  assert.equal(e.blockRows, 32768);
  assert.equal(e.diskIoBytes, 0);
  assert.equal(e.sealedMs, 0, 'no byte on the sealed file, no cipher cost');
  assert.ok(e.wallMsLo < e.wallMs && e.wallMs < e.wallMsHi);
  assert.ok(Math.abs(e.wallMsLo - e.wallMs * e.bandLo) <= 1 && Math.abs(e.wallMsHi - e.wallMs * e.bandHi) <= 1);
  assert.equal(e.bandAssumed, 0);
  fake.estimateThrow = ErrorCode.Handle;
  assert.throws(() => ctx.estimate(), (err) => err instanceof ProverError && err.codeName === 'Handle');
  ctx.release();
  assert.throws(() => ctx.estimate(), (err) => err instanceof ProverError && err.codeName === 'Handle');
});

test('release is idempotent and a released context refuses everything', async () => {
  const ctx = await prepare(options);
  ctx.release();
  ctx.release();
  assert.equal(calls.filter((c) => c[0] === 'release').length, 1);
  assert.throws(() => ctx.info(), (e) => e instanceof ProverError && e.codeName === 'Handle');
  assert.throws(() => ctx.cancel(), (e) => e instanceof ProverError && e.codeName === 'Handle');
  await assert.rejects(ctx.prove(new Uint8Array([1])), (e) => e instanceof ProverError && e.codeName === 'Handle');
});

test('release tolerates PNP_ERR_HANDLE (already gone) and reports anything else', async () => {
  const a = await prepare(options);
  fake.releaseResult = ErrorCode.Handle;
  a.release();
  const b = await prepare(options);
  fake.releaseResult = ErrorCode.Busy;
  assert.throws(() => b.release(), (e) => e instanceof ProverError && e.codeName === 'Busy');
});

test('cancel reaches pnp_cancel with the handle', async () => {
  const ctx = await prepare(options);
  ctx.cancel();
  assert.deepEqual(calls.at(-1), ['cancel', ctx.handle]);
  fake.cancelResult = ErrorCode.Handle;
  assert.throws(() => ctx.cancel(), (e) => e instanceof ProverError && e.codeName === 'Handle');
});

test('setProfile returns the effective workers and throws on an error code', () => {
  fake.setProfileResult = 6;
  assert.equal(setProfile(PowerMode.Balanced, 6), 6);
  assert.deepEqual(calls.at(-1), ['setProfile', 1, 6]);
  fake.setProfileResult = ErrorCode.Busy;
  assert.throws(() => setProfile(PowerMode.Efficient), (e) => e instanceof ProverError && e.codeName === 'Busy');
});

test('the module-level calls pass through', () => {
  trim();
  assert.equal(availableMemory(), 4 * 1024 * 1024 * 1024);
  assert.equal(linkedAllocator(), 2);
  forceCpuBackend();
  assert.deepEqual(calls.map((c) => c[0]), ['trim', 'availableMemory', 'linkedAllocator', 'forceCpuBackend']);
});

test('the test-only names are on the testing subpath and not on the main entry', () => {
  for (const name of ['TX_FIXTURES', 'proveFixture', 'linkedAllocator', 'forceCpuBackend']) {
    assert.equal(name in index, false, `${name} left the main entry`);
  }
  assert.equal('proveFixture' in index.Prover.prototype, false, 'Prover has no proveFixture method');
  fake.forceCpuResult = ErrorCode.Busy;
  assert.throws(() => forceCpuBackend(), (e) => e instanceof ProverError && e.codeName === 'Busy');
});

test('progress() polls pnp_progress and events() drains pnp_events, each with its name', async () => {
  const ctx = await prepare(options);
  const p = ctx.progress();
  assert.deepEqual(calls.at(-1), ['progress', ctx.handle]);
  assert.equal(p.phase, 4);
  assert.equal(p.phases, PHASE_NAMES.length);
  assert.equal(p.phaseName, PHASE_NAMES[4]);
  assert.equal(p.state, ProgressState.Running);
  assert.equal(p.job, ctx.handle);
  assert.ok(p.bytesDone < p.bytesPlanned);
  const events = ctx.events();
  assert.deepEqual(calls.at(-1), ['events', ctx.handle]);
  assert.deepEqual(events.map((e) => e.name), ['Route', 'Phase', 'Phase']);
  assert.equal(events[0].kind, EventKind.Route);
  assert.equal(events[2].a, 4);
  fake.eventsResult = [{ kind: 99, a: 0, b: 0, ms: 0 }];
  assert.equal(ctx.events()[0].name, 'Unknown');
  fake.progressThrow = ErrorCode.Handle;
  assert.throws(() => ctx.progress(), (e) => e instanceof ProverError && e.codeName === 'Handle');
  ctx.release();
  assert.throws(() => ctx.progress(), (e) => e instanceof ProverError && e.codeName === 'Handle');
  assert.throws(() => ctx.events(), (e) => e instanceof ProverError && e.codeName === 'Handle');
});

test('onProgress / onEvent subscribe through NativeEventEmitter, count listeners natively, and filter by job', async () => {
  const ctx = await prepare(options);
  const other = new ProverContext(ctx.handle + 1, false);
  const seen = [];
  const seenEvents = [];
  const seenOther = [];
  const offP = ctx.onProgress((p) => seen.push(p));
  const offE = ctx.onEvent((e) => seenEvents.push(e));
  const offO = other.onProgress((p) => seenOther.push(p));
  assert.ok(calls.some((c) => c[0] === 'NativeEventEmitter' && c[1] === true), 'the emitter is over the native module');
  assert.equal(fake.listeners, 3, 'the native side counts every listener (addListener)');
  const snapshot = { phase: 1, phases: 14, bytesDone: 7, bytesPlanned: 100, blocksDone: 1, gpuBlocksDone: 0, msElapsed: 10, msPaused: 0, state: 1, job: ctx.handle, phaseName: 'advice.start' };
  fake.emit('PartyNightProverProgress', snapshot);
  fake.emit('PartyNightProverProgress', { ...snapshot, event: { kind: 5, a: 1, b: 2, ms: 10 } });
  fake.emit('PartyNightProverProgress', { ...snapshot, job: other.handle });
  fake.emit('PartyNightProverEvent', { kind: 2, a: 65536, b: 0, ms: 11 });
  assert.equal(seen.length, 2, 'this context sees its own job only');
  assert.equal(seen[0].event, undefined);
  assert.deepEqual(seen[1].event, { kind: 5, a: 1, b: 2, ms: 10, name: 'Phase' });
  assert.equal(seenOther.length, 1);
  assert.deepEqual(seenEvents, [{ kind: 2, a: 65536, b: 0, ms: 11, name: 'TierSpilled' }]);
  offP();
  offE();
  offO();
  assert.equal(fake.listeners, 0, 'removeListeners(1) per unsubscribe');
  fake.emit('PartyNightProverProgress', snapshot);
  assert.equal(seen.length, 2, 'unsubscribed');
});

// ---- resume ----

test('prepare({resumable: true}) sets flag 2, stores the fresh session key in the keychain before any proof, and release deletes it', async () => {
  const config = toNativeConfig({ ...options, resumable: true });
  assert.equal(config.flags & FLAG_RESUMABLE, FLAG_RESUMABLE);
  const ctx = await prepare({ ...options, resumable: true });
  const get = calls.find((c) => c[0] === 'keychainGet');
  assert.deepEqual(get, ['keychainGet', 'party-night-prover', 'resume:midnight/zswap/spend'], 'the keystore is asked first');
  const set = calls.find((c) => c[0] === 'keychainSet');
  assert.ok(set, 'the drawn key is stored');
  assert.equal(set[2], 'resume:midnight/zswap/spend');
  assert.equal(fromBase64(set[3]).length, 32);
  assert.deepEqual(ctx.sessionKey(), fromBase64(set[3]), 'sessionKey() is the stored key');
  assert.ok(calls.some((c) => c[0] === 'sessionKey' && c[1] === ctx.handle));
  assert.equal(ctx.hasCheckpoint(), false);
  fake.hasCheckpointResult = 1;
  assert.equal(ctx.hasCheckpoint(), true);
  ctx.release();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(calls.at(-1), ['keychainDelete', 'party-night-prover', 'resume:midnight/zswap/spend'], 'release deletes the key');
});

test('a key the keychain holds goes back into the context with setSessionKey; a custom store and name are honoured', async () => {
  const kept = new Uint8Array(32).fill(7);
  fake.keychain.set('party-night-prover/resume:midnight/zswap/spend', toBase64(kept));
  const ctx = await prepare({ ...options, resumable: true });
  const set = calls.find((c) => c[0] === 'setSessionKey');
  assert.deepEqual(set, ['setSessionKey', ctx.handle, toBase64(kept)]);
  assert.ok(!calls.some((c) => c[0] === 'keychainSet'), 'nothing new stored');
  assert.deepEqual(ctx.sessionKey(), kept);
  ctx.release();
  calls.length = 0;
  const store = { loaded: [], saved: [], removed: [],
    async load(name) { this.loaded.push(name); return null; },
    async save(name, key) { this.saved.push([name, key.length]); },
    async remove(name) { this.removed.push(name); } };
  const ctx2 = await prepare({ ...options, resumable: { keys: store, name: 'my-item' } });
  assert.deepEqual(store.loaded, ['my-item']);
  assert.deepEqual(store.saved, [['my-item', 32]]);
  assert.ok(!calls.some((c) => c[0].startsWith('keychain')), 'the native keychain is not touched');
  ctx2.release();
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(store.removed, ['my-item']);
});

test('a context that is not resumable has no session key; a keystore failure at prepare releases the context', async () => {
  const ctx = await prepare(options);
  fake.sessionKeyThrow = ErrorCode.Handle;
  assert.throws(() => ctx.sessionKey(), (e) => e instanceof ProverError && e.codeName === 'Handle');
  ctx.release();
  calls.length = 0;
  const failing = { async load() { throw new Error('keystore down'); }, async save() {}, async remove() {} };
  await assert.rejects(prepare({ ...options, resumable: { keys: failing } }), /keystore down/);
  assert.ok(calls.some((c) => c[0] === 'release'), 'the context is released on the way out');
});

// ---- scratch sealing ----

test('scratchSealing: plain is flag 4 (6 with resumable), never on the resident prover; a key must be 32 bytes', () => {
  assert.equal(toNativeConfig({ ...options, scratchSealing: 'plain' }).flags, FLAG_PLAIN_SCRATCH);
  assert.equal(toNativeConfig({ ...options, scratchSealing: 'plain', resumable: true }).flags, FLAG_PLAIN_SCRATCH | FLAG_RESUMABLE);
  assert.equal(toNativeConfig({ ...options, scratchSealing: 'sealed' }).flags, 0);
  assert.equal(toNativeConfig({ ...options, scratchSealing: { key: new Uint8Array(32) } }).flags, 0, 'a key is handed over after prepare, not a flag');
  assert.equal(toNativeConfig({ ...options, residentBudgetBytes: undefined, residentProver: true, memoryBytes: 1 << 30, scratchSealing: 'plain' }).flags, 1, 'the resident prover has no scratch');
  assert.throws(() => toNativeConfig({ ...options, scratchSealing: { key: new Uint8Array(31) } }), RangeError);
});

test('prepare({scratchSealing: {key}}) hands the key to the context before any proof and skips the keystore even when resumable', async () => {
  const key = new Uint8Array(32).map((_, i) => 255 - i);
  const ctx = await prepare({ ...options, scratchSealing: { key }, resumable: true });
  const set = calls.find((c) => c[0] === 'setSessionKey');
  assert.deepEqual(set, ['setSessionKey', ctx.handle, toBase64(key)]);
  assert.ok(calls.findIndex((c) => c[0] === 'prepare') < calls.indexOf(set), 'after the native prepare');
  assert.ok(!calls.some((c) => c[0].startsWith('keychain') || c[0] === 'sessionKey'), 'the app owns the key: no keystore');
  assert.equal(ctx.sessionKeys, undefined);
  calls.length = 0;
  ctx.release();
  assert.ok(!calls.some((c) => c[0] === 'keychainDelete'));
  // A refused key releases the context on the way out.
  fake.setSessionKeyResult = ErrorCode.Format;
  calls.length = 0;
  await assert.rejects(prepare({ ...options, scratchSealing: { key } }), (e) => e instanceof ProverError && e.codeName === 'Format');
  assert.ok(calls.some((c) => c[0] === 'release'));
});

// ---- pause ----

test('pause and resume reach pnp_pause / pnp_resume with the handle; Handle when nothing runs', async () => {
  const ctx = await prepare(options);
  assert.equal(ctx.paused, false);
  ctx.pause();
  assert.deepEqual(calls.at(-1), ['pause', ctx.handle]);
  assert.equal(ctx.paused, true);
  ctx.resume();
  assert.deepEqual(calls.at(-1), ['resume', ctx.handle]);
  assert.equal(ctx.paused, false);
  fake.pauseResult = ErrorCode.Handle;
  assert.throws(() => ctx.pause(), (e) => e instanceof ProverError && e.codeName === 'Handle');
  assert.equal(ctx.paused, false, 'a refused pause is not a pause');
  fake.resumeResult = ErrorCode.Handle;
  assert.throws(() => ctx.resume(), (e) => e instanceof ProverError && e.codeName === 'Handle');
  ctx.release();
  assert.throws(() => ctx.pause(), (e) => e instanceof ProverError && e.codeName === 'Handle');
  assert.throws(() => ctx.resume(), (e) => e instanceof ProverError && e.codeName === 'Handle');
});

test('pagedStats carries msPaused when the native side marshals it', async () => {
  const ctx = await prepare(options);
  assert.equal(ctx.pagedStats().msPaused, undefined, 'an older native side: absent');
  fake.msPaused = 1234;
  const s = ctx.pagedStats();
  assert.equal(Object.keys(s).length, 19);
  assert.equal(s.msPaused, 1234);
  assert.equal(s.proveMs, 7555, 'the wall the native side reports already leaves the parked time out');
});

test('pauseInBackground is on by default: background pauses a proof in flight and active resumes it', async () => {
  const ctx = await prepare(options);
  assert.equal(ctx.pauseInBackground, true);
  assert.deepEqual(calls.filter((c) => c[0] === 'AppState.addEventListener'), [['AppState.addEventListener', 'change']]);
  assert.equal(appState.listeners.length, 1);

  // No proof in flight: a background transition calls nothing.
  appState.emit('background');
  appState.emit('active');
  assert.equal(calls.filter((c) => c[0] === 'pause' || c[0] === 'resume').length, 0);

  // A proof in flight: background → pause, inactive → nothing, active → resume.
  let settle;
  fake.proveResult = new Promise((resolve) => {
    settle = resolve;
  });
  const proof = ctx.prove(new Uint8Array([1, 2, 3]));
  await Promise.resolve();
  appState.emit('background');
  assert.deepEqual(calls.at(-1), ['pause', ctx.handle]);
  assert.equal(ctx.paused, true);
  appState.emit('inactive');
  assert.deepEqual(calls.at(-1), ['pause', ctx.handle], 'inactive is left alone');
  appState.emit('active');
  assert.deepEqual(calls.at(-1), ['resume', ctx.handle]);
  assert.equal(ctx.paused, false);
  // A second background while still proving pauses again; the proof
  // finishing clears the flag as the runtime clears it at the job's end.
  appState.emit('background');
  assert.equal(ctx.paused, true);
  settle(Buffer.from([9, 8, 7]).toString('base64'));
  assert.deepEqual(Buffer.from(await proof), Buffer.from([9, 8, 7]));
  assert.equal(ctx.paused, false);
  // Active after the proof ended: nothing is left to resume, and the hook
  // calls nothing.
  calls.length = 0;
  appState.emit('active');
  assert.equal(calls.length, 0);

  // release() removes the subscription; a later transition reaches nothing.
  ctx.release();
  assert.equal(appState.listeners.length, 0);
  assert.deepEqual(calls.at(-2), ['AppState.remove']);
  calls.length = 0;
  appState.emit('background');
  assert.equal(calls.length, 0);
});

test('pauseInBackground: false installs no AppState subscription, and a proof in flight is left running', async () => {
  const ctx = await prepare({ ...options, pauseInBackground: false });
  assert.equal(ctx.pauseInBackground, false);
  assert.equal(calls.filter((c) => c[0] === 'AppState.addEventListener').length, 0);
  assert.equal(appState.listeners.length, 0);
  let settle;
  fake.proveResult = new Promise((resolve) => {
    settle = resolve;
  });
  const proof = ctx.prove(new Uint8Array([1, 2, 3]));
  await Promise.resolve();
  appState.emit('background');
  appState.emit('active');
  assert.equal(calls.filter((c) => c[0] === 'pause' || c[0] === 'resume').length, 0);
  settle(Buffer.from([1]).toString('base64'));
  await proof;
  ctx.release();
  assert.equal(calls.filter((c) => c[0] === 'AppState.remove').length, 0, 'nothing to remove');
  await assert.rejects(prepare({ ...options, pauseInBackground: 1 }), TypeError);
});

test('pauseInBackground does not resume a pause that the app made itself', async () => {
  const ctx = await prepare(options);
  let settle;
  fake.proveResult = new Promise((resolve) => {
    settle = resolve;
  });
  const proof = ctx.prove(new Uint8Array([1, 2, 3]));
  await Promise.resolve();
  ctx.pause();
  calls.length = 0;
  appState.emit('background');
  appState.emit('active');
  assert.equal(calls.length, 0, 'the app\'s pause is neither taken over nor resumed');
  assert.equal(ctx.paused, true);
  ctx.resume();
  assert.deepEqual(calls.at(-1), ['resume', ctx.handle]);
  // A pause of the hook that the app then takes over stays until the app resumes it.
  appState.emit('background');
  assert.equal(ctx.paused, true);
  ctx.pause();
  calls.length = 0;
  appState.emit('active');
  assert.equal(calls.length, 0);
  assert.equal(ctx.paused, true);
  ctx.resume();
  assert.equal(ctx.paused, false);
  // The hook's pause does not outlive a manual resume either.
  appState.emit('background');
  ctx.resume();
  calls.length = 0;
  appState.emit('active');
  assert.equal(calls.length, 0);
  settle(Buffer.from([1]).toString('base64'));
  await proof;
  ctx.release();
});

test('base64 agrees with Buffer for every length 0..299', () => {
  for (let len = 0; len < 300; len++) {
    const bytes = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      bytes[i] = (i * 31 + len) & 0xff;
    }
    const text = toBase64(bytes);
    assert.equal(text, Buffer.from(bytes).toString('base64'), `encode ${len}`);
    assert.deepEqual(Buffer.from(fromBase64(text)), Buffer.from(bytes), `decode ${len}`);
    assert.deepEqual(Buffer.from(fromBase64(text.replace(/=+$/, ''))), Buffer.from(bytes), `decode unpadded ${len}`);
  }
  assert.throws(() => fromBase64('ab$c'), TypeError);
});

// ---- prove(witness, { signal, deadlineMs }) ----------

test('ErrorCode.Deadline is -17 and names itself', () => {
  assert.equal(ErrorCode.Deadline, -17);
  assert.equal(new ProverError(-17, 'prove').codeName, 'Deadline');
  assert.equal(nativeErrorCode(new Error('pnp:-17:PNP_ERR_DEADLINE')), -17);
});

test('prove with a deadline that fires cancels through the module and rejects Deadline (-17)', async () => {
  const ctx = await prepare(options);
  fake.proveDelayMs = 500;
  const t0 = Date.now();
  await assert.rejects(ctx.prove(new Uint8Array([1, 2, 3]), { deadlineMs: 30 }), (e) => {
    assert.ok(e instanceof ProverError);
    assert.equal(e.code, ErrorCode.Deadline);
    assert.equal(e.codeName, 'Deadline');
    return true;
  });
  const ms = Date.now() - t0;
  // Timers and Date.now() are different clocks: a 30 ms timer may read 29 ms here.
  assert.ok(ms >= 28 && ms < 400, `stopped at the deadline, not the proof's end: ${ms} ms`);
  const names = calls.map((c) => c[0]);
  assert.ok(names.indexOf('prove') < names.indexOf('cancel'), 'the cancel came from the deadline, after the prove');
  assert.equal(calls.find((c) => c[0] === 'cancel')[1], ctx.handle);
  assert.equal(fake.pending, undefined, 'nothing is left in flight');
});

test('prove with a signal: aborted mid-proof rejects Cancelled (-7); aborted beforehand rejects before the module is called', async () => {
  const ctx = await prepare(options);
  fake.proveDelayMs = 500;
  const ac = new AbortController();
  const run = ctx.prove(new Uint8Array([1]), { signal: ac.signal, deadlineMs: 5000 });
  setTimeout(() => ac.abort(), 20);
  await assert.rejects(run, (e) => e instanceof ProverError && e.code === ErrorCode.Cancelled && e.codeName === 'Cancelled');
  assert.ok(calls.some((c) => c[0] === 'cancel' && c[1] === ctx.handle));
  // The deadline that was armed alongside is cleared: no cancel later.
  const cancels = calls.filter((c) => c[0] === 'cancel').length;
  await new Promise((r) => setTimeout(r, 80));
  assert.equal(calls.filter((c) => c[0] === 'cancel').length, cancels);
  calls.length = 0;
  await assert.rejects(ctx.prove(new Uint8Array([1]), { signal: AbortSignal.abort() }), (e) => e instanceof ProverError && e.code === ErrorCode.Cancelled);
  assert.equal(calls.length, 0, 'an aborted signal never reaches the module');
});

test('a deadline the proof beats resolves without a cancel; a native -7 with no deadline fired stays Cancelled; a bad deadline is a RangeError', async () => {
  const ctx = await prepare(options);
  fake.proveDelayMs = 10;
  const witness = new Uint8Array([9, 8, 7]);
  const proof = await ctx.prove(witness, { deadlineMs: 2000 });
  assert.deepEqual(Buffer.from(proof), Buffer.from(witness).reverse());
  await new Promise((r) => setTimeout(r, 40));
  assert.ok(!calls.some((c) => c[0] === 'cancel'), 'the timer was cleared with the proof');
  fake.proveDelayMs = undefined;
  fake.proveReject = [ErrorCode.Cancelled, 'PNP_ERR_CANCELLED'];
  await assert.rejects(ctx.prove(witness, { deadlineMs: 5000 }), (e) => e instanceof ProverError && e.code === ErrorCode.Cancelled, 'a user cancel under an armed deadline is a cancel');
  fake.proveReject = undefined;
  await assert.rejects(ctx.prove(witness, { deadlineMs: -1 }), RangeError);
  await assert.rejects(ctx.prove(witness, { deadlineMs: Number.NaN }), RangeError);
});

test('a cancel the native job has not published yet is retried until it lands', async () => {
  const ctx = await prepare(options);
  // The fake answers Handle (nothing active) to the first cancels — the
  // job is still queued — then the pending proof appears and the retry
  // reaches it.
  fake.proveDelayMs = 400;
  fake.cancelResult = ErrorCode.Handle;
  const run = ctx.prove(new Uint8Array([1]), { deadlineMs: 10 });
  // Hide the pending job from `cancel` for a while, then reveal it.
  const pending = await new Promise((r) => setTimeout(() => r(fake.pending), 0));
  fake.pending = undefined;
  setTimeout(() => { fake.pending = pending; }, 60);
  await assert.rejects(run, (e) => e instanceof ProverError && e.code === ErrorCode.Deadline);
  assert.ok(calls.filter((c) => c[0] === 'cancel').length >= 2, 'retried');
  fake.cancelResult = 0;
});
