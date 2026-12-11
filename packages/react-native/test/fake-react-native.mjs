/**
 * A stand-in for `react-native` for the Node test: `TurboModuleRegistry`
 * hands out a fake `PartyNightProver` module that records every call and
 * answers what the test told it to. It speaks the native module's contract
 * (spec/NativePartyNightProver.ts and cpp/PartyNightProver.cpp): promises
 * for prepare/prove, rejected with `pnp:<code>:<NAME>` messages; C return
 * codes from the synchronous methods; `{ code }` errors from info/pagedStats.
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

export const calls = [];

/**
 * `NativeEventEmitter`, as the JS API uses it: `addListener(name, fn)` →
 * `{ remove() }`, and — what a real one does through the native module's
 * `addListener` / `removeListeners` — the listener count kept on the module.
 * `fake.emit(name, payload)` is the device event the C++ side would send
 * through the CallInvoker.
 */
const listeners = new Map();
export class NativeEventEmitter {
  constructor(module) {
    calls.push(['NativeEventEmitter', module === native]);
    this.module = module;
  }
  addListener(name, fn) {
    if (!listeners.has(name)) listeners.set(name, new Set());
    listeners.get(name).add(fn);
    this.module?.addListener?.(name);
    return {
      remove: () => {
        listeners.get(name)?.delete(fn);
        this.module?.removeListeners?.(1);
      },
    };
  }
}

export const fake = {
  // What the next calls answer. Tests reset these.
  prepareResult: 7,
  prepareReject: undefined,
  proveResult: undefined,
  proveReject: undefined,
  // A prove that takes this long, cancellable meanwhile (`cancel`
  // rejects it with PNP_ERR_CANCELLED, as the C runtime does); `pending` is
  // the one in flight.
  proveDelayMs: undefined,
  pending: undefined,
  infoThrow: undefined,
  estimateThrow: undefined,
  cancelResult: 0,
  pauseResult: 0,
  resumeResult: 0,
  sessionKeys: new Map(),
  sessionKeyThrow: undefined,
  setSessionKeyResult: 0,
  hasCheckpointResult: 0,
  keychain: new Map(),
  keychainResult: 0,
  msPaused: undefined,
  releaseResult: 0,
  setProfileResult: 4,
  gpuResult: undefined,
  gpuReject: undefined,
  gpuSelection: undefined,
  setArtefactDirResult: 0,
  progressThrow: undefined,
  eventsResult: undefined,
  listeners: 0,
  // The transaction. `proveTxReject` [code, name]; `proveTxDelayMs`
  // a transaction in flight, cancellable with `cancel(0)`; `txPending` it.
  proveTxReject: undefined,
  proveTxDelayMs: undefined,
  txPending: undefined,
  checkTxReject: undefined,
  // `estimateTxReject` [code, name]: pnp_estimate_tx refuses (a scratch ceiling
  // the plan cannot fit, for one); `estimateScratchBytes`: the prediction it
  // answers (`PnpTxEstimate.scratch_bytes`).
  estimateTxReject: undefined,
  estimateScratchBytes: 0,
  txLastErrorText: '',
  // The artefact fetch. `fetchReject` [code, name]; `fetchDelayMs`
  // a transfer in flight, cancellable with `cancelFetch()`; `fetchPending`
  // it; `fetchReports` the progress reports the fake emits per call.
  fetchReject: undefined,
  fetchDelayMs: undefined,
  fetchPending: undefined,
  fetchReports: [],
  artefactsLastErrorText: '',
  /** Emit a device event to every JS listener, as the module's `emitDeviceEvent` would. */
  emit(name, payload) {
    for (const fn of listeners.get(name) ?? []) fn(payload);
  },
  keyFiles: new Map(),
  keyLocks: new Map(),
  keyLockHandles: new Map(),
  nextKeyLock: 1,
  reset() {
    calls.length = 0;
    this.keyFiles.clear(); this.keyLocks.clear(); this.keyLockHandles.clear();
    dirs.registered = true;
    this.progressThrow = undefined;
    this.forceCpuResult = undefined;
    this.eventsResult = undefined;
    this.listeners = 0;
    this.proveTxReject = undefined;
    this.proveTxDelayMs = undefined;
    if (this.txPending) clearTimeout(this.txPending.timer);
    this.txPending = undefined;
    this.checkTxReject = undefined;
    this.estimateTxReject = undefined;
    this.estimateScratchBytes = 0;
    this.txLastErrorText = '';
    this.fetchReject = undefined;
    this.fetchDelayMs = undefined;
    if (this.fetchPending) clearTimeout(this.fetchPending.timer);
    this.fetchPending = undefined;
    this.fetchReports = [];
    this.artefactsLastErrorText = '';
    listeners.clear();
    appState.listeners.length = 0;
    appState.currentState = 'active';
    this.msPaused = undefined;
    this.prepareResult = 7;
    this.prepareReject = undefined;
    this.proveResult = undefined;
    this.proveReject = undefined;
    this.proveDelayMs = undefined;
    if (this.pending) clearTimeout(this.pending.timer);
    this.pending = undefined;
    this.infoThrow = undefined;
    this.estimateThrow = undefined;
    this.cancelResult = 0;
    this.pauseResult = 0;
    this.resumeResult = 0;
    this.sessionKeys = new Map();
    this.sessionKeyThrow = undefined;
    this.setSessionKeyResult = 0;
    this.hasCheckpointResult = 0;
    this.keychain = new Map();
    this.keychainResult = 0;
    this.releaseResult = 0;
    this.setProfileResult = 4;
    this.gpuResult = undefined;
    this.gpuReject = undefined;
    this.gpuSelection = undefined;
    this.setArtefactDirResult = 0;
  },
};

/**
 * `AppState`: the listeners that `pauseInBackground` registers (in `prepare`
 * and in `Prover.create`), and `emit(state)` to drive them from a test.
 * Mirrors the react-native API the package uses: `addEventListener('change',
 * fn)` returning a subscription with `remove()`, and `currentState`.
 */
export const appState = {
  currentState: 'active',
  listeners: [],
  emit(state) {
    this.currentState = state;
    for (const l of [...this.listeners]) {
      l(state);
    }
  },
};

export const AppState = {
  get currentState() {
    return appState.currentState;
  },
  addEventListener(type, handler) {
    calls.push(['AppState.addEventListener', type]);
    if (type !== 'change') {
      throw new Error(`fake react-native: AppState event ${type}`);
    }
    appState.listeners.push(handler);
    return {
      remove() {
        calls.push(['AppState.remove']);
        const i = appState.listeners.indexOf(handler);
        if (i >= 0) {
          appState.listeners.splice(i, 1);
        }
      },
    };
  },
};

/**
 * `Platform` and `DeviceEventEmitter`: what `installAndroidHooks` (the
 * Kotlin module's memory and thermal relays) imports. The fake is an iOS
 * host, so the hooks are a no-op at import; `platform.OS = 'android'`
 * before `installAndroidHooks()` and `deviceEvents.emit(name, payload)`
 * drive them from a test.
 */
export const platform = { OS: 'ios' };
export const Platform = {
  get OS() {
    return platform.OS;
  },
};
const deviceListeners = new Map();
export const deviceEvents = {
  emit(name, payload) {
    for (const fn of [...(deviceListeners.get(name) ?? [])]) {
      fn(payload);
    }
  },
};
export const DeviceEventEmitter = {
  addListener(name, fn) {
    calls.push(['DeviceEventEmitter.addListener', name]);
    if (!deviceListeners.has(name)) deviceListeners.set(name, new Set());
    deviceListeners.get(name).add(fn);
    return {
      remove: () => {
        deviceListeners.get(name)?.delete(fn);
      },
    };
  },
};

function rejection(code, name) {
  return new Error(`pnp:${code}:${name}`);
}

function fetchResult(report, path) {
  if (fake.fetchReject !== undefined) {
    fake.artefactsLastErrorText = `${path}: ${fake.fetchReject[1]}`;
    return Promise.reject(rejection(fake.fetchReject[0], fake.fetchReject[1]));
  }
  for (const r of fake.fetchReports) fake.emit('PartyNightProverFetch', r);
  if (fake.fetchDelayMs === undefined) return Promise.resolve(report);
  return new Promise((resolve, reject) => {
    const pending = { resolve, reject, timer: undefined, path };
    pending.timer = setTimeout(() => {
      fake.fetchPending = undefined;
      resolve(report);
    }, fake.fetchDelayMs);
    fake.fetchPending = pending;
  });
}

const native = {
  keyStoreTryLock(dir) {
    if (fake.keyLocks.has(dir)) return 0;
    const handle = fake.nextKeyLock++;
    fake.keyLocks.set(dir, handle); fake.keyLockHandles.set(handle, dir);
    return handle;
  },
  keyStoreUnlock(handle) { const dir = fake.keyLockHandles.get(handle); fake.keyLockHandles.delete(handle); fake.keyLocks.delete(dir); },
  async keyStore(dir, op, name, value) {
    const path = dir + '/' + name;
    if (op === 'list') return [...fake.keyFiles.keys()].filter(p => p.startsWith(dir + '/')).map(p => p.slice(dir.length + 1)).join('\n');
    if (op === 'read') return fake.keyFiles.get(path) ?? '';
    if (op === 'write') { fake.keyFiles.set(path, value); return ''; }
    if (op === 'remove' || op === 'artifactRemove') { fake.keyFiles.delete(path); return ''; }
    if (op === 'artifactSize') return fake.keyFiles.has(path) ? String(Buffer.from(fake.keyFiles.get(path), 'base64').length) : '-1';
    if (op === 'import') {
      // The native import: the three files read where they are (here: from the
      // test's temp directory), hashed as the packed form (each part behind its
      // u32 LE length: prover, verifier, IR), stored under <prefix>-<digest>.bin.
      calls.push(['keyStoreImport', name, value]);
      const parts = value.split('\n').map(p => readFileSync(p));
      const packed = Buffer.concat(parts.flatMap(b => { const n = Buffer.alloc(4); n.writeUInt32LE(b.length); return [n, b]; }));
      const sha = b => createHash('sha256').update(b).digest('hex');
      const digest = sha(packed);
      const file = `${name}-${digest}.bin`;
      fake.keyFiles.set(dir + '/' + file, packed.toString('base64'));
      return JSON.stringify({ file, digest, bytes: parts.map(b => b.length), sha256: { proverKey: sha(parts[0]), verifierKey: sha(parts[1]), irSource: sha(parts[2]) } });
    }
    if (op === 'files') {
      // A registered key's three paths (IR, prover, verifier), the record checked.
      calls.push(['keyStoreFiles', name, value]);
      const stored = fake.keyFiles.get(path);
      if (!stored) throw new Error('pnp keys: the stored key is missing');
      const bytes = Buffer.from(stored, 'base64');
      const [total] = value.split('\n');
      if (String(bytes.length - 12) !== total) throw new Error('pnp keys: the stored key is not the length it was registered with');
      const d = `${dir}/pnp-managed-keys/${name.slice(0, -4)}.d`;
      return [`${d}/key.bzkir`, `${d}/key.prover`, `${d}/key.verifier`].join('\n');
    }
    throw new Error('unknown key-store operation');
  },
  prepare(config) {
    calls.push(['prepare', config]);
    if (fake.prepareReject !== undefined) {
      return Promise.reject(rejection(fake.prepareReject[0], fake.prepareReject[1]));
    }
    return Promise.resolve(fake.prepareResult);
  },
  prove(handle, witnessBase64) {
    calls.push(['prove', handle, witnessBase64]);
    if (fake.proveReject !== undefined) {
      return Promise.reject(rejection(fake.proveReject[0], fake.proveReject[1]));
    }
    // Default: echo the witness back reversed, as base64, so the test can
    // check both directions of the encoding through the public API.
    if (fake.proveResult !== undefined) {
      return Promise.resolve(fake.proveResult);
    }
    const bytes = Buffer.from(witnessBase64, 'base64');
    const answer = Buffer.from(bytes.reverse()).toString('base64');
    if (fake.proveDelayMs === undefined) {
      return Promise.resolve(answer);
    }
    // A proof in flight for `proveDelayMs`: `cancel(handle)` ends it early.
    return new Promise((resolve, reject) => {
      const pending = { handle, resolve, reject, timer: undefined };
      pending.timer = setTimeout(() => {
        fake.pending = undefined;
        resolve(answer);
      }, fake.proveDelayMs);
      fake.pending = pending;
    });
  },
  cancel(handle) {
    calls.push(['cancel', handle]);
    const pending = fake.pending;
    if (pending && pending.handle === handle) {
      clearTimeout(pending.timer);
      fake.pending = undefined;
      pending.reject(rejection(-7, 'PNP_ERR_CANCELLED'));
      return 0;
    }
    // Handle 0 addresses the transaction in flight.
    const tx = fake.txPending;
    if (tx && handle === 0) {
      clearTimeout(tx.timer);
      fake.txPending = undefined;
      tx.reject(rejection(-7, 'PNP_ERR_CANCELLED'));
      return 0;
    }
    return fake.cancelResult;
  },
  pause(handle) {
    calls.push(['pause', handle]);
    return fake.pauseResult;
  },
  // The session key the native side holds per handle, the
  // keystore as a map, `hasCheckpointResult` for the record probe.
  sessionKey(handle) {
    calls.push(['sessionKey', handle]);
    if (fake.sessionKeyThrow !== undefined) {
      const e = new Error(`sessionKey: pnp:${fake.sessionKeyThrow}:X`);
      e.code = fake.sessionKeyThrow;
      throw e;
    }
    if (!fake.sessionKeys.has(handle)) fake.sessionKeys.set(handle, Buffer.from(Array.from({ length: 32 }, (_, i) => i + 1)).toString('base64'));
    return fake.sessionKeys.get(handle);
  },
  setSessionKey(handle, keyBase64) {
    calls.push(['setSessionKey', handle, keyBase64]);
    fake.sessionKeys.set(handle, keyBase64);
    return fake.setSessionKeyResult;
  },
  hasCheckpoint(handle) {
    calls.push(['hasCheckpoint', handle]);
    return fake.hasCheckpointResult;
  },
  keychainGet(service, account) {
    calls.push(['keychainGet', service, account]);
    return fake.keychain.get(`${service}/${account}`) ?? null;
  },
  keychainSet(service, account, valueBase64) {
    calls.push(['keychainSet', service, account, valueBase64]);
    fake.keychain.set(`${service}/${account}`, valueBase64);
    return fake.keychainResult;
  },
  keychainDelete(service, account) {
    calls.push(['keychainDelete', service, account]);
    fake.keychain.delete(`${service}/${account}`);
    return fake.keychainResult;
  },
  resume(handle) {
    calls.push(['resume', handle]);
    return fake.resumeResult;
  },
  release(handle) {
    calls.push(['release', handle]);
    return fake.releaseResult;
  },
  info(handle) {
    calls.push(['info', handle]);
    if (fake.infoThrow !== undefined) {
      const e = new Error(`info: pnp:${fake.infoThrow}:X`);
      e.code = fake.infoThrow;
      throw e;
    }
    return { k: 15, reservedBytes: 1234, maxWitnessBytes: 1 << 20, proofCapacity: 1 << 20 };
  },
  pagedStats(handle) {
    calls.push(['pagedStats', handle]);
    return {
      residentBudgetBytes: 1 << 30, residentFloorBytes: 107 << 20, blockRows: 32768, windowRows: 32768,
      msmRows: 32768, scratchEstimateBytes: 204 << 20, scratchFreeBytes: 3 << 30, scratchHighWater: 101 << 20,
      scratchReserved: 101 << 20, scratchRead: 1295 << 20, scratchWritten: 1089 << 20, keyIndexBytes: 94 << 20,
      keyIndexRead: 310 << 20, srsRead: 53 << 20, indexReused: 1, prepareMs: 16, proveMs: 7555, proofs: 1,
      // The native side appends msPaused (the 28th word of
      // PnpPagedStats); a test sets fake.msPaused to see it marshalled.
      ...(fake.msPaused === undefined ? {} : { msPaused: fake.msPaused }),
    };
  },
  estimate(handle) {
    calls.push(['estimate', handle]);
    if (fake.estimateThrow !== undefined) {
      const e = new Error(`estimate: pnp:${fake.estimateThrow}:X`);
      e.code = fake.estimateThrow;
      throw e;
    }
    // pnp_estimate's answer for zswap/spend at k=15 on the auto context
    // (the 1 GiB total of the surface test's options): block n, the tier
    // holding the whole scratch, the CPU backend inside the native band.
    return {
      k: 15, threads: 4, backend: 0, regime: 0, route: 1, sealed: 1, fits: 1,
      totalBytes: 1 << 30, budgetBytes: 914 << 20, floorBytes: 88 << 20, tierBytes: 110 << 20,
      scratchEstimateBytes: 110 << 20, keyIndexBytes: 94 << 20, blockRows: 32768, blocksPerColumn: 1,
      volumes: 353, ioBytes: 1124 << 20, diskIoBytes: 0,
      wallMs: 1250, wallMsLo: 963, wallMsHi: 1663, sealedMs: 0,
      band: 0.33, bandLo: 0.77, bandHi: 1.33, ioBandwidthBytesPerS: 1e9, bandAssumed: 0,
    };
  },
  setProfile(mode, threads) {
    calls.push(['setProfile', mode, threads]);
    return fake.setProfileResult;
  },
  setArtefactDir(path) {
    calls.push(['setArtefactDir', path]);
    return fake.setArtefactDirResult;
  },
  trim() {
    calls.push(['trim']);
    return 0;
  },
  availableMemory() {
    calls.push(['availableMemory']);
    return 4 * 1024 * 1024 * 1024;
  },
  linkedAllocator() {
    calls.push(['linkedAllocator']);
    return 2;
  },
  forceCpuBackend() {
    calls.push(['forceCpuBackend']);
    return fake.forceCpuResult ?? 0;
  },
  configureGpu(mode, totalBytes, gpuMemoryBytes, threads) {
    calls.push(['configureGpu', mode, totalBytes, gpuMemoryBytes, threads]);
    if (fake.gpuReject !== undefined) return Promise.reject(rejection(fake.gpuReject, 'GPU_ERROR'));
    fake.gpuSelection = fake.gpuResult ?? { mode, backend: 0, reason: mode === 0 ? 0 : 2, totalBytes: totalBytes || 256 * 1048576, gpuMemoryBytes: 0, threads: threads || 4, probePoints: 0, cpuMs: 0, gpuMs: 0, cached: 0, gpuCalls: 0, cpuCalls: 0, recoveredCalls: 0 };
    return Promise.resolve(fake.gpuSelection);
  },
  gpuStatus() {
    calls.push(['gpuStatus']);
    if (fake.gpuReject !== undefined) throw { code: fake.gpuReject };
    return fake.gpuSelection ?? { mode: 0, backend: 0, reason: 0, totalBytes: 0, gpuMemoryBytes: 0, threads: 0, probePoints: 0, cpuMs: 0, gpuMs: 0, cached: 0, gpuCalls: 0, cpuCalls: 0, recoveredCalls: 0 };
  },
  progress(handle) {
    calls.push(['progress', handle]);
    if (fake.progressThrow !== undefined) {
      const e = new Error(`progress: pnp:${fake.progressThrow}:X`);
      e.code = fake.progressThrow;
      throw e;
    }
    return {
      phase: 4, phases: 14, bytesDone: 123 << 20, bytesPlanned: 316 << 20, blocksDone: 42, gpuBlocksDone: 0,
      msElapsed: 1500, msPaused: 0, state: 1, job: handle, phaseName: 'advice.done',
      // The transaction's counters (the C++ side always marshals them).
      proofsDone: fake.txPending ? 2 : 0, proofsTotal: fake.txPending ? 4 : 0,
    };
  },
  events(handle) {
    calls.push(['events', handle]);
    return fake.eventsResult ?? [
      { kind: 1, a: 1, b: 20 << 20, ms: 0 },
      { kind: 5, a: 0, b: 1, ms: 1 },
      { kind: 5, a: 4, b: 5, ms: 900 },
    ];
  },
  // ---- the transaction ----
  proveTx(config, txBase64, keysBase64) {
    calls.push(['proveTx', config, txBase64, keysBase64]);
    if (fake.proveTxReject !== undefined) {
      fake.txLastErrorText = `midnight/zswap/spend: ${fake.proveTxReject[1]}`;
      return Promise.reject(rejection(fake.proveTxReject[0], fake.proveTxReject[1]));
    }
    // The proven transaction: the unproven bytes with a "proof" appended
    // per key supplied plus four, so the test can see both directions.
    const tx = Buffer.from(txBase64, 'base64');
    const keys = keysBase64 ? Buffer.from(keysBase64, 'base64') : Buffer.alloc(4);
    const count = keys.readUInt32LE(0) + (config.keyFiles?.length ?? 0) / 5;
    const answer = Buffer.concat([tx, Buffer.alloc(16 * (4 + count), 0xab)]).toString('base64');
    if (fake.proveTxDelayMs === undefined) {
      return Promise.resolve(answer);
    }
    return new Promise((resolve, reject) => {
      const pending = { resolve, reject, timer: undefined };
      pending.timer = setTimeout(() => {
        fake.txPending = undefined;
        resolve(answer);
      }, fake.proveTxDelayMs);
      fake.txPending = pending;
    });
  },
  // The embedded fixture at a seed. The answer is deterministic in
  // (name, seed) — the "golden" property the real entry has — and rejects
  // UnsupportedSize (-1) for a name the library does not embed.
  proveFixtureTx(config, name, seed) {
    calls.push(['proveFixtureTx', config, name, seed]);
    if (!['shielded-transfer', 'fallible-transfer', 'claim-rewards', 'empty-offer', 'guaranteed-only'].includes(name)) {
      fake.txLastErrorText = `${name}: not an embedded fixture`;
      return Promise.reject(rejection(-1, 'PNP_ERR_UNSUPPORTED_SIZE'));
    }
    const bytes = Buffer.alloc(64);
    bytes.write(name, 0, 'utf8');
    bytes.writeUInt32LE(seed >>> 0, 60);
    return Promise.resolve(bytes.toString('base64'));
  },
  checkTx(config, txBase64, keysBase64) {
    calls.push(['checkTx', config, txBase64, keysBase64]);
    if (fake.checkTxReject !== undefined) {
      fake.txLastErrorText = `midnight/dapp/count: ${fake.checkTxReject[1]}`;
      return Promise.reject(rejection(fake.checkTxReject[0], fake.checkTxReject[1]));
    }
    const keys = keysBase64 ? Buffer.from(keysBase64, 'base64') : Buffer.alloc(4);
    const external = keys.readUInt32LE(0) + (config.keyFiles?.length ?? 0) / 5;
    return Promise.resolve({ proofs: 4 + external, kMax: 15, kMin: external ? 12 : 13, external, bytesIn: Buffer.from(txBase64, 'base64').length, checkMs: 20 });
  },
  estimateTx(config, txBase64, keysBase64) {
    calls.push(['estimateTx', config, txBase64, keysBase64]);
    if (fake.estimateTxReject !== undefined) {
      fake.txLastErrorText = `midnight/zswap/spend: ${fake.estimateTxReject[1]}`;
      return Promise.reject(rejection(fake.estimateTxReject[0], fake.estimateTxReject[1]));
    }
    // pnp_estimate_tx's answer for the shielded transfer under 1 GiB on 4
    // threads (the native band, all four at once).
    return Promise.resolve({
      proofs: 4, kMax: 15, threads: 4, backend: 0, totalBytes: 1 << 30, peakBytes: 290 << 20, concurrency: 4,
      ioBytes: 3315073024, diskIoBytes: 0, wallMs: 3051, wallMsLo: 2350, wallMsHi: 4058,
      bandLo: 0.77, bandHi: 1.33, bandAssumed: 0, fits: 1, scratchBytes: fake.estimateScratchBytes,
    });
  },
  txLastError() {
    calls.push(['txLastError']);
    return fake.txLastErrorText;
  },
  // ---- the artefact fetch ----
  fetchArtefacts(network, cacheDir, source) {
    calls.push(['fetchArtefacts', network, cacheDir, source]);
    // The deployed set's bytes and first key path of each manifest (generation 10 for ledger 9, 9 for ledger 8).
    const l9 = network === 'ledger-9';
    return fetchResult({ files: 12, bytes: l9 ? 29947618 : 29947382, ms: 42 }, l9 ? 'zswap/10/spend.prover' : 'zswap/9/spend.prover');
  },
  fetchSrs(network, k, cacheDir, source) {
    calls.push(['fetchSrs', network, k, cacheDir, source]);
    if (k < 10 || k > 25) {
      fake.artefactsLastErrorText = `bls_midnight_2p${k}: unpinned`;
      return Promise.reject(rejection(-12, 'PNP_ERR_FORMAT'));
    }
    return fetchResult({ files: 1, bytes: 4 + 2 * 2 ** k * 96 + 384, ms: 42 }, `bls_midnight_2p${k}`);
  },
  cancelFetch() {
    calls.push(['cancelFetch']);
    const pending = fake.fetchPending;
    if (pending) {
      clearTimeout(pending.timer);
      fake.fetchPending = undefined;
      fake.artefactsLastErrorText = `${pending.path}: cancelled after 1048576 bytes (resumable)`;
      pending.reject(rejection(-7, 'PNP_ERR_CANCELLED'));
    }
    return 0;
  },
  artefactsLastError() {
    calls.push(['artefactsLastError']);
    return fake.artefactsLastErrorText;
  },
  addListener(name) {
    calls.push(['addListener', name]);
    fake.listeners++;
  },
  removeListeners(count) {
    calls.push(['removeListeners', count]);
    fake.listeners -= count;
  },
};

/** `PartyNightProverDirs`: what the Kotlin / Objective-C module answers. Tests may null it out. */
export const dirs = {
  constants: { cacheDir: '/data/user/0/app/cache', filesDir: '/data/user/0/app/files' },
  registered: true,
};

const dirsModule = {
  getConstants() {
    calls.push(['dirs.getConstants']);
    return dirs.constants;
  },
};

export const TurboModuleRegistry = {
  get(name) {
    if (name === 'PartyNightProver') {
      return native;
    }
    if (name === 'PartyNightProverDirs') {
      return dirs.registered ? dirsModule : null;
    }
    return null;
  },
  getEnforcing(name) {
    if (name !== 'PartyNightProver') {
      throw new Error(`fake react-native: no module ${name}`);
    }
    return native;
  },
};
