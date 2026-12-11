import { manifestFor } from "@cardananium/prover-core/manifest";
import { keyFilePaths, nativeKeyManager, storedKeyFiles } from "./key-store.js";
import { isKeyFiles } from "@cardananium/prover-core/keys";
import type { KeyManager, KeyManagerApi, ProvingKeyFiles, RegisterKeyOptions } from "@cardananium/prover-core/keys";
export type { KeyManagerApi, ProvingKeyInfo, RegisterKeyOptions, KeyCacheStats, ProvingKeyFiles } from "@cardananium/prover-core/keys";
export { keyFilePath } from "./key-store.js";
/**
 * `@cardananium/prover-react-native`: the prover on a phone. It calls the `pnp.h` C ABI through one
 * TurboModule (`spec/NativePartyNightProver.ts`).
 *
 * ```ts
 * const ctx = await prepare({
 *   keyLocation: 'midnight/zswap/spend', k: 15,
 *   proverKeyPath: 'zswap/9/spend.prover', srsPath: 'bls_midnight_2p15',
 *   // artefactDir defaults to the app's files directory, scratchDir to
 *   // pnp-scratch under its cache directory (appDirs()); both overridable.
 *   // No budget: the context derives it from the device's memory (the default).
 *   threads: 4,
 * });
 * const proof = await ctx.prove(witnessBytes);   // fresh OS entropy, verified
 * const s = ctx.pagedStats();                    // s.route, s.scratchDiskRead, ...
 * const e = ctx.estimate();                      // e.wallMs with e.wallMsLo..e.wallMsHi, e.floorBytes, e.tierBytes
 * ctx.release();
 * ```
 *
 * Every context uses the paged prover.
 *
 * - The key is installed once, as a key index beside the `.prover` file.
 * - The SRS is read from its file, block by block.
 * - Each proof streams through a scratch store: a RAM tier first, and beneath it sealed (encrypted
 *   and authenticated) temporary files in `scratchDir`. The files are gone when the proof returns.
 *
 * With `residentBudgetBytes` omitted or 0 (the default), `prepare` takes the fastest path the
 * device allows:
 *
 * 1. It reads the memory of the device: `os_proc_available_memory` on iOS, `MemAvailable` or the
 *    cgroup limit on Android.
 * 2. It keeps a reserve back: 10 %, at least 32 MiB, or 20 % where the operating system kills on
 *    memory.
 * 3. It limits the rest to `memoryBytes` when the app sets one.
 * 4. It splits the result between the blocks of the paged prover and the RAM tier
 *    (`pnp_store::Budget::split`).
 *
 * When the RAM tier covers the scratch of the proof and the key index, the key index is held in
 * memory too and the proof does no disk I/O. `pagedStats().scratchDiskRead` and
 * `scratchDiskWritten` are then 0, and `route` is `1` (in-core, tiered). On a device short of
 * memory, the blocks get what they need first and the rest of the scratch goes to the sealed files.
 * That is the same proof with the same bytes, and `route` is `2` (paged).
 *
 * A non-zero `residentBudgetBytes` sets the resident budget (the budget of the blocks) directly.
 * The RAM tier is then what `memoryBytes`, or the device, leaves beyond the memory floor.
 *
 * `prepare` rejects with `ErrorCode.Budget` in two cases:
 *
 * - the device, or a budget, is below the memory floor that the block sizes imply;
 * - the scratch volume has no room for what the RAM tier does not hold.
 *
 * The journal in `scratchDir/pnp-context.journal` records which resource was missing, and the whole
 * derivation as a `budget` line.
 *
 * The resident prover (key and SRS decoded into memory) is kept for comparison only:
 * `residentProver: true`.
 *
 * Proofs use fresh entropy from the operating system on every call, and each proof is verified
 * against the supplied verifier key before its bytes are returned. There is no seed parameter,
 * because the randomness is secret and fresh. The deterministic conformance path is in
 * `pnp-ffi/tests`, not here.
 */
import { NativeEventEmitter } from 'react-native';
import Native, {
  EVENT_EVENT,
  FETCH_EVENT,
  PROGRESS_EVENT,
  type NativeContextInfo,
  type NativeEstimate,
  type NativeEvent,
  type NativeFetchProgress,
  type NativeFetchReport,
  type NativeGpuStatus,
  type NativePagedStats,
  type NativePrepareConfig,
  type NativeProgress,
  type NativeTxCheck,
  type NativeTxConfig,
  type NativeTxEstimate,
} from './spec/NativePartyNightProver.js';
import Dirs, { type AppDirs } from './spec/NativePartyNightProverDirs.js';
import { fromBase64, toBase64 } from './base64.js';
import { AppState, DeviceEventEmitter, Platform, type AppStateStatus, type NativeEventSubscription } from 'react-native';

export type { AppDirs, NativeContextInfo, NativeEstimate, NativeEvent, NativePagedStats, NativePrepareConfig, NativeProgress };
export type { NativeTxCheck, NativeTxConfig, NativeTxEstimate, NativeFetchProgress, NativeFetchReport };
export { fromBase64, toBase64 };

/** The subdirectory of the app's cache directory where a context keeps its scratch by default. */
export const SCRATCH_SUBDIR = 'pnp-scratch';

/**
 * The app's cache and files directories, from the platform module `PartyNightProverDirs` (Kotlin on
 * Android, Objective-C on iOS). Returns `undefined` in an app that registers only the prover
 * module. `prepare` then needs `artefactDir` and `scratchDir` given explicitly.
 */
export function appDirs(): AppDirs | undefined {
  return Dirs?.getConstants();
}

/** The `PNP_ERR_*` codes, with the numbers of `pnp.h`. */
export const ErrorCode = {
  Ok: 0,
  UnsupportedSize: -1,
  NullArg: -2,
  Panic: -3,
  Io: -4,
  Artefacts: -5,
  BackendTaken: -6,
  Cancelled: -7,
  Busy: -8,
  Handle: -9,
  Budget: -10,
  UnsupportedBackend: -11,
  Format: -12,
  Witness: -13,
  Random: -14,
  Buffer: -15,
  Verify: -16,
  /** `prove(witness, { deadlineMs })` ran out of time (`PNP_ERR_DEADLINE`). */
  Deadline: -17,
  /**
   * A transaction does not fit its scratch ceiling (`scratchLimitBytes`, `PNP_ERR_SCRATCH_LIMIT`).
   * Either it is refused before the first proof because it fits at no concurrency, or a proof
   * outgrew its share. This is not `Budget`, which is the error for a memory budget that is too
   * small.
   */
  ScratchLimit: -18,
} as const;
export type ErrorCodeName = keyof typeof ErrorCode;

const CODE_NAMES: Record<number, ErrorCodeName> = Object.fromEntries(
  Object.entries(ErrorCode).map(([name, code]) => [code, name as ErrorCodeName]),
) as Record<number, ErrorCodeName>;

/**
 * A `PNP_ERR_*` code returned by the native side, with its name (`codeName`). `detail` is the
 * native text of the failure when the call has one, and it is also at the end of the message. For a
 * fetch it gives the file, the source and the reason, as `fetchLastError()` returns them. It is
 * empty otherwise.
 */
export class ProverError extends Error {
  readonly code: number;
  readonly codeName: ErrorCodeName | 'Unknown';
  readonly detail: string;
  constructor(code: number, where: string, detail = '') {
    const name = CODE_NAMES[code] ?? 'Unknown';
    super(detail ? `${where}: ${name} (${code}): ${detail}` : `${where}: ${name} (${code})`);
    this.name = 'ProverError';
    this.code = code;
    this.codeName = name;
    this.detail = detail;
  }
}

/** `PNP_POWER_*` for `setProfile`. */
export const PowerMode = { Performance: 0, Balanced: 1, Efficient: 2 } as const;
export type PowerModeValue = (typeof PowerMode)[keyof typeof PowerMode];

export type GpuMode = boolean | 'auto';
export type GpuOptions = {
  /**
   * Default `'auto'`: an available GPU is kept only when the probe finds it exact and faster than
   * the CPU. `true` keeps an available, exact GPU even where the probe found it slower. `false`
   * keeps every proof on the CPU.
   */
  gpu?: GpuMode;
  /**
   * A limit on the GPU's buffers, in bytes. The native memory policy may lower it further. 0 means
   * automatic.
   */
  gpuMemoryBytes?: number;
};
export type GpuStatus = Omit<NativeGpuStatus, 'mode' | 'backend' | 'reason' | 'cached'> & {
  mode: GpuMode;
  backend: 'cpu' | 'metal' | 'vulkan';
  enabled: boolean;
  reason: 'disabled' | 'enabled' | 'not-compiled' | 'insufficient-memory' | 'initialization-failed' | 'cpu-faster' | 'gpu-refused' | 'incorrect-result' | 'runtime-fallback';
  cached: boolean;
};
const GPU_REASONS: GpuStatus['reason'][] = ['disabled', 'enabled', 'not-compiled', 'insufficient-memory', 'initialization-failed', 'cpu-faster', 'gpu-refused', 'incorrect-result', 'runtime-fallback'];
function gpuMode(value: GpuMode | undefined): number {
  if (value === undefined || value === 'auto') return 1;
  if (value === false) return 0;
  if (value === true) return 2;
  throw new RangeError('gpu must be false, true or auto');
}
function gpuBytes(value = 0): number {
  if (!Number.isSafeInteger(value) || value < 0) throw new RangeError('gpuMemoryBytes must be a non-negative safe integer');
  return value;
}
function gpuView(status: NativeGpuStatus): GpuStatus {
  const { mode, backend: backendCode, reason, cached, ...rest } = status;
  return { ...rest, mode: mode === 0 ? false : mode === 2 ? true : 'auto', backend: backendCode === 1 ? 'metal' : backendCode === 2 ? 'vulkan' : 'cpu', enabled: backendCode !== 0, reason: GPU_REASONS[reason] ?? 'initialization-failed', cached: cached !== 0 };
}
/** Sets the process-wide GPU mode for the low-level `prepare()`. The selection runs off the JS thread. */
export async function configureGpu(options: GpuOptions & { totalBytes?: number; threads?: number } = {}): Promise<GpuStatus> {
  const mode = gpuMode(options.gpu), bytes = gpuBytes(options.gpuMemoryBytes);
  const total = options.totalBytes ?? 0, threads = options.threads ?? 0;
  if (!Number.isSafeInteger(total) || total < 0 || !Number.isSafeInteger(threads) || threads < 0 || threads > 0xffffffff) throw new RangeError('invalid GPU memory budget or thread count');
  try { return gpuView(await Native.configureGpu(mode, total, bytes, threads)); }
  catch (e) { throw nativeError(e, 'configureGpu'); }
}
/** The current process-wide GPU selection and its counters. It fails with `Busy` while a proof runs. */
export function gpuStatus(): GpuStatus {
  try { return gpuView(Native.gpuStatus()); }
  catch (e) { throw nativeError(e, 'gpuStatus'); }
}

/** The proof capacity the C ABI fixes (`PNP_CONTEXT_PROOF_CAPACITY`). */
export const PROOF_CAPACITY = 1 << 20;

export type PrepareOptions = GpuOptions & {
  /** The key location the witness names, e.g. `midnight/zswap/spend`. */
  keyLocation: string;
  /** Expected `k`, 3..25. */
  k: number;
  /** The `.prover` file. Relative paths resolve against `artefactDir`. */
  proverKeyPath: string;
  /** The `bls_midnight_2p<k>` file. Relative paths resolve against `artefactDir`. */
  srsPath: string;
  /** The `.bzkir` file; defaults to `proverKeyPath` with the `.bzkir` extension. */
  irPath?: string;
  /** The `.verifier` file; defaults to `proverKeyPath` with the `.verifier` extension. */
  verifierKeyPath?: string;
  /**
   * The directory that holds the artefacts: the app's copy of the zk-params cache. Relative
   * artefact paths resolve against it, and the native measurement entry points are pointed at it
   * (`pnp_set_artefact_dir`). Default: the app's files directory, `appDirs().filesDir`
   * (`Context.filesDir` on Android, Application Support on iOS).
   */
  artefactDir?: string;
  /**
   * The directory where a context keeps the sealed scratch files of a proof and its journal.
   * Default: `pnp-scratch` under the app's cache directory, `appDirs().cacheDir`
   * (`Context.cacheDir` on Android, Caches on iOS). The native side creates it. Required with
   * `residentBudgetBytes` when the directories module is not registered.
   */
  scratchDir?: string;
  /**
   * The resident budget: the bytes the paged prover may keep in memory for its blocks. Omitted or 0
   * (the default): the context derives it from the memory of the device, which is the fastest path
   * (described in the comment at the top of `src/index.ts`). A number sets it directly.
   */
  residentBudgetBytes?: number;
  /**
   * The most scratch bytes that one proof may hold on disk. Default 0: the free space of the volume
   * is the only limit.
   */
  scratchBudgetBytes?: number;
  /**
   * The memory budget of the whole job (`memory_bytes`): what the app can really spend on this
   * proof. It is also the limit of the cooperative memory meter. Omitted or 0 (the default): the
   * limit is the memory reading of the device. A number limits both the automatic budget and the
   * meter. Required, and non-zero, with `residentProver`.
   */
  memoryBytes?: number;
  /**
   * Uses the resident prover, which is kept for comparison. It decodes the key and the SRS into
   * memory, and it is admitted against `2^k·16384 + 64 MiB`. The option sets
   * `PNP_CONTEXT_FLAG_RESIDENT_PROVER` in the flags word of the config. Default: off. The proof's
   * bytes are the same.
   */
  residentProver?: boolean;
  /** Threads the budget is derived for; default 0 = the runtime's profile. */
  threads?: number;
  /** Largest witness accepted; default 1 MiB, at most 16 MiB. */
  maxWitnessBytes?: number;
  /**
   * Subscribes to `AppState`: the proof in flight is paused (`pause()`) when the app goes to
   * `background`, and resumed (`resume()`) when it is `active` again. Default: `true`. `false`
   * installs no subscription.
   *
   * - On iOS, GPU work cannot be submitted from the background, and the system soon suspends a
   *   backgrounded app. On Android, a backgrounded app is throttled and can be frozen or killed.
   *   The proof therefore stops at its next checkpoint and goes on when the app is active again.
   * - A pause that the app made with `pause()` is not resumed by the hook.
   * - The subscription lasts as long as the context, and `release()` removes it.
   * - A pause does not shrink the process: the RAM tier and the blocks stay in memory. See "Pause
   *   and the background" in the package README.
   */
  pauseInBackground?: boolean;
  /**
   * Makes the context resumable (`PNP_CONTEXT_FLAG_RESUMABLE` in the flags word).
   *
   * - The scratch of its proof is a named, sealed set in `scratchDir`, with a checkpoint record at
   *   every phase boundary and sub-step.
   * - A `prove` that finds the record of a killed proof of the same key index and witness resumes
   *   from it, and the proof's bytes are identical.
   * - The session key that seals the set outlives the process only through the platform keystore.
   *   `prepare` reads it back from the `keys` store. When the store holds none, `prepare` stores
   *   the key that the context drew, before any proof. `release()` deletes it.
   * - `true` uses the default store: the iOS Keychain, with
   *   `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`.
   * - An object gives the store (`keys`: for Android, or for an app that wraps the key with its
   *   Keystore) and the name of the item (default `resume:<keyLocation>`).
   * - While the context is held, a second `prepare` of the same artefact and scratch directory
   *   fails with `Busy`.
   */
  resumable?: boolean | { keys?: SessionKeyStore; name?: string };
  /**
   * How the scratch of a proof is stored on disk.
   *
   * - Omitted or `'sealed'`: every scratch file, resumable set and checkpoint journal of the
   *   context is sealed (encrypted and authenticated) under a 32-byte key that exists only in
   *   memory. The key is fresh for each proof. A resumable context keeps its key in the keystore.
   * - `{ key }`: the app's 32-byte key. `prepare` passes it to the context
   *   (`pnp_context_set_session_key`) before any proof, and every proof seals under it. With
   *   `resumable` the keystore is not used: the app owns the key and must pass the same key to the
   *   next process.
   * - `'plain'` (`PNP_CONTEXT_FLAG_PLAIN_SCRATCH`): no cipher. The scratch holds the advice columns
   *   of the witness, the permutation and lookup polynomials and the quotient, which are the
   *   private inputs, transformed. They are in the clear in `scratchDir`, and anything that can
   *   read the directory can read them while the file exists. The file of a proof is unlinked when
   *   the proof ends. After a kill it stays until the next `prepare` sweeps it. Use `'plain'` only
   *   on a device whose storage the app already trusts to encrypt, or for a measurement.
   *
   * The proof's bytes are the same at every setting.
   */
  scratchSealing?: ScratchSealing;
};

/** `'sealed'` (the default), the app's own 32-byte key, or `'plain'`. */
export type ScratchSealing = 'sealed' | 'plain' | { key: Uint8Array };

/** `PNP_CONTEXT_FLAG_PLAIN_SCRATCH`: bit 2 of the config's flags word. */
export const FLAG_PLAIN_SCRATCH = 4;

/** The app's key out of a `scratchSealing`, checked; `undefined` when it names none. */
function sealingKey(sealing: ScratchSealing | undefined): Uint8Array | undefined {
  if (sealing === undefined || sealing === 'sealed' || sealing === 'plain') {
    return undefined;
  }
  if (!(sealing.key instanceof Uint8Array) || sealing.key.length !== 32) {
    throw new RangeError('scratchSealing.key must be 32 bytes');
  }
  return sealing.key;
}

/**
 * The store that keeps the 32-byte session key of a resumable context between processes: the
 * platform keystore. `keychainSessionKeys()` is the iOS Keychain, through the native module. An
 * Android app supplies a store over the Android Keystore, or over react-native-keychain.
 */
export interface SessionKeyStore {
  load(name: string): Promise<Uint8Array | null>;
  save(name: string, key: Uint8Array): Promise<void>;
  remove(name: string): Promise<void>;
}

/** `PNP_CONTEXT_FLAG_RESUMABLE`: bit 1 of the config's flags word. */
export const FLAG_RESUMABLE = 2;

/** The code that the native keystore returns on a platform it does not support (`PartyNightKeystore.h`). */
export const KEYSTORE_UNSUPPORTED = -100;

/**
 * The iOS Keychain as a `SessionKeyStore`, through the native module (`keychainGet`, `keychainSet`,
 * `keychainDelete`). The items belong to `service`. It throws `ProverError` with code
 * `KEYSTORE_UNSUPPORTED` (-100) on a platform that the native keystore does not support (Android):
 * pass your own store there.
 */
export function keychainSessionKeys(service = 'party-night-prover'): SessionKeyStore {
  const native = Native as unknown as {
    keychainGet?: (service: string, account: string) => string | null;
    keychainSet?: (service: string, account: string, valueBase64: string) => number;
    keychainDelete?: (service: string, account: string) => number;
  };
  const missing = () => new ProverError(KEYSTORE_UNSUPPORTED, 'keychain');
  return {
    async load(name) {
      if (!native.keychainGet) throw missing();
      const v = native.keychainGet(service, name);
      return v == null ? null : fromBase64(v);
    },
    async save(name, key) {
      if (!native.keychainSet) throw missing();
      if (key.length !== 32) throw new RangeError('a session key is 32 bytes');
      const rc = native.keychainSet(service, name, toBase64(key));
      if (rc !== 0) throw new ProverError(rc, 'keychainSet');
    },
    async remove(name) {
      if (!native.keychainDelete) throw missing();
      const rc = native.keychainDelete(service, name);
      if (rc !== 0) throw new ProverError(rc, 'keychainDelete');
    },
  };
}

function withExtension(path: string, ext: string): string {
  const slash = path.lastIndexOf('/');
  const dot = path.lastIndexOf('.');
  const stem = dot > slash ? path.slice(0, dot) : path;
  return `${stem}.${ext}`;
}

function resolve(path: string, dir: string | undefined): string {
  if (path.startsWith('/') || dir === undefined || dir === '') {
    return path;
  }
  return dir.endsWith('/') ? `${dir}${path}` : `${dir}/${path}`;
}

function check(rc: number, where: string): void {
  if (rc !== ErrorCode.Ok) {
    throw new ProverError(rc, where);
  }
}

/**
 * The directories that `options` resolves to: the ones given, else the app's (`dirs`, normally
 * `appDirs()`), else none. Exported for tests.
 */
export function effectiveDirs(options: PrepareOptions, dirs: AppDirs | undefined = appDirs()): { artefactDir?: string; scratchDir?: string } {
  return {
    artefactDir: options.artefactDir ?? dirs?.filesDir,
    scratchDir: options.scratchDir ?? (dirs ? resolve(SCRATCH_SUBDIR, dirs.cacheDir) : undefined),
  };
}

/** The `NativePrepareConfig` that `options` resolves to. Exported for tests. */
export function toNativeConfig(options: PrepareOptions, dirs: AppDirs | undefined = appDirs()): NativePrepareConfig {
  const budget = options.residentBudgetBytes ?? 0;
  if (budget < 0 || !Number.isSafeInteger(budget)) {
    throw new RangeError('residentBudgetBytes must be a non-negative safe integer');
  }
  const { artefactDir, scratchDir } = effectiveDirs(options, dirs);
  if (budget !== 0 && !scratchDir) {
    throw new RangeError('an explicit residentBudgetBytes needs scratchDir (the directories module is not registered, so there is no default)');
  }
  // 0 = the device's own reading (the auto context); the resident prover has
  // no reading to fall back on and needs the memory budget given explicitly.
  const memoryBytes = options.memoryBytes ?? 0;
  if (memoryBytes < 0 || !Number.isSafeInteger(memoryBytes)) {
    throw new RangeError('memoryBytes must be a non-negative safe integer');
  }
  const residentProver = options.residentProver === true;
  if (residentProver && memoryBytes === 0) {
    throw new RangeError('the resident prover (residentProver: true) needs memoryBytes');
  }
  // The key is checked here so a bad one is the caller's
  // RangeError before the native prepare; it is handed over after.
  sealingKey(options.scratchSealing);
  const plain = options.scratchSealing === 'plain' && !residentProver;
  const mode = gpuMode(options.gpu);
  const deviceBytes = gpuBytes(options.gpuMemoryBytes);
  const proverKeyPath = resolve(options.proverKeyPath, artefactDir);
  return {
    keyLocation: options.keyLocation,
    k: options.k,
    irPath: resolve(options.irPath ?? withExtension(options.proverKeyPath, 'bzkir'), artefactDir),
    proverKeyPath,
    verifierKeyPath: resolve(options.verifierKeyPath ?? withExtension(options.proverKeyPath, 'verifier'), artefactDir),
    srsPath: resolve(options.srsPath, artefactDir),
    memoryBytes,
    maxWitnessBytes: options.maxWitnessBytes ?? 1 << 20,
    // The scratch directory whenever the app has one: the auto context
    // scratches there (the process's temp directory when it is empty).
    scratchDir: residentProver ? '' : (scratchDir ?? ''),
    residentBudgetBytes: residentProver ? 0 : budget,
    scratchBudgetBytes: options.scratchBudgetBytes ?? 0,
    threads: options.threads ?? 0,
    flags: (residentProver ? FLAG_RESIDENT_PROVER : 0) | (options.resumable && !residentProver ? FLAG_RESUMABLE : 0) | (plain ? FLAG_PLAIN_SCRATCH : 0),
    ...(mode === 1 ? {} : { gpuMode: mode }),
    ...(deviceBytes === 0 ? {} : { gpuMemoryBytes: deviceBytes }),
  };
}

/** `PNP_CONTEXT_FLAG_RESIDENT_PROVER`: bit 0 of the config's flags word. */
export const FLAG_RESIDENT_PROVER = 1;

/** The options of `prove(witness, options)`. */
export type ProveOptions = {
  /** Aborts the proof: `cancel()` is called and the promise rejects with `Cancelled` (-7). */
  signal?: AbortSignal;
  /**
   * Milliseconds from the call after which the proof is cancelled and the promise rejects with
   * `Deadline` (-17). Omit it for no deadline.
   */
  deadlineMs?: number;
};

/** The `PNP_ROUTE_*` values that `pagedStats().route` carries. */
export const Route = {
  /** The paged prover, with the RAM tier covering the scratch: no disk I/O. */
  InCoreTiered: 1,
  /** The paged prover, with the scratch beyond the RAM tier in the sealed files. */
  Paged: 2,
  /** The resident prover, kept for comparison. */
  ResidentProver: 3,
} as const;

// -- progress and events ------------------

/**
 * The phase marks of the paged prover, in order (`pnp_accel::progress::PHASES`,
 * `PNP_PROGRESS_PHASES` = 14). `ProofProgress.phase` is an index into them.
 *
 * The two `advice.*` marks repeat once per advice phase of a multi-phase circuit. `phase` does not
 * decrease: it is the largest index reached. A `phase` event carries the mark as it was recorded.
 */
export const PHASE_NAMES = Object.freeze([
  'proof.start', 'advice.start', 'advice.synthesized', 'advice.fractions.done', 'advice.done',
  'lookups.permute.done', 'products.done', 'lookups.products.done', 'vanishing.done', 'cosets.done',
  'quotient.numerator.done', 'quotient.done', 'multi_open.start', 'proof.done',
] as const);
export type PhaseName = (typeof PHASE_NAMES)[number];

/** The values of `PnpProgress.state`. */
export const ProgressState = { Idle: 0, Running: 1, Paused: 2 } as const;

/** The `PNP_EVENT_*` values of `ProofEvent.kind`. */
export const EventKind = {
  /** `a` is the `Route` and `b` the cap of the RAM tier. Sent before the first mark. */
  Route: 1,
  /**
   * The first scratch byte reached the sealed files under the RAM tier. `a` is the bytes of that
   * write and `b` its offset.
   */
  TierSpilled: 2,
  /**
   * A GPU backend was selected and the GPU computed none of the MSMs of the proof. `a` is the
   * number of CPU calls. Sent when the proof returns.
   */
  GpuRefused: 3,
  /**
   * MSMs went to the CPU beside the GPU, or in place of it after a fault. `a` is the number of CPU
   * calls and `b` the number of GPU calls. Sent when the proof returns.
   */
  GpuFallback: 4,
  /** A phase mark. `a` is its index in `PHASE_NAMES` and `b` the number of marks so far. */
  Phase: 5,
  /** The proof paused at a checkpoint (`pause`). `a` is the phase. */
  Paused: 6,
  /** The proof resumed (`resume`). `a` is the phase and `b` the length of the pause in milliseconds. */
  Resumed: 7,
  /** The proof continued from the checkpoint in the journal after the process died. `a` is the phase. */
  ResumedFromPhase: 8,
  /**
   * A proof of the transaction completed. `a` is the proofs done and `b` the proofs in all. An
   * event with `(0, total)` comes before the first proof.
   */
  TxProof: 9,
} as const;
export type EventKindName = keyof typeof EventKind;
const EVENT_NAMES: Record<number, EventKindName> = Object.fromEntries(
  Object.entries(EventKind).map(([name, kind]) => [kind, name as EventKindName]),
) as Record<number, EventKindName>;

/**
 * The progress of the running (or last) proof (`PnpProgress`).
 *
 * - `bytesDone / bytesPlanned` is the fraction done. `bytesDone` is the bytes that the stores of
 *   the proof moved: the reads and writes of the scratch and the reads of the key index.
 *   `bytesPlanned` is the figure of the split's model for the same (`io_bytes` of `pnp-admit`, less
 *   the SRS bases).
 * - The fraction ends at 0.92 to 0.99 of the plan at block = n, and at 0.77 to 1.05 on a 1 MiB
 *   budget. It can therefore end below 1 or pass it.
 * - The fraction does not decrease, and it is the same for a given proof on every host.
 */
export type ProofProgress = NativeProgress & { phaseName: PhaseName | string };

/** One event of a proof (`PnpEvent`), with the name of its kind. */
export type ProofEvent = NativeEvent & { name: EventKindName | 'Unknown' };

function withName(e: NativeEvent): ProofEvent {
  return { ...e, name: EVENT_NAMES[e.kind] ?? 'Unknown' };
}

/**
 * The emitter behind `onProgress` / `onEvent`: the native module's device
 * events (`PartyNightProverProgress`, `PartyNightProverEvent`), emitted
 * through the CallInvoker from the C callback the module installed
 * (`pnp_set_progress_callback`, 100 ms between ticks, every event as it
 * happens). Made once, on first use — a host without the emitter (the
 * test's fake, an old runtime) gets subscriptions that never fire.
 */
let emitter: NativeEventEmitter | null | undefined;
function progressEmitter(): NativeEventEmitter | null {
  if (emitter === undefined) {
    try {
      emitter = new NativeEventEmitter(Native as unknown as ConstructorParameters<typeof NativeEventEmitter>[0]);
    } catch {
      emitter = null;
    }
  }
  return emitter;
}

/** `pauseInBackground`: omitted means `true`; anything but a boolean is a `TypeError`. */
function pauseInBackgroundOption(value: boolean | undefined): boolean {
  if (value !== undefined && typeof value !== 'boolean') {
    throw new TypeError('pauseInBackground must be a boolean');
  }
  return value ?? true;
}

/** The job that a `BackgroundPause` parks: the native calls of its owner. */
type PausableJob = {
  /** Whether a proof or a transaction of the owner is in flight. */
  active(): boolean;
  /** `pnp_pause` / `pnp_resume` for the owner's job: the native return code. */
  pause(): number;
  resume(): number;
};

/**
 * The `pauseInBackground` hook of `ProverContext` and `Prover`: one subscription to `AppState` and
 * the record of who paused the job.
 *
 * - `background` pauses the job in flight, unless the app paused it itself. A job that is not in
 *   flight is left alone, and `ErrorCode.Handle` from the runtime (nothing runs under the handle)
 *   is not an error: the app went to the background between two jobs.
 * - `active` resumes a job that the hook paused, and only that one. A pause that the app made with
 *   `pause()` stays until the app calls `resume()`.
 * - `inactive` (iOS: a call, the app switcher) is left alone. It is short, and the next transition
 *   is one of the two above.
 */
class BackgroundPause {
  private subscription: NativeEventSubscription | undefined;
  /** The app called `pause()`: the hook neither takes over this pause nor resumes it. */
  private byApp = false;
  /** The background hook paused the job, and the active hook may resume it. */
  private byHook = false;

  constructor(private readonly job: PausableJob, enabled: boolean) {
    if (enabled) {
      this.subscription = AppState.addEventListener('change', (state: AppStateStatus) => this.onChange(state));
    }
  }

  /** True while the `AppState` subscription is installed. */
  get installed(): boolean {
    return this.subscription !== undefined;
  }

  /** True while the app or the hook holds a pause. */
  get paused(): boolean {
    return this.byApp || this.byHook;
  }

  /** The app's `pause()` succeeded. A pause of the hook that it covers becomes the app's. */
  pausedByApp(): void {
    this.byApp = true;
    this.byHook = false;
  }

  /** The app's `resume()` succeeded. */
  resumedByApp(): void {
    this.byApp = false;
    this.byHook = false;
  }

  /** The last job ended. The runtime clears the pause at the end of every job, and so do we. */
  jobEnded(): void {
    this.byApp = false;
    this.byHook = false;
  }

  /** Removes the subscription, for `release()`. */
  remove(): void {
    this.subscription?.remove();
    this.subscription = undefined;
  }

  private onChange(state: AppStateStatus): void {
    if (this.subscription === undefined) {
      return;
    }
    if (state === 'background') {
      if (this.job.active() && !this.byApp) {
        if (this.job.pause() === ErrorCode.Ok) {
          this.byHook = true;
        }
      }
    } else if (state === 'active') {
      if (this.byHook) {
        const rc = this.job.resume();
        if (rc === ErrorCode.Ok || rc === ErrorCode.Handle) {
          this.byHook = false;
        }
      }
    }
  }
}

/**
 * A prepared context. The runtime holds one context at a time. Call `release()` when you are done
 * with it.
 */
export class ProverContext {
  readonly handle: number;
  private released = false;
  /** Proofs in flight on the native executor (queued or running). */
  private proving = 0;
  /** The `pauseInBackground` hook: the `AppState` subscription and who paused the proof. */
  private readonly background: BackgroundPause;

  /** The keystore and the item that hold the session key. `release()` deletes the item. */
  sessionKeys: { keys: SessionKeyStore; name: string } | undefined;

  /** @internal use `prepare` */
  constructor(handle: number, pauseInBackground: boolean) {
    this.handle = handle;
    this.background = new BackgroundPause(
      {
        active: () => this.proving > 0,
        pause: () => Native.pause(this.handle),
        resume: () => Native.resume(this.handle),
      },
      pauseInBackground,
    );
  }

  /**
   * Pauses the proof in flight at its next checkpoint, until `resume()` (`pnp_pause`).
   *
   * - The next checkpoint is one block later, and not inside a submitted MSM.
   * - The time paused is in `pagedStats().msPaused` and in `progress().msPaused` (`state` is 2
   *   while the proof is paused). `proveMs` leaves it out.
   * - A pause does not shrink the process.
   * - It throws a `ProverError` with code `Handle` when no proof runs. A second `pause()` does
   *   nothing.
   */
  pause(): void {
    this.live();
    check(Native.pause(this.handle), 'pause');
    this.background.pausedByApp();
  }

  /**
   * Resumes a paused proof (`pnp_resume`). It does nothing to a running proof, and it throws
   * `Handle` when no proof runs.
   */
  resume(): void {
    this.live();
    check(Native.resume(this.handle), 'resume');
    this.background.resumedByApp();
  }

  /** True between a `pause()` (or the background hook) and the matching `resume()`. */
  get paused(): boolean {
    return this.background.paused;
  }

  /**
   * The 32-byte session key under which every scratch of this context is sealed
   * (`pnp_context_session_key`).
   *
   * - When none was set, the key is drawn at the first call and kept for the life of the context.
   * - `prepare({resumable})` has already put it in the keystore. An app that keeps the key in
   *   another store reads it here.
   * - It throws `Handle` on a context of the resident prover, and `Format` on a context with plain
   *   scratch.
   */
  sessionKey(): Uint8Array {
    this.live();
    let b64: string;
    try {
      b64 = Native.sessionKey(this.handle);
    } catch (e) {
      throw nativeError(e, 'sessionKey');
    }
    return fromBase64(b64);
  }

  /**
   * Gives the context the app's key (`pnp_context_set_session_key`). Call it before the first
   * proof: every proof then seals its scratch under the key. It also puts the key from the keystore
   * back into a resumable context. It throws `Format` on a context with plain scratch.
   */
  setSessionKey(key: Uint8Array): void {
    this.live();
    if (key.length !== 32) {
      throw new RangeError('a session key is 32 bytes');
    }
    check(Native.setSessionKey(this.handle, toBase64(key)), 'setSessionKey');
  }

  /**
   * Whether the record of a killed proof, sealed under the session key, waits in the scratch
   * directory (`pnp_context_has_checkpoint`).
   */
  hasCheckpoint(): boolean {
    this.live();
    const rc = Native.hasCheckpoint(this.handle);
    if (rc < 0) {
      throw new ProverError(rc, 'hasCheckpoint');
    }
    return rc === 1;
  }

  /** True while the `pauseInBackground` hook is installed. */
  get pauseInBackground(): boolean {
    return this.background.installed;
  }

  /**
   * Makes one proof of a tagged `ProofPreimage`, with fresh entropy from the operating system. The
   * proof is verified before it is returned. It runs on the native executor.
   *
   * The promise rejects with a `ProverError`:
   *
   * - `Witness` for a preimage that the circuit cannot satisfy;
   * - `Budget` for a preimage over `maxWitnessBytes`;
   * - `Cancelled` after `cancel()`;
   * - `Busy` while another job runs.
   *
   * `options`:
   *
   * - `signal` aborts the proof: the abort calls `cancel()` and the promise rejects with
   *   `Cancelled` (-7). A signal that is already aborted rejects before the module is called.
   * - `deadlineMs` stops the proof from a clock. That many milliseconds after this call, the same
   *   `cancel()` is made and the promise rejects with `Deadline` (-17), so the app can tell "the
   *   user stopped it" from "it ran out of time". `0` fires at once. Omit it for no deadline.
   * - Both are cooperative: the proof stops at its next checkpoint, which is one block or the GPU
   *   submission in flight. That bounds the time a cancel takes.
   * - A cancel that arrives while the native job is not yet active, because it is queued behind
   *   another job, is retried until the promise settles. Neither a cancel nor a deadline can be
   *   lost.
   */
  async prove(witness: Uint8Array, options: ProveOptions = {}): Promise<Uint8Array> {
    this.live();
    if (witness.length === 0) {
      throw new ProverError(ErrorCode.Budget, 'prove');
    }
    const { signal, deadlineMs } = options;
    if (deadlineMs !== undefined && !(Number.isFinite(deadlineMs) && deadlineMs >= 0)) {
      throw new RangeError('deadlineMs must be a non-negative number');
    }
    if (signal?.aborted) {
      throw new ProverError(ErrorCode.Cancelled, 'prove');
    }
    let fired: 'abort' | 'deadline' | undefined;
    let settled = false;
    let retry: ReturnType<typeof setTimeout> | undefined;
    const stop = (why: 'abort' | 'deadline'): void => {
      if (fired !== undefined) {
        return;
      }
      fired = why;
      const tick = (): void => {
        if (settled) {
          return;
        }
        let rc: number;
        try {
          rc = Native.cancel(this.handle);
        } catch {
          rc = ErrorCode.Handle;
        }
        // Not active yet (queued behind another job): try again shortly.
        if (rc !== ErrorCode.Ok) {
          retry = setTimeout(tick, 10);
        }
      };
      tick();
    };
    const onAbort = (): void => stop('abort');
    signal?.addEventListener('abort', onAbort, { once: true });
    const timer = deadlineMs !== undefined ? setTimeout(() => stop('deadline'), deadlineMs) : undefined;
    let proof: string;
    this.proving += 1;
    try {
      proof = await Native.prove(this.handle, toBase64(witness));
    } catch (e) {
      const err = nativeError(e, 'prove');
      if (err.code === ErrorCode.Cancelled && fired === 'deadline') {
        throw new ProverError(ErrorCode.Deadline, 'prove');
      }
      throw err;
    } finally {
      settled = true;
      if (timer !== undefined) {
        clearTimeout(timer);
      }
      if (retry !== undefined) {
        clearTimeout(retry);
      }
      signal?.removeEventListener('abort', onAbort);
      this.proving -= 1;
      if (this.proving === 0) {
        this.background.jobEnded();
      }
    }
    return fromBase64(proof);
  }

  /**
   * Cancels the proof in flight. It can be called from any thread. It is cooperative: the proof
   * stops at its next checkpoint.
   */
  cancel(): void {
    this.live();
    check(Native.cancel(this.handle), 'cancel');
  }

  /** `PnpContextInfo`. */
  info(): NativeContextInfo {
    this.live();
    try {
      return Native.info(this.handle);
    } catch (e) {
      throw nativeError(e, 'info');
    }
  }

  /**
   * The `PnpPagedStats` of the context. For a context of the resident prover every field but
   * `proofs` is zero.
   */
  pagedStats(): NativePagedStats {
    this.live();
    try {
      return Native.pagedStats(this.handle);
    } catch (e) {
      throw nativeError(e, 'pagedStats');
    }
  }

  /**
   * The snapshot of the running proof, or of the last proof once it is over (`pnp_progress`). It
   * can be called from any thread, and it does not take the runtime lock, which a proof holds for
   * its whole duration. It throws `Handle` while the proof of another context runs.
   */
  progress(): ProofProgress {
    this.live();
    try {
      return Native.progress(this.handle) as ProofProgress;
    } catch (e) {
      throw nativeError(e, 'progress');
    }
  }

  /**
   * Drains the events of the proof, oldest first, each with the name of its kind (`pnp_events`).
   * The last 64 unread events are kept, and older ones are dropped.
   */
  events(): ProofEvent[] {
    this.live();
    try {
      return Native.events(this.handle).map(withName);
    } catch (e) {
      throw nativeError(e, 'events');
    }
  }

  /**
   * Subscribes to the progress of the proofs of this context, in place of polling. `cb(progress)`
   * runs on the JS thread at every phase boundary, and in between no more often than every 100 ms
   * (the interval of the native callback). `progress.event` is set when an event caused the call.
   * Returns the function that unsubscribes.
   */
  onProgress(cb: (progress: ProofProgress & { event?: ProofEvent }) => void): () => void {
    const em = progressEmitter();
    if (!em) {
      return () => {};
    }
    const sub = em.addListener(PROGRESS_EVENT, (raw: unknown) => {
      const p = raw as NativeProgress & { event?: NativeEvent };
      if (p.job !== this.handle && p.job !== 0) {
        return;
      }
      cb({ ...(p as ProofProgress), event: p.event ? withName(p.event) : undefined });
    });
    return () => sub.remove();
  }

  /**
   * Subscribes to every event of the proofs of this context. `cb` runs on the JS thread as each
   * event happens. Returns the function that unsubscribes.
   */
  onEvent(cb: (event: ProofEvent) => void): () => void {
    const em = progressEmitter();
    if (!em) {
      return () => {};
    }
    const sub = em.addListener(EVENT_EVENT, (raw: unknown) => cb(withName(raw as NativeEvent)));
    return () => sub.remove();
  }

  /**
   * The estimate (`PnpEstimate`) of the proof that this context would run: what it will hold in
   * memory, how much I/O it will do and how long it will take.
   *
   * - `budgetBytes` and `tierBytes` are the split that `prepare` made.
   * - `floorBytes`, `volumes`, `ioBytes` and `diskIoBytes` are the figures of the model at that
   *   split, with `route`.
   * - `wallMs` is the time for the selected backend, CPU or GPU. `wallMsLo..wallMsHi` is
   *   `wallMs · [bandLo, bandHi]`: the least and the largest ratio of measured time to modelled
   *   time, over every time measured on this class of host.
   * - Natively the band is `[0.81, 1.35]` on the CPU and `[0.89, 1.48]` on the GPU, at the block
   *   sizes the model was fitted at. Below 2^17 rows `regime` is 1 and the band is wider.
   * - The time assumes the scratch rate of the calibration (`ioBandwidthBytesPerS`): 1 GB/s of
   *   phone flash, which is an assumption.
   * - A context of the resident prover returns zeros, with `route` `Route.ResidentProver`.
   */
  estimate(): NativeEstimate {
    this.live();
    try {
      return Native.estimate(this.handle);
    } catch (e) {
      throw nativeError(e, 'estimate');
    }
  }

  /** Frees the context. The handle is invalid afterwards. Calling it again does nothing. */
  release(): void {
    if (this.released) {
      return;
    }
    this.released = true;
    // The AppState hook goes with the context.
    this.background.remove();
    const rc = Native.release(this.handle);
    if (rc !== ErrorCode.Ok && rc !== ErrorCode.Handle) {
      throw new ProverError(rc, 'release');
    }
    // The set is gone with the context; so is the key — a
    // deletion the keystore refuses is logged, not thrown (the context is
    // already released).
    const sk = this.sessionKeys;
    this.sessionKeys = undefined;
    if (sk) {
      void sk.keys.remove(sk.name).catch((e) => console.warn(`party-night: session key not removed: ${e}`));
    }
  }

  private live(): void {
    if (this.released) {
      throw new ProverError(ErrorCode.Handle, 'context released');
    }
  }
}

/**
 * Loads the application's artefacts into a context.
 *
 * The first `prepare` of an artefact installs its key index, and the call waits on the native
 * executor for that. Later calls reopen the key index.
 *
 * It rejects with a `ProverError`:
 *
 * - `Budget` when the budget or the scratch volume is too small;
 * - `Format` for artefacts that do not agree with each other;
 * - `Busy` while a context or a fixture is held.
 */
export async function prepare(options: PrepareOptions): Promise<ProverContext> {
  const dirs = appDirs();
  const config = toNativeConfig(options, dirs);
  const { artefactDir } = effectiveDirs(options, dirs);
  if (artefactDir) {
    check(Native.setArtefactDir(artefactDir), 'setArtefactDir');
  }
  let handle: number;
  try {
    handle = await Native.prepare(config);
  } catch (e) {
    throw nativeError(e, 'prepare');
  }
  const ctx = new ProverContext(handle, pauseInBackgroundOption(options.pauseInBackground));
  // The app's own key into the context before any proof. With
  // `resumable` the app owns the key across processes too, so the
  // keystore is not consulted.
  const ownKey = sealingKey(options.scratchSealing);
  if (ownKey && !options.residentProver) {
    try {
      ctx.setSessionKey(ownKey);
    } catch (e) {
      ctx.release();
      throw e;
    }
  }
  // The session key from the keystore into the context, or the
  // context's fresh one into the keystore — before any proof, so a kill
  // during the first one is resumable too.
  if (options.resumable && !options.residentProver && !ownKey) {
    const opt = typeof options.resumable === 'object' ? options.resumable : {};
    const keys = opt.keys ?? keychainSessionKeys();
    const name = opt.name ?? `resume:${options.keyLocation}`;
    try {
      const kept = await keys.load(name);
      if (kept) {
        ctx.setSessionKey(kept);
      } else {
        await keys.save(name, ctx.sessionKey());
      }
    } catch (e) {
      ctx.release();
      throw e;
    }
    ctx.sessionKeys = { keys, name };
  }
  return ctx;
}

/**
 * Sets the power mode and the thread limit for every job (`pnp_set_profile`). Returns the number of
 * workers in effect.
 */
export function setProfile(mode: PowerModeValue, threads = 0): number {
  const rc = Native.setProfile(mode, threads);
  if (rc <= 0) {
    throw new ProverError(rc, 'setProfile');
  }
  return rc;
}

/**
 * Releases the held context or fixture, and the GPU's scratch memory (`pnp_trim`). It works only
 * while the runtime is idle.
 */
export function trim(): void {
  check(Native.trim(), 'trim');
}

/**
 * The thresholds of the Android platform signals that this package acts on.
 *
 * The Kotlin module `PartyNightProverDirs` relays the signals as device events
 * (`android/.../PartyNightProverDirsModule.kt`). The package acts on them as an iOS app acts on
 * `didReceiveMemoryWarning` and `thermalStateDidChange`:
 *
 * - `PartyNightProverMemory` `{level}` (`ComponentCallbacks2.onTrimMemory`). At
 *   `TRIM_MEMORY_RUNNING_LOW` (10) and worse, the package calls `pnp_trim`, which releases the idle
 *   context or fixture and the GPU's scratch memory. While a proof is in flight, `pnp_trim` returns
 *   `Busy` and the proof keeps running. The memory budget it was admitted under already kept the
 *   reserve back, and cancelling the user's transaction is the app's decision, not the prover's.
 * - `PartyNightProverThermal` `{status}` (`PowerManager.THERMAL_STATUS_*`, API 29+). `SEVERE` (3)
 *   and worse move the profile to `Efficient` (half the workers, `pnp_set_profile`). `MODERATE` (2)
 *   and below restore `Balanced`. The profile can change only while the runtime is idle (`Busy`
 *   under a job). A change that arrives during a proof is therefore retried every 2 s, until it
 *   takes effect or the status moves again. The next proof then runs on the new pool. An app that
 *   sets a profile itself calls `setProfile` after `uninstallAndroidHooks()`.
 *
 * The hooks are installed once, at import, on Android. On other platforms `installAndroidHooks`
 * does nothing, and in an app without the Kotlin module no signal arrives. `uninstallAndroidHooks`
 * removes both subscriptions.
 */
export const TRIM_MEMORY_RUNNING_LOW = 10;
export const THERMAL_STATUS_MODERATE = 2;
export const THERMAL_STATUS_SEVERE = 3;

let androidHooks: { memory: { remove(): void }; thermal: { remove(): void }; retry?: ReturnType<typeof setTimeout> } | undefined;
/** The profile the thermal status asks for; `pendingProfile` while a job answers BUSY. */
let thermalProfile: PowerModeValue = PowerMode.Balanced;

function applyThermalProfile(): void {
  if (!androidHooks) return;
  if (androidHooks.retry !== undefined) {
    clearTimeout(androidHooks.retry);
    androidHooks.retry = undefined;
  }
  let rc: number;
  try {
    rc = Native.setProfile(thermalProfile, 0);
  } catch {
    return;
  }
  if (rc === ErrorCode.Busy) {
    androidHooks.retry = setTimeout(applyThermalProfile, 2000);
  }
}

export function installAndroidHooks(): void {
  if (androidHooks || Platform.OS !== 'android') return;
  const memory = DeviceEventEmitter.addListener('PartyNightProverMemory', (raw: unknown) => {
    const level = typeof raw === 'object' && raw !== null ? Number((raw as { level?: unknown }).level) : NaN;
    if (!(level >= TRIM_MEMORY_RUNNING_LOW)) return;
    try {
      Native.trim(); // BUSY under a job: left alone.
    } catch {
      // A native side without the entry.
    }
  });
  const thermal = DeviceEventEmitter.addListener('PartyNightProverThermal', (raw: unknown) => {
    const status = typeof raw === 'object' && raw !== null ? Number((raw as { status?: unknown }).status) : NaN;
    if (Number.isNaN(status)) return;
    const wanted: PowerModeValue = status >= THERMAL_STATUS_SEVERE ? PowerMode.Efficient : status <= THERMAL_STATUS_MODERATE ? PowerMode.Balanced : thermalProfile;
    if (wanted === thermalProfile && androidHooks?.retry === undefined) return;
    thermalProfile = wanted;
    applyThermalProfile();
  });
  androidHooks = { memory, thermal };
}

export function uninstallAndroidHooks(): void {
  if (!androidHooks) return;
  androidHooks.memory.remove();
  androidHooks.thermal.remove();
  if (androidHooks.retry !== undefined) clearTimeout(androidHooks.retry);
  androidHooks = undefined;
}

installAndroidHooks();

/** The bytes that the process may still allocate, or 0 where unknown (`pnp_available_memory`). */
export function availableMemory(): number {
  return Native.availableMemory();
}

/**
 * Reads the `PNP_ERR_*` code from an error of the native module. Returns `undefined` when the error
 * carries none.
 *
 * - The synchronous getters throw an `Error` with a numeric `code`.
 * - A rejected promise can carry only a message, because the `Error` of React Native's C++ bridging
 *   is a string. The module therefore formats the message as `pnp:<code>:<PNP_ERR_NAME>`.
 *
 * Exported for the test.
 */
export function nativeErrorCode(e: unknown): number | undefined {
  if (typeof e === 'object' && e !== null && 'code' in e) {
    const code = Number((e as { code: unknown }).code);
    if (Number.isInteger(code)) {
      return code;
    }
  }
  const message = typeof e === 'object' && e !== null && 'message' in e ? String((e as { message: unknown }).message) : typeof e === 'string' ? e : '';
  const m = /(?:^|[^A-Za-z0-9_])pnp:(-?\d+):/.exec(message);
  return m ? Number(m[1]) : undefined;
}

function nativeError(e: unknown, where: string): ProverError {
  if (e instanceof ProverError) {
    return e;
  }
  const code = nativeErrorCode(e);
  if (code !== undefined) {
    return new ProverError(code, where);
  }
  return new ProverError(ErrorCode.Panic, `${where}: ${String(e)}`);
}

// -- the transaction (the prover as a wallet sees it) -----------------------

/** The directory under the app's files directory that holds the artefact cache by default. */
export const ARTEFACTS_SUBDIR = 'zk-params';

/**
 * `PNP_TX_PROOF_SLACK`: the bytes that the native side adds to the length of the unproven
 * transaction to size the output buffer.
 */
export const TX_PROOF_SLACK = 1 << 20;

/**
 * A dApp's key material for one location, as bytes. It is the connector's zkConfig and the ledger's
 * `ProvingKeyMaterial`.
 */
export type ProvingKeyMaterial = {
  proverKey: Uint8Array;
  verifierKey: Uint8Array;
  irSource: Uint8Array;
};

/**
 * A dApp's key for one location, in one of two forms:
 *
 * - bytes (`ProvingKeyMaterial`);
 * - three files on the device (`ProvingKeyFiles`: absolute paths or `file://` URIs).
 *
 * Files are read natively, in place: the `.prover` is streamed into its key index and does not pass
 * through JavaScript. Use files for any key over `MAX_INLINE_KEY_BYTES`.
 */
export type ProvingKeySource = ProvingKeyMaterial | ProvingKeyFiles;

/**
 * The most key material that one call, or one `keys.register`, takes as `Uint8Array`s: 64 MiB. A
 * ZKIR 3 key of about `k = 16` is 57 MB.
 *
 * Bytes cross the bridge as base64. The key, its base64 text and the native copy are then all in
 * memory at once, about four times the size of the key. A larger key is therefore refused with a
 * `RangeError` before anything is encoded. Give such a key as files (`ProvingKeyFiles`): paths
 * cross the bridge at any key size.
 */
export const MAX_INLINE_KEY_BYTES = 64 * 1048576;

/**
 * The options of `Prover.create(options)`.
 *
 * `network` selects the artefact manifest and the transaction format:
 *
 * - `'ledger-9'` (the default), with the bucket layout `zswap/10/*`, `dust/10/*`,
 *   `bls_midnight_2p<k>`;
 * - `'testnet-02'` for ledger 8 (legacy, for local networks), with `zswap/9/*`, `dust/9/*`.
 *
 * `cacheDir` is where those files are kept on the device. Default: `zk-params` under the app's
 * files directory.
 *
 * `create` fetches the files with the native fetcher: it runs `pnp_artefacts_fetch` on the executor
 * of the module.
 *
 * - It fetches the deployed set of the network from `source` into `cacheDir`: the keys of the three
 *   proving locations and the SRS of their `k`. That is twelve files and 29.9 MB, for either
 *   network.
 * - Every file is verified against the SHA-256 pinned in the manifest before it gets its final
 *   name.
 * - After an interrupted transfer, a `.part` file is resumed with `Range`.
 * - A wrong file under its final name is refused with `ErrorCode.Artefacts`, and `fetchLastError()`
 *   gives its path. It is not fetched again silently.
 * - For a cache that is already verified, nothing is sent over the network: the twelve files are
 *   hashed, which takes tens of milliseconds. `create` therefore works offline once the set is
 *   there.
 * - An incomplete cache with no network rejects with `Io` and keeps what arrived.
 *
 * Other options:
 *
 * - `source` is a base URL with the layout of the bucket under it (an app's CDN, a LAN mirror), or
 *   a directory laid out like the bucket (a bundle the app ships). Omit it for the bucket of the
 *   network.
 * - `onFetchProgress` receives every report: per file, and the running total of the set, which is
 *   enough for one progress bar.
 * - `signal` cancels the transfer at its next chunk (`Cancelled`). The `.part` file is kept.
 * - `fetch: false` skips the native fetch, for a cache the app manages itself. A function is the
 *   app's fetcher, `fetch(dir, network, source)`, and it runs in place of the native one.
 *
 * A missing key is refused at `checkTransaction` and `proveTransaction` with `ErrorCode.Artefacts`,
 * and `lastError()` gives its location.
 */
export type ProverCreateOptions = {
  /** `'ledger-9'` (the default) or `'testnet-02'` (ledger 8, legacy, for local networks). */
  network?: string;
  /**
   * Where the artefacts come from: a base URL, or a directory laid out like the bucket. Omit it for
   * the bucket of the network.
   */
  source?: string;
  /** The artefact cache on the device; default `<filesDir>/zk-params`. */
  cacheDir?: string;
  /** The directory of the scratch and the journal. Default: `pnp-scratch` under the app's cache directory. */
  scratchDir?: string;
  /**
   * The memory budget of the whole transaction, in bytes. 0 (the default): the memory reading of
   * the device alone sets it.
   */
  totalBytes?: number;
  /** The size of the thread pool. 0 (the default): the profile of the runtime. */
  threads?: number;
  /**
   * Default `'auto'`: an available GPU is kept only when the probe finds it exact and faster than
   * the CPU. `false` keeps every proof on the CPU. `true` keeps an available, exact GPU even where
   * the probe found it slower.
   */
  gpu?: GpuMode;
  gpuMemoryBytes?: number;
  /**
   * How the scratch of the proofs is stored on disk, for every transaction of this prover. The
   * values are those of `scratchSealing` in `prepare`.
   *
   * - Omitted or `'sealed'`: sealed (encrypted and authenticated) under a fresh key per proof, kept
   *   only in memory.
   * - `{ key }`: every scratch and resumable set is sealed under the app's 32-byte key
   *   (`PnpTxConfig.scratch_key`).
   * - `'plain'`: no cipher (`PNP_TX_FLAG_PLAIN_SCRATCH`). The rows derived from the witness are in
   *   the clear in `scratchDir` while the files exist.
   *
   * The proven bytes are the same at every setting.
   */
  scratchSealing?: ScratchSealing;
  /**
   * The scratch ceiling: the most scratch that the proofs of a transaction may hold on the device
   * at once, in bytes.
   *
   * - It counts the files in `scratchDir`, sealed as they are written. It does not count the RAM
   *   tier, the key index or the artefacts.
   * - It is the default for every transaction of this prover. `proveTransaction` and
   *   `estimateTransaction` can each override it. 0 or absent means no scratch ceiling.
   * - The plan predicts what each proof puts on the device and compares it with an equal share of
   *   the scratch ceiling. A transaction that fits at no concurrency rejects with `ScratchLimit` (-18)
   *   before the first proof, with nothing written.
   * - A proof that outgrows its share rejects with the same code, and its scratch file is unlinked.
   * - `estimateTransaction` reports the prediction as `scratchBytes`.
   * - It is the app's limit, not a check of free space: a full volume is `Io`.
   */
  scratchLimitBytes?: number;
  /**
   * Subscribes to `AppState`: the transaction in flight is paused at its next checkpoint when the
   * app goes to `background`, and resumed when the app is `active` again. Default: `true`. `false`
   * installs no subscription, and then the app calls `pause()` and `resume()` itself.
   *
   * - On iOS, GPU work cannot be submitted from the background, and the system soon suspends a
   *   backgrounded app. On Android, a backgrounded app is throttled and can be frozen or killed.
   *   The transaction therefore stops and waits instead of running on in the background.
   * - A call with no transaction in flight is not an error: the hook does nothing.
   * - A pause that the app made with `pause()` is not resumed by the hook.
   * - `deadlineMs` keeps running while the transaction is paused. A transaction that waits in the
   *   background past its deadline fails with `Deadline`.
   * - A pause does not shrink the process: the RAM tier and the blocks stay in memory. See "Pause
   *   and the background" in the package README.
   * - `release()` removes the subscription.
   */
  pauseInBackground?: boolean;
  /**
   * `false`: no fetch (a cache the app fills itself). A function: the app's
   * own fetcher, run instead of the native one. Omitted: the native fetch
   * (`pnp_artefacts_fetch`), verified against the manifest.
   */
  fetch?: false | ((dir: string, network: string, source: string | undefined) => Promise<void>);
  /** Every report of the native fetch: the file in flight and the set's running total. */
  onFetchProgress?: (progress: FetchProgress) => void;
  /** Aborts the native fetch at its next chunk (`Cancelled`, -7). The `.part` file is kept for a resume. */
  signal?: AbortSignal;
};

/** One report of the native fetch (`PnpArtefactsProgress`). */
export type FetchProgress = NativeFetchProgress;
/**
 * What the native fetch reports when it is done: `files`, `bytes` and `ms`. `Prover.fetched` is
 * `undefined` when no native fetch ran.
 */
export type FetchReport = NativeFetchReport;

/** `PNP_TX_FLAG_PLAIN_SCRATCH`: bit 0 of `PnpTxConfig.flags`. */
export const TX_FLAG_PLAIN_SCRATCH = 1;

/** A scratch ceiling: a non-negative safe integer of bytes (0 = none). */
function scratchLimit(bytes: number): number {
  if (!(Number.isSafeInteger(bytes) && bytes >= 0)) {
    throw new RangeError('scratchLimitBytes must be a non-negative safe integer');
  }
  return bytes;
}

/** The options of `proveTransaction(bytes, options)`. */
export type TxOptions = {
  /**
   * The dApp's keys, by location, as bytes or as files (`ProvingKeySource`). The key of a built-in
   * location comes from the cache. A call takes at most `MAX_INLINE_KEY_BYTES` of keys as bytes.
   */
  keys?: Record<string, ProvingKeySource>;
  /**
   * Registered keys (`keys.register`), by id. They are read natively from their stored files and do
   * not pass through JavaScript.
   */
  keyIds?: string[];
  /** Aborts the call: `cancel(0)` is made and the promise rejects with `Cancelled` (-7). */
  signal?: AbortSignal;
  /**
   * Milliseconds after which the native watchdog stops the transaction. The promise rejects with
   * `Deadline` (-17).
   */
  deadlineMs?: number;
  /**
   * The scratch ceiling of this call, with the rules of `ProverCreateOptions.scratchLimitBytes`.
   * Absent means the value of the prover, and 0 means none. A transaction that does not fit rejects
   * with `ScratchLimit` (-18).
   */
  scratchLimitBytes?: number;
  /**
   * Receives the snapshot of the running proof with `proofs: {done, total}`, at every `TxProof`
   * event and every progress tick.
   */
  onProgress?: (progress: TxProgress) => void;
  /** Receives every event, `TxProof` (kind 9) included. */
  onEvent?: (event: ProofEvent) => void;
};

/** What `onProgress` receives: the snapshot of the proof and the proof count of the transaction. */
export type TxProgress = ProofProgress & { proofs: { done: number; total: number | null } };

/** One transaction call's subscriptions and its cancel retry (`Prover.txChannels`). */
type TxChannels = { settled: boolean; retry: ReturnType<typeof setTimeout> | undefined; settle(): void };

/** What `checkTransaction` returns: `PnpTxCheck`. */
export type TxCheck = NativeTxCheck;
/** What `estimateTransaction` returns: `PnpTxEstimate`. */
export type TxEstimate = NativeTxEstimate;

/**
 * Divides the keys of a call into the two forms that the native side takes. Exported for tests.
 *
 * - `bytes`: the keys given as bytes, to be framed into the keys blob (`frameTxKeys`). Together
 *   they may be at most `MAX_INLINE_KEY_BYTES`.
 * - `keyFiles`: the keys given as files, in the form of `NativeTxConfig.keyFiles`. Each key is five
 *   strings: its location, the paths of the IR, the proving key and the verifier key (`file://`
 *   URIs are made paths), then `'0'`. With `'0'` the key index and the digest record go under
 *   `scratchDir`, not beside the app's file.
 *
 * A location whose parts mix bytes and paths throws a `TypeError`.
 */
export function splitTxKeys(keys: Record<string, ProvingKeySource> = {}): { bytes: Record<string, ProvingKeyMaterial>; keyFiles: string[] } {
  const bytes: Record<string, ProvingKeyMaterial> = {};
  const keyFiles: string[] = [];
  let inline = 0;
  let largest: [string, number] = ['', 0];
  for (const [location, m] of Object.entries(keys)) {
    if (location.length === 0) {
      throw new TypeError('an empty key location');
    }
    if (isKeyFiles(m)) {
      const f = keyFilePaths(m, `keys[${location}]`);
      keyFiles.push(location, f.irSource, f.proverKey, f.verifierKey, KEY_FILE_IN_SCRATCH);
      continue;
    }
    const parts = [m?.proverKey, m?.verifierKey, m?.irSource];
    if (!parts.every(v => v instanceof Uint8Array)) {
      throw new TypeError(`keys[${location}]: every part a Uint8Array, or every part a path (ProvingKeyFiles)`);
    }
    const n = m.proverKey.length + m.verifierKey.length + m.irSource.length;
    inline += n;
    if (n > largest[1]) largest = [location, n];
    bytes[location] = m;
  }
  if (inline > MAX_INLINE_KEY_BYTES) {
    throw new RangeError(`keys: ${(inline / 1048576).toFixed(1)} MiB of key material as bytes is over the ${MAX_INLINE_KEY_BYTES / 1048576} MiB that crosses to the native side as base64; give ${largest[0]} as files (paths or file:// URIs), which are read in place`);
  }
  return { bytes, keyFiles };
}

/** `NativeTxConfig.keyFiles`' fifth string: the key's index under `scratchDir` (an app's file) or beside it (`PNP_TX_KEY_FILE_BESIDE`: the key store's, which removes them together). */
const KEY_FILE_IN_SCRATCH = '0';
const KEY_FILE_BESIDE = '1';

/** `config` with the call's keys given as files, when it has any (`NativeTxConfig.keyFiles`). */
function withKeyFiles(config: NativeTxConfig, keyFiles: string[]): NativeTxConfig {
  return keyFiles.length ? { ...config, keyFiles } : config;
}

/**
 * Builds the keys blob that `pnp_prove_tx` takes (`pnp.h`). The loader's `frameTxKeys` builds the
 * same bytes. The blob is little-endian: `u32 count`, then for each key `u32 len + location`,
 * `u32 len + irSource`, `u32 len + proverKey`, `u32 len + verifierKey`. Exported for tests.
 */
export function frameTxKeys(keys: Record<string, ProvingKeyMaterial> = {}): Uint8Array {
  const entries = Object.entries(keys);
  const enc = new TextEncoder();
  const parts: Uint8Array[] = [];
  let total = 4;
  for (const [location, m] of entries) {
    const loc = enc.encode(location);
    if (loc.length === 0) {
      throw new TypeError('an empty key location');
    }
    for (const [name, v] of [['irSource', m.irSource], ['proverKey', m.proverKey], ['verifierKey', m.verifierKey]] as const) {
      if (!(v instanceof Uint8Array) || v.length === 0) {
        throw new TypeError(`keys[${location}].${name} must be a non-empty Uint8Array`);
      }
    }
    parts.push(loc, m.irSource, m.proverKey, m.verifierKey);
    total += 16 + loc.length + m.irSource.length + m.proverKey.length + m.verifierKey.length;
  }
  const out = new Uint8Array(total);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, entries.length, true);
  let at = 4;
  for (const p of parts) {
    dv.setUint32(at, p.length, true);
    out.set(p, at + 4);
    at += 4 + p.length;
  }
  return out;
}

/**
 * The options of `fetchArtefacts(options)`: the native fetch that `Prover.create` runs, called
 * separately.
 */
export type FetchArtefactsOptions = {
  /** `'ledger-9'` (the default) or `'testnet-02'` (ledger 8, legacy, for local networks). */
  network?: string;
  /** The artefact cache on the device. Required in an app without the directories module. */
  cacheDir?: string;
  /** A base URL, or a directory laid out like the bucket. Omit it for the bucket of the network. */
  source?: string;
  onProgress?: (progress: FetchProgress) => void;
  /** Aborts at the next chunk (`Cancelled`). The `.part` file is kept for a resume. */
  signal?: AbortSignal;
};

/**
 * Fetches the deployed set of the network into `cacheDir` and verifies it. It runs
 * `pnp_artefacts_fetch` on the executor of the module, by the rules described at
 * `ProverCreateOptions`. Resolves with the report.
 *
 * It rejects with a `ProverError`:
 *
 * - `Artefacts` for a file the source does not have, or for a file that does not match its pinned
 *   SHA-256 (the error names the file);
 * - `Io` for a transport or filesystem failure (the `.part` file is kept);
 * - `Format` for an unknown network;
 * - `Cancelled` when `signal` aborts.
 */
export async function fetchArtefacts(options: FetchArtefactsOptions = {}): Promise<FetchReport> {
  return fetchVerified(undefined, options, 'fetchArtefacts');
}

/** The options for fetching the SRS of a contract circuit. The SRS is pinned in the manifest. */
export type FetchSrsOptions = FetchArtefactsOptions;

/**
 * Fetches `bls_midnight_2p<k>` with the native fetcher, which verifies the file and resumes an
 * interrupted transfer.
 */
export async function fetchSrs(k: number, options: FetchSrsOptions = {}): Promise<FetchReport> {
  if (!Number.isInteger(k) || k < 0 || k > 0xffffffff) {
    throw new RangeError('SRS k must be an unsigned 32-bit integer');
  }
  return fetchVerified(k, options, 'fetchSrs');
}

// Native fetch progress/cancellation addresses the active transfer, so callers
// in different cache directories share this turn as well as their cache lock.
let nativeFetchTurn: Promise<void> = Promise.resolve();

async function fetchVerified(k: number | undefined, options: FetchArtefactsOptions, context: string): Promise<FetchReport> {
  const network = options.network ?? 'ledger-9';
  const dirs = appDirs();
  const cacheDir = options.cacheDir ?? (dirs ? resolve(ARTEFACTS_SUBDIR, dirs.filesDir) : undefined);
  if (cacheDir === undefined) {
    throw new RangeError(`cacheDir is needed for ${context} (no app directories on this host)`);
  }
  const { signal, onProgress } = options;
  if (signal?.aborted) {
    throw new ProverError(ErrorCode.Cancelled, context);
  }
  const previous = nativeFetchTurn;
  let release = (): void => {};
  nativeFetchTurn = new Promise<void>(resolve => { release = resolve; });
  await previous;
  try {
    return await nativeKeyManager(cacheDir, network, () => {}).exclusive(async () => {
      if (signal?.aborted) throw new ProverError(ErrorCode.Cancelled, context);
      let subscription: { remove(): void } | undefined;
      if (onProgress) {
        const em = progressEmitter();
        subscription = em?.addListener(FETCH_EVENT, (raw: unknown) => onProgress(raw as FetchProgress));
      }
      const stop = (): void => {
        try {
          Native.cancelFetch();
        } catch {
          // A native side without the entry: the promise runs to its end.
        }
      };
      signal?.addEventListener('abort', stop, { once: true });
      try {
        return k === undefined
          ? await Native.fetchArtefacts(network, cacheDir, options.source ?? '')
          : await Native.fetchSrs(network, k, cacheDir, options.source ?? '');
      } catch (e) {
        const error = nativeError(e, context);
        if (nativeErrorCode(e) === undefined) throw error;
        // The reason with it (a refused certificate, a missing file, a
        // mismatch by name): the fetches take turns, so the native text is
        // this one's.
        let detail = '';
        try {
          detail = Native.artefactsLastError();
        } catch {
          // A native side without the entry: the code alone.
        }
        throw detail ? new ProverError(error.code, context, detail) : error;
      } finally {
        signal?.removeEventListener('abort', stop);
        subscription?.remove();
      }
    });
  } finally {
    release();
  }
}

/**
 * The transaction prover for a wallet: it takes an unproven transaction and returns a proven one,
 * as Midnight's proof server does, but inside the process of the app.
 *
 * - Every proof runs on the native executor, through `pnp_prove_tx`.
 * - The transaction is walked by the `Transaction::prove` of the deployed ledger.
 * - The result is the proven, unsealed transaction (`tagged_serialize`). Sealing the binding is the
 *   wallet's step.
 * - `cancel()`, `pause()`, `resume()` and `progress()` act on the transaction in flight: the active
 *   job of the runtime, handle 0.
 * - By default the transaction in flight is paused when the app goes to the background and resumed
 *   when the app is active again (`pauseInBackground`).
 */
export class Prover {
  readonly keys: KeyManagerApi;
  private readonly keyManager: KeyManager;
  readonly network: string;
  readonly ledgerVersion: 8 | 9;
  readonly cacheDir: string | undefined;
  readonly scratchDir: string | undefined;
  readonly totalBytes: number;
  readonly threads: number;
  readonly gpu: GpuMode;
  readonly gpuMemoryBytes: number;
  /** The scratch sealing that the config of every call carries. */
  readonly scratchSealing: ScratchSealing;
  /** The scratch ceiling that the config of every call carries, unless the call gives one. 0 means none. */
  readonly scratchLimitBytes: number;
  private readonly source: string | undefined;
  /** True when `AppState` pauses the transaction in flight in the background (`pauseInBackground`). */
  readonly pauseInBackground: boolean;
  private readonly background: BackgroundPause;
  private released = false;
  /** Transactions in flight on the native executor. */
  private proving = 0;

  /** @internal use `create` */
  constructor(options: ProverCreateOptions, dirs: AppDirs | undefined = appDirs()) {
    this.network = options.network ?? 'ledger-9';
    this.source = options.source;
    this.ledgerVersion = manifestFor(this.network).ledger === '9' ? 9 : 8;
    this.cacheDir = options.cacheDir ?? (dirs ? resolve(ARTEFACTS_SUBDIR, dirs.filesDir) : undefined);
    this.scratchDir = options.scratchDir ?? (dirs ? resolve(SCRATCH_SUBDIR, dirs.cacheDir) : undefined);
    const total = options.totalBytes ?? 0;
    const threads = options.threads ?? 0;
    if (!(Number.isSafeInteger(total) && total >= 0) || !(Number.isSafeInteger(threads) && threads >= 0)) {
      throw new RangeError('totalBytes and threads must be non-negative safe integers');
    }
    this.totalBytes = total;
    this.threads = threads;
    gpuMode(options.gpu);
    this.gpu = options.gpu ?? 'auto';
    this.gpuMemoryBytes = gpuBytes(options.gpuMemoryBytes);
    sealingKey(options.scratchSealing);
    this.scratchSealing = options.scratchSealing ?? 'sealed';
    this.scratchLimitBytes = scratchLimit(options.scratchLimitBytes ?? 0);
    this.pauseInBackground = pauseInBackgroundOption(options.pauseInBackground);
    this.keyManager = nativeKeyManager(this.cacheDir, this.network, () => this.live());
    const manager = this.keyManager;
    // `register` with bytes is capped as a call's keys are (they cross as base64);
    // files cross as paths and are imported natively (`KeyStorage.importFiles`).
    this.keys = {
      register: (o: RegisterKeyOptions) => {
        const m = o?.material as Partial<ProvingKeyMaterial> | undefined;
        if (m && !isKeyFiles(m)) {
          const n = [m.proverKey, m.verifierKey, m.irSource].reduce((sum, v) => sum + (v instanceof Uint8Array ? v.length : 0), 0);
          if (n > MAX_INLINE_KEY_BYTES) {
            return Promise.reject(new RangeError(`pnp keys: ${(n / 1048576).toFixed(1)} MiB of key material as bytes is over the ${MAX_INLINE_KEY_BYTES / 1048576} MiB that crosses to the native side as base64; register it from files (paths or file:// URIs)`));
          }
        }
        return manager.register(o);
      },
      list: () => manager.list(),
      get: (id) => manager.get(id),
      remove: (id, options) => manager.remove(id, options),
      clear: (options) => manager.clear(options),
      pin: (id, pinned) => manager.pin(id, pinned),
      setQuota: (bytes) => manager.setQuota(bytes),
      prune: (options) => manager.prune(options),
      stats: () => manager.stats(),
    };
    // Last, so that a constructor that throws leaves no subscription behind.
    this.background = new BackgroundPause(
      { active: () => this.proving > 0, pause: () => Native.pause(0), resume: () => Native.resume(0) },
      this.pauseInBackground,
    );
  }

  /** What the native fetch reported; `undefined` when `fetch` was `false` or the app's own. */
  fetched: FetchReport | undefined;

  /**
   * Creates a prover. It resolves the directories, fetches the artefacts of the network into the
   * cache (with the native fetcher, or with the app's `fetch`), points the native side at the cache
   * and configures the GPU (`configureGpu`).
   */
  static async create(options: ProverCreateOptions = {}): Promise<Prover> {
    const prover = new Prover(options);
    try {
      if (options.fetch !== false) {
        if (prover.cacheDir === undefined) {
          throw new RangeError('cacheDir is needed for fetch (no app directories on this host)');
        }
        if (typeof options.fetch === 'function') {
          await options.fetch(prover.cacheDir, prover.network, options.source);
        } else {
          prover.fetched = await fetchArtefacts({
            network: prover.network,
            cacheDir: prover.cacheDir,
            source: options.source,
            onProgress: options.onFetchProgress,
            signal: options.signal,
          });
        }
      }
      if (prover.cacheDir !== undefined) {
        check(Native.setArtefactDir(prover.cacheDir), 'setArtefactDir');
      }
      if (options.signal?.aborted) throw new ProverError(ErrorCode.Cancelled, 'create');
      await configureGpu({ gpu: prover.gpu, gpuMemoryBytes: prover.gpuMemoryBytes, totalBytes: prover.totalBytes, threads: prover.threads });
    } catch (e) {
      // A prover that was not made is not held: its AppState hook goes with it.
      prover.release();
      throw e;
    }
    return prover;
  }

  /**
   * The text of the last failure of the native fetch: the file, the source and the reason. It
   * contains nothing private.
   */
  fetchLastError(): string {
    return Native.artefactsLastError();
  }

  /**
   * Fetches the SRS of a contract circuit into the cache of this prover, verified against the pins
   * of its network.
   */
  async fetchSrs(k: number, options: Omit<FetchSrsOptions, 'network' | 'cacheDir'> = {}): Promise<FetchReport> {
    this.live();
    return fetchSrs(k, { ...options, network: this.network, cacheDir: this.cacheDir, source: options.source ?? this.source });
  }

  /**
   * The `NativeTxConfig` that every call sends. Public for tests. `scratchLimitBytes` is the
   * scratch ceiling of the call. When it is omitted, the scratch ceiling of the prover applies.
   */
  nativeConfig(deadlineMs = 0, scratchLimitBytes?: number): NativeTxConfig {
    const key = sealingKey(this.scratchSealing);
    const config: NativeTxConfig = {
      threads: this.threads,
      memoryBytes: this.totalBytes,
      deadlineMs,
      artefactDir: this.cacheDir ?? '',
      scratchDir: this.scratchDir ?? '',
      flags: this.scratchSealing === 'plain' ? TX_FLAG_PLAIN_SCRATCH : 0,
    };
    if (key) {
      config.scratchKeyBase64 = toBase64(key);
    }
    // Always named, so neither epoch rests on the native side's default.
    config.ledgerVersion = this.ledgerVersion;
    const scratchCeiling = scratchLimitBytes === undefined ? this.scratchLimitBytes : scratchLimit(scratchLimitBytes);
    if (scratchCeiling !== 0) config.scratchLimitBytes = scratchCeiling;
    // Omitted means auto to native. Keep the retained config shape stable.
    if (this.gpu !== 'auto') config.gpuMode = gpuMode(this.gpu);
    if (this.gpuMemoryBytes !== 0) config.gpuMemoryBytes = this.gpuMemoryBytes;
    return config;
  }

  /** The GPU selection in effect and the fallback counters. The whole process shares them. */
  gpuStatus(): GpuStatus { this.live(); return gpuStatus(); }

  private live(): void {
    if (this.released) {
      throw new ProverError(ErrorCode.Handle, 'prover');
    }
  }

  /**
   * Proves `tx`, the bytes of the unproven transaction as the wallet serialises it, and resolves
   * with the proven transaction.
   *
   * - `keys` carries the dApp's key material for the locations that the cache does not hold.
   * - `signal` aborts the call at the next checkpoint, which is between the proofs (`Cancelled`,
   *   -7).
   * - `deadlineMs` starts the native watchdog (`Deadline`, -17).
   * - `onProgress` and `onEvent` subscribe for this call only.
   * - Every call uses fresh entropy from the operating system. Two calls on the same bytes give two
   *   different proven transactions, and both are accepted.
   */
  async proveTransaction(tx: Uint8Array, options: TxOptions = {}): Promise<Uint8Array> {
    this.live();
    this.needsScratch(options.keys);
    this.proving += 1;
    try { return await this.withNativeKeys(options.keyIds, options.keys, (keysBase64, keyFiles) => this.proveTransactionWithKeys(tx, options, keysBase64, keyFiles)); }
    finally { this.endTransaction(); }
  }

  /** One transaction less in flight. The runtime clears a pause at the end of its job, and so does the hook. */
  private endTransaction(): void {
    this.proving -= 1;
    if (this.proving === 0) {
      this.background.jobEnded();
    }
  }

  /**
   * The call's own keys checked before the key manager's turn (a mixed or
   * oversized material is the caller's TypeError / RangeError, at once),
   * and a key given as files refused without a `scratchDir`: its index
   * and digest record are kept there, never beside the app's file.
   */
  private needsScratch(keys: Record<string, ProvingKeySource> | undefined): void {
    const { keyFiles } = splitTxKeys(keys);
    if (keyFiles.length && !this.scratchDir) {
      throw new RangeError('a key given as files needs scratchDir: its key index and digest record are kept there, never beside the app\'s file (the directories module is not registered, so there is no default)');
    }
  }

  /**
   * `run` in the key manager's turn (`withKeys`, the namespace lock held
   * until it settles) with the call's keys as the native side takes them:
   * `keyIds`' registered keys by the paths of their stored files (read in
   * place, never through JavaScript), the call's own `keys` framed as bytes
   * or listed as files (`splitTxKeys`).
   */
  private withNativeKeys<T>(keyIds: string[] | undefined, keys: Record<string, ProvingKeySource> | undefined, run: (keysBase64: string, keyFiles: string[]) => Promise<T>): Promise<T> {
    return this.keyManager.withKeys(keyIds, keys as Record<string, ProvingKeyMaterial> | undefined, async (all, stored) => {
      const { bytes, keyFiles } = splitTxKeys(all as Record<string, ProvingKeySource>);
      for (const [location, file] of Object.entries(stored)) {
        const f = await storedKeyFiles(this.cacheDir, file);
        // The key store's directory is the host's: the index stays with the key and goes when it is removed.
        keyFiles.push(location, f.irSource, f.proverKey, f.verifierKey, KEY_FILE_BESIDE);
      }
      return run(toBase64(frameTxKeys(bytes)), keyFiles);
    }, { byFile: () => true });
  }

  private async proveTransactionWithKeys(tx: Uint8Array, options: TxOptions, keysBase64: string, keyFiles: string[]): Promise<Uint8Array> {
    this.live();
    if (!(tx instanceof Uint8Array) || tx.length === 0) {
      throw new ProverError(ErrorCode.Format, 'proveTransaction');
    }
    const { signal, deadlineMs, onProgress, onEvent } = options;
    if (deadlineMs !== undefined && !(Number.isFinite(deadlineMs) && deadlineMs >= 0)) {
      throw new RangeError('deadlineMs must be a non-negative number');
    }
    if (signal?.aborted) {
      throw new ProverError(ErrorCode.Cancelled, 'proveTransaction');
    }
    // Built (and the scratch ceiling checked) before the native side is touched.
    const config = withKeyFiles(this.nativeConfig(deadlineMs ?? 0, options.scratchLimitBytes), keyFiles);
    const channels = this.txChannels(onProgress, onEvent);
    const stop = this.txAbort(channels);
    signal?.addEventListener('abort', stop, { once: true });
    let proven: string;
    try {
      proven = await Native.proveTx(config, toBase64(tx), keysBase64);
    } catch (e) {
      throw nativeError(e, 'proveTransaction');
    } finally {
      channels.settle();
      signal?.removeEventListener('abort', stop);
    }
    return fromBase64(proven);
  }

  /**
   * The progress and event subscriptions of one transaction call
   * (`proveTransaction`, the testing entry's `proveFixture`): `TxProof` events carry the
   * count, every progress tick of job 0 the snapshot; `settle()` removes
   * them and stops a pending cancel retry.
   */
  private txChannels(onProgress: TxOptions['onProgress'], onEvent: TxOptions['onEvent']): TxChannels {
    const proofs: { done: number; total: number | null } = { done: 0, total: null };
    const unsubscribe: Array<() => void> = [];
    const em = onProgress || onEvent ? progressEmitter() : null;
    if (em) {
      const onEv = (raw: unknown): void => {
        const e = withName(raw as NativeEvent);
        if (e.kind === EventKind.TxProof) {
          proofs.done = e.a;
          proofs.total = e.b;
          if (onProgress) {
            let snap: ProofProgress | undefined;
            try {
              snap = Native.progress(0) as ProofProgress;
            } catch {
              snap = undefined;
            }
            onProgress({ ...(snap ?? ({} as ProofProgress)), proofs: { ...proofs } });
          }
        }
        onEvent?.(e);
      };
      const s1 = em.addListener(EVENT_EVENT, onEv);
      unsubscribe.push(() => s1.remove());
      if (onProgress) {
        const s2 = em.addListener(PROGRESS_EVENT, (raw: unknown) => {
          const p = raw as NativeProgress & { event?: NativeEvent };
          if (p.job !== 0) {
            return;
          }
          if (p.proofsTotal !== undefined && p.proofsTotal > 0) {
            proofs.done = p.proofsDone ?? proofs.done;
            proofs.total = p.proofsTotal;
          }
          onProgress({ ...(p as ProofProgress), proofs: { ...proofs } });
        });
        unsubscribe.push(() => s2.remove());
      }
    }
    const ch: TxChannels = {
      settled: false,
      retry: undefined,
      settle: () => {
        ch.settled = true;
        if (ch.retry !== undefined) {
          clearTimeout(ch.retry);
        }
        for (const u of unsubscribe) {
          u();
        }
      },
    };
    return ch;
  }

  /** The `abort` listener of one transaction call: `cancel(0)` until it is taken or the call settles. */
  private txAbort(ch: TxChannels): () => void {
    let fired = false;
    return (): void => {
      if (fired) {
        return;
      }
      fired = true;
      const tick = (): void => {
        if (ch.settled) {
          return;
        }
        let rc: number;
        try {
          rc = Native.cancel(0);
        } catch {
          rc = ErrorCode.Handle;
        }
        if (rc !== ErrorCode.Ok) {
          ch.retry = setTimeout(tick, 10);
        }
      };
      tick();
    };
  }

  /**
   * `proveFixture` of `@cardananium/prover-react-native/testing`, which is
   * its only caller: one of the transaction fixtures a test build of the
   * native library embeds, proved at `seed` through `pnp_fixture_prove_tx`.
   * The same config, channels and errors as `proveTransaction`. It is not
   * part of the typed surface of the package's main entry.
   */
  private async runFixture(name: string, seed: number, options: Pick<TxOptions, 'signal' | 'deadlineMs' | 'onProgress' | 'onEvent'>): Promise<Uint8Array> {
    this.live();
    if (typeof name !== 'string' || name.length === 0) {
      throw new ProverError(ErrorCode.Format, 'proveFixture');
    }
    if (!(Number.isSafeInteger(seed) && seed >= 0)) {
      throw new RangeError('seed must be a non-negative safe integer');
    }
    const { signal, deadlineMs, onProgress, onEvent } = options;
    if (deadlineMs !== undefined && !(Number.isFinite(deadlineMs) && deadlineMs >= 0)) {
      throw new RangeError('deadlineMs must be a non-negative number');
    }
    if (signal?.aborted) {
      throw new ProverError(ErrorCode.Cancelled, 'proveFixture');
    }
    const channels = this.txChannels(onProgress, onEvent);
    const stop = this.txAbort(channels);
    signal?.addEventListener('abort', stop, { once: true });
    let proven: string;
    this.proving += 1;
    try {
      proven = await this.keyManager.withKeys(undefined, undefined, () => Native.proveFixtureTx(this.nativeConfig(deadlineMs ?? 0), name, seed));
    } catch (e) {
      throw nativeError(e, 'proveFixture');
    } finally {
      channels.settle();
      signal?.removeEventListener('abort', stop);
      this.endTransaction();
    }
    return fromBase64(proven);
  }

  /**
   * Walks the transaction without proving it. Every proof preimage goes through the witness check
   * of its circuit, and the proofs are counted.
   */
  async checkTransaction(tx: Uint8Array, options: { keys?: Record<string, ProvingKeySource>; keyIds?: string[] } = {}): Promise<TxCheck> {
    this.live();
    if (!(tx instanceof Uint8Array) || tx.length === 0) {
      throw new ProverError(ErrorCode.Format, 'checkTransaction');
    }
    this.needsScratch(options.keys);
    try {
      return await this.withNativeKeys(options.keyIds, options.keys, (keysBase64, keyFiles) => Native.checkTx(withKeyFiles(this.nativeConfig(), keyFiles), toBase64(tx), keysBase64));
    } catch (e) {
      throw nativeError(e, 'checkTransaction');
    }
  }

  /**
   * Estimates the transaction: the sum of the estimates of its proofs under the memory budget, with
   * a band around the time (`PnpTxEstimate`).
   */
  async estimateTransaction(tx: Uint8Array, options: { keys?: Record<string, ProvingKeySource>; keyIds?: string[]; scratchLimitBytes?: number } = {}): Promise<TxEstimate> {
    this.live();
    if (!(tx instanceof Uint8Array) || tx.length === 0) {
      throw new ProverError(ErrorCode.Format, 'estimateTransaction');
    }
    this.needsScratch(options.keys);
    const config = this.nativeConfig(0, options.scratchLimitBytes);
    try {
      return await this.withNativeKeys(options.keyIds, options.keys, (keysBase64, keyFiles) => Native.estimateTx(withKeyFiles(config, keyFiles), toBase64(tx), keysBase64));
    } catch (e) {
      throw nativeError(e, 'estimateTransaction');
    }
  }

  /**
   * Cancels the transaction in flight, every proof of it. It can be called from any thread. It is
   * cooperative: the proofs stop at their next checkpoint.
   */
  cancel(): void {
    this.live();
    check(Native.cancel(0), 'cancel');
  }

  /**
   * Pauses the transaction in flight at its next checkpoint. `resume()` continues it. A pause of the
   * app stays until the app resumes it: the `pauseInBackground` hook does not resume it when the
   * app is active again. It throws a `ProverError` with code `Handle` when no transaction runs.
   */
  pause(): void {
    this.live();
    check(Native.pause(0), 'pause');
    this.background.pausedByApp();
  }

  /** Continues the transaction that `pause()` (or the `pauseInBackground` hook) parked. */
  resume(): void {
    this.live();
    check(Native.resume(0), 'resume');
    this.background.resumedByApp();
  }

  /**
   * The snapshot of the running (or last) proof, with the `proofsDone` and `proofsTotal` of the
   * transaction.
   */
  progress(): ProofProgress {
    this.live();
    try {
      return Native.progress(0) as ProofProgress;
    } catch (e) {
      throw nativeError(e, 'progress');
    }
  }

  /** The text of the last transaction failure: a location and a reason. It never contains a witness. */
  lastError(): string {
    return Native.txLastError();
  }

  /** Whether a transaction is in flight on the native executor. */
  get busy(): boolean {
    return this.proving > 0;
  }

  /**
   * Releases the prover: the object refuses further calls, and its `AppState` hook
   * (`pauseInBackground`) is removed. The native runtime holds nothing per prover. Calling it again
   * does nothing.
   */
  release(): void {
    this.released = true;
    this.background.remove();
  }
}
