// The typed façade of `@cardananium/prover-core` (PLAN P1): every export of the
// loader (`src/pnp-loader.mjs`, the reviewed file, byte for byte — reached
// here as `@cardananium/prover-core/loader`, the package's own `exports` entry
// whose `types` is the JSDoc-derived `dist/pnp-loader.d.mts`), with the ones
// the JSDoc cannot type precisely — an options object destructured with a
// `= {}` default derives as an empty object; a parameter without a JSDoc
// type as `any` — narrowed to the hand-written contracts of `paged.ts` and
// `tx.ts`. The runtime entry of the package is the loader itself
// (`exports["."].default = ./src/pnp-loader.mjs`); this file exists for its
// declaration (`exports["."].types = ./dist/index.d.ts`), and `dist/index.js`
// is the same surface for a host that prefers the façade. An explicit export
// below shadows the `export *` member of the same name, which is how the
// narrowing works.
import * as loader from "@cardananium/prover-core/loader";
import type {
  AutoBudgetFn, BlobStore, CancellableProver, PagedMaxPages, PagedProver, PnpCancelledError as PnpCancelledErrorType, ProverCancelHandle,
  ProofEvent, ProofProgress, ScratchSealing, StandPagedProver, StreamToBlob,
} from "./paged.js";
import type { FrameTxInput, FrameTxKeys, TransactionProver, TxBlobIds } from "./tx.js";

export * from "@cardananium/prover-core/loader";

/** A network's manifest as the loader embeds it (`MANIFESTS[network]`). */
export interface Manifest {
  network: string;
  bucket: string;
  ledger?: string;
  generation?: number;
  keys: Array<{ location: string; k: number | null; files: { prover: ManifestEntry; verifier: ManifestEntry; bzkir: ManifestEntry } }>;
  srs: Array<{ k: number; path: string; bytes: number; sha256: string }>;
  entries?: ManifestEntry[];
}
export interface ManifestEntry {
  path: string;
  bytes: number;
  sha256: string;
}

/** What the loader's `Pnp` offers beyond the paged and transaction contracts. */
export interface PnpExtras {
  /** The module's exports, as instantiated. */
  readonly e: Record<string, (...args: never[]) => unknown> & { pnpw_prove_tx?: () => number; pnpw_abi_version: () => number };
  readonly store: BlobStore | null;
  readonly ring: SharedArrayBuffer | null;
  readonly mem: WebAssembly.Memory;
  /** The module's maximum memory that this instance runs under, in 64 KiB pages (`load({maxPages})`). */
  readonly maxPages: number;
  readonly profile: unknown;
  memMiB(): number;
  memPages(): number;
  metrics(): { linearMemoryBytes: number; liveBytes: number | null; peakLiveBytes: number | null; retainedBytes: number | null; availableMemory: number | null };
  selfTest(): number;
  /**
   * Selects the ledger epoch that the transaction entry points are called with: 9 (the default) or
   * 8 (legacy, for local networks). Call it before attaching transaction keys. A module without the
   * transaction prover has only 8 and refuses 9.
   */
  setLedgerVersion(version: 8 | 9): 8 | 9;
  /**
   * Reads a string from the module's linear memory at `ptr`, `len` bytes long. The module's JSON
   * results are read this way, and `@cardananium/prover-core/unstable` reads its probes with it.
   */
  text(ptr: number, len: number): string;
  journalAttach(id: number): number;
  journal(): { records: number; flushes: number; torn: boolean; durable: boolean };
  gpuInstall(minPoints?: number, threadCap?: number, profile?: unknown): boolean;
  /**
   * Call it after `gpuInstall`. The paged prover then also sends its in-memory transforms of
   * `2^minLogN` elements and more to the GPU agent, the worker that owns the WebGPU device
   * (`pnpw_gpu_install_ntt`). Returns `false` on a module without that export.
   */
  gpuInstallNtt(minLogN?: number): boolean;
  /**
   * Call it after `gpuInstallNtt`. The transforms in the list of a class, and the blocks of a
   * four-step transform, then go to the GPU agent with one in flight while the neighbouring ones
   * are read and written (`pnpw_gpu_install_ntt_flight`). The proof's bytes are the same. Returns
   * `false` on a module without that export.
   */
  gpuInstallNttFlight(): boolean;
  gpuInstallWindows(): boolean;
  /** Stops using the GPU agent for this instance. Every MSM from here on runs on the CPU (blst). */
  gpuDisable(): boolean;
  /**
   * The counters of the GPU bridge, the phases of the window loop, and `prime`. `prime` is not a
   * counter: it describes the read-ahead primer of the last numerator.
   */
  gpuStats(): Record<string, number | boolean | PrimeRecord | null>;
  /** Zero the meter's counters (`makeMeter`), when one was given to `load`. */
  gpuMeterReset(): void;
  gpuTrim(): void;
  threadsStart(n: number): number;
  threads(): number;
  threadCap(n: number): boolean;
  /**
   * True when the module was linked with atomics. That is the threads build, whose memory is
   * imported and shared.
   */
  builtWithAtomics(): boolean;
  /** The first exception the store threw in the current (or last) paged or transaction call, or null. */
  storeError(): unknown;
  /**
   * The blob id that exception was about, or `null` when it had none. It identifies the write that
   * the storage refused.
   */
  storeErrorBlob(): number | null;
  /**
   * The exceptions the store threw in the current (or last) call, in order, each with its blob id.
   * Only the first 16 are kept.
   */
  storeErrorList(): Array<{ error: unknown; blob: number | null }>;
  /**
   * Hides an attached location from the transaction calls from here on, or shows it again. Returns
   * `false` on a module without the export, and for a location that is not attached.
   */
  txHide(location: string, hidden?: boolean): boolean;
  /**
   * The size in bytes that the key index of an attached location would have. It is read from the
   * head of the key, before any install. `null` when the module cannot report it.
   */
  txIndexBytes(location: string): number | null;
  /**
   * `fetchArtefacts` with this instance's store. `installTo` gives the blob into which the key
   * index of a verified `.prover` is installed.
   */
  fetchArtefacts(opts: FetchArtefactsOptions & { installTo?: { indexId: number; block?: number; reopen?: boolean } | null; install?: unknown }): Promise<ArtefactRecord[]>;
  resolveKeys(opts: ResolveKeysOptions): Promise<ResolvedKeys>;
  /**
   * The key index digest of a key handle: 64 hex characters, from `pnpw_index_digest` or from
   * `keyInfo`. Pass it as `digestHint` to the next open.
   */
  indexDigest(handle: number): string | null;
}

/** What `load` returns: the API of the module that a wallet loads. */
export type Pnp = PagedProver & TransactionProver & CancellableProver & PnpExtras;

/**
 * `Pnp` from a stand module, the test build that `scripts/build-wasm.sh stand` makes. A stand
 * module also has the paged prover of the conformance circuit (`StandPagedProver`). It is for gates
 * and measurements, and it is outside the package's semantic versioning. On a shipped module those
 * calls throw, and the error names the missing export.
 */
export type StandPnp = Pnp & StandPagedProver;

/**
 * The value of `gpuStats().prime` (`pnp_prover::prime::Record`): the mode of the read-ahead primer
 * that the last numerator ran under. Under `"auto"` it also reports what the trial tried and kept.
 * `gpuStats().prime` is `null` before a numerator, and while its trial runs.
 */
export interface PrimeRecord {
  mode: "mask" | "auto";
  mask?: number;
  windows?: number;
  trial?: "done" | "no primer" | "few windows" | "no clock";
  /** True when both stores were tried together, with one result for both. */
  joint?: boolean;
  scratch?: PrimeStoreTrial;
  key?: PrimeStoreTrial;
}

/**
 * One store's part of a `PrimeRecord`.
 *
 * - `ms`: the band time of each trial window, in milliseconds.
 * - `slots`: one character per trial window. `P` / `U` is a lead window, primed or unprimed. `p` /
 *   `u` is a kept window. `+` / `-` is a window the layout leaves out.
 * - `on_ms` and `off_ms`: the sums over the kept windows, primed and unprimed, by half.
 * - `chosen`: the result of the trial.
 */
export interface PrimeStoreTrial {
  able: boolean;
  tried: boolean;
  chosen: boolean;
  kept: [number, number];
  on_ms: [number, number];
  off_ms: [number, number];
  slots: string;
  ms: number[];
}

export interface LoadOptions {
  maxPages?: number;
  initialPages?: number;
  /**
   * With a precompiled `WebAssembly.Module` (`compileModule`): the minimum page count of the
   * imported memory. A `Module` does not report it.
   */
  importedMin?: number | null;
  memory?: WebAssembly.Memory;
  /** The cancel cell. By default a fresh one is made where shared memory exists. `null` asks for none. */
  cancel?: Int32Array | SharedArrayBuffer | null;
  /**
   * The function that starts a thread worker. A browser has `Worker`, and
   * `e2e/node/threads-gate.mjs` passes a function for Node.
   */
  spawn?: (msg: unknown) => void;
  /**
   * What an MSM does when the GPU agent is busy with another job: `"wait"` for it (the default),
   * or `"cpu"` to run on the CPU instead. Any other value is refused when the module loads.
   */
  gpuBusy?: "wait" | "cpu";
  /** The same choice for a transform (NTT); defaults to `gpuBusy`. */
  gpuNttBusy?: "wait" | "cpu";
  /** A meter from `makeMeter()` in `pnp-ring.mjs`, which counts the work the GPU agent takes. */
  gpuMeter?: unknown;
  profile?: unknown;
  /**
   * `false` turns off the loader's `postMessage` of `{pnpProgress}` and `{pnpEvent}` from the
   * worker. A function is called with each message instead.
   */
  postProgress?: false | ((m: unknown) => void);
  onProgress?: (p: ProofProgress) => void;
  onEvent?: (e: ProofEvent) => void;
  /**
   * How the scratch is sealed (encrypted and authenticated), set on the instance right after it is
   * made (`Pnp.scratchSealing`). Default: `"sealed"`.
   */
  scratchSealing?: ScratchSealing;
}

export const load = loader.load as unknown as (bytes: Uint8Array | ArrayBuffer | WebAssembly.Module, store?: BlobStore | null, ring?: SharedArrayBuffer | null, opts?: LoadOptions) => Promise<Pnp>;
/**
 * What `compileModule` returns: the `Module` to pass to `load` and to every later worker, with what
 * `load` needs beside it.
 */
export interface CompiledModule {
  module: WebAssembly.Module;
  /** The minimum page count of the imported memory. `null` for a build that owns its memory. */
  importedMin: number | null;
  /** The length of the module in bytes, when known: from `Content-Length`, or from the bytes given. */
  bytes: number | null;
  /**
   * True when `WebAssembly.compileStreaming` compiled the module from the response (the threads
   * build). False when the bytes were read whole first.
   */
  streamed: boolean;
  /**
   * With `keepBytes`: the bytes of the module as fetched, before the module's maximum memory is
   * written into them. With them you can compile the module again at another maximum without the
   * network. Absent for a streamed build, which does not depend on the maximum.
   */
  source?: Uint8Array;
}
/**
 * Compiles the module once per page, for every worker that will `load` it. It streams from `url`
 * where the build allows, and otherwise compiles `bytes`.
 */
export const compileModule = loader.compileModule as unknown as (opts: { url?: string | URL | null; bytes?: Uint8Array | ArrayBuffer | null; maxPages?: number; fetchImpl?: typeof fetch; keepBytes?: boolean }) => Promise<CompiledModule>;
export const startThreadPool = loader.startThreadPool as unknown as (pnp: Pnp, threads: number) => Promise<number>;
export const announceCancelCell = loader.announceCancelCell as unknown as (pnp: Pnp, post?: (m: unknown) => void) => void;
export const pagedMaxPages = loader.pagedMaxPages as unknown as PagedMaxPages;
/**
 * The largest MSM block of the paged prover, in rows, for a circuit of size `k` at `budgetBytes`
 * (0: unbounded). The GPU ring is the shared-memory request queue between the prover's worker and
 * the GPU agent. It must hold that many rows for the commitments of that circuit to reach the GPU.
 */
export const pagedMsmBlockRows = loader.pagedMsmBlockRows as unknown as (opts: { k: number; budgetBytes?: number; columns?: number }) => number;
export const autoBudget = loader.autoBudget as unknown as AutoBudgetFn;
export const streamToBlob = loader.streamToBlob as unknown as StreamToBlob;
export const frameTxKeys = loader.frameTxKeys as unknown as FrameTxKeys;
export const frameTxInput = loader.frameTxInput as unknown as FrameTxInput;
export const txBlobIds = loader.txBlobIds as unknown as (manifest: Manifest, base?: number) => TxBlobIds;
export const deployedSet = loader.deployedSet as unknown as (manifest: Manifest) => string[];
export const manifestFor = loader.manifestFor as unknown as (network?: string) => Manifest;
export const manifestEntry = loader.manifestEntry as unknown as (manifest: Manifest, path: string) => ManifestEntry | null;
export const manifestKey = loader.manifestKey as unknown as (manifest: Manifest, location: string) => Manifest["keys"][number] | null;
export const manifestSrs = loader.manifestSrs as unknown as (manifest: Manifest, k: number) => Manifest["srs"][number] | null;
export const POOL = loader.POOL as unknown as { readonly journal: 1; readonly key: 2; readonly keyIndex: 3; readonly srs: 4; readonly scratch: 5; readonly checkpoint: 6 };

/** One record of `fetchArtefacts`. */
export interface ArtefactRecord {
  path: string;
  id: number;
  bytes: number;
  sha256: string;
  state: "present" | "fetched" | "resumed";
  resumedFrom: number;
  transferred: number;
  ms: number;
  install?: unknown;
}
export interface FetchArtefactsOptions {
  network?: string;
  /** The mirror's base URL; the manifest's bucket by default. */
  source?: string;
  store?: BlobStore;
  /** Blob id per path (`txBlobIds(manifest).ids`), or a function of the path. */
  ids?: Record<string, number> | ((path: string) => number | undefined);
  /** A subset of `deployedSet(manifest)`. */
  paths?: string[];
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
  onProgress?: (p: { path: string; id: number; done: number; total: number }) => void;
  /**
   * An object `{get(path), set(path, {bytes, sha256, storedAt})}` that remembers verified blobs, so
   * that a blob present at its full length is not hashed again.
   */
  ledger?: ArtefactLedger | null;
}
/**
 * The durable record that `fetchArtefacts` trusts in place of hashing a blob again. It is trusted
 * only when the store holds a blob of exactly `bytes` bytes.
 */
export interface ArtefactLedger {
  get(path: string): Promise<{ bytes: number; sha256: string; storedAt?: number } | null | undefined>;
  set(path: string, v: { bytes: number; sha256: string; storedAt?: number }): Promise<void>;
}
export const fetchArtefacts = loader.fetchArtefacts as unknown as (opts: FetchArtefactsOptions & { install?: unknown }) => Promise<ArtefactRecord[]>;

export interface ResolveKeysOptions {
  network?: string;
  artefacts?: ArtefactRecord[];
  supplied?: Record<string, { proverKey: Uint8Array | ArrayBuffer | Blob | ReadableStream<Uint8Array> | string; verifierKey: Uint8Array | ArrayBuffer | Blob | ReadableStream<Uint8Array> | string; irSource: Uint8Array | ArrayBuffer | Blob | ReadableStream<Uint8Array> | string }>;
  store?: BlobStore;
  ids?: Record<string, Record<string, number>> | ((location: string, part: "prover" | "verifier" | "ir") => number | undefined);
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
  onProgress?: (p: { location: string; part: string; id: number; done: number }) => void;
}
export interface ResolvedPart {
  path?: string;
  id: number;
  bytes: number;
  sha256: string;
  supplied?: boolean;
}
export interface ResolvedKeys {
  manifest: Manifest;
  records: Record<string, { prover: ResolvedPart; verifier: ResolvedPart; ir: ResolvedPart }>;
  builtin(location: string): { prover: ResolvedPart; verifier: ResolvedPart; ir: ResolvedPart; k: number | null } | null;
  external(location: string): { prover: ResolvedPart; verifier: ResolvedPart; ir: ResolvedPart } | null;
  resolve(location: string): { prover: ResolvedPart; verifier: ResolvedPart; ir: ResolvedPart } | null;
  locations(): string[];
}
export const resolveKeys = loader.resolveKeys as unknown as (opts: ResolveKeysOptions) => Promise<ResolvedKeys>;

/**
 * The loader's `PnpCancelledError` class, for `instanceof` checks. Its type is the
 * `PnpCancelledError` interface of `@cardananium/prover-core/paged`.
 */
export const PnpCancelledError = loader.PnpCancelledError as unknown as {
  new (reason: PnpCancelledErrorType["reason"], extra?: Partial<Omit<PnpCancelledErrorType, "name" | "reason" | "message">> & { cause?: unknown }): PnpCancelledErrorType;
  prototype: PnpCancelledErrorType;
};
export type PnpCancelledError = PnpCancelledErrorType;

/** The loader's `ProverCancel` class (the page's handle on a proof in a worker). */
export const ProverCancel = loader.ProverCancel as unknown as { new (worker: unknown, opts?: { graceMs?: number }): ProverCancelHandle };

/**
 * The loader's `ThreadWorkerSupervisor`. Pass it every worker message, and it spawns the threads
 * the worker asks for.
 */
export interface ThreadWorkerSupervisorHandle {
  handle(msg: unknown): boolean;
  fail(err: Error): void;
  dispose(): void;
}
export const ThreadWorkerSupervisor = loader.ThreadWorkerSupervisor as unknown as {
  new (prover: unknown, onFailure: (err: Error) => void, opts?: { startupTimeoutMs?: number }): ThreadWorkerSupervisorHandle;
};

/** What `probeBrowser` returns: what this context has. Every value is measured, none is inferred. */
export interface BrowserProbe {
  context: string;
  cross_origin_isolated: boolean | null;
  shared_array_buffer: boolean;
  worker_constructor: boolean;
  hardware_concurrency: number | null;
  device_memory_gib: number | null;
  webgpu_adapter: boolean | null;
  webgpu_limits: Record<string, number | null> | null;
  webgpu_adapter_note: string | null;
}
/**
 * What `executionProfile` returns. It is an allocation policy for the host, not a measurement of
 * free memory.
 */
export interface ExecutionProfile {
  mode: "interactive" | "sustained";
  threads: number;
  minPoints: number;
  submissionMs: number;
  gpuMemoryBytes: number;
  maxBatch: number;
  baseCacheBytes: number;
  srsCacheBytes: number;
  memoryBudgetBytes: number;
  reserveBytes: number;
  maxN: number;
  msmBlockRows: number;
  ringBytes: number;
  agentInputBytes: number;
  maxPages: number;
  browser: BrowserProbe;
  budgetSource: string;
}
export interface ExecutionProfileOptions {
  mode?: "interactive" | "sustained";
  threads?: number;
  memoryBudgetBytes?: number;
  reserveBytes?: number;
  gpuMemoryBytes?: number;
  maxBatch?: number;
  msmBlockRows?: number;
  maxN?: number;
  baseCacheBytes?: number;
  srsCacheBytes?: number;
  minPoints?: number;
  submissionMs?: number;
}
export const probeBrowser = loader.probeBrowser as unknown as (context: string) => Promise<BrowserProbe>;
export const executionProfile = loader.executionProfile as unknown as (browser: BrowserProbe, options?: ExecutionProfileOptions) => ExecutionProfile;
