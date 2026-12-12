import { keyManagerClient } from "@cardananium/prover-core/keys";
import type { KeyManagerApi } from "@cardananium/prover-core/keys";
export type { KeyManagerApi, ProvingKeyInfo, RegisterKeyOptions, KeyCacheStats } from "@cardananium/prover-core/keys";
// `@cardananium/prover-web`: the prover in a page.
//
// `Prover.create()` spawns the dedicated worker (`./prover-worker.js`) that
// loads the module under its maximum memory, opens an OPFS pool of synchronous
// access handles, fetches the network's deployed artefacts into it —
// verified against the pinned digests, resumed, never fetched twice — and
// attaches them; then `proveTransaction` / `checkTransaction` /
// `estimateTransaction` are one message each. Threads run when the page is
// `crossOriginIsolated` (COOP/COEP is what buys a SharedArrayBuffer; without
// it the pool is one thread, and `caps.threads.reason` says so — reported,
// never thrown). The GPU is best-effort: with `gpu: true` the wasm-bindgen
// agent is started on a shared ring and the module's MSMs above the
// crossover go to it; no adapter, no isolation or an agent that does not
// report ready leave `caps.gpu.ring === false` and every MSM on blst.
//
// The proof never touches the page's thread: it is one synchronous wasm call
// in the worker. Cancel (`signal`) and `deadlineMs` work as follows: the page
// stores into the cell the worker announced and the proof stops at its next
// checkpoint; without shared memory the worker is terminated. Either way the
// instance is condemned and the next call starts a fresh worker over the same
// pool (the artefacts are already there, the ledger says so without a
// re-hash, and the module is the `WebAssembly.Module` this page compiled
// once — `compileModule` — so the fresh worker instantiates, not compiles).
import {
  ProverCancel, ThreadWorkerSupervisor, PnpCancelledError, PnpScratchLimitError, executionProfile, probeBrowser, pagedMaxPages, manifestFor, deployedSet, compileModule, pickModule,
} from "@cardananium/prover-core";
import type { BrowserProbe, CompiledModule, ExecutionProfile, ExecutionProfileOptions, Manifest, ThreadWorkerSupervisorHandle } from "@cardananium/prover-core";
import type { NttFloor, NttListFloor } from "@cardananium/prover-core/unstable";
import { UNSTABLE_PROVER_OPTIONS } from "./unstable.js";
import type { UnstableProverOptions, UnstableProveTransactionOptions } from "./unstable.js";
import type { ProverCancelHandle } from "@cardananium/prover-core/paged";
import { abortRing, makeRing } from "@cardananium/prover-core/ring";
import { RingMarks, browserVersion } from "./ring-marks.js";
import type { RingLimit } from "./ring-marks.js";
import type { CancelReason, ProofEvent, ScratchSealing } from "@cardananium/prover-core/paged";
import type { ProvingKeyMaterial, SuppliedKeys, TxCheck, TxEstimate, TxProgress } from "@cardananium/prover-core/tx";
import type {
  ArtefactRecord, ArtefactSummary, InitRequest, KeyPart, KeyRef, LedgerSpec, PreparedLocation, ProveResult, StoreSpec, TxRequest, UploadAnswer, UploadRequest, WorkerCaps, WorkerDone, WorkerMessage, WorkerRequest,
} from "./messages.js";
import { K_MAX, K_MIN, SUPPLIED_BLOB_MIN_BYTES, memoryBudgetGrid, partsSha256, poolable, ringHolds, ringLadder, rungAt, suppliedSizes } from "./supplied.js";
import type { RingRung } from "./supplied.js";

export type * from "./messages.js";
export { PnpCancelledError, PnpScratchLimitError };

/**
 * The origin's storage (OPFS) refused a write the call needs. The write is
 * one of:
 *
 * - a supplied key that the storage has no room for and that is too large
 *   to go into the call instead
 * - the key index slot of a registered key, or of a key attached by an
 *   earlier call
 * - the proof's scratch, or the key index of a built-in circuit
 *
 * Free storage (`prover.keys.prune` or `clear`, or the browser's site data)
 * and prove again. The prover is usable afterwards.
 */
export class PnpStorageFullError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PnpStorageFullError";
  }
}
export type { Pnp, Manifest, BrowserProbe, ExecutionProfile } from "@cardananium/prover-core";

/**
 * A call named keys by reference (`KeyRef`, `keys[location]`) that the pool
 * does not hold, so the call did not start. The pool let them go for room,
 * they were removed through `prover.keys`, or they were never uploaded.
 * `locations` lists the locations of those keys. Upload them again
 * (`uploadKey`) or pass their bytes, and call again. The prover is usable
 * afterwards.
 */
export class PnpKeysWantedError extends Error {
  constructor(readonly locations: string[], message: string) {
    super(message);
    this.name = "PnpKeysWantedError";
  }
}

/**
 * A key named by reference instead of sent as bytes. `sha256` and `bytes`
 * are the SHA-256 (hex) and the length of each of its three parts, in the
 * order proving key, verifier key, IR. `k` is the size of its circuit,
 * where known. `uploadKey` begins with one, and a call takes one as
 * `keys[location]` for a key the pool holds. `KeyRef`, which
 * `KeyUpload.close()` resolves with, is one.
 */
export interface SuppliedKeyRef {
  sha256: readonly string[];
  bytes: readonly number[];
  k?: number | null;
}

/** A dApp's key for one location: its three parts' bytes, or a reference to a key the pool holds (`SuppliedKeyRef`). */
export type SuppliedKeyInput = ProvingKeyMaterial | SuppliedKeyRef;

/** A call's keys by location, each its bytes or a reference (`SuppliedKeyInput`). */
export type SuppliedKeysInPage = Record<string, SuppliedKeyInput>;

/**
 * A key being written into the pool in pieces (`Prover.uploadKey`).
 *
 * - Write each part from its first byte to its last, in order, with as many
 *   `write` calls as you like. The bytes of each call go to the worker in
 *   pieces of at most 16 MiB, one at a time, so the worker never holds the
 *   key whole.
 * - A part that `wants` does not list is in the pool already, and its bytes
 *   are skipped.
 * - `close()` ends the upload. The worker compares the SHA-256 and the
 *   length of each part with the ones the upload was begun with, and
 *   records the key. `close()` resolves with the reference that a call
 *   takes as `keys[location]`. On a mismatch the worker deletes what the
 *   upload wrote, and `close()` rejects ("digest mismatch").
 * - `abort()` deletes what the upload wrote.
 * - A worker restarted meanwhile (a cancelled call, a grown GPU ring) loses
 *   the upload. The next step rejects with an `Error` whose `name` is
 *   `PnpUploadLostError`. Begin the upload again.
 * - A begin while another key's upload is writing a part this key shares
 *   rejects with an `Error` whose `name` is `PnpUploadBusyError`. Begin
 *   again once that upload has ended.
 */
export interface KeyUpload {
  readonly location: string;
  /** The parts the pool wants, in the order proving key, verifier key, IR. The pool already holds the others whole. */
  readonly wants: KeyPart[];
  /** Pooled keys let go to make room for this one so far (the least recently used first). */
  readonly evicted: Array<{ location: string; bytes: number }>;
  /** The bytes of `part` written so far (a part not wanted counts as whole). */
  written(part: KeyPart): number;
  /** The next bytes of `part`. */
  write(part: KeyPart, bytes: Uint8Array): Promise<void>;
  /** End the upload: every part checked by its digest and the key recorded; resolves with its reference. */
  close(): Promise<KeyRef>;
  /** Let the upload go; what it wrote is deleted. */
  abort(): Promise<void>;
}

const KEY_PARTS: readonly KeyPart[] = ["proverKey", "verifierKey", "irSource"];
/** The largest piece of a key that goes to the worker in one message (`KeyUpload.write`). */
export const KEY_UPLOAD_PIECE_BYTES = 16 << 20;
const SHA_HEX = /^[0-9a-fA-F]{64}$/;

/** Whether a call's key for a location is a reference (`KeyRef`) rather than its bytes. */
export function isKeyRef(x: unknown): x is SuppliedKeyRef {
  return !!x && typeof x === "object" && !("proverKey" in x) && Array.isArray((x as SuppliedKeyRef).sha256) && Array.isArray((x as SuppliedKeyRef).bytes);
}

/** A reference as the worker takes it, or a `TypeError` naming what is wrong with it. */
function checkRef(location: string, ref: SuppliedKeyRef, what: string): KeyRef {
  const sha = ref.sha256;
  if (!Array.isArray(sha) || sha.length !== 3 || !sha.every((x) => typeof x === "string" && SHA_HEX.test(x))) {
    throw new TypeError(`pnp: ${what}: keys[${JSON.stringify(location)}].sha256 must be the three parts' SHA-256 in hex (prover key, verifier key, IR)`);
  }
  const bytes = ref.bytes;
  if (!Array.isArray(bytes) || bytes.length !== 3 || !bytes.every((n) => Number.isSafeInteger(n) && n >= 0)) {
    throw new TypeError(`pnp: ${what}: keys[${JSON.stringify(location)}].bytes must be the three parts' lengths (prover key, verifier key, IR)`);
  }
  const k = Number.isInteger(ref.k) && (ref.k as number) >= K_MIN && (ref.k as number) <= K_MAX ? (ref.k as number) : null;
  return { sha256: sha.map((x) => x.toLowerCase()) as [string, string, string], bytes: [bytes[0]!, bytes[1]!, bytes[2]!], k };
}

/** A call's keys split into the bytes it passes and the references it names (each checked). */
function splitInput(keys: SuppliedKeysInPage | undefined, what: string): { material: SuppliedKeys; given: Record<string, KeyRef> } {
  const material: SuppliedKeys = {};
  const given: Record<string, KeyRef> = {};
  for (const [location, m] of Object.entries(keys ?? {})) {
    if (isKeyRef(m)) given[location] = checkRef(location, m, what);
    else material[location] = m as ProvingKeyMaterial;
  }
  return { material, given };
}

/** A call that named keys by reference the pool does not hold: `PnpKeysWantedError`, with what the pool let go for room. */
function keysWanted(locations: string[], err: Error): PnpKeysWantedError {
  const many = locations.length > 1;
  const out = new PnpKeysWantedError(locations, `${err.message}: ${many ? "these keys were" : "its key was"} named by reference and the pool does not hold ${many ? "them" : "it"}; upload ${many ? "them" : "it"} again (prover.uploadKey) or pass ${many ? "their" : "its"} bytes`);
  const ev = (err as { evicted?: unknown }).evicted;
  return ev ? Object.assign(out, { evicted: ev }) : out;
}

/** What a page needs of a `Worker`: the subset `Prover` drives, so a host without the global (Node) can hand in its own. */
export interface WorkerLike {
  postMessage(message: unknown, transfer?: Transferable[]): void;
  terminate(): void;
  onmessage: ((ev: { data: unknown }) => void) | null;
  onerror: ((ev: { message?: string }) => void) | null;
  onmessageerror: ((ev: unknown) => void) | null;
}

export type WorkerFactory = (url: URL, options: { type: "module"; name?: string }) => WorkerLike;

/** Where the package's files are. Every entry is a URL; `base` sets the defaults for the rest. */
export interface AssetUrls {
  /** The host module (`pnp_wasm.wasm`). */
  wasm: URL;
  /** The threads build (`pnp_wasm_threads.wasm`), used when the pool is more than one thread. */
  wasmThreads: URL;
  /**
   * The same two modules built with WebAssembly SIMD (`pnp_wasm_simd.wasm`,
   * `pnp_wasm_threads_simd.wasm`), which run the sealed scratch's cipher on
   * simd128. A SIMD module is loaded instead of the plain one where the
   * engine validates SIMD and the server serves the file. `null` loads the
   * plain module everywhere, and so does a module named outright through
   * `wasm` or `wasmThreads`.
   */
  wasmSimd: URL | null;
  wasmThreadsSimd: URL | null;
  /** The dedicated worker (`@cardananium/prover-web/worker`). */
  worker: URL;
  /** The module worker of the GPU agent, the second worker that owns the WebGPU device (`gpu-agent.js`, beside `pnp_gpu_agent.js` and its `_bg.wasm`). */
  gpuAgent: URL;
  /** The GPU ring's canary (`@cardananium/prover-web/canary`): a throwaway worker that holds a larger ring's memory for a second before the ring grows. */
  canary: URL;
}

export interface ProverOptions {
  /**
   * Where the package's files are. The default is
   * `new URL("../assets/<file>", import.meta.url)`: the package's `assets/`
   * directory beside `dist/`. `packages/scripts/sync-artefacts.mjs` fills
   * that directory from `web/out`, and `pnp-copy-assets` copies it for an
   * extension. A string or URL is a base directory for the modules and the
   * GPU agent. The worker and the canary keep their default URLs. An object
   * names any of the files, for a CDN, a strict CSP or a bundler that
   * emitted the worker elsewhere.
   */
  assets?: string | URL | Partial<AssetUrls> & { base?: string | URL };
  /** Artefact manifest and transaction format: `"ledger-9"` (the default) for ledger 9; `"testnet-02"` for ledger 8 (legacy, for local networks). */
  network?: string;
  /** The artefact mirror: a base URL that the manifest's paths are resolved against. The default is the network's bucket. */
  source?: string;
  /**
   * The size of the thread pool.
   *
   * - 0 (the default) takes the `executionProfile`'s choice for this
   *   browser. On a cross-origin isolated page that is
   *   `min(hc, max(8, hc − 4), 12)`, where `hc` is `hardwareConcurrency`:
   *   eight threads up to twelve cores, above that all cores but four, and
   *   at most twelve (`interactiveThreads` in core). Without isolation it
   *   is 1.
   * - A number asks for that many threads. It is clamped to
   *   `hardwareConcurrency`, and to 1 without isolation.
   *   `caps.threads.reason` reports why.
   */
  threads?: number;
  /**
   * The transaction's memory budget: what the paged proofs may hold in
   * linear memory together. The module's maximum memory is `pagedMaxPages`
   * of it, by one formula for every host. `maxPages` overrides the module's
   * maximum memory directly.
   *
   * The default follows `navigator.deviceMemory` (`defaultTotalBytes`):
   *
   * - 1 GiB at 8 GiB or more. This is the configuration that was measured
   *   (`maxPages` 16384, 193 MiB peak).
   * - 768 MiB from 4 GiB up to 8 GiB.
   * - 512 MiB below 4 GiB, or where the browser does not report it.
   */
  totalBytes?: number;
  /**
   * The scratch ceiling: the most scratch the transaction's proofs may put
   * on the pool's scratch file (OPFS) at once, in bytes.
   *
   * - It is the default of every transaction call.
   *   `proveTransaction({scratchLimitBytes})` and `estimateTransaction`
   *   override it for one call, where 0 means none.
   * - Absent or 0 sets no scratch ceiling, as before the option existed.
   * - The plan predicts what each proof puts on the file: the scratch
   *   estimate less the RAM tier, counted sealed, as the file holds it. It
   *   divides the scratch ceiling in equal shares and admits the largest
   *   concurrency at which every proof fits its share.
   * - A transaction that fits at no concurrency is refused before any proof
   *   begins. A proof that outgrows its share while it runs fails.
   * - Both reject with `PnpScratchLimitError`. Its `code` is -30, distinct
   *   from the refusal for a memory budget that is too small. The scratch
   *   is released and the prover stays usable.
   * - The key index slots, the SRS and the artefacts are not scratch and
   *   are not counted.
   * - `estimateTransaction` reports the prediction as `scratchBytes`.
   *
   * The browser's quota is advisory: a write can succeed after an
   * `estimate()` that reported no room. The scratch ceiling is the limit
   * the module keeps.
   */
  scratchLimitBytes?: number;
  maxPages?: number;
  /**
   * Whether the GPU is used. It is reached through the GPU agent, a second
   * worker that owns the WebGPU device (`assets.gpuAgent`).
   *
   * - `"auto"` (the default) uses the GPU where the browser has one, its
   *   launch self-test passed and it won a probe at create. The probe runs
   *   one MSM of 2^13 points, the size of the smallest built-in circuit, on
   *   the GPU and on the thread pool. The GPU wins when the two results are
   *   equal and it is faster (`caps.gpu.probe`). Otherwise every MSM stays
   *   on the CPU (blst), and `caps.gpu.reason` gives the reason.
   * - `true` keeps the GPU without a probe.
   * - `false` never starts the agent.
   *
   * Where the default was set (Chrome on a recent laptop, a four-proof
   * transaction), the GPU with the paged prover was much faster than the
   * CPU (blst) with the resident prover. No phone was measured. On a phone,
   * `"auto"` rests on the probe alone.
   */
  gpu?: boolean | "auto";
  /**
   * Tuning options and the test stand's switches, outside the package's
   * semantic versioning. They set which of the paged prover's transforms,
   * windows and MSMs go to the GPU, whether a transaction runs the paged or
   * the resident prover, and the key index forms. See
   * `UnstableProverOptions` in `@cardananium/prover-web/unstable`. They
   * were top-level options. One passed at the top level is refused with a
   * `TypeError` that names it.
   */
  unstable?: UnstableProverOptions;
  /** Fetch (verify) and attach the deployed set at create; `false` defers it to `fetchArtefacts()`. */
  fetch?: boolean;
  /** A subset of the deployed set to fetch (`deployedSet(manifest)` by default). */
  paths?: string[];
  /**
   * How the worker's scratch is stored on OPFS.
   *
   * - `"sealed"` (the default): encrypted and authenticated, under a fresh
   *   key per scratch.
   * - `{key}`: sealed under a 32-byte key that the page supplies.
   * - `"plain"`: no cipher. The rows are stored as they are, for storage
   *   the application already trusts.
   *
   * The setting is applied to the module as it loads. The proof's bytes are
   * the same at every setting.
   */
  scratchSealing?: ScratchSealing;
  /** Aborts `create` while it is fetching; the blobs keep what was flushed and the next create resumes them. */
  signal?: AbortSignal;
  /** Per-artefact fetch progress. */
  onArtefact?: (p: { path: string; id: number; done: number; total: number }) => void;
  /** The pool's store: OPFS (the default, `prefix` `"pnp-tx-"`), or a module for a host without OPFS. */
  store?: StoreSpec;
  /** How a worker is made: `new Worker(url, {type: "module"})` by default. */
  worker?: WorkerFactory;
  /** `{pnpLog}` lines from the worker, and the page's own notes. */
  log?: (line: string) => void;
  /** `executionProfile` options (`mode`, `memoryBudgetBytes`, `maxN`, …) when the GPU ring is sized. */
  profile?: ExecutionProfileOptions;
  /**
   * The worker's durable ledger (IndexedDB). With it, verified artefacts
   * are not hashed again on the next create. It also remembers the index
   * digest of each built-in circuit's key, so that a reopen skips hashing
   * the `.prover`. It is on by default where `indexedDB` exists. `false`
   * switches it off (`caps.ledger`).
   */
  ledger?: LedgerSpec;
  /**
   * Where the module is compiled.
   *
   * - `"page"` (the default for an `http(s):` URL): the page compiles it
   *   once, streamed for the threads build, and hands the
   *   `WebAssembly.Module` to every worker, including the fresh one after a
   *   cancel.
   * - `"worker"`: each worker fetches and compiles the bytes. This was the
   *   earlier behaviour, and it is what a `file:` URL gets.
   */
  compile?: "page" | "worker";
}

export interface ProverCaps {
  crossOriginIsolated: boolean;
  threads: { requested: number; running: number; reason: string | null };
  gpu: {
    ring: boolean; installed: boolean; ntt: boolean; device: string | null; reason: string | null;
    /** `gpuNttFlight` is in effect: transforms on the GPU go one in flight. */
    nttFlight: boolean;
    /** `gpuNttMany` is in effect: a class's transforms go several to a request. */
    nttMany: boolean;
    /** `gpuSplit` is in effect: the GPU agent and the thread pool work on every MSM at once. */
    split: boolean;
    /** The probe of `gpu: "auto"`: one MSM of `n` points, with its time on the GPU (`gpuMs`) and on the thread pool (`cpuMs`), in ms. Null when no probe ran. */
    probe: { n: number; gpuMs: number; cpuMs: number; answered: boolean; agrees: boolean } | null;
    /** The result of `gpuNttMinLogN: "auto"`: the transform floor found for this GPU, the reason, and its probes (for each round, the means on the GPU and on the thread pool, and the runs). Null when no probe was asked for. */
    nttFloor: NttFloor | null;
    /** The result of `gpuNttListMinLogN: "auto"`: the size from which a list's batches go to the GPU below the transform floor, the reason, and its probes. Null when no probe was asked for. */
    nttListFloor: NttListFloor | null;
    /** The list floor in force: lists of transforms of `2^nttListMin` elements and up go to the GPU in batches below the transform floor. Null when there is none. */
    nttListMin: number | null;
    /**
     * The rows of the GPU ring (`profile.maxN`). The GPU ring is the
     * shared-memory request queue between the prover's worker and the GPU
     * agent. Its rows are the largest paged MSM block, and the largest
     * transform, that can be sent to the GPU. The ring is sized at create
     * for the built-in circuits' keys. It grows when a transaction or
     * `prepareKeys` brings a circuit whose block it does not hold
     * (`unstable.gpuRing`). Null without a ring.
     */
    ringMaxN: number | null;
    /** The bytes held by the ring and by the agent's copy of its inputs, outside linear memory. Null without a ring. */
    ringBytes: number | null;
    /** The `k` the ring was last grown for. Null while the ring is the one made at create. */
    ringGrownForK: number | null;
    /** Why a larger ring that a circuit needed was not made: `gpuRing: "fixed"`, a pinned `profile.memoryBudgetBytes` it does not fit, an agent that did not start, or a limit in force. Or why the ring went back to the one made at create. Null otherwise. */
    ringReason: string | null;
    /**
     * A ring size that this prover does not grow to or above. Null while no
     * limit is in force. `scope` tells where the limit is kept.
     *
     * - "origin": the limit is remembered in the origin's storage. It holds
     *   until `until`, or until the browser's major version or the device's
     *   memory changes. Its cause is one of:
     *   - a session at that size that ended without clearing its marker
     *     (killed, probably for memory)
     *   - a memory trap at that size
     *   - a refusal at growth that the GPU reported as out of memory, or
     *     that repeated within the period
     *   - a loss of the agent that pointed at memory
     * - "session": this prover found the limit, and it holds until the
     *   prover is closed. Its cause is one of:
     *   - a first refusal at growth
     *   - a loss of the agent on a grown ring that did not point at memory
     *   - a second silence of the agent at that size
     */
    ringLimit: { maxN: number; k: number; reason: string; until: number | null; scope: "origin" | "session"; footprintBytes?: number | null } | null;
    /**
     * The last canary before a growth. The canary is a throwaway worker
     * that holds a plan's extra memory for a second before the ring grows.
     * Null before any growth. The fields give the ring size the canary was
     * for, the bytes it held (the planned footprint less what the worker
     * and the agent already hold), how long it took, and its `verdict`:
     *
     * - "pass": it held the memory.
     * - "memory": the allocation was refused.
     * - "timeout": it did not answer in time.
     * - "unavailable": its worker did not start, and the ring grows without
     *   it.
     *
     * A "memory" or "timeout" verdict is a limit for the session at that
     * plan, and a limit for the origin when the same plan is refused again
     * within the period.
     */
    ringCanary: { maxN: number; totalBytes: number; bytes: number; plannedBytes: number; heldBytes: number; ms: number; verdict: "pass" | "memory" | "timeout" | "unavailable" } | null;
    /**
     * The plan a grown ring runs. Null on the ring made at create. The
     * fields give the ring's rows, and the memory budget (`totalBytes`) and
     * the module's maximum memory (`maxPages`) that the worker starts at.
     * They also give the prover's whole footprint there, the canaries the
     * growth ran, and whether the plan was the one this origin remembered
     * for the circuit, taken without a search. `step` tells which plan it
     * is:
     *
     * - 0: the memory budget and the module's maximum memory given at
     *   create.
     * - 1: the circuit's block at a smaller memory budget, the largest
     *   whose canary passed.
     * - 2: half the block, for k ≥ 20.
     */
    ringPlan: { maxN: number; totalBytes: number; maxPages: number; footprintBytes: number | null; step: number; canaries?: number; remembered?: boolean } | null;
  };
  /** `compiled` reports where the module was compiled: `"page"` (once, then handed to the workers) or `"worker"` (each worker, from the bytes). `streamed` reports whether the compile was streamed. */
  module: { url: string; abi: number; tx: boolean; bytes: number; maxPages: number; compiled: "page" | "worker"; streamed: boolean };
  /** The worker's ledger in use, or null with the reason (`caps.ledgerReason`). */
  ledger: { kind: "idb" } | null;
  ledgerReason: string | null;
  cancel: "cell" | "terminate";
  store: StoreSpec["kind"];
  /** The result of `attachTxKeys`: the locations, SRS files and key-index slots attached, the memory budget, and for each location whether its index was reopened or installed at init. */
  attached: WorkerCaps["attached"];
  artefacts: ArtefactSummary | null;
}

export interface ProveTransactionInPageOptions {
  /** The dApp's keys by location. Each is the bytes of its three parts, or a reference to a key the pool holds (`KeyRef`, which `uploadKey` yields). A reference sends no bytes. */
  keys?: SuppliedKeysInPage;
  keyIds?: string[];
  signal?: AbortSignal;
  /** The call's deadline, in milliseconds from its start. Hashing its keys, growing the GPU ring, starting a worker and the proof all count. Past the deadline the call stops with `PnpCancelledError("deadline")`. */
  deadlineMs?: number | null;
  onProgress?: (p: TxProgress) => void;
  onEvent?: (e: ProofEvent) => void;
  /** The test stand's switches (`seed`), outside the package's semantic versioning. See `UnstableProveTransactionOptions` in `@cardananium/prover-web/unstable`. */
  unstable?: UnstableProveTransactionOptions;
  /** The scratch ceiling for this call: the bytes its proofs may put on the pool's scratch file at once, by the rules of `ProverOptions.scratchLimitBytes`. Absent takes the value given at create. 0 means none. */
  scratchLimitBytes?: number | null;
}

export interface CheckTransactionInPageOptions {
  /** As `ProveTransactionInPageOptions.keys`. */
  keys?: SuppliedKeysInPage;
  keyIds?: string[];
  signal?: AbortSignal;
  /** As `ProveTransactionInPageOptions.deadlineMs`: from the call's start. */
  deadlineMs?: number | null;
}

export interface EstimateTransactionInPageOptions extends CheckTransactionInPageOptions {
  totalBytes?: number;
  /** As `ProveTransactionInPageOptions.scratchLimitBytes`. A transaction that does not fit the scratch ceiling rejects with `PnpScratchLimitError`. */
  scratchLimitBytes?: number | null;
}

export interface FetchArtefactsInPageOptions {
  paths?: string[];
  source?: string | null;
  signal?: AbortSignal;
  onArtefact?: ProverOptions["onArtefact"];
}

/** The proven transaction with what the worker measured. */
export type ProvenTransactionInPage = ProveResult;

/** The result of `prepareKeys`: for each location what was done (`PreparedLocation`, with `error` where it could not be prepared), the locations that failed, and the GPU ring afterwards. */
export interface PreparedKeys {
  locations: Record<string, PreparedLocation>;
  failed: string[];
  ring: { maxN: number | null; grown: boolean };
  /** Pooled keys passed as bytes that were let go to make room for these (the least recently used first). */
  evicted: Array<{ location: string; bytes: number }>;
}

/** A call on the page, from its first instruction to its answer: what `busy` and `cancel()` see before and between the worker's jobs, and the clock `deadlineMs` runs on. */
interface Call {
  cancelled: boolean;
  signal?: AbortSignal;
  deadlineAt: number | null;
  /** What the call is, for its cancel's message ("proof", "prepareKeys", …). */
  what: string;
}

/** A proof the worker did not start: a supplied circuit of `k` needs a ring larger than the worker's. */
class RingWantedError extends Error {
  constructor(readonly k: number, message: string) {
    super(message);
  }
}

/** A call the worker did not start: the pool lacks the keys of these locations, which the page named by digest only. */
class KeysWantedError extends Error {
  constructor(readonly locations: string[], message: string) {
    super(message);
  }
}

/**
 * A call's supplied keys as the worker gets them. A key the pool may hold
 * (`poolable`) is named by its parts' SHA-256 (`refs`) instead of sent: a
 * 0.9 GB key is not copied into the worker — where the copy would stay,
 * uncollected, for the whole of the proof the worker is blocked in — when
 * the pool already has it; the worker asks for the bytes it lacks
 * (`KeysWantedError`), and gets them with their digests (`shas`). The
 * rest is sent as before. Without WebCrypto on the page every key is sent.
 */
async function splitKeys(keys: SuppliedKeys | undefined, minBytes: number, ks: Record<string, number | null> = {}, check: () => void = () => {}, framed: Set<string> = new Set()): Promise<{ sent: SuppliedKeys; refs: Record<string, KeyRef>; shas: Record<string, [string, string, string]> }> {
  const sent: SuppliedKeys = {};
  const refs: Record<string, KeyRef> = {};
  const shas: Record<string, [string, string, string]> = {};
  const subtle = typeof crypto !== "undefined" && !!crypto.subtle;
  for (const [location, m] of Object.entries(keys ?? {})) {
    // A location the worker puts into the call for want of room is sent as it is: no hash for a reference it would refuse.
    if (!subtle || !poolable(location, m, minBytes) || framed.has(location)) {
      sent[location] = m;
      continue;
    }
    check();
    const sha = await partsSha256(m);
    shas[location] = sha;
    refs[location] = { sha256: sha, bytes: [m.proverKey.length, m.verifierKey.length, m.irSource.length], k: ks[location] ?? null };
  }
  return { sent, refs, shas };
}

const MiB = 1048576;

/**
 * The default memory budget for a `navigator.deviceMemory` value, in GiB
 * (null where the browser does not report it).
 *
 * - 8 GiB or more: 1 GiB. This is the measured configuration: every
 *   measured run (the browser page and the extension: 193 MiB peak live)
 *   ran at `maxPages` 16384.
 * - From 4 GiB up to 8 GiB: 768 MiB. Under 8 GiB the browser's tab limits
 *   are reached first, so the memory budget steps down.
 * - Below 4 GiB, or unknown: 512 MiB. 512 MiB was never measured. At
 *   512 MiB with three indexes attached, a k=15 scratch can partly leave
 *   linear memory for the sealed OPFS blob on the one I/O thread.
 */
export function defaultTotalBytes(deviceMemoryGiB: number | null | undefined): number {
  if (typeof deviceMemoryGiB === "number" && deviceMemoryGiB >= 8) return 1024 * MiB;
  if (typeof deviceMemoryGiB === "number" && deviceMemoryGiB >= 4) return 768 * MiB;
  return 512 * MiB;
}

function url(v: string | URL): URL {
  return v instanceof URL ? v : new URL(v, typeof location !== "undefined" ? location.href : "file:///");
}

function withBase(base: URL, file: string): URL {
  const b = base.href.endsWith("/") ? base : new URL(base.href + "/");
  return new URL(file, b);
}

/** The package's default asset URLs, relative to this module (`dist/index.js`). */
export function defaultAssets(): AssetUrls {
  const assets = new URL("../assets/", import.meta.url);
  return {
    wasm: withBase(assets, "pnp_wasm.wasm"),
    wasmThreads: withBase(assets, "pnp_wasm_threads.wasm"),
    wasmSimd: withBase(assets, "pnp_wasm_simd.wasm"),
    wasmThreadsSimd: withBase(assets, "pnp_wasm_threads_simd.wasm"),
    worker: new URL("./prover-worker.js", import.meta.url),
    gpuAgent: withBase(assets, "gpu-agent.js"),
    canary: new URL("./ring-canary.js", import.meta.url),
  };
}

/** Resolve `ProverOptions.assets` against the defaults. */
export function resolveAssets(assets: ProverOptions["assets"]): AssetUrls {
  const d = defaultAssets();
  if (assets == null) return d;
  if (typeof assets === "string" || assets instanceof URL) {
    const base = url(assets);
    return {
      wasm: withBase(base, "pnp_wasm.wasm"),
      wasmThreads: withBase(base, "pnp_wasm_threads.wasm"),
      wasmSimd: withBase(base, "pnp_wasm_simd.wasm"),
      wasmThreadsSimd: withBase(base, "pnp_wasm_threads_simd.wasm"),
      worker: d.worker,
      gpuAgent: withBase(base, "gpu-agent.js"),
      canary: d.canary,
    };
  }
  const base = assets.base != null ? resolveAssets(assets.base) : d;
  return {
    wasm: assets.wasm ? url(assets.wasm) : base.wasm,
    wasmThreads: assets.wasmThreads ? url(assets.wasmThreads) : base.wasmThreads,
    // A module named outright has no variant beside it unless one is named too.
    wasmSimd: assets.wasmSimd !== undefined ? (assets.wasmSimd ? url(assets.wasmSimd) : null) : assets.wasm ? null : base.wasmSimd,
    wasmThreadsSimd: assets.wasmThreadsSimd !== undefined ? (assets.wasmThreadsSimd ? url(assets.wasmThreadsSimd) : null) : assets.wasmThreads ? null : base.wasmThreadsSimd,
    worker: assets.worker ? url(assets.worker) : base.worker,
    gpuAgent: assets.gpuAgent ? url(assets.gpuAgent) : base.gpuAgent,
    canary: assets.canary ? url(assets.canary) : base.canary,
  };
}

/** Options that moved under `unstable` are refused with a `TypeError` that names them when passed at the top level, so a moved tuning option is not silently ignored. */
function refuseMoved(options: Record<string, unknown>, names: readonly string[], where: string, into: string): void {
  const moved = names.filter((name) => options[name] !== undefined);
  if (moved.length) {
    throw new TypeError(`pnp: ${where}: ${moved.join(", ")} moved into the \`${into}\` option (outside the package's semantic versioning; see @cardananium/prover-web/unstable): pass { ${into}: { ${moved.join(", ")} } }`);
  }
}

function defaultWorkerFactory(): WorkerFactory {
  if (typeof Worker === "undefined") {
    throw new Error("pnp: this host has no Worker constructor; pass Prover.create({worker}) (Node: worker_threads behind the WorkerLike shape)");
  }
  return (u, o) => new Worker(u, o) as unknown as WorkerLike;
}

/**
 * The GPU agent on a shared ring (`web/ext/offscreen.js`'s `startGpu`, as a
 * function): the agent worker owns the `GPUDevice` — `mapAsync` resolves on
 * its owner's event loop and the prover blocks on `Atomics.wait` inside one
 * wasm call, so the two cannot be one agent. Best-effort: no adapter, no
 * isolation, or no `ready` within `timeoutMs` gives `ring: null` and a reason.
 */
/** The size at which `gpu: "auto"` probes the GPU: the MSM of the smallest built-in circuit (k=13). */
const GPU_PROBE_LOG_N = 13;

/**
 * The canary's run: a throwaway worker asked to hold `bytes` for `holdMs`,
 * terminated as soon as it answers (or does not). "unavailable" where it did
 * not start (its script did not load, a factory that cannot make it);
 * "memory" where the allocation was refused, or the worker died once it had
 * started allocating; "timeout" where it did not answer in `timeoutMs`.
 */
async function runCanary(url: URL, factory: WorkerFactory, bytes: number, holdMs: number, timeoutMs: number, cutMs: number | null, live?: (c: { stop(): void }) => void): Promise<{ verdict: "pass" | "memory" | "timeout" | "unavailable" | "cut"; error?: string }> {
  let w: WorkerLike;
  try {
    w = factory(url, { type: "module", name: "pnp-ring-canary" });
  } catch (err) {
    return { verdict: "unavailable", error: String((err as Error)?.message ?? err) };
  }
  try {
    return await new Promise((resolve) => {
      let started = false;
      const cut = cutMs !== null && cutMs < timeoutMs;
      const t = setTimeout(() => resolve({ verdict: cut ? "cut" : "timeout" }), cut ? Math.max(0, cutMs) : timeoutMs);
      live?.({ stop: () => { clearTimeout(t); w.terminate(); resolve({ verdict: "cut" }); } });
      w.onmessage = (e) => {
        const c = (e.data as { canary?: { started?: boolean; ok?: boolean; memory?: boolean; error?: string } } | null)?.canary;
        if (!c) return;
        if (c.started) { started = true; return; }
        clearTimeout(t);
        resolve(c.ok ? { verdict: "pass" } : c.memory ? { verdict: "memory", error: c.error } : { verdict: "unavailable", error: c.error });
      };
      w.onerror = (e) => {
        clearTimeout(t);
        // Before it started, its script did not load; after, it died allocating.
        resolve(started ? { verdict: "memory", error: e?.message || "the canary's worker died holding the memory" } : { verdict: "unavailable", error: e?.message || "the canary's worker did not start" });
      };
      w.postMessage({ cmd: "canary", bytes, holdMs });
    });
  } finally {
    w.terminate();
  }
}

/**
 * A ring for `profile` and an agent on it, ready; or none, with the reason.
 * `probeBytes`: GPU memory the agent asks its device for before it says it
 * is ready (a grown ring's budget). `memory`: the refusal was the memory's —
 * the ring could not be allocated, or the device refused the buffers.
 */
async function startGpuAgent(agentUrl: URL, profile: { maxN: number; maxBatch: number }, worker: WorkerFactory, timeoutMs = 15000, probeBytes = 0) {
  const out: { ring: SharedArrayBuffer | null; agent: WorkerLike | null; device: string | null; reason: string | null; memory: boolean; ringRefused: boolean; timedOut: boolean } = { ring: null, agent: null, device: null, reason: null, memory: false, ringRefused: false, timedOut: false };
  if (typeof SharedArrayBuffer === "undefined") {
    out.reason = "no SharedArrayBuffer: the page is not cross-origin isolated";
    return out;
  }
  let agent: WorkerLike | null = null;
  try {
    const ring = (makeRing as (maxN: number, maxJobs: number) => SharedArrayBuffer)(profile.maxN, profile.maxBatch);
    agent = worker(agentUrl, { type: "module" });
    const ready = await new Promise<{ ready?: boolean; gpu?: boolean; device?: string; error?: string; reason?: string; memory?: boolean } | null>((resolve) => {
      const t = setTimeout(() => resolve(null), timeoutMs);
      let panic: string | null = null;
      agent!.onmessage = (e) => {
        const d = e.data as { ready?: boolean; panic?: string };
        if (d?.panic) panic = d.panic;
        if (d?.ready) {
          clearTimeout(t);
          resolve(d);
        }
      };
      agent!.onerror = (e) => {
        clearTimeout(t);
        // The panic's text, when the agent's module said it first.
        setTimeout(() => resolve({ error: `${e.message || "its worker failed to start (no message: a script that did not load?)"}${panic ? ` (${panic})` : ""}` }), 0);
      };
      agent!.postMessage({ cmd: "attach", sab: ring, verify: false, profile, ...(probeBytes > 0 ? { probeBytes } : {}) });
    });
    if (!ready || !ready.gpu) {
      out.reason = ready?.error ? `agent error: ${ready.error}` : ready ? (ready.reason ?? "the agent found no GPU device") : "the agent did not report ready";
      // The memory's only when the device said it ran out of memory for the probe's buffers.
      out.memory = !!ready?.memory;
      out.timedOut = ready === null;
      agent.terminate();
      return out;
    }
    out.ring = ring;
    out.agent = agent;
    out.device = ready.device ?? "gpu";
    return out;
  } catch (err) {
    out.reason = `GPU unavailable: ${String(err)}`;
    // A ring the page could not allocate (a SharedArrayBuffer refused): memory, the page's own refusal.
    out.memory = err instanceof RangeError;
    out.ringRefused = err instanceof RangeError;
    agent?.terminate();
    return out;
  }
}

// ---------------------------------------------------------------------------
// One worker session: the worker, the loader's two page-side helpers over it
// (the thread supervisor, the cancel handle), the job in flight.
// ---------------------------------------------------------------------------
interface Job {
  id: number;
  onProgress?: (p: TxProgress) => void;
  onEvent?: (e: ProofEvent) => void;
  onArtefact?: ProverOptions["onArtefact"];
}

/**
 * The liveness check while a call runs: a ping every `PING_EVERY_MS`; the
 * agent taken for gone when `AGENT_SILENT_PINGS` pings in a row are left
 * unanswered and the oldest went out `AGENT_SILENT_MS` ago (its event loop
 * stays free while a request awaits the device); a tick of the page's own
 * later than `PING_LATE_MS` starts the count again.
 */
const PING_EVERY_MS = 1000;
/** Whether limit `a` is at most `b`: by the whole where both know it, else by rows. */
/** Pooled keys let go for room, as several answers of one call reported them: each location once, the first report's bytes. */
function mergeEvicted(a: Array<{ location: string; bytes: number }>, b: Array<{ location: string; bytes: number }> | undefined): Array<{ location: string; bytes: number }> {
  const out = new Map<string, { location: string; bytes: number }>();
  for (const e of [...a, ...(b ?? [])]) if (!out.has(e.location)) out.set(e.location, e);
  return [...out.values()];
}

function lowerLimit(a: { maxN: number; footprintBytes?: number | null }, b: { maxN: number; footprintBytes?: number | null }): boolean {
  return a.footprintBytes != null && b.footprintBytes != null ? a.footprintBytes <= b.footprintBytes : a.maxN <= b.maxN;
}

/** The canary's hold, and how long its answer is waited for. */
const CANARY_HOLD_MS = 1000;
const CANARY_TIMEOUT_MS = 20_000;
/** The module's own codes of a proof that did not verify and a read that failed: what a lost device can cause. */
const TX_VERIFY = -24, TX_IO = -25;
/** The module's code for a transaction whose proofs' memory floor is over the memory budget (`pnpw_tx_error_code`). */
const TX_BUDGET = -27;
/** Canaries a growth runs at most looking for the largest memory budget below a refused plan (the full plan's, or a remembered one's, not counted). */
const RING_SEARCH_CANARIES = 3;
const AGENT_SILENT_MS = 5000;
const AGENT_SILENT_PINGS = 3;
const PING_LATE_MS = 2000;

/** What a call pending when the prover closes settles with. */
const closedError = (before = false) => new PnpCancelledError("terminated", { how: "closed", before });

class Session {
  readonly worker: WorkerLike;
  readonly supervisor: ThreadWorkerSupervisorHandle;
  readonly cancel: ProverCancelHandle;
  caps: WorkerCaps | null = null;
  job: Job | null = null;
  dead: string | null = null;
  private ready: { resolve: (c: WorkerCaps) => void; reject: (e: Error) => void } | null = null;
  private closed: (() => void) | null = null;
  /** The prover was closed: a job still in the worker ends as `PnpCancelledError("terminated", {how: "closed"})`. */
  closing = false;
  /** The worker trapped for its memory (`memoryTrap`): what a grown ring's prover goes back to the create's ring for. */
  memoryTrap = false;
  /** Told the registered keys' sizes by id an answer carries (`keyKs`). */
  onKeyKs: ((ks: Record<string, number>) => void) | null = null;
  private nextId = 1;

  constructor(worker: WorkerLike, private readonly log: (s: string) => void) {
    this.worker = worker;
    this.supervisor = new ThreadWorkerSupervisor(worker, (err: Error) => this.fail(err));
    this.cancel = new ProverCancel(worker);
    worker.onmessage = (e) => this.dispatch(e.data as WorkerMessage);
  }

  private dispatch(m: WorkerMessage) {
    if (!m || typeof m !== "object") return;
    // Order matters: the cancel handle reads the cell off `pnpThreadsReady`
    // (and consumes a bare `pnpCancelCell`); the supervisor consumes the
    // pool's messages and spawns the threads the worker asks for.
    if (this.cancel.handle(m)) return;
    if (this.supervisor.handle(m)) return;
    if ("pnpProgress" in m) return void this.job?.onProgress?.(m.pnpProgress);
    if ("pnpEvent" in m) return void this.job?.onEvent?.(m.pnpEvent);
    if ("pnpArtefact" in m) return void this.job?.onArtefact?.(m.pnpArtefact);
    if ("pnpLog" in m) return this.log(m.pnpLog);
    if ("pnpClosed" in m) return void this.closed?.();
    // Buffers handed back by the worker to be collected here: nothing to do with them.
    if ("pnpRelease" in m) return;
    if ("pnpReady" in m) {
      this.caps = m.pnpReady;
      this.ready?.resolve(m.pnpReady);
      this.ready = null;
      return;
    }
    if ("pnpInitError" in m) {
      this.ready?.reject(new Error(m.pnpInitError));
      this.ready = null;
      return;
    }
  }

  private fail(err: Error) {
    this.dead = err.message;
    this.ready?.reject(err);
    this.ready = null;
    // A worker that died mid-job: `ProverCancel` resolves its waiter with null on terminate.
    this.cancel.terminate();
  }

  init(req: InitRequest, { onArtefact, signal }: { onArtefact?: ProverOptions["onArtefact"]; signal?: AbortSignal } = {}): Promise<WorkerCaps> {
    if (signal?.aborted) return Promise.reject(new PnpCancelledError("cancelled", { before: true }));
    const onAbort = () => this.fail(new PnpCancelledError("cancelled", { before: false }));
    signal?.addEventListener("abort", onAbort, { once: true });
    return new Promise<WorkerCaps>((resolve, reject) => {
      this.ready = { resolve, reject };
      this.job = { id: 0, onArtefact };
      try {
        try {
          this.worker.postMessage({ pnpInit: req } satisfies WorkerRequest);
        } catch (err) {
          // A `WebAssembly.Module` that this host cannot clone into the
          // worker (a `DataCloneError`): the worker compiles from `wasm`
          // itself, as before. Anything else is the error.
          if (!req.module) throw err;
          this.log(`prover: the compiled module could not be handed to the worker (${String((err as Error)?.message ?? err)}); it compiles from ${req.wasm}`);
          this.worker.postMessage({ pnpInit: { ...req, module: null, importedMin: null, moduleBytes: null } } satisfies WorkerRequest);
        }
      } catch (err) {
        this.ready = null;
        reject(err as Error);
      }
    }).finally(() => {
      this.job = null;
      signal?.removeEventListener("abort", onAbort);
    });
  }

  /** One job through `ProverCancel.run`: post, wait for `pnpDone`, cancel on abort or deadline. */
  async run<T extends Extract<WorkerDone, { ok: true }>>(make: (id: number) => WorkerRequest, job: Omit<Job, "id">, opts: { signal?: AbortSignal; deadlineMs?: number | null }): Promise<T> {
    // Refused before any work, as the loader refuses it: `ProverCancel.follow` on
    // a signal that is already aborted would cancel a job that was never posted.
    if (opts.signal?.aborted) throw new PnpCancelledError("cancelled", { before: true });
    const id = this.nextId++;
    this.job = { id, ...job };
    try {
      const request = make(id);
      // `ProverCancel.run` posts without a transfer list: a transaction goes
      // page -> worker as a copy (kilobytes); the worker transfers the proven
      // bytes' buffer back.
      const done = await this.cancel.run<WorkerDone>(request, { signal: opts.signal, deadlineMs: opts.deadlineMs ?? null });
      if (done.keyKs) this.onKeyKs?.(done.keyKs);
      // Keys the pool let go for room before the call failed ride on its rejection (`evicted`), as on a result.
      const evicted = <E extends Error>(e: E): E => (!done.ok && done.evicted?.length ? Object.assign(e, { evicted: done.evicted }) : e);
      if (!done.ok && (done.reason === "cancelled" || done.reason === "deadline")) {
        // The worker reported a cancel `ProverCancel` did not ask for (its own clock fired first).
        this.dead = done.reason;
        throw evicted(new PnpCancelledError(done.reason, { how: "cell", result: done, latencyMs: done.cancelLatencyMs ?? undefined }));
      }
      if (!done.ok) {
        if (done.ringWanted) throw new RingWantedError(done.ringWanted.k, done.error ?? "pnp: a larger GPU ring is wanted");
        if (done.keysWanted) throw evicted(new KeysWantedError(done.keysWanted, done.error ?? "pnp: the pool lacks supplied keys"));
        if (done.uploadLost) throw Object.assign(new Error(done.error ?? "pnp: the key upload was lost: begin it again"), { name: "PnpUploadLostError" });
        if (done.uploadBusy) throw Object.assign(new Error(done.error ?? "pnp: a part of the key is being written by another upload: begin again when it ends"), { name: "PnpUploadBusyError" });
        if (done.condemned) {
          this.dead = "trap";
          this.memoryTrap = !!done.memoryTrap;
        }
        if (done.scratchLimit) throw evicted(new PnpScratchLimitError(done.error ?? `pnp: ${done.op} failed`, done.detail ?? ""));
        if (done.storageFull) throw evicted(new PnpStorageFullError(done.error ?? `pnp: ${done.op} failed`));
        // The module's own code and whether the bridge gave the agent up meanwhile: what tells a failure the lost agent caused from the call's own.
        throw evicted(Object.assign(new Error(done.error ?? `pnp: ${done.op} failed`), { txCode: done.txCode, gpuGaveUp: done.gpuGaveUp === true }));
      }
      return done as T;
    } catch (err) {
      if (this.closing) throw closedError();
      if (err instanceof PnpCancelledError) this.dead = err.reason ?? "cancelled";
      throw err;
    } finally {
      this.job = null;
    }
  }

  close() {
    this.dead ??= "closed";
    this.closing = true;
    // A worker still starting: its start settles as the close.
    this.ready?.reject(closedError(true));
    this.ready = null;
    // A job still running in the worker cannot read the close: the worker is ended with its threads and their memory, and the job's call settles (`PnpCancelledError`, how "closed").
    if (this.job) {
      this.cancel.terminate();
      this.supervisor.dispose();
      return;
    }
    try { this.worker.postMessage({ pnpClose: true } satisfies WorkerRequest); } catch { /* already gone */ }
    // Give the worker its turn to close the handles, then reap it.
    setTimeout(() => this.supervisor.dispose(), 50);
  }

  /** Close, and resolve once the worker says its handles are closed (`{pnpClosed}`) or after `timeoutMs`: what a worker started next over the same pool needs, an OPFS handle being one owner's at a time. */
  closeAndWait(timeoutMs = 3000): Promise<void> {
    return new Promise<void>((resolve) => {
      const t = setTimeout(done, timeoutMs);
      function done() { clearTimeout(t); resolve(); }
      this.closed = done;
      this.dead ??= "closed";
      try { this.worker.postMessage({ pnpClose: true } satisfies WorkerRequest); } catch { done(); }
    }).finally(() => this.supervisor.dispose());
  }
}

// ---------------------------------------------------------------------------
// The page's prover.
// ---------------------------------------------------------------------------
/** Distinguishes the provers of one page (their upload tokens). */
let proverSeq = 0;

export class Prover {
  readonly keys: KeyManagerApi;
  readonly options: Readonly<ProverOptions>;
  readonly assets: AssetUrls;
  readonly network: string;
  readonly manifest: Manifest;
  readonly caps: ProverCaps;
  private readonly init: InitRequest;
  private readonly workerFactory: WorkerFactory;
  private readonly log: (s: string) => void;
  /** The module compiled once on this page (`compileModule`), reused by every worker this prover starts; null when a worker compiles its own. */
  private compiled: CompiledModule | null = null;
  /** Modules compiled on the page, by the maximum memory written into them (an owned-memory build's); a streamed build is one for every maximum. */
  private compiledAt = new Map<number, CompiledModule>();
  private session: Session | null = null;
  /** A worker being started (`respawn`): closed with the prover, so its start settles. */
  private starting: Session | null = null;
  private gpuAgent: WorkerLike | null;
  private chain: Promise<unknown> = Promise.resolve();
  private closed = false;
  /** This prover's own token as a key upload's `owner` when the caller names none: its begin again supersedes its own earlier upload. */
  private readonly uploadOwner = `prover-${Date.now().toString(36)}-${(++proverSeq).toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
  /** What `probeBrowser` said at create: the ring is sized again from it when a larger circuit comes. */
  private browser: BrowserProbe | null = null;
  /** The calls in progress, the running one first (`busy`, `cancel()`). */
  private calls: Call[] = [];
  /** The circuit sizes a larger ring was refused for, by a rule that will refuse it again (not an agent that failed to start). */
  private refused = new Set<number>();
  /** The call whose steps run now (the serial queue's head), for `cancel()`. */
  private running: Call | null = null;
  /** Agents for a larger ring that did not start, in a row, and when the next may be tried: a device that does not answer is not waited on at every call. */
  private agentFailures = 0;
  private agentRetryAt = 0;
  /** Locations the worker put into the call for want of room: sent as bytes, not hashed for a reference first. A location leaves it when the pool takes its key again, and all do when storage is freed through `keys`. */
  private framed = new Set<string>();
  /** The create's ring profile: what the prover goes back to when a grown ring's agent or worker is lost. */
  private createProfile: ExecutionProfile | null = null;
  /** The ring's markers and remembered limits in the origin's storage (`ring-marks.ts`); null without a GPU ring. */
  private marks: RingMarks | null = null;
  private browserTag = "";
  private deviceMemory: number | null = null;
  private originLimit: RingLimit | null = null;
  private sessionLimit: { maxN: number; k: number; reason: string; footprintBytes: number | null } | null = null;
  /** The memory budget and the module's maximum memory given at create: the top of the ring's ladder, and the plan a fall back to the ring made at create returns to. */
  private createTotalBytes = 0;
  private createMaxPages = 0;
  /** The canary while it holds its memory: `stop` ends its worker and its wait. */
  private liveCanary: { stop(): void } | null = null;
  /**
   * What the origin remembers of a circuit's plan (by k; null: nothing): the
   * memory budget its ladder settled on below the full plan, and the least a
   * transaction's memory floor allows (`ring-marks.ts`), read once a session.
   */
  private planMemos = new Map<number, { totalBytes: number | null; floorBytes: number | null } | null>();
  /** A registered key's circuit size by its id, as the worker found it (`keyKs`): what a call naming it plans its ring by. */
  private keyIdK = new Map<string, number>();
  /** A pooled key's circuit size by its prover key's SHA-256, as an upload found it: what a call naming it by reference without `k` plans its ring by. */
  private pooledK = new Map<string, number>();
  /** Plans (`<rows>@<totalBytes>`) whose canary passed in this session: not held again. */
  private canaryPassed = new Set<string>();
  /** The worker's linear memory as last reported: what the canary does not hold again. */
  private workerMemBytes = 0;
  /** Silences of a grown ring's agent this session, by ring size: the second at a size is a session limit there. */
  private silences = new Map<number, number>();
  /**
   * The agent was found gone during the call in flight, and how: `signal`
   * "loss" for one the agent or the browser said (a worker error, a lost
   * device, a trap), "silence" for pings it left unanswered (no limit at
   * all: it may be alive and slow). Recovered when that call ends.
   */
  private agentDown: { reason: string; memory: boolean; signal: "loss" | "silence"; maxN: number; k: number | null; grown: boolean; footprintBytes: number | null } | null = null;
  /** Pings sent and not answered, by sequence: when each went out. */
  private pings = new Map<number, number>();
  private pingSeq = 0;
  private lastTick = 0;
  private pinger: ReturnType<typeof setInterval> | null = null;
  private pageHide: (() => void) | null = null;
  private pageWake: ((e?: { persisted?: boolean }) => void) | null = null;
  private clearable = false;
  /** The marker of the call in flight, to write again when a page comes back from the back/forward cache. */
  private liveMark: Parameters<RingMarks["mark"]>[0] | null = null;

  private constructor(options: ProverOptions, assets: AssetUrls, init: InitRequest, caps: ProverCaps, workerFactory: WorkerFactory, gpuAgent: WorkerLike | null, log: (s: string) => void) {
    this.keys = keyManagerClient((method, args) => this.serial(async () => {
      if (["remove", "clear", "prune", "setQuota"].includes(method)) this.framed.clear();
      const session = await this.live();
      const done = await session.run<Extract<WorkerDone, { op: "keys"; ok: true }>>(
        id => ({ pnpKeys: { id, method, args } }), {}, {},
      );
      return done.result;
    }));
    this.options = Object.freeze({ ...options });
    this.assets = assets;
    this.network = init.network;
    this.manifest = manifestFor(init.network);
    this.init = init;
    this.caps = caps;
    this.workerFactory = workerFactory;
    this.gpuAgent = gpuAgent;
    this.log = log;
  }

  /**
   * Create a prover. It spawns the worker, loads the module under its
   * maximum memory, opens the pool, fetches, verifies and attaches the
   * deployed set, and starts the threads the page can have and, if asked,
   * the GPU agent. Resolves once the worker reports ready. Rejects with the
   * worker's reason: a module that will not load, a mirror that does not
   * answer, or a digest that does not match. For an artefact the reason is
   * the text of `PnpArtefactError`, which names the file.
   */
  static async create(options: ProverOptions = {}): Promise<Prover> {
    refuseMoved(options as Record<string, unknown>, UNSTABLE_PROVER_OPTIONS, "Prover.create", "unstable");
    const unstable = options.unstable ?? {};
    const log = options.log ?? (() => {});
    const assets = resolveAssets(options.assets);
    const network = options.network ?? "ledger-9";
    manifestFor(network); // throws by name for an unknown network before a worker exists
    const workerFactory = options.worker ?? defaultWorkerFactory();
    const isolated = typeof crossOriginIsolated === "boolean" ? crossOriginIsolated : false;
    const browser = await probeBrowser("page");
    const hardware = Math.max(1, Math.floor(browser.hardware_concurrency ?? 1));
    // Threads: the profile's choice unless a count is asked for; never more than one without isolation.
    const requested = options.threads ?? 0;
    let threads: number;
    let threadsReason: string | null = null;
    if (!isolated || typeof SharedArrayBuffer === "undefined") {
      threads = 1;
      if (requested !== 1) threadsReason = "not cross-origin isolated: no SharedArrayBuffer, so one thread (serve COOP: same-origin and COEP: require-corp)";
    } else if (requested === 0) {
      threads = executionProfile(browser, options.profile ?? {}).threads;
    } else {
      threads = Math.max(1, Math.min(requested, hardware));
      if (threads !== requested) threadsReason = `clamped to hardwareConcurrency (${hardware})`;
    }
    const totalBytes = options.totalBytes ?? defaultTotalBytes(browser.device_memory_gib);
    const maxPages = options.maxPages ?? pagedMaxPages({ budgetBytes: totalBytes, threads });
    // The GPU: the ring is sized from the profile and the agent started on it; the worker installs the backend.
    let ring: SharedArrayBuffer | null = null;
    let gpuAgent: WorkerLike | null = null;
    let profile: ExecutionProfile | null = null;
    // `"auto"` unless the page said: the agent is started where the browser
    // has WebGPU at all, and the worker asks the device whether it wins.
    const gpuMode: boolean | "auto" = options.gpu ?? "auto";
    const hasWebGpu = typeof navigator !== "undefined" && "gpu" in navigator;
    const tryGpu = gpuMode === true || (gpuMode === "auto" && hasWebGpu);
    const gpuCaps: ProverCaps["gpu"] = {
      ring: false, installed: false, ntt: false, nttFlight: false, nttMany: false, split: false, device: null, probe: null, nttFloor: null, nttListFloor: null, nttListMin: null,
      ringMaxN: null, ringBytes: null, ringGrownForK: null, ringReason: null, ringLimit: null, ringCanary: null, ringPlan: null,
      reason: tryGpu ? null : gpuMode === false ? "not asked for" : "no WebGPU in this browser",
    };
    if (tryGpu) {
      try {
        profile = executionProfile(browser, options.profile ?? {});
      } catch (err) {
        gpuCaps.reason = `profile: ${String(err)}`;
      }
      if (profile) {
        const gpu = await startGpuAgent(assets.gpuAgent, profile, workerFactory);
        ring = gpu.ring;
        gpuAgent = gpu.agent;
        gpuCaps.ring = !!ring;
        gpuCaps.device = gpu.device;
        gpuCaps.reason = gpu.reason;
        if (ring) {
          gpuCaps.ringMaxN = profile.maxN;
          gpuCaps.ringBytes = profile.ringBytes + profile.agentInputBytes;
        }
      }
    }
    // The module: the SIMD build where the engine validates WebAssembly SIMD
    // and the host serves it, the plain one otherwise (`pickModule`: one
    // HEAD; a bundle without the SIMD builds, or a `file:` URL, loads the
    // plain module, not an error).
    const plain = threads > 1 ? assets.wasmThreads : assets.wasm;
    const simd = threads > 1 ? assets.wasmThreadsSimd : assets.wasmSimd;
    const picked: { url: string } = simd
      ? await pickModule((name: string) => (name.endsWith("_simd.wasm") ? simd.href : plain.href), { threads })
      : { url: plain.href };
    const init: InitRequest = {
      wasm: picked.url,
      maxPages,
      threads,
      ring,
      profile: profile ? { ...profile } : null,
      gpuMinPoints: unstable.gpuMinPoints ?? profile?.minPoints ?? 8192,
      gpuNttMinLogN: unstable.gpuNttMinLogN ?? "auto",
      keyIndexForms: unstable.keyIndexForms ?? "auto",
      txProverKind: unstable.txProverKind ?? "paged",
      gpuWindows: unstable.gpuWindows ?? true,
      gpuNttFlight: unstable.gpuNttFlight ?? true,
      gpuNttMany: unstable.gpuNttMany,
      gpuSplit: unstable.gpuSplit,
      // null is an answer here ("no lists' floor"), not an absence: only an option not given takes the default.
      gpuNttListMinLogN: unstable.gpuNttListMinLogN === undefined ? "auto" : unstable.gpuNttListMinLogN,
      gpuNttProbe: unstable.gpuNttProbe,
      gpuProbeLogN: gpuMode === "auto" ? GPU_PROBE_LOG_N : 0,
      network,
      source: options.source ?? null,
      fetch: options.fetch ?? true,
      paths: options.paths,
      store: options.store ?? { kind: "opfs" },
      totalBytes,
      scratchLimitBytes: options.scratchLimitBytes ?? null,
      scratchSealing: options.scratchSealing,
      ledger: options.ledger,
      verbose: !!options.log,
      suppliedKeyBlobMinBytes: unstable.suppliedKeyBlobMinBytes,
    };
    const caps: ProverCaps = {
      crossOriginIsolated: isolated,
      threads: { requested, running: 1, reason: threadsReason },
      gpu: gpuCaps,
      module: { url: init.wasm, abi: 0, tx: false, bytes: 0, maxPages, compiled: "worker", streamed: false },
      ledger: null,
      ledgerReason: null,
      cancel: isolated ? "cell" : "terminate",
      store: init.store.kind,
      attached: null,
      artefacts: null,
    };
    const prover = new Prover(options, assets, init, caps, workerFactory, gpuAgent, log);
    prover.browser = browser;
    if (ring && profile) await prover.ringMemory(profile);
    // Compile once, here: streamed for the threads build (its memory is
    // imported, so its bytes are not rewritten), from bytes for the
    // single-threaded one (`capOwnedMemory` at this maximum memory first). A
    // `file:` URL (Node) and `compile: "worker"` leave it to the worker.
    const compileHere = (options.compile ?? (/^(https?|chrome-extension|moz-extension):$/.test(new URL(init.wasm).protocol) ? "page" : "worker")) === "page";
    if (compileHere) {
      try {
        prover.compiled = await compileModule({ url: init.wasm, maxPages, keepBytes: true });
        // Kept by maximum memory: a fall back to the create's plan reuses this one, a smaller plan compiles from the bytes kept here.
        prover.compiledAt.set(maxPages, prover.compiled);
        caps.module.compiled = "page";
        caps.module.streamed = prover.compiled.streamed;
        log(`prover: module compiled on the page${prover.compiled.streamed ? " (streamed)" : ""}${prover.compiled.bytes ? `, ${(prover.compiled.bytes / MiB).toFixed(2)} MiB` : ""}`);
      } catch (err) {
        if (options.signal?.aborted) { prover.close(); throw new PnpCancelledError("cancelled", { before: true }); }
        log(`prover: compiling the module on the page failed (${String((err as Error)?.message ?? err)}); the worker compiles it`);
        prover.compiled = null;
      }
    }
    try {
      prover.session = await prover.respawn(options.onArtefact, options.signal);
    } catch (err) {
      prover.close();
      throw err;
    }
    return prover;
  }

  private async respawn(onArtefact?: ProverOptions["onArtefact"], signal?: AbortSignal): Promise<Session> {
    const session = new Session(this.workerFactory(this.assets.worker, { type: "module", name: "pnp-prover" }), this.log);
    session.onKeyKs = (ks) => { for (const [id, k] of Object.entries(ks)) this.keyIdK.set(id, k); };
    this.starting = session;
    try {
      // The page's Module rides on every init — the first worker's and each
      // fresh one's after a cancel — so no worker compiles what this page
      // already has.
      const c = this.compiled;
      const req: InitRequest = c ? { ...this.init, module: c.module, importedMin: c.importedMin, moduleBytes: c.bytes } : this.init;
      const w = await session.init(req, { onArtefact, signal });
      if (this.closed) {
        session.close();
        throw closedError(true);
      }
      this.caps.module = { url: this.init.wasm, abi: w.abi, tx: w.tx, bytes: w.moduleBytes || c?.bytes || 0, maxPages: w.maxPages, compiled: w.compiled, streamed: w.compiled === "page" && !!c?.streamed };
      this.workerMemBytes = w.memBytes ?? 0;
      this.caps.ledger = w.ledger;
      this.caps.ledgerReason = w.ledgerReason;
      this.caps.threads.running = w.threads;
      if (w.threadsReason) this.caps.threads.reason = w.threadsReason;
      else if (this.init.threads > 1 && w.threads < this.init.threads) this.caps.threads.reason = `the module started ${w.threads} of ${this.init.threads} threads`;
      this.caps.gpu.installed = w.gpu;
      this.caps.gpu.ntt = w.ntt;
      this.caps.gpu.nttFlight = w.nttFlight ?? false;
      this.caps.gpu.nttMany = w.nttMany ?? false;
      this.caps.gpu.split = w.split ?? false;
      this.caps.gpu.probe = w.gpuProbe ?? null;
      // The transform floor is asked once a `Prover`: a fresh worker after a
      // cancel installs the answer the first one got, without probing again.
      if (w.nttFloor) {
        this.caps.gpu.nttFloor = w.nttFloor;
        this.init.gpuNttMinLogN = w.nttFloor.floor;
      }
      // The lists' floor likewise: asked by the worker that had the
      // transforms' floor answered, its own answer — a floor or none —
      // installed by a fresh one.
      if (w.nttListFloor) this.caps.gpu.nttListFloor = w.nttListFloor;
      this.caps.gpu.nttListMin = w.nttListMin ?? null;
      if (this.init.gpuNttListMinLogN === "auto" && (w.nttFloor || w.nttListFloor)) this.init.gpuNttListMinLogN = w.nttListMin ?? null;
      // A device that lost its probe (`gpu: "auto"`) is let go: the worker
      // has given the bridge up, the agent and its device go with it.
      // So is one the transform probe found gone (`nttFloor`, after an MSM
      // probe it won or none).
      const lostNtt = w.nttFloor?.probes.find((p) => !p.answered);
      if (this.caps.gpu.ring && !w.gpu && (w.gpuProbe || lostNtt)) {
        const p = w.gpuProbe;
        this.caps.gpu.reason = !p || (p.answered && p.agrees && p.gpuMs < p.cpuMs) ? `transform probe: the agent did not take the transform of 2^${lostNtt?.logN}`
          : !p.answered ? "probe: the agent did not answer"
          : !p.agrees ? "probe: the device's answer was not the pool's"
          : `probe: the device took ${p.gpuMs.toFixed(1)} ms for 2^${Math.log2(p.n)} points, the pool ${p.cpuMs.toFixed(1)} ms`;
        this.gpuAgent?.terminate();
        this.gpuAgent = null;
      }
      this.caps.cancel = w.cancelCell ? "cell" : "terminate";
      this.caps.attached = w.attached;
      this.caps.artefacts = w.artefacts;
      return session;
    } catch (err) {
      session.supervisor.dispose();
      throw err;
    } finally {
      if (this.starting === session) this.starting = null;
    }
  }

  // -------------------------------------------------------------------------
  // The ring's memory: what a grown ring is allowed after a kill, a refusal
  // or a loss, and the agent watched while a call runs.
  // -------------------------------------------------------------------------

  /**
   * At create, with the create's ring and agent: the origin's markers and
   * limits. A marker no live context holds is what the last session at that
   * size left when it ended without clearing it — killed, probably for
   * memory — and becomes a limit; a limit in force is shown in caps.
   */
  private async ringMemory(profile: ExecutionProfile): Promise<void> {
    this.createProfile = { ...profile };
    this.createTotalBytes = this.init.totalBytes ?? 0;
    this.createMaxPages = this.init.maxPages;
    const store = this.init.store;
    this.marks = new RingMarks(store.kind === "opfs" ? `opfs:${store.prefix ?? "pnp-tx-"}` : `module:${store.url}`);
    this.browserTag = browserVersion();
    this.deviceMemory = this.browser?.device_memory_gib ?? null;
    const left = await this.marks.takeLeftover();
    if (left) {
      const what = `the last session ${left.phase === "canary" ? "holding the canary of" : left.phase === "grow" ? "growing the ring to" : "proving on"} a ${left.maxN}-row ring for a k=${left.k} circuit ended without clearing its marker (${new Date(left.at).toISOString()})`;
      // A context that could not clear its marker synchronously (a worker's, a page whose localStorage refused it) may
      // have left it on an ordinary close or navigation: such a marker counts on its repeat within the period.
      const count = left.sync === false ? await this.marks.leftover({ maxN: left.maxN, at: left.at }, this.now()) : 1;
      if (left.sync !== false || count >= 2) {
        const reason = `${what}: killed, probably for memory${left.sync === false ? ` (the ${count}${count === 2 ? "nd" : "th"} such marker of a context that could not clear it synchronously)` : ""}`;
        await this.marks.setLimit({ maxN: left.maxN, k: left.k, reason, at: left.at, browser: left.browser, deviceMemory: left.deviceMemory, footprintBytes: left.footprintBytes ?? null }, this.now());
        this.log(`prover: ${reason}`);
      } else {
        this.log(`prover: ${what}, by a context that could not clear it synchronously: counted, a limit on its repeat`);
      }
    }
    this.originLimit = await this.marks.limit(this.now(), this.browserTag, this.deviceMemory);
    this.showLimit();
    if (this.caps.gpu.ringLimit) this.caps.gpu.ringReason = this.limitText(this.caps.gpu.ringLimit);
    this.watch(this.gpuAgent);
    const target = globalThis as { addEventListener?: (t: string, f: (e?: { persisted?: boolean }) => void) => void; document?: { addEventListener?: (t: string, f: () => void) => void } };
    // Whether this context's markers are cleared synchronously when it ends normally: pagehide over localStorage.
    this.clearable = typeof target.addEventListener === "function" && this.marks.kind === "localStorage";
    if (typeof target.addEventListener === "function") {
      // A navigation, a closed tab: the marker goes with the page (synchronously, where the store is localStorage).
      this.pageHide = () => this.marks?.clear();
      target.addEventListener("pagehide", this.pageHide);
      // Back from the back/forward cache with a proof on a grown ring still running: its marker again. Back into view,
      // restored or resumed from being frozen: the page's clock did not run, so the liveness count starts again.
      this.pageWake = (e) => {
        this.restartSilence();
        if (e?.persisted && this.liveMark && this.calls.length > 0) void this.marks?.mark(this.liveMark, this.clearable);
      };
      target.addEventListener("pageshow", this.pageWake);
      target.document?.addEventListener?.("visibilitychange", this.pageWake);
      target.document?.addEventListener?.("resume", this.pageWake);
    }
  }

  /** A marker for the call in flight (kept to be written again after the back/forward cache). */
  private async leaveMark(m: Parameters<RingMarks["mark"]>[0]): Promise<void> {
    this.liveMark = m;
    await this.marks?.mark(m, this.clearable);
  }

  private dropMark(): void {
    this.liveMark = null;
    this.marks?.clear();
  }

  /** The clock a limit is held against (`unstable.ringLimitNowMs`, a test hook). */
  private now(): number {
    return this.options.unstable?.ringLimitNowMs ?? Date.now();
  }

  /** Whether the ring in use is larger than the create's. */
  private grown(): boolean {
    return !!this.createProfile && ((this.init.profile as ExecutionProfile | null)?.maxN ?? 0) > this.createProfile.maxN;
  }

  /** The tighter of the origin's limit (while in its period) and this session's. */
  private limitInForce(): ProverCaps["gpu"]["ringLimit"] {
    const [o, s] = this.limits();
    if (o && (!s || lowerLimit(o, s))) return o;
    return s;
  }

  /** The origin's limit in force and this session's, as caps shows them. */
  private limits(): [NonNullable<ProverCaps["gpu"]["ringLimit"]> | null, NonNullable<ProverCaps["gpu"]["ringLimit"]> | null] {
    const o = this.originLimit && this.now() < this.originLimit.until ? this.originLimit : null;
    const s = this.sessionLimit;
    return [
      o ? { maxN: o.maxN, k: o.k, reason: o.reason, until: o.until, scope: "origin", footprintBytes: o.footprintBytes ?? null } : null,
      s ? { ...s, until: null, scope: "session" } : null,
    ];
  }

  /**
   * The limit that refuses a plan of `maxN` rows and a whole of
   * `footprintBytes`, or null: by the whole where both know it (a plan
   * smaller than the one found short is not refused, whatever its rows: the
   * same block at a smaller memory budget, or a k=20 plan after a k=17 plan
   * was refused), else by rows (the agent's own signals, whose GPU budget is
   * the rows').
   */
  private limiting(maxN: number, footprintBytes: number | null): NonNullable<ProverCaps["gpu"]["ringLimit"]> | null {
    for (const l of this.limits()) {
      if (!l) continue;
      const refused = l.footprintBytes != null && footprintBytes != null ? footprintBytes >= l.footprintBytes : maxN >= l.maxN;
      if (refused) return l;
    }
    return null;
  }

  private showLimit(): void {
    this.caps.gpu.ringLimit = this.limitInForce();
  }

  private limitText(l: NonNullable<ProverCaps["gpu"]["ringLimit"]>): string {
    const what = l.footprintBytes != null ? `no ring plan of ${(l.footprintBytes / MiB).toFixed(0)} MiB in all or more (the ${l.maxN}-row one found short)` : `no ring of ${l.maxN} rows or more`;
    return `${what} ${l.scope === "origin" ? `for this origin until ${new Date(l.until!).toISOString()} (or a new browser version or device memory)` : "for this session"}: ${l.reason}`;
  }

  /** A limit at `maxN` (and the plan's whole, where known): for the origin (`persist`), or for this session. */
  private async remember(maxN: number, k: number, reason: string, persist: boolean, footprintBytes: number | null = null): Promise<void> {
    if (persist && this.marks) {
      this.originLimit = await this.marks.setLimit({ maxN, k, reason, at: Date.now(), browser: this.browserTag, deviceMemory: this.deviceMemory, footprintBytes }, this.now());
    } else {
      const next = { maxN, k, reason, footprintBytes };
      if (!this.sessionLimit || lowerLimit(next, this.sessionLimit)) this.sessionLimit = next;
    }
    this.showLimit();
    this.log(`prover: ${this.limitText(this.limiting(maxN, footprintBytes) ?? this.caps.gpu.ringLimit!)}`);
  }

  /**
   * A refusal at growth that alone is not the origin's — a canary that could
   * not hold the plan, a ring the page could not allocate (a 32-bit renderer
   * refuses fresh allocations its device would hold): a limit for this
   * session, and for the origin on its repeat within the period (the plan's
   * rows and whole the same), so a later session does not hold the same
   * canary again and again.
   */
  private async refusedAtGrowth(maxN: number, k: number, reason: string, footprintBytes: number | null): Promise<void> {
    const times = this.marks ? await this.marks.refusal({ maxN, footprintBytes, at: this.now() }, this.now()) : 1;
    await this.remember(maxN, k, times >= 2 ? `${reason} (the ${times}${times === 2 ? "nd" : "th"} time within the period)` : reason, times >= 2, footprintBytes);
  }

  /** The agent's messages after it is ready: its answers to the liveness check, a lost device, its end. */
  private watch(agent: WorkerLike | null): void {
    if (!agent) return;
    agent.onmessage = (e) => {
      const d = e.data as { pong?: number; lost?: boolean | string; reason?: string | null; memory?: boolean } | null;
      if (d?.pong !== undefined) {
        // Answered: this ping and every one before it.
        for (const seq of this.pings.keys()) if (seq <= d.pong) this.pings.delete(seq);
        if (d.lost) this.agentLost(agent, d.reason ?? "the device was lost", false, "loss");
        return;
      }
      if (typeof d?.lost === "string") this.agentLost(agent, d.lost, !!d.memory, "loss");
    };
    agent.onerror = (e) => this.agentLost(agent, `the agent's worker failed: ${e?.message ?? "error"}`, false, "loss");
  }

  /**
   * While a call runs: the agent asked every second. Silence is counted only
   * over pings that went out, from the oldest one left unanswered, and only
   * while this page's own clock keeps time: a tick that comes late (the
   * page's thread busy, its timers throttled or frozen, the machine asleep)
   * starts the count again, as do the page coming back into view, from the
   * back/forward cache, or from being frozen. The agent is taken for gone
   * only when `AGENT_SILENT_PINGS` pings in a row are unanswered and the
   * oldest of them went out `AGENT_SILENT_MS` ago.
   */
  private ping(): void {
    if (this.pinger || !this.gpuAgent || typeof setInterval !== "function") return;
    this.pings.clear();
    this.lastTick = Date.now();
    this.pinger = setInterval(() => {
      const agent = this.gpuAgent;
      if (!agent || this.calls.length === 0 || this.closed) {
        this.stopPing();
        return;
      }
      const now = Date.now();
      const late = now - this.lastTick > PING_LATE_MS;
      this.lastTick = now;
      if (late) {
        // The page did not keep time: no verdict on what it could not ask. (So a dead agent behind a page whose ticks
        // come late every few seconds is not found here: it is left to the bridge's 60 s timeout, after which the
        // requester gives the agent up and the rest of the proof runs on the CPU.)
        this.pings.clear();
      } else if (this.pings.size >= AGENT_SILENT_PINGS && now - Math.min(...this.pings.values()) > AGENT_SILENT_MS) {
        this.agentLost(agent, `the agent left ${this.pings.size} pings unanswered over ${Math.round((now - Math.min(...this.pings.values())) / 1000)} s`, false, "silence");
        return;
      }
      const seq = ++this.pingSeq;
      this.pings.set(seq, now);
      try { agent.postMessage({ cmd: "ping", seq }); } catch { /* gone: the count says so */ }
    }, PING_EVERY_MS);
    (this.pinger as { unref?: () => void }).unref?.();
  }

  private stopPing(): void {
    if (this.pinger) clearInterval(this.pinger);
    this.pinger = null;
    this.pings.clear();
  }

  /** The page's own time was not kept (it was hidden, frozen, restored, or asleep): unanswered pings say nothing about the agent. */
  private restartSilence(): void {
    this.pings.clear();
    this.lastTick = Date.now();
  }

  /**
   * The agent is gone (its worker failed, its device was lost, it trapped,
   * or it left its pings unanswered): the ring's requesters are answered at
   * once (`abortRing`), so the proof in flight goes on on the CPU with the
   * same bytes instead of waiting out its timeout; the prover goes back to
   * the create's ring with a new agent when the call ends (now, when none
   * runs).
   */
  private agentLost(agent: WorkerLike, reason: string, memory: boolean, signal: "loss" | "silence"): void {
    if (agent !== this.gpuAgent || this.agentDown || this.closed) return;
    const maxN = (this.init.profile as ExecutionProfile | null)?.maxN ?? 0;
    // The agent's own signals (its device lost or out of memory, its worker gone, its silence) are the ring's rows': the
    // GPU budget is theirs at any memory budget, so its limit is by rows, never by the plan's whole.
    this.agentDown = { reason, memory, signal, maxN, k: this.caps.gpu.ringGrownForK, grown: this.grown(), footprintBytes: null };
    this.stopPing();
    const waiting = this.init.ring ? abortRing(this.init.ring) : false;
    this.log(`prover: the GPU agent is gone (${reason})${waiting ? "; the request in flight is answered as lost" : ""}; what the call has left runs on the CPU`);
    if (this.calls.length === 0) void this.serial(() => this.recoverAgent()).catch(() => {});
  }

  /**
   * After the agent was lost: the create's ring with a new agent, and a
   * fresh worker on it. On a grown ring the size is remembered: for the
   * origin only when the loss pointed at memory (the device said it ran out
   * of memory, the agent's module could not grow its memory), for this
   * session for any other loss the agent or the browser said (a lost device,
   * a worker error, a trap) — and not at all for silence alone, which a slow
   * or throttled agent can leave too.
   */
  private async recoverAgent(): Promise<void> {
    const down = this.agentDown;
    if (!down || this.closed) return;
    this.agentDown = null;
    if (down.grown && down.k !== null && down.signal === "loss") {
      await this.remember(down.maxN, down.k, `the GPU agent on a ${down.maxN}-row ring was lost: ${down.reason}`, down.memory, down.footprintBytes);
    } else if (down.grown && down.k !== null) {
      // Silence once is no limit (the agent may only have been slow); a grown agent silent a second time at that size
      // in this session is, for the session only, so each later call does not grow into it again.
      const times = (this.silences.get(down.maxN) ?? 0) + 1;
      this.silences.set(down.maxN, times);
      if (times >= 2) await this.remember(down.maxN, down.k, `the GPU agent on a ${down.maxN}-row ring went silent ${times} times`, false, down.footprintBytes);
    }
    await this.restartAgent(`the GPU agent was lost (${down.reason})`);
  }

  /** The worker trapped for its memory on a grown ring: a limit at that size for the origin, and the create's ring. */
  private async memoryTrapped(maxN: number, k: number): Promise<void> {
    await this.remember(maxN, k, `the worker trapped for its memory on a ${maxN}-row ring`, true, this.caps.gpu.ringPlan?.footprintBytes ?? null);
    await this.restartAgent(`the worker trapped for its memory on a ${maxN}-row ring`);
  }

  /** The create's ring with a new agent, the old agent let go and the worker retired (the next call starts a fresh one on it). */
  private async restartAgent(why: string): Promise<void> {
    const profile = this.createProfile;
    const old = this.gpuAgent;
    this.gpuAgent = null;
    this.stopPing();
    try { old?.postMessage({ cmd: "trim" }); } catch { /* gone */ }
    old?.terminate();
    const prev = this.session;
    this.session = null;
    if (prev) await prev.closeAndWait();
    if (!profile || this.closed) return;
    const gpu = this.caps.gpu;
    const started = await startGpuAgent(this.assets.gpuAgent, profile, this.workerFactory);
    if (this.closed) { started.agent?.terminate(); return; }
    // The create's plan again: its memory budget and maximum memory with its ring.
    await this.applyPlan(this.createTotalBytes, this.createMaxPages);
    this.init.profile = { ...profile };
    this.init.ring = started.ring;
    gpu.ringGrownForK = null;
    gpu.ringPlan = null;
    if (started.ring && started.agent) {
      this.gpuAgent = started.agent;
      this.watch(started.agent);
      gpu.ring = true;
      gpu.device = started.device;
      gpu.ringMaxN = profile.maxN;
      gpu.ringBytes = profile.ringBytes + profile.agentInputBytes;
      gpu.ringReason = `back on the create's ring (${profile.maxN} rows): ${why}`;
    } else {
      gpu.ring = false;
      gpu.installed = false;
      gpu.ringMaxN = null;
      gpu.ringBytes = null;
      gpu.reason = started.reason;
      gpu.ringReason = `no GPU ring: ${why}, and a new agent did not start (${started.reason})`;
    }
    this.log(`prover: ${gpu.ringReason}`);
    // A call still running (a retry on the create's ring) has its agent watched as the first was.
    if (this.calls.length > 0) this.ping();
  }

  /**
   * The canary before a growth to `rung`: a throwaway dedicated worker (in
   * this renderer) fills, with bytes that do not compress, the memory the
   * rung's plan will hold — the module's maximum memory at its memory budget,
   * the ring and the agent's copy of its inputs — less what the worker's linear
   * memory and the ring in use already hold (they are let go when the ring
   * grows), holds it for `holdMs` and is terminated, so the memory is freed
   * at once. A marker ("canary") stands meanwhile: a renderer killed here
   * leaves it, which the next create takes as the memory's (a limit at that
   * plan's whole: the search starts below it). Returns null to grow (a pass; or a canary that
   * could not start), "cut" where the call ended or the prover closed
   * meanwhile (no verdict on the memory), or why not: an allocation the
   * engine refused, a canary worker that died holding the memory, or no
   * answer in time — each a limit for this session at that plan, kept for
   * the origin when the same plan is refused again within the period (a
   * 32-bit renderer refuses fresh allocations its device would hold, so a
   * first refusal alone is not), and a smaller plan tried.
   */
  private async canary(k: number, rung: RingRung, holdMs: number, timeoutMs: number, call?: Call): Promise<string | null> {
    const next = rung.profile!;
    const current = this.init.profile as ExecutionProfile | null;
    const plannedBytes = rung.maxPages * 65536 + next.ringBytes + next.agentInputBytes;
    const heldBytes = (this.session ? this.workerMemBytes : 0) + (this.init.ring ? (current?.ringBytes ?? 0) + (current?.agentInputBytes ?? 0) : 0);
    const bytes = Math.max(0, plannedBytes - heldBytes);
    await this.leaveMark({ phase: "canary", k, maxN: next.maxN, footprintBytes: rung.footprintBytes, deviceMemory: this.deviceMemory, browser: this.browserTag });
    const ended = () => this.closed || !!call && (call.cancelled || !!call.signal?.aborted);
    // Closed, or the call cancelled, while the marker was written: no canary is started.
    if (ended()) { this.dropMark(); return "cut"; }
    const t0 = Date.now();
    // The call's signal lets a holding canary go at once, as cancel() and close() do.
    const onAbort = () => this.liveCanary?.stop();
    call?.signal?.addEventListener("abort", onAbort, { once: true });
    let answer: Awaited<ReturnType<typeof runCanary>>;
    try {
      answer = await runCanary(this.assets.canary, this.workerFactory, bytes, holdMs, timeoutMs, call ? this.remaining(call) : null, (c) => { this.liveCanary = c; });
    } finally {
      call?.signal?.removeEventListener("abort", onAbort);
      this.liveCanary = null;
    }
    // The test hooks (`unstable.ringCanary.refuseRows` / `refuseBytes`): a canary that held its memory, taken as refused at that size and above.
    const hook = this.options.unstable?.ringCanary || undefined;
    if (answer.verdict === "pass" && typeof hook?.refuseRows === "number" && next.maxN >= hook.refuseRows) {
      answer = { verdict: "memory", error: `RangeError: refused by unstable.ringCanary.refuseRows (${hook.refuseRows}), a test hook` };
    } else if (answer.verdict === "pass" && typeof hook?.refuseBytes === "number" && bytes >= hook.refuseBytes) {
      answer = { verdict: "memory", error: `RangeError: refused by unstable.ringCanary.refuseBytes (${hook.refuseBytes}), a test hook` };
    }
    this.dropMark();
    // Closed, cancelled or past the call's deadline: no verdict on the memory (the caller's check says why).
    if (this.closed || answer.verdict === "cut") return "cut";
    const ms = Date.now() - t0;
    this.caps.gpu.ringCanary = { maxN: next.maxN, totalBytes: rung.totalBytes, bytes, plannedBytes, heldBytes, ms, verdict: answer.verdict };
    const held = `${(bytes / MiB).toFixed(0)} MiB (the planned ${(plannedBytes / MiB).toFixed(0)} MiB at a ${(rung.totalBytes / MiB).toFixed(0)} MiB memory budget less the ${(heldBytes / MiB).toFixed(0)} MiB the worker and the ring in use hold)`;
    this.log(`prover: the canary for a ${next.maxN}-row ring held ${held}: ${answer.verdict} in ${ms} ms${answer.error ? ` (${answer.error})` : ""}`);
    if (answer.verdict === "pass" || answer.verdict === "unavailable") return null;
    const why = answer.verdict === "memory" ? `the canary could not hold ${held}: ${answer.error ?? "refused"}` : `the canary did not answer in time holding ${held}`;
    await this.refusedAtGrowth(next.maxN, k, why, rung.footprintBytes);
    return why;
  }

  /**
   * The worker's next start at `totalBytes` and `maxPages`: a plan at a
   * smaller memory budget (or back to the create's plan) changes the memory
   * budget the paged plan runs at and the module's maximum memory. A module
   * the page compiled with its memory capped (the single-threaded build) is
   * compiled again at the new maximum from the bytes the create kept, the
   * create's module and the one in use the only ones held; the threads build
   * imports its memory and is kept.
   */
  private async applyPlan(totalBytes: number, maxPages: number): Promise<void> {
    if (this.init.totalBytes === totalBytes && this.init.maxPages === maxPages) return;
    this.init.totalBytes = totalBytes;
    const maxMemoryDiffers = this.init.maxPages !== maxPages;
    this.init.maxPages = maxPages;
    // Nothing here reaches the network: a module compiled at this maximum memory before is reused (the create's, on a fall back),
    // another is compiled from the bytes the create kept; a streamed build serves every maximum memory.
    const c = this.compiled;
    if (!maxMemoryDiffers || !c || c.streamed) return;
    const known = this.compiledAt.get(maxPages);
    if (known) {
      this.compiled = known;
      return;
    }
    const source = [...this.compiledAt.values()].find((m) => m.source)?.source ?? c.source;
    if (!source) {
      // No bytes kept (none were): the module compiled at the larger maximum memory serves (its cap above this plan's).
      this.log(`prover: no bytes kept to compile the module at ${maxPages} pages: the one compiled at a larger maximum memory serves`);
      return;
    }
    try {
      const m = await compileModule({ bytes: source, maxPages });
      // Only the create's module and the one in use are kept (each other maximum memory held about 26 MiB besides its code,
      // which the canary does not count): another is compiled again from the kept bytes when a plan needs it.
      for (const pages of [...this.compiledAt.keys()]) if (pages !== this.createMaxPages) this.compiledAt.delete(pages);
      this.compiledAt.set(maxPages, { ...m, source });
      this.compiled = this.compiledAt.get(maxPages)!;
    } catch (err) {
      this.log(`prover: compiling the module at ${maxPages} pages failed (${String((err as Error)?.message ?? err)}): the one compiled before serves`);
    }
  }



  /**
   * Forget the GPU ring sizes found too large for this prover and its
   * origin: the origin's remembered limit and leftover markers for this
   * store, and this session's limits. The next call that brings a larger
   * circuit may grow the ring again, after its canary. Use it when the
   * application knows the device changed, or when a user asks to try again.
   */
  async resetRingLimits(): Promise<void> {
    this.sessionLimit = null;
    this.silences.clear();
    this.originLimit = null;
    this.planMemos.clear();
    await this.marks?.resetLimits();
    this.showLimit();
    this.caps.gpu.ringReason = null;
    this.log("prover: the ring's remembered limits reset");
  }

  /** The worker in use, respawned after a cancel, a deadline, a trap or a death. */
  private async live(): Promise<Session> {
    if (this.closed) throw closedError(true);
    if (this.session && !this.session.dead) return this.session;
    const old = this.session;
    this.session = null;
    if (old) {
      this.log(`prover: starting a fresh worker (the last one ended by ${old.dead})`);
      old.supervisor.dispose();
    }
    const session = await this.respawn();
    // Closed while it started: the worker goes, the call does not run on it.
    if (this.closed) {
      session.close();
      throw closedError(true);
    }
    this.session = session;
    return session;
  }

  /** One job at a time: the worker is blocked for the length of a proof and a second request would only queue behind it. */
  private serial<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.chain.then(fn, fn);
    this.chain = next.catch(() => {});
    return next;
  }

  /** A call begins: busy, cancellable and on its deadline's clock from here, whatever it waits for first. */
  private begin(signal?: AbortSignal, deadlineMs?: number | null, what = "proof"): Call {
    if (deadlineMs != null && !(typeof deadlineMs === "number" && Number.isFinite(deadlineMs) && deadlineMs >= 0)) {
      throw new RangeError(`pnp: deadlineMs must be a non-negative number, not ${deadlineMs}`);
    }
    const call: Call = { cancelled: false, signal, deadlineAt: deadlineMs != null ? Date.now() + deadlineMs : null, what };
    this.calls.push(call);
    this.ping();
    return call;
  }

  private end(call: Call): void {
    this.calls = this.calls.filter((c) => c !== call);
    if (this.running === call) this.running = null;
    if (this.calls.length === 0) this.stopPing();
  }

  /** The call's steps begin (its turn in the queue): `cancel()` aims at it from here. */
  private start(call: Call): void {
    this.running = call;
    this.check(call);
  }

  /**
   * Between the page's steps: a cancel, an aborted signal, a passed
   * deadline or a closed prover ends the call as the worker's would,
   * before anything more is started (`how`: "page"; "closed" for a close).
   * `cut`: the caller's wait was cut at the call's deadline (a timer of what
   * was left of it), so the deadline has passed even where `Date.now()` reads
   * a millisecond short of it.
   */
  private check(call: Call, cut = false): void {
    const stop = (reason: CancelReason, how: "page" | "closed") => {
      const err = new PnpCancelledError(reason, { before: true, how });
      err.message = `pnp: ${call.what} ${reason === "terminated" ? "ended: the prover was closed" : reason}`;
      return err;
    };
    if (this.closed) throw stop("terminated", "closed");
    if (call.cancelled || call.signal?.aborted) throw stop("cancelled", "page");
    if (call.deadlineAt !== null && (cut || Date.now() >= call.deadlineAt)) throw stop("deadline", "page");
  }

  /** What is left of the call's deadline, for the worker's job: null without one. */
  private remaining(call: Call): number | null {
    return call.deadlineAt === null ? null : Math.max(1, call.deadlineAt - Date.now());
  }

  private async tx<T extends Extract<WorkerDone, { ok: true }>>(op: TxRequest["op"], tx: Uint8Array, o: ProveTransactionInPageOptions & EstimateTransactionInPageOptions): Promise<T> {
    if (!(tx instanceof Uint8Array) || tx.length === 0) throw new TypeError(`pnp: ${op}Transaction: tx must be a non-empty Uint8Array`);
    refuseMoved(o as Record<string, unknown>, ["seed"], `${op}Transaction`, "unstable");
    const call = this.begin(o.signal, o.deadlineMs ?? null, op === "prove" ? "proof" : `${op}Transaction`);
    try {
      return await this.serial(async () => {
        try {
          return await this.txSteps<T>(op, tx, o, call);
        } finally {
          // The call ended (answered, failed or cancelled): its marker goes, and an agent lost meanwhile is recovered before the next call.
          this.dropMark();
          if (this.agentDown) await this.recoverAgent().catch((e) => this.log(`prover: recovering the GPU agent failed: ${String(e)}`));
        }
      });
    } finally {
      this.end(call);
    }
  }

  /** A transaction call's steps, in its turn: the ring, the keys, the worker's job, the answers that ask again. */
  private async txSteps<T extends Extract<WorkerDone, { ok: true }>>(op: TxRequest["op"], tx: Uint8Array, o: ProveTransactionInPageOptions & EstimateTransactionInPageOptions, call: Call): Promise<T> {
    this.start(call);
    // The ring a proof's circuits need, made before the worker sees them:
    // the supplied keys' sizes are in their first bytes, a registered key's
    // (`keyIds`) as the worker found it before; one not known yet the worker
    // finds and asks for once — unless no ring can be made, when it is not
    // asked at all.
    let ringFixed = op !== "prove" || !this.growthPossible();
    // Keys named by reference go to the worker as references; their sizes are what they say, or what an upload found.
    const { material, given } = splitInput(o.keys, `${op}Transaction`);
    const { ks, kMax: bytesK } = await suppliedSizes(material);
    const suppliedK = this.refSizes(given, ks, bytesK);
    let kMax = suppliedK;
    for (const id of o.keyIds ?? []) {
      const k = this.keyIdK.get(id);
      if (k !== undefined && (kMax === null || k > kMax)) kMax = k;
    }
    // A ring that could not be made is not asked for again by the worker: the proof runs on the one there is.
    if (op === "prove" && kMax !== null && !(await this.ringForCall(kMax, call)).holds) ringFixed = true;
    this.check(call);
    const { sent, refs, shas } = await splitKeys(material, this.options.unstable?.suppliedKeyBlobMinBytes ?? SUPPLIED_BLOB_MIN_BYTES, ks, () => this.check(call), this.framed);
    Object.assign(refs, given);
    const keyShas: Record<string, [string, string, string]> = {};
    let resends = 0;
    let retried = false;
    let budgetRetries = 0;
    // Pooled keys an attempt let go for room before the loop moved on to another worker: the call's to report.
    const carried: Array<{ location: string; bytes: number }> = [];
    const report = <R>(r: R): R => {
      if (!carried.length) return r;
      const res = (r as { result?: { evicted?: Array<{ location: string; bytes: number }> } }).result;
      if (res && typeof res === "object") res.evicted = mergeEvicted(carried, res.evicted);
      return r;
    };
    for (;;) {
      const s = await this.live();
      this.check(call);
      // A proof on a grown ring leaves its marker until it ends: a renderer killed meanwhile leaves it behind.
      if (op === "prove" && this.grown()) {
        await this.leaveMark({ phase: "prove", k: this.caps.gpu.ringGrownForK ?? 0, maxN: (this.init.profile as ExecutionProfile).maxN, footprintBytes: this.caps.gpu.ringPlan?.footprintBytes ?? null, deviceMemory: this.deviceMemory, browser: this.browserTag });
      }
      const grownMaxN = this.grown() ? (this.init.profile as ExecutionProfile).maxN : null;
      const grownK = this.caps.gpu.ringGrownForK;
      try {
        const done = await s.run<T>(
          (id) => ({ pnpTx: { id, op, again: resends > 0, bytes: tx, keys: sent, keyRefs: refs, keyShas, keyIds: o.keyIds, seed: o.unstable?.seed ?? null, deadlineMs: this.remaining(call), totalBytes: o.totalBytes, scratchLimitBytes: o.scratchLimitBytes ?? null, ringFixed } }),
          { onProgress: o.onProgress, onEvent: o.onEvent },
          { signal: o.signal, deadlineMs: this.remaining(call) },
        );
        const pooled = (done as { result?: { suppliedKeys?: Record<string, { state: string }> } }).result?.suppliedKeys ?? {};
        // The worker's linear memory only grows: its last report is what it holds (the ring's canary does not hold it again).
        const mem = (done as { result?: { memMiB?: number } }).result?.memMiB;
        if (typeof mem === "number" && s === this.session) this.workerMemBytes = Math.max(this.workerMemBytes, Math.round(mem * 1048576));
        // A location leaves `framed` once the pool takes its key again (a fresh worker, storage freed): referenced, not resent, from the next call.
        for (const [location, st] of Object.entries(pooled)) {
          if (st.state === "framed") this.framed.add(location);
          else this.framed.delete(location);
        }
        // The worker's bridge gave a grown ring's agent up (it timed out, or answered lost) without the page seeing it go: the same as a loss.
        if (!this.agentDown && grownMaxN !== null && (done as { result?: { gpuGaveUp?: boolean } }).result?.gpuGaveUp && this.gpuAgent) {
          this.agentDown = { reason: "the worker's bridge gave the agent up (lost, or not answering)", memory: false, signal: "silence", maxN: grownMaxN, k: grownK, grown: true, footprintBytes: null };
          abortRing(this.init.ring);
        }
        return report(done);
      } catch (err) {
        if (carried.length && err && typeof err === "object") Object.assign(err, { evicted: mergeEvicted(carried, (err as { evicted?: Array<{ location: string; bytes: number }> }).evicted) });
        // Once more on the create's ring: a failure the lost agent caused (the bridge gave it up during the call, and the
        // module's code is one a lost device can cause — a proof that did not verify, a read, or none), or a memory trap
        // on a grown ring. A call that failed for its own reason (a witness the circuit rejects) is not posted twice.
        const trapped = s.dead === "trap" && s.memoryTrap && grownMaxN !== null && grownK !== null;
        const code = (err as { txCode?: number }).txCode;
        const ofTheLoss = !!this.agentDown && (err as { gpuGaveUp?: boolean }).gpuGaveUp === true && (code === undefined || code === TX_VERIFY || code === TX_IO);
        // A plan at a smaller memory budget that is under this transaction's floor (the module refuses it before any
        // proof: the floor counts the pool's threads and every proof of the transaction, which the block alone does
        // not): the least memory budget on the way up that the module's estimate fits — doubling, at most the create's —
        // is that circuit's floor, remembered for the origin, and the call tried again on a plan there; where even
        // the create's memory budget does not fit, the call fails now, nothing more started.
        if (code === TX_BUDGET && this.stepDownInForce() && budgetRetries < 4 && grownK !== null) {
          budgetRetries++;
          carried.push(...((err as { evicted?: Array<{ location: string; bytes: number }> }).evicted ?? []));
          // The plan's floor is its own circuit's: a call whose largest circuit is another, or not known (a transfer, a
          // smaller circuit run on this plan, a registered key the worker has not sized), goes back to the create's plan
          // for this call, nothing recorded.
          let callK = suppliedK;
          for (const id of o.keyIds ?? []) {
            const k = this.keyIdK.get(id);
            if (k !== undefined && (callK === null || k > callK)) callK = k;
          }
          if (callK !== grownK) {
            this.log(`prover: the transaction's floor is over the ${((this.init.totalBytes ?? 0) / MiB).toFixed(0)} MiB memory budget of the plan made for k=${grownK}, and the call's largest circuit is ${callK === null ? "not known" : `k=${callK}`}: this call on the create's plan`);
            await this.restartAgent(`a k=${callK ?? "≤15"} call whose transaction's floor is over the plan made for k=${grownK}`);
            ringFixed = true;
            continue;
          }
          const t = this.init.totalBytes ?? 0;
          const floor = await this.floorAbove(t, async (a) => {
            try {
              const r = await s.run<Extract<WorkerDone, { op: "estimate"; ok: true }>>(
                (id) => ({ pnpTx: { id, op: "estimate", again: true, bytes: tx, keys: sent, keyRefs: refs, keyShas, keyIds: o.keyIds, seed: null, deadlineMs: this.remaining(call), totalBytes: a, scratchLimitBytes: o.scratchLimitBytes ?? null, ringFixed: true } }),
                {},
                { signal: o.signal, deadlineMs: this.remaining(call) },
              );
              carried.push(...(r.result.evicted ?? []));
              return true;
            } catch (e) {
              carried.push(...((e as { evicted?: Array<{ location: string; bytes: number }> }).evicted ?? []));
              if (e instanceof PnpCancelledError) throw e;
              return (e as { txCode?: number }).txCode === TX_BUDGET ? false : null;
            }
          });
          if (floor === null) {
            this.log(`prover: the transaction's floor is over the create's ${(this.createTotalBytes / MiB).toFixed(0)} MiB memory budget too: no plan of a k=${grownK} circuit fits it`);
            throw Object.assign(err as Error, { evicted: mergeEvicted(carried, []) });
          }
          await this.rememberPlan(grownK, null, floor, true);
          this.log(`prover: the transaction's floor is over the ${(t / MiB).toFixed(0)} MiB memory budget of the plan for a k=${grownK} circuit: raised to ${(floor / MiB).toFixed(0)} MiB and tried again`);
          if (!(await this.growRing(grownK, call)) && !this.ringHolds(grownK)) ringFixed = true;
          continue;
        }
        if (!retried && !(err instanceof PnpCancelledError) && !(err instanceof KeysWantedError) && !(err instanceof RingWantedError) && (ofTheLoss || trapped)) {
          retried = true;
          ringFixed = true;
          if (trapped && !this.agentDown) await this.memoryTrapped(grownMaxN!, grownK!);
          else await this.recoverAgent();
          this.log(`prover: the ${call.what} failed (${String((err as Error)?.message ?? err).slice(0, 200)}); tried once more on the create's ring`);
          continue;
        }
        // The bytes the pool lacks (or has no room for), with the digests that name them; at most twice: once for the pool, once more for a key the storage then refused.
        // A key the caller named by reference has no bytes here: the caller's to send again (`PnpKeysWantedError`).
        if (err instanceof KeysWantedError) {
          const named = err.locations.filter((location) => given[location]);
          if (named.length) throw keysWanted(named, err);
          if (resends >= 2 || err.locations.some((location) => !material[location])) throw Object.assign(new Error(err.message), { evicted: (err as { evicted?: unknown }).evicted });
          for (const location of err.locations) {
            const m = material[location]!;
            sent[location] = m;
            if (shas[location]) keyShas[location] = shas[location]!;
            delete refs[location];
          }
          resends++;
          continue;
        }
        if (err instanceof RingWantedError && !ringFixed) {
          await this.growRing(err.k, call);
          ringFixed = true;
          continue;
        }
        throw err;
      }
    }
  }

  /** Whether the ring in use holds the paged block of a `2^k` circuit at the memory budget given at create. */
  private ringHolds(k: number): boolean {
    return !!this.init.ring && ringHolds((this.init.profile as ExecutionProfile | null)?.maxN ?? 0, k, this.init.totalBytes ?? 0);
  }

  /** The ladder (`ringLadder`) at this prover's options, and at the memory budget and the module's maximum memory given at create. */
  private ringRungs(k: number): ReturnType<typeof ringLadder> {
    return ringLadder(this.browser!, this.options.profile ?? {}, k, this.createTotalBytes, this.createMaxPages, this.init.threads, this.options.maxPages !== undefined);
  }

  /** A `2^k` circuit's plan at `totalBytes` (`rungAt`): its maximum memory never above a pinned one. */
  private rungAt(k: number, totalBytes: number, step: number): RingRung {
    return rungAt(this.browser!, this.options.profile ?? {}, k, totalBytes, this.init.threads, this.options.maxPages !== undefined ? this.createMaxPages : null, step);
  }

  /** What this origin remembers of a circuit's plan (`planMemos`): read from its storage once a session. */
  private async planMemo(k: number): Promise<{ totalBytes: number | null; floorBytes: number | null } | null> {
    if (this.planMemos.has(k)) return this.planMemos.get(k) ?? null;
    const m = this.marks ? await this.marks.plan(k, this.now(), this.browserTag, this.deviceMemory) : null;
    const memo = m ? { totalBytes: m.totalBytes, floorBytes: m.floorBytes } : null;
    this.planMemos.set(k, memo);
    return memo;
  }

  /**
   * Remember the memory budget a circuit's ladder settled on (null: the one
   * remembered stays) and the least its transactions allow (only raised):
   * for this session, and for the origin where `persist` — a memory floor
   * always (the transaction's own), a memory budget only where the plan
   * above it was refused for the origin (a limit kept for it, a refusal
   * repeated within the period, the device out of memory), so a refusal or a
   * loss that is the session's alone does not keep later sessions off the
   * larger plan.
   */
  private async rememberPlan(k: number, totalBytes: number | null, floorBytes: number | null, persist: boolean): Promise<void> {
    const old = this.planMemos.get(k) ?? null;
    const memo = { totalBytes: totalBytes ?? old?.totalBytes ?? null, floorBytes: Math.max(floorBytes ?? 0, old?.floorBytes ?? 0) || null };
    const same = !!old && old.totalBytes === memo.totalBytes && old.floorBytes === memo.floorBytes;
    this.planMemos.set(k, memo);
    if (persist && !(same && totalBytes === null)) await this.marks?.setPlan({ k, totalBytes, floorBytes, browser: this.browserTag, deviceMemory: this.deviceMemory }, this.now());
  }



  /**
   * Whether any circuit could get a larger ring here: a ring and an agent,
   * growth not switched off, and the smallest circuit that needs more than
   * the create's ring allowed one (the footprint only grows with `k`).
   */
  private growthPossible(): boolean {
    if (!this.init.ring || !this.gpuAgent || !this.browser || (this.options.unstable?.gpuRing ?? "grow") === "fixed") return false;
    for (let k = K_MIN; k <= K_MAX; k++) {
      let l: ReturnType<typeof ringLadder>;
      try { l = this.ringRungs(k); } catch { return false; }
      if (!l.holds) return l.rungs.some((r) => !!r.profile) || (!!l.search && !!this.rungAt(k, l.search.lowBytes, 1).profile);
    }
    return false;
  }

  /**
   * Grow the GPU ring for the paged block of a `2^k` circuit, as far as the
   * device holds it. Each plan is tried behind its canary (`ringLadder`).
   * Returns whether the ring grew.
   *
   * - The plan this origin remembers for the circuit comes first: the
   *   memory budget an earlier search settled on, and never under the least
   *   that a transaction's memory floor allowed.
   * - Without a remembered plan the full plan comes first: exactly the
   *   circuit's block at the memory budget given at create, and never the
   *   largest ring possible.
   * - A plan is refused when its canary cannot hold it, a limit in force
   *   refuses its size, the page cannot allocate the ring, or the GPU
   *   refuses the agent's GPU memory budget.
   * - Where that plan is refused and k ≤ 19: the same block at a smaller
   *   memory budget. The page looks for the largest one the device holds,
   *   because more memory means less scratch. The candidates lie on a
   *   halving grid, down to the least memory budget whose block still holds
   *   the circuit's. Bisection finds the largest, with at most
   *   `RING_SEARCH_CANARIES` canaries per growth, the largest candidate
   *   first and the least last. The memory budget found is remembered for
   *   the session, and for the origin where the plan above it was refused
   *   for the origin.
   * - Where that plan is refused and k ≥ 20: straight to half the block
   *   (2^19 rows at 319 MiB), remembered the same way. Above a memory floor
   *   that a transaction raised, the plan at that floor is used instead.
   * - Every plan must fit the rules: a pinned `profile.memoryBudgetBytes`,
   *   or else a tab's share of the device's memory, or 2^19 rows where the
   *   browser does not report that memory.
   * - When a plan is taken, a new agent starts on a new ring, the old agent
   *   is let go and the worker is retired. The call goes on with a fresh
   *   worker at that plan.
   * - When no plan is taken, the ring in use stays, `caps.gpu.ringReason`
   *   gives the reason, and the proof runs on that ring. The blocks it
   *   cannot hold run on the CPU, with the same bytes. This happens with
   *   `unstable.gpuRing: "fixed"`, when nothing fits, when every plan is
   *   refused, or when an agent does not start.
   * - A refusal by rule alone is remembered for that `k`. An agent that did
   *   not start is tried again later.
   * - A prover closed meanwhile keeps nothing that was started.
   */
  private async growRing(k: number, call?: Call): Promise<boolean> {
    const gpu = this.caps.gpu;
    const current = (this.init.profile as ExecutionProfile | null)?.maxN ?? 0;
    // Held at the create's memory budget (the ladder's top): a plan at a smaller memory budget does not stop a later call from
    // growing back up once nothing refuses it (after resetRingLimits()); with a limit in force the ladder stops at the plan in use.
    if (this.closed || !this.init.ring || !this.gpuAgent || !this.browser || (ringHolds(current, k, this.createTotalBytes || (this.init.totalBytes ?? 0)) && !this.underFloor(k)) || this.refused.has(k)) return false;
    const refuse = (why: string, byRule: boolean) => {
      gpu.ringReason = `k=${k}: ${why}`;
      if (byRule) this.refused.add(k);
      this.log(`prover: the GPU ring stays at ${current} rows for a k=${k} circuit: ${why}`);
      return false;
    };
    if ((this.options.unstable?.gpuRing ?? "grow") === "fixed") return refuse("unstable.gpuRing is \"fixed\"", true);
    let ladder: ReturnType<typeof ringLadder>;
    try {
      ladder = this.ringRungs(k);
    } catch (err) {
      return refuse(`profile: ${String((err as Error)?.message ?? err)}`, true);
    }
    if (ladder.holds) return false;
    const full = ladder.rungs[0]!;
    const memo = await this.planMemo(k);
    if (this.closed) return false;
    const reasons: string[] = [];
    let byRule = true;
    let canaries = 0;
    const t0 = Date.now();
    type Stop = { stop: boolean };
    const mib = (b: number) => `${(b / MiB).toFixed(0)} MiB`;
    // The plans refused in this growth, by their size, and whether the origin now refuses each (a limit kept for it, a
    // refusal repeated within the period, the device out of memory): a plan taken below them is remembered for the
    // origin only where the nearest above it was refused for the origin.
    const sizeOf = (r: RingRung) => r.footprintBytes ?? r.totalBytes;
    const refusedAt: Array<{ size: number; origin: boolean }> = [];
    const refused = (r: RingRung) => {
      const p = r.profile;
      refusedAt.push({ size: sizeOf(r), origin: !!p && this.limiting(p.maxN, r.footprintBytes)?.scope === "origin" });
    };

    // Whether a plan may be taken: no limit in force refuses its size, and its canary passed (once a plan a session).
    // A stop ends the growth: the plan in force is this one, the call ended, the agent backs off.
    const probe = async (rung: RingRung): Promise<boolean | Stop> => {
      const next = rung.profile;
      const plan = `${next?.maxN ?? "?"} rows at a ${mib(rung.totalBytes)} memory budget`;
      if (!next) { reasons.push(`${mib(rung.totalBytes)}: ${rung.reason ?? "no larger ring"}`); refused(rung); return false; }
      // The plan in force is this one (or a larger ring at the same memory budget): nothing to grow.
      if (next.maxN <= current && rung.totalBytes === this.init.totalBytes) return { stop: false };
      // A plan the origin's memory was found short of (a kill, a refusal, a trap, a repeated loss), or this session's — by
      // its whole where known, so a smaller plan of another circuit is not refused needlessly.
      const limit = this.limiting(next.maxN, rung.footprintBytes);
      if (limit) { reasons.push(`${plan}: ${this.limitText(limit)}`); byRule = false; refused(rung); return false; }
      if (call) this.check(call);
      if (Date.now() < this.agentRetryAt) return { stop: refuse(`the last ${this.agentFailures} agent(s) for a larger ring did not start; tried again after ${new Date(this.agentRetryAt).toISOString()}`, false) };
      // The canary first, once a plan a session: the memory the grown ring's plan will hold, held for a second in a throwaway worker.
      const canary = this.options.unstable?.ringCanary;
      const key = `${next.maxN}@${rung.totalBytes}`;
      if (canary === false || this.canaryPassed.has(key)) return true;
      canaries++;
      const verdict = await this.canary(k, rung, canary?.holdMs ?? CANARY_HOLD_MS, canary?.timeoutMs ?? CANARY_TIMEOUT_MS, call);
      if (this.closed) return { stop: false };
      if (call) this.check(call);
      // Cut by the call's deadline (its timer was what was left of the call): the call ends there.
      if (verdict === "cut" && call && !call.cancelled && !call.signal?.aborted) this.check(call, true);
      if (verdict === "cut") return { stop: refuse("the call ended during the canary", false) };
      if (verdict !== null) { reasons.push(`${plan}: ${verdict}`); byRule = false; refused(rung); return false; }
      this.canaryPassed.add(key);
      return true;
    };

    // A remembered memory budget this ladder no longer has (an older version's 2^20 rows at 512 or 320 MiB for k ≥ 20, where
    // the ladder now goes from the full plan to half the block at once): honoured as that plan below the full one, half
    // the block, and the origin's record rewritten to it when it takes.
    let migrated: RingRung | null = null;
    // The plan in force from here: the worker starts again at its memory budget and maximum memory, the caps say so, a plan below
    // the full one is remembered (for the origin behind an origin's refusal: the next session starts there, no search).
    const inForce = async (rung: RingRung, remembered: boolean): Promise<boolean> => {
      const next = rung.profile!;
      await this.applyPlan(rung.totalBytes, rung.maxPages);
      this.init.profile = { ...next };
      gpu.ringMaxN = next.maxN;
      gpu.ringBytes = next.ringBytes + next.agentInputBytes;
      gpu.ringGrownForK = k;
      gpu.ringReason = reasons.length ? `k=${k}: at a ${mib(rung.totalBytes)} memory budget (${reasons.join("; ")})` : remembered ? `k=${k}: at a ${mib(rung.totalBytes)} memory budget, the one this origin's last search for the circuit settled on` : null;
      gpu.ringPlan = { maxN: next.maxN, totalBytes: rung.totalBytes, maxPages: rung.maxPages, footprintBytes: rung.footprintBytes, step: rung.step, canaries, remembered };
      if (rung.totalBytes < full.totalBytes) {
        const above = refusedAt.filter((x) => x.size > sizeOf(rung)).sort((a, b) => a.size - b.size)[0];
        await this.rememberPlan(k, rung.totalBytes, null, !!above?.origin || rung === migrated);
      }
      return true;
    };
    // The plan's agent on its ring, the worker started again on it; false where the page or the device refused the ring.
    const take = async (rung: RingRung, remembered: boolean): Promise<boolean | Stop> => {
      const next = rung.profile!;
      const plan = `${next.maxN} rows at a ${mib(rung.totalBytes)} memory budget`;
      // The same ring at another memory budget (a raised floor, the same block on more or less memory): the agent and its
      // ring stay, nothing allocated; only the worker starts again, at the plan's memory budget and maximum memory.
      const was = this.init.profile as ExecutionProfile | null;
      if (was && this.grown() && this.init.ring && this.gpuAgent && !this.agentDown && was.maxN === next.maxN && was.ringBytes === next.ringBytes && was.agentInputBytes === next.agentInputBytes && was.gpuMemoryBytes === next.gpuMemoryBytes) {
        if (call) this.check(call);
        const old = this.session;
        this.session = null;
        if (old) await old.closeAndWait();
        if (this.closed) return { stop: false };
        await inForce(rung, remembered);
        this.log(`prover: the ${next.maxN}-row ring kept for a k=${k} circuit at a ${mib(rung.totalBytes)} memory budget (maximum memory ${rung.maxPages} pages; the prover's whole ${mib(rung.footprintBytes ?? 0)}) in ${Date.now() - t0} ms, ${canaries} canar${canaries === 1 ? "y" : "ies"}; the worker starts again on it`);
        return true;
      }
      // The marker first: a renderer killed while the ring is made leaves it behind.
      await this.leaveMark({ phase: "grow", k, maxN: next.maxN, footprintBytes: rung.footprintBytes, deviceMemory: this.deviceMemory, browser: this.browserTag });
      if (this.closed) { this.dropMark(); return { stop: false }; }
      const probeBytes = this.options.unstable?.gpuAgentProbeBytes ?? next.gpuMemoryBytes;
      // What is left of the call now, after its canaries.
      const left = call ? this.remaining(call) : null;
      const started = await startGpuAgent(this.assets.gpuAgent, next, this.workerFactory, left === null ? 15000 : Math.min(15000, left), probeBytes);
      const letGo = () => { started.agent?.postMessage({ cmd: "trim" }); started.agent?.terminate(); };
      if (this.closed) { letGo(); return { stop: false }; }
      if (!started.ring || !started.agent) {
        this.dropMark();
        // The wait for the agent was cut by the call's deadline (its timeout was what was left of the call): the
        // call ends at its deadline, and nothing is held against the agent.
        if (call && started.timedOut && left !== null && left < 15000) this.check(call, true);
        // A ring the page could not allocate, or a device that refused the
        // buffers: the memory's — remembered at that size, and a smaller plan
        // tried. Anything else (an agent that did not load or answer) is tried
        // again later, not at every call: 30 s after the first failure,
        // doubling to 15 min.
        if (started.ringRefused) {
          // The page could not allocate the ring (a RangeError): as a refused canary — this session, the origin on a repeat.
          await this.refusedAtGrowth(next.maxN, k, `the ${next.maxN}-row ring could not be allocated: ${started.reason}`, rung.footprintBytes);
          reasons.push(`${plan}: ${started.reason ?? "refused"}`);
          byRule = false;
          refused(rung);
          return false;
        }
        if (started.memory) {
          // The device refused the grown agent's GPU budget: the device's own signal, kept for the origin at once — by
          // rows, as that budget is the ring's at any memory budget (the same rows on less would ask it again).
          await this.remember(next.maxN, k, `the ${next.maxN}-row ring was refused: ${started.reason}`, true, null);
          reasons.push(`${plan}: ${started.reason ?? "refused"} (a memory signal: no such plan for this origin for a while)`);
          byRule = false;
          refused(rung);
          return false;
        }
        this.agentFailures++;
        this.agentRetryAt = Date.now() + Math.min(15 * 60_000, 30_000 * 2 ** (this.agentFailures - 1));
        return { stop: refuse(started.reason ?? "the agent did not start", false) };
      }
      this.agentFailures = 0;
      this.agentRetryAt = 0;
      if (call) {
        try { this.check(call); } catch (err) { letGo(); throw err; }
      }
      // The old worker's handles closed before a new worker opens them.
      const old = this.session;
      this.session = null;
      if (old) await old.closeAndWait();
      if (this.closed) { letGo(); return { stop: false }; }
      this.gpuAgent?.postMessage({ cmd: "trim" });
      this.gpuAgent?.terminate();
      this.gpuAgent = started.agent;
      this.watch(started.agent);
      this.restartSilence();
      // The worker starts again at the plan: its memory budget and maximum memory (at a smaller memory budget, smaller ones) and its ring.
      this.init.ring = started.ring;
      gpu.ring = true;
      gpu.device = started.device;
      gpu.reason = null;
      await inForce(rung, remembered);
      this.log(`prover: GPU ring grown to ${next.maxN} rows for a k=${k} circuit (${mib(next.ringBytes + next.agentInputBytes)} with the agent's copy, GPU budget ${mib(next.gpuMemoryBytes)}; memory budget ${mib(rung.totalBytes)}, maximum memory ${rung.maxPages} pages; the prover's whole ${mib(rung.footprintBytes ?? 0)}${rung.step ? `; below the full plan's ${mib(full.totalBytes)}${remembered ? ", as remembered" : ""}` : ""}) in ${Date.now() - t0} ms, ${canaries} canar${canaries === 1 ? "y" : "ies"}; the worker starts again on it`);
      return true;
    };
    const attempt = async (rung: RingRung, remembered: boolean): Promise<boolean | Stop> => {
      const p = await probe(rung);
      return p === true ? take(rung, remembered) : p;
    };

    // The least memory budget a transaction's floor allows this circuit, and the memory budget remembered for it (where below the full plan).
    const floor = Math.min(full.totalBytes, memo?.floorBytes ?? 0);
    const start = memo?.totalBytes != null ? Math.max(memo.totalBytes, floor) : full.totalBytes;
    // A remembered memory budget keeps the circuit's block (never under the least that holds it) or is half the block's (k ≥ 20,
    // where nothing lies between the full plan and half the block: an older record of 2^20 rows below the full plan is it).
    let top = full;
    if (start < full.totalBytes && ladder.fallback && start <= ladder.fallback.totalBytes) top = ladder.fallback;
    else if (start < full.totalBytes && ladder.fallback && !ladder.search) {
      // Half the block, unless a transaction's floor is over its memory budget: then the plan at that floor.
      if (floor <= ladder.fallback.totalBytes) migrated = top = ladder.fallback;
      else top = this.rungAt(k, start, 1);
    } else if (start < full.totalBytes && ladder.search) top = this.rungAt(k, Math.max(start, ladder.search.lowBytes), 1);
    let r = await attempt(top, top !== full);
    if (typeof r === "object") return r.stop;
    if (r) return true;
    // The circuit's block at a smaller memory budget: the largest the device holds below the plan refused, by bisection
    // on a halving grid (its first canary at the largest, its last at the least where none passed yet).
    const low = ladder.search ? Math.max(ladder.search.lowBytes, floor) : null;
    if (low !== null && low < top.totalBytes) {
      const grid = memoryBudgetGrid(top.totalBytes, low);
      let budget = Math.max(1, RING_SEARCH_CANARIES - (ladder.fallback ? 1 : 0));
      let hi = -1;
      let lo = grid.length;
      let first = true;
      for (;;) {
        while (lo - hi > 1 && budget > 0) {
          const i = first ? hi + 1 : lo === grid.length && budget === 1 ? grid.length - 1 : (hi + lo) >> 1;
          first = false;
          const spent = canaries;
          const p = await probe(this.rungAt(k, grid[i]!, 1));
          if (typeof p === "object") return p.stop;
          if (canaries > spent) budget--;
          if (p) lo = i;
          else hi = i;
        }
        if (lo === grid.length) break;
        r = await take(this.rungAt(k, grid[lo]!, 1), false);
        if (typeof r === "object") return r.stop;
        if (r) return true;
        // Its ring refused when made: below it.
        hi = lo;
        lo = grid.length;
      }
    }
    // k ≥ 20: half the block, where the floor allows its memory budget.
    if (ladder.fallback && ladder.fallback.totalBytes >= floor && ladder.fallback.totalBytes < top.totalBytes) {
      r = await attempt(ladder.fallback, false);
      if (typeof r === "object") return r.stop;
      if (r) return true;
    }
    // No plan took: a plan at a smaller memory budget made for another circuit is not this call's — the create's plan again
    // before the proof, the blocks the create's ring cannot hold on the CPU.
    if (this.stepDownInForce()) await this.restartAgent(`no plan of the ladder takes a k=${k} circuit`);
    return refuse(reasons.join("; then ") || "no larger ring", byRule);
  }


  /** A plan below the full one in force (a smaller memory budget than the one given at create). */
  private stepDownInForce(): boolean {
    return (this.caps.gpu.ringPlan?.step ?? 0) > 0 && this.init.totalBytes !== this.createTotalBytes;
  }

  /**
   * The ring for a call whose largest known circuit is `kMax`. A circuit the
   * ring in force holds at the memory budget in force — the create's plan,
   * or a plan grown for another circuit (a larger one, or the same block on
   * less memory) — runs on it as it is, the same bytes, nothing restarted: a
   * transfer between two calls of a contract's circuit, a smaller circuit
   * after a larger one (a transaction whose memory floor is over that memory
   * budget is raised as any other, `txSteps`). A larger one grows its own
   * plan; where none takes, a plan at a smaller memory budget made for
   * another circuit gives way to the create's (its memory budget, its
   * maximum memory, its ring) before the proof. A circuit's own plan below
   * its full one asks the ladder again (nothing restarts where nothing would
   * change: a limit or the remembered plan stops it at the plan in force).
   * Returns whether the ring grew and whether it holds the circuit.
   */
  private async ringForCall(kMax: number, call?: Call): Promise<{ grew: boolean; holds: boolean }> {
    // Held by the plan in force: as it is — unless that plan is this circuit's own below its full one, which may grow
    // back up (a limit reset or past, a floor raised; `growRing` answers at once where nothing would change).
    const own = this.stepDownInForce() && this.caps.gpu.ringGrownForK === kMax;
    if (this.ringHolds(kMax) && !own) return { grew: false, holds: true };
    const grew = await this.growRing(kMax, call);
    if (!grew && this.stepDownInForce() && !this.closed && this.caps.gpu.ringGrownForK !== kMax) {
      await this.restartAgent(`a k=${kMax} call no larger plan takes, on a plan at a smaller memory budget made for k=${this.caps.gpu.ringGrownForK}`);
    }
    return { grew, holds: this.ringHolds(kMax) };
  }

  /** The plan in force is this circuit's at a memory budget under the memory floor a transaction of it raised (`planMemos`). */
  private underFloor(k: number): boolean {
    const floor = this.planMemos.get(k)?.floorBytes ?? 0;
    return this.stepDownInForce() && this.caps.gpu.ringGrownForK === k && (this.init.totalBytes ?? 0) < floor;
  }

  /**
   * The least memory budget above `t` — doubling, at most the one given at
   * create — that `fits` (the module's estimate of the transaction there:
   * true, false, or null where it could not say); null where none does. An
   * estimate that cannot say gives the first step up, as before the estimate
   * was asked.
   */
  private async floorAbove(t: number, fits: (memoryBudget: number) => Promise<boolean | null>): Promise<number | null> {
    for (let a = Math.min(this.createTotalBytes, 2 * t); ; a = Math.min(this.createTotalBytes, 2 * a)) {
      const f = await fits(a);
      if (f === null) return Math.min(this.createTotalBytes, 2 * t);
      if (f) return a;
      if (a >= this.createTotalBytes) return null;
    }
  }

  /**
   * Prepare a dApp's keys before a proof needs them.
   *
   * - Each location's key goes to the pool. Its parts are stored as blobs
   *   named by their SHA-256, and nothing already there is written again.
   * - Its key index is installed into its slot now, or reopened where the
   *   slot already holds it. The proof that follows then reopens the index
   *   in milliseconds instead of installing it, which takes seconds at
   *   k=20.
   * - The GPU ring is grown here too when a circuit's block needs it.
   *
   * Resolves with a result for every location. A location that could not be
   * prepared carries its `error` and is listed in `failed`, beside the
   * others. Afterwards, pass the keys to `proveTransaction` as usual. A key
   * may be named by reference (`KeyRef`, which `uploadKey` yields) instead
   * of its bytes. A reference to a key the pool does not hold rejects the
   * call with `PnpKeysWantedError`.
   */
  async prepareKeys(keys: SuppliedKeysInPage, options: { signal?: AbortSignal } = {}): Promise<PreparedKeys> {
    if (!keys || typeof keys !== "object") throw new TypeError("pnp: prepareKeys: keys must be {[location]: {proverKey, verifierKey, irSource} or a KeyRef}");
    const call = this.begin(options.signal, null, "prepareKeys");
    try {
      return await this.serial(async () => {
        try {
          return await this.prepareSteps(keys, options, call);
        } finally {
          // In this call's own turn, before any call queued behind it starts: its marker goes, a lost agent is recovered.
          this.dropMark();
          if (this.agentDown) await this.recoverAgent().catch((e) => this.log(`prover: recovering the GPU agent failed: ${String(e)}`));
        }
      });
    } finally {
      this.end(call);
    }
  }

  /**
   * Write a dApp's key into the pool in pieces. It is for an application
   * that cannot hand the key over whole, such as an extension's offscreen
   * document, whose messages are capped at 64 MiB.
   *
   * - Begin with the SHA-256 (hex) and the length of each part, in the
   *   order proving key, verifier key, IR.
   * - It resolves with null when the pool already holds that key whole. The
   *   location is recorded for the key and nothing is sent: a key is never
   *   written twice.
   * - Otherwise it resolves with a `KeyUpload` to write the parts into.
   * - Every step runs in this prover's queue, never inside a call's job.
   * - Once the upload is closed, or when null came back, pass
   *   `{sha256, bytes, k}` as `keys[location]` of a call or of
   *   `prepareKeys`. It is the reference that `close()` resolves with. No
   *   bytes travel. If the pool let the key go meanwhile, the call rejects
   *   with `PnpKeysWantedError`.
   * - `k`, where you know it, sizes the GPU ring before a call. Otherwise
   *   the worker reads it from the proving key.
   * - `signal` aborts the upload at its next piece (`PnpCancelledError`).
   *
   * Uploads of the same key at the same time share one write. This happens
   * with two tabs of an extension, a `prepareKeys` beside a call, or two
   * locations of one key. Each upload sends its pieces, the pieces already
   * written are passed over, and each close records its location.
   *
   * `owner` is a token of yours that names a sequence of attempts. A begin
   * with the same `owner` and location supersedes your earlier upload, and
   * nobody else's. Without `owner`, this prover's own token is used, so a
   * begin again from this prover supersedes its earlier upload of that
   * location and never waits on it. To run two uploads of one location from
   * one prover at the same time, give each its own `owner`. An upload that
   * takes no step for two minutes is let go, as its application is taken to
   * be gone, and what it alone wrote is deleted.
   */
  async uploadKey(location: string, key: SuppliedKeyRef, options: { signal?: AbortSignal; owner?: string } = {}): Promise<KeyUpload | null> {
    if (typeof location !== "string" || !location) throw new TypeError("pnp: uploadKey: location must be a non-empty string");
    if (!key || typeof key !== "object") throw new TypeError("pnp: uploadKey: key must be {sha256: [3 hex], bytes: [3 lengths], k?}");
    const ref = checkRef(location, key, "uploadKey");
    const signal = options.signal;
    const cancelled = () => new PnpCancelledError("cancelled", { before: true, how: "page" });
    if (signal?.aborted) throw cancelled();
    const begun = await this.serial(async () => {
      const s = await this.live();
      const done = await s.run<Extract<WorkerDone, { op: "upload"; ok: true }>>((id) => ({ pnpUpload: { id, op: "begin", location, ref, owner: options.owner ?? this.uploadOwner } }), {}, {});
      return { s, result: done.result };
    });
    const sha0 = ref.sha256[0];
    this.noteK(sha0, begun.result.k);
    if (begun.result.present || !begun.result.upload) return null;
    const session = begun.s;
    const upload = begun.result.upload;
    const want = begun.result.want ?? [true, true, true];
    const at: [number, number, number] = [0, 0, 0];
    const evicted: Array<{ location: string; bytes: number }> = [];
    let state: "open" | "closed" | "aborted" | "failed" = "open";
    const lost = () => Object.assign(new Error(`pnp: uploadKey(${location}): the upload was lost (the prover's worker was restarted since it began, or the prover was closed): begin it again`), { name: "PnpUploadLostError" });
    // One step in this prover's queue, on the worker that began the upload: a worker started since has none of it.
    const step = (make: (id: number) => UploadRequest): Promise<UploadAnswer> => this.serial(async () => {
      if (this.closed || session !== this.session || session.dead) {
        state = "failed";
        throw lost();
      }
      try {
        const done = await session.run<Extract<WorkerDone, { op: "upload"; ok: true }>>((id) => ({ pnpUpload: make(id) }), {}, {});
        if (done.result.evicted?.length) evicted.push(...done.result.evicted);
        return done.result;
      } catch (err) {
        // The worker let the upload go with the failure (a refused piece, a digest mismatch, no room) or lost it.
        state = "failed";
        const ev = (err as { evicted?: Array<{ location: string; bytes: number }> }).evicted;
        if (ev?.length) evicted.push(...ev);
        throw err;
      }
    });
    const ended = () => new Error(`pnp: uploadKey(${location}): the upload is ${state}`);
    // Read through a call: the steps change it from inside their own closures.
    const open = () => state === "open";
    const abort = async () => {
      if (!open()) return;
      state = "aborted";
      try { await step((id) => ({ id, op: "abort", upload })); } catch { /* a worker restarted since holds none of it; its sweep removes what was written */ }
    };
    const stop = async () => {
      if (!signal?.aborted) return;
      await abort();
      throw cancelled();
    };
    return {
      location,
      wants: KEY_PARTS.filter((_, i) => want[i]),
      evicted,
      written: (part) => {
        const i = KEY_PARTS.indexOf(part);
        return i < 0 ? 0 : want[i] ? at[i]! : ref.bytes[i]!;
      },
      write: async (part, bytes) => {
        const i = KEY_PARTS.indexOf(part);
        if (i < 0) throw new TypeError(`pnp: uploadKey(${location}): part must be one of ${KEY_PARTS.join(", ")}`);
        if (!(bytes instanceof Uint8Array)) throw new TypeError(`pnp: uploadKey(${location}): ${part}: bytes must be a Uint8Array`);
        if (!open()) throw ended();
        if (!want[i]) return;
        if (at[i]! + bytes.length > ref.bytes[i]!) throw new RangeError(`pnp: uploadKey(${location}): ${part}: ${at[i]! + bytes.length} bytes, past the ${ref.bytes[i]} the upload was begun with`);
        for (let off = 0; off < bytes.length; off += KEY_UPLOAD_PIECE_BYTES) {
          await stop();
          if (!open()) throw ended();
          const piece = bytes.subarray(off, Math.min(bytes.length, off + KEY_UPLOAD_PIECE_BYTES));
          // A view over a larger (or shared) buffer would carry the whole buffer to the worker: the piece alone goes.
          const shared = typeof SharedArrayBuffer !== "undefined" && piece.buffer instanceof SharedArrayBuffer;
          const own = !shared && piece.byteOffset === 0 && piece.byteLength === piece.buffer.byteLength ? piece : piece.slice();
          const offset = at[i]!;
          await step((id) => ({ id, op: "chunk", upload, part: i as 0 | 1 | 2, offset, bytes: own }));
          at[i] = offset + piece.length;
        }
      },
      close: async () => {
        await stop();
        if (!open()) throw ended();
        const r = await step((id) => ({ id, op: "end", upload }));
        state = "closed";
        this.noteK(sha0, r.k);
        return { sha256: ref.sha256, bytes: ref.bytes, k: r.k ?? ref.k ?? null };
      },
      abort,
    };
  }

  /** A pooled key's size by its prover key's digest, as an upload found it. */
  private noteK(proverSha: string, k: number | null | undefined): void {
    if (typeof k === "number") this.pooledK.set(proverSha, k);
  }

  /** The sizes of the keys a call names by reference (theirs, or what an upload found) into `ks`, each reference's `k` filled; the largest of them and `kMax`. */
  private refSizes(given: Record<string, KeyRef>, ks: Record<string, number | null>, kMax: number | null): number | null {
    for (const [location, ref] of Object.entries(given)) {
      const k = ref.k ?? this.pooledK.get(ref.sha256[0]) ?? null;
      given[location] = { ...ref, k };
      ks[location] = k;
      if (k !== null && (kMax === null || k > kMax)) kMax = k;
    }
    return kMax;
  }

  /** `prepareKeys`' steps, in its turn: the ring, the keys, the worker's job and its answers that ask again. */
  private async prepareSteps(input: SuppliedKeysInPage, options: { signal?: AbortSignal }, call: Call): Promise<PreparedKeys> {
    this.start(call);
    const { material: keys, given } = splitInput(input, "prepareKeys");
    const { ks, kMax: bytesK } = await suppliedSizes(keys);
    const kMax = this.refSizes(given, ks, bytesK);
    const grown = kMax !== null && (await this.ringForCall(kMax, call)).grew;
    this.check(call);
    const { sent, refs, shas } = await splitKeys(keys, 0, ks, () => this.check(call));
    Object.assign(refs, given);
    const keyShas: Record<string, [string, string, string]> = {};
    let done: Extract<WorkerDone, { op: "prepare"; ok: true }> | null = null;
    for (let resends = 0; !done;) {
      const s = await this.live();
      this.check(call);
      try {
        done = await s.run<Extract<WorkerDone, { op: "prepare"; ok: true }>>(
          (id) => ({ pnpPrepare: { id, again: resends > 0, keys: sent, keyRefs: refs, keyShas } }), {}, { signal: options.signal },
        );
      } catch (err) {
        if (!(err instanceof KeysWantedError)) throw err;
        const named = err.locations.filter((location) => given[location]);
        if (named.length) throw keysWanted(named, err);
        if (resends >= 2 || err.locations.some((location) => !keys[location])) throw Object.assign(new Error(err.message), { evicted: (err as { evicted?: unknown }).evicted });
        for (const location of err.locations) {
          sent[location] = keys[location]!;
          if (shas[location]) keyShas[location] = shas[location]!;
          delete refs[location];
        }
        resends++;
      }
    }
    const failed = Object.entries(done.result.locations).filter(([, l]) => l.error).map(([location]) => location);
    return { locations: done.result.locations, failed, ring: { maxN: this.caps.gpu.ringMaxN, grown }, evicted: done.result.evicted ?? [] };
  }

  /**
   * Prove a transaction: an unproven transaction in, a proven (unsealed)
   * transaction out. The module runs the `Transaction::prove` of the
   * network's ledger. The built-in circuits' keys come from the pool, and
   * `keys` holds the dApp's keys by location. `onProgress` carries
   * `proofs: {done, total}` beside the running proof's snapshot. `signal`
   * and `deadlineMs` stop the proof at its next checkpoint
   * (`PnpCancelledError{reason}`). The next call then runs on a fresh
   * worker.
   */
  async proveTransaction(tx: Uint8Array, options: ProveTransactionInPageOptions = {}): Promise<ProvenTransactionInPage> {
    const done = await this.tx<Extract<WorkerDone, { op: "prove"; ok: true }>>("prove", tx, options);
    return done.result;
  }

  /** Walk a transaction without proving it. Every preimage goes through its circuit's witness check, in walk order. */
  async checkTransaction(tx: Uint8Array, options: CheckTransactionInPageOptions = {}): Promise<TxCheck & { evicted?: Array<{ location: string; bytes: number }> }> {
    const done = await this.tx<Extract<WorkerDone, { op: "check"; ok: true }>>("check", tx, options);
    return done.result;
  }

  /**
   * Estimate a transaction under a memory budget (`totalBytes`). The
   * default is the memory budget the worker runs at: the one given at
   * create, or a smaller one while a GPU ring's plan at a smaller memory
   * budget is in force (`caps.gpu.ringPlan`). The result gives the proofs'
   * paged estimates with the band, and the admitted concurrency. `evicted`
   * lists the pooled keys let go to make room for this call's keys.
   */
  async estimateTransaction(tx: Uint8Array, options: EstimateTransactionInPageOptions = {}): Promise<TxEstimate & { evicted?: Array<{ location: string; bytes: number }> }> {
    const done = await this.tx<Extract<WorkerDone, { op: "estimate"; ok: true }>>("estimate", tx, options);
    return done.result;
  }

  /** Run `fetchArtefacts` into the pool again, then attach the artefacts. Use it after `create({fetch: false})` or after a transport failure. Nothing present is fetched twice. */
  async fetchArtefacts(options: FetchArtefactsInPageOptions = {}): Promise<ArtefactSummary & { records: ArtefactRecord[] }> {
    return this.serial(async () => {
      const s = await this.live();
      const done = await s.run<Extract<WorkerDone, { op: "fetch"; ok: true }>>(
        (id) => ({ pnpFetch: { id, paths: options.paths, source: options.source } }),
        { onArtefact: options.onArtefact ?? this.options.onArtefact },
        { signal: options.signal },
      );
      this.caps.attached = done.result.attached;
      this.caps.artefacts = done.result;
      // A fresh worker (after a cancel, or on a grown GPU ring) attaches
      // what this one fetched too: a circuit's SRS fetched here would
      // otherwise be in the pool and not attached.
      const before = this.init.fetch ? (this.init.paths ?? deployedSet(this.manifest)) : [];
      this.init.paths = [...new Set([...before, ...(options.paths ?? deployedSet(this.manifest))])];
      this.init.fetch = true;
      return done.result;
    });
  }

  /** The paths `create` fetches for this network. */
  deployedPaths(): string[] {
    return deployedSet(this.manifest);
  }

  /** Whether a job is running: a call on the page (hashing its keys, growing the ring, starting a worker) or in the worker. */
  get busy(): boolean {
    return !!this.session?.job || this.calls.length > 0;
  }

  /**
   * Stop the running call and start no other. The call rejects with
   * `PnpCancelledError`. In the worker it stops at the proof's next
   * checkpoint. On the page, before its job reaches the worker, it stops at
   * its next step.
   */
  cancel(): CancelReason | null {
    const s = this.session;
    const running = this.running;
    if (s?.job) {
      if (running) running.cancelled = true;
      return s.cancel.cancel();
    }
    if (!running) return null;
    running.cancelled = true;
    // A canary holding its memory for this call is let go at once; the call ends at its next step with no verdict on the memory.
    this.liveCanary?.stop();
    return "cancelled";
  }

  /**
   * Release the worker (its handles close), the threads and the GPU agent.
   * Every call still pending settles: one running in the worker, one on the
   * page and every one queued reject with `PnpCancelledError("terminated",
   * {how: "closed"})`, and `busy` goes false as they do.
   */
  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.stopPing();
    this.dropMark();
    this.marks?.close();
    const g = globalThis as { removeEventListener?: (t: string, f: () => void) => void; document?: { removeEventListener?: (t: string, f: () => void) => void } };
    if (this.pageHide) g.removeEventListener?.("pagehide", this.pageHide);
    if (this.pageWake) {
      g.removeEventListener?.("pageshow", this.pageWake);
      g.document?.removeEventListener?.("visibilitychange", this.pageWake);
      g.document?.removeEventListener?.("resume", this.pageWake);
    }
    this.pageHide = null;
    this.pageWake = null;
    this.session?.close();
    this.session = null;
    this.starting?.close();
    this.starting = null;
    this.gpuAgent?.postMessage({ cmd: "trim" });
    this.gpuAgent?.terminate();
    this.gpuAgent = null;
    // A canary holding its memory is let go with the prover, not at its answer.
    this.liveCanary?.stop();
    this.liveCanary = null;
  }
}
