// The paged prover's host contract, as types over what the loader
// (`src/pnp-loader.mjs`) exposes. `PagedProver` is what the module a wallet
// loads serves; `StandPagedProver` is what only a stand module serves (the
// conformance circuit's paged prover and its stores). The shape a page, an
// extension or a phone programs against is fixed by the loader, and these are
// its names.
//
// Everything of size `n` lives in a `BlobStore`: the key index (both forms
// of every key column), the SRS (the published file, read where it lies)
// and the scratch. The module holds the key's head and one block at a time,
// sized from a budget in bytes. Handles are the module's, released
// explicitly; a stale one throws.

/**
 * The store that the module's five `pnpw_blob_*` imports call.
 *
 * Every method is synchronous, because a proof is one WebAssembly call and the event loop does not
 * turn during it. `readInto` and `writeFrom` take a view over the module's linear memory, made for
 * each call. They do not use a buffer of the size of a block on the JavaScript heap.
 */
export interface BlobStore {
  /**
   * Fills `view` from byte `off` of blob `id` and returns the number of bytes read. A read at the
   * end of the blob returns fewer bytes and is not an error.
   */
  readInto(id: number, off: number, view: Uint8Array): number;
  /** Writes `view` at byte `off` of blob `id` and returns the number of bytes written. */
  writeFrom(id: number, off: number, view: Uint8Array): number;
  flush(id: number): void;
  size(id: number): number;
  truncate(id: number, len: number): void;
  /**
   * Releases every handle. It is optional in the type: a Node file store has one, and an OPFS pool
   * must have one.
   */
  close?(): void;
}

/** The blob ids that every host in the repository uses (`POOL` in the loader). */
export interface PagedPool {
  readonly journal: 1;
  readonly key: 2;
  readonly keyIndex: 3;
  readonly srs: 4;
  readonly scratch: 5;
  /** The checkpoint journal of a resumable proof. */
  readonly checkpoint: 6;
}

/**
 * The options of a resumable proof.
 *
 * - `key`: the 32-byte session key. The page keeps it outside the module: `sessionKeys()` wraps it
 *   under a non-extractable WebCrypto key in IndexedDB.
 * - `checkpointId`: the blob that holds the checkpoint journal (`POOL.checkpoint`).
 * - `ramTier`: the cap of the RAM tier. On the automatic path it is the one the budget split gives.
 *
 * The module opens the scratch itself, sealed under the key, and truncates neither blob. When a
 * killed worker left a record for the same key index and witness, the proof resumes from it and has
 * the same bytes.
 */
export interface ResumableOptions {
  key: Uint8Array;
  checkpointId?: number;
  ramTier?: number;
}

/** What a resumable `provePaged` did (`resumeStats`). */
export interface ResumeStats {
  /**
   * `null` for a proof that ran from the start. Otherwise the name of the phase boundary after
   * which the record was written, for example `"cosets"`.
   */
  resumedFromPhase: string | null;
  resumedFromPhaseId: number | null;
  /** That record's sub-step of the next phase (0 at the boundary). */
  resumedFromStep: number | null;
  /** Records this run wrote. */
  checkpoints: number;
  /** Bytes the RAM tier flushed to the blob for those records. */
  tierFlushed: number;
  /** Why a record found was not resumed (another witness), or `null`. */
  discarded: string | null;
  scratch: StoreStats;
}

/**
 * The page's store of session keys (the loader's `sessionKeys()`). A non-extractable AES-KW
 * `CryptoKey` in IndexedDB wraps each 32-byte session key. Call `remove` when the proof completes,
 * is cancelled or is abandoned.
 */
export interface SessionKeys {
  fresh(): Uint8Array;
  save(name: string, key: Uint8Array): Promise<void>;
  load(name: string): Promise<Uint8Array | null>;
  remove(name: string): Promise<void>;
}

/** The options of `installKey`. */
export interface InstallKeyOptions {
  /** The blob holding `[u64 witness bytes][u32 k][SRS RawBytes][pk RawBytes]`. */
  keyId: number;
  /** The blob the key index lives in: a 64 KiB header, then both forms of every column. */
  indexId: number;
  /** Rows per install block. The `blockRows` of the budget is the right value. Default: 4096. */
  block?: number;
  /** Reopen a key index that already holds these key bytes. Their digest is computed again. Default: true. */
  reopen?: boolean;
  /**
   * The key index digest that an earlier open computed (`Pnp.indexDigest`): 64 hex characters or 32
   * bytes.
   *
   * - A module that exports `pnpw_key_open_hinted` reopens the key index with it and does not hash
   *   the key blob again.
   * - With a wrong hint, the call goes on to install the key.
   * - A module without the export ignores the hint.
   */
  digestHint?: string | Uint8Array | null;
}

/** A key handle and what the module knows about it. */
export interface InstalledKey {
  readonly handle: number;
  /** True when the index was found and reopened rather than installed. */
  readonly reopened: boolean;
  /** True when the reopen took the `digestHint` (the key blob was not re-hashed). */
  readonly hinted: boolean;
  readonly k: number;
  /** Witness length in bytes of the relation the key is for. */
  readonly bytes: number;
  /** Columns in the index: two per key column when `forms` is "both". */
  readonly columns: number;
  readonly forms: "both" | "lagrange";
  /** The index's store handle, for `storeStats`. */
  readonly store: number;
  /** BLAKE2b-256 of the key bytes, in hex. The key index is keyed by it. */
  readonly digest: string;
  readonly installed: boolean;
  /**
   * Whether the key index was copied into linear memory (`keyToRam`). The automatic path copies it
   * when the spare of the budget split holds it.
   */
  readonly inRam: boolean;
  /** The index's size in bytes. */
  readonly indexBytes: number | null;
}

export interface OpenSrsOptions {
  /** The blob holding a published SRS (`bls_midnight_2p<k>` layout). */
  id: number;
  /** Byte offset of the SRS in that blob: 0 for a published file, 12 inside a key file. */
  offset?: number;
}

/**
 * The counters of a store: live bytes, their peak, the footprint of the file and the I/O through
 * the store. The I/O is also divided between the RAM tier and the blob beneath it.
 *
 * - `diskRead === 0` and `diskWritten === 0` mean the proof did not touch OPFS or the file.
 * - For a store opened without a RAM tier, every byte counts as disk and `ramTier` is 0.
 */
export interface StoreStats {
  bytes: number;
  highWater: number;
  reserved: number;
  ioRead: number;
  ioWritten: number;
  columns: number;
  /** The RAM tier's cap (`storeOpenTiered`). */
  ramTier: number;
  /** Bytes the tier holds (1 MiB chunks, allocated as written). */
  ramBytes: number;
  ramRead: number;
  ramWritten: number;
  /** Bytes that reached the blob beneath the tier. */
  diskRead: number;
  diskWritten: number;
}

export interface SrsInfo {
  k: number;
  paged: boolean;
  bytesRead: number;
}

/**
 * The estimate of one proof, with a band around the time (`Pnp.estimate`, `pnpw_estimate`,
 * `pnp_admit::PagedEstimate`). It reports what the proof of an installed key will hold in memory,
 * how much I/O it will do and how long it will take, on a total split as `budgetSplit` splits it.
 *
 * - `wallMsLo..wallMsHi` is `wallMs · [bandLo, bandHi]`. The two multipliers are the least and the
 *   largest ratio of measured time to modelled time, over every time measured on this class of host
 *   (`pnp-admit/tests/estimate.rs`). A measured proof therefore lands inside the band.
 * - `bandAssumed` is true when the class has no measured row (the WebGPU ring, a block below 2^17
 *   rows). The band is then carried over from a class that has one.
 */
export interface PagedEstimate {
  /** The memory floor, from the model, at the resident budget: what the paged prover holds in memory. */
  floorBytes: number;
  /** The scratch store's RAM tier. */
  tierBytes: number;
  /** The whole memory budget, which was split into the resident budget and the RAM tier. */
  totalBytes: number;
  /** The resident budget (the `budgetBytes` of `provePaged` on the automatic path). */
  budgetBytes: number;
  largestPhase: string;
  scratchEstimateBytes: number;
  keyIndexBytes: number;
  /** `B`, the rows of a transform block. `blocksPerColumn` is `N_b = n / B`. */
  blockRows: number;
  blocksPerColumn: number;
  /**
   * The scratch I/O of the proof, in column volumes of `32·n` bytes. `ioBytes` is the same in
   * bytes, RAM tier and OPFS together, and `diskIoBytes` is the OPFS part alone.
   */
  volumes: number;
  ioBytes: number;
  diskIoBytes: number;
  /**
   * `"in-core"`: the RAM tier covers the scratch. `"paged"`: OPFS takes the rest. `"neither"`: the
   * memory floor does not fit.
   */
  route: "in-core" | "paged" | "neither";
  fits: boolean;
  k: number;
  threads: number;
  host: "native" | "wasm";
  backend: "cpu" | "gpu";
  /**
   * `"fitted"`: a block size the model was fitted at (2^17 rows or more, or the whole column).
   * `"small-block"`: a smaller block, with the wider band measured there.
   */
  regime: "fitted" | "small-block";
  /**
   * True when the OPFS part of the scratch is sealed, and the estimate includes the cost.
   * `sealedMs` is the cipher's part of `wallMs`.
   */
  sealed: boolean;
  sealedMs: number;
  /**
   * The modelled time for the backend (`backend`), in milliseconds. `wallMsLo` and `wallMsHi` are the
   * band around it.
   */
  wallMs: number;
  wallMsLo: number;
  wallMsHi: number;
  /** The width of the band (its larger side). `bandLo` and `bandHi` are its two multipliers. */
  band: number;
  bandLo: number;
  bandHi: number;
  bandAssumed: boolean;
  /** The rows that set the band, by source and line. */
  bandSetBy: string;
  /** Constants still assumed: the OPFS rate, the GPU ratio in a browser, a carried-over band. */
  unmeasured: string[];
  basis: string;
  /** The whole result of the paged prover's model (`pnp_admit::PagedForecast` as JSON). */
  forecast: unknown;
}

/**
 * The block sizes that a budget gives at circuit size `k`, as the store derives them. It includes
 * the estimate when `budgetPlan` was given a key.
 */
export interface BudgetPlan {
  n: number;
  blockRows: number;
  sortRunRows: number;
  msmBlockRows: number;
  /** The largest MSM block that a commitment sends, in rows. From ABI 5; `undefined` on an older module. */
  msmRingRows?: number;
  /** `Pnp.estimate` for the key `budgetPlan` was given; `null` without one, or on a module without `pnpw_estimate`. */
  estimate: PagedEstimate | null;
}

/**
 * What the loader's `autoBudget` returns: the total a paged proof may hold in linear memory, before
 * it is split. Every host uses this one function:
 *
 *     maxMemory = maxPages · 64 KiB
 *     room    = (maxMemory − static − fixed − threadBytes·(T−1)) / (1 + slack)   pagedMaxPages inverted
 *     profile = executionProfile.maxPages · 64 KiB                            the profile's prover share
 *     device  = navigator.deviceMemory · GiB / 4                               a tab's share of the hint
 *     total   = min(room, profile, device)                                     of those known; ≥ 16 MiB
 *
 * Here `maxMemory` is the module's maximum memory.
 */
export interface AutoBudget {
  totalBytes: number;
  source: "maxMemory" | "profile" | "device" | "caller";
  maxMemoryBytes: number;
  roomBytes: number;
  profileBytes: number | null;
  deviceBytes: number | null;
}

/**
 * How the module divided a total between the blocks of the paged prover and the RAM tier of the
 * scratch (`Pnp.budgetSplit`; `pnp_store::Budget::split` with the host's calibration).
 *
 * - The blocks come first, up to the budget at which they stop growing (`need`).
 * - The RAM tier comes next, up to the scratch estimate.
 * - The spare goes to the key index.
 *
 * `route` is `"in-core (tiered)"` when the RAM tier covers the scratch estimate, so the proof does
 * no disk I/O. Otherwise it is `"paged"`.
 */
export interface BudgetSplit {
  total: number;
  /** `Budget.resident_bytes`: what `provePaged` takes as `budgetBytes`. */
  budget: number;
  floor: number;
  largestPhase: string;
  need: number;
  scratchEstimate: number;
  /** What `storeOpenTiered` takes. */
  ramTier: number;
  spare: number;
  indexBytes: number;
  indexInRam: boolean;
  route: "in-core (tiered)" | "paged";
  fits: boolean;
  blockRows: number;
  windowRows: number;
  msmBlockRows: number;
  sortRunRows: number;
}

// -- progress and events (ABI 6) -------------------------------------------

/**
 * The phase marks of the paged prover, in order. They are the module's
 * `pnp_accel::progress::PHASES` and the loader's `PHASE_NAMES`, and `phase` in a `ProofProgress` is
 * an index into them.
 *
 * The two `advice.*` marks repeat once per advice phase of a multi-phase circuit. `phase` does not
 * decrease: it is the largest index reached. A `phase` event carries the mark as it was recorded.
 */
export type PhaseName =
  | "proof.start" | "advice.start" | "advice.synthesized" | "advice.fractions.done" | "advice.done"
  | "lookups.permute.done" | "products.done" | "lookups.products.done" | "vanishing.done" | "cosets.done"
  | "quotient.numerator.done" | "quotient.done" | "multi_open.start" | "proof.done";

/** How many phase marks there are (`ProofProgress.phases`). */
export const PHASE_COUNT = 14;

/**
 * One progress message: what the module passed to its `pnpw_progress` import, as the loader's
 * channel delivers it.
 *
 * - `bytesDone / bytesPlanned` is the fraction done. `bytesDone` is the I/O of the scratch store:
 *   reads and writes, RAM tier and disk. `bytesPlanned` is the figure of the split's model for the
 *   same (`io_bytes` of `pnp-admit` at the blocks of the paged prover).
 * - The model is within 3 % of the counters on the four-step form of the paged prover, and at 0.97
 *   to 1.0 times the counters on the built-in keys.
 * - The fraction does not decrease, and it is the same for a given proof on every host.
 * - A message is sent at a phase boundary, and otherwise no more often than about every 100 ms.
 */
export interface ProofProgress {
  /** The largest phase index reached, `0..phases`. */
  phase: number;
  phaseName: PhaseName | string;
  phases: number;
  /** Scratch bytes moved so far. */
  bytesDone: number;
  /** The model's expectation; 0 when the host planned nothing. */
  bytesPlanned: number;
  /** Store-pass blocks completed. */
  blocksDone: number;
  /** Milliseconds on the receiving side's clock since the proof's `route` event. */
  ms: number;
}

/** The polled form of the progress (`PagedProver.progress()`), read from the module's snapshot. */
export interface ProofProgressSnapshot extends Omit<ProofProgress, "ms"> {
  /** MSM blocks the GPU computed. */
  gpuBlocksDone: number;
  /**
   * Wall-clock milliseconds since the first mark of the proof, paused time included. It stops at
   * the last mark.
   */
  msElapsed: number;
  /** Of those, the milliseconds spent paused. */
  msPaused: number;
  running: boolean;
  paused: boolean;
}

/** The kinds of a `pnpw_event`, by wire value (`EVENT_KINDS` in the loader). */
export type ProgressEventKind = 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10;
export type ProgressEventName =
  | "route" | "tier_spilled" | "gpu_refused" | "gpu_fallback"
  | "phase" | "paused" | "resumed" | "resumed_from_phase"
  | "tx_proof" | "mark";

/**
 * One event of a proof. The meaning of `a` and `b` depends on the kind:
 *
 * - `route`: `a` is the `PNP_ROUTE_*` code (1 in-core tiered, 2 paged, 3 resident) and `b` the cap
 *   of the RAM tier.
 * - `tier_spilled`: the first scratch byte reached the blob under the RAM tier. `a` is the bytes of
 *   that write and `b` its offset.
 * - `gpu_refused`: a GPU was installed and computed nothing. `a` is the number of CPU calls.
 * - `gpu_fallback`: the CPU (blst) computed MSMs beside the GPU. `a` is the number of CPU calls and
 *   `b` the number of GPU calls.
 * - `phase`: `a` is the index of the mark and `b` the number of marks so far.
 * - `paused` and `resumed`: `a` is the phase and `b` the length of the pause in milliseconds.
 * - `resumed_from_phase`: `a` is the phase from which a proof continues after the process died.
 * - `tx_proof`: `a` is the proofs done and `b` the proofs in all.
 * - `mark`: a sub-stage inside a phase closed. `a` is the index of the mark and `b` the class or
 *   the lookup. The sub-stages are `MARK_NAMES` in the loader: per class, the class transforms and
 *   the windows of the numerator, and per lookup, the sort, the pairing and the commitments of the
 *   lookups.
 */
export interface ProofEvent {
  kind: ProgressEventKind | number;
  name: ProgressEventName | string;
  a: number;
  b: number;
  /** Milliseconds on the receiving side's clock since the proof's `route` event. */
  ms: number;
  /** For a `phase` event: the mark's name. */
  phaseName?: PhaseName | string;
  /** For a `mark` event: the sub-stage's name (`MARK_NAMES`). */
  markName?: string;
  /** For a `route` event: the route's name. */
  route?: "in-core (tiered)" | "paged" | "resident" | string;
}

/** What a dedicated worker posts with `postMessage` during a proof: a progress message or an event. */
export type ProgressMessage = { pnpProgress: ProofProgress; pnpEvent?: undefined } | { pnpEvent: ProofEvent; pnpProgress?: undefined };

/** The function that removes a subscription. */
export type Unsubscribe = () => void;

export type WitnessMode = "real" | "golden";

/**
 * How a scratch is stored on OPFS.
 *
 * - `"sealed"` (the default): sealed (encrypted and authenticated) under a fresh key per scratch.
 *   The key comes from the host's CSPRNG and is held only in the module's memory.
 * - `{key}`: sealed under the page's 32-byte key. Every scratch is sealed under it, each with a
 *   separate session id.
 * - `"plain"`: no cipher. The rows derived from the witness (advice columns, permutation and lookup
 *   polynomials, the quotient) are in OPFS in the clear while the proof runs.
 *
 * The proof's bytes are the same at every setting.
 */
export type ScratchSealing = "sealed" | "plain" | { key: Uint8Array };

export interface ProvePagedOptions {
  key: number;
  srs: number;
  /** The scratch blob; a store is opened over it for the proof. */
  scratchId?: number;
  /** Or the handle of an open scratch store, which the application keeps. */
  scratch?: number;
  /**
   * The resident budget: the bytes the paged prover may keep in memory for its blocks.
   *
   * - Omitted (the default): the automatic path, which is the fastest. The loader derives the total
   *   (`autoBudget`) and the module splits it (`budgetSplit`). The key index is copied into memory
   *   when the spare holds it. The scratch opens with a RAM tier of the size the split gives. The
   *   result carries the split and the route.
   * - `0`: unbounded (block = n), with everything on the blob.
   * - A number: that resident budget exactly, with the scratch on the blob.
   */
  budgetBytes?: number;
  /** On the automatic path: the total to split, in place of the one `autoBudget` derives. */
  totalBytes?: number;
  /**
   * On the automatic path: the profile whose prover share limits the total. Default: the one the
   * module was loaded with.
   */
  profile?: { maxPages: number } | null;
  /**
   * On the automatic path: whether to copy the key index into memory when the spare of the split
   * holds it. Default: true.
   */
  indexToRam?: boolean;
  /** Threads inside a block; 0 for the pool the module has. */
  threads?: number;
  /** The seeded witness (conformance and measurement only). */
  seed?: number;
  mode?: WitnessMode;
  /** The application's witness. Pass 32 bytes of fresh cryptographic randomness with it, in `randomness`. */
  witness?: Uint8Array;
  randomness?: Uint8Array;
  /** Run under a resumable session; the result carries `resume`. */
  resumable?: ResumableOptions | null;
  /**
   * How the store that this call opens is sealed (`pnpw_store_open_with`). The default of the
   * instance does not change.
   *
   * - It cannot be combined with `scratch`: the call throws, because a store handle you pass keeps
   *   the sealing it was opened with.
   * - With `resumable`, it sets the sealing of the instance (`Pnp.scratchSealing`) before the call.
   */
  scratchSealing?: ScratchSealing | null;
  /**
   * A blob of the host for the class forms of the key's columns: the fixed and the permutation
   * columns, which are functions of the public proving key. It is opened without a cipher for the
   * proof. The columns derived from the witness stay in the sealed scratch. Unset (the default):
   * one scratch holds everything.
   */
  publicId?: number | null;
  /**
   * With `publicId`: when the public store is used.
   *
   * - `"auto"` (the default): when the scratch is sealed and reaches the blob, which is when the
   *   public store saves work. On the automatic path that is the route `"paged"` of the split.
   * - `true`: whenever the module can.
   * - `false`: never.
   */
  publicScratch?: "auto" | boolean;
  /**
   * With `publicId`: how the public store is protected.
   *
   * - `"authenticated"` (the default): the rows are stored as they are, and each 64 KiB chunk
   *   carries a tag. An altered chunk is refused, as in a sealed store. This is the integrity of
   *   the sealed store without the encryption.
   * - `"plain"`: the rows are written without tags.
   */
  publicSealing?: "authenticated" | "plain";
  /**
   * The progress of this proof only, delivered in the worker. It comes in addition to the
   * `postMessage`s and the subscriptions of the instance.
   */
  onProgress?: (p: ProofProgress) => void;
  /** The events of this proof only, delivered in the worker. */
  onEvent?: (e: ProofEvent) => void;
  /**
   * Cancels the proof (ABI 6).
   *
   * - A signal that is already aborted, or a cancel cell that is already set, makes the call throw
   *   before any work (`PnpCancelledError` with `before: true`).
   * - A cancel that arrives while the module is inside the call stops the proof at its next
   *   checkpoint. The call throws `PnpCancelledError` with `reason: "cancelled"`, and the instance
   *   is condemned: it takes no further call.
   * - A page cancels a running proof through `ProverCancelHandle`, not through this signal, because
   *   the worker's event loop does not turn inside the call.
   */
  signal?: AbortSignal;
  /**
   * A deadline, in milliseconds from the call. Past it, the proof stops at its next checkpoint and
   * the call throws `PnpCancelledError` with `reason: "deadline"`. The instance is condemned, as
   * after a cancel.
   *
   * - The `pnpw_cancelled` import reads the clock of this instance, so the deadline needs no timer
   *   and no shared memory.
   * - It needs an ABI 6 module.
   * - A page without shared memory gets a deadline through `ProverCancelHandle.run({deadlineMs})`,
   *   which terminates the worker.
   */
  deadlineMs?: number | null;
}

export interface PagedProofResult {
  len: number;
  ms: number;
  /** Hex SHA-256 of the proof bytes. */
  digest: string;
  /**
   * Linear memory after the proof, in MiB. It is a high-water mark: it is not lower than before the
   * proof.
   */
  peakMiB: number;
  scratch: StoreStats;
  srs: SrsInfo;
  /** The resident budget the proof ran under. On the automatic path it is the one the split gave. */
  budgetBytes: number;
  /**
   * On the automatic path: the split, and where the total came from (`auto`). `null` when
   * `budgetBytes` was given.
   */
  budget: (BudgetSplit & { auto: AutoBudget }) | null;
  /** The route as the proof ran: `"in-core (tiered)"` when no byte reached the blob, otherwise `"paged"`. */
  route: "in-core (tiered)" | "paged";
  /** The public store's stats, when the proof had one. */
  public?: StoreStats | null;
  /** Present when the proof ran under `resumable`. */
  resume?: ResumeStats;
}

/** The fixed overheads that the module's maximum memory (`maxPages`) has room for beside the budget. */
export interface PagedOverheads {
  staticBytes: number;
  threadBytes: number;
  fixedBytes: number;
  slack: number;
}

/**
 * The loader's `pagedMaxPages`: the module's maximum memory, in pages, for a budget.
 *
 *     pages = ceil((static + fixed + threadBytes·(T−1) + budget·(1 + slack)) / 64 KiB)
 *
 * Every host uses this one function, so every host sets the maximum the same way.
 */
export type PagedMaxPages = (opts: { budgetBytes: number; threads?: number; overheads?: Partial<PagedOverheads> }) => number;

/**
 * The loader's `autoBudget`, the inverse of `pagedMaxPages`: the total that the module's maximum
 * memory allows. A profile and a device-memory hint limit it further when they are given.
 */
export type AutoBudgetFn = (opts?: {
  maxPages?: number;
  threads?: number;
  profile?: { maxPages: number } | null;
  deviceMemoryGiB?: number;
  overheads?: Partial<PagedOverheads>;
}) => AutoBudget;

/**
 * The part of the paged prover's API that the module a wallet loads has:
 *
 * - the key handles of the built-in keys, which `installDeployedKey` of `TransactionProver` makes;
 * - how the scratch is sealed;
 * - the progress of a running proof;
 * - the reason for the last refusal.
 *
 * The rest of the paged prover's API is in `StandPagedProver`. On a shipped module each of those
 * calls throws, and the error names the missing export.
 */
export interface PagedProver {
  readonly abi: number;
  /**
   * What the module knows about a key handle that `installDeployedKey` returned: its `k`, columns,
   * key index digest and slot.
   */
  keyInfo(handle: number): Omit<InstalledKey, "handle" | "reopened">;
  keyRelease(handle: number): void;
  /**
   * Sets how every scratch that this instance opens from now on is sealed, including the scratch of
   * the proofs of a transaction. On a module without the `pnpw_scratch_sealing` export, `"sealed"`
   * (the default) does nothing, and any other value throws an error that names the export.
   */
  scratchSealing(sealing: ScratchSealing): void;
  /** The reason for the last negative code that the paged prover returned. */
  pagedError(): string;
  /**
   * The progress of the running (or last) proof, read from the module's snapshot. `null` on a
   * module without it.
   */
  progress(): ProofProgressSnapshot | null;
  /** Subscribes to the progress of every proof on this instance. Returns the function that unsubscribes. */
  onProgress(fn: (p: ProofProgress) => void): Unsubscribe;
  /** Subscribes to the events of every proof on this instance. Returns the function that unsubscribes. */
  onEvent(fn: (e: ProofEvent) => void): Unsubscribe;
}

/**
 * The part of the paged prover's API that only a stand module has. A stand module is the test build
 * that `scripts/build-wasm.sh stand` and `stand-threads` make.
 *
 * It is the paged prover over a key handle, for the production-shaped conformance circuit, with its
 * key and SRS blobs, stores, budgets, estimates and resumable sessions. `StandPnp` is `Pnp` with
 * this interface.
 *
 * - It is for conformance gates and measurements, and it is outside the package's semantic
 *   versioning.
 * - On the modules the packages ship, each call throws an error that names the missing export.
 * - A wallet proves through `proveTransaction`, which runs on the same paged prover.
 */
export interface StandPagedProver {
  /**
   * Installs a key file of the conformance circuit (`[u64 witness bytes][u32 k][SRS][pk]`) into a
   * key index. A shipped module installs only the `.prover` of a built-in key, through
   * `installDeployedKey`.
   */
  installKey(opts: InstallKeyOptions): InstalledKey;
  openSrs(opts: OpenSrsOptions): number;
  srsInfo(handle: number): SrsInfo;
  srsRelease(handle: number): void;
  storeOpen(id: number): number;
  /** Opens a scratch store with a RAM tier of `ramTier` bytes in linear memory, in front of blob `id`. */
  storeOpenTiered(id: number, ramTier: number): number;
  /**
   * Opens a scratch store over blob `id`, sealed as `sealing` specifies, for this store only.
   * `ramTier` 0 means no RAM tier. The sealing of the instance does not change.
   */
  storeOpenWith(id: number, ramTier: number, sealing: ScratchSealing): number;
  storeStats(handle: number): StoreStats;
  storeRelease(handle: number): void;
  /**
   * Copies the key index of a key into linear memory. Returns the bytes copied, or 0 when the key
   * index was already there.
   */
  keyToRam(handle: number): number;
  provePaged(opts: ProvePagedOptions): PagedProofResult;
  /** What the last resumable `provePaged` did. */
  resumeStats(): ResumeStats;
  budgetPlan(opts: { k: number; budgetBytes?: number; threads?: number; key?: number; totalBytes?: number; gpu?: boolean }): BudgetPlan;
  /**
   * The estimate, with a band, for an installed key. When `totalBytes` is omitted, the total is the
   * one `autoBudget` derives. Returns `null` on a module without `pnpw_estimate`.
   */
  estimate(opts: { key: number; totalBytes?: number; threads?: number; gpu?: boolean; profile?: { maxPages: number } | null }): PagedEstimate | null;
  /** Divides `totalBytes` between the blocks of the paged prover and the RAM tier, for `key`. */
  budgetSplit(opts: { key: number; totalBytes: number; threads?: number }): BudgetSplit;
  /** The proof bytes of the last proof; copy them before the next call. */
  proof(): Uint8Array;
}

/**
 * The loader's `streamToBlob`. It streams a fetch body, a `Blob` or an async iterable of chunks
 * into a blob of the store, without holding the whole file in memory.
 */
export type StreamToBlob = (
  source: ReadableStream<Uint8Array> | Blob | AsyncIterable<Uint8Array>,
  store: BlobStore,
  id: number,
  opts?: { truncate?: boolean; onProgress?: (bytes: number) => void; signal?: AbortSignal },
) => Promise<number>;

/**
 * The error of `streamToBlob` and `fetchToBlob` (and of `installKeyFrom` and `openSrsFrom`) when
 * their `signal` aborts them. `name` is `"AbortError"`.
 *
 * - The source was cancelled.
 * - `bytes` bytes were written and flushed, and the blob is truncated to that length.
 * - `installKey` and `openSrs` refuse such a blob until it is streamed again, and the error names
 *   the blob.
 */
export interface PnpStreamAbortedError extends Error {
  name: "AbortError";
  blobId: number;
  bytes: number;
  cause?: unknown;
  storeError?: unknown;
}

// -- cancel (ABI 6) --------------------------------------------------------

/**
 * How a proof was stopped: at a checkpoint through the shared cancel cell (`"cancelled"`), by
 * terminating the worker (`"terminated"`), or by a deadline (`"deadline"`). For a deadline, `how`
 * on the error reports which of the two ways stopped the proof.
 */
export type CancelReason = "cancelled" | "terminated" | "deadline";

/**
 * The loader's `PnpCancelledError`. `provePaged` and `prove` throw it, and `ProverCancelHandle.run`
 * rejects with it.
 */
export interface PnpCancelledError extends Error {
  name: "PnpCancelledError";
  reason: CancelReason;
  /** Refused before any work (a signal already aborted, a cell already set). */
  before?: boolean;
  /** Milliseconds the call ran before the checkpoint stopped it. */
  elapsedMs?: number;
  /**
   * Milliseconds from the moment the page set the cancel cell to the worker's report, when the
   * worker sent one.
   */
  latencyMs?: number;
  /** `Date.now()` of the page's cancel. */
  requestedAt?: number | null;
  /** The worker's `pnpDone` message, for a cancelled job that reported. */
  result?: unknown;
  /**
   * How the proof was stopped.
   *
   * - `"cell"`: at a checkpoint.
   * - `"terminated"`: the worker was terminated.
   * - `"page"`: by the page, before the job reached the worker. This is a cancel, an abort or a
   *   deadline during the steps the page does.
   * - `"closed"`: the prover was closed while the job ran. The reason is then `"terminated"`.
   */
  how?: "cell" | "terminated" | "page" | "closed" | null;
  /** The deadline that was set, when one was. */
  deadlineMs?: number | null;
}

/** One `Int32` over a `SharedArrayBuffer`, or null where the page has no shared memory (not cross-origin isolated). */
export type CancelCell = Int32Array | null;

/** The loader's `cancelCell()`. */
export type CancelCellFn = () => CancelCell;

/** The cancel part of the loader's `Pnp`, in the worker. */
export interface CancellableProver {
  /** The cancel cell that this instance and its threads poll. `load({cancel})` sets it. */
  readonly cancel: CancelCell;
  /** Set after a cancelled proof. The instance then takes no further call. */
  readonly condemned: CancelReason | null;
  cancelRequested(): boolean;
  /** Why the cancel cell, or the deadline clock of this instance, asks the proof to stop, or `null`. */
  cancelReason(): "cancelled" | "deadline" | null;
  /** Asks the proof to stop at its next checkpoint. Call it from this worker, between calls. */
  requestCancel(): boolean;
  /** Clears a request that no proof consumed, and disarms the deadline clock. */
  resetCancel(): void;
  /**
   * The deadline clock that the `pnpw_cancelled` import reads. `at` is a `performance.now()` value
   * (`Infinity` means none), and `fired` is 0 or 2.
   */
  readonly deadline: { at: number; fired: number } | null;
  /**
   * The blobs that an aborted stream left partial, as id → bytes kept. `installKey` and `openSrs`
   * refuse them, and the error names the blob.
   */
  readonly partialBlobs: Map<number, number>;
}

/**
 * The page's handle on a proof that runs in a worker. It is the loader's `ProverCancel`.
 *
 * - `cancel()` writes into the cancel cell that the worker announced (`{pnpCancelCell}`). When the
 *   worker announced none, it terminates the worker.
 * - `run()` wraps the request and its `pnpDone` reply in a promise. A rejection carries the reason.
 */
export interface ProverCancelHandle {
  readonly cell: CancelCell;
  readonly reason: CancelReason | null;
  /** "cell" or "terminated" once stopped. */
  readonly how: "cell" | "terminated" | null;
  /** Pass it every worker message. Returns true when it consumed the message. */
  handle(msg: unknown): boolean;
  /**
   * Stops the proof and returns the reason. `why` is `"cancel"` (the default) or `"deadline"`. With
   * `"deadline"` the cancel cell is set to 2, and the reason is `"deadline"` whether the proof
   * stops at a checkpoint or the worker is terminated.
   */
  cancel(why?: "cancel" | "deadline"): CancelReason;
  terminate(): void;
  /**
   * Cancels when `signal` aborts, or at once when it is already aborted. Returns the function that
   * stops listening.
   */
  follow(signal?: AbortSignal | null): () => void;
  /**
   * `deadlineMs` starts a `setTimeout` when the request is posted. When it fires, it calls
   * `cancel("deadline")`.
   */
  run<T = unknown>(request: unknown, opts?: { signal?: AbortSignal; deadlineMs?: number | null }): Promise<T>;
}
