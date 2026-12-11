// The protocol between the page's `Prover` (index.ts) and the dedicated
// worker that proves (prover-worker.ts). One request at a time: the worker
// is blocked inside one synchronous wasm call for the length of a proof and
// reads no message until it returns, so the page serialises its jobs and a
// message SENT from the worker while it is blocked — progress, an event —
// is delivered even though none can be received. Cancel: the
// cell the worker announces (`{pnpCancelCell}`) is what the page stores
// into; without one the page's only way in is `terminate()`.
//
// The thread-pool messages (`pnpThreadsStarting`, `pnpThread`,
// `pnpThreadsReady`, `pnpThreadReady`) are the loader's own —
// `startThreadPool` / `ThreadWorkerSupervisor` in `@cardananium/prover-core` —
// and pass through unchanged; they are typed here only so a page that
// multiplexes `worker.onmessage` can name them.
import type { SuppliedKeys, TxCheck, TxEstimate, TxProgress, ProvenTransaction, TxProofStats } from "@cardananium/prover-core/tx";
import type { CancelReason, ProofEvent, ScratchSealing } from "@cardananium/prover-core/paged";
import type { NttFloor, NttListFloor } from "@cardananium/prover-core/unstable";

/**
 * Where the pool's blobs live. `opfs` is the browser's store: one
 * `FileSystemSyncAccessHandle` per blob under the origin's private file
 * system, named `${prefix}${name}`. `module` is for a host without OPFS
 * (Node, the package's tests): the worker imports `url` and calls its
 * `openStore(names, args)`, which returns a synchronous `BlobStore` with
 * `close()`. A one-line wrapper around `fileStore` of
 * `packages/core/test/support/blob-store.mjs` is such a module.
 */
export type StoreSpec = { kind: "opfs"; prefix?: string } | { kind: "module"; url: string; args?: unknown };

/**
 * The worker's durable ledger (IndexedDB, per origin). `fetchArtefacts`
 * trusts it instead of hashing a present blob again. Without it, every
 * create hashes again: a fraction of a second for the 29.9 MB deployed set,
 * tens of seconds for the `k = 25` SRS. The ledger also remembers the index digest of each
 * built-in circuit's key, so that a later open passes it as the hint
 * instead of hashing the `.prover` again. `false` switches it off. Absent
 * means `{kind: "idb"}`. A host without `indexedDB` (Node) runs without a
 * ledger. This is reported and does not throw.
 */
export type LedgerSpec = false | { kind: "idb"; name?: string };

/** `{pnpInit}`: what the worker needs to load the module, open the pool, fetch and attach the deployed artefacts. */
export interface InitRequest {
  /** The module's URL (`pnp_wasm.wasm`, or the threads build when `threads > 1`; a `file:` URL under Node). */
  wasm: string;
  /**
   * The module already compiled by the page (`compileModule`: once,
   * streamed, and kept for the next worker after a cancel). The worker
   * instantiates it instead of fetching and compiling `wasm`. Null or
   * absent: the worker reads `wasm` and compiles it.
   */
  module?: WebAssembly.Module | null;
  /** With `module`: the imported memory's minimum page count (`compileModule`'s `importedMin`), which a Module cannot be asked for. */
  importedMin?: number | null;
  /** With `module`: its byte length when known, for `caps.module.bytes`. */
  moduleBytes?: number | null;
  /** The worker's durable ledger; absent = IndexedDB where it exists. */
  ledger?: LedgerSpec;
  /** The module's maximum memory, which `load()` rewrites into the module (`pagedMaxPages` of the memory budget). */
  maxPages: number;
  /** 1 = no pool; above 1 the worker asks for a pool of this size and the page spawns the workers (`ThreadWorkerSupervisor`). */
  threads: number;
  /** The GPU ring a page-side agent serves, or null (every MSM on blst). */
  ring: SharedArrayBuffer | null;
  /** The `executionProfile` the ring was sized from, or null. */
  profile: unknown;
  /** `gpuInstall`'s crossover: MSMs below this many points stay on blst. */
  gpuMinPoints?: number;
  /** The transform floor given to `gpuInstallNtt`: the paged prover's in-memory transforms of `2^gpuNttMinLogN` elements and up go to the GPU agent. 0 keeps every transform on the CPU. `"auto"` probes the GPU (`gpuNttFloor`, at the sizes of the circuits in `paths`). Absent = 16. */
  gpuNttMinLogN?: number | "auto";
  /** With `gpuNttMinLogN: "auto"`: the probe's settings, as `gpuNttFloor` takes them. `kept` is the number of runs kept per block, and `tie` is the side that a size still undecided goes to. Absent = the loader's defaults. */
  gpuNttProbe?: { kept?: number; tie?: "pool" | "device" };
  /** The forms the key indexes are installed with (`keyIndexForms`): `"auto"` (also when absent: the module's rule by k, the class forms up to k=15), `"both"`, `"lagrange"` or `"classes"`. */
  keyIndexForms?: "auto" | "both" | "lagrange" | "classes";
  /** The prover a transaction's proofs run on (`txProverKind`): `"auto"` (also when absent: the module's rule), `"resident"` or `"paged"`. */
  txProverKind?: "auto" | "resident" | "paged";
  /** With a ring: the paged prover's numerator windows go to the GPU agent too (`gpuInstallWindows`). */
  gpuWindows?: boolean;
  /** Where transforms go to the GPU agent: a class's list and the blocks of a four-step transform go one in flight (`gpuInstallNttFlight`). Absent = on. `false` sends each in one request. */
  gpuNttFlight?: boolean;
  /** Where a class's list goes in flight (`gpuNttFlight`): its transforms go several to a request (`gpuNttMany`, `pnpw_gpu_ntt_many`). Absent = on. `false` sends each in a separate request. */
  gpuNttMany?: boolean;
  /** With a ring and the GPU kept: the GPU agent and the thread pool work on every MSM at once (`gpuSplit`, `pnpw_gpu_split`). Absent or false = off. */
  gpuSplit?: boolean;
  /** The list floor, where lists go several to a request: the size from which they go to the GPU below `gpuNttMinLogN` too (`gpuNttListFrom`). `"auto"` probes the GPU at the sizes under the transform floor (`gpuNttListFloor`). A number is used as given. Absent or null = none: lists go to the GPU at the transforms' sizes only. */
  gpuNttListMinLogN?: number | "auto" | null;
  /** With a ring: keep the GPU only if it beats the thread pool on a probe MSM of `2^gpuProbeLogN` points (`gpu: "auto"`). Absent or 0: the GPU is kept without a probe. */
  gpuProbeLogN?: number;
  network: string;
  /** The artefact mirror's base URL, or null for the manifest's bucket. */
  source: string | null;
  /** Whether to run `fetchArtefacts` at init (verifying what is present, fetching what is not) and attach the keys. */
  fetch: boolean;
  /** A subset of `deployedSet(manifest)`; the whole set by default. */
  paths?: string[];
  store: StoreSpec;
  /** The transaction's memory budget, in linear memory (`Prover.create({totalBytes})`), passed to `attachTxKeys`. Absent = the module's `autoBudget` for its maximum memory. */
  totalBytes?: number | null;
  /** The default scratch ceiling of the transactions (`Prover.create({scratchLimitBytes})`), handed to `attachTxKeys`; absent or 0 = none. */
  scratchLimitBytes?: number | null;
  /** The scratch sealing policy `load()` applies to the module (`Prover.create({scratchSealing})`); absent = `"sealed"`. */
  scratchSealing?: ScratchSealing;
  /** Post `{pnpLog}` lines. */
  verbose?: boolean;
  /** Supplied keys whose proving key has at least this many bytes are attached from the pool instead of framed into the call (`UnstableProverOptions.suppliedKeyBlobMinBytes`). Absent = 16 MiB. */
  suppliedKeyBlobMinBytes?: number;
}

/** What one `fetchArtefacts` pass did, summed over the records. */
export interface ArtefactSummary {
  count: number;
  present: number;
  fetched: number;
  resumed: number;
  bytes: number;
  transferred: number;
  ms: number;
}

/** One record of `fetchArtefacts`, as the loader returns it. */
export interface ArtefactRecord {
  path: string;
  id: number;
  bytes: number;
  sha256: string;
  state: "present" | "fetched" | "resumed";
  resumedFrom: number;
  transferred: number;
  ms: number;
}

/** What the worker reports once `{pnpInit}` is done (`{pnpReady}`). */
export interface WorkerCaps {
  abi: number;
  /** The module exports the transaction prover (`pnpw_prove_tx`). */
  tx: boolean;
  moduleBytes: number;
  /** Who compiled the module: the page (`compileModule`, handed over as a `WebAssembly.Module`) or this worker (from the bytes of `wasm`). */
  compiled: "page" | "worker";
  /** The ledger in use (`"idb"`), or null with the reason it is not (no `indexedDB`, switched off, failed to open). */
  ledger: { kind: "idb" } | null;
  ledgerReason: string | null;
  maxPages: number;
  /** The module's linear memory when the worker said ready, in bytes (what the ring's canary counts as already held). */
  memBytes?: number;
  /** The pool actually running (1 = the entering instance alone). */
  threads: number;
  /** Why the pool is smaller than asked (the module is not a threads build; `threadsStart` refused), or null. */
  threadsReason: string | null;
  /** True when `gpuInstall` succeeded: a ring was given and the GPU backend was installed. Under `gpuProbeLogN` the GPU must also have won its probe. And the agent must not have been given up on in the transform probe (`nttFloor`). */
  gpu: boolean;
  /** The probe (`gpuProbeLogN`): the time in ms of the same MSM on the GPU and on the thread pool, or null when no probe ran. */
  gpuProbe?: { n: number; gpuMs: number; cpuMs: number; answered: boolean; agrees: boolean } | null;
  /** `gpuInstallNtt` then succeeded: the transforms from `2^gpuNttMinLogN` elements go to the agent. */
  ntt: boolean;
  /** `gpuInstallNttFlight` then succeeded (`gpuNttFlight`): they go one in flight. */
  nttFlight?: boolean;
  /** `gpuNttMany` is in effect (`gpuNttMany(pnp, true)` of `@cardananium/prover-core/unstable` returned true): a class's transforms go several to a request. */
  nttMany?: boolean;
  /** `gpuSplit` is in effect (`gpuSplit(pnp)` of `@cardananium/prover-core/unstable` returned true): the GPU agent and the thread pool work on every MSM at once. */
  split?: boolean;
  /** `gpuNttMinLogN: "auto"`: the transform floor the probe found (`nttFloor.floor`, the value `gpuInstallNtt` was given), the reason, and its probes. Null when no probe was asked for. */
  nttFloor?: NttFloor | null;
  /** `gpuNttListMinLogN: "auto"`: what the probe found for a list's batches below the transform floor, the reason, and its probes. Null when no probe was asked for: no size is under the floor, or the lists do not go in batches. */
  nttListFloor?: NttListFloor | null;
  /** The list floor in force (`gpuNttListFrom` accepted it): lists of transforms of `2^nttListMin` elements and up go in batches below the transform floor. Null when there is none. */
  nttListMin?: number | null;
  /** A shared cancel cell exists (the page can stop a running proof at its next checkpoint). */
  cancelCell: boolean;
  storeKind: StoreSpec["kind"];
  /**
   * The result of `attachTxKeys`, or null when nothing was fetched or
   * attached. It gives `locations`, `srs`, `indexes` (the key-index slots
   * attached), `totalBytes` and `installed`. For each location, `installed`
   * reports whether its built-in key's index was reopened from the slot or
   * installed into it at init, and how long that took.
   */
  attached: ({ locations: number; srs: number; indexes: number; totalBytes: number | null; installed?: Record<string, { reopened: boolean; hinted: boolean; ms: number; k: number; mib: number }> } & Record<string, unknown>) | null;
  artefacts: ArtefactSummary | null;
}

/** `{pnpTx}`: one of the three transaction calls. `id` comes back on the `{pnpDone}`. */
export interface TxRequest {
  id: number;
  op: "prove" | "check" | "estimate";
  /** The same call asked again with the keys the worker wanted: what its earlier attempt let go for room stays to be reported. */
  again?: boolean;
  bytes: Uint8Array;
  keys?: SuppliedKeys;
  keyIds?: string[];
  /** The root of the conformance fixture's randomness, for the test stand only. A shipped module refuses it with an error that names the missing entry point. Never use it with a real witness. It reaches the worker from `unstable.seed` of `proveTransaction`. */
  seed?: number | null;
  /** The deadline inside the module (the page keeps its own timer too). */
  deadlineMs?: number | null;
  /** estimate: the memory budget. The default is `autoBudget` of the module's maximum memory. */
  totalBytes?: number;
  /** prove, estimate: the scratch ceiling for this call (`proveTransaction({scratchLimitBytes})`). Absent = the value given at create, 0 = none. */
  scratchLimitBytes?: number | null;
  /** prove: prove on the ring this worker has, even where a supplied circuit's block needs a larger one (the page could not, or would not, make it). */
  ringFixed?: boolean;
  /** Supplied keys named by their parts' digests instead of sent (the page hashed them): attached from the pool, or asked for (`keysWanted`). */
  keyRefs?: Record<string, KeyRef>;
  /** The page's SHA-256 of the parts of keys it sends after a `keysWanted`, by location: the names the worker gives their blobs, which it checks against its own hash of the bytes before it writes them (a mismatch is refused). */
  keyShas?: Record<string, [string, string, string]>;
}

/**
 * A supplied key named instead of sent: the SHA-256 (hex) and the length of
 * each of its parts, in the order proving key, verifier key, IR. The page
 * makes one for a large key that it hashed. An application passes one as
 * `keys[location]` of a call or of `prepareKeys` for a key the pool already
 * holds (`Prover.uploadKey` yields it). The call then sends no bytes.
 */
export interface KeyRef {
  sha256: [string, string, string];
  bytes: [number, number, number];
  /** The circuit's size from the key's first bytes, where known: the GPU ring is sized for it before the call. */
  k?: number | null;
}

/** A supplied key's three parts, by the names `ProvingKeyMaterial` gives them. */
export type KeyPart = "proverKey" | "verifierKey" | "irSource";

/**
 * `{pnpUpload}`: one step of a key's write into the pool in pieces
 * (`Prover.uploadKey`). `begin` names the location and the parts' digests
 * and lengths; `chunk` carries the next bytes of one part at its offset
 * (in order); `end` checks every part's digest and length and records the
 * key; `abort` takes back what the upload wrote.
 */
export type UploadRequest =
  | { id: number; op: "begin"; location: string; ref: KeyRef; owner?: string | null }
  | { id: number; op: "chunk"; upload: string; part: 0 | 1 | 2; offset: number; bytes: Uint8Array }
  | { id: number; op: "end"; upload: string }
  | { id: number; op: "abort"; upload: string };

/**
 * The worker's answer to an upload step. `begin`: `present` (the pool holds
 * the key whole: nothing to write, the location recorded) or the upload's
 * id and which parts it wants (a part the pool already holds whole is not
 * sent again). `chunk`: the bytes of that part written so far. `end`: the
 * key recorded. `k` is the circuit's size from the proving key's head where
 * the worker could read it; `evicted`, pooled keys let go for room.
 */
export interface UploadAnswer {
  upload: string | null;
  present: boolean;
  want?: [boolean, boolean, boolean];
  written?: number;
  k: number | null;
  staged?: StagedKey;
  aborted?: boolean;
  evicted?: Array<{ location: string; bytes: number }>;
}

/** `{pnpPrepare}`: attach supplied keys from the pool and install their indexes into their slots ahead of a proof (`Prover.prepareKeys`). */
export interface PrepareRequest {
  id: number;
  /** As `TxRequest.again`. */
  again?: boolean;
  keys: SuppliedKeys;
  keyRefs?: Record<string, KeyRef>;
  keyShas?: Record<string, [string, string, string]>;
}

/**
 * What a call did with one supplied location's key: `"written"` its parts
 * into the pool now, `"present"` found them there (the pool's record of a
 * whole, verified file of that length), `"checked"` found them there
 * unrecorded and verified them by their digest, `"attached"` found the
 * location already attached with the same parts in this worker,
 * `"framed"` put the key into the call because the origin's storage had no
 * room for it, `"registered"` attached a registered key in place from the
 * key manager's own file (nothing copied). `hashMs` is the hashing the call did; `ms` the whole.
 */
export interface StagedKey {
  bytes: number;
  state: "written" | "present" | "checked" | "attached" | "framed" | "registered";
  k: number | null;
  hashMs: number;
  ms: number;
}

/** `prepareKeys`' answer per location: attached from the pool (`staged`) and its index reopened or installed in its slot, or why not (`error`). */
export interface PreparedLocation {
  staged: boolean;
  state?: StagedKey["state"];
  k: number | null;
  reopened?: boolean;
  hinted?: boolean;
  installMs?: number;
  indexMiB?: number;
  hashMs?: number;
  ms?: number;
  error?: string;
}

/** `{pnpFetch}`: run `fetchArtefacts` again (a create with `fetch: false`, or after a transport failure), then attach. */
export interface FetchRequest {
  id: number;
  paths?: string[];
  source?: string | null;
}

export type WorkerRequest =
  | { pnpInit: InitRequest }
  | { pnpTx: TxRequest }
  | { pnpFetch: FetchRequest }
  | { pnpPrepare: PrepareRequest }
  | { pnpKeys: { id: number; method: string; args: unknown[] } }
  | { pnpUpload: UploadRequest }
  | { pnpCancel: true }
  | { pnpClose: true }
  | { pnpThreadReady: true };

/**
 * The proven transaction as the worker posts it. `bytes` is transferred,
 * not copied.
 *
 * - `proofStats` lists each of its proofs in walk order, with the prover
 *   that ran it (`proverKind`), its time and its scratch I/O
 *   (`Pnp.txProofStats`). `diskRead === diskWritten === 0` on a proof
 *   whose scratch stayed in the RAM tier. Null on a module without the
 *   export.
 * - `gpu` holds the bridge's numeric counters over this transaction
 *   (`Pnp.gpuStats` after less before): MSMs and transforms on the GPU and
 *   on the thread pool, transforms in flight, and window pieces. Null when
 *   the GPU backend is not installed.
 */
export type ProveResult = ProvenTransaction & {
  memMiB: number;
  peakMiB: number | null;
  proofStats?: TxProofStats[] | null;
  gpu?: Record<string, number> | null;
  /** The supplied keys this call attached from the pool, by location (`StagedKey`); the others went into the call. */
  suppliedKeys?: Record<string, StagedKey>;
  /** The worker's bridge gave the GPU agent up during or before this call (a lost device, an agent that stopped answering): what is left of its proofs ran on the CPU, the same bytes. */
  gpuGaveUp?: boolean;
  /** Pooled keys passed as bytes that were let go for room while this call wrote a key or an index (the least recently used first): their locations and the bytes freed. */
  evicted?: Array<{ location: string; bytes: number }>;
};

/**
 * Every result of a transaction call that took registered keys (`keyIds`)
 * carries their sizes by id (`k`, from the first bytes of each proving
 * key). The page uses them to plan the GPU ring for a later call that names
 * those keys, before the worker sees that call.
 */
export type WorkerDone = WorkerDoneBody & { keyKs?: Record<string, number> };

type WorkerDoneBody =
  | { pnpDone: true; id: number; ok: true; op: "keys"; result: unknown }
  | { pnpDone: true; id: number; ok: true; op: "prove"; result: ProveResult }
  | { pnpDone: true; id: number; ok: true; op: "check"; result: TxCheck & { evicted?: Array<{ location: string; bytes: number }> } }
  | { pnpDone: true; id: number; ok: true; op: "estimate"; result: TxEstimate & { evicted?: Array<{ location: string; bytes: number }> } }
  | { pnpDone: true; id: number; ok: true; op: "fetch"; result: ArtefactSummary & { records: ArtefactRecord[]; attached: WorkerCaps["attached"] | { locations: number; srs: number; indexes: number; totalBytes: number | null } } }
  | { pnpDone: true; id: number; ok: true; op: "prepare"; result: { locations: Record<string, PreparedLocation>; evicted?: Array<{ location: string; bytes: number }> } }
  | { pnpDone: true; id: number; ok: true; op: "upload"; result: UploadAnswer }
  | {
      pnpDone: true;
      id: number;
      ok: false;
      op: "prove" | "check" | "estimate" | "fetch" | "keys" | "prepare" | "upload";
      /** upload: the upload is not in this worker (it restarted, or the upload ended or was aborted): begin it again. */
      uploadLost?: boolean;
      /** upload: a begin refused for now, a part of the key being written by another key's upload: begin again once that one ends. */
      uploadBusy?: boolean;
      /** prove: nothing was started — a supplied circuit of this `k` needs a larger GPU ring than the worker's (the page makes one and asks again). */
      ringWanted?: { k: number };
      /** Nothing was started: the pool lacks these locations' keys the page named by digest (`keyRefs`); the page sends their bytes. */
      keysWanted?: string[];
      /** A supplied key the origin's storage has no room for, and too large for the call (`PnpStorageFullError`); the instance lives on. */
      storageFull?: boolean;
      /** Pooled keys let go for room during this call before it failed: their locations and the bytes freed (on the rejection as `evicted`). */
      evicted?: Array<{ location: string; bytes: number }>;
      /** A cancelled or deadlined proof: the instance is condemned and the worker's pool is closed; the page starts a fresh worker. */
      reason?: CancelReason;
      /** The module's or the host's error text otherwise; the instance lives on unless `condemned`. */
      error?: string;
      /** A trap that was not a cancel: the instance cannot be called again. */
      condemned?: boolean;
      /** The trap was the page's memory: the module's linear memory, while below its maximum, could not grow 64 MiB more (`memory.grow` refused). */
      memoryTrap?: boolean;
      /** The module's own code of the failure (`txCode`: FORMAT, WITNESS, VERIFY, IO, …), when the module gave one. */
      txCode?: number;
      /** The worker's bridge gave the GPU agent up during this call: what the page tries once more on the create's ring, when the failure's code can come of it. */
      gpuGaveUp?: boolean;
      /** A refused or outgrown scratch ceiling (`PnpScratchLimitError`): an ordinary failure, the instance lives on; `error` is its message, `detail` the module's text. */
      scratchLimit?: boolean;
      detail?: string;
      cancelLatencyMs?: number | null;
    };

export type WorkerMessage =
  | { pnpReady: WorkerCaps }
  | { pnpInitError: string }
  | { pnpArtefact: { path: string; id: number; done: number; total: number } }
  | WorkerDone
  | { pnpProgress: TxProgress }
  | { pnpEvent: ProofEvent }
  | { pnpLog: string }
  | { pnpClosed: true }
  /** Buffers of supplied keys the worker has written to the pool, handed back to be collected on the page (a worker blocked in a proof collects nothing). */
  | { pnpRelease: true }
  | { pnpCancelCell: SharedArrayBuffer | null }
  | { pnpThreadsStarting: true }
  | { pnpThread: unknown }
  | { pnpThreadsReady: true; pnpCancelCell: SharedArrayBuffer | null };
