// The paged prover in a page: the core contract plus what a browser adds —
// an OPFS pool of synchronous access handles, opened in the dedicated worker
// before the proof, and the key and SRS streamed into it from a URL. Types
// only; the names are the loader's. `PagedProver` is what the module a
// wallet loads serves; `StandPagedProver` and `StandPagedProverInPage` are
// what only a stand module serves (conformance and measurement), outside the
// package's semantic versioning: a wallet proves through `Prover`.
export type {
  BlobStore, PagedPool, InstallKeyOptions, InstalledKey, OpenSrsOptions, StoreStats, SrsInfo, BudgetPlan, PagedEstimate,
  AutoBudget, AutoBudgetFn, BudgetSplit,
  WitnessMode, ProvePagedOptions, PagedProofResult, PagedOverheads, PagedMaxPages, PagedProver, StandPagedProver, StreamToBlob,
  ResumableOptions, ResumeStats, SessionKeys,
  PhaseName, ProofProgress, ProofProgressSnapshot, ProgressEventKind, ProgressEventName, ProofEvent, ProgressMessage, Unsubscribe,
  CancelReason, PnpCancelledError, CancelCell, CancelCellFn, CancellableProver, ProverCancelHandle,
  PnpStreamAbortedError,
} from "@cardananium/prover-core/paged";
export { PHASE_COUNT } from "@cardananium/prover-core/paged";
import type { BlobStore, InstalledKey, PagedProofResult, PagedProver, StandPagedProver, ProvePagedOptions, ProofProgress, ProofEvent, ProgressMessage } from "@cardananium/prover-core/paged";

/** An OPFS pool: `[id, file name]` pairs, each opened with `createSyncAccessHandle()`. */
export type OpfsPoolNames = ReadonlyArray<readonly [number, string]>;

/** `web/ext/prover-worker.js`'s `opfsStore`: a `BlobStore` over the pool, `close()` releasing every handle. */
export type OpenOpfsPool = (names: OpfsPoolNames) => Promise<BlobStore & { close(): void }>;

/** Where a key or an SRS comes from: a URL to stream into OPFS, or a `Blob` already in hand. */
export type Source = { url: string; blob?: undefined } | { blob: Blob; url?: undefined };

/**
 * The loader's `Pnp.installKeyFrom({url | blob, …})`: stream the key into
 * the pool's key blob (`streamToBlob`, chunk by chunk), then install or
 * reopen its index. Async for the download only.
 */
export type InstallKeyFromOptions = Source & {
  /** Blob ids in the pool; the loader's `POOL.key` / `POOL.keyIndex` by default. */
  keyId?: number;
  indexId?: number;
  block?: number;
  reopen?: boolean;
  fetchImpl?: typeof fetch;
  onProgress?: (bytes: number) => void;
  /**
   * Abort the download. The fetch is aborted, the stream stops, and the
   * blob is truncated to the bytes that were flushed. The install is never
   * started, and the call rejects with a `PnpStreamAbortedError`
   * (`name: "AbortError"`, `bytes`). Until the blob is streamed again,
   * `installKey` on it is refused with an error that names the blob.
   */
  signal?: AbortSignal;
};

export type InstallKeyFrom = (opts: InstallKeyFromOptions) => Promise<InstalledKey>;

/** The loader's `Pnp.openSrsFrom({url | blob, …})`: stream a published SRS into the pool's SRS blob and open it paged. Returns the handle. `signal` works as on `InstallKeyFromOptions`: `openSrs` is never started, and on the partial blob it is refused with an error that names the blob. */
export type OpenSrsFromOptions = Source & { id?: number; fetchImpl?: typeof fetch; onProgress?: (bytes: number) => void; signal?: AbortSignal };

export type OpenSrsFrom = (opts: OpenSrsFromOptions) => Promise<number>;

/** `provePaged({budgetBytes, threads, ...})`, synchronous: one wasm call. */
export type ProvePagedInPage = (opts: ProvePagedOptions) => PagedProofResult;

/** The page's paged prover on a stand module: the core's shipped and stand contracts plus the streamed forms. */
export interface StandPagedProverInPage extends PagedProver, StandPagedProver {
  installKeyFrom: InstallKeyFrom;
  openSrsFrom: OpenSrsFrom;
}

/**
 * What the dedicated worker `postMessage`s while a proof runs:
 * the loader's channel posts `{pnpProgress}` / `{pnpEvent}` from inside the
 * proof — a message SENT from a blocked worker is delivered — and the page
 * reads them off `worker.onmessage` beside the job's own messages. A
 * `ProgressListener` is what a page installs; `IsProgressMessage` is the
 * one-line filter.
 */
export type WorkerProgressMessage = ProgressMessage;
export type ProgressListener = { onProgress?: (p: ProofProgress) => void; onEvent?: (e: ProofEvent) => void };
export type IsProgressMessage = (data: unknown) => data is WorkerProgressMessage;
