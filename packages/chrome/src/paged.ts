// The paged prover inside an MV3 extension: the same contract as
// `@cardananium/prover-web`, driven from the offscreen document — which is
// the only extension context that can construct the dedicated worker the
// OPFS pool lives in. Types only. `PagedProver` is what the module a wallet
// loads serves; `StandPagedProver` and `StandPagedProverInPage` are what only
// a stand module serves (conformance and measurement), outside the package's
// semantic versioning: a wallet proves through `PnpClient`.
export type {
  BlobStore, PagedPool, InstallKeyOptions, InstalledKey, OpenSrsOptions, StoreStats, SrsInfo, BudgetPlan, PagedEstimate,
  AutoBudget, AutoBudgetFn, BudgetSplit,
  WitnessMode, ProvePagedOptions, PagedProofResult, PagedOverheads, PagedMaxPages, PagedProver, StandPagedProver, StreamToBlob,
  ResumableOptions, ResumeStats, SessionKeys,
  PhaseName, ProofProgress, ProofProgressSnapshot, ProgressEventKind, ProgressEventName, ProofEvent, ProgressMessage, Unsubscribe,
  CancelReason, PnpCancelledError, CancelCell, CancelCellFn, CancellableProver, ProverCancelHandle,
  PnpStreamAbortedError,
} from "@cardananium/prover-core/paged";
export type {
  OpfsPoolNames, OpenOpfsPool, Source, InstallKeyFromOptions, InstallKeyFrom, OpenSrsFromOptions, OpenSrsFrom, ProvePagedInPage, StandPagedProverInPage,
  WorkerProgressMessage, ProgressListener, IsProgressMessage,
} from "@cardananium/prover-web/paged";

/**
 * What the offscreen document of the stand reference extension passes to its prover worker.
 * `web/ext/offscreen.js` reads it from `paged.json` in the bundle, and `false` there turns the
 * paged run off. For stand (test) modules only.
 */
export interface PagedConfig {
  /**
   * The automatic path, which is the fastest. It is the default when no `budgetMiB` is set.
   *
   * - The worker derives the total from the module's maximum memory in the profile (`autoBudget`).
   * - The module splits it between the blocks of the paged prover and a RAM tier in linear memory.
   * - The key index is copied into memory when the spare holds it.
   * - The report gives the number of bytes that reached OPFS.
   */
  auto?: boolean;
  /** The resident budget, in MiB. Setting it replaces the automatic path. */
  budgetMiB?: number;
  /**
   * The witness size of the proof whose bytes are compared with those of the resident prover.
   * Default: 512 (`k = 15`).
   */
  witnessBytes?: number;
  /** The seed of the conformance witness. For the stand modules only, never with a real witness. */
  seed?: number;
}

export { PHASE_COUNT } from "@cardananium/prover-core/paged";

/**
 * The message that carries progress out of the prover of the extension. The offscreen document
 * (`web/ext/offscreen.js`, `relayProgress`) receives the worker's `{pnpProgress}` and `{pnpEvent}`
 * messages and sends each one on, unchanged, with `chrome.runtime.sendMessage`. A popup or the
 * service worker therefore listens on `chrome.runtime.onMessage` for the same messages that the
 * worker posts.
 */
export type OffscreenProgressRelay = import("@cardananium/prover-core/paged").ProgressMessage;
