// The transaction in a page: the core contract plus what a browser adds — the built-in keys
// fetched into the OPFS pool (`fetchArtefacts`, `txBlobIds` for the ids)
// and attached in the worker before the call, and the worker messages that
// carry a transaction request and its answer. `Prover` (the package root)
// is the class over them; the shapes are here for a page that drives the
// worker itself.
export type {
  ProvingKeyMaterial, SuppliedKeys, FrameTxKeys, FrameTxInput, TxProofEventKind, TxEventKind, TxProgress,
  ProveTransactionOptions, ProvenTransaction, WalkedProof, TxCheck, CheckTransactionOptions, EstimateTransactionOptions,
  TxEstimate, TxBlobIds, AttachTxKeysOptions, TransactionProver,
} from "@cardananium/prover-core/tx";
import type { TxRequest, WorkerDone } from "./messages.js";

/**
 * The request the page posts to the prover worker (`@cardananium/prover-web/worker`):
 * the unproven bytes, the dApp's keys, and which of the three calls. The
 * worker attached the built-in keys from its pool at `{pnpInit}`.
 */
export interface WorkerTxRequest {
  pnpTx: TxRequest;
}

/** The worker's answer: `pnpDone` with the result, or the failure with its reason. */
export type WorkerTxDone = Extract<WorkerDone, { op: "prove" | "check" | "estimate" }>;
export type { TxRequest, WorkerDone, WorkerRequest, WorkerMessage, InitRequest, WorkerCaps, StoreSpec, ProveResult } from "./messages.js";
