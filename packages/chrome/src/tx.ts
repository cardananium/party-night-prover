// The transaction inside an MV3 extension: the same
// contract as `@cardananium/prover-web`, driven from an extension context through
// `PnpClient` (`client.ts`) — the request the offscreen document answers
// and the events it broadcasts are `protocol.ts`'s.
export type {
  ProvingKeyMaterial, SuppliedKeys, FrameTxKeys, FrameTxInput, TxProofEventKind, TxEventKind, TxProgress,
  ProveTransactionOptions, ProvenTransaction, WalkedProof, TxCheck, CheckTransactionOptions, EstimateTransactionOptions,
  TxEstimate, TxBlobIds, AttachTxKeysOptions, TransactionProver,
} from "@cardananium/prover-core/tx";
export type { WorkerTxRequest, WorkerTxDone } from "@cardananium/prover-web/tx";
export type { OffscreenRequest, OffscreenResponse, OffscreenEvent, RelayRequest, ProverConfig, SuppliedKeysB64, ProveResultB64, OffscreenOp } from "./protocol.js";

/** The offscreen document's transaction message (`op: "prove"`), as `PnpClient.proveTransaction` sends it. */
export type OffscreenTxRequest = Extract<import("./protocol.js").OffscreenRequest, { op: "prove" }>;
