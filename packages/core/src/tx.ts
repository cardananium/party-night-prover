// The transaction (the prover as a wallet sees it): the core
// contract of `proveTransaction` / `checkTransaction` / `estimateTransaction`
// as `packages/core/src/pnp-loader.mjs` exposes them on `Pnp` — one call, an
// unproven transaction in, a proven (unsealed) transaction out, the walk
// the deployed ledger's own `Transaction::prove` inside the module. Types
// only; the names are the loader's, the numbers the module's
// (`pnpw_prove_tx`, `pnpw_check_tx`, `pnpw_estimate_tx`, ABI 7, feature
// `tx`; the ledger epoch — 8 or 9, `Pnp.setLedgerVersion` — is their first
// argument).
import type { ProofEvent, ProofProgressSnapshot, ProgressEventKind } from "./paged.js";

/**
 * A dApp's key material for one location: the proving key, the verifier key and the IR, each a
 * `Uint8Array`. It is the connector's zkConfig and the ledger's `ProvingKeyMaterial`.
 */
export interface ProvingKeyMaterial {
  proverKey: Uint8Array;
  verifierKey: Uint8Array;
  irSource: Uint8Array;
}

/**
 * Key material by location (`{[location]: material}`), for locations the built-in keys do not
 * cover. A key supplied for a built-in location is refused.
 */
export type SuppliedKeys = Record<string, ProvingKeyMaterial>;

/**
 * Builds the keys blob that the module reads. It is the loader's `frameTxKeys`.
 *
 * The blob is little-endian: `u32 count`, then for each key `u32 len + location` (UTF-8),
 * `u32 len + irSource`, `u32 len + proverKey`, `u32 len + verifierKey`. `pnp_tx_host::decode_keys`
 * reads it, and `pnp_prove_tx` takes the same bytes natively.
 */
export type FrameTxKeys = (keys?: SuppliedKeys) => Uint8Array;

/**
 * Builds the module's input for the three transaction calls: `[u32 tx_len][tx][keys blob]`. It is
 * the loader's `frameTxInput`.
 */
export type FrameTxInput = (tx: Uint8Array, keys?: SuppliedKeys) => Uint8Array;

/**
 * The kind of the event sent when a proof of the transaction completes. `a` is the proofs done and
 * `b` the proofs in all. An event with `(0, total)` comes before the first proof.
 */
export type TxProofEventKind = 9;
export type TxEventKind = ProgressEventKind | TxProofEventKind;

/**
 * What `proveTransaction({onProgress})` receives: the snapshot of the running proof and the proof
 * count of the transaction. `total` is `null` until the plan's event arrives.
 */
export interface TxProgress extends Partial<ProofProgressSnapshot> {
  proofs: { done: number; total: number | null };
}

/** The options of `Pnp.proveTransaction(options)`. */
export interface ProveTransactionOptions {
  /** The unproven transaction's bytes, as the wallet serialises it (`tagged_serialize`). */
  tx: Uint8Array;
  keys?: SuppliedKeys;
  /**
   * Cancels the call. The cancel cell is read between the proofs, and inside the blocks once the
   * paged contexts run. After a cancel the instance is condemned: it takes no further call.
   */
  signal?: AbortSignal;
  /** A deadline in milliseconds. It sets the same cancel cell, from a clock. */
  deadlineMs?: number | null;
  onProgress?: (p: TxProgress) => void;
  onEvent?: (e: ProofEvent) => void;
  /**
   * The memory budget of the transaction for this call, in bytes of linear memory. Default: the one
   * `attachTxKeys` set, else the one `autoBudget` derives for the instance.
   */
  totalBytes?: number | null;
  /**
   * The scratch ceiling of this call: the most scratch the proofs of the transaction may hold on
   * the pool's scratch slot at once, in bytes. Default: the one `attachTxKeys` set, else none. 0
   * means none.
   *
   * - The plan predicts what each proof puts on the slot and divides the scratch ceiling between the proofs
   *   in equal shares.
   * - A transaction that fits at no concurrency is refused before any proof begins.
   * - A proof that outgrows its share fails.
   * - Both throw `PnpScratchLimitError` (code -30), and the scratch is released. This is not the
   *   error for a memory budget that is too small.
   * - The RAM tiers, the key index slots and the SRS are not counted.
   */
  scratchLimitBytes?: number | null;
}

/** What `proveTransaction` returns. */
export interface ProvenTransaction {
  /** The proven, unsealed transaction (`tagged_serialize`). Sealing the binding is the wallet's step. */
  bytes: Uint8Array;
  len: number;
  /** SHA-256 of `bytes`, in hex. `goldens/tx.txt` records this value. */
  digest: string;
  ms: number;
  proofs: { done: number; total: number | null };
}

/**
 * One proof that the transaction needs. `checkTransaction` lists them in the order the walk of the
 * transaction reaches them.
 */
export interface WalkedProof {
  location: string;
  k: number;
  /** Whether the key came from the supplied material. */
  external: boolean;
}

/**
 * What `checkTransaction` returns. It walks the transaction without proving it, and runs every
 * proof preimage through the witness check of its circuit.
 */
export interface TxCheck {
  proofs: number;
  kMax: number;
  kMin: number;
  external: number;
  bytesIn: number;
  walk: WalkedProof[];
}

/** The options of `Pnp.checkTransaction(options)`. */
export interface CheckTransactionOptions {
  tx: Uint8Array;
  keys?: SuppliedKeys;
}

/**
 * The options of `Pnp.estimateTransaction(options)`. `totalBytes` defaults to
 * `autoBudget({maxPages, threads, profile}).totalBytes`.
 */
export interface EstimateTransactionOptions extends CheckTransactionOptions {
  totalBytes?: number;
  threads?: number;
  gpu?: boolean;
  maxPages?: number;
  profile?: unknown;
  /**
   * The scratch ceiling, as `ProveTransactionOptions.scratchLimitBytes`. A transaction that does
   * not fit it throws `PnpScratchLimitError`.
   */
  scratchLimitBytes?: number | null;
}

/**
 * What `estimateTransaction` returns: the sum of the estimates of the proofs under the memory
 * budget, with a band around the time.
 *
 * - Each proof is estimated by the model of the paged prover, at its share of the budget.
 * - `concurrency` is the largest count at which the memory floors of that many largest proofs fit
 *   the budget together.
 * - `peakBytes` is the sum of those memory floors.
 * - `wallMs` is the time of the proofs run one after another.
 * - The band is that of a single proof's estimate, from the WebAssembly calibration.
 */
export interface TxEstimate {
  proofs: number;
  kMax: number;
  threads: number;
  gpu: boolean;
  totalBytes: number;
  peakBytes: number;
  concurrency: number;
  ioBytes: number;
  diskIoBytes: number;
  wallMs: number;
  wallMsLo: number;
  wallMsHi: number;
  bandLo: number;
  bandHi: number;
  bandAssumed: boolean;
  fits: boolean;
  /**
   * The scratch that the `concurrency` largest proofs are predicted to hold on the pool's scratch
   * slot at once. It is the size as the slot holds it, sealed, without the RAM tiers. 0 when the
   * scratch of every proof stays in memory. The plan compares this value with `scratchLimitBytes`.
   */
  scratchBytes: number;
  /** The scratch ceiling the plan was made under (`scratchLimitBytes`). 0 means none. */
  scratchLimitBytes: number;
}

/**
 * The blob ids that `attachTxKeys` takes: per location (`{prover, verifier, ir}`), per `k` for the
 * SRS, and the key index slot per proving location (`indexes`).
 *
 * The loader's `txBlobIds(manifest)` numbers them from `TX_POOL_BASE` (16) in `deployedSet` order,
 * with the key index slots after the artefacts.
 *
 * - A pool that opens the `indexes` ids keeps the key index of each built-in key across loads, and
 *   reopens it in milliseconds.
 * - A pool that does not keeps the key index in linear memory for the life of the instance: about
 *   160 MiB for the three built-in keys.
 */
export interface TxBlobIds {
  ids: Record<string, number>;
  keys: Record<string, { prover: number; verifier: number; ir: number; k: number }>;
  srs: Record<number, number>;
  indexes: Record<string, number>;
  next: number;
}

/**
 * The options of
 * `Pnp.attachTxKeys({keys, srs, indexes, scratchId, journalId, totalBytes, threads, profile})`.
 *
 * - `keys`: the blobs of the built-in locations. They are read in place, and each `.prover` is
 *   hashed once per attach.
 * - `srs`: the SRS blob per `k`.
 * - `indexes`: the key index slot per location.
 * - `scratchId` and `journalId`: the pool slots that the proofs of a transaction use
 *   (`pnpw_tx_host`). Defaults: `POOL.scratch` and `POOL.checkpoint`.
 * - `totalBytes`: the memory budget of the proofs of a transaction. Default:
 *   `autoBudget({maxPages, threads, profile}).totalBytes`.
 */
export interface AttachTxKeysOptions {
  keys?: Record<string, { prover: number | { id: number }; verifier: number | { id: number }; ir?: number | { id: number }; bzkir?: number | { id: number } }>;
  srs?: Record<number | string, number | { id: number }>;
  indexes?: Record<string, number | { id: number }>;
  scratchId?: number;
  journalId?: number;
  totalBytes?: number;
  threads?: number;
  profile?: unknown;
  /**
   * The default scratch ceiling of the transactions that follow
   * (`ProveTransactionOptions.scratchLimitBytes`). A value given in a call overrides it. 0 or
   * absent means none.
   */
  scratchLimitBytes?: number | null;
}

/**
 * What `attachTxKeys` returns: counts, and the memory budget set for the proofs of a transaction
 * (`totalBytes`; `null` on a module without `pnpw_tx_host`).
 */
export interface AttachedTxKeys {
  locations: number;
  srs: number;
  indexes: number;
  totalBytes: number | null;
}

/**
 * The options of `Pnp.installDeployedKey({location} | {keyId, indexId}, {block, reopen})`.
 *
 * The call installs the key index of a built-in key into its slot, before the first transaction
 * that uses the key. When the slot already holds the key index of this key, the call reopens it.
 * The slot holds a 64 KiB header that carries the native head, then the same bytes that
 * `pnp_artefacts::index::install` writes natively.
 *
 * Give `location`, a location attached with a key index slot, or give the blobs directly with
 * `keyId` and `indexId`.
 */
export interface InstallDeployedKeyOptions {
  location?: string;
  keyId?: number;
  indexId?: number;
  /**
   * 0 uses the rule of the install budget, as the native install does: 256 MiB, which gives `B = n`
   * up to `k = 20`.
   */
  block?: number;
  /**
   * Reopen the key index in the slot when it belongs to this key (`pnpw_key_open`), and install
   * otherwise. Default: true.
   */
  reopen?: boolean;
  /**
   * The key index digest that an earlier open on this host computed (`Pnp.indexDigest`). With it, a
   * module that exports `pnpw_key_open_hinted` reopens the key index without hashing the `.prover`
   * again.
   */
  digestHint?: string | Uint8Array | null;
}

/**
 * What `installDeployedKey` returns: the key handle of the paged prover, the details of the key,
 * and where the key index is (`location` and `slot`).
 */
export interface InstalledDeployedKey {
  readonly handle: number;
  readonly reopened: boolean;
  /** True when the reopen used the `digestHint`, so the `.prover` was not hashed again. */
  readonly hinted: boolean;
  readonly k: number;
  readonly columns: number;
  readonly indexBytes: number;
  readonly digest: string;
  readonly deployed: true;
  readonly location: string | null;
  readonly slot: number;
  readonly [extra: string]: unknown;
}

/**
 * One proof of the last transaction (`txProofStats`): which prover ran it (`proverKind`, paged or
 * resident) and the counters of its scratch. `diskRead` and `diskWritten` have the meaning they
 * have in `StoreStats`.
 */
export interface TxProofStats {
  readonly location: string;
  readonly k: number;
  readonly proverKind: "paged" | "resident";
  readonly proveMs: number;
  readonly msPaused: number;
  readonly scratchHighWater: number;
  readonly scratchReserved: number;
  readonly scratchRead: number;
  readonly scratchWritten: number;
  readonly diskRead: number;
  readonly diskWritten: number;
  readonly ramTierUsed: number;
  readonly keyIndexRead: number;
  readonly srsRead: number;
  readonly reused: boolean;
}

/**
 * The transaction methods of `Pnp`. On a module without the transaction exports each of them
 * throws, and the error names the missing export.
 */
export interface TransactionProver {
  attachTxKeys(options: AttachTxKeysOptions): AttachedTxKeys;
  detachTxKeys(): void;
  installDeployedKey(options: InstallDeployedKeyOptions): InstalledDeployedKey;
  /**
   * The key index digest of a key handle (64 hex characters). Keep it, and pass it as `digestHint`
   * to the next open.
   */
  indexDigest(handle: number): string | null;
  proveTransaction(options: ProveTransactionOptions): ProvenTransaction;
  /**
   * The proofs of the last transaction, one row each (`pnpw_tx_proof_stats`). `null` on a module
   * without the export.
   */
  txProofStats(): TxProofStats[] | null;
  checkTransaction(options: CheckTransactionOptions): TxCheck;
  estimateTransaction(options: EstimateTransactionOptions): TxEstimate;
  /** The attached locations, with their blob ids and their key index slot (`null` without one). */
  txBound?: Record<string, { prover: number; verifier: number; ir: number; index: number | null }>;
}
