// The messages between an extension context that wants a proof (a service
// worker, a popup, a content script through the relay) and the offscreen
// document that hosts the prover (`offscreen.ts`), over `chrome.runtime`
// messaging. Everything crosses as JSON — `chrome.runtime.sendMessage`
// serialises its argument, and a `Uint8Array` does not survive it — so bytes
// travel as base64 (a transaction is kilobytes; the proven one too).
//
// One request is one `sendMessage` whose `sendResponse` carries the result,
// however long the proof takes; the offscreen document BROADCASTS progress
// (`{target: "pnp-event"}`) with the job's id as it runs, and a cancel is a
// second request naming that id.
//
// Chrome refuses a message over 64 MiB ("Message exceeded maximum allowed
// length"), base64 and JSON included. A dApp key larger than a message
// carries comfortably goes to the offscreen prover's pool first, in pieces
// (`keyBegin`, then `keyChunk` × n of at most 16 MiB each, one in flight,
// then `keyEnd`; `keyAbort` lets an upload go), and the call names it by
// reference (`keyRefs`: its parts' SHA-256 and lengths). A key the pool
// already holds is answered `present` at `keyBegin` and not sent again.
import type { KeyPart, KeyRef, PreparedKeys, ProverCaps, ProverOptions, ProvenTransactionInPage } from "@cardananium/prover-web";
import type { TxCheck, TxEstimate, TxProgress, ProvingKeyMaterial } from "@cardananium/prover-core/tx";
import type { CancelReason, ProofEvent } from "@cardananium/prover-core/paged";
import type { UnstableProverConfig } from "./unstable.js";

/** `message.target` of a request to the offscreen document. */
export const OFFSCREEN_TARGET = "pnp-offscreen" as const;
/** `message.target` of a request a content script sends to the service worker's relay (`installRelay`). */
export const RELAY_TARGET = "pnp-relay" as const;
/**
 * `message.target` of a broadcast from the offscreen document (progress, events, artefacts, logs),
 * and of the copy that the relay sends to a tab.
 */
export const EVENT_TARGET = "pnp-event" as const;

/** The default location of the offscreen page inside the bundle: where `pnp-copy-assets` puts it. */
export const DEFAULT_OFFSCREEN_URL = "pnp/chrome/offscreen.html";

/** The options of `Prover.create` that a message can carry: the serialisable subset. */
export type ProverConfig = Pick<ProverOptions, "network" | "source" | "threads" | "totalBytes" | "scratchLimitBytes" | "maxPages" | "gpu" | "profile" | "fetch" | "paths" | "ledger" | "compile"> & {
  /**
   * The tuning options, and the switches for the stand (test) modules. They are outside the
   * package's semantic versioning. The type is `UnstableProverConfig` of
   * `@cardananium/prover-chrome/unstable`.
   */
  unstable?: UnstableProverConfig;
  /**
   * The `scratchSealing` of `Prover.create`, in the form a message carries. A key is sent as base64
   * (32 bytes). `"sealed"` (the default) and `"plain"` are sent as they are.
   */
  scratchSealing?: "sealed" | "plain" | { key: string };
  /**
   * The base of the assets: a path relative to the extension root (`chrome.runtime.getURL`), or an
   * absolute URL. Default: `pnp/assets/`, where the copier puts them.
   */
  assets?: string;
  /**
   * The path of the module, relative to the extension root, when it is not
   * `<assets>/pnp_wasm.wasm`. It is for the separate transaction build, while there is one.
   */
  wasm?: string;
  wasmThreads?: string;
};

/** Key material in the form a message carries: each part as base64. */
export type SuppliedKeysB64 = Record<string, { proverKey: string; verifierKey: string; irSource: string }>;

export type OffscreenOp = "keys" | "ping" | "open" | "caps" | "check" | "estimate" | "prove" | "prepare" | "resetRingLimits" | "fetch" | "cancel" | "close" | "keyBegin" | "keyChunk" | "keyEnd" | "keyAbort";

export interface OffscreenRequest {
  target: typeof OFFSCREEN_TARGET;
  /** The id of the job. The broadcasts carry it, and a cancel refers to it. */
  id: string;
  op: OffscreenOp;
  /**
   * `open`: create the prover with this config, replacing one that exists. Any other op creates a
   * prover when none exists, with this config or else with the defaults.
   */
  config?: ProverConfig;
  /** `check` / `estimate` / `prove`: the unproven transaction, base64. */
  tx?: string;
  /** `check` / `estimate` / `prove` / `prepare`: the dApp's keys by location, each part base64. */
  keys?: SuppliedKeysB64;
  /**
   * `check` / `estimate` / `prove` / `prepare`: keys that the pool of the offscreen prover holds,
   * by location. Each is identified by the SHA-256 and the length of each of its parts. They were
   * uploaded with `keyBegin` … `keyEnd`.
   */
  keyRefs?: Record<string, KeyRef>;
  /** `keyBegin`: the location the key is for. */
  location?: string;
  /**
   * `keyBegin`: the SHA-256 (hex) and the length of each part of the key, in the order proving key,
   * verifier key, IR.
   */
  ref?: KeyRef;
  /**
   * `keyBegin`: the client's token for the upload attempts of this key. A begin with the same token
   * and location replaces the earlier begin of that token. Uploads of the same key under other
   * tokens share one write.
   */
  owner?: string;
  /** `keyChunk` / `keyEnd` / `keyAbort`: the id of the upload, as `keyBegin` returned it. */
  upload?: string;
  /** `keyChunk`: the part these bytes belong to. */
  part?: KeyPart;
  /**
   * `keyChunk`: the offset in the part at which these bytes start. It equals the bytes of that part
   * sent so far, because the pieces go in order.
   */
  offset?: number;
  /** `keyChunk`: the bytes, base64 (at most 16 MiB before encoding). */
  data?: string;
  keyIds?: string[];
  keyMethod?: string;
  keyArgs?: unknown[];
  /**
   * `prove`: the conformance seed, for a stand (test) module (`ProveOptions.unstable.seed`). A
   * shipped module refuses it, and the error reports that only a stand module takes a seed.
   */
  seed?: number | null;
  deadlineMs?: number | null;
  totalBytes?: number;
  /**
   * `prove` / `estimate`: the scratch ceiling of this call (`ProveOptions.scratchLimitBytes`).
   * Absent means the value of the config, and 0 means none.
   */
  scratchLimitBytes?: number | null;
  /** `fetch`: a subset of the deployed set. */
  paths?: string[];
  /** `cancel`: the id of the job to stop. */
  cancelId?: string;
}

export type ProveResultB64 = Omit<ProvenTransactionInPage, "bytes"> & { bytes: string };

export type OffscreenResponse =
  | { ok: true; op: "keys"; result: unknown }
  | { ok: true; op: "ping"; result: { alive: true; prover: boolean } }
  | { ok: true; op: "open" | "caps"; result: ProverCaps }
  | { ok: true; op: "check"; result: TxCheck }
  | { ok: true; op: "estimate"; result: TxEstimate }
  | { ok: true; op: "prove"; result: ProveResultB64 }
  | { ok: true; op: "prepare"; result: PreparedKeys }
  | { ok: true; op: "resetRingLimits"; result: { ringLimit: ProverCaps["gpu"]["ringLimit"] } }
  | { ok: true; op: "fetch"; result: { count: number; present: number; fetched: number; resumed: number; bytes: number; transferred: number; ms: number } }
  | { ok: true; op: "cancel"; result: { reason: CancelReason | null } }
  | { ok: true; op: "close"; result: { closed: boolean } }
  | { ok: true; op: "keyBegin"; result: KeyBeginResult }
  | { ok: true; op: "keyChunk"; result: { written: number } }
  | { ok: true; op: "keyEnd"; result: { k: number | null; evicted: Array<{ location: string; bytes: number }> } }
  | { ok: true; op: "keyAbort"; result: { aborted: boolean } }
  | {
      ok: false; op: OffscreenOp; error: string; reason?: CancelReason; how?: string | null; scratchLimit?: boolean; detail?: string; evicted?: Array<{ location: string; bytes: number }>;
      /**
       * The locations of keys that the call passed by reference and that the pool does not hold:
       * they were evicted to make room, or removed. Upload them again and call again.
       */
      keysWanted?: string[];
      /**
       * True for a step of an upload that the offscreen prover does not hold, because its prover or
       * worker restarted since `keyBegin`. Begin the upload again.
       */
      uploadLost?: boolean;
      /** `keyBegin` refused for now: a part of the key is being written by another key's upload; begin again once that one ends. */
      uploadBusy?: boolean;
      /** The origin's storage has no room (`PnpStorageFullError`). */
      storageFull?: boolean;
    };

/**
 * What `keyBegin` returns. `present` is true when the pool holds the whole key, and there is
 * nothing to send. Otherwise `upload` is the id of the upload and `want` lists the parts to send.
 * `k` is the circuit size, where the prover read it.
 */
export interface KeyBeginResult {
  present: boolean;
  upload: string | null;
  want: KeyPart[];
  k: number | null;
}

/** What the offscreen document broadcasts while a job runs. */
export type OffscreenEvent =
  | { target: typeof EVENT_TARGET; id: string; kind: "progress"; progress: TxProgress }
  | { target: typeof EVENT_TARGET; id: string; kind: "event"; event: ProofEvent }
  | { target: typeof EVENT_TARGET; id: string; kind: "artefact"; artefact: { path: string; id: number; done: number; total: number } }
  | { target: typeof EVENT_TARGET; id: string; kind: "log"; line: string };

/**
 * The request that a content script sends to the relay in the service worker: the offscreen
 * request, with the target of the relay.
 */
export interface RelayRequest {
  target: typeof RELAY_TARGET;
  request: Omit<OffscreenRequest, "target">;
  /** For the relay: the path of the offscreen page. */
  offscreenUrl?: string;
}

export function toBase64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

export function fromBase64(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function keysToBase64(keys: Record<string, ProvingKeyMaterial> | undefined): SuppliedKeysB64 | undefined {
  if (!keys) return undefined;
  const out: SuppliedKeysB64 = {};
  for (const [loc, m] of Object.entries(keys)) out[loc] = { proverKey: toBase64(m.proverKey), verifierKey: toBase64(m.verifierKey), irSource: toBase64(m.irSource) };
  return out;
}

export function keysFromBase64(keys: SuppliedKeysB64 | undefined): Record<string, ProvingKeyMaterial> | undefined {
  if (!keys) return undefined;
  const out: Record<string, ProvingKeyMaterial> = {};
  for (const [loc, m] of Object.entries(keys)) out[loc] = { proverKey: fromBase64(m.proverKey), verifierKey: fromBase64(m.verifierKey), irSource: fromBase64(m.irSource) };
  return out;
}

let counter = 0;
/**
 * Makes a job id that is unique across the contexts of the extension for the session: a random
 * prefix per context, then a counter.
 */
export function jobId(): string {
  return `${Math.random().toString(36).slice(2, 10)}-${++counter}`;
}
