import { keyManagerClient } from "@cardananium/prover-core/keys";
import type { KeyManagerApi } from "@cardananium/prover-core/keys";
// `prove()` from a service worker, an extension page or a content script
// (PLAN P3): the client side of `protocol.ts`. An extension context that has
// `chrome.offscreen` (the service worker, a popup, an options page) opens the
// offscreen document itself — one at a time, MV3's limit — and talks to it
// directly; a content script has neither `chrome.offscreen` nor the offscreen
// document's broadcasts, so it talks to the service worker's relay
// (`installRelay`), which forwards the request and copies the job's
// progress back to the tab with `chrome.tabs.sendMessage`.
//
// A proof is one `chrome.runtime.sendMessage` whose response arrives when the
// proof ends. The offscreen document's progress broadcasts arrive every
// ~100 ms while it runs and each one is an event the service worker handles,
// which is what keeps a service worker caller alive across a long proof.
// Cancel is a second message naming the job; the proof stops at its next
// checkpoint and the first message's response says `reason: "cancelled"`.
//
// Chrome refuses a message over 64 MiB. A dApp key of `keyUploadMinBytes`
// (8 MiB) or more — or any key that would take a call's own message past
// `MESSAGE_BUDGET_BYTES` — goes to the offscreen prover's pool first: its
// parts' SHA-256 here, `keyBegin` (a key the pool holds is answered
// `present` and not sent again), pieces of at most 16 MiB one at a time
// (each awaited), `keyEnd` (the worker checks the digests as it writes);
// the call then names it by reference. A key the pool let go between the
// upload and the call is uploaded again and the call sent once more.
import { Sha256 } from "@cardananium/prover-core/sha256";
import type { KeyPart, KeyRef, PreparedKeys, ProverCaps, ProvenTransactionInPage } from "@cardananium/prover-web";
import type { TxCheck, TxEstimate, TxProgress, ProvingKeyMaterial } from "@cardananium/prover-core/tx";
import type { CancelReason, ProofEvent } from "@cardananium/prover-core/paged";
import {
  DEFAULT_OFFSCREEN_URL, EVENT_TARGET, OFFSCREEN_TARGET, RELAY_TARGET, fromBase64, jobId, keysToBase64, toBase64,
} from "./protocol.js";
import type { KeyBeginResult, OffscreenEvent, OffscreenRequest, OffscreenResponse, ProverConfig, RelayRequest, SuppliedKeysB64 } from "./protocol.js";
import type { UnstableProveOptions } from "./unstable.js";

export type { ProverConfig, OffscreenRequest, OffscreenResponse, OffscreenEvent, RelayRequest, KeyBeginResult } from "./protocol.js";
export { OFFSCREEN_TARGET, RELAY_TARGET, EVENT_TARGET, DEFAULT_OFFSCREEN_URL, toBase64, fromBase64 } from "./protocol.js";

/**
 * The error of a job that was cancelled or that passed its deadline. Its `reason` and `how` are
 * those of the `PnpCancelledError` of `@cardananium/prover-web`.
 */
export class PnpCancelledError extends Error {
  override readonly name = "PnpCancelledError";
  constructor(readonly reason: CancelReason, readonly how: string | null = null) {
    super(`pnp: the proof was ${reason}`);
  }
}

/**
 * The error of a transaction that does not fit its scratch ceiling (`scratchLimitBytes`, in the
 * client's `ProverConfig` or in the options of a call).
 *
 * - Either the scratch that its proofs would put on the pool's scratch file does not fit the
 *   scratch ceiling, and the transaction is refused before any proof.
 * - Or a proof outgrew its share of the scratch ceiling.
 * - `code` is -30, the code of the module. `detail` is the module's text: the proof that needs
 *   most, its `k`, what it needs and the scratch ceiling.
 * - It is an ordinary failure, and the prover stays usable.
 */
export class PnpScratchLimitError extends Error {
  override readonly name = "PnpScratchLimitError";
  readonly code = -30;
  constructor(message: string, readonly detail: string = "") {
    super(message);
  }
}

/**
 * The error of a call that passed keys by reference when the pool of the offscreen prover no longer
 * holds them. The client uploads such a key again once by itself, so this error means that the
 * second upload did not help. `locations` lists the locations of those keys.
 */
export class PnpKeysWantedError extends Error {
  override readonly name = "PnpKeysWantedError";
  constructor(readonly locations: string[], message: string) {
    super(message);
  }
}

/**
 * The storage of the extension's origin had no room for a key, a key index or the scratch of a
 * proof. It is the `PnpStorageFullError` of the offscreen prover. Free storage with
 * `client.keys.prune`, `clear` or `remove`, and call again.
 */
export class PnpStorageFullError extends Error {
  override readonly name = "PnpStorageFullError";
}

/**
 * The default of `ClientOptions.keyUploadMinBytes`: 8 MiB. A key whose three parts together are at
 * least this many bytes is uploaded to the pool of the offscreen prover in pieces before the call.
 */
export const KEY_UPLOAD_MIN_BYTES = 8 << 20;
/**
 * The most key and transaction bytes that the message of a call carries together: 32 MiB of raw
 * bytes, about 43 MiB as base64. Chrome refuses a message over 64 MiB. Past this limit, the largest
 * keys of the call are uploaded too.
 */
export const MESSAGE_BUDGET_BYTES = 32 << 20;
/** The largest piece of a key in one message: 16 MiB (about 21 MiB as base64). */
export const KEY_CHUNK_BYTES = 16 << 20;
/** How often a begin the pool answers busy (another key sharing a part being uploaded) is tried again. */
export const KEY_BUSY_RETRY_MS = 500;
/** How long a begin waits for such an upload to end before it gives up with the pool's answer (`PnpUploadBusyError`): 2 minutes, the time an upload whose client went quiet is kept. */
export const KEY_BUSY_WAIT_MS = 2 * 60_000;
const KEY_PARTS: readonly KeyPart[] = ["proverKey", "verifierKey", "irSource"];
/**
 * The order the parts are sent in: the verifier key and the IR (kilobytes)
 * first, then the prover key. Another key that shares the small parts waits
 * for them (the pool writes no part from two uploads at once) for seconds,
 * not for the whole prover key.
 */
const UPLOAD_ORDER = [1, 2, 0] as const;

/**
 * The progress of the upload of one key to the pool of the offscreen prover, as `onKeyUpload`
 * receives it.
 */
export interface KeyUploadProgress {
  location: string;
  /** The size of the key in bytes: its three parts together. */
  bytes: number;
  /** Bytes sent so far (0 for a key the pool already held). */
  sent: number;
  /** Pieces sent so far. */
  chunks: number;
  /** True when the pool already held the key, found by the SHA-256 of its parts. Nothing was sent. */
  present: boolean;
  /** True when the key is in the pool and the prover's worker has checked its digests. */
  done: boolean;
}

/**
 * The options that every call that takes keys accepts: a signal that stops its uploads, and a
 * callback for the progress of each upload. For a proof or a `prepareKeys`, the signal also stops
 * the job.
 */
export interface KeyUploadOptions {
  signal?: AbortSignal;
  onKeyUpload?: (p: KeyUploadProgress) => void;
}

/** SHA-256 hex of one part: WebCrypto where it takes the bytes, else core's streaming hash over 16 MiB pieces. */
async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const subtle = (globalThis as { crypto?: Crypto }).crypto?.subtle;
  if (subtle) {
    try {
      const d = new Uint8Array(await subtle.digest("SHA-256", bytes as unknown as BufferSource));
      return Array.from(d, (b) => b.toString(16).padStart(2, "0")).join("");
    } catch {
      // A view over shared memory, which WebCrypto refuses: hashed below.
    }
  }
  const h = new Sha256();
  for (let at = 0; at < bytes.length; at += KEY_CHUNK_BYTES) h.update(bytes.subarray(at, Math.min(bytes.length, at + KEY_CHUNK_BYTES)));
  return h.hex();
}

const sizeOf = (m: ProvingKeyMaterial) => m.proverKey.length + m.verifierKey.length + m.irSource.length;
const mib = (n: number) => `${(n / 1048576).toFixed(1)} MiB`;

export interface ClientOptions {
  /**
   * The path of the offscreen page in the bundle. Default: `pnp/chrome/offscreen.html`, where
   * `pnp-copy-assets` puts it.
   */
  offscreenUrl?: string;
  /**
   * The options of `Prover.create` for the prover in the offscreen document. They are sent with the
   * first request, or with `open`.
   */
  prover?: ProverConfig;
  /**
   * Forces how the client reaches the prover: `"offscreen"` (this context opens the offscreen
   * document) or `"relay"` (through the service worker). By default the client detects it.
   */
  via?: "offscreen" | "relay";
  /**
   * How long to wait, in milliseconds, for the script of the offscreen document to answer a ping
   * after the document is created. Default: 10000.
   */
  readyTimeoutMs?: number;
  /**
   * A key whose three parts together are at least this many bytes is uploaded to the pool of the
   * offscreen prover in pieces before the call. The call then refers to it by the SHA-256 and the
   * length of its parts. Default: `KEY_UPLOAD_MIN_BYTES` (8 MiB).
   */
  keyUploadMinBytes?: number;
}

export interface ProveOptions extends KeyUploadOptions {
  /**
   * The dApp's keys, by location. A key that is too large for the message of the call is uploaded
   * to the pool of the offscreen prover in pieces first (`keyUploadMinBytes`). A key the pool
   * already holds is not sent again.
   */
  keys?: Record<string, ProvingKeyMaterial>;
  keyIds?: string[];
  /** Stops the key uploads, then the proof at its next checkpoint (`PnpCancelledError`). */
  signal?: AbortSignal;
  deadlineMs?: number | null;
  onProgress?: (p: TxProgress) => void;
  onEvent?: (e: ProofEvent) => void;
  onLog?: (line: string) => void;
  /**
   * Switches for the stand (test) modules, such as `seed`. They are outside the package's semantic
   * versioning. The type is `UnstableProveOptions` of `@cardananium/prover-chrome/unstable`.
   */
  unstable?: UnstableProveOptions;
  /**
   * The scratch ceiling of this call: the most scratch the proofs may hold on the pool's scratch
   * file at once. The rules are those of `ProverConfig.scratchLimitBytes`. Absent means the value
   * of the config, and 0 means none. A transaction that does not fit rejects with
   * `PnpScratchLimitError`.
   */
  scratchLimitBytes?: number | null;
}

/**
 * What the prover in the offscreen document returned, with the bytes decoded from base64. It is the
 * result of `@cardananium/prover-web`, `proofStats` and `gpu` included.
 */
export type ProvenTransactionInExtension = ProvenTransactionInPage;

/** The offscreen page in the bundle, created once and reused (MV3 allows one). */
let creating: Promise<void> | null = null;

async function hasOffscreen(): Promise<boolean> {
  if (typeof chrome.offscreen.hasDocument === "function") return chrome.offscreen.hasDocument();
  const contexts = await chrome.runtime.getContexts({ contextTypes: [chrome.runtime.ContextType.OFFSCREEN_DOCUMENT] });
  return contexts.length > 0;
}

/** Creates the offscreen document if there is none. Two calls at the same time create one document. */
export async function ensureOffscreen(offscreenUrl = DEFAULT_OFFSCREEN_URL): Promise<void> {
  if (creating) return creating;
  creating = (async () => {
    if (await hasOffscreen()) return;
    try {
      await chrome.offscreen.createDocument({
        url: offscreenUrl,
        // WORKERS is the honest reason: the work needs a dedicated worker, and a service worker cannot construct one.
        reasons: [chrome.offscreen.Reason.WORKERS],
        justification: "Runs the prover in a dedicated worker so it can reach an OPFS synchronous access handle.",
      });
    } catch (err) {
      // Lost a race with another creator: the document exists.
      if (!(await hasOffscreen())) throw err;
    }
  })().finally(() => {
    creating = null;
  });
  return creating;
}

/** Closes the offscreen document. The handles of its prover close with it. */
export async function closeOffscreen(): Promise<boolean> {
  if (!(await hasOffscreen())) return false;
  await chrome.offscreen.closeDocument();
  return true;
}

function send<R extends OffscreenResponse>(message: OffscreenRequest | RelayRequest): Promise<R> {
  return chrome.runtime.sendMessage(message) as Promise<R>;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Ping the offscreen document until its script answers (it may still be loading right after `createDocument`). */
async function awaitReady(timeoutMs: number): Promise<void> {
  const t0 = Date.now();
  let last: unknown = null;
  while (Date.now() - t0 < timeoutMs) {
    try {
      const r = await send<OffscreenResponse>({ target: OFFSCREEN_TARGET, id: "ping", op: "ping" });
      if (r && r.ok) return;
      last = r;
    } catch (err) {
      last = err;
    }
    await sleep(50);
  }
  throw new Error(`pnp: the offscreen document did not answer within ${timeoutMs} ms (${String(last)})`);
}

export class PnpClient {
  /**
   * The key manager of the offscreen prover.
   *
   * `register` sends the key material in one message. Key material over `MESSAGE_BUDGET_BYTES`
   * (32 MiB) is therefore refused with a `RangeError` before anything is sent. Pass such a key as
   * `keys` to `prepareKeys` or to the call instead: it is then uploaded to the pool in pieces,
   * once.
   */
  readonly keys: KeyManagerApi = keyManagerClient(async (method, args) => {
    let input = args;
    if (method === "register") {
      const a = args[0] as { id?: string; material: ProvingKeyMaterial };
      const size = a?.material ? sizeOf(a.material) : 0;
      if (size > MESSAGE_BUDGET_BYTES) {
        throw new RangeError(`pnp: keys.register(${JSON.stringify(a.id ?? "")}): its material is ${mib(size)}, more than one chrome.runtime message carries comfortably (${mib(MESSAGE_BUDGET_BYTES)} of key bytes; Chrome refuses a message over 64 MiB, base64 included): pass it as keys to prepareKeys or to the call instead, which upload it to the offscreen prover's pool in 16 MiB pieces once and name it by reference after`);
      }
      input = [{ ...(a as object), material: keysToBase64({ key: a.material })!.key }];
    }
    return this.request<Extract<OffscreenResponse, { op: "keys" }>>({ id: jobId(), op: "keys", config: this.config, keyMethod: method, keyArgs: input });
  });
  readonly via: "offscreen" | "relay";
  readonly offscreenUrl: string;
  readonly config: ProverConfig | undefined;
  readonly keyUploadMinBytes: number;
  private readonly readyTimeoutMs: number;
  private opened = false;

  constructor(options: ClientOptions = {}) {
    const hasOffscreenApi = typeof chrome !== "undefined" && !!chrome.offscreen;
    this.via = options.via ?? (hasOffscreenApi ? "offscreen" : "relay");
    this.offscreenUrl = options.offscreenUrl ?? DEFAULT_OFFSCREEN_URL;
    this.config = options.prover;
    this.readyTimeoutMs = options.readyTimeoutMs ?? 10000;
    this.keyUploadMinBytes = options.keyUploadMinBytes ?? KEY_UPLOAD_MIN_BYTES;
    if (typeof chrome === "undefined" || !chrome.runtime?.sendMessage) throw new Error("pnp: chrome.runtime messaging is not available here");
  }

  /** Subscribe to the job's broadcasts (the relay copies them to a tab under the same shape). */
  private listen(id: string, on: { onProgress?: (p: TxProgress) => void; onEvent?: (e: ProofEvent) => void; onArtefact?: (a: { path: string; id: number; done: number; total: number }) => void; onLog?: (s: string) => void }) {
    const listener = (message: unknown) => {
      const m = message as OffscreenEvent;
      if (!m || m.target !== EVENT_TARGET || m.id !== id) return false;
      if (m.kind === "progress") on.onProgress?.(m.progress);
      else if (m.kind === "event") on.onEvent?.(m.event);
      else if (m.kind === "artefact") on.onArtefact?.(m.artefact);
      else if (m.kind === "log") on.onLog?.(m.line);
      return false;
    };
    chrome.runtime.onMessage.addListener(listener);
    return () => chrome.runtime.onMessage.removeListener(listener);
  }

  private async request<R extends OffscreenResponse>(req: Omit<OffscreenRequest, "target">): Promise<Extract<R, { ok: true }>["result"]> {
    let r: OffscreenResponse;
    if (this.via === "offscreen") {
      await ensureOffscreen(this.offscreenUrl);
      if (!this.opened) {
        await awaitReady(this.readyTimeoutMs);
        this.opened = true;
      }
      r = await send<R>({ target: OFFSCREEN_TARGET, ...req });
    } else {
      r = await send<R>({ target: RELAY_TARGET, request: req, offscreenUrl: this.offscreenUrl });
    }
    if (r == null) throw new Error("pnp: no response (is the offscreen page in the bundle, and installRelay() in the service worker for a content script?)");
    if (!r.ok) {
      // Pooled keys the offscreen prover let go for room before the call failed: on the rejection, as on a result.
      const ev = <E extends Error>(e: E): E => (r.evicted?.length ? Object.assign(e, { evicted: r.evicted }) : e);
      if (r.reason) throw ev(new PnpCancelledError(r.reason, r.how ?? null));
      if (r.scratchLimit) throw ev(new PnpScratchLimitError(r.error, r.detail ?? ""));
      if (r.keysWanted) throw ev(new PnpKeysWantedError(r.keysWanted, r.error));
      if (r.storageFull) throw ev(new PnpStorageFullError(r.error));
      if (r.uploadLost) throw ev(Object.assign(new Error(r.error), { name: "PnpUploadLostError", uploadLost: true }));
      if (r.uploadBusy) throw ev(Object.assign(new Error(r.error), { name: "PnpUploadBusyError", uploadBusy: true }));
      throw ev(new Error(r.error));
    }
    return r.result as Extract<R, { ok: true }>["result"];
  }

  /**
   * Tries `begin` again while the pool answers that it is busy: another key's upload is writing a
   * part this key shares, and no two uploads write one part at once. It tries every
   * `KEY_BUSY_RETRY_MS` until that upload has ended, for `KEY_BUSY_WAIT_MS` at most, or until
   * `signal` aborts.
   */
  private async beginWhenFree(begin: () => Promise<KeyBeginResult>, stopped: () => void, signal: AbortSignal | undefined): Promise<KeyBeginResult> {
    const t0 = Date.now();
    for (;;) {
      stopped();
      try {
        return await begin();
      } catch (err) {
        if (!(err as { uploadBusy?: boolean } | null)?.uploadBusy || Date.now() - t0 > KEY_BUSY_WAIT_MS) throw err;
      }
      await new Promise<void>((resolve) => {
        const done = () => {
          clearTimeout(t);
          signal?.removeEventListener("abort", done);
          resolve();
        };
        const t = setTimeout(done, KEY_BUSY_RETRY_MS);
        signal?.addEventListener("abort", done, { once: true });
      });
    }
  }

  /**
   * Uploads one key to the pool of the offscreen prover, and resolves with the reference that a
   * call uses for it.
   *
   * 1. The SHA-256 of each part is computed here.
   * 2. `keyBegin` returns `present` when the pool already holds the key, and nothing is sent.
   * 3. Otherwise the parts go in pieces of at most `KEY_CHUNK_BYTES`, one in flight at a time: the
   *    verifier key and the IR first, then the prover key.
   * 4. `keyEnd` ends the upload. The worker has checked the digest of each part as it wrote it.
   *
   * An upload that the offscreen document lost, because its prover was created again meanwhile, is
   * begun again once. A begin that the pool answers busy is tried again until the other upload has
   * ended. A cancel or a failure abandons the upload (`keyAbort`).
   */
  private async uploadKey(location: string, m: ProvingKeyMaterial, opts: KeyUploadOptions): Promise<KeyRef> {
    const parts = [m.proverKey, m.verifierKey, m.irSource];
    if (!parts.every((x) => x instanceof Uint8Array)) throw new TypeError(`pnp: keys[${JSON.stringify(location)}] must be {proverKey, verifierKey, irSource} as Uint8Arrays`);
    const bytes = parts.map((x) => x.length) as [number, number, number];
    const total = bytes[0] + bytes[1] + bytes[2];
    const stopped = () => {
      if (opts.signal?.aborted) throw new PnpCancelledError("cancelled", "page");
    };
    stopped();
    const sha256 = [await sha256Hex(parts[0]!), await sha256Hex(parts[1]!), await sha256Hex(parts[2]!)] as [string, string, string];
    // This upload's attempts: beginning again supersedes only its own earlier one; another call's upload of the same key shares the write.
    const owner = jobId();
    for (let attempt = 0; ; attempt++) {
      stopped();
      const begin = await this.beginWhenFree(() => this.request<Extract<OffscreenResponse, { op: "keyBegin" }>>({ id: jobId(), op: "keyBegin", config: this.config, location, ref: { sha256, bytes }, owner }), stopped, opts.signal);
      if (begin.present || !begin.upload) {
        opts.onKeyUpload?.({ location, bytes: total, sent: 0, chunks: 0, present: true, done: true });
        return { sha256, bytes, k: begin.k ?? null };
      }
      const upload = begin.upload;
      let sent = 0;
      let chunks = 0;
      try {
        for (const i of UPLOAD_ORDER) {
          const part = KEY_PARTS[i]!;
          if (!begin.want.includes(part)) continue;
          const src = parts[i]!;
          for (let off = 0; off < src.length; off += KEY_CHUNK_BYTES) {
            stopped();
            const piece = src.subarray(off, Math.min(src.length, off + KEY_CHUNK_BYTES));
            await this.request<Extract<OffscreenResponse, { op: "keyChunk" }>>({ id: jobId(), op: "keyChunk", upload, part, offset: off, data: toBase64(piece) });
            sent += piece.length;
            chunks++;
            opts.onKeyUpload?.({ location, bytes: total, sent, chunks, present: false, done: false });
          }
        }
        stopped();
        const end = await this.request<Extract<OffscreenResponse, { op: "keyEnd" }>>({ id: jobId(), op: "keyEnd", upload });
        opts.onKeyUpload?.({ location, bytes: total, sent, chunks, present: false, done: true });
        return { sha256, bytes, k: end.k ?? begin.k ?? null };
      } catch (err) {
        // The offscreen prover lets the upload go (what it wrote deleted); a failed step has already.
        await this.request<Extract<OffscreenResponse, { op: "keyAbort" }>>({ id: jobId(), op: "keyAbort", upload }).catch(() => {});
        if (attempt === 0 && (err as { uploadLost?: boolean })?.uploadLost) continue;
        throw err;
      }
    }
  }

  /**
   * Divides the keys of a call into those sent inline and those uploaded first. Keys go inline as
   * base64, smallest first, while the message of the call with its transaction stays under
   * `MESSAGE_BUDGET_BYTES`. The others are uploaded to the pool first and passed by reference.
   */
  private async crossing(keys: Record<string, ProvingKeyMaterial> | undefined, carried: number, opts: KeyUploadOptions): Promise<{ keys?: SuppliedKeysB64; keyRefs?: Record<string, KeyRef> }> {
    if (!keys) return {};
    const entries = Object.entries(keys).map(([location, m]) => {
      if (!m || ![m.proverKey, m.verifierKey, m.irSource].every((x) => x instanceof Uint8Array)) throw new TypeError(`pnp: keys[${JSON.stringify(location)}] must be {proverKey, verifierKey, irSource} as Uint8Arrays`);
      return { location, m, size: sizeOf(m) };
    });
    const inline: Record<string, ProvingKeyMaterial> = {};
    const refs: Record<string, KeyRef> = {};
    const upload: typeof entries = [];
    let size = carried;
    for (const e of [...entries].sort((a, b) => a.size - b.size)) {
      if (e.size >= this.keyUploadMinBytes || size + e.size > MESSAGE_BUDGET_BYTES) upload.push(e);
      else {
        inline[e.location] = e.m;
        size += e.size;
      }
    }
    for (const e of upload) refs[e.location] = await this.uploadKey(e.location, e.m, opts);
    return { ...(Object.keys(inline).length ? { keys: keysToBase64(inline) } : {}), ...(upload.length ? { keyRefs: refs } : {}) };
  }

  /**
   * Runs a call that takes keys: it prepares the keys (`crossing`) and sends the request. When the
   * pool dropped keys meanwhile, it uploads them again and sends the request once more.
   */
  private async withKeys<T>(keys: Record<string, ProvingKeyMaterial> | undefined, carried: number, opts: KeyUploadOptions, send: (k: { keys?: SuppliedKeysB64; keyRefs?: Record<string, KeyRef> }) => Promise<T>): Promise<T> {
    const k = await this.crossing(keys, carried, opts);
    try {
      return await send(k);
    } catch (err) {
      const refs = k.keyRefs;
      if (!(err instanceof PnpKeysWantedError) || !refs || !err.locations.length || !err.locations.every((l) => refs[l] && keys?.[l])) throw err;
      for (const location of err.locations) refs[location] = await this.uploadKey(location, keys![location]!, opts);
      return await send(k);
    }
  }

  /**
   * Creates the offscreen prover with `config`, replacing one that exists, and returns its
   * capabilities. `config` defaults to the config of the client.
   */
  open(config: ProverConfig | undefined = this.config): Promise<ProverCaps> {
    return this.request<Extract<OffscreenResponse, { op: "open" }>>({ id: jobId(), op: "open", config });
  }

  /**
   * The capabilities of the prover. The prover is created with the config of the client when there
   * is none yet.
   */
  caps(): Promise<ProverCaps> {
    return this.request<Extract<OffscreenResponse, { op: "caps" }>>({ id: jobId(), op: "caps", config: this.config });
  }

  /** Runs `fetchArtefacts` in the offscreen prover. `onArtefact` receives the progress of each file. */
  async fetchArtefacts(options: { paths?: string[]; onArtefact?: (a: { path: string; id: number; done: number; total: number }) => void } = {}) {
    const id = jobId();
    const unlisten = this.listen(id, { onArtefact: options.onArtefact });
    try {
      return await this.request<Extract<OffscreenResponse, { op: "fetch" }>>({ id, op: "fetch", config: this.config, paths: options.paths });
    } finally {
      unlisten();
    }
  }

  /**
   * Walks the transaction without proving it. `keys` are handled as in `proveTransaction`: a large
   * key is uploaded to the pool first. `signal` stops the uploads.
   */
  checkTransaction(tx: Uint8Array, options: { keys?: Record<string, ProvingKeyMaterial>; keyIds?: string[] } & KeyUploadOptions = {}): Promise<TxCheck> {
    return this.withKeys(options.keys, tx.length, options, (k) =>
      this.request<Extract<OffscreenResponse, { op: "check" }>>({ id: jobId(), op: "check", config: this.config, tx: toBase64(tx), keyIds: options.keyIds, ...k }));
  }

  /**
   * Estimates the transaction under the memory budget. `keys` are handled as in `proveTransaction`.
   * `signal` stops the uploads.
   */
  estimateTransaction(tx: Uint8Array, options: { keys?: Record<string, ProvingKeyMaterial>; keyIds?: string[]; totalBytes?: number; scratchLimitBytes?: number | null } & KeyUploadOptions = {}): Promise<TxEstimate> {
    return this.withKeys(options.keys, tx.length, options, (k) =>
      this.request<Extract<OffscreenResponse, { op: "estimate" }>>({
        id: jobId(), op: "estimate", config: this.config, tx: toBase64(tx), keyIds: options.keyIds, ...k, totalBytes: options.totalBytes, scratchLimitBytes: options.scratchLimitBytes ?? null,
      }));
  }

  /**
   * Proves a transaction in the worker of the offscreen document. It takes the bytes of the
   * unproven transaction and resolves with the proven, unsealed bytes.
   *
   * - `onProgress` receives the progress, with `proofs: {done, total}`.
   * - `signal` cancels the proof at its next checkpoint. The call rejects with a
   *   `PnpCancelledError` that carries the `reason`.
   * - `deadlineMs` is measured by the clock of the module.
   * - A key of `keyUploadMinBytes` or more is uploaded to the pool in pieces before the proof, and
   *   `onKeyUpload` receives its progress. A key the pool already holds is not sent.
   */
  async proveTransaction(tx: Uint8Array, options: ProveOptions = {}): Promise<ProvenTransactionInExtension> {
    if ((options as { seed?: unknown }).seed !== undefined) {
      throw new TypeError("pnp: proveTransaction: seed moved into the `unstable` option (outside the package's semantic versioning; see @cardananium/prover-chrome/unstable): pass { unstable: { seed } }");
    }
    const id = jobId();
    const unlisten = this.listen(id, options);
    const onAbort = () => void this.cancel(id).catch(() => {});
    if (options.signal?.aborted) throw new PnpCancelledError("cancelled");
    options.signal?.addEventListener("abort", onAbort, { once: true });
    try {
      const r = await this.withKeys(options.keys, tx.length, options, (k) => this.request<Extract<OffscreenResponse, { op: "prove" }>>({
        id, op: "prove", config: this.config, tx: toBase64(tx), keyIds: options.keyIds, ...k, seed: options.unstable?.seed ?? null, deadlineMs: options.deadlineMs ?? null,
        scratchLimitBytes: options.scratchLimitBytes ?? null,
      }));
      return { ...r, bytes: fromBase64(r.bytes) };
    } finally {
      unlisten();
      options.signal?.removeEventListener("abort", onAbort);
    }
  }

  /**
   * Runs `prepareKeys` in the offscreen prover, so that the keys are ready before a proof needs
   * them.
   *
   * - Each dApp key goes to the pool of the prover, and its key index is installed into its slot,
   *   or reopened.
   * - The GPU ring is grown for the largest circuit. The GPU ring is the shared-memory request
   *   queue between the prover's worker and the GPU agent, the worker that owns the WebGPU device.
   * - It is a job like a proof: one job runs at a time, and `signal` cancels it.
   * - It resolves with the result of every location, `failed`, the ring, and the keys the pool
   *   evicted to make room.
   * - A key of `keyUploadMinBytes` or more is uploaded to the pool in pieces first, as for a proof.
   *   A key the pool already holds is not sent again.
   */
  async prepareKeys(keys: Record<string, ProvingKeyMaterial>, options: { onLog?: (line: string) => void } & KeyUploadOptions = {}): Promise<PreparedKeys> {
    const id = jobId();
    const unlisten = this.listen(id, { onLog: options.onLog });
    const onAbort = () => void this.cancel(id).catch(() => {});
    if (options.signal?.aborted) throw new PnpCancelledError("cancelled");
    options.signal?.addEventListener("abort", onAbort, { once: true });
    try {
      return await this.withKeys(keys, 0, options, (k) => this.request<Extract<OffscreenResponse, { op: "prepare" }>>({ id, op: "prepare", config: this.config, ...k }));
    } finally {
      unlisten();
      options.signal?.removeEventListener("abort", onAbort);
    }
  }

  /**
   * Runs `resetRingLimits` in the offscreen prover. It forgets the GPU ring sizes that were found
   * too large for the origin and the session of the prover. Resolves with the limit in force
   * afterwards, which is `null`.
   */
  resetRingLimits(): Promise<{ ringLimit: ProverCaps["gpu"]["ringLimit"] }> {
    return this.request<Extract<OffscreenResponse, { op: "resetRingLimits" }>>({ id: jobId(), op: "resetRingLimits", config: this.config });
  }

  /**
   * Stops the job `id`, the one that `proveTransaction` or `prepareKeys` is running. Resolves with
   * the reason of the cancel. The reason is `null` when no such job was running.
   */
  cancel(id: string): Promise<{ reason: CancelReason | null }> {
    return this.request<Extract<OffscreenResponse, { op: "cancel" }>>({ id: jobId(), op: "cancel", cancelId: id });
  }

  /**
   * Releases the worker of the offscreen prover. The offscreen document stays open, and
   * `closeOffscreen()` closes it.
   */
  close(): Promise<{ closed: boolean }> {
    return this.request<Extract<OffscreenResponse, { op: "close" }>>({ id: jobId(), op: "close" });
  }
}

/** `new PnpClient(options)`. */
export function createClient(options: ClientOptions = {}): PnpClient {
  return new PnpClient(options);
}

/**
 * Installs the relay. Call it in the service worker.
 *
 * The relay forwards the requests of a content script to the offscreen document, which it creates
 * when needed, and copies the broadcasts of the job back to the tab of the script. The `PnpClient`
 * of a content script uses this path (`via: "relay"`). Without the relay its requests get no
 * response. Returns the function that uninstalls the relay.
 */
export function installRelay(options: { offscreenUrl?: string; readyTimeoutMs?: number } = {}): () => void {
  const offscreenUrl = options.offscreenUrl ?? DEFAULT_OFFSCREEN_URL;
  const readyTimeoutMs = options.readyTimeoutMs ?? 10000;
  let ready = false;
  const listener = (message: unknown, sender: chrome.runtime.MessageSender, sendResponse: (r: OffscreenResponse) => void) => {
    const m = message as RelayRequest;
    if (!m || m.target !== RELAY_TARGET) return false;
    const tabId = sender.tab?.id;
    const req: OffscreenRequest = { target: OFFSCREEN_TARGET, ...m.request };
    const onEvent = (ev: unknown) => {
      const e = ev as OffscreenEvent;
      if (e?.target === EVENT_TARGET && e.id === req.id && tabId != null) void chrome.tabs.sendMessage(tabId, e).catch(() => {});
      return false;
    };
    chrome.runtime.onMessage.addListener(onEvent);
    (async (): Promise<OffscreenResponse> => {
      try {
        await ensureOffscreen(m.offscreenUrl ?? offscreenUrl);
        if (!ready) {
          await awaitReady(readyTimeoutMs);
          ready = true;
        }
        const r = await send<OffscreenResponse>(req);
        return r ?? { ok: false, op: req.op, error: "pnp: no response from the offscreen document" };
      } catch (err) {
        return { ok: false, op: req.op, error: String((err as Error)?.message ?? err) };
      } finally {
        chrome.runtime.onMessage.removeListener(onEvent);
      }
    })().then(sendResponse);
    return true;
  };
  chrome.runtime.onMessage.addListener(listener);
  return () => chrome.runtime.onMessage.removeListener(listener);
}
