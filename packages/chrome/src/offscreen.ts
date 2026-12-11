import { keyManagerCall } from "@cardananium/prover-core/keys";
// The offscreen document: a real extension PAGE, so it can construct a
// Worker — the only extension context that can host the proof
// (`web/ext/offscreen.js` is where this was measured: the service worker has
// no `Worker` constructor and is killed after ~60 s of unbroken work; an
// offscreen document was alive at 150 s across 120 s of synchronous work;
// `createSyncAccessHandle` is present only in the dedicated worker).
//
// It does not prove either: it holds `@cardananium/prover-web`'s `Prover`, whose
// worker does, and answers `chrome.runtime` messages targeted at it
// (`protocol.ts`): one `sendResponse` per request however long the proof
// takes, progress broadcast as it comes with the job's id, a cancel by id
// through the prover's cell (extension pages are cross-origin isolated by the
// manifest's COOP/COEP keys, so the cancel is the cooperative one and the
// worker's handles close on their own).
//
// Assets resolve relative to `@cardananium/prover-web`'s module — `pnp/web/index.js`
// after `pnp-copy-assets` — so `pnp/assets/pnp_wasm.wasm` and the worker
// beside it need no configuration; `config.assets` / `config.wasm` override
// them with paths relative to the extension root (`chrome.runtime.getURL`).
//
// A key larger than a message carries arrives in pieces (`keyBegin`,
// `keyChunk`, `keyEnd`): each piece goes on to the prover's worker as it
// comes (`Prover.uploadKey`), so this document holds one piece of a key at a
// time, never the key; the call then names it by reference (`keyRefs`).
import { Prover, PnpCancelledError, PnpKeysWantedError, PnpScratchLimitError, PnpStorageFullError } from "@cardananium/prover-web";
import type { KeyUpload, ProverCaps, SuppliedKeysInPage } from "@cardananium/prover-web";
import {
  EVENT_TARGET, OFFSCREEN_TARGET, fromBase64, keysFromBase64, toBase64,
} from "./protocol.js";
import type { OffscreenEvent, OffscreenRequest, OffscreenResponse, ProverConfig, SuppliedKeysB64 } from "./protocol.js";

let prover: Prover | null = null;
let opening: Promise<Prover> | null = null;
let running: { id: string; prover: Prover } | null = null;
/** Keys being uploaded in pieces, by the id `keyBegin` answered (its request's id). A prover re-created or closed loses them. */
const uploads = new Map<string, KeyUpload>();
/** How long an upload may wait for its next piece before it is let go (its client gone: a closed tab, a killed service worker). */
const UPLOAD_IDLE_MS = 120_000;
const idle = new Map<string, ReturnType<typeof setTimeout>>();
/**
 * The upload's idle clock started again (after each step), or stopped
 * (`null`: while a step is in flight — it may wait behind a proof in the
 * prover's queue — and once the upload ended or was let go).
 */
function watch(id: string, w: KeyUpload | null): void {
  const t = idle.get(id);
  if (t !== undefined) clearTimeout(t);
  idle.delete(id);
  if (!w) return;
  idle.set(id, setTimeout(() => {
    idle.delete(id);
    if (uploads.get(id) !== w) return;
    uploads.delete(id);
    void w.abort().catch(() => {});
  }, UPLOAD_IDLE_MS));
}
/** The request being answered, so the prover's log lines go to the job that caused them (a proof's or a prepare's first). */
let current: string | null = null;

const broadcast = (m: OffscreenEvent) => {
  try {
    void chrome.runtime.sendMessage(m).catch(() => {});
  } catch {
    // No listener: nothing to relay to.
  }
};

async function open(config: ProverConfig = {}, id = "open"): Promise<Prover> {
  if (opening) return opening;
  opening = (async () => {
    prover?.close();
    prover = null;
    uploads.clear();
    for (const t of idle.values()) clearTimeout(t);
    idle.clear();
    const { assets, wasm, wasmThreads, scratchSealing, ...rest } = config;
    // A config path is relative to the EXTENSION ROOT (`chrome.runtime.getURL`), as every path in a manifest is; an absolute URL is taken as it is.
    const abs = (p: string | undefined) => (p == null ? undefined : /^[a-z][a-z0-9+.-]*:/i.test(p) ? new URL(p) : new URL(chrome.runtime.getURL(p)));
    const p = await Prover.create({
      ...rest,
      // A key crosses messaging as base64; the strings as they are.
      scratchSealing: scratchSealing && typeof scratchSealing === "object" ? { key: fromBase64(scratchSealing.key) } : scratchSealing,
      assets: { base: abs(assets), wasm: abs(wasm), wasmThreads: abs(wasmThreads) },
      onArtefact: (artefact) => broadcast({ target: EVENT_TARGET, id, kind: "artefact", artefact }),
      // A line belongs to the job running (a proof, a prepare), else to the request being answered, else to the open.
      log: (line) => broadcast({ target: EVENT_TARGET, id: running?.id ?? current ?? id, kind: "log", line }),
    });
    prover = p;
    return p;
  })().finally(() => {
    opening = null;
  });
  return opening;
}

async function handle(req: OffscreenRequest): Promise<OffscreenResponse> {
  const { op, id } = req;
  const quiet = op === "ping" || op === "cancel" || op === "close";
  const prev = current;
  if (!quiet) current = id;
  try {
    if (op === "ping") return { ok: true, op, result: { alive: true, prover: !!prover } };
    if (op === "close") {
      const had = !!prover;
      prover?.close();
      prover = null;
      uploads.clear();
      for (const t of idle.values()) clearTimeout(t);
      idle.clear();
      return { ok: true, op, result: { closed: had } };
    }
    if (op === "cancel") {
      const target = req.cancelId ?? id;
      const reason = running && running.id === target ? running.prover.cancel() : null;
      return { ok: true, op, result: { reason } };
    }
    if (op === "open") return { ok: true, op, result: (await open(req.config, id)).caps };
    // An upload's later steps go to the upload itself, never to a prover created for them: one re-created since lost it.
    if (op === "keyChunk" || op === "keyEnd" || op === "keyAbort") {
      const w = req.upload ? uploads.get(req.upload) : undefined;
      if (op === "keyAbort") {
        if (req.upload) {
          uploads.delete(req.upload);
          watch(req.upload, null);
        }
        await w?.abort();
        return { ok: true, op, result: { aborted: !!w } };
      }
      if (!w) return { ok: false, op, error: `pnp: key upload ${String(req.upload)} is not in this offscreen document (its prover was re-created or closed since keyBegin): the upload is lost, begin it again`, uploadLost: true };
      // Not idle while this step runs (it may wait behind a call in the prover's queue).
      watch(req.upload!, null);
      try {
        if (op === "keyEnd") {
          const ref = await w.close();
          uploads.delete(req.upload!);
          watch(req.upload!, null);
          return { ok: true, op, result: { k: ref.k ?? null, evicted: [...w.evicted] } };
        }
        if (!req.part || typeof req.data !== "string") {
          watch(req.upload!, w);
          return { ok: false, op, error: "pnp: keyChunk needs part and data (base64)" };
        }
        if (req.offset !== w.written(req.part)) {
          uploads.delete(req.upload!);
          watch(req.upload!, null);
          await w.abort();
          return { ok: false, op, error: `pnp: ${w.location}: a piece of its ${req.part} at offset ${String(req.offset)}, where ${w.written(req.part)} bytes were sent: pieces go in order; the upload is aborted` };
        }
        await w.write(req.part, fromBase64(req.data));
        // The clock again from here, if the upload is still this document's (a re-created prover dropped it meanwhile).
        if (uploads.get(req.upload!) === w) watch(req.upload!, w);
        return { ok: true, op, result: { written: w.written(req.part) } };
      } catch (err) {
        // A failed step let the upload go in the worker (what it wrote deleted).
        uploads.delete(req.upload!);
        watch(req.upload!, null);
        throw err;
      }
    }
    const p = prover ?? (await open(req.config, id));
    if (op === "keys") {
      const args = req.keyArgs ?? [];
      if (req.keyMethod === "register") {
        const input = args[0] as { material: SuppliedKeysB64[string] };
        args[0] = { ...input, material: keysFromBase64({ key: input.material })!.key };
      }
      return { ok: true, op, result: await keyManagerCall(p.keys, req.keyMethod ?? "", args) };
    }
    if (op === "caps") return { ok: true, op, result: p.caps as ProverCaps };
    if (op === "keyBegin") {
      if (typeof req.location !== "string" || !req.ref) return { ok: false, op, error: "pnp: keyBegin needs location and ref ({sha256, bytes})" };
      // The client's token for its upload attempts; a client that sends none gets this request's own (never another tab's).
      const w = await p.uploadKey(req.location, req.ref, { owner: typeof req.owner === "string" ? req.owner : `keyBegin-${id}` });
      if (!w) return { ok: true, op, result: { present: true, upload: null, want: [], k: req.ref.k ?? null } };
      uploads.set(id, w);
      watch(id, w);
      return { ok: true, op, result: { present: false, upload: id, want: [...w.wants], k: req.ref.k ?? null } };
    }
    if (op === "resetRingLimits") {
      await p.resetRingLimits();
      return { ok: true, op, result: { ringLimit: p.caps.gpu.ringLimit } };
    }
    if (op === "prepare") {
      // A job like a proof: one at a time, cancelled by its id.
      if (running) return { ok: false, op, error: `pnp: job ${running.id} is running; one job at a time` };
      running = { id, prover: p };
      try {
        return { ok: true, op, result: await p.prepareKeys(callKeys(req) ?? {}) };
      } finally {
        running = null;
      }
    }
    if (op === "fetch") {
      const r = await p.fetchArtefacts({ paths: req.paths, onArtefact: (artefact) => broadcast({ target: EVENT_TARGET, id, kind: "artefact", artefact }) });
      const { records: _records, ...summary } = r;
      return { ok: true, op, result: summary };
    }
    if (!req.tx) return { ok: false, op, error: `pnp: ${op} needs tx (base64)` };
    const tx = fromBase64(req.tx);
    const keys = callKeys(req);
    if (op === "check") return { ok: true, op, result: await p.checkTransaction(tx, { keys, keyIds: req.keyIds }) };
    if (op === "estimate") return { ok: true, op, result: await p.estimateTransaction(tx, { keys, keyIds: req.keyIds, totalBytes: req.totalBytes, scratchLimitBytes: req.scratchLimitBytes ?? null }) };
    if (op === "prove") {
      if (running) return { ok: false, op, error: `pnp: job ${running.id} is running; one job at a time` };
      running = { id, prover: p };
      try {
        const r = await p.proveTransaction(tx, {
          keys, keyIds: req.keyIds,
          unstable: { seed: req.seed ?? null },
          deadlineMs: req.deadlineMs ?? null,
          scratchLimitBytes: req.scratchLimitBytes ?? null,
          onProgress: (progress) => broadcast({ target: EVENT_TARGET, id, kind: "progress", progress }),
          onEvent: (event) => broadcast({ target: EVENT_TARGET, id, kind: "event", event }),
        });
        return { ok: true, op, result: { ...r, bytes: toBase64(r.bytes) } };
      } finally {
        running = null;
      }
    }
    return { ok: false, op, error: `pnp: unknown op ${String(op)}` };
  } catch (err) {
    // Pooled keys let go for room before the call failed travel with its failure.
    const ev = (err as { evicted?: Array<{ location: string; bytes: number }> } | null)?.evicted;
    const evicted = ev?.length ? { evicted: ev } : {};
    if (err instanceof PnpCancelledError) return { ok: false, op, error: err.message, reason: err.reason, how: err.how ?? null, ...evicted };
    if (err instanceof PnpScratchLimitError) return { ok: false, op, error: err.message, scratchLimit: true, detail: err.detail, ...evicted };
    if (err instanceof PnpKeysWantedError) return { ok: false, op, error: err.message, keysWanted: err.locations, ...evicted };
    if (err instanceof PnpStorageFullError) return { ok: false, op, error: err.message, storageFull: true, ...evicted };
    if ((err as Error | null)?.name === "PnpUploadLostError") return { ok: false, op, error: (err as Error).message, uploadLost: true, ...evicted };
    if ((err as Error | null)?.name === "PnpUploadBusyError") return { ok: false, op, error: (err as Error).message, uploadBusy: true, ...evicted };
    return { ok: false, op, error: String((err as Error)?.message ?? err), ...evicted };
  } finally {
    if (!quiet && current === id) current = prev;
  }
}

/** A call's keys: the ones it carries (base64) and the ones the pool holds, named by reference. */
function callKeys(req: OffscreenRequest): SuppliedKeysInPage | undefined {
  const inline = keysFromBase64(req.keys);
  if (!req.keyRefs || !Object.keys(req.keyRefs).length) return inline;
  return { ...inline, ...req.keyRefs };
}

chrome.runtime.onMessage.addListener((message: unknown, _sender, sendResponse) => {
  const m = message as OffscreenRequest;
  if (!m || m.target !== OFFSCREEN_TARGET) return false;
  void handle(m).then(sendResponse, (err) => sendResponse({ ok: false, op: m.op, error: String(err) } satisfies OffscreenResponse));
  // The response comes later — after the proof, for `prove`.
  return true;
});

// Release the worker's handles when the document goes (the service worker closing it, the extension unloading).
addEventListener("pagehide", () => {
  prover?.close();
  prover = null;
});
