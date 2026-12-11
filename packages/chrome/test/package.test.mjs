// `@cardananium/prover-chrome` without a browser: the protocol's codec, the
// copier's layout and specifier rewrite (idempotent), and the example's
// manifest merge. The client, the offscreen document and the relay run only
// inside Chrome — the example extension is their gate (README).
import assert from "node:assert/strict";
import { test } from "node:test";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { toBase64, fromBase64, keysToBase64, keysFromBase64, jobId, OFFSCREEN_TARGET, RELAY_TARGET, EVENT_TARGET } from "@cardananium/prover-chrome/protocol";

test("the key manager crosses Chrome JSON messaging with base64 material and keyIds", async () => {
  const { PnpClient } = await import("@cardananium/prover-chrome/client");
  const previous = globalThis.chrome;
  const requests = [];
  globalThis.chrome = { runtime: { sendMessage: async message => { const request = JSON.parse(JSON.stringify(message.request)); requests.push(request); return { ok: true, op: request.op, result: request.op === "keys" ? { id: "counter:v1" } : { proofs: 0 } }; } } };
  try {
    const client = new PnpClient({ via: "relay" });
    const material = { proverKey: new Uint8Array([1, 2]), verifierKey: new Uint8Array([3]), irSource: new Uint8Array([4]) };
    await client.keys.register({ id: "counter:v1", location: "app/counter", material });
    assert.equal(requests[0].keyMethod, "register");
    assert.deepEqual(keysFromBase64({ key: requests[0].keyArgs[0].material }).key, material);
    await client.keys.setQuota(1024);
    assert.deepEqual(requests[1].keyArgs, [1024]);
    await client.checkTransaction(new Uint8Array([9]), { keyIds: ["counter:v1"] });
    assert.deepEqual(requests[2].keyIds, ["counter:v1"]);
  } finally { globalThis.chrome = previous; }
});

test("the scratch ceiling crosses Chrome JSON messaging per call and comes back as PnpScratchLimitError", async () => {
  const { PnpClient, PnpScratchLimitError } = await import("@cardananium/prover-chrome/client");
  const previous = globalThis.chrome;
  const requests = [];
  let answer = null;
  globalThis.chrome = { runtime: { onMessage: { addListener() {}, removeListener() {} }, sendMessage: async message => { const request = JSON.parse(JSON.stringify(message.request)); requests.push(request); return answer(request); } } };
  try {
    const client = new PnpClient({ via: "relay", prover: { scratchLimitBytes: 1 << 20 } });
    const tx = new Uint8Array([9]);
    answer = (request) => ({ ok: true, op: request.op, result: request.op === "estimate" ? { scratchBytes: 5, scratchLimitBytes: request.scratchLimitBytes } : { proofs: 0 } });
    await client.estimateTransaction(tx, { scratchLimitBytes: 2 << 20 });
    await client.estimateTransaction(tx);
    assert.deepEqual(requests.map((r) => [r.op, r.scratchLimitBytes]), [["estimate", 2 << 20], ["estimate", null]], "a call's own scratch ceiling, else none of its own (the config's applies in the offscreen prover)");
    assert.equal(requests[1].config.scratchLimitBytes, 1 << 20, "the prover's default rides the config");
    // The offscreen document answers a refusal as data; the client rejects with the typed error.
    answer = (request) => ({ ok: false, op: request.op, error: "pnp: proveTransaction failed with -30: midnight/dust/spend: k=13 needs 3 MiB ...", scratchLimit: true, detail: "midnight/dust/spend: k=13 needs 3 MiB of scratch on the device at one proof at a time and the transaction's scratch ceiling is 1 MiB" });
    await assert.rejects(client.proveTransaction(tx, { scratchLimitBytes: 5 }), (e) => e instanceof PnpScratchLimitError && e.name === "PnpScratchLimitError" && e.code === -30 && /ceiling/.test(e.detail) && /-30/.test(e.message));
    assert.equal(requests.at(-1).scratchLimitBytes, 5);
    answer = (request) => ({ ok: false, op: request.op, error: "pnp: something else" });
    await assert.rejects(client.estimateTransaction(tx), (e) => !(e instanceof PnpScratchLimitError) && /something else/.test(e.message));
  } finally { globalThis.chrome = previous; }
});

test("the tuning options cross messaging under unstable, the stand's seed from unstable.seed only, and a top-level seed is refused", async () => {
  const { PnpClient } = await import("@cardananium/prover-chrome/client");
  const previous = globalThis.chrome;
  const requests = [];
  globalThis.chrome = {
    runtime: {
      onMessage: { addListener() {}, removeListener() {} },
      sendMessage: async message => {
        const request = JSON.parse(JSON.stringify(message.request));
        requests.push(request);
        return { ok: true, op: request.op, result: request.op === "prove" ? { bytes: toBase64(new Uint8Array([1])), len: 1, digest: "", ms: 0, proofs: { done: 0, total: 0 } } : {} };
      },
    },
  };
  try {
    const unstable = { gpuNttMany: false, txProverKind: "paged", gpuNttListMinLogN: null };
    const client = new PnpClient({ via: "relay", prover: { threads: 2, unstable } });
    await client.open();
    assert.deepEqual(requests[0].config, { threads: 2, unstable });
    await client.proveTransaction(new Uint8Array([9]), { unstable: { seed: 42 } });
    assert.equal(requests[1].seed, 42);
    await client.proveTransaction(new Uint8Array([9]));
    assert.equal(requests[2].seed, null);
    await assert.rejects(client.proveTransaction(new Uint8Array([9]), { seed: 42 }), (e) => e instanceof TypeError && /seed/.test(e.message) && /unstable/.test(e.message));
    assert.equal(requests.length, 3, "the refused call was not sent");
  } finally { globalThis.chrome = previous; }
});

// ---------------------------------------------------------------------------
// Keys larger than a message: Chrome refuses a message over 64 MiB, so the
// client uploads such a key to the offscreen prover's pool in pieces and the
// call names it by reference. The stand-in offscreen document below answers
// the protocol as `offscreen.ts` does (each piece hashed as it comes, the
// digests compared at `keyEnd`, a pool of whole keys by digest); the stand-in
// `chrome.runtime` refuses what Chrome refuses.
// ---------------------------------------------------------------------------
const MESSAGE_MAX = 64 * 1024 * 1024;
const PARTS = ["proverKey", "verifierKey", "irSource"];
const hex = (b) => createHash("sha256").update(b).digest("hex");

function bigKey(proverBytes, seed = 1) {
  const proverKey = new Uint8Array(proverBytes);
  for (let i = 0; i < proverBytes; i += 4096) proverKey[i] = (i / 4096 + seed) & 0xff;
  return { proverKey, verifierKey: new Uint8Array(1353).fill(seed), irSource: new Uint8Array(112582).fill(seed + 1) };
}

/** A stand-in offscreen document: the upload ops over an in-memory pool of digests, and the calls that check what they name. */
function standIn({ corrupt = false, evictOnce = false, busy = 0 } = {}) {
  const pool = new Map(); // "sha:sha:sha" -> location
  const uploads = new Map();
  const seen = { requests: [], pieces: [], sizes: [], refused: 0 };
  let n = 0;
  let evicted = !evictOnce;
  const answer = (req) => {
    const op = req.op;
    if (op === "keyBegin") {
      // Another key sharing a part with this one is being uploaded: the pool answers busy until it ends.
      if (busy > 0) {
        busy--;
        return { ok: false, op, error: `pnp: ${req.location}: its verifier key is being written by another key's upload: begin again when that one ends`, uploadBusy: true };
      }
      const key = req.ref.sha256.join(":");
      if (pool.has(key)) return { ok: true, op, result: { present: true, upload: null, want: [], k: 17 } };
      const id = `u${++n}`;
      uploads.set(id, { location: req.location, ref: req.ref, hash: PARTS.map(() => createHash("sha256")), at: [0, 0, 0] });
      return { ok: true, op, result: { present: false, upload: id, want: [...PARTS], k: null } };
    }
    if (op === "keyChunk") {
      const u = uploads.get(req.upload);
      if (!u) return { ok: false, op, error: "pnp: key upload lost: begin it again", uploadLost: true };
      const i = PARTS.indexOf(req.part);
      if (req.offset !== u.at[i]) return { ok: false, op, error: `out of order at ${req.offset}` };
      const bytes = Buffer.from(req.data, "base64");
      if (corrupt && seen.pieces.length === 0) bytes[0] ^= 1;
      seen.pieces.push({ part: req.part, bytes: bytes.length });
      u.hash[i].update(bytes);
      u.at[i] += bytes.length;
      return { ok: true, op, result: { written: u.at[i] } };
    }
    if (op === "keyEnd") {
      const u = uploads.get(req.upload);
      uploads.delete(req.upload);
      if (!u) return { ok: false, op, error: "pnp: key upload lost", uploadLost: true };
      const got = u.hash.map((h) => h.digest("hex"));
      if (got.some((x, i) => x !== u.ref.sha256[i] || u.at[i] !== u.ref.bytes[i])) return { ok: false, op, error: `pnp: ${u.location}: digest mismatch: the uploaded prover key hashes to ${got[0].slice(0, 16)}…: nothing of the upload kept, the pool's record unchanged` };
      pool.set(u.ref.sha256.join(":"), u.location);
      return { ok: true, op, result: { k: 17, evicted: [] } };
    }
    if (op === "keyAbort") return { ok: true, op, result: { aborted: uploads.delete(req.upload) } };
    if (["prove", "check", "estimate", "prepare"].includes(op)) {
      if (!evicted) {
        // The pool let the keys go between the upload and the call.
        evicted = true;
        pool.clear();
      }
      const wanted = Object.entries(req.keyRefs ?? {}).filter(([, r]) => !pool.has(r.sha256.join(":"))).map(([l]) => l);
      if (wanted.length) return { ok: false, op, error: `pnp: the pool lacks the supplied keys of ${wanted.join(", ")}`, keysWanted: wanted };
      if (op === "prove") return { ok: true, op, result: { bytes: toBase64(new Uint8Array([7])), len: 1, digest: "", ms: 0, proofs: { done: 1, total: 1 } } };
      if (op === "prepare") return { ok: true, op, result: { locations: Object.fromEntries(Object.keys(req.keyRefs ?? {}).map((l) => [l, { staged: true, state: "present", k: 17 }])), failed: [], ring: { maxN: null, grown: false }, evicted: [] } };
      return { ok: true, op, result: {} };
    }
    return { ok: false, op, error: `unexpected ${op}` };
  };
  const chrome = {
    runtime: {
      onMessage: { addListener() {}, removeListener() {} },
      sendMessage: async (message) => {
        // What Chrome does with a message: serialise it, and refuse one over 64 MiB.
        const json = JSON.stringify(message);
        seen.sizes.push(json.length);
        if (json.length > MESSAGE_MAX) {
          seen.refused++;
          throw new Error("Message exceeded maximum allowed length.");
        }
        const request = JSON.parse(json).request;
        seen.requests.push(request);
        return answer(request);
      },
    },
  };
  return { chrome, pool, uploads, seen };
}

test("a key over 64 MiB: inline Chrome refuses the message; the client uploads it in pieces of at most 16 MiB, the call names it by reference, and a second call sends nothing", async () => {
  const { PnpClient, KEY_CHUNK_BYTES, KEY_UPLOAD_MIN_BYTES } = await import("@cardananium/prover-chrome/client");
  assert.equal(KEY_CHUNK_BYTES, 16 << 20);
  assert.equal(KEY_UPLOAD_MIN_BYTES, 8 << 20);
  const previous = globalThis.chrome;
  const s = standIn();
  globalThis.chrome = s.chrome;
  try {
    const key = bigKey(70 << 20);
    const total = key.proverKey.length + key.verifierKey.length + key.irSource.length;
    const location = "contract:e84b/heavy?vk=0762";
    // As one message (the protocol before uploads): refused by Chrome.
    await assert.rejects(s.chrome.runtime.sendMessage({ target: "pnp-relay", request: { id: "x", op: "prove", tx: "AA==", keys: keysToBase64({ [location]: key }) } }), /Message exceeded maximum allowed length/);
    const client = new PnpClient({ via: "relay" });
    const progress = [];
    const tx = new Uint8Array([9, 9]);
    const r = await client.proveTransaction(tx, { keys: { [location]: key }, onKeyUpload: (p) => progress.push(p) });
    assert.deepEqual(r.bytes, new Uint8Array([7]));
    assert.equal(s.seen.refused, 1, "only the inline attempt was refused");
    assert.ok(Math.max(...s.seen.sizes.slice(1)) < 32 << 20, `every message of the client under 32 MiB (largest ${Math.max(...s.seen.sizes.slice(1))})`);
    assert.ok(s.seen.pieces.every((p) => p.bytes <= 16 << 20), "pieces of at most 16 MiB");
    assert.equal(s.seen.pieces.reduce((n, p) => n + p.bytes, 0), total, "every byte once");
    assert.equal(s.seen.pieces.filter((p) => p.part === "proverKey").length, 5, "70 MiB in five pieces");
    assert.equal(s.seen.pieces.length, 7);
    const prove = s.seen.requests.filter((q) => q.op === "prove");
    assert.equal(prove.length, 1);
    assert.equal(prove[0].keys, undefined, "no key bytes in the call");
    assert.deepEqual(prove[0].keyRefs[location], { sha256: PARTS.map((p) => hex(key[p])), bytes: PARTS.map((p) => key[p].length), k: 17 });
    assert.deepEqual(s.seen.requests.filter((q) => q.op.startsWith("key")).map((q) => q.op), ["keyBegin", ...Array(7).fill("keyChunk"), "keyEnd"]);
    // The small parts first, then the prover key: a key sharing them waits seconds, not the whole prover key.
    assert.deepEqual(s.seen.pieces.map((p) => p.part), ["verifierKey", "irSource", ...Array(5).fill("proverKey")]);
    // The begin names its upload's owner: a begin again by this upload supersedes its own, another call's of the same key joins.
    const owner = s.seen.requests.find((q) => q.op === "keyBegin").owner;
    assert.equal(typeof owner, "string");
    assert.ok(owner.length > 0);
    assert.deepEqual(progress.at(-1), { location, bytes: total, sent: total, chunks: 7, present: false, done: true });
    // The pool holds it: the next call (any of them) sends no piece.
    const before = s.seen.pieces.length;
    const progress2 = [];
    await client.checkTransaction(tx, { keys: { [location]: key }, onKeyUpload: (p) => progress2.push(p) });
    await client.estimateTransaction(tx, { keys: { [location]: key } });
    await client.proveTransaction(tx, { keys: { [location]: key } });
    assert.equal(s.seen.pieces.length, before, "nothing sent again");
    assert.deepEqual(progress2, [{ location, bytes: total, sent: 0, chunks: 0, present: true, done: true }]);
    // A small key stays in the call, beside the reference.
    const small = { proverKey: new Uint8Array(1000), verifierKey: new Uint8Array(10), irSource: new Uint8Array(20) };
    await client.proveTransaction(tx, { keys: { [location]: key, "app/small": small } });
    const last = s.seen.requests.at(-1);
    assert.deepEqual(Object.keys(last.keys), ["app/small"]);
    assert.deepEqual(Object.keys(last.keyRefs), [location]);
  } finally { globalThis.chrome = previous; }
});

test("an upload whose digest does not match fails the call by name, sends no call, and leaves nothing in the pool", async () => {
  const { PnpClient } = await import("@cardananium/prover-chrome/client");
  const previous = globalThis.chrome;
  const s = standIn({ corrupt: true });
  globalThis.chrome = s.chrome;
  try {
    const client = new PnpClient({ via: "relay" });
    await assert.rejects(client.proveTransaction(new Uint8Array([9]), { keys: { "app/heavy": bigKey(20 << 20) } }), /digest mismatch/);
    assert.equal(s.pool.size, 0);
    assert.equal(s.uploads.size, 0);
    assert.equal(s.seen.requests.filter((q) => q.op === "prove").length, 0, "the call was not sent");
    assert.equal(s.seen.requests.at(-1).op, "keyAbort", "the upload let go");
  } finally { globalThis.chrome = previous; }
});

test("prepareKeys uploads a large key and names it; the pool letting it go before the call is answered by one upload again and the call once more; a cancel stops an upload", async () => {
  const { PnpClient, PnpCancelledError } = await import("@cardananium/prover-chrome/client");
  const previous = globalThis.chrome;
  let s = standIn();
  globalThis.chrome = s.chrome;
  try {
    const key = bigKey(40 << 20);
    const client = new PnpClient({ via: "relay" });
    const prepared = await client.prepareKeys({ "app/heavy": key });
    assert.equal(prepared.locations["app/heavy"].staged, true);
    const prepare = s.seen.requests.find((q) => q.op === "prepare");
    assert.equal(prepare.keys, undefined);
    assert.deepEqual(prepare.keyRefs["app/heavy"].bytes, [key.proverKey.length, key.verifierKey.length, key.irSource.length]);
    assert.equal(s.seen.pieces.length, 5, "three pieces of the prover key, one each of the others");
    // The pool lets the key go between the upload and the call: uploaded again, the call sent once more.
    s = standIn({ evictOnce: true });
    globalThis.chrome = s.chrome;
    const r = await client.proveTransaction(new Uint8Array([9]), { keys: { "app/heavy": key } });
    assert.deepEqual(r.bytes, new Uint8Array([7]));
    assert.equal(s.seen.requests.filter((q) => q.op === "prove").length, 2);
    assert.equal(s.seen.requests.filter((q) => q.op === "keyEnd").length, 2, "uploaded twice");
    // A cancel during the upload: the upload let go, no call sent.
    s = standIn();
    globalThis.chrome = s.chrome;
    const ac = new AbortController();
    const p = client.proveTransaction(new Uint8Array([9]), { keys: { "app/heavy": key }, signal: ac.signal, onKeyUpload: (u) => { if (u.chunks === 1) ac.abort(); } });
    await assert.rejects(p, (e) => e instanceof PnpCancelledError && e.reason === "cancelled");
    assert.equal(s.seen.requests.filter((q) => q.op === "prove").length, 0);
    assert.ok(s.seen.requests.some((q) => q.op === "keyAbort"), "the upload let go");
    assert.equal(s.uploads.size, 0);
  } finally { globalThis.chrome = previous; }
});

test("a begin the pool answers busy (another key sharing a part is being uploaded) is tried again until that upload ends; a cancel stops the wait", async () => {
  const { PnpClient, PnpCancelledError, KEY_BUSY_RETRY_MS } = await import("@cardananium/prover-chrome/client");
  const previous = globalThis.chrome;
  let s = standIn({ busy: 2 });
  globalThis.chrome = s.chrome;
  try {
    const key = bigKey(20 << 20, 3);
    const client = new PnpClient({ via: "relay" });
    const t0 = Date.now();
    const r = await client.proveTransaction(new Uint8Array([9]), { keys: { "app/heavy": key } });
    assert.deepEqual(r.bytes, new Uint8Array([7]));
    assert.equal(s.seen.requests.filter((q) => q.op === "keyBegin").length, 3, "busy twice, then begun");
    assert.ok(Date.now() - t0 >= 2 * KEY_BUSY_RETRY_MS - 50, "waited between the begins");
    assert.equal(s.seen.requests.filter((q) => q.op === "keyEnd").length, 1);
    // Busy for as long as the caller waits: its signal stops the wait, and nothing is sent.
    s = standIn({ busy: 1000 });
    globalThis.chrome = s.chrome;
    const ac = new AbortController();
    setTimeout(() => ac.abort(), 3 * KEY_BUSY_RETRY_MS);
    await assert.rejects(client.proveTransaction(new Uint8Array([9]), { keys: { "app/heavy": key }, signal: ac.signal }), (e) => e instanceof PnpCancelledError);
    assert.equal(s.seen.requests.filter((q) => q.op === "keyChunk" || q.op === "prove").length, 0);
  } finally { globalThis.chrome = previous; }
});

test("keys.register refuses material too large for one message, before anything is sent, and names the way that works", async () => {
  const { PnpClient } = await import("@cardananium/prover-chrome/client");
  const previous = globalThis.chrome;
  const s = standIn();
  globalThis.chrome = s.chrome;
  try {
    const client = new PnpClient({ via: "relay" });
    await assert.rejects(client.keys.register({ id: "heavy:v1", location: "app/heavy", material: bigKey(40 << 20) }), (e) => e instanceof RangeError && /40\.1 MiB/.test(e.message) && /prepareKeys/.test(e.message));
    assert.equal(s.seen.requests.length, 0);
  } finally { globalThis.chrome = previous; }
});

const HERE = fileURLToPath(new URL(".", import.meta.url));
const PKG = join(HERE, "..");
const ROOT = join(PKG, "..", "..");
const WASM = join(ROOT, "web", "out");

test("prepareKeys and resetRingLimits cross Chrome JSON messaging: keys as base64, the answer back as it came, a signal cancels the prepare by its id", async () => {
  const { PnpClient, PnpCancelledError } = await import("@cardananium/prover-chrome/client");
  const previous = globalThis.chrome;
  const requests = [];
  let release = null;
  const prepared = { locations: { "app/counter": { staged: true, state: "written", k: 11 } }, failed: [], ring: { maxN: 32768, grown: false }, evicted: [{ location: "app/old", bytes: 1024 }] };
  globalThis.chrome = {
    runtime: {
      onMessage: { addListener() {}, removeListener() {} },
      sendMessage: async (message) => {
        const request = JSON.parse(JSON.stringify(message.request));
        requests.push(request);
        if (request.op === "prepare" && request.keys?.["app/slow"]) return new Promise((r) => { release = () => r({ ok: false, op: "prepare", error: "pnp: cancelled", reason: "cancelled", how: "page" }); });
        if (request.op === "prepare") return { ok: true, op: "prepare", result: prepared };
        if (request.op === "resetRingLimits") return { ok: true, op: "resetRingLimits", result: { ringLimit: null } };
        if (request.op === "cancel") { queueMicrotask(() => release?.()); return { ok: true, op: "cancel", result: { reason: "cancelled" } }; }
        return { ok: false, op: request.op, error: "unexpected" };
      },
    },
  };
  try {
    const client = new PnpClient({ via: "relay", prover: { network: "ledger-9" } });
    const material = { proverKey: new Uint8Array([1, 2, 3]), verifierKey: new Uint8Array([4]), irSource: new Uint8Array([5, 6]) };
    const r = await client.prepareKeys({ "app/counter": material });
    assert.deepEqual(r, prepared, "the answer as the offscreen prover gave it, evicted included");
    assert.equal(requests[0].op, "prepare");
    assert.deepEqual(keysFromBase64(requests[0].keys)["app/counter"], material);
    assert.equal(requests[0].config.network, "ledger-9");
    assert.deepEqual(await client.resetRingLimits(), { ringLimit: null });
    assert.equal(requests[1].op, "resetRingLimits");
    // A prepare is a job: its signal sends a cancel naming its id, and the rejection is the typed one.
    const ac = new AbortController();
    const slow = client.prepareKeys({ "app/slow": material }, { signal: ac.signal });
    await new Promise((r) => setTimeout(r, 0));
    ac.abort();
    await assert.rejects(slow, (e) => e instanceof PnpCancelledError && e.reason === "cancelled");
    const cancel = requests.find((x) => x.op === "cancel");
    assert.equal(cancel.cancelId, requests[2].id);
  } finally { globalThis.chrome = previous; }
});

test("base64 round trip, keys as base64, job ids distinct, the three targets distinct", () => {
  for (const n of [0, 1, 2, 3, 255, 256, 0x8000, 0x8001, 70000]) {
    const bytes = new Uint8Array(n);
    for (let i = 0; i < n; i++) bytes[i] = (i * 7919 + 13) & 0xff;
    assert.deepEqual(fromBase64(toBase64(bytes)), bytes, `length ${n}`);
  }
  const keys = { "my/circuit": { proverKey: new Uint8Array([1, 2]), verifierKey: new Uint8Array([3]), irSource: new Uint8Array([4, 5, 6]) } };
  assert.deepEqual(keysFromBase64(keysToBase64(keys)), keys);
  assert.equal(keysToBase64(undefined), undefined);
  assert.notEqual(jobId(), jobId());
  assert.equal(new Set([OFFSCREEN_TARGET, RELAY_TARGET, EVENT_TARGET]).size, 3);
});

test("pnp-copy-assets lays the packages out, rewrites every bare specifier, and copies nothing the second time", { skip: !existsSync(join(WASM, "pnp_wasm.wasm")) && "no web/out/pnp_wasm.wasm (./scripts/build-wasm.sh host)" }, () => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-copy-"));
  try {
    const bin = join(PKG, "bin", "pnp-copy-assets.mjs");
    const first = spawnSync(process.execPath, [bin, dir, "--wasm", WASM], { encoding: "utf8" });
    assert.equal(first.status, 0, first.stdout + first.stderr);
    assert.match(first.stdout, /copy: \d+ copied, 0 unchanged, 0 stale, 0 required missing/);
    for (const f of ["core/pnp-loader.mjs", "core/pnp-ring.mjs", "core/index.js", "web/index.js", "web/prover-worker.js", "web/ring-canary.js", "chrome/client.js", "chrome/offscreen.js", "chrome/offscreen.html", "assets/pnp_wasm.wasm", "assets/pnp-ring.mjs"]) {
      assert.ok(existsSync(join(dir, f)), f);
    }
    // The loader is byte-identical to the package's file; the rewritten files import by relative path.
    assert.equal(readFileSync(join(dir, "core", "pnp-loader.mjs"), "utf8"), readFileSync(join(ROOT, "packages", "core", "src", "pnp-loader.mjs"), "utf8"));
    const web = readFileSync(join(dir, "web", "index.js"), "utf8");
    assert.match(web, /from "\.\.\/core\/pnp-ring\.mjs"/);
    assert.doesNotMatch(web, /(from\s*|import\s*\(\s*)["']@cardananium\/prover-/);
    const off = readFileSync(join(dir, "chrome", "offscreen.js"), "utf8");
    assert.match(off, /from "\.\.\/web\/index\.js"/);
    const facade = readFileSync(join(dir, "core", "index.js"), "utf8");
    assert.match(facade, /from "\.\/pnp-loader\.mjs"/);
    const keys = readFileSync(join(dir, "core", "keys.js"), "utf8");
    assert.match(keys, /from "\.\/sha256\.mjs"/);
    assert.doesNotMatch(keys, /(from\s*|import\s*\(\s*)["']@cardananium\/prover-/);
    const second = spawnSync(process.execPath, [bin, dir, "--wasm", WASM], { encoding: "utf8" });
    assert.match(second.stdout, /copy: 0 copied, \d+ unchanged, 0 stale, 0 required missing/);
    const check = spawnSync(process.execPath, [bin, dir, "--wasm", WASM, "--check", "--quiet"], { encoding: "utf8" });
    assert.equal(check.status, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("the example's manifest is the base merged with the fragment, comments stripped", () => {
  const fragment = JSON.parse(readFileSync(join(PKG, "manifest.fragment.json"), "utf8"));
  const base = JSON.parse(readFileSync(join(PKG, "example", "manifest.base.json"), "utf8"));
  assert.deepEqual(fragment.permissions, ["offscreen", "unlimitedStorage"]);
  assert.match(fragment.content_security_policy.extension_pages, /'wasm-unsafe-eval'/);
  assert.equal(fragment.cross_origin_embedder_policy.value, "require-corp");
  assert.equal(fragment.cross_origin_opener_policy.value, "same-origin");
  // The default network's source first (ledger-9), then testnet-02's (ledger 8, legacy, for local networks).
  assert.deepEqual(fragment.host_permissions.map((h) => new URL(h.replace(/\*$/, "")).origin), ["https://srs.midnight.network", "https://midnight-s3-fileshare-dev-eu-west-1.s3.eu-west-1.amazonaws.com"]);
  assert.equal(base.manifest_version, 3);
  const built = join(PKG, "example", "manifest.json");
  if (!existsSync(built)) return; // `node example/build.mjs` not run
  const m = JSON.parse(readFileSync(built, "utf8"));
  assert.ok(!JSON.stringify(m).includes('"//'), "no comment keys survive the merge");
  for (const p of fragment.permissions) assert.ok(m.permissions.includes(p), p);
  assert.ok(m.host_permissions.includes("http://127.0.0.1/*") && m.host_permissions.some((h) => h.includes("amazonaws")));
  assert.equal(m.background.service_worker, "sw.js");
});
