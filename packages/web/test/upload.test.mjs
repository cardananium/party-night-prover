// A dApp's key written into the pool in pieces (`SuppliedPool.beginUpload`,
// `chunkUpload`, `endUpload`; `Prover.uploadKey`) and named by reference
// after (`keys[location] = {sha256, bytes, k}`): what a host whose messages
// cannot carry a key whole (an extension's offscreen document, 64 MiB a
// message) proves with. The pool's half runs on the test file store with a
// stand-in host (no module); the Prover's half proves the ledger-9 fixture's
// contract call (`count`, k=11) with the key uploaded and named, against the
// bytes the key in the call proves.
import assert from "node:assert/strict";
import { test } from "node:test";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { SuppliedPool, UploadBusyError, UploadLostError, StorageFullError } from "../dist/supplied-pool.js";
import { openStore } from "./file-store.mjs";
import { fixtureDir, missingFixture } from "../../core/test/support/fixtures.mjs";

const enc = new TextEncoder();
const sha = (b) => createHash("sha256").update(b).digest("hex");
const shas = (m) => [sha(m.proverKey), sha(m.verifierKey), sha(m.irSource)];
const lengths = (m) => [m.proverKey.length, m.verifierKey.length, m.irSource.length];
const PARTS = ["proverKey", "verifierKey", "irSource"];
const pooled = (dir) => readdirSync(dir).filter((f) => /^supplied-[0-9a-f]{64}\./.test(f)).sort();
const slots = (dir) => Object.fromEntries(readdirSync(dir).filter((f) => /^supplied-pool\.[ab]\.json$/.test(f)).map((f) => [f, readFileSync(join(dir, f), "utf8")]));
/** The pool's record as the newest slot holds it. */
function record(dir) {
  let best = null;
  for (const raw of Object.values(slots(dir))) {
    const slot = JSON.parse(raw);
    if (!best || slot.seq > best.seq) best = slot;
  }
  return best ? JSON.parse(best.body) : null;
}

/** A ZKIR 3 prover key's first bytes (`midnight:prover-key[v7](ir-source[v3-generic]):`, a four-byte compact length, `k`) and `n` bytes of body. */
function proverKey(k, n, seed = 1) {
  const tag = enc.encode("midnight:prover-key[v7](ir-source[v3-generic]):");
  const out = new Uint8Array(tag.length + 4 + n);
  out.set(tag);
  new DataView(out.buffer).setUint32(tag.length, (n << 2) | 2, true);
  const body = out.subarray(tag.length + 4);
  for (let i = 0; i < n; i++) body[i] = (i * 31 + seed * 7) & 0xff;
  body[0] = k;
  return out;
}
const material = (k = 14, seed = 1, n = 300_000) => ({ proverKey: proverKey(k, n, seed), verifierKey: new Uint8Array(randomBytes(1353)), irSource: new Uint8Array(randomBytes(2514 + seed)) });

/** A pool over `dir` as one worker holds it: the test file store, a host that records what it attaches. */
function worker(dir, args = {}) {
  const store = openStore([], { dir, ...args });
  let next = 1000;
  const attached = [];
  const lines = [];
  const pool = new SuppliedPool({ store, nextId: () => next++, attach: (location, ids) => attached.push({ location, ids }), inCallBytes: () => 0, log: (l) => lines.push(l) });
  return { pool, store, attached, lines };
}

/** Every wanted part of `m` in pieces of `piece` bytes. */
async function send(pool, upload, want, m, piece = 64 << 10) {
  let pieces = 0;
  for (const [i, part] of PARTS.entries()) {
    if (!want[i]) continue;
    for (let at = 0; at < m[part].length; at += piece) {
      await pool.chunkUpload(upload, i, at, m[part].slice(at, Math.min(m[part].length, at + piece)));
      pieces++;
    }
  }
  return pieces;
}

function tmp(t) {
  const dir = mkdtempSync(join(tmpdir(), "pnp-upload-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test("a key written in pieces is checked by its digests, recorded and attached; begun again (this worker, a fresh one, another location) it is present and nothing is written", async (t) => {
  const dir = tmp(t);
  const m = material(14);
  const a = worker(dir);
  const begun = await a.pool.beginUpload("app/heavy", shas(m), lengths(m), null);
  assert.equal(begun.present, null);
  assert.deepEqual(begun.want, [true, true, true]);
  const pieces = await send(a.pool, begun.upload, begun.want, m);
  assert.ok(pieces > 4, `${pieces} pieces`);
  const end = await a.pool.endUpload(begun.upload);
  assert.equal(end.staged.state, "written");
  assert.equal(end.k, 14, "k read from the prover key's head in the pool");
  assert.deepEqual(a.attached.map((x) => x.location), ["app/heavy"]);
  assert.equal(pooled(dir).filter((f) => !f.endsWith(".index.bin")).length, 3, pooled(dir).join(", "));
  for (const [i, part] of PARTS.entries()) {
    const name = pooled(dir).find((f) => f.startsWith(`supplied-${shas(m)[i]}.`));
    assert.ok(name, `the ${part} under its digest`);
    assert.deepEqual(new Uint8Array(readFileSync(join(dir, name))), m[part], `the ${part}'s bytes`);
  }
  const rec = record(dir);
  assert.deepEqual(rec.locations["app/heavy"].sha, shas(m));
  assert.equal(rec.locations["app/heavy"].k, 14);
  // The same key again, in this worker: present, nothing to write.
  const again = await a.pool.beginUpload("app/heavy", shas(m), lengths(m), null);
  assert.equal(again.upload, null);
  assert.equal(again.present.state, "attached");
  // A fresh worker: present by the pool's record.
  const b = worker(dir);
  const fresh = await b.pool.beginUpload("app/heavy", shas(m), lengths(m), null);
  assert.equal(fresh.present?.state, "present");
  assert.equal(fresh.k, 14, "k from the record");
  // Another location with the same key: deduplicated by digest, recorded for it too.
  const other = await b.pool.beginUpload("app/heavy-copy", shas(m), lengths(m), null);
  assert.equal(other.present?.state, "present");
  assert.equal(pooled(dir).filter((f) => !f.endsWith(".index.bin")).length, 3, "no second copy");
  assert.ok(record(dir).locations["app/heavy-copy"]);
});

test("a part the pool holds whole is not asked for: a key sharing its verifier key and IR with a pooled one wants its prover key alone", async (t) => {
  const dir = tmp(t);
  const m1 = material(14, 1);
  const a = worker(dir);
  const b1 = await a.pool.beginUpload("app/one", shas(m1), lengths(m1), 14);
  await send(a.pool, b1.upload, b1.want, m1);
  await a.pool.endUpload(b1.upload);
  const m2 = { ...m1, proverKey: proverKey(14, 200_000, 2) };
  const b2 = await a.pool.beginUpload("app/two", shas(m2), lengths(m2), 14);
  assert.deepEqual(b2.want, [true, false, false]);
  await send(a.pool, b2.upload, b2.want, m2);
  // The verifier key and IR are app/one's: releasing app/one meanwhile does not take them from under the upload.
  await a.pool.release("app/one");
  const end = await a.pool.endUpload(b2.upload);
  assert.equal(end.staged.state, "written");
  assert.deepEqual(record(dir).locations["app/two"].sha, shas(m2));
  assert.equal(record(dir).locations["app/one"], undefined);
  assert.equal(pooled(dir).filter((f) => !f.endsWith(".index.bin")).length, 3, `app/two's three parts: ${pooled(dir).join(", ")}`);
});

test("a digest mismatch deletes what the upload wrote, leaves the record as it was, and fails by name; so does an upload ended short", async (t) => {
  const dir = tmp(t);
  const good = material(14, 1);
  const a = worker(dir);
  const b0 = await a.pool.beginUpload("app/good", shas(good), lengths(good), null);
  await send(a.pool, b0.upload, b0.want, good);
  await a.pool.endUpload(b0.upload);
  const filesBefore = pooled(dir);
  const slotsBefore = slots(dir);
  const m = material(15, 3);
  const bad = { ...m, proverKey: m.proverKey.slice() };
  bad.proverKey[100_000] ^= 1;
  const b = await a.pool.beginUpload("app/bad", shas(m), lengths(m), null);
  await send(a.pool, b.upload, b.want, bad);
  await assert.rejects(a.pool.endUpload(b.upload), (e) => /digest mismatch/.test(e.message) && /prover key/.test(e.message) && /nothing of the upload kept/.test(e.message));
  assert.deepEqual(pooled(dir), filesBefore, "no file of the upload left");
  assert.deepEqual(slots(dir), slotsBefore, "the record's slots as they were");
  assert.deepEqual(a.attached.map((x) => x.location), ["app/good"], "nothing attached for app/bad");
  await assert.rejects(a.pool.chunkUpload(b.upload, 0, 0, new Uint8Array(1)), UploadLostError, "the upload is gone");
  // Ended before a part is whole.
  const c = await a.pool.beginUpload("app/short", shas(m), lengths(m), null);
  await a.pool.chunkUpload(c.upload, 0, 0, m.proverKey.slice(0, 1000));
  await assert.rejects(a.pool.endUpload(c.upload), /ended before its prover key was whole \(1000 of \d+ bytes\)/);
  assert.deepEqual(pooled(dir), filesBefore);
  assert.deepEqual(slots(dir), slotsBefore);
  // Pieces out of order, or past the part's length, abort the upload.
  const d = await a.pool.beginUpload("app/order", shas(m), lengths(m), null);
  await assert.rejects(a.pool.chunkUpload(d.upload, 0, 10, m.proverKey.slice(10, 20)), /expected at offset 0, not 10/);
  await assert.rejects(a.pool.endUpload(d.upload), UploadLostError);
  const e = await a.pool.beginUpload("app/long", shas(m), lengths(m), null);
  await assert.rejects(a.pool.chunkUpload(e.upload, 1, 0, new Uint8Array(m.verifierKey.length + 1)), /runs past/);
  assert.deepEqual(pooled(dir), filesBefore);
});

test("an upload lost to a restarted worker: its next step says to begin again, and the next worker's sweep removes what it wrote; begun again by its owner it supersedes", async (t) => {
  const dir = tmp(t);
  const m = material(14);
  const a = worker(dir);
  const b = await a.pool.beginUpload("app/heavy", shas(m), lengths(m), null);
  await a.pool.chunkUpload(b.upload, 0, 0, m.proverKey.slice(0, 65536));
  assert.equal(pooled(dir).length, 3, "its three files, the prover key's partly written");
  // A fresh worker over the same pool (the old one terminated).
  const fresh = worker(dir);
  await assert.rejects(fresh.pool.chunkUpload(b.upload, 0, 65536, m.proverKey.slice(65536, 131072)), (e) => e instanceof UploadLostError && e.name === "PnpUploadLostError" && /begin it again/.test(e.message));
  await assert.rejects(fresh.pool.endUpload(b.upload), UploadLostError);
  assert.equal((await fresh.pool.sweep()).length, 3);
  assert.deepEqual(pooled(dir), [], "the upload's files swept");
  // In one worker, a second begin of the same location by the same owner supersedes its first (a host that started again).
  const c1 = await fresh.pool.beginUpload("app/heavy", shas(m), lengths(m), null, "host-1");
  await fresh.pool.chunkUpload(c1.upload, 0, 0, m.proverKey.slice(0, 65536));
  const c2 = await fresh.pool.beginUpload("app/heavy", shas(m), lengths(m), null, "host-1");
  await assert.rejects(fresh.pool.chunkUpload(c1.upload, 0, 65536, m.proverKey.slice(65536, 131072)), UploadLostError);
  assert.deepEqual(c2.want, [true, true, true], "begun afresh: what the superseded one wrote is gone");
  await send(fresh.pool, c2.upload, c2.want, m);
  assert.equal((await fresh.pool.endUpload(c2.upload)).staged.state, "written");
  // Aborted: what it wrote goes, the pool's own files stay.
  const n = material(16, 9);
  const d = await fresh.pool.beginUpload("app/other", shas(n), lengths(n), null);
  await fresh.pool.chunkUpload(d.upload, 0, 0, n.proverKey.slice(0, 1000));
  assert.equal(await fresh.pool.abortUpload(d.upload), true);
  assert.equal(await fresh.pool.abortUpload(d.upload), false);
  assert.equal(pooled(dir).filter((f) => !f.endsWith(".index.bin")).length, 3, "app/heavy's three parts, nothing of app/other");
});

// Two requesters of the same key at once (two tabs, a prepareKeys beside a call, two locations of one key):
// they share one upload, each sends its pieces (those written already passed over), and both succeed.
const pieceSteps = (b, m, piece = 64 << 10) => {
  const out = [];
  for (const [i, part] of PARTS.entries()) if (b.want[i]) for (let at = 0; at < m[part].length; at += piece) out.push([i, at, m[part].slice(at, Math.min(m[part].length, at + piece))]);
  return out;
};

test("two requesters upload the same key at once: both succeed, sharing one write (each begins again once on a lost upload, as the chrome client does)", async (t) => {
  const dir = tmp(t);
  const m = material(14, 5, 1 << 20);
  const a = worker(dir);
  const client = async (name, location) => {
    for (let attempt = 0; ; attempt++) {
      const b = await a.pool.beginUpload(location, shas(m), lengths(m), 14);
      if (b.present) return `${name}: present`;
      try {
        for (const [i, at, bytes] of pieceSteps(b, m)) {
          await a.pool.chunkUpload(b.upload, i, at, bytes);
          await new Promise((r) => setTimeout(r, 1));
        }
        await a.pool.endUpload(b.upload);
        return `${name}: uploaded`;
      } catch (err) {
        if (attempt === 0 && err instanceof UploadLostError) continue;
        return `${name}: FAILED: ${err.name}: ${err.message}`;
      }
    }
  };
  const out = await Promise.all([client("A", "app/count"), new Promise((r) => setTimeout(r, 6)).then(() => client("B", "app/count"))]);
  assert.deepEqual(out.filter((x) => x.includes("FAILED")), [], out.join(" | "));
  assert.deepEqual(record(dir).locations["app/count"].sha, shas(m));
  assert.equal(pooled(dir).filter((f) => !f.endsWith(".index.bin")).length, 3, "one copy");
  assert.ok(a.lines.some((l) => /joined/.test(l)), "the second joined the first's upload");
});

test("two begins of one key at the same moment: the second joins the first's upload, and both end", async (t) => {
  const dir = tmp(t);
  const m = material(14, 6);
  const a = worker(dir);
  const [x, y] = await Promise.all([a.pool.beginUpload("app/x", shas(m), lengths(m), 14), a.pool.beginUpload("app/y", shas(m), lengths(m), 14)]);
  assert.equal(x.upload.split(".")[0], y.upload.split(".")[0], "one upload, two holds");
  await send(a.pool, x.upload, x.want, m);
  await send(a.pool, y.upload, y.want, m);
  assert.equal((await a.pool.endUpload(y.upload)).staged.state, "written");
  assert.equal((await a.pool.endUpload(x.upload)).staged.state, "present", "its location recorded over the files the other end wrote");
  assert.deepEqual(Object.keys(record(dir).locations).sort(), ["app/x", "app/y"]);
});

test("deterministic order: A begun and two pieces in, then B begins (the same location, or another of the same key); alternating, both end, nothing lost", async (t) => {
  for (const [what, la, lb] of [["same location", "app/count", "app/count"], ["two locations, one key", "app/a", "app/b"]]) {
    const dir = mkdtempSync(join(tmpdir(), "pnp-upload-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const m = material(14, 7, 1 << 20);
    const a = worker(dir);
    const result = { A: null, B: null };
    const st = { A: { b: null, q: [] }, B: { b: null, q: [] } };
    const begin = async (who, loc) => { st[who].b = await a.pool.beginUpload(loc, shas(m), lengths(m), 14); st[who].q = pieceSteps(st[who].b, m); };
    await begin("A", la);
    for (let i = 0; i < 2; i++) { const [p, at, bytes] = st.A.q.shift(); await a.pool.chunkUpload(st.A.b.upload, p, at, bytes); }
    await begin("B", lb);
    assert.equal(st.B.b.present, null, `${what}: B joins the upload in flight`);
    const step = async (who) => {
      const s = st[who];
      if (result[who]) return;
      try {
        if (s.q.length) { const [p, at, bytes] = s.q.shift(); await a.pool.chunkUpload(s.b.upload, p, at, bytes); }
        else { await a.pool.endUpload(s.b.upload); result[who] = "uploaded"; }
      } catch (err) {
        result[who] = `FAILED: ${err.name}: ${err.message}`;
      }
    };
    for (let n = 0; n < 200 && !(result.A && result.B); n++) { await step("A"); await step("B"); }
    assert.deepEqual(result, { A: "uploaded", B: "uploaded" }, what);
    for (const loc of new Set([la, lb])) assert.deepEqual(record(dir).locations[loc].sha, shas(m), `${what}: ${loc} recorded`);
    assert.equal(pooled(dir).filter((f) => !f.endsWith(".index.bin")).length, 3, `${what}: one copy`);
  }
});

test("a requester sending other bytes into a shared upload fails it for every requester as lost; their retries go one at a time, and the honest one's writes alone", async (t) => {
  const dir = tmp(t);
  const m = material(14, 21, 1 << 20);
  const a = worker(dir);
  const A = await a.pool.beginUpload("app/x", shas(m), lengths(m), 14, "A");
  const qa = pieceSteps(A, m);
  for (let i = 0; i < 4; i++) { const [p, at, bytes] = qa.shift(); await a.pool.chunkUpload(A.upload, p, at, bytes); }
  const B = await a.pool.beginUpload("app/x", shas(m), lengths(m), 14, "B");
  const bad = { ...m, proverKey: m.proverKey.slice() };
  bad.proverKey[600_000] ^= 0xff;
  // B runs ahead with its own copy (one byte wrong) and writes the rest; A's remaining pieces are passed over.
  for (const [p, at, bytes] of pieceSteps(B, bad)) await a.pool.chunkUpload(B.upload, p, at, bytes);
  for (const [p, at, bytes] of qa) await a.pool.chunkUpload(A.upload, p, at, bytes);
  await assert.rejects(a.pool.endUpload(A.upload), (e) => e instanceof UploadLostError && /digest mismatch in an upload shared/.test(e.message) && /begin it again/.test(e.message));
  await assert.rejects(a.pool.endUpload(B.upload), UploadLostError, "the other requester's hold went with it");
  assert.equal(record(dir)?.locations?.["app/x"], undefined, "nothing recorded");
  // Both begin again: the first writes alone, the second is told to wait rather than joined.
  const A2 = await a.pool.beginUpload("app/x", shas(m), lengths(m), 14, "A");
  assert.deepEqual(A2.want, [true, true, true], "a fresh upload");
  await assert.rejects(a.pool.beginUpload("app/x", shas(m), lengths(m), 14, "B"), (e) => e instanceof UploadBusyError && e.name === "PnpUploadBusyError" && /one at a time/.test(e.message));
  await send(a.pool, A2.upload, A2.want, m);
  assert.equal((await a.pool.endUpload(A2.upload)).staged.state, "written");
  const B2 = await a.pool.beginUpload("app/x", shas(m), lengths(m), 14, "B");
  assert.ok(B2.present, "the honest bytes recorded: the other requester sends nothing");
});

test("a key sharing a part with a key being uploaded waits only while that part is unwritten: busy then, and once it is written whole it wants only its own part", async (t) => {
  const dir = tmp(t);
  const m1 = material(14, 31);
  const m2 = { ...m1, proverKey: proverKey(14, 200_000, 32) };
  const a = worker(dir);
  const b1 = await a.pool.beginUpload("app/one", shas(m1), lengths(m1), 14);
  await a.pool.chunkUpload(b1.upload, 1, 0, m1.verifierKey.slice(0, 100));
  await assert.rejects(a.pool.beginUpload("app/two", shas(m2), lengths(m2), 14), (e) => e instanceof UploadBusyError && /being written by another key's upload/.test(e.message));
  // The shared parts written whole, the first key's own prover key not yet: the second begins, wanting its prover key alone.
  await a.pool.chunkUpload(b1.upload, 1, 0, m1.verifierKey);
  await a.pool.chunkUpload(b1.upload, 2, 0, m1.irSource);
  const b2 = await a.pool.beginUpload("app/two", shas(m2), lengths(m2), 14);
  assert.deepEqual(b2.want, [true, false, false]);
  await send(a.pool, b2.upload, b2.want, m2);
  assert.equal((await a.pool.endUpload(b2.upload)).staged.state, "written");
  await send(a.pool, b1.upload, [true, false, false], m1);
  assert.equal((await a.pool.endUpload(b1.upload)).staged.state, "written");
  assert.deepEqual(Object.keys(record(dir).locations).sort(), ["app/one", "app/two"]);
  // A shared part written whole with other bytes: busy until that upload ends (and fails), never taken as these bytes.
  const m3 = material(14, 41);
  const m4 = { ...m3, proverKey: proverKey(14, 200_000, 42) };
  const b3 = await a.pool.beginUpload("app/three", shas(m3), lengths(m3), 14);
  const wrong = m3.verifierKey.slice();
  wrong[7] ^= 1;
  await a.pool.chunkUpload(b3.upload, 1, 0, wrong);
  await assert.rejects(a.pool.beginUpload("app/four", shas(m4), lengths(m4), 14), (e) => e instanceof UploadBusyError && /has not ended/.test(e.message));
  await a.pool.abortUpload(b3.upload);
  const b4 = await a.pool.beginUpload("app/four", shas(m4), lengths(m4), 14);
  assert.deepEqual(b4.want, [true, true, true]);
});

test("a begin naming a pooled part's SHA-256 at another length is a mismatch: refused, and the pooled file is not touched", async (t) => {
  const dir = tmp(t);
  const m = material(14, 11);
  const a = worker(dir);
  const b = await a.pool.beginUpload("app/one", shas(m), lengths(m), 14);
  await send(a.pool, b.upload, b.want, m);
  await a.pool.endUpload(b.upload);
  const before = Object.fromEntries(pooled(dir).map((f) => [f, readFileSync(join(dir, f))]));
  // The same verifier key's digest, a length one byte longer (a new prover key, so the pool does not hold the key whole).
  const other = { ...m, proverKey: proverKey(14, 200_000, 12) };
  const lies = lengths(other);
  lies[1] += 1;
  await assert.rejects(a.pool.beginUpload("app/two", shas(other), lies, 14), (e) => /digest mismatch/.test(e.message) && /verifier key/.test(e.message) && /nothing written/.test(e.message));
  for (const [f, bytes] of Object.entries(before)) assert.deepEqual(readFileSync(join(dir, f)), bytes, `${f} untouched`);
  assert.deepEqual(pooled(dir), Object.keys(before), "no file created");
});

test("an upload whose requester goes quiet is let go after the idle time, and what it alone wrote is swept", async (t) => {
  const dir = tmp(t);
  const m = material(14, 13);
  let next = 1000;
  const lines = [];
  const pool = new SuppliedPool({ store: openStore([], { dir }), nextId: () => next++, attach: () => {}, inCallBytes: () => 0, log: (l) => lines.push(l), uploadIdleMs: 50 });
  const b = await pool.beginUpload("app/quiet", shas(m), lengths(m), 14);
  await pool.chunkUpload(b.upload, 0, 0, m.proverKey.slice(0, 65536));
  assert.equal(pooled(dir).length, 3);
  // Time the worker spent on another job (a proof its next step waited behind) is not idle time.
  await new Promise((r) => setTimeout(r, 80));
  pool.uploadsWaited(80);
  await pool.chunkUpload(b.upload, 0, 65536, m.proverKey.slice(65536, 65536 * 2));
  await new Promise((r) => setTimeout(r, 80));
  // Its next step finds it let go, and the sweep removes its files.
  await assert.rejects(pool.chunkUpload(b.upload, 0, 65536 * 2, m.proverKey.slice(65536 * 2, 65536 * 3)), UploadLostError);
  await pool.sweep();
  assert.deepEqual(pooled(dir), [], "what the quiet upload wrote is gone");
  assert.ok(lines.some((l) => /let go: no piece for/.test(l)), lines.join("\n"));
});

test("the origin's storage refusing a piece: room made once from the least recently used pooled key, else PnpStorageFullError with nothing of the upload kept", async (t) => {
  const dir = tmp(t);
  const old = material(14, 1, 400_000);
  const size = (m) => m.proverKey.length + m.verifierKey.length + m.irSource.length;
  const quotaBytes = size(old) + 300_000;
  const a = worker(dir, { quotaBytes });
  const b0 = await a.pool.beginUpload("app/old", shas(old), lengths(old), null);
  await send(a.pool, b0.upload, b0.want, old);
  await a.pool.endUpload(b0.upload);
  // A fresh worker, which does not hold app/old attached: the next key does not fit beside it.
  const b = worker(dir, { quotaBytes });
  const m = material(14, 2, 350_000);
  const up = await b.pool.beginUpload("app/new", shas(m), lengths(m), null);
  await send(b.pool, up.upload, up.want, m);
  await b.pool.endUpload(up.upload);
  assert.deepEqual(b.pool.takeEvicted().map((x) => x.location), ["app/old"], "the least recently used key let go for room");
  assert.equal(record(dir).locations["app/old"], undefined);
  // A key larger than the whole quota: no room to make; nothing of it kept.
  const c = worker(dir, { quotaBytes });
  const huge = material(14, 3, 2 * quotaBytes);
  const filesBefore = pooled(dir);
  const up2 = await c.pool.beginUpload("app/huge", shas(huge), lengths(huge), null);
  await assert.rejects(send(c.pool, up2.upload, up2.want, huge), (e) => e instanceof StorageFullError && e.name === "PnpStorageFullError" && /nothing of it kept/.test(e.message));
  assert.deepEqual(pooled(dir), filesBefore);
  assert.ok(record(dir).locations["app/new"], "the key that fits stays");
});

// ---------------------------------------------------------------------------
// The Prover: uploadKey, and keys named by reference in a call.
// ---------------------------------------------------------------------------
const root = process.env.PNP_ROOT ?? fileURLToPath(new URL("../../../", import.meta.url));
const wasm = process.env.PNP_WASM ?? join(root, "web/out/pnp_wasm_stand.wasm");
const cache = process.env.PNP_LEDGER9_ARTEFACTS ?? process.env.MIDNIGHT_PP ?? join(process.env.XDG_CACHE_HOME ?? join(homedir(), ".cache"), "midnight/zk-params");
// The ledger 9 fixtures are Midnight-derived: the fixture cache's (ci/fetch-fixtures.sh).
const fixtures = fixtureDir("ledger9");
const missing = [wasm, join(cache, "dust/10/spend.prover"), join(cache, "bls_midnight_2p11")].filter((p) => !existsSync(p));
const noFixture = missingFixture("ledger9", "contract-call.unproven", "keys/count.prover", "keys/count.verifier", "keys/count.bzkir");
const stand = !missing.length && !noFixture && WebAssembly.Module.exports(new WebAssembly.Module(readFileSync(wasm))).some((e) => e.name === "pnpw_prove_tx_seeded");
const skip = missing.length ? `missing: ${missing.join(", ")}` : noFixture ? noFixture : !stand ? "build the stand module (./scripts/build-wasm.sh stand)" : false;

async function proverSetup(t) {
  const { Prover } = await import("@cardananium/prover-web");
  const { deployedSet, manifestFor } = await import("@cardananium/prover-core");
  const { nodeWorkerFactory } = await import("./node-worker.mjs");
  const { fixtureServer } = await import("./fixture-server.mjs");
  const server = await fixtureServer(cache);
  const provers = [];
  const dirs = [];
  const make = async (dir, unstable = {}) => {
    const p = await Prover.create({
      network: "ledger-9", source: server.base, paths: [...deployedSet(manifestFor("ledger-9")), "bls_midnight_2p11"],
      assets: { wasm: pathToFileURL(wasm) }, gpu: false, threads: 1, ledger: false, totalBytes: 512 * 1048576, unstable,
      store: { kind: "module", url: new URL("./file-store.mjs", import.meta.url).href, args: { dir } }, worker: nodeWorkerFactory(),
    });
    provers.push(p);
    return p;
  };
  const dir = () => {
    const d = mkdtempSync(join(tmpdir(), "pnp-upload-prover-"));
    dirs.push(d);
    return d;
  };
  t.after(() => {
    for (const p of provers) p.close();
    server.close();
    for (const d of dirs) rmSync(d, { recursive: true, force: true });
  });
  return { make, dir };
}

const read = (ext) => new Uint8Array(readFileSync(join(fixtures, `keys/count.${ext}`)));
const count = () => ({ proverKey: read("prover"), verifierKey: read("verifier"), irSource: read("bzkir") });

test("Prover.uploadKey: the key in pieces, then named by reference — the frame's bytes, nothing resent, present when begun again, prepareKeys by reference, a fresh worker finds it", { skip, timeout: 300_000 }, async (t) => {
  const { PnpKeysWantedError } = await import("@cardananium/prover-web");
  const { make, dir } = await proverSetup(t);
  const tx = new Uint8Array(readFileSync(join(fixtures, "contract-call.unproven")));
  const framed = (await (await make(dir(), { suppliedKeyBlobMinBytes: Infinity })).proveTransaction(tx, { keys: { count: count() }, unstable: { seed: 42 } })).bytes;
  const d = dir();
  const p = await make(d);
  const m = count();
  const ref = { sha256: shas(m), bytes: lengths(m) };
  // Named before it is uploaded: the typed rejection, nothing started, the prover usable.
  await assert.rejects(p.checkTransaction(tx, { keys: { count: ref } }), (e) => e instanceof PnpKeysWantedError && e.name === "PnpKeysWantedError" && e.locations.join() === "count" && /uploadKey/.test(e.message));
  const w = await p.uploadKey("count", ref);
  assert.ok(w, "not in the pool yet: an upload");
  assert.deepEqual(w.wants, PARTS);
  for (const part of PARTS) for (let at = 0; at < m[part].length; at += 300_000) await w.write(part, m[part].subarray(at, at + 300_000));
  assert.equal(w.written("proverKey"), m.proverKey.length);
  const named = await w.close();
  assert.deepEqual(named, { sha256: ref.sha256, bytes: ref.bytes, k: 11 });
  await assert.rejects(w.write("proverKey", new Uint8Array(1)), /closed/);
  const r = await p.proveTransaction(tx, { keys: { count: named }, unstable: { seed: 42 } });
  assert.deepEqual(r.bytes, framed, "the same bytes as the key in the call");
  assert.equal(r.suppliedKeys.count.state, "attached", "the upload attached it: nothing sent with the call");
  assert.equal(await p.uploadKey("count", ref), null, "present: nothing to write");
  const prepared = await p.prepareKeys({ count: ref });
  assert.deepEqual(prepared.failed, []);
  assert.equal(prepared.locations.count.k, 11);
  // A fresh worker over the same pool: the reference resolves from the pool's record.
  const q = await make(d);
  const again = await q.proveTransaction(tx, { keys: { count: { sha256: ref.sha256, bytes: ref.bytes } }, unstable: { seed: 42 } });
  assert.deepEqual(again.bytes, framed);
  assert.equal(again.suppliedKeys.count.state, "present");
  // Removed through the key manager: the reference is wanted again, by name.
  assert.equal(await q.keys.remove("supplied:count"), true);
  await assert.rejects(q.proveTransaction(tx, { keys: { count: ref } }), (e) => e instanceof PnpKeysWantedError && e.locations.join() === "count");
  // A digest mismatch through the page: the close rejects, the reference stays wanted.
  const bad = await q.uploadKey("count", ref);
  const flipped = m.proverKey.slice();
  flipped[12345] ^= 1;
  await bad.write("proverKey", flipped);
  await bad.write("verifierKey", m.verifierKey);
  await bad.write("irSource", m.irSource);
  await assert.rejects(bad.close(), /digest mismatch/);
  await assert.rejects(q.checkTransaction(tx, { keys: { count: ref } }), PnpKeysWantedError);
  // Begun again by the same prover without an owner (its own token): the earlier upload is superseded, never waited on.
  const first = await q.uploadKey("count", ref);
  await first.write("proverKey", m.proverKey.subarray(0, 1000));
  const second = await q.uploadKey("count", ref);
  assert.deepEqual(second.wants, PARTS, "a fresh upload, not a join of its own");
  await assert.rejects(first.write("proverKey", m.proverKey.subarray(1000, 2000)), (e) => e.name === "PnpUploadLostError");
  await second.abort();
  // Closed meanwhile: the upload is lost, by name.
  const lost = await q.uploadKey("count", ref);
  q.close();
  await assert.rejects(lost.write("proverKey", m.proverKey), (e) => e.name === "PnpUploadLostError" && /begin it again/.test(e.message));
  // A reference that is not one is refused by name before anything runs.
  await assert.rejects(p.checkTransaction(tx, { keys: { count: { sha256: ["x"], bytes: [1, 2, 3] } } }), TypeError);
});
