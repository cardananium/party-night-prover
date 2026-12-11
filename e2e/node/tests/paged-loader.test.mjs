// The loader's paged API on the real module: a key file
// into an index, the SRS opened where it lies, a proof under a budget, the
// stats, the reopen, and the errors — a stale handle refused, a module with
// no store answering with the rule rather than a trap.
import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { load, POOL, pagedMaxPages } from "../../../packages/core/src/pnp-loader.mjs";
import { fileStore } from "../../../packages/core/test/support/blob-store.mjs";

const bytes = readFileSync(process.env.PNP_WASM_MODULE ? new URL(`file://${process.env.PNP_WASM_MODULE}`) : new URL("../../../web/out/pnp_wasm_stand.wasm", import.meta.url));
const goldens = readFileSync(new URL("../../../rust/crates/test/pnp-conformance/goldens/proofs.txt", import.meta.url), "utf8");
const golden = goldens.split("\n").find((l) => l.startsWith("24 7 ")).trim().split(/\s+/).at(-1);

test("installKey / openSrs / provePaged reproduce the golden, reopen, and report the store", { timeout: 600000 }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-paged-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const store = fileStore(dir);
  t.after(() => store.close());
  const budgetBytes = 1048576;
  const pnp = await load(bytes, store, null, { maxPages: pagedMaxPages({ budgetBytes: 64 * 1048576 }) });
  assert.equal(pnp.abi, 7);
  pnp.journalAttachMemory();

  const k = pnp.goldenKeyWrite({ witnessBytes: 24, seed: 7, id: POOL.key });
  assert.equal(k, 13);
  const plan = pnp.budgetPlan({ k, budgetBytes });
  assert.equal(plan.n, 8192);
  assert.equal(plan.blockRows, 4096, "80·B ≤ 0.5 MiB → 2^12 rows");
  const key = pnp.installKey({ keyId: POOL.key, indexId: POOL.keyIndex, block: plan.blockRows });
  assert.equal(key.reopened, false);
  assert.equal(key.k, 13);
  assert.equal(key.bytes, 24);
  // The install's default at k ≤ 15 (`Forms::default_for`): the class
  // index, both forms of the 41 key columns and their 4 class forms — less
  // the Lagrange form of the 21 fixed columns nothing reads in that form
  // (`pnp_keygen::lagrange_readers`: only gates name them).
  assert.equal(key.forms, "classes");
  assert.equal(key.columns, 41 * (2 + 4) - 21);
  assert.equal(key.digest.length, 64);
  const index = pnp.storeStats(key.store);
  assert.equal(index.columns, 225);
  assert.equal(index.bytes, 225 * 8192 * 32, "225 columns of 2^13 rows, 32 bytes each, exactly");
  assert.ok(store.size(POOL.keyIndex) >= 65536 + index.bytes, "the header region precedes the store's bytes");

  const srs = pnp.openSrs({ id: POOL.key, offset: 12 });
  assert.deepEqual(pnp.srsInfo(srs), { k: 13, paged: true, bytesRead: 0 });
  const r = pnp.provePaged({ key: key.handle, srs, scratchId: POOL.scratch, budgetBytes, seed: 7, mode: "golden" });
  assert.equal(r.digest, golden, "the paged path reproduces proofs.txt at a 1 MiB budget");
  assert.ok(r.scratch.highWater > 0 && r.scratch.ioRead > 0 && r.scratch.ioWritten > 0, JSON.stringify(r.scratch));
  assert.equal(r.scratch.bytes, 0, "every scratch column is released after the proof");
  assert.ok(r.srs.bytesRead > 0);
  assert.equal(pnp.journal().records, 2, "the paged proof is journalled: an attempt and an outcome");

  // A witness of the caller's, with fresh randomness: a proof, not the golden.
  const other = pnp.provePaged({ key: key.handle, srs, scratchId: POOL.scratch, budgetBytes, witness: new Uint8Array(24).fill(3), randomness: new Uint8Array(32).fill(1) });
  assert.notEqual(other.digest, golden);
  assert.throws(() => pnp.provePaged({ key: key.handle, srs, scratchId: POOL.scratch, witness: new Uint8Array(23), randomness: new Uint8Array(32) }), /32 \+ 24 input bytes/);

  // Reopen without an install: the same digest, the same ids, no columns written.
  pnp.keyRelease(key.handle);
  assert.throws(() => pnp.keyInfo(key.handle), /-9/);
  const again = pnp.installKey({ keyId: POOL.key, indexId: POOL.keyIndex });
  assert.equal(again.reopened, true);
  assert.equal(again.digest, key.digest);
  assert.equal(pnp.storeStats(again.store).ioWritten, 0);
  const r2 = pnp.provePaged({ key: again.handle, srs, scratchId: POOL.scratch, budgetBytes: 0, seed: 7, mode: "golden" });
  assert.equal(r2.digest, golden, "unbounded budget: block = n, same bytes");
  pnp.keyRelease(again.handle);
  pnp.srsRelease(srs);
  assert.throws(() => pnp.srsInfo(srs), /-9/);

  // A wrong offset is not an SRS.
  assert.throws(() => pnp.openSrs({ id: POOL.key, offset: 0 }), /openSrs.*paged SRS/);

  // The streamed forms: the same key file as a Blob into other ids, the SRS
  // cut out of it as a published file, and the same bytes proved again.
  const file = readFileSync(store.path(POOL.key));
  const fromBlob = await pnp.installKeyFrom({ blob: new Blob([file]), keyId: 7, indexId: 8, block: 2048 });
  assert.equal(fromBlob.reopened, false);
  assert.equal(fromBlob.digest, key.digest, "same bytes, same digest, a second index");
  const srsBytes = file.subarray(12, 12 + 192 * 8192 + 388);
  const srs2 = await pnp.openSrsFrom({ blob: new Blob([srsBytes]), id: POOL.srs });
  assert.deepEqual(pnp.srsInfo(srs2), { k: 13, paged: true, bytesRead: 0 });
  const r3 = pnp.provePaged({ key: fromBlob.handle, srs: srs2, scratchId: POOL.scratch, budgetBytes, seed: 7, mode: "golden" });
  assert.equal(r3.digest, golden);
  // Over HTTP too: a fetch that hands back the file as a stream.
  const fetchImpl = async () => new Response(new Blob([srsBytes]).stream(), { status: 200 });
  const srs3 = await pnp.openSrsFrom({ url: "http://example.invalid/bls_midnight_2p13", id: 9, fetchImpl });
  assert.equal(pnp.srsInfo(srs3).k, 13);
  await assert.rejects(pnp.openSrsFrom({ url: "http://example.invalid/x", id: 9, fetchImpl: async () => new Response(null, { status: 404 }) }), /answered 404/);
  pnp.keyRelease(fromBlob.handle);
  pnp.srsRelease(srs2);
  pnp.srsRelease(srs3);
});

test("a module loaded without a store answers the rule, not a trap", async () => {
  const pnp = await load(bytes, null);
  assert.throws(() => pnp.storeOpen(5), /blob I\/O off the entering instance/);
  assert.match(pnp.pagedError(), /blob 5/);
  assert.throws(() => pnp.installKey({ keyId: 2, indexId: 3 }), /entering instance/);
  assert.throws(() => pnp.openSrs({ id: 4 }), /entering instance/);
  assert.throws(() => pnp.storeStats(99), /-9/);
});

test("a store that throws is reported through storeError, and a short key file is refused", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-paged-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const inner = fileStore(dir);
  t.after(() => inner.close());
  const store = { ...inner, readInto(id, off, view) { if (id === 9) throw new Error("boom"); return inner.readInto(id, off, view); } };
  const pnp = await load(bytes, store);
  assert.throws(() => pnp.openSrs({ id: 9 }), /host store error -2.*boom/s);
  assert.equal(pnp.storeError().message, "boom");
  assert.equal(pnp.storeErrorBlob(), 9, "the blob the store's exception was about");
  inner.writeFrom(2, 0, new Uint8Array(12));
  assert.throws(() => pnp.installKey({ keyId: 2, indexId: 3 }), /not a key file/);
});
