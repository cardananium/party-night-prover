// The split's reservation and its block on the real module:
// `budgetSplit` takes an accelerator's share off the total before dividing
// it and reports it, names the block it chose and the transform path that
// block count implies, leaves the wasm host's tier slack, and `autoBudget`
// carries the reservation through. On a module from before
// `pnpw_budget_split_reserving` the loader subtracts the share itself and
// the new fields read `null`. A copy of the index the instance cannot hold
// (`keyToRam`) is an error, not a trap.
import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { load, POOL, pagedMaxPages, autoBudget } from "../../../packages/core/src/pnp-loader.mjs";
import { fileStore } from "../../../packages/core/test/support/blob-store.mjs";

const bytes = readFileSync(process.env.PNP_WASM_MODULE ? new URL(`file://${process.env.PNP_WASM_MODULE}`) : new URL("../../../web/out/pnp_wasm_stand.wasm", import.meta.url));
const MiB = 1048576;
const goldens = readFileSync(new URL("../../../rust/crates/test/pnp-conformance/goldens/proofs.txt", import.meta.url), "utf8");
const golden = goldens.split("\n").find((l) => l.startsWith("24 7 ")).trim().split(/\s+/).at(-1);

test("autoBudget carries a reservation and refuses a bad one", () => {
  const plain = autoBudget({ maxPages: 20787, threads: 4 });
  assert.equal(plain.gpuReservedBytes, 0);
  const some = autoBudget({ maxPages: 20787, threads: 4, gpuReservedBytes: 96 * MiB });
  assert.equal(some.totalBytes, plain.totalBytes, "the total is the ceiling's; the split takes the share off");
  assert.equal(some.gpuReservedBytes, 96 * MiB);
  assert.throws(() => autoBudget({ maxPages: 20787, gpuReservedBytes: -1 }), RangeError);
  assert.throws(() => autoBudget({ maxPages: 20787, gpuReservedBytes: NaN }), RangeError);
});

test("budgetSplit takes the reservation off the total, names the block's path and leaves the tier slack", { timeout: 600000 }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-split-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const store = fileStore(dir);
  t.after(() => store.close());
  // The instance holds the total the auto proof below claims: the split
  // puts the key index in memory from that total (`keyToRam`).
  const pnp = await load(bytes, store, null, { maxPages: pagedMaxPages({ budgetBytes: 1024 * MiB }) });
  const k = pnp.goldenKeyWrite({ witnessBytes: 24, seed: 7, id: POOL.key });
  assert.equal(k, 13);
  const key = pnp.installKey({ keyId: POOL.key, indexId: POOL.keyIndex, block: 8192 });
  const reserving = typeof pnp.e.pnpw_budget_split_reserving === "function";
  t.diagnostic(`module ${reserving ? "has" : "lacks"} pnpw_budget_split_reserving`);

  const total = 1024 * MiB;
  const gpu = 256 * MiB;
  const plain = pnp.budgetSplit({ key: key.handle, totalBytes: total, threads: 1 });
  assert.equal(plain.gpuReserved, 0);
  assert.equal(plain.total, total);
  assert.equal(plain.blockRows, 8192, "one block at k=13");
  if (reserving) {
    assert.equal(plain.blocksPerColumn, 1);
    assert.equal(plain.transformPath, "InMemory");
    assert.ok(Number.isInteger(plain.ioVolumes) && plain.ioVolumes > 0, JSON.stringify(plain));
    assert.equal(plain.tierSlack, Math.ceil(plain.ramTier * 8 / 100), "8 % of the tier on a wasm host");
    assert.equal(plain.floor + plain.ramTier + plain.tierSlack + plain.spare, total, JSON.stringify(plain));
  } else {
    assert.equal(plain.blocksPerColumn, null);
    assert.equal(plain.transformPath, null);
    assert.equal(plain.ioVolumes, null);
    assert.equal(plain.tierSlack, 0);
  }

  // The reservation: the same split as of a total less the share, and the
  // share reported beside the total as given.
  const with_ = pnp.budgetSplit({ key: key.handle, totalBytes: total, threads: 1, gpuReservedBytes: gpu });
  const less = pnp.budgetSplit({ key: key.handle, totalBytes: total - gpu, threads: 1 });
  assert.equal(with_.gpuReserved, gpu);
  assert.equal(with_.total, total);
  assert.equal(less.total, total - gpu);
  for (const f of ["budget", "floor", "ramTier", "tierSlack", "spare", "blockRows", "route", "fits", "indexInRam"]) {
    assert.deepEqual(with_[f], less[f], `${f}: ${JSON.stringify(with_)} vs ${JSON.stringify(less)}`);
  }
  assert.equal(with_.gpuReserved + with_.floor + with_.ramTier + with_.tierSlack + with_.spare, total);
  // A share the total cannot hold: nothing fits, and the numbers say so.
  const none = pnp.budgetSplit({ key: key.handle, totalBytes: 64 * MiB, threads: 1, gpuReservedBytes: 64 * MiB });
  assert.equal(none.fits, false);
  assert.equal(none.budget, 0);
  assert.equal(none.ramTier, 0);
  assert.throws(() => pnp.budgetSplit({ key: key.handle, totalBytes: total, gpuReservedBytes: -1 }), RangeError);

  // The auto path passes it through and reports it in the result.
  const srs = pnp.openSrs({ id: POOL.key, offset: 12 });
  const r = pnp.provePaged({ key: key.handle, srs, scratchId: POOL.scratch, threads: 1, seed: 7, mode: "golden", totalBytes: total, gpuReservedBytes: gpu });
  assert.ok(r.budget, "the auto path returns its split");
  assert.equal(r.budget.gpuReserved, gpu);
  assert.equal(r.budget.auto.gpuReservedBytes, gpu);
  assert.equal(r.budget.auto.totalBytes, total);
  assert.equal(r.budget.total, total);
  assert.equal(r.budget.route, "in-core (tiered)");
  assert.equal(r.scratch.diskRead, 0);
  assert.equal(r.scratch.diskWritten, 0);
});

test("keyToRam on an instance that cannot hold the index throws by name, and the instance proves on", { timeout: 600000 }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-split-ram-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const store = fileStore(dir);
  t.after(() => store.close());
  // A ceiling below the k=13 class index alone (225 columns of 256 KiB).
  const pnp = await load(bytes, store, null, { maxPages: pagedMaxPages({ budgetBytes: 32 * MiB }) });
  pnp.journalAttachMemory();
  pnp.goldenKeyWrite({ witnessBytes: 24, seed: 7, id: POOL.key });
  const key = pnp.installKey({ keyId: POOL.key, indexId: POOL.keyIndex, block: 8192 });
  assert.ok(pnp.maxPages * 65536 < 225 * 8192 * 32, `${pnp.maxPages} pages`);
  assert.throws(() => pnp.keyToRam(key.handle), /keyToRam\(\d+\) failed with -\d+: pnp-store: \d+ bytes in memory/);
  assert.equal(pnp.keyInfo(key.handle).inRam, false);
  const srs = pnp.openSrs({ id: POOL.key, offset: 12 });
  const r = pnp.provePaged({ key: key.handle, srs, scratchId: POOL.scratch, budgetBytes: MiB, seed: 7, mode: "golden" });
  assert.equal(r.digest, golden, "the index on its blob, the same bytes");
});
