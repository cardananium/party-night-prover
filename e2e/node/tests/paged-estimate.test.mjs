// The estimate with a band through the loader: `Pnp.estimate` and `budgetPlan({key})` on the real
// module — the split's numbers equal `budgetSplit`'s (the same head, two
// shapes), the wall sits inside `wallMsLo..wallMsHi`, the band is the wasm
// class's, and the GPU backend says its ratio is assumed. Skips, saying so,
// on a module built before `pnpw_estimate`.
import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { load, POOL, pagedMaxPages } from "../../../packages/core/src/pnp-loader.mjs";
import { fileStore } from "../../../packages/core/test/support/blob-store.mjs";

const bytes = readFileSync(process.env.PNP_WASM_MODULE ? new URL(`file://${process.env.PNP_WASM_MODULE}`) : new URL("../../../web/out/pnp_wasm_stand.wasm", import.meta.url));

test("estimate: the split's numbers, the wall inside its band, the GPU backend's assumed ratio", { timeout: 600000 }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-estimate-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const store = fileStore(dir);
  t.after(() => store.close());
  const pnp = await load(bytes, store, null, { maxPages: pagedMaxPages({ budgetBytes: 256 * 1048576 }) });
  pnp.journalAttachMemory();
  const k = pnp.goldenKeyWrite({ witnessBytes: 24, seed: 7, id: POOL.key });
  assert.equal(k, 13);
  const key = pnp.installKey({ keyId: POOL.key, indexId: POOL.keyIndex, block: 8192 });
  t.after(() => pnp.keyRelease(key.handle));
  if (typeof pnp.e.pnpw_estimate !== "function") {
    assert.equal(pnp.estimate({ key: key.handle, totalBytes: 1 << 30 }), null, "no export: null, not a throw");
    assert.equal(pnp.budgetPlan({ k, budgetBytes: 1 << 20, key: key.handle }).estimate, null);
    t.skip("the module predates pnpw_estimate (rebuild with scripts/build-wasm.sh stand)");
    return;
  }

  const total = 256 * 1048576;
  const split = pnp.budgetSplit({ key: key.handle, totalBytes: total, threads: 1 });
  const e = pnp.estimate({ key: key.handle, totalBytes: total, threads: 1 });
  // The same head through two shapes: the split's body, floor, tier and
  // block are the estimate's.
  assert.equal(e.budgetBytes, split.budget);
  assert.equal(e.floorBytes, split.floor);
  assert.equal(e.tierBytes, split.ramTier);
  assert.equal(e.blockRows, split.blockRows);
  assert.equal(e.blockRows, 8192, "block n at k=13 on 256 MiB");
  assert.equal(e.route, "in-core", "the tier holds the whole scratch");
  assert.equal(e.diskIoBytes, 0);
  assert.equal(e.sealed, true);
  assert.equal(e.sealedMs, 0, "no byte on the sealed OPFS scratch, no cipher cost");
  assert.equal(e.host, "wasm");
  assert.equal(e.backend, "cpu");
  assert.equal(e.regime, "fitted");
  assert.equal(e.fits, true);
  assert.ok(e.volumes > 0 && e.ioBytes > 0);
  assert.ok(e.wallMs > 0 && e.wallMsLo < e.wallMs && e.wallMs < e.wallMsHi, `${e.wallMsLo} < ${e.wallMs} < ${e.wallMsHi}`);
  assert.ok(Math.abs(e.wallMsLo - e.wallMs * e.bandLo) < 1 && Math.abs(e.wallMsHi - e.wallMs * e.bandHi) < 1);
  assert.equal(e.bandAssumed, false);
  assert.ok(e.bandLo <= 0.85 && e.bandHi >= 1.01, `the wasm CPU band: [${e.bandLo}, ${e.bandHi}]`);
  assert.ok(Array.isArray(e.unmeasured) && e.unmeasured.includes("io_bandwidth_bytes_per_s"), "the OPFS rate is an assumption");
  assert.ok(typeof e.bandSetBy === "string" && /^lo: .+; hi: .+/.test(e.bandSetBy), `the band names the rows that set each side: ${e.bandSetBy}`);
  assert.equal(typeof e.forecast, "object");

  // The GPU backend: the CPU wall times the native Metal ratio, the wasm band,
  // and the ratio named as assumed.
  const g = pnp.estimate({ key: key.handle, totalBytes: total, threads: 1, gpu: true });
  assert.equal(g.backend, "gpu");
  assert.ok(Math.abs(g.wallMs / e.wallMs - 0.82) < 1e-3, `${g.wallMs} / ${e.wallMs}`);
  assert.equal(g.bandAssumed, true);
  assert.ok(g.unmeasured.some((u) => u.startsWith("gpu_ratio")));

  // budgetPlan carries the estimate beside the block sizes when given a key.
  const plan = pnp.budgetPlan({ k, budgetBytes: total, threads: 1, key: key.handle });
  assert.equal(plan.blockRows, 8192);
  assert.deepEqual(plan.estimate, e);
  assert.equal(pnp.budgetPlan({ k, budgetBytes: total }).estimate, null, "no key, no estimate");

  // A total the floor does not fit: route "neither", fits false, still an
  // answer rather than a throw.
  const tiny = pnp.estimate({ key: key.handle, totalBytes: 1 << 20, threads: 1 });
  assert.equal(tiny.fits, false);
  assert.equal(tiny.route, "neither");
  // Bad arguments are the loader's errors.
  assert.throws(() => pnp.estimate({ key: key.handle, totalBytes: -1 }), RangeError);
  assert.throws(() => pnp.estimate({ key: 9999, totalBytes: total }), /-9/);
});
