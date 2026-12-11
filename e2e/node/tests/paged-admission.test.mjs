// The paged admission through the real wasm ABI: the loader's
// `pagedResources` / `admitPaged` glue hands the module the budget, the
// scratch directory, the advisory free space and whether the key index is
// installed, and the module routes zswap/spend (k=15) to the paged prover at a
// 64 MiB budget and to the resident one at 1 GiB.
//
// What is gated here is the glue and the route, not the model: the model is
// gated in Rust (`pnp-admit/tests/calibration.rs`) against the measured
// peaks. `PNP_WASM_MODULE` points the test at a module built elsewhere
// (`web/out/pnp_wasm.wasm` by default).
import assert from "node:assert/strict";
import { test } from "node:test";
import { existsSync, readFileSync } from "node:fs";
import { open } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { load, pagedResources } from "../../../packages/core/src/pnp-loader.mjs";

const MODULE = process.env.PNP_WASM_MODULE
  ? new URL(`file://${process.env.PNP_WASM_MODULE}`)
  : new URL("../../../web/out/pnp_wasm.wasm", import.meta.url);

const cacheDir = () =>
  process.env.MIDNIGHT_PP ??
  (process.env.XDG_CACHE_HOME
    ? join(process.env.XDG_CACHE_HOME, "midnight", "zk-params")
    : join(homedir(), ".cache", "midnight", "zk-params"));

const KEY = join(cacheDir(), "zswap", "9", "spend.prover");
const why = !existsSync(MODULE)
  ? "build with scripts/build-wasm.sh host"
  : !existsSync(KEY)
    ? "run ./ci/fetch-artefacts.sh"
    : false;

async function ranges(path, headBytes) {
  const fh = await open(path, "r");
  try {
    const len = (await fh.stat()).size;
    const head = Buffer.alloc(Math.min(headBytes, len));
    await fh.read(head, 0, head.length, 0);
    const tail = Buffer.alloc(4);
    await fh.read(tail, 0, 4, len - 4);
    return { head: new Uint8Array(head), fileLen: len, gzipIsize: tail.readUInt32LE(0) };
  } finally {
    await fh.close();
  }
}

// A dedicated worker with OPFS: the one browser context where the paged
// body has a store. The field names are `pnp_caps::BrowserCaps`'s own.
const facts = (memory) => ({
  available_memory: memory,
  process_cap: 4 * 1024 * 1024 * 1024,
  logical_cpus: 4,
  performance_cpus: 4,
  scratch_dir: "/opfs",
  browser: {
    context: "dedicated-worker",
    cross_origin_isolated: true,
    shared_array_buffer: true,
    worker_constructor: true,
    hardware_concurrency: 4,
    device_memory_gib: 8.0,
    spill: "opfs-sync",
    can_reinstantiate: true,
  },
});

const MiB = 1 << 20;
const GiB = 1 << 30;

test("pagedResources carries the budget, the scratch dir, the advisory free space and the index flag", async () => {
  const r = await pagedResources({
    budgetBytes: 64 * MiB,
    scratchDir: "opfs:/pnp-scratch",
    haveKeyIndex: true,
    haveProvingKey: true,
    haveSrsK: 15,
    estimate: async () => ({ quota: 10 * GiB, usage: 1 * GiB }),
  });
  assert.deepEqual(r, {
    memory_bytes: 64 * MiB,
    scratch_dir: "opfs:/pnp-scratch",
    have_key_index: true,
    have_proving_key: true,
    have_srs_k: 15,
    storage_free_bytes: 9 * GiB,
    // The tiered store is every host's default; `tieredStore: false` asks for
    // the body's budget alone.
    tiered_store: true,
  });
  assert.equal((await pagedResources({ budgetBytes: 64 * MiB, tieredStore: false, estimate: undefined })).tiered_store, false);
  // No estimate API: no figure, rather than a wrong one.
  const none = await pagedResources({ budgetBytes: 64 * MiB, estimate: undefined });
  assert.equal(none.storage_free_bytes, undefined);
  assert.equal(none.scratch_dir, "opfs:/pnp");
  // A throwing estimate is the same as an absent one.
  const thrown = await pagedResources({ budgetBytes: 64 * MiB, estimate: async () => { throw new Error("no"); } });
  assert.equal(thrown.storage_free_bytes, undefined);
  await assert.rejects(() => pagedResources({ budgetBytes: 0 }), RangeError);
});

// The pre-tiered reading (`tieredStore: false`): the stated budget is the
// paged prover's alone, the resident prover is the in-core route.
test("zswap/spend is routed to the paged prover at 64 MiB and to the resident one at 1 GiB", { skip: why }, async () => {
  const pnp = await load(readFileSync(MODULE));
  const r = await ranges(KEY, pnp.admitHeadBytes());
  const descriptor = pnp.describeKey(r.head, r.fileLen, r.gzipIsize);
  assert.equal(descriptor.circuit, "midnight/zswap/spend");
  assert.equal(descriptor.shape?.advice, 9, "the head carries the shape");

  const estimate = async () => ({ quota: 10 * GiB, usage: 0 });
  const paged = await pnp.admitPaged({
    descriptor,
    facts: facts(64 * MiB),
    budgetBytes: 64 * MiB,
    tieredStore: false,
    scratchDir: "opfs:/pnp-scratch",
    haveProvingKey: true,
    haveSrsK: 15,
    estimate,
  });
  assert.equal(paged.error, undefined, JSON.stringify(paged));
  assert.equal(paged.route, "paged", paged.verdict);
  assert.ok(paged.plan.shortfall_bytes > 0, "the resident prover does not fit 64 MiB at k=15");
  assert.ok(paged.paged.fits, JSON.stringify(paged.paged.floor));
  assert.equal(paged.paged.budget_bytes, 64 * MiB, "the paged floor is derived from the stated budget itself");
  assert.ok(paged.paged.floor.total <= paged.paged.budget_bytes, `${paged.paged.floor.total} <= ${paged.paged.budget_bytes}`);
  assert.equal(paged.paged.host, "wasm", "the browser's constants");
  assert.match(paged.verdict, /^needs paging: ~\d+ MiB resident at \d+-row blocks \/ \d+ threads, [\d.]+ GiB scratch on opfs:\/pnp-scratch \(10\.0 GiB free\)/);
  assert.deepEqual(paged.missing, [], "scratch and index fit the 10 GiB the estimate reported");
  // The floor is the largest phase plus the fixed term, and every phase is there.
  const f = paged.paged.floor;
  const phases = [f.advice_pages, f.advice_commit, f.lookup_permute, f.products, f.lookup_products, f.vanishing, f.numerator, f.quotient, f.evaluations, f.multi_open];
  assert.equal(f.working_set, Math.max(...phases));
  assert.equal(f.total, f.working_set + f.fixed);
  console.log(`64 MiB: ${paged.verdict} [${f.largest_phase}]`);

  // Short of disk: the item is storage, in bytes, and the route stays paged.
  const tight = await pnp.admitPaged({
    descriptor,
    facts: facts(64 * MiB),
    budgetBytes: 64 * MiB,
    tieredStore: false,
    haveProvingKey: true,
    haveSrsK: 15,
    estimate: async () => ({ quota: 100 * MiB, usage: 0 }),
  });
  assert.equal(tight.route, "paged");
  const storage = tight.missing.find((m) => m.missing === "storage");
  assert.ok(storage, JSON.stringify(tight.missing));
  assert.equal(storage.have_bytes, 100 * MiB);
  assert.equal(storage.need_bytes, tight.paged.disk.scratch_bytes + tight.paged.disk.key_index_bytes);
  // With the index installed only the scratch is counted.
  const installed = await pnp.admitPaged({
    descriptor,
    facts: facts(64 * MiB),
    budgetBytes: 64 * MiB,
    tieredStore: false,
    haveProvingKey: true,
    haveSrsK: 15,
    haveKeyIndex: true,
    estimate: async () => ({ quota: 100 * MiB, usage: 0 }),
  });
  assert.equal(installed.missing.find((m) => m.missing === "storage")?.need_bytes, installed.paged.disk.scratch_bytes);

  // At 1 GiB the resident prover fits and is what runs.
  const inCore = await pnp.admitPaged({
    descriptor,
    facts: facts(1 * GiB),
    budgetBytes: 1 * GiB,
    tieredStore: false,
    haveProvingKey: true,
    haveSrsK: 15,
    estimate,
  });
  assert.equal(inCore.route, "in-core", inCore.verdict);
  assert.equal(inCore.plan.shortfall_bytes, 0);
  assert.match(inCore.verdict, /^fits in core/);
  // The paged model is still reported beside it, for a reader.
  assert.ok(inCore.paged && inCore.paged.fits);
  console.log(`1 GiB: ${inCore.verdict}`);
});

// The tiered default: the budget is the whole
// memory budget, the module splits it as the hosts do, and "in core" is the
// paged prover with the RAM tier holding every scratch column.
test("on the tiered default zswap/spend is in core (tiered) at 1 GiB and paged with a tier at 64 MiB", { skip: why }, async () => {
  const pnp = await load(readFileSync(MODULE));
  const r = await ranges(KEY, pnp.admitHeadBytes());
  const descriptor = pnp.describeKey(r.head, r.fileLen, r.gzipIsize);
  const estimate = async () => ({ quota: 10 * GiB, usage: 0 });
  const big = await pnp.admitPaged({ descriptor, facts: facts(1 * GiB), budgetBytes: 1 * GiB, scratchDir: "opfs:/pnp-scratch", haveProvingKey: true, haveSrsK: 15, estimate });
  assert.equal(big.error, undefined, JSON.stringify(big));
  assert.equal(big.route, "in-core", big.verdict);
  assert.ok(big.tier, "the split is reported");
  assert.equal(big.tier.total_bytes, 1 * GiB);
  assert.ok(big.tier.ram_tier_bytes >= big.tier.scratch_estimate_bytes, JSON.stringify(big.tier));
  assert.equal(big.tier.scratch_on_disk_bytes, 0);
  assert.equal(big.tier.disk_io_bytes, 0);
  assert.ok(big.tier.index_in_ram, "the spare holds the 94 MiB index at 1 GiB");
  assert.equal(big.paged.budget_bytes, big.tier.budget_bytes, "the paged floor is at the body's half of the split");
  assert.match(big.verdict, /^in core \(tiered\): ~\d+ MiB resident at \d+-row blocks \/ \d+ threads, \d+ MiB of scratch in a RAM tier of \d+ MiB, the key index \(\d+ MiB\) in memory, no disk I\/O/);
  assert.deepEqual(big.missing, []);
  console.log(`tiered 1 GiB: ${big.verdict}`);
  const small = await pnp.admitPaged({ descriptor, facts: facts(64 * MiB), budgetBytes: 64 * MiB, scratchDir: "opfs:/pnp-scratch", haveProvingKey: true, haveSrsK: 15, estimate });
  assert.equal(small.route, "paged", small.verdict);
  assert.ok(small.tier.ram_tier_bytes < small.tier.scratch_estimate_bytes, JSON.stringify(small.tier));
  assert.ok(small.tier.disk_io_bytes > 0);
  assert.match(small.verdict, /^needs paging: ~\d+ MiB resident at \d+-row blocks \/ \d+ threads, a RAM tier of \d+ MiB under [\d.]+ GiB of scratch, [\d.]+ GiB to opfs:\/pnp-scratch \(the scratch past the tier and the key index; 10\.0 GiB free\), ~[\d.]+ GiB of disk I\/O/);
  console.log(`tiered 64 MiB: ${small.verdict}`);
});
