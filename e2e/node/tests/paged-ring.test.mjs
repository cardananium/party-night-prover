// The GPU ring is sized for the paged prover's MSM block:
// `pagedMsmBlockRows` is `Budget::msm_block_rows_for`
// transcribed, pinned here to the module's own `pnpw_budget_plan` over a
// grid of k and budgets, and `executionProfile({ msmBlockRows })` makes a
// ring a whole block with `maxBatch` jobs fits in — the shape the bridge
// sends and the loader's `gpuMsmImport` refuses when the ring is short.
//
// `PNP_WASM_MODULE` points at a module built from this tree; without it
// the shipped `web/out/pnp_wasm_stand.wasm` is used, and a module older than the
// `msm_ring_rows` field skips the equality (the transcription is still
// checked against the numbers pinned here).
import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { executionProfile, load, pagedMsmBlockRows } from "../../../packages/core/src/pnp-loader.mjs";
import { ringBytes, slots } from "../../../packages/core/src/pnp-ring.mjs";

const MiB = 1048576;
const MODULE = process.env.PNP_WASM_MODULE
  ? new URL(`file://${process.env.PNP_WASM_MODULE}`)
  : new URL("../../../web/out/pnp_wasm_stand.wasm", import.meta.url);

test("pagedMsmBlockRows is Budget::msm_block_rows_for, transcribed", () => {
  // The pinned sizes: 1 GiB keeps the 2^20 cap for K = 1, 4 and 9;
  // 96 MiB gives 2^18 for one column and 2^16 for nine.
  assert.equal(pagedMsmBlockRows({ k: 25, budgetBytes: 1024 * MiB }), 1 << 20);
  assert.equal(pagedMsmBlockRows({ k: 25, budgetBytes: 1024 * MiB, columns: 4 }), 1 << 20);
  assert.equal(pagedMsmBlockRows({ k: 25, budgetBytes: 1024 * MiB, columns: 9 }), 1 << 20);
  assert.equal(pagedMsmBlockRows({ k: 20, budgetBytes: 96 * MiB }), 1 << 18);
  assert.equal(pagedMsmBlockRows({ k: 20, budgetBytes: 96 * MiB, columns: 9 }), 1 << 16);
  // The block never exceeds the domain, nor the seam's cap.
  assert.equal(pagedMsmBlockRows({ k: 13, budgetBytes: 1024 * MiB }), 1 << 13);
  assert.equal(pagedMsmBlockRows({ k: 13, budgetBytes: 0 }), 1 << 13);
  assert.equal(pagedMsmBlockRows({ k: 25, budgetBytes: 0 }), 1 << 20);
  // 256 MiB: 0.4·256 MiB / 128 B = 819 200 rows → 2^19.
  assert.equal(pagedMsmBlockRows({ k: 22, budgetBytes: 256 * MiB }), 1 << 19);
  // A budget that holds no row still answers one row, as the store does.
  assert.equal(pagedMsmBlockRows({ k: 13, budgetBytes: 1 }), 1);
  assert.throws(() => pagedMsmBlockRows({ k: 0, budgetBytes: 1 }), /invalid k/);
  assert.throws(() => pagedMsmBlockRows({ k: 13, budgetBytes: -1 }), /invalid budgetBytes/);
});

test("the transcription equals the module's own budget plan over a grid", { timeout: 120000 }, async () => {
  const bytes = readFileSync(MODULE);
  const pnp = await load(bytes, null, null, {});
  const plan = pnp.budgetPlan({ k: 15, budgetBytes: 256 * MiB });
  if (plan.msmRingRows === undefined) {
    console.log(`skip: ${MODULE.pathname} predates msm_ring_rows; build the module from this tree and set PNP_WASM_MODULE`);
    return;
  }
  let checked = 0;
  for (let k = 10; k <= 25; k++) {
    for (const mib of [0, 1, 2, 5, 8, 16, 33, 64, 96, 128, 200, 256, 384, 512, 768, 1024, 1536, 2048, 4096]) {
      const budgetBytes = mib * MiB;
      const p = pnp.budgetPlan({ k, budgetBytes });
      assert.equal(pagedMsmBlockRows({ k, budgetBytes }), p.msmRingRows, `k=${k} budget=${mib} MiB`);
      assert.ok(p.msmRingRows <= p.msmBlockRows, `k=${k} budget=${mib} MiB: the ring block is at most the MSM block`);
      checked++;
    }
  }
  // Odd budgets, where the integer divisions must round the same way.
  for (const budgetBytes of [12345678, 99999999, 123456789, 987654321, 1073741823, 1073741825]) {
    const p = pnp.budgetPlan({ k: 20, budgetBytes });
    assert.equal(pagedMsmBlockRows({ k: 20, budgetBytes }), p.msmRingRows, `budget=${budgetBytes}`);
    checked++;
  }
  console.log(`pagedMsmBlockRows == pnpw_budget_plan.msm_ring_rows at ${checked} points`);
});

test("executionProfile sizes the ring for the paged block, and charges it", () => {
  const browser = { cross_origin_isolated: true, shared_array_buffer: true, worker_constructor: true, hardware_concurrency: 8 };
  // Untouched by default: the resident k=15 ring.
  const plain = executionProfile(browser);
  assert.equal(plain.maxN, 1 << 15);
  assert.equal(plain.msmBlockRows, 0);
  // A paged host at 256 MiB, k=22: the block is 2^19 and the ring holds it
  // with `maxBatch` jobs — exactly the request the bridge makes.
  const block = pagedMsmBlockRows({ k: 22, budgetBytes: 256 * MiB });
  const p = executionProfile(browser, { msmBlockRows: block, memoryBudgetBytes: 1024 * MiB });
  assert.equal(p.maxN, block);
  assert.equal(p.msmBlockRows, block);
  assert.equal(p.ringBytes, ringBytes(p.maxN, p.maxBatch));
  assert.ok(slots(block, p.maxBatch, true).words * 4 <= p.ringBytes, "a whole block with maxBatch jobs and inline bases fits the ring");
  assert.ok(slots(block, 1, true).words * 4 <= p.ringBytes, "a single-column block fits");
  assert.ok(p.maxPages * 65536 + p.reserveBytes + p.gpuMemoryBytes + p.baseCacheBytes + p.ringBytes + p.agentInputBytes <= p.memoryBudgetBytes);
  // A caller's larger explicit maxN still stands; a smaller one is raised.
  assert.equal(executionProfile(browser, { msmBlockRows: 1 << 16, maxN: 1 << 18 }).maxN, 1 << 18);
  assert.equal(executionProfile(browser, { msmBlockRows: 1 << 18, maxN: 1 << 16 }).maxN, 1 << 18);
  // The ring is charged: a 2^20 block at four jobs does not fit beside the
  // default 512 MiB budget, and the profile says so rather than shipping a
  // ring the prover cannot live beside.
  assert.throws(() => executionProfile(browser, { msmBlockRows: 1 << 20, maxBatch: 4 }), /insufficient/);
  assert.equal(executionProfile(browser, { msmBlockRows: 1 << 20, maxBatch: 4, memoryBudgetBytes: 2048 * MiB }).maxN, 1 << 20);
  assert.throws(() => executionProfile(browser, { msmBlockRows: 0 }), /invalid/);
});
