// What a transaction's supplied keys ask of the page: the circuit's size from
// a prover key's first bytes (`proverKeyK`), and the GPU ring a circuit's
// paged block needs (`ringProfileFor`, `ringHolds`) — the ring a k=20
// contract call was measured on (2^20 rows: 160 MiB of ring and 160 MiB of
// the agent's copy at a 1 GiB memory budget) and the create's for the deployed
// keys (2^15, unchanged).
import assert from "node:assert/strict";
import { test } from "node:test";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import { executionProfile, pagedMaxPages, pagedMsmBlockRows } from "@cardananium/prover-core";
import { proverKeyK, compactLength, suppliedSizes, ringFor, ringHolds } from "@cardananium/prover-web/unstable";
import { fixtureDir } from "../../core/test/support/fixtures.mjs";

const ROOT = process.env.PNP_ROOT ?? fileURLToPath(new URL("../../../", import.meta.url));
const MiB = 1048576;
const enc = new TextEncoder();

/** `midnight:prover-key[v7](<ir>):` + the SCALE compact length + `body`. */
function key(ir, body) {
  const tag = enc.encode(`midnight:prover-key[v7](${ir}):`);
  const n = body.length;
  const len = n < 64 ? [n << 2] : n < 1 << 14 ? [((n << 2) | 1) & 255, (n << 2 | 1) >> 8] : [((n << 2) | 2) & 255, ((n << 2) >>> 8) & 255, ((n << 2) >>> 16) & 255, ((n << 2) >>> 24) & 255];
  const out = new Uint8Array(tag.length + len.length + body.length);
  out.set(tag);
  out.set(len, tag.length);
  out.set(body, tag.length + len.length);
  return out;
}

test("proverKeyK: a ZKIR 3 key is raw and begins with k; a ZKIR 2 key is gzip, [8][k] on the retained line and [k] on the current one", async () => {
  // The ledger 9 fixture's key, when the fixture cache has it (ci/fetch-fixtures.sh).
  const count = join(fixtureDir("ledger9"), "keys/count.prover");
  if (existsSync(count)) assert.equal(await proverKeyK(new Uint8Array(readFileSync(count))), 11, "the ledger-9 fixture's ZKIR 3 contract key is k=11");
  // The k=20 contract call's key as its first bytes stand: 906 792 026 bytes of body, k=20 first.
  const heavy = key("ir-source[v3-generic]", Uint8Array.from([20, 0xee, 0x06, 0x32, 0x00, ...enc.encode("midnight:ir-source[v3-generic]:")]));
  assert.equal(await proverKeyK(heavy), 20);
  const big = new Uint8Array(70000);
  big[0] = 25;
  assert.equal(await proverKeyK(key("ir-source[v3-generic]", big)), 25, "a four-byte compact length");
  assert.equal(await proverKeyK(key("ir-source[v2]", gzipSync(Uint8Array.from([8, 17, 1, 2, 3])))), 17, "the retained line: [max_bit_len 8][k]");
  assert.equal(await proverKeyK(key("ir-source[v2-generic]", gzipSync(Uint8Array.from([18, 9, 9, 9])))), 18, "the current ZKIR 2 line: [k]");
  // The deployed keys, where the cache has them.
  const dust = join(process.env.MIDNIGHT_PP ?? join(homedir(), ".cache", "midnight", "zk-params"), "dust/10/spend.prover");
  if (existsSync(dust)) assert.equal(await proverKeyK(new Uint8Array(readFileSync(dust))), 13);
  // Not a prover key: no size, never a guess.
  assert.equal(await proverKeyK(enc.encode("midnight:verifier-key[v7]:0123456789abcdef")), null);
  assert.equal(await proverKeyK(new Uint8Array(4)), null);
  assert.equal(await proverKeyK(key("ir-source[v2]", Uint8Array.from([1, 2, 3, 4]))), null, "a ZKIR 2 key that is not gzip");
  const sizes = await suppliedSizes({ a: { proverKey: heavy, verifierKey: new Uint8Array(1), irSource: new Uint8Array(1) }, b: { proverKey: new Uint8Array(8), verifierKey: new Uint8Array(1), irSource: new Uint8Array(1) } });
  assert.deepEqual(sizes, { ks: { a: 20, b: null }, kMax: 20 });
  assert.deepEqual(await suppliedSizes(undefined), { ks: {}, kMax: null });
});

/** A key's first bytes whose compact length is `len` (the SCALE form chosen as the encoder would), then `k`. */
function keyOfLength(len, k) {
  const tag = enc.encode("midnight:prover-key[v7](ir-source[v3-generic]):");
  let c;
  if (len < 1 << 30) c = [(len * 4 + 2) % 256, Math.floor(len * 4 / 256) % 256, Math.floor(len * 4 / 65536) % 256, Math.floor(len * 4 / 16777216) % 256];
  else {
    const bytes = [];
    for (let v = len; v > 0; v = Math.floor(v / 256)) bytes.push(v % 256);
    while (bytes.length < 4) bytes.push(0);
    c = [3 | ((bytes.length - 4) << 2), ...bytes];
  }
  const out = new Uint8Array(tag.length + c.length + 8);
  out.set(tag);
  out.set(c, tag.length);
  out[tag.length + c.length] = k;
  return out;
}

test("compactLength reads the SCALE big-integer form, and proverKeyK the size of a key of 1 GiB and up (k >= 21)", async () => {
  assert.deepEqual(compactLength(Uint8Array.from([3, 0x00, 0xd2, 0x49, 0x6b]), 0), [1_800_000_000, 5], "1.8e9: [3][four bytes]");
  assert.deepEqual(compactLength(Uint8Array.from([3, 0x00, 0x28, 0x6b, 0xee]), 0), [4_000_000_000, 5], "4e9 still fits four bytes");
  assert.deepEqual(compactLength(Uint8Array.from([7, 0x00, 0xf2, 0x05, 0x2a, 0x01]), 0), [5_000_000_000, 6], "5e9: [3 | 1 << 2][five bytes]");
  assert.equal(compactLength(Uint8Array.from([3, 0, 0]), 0), null, "cut short");
  assert.deepEqual(compactLength(Uint8Array.from([(900_000_000 * 4 + 2) & 255, ((900_000_000 * 4) >>> 8) & 255, ((900_000_000 * 4) >>> 16) & 255, ((900_000_000 * 4) >>> 24) & 255]), 0), [900_000_000, 4]);
  assert.equal(await proverKeyK(keyOfLength(906_792_026, 20)), 20, "the k=20 contract's 0.9 GB body: four-byte form");
  assert.equal(await proverKeyK(keyOfLength(1_800_000_000, 21)), 21, "a 1.8 GB body: the big-integer form");
  assert.equal(await proverKeyK(keyOfLength(4_000_000_000, 22)), 22, "a 4 GB body");
  assert.equal(await proverKeyK(keyOfLength(5_000_000_000, 23)), 23, "past 2^32");
  // The module's range, 3..25: nothing else is a size.
  assert.equal(await proverKeyK(keyOfLength(1000, 2)), null);
  assert.equal(await proverKeyK(keyOfLength(1000, 26)), null);
  assert.equal(await proverKeyK(keyOfLength(1000, 3)), 3);
  assert.equal(await proverKeyK(keyOfLength(1000, 25)), 25);
  const MiB = 1048576;
  assert.ok(!ringHolds(1 << 15, 21, 1024 * MiB), "the create's ring does not hold a k=21 block: it must be read to grow");
});

const browser = { context: "test", cross_origin_isolated: true, shared_array_buffer: true, worker_constructor: true, hardware_concurrency: 16, device_memory_gib: 8, webgpu_adapter: true, webgpu_limits: null, webgpu_adapter_note: null };
const GiB = 1024 * MiB;
/** The module's ceiling at a memory budget, as Prover.create computes it (12 threads on 16 cores). */
const maxMemory = (memoryBudget) => pagedMaxPages({ budgetBytes: memoryBudget, threads: executionProfile(browser, {}).threads }) * 65536;

test("ringFor: the k=20 block at a 1 GiB memory budget is 2^20 rows on an 8 GiB device; the budget grows by the ring, the copy and the GPU budget, the prover's share does not", () => {
  const base = executionProfile(browser, {});
  assert.equal(base.maxN, 1 << 15, "the create's ring: the deployed keys' 2^15");
  for (const k of [7, 13, 14, 15]) {
    assert.deepEqual(ringFor(browser, {}, k, GiB, maxMemory(GiB)), { profile: null, reason: null, footprintBytes: null }, `k=${k}: the create's ring holds its block`);
    assert.ok(ringHolds(base.maxN, k, GiB));
  }
  const c = ringFor(browser, {}, 20, GiB, maxMemory(GiB));
  const p = c.profile;
  assert.equal(c.reason, null);
  assert.equal(pagedMsmBlockRows({ k: 20, budgetBytes: GiB }), 1 << 20);
  assert.equal(p.maxN, 1 << 20);
  assert.equal(Math.round(p.ringBytes / MiB), 160);
  assert.equal(p.agentInputBytes, 160 * MiB);
  assert.equal(p.gpuMemoryBytes, 256 * MiB, "the agent's GPU budget holds one block, 256 B a point");
  assert.equal(p.maxPages, base.maxPages, "the prover's own share is what it was");
  assert.equal(p.memoryBudgetBytes - base.memoryBudgetBytes, (p.ringBytes + p.agentInputBytes) - (base.ringBytes + base.agentInputBytes) + (p.gpuMemoryBytes - base.gpuMemoryBytes));
  assert.equal(c.footprintBytes, maxMemory(GiB) + p.ringBytes + p.agentInputBytes + p.gpuMemoryBytes + p.baseCacheBytes);
  assert.ok(c.footprintBytes <= 2 * GiB, `within an 8 GiB device's share: ${c.footprintBytes / MiB} MiB`);
  assert.ok(!ringHolds(base.maxN, 20, GiB));
  assert.ok(ringHolds(p.maxN, 20, GiB));
  assert.equal(ringFor(browser, {}, 16, GiB, maxMemory(GiB)).profile.maxN, 1 << 16);
  assert.equal(ringFor(browser, {}, 22, GiB, maxMemory(GiB)).profile.maxN, 1 << 20, "the MSM block stops at 2^20");
  assert.equal(ringFor(browser, {}, 20, 128 * MiB, maxMemory(128 * MiB)).profile.maxN, 1 << 18, "a small memory budget has smaller blocks, and a smaller ring");
  const sustained = ringFor(browser, { mode: "sustained" }, 20, GiB, maxMemory(GiB)).profile;
  assert.equal(sustained.maxBatch, 1);
  assert.ok(sustained.ringBytes < p.ringBytes);
});

test("ringFor: the device's share bounds the whole (4 GiB at 768 MiB is refused), a browser that does not say its memory gets 2^19 rows at most, a pinned budget is a bound and a pinned GPU budget is kept", () => {
  // The 4 GiB tier: a 768 MiB memory budget, a tab's share of 1 GiB; +576 MiB beside a ~1 GiB ceiling does not fit.
  const four = ringFor(browser, {}, 20, 768 * MiB, maxMemory(768 * MiB), 4);
  assert.equal(four.profile, null);
  assert.match(four.reason, /past a tab's share of the device's 4 GiB/);
  const unknown = ringFor({ ...browser, device_memory_gib: null }, {}, 20, GiB, maxMemory(GiB));
  assert.equal(unknown.profile, null);
  assert.match(unknown.reason, /does not say the device's memory.*no ring above 524288 rows without a pinned profile.memoryBudgetBytes/);
  // At 2^19 rows (a 319 MiB memory budget) it is the canary's to say: no share to check against.
  const unknown19 = ringFor({ ...browser, device_memory_gib: null }, {}, 20, 319 * MiB, maxMemory(319 * MiB));
  assert.equal(unknown19.profile.maxN, 1 << 19);
  assert.equal(unknown19.reason, null);
  // A pinned budget is the whole: the module's ceiling, the reserve, the ring, the copy, the GPU budget, the base cache.
  for (const pinned of [1280, 1536]) {
    const r = ringFor(browser, { memoryBudgetBytes: pinned * MiB }, 20, GiB, maxMemory(GiB));
    assert.equal(r.profile, null, `pinned ${pinned} MiB`);
    assert.match(r.reason, /pinned memory budget/);
  }
  const fits = ringFor(browser, { memoryBudgetBytes: 2048 * MiB }, 20, GiB, maxMemory(GiB));
  assert.equal(fits.profile.maxN, 1 << 20);
  assert.equal(fits.profile.memoryBudgetBytes, 2048 * MiB, "never grown");
  assert.ok(fits.footprintBytes <= 2048 * MiB, `${fits.footprintBytes / MiB} MiB`);
  // The same with the browser silent about its memory: the pinned budget answers.
  assert.equal(ringFor({ ...browser, device_memory_gib: null }, { memoryBudgetBytes: 2048 * MiB }, 20, GiB, maxMemory(GiB)).profile.maxN, 1 << 20);
  const small = ringFor(browser, { gpuMemoryBytes: 96 * MiB }, 20, GiB, maxMemory(GiB));
  assert.equal(small.profile, null, "a pinned GPU budget smaller than the block gets no ring for it");
  assert.match(small.reason, /pinned GPU budget \(96 MiB\) does not hold a block of 1048576 rows/);
  const gpuPinned = ringFor(browser, { gpuMemoryBytes: 300 * MiB }, 20, GiB, maxMemory(GiB));
  assert.equal(gpuPinned.profile.gpuMemoryBytes, 300 * MiB, "a pinned GPU budget is never raised or lowered");
});

test("ringLadder: the plan the circuit needs at the create's memory budget, for k ≤ 19 the range a search below it keeps the block in, for k ≥ 20 half the block at the largest memory budget whose block it is and nothing between; none where the create's ring holds it", async () => {
  const { ringLadder, rungAt, memoryBudgetGrid } = await import("../dist/supplied.js");
  const none = ringLadder(browser, {}, 15, GiB, Math.ceil(maxMemory(GiB) / 65536), 12, false);
  assert.deepEqual(none, { holds: true, rungs: [], search: null, fallback: null });
  const l = ringLadder(browser, {}, 20, GiB, Math.ceil(maxMemory(GiB) / 65536), 12, false);
  assert.equal(l.holds, false);
  assert.deepEqual(l.rungs.map((r) => [r.step, r.profile.maxN, r.totalBytes / MiB]), [[0, 1 << 20, 1024], [2, 1 << 19, 319]]);
  assert.equal(l.fallback, l.rungs[1]);
  assert.equal(l.search, null, "k ≥ 20: no 2^20 plan on less memory — half the block at once after the full plan");
  assert.ok(l.rungs[1].maxPages < l.rungs[0].maxPages && l.rungs[1].footprintBytes < l.rungs[0].footprintBytes);
  for (const k of [21, 22, 25]) assert.equal(ringLadder(browser, {}, k, GiB, Math.ceil(maxMemory(GiB) / 65536), 12, false).search, null, `k=${k}`);
  for (const k of [16, 18, 19]) assert.ok(ringLadder(browser, {}, k, GiB, Math.ceil(maxMemory(GiB) / 65536), 12, false).search, `k=${k} keeps its block on less`);
  const k17 = ringLadder(browser, {}, 17, GiB, Math.ceil(maxMemory(GiB) / 65536), 12, false);
  assert.equal(k17.rungs[0].profile.maxN, 1 << 17, "exactly the block k=17 needs");
  assert.equal(k17.rungs[0].totalBytes, GiB);
  assert.equal(k17.rungs.length, 1, "k ≤ 19: no half block");
  assert.equal(k17.fallback, null);
  assert.equal(k17.search.lowBytes, 40 * MiB, "the least memory budget whose block is 2^17 rows");
  assert.equal(pagedMsmBlockRows({ k: 17, budgetBytes: 40 * MiB }), 1 << 17);
  assert.ok(pagedMsmBlockRows({ k: 17, budgetBytes: 39 * MiB }) < 1 << 17);
  // The search's grid: halving from the plan refused, then the least.
  assert.deepEqual(memoryBudgetGrid(GiB, 40 * MiB).map((b) => b / MiB), [512, 256, 128, 64, 40]);
  assert.deepEqual(memoryBudgetGrid(GiB, 320 * MiB).map((b) => b / MiB), [512, 320]);
  assert.deepEqual(memoryBudgetGrid(600 * MiB, 40 * MiB).map((b) => b / MiB), [300, 150, 75, 40]);
  assert.deepEqual(memoryBudgetGrid(80 * MiB, 80 * MiB), []);
  // Each plan of the grid keeps the block, its ceiling smaller with its memory budget; a pinned ceiling is never raised.
  let last = Infinity;
  for (const b of memoryBudgetGrid(GiB, 40 * MiB)) {
    const r = rungAt(browser, {}, 17, b, 12, null, 1);
    assert.equal(r.profile.maxN, 1 << 17);
    assert.ok(r.footprintBytes < last);
    last = r.footprintBytes;
  }
  assert.ok(rungAt(browser, {}, 20, 512 * MiB, 12, 8000, 1).maxPages <= 8000);
  const pinned = ringLadder(browser, {}, 20, GiB, 8000, 12, true);
  assert.ok(pinned.fallback.maxPages <= 8000);
});
