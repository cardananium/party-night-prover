// The Node half of the store contract: reads land in linear
// memory, writes are positional whatever was written before, an existing file
// is opened without truncation, a stream lands on disk without ever being an
// ArrayBuffer, and the ceiling formula is one function.
import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtempSync, rmSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileStore } from "./support/blob-store.mjs";
import { pagedMaxPages, PAGED_OVERHEADS, streamToBlob, POOL } from "@cardananium/prover-core";

const PAGE = 65536;

test("readInto/writeFrom move bytes between a file and a wasm memory view, positionally", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-blob-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const store = fileStore(dir);
  t.after(() => store.close());
  for (const shared of [false, true]) {
    const mem = new WebAssembly.Memory({ initial: 2, maximum: 2, shared });
    const view = new Uint8Array(mem.buffer, 1000, 300);
    view.fill(0xab);
    // The `a+` bug: a write at 100 then a write at 0 must land at 0, not at
    // the end. The earlier shim opened files append-only and every
    // positional write went to the end of the file.
    assert.equal(store.writeFrom(5, 100, view.subarray(0, 300)), 300);
    view.fill(0xcd);
    assert.equal(store.writeFrom(5, 0, view.subarray(0, 50)), 50);
    assert.equal(store.size(5), 400);
    const back = new Uint8Array(mem.buffer, 5000, 400);
    assert.equal(store.readInto(5, 0, back), 400);
    assert.ok(back.subarray(0, 50).every((b) => b === 0xcd));
    assert.ok(back.subarray(50, 100).every((b) => b === 0));
    assert.ok(back.subarray(100).every((b) => b === 0xab));
    // A read past the end is short, not an error — the module maps a short
    // read to `UnexpectedEof` itself.
    assert.equal(store.readInto(5, 390, new Uint8Array(mem.buffer, 9000, 100)), 10);
    store.truncate(5, 0);
    assert.equal(store.size(5), 0);
  }
});

test("an existing file is opened r+ (kept), a new one w+ (empty)", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-blob-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, "blob-3.bin"), Buffer.from("a native key file"));
  const store = fileStore(dir, { paths: { 6: join(dir, "index", "index-k15.bin") } });
  t.after(() => store.close());
  assert.equal(store.size(3), 17);
  const v = new Uint8Array(17);
  assert.equal(store.readInto(3, 0, v), 17);
  assert.equal(Buffer.from(v).toString(), "a native key file");
  assert.equal(store.size(6), 0);
  store.writeFrom(6, 0, new Uint8Array([1, 2, 3]));
  assert.equal(readFileSync(join(dir, "index", "index-k15.bin")).length, 3);
  assert.equal(store.path(6), join(dir, "index", "index-k15.bin"));
});

test("streamToBlob lands a ReadableStream on disk chunk by chunk", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-blob-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const store = fileStore(dir);
  t.after(() => store.close());
  const chunks = [new Uint8Array(70000).fill(1), new Uint8Array(3).fill(2), new Uint8Array(0), new Uint8Array(65536).fill(3)];
  const stream = new ReadableStream({
    start(c) { for (const ch of chunks) c.enqueue(ch); c.close(); },
  });
  const seen = [];
  const n = await streamToBlob(stream, store, POOL.srs, { onProgress: (o) => seen.push(o) });
  assert.equal(n, 70000 + 3 + 65536);
  assert.deepEqual(seen, [70000, 70003, 70003, 135539]);
  const back = new Uint8Array(n);
  assert.equal(store.readInto(POOL.srs, 0, back), n);
  assert.equal(back[0], 1); assert.equal(back[70001], 2); assert.equal(back[n - 1], 3);
  // A Blob source too, and truncation of what was there.
  const m = await streamToBlob(new Blob([new Uint8Array(10).fill(9)]), store, POOL.srs);
  assert.equal(m, 10);
  assert.equal(store.size(POOL.srs), 10);
});

test("pagedMaxPages is one formula: static + fixed + threads·stack + budget·(1+slack)", () => {
  const o = PAGED_OVERHEADS;
  const budget = 256 * 1048576;
  const want = Math.ceil((o.staticBytes + o.fixedBytes + budget * (1 + o.slack)) / PAGE);
  assert.equal(pagedMaxPages({ budgetBytes: budget }), want);
  assert.equal(pagedMaxPages({ budgetBytes: budget, threads: 4 }), Math.ceil((o.staticBytes + o.fixedBytes + 3 * o.threadBytes + budget * (1 + o.slack)) / PAGE));
  assert.equal(pagedMaxPages({ budgetBytes: 0 }), Math.ceil((o.staticBytes + o.fixedBytes) / PAGE));
  assert.equal(pagedMaxPages({ budgetBytes: 2 ** 40 }), 65536);
  assert.equal(pagedMaxPages({ budgetBytes: budget, overheads: { slack: 0 } }), Math.ceil((o.staticBytes + o.fixedBytes + budget) / PAGE));
  assert.throws(() => pagedMaxPages({ budgetBytes: -1 }), RangeError);
});
