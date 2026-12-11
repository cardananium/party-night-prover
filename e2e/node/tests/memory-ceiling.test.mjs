import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { load, capOwnedMemory } from '../../../packages/core/src/pnp-loader.mjs';
const bytes = readFileSync(new URL('../../../web/out/pnp_wasm.wasm', import.meta.url));

test('real single-thread module cannot grow beyond caller ceiling', async () => {
  const p = await load(bytes, null, null, {maxPages: 256});
  const current = p.mem.buffer.byteLength / 65536;
  p.mem.grow(256 - current);
  assert.equal(p.mem.buffer.byteLength, 256 * 65536);
  assert.throws(() => p.mem.grow(1), RangeError);
  await assert.rejects(load(bytes, null, null, {maxPages: 1}), /module minimum/);
  await assert.rejects(load(bytes, null, null, {maxPages: 1.5}), /maxPages/);
});

test('existing tighter ceiling is preserved and Buffer offsets are respected', async () => {
  const bounded = capOwnedMemory(bytes, 256);
  const padded = new Uint8Array(bounded.length + 10);
  padded.set(bounded, 5);
  const p = await load(padded.subarray(5, padded.length - 5), null, null, {maxPages: 512});
  p.mem.grow(256 - p.mem.buffer.byteLength / 65536);
  assert.throws(() => p.mem.grow(1), RangeError);
});

const THREADED = new URL('../../../web/out/pnp_wasm_threads.wasm', import.meta.url);
// The threads module needs a nightly's build-std (scripts/build-wasm.sh threads); a job that builds only
// the single-thread modules skips this test by name.
test('external shared memory must declare a maximum within the job cap', {
  skip: !existsSync(THREADED) && 'web/out/pnp_wasm_threads.wasm is not built (scripts/build-wasm.sh threads)',
}, async () => {
  const threaded = readFileSync(THREADED);
  const oversized = new WebAssembly.Memory({initial:256, maximum:512, shared:true});
  await assert.rejects(load(threaded, null, null, {memory:oversized, maxPages:256}), WebAssembly.LinkError);
  const bounded = new WebAssembly.Memory({initial:256, maximum:256, shared:true});
  const p = await load(threaded, null, null, {memory:bounded, maxPages:256});
  assert.equal(p.mem, bounded);
  assert.throws(() => bounded.grow(1), RangeError);
});
