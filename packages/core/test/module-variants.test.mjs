// The loader picks the module by what the engine validates and the host
// serves: the `_simd` build where WebAssembly SIMD is, the plain one
// elsewhere or when the bundle has no SIMD build.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, existsSync } from "node:fs";
import { load, wasmSimd, wasmThreads, moduleVariants, pickModule } from "../src/pnp-loader.mjs";

test("this Node validates SIMD and has shared memory", () => {
  assert.equal(wasmSimd(), true);
  assert.equal(wasmThreads(), true);
});

test("variants, best first, the plain module last", () => {
  assert.deepEqual(moduleVariants({ threads: 1 }), ["pnp_wasm_simd.wasm", "pnp_wasm.wasm"]);
  assert.deepEqual(moduleVariants({ threads: 8 }), ["pnp_wasm_threads_simd.wasm", "pnp_wasm_threads.wasm"]);
  assert.deepEqual(moduleVariants({ threads: 8, simd: false }), ["pnp_wasm_threads.wasm"]);
  assert.deepEqual(moduleVariants({ threads: 1, simd: false }), ["pnp_wasm.wasm"]);
});

test("pickModule takes the SIMD build when it is served", async () => {
  const asked = [];
  const fetchImpl = async (url, init) => (asked.push([url, init.method]), { ok: true });
  const m = await pickModule("../out/", { threads: 8, fetchImpl });
  assert.deepEqual(m, { url: "../out/pnp_wasm_threads_simd.wasm", name: "pnp_wasm_threads_simd.wasm", simd: true, threads: true });
  assert.deepEqual(asked, [["../out/pnp_wasm_threads_simd.wasm", "HEAD"]]);
});

test("pickModule falls back to the plain module: not served, a failing fetch, or no SIMD", async () => {
  const missing = await pickModule((n) => `x://${n}`, { threads: 1, fetchImpl: async () => ({ ok: false }) });
  assert.deepEqual(missing, { url: "x://pnp_wasm.wasm", name: "pnp_wasm.wasm", simd: false, threads: false });
  const thrown = await pickModule("d/", { threads: 4, fetchImpl: async () => { throw new Error("offline"); } });
  assert.equal(thrown.name, "pnp_wasm_threads.wasm");
  let asked = 0;
  const plain = await pickModule("d/", { threads: 4, simd: false, fetchImpl: async () => (asked++, { ok: true }) });
  assert.equal(plain.name, "pnp_wasm_threads.wasm");
  assert.equal(asked, 0);
});

test("the built SIMD modules carry the checked cipher and the plain ones the reference", { skip: !existsSync(new URL("../../../web/out/pnp_wasm_simd.wasm", import.meta.url)) }, async () => {
  for (const [name, simd] of [["pnp_wasm.wasm", false], ["pnp_wasm_simd.wasm", true]]) {
    const bytes = readFileSync(new URL(`../../../web/out/${name}`, import.meta.url));
    const exported = WebAssembly.Module.exports(new WebAssembly.Module(bytes)).some((e) => e.name === "pnpw_seal_selftest");
    assert.equal(exported, true, `${name} exports pnpw_seal_selftest`);
    const pnp = await load(bytes);
    assert.equal(pnp.sealSelfTest(200), simd ? 0 : null, name);
  }
});
