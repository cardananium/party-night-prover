// One `check` or `prove` of Midnight's published zkir wasm in a fresh worker, as
// the wallet SDK's WasmProver runs it (`proof-worker.js` / `proof-worker-zkir-v3.js`:
// a new Worker per operation, terminated after its answer). The key material
// comes in the first message; the SRS is asked for by k when the prover asks
// (WasmProver's worker sends `getParams` the same way). The answer carries the
// worker's own time and the size of the wasm instance's linear memory when the
// operation ended, which is its high-water mark (wasm memory never shrinks).
let instance = null;
let pendingParams = null;
const memoryBytes = () => instance?.exports.memory.buffer.byteLength ?? 0;

// A trap inside the wasm (an allocation the 4 GiB address space cannot take ends in
// `unreachable`) surfaces as an uncaught error of the worker, outside the awaited promise:
// it is reported here with the memory the instance had reached, and not passed on.
self.addEventListener("error", (e) => {
  e.preventDefault();
  self.postMessage({ kind: "error", error: `uncaught: ${e.message}`, ms: null, memoryBytes: memoryBytes() });
});
self.addEventListener("unhandledrejection", (e) => {
  e.preventDefault();
  self.postMessage({ kind: "error", error: `unhandled rejection: ${String(e.reason?.message ?? e.reason)}`, ms: null, memoryBytes: memoryBytes() });
});

self.onmessage = async ({ data }) => {
  if (data.kind === "params") {
    pendingParams?.(data.bytes);
    pendingParams = null;
    return;
  }
  const t = performance.now();
  try {
    const base = `${data.mn}/zkir-${data.version}`;
    const glue = await import(`${base}/midnight_zkir_wasm_bg.js`);
    const module = await WebAssembly.compileStreaming(fetch(`${base}/midnight_zkir_wasm_bg.wasm`));
    instance = await WebAssembly.instantiate(module, { "./midnight_zkir_wasm_bg.js": glue });
    glue.__wbg_set_wasm(instance.exports);
    instance.exports.__wbindgen_start?.();
    const provider = {
      lookupKey: async () => data.km,
      getParams: (k) =>
        new Promise((resolve) => {
          pendingParams = resolve;
          self.postMessage({ kind: "params", k });
        }),
    };
    const value = data.op === "check" ? await glue.check(data.preimage, provider) : await glue.prove(data.preimage, provider, data.binding);
    self.postMessage({ kind: "result", value, ms: Math.round(performance.now() - t), memoryBytes: memoryBytes() });
  } catch (err) {
    self.postMessage({ kind: "error", error: String(err?.message ?? err).slice(0, 2000), ms: Math.round(performance.now() - t), memoryBytes: memoryBytes() });
  }
};
