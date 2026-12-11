// The Node half of a Web Worker: `worker_threads` behind the `self` the
// prover worker (`@cardananium/prover-web/worker`) reaches for — `postMessage`,
// `onmessage`, `addEventListener("message")` (the loader's `startThreadPool`
// listens that way), `name`, `close`. Started by `node-worker.mjs` with the
// script's URL in `workerData`; nothing in the worker branches on Node.
import { parentPort, workerData } from "node:worker_threads";

const listeners = new Set();
const self = {
  name: workerData.name ?? "pnp-prover",
  onmessage: null,
  postMessage: (m, transfer) => parentPort.postMessage(m, transfer),
  addEventListener: (type, fn) => { if (type === "message") listeners.add(fn); },
  removeEventListener: (type, fn) => listeners.delete(fn),
  close: () => process.exit(0),
};
globalThis.self = self;
parentPort.on("message", (data) => {
  const ev = { data };
  self.onmessage?.(ev);
  for (const l of listeners) l(ev);
});
await import(workerData.script);
