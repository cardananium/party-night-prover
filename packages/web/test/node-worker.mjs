// `Prover.create({worker})` for Node: a `WorkerFactory` whose workers are
// `worker_threads` behind the `WorkerLike` shape the page drives
// (`postMessage`, `terminate`, `onmessage` / `onerror` / `onmessageerror`).
// The thread runs `worker-bootstrap.mjs`, which defines `self` and imports
// the real worker script — the same `dist/prover-worker.js` a browser runs.
import { Worker } from "node:worker_threads";

export function nodeWorkerFactory() {
  return (url, { name } = {}) => {
    const w = new Worker(new URL("./worker-bootstrap.mjs", import.meta.url), { workerData: { script: url.href, name }, name });
    const like = {
      onmessage: null,
      onerror: null,
      onmessageerror: null,
      postMessage: (m, transfer) => w.postMessage(m, transfer),
      terminate: () => { void w.terminate(); },
    };
    w.on("message", (data) => like.onmessage?.({ data }));
    w.on("error", (err) => like.onerror?.({ message: String(err?.stack ?? err) }));
    w.on("messageerror", (err) => like.onmessageerror?.(err));
    return like;
  };
}
