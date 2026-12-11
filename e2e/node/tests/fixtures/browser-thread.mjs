import { parentPort, workerData } from "node:worker_threads";
import { runThread } from "../../../../packages/core/src/pnp-loader.mjs";

try {
  await runThread(workerData, { onReady: () => parentPort.postMessage({ pnpThreadReady: true }) });
} catch (err) {
  parentPort.postMessage({ pnpThreadError: String(err) });
}
