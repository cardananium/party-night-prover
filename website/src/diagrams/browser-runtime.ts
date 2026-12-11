// In the browser (docs/architecture/browser.md): the page, the prover worker, the thread
// workers, the GPU agent worker and OPFS, and the four channels between them.
import type { FlowSpec } from "@site/src/components/diagrams/kit/types";

export const browserRuntime: FlowSpec = {
  kind: "flow",
  id: "browser-runtime",
  title: "The browser runtime: threads, workers and storage, and the channels between them",
  cols: 3,
  narrowCols: 2,
  gapX: 112,
  cards: [
    { id: "page", at: [0, 0], narrow: [0, 0], narrowSpan: 2, kicker: "main thread" },
    { id: "worker", at: [1, 0], narrow: [0, 1], narrowSpan: 2, kicker: "dedicated worker", accent: true },
    { id: "agent", at: [2, 0], narrow: [1, 2], kicker: "dedicated worker" },
    { id: "pool", at: [1, 1], narrow: [0, 2], kind: "stack", kicker: "rayon workers" },
    { id: "opfs", at: [2, 1], narrow: [0, 3], narrowSpan: 2, kicker: "storage" },
  ],
  edges: {
    "page>worker": { badge: 1 },
    "worker>pool": { badge: 2 },
    "worker>agent": { badge: 3 },
    "worker>opfs": { badge: 4 },
  },
  narrowLabels: false,
  notes: [
    {
      n: 1,
      title: "Messages",
      text: "The page reaches the prover's dedicated worker with messages; the worker loads the module, fetches and verifies artefacts and runs one job at a time.",
    },
    {
      n: 2,
      title: "Rayon threads",
      text: "The loader runs the thread pool on the module's shared memory. Without cross-origin isolation the pool is one thread, and the proof still runs.",
    },
    {
      n: 3,
      title: "The GPU ring",
      text: "The WebGPU device lives in a second worker, the GPU agent; the prover reaches it through a SharedArrayBuffer of control words and a payload.",
    },
    {
      n: 4,
      title: "Sync access handles",
      text: "createSyncAccessHandle exists only in dedicated workers, so the worker opens the OPFS pool: the journal, the scratch, one blob per artefact, one key-index slot per proving location.",
    },
  ],
};
