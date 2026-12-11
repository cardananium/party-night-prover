// The paged prover and the memory budget (docs/architecture/paged-prover.md): what is in
// memory, inside the budget, and what is on the device's storage.
import type { FlowSpec } from "@site/src/components/diagrams/kit/types";

export const memoryAndStorage: FlowSpec = {
  kind: "flow",
  id: "memory-and-storage",
  title: "What is in memory and what is on storage",
  cols: 3,
  narrowCols: 3,
  gapX: 64,
  groups: ["memory", "storage"],
  cards: [
    { id: "block", at: [0, 0], span: 2, narrow: [0, 0], narrowSpan: 2, accent: true, badge: 1 },
    { id: "tier", at: [2, 0], narrow: [2, 0], badge: 2 },
    { id: "index", at: [0, 1], narrow: [0, 1] },
    { id: "srs", at: [1, 1], narrow: [1, 1] },
    { id: "file", at: [2, 1], narrow: [2, 1], badge: 3 },
  ],
  edges: {
    "index>block": { from: "top", to: "bottom" },
    "srs>block": { from: "top", to: "bottom" },
    "block>tier": { label: "below" },
  },
  narrowLabels: false,
  notes: [
    {
      n: 1,
      title: "A block at a time",
      text: "The prover holds column ids, never a vector of length n. A pass reads a block on the calling thread, hands it to a callback and writes the results back.",
    },
    {
      n: 2,
      title: "The RAM tier",
      text: "A device with memory to spare keeps the scratch in a RAM tier. A proof whose scratch fits the tier does no disk I/O at all, and the proof is identical either way.",
    },
    {
      n: 3,
      title: "The sealed file",
      text: "What does not fit the tier goes to a sealed (encrypted and authenticated) file.",
    },
  ],
};
