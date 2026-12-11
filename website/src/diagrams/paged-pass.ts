// The paged prover and the memory budget (docs/architecture/paged-prover.md), "A pass":
// read a block, compute on it, write it back, and check for cancel and pause.
import type { FlowSpec } from "@site/src/components/diagrams/kit/types";

export const pagedPass: FlowSpec = {
  kind: "flow",
  id: "paged-pass",
  title: "One pass of a phase, a block at a time",
  cols: 2,
  narrowCols: 2,
  cards: [
    { id: "start", at: [0, 0], narrow: [0, 0] },
    { id: "read", at: [0, 1], narrow: [0, 1], badge: 1 },
    { id: "compute", at: [1, 1], narrow: [1, 1], accent: true, badge: 2 },
    { id: "check", at: [0, 2], narrow: [0, 2], badge: 3 },
    { id: "write", at: [1, 2], narrow: [1, 2] },
    { id: "done", at: [0, 3], narrow: [0, 3] },
    { id: "stop", at: [1, 3], narrow: [1, 3] },
  ],
  edges: {
    "check>read": { from: "top", to: "bottom", label: "left" },
    "check>done": { label: "left" },
  },
  notes: [
    {
      n: 1,
      title: "Read a block",
      text: "on the calling thread. Instead of a block a pass may read a window of rows that wraps around, with a reach on both sides.",
    },
    {
      n: 2,
      title: "Compute on every thread",
      text: "Parallelism, through rayon, happens inside a block and never around the I/O, so the same code runs in a browser thread pool.",
    },
    {
      n: 3,
      title: "A checkpoint per block",
      text: "A pass checks for cancellation and reports progress once per block, which makes those features cheap.",
    },
  ],
};
