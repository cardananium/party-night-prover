// In the browser (docs/architecture/browser.md), "Growing the GPU ring: the canary and the
// ladder": the full plan, the canary, the ladder below it and the ring made at create.
import type { FlowSpec } from "@site/src/components/diagrams/kit/types";

export const ringGrowth: FlowSpec = {
  kind: "flow",
  id: "ring-growth",
  title: "Growing the GPU ring: the canary and the ladder",
  cols: 2,
  narrowCols: 2,
  cards: [
    { id: "call", at: [0, 0], span: 2, narrow: [0, 0], narrowSpan: 2 },
    { id: "full", at: [0, 1], span: 2, narrow: [0, 1], narrowSpan: 2, badge: 1 },
    { id: "canary", at: [0, 2], span: 2, narrow: [0, 2], narrowSpan: 2, badge: 2 },
    { id: "size", at: [0, 3], narrow: [0, 3], badge: 3 },
    { id: "halve", at: [0, 4], narrow: [0, 4], titleWords: 3 },
    { id: "half", at: [1, 4], narrow: [1, 4] },
    { id: "keep", at: [0, 5], narrow: [0, 5], badge: 4 },
    { id: "grow", at: [1, 5], narrow: [1, 5], accent: true },
    { id: "done", at: [1, 6], narrow: [1, 6] },
  ],
  edges: {
    "canary>grow": { from: "right", to: "right" },
    "halve>grow": { label: "right", labelAt: 0.22 },
    "half>keep": { label: "left", labelAt: 0.22 },
    "halve>keep": { label: "left" },
  },
  notes: [
    {
      n: 1,
      title: "The full plan",
      text: "The page first plans exactly the block that circuit needs at the memory budget given at create.",
    },
    {
      n: 2,
      title: "The canary",
      text: "A throwaway worker in the same renderer holds, for one second, the memory the plan needs beyond what the page already holds. Then it is terminated. A pass holds for the session.",
    },
    {
      n: 3,
      title: "The ladder",
      text: "For k ≤ 19 the page keeps the circuit's block and looks for the largest smaller memory budget the device holds. For k ≥ 20 it goes straight to half the block: 2^19 rows at 319 MiB for k = 20.",
    },
    {
      n: 4,
      title: "The ring made at create",
      text: "If nothing larger holds, the prover keeps the ring it was created with, and the blocks that ring cannot hold run on the CPU. What the device refused is remembered, so the next call does not test it again.",
    },
  ],
};
