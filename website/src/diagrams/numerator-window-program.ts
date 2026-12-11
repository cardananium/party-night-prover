// Performance › Speed within the budget (docs/performance/speed.md), "The numerator's windows
// on the GPU": the row loop compiled once into a register program, run one thread per row.
import type { FlowSpec } from "@site/src/components/diagrams/kit/types";

export const numeratorWindowProgram: FlowSpec = {
  kind: "flow",
  id: "numerator-window-program",
  title: "The numerator's row loop as a program for the GPU",
  cols: 2,
  narrowCols: 2,
  gapX: 60,
  cards: [
    { id: "loop", at: [0, 0], narrow: [0, 0], span: 2, narrowSpan: 2 },
    { id: "compile", at: [0, 1], narrow: [0, 1], span: 2, narrowSpan: 2, accent: true, badge: 1 },
    { id: "probe", at: [0, 2], narrow: [0, 2], span: 2, narrowSpan: 2 },
    { id: "gpu", at: [0, 3], narrow: [0, 3], kind: "stack", kicker: "on the GPU", accent: true, badge: 2 },
    { id: "cpu", at: [1, 3], narrow: [1, 3], kicker: "on the CPU" },
  ],
  edges: {
    "probe>gpu": { label: "left" },
    "probe>cpu": { label: "right" },
  },
  notes: [
    {
      n: 1,
      title: "A register program",
      text: "Every row of a window is the same arithmetic, so the row loop is compiled once per proof into a register program, which the GPU runs one thread per row.",
    },
    {
      n: 2,
      title: "Windows in flight",
      text: "In the browser the GPU ring carries two window pieces in flight, so the GPU computes one while the next is copied in. Natively, Metal and Vulkan run the windows with their I/O in flight and a constant-folded program.",
    },
  ],
};
