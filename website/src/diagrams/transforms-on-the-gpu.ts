// Performance › Speed within the budget (docs/performance/speed.md), "Transforms on the GPU":
// which transforms go to the GPU, and what the GPU's permutation kernel applies.
import type { FlowSpec } from "@site/src/components/diagrams/kit/types";

export const transformsOnTheGpu: FlowSpec = {
  kind: "flow",
  id: "transforms-on-the-gpu",
  title: "A transform sent to the GPU, or kept on the CPU",
  cols: 3,
  narrowCols: 2,
  gapX: 56,
  narrowGapX: 40,
  cards: [
    { id: "request", at: [0, 0], narrow: [0, 0], narrowSpan: 2, badge: 1 },
    { id: "floor", at: [1, 0], narrow: [0, 1], badge: 2 },
    { id: "cpu", at: [2, 0], narrow: [1, 1], kicker: "on the CPU" },
    { id: "copyin", at: [0, 1], narrow: [0, 2], narrowSpan: 2, kicker: "copy" },
    { id: "kernel", at: [1, 1], narrow: [0, 3], narrowSpan: 2, kicker: "on the GPU", accent: true, badge: 3 },
    { id: "copyout", at: [2, 1], narrow: [0, 4], narrowSpan: 2, kicker: "copy" },
  ],
  edges: {
    "floor>cpu": { label: "above" },
    "floor>copyin": { label: "left" },
  },
  notes: [
    {
      n: 1,
      title: "Hundreds of transforms",
      text: "A large proof runs hundreds of transforms of up to 2^22 points. On a browser's CPU they are a large share of the proof.",
    },
    {
      n: 2,
      title: "The transform floor",
      text: "A request has a fixed cost, and the copies to and from the GPU outweigh the transform at small sizes, so below the transform floor a transform stays on the CPU.",
    },
    {
      n: 3,
      title: "Through the transform hook",
      text: "Scalar-field transforms run on WebGPU, Metal and Vulkan through the transform hook. The twist and the twiddles of the four-step transform are applied inside the GPU's permutation kernel.",
    },
  ],
};
