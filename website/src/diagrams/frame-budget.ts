// Performance › Adapting to the device (docs/performance/adapting.md), "Time budgets for a
// GPU submission": how an MSM is cut to fit the frame budget, and when it goes to the CPU.
import type { FlowSpec } from "@site/src/components/diagrams/kit/types";

export const frameBudget: FlowSpec = {
  kind: "flow",
  id: "frame-budget",
  title: "An MSM under the frame budget",
  cols: 2,
  narrowCols: 2,
  gapX: 60,
  cards: [
    { id: "msm", at: [0, 0], narrow: [0, 0] },
    { id: "fits", at: [0, 1], narrow: [0, 1] },
    { id: "whole", at: [1, 1], narrow: [1, 1], kicker: "on the GPU" },
    { id: "cut", at: [0, 2], narrow: [0, 2], badge: 1 },
    { id: "small", at: [0, 3], narrow: [0, 3] },
    { id: "acc", at: [0, 4], narrow: [0, 4], kicker: "on the GPU", accent: true, badge: 2 },
    { id: "cpu", at: [1, 3], narrow: [1, 3], kicker: "on the CPU", badge: 3 },
  ],
  edges: {
    "fits>whole": { label: "above" },
    "small>cpu": { label: "above" },
    "fits>cut": { label: "left" },
    "small>acc": { label: "left" },
  },
  notes: [
    {
      n: 1,
      title: "Natively, the frame budget",
      text: "The React Native package gives every submission a display frame, 16 ms by default. An MSM that would take longer is cut into pieces, each as large as the frame budget allows, not the power of two below it.",
    },
    {
      n: 2,
      title: "One reduction for all the pieces",
      text: "The pieces accumulate in the GPU's buckets and are reduced once, so cutting does not force a smaller MSM window.",
    },
    {
      n: 3,
      title: "When the GPU cannot meet the frame budget",
      text: "If even the smallest piece cannot finish within the frame budget, that MSM runs on the CPU, and the GPU is asked again after a growing pause.",
    },
    {
      n: 4,
      title: "In the browser, the MSM submission budget",
      text: "A request is cut into submissions of 100 ms by default: long enough that the fixed cost per submission is small, short enough that the page and a cancellation stay responsive.",
    },
  ],
};
