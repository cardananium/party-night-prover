// Performance › Speed within the budget (docs/performance/speed.md), "Commitments in flight":
// preparing the next MSM block while the GPU works on the current one.
import type { LanesSpec } from "@site/src/components/diagrams/kit/types";

export const commitmentsInFlight: LanesSpec = {
  kind: "lanes",
  id: "commitments-in-flight",
  title: "Preparing an MSM block in turn, and while the GPU works",
  axis: "time, not to scale",
  badges: { prep1: 1, prepB: 2, gpuB: 3 },
  notes: [
    {
      n: 1,
      title: "Each block in turn",
      text: "Preparing an MSM block (reading scalars, scanning for zeros, reading and decoding SRS bases) left the GPU idle, and the GPU's work left the prover idle.",
    },
    {
      n: 2,
      title: "Submit, prepare, wait",
      text: "The request is split into submit and wait, and the next block is prepared while the GPU works on the current one.",
    },
    {
      n: 3,
      title: "Memory and refusals",
      text: "The block in flight lives in the GPU ring, so it adds no resident memory. A block the GPU refuses is read again and computed on the CPU.",
    },
  ],
};
