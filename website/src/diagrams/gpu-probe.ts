// GPU acceleration (docs/architecture/gpu.md), "Choosing between the GPU and the CPU": the
// probe that keeps a GPU only where it is exact and faster.
import type { FlowSpec } from "@site/src/components/diagrams/kit/types";

export const gpuProbe: FlowSpec = {
  kind: "flow",
  id: "gpu-probe",
  title: "The probe: a GPU only where it is exact and faster",
  cols: 2,
  narrowCols: 2,
  cards: [
    { id: "start", at: [0, 0], narrow: [0, 0] },
    { id: "msm", at: [0, 1], narrow: [0, 1], badge: 1 },
    { id: "equal", at: [0, 2], narrow: [0, 2] },
    { id: "cpu", at: [1, 2], narrow: [1, 2], badge: 3 },
    { id: "time", at: [0, 3], narrow: [0, 3], badge: 2 },
    { id: "faster", at: [0, 4], narrow: [0, 4] },
    { id: "keep", at: [1, 4], narrow: [1, 4], accent: true },
    { id: "shapes", at: [1, 5], narrow: [1, 5], badge: 4 },
    { id: "done", at: [1, 6], narrow: [1, 6] },
  ],
  edges: {
    "faster>cpu": { from: "right", to: "bottom", label: "right" },
    "equal>cpu": { label: "above" },
    "faster>keep": { label: "above" },
  },
  notes: [
    {
      n: 1,
      title: "One MSM on both sides",
      text: "The probe runs a 32,768-point MSM over public synthetic data on the candidate backend and compares the answer with the CPU's.",
    },
    {
      n: 2,
      title: "Timed against the CPU",
      text: "It then warms the GPU and times three alternating runs. The GPU is kept only if it is exact and at least 10 % faster by the medians.",
    },
    {
      n: 3,
      title: "Otherwise the CPU",
      text: "A missing GPU, a refusal, a wrong answer or too little memory resolves to the CPU, with a reason the application can read.",
    },
    {
      n: 4,
      title: "Every kernel the same way",
      text: "Each transform size and each numerator window shape is probed before it is trusted: under 0.90 of the CPU's time for a transform and under 0.65 for a window shape. One mismatch retires that kernel.",
    },
  ],
};
