// Performance › Adapting to the device (docs/performance/adapting.md), "Phone GPUs": the two
// drivers' failures, the SPIR-V that answers them, and why the probe keeps the CPU.
import type { FlowSpec } from "@site/src/components/diagrams/kit/types";

export const phoneGpus: FlowSpec = {
  kind: "flow",
  id: "phone-gpus",
  title: "From a phone driver's failure to the probe's decision",
  cols: 2,
  narrowCols: 2,
  gapX: 60,
  cards: [
    { id: "adreno", at: [0, 0], narrow: [0, 0], kicker: "first phone" },
    { id: "mali", at: [1, 0], narrow: [1, 0], kicker: "second phone" },
    { id: "spirv", at: [0, 1], narrow: [0, 1], span: 2, narrowSpan: 2, accent: true, badge: 1 },
    { id: "works", at: [0, 2], narrow: [0, 2], span: 2, narrowSpan: 2 },
    { id: "rate", at: [0, 3], narrow: [0, 3], span: 2, narrowSpan: 2, badge: 2 },
    { id: "probe", at: [0, 4], narrow: [0, 4], span: 2, narrowSpan: 2 },
    { id: "cpu", at: [0, 5], narrow: [0, 5], kicker: "on these phones", accent: true, badge: 3 },
    { id: "gpu", at: [1, 5], narrow: [1, 5], kicker: "where the GPU wins", badge: 4 },
  ],
  edges: {
    "probe>cpu": { label: "left" },
    "probe>gpu": { label: "right" },
  },
  notes: [
    {
      n: 1,
      title: "The same arithmetic",
      text: "The arithmetic is word for word the same. The driver receives straight-line limb code and one multiplication function per kernel. The pipelines are built on several threads and cached in a file.",
    },
    {
      n: 2,
      title: "Correct, but not faster",
      text: "The drivers' statistics show the MSM kernels limited by registers, and none of the changes tried within a kernel made them faster than the CPU (Tried and not kept).",
    },
    {
      n: 3,
      title: "Correctness first",
      text: "The Vulkan path on Android is offered, checked and usually declined by the probe, which keeps the CPU on these phones.",
    },
    {
      n: 4,
      title: "Where the GPU does win",
      text: "Measured through MoltenVK on a Mac, the probe takes the same Vulkan backend under the frame budget.",
    },
  ],
};
