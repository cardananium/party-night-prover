// Performance (docs/performance.md), "A large circuit": where the work of a large proof
// goes, to storage, the CPU and the GPU.
import type { FlowSpec } from "@site/src/components/diagrams/kit/types";

export const largeProofWork: FlowSpec = {
  kind: "flow",
  id: "large-proof-work",
  title: "Where the work of a large proof goes",
  cols: 2,
  narrowCols: 2,
  gapX: 170,
  cards: [
    { id: "store", at: [0, 0], narrow: [0, 0], narrowSpan: 2, kicker: "storage", badge: 1 },
    { id: "prover", at: [1, 0], narrow: [0, 1], narrowSpan: 2, kicker: "memory", accent: true },
    { id: "kept", at: [1, 1], narrow: [0, 2], narrowSpan: 2 },
    { id: "cpu", at: [0, 2], narrow: [0, 3] },
    { id: "gpu", at: [1, 2], narrow: [1, 3], badge: 2 },
  ],
  edges: {
    "store>prover": { badge: 3, label: "above", badgeAt: 0.5 },
    "kept>cpu": { label: "left" },
    "kept>gpu": { label: "right" },
  },
  notes: [
    {
      n: 1,
      title: "Everything of size n through the store",
      text: "At k = 22 to 25 under a 1 GiB budget the key index and the scratch are on disk. The scratch is sealed, with AES natively and the SIMD XChaCha in the browser, and the class columns are written in tiles where a column spans several blocks.",
    },
    {
      n: 2,
      title: "Where the probe keeps the GPU",
      text: "It takes the MSMs in pieces under the frame budget, the transforms and the numerator windows; the skew fold keeps skewed commitments from running serially. In the browser the GPU ring grows to carry the blocks when the device has the memory.",
    },
    {
      n: 3,
      title: "What remains",
      text: "is mostly I/O and the cipher, which is why a larger budget, where a device has it, still buys time.",
    },
  ],
};
