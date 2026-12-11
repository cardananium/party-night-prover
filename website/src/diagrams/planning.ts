// Planning a proof (docs/architecture/planning.md): what the device has and the circuit's
// shape become a plan, a verdict on memory, and a list of what is missing.
import type { FlowSpec } from "@site/src/components/diagrams/kit/types";

export const planning: FlowSpec = {
  kind: "flow",
  id: "planning",
  title: "Planning a proof",
  cols: 2,
  narrowCols: 2,
  cards: [
    { id: "caps", at: [0, 0], narrow: [0, 0], kicker: "pnp-caps", badge: 1 },
    { id: "shape", at: [1, 0], narrow: [1, 0], kicker: "pnp-admit" },
    { id: "plan", at: [0, 1], span: 2, narrow: [0, 1], narrowSpan: 2, kicker: "pnp-policy", accent: true, badge: 2 },
    { id: "mem", at: [0, 2], narrow: [0, 2] },
    { id: "paged", at: [1, 2], narrow: [1, 2], badge: 4 },
    { id: "missing", at: [0, 3], narrow: [0, 3], badge: 3 },
    { id: "go", at: [0, 4], narrow: [0, 4] },
    { id: "refuse", at: [1, 4], narrow: [1, 4] },
  ],
  edges: {
    "mem>paged": { label: "below" },
    "mem>missing": { label: "left" },
    "missing>go": { label: "left" },
  },
  narrowLabels: true,
  notes: [
    {
      n: 1,
      title: "What the device has (pnp-caps)",
      text: "The memory, with the per-process cap where one exists (an iOS footprint limit, a cgroup limit), the CPU's performance and efficiency cores, a GPU, and the browser's execution limits. Unknown is a value, not a zero.",
    },
    {
      n: 2,
      title: "The plan (pnp-policy)",
      text: "Thread count, QoS class, MSM backend, quotient mode, memory budget, a predicted peak and time, and a feasibility verdict. Every decision is traced, so a plan can be audited from a bug report.",
    },
    {
      n: 3,
      title: "What is missing (pnp-admit)",
      text: "The circuit's shape comes from 8 KiB of the proving key's head and its last 8 bytes. admit returns a verdict and a list of what is missing, each item with a quantity: memory, storage, the key, the SRS.",
    },
    {
      n: 4,
      title: "When a proof does not fit in memory",
      text: "A plan does not refuse a circuit for its size: the requirement is to finish within the memory budget, and speed is optimised within that.",
    },
  ],
};
