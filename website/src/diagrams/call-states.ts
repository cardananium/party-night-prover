// Proving a transaction (docs/architecture/transactions.md), "Controlling a call": a running
// call can be paused and resumed, stopped by a cancel or a deadline, or done.
import type { FlowSpec } from "@site/src/components/diagrams/kit/types";

export const callStates: FlowSpec = {
  kind: "flow",
  id: "call-states",
  title: "The states of a call",
  cols: 3,
  narrowCols: 3,
  gapX: 150,
  cards: [
    { id: "__start", at: [1, 0], narrow: [0, 0] },
    { id: "Running", at: [1, 1], narrow: [0, 1], kicker: "state", accent: true },
    { id: "Paused", at: [2, 1], narrow: [2, 1], kicker: "state" },
    { id: "Stopped", at: [0, 2], narrow: [0, 2], kicker: "state" },
    { id: "Done", at: [2, 2], narrow: [2, 2], kicker: "state" },
    { id: "__end", at: [1, 3], narrow: [1, 3] },
  ],
  edges: {
    "Running>Paused": { badge: 1, label: "above", badgeAt: 0.3 },
    "Paused>Running": { badge: 2, label: "below", badgeAt: 0.3 },
    "Running>Stopped": { badge: 3, label: "left" },
    "Running>Done": { badge: 4, label: "right" },
  },
  narrowLabels: false,
  notes: [
    {
      n: 1,
      title: "Pause, at the next checkpoint",
      text: "A pause parks every worker at the next checkpoint; GPU work already submitted completes first. Paused time is accounted separately.",
    },
    {
      n: 2,
      title: "Resume",
      text: "A pause does not shrink the process: the RAM tier and the blocks stay resident.",
    },
    {
      n: 3,
      title: "Cancel or deadline, at the next checkpoint",
      text: "A cancel takes effect within one block plus whatever GPU submission is in flight. A deadline is a cancel from a clock, with its own error code.",
    },
    {
      n: 4,
      title: "Every proof verified",
      text: "None of these controls changes the proof's bytes.",
    },
  ],
};
