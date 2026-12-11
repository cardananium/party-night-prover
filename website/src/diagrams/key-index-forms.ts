// Performance › Within a memory budget (docs/performance/memory-budget.md), "Class forms in
// the key index": what the key index holds, and what a proof does without the class forms.
import type { FlowSpec } from "@site/src/components/diagrams/kit/types";

export const keyIndexForms: FlowSpec = {
  kind: "flow",
  id: "key-index-forms",
  title: "The key index with and without the class forms",
  cols: 2,
  narrowCols: 2,
  gapX: 90,
  cards: [
    { id: "key", at: [0, 0], span: 2, narrow: [0, 0], narrowSpan: 2, kind: "cylinder", badge: 1 },
    { id: "with", at: [0, 1], narrow: [0, 1], kind: "cylinder", accent: true, badge: 2 },
    { id: "without", at: [1, 1], narrow: [1, 1], kind: "cylinder", badge: 3 },
    { id: "read", at: [0, 2], narrow: [0, 2] },
    { id: "compute", at: [1, 2], narrow: [1, 2] },
    { id: "numerator", at: [0, 3], narrow: [0, 3], narrowSpan: 2, span: 2, kicker: "in every proof" },
  ],
  notes: [
    {
      n: 1,
      title: "Installing a key",
      text: "The key index is written with the Lagrange forms that something reads and no others: only the columns that lookups, the trash argument or the permutation refer to keep theirs.",
    },
    {
      n: 2,
      title: "Class forms stored",
      text: "The class forms of the key's columns depend only on the key, so the index stores them when it is installed and proofs read them instead of transforming the key's columns. This is the default up to k = 15, which covers the built-in circuits.",
    },
    {
      n: 3,
      title: "Disk for time",
      text: "With the class forms the index is about three times larger. At k = 22 and above that is tens to hundreds of GiB, which is why it is not the default there; above k = 15 an application may ask for it.",
    },
  ],
};
