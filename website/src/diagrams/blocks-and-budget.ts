// Performance › Within a memory budget (docs/performance/memory-budget.md), "The paged
// prover": one column at two sizes, cut into blocks whose size the memory budget fixes.
import type { LanesSpec } from "@site/src/components/diagrams/kit/types";

export const blocksAndBudget: LanesSpec = {
  kind: "lanes",
  id: "blocks-and-budget",
  title: "One column of 2^k rows, cut into blocks",
  axis: "the rows of one column",
  badges: { whole: 1, held: 2, other: 3 },
  notes: [
    {
      n: 1,
      title: "The built-in circuits",
      text: "They run the same prover, with blocks that cover a whole column.",
    },
    {
      n: 2,
      title: "A block as the budget allows",
      text: "Every block and window size is a pure function of the memory budget. A pass reads a block, computes on it and writes it back, so nothing of size n is held in memory at any k.",
    },
    {
      n: 3,
      title: "The rest of the column",
      text: "Every column lives in a store, on disk or in a RAM tier. A larger circuit has more blocks under the same budget, not larger blocks.",
    },
  ],
};
