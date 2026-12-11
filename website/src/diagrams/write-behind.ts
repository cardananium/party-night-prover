// Performance › Within a memory budget (docs/performance/memory-budget.md), "Write order and
// write-behind": the pieces of the transform's first pass, written by every thread or one at
// a time while the rest of the pool seals.
import type { LanesSpec } from "@site/src/components/diagrams/kit/types";

export const writeBehind: LanesSpec = {
  kind: "lanes",
  id: "write-behind",
  title: "Writing the first pass's pieces, in parallel and in block order",
  axis: "time, not to scale",
  badges: { fill: 1, first: 2, seal1: 3 },
  notes: [
    {
      n: 1,
      title: "Written by every thread",
      text: "Pieces written in parallel by every thread filled the sealed store's write-behind, a fixed 16 MiB of deferred writes, at once and left no thread free to seal them.",
    },
    {
      n: 2,
      title: "In block order",
      text: "The first pass writes the temporary column in block order, one piece at a time on the calling thread. The second pass then reads each block as one range instead of many scattered pieces.",
    },
    {
      n: 3,
      title: "Sealing beside the writes",
      text: "The rest of the thread pool seals what is deferred while the calling thread writes. On a store without encryption, which has no write-behind, the pieces are written in parallel.",
    },
  ],
};
