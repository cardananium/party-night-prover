// Performance › Speed within the budget (docs/performance/speed.md), "Batched transforms in
// the browser": a list of columns as one request through the GPU ring.
import type { LanesSpec } from "@site/src/components/diagrams/kit/types";

export const batchedTransforms: LanesSpec = {
  kind: "lanes",
  id: "batched-transforms",
  title: "A list of transforms as one request through the ring",
  axis: "time, not to scale",
  badges: { fixed1: 1, col1: 2, lane1: 3 },
  notes: [
    {
      n: 1,
      title: "A fixed cost per request",
      text: "A transform request through the GPU ring has a fixed cost whatever it carries, and most requests in a built-in circuit's proof are lists of columns with the same root, size and twist.",
    },
    {
      n: 2,
      title: "A batch of one column",
      text: "A batch of one column is the old request, word for word.",
    },
    {
      n: 3,
      title: "One request per batch",
      text: "A list is cut into batches that fit the ring, and a batch travels as one request. The GPU processes each column in a separate lane.",
    },
  ],
};
