// Performance › Speed within the budget (docs/performance/speed.md), "The MSM skew fold": a
// bucket of equal scalars added by one thread, and folded in parallel.
import type { LanesSpec } from "@site/src/components/diagrams/kit/types";

export const msmSkewFold: LanesSpec = {
  kind: "lanes",
  id: "msm-skew-fold",
  title: "One bucket of equal scalars, with and without the fold",
  axis: "time, not to scale",
  badges: { long: 1, fold1: 2, other: 3 },
  notes: [
    {
      n: 1,
      title: "Equal scalars share a bucket",
      text: "The prover's scalars are not random: bits, bytes, small constants, and values that repeat across unused rows. Equal scalars fall into the same bucket of every window, and each bucket's partial sums were added by one GPU thread in sequence, at a small fraction of the GPU's throughput.",
    },
    {
      n: 2,
      title: "The fold",
      text: "A pass between accumulation and combination folds the partial sums in parallel, in levels of 16, before a bucket is combined. A launch self-test exercises the fold on every device before the first real call.",
    },
    {
      n: 3,
      title: "Random scalars",
      text: "MSMs with random scalars are unchanged. Alongside the fold, extended Jacobian (XYZZ) coordinates in the accumulation save one multiplication per addition.",
    },
  ],
};
