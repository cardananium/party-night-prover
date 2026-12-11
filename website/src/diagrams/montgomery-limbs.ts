// Performance › Speed within the budget (docs/performance/speed.md), "A 32-bit Montgomery
// multiplication for wasm32": the generic loop of blst's portable code, and the fork's
// multiplication written out for 32-bit limbs.
import type { LanesSpec } from "@site/src/components/diagrams/kit/types";

export const montgomeryLimbs: LanesSpec = {
  kind: "lanes",
  id: "montgomery-limbs",
  title: "A field element as limbs: one generic loop, and the fork's fixed limbs",
  axis: "the limbs of one field element",
  badges: { loop: 1, base1: 2, scalar1: 3 },
  notes: [
    {
      n: 1,
      title: "The portable code",
      text: "Without assembly, blst's portable code is the browser's only field multiplier. It is one loop whose limb count is a run-time argument, which the compiler does not specialise.",
    },
    {
      n: 2,
      title: "The fork's multiplication",
      text: "It is written out for 32-bit limbs, 12 for the base field and 8 for the scalar field, with lazy carries, in the portable path only. It is bit-identical to the generic loop for every input in blst's contract, and it is constant-time.",
    },
    {
      n: 3,
      title: "Where",
      text: "Every wasm32 build: the browser, the extension and Node. Native targets keep blst's assembly. The same fork unrolls modular addition and subtraction.",
    },
  ],
};
