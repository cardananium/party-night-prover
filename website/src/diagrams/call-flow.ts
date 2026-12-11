// Architecture (docs/architecture.md), "How a call becomes a proof": from the application
// through the host binding, the transaction layer and the paged prover to the CPU or GPU.
import type { FlowSpec } from "@site/src/components/diagrams/kit/types";

export const callFlow: FlowSpec = {
  kind: "flow",
  id: "call-flow",
  title: "How a call becomes a proof",
  cols: 4,
  narrowCols: 2,
  cards: [
    { id: "app", at: [1, 0], span: 2, narrow: [0, 0], narrowSpan: 2, kicker: "your code", badge: 1 },
    { id: "js", at: [0, 1], span: 2, narrow: [0, 1], kicker: "host binding" },
    { id: "native", at: [2, 1], span: 2, narrow: [1, 1], kicker: "host binding" },
    { id: "tx", at: [1, 2], span: 2, narrow: [0, 2], narrowSpan: 2, badge: 2 },
    { id: "prover", at: [1, 3], span: 2, narrow: [0, 3], accent: true, badge: 3 },
    { id: "store", at: [3, 3], narrow: [1, 3], kicker: "on the device" },
    { id: "seam", at: [1, 4], span: 2, narrow: [0, 4], narrowSpan: 2, badge: 4 },
    { id: "cpu", at: [0, 5], span: 2, narrow: [0, 5] },
    { id: "gpu", at: [2, 5], span: 2, narrow: [1, 5] },
  ],
  notes: [
    {
      n: 1,
      title: "The application calls its host's binding",
      text: "with an unproven transaction: an npm package in a browser, an extension or React Native, the Swift package, the C ABI or the Rust crates. Every host runs the same proving code.",
    },
    {
      n: 2,
      title: "The transaction layer walks the transaction",
      text: "with Midnight's ledger code, learns its proofs and plans them: the memory budget, and how many proofs run at once.",
    },
    {
      n: 3,
      title: "Each proof runs on the paged prover",
      text: "inside its share of the budget. Everything of the circuit's size lives in stores on the device and passes through memory a block at a time.",
    },
    {
      n: 4,
      title: "The heavy arithmetic goes through the backend seam",
      text: "to the CPU, or to a GPU where a probe on the device found it exact and faster.",
    },
    {
      n: 5,
      title: "Each proof is verified",
      text: "against its circuit's verifier key before the proven transaction is returned.",
    },
  ],
};
