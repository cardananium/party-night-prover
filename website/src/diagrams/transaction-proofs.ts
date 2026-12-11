// Proving a transaction (docs/architecture/transactions.md): Midnight's ledger code walks the
// transaction, and the prover makes each proof the walk requests.
import type { SequenceSpec } from "@site/src/components/diagrams/kit/types";

export const transactionProofs: SequenceSpec = {
  kind: "sequence",
  id: "transaction-proofs",
  title: "From an unproven transaction to a proven one",
  lanes: [
    { id: "App", kicker: "your code" },
    { id: "Tx", kicker: "pnp-tx", accent: true },
    { id: "Ledger", kicker: "upstream" },
    { id: "Prover", kicker: "pnp-prover" },
  ],
  explain: {
    2: "Before proving, the walk runs once without proving, with a tracing provider, to learn the proofs, their circuits and their order.",
    4: "pnp-tx implements upstream's ProvingProvider trait (check, prove, split); upstream's Transaction::prove then performs the walk.",
    5: "check runs the out-of-circuit interpreter and reports which public inputs the circuit skips.",
    6: "prove submits the paged proof to the executor and awaits it; upstream's join_all drives the proofs of a transaction concurrently.",
    8: "prove verifies the result against the location's verifier key.",
  },
};
