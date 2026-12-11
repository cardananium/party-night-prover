// `@cardananium/prover-chrome/unstable`: the tuning options and the stand's
// switches of the extension's prover, outside the package's semantic
// versioning. They are `@cardananium/prover-web/unstable`'s, as they cross
// `chrome.runtime` messaging: `new PnpClient({ prover: { unstable: {...} } })`
// for the options of `Prover.create`, and
// `client.proveTransaction(tx, { unstable: { seed } })` for the stand's seed
// (a stand module only; never for a real witness). The supported options are
// `ProverConfig` and `ProveOptions` of the main entry.
export type { UnstableProverOptions as UnstableProverConfig, UnstableProveTransactionOptions as UnstableProveOptions } from "@cardananium/prover-web/unstable";
