# The conformance extension

This MV3 extension is the browser stand of the repository's gates: it loads the
**stand** builds of the WebAssembly module (`pnp_wasm_stand*.wasm`, built by
`scripts/build-wasm.sh stand` and `stand-threads`), which carry the conformance
circuits and a seeded proving entry point so that a proof can be compared byte for
byte with the committed goldens.

Seeded proving is for tests only. A seeded proof has predictable blinding: never give
this extension a real witness, and do not use it as a template for a product. An
extension that proves for users is built on `@cardananium/prover-chrome`
(packages/chrome), whose modules have no seeded entry point.
