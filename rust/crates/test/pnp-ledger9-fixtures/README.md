# Ledger 9 test fixtures

These deterministic synthetic transactions target `midnight-ledger-v9 1.0.2` (the pins were recorded with 1.0.1, and the builders reproduce every pinned byte under 1.0.2, so the manifest's `ledgerCrate` still names the recording version).
They are test data and contain fixed randomness. Never use their seeds, keys,
or witnesses for production transactions.

`build(name)` returns the wallet's unproven wire transaction, its matching
ledger state, application strictness, and any externally supplied key material.
The six builders cover a shielded transfer, fallible transfer, contract call,
reward claim, empty offer, and guaranteed-only offer. The `count` contract uses
ZKIR 3.2 while its fee proof uses the retained ZKIR2 generation10 Dust circuit.

Set `MIDNIGHT_PP` to a cache containing the files pinned by
[`ledger-9.json`](../../tx/pnp-artefacts/manifests/ledger-9.json). The tests and
generator use synchronous local reads and need SRS k11 through k15. Built-in
key bundles live under `zswap/10` and `dust/10`.

The fixtures are made from Midnight's ledger code and the network's SRS, so the
repository does not carry them: `fixtures/manifest.json` pins each file (size,
SHA-256, builder seed), and the `generate` example writes the files, which
`ci/fetch-fixtures.sh` puts in the fixture cache (`<cache>/ledger9`, the cache being
`PNP_FIXTURES`, else `~/.cache/party-night/fixtures`) after checking them against
those pins. The crate's own test rebuilds every transaction and key and checks it
against the pins, with or without the cache.

From the Rust workspace:

```sh
cargo run -p pnp-artefacts --example fetch -- \
  --network ledger-9 --keys --k 11,12,13,14,15
cargo test -p pnp-ledger9-fixtures --test fixtures
cargo run -p pnp-ledger9-fixtures --example generate -- <dir>
cargo run -p pnp-ledger9-fixtures --example verify -- \
  contract-call /tmp/ledger9-contract-call.proven
```

From the repository root, `ci/fetch-fixtures.sh ledger9` runs the generator into the
cache and checks the result against the pins.

The generated directory contains six `.unproven` transactions, the `count`
prover/verifier/IR bundle in `keys/`, and a copy of the JSON manifest. The ledger 8
conformance fixtures and proof goldens are kept separately (the cache's
`conformance/tx`). `prove_upstream` is a test reference for checking the ledger's own
proof and state application; production hosts use `pnp-tx-v9`.
