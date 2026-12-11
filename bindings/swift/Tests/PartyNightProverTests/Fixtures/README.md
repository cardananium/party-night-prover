# Test fixtures

The tests prove two transaction fixtures from this directory of the test bundle:
`ledger9-shielded-transfer.unproven` and `ledger8-shielded-transfer.unproven`. They are
made from Midnight's ledger code and are not kept in the repository.
`ci/fetch-fixtures.sh` generates them into the fixture cache and checks them against the
pins in `rust/crates/test/pnp-ledger9-fixtures/fixtures/manifest.json` and
`rust/crates/test/pnp-conformance/fixtures/tx/manifest.txt`; `scripts/test-swift-package.sh`
copies them here before it builds. Git ignores the copies. This file keeps the directory,
and with it the test target's resource bundle, in a clean checkout.
