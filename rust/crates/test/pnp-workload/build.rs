//! With the `deployed` feature, embed the deployed circuits' preimages and the
//! ledger 8 transaction fixtures from the fixture cache (`ci/fetch-fixtures.sh`)
//! when they are there, so a measurement build for a phone carries them; when
//! they are not, the constants are empty and `deployed::preimage_bytes` and
//! `deployed::tx_fixture` read the cache at run time instead.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var_os("CARGO_FEATURE_DEPLOYED").is_none() {
        return;
    }
    pnp_fixtures::embed_for_build(
        pnp_fixtures::CONFORMANCE_DEPLOYED,
        &[
            ("dust-spend.preimage", "DUST_SPEND"),
            ("zswap-output.preimage", "ZSWAP_OUTPUT"),
            ("zswap-spend.preimage", "ZSWAP_SPEND"),
        ],
        "deployed_fixtures.rs",
    );
    pnp_fixtures::embed_for_build(
        pnp_fixtures::CONFORMANCE_TX,
        &[
            ("shielded-transfer.unproven", "SHIELDED_TRANSFER"),
            ("fallible-transfer.unproven", "FALLIBLE_TRANSFER"),
            ("claim-rewards.unproven", "CLAIM_REWARDS"),
            ("empty-offer.unproven", "EMPTY_OFFER"),
            ("guaranteed-only.unproven", "GUARANTEED_ONLY"),
        ],
        "tx_fixtures.rs",
    );
}
