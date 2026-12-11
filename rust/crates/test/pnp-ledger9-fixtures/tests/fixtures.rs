use pnp_ledger9_fixtures::{
    build, count_ir_bytes, deserialize, deserialize_proven, prove_upstream, serialize,
    serialize_proven, NAMES,
};
use sha2::{Digest, Sha256};

/// Every builder rebuilds its pinned transaction and key material
/// (`fixtures/manifest.json`: size and SHA-256), deterministically, and the
/// bytes round-trip through the current ledger's codec. The fixtures
/// themselves are not in the repository: `examples/generate.rs` makes them in
/// the fixture cache (`ci/fetch-fixtures.sh`); when the cache has them they
/// must be the builders' bytes too.
#[test]
fn rebuilt_transactions_match_their_pins_and_roundtrip() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("manifest.json")).unwrap()).unwrap();
    let cache = pnp_fixtures::dir(pnp_fixtures::LEDGER9);
    let cached = |rel: &str, bytes: &[u8]| {
        if let Ok(on_disk) = std::fs::read(cache.join(rel)) {
            assert!(
                on_disk == bytes,
                "{rel}: the fixture cache does not hold the builder's bytes"
            );
        }
    };
    for name in NAMES {
        let fixture = build(name);
        let bytes = fixture.bytes();
        assert_eq!(serialize(&deserialize(&bytes).unwrap()), bytes, "{name}");
        assert_eq!(build(name).bytes(), bytes, "{name}: deterministic builder");
        let rel = format!("{name}.unproven");
        assert_eq!(
            pnp_fixtures::mismatch(pnp_fixtures::LEDGER9, &rel, &bytes),
            None,
            "{name}: the builder no longer makes the pinned transaction"
        );
        cached(&rel, &bytes);
        let record = manifest["transactions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == name)
            .unwrap();
        assert_eq!(
            record["sha256"],
            format!("{:x}", Sha256::digest(&bytes)),
            "{name}: manifest pin"
        );
        assert_eq!(record["bytes"], bytes.len());
        for (_, material) in fixture.external {
            for (suffix, bytes) in [
                ("prover", material.prover_key),
                ("verifier", material.verifier_key),
                ("bzkir", material.ir_source),
            ] {
                let path = format!("keys/count.{suffix}");
                assert_eq!(
                    pnp_fixtures::mismatch(pnp_fixtures::LEDGER9, &path, &bytes),
                    None,
                    "{path}: keygen no longer makes the pinned key material"
                );
                cached(&path, &bytes);
                if suffix == "bzkir" {
                    assert_eq!(bytes, count_ir_bytes(), "the IR alone is the triple's");
                }
            }
        }
    }
}

#[test]
fn upstream_accepts_builtins_and_a_mixed_zkir3_contract_call() {
    for name in [
        "empty-offer",
        "claim-rewards",
        "shielded-transfer",
        "contract-call",
    ] {
        let mut fixture = build(name);
        let proven = prove_upstream(&fixture, 42).unwrap_or_else(|e| panic!("{name}: {e}"));
        let bytes = serialize_proven(&proven);
        let decoded = deserialize_proven(&bytes).unwrap();
        fixture.state.assert_apply(&decoded, fixture.strictness);
    }
}
