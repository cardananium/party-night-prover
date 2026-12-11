//! Emit test-only synthetic ledger9 fixtures for native/WASM/package gates.
use pnp_ledger9_fixtures::{build, external_k, write_external_material, NAMES};
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf};

fn main() {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .expect("generate <output-directory>"),
    );
    fs::create_dir_all(&dir).unwrap();
    let mut records = Vec::new();
    for name in NAMES {
        let fixture = build(name);
        let bytes = fixture.bytes();
        let path = format!("{name}.unproven");
        fs::write(dir.join(&path), &bytes).unwrap();
        records.push(serde_json::json!({ "name": name, "path": path, "bytes": bytes.len(), "sha256": format!("{:x}", Sha256::digest(&bytes)), "builderSeed": fixture.seed }));
    }
    write_external_material(&dir.join("keys")).unwrap();
    let keys: Vec<_> = ["prover", "verifier", "bzkir"].into_iter().map(|suffix| {
        let path = format!("keys/count.{suffix}");
        let bytes = fs::read(dir.join(&path)).unwrap();
        serde_json::json!({ "path": path, "bytes": bytes.len(), "sha256": format!("{:x}", Sha256::digest(&bytes)) })
    }).collect();
    fs::write(dir.join("manifest.json"), serde_json::to_vec_pretty(&serde_json::json!({
        "ledger": 9, "ledgerCrate": "midnight-ledger-v9 1.0.1", "syntheticTestData": true,
        "transactions": records, "externalCircuits": [{ "location": "count", "zkir": 3, "k": external_k(), "files": keys }]
    })).unwrap()).unwrap();
    println!("wrote ledger9 synthetic fixtures to {}", dir.display());
}
