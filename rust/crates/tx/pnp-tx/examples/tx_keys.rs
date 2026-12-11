//! Write the contract fixture's dApp key material — the `count` circuit's
//! `.prover` / `.verifier` / `.bzkir`, keygen'd with upstream's
//! `Zkir::keygen` over the zk-params cache (`pnp_workload::tx::
//! external_material`, deterministic; `pnp-conformance/fixtures/tx/keys.txt`
//! pins its SHA-256s) — into a directory, so a host with no keygen (the
//! browser: `e2e/node/gate.mjs --tx`, whose `--tx-keys` names the directory)
//! can supply it beside the `contract-call` transaction and hold
//! that fixture to its golden too (all six fixtures through the browser).
//!
//!     cargo run --release -p pnp-tx --example tx_keys -- <dir>
//!
//! Needs `bls_midnight_2p12` in the cache. Prints the digests written.

fn main() {
    let dir = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "web/out/tx-keys".into());
    let dir = std::path::PathBuf::from(dir);
    if let Err(e) = pnp_workload::tx::write_external_material(&dir) {
        eprintln!("tx_keys: {e}");
        std::process::exit(1);
    }
    for ext in ["prover", "verifier", "bzkir"] {
        let path = dir.join(format!("{}.{ext}", pnp_workload::tx::EXTERNAL_LOCATION));
        let bytes = std::fs::read(&path).expect("just written");
        let digest: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(&bytes).into();
        println!(
            "{} {} {}",
            path.display(),
            bytes.len(),
            pnp_tx::host::hex(&digest)
        );
    }
}
