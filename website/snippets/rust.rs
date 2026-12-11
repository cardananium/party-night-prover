// The code blocks of docs/getting-started/rust.md. Each `#region` is shown by the page
// (`npm run snippets` in website/ rewrites the page from it, and the site's build fails when the
// page and this file differ). The file is built as the example `rust_guide` of the crate
// pnp-doc-snippets (`cargo check -p pnp-doc-snippets --examples` in rust/), so every block
// compiles against the API it documents. Nothing here runs: the functions exist to be compiled.
#![allow(dead_code)]

// The page shows the code as it is written here, with the trailing comments aligned, so rustfmt
// leaves the module alone.
#[rustfmt::skip]
mod guide {
    use std::error::Error;

    fn fetch() -> Result<(), Box<dyn Error>> {
        // #region fetch
        use pnp_artefacts::{default_source_for, Artefacts, Fetcher};

        let artefacts = Artefacts::new("ledger-9")?;                 // the default cache directory
        let fetcher = Fetcher::new(artefacts.cache.clone(), default_source_for(artefacts.manifest));
        fetcher.fetch_deployed(artefacts.manifest)?;                 // the SRS and the three circuits' keys
        artefacts.install_keys(None)?;                               // the key index per circuit
        // #endregion
        Ok(())
    }

    mod prove_v9 {
        // #region prove-v9
        use std::time::Duration;
        use pnp_tx_v9::{Config, Kind, Options, Prover, SuppliedKeys};

        fn main() -> Result<(), Box<dyn std::error::Error>> {
            let unproven = std::fs::read("transaction.unproven")?;     // the wallet SDK's serialised bytes
            let cache = std::path::PathBuf::from(std::env::var("MIDNIGHT_PP")?);   // the directory the fetch filled

            let prover = Prover::native(cache, Config::default());       // keys and SRS from the cache
            let keys = SuppliedKeys::new();                              // none: built-in circuits only
            let opts = Options::default()
                .total_bytes(1 << 30)                                    // the transaction's memory budget
                .scratch_limit_bytes(8 << 30)                            // at most 8 GiB of scratch on disk at once
                .deadline(Duration::from_secs(600))
                .on_progress(|p| eprintln!("{:?}: {} of {} proofs", p.phase, p.proofs_done, p.proofs_total));

            match prover.prove_transaction(&unproven, &keys, &opts) {
                Ok(proved) => {
                    std::fs::write("transaction.proven", &proved.bytes)?;   // proven and unsealed
                    eprintln!("{} proofs in {} ms", proved.report.proofs.len(), proved.report.wall_ms);
                }
                Err(e) if e.kind == Kind::ScratchLimit => eprintln!("not enough room for the scratch: {e}"),
                Err(e) => return Err(e.into()),
            }
            Ok(())
        }
        // #endregion
    }

    fn prove_v8(unproven: Vec<u8>) -> Result<(), Box<dyn Error>> {
        // #region prove-v8
        use pnp_tx::{Config, Options, Prover, Supplied};

        let prover = Prover::over_cache(Config::default());          // the cache directory, under zswap/9 and dust/9
        let opts = Options::default().total_bytes(1 << 30);
        let proved = prover.prove_transaction(&unproven, Supplied::new(), &opts)?;
        std::fs::write("transaction.proven", &proved.bytes)?;
        // #endregion
        Ok(())
    }

    fn check_estimate(prover: &pnp_tx_v9::Prover, unproven: Vec<u8>) -> Result<(), Box<dyn Error>> {
        // #region check-estimate
        use pnp_tx_v9::{Options, SuppliedKeys};

        let keys = SuppliedKeys::new();
        let check = prover.check_transaction(&unproven, &keys)?;
        eprintln!("{} proofs, k {} to {}", check.proofs.len(), check.k_min(), check.k_max());

        let (_, plan) = prover.estimate_transaction(&unproven, &keys, &Options::default().total_bytes(1 << 30))?;
        let e = plan.estimate;
        eprintln!("about {} ms ({} to {}), peak {} bytes, fits: {}", e.wall_ms, e.wall_ms_lo, e.wall_ms_hi, e.peak_bytes, e.fits);
        // #endregion
        Ok(())
    }

    fn cancel(prover: &pnp_tx_v9::Prover, unproven: Vec<u8>) {
        use pnp_tx_v9::{Options, SuppliedKeys};
        // #region cancel
        use pnp_accel_core::execution::CancelToken;

        let token = CancelToken::default();
        let opts = Options::default().cancel(token.clone());
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(5));
            token.cancel();
        });
        let result = prover.prove_transaction(&unproven, &SuppliedKeys::new(), &opts);
        // #endregion
        let _ = result;
    }

    fn keys_v9(
        prover: &pnp_tx_v9::Prover,
        unproven: Vec<u8>,
        opts: pnp_tx_v9::Options,
        prover_key: Vec<u8>,
        verifier_key: Vec<u8>,
        ir_source: Vec<u8>,
    ) -> Result<(), Box<dyn Error>> {
        // #region keys-v9
        use std::sync::Arc;
        use pnp_tx_v9::{RawKeyMaterial, SuppliedKeys};

        let mut keys = SuppliedKeys::new();
        keys.insert(
            "my/dapp/circuit".to_string(),
            RawKeyMaterial {
                prover_key: Arc::new(prover_key),                       // Vec<u8> each
                verifier_key: Arc::new(verifier_key),
                ir_source: Arc::new(ir_source),
                ..Default::default()                                    // or RawKeyMaterial::with_prover_file
            },
        );
        let proved = prover.prove_transaction(&unproven, &keys, &opts)?;
        // #endregion
        let _ = proved;
        Ok(())
    }

    fn keys_v8(
        prover: &pnp_tx::Prover,
        unproven: Vec<u8>,
        opts: pnp_tx::Options,
        prover_key: Vec<u8>,
        verifier_key: Vec<u8>,
        ir_source: Vec<u8>,
    ) -> Result<(), Box<dyn Error>> {
        // #region keys-v8
        use std::collections::HashMap;
        use midnight_transient_crypto::proofs::ProvingKeyMaterial;

        let mut keys = HashMap::new();
        keys.insert(
            "my/dapp/circuit".to_string(),
            ProvingKeyMaterial { prover_key, verifier_key, ir_source },    // Vec<u8> each
        );
        let proved = prover.prove_transaction(&unproven, keys, &opts)?;
        // #endregion
        let _ = proved;
        Ok(())
    }
}

fn main() {}
