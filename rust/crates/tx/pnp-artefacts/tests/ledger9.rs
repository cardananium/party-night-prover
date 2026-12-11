//! The real generation10 public cache, fetched from an empty directory and
//! installed through the retained proof-line index reader.
use pnp_artefacts::{Artefacts, Cache, DirSource, Fetcher, Manifest};
use std::{fs, path::PathBuf};

#[test]
fn generation10_fetches_verifies_and_reopens_the_dust_index() {
    let source = std::env::var_os("PNP_LEDGER9_ARTEFACTS")
        .map(PathBuf::from)
        .unwrap_or_else(pnp_zk_params::cache_dir);
    let manifest = Manifest::for_network("ledger-9").unwrap();
    let missing: Vec<_> = manifest
        .deployed_set()
        .into_iter()
        .filter(|e| !source.join(&e.path).is_file())
        .map(|e| e.path.clone())
        .collect();
    if !missing.is_empty() && std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
        eprintln!(
            "SKIPPING ledger9 artefacts (PNP_ALLOW_NO_ARTEFACTS): {}",
            missing.join(", ")
        );
        return;
    }
    assert!(
        missing.is_empty(),
        "ledger9 files missing from {}: {}; set PNP_LEDGER9_ARTEFACTS",
        source.display(),
        missing.join(", ")
    );
    let root =
        std::env::temp_dir().join(format!("pnp-ledger9-artefacts-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    // Removed when the test ends, passed or not.
    let _cleanup = RemoveOnDrop(root.clone());
    let cache = Cache { dir: root.clone() };
    let fetcher = Fetcher::new(cache.clone(), Box::new(DirSource::new(source)));
    let fetched = fetcher.fetch_deployed(manifest).unwrap();
    assert_eq!(fetched.len(), 12);
    assert!(fetched.iter().all(|r| r.transferred == r.bytes));
    let artefacts = Artefacts::in_cache("ledger-9", cache).unwrap();
    let material = artefacts
        .read_builtin("midnight/dust/spend")
        .unwrap()
        .unwrap();
    assert!(material.ir_source.starts_with(b"midnight:ir-source[v2]:"));
    assert_eq!(material.prover_key.len(), 2_175_878);
    let first = artefacts
        .install_key("midnight/dust/spend", Some(64 << 20))
        .unwrap();
    assert!(!first.reused);
    assert_eq!(first.k, 13);
    let second = artefacts
        .install_key("midnight/dust/spend", Some(64 << 20))
        .unwrap();
    assert!(second.reused);
    assert_eq!(first.digest, second.digest);
    assert_eq!(first.bytes, second.bytes);
    assert!(fetcher
        .fetch_deployed(manifest)
        .unwrap()
        .iter()
        .all(|r| r.transferred == 0));
}

struct RemoveOnDrop(PathBuf);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
