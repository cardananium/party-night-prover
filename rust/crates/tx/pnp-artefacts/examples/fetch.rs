//! The manifest as a table, and the deployed set into the cache.
//!
//!   cargo run --release -p pnp-artefacts --example fetch -- [--network ledger-9|testnet-02] [--manifest]
//!         [--k 13,14,15 | --all-srs] [--keys] [--install] [--source URL|DIR] [--cache DIR] [--status]
//!
//! `--network` is `ledger-9` by default; `testnet-02` is ledger 8 (legacy,
//! for local networks). With no selection: the deployed set (the three
//! proving locations' files and their SRS). `--status` only reports what the cache holds — nothing is
//! fetched. `--install` runs the key index install for each proving
//! location afterwards. Exit 0 when every requested file is verified.

use std::{
    process::ExitCode,
    sync::{Arc, Mutex},
    time::Instant,
};

use pnp_artefacts::{Artefacts, Cache, DirSource, Fetcher, HttpSource, Manifest, Source, Status};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |f: &str| args.iter().any(|a| a == f);
    let value = |f: &str| {
        args.iter()
            .position(|a| a == f)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let network = value("--network").unwrap_or_else(|| "ledger-9".into());
    let m = match Manifest::for_network(&network) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let cache = value("--cache").map(Cache::new).unwrap_or_default();
    let source: Box<dyn Source> = match value("--source") {
        Some(s) if s.contains("://") => Box::new(HttpSource::new(s)),
        Some(dir) => Box::new(DirSource::new(dir)),
        None => pnp_artefacts::default_source_for(m),
    };

    if flag("--manifest") {
        println!(
            "network {}  ledger {}  generation {}  bucket {}",
            m.network, m.ledger, m.generation, m.bucket
        );
        println!("pinned: {}", m.pinned);
        println!("{:<28} {:>14}  sha256", "path", "bytes");
        for e in m.entries() {
            println!(
                "{:<28} {:>14}  {}",
                e.path,
                e.bytes,
                e.sha256.as_deref().unwrap_or("(unpinned)")
            );
        }
    }

    // What to fetch.
    let mut entries = Vec::new();
    let selected = flag("--keys") || flag("--all-srs") || value("--k").is_some();
    if !selected {
        entries.extend(m.deployed_set());
    }
    if flag("--keys") {
        for k in m.proving_locations() {
            entries.extend(k.entries());
        }
    }
    if flag("--all-srs") {
        entries.extend(m.srs.iter().map(|s| &s.file));
    }
    if let Some(ks) = value("--k") {
        for k in ks.split(',').filter_map(|k| k.trim().parse::<u32>().ok()) {
            match m.srs(k) {
                Some(s) => entries.push(&s.file),
                None => eprintln!("k={k}: not in the manifest"),
            }
        }
    }

    println!(
        "cache {}  source {}",
        cache.dir.display(),
        source.describe()
    );
    if flag("--status") {
        let mut bad = 0;
        for e in &entries {
            let s = cache.status(e);
            println!("{:<28} {:?}", e.path, s);
            if !matches!(s, Ok(Status::Verified)) {
                bad += 1;
            }
        }
        return if bad == 0 {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        };
    }

    let last = Arc::new(Mutex::new(String::new()));
    let mut fetcher = Fetcher::new(cache.clone(), source);
    let l = last.clone();
    fetcher.progress = Some(Box::new(move |p| {
        let mut l = l.lock().unwrap();
        if *l != p.path {
            *l = p.path.clone();
            eprintln!("fetching {}", p.path);
        }
        if p.done == p.total {
            eprintln!("  {} / {} bytes", p.done, p.total);
        }
    }));
    let mut failed = 0;
    for e in &entries {
        let t = Instant::now();
        match fetcher.fetch(e) {
            Ok(f) if f.transferred == 0 => println!(
                "{:<28} verified ({} bytes, {} ms)",
                e.path,
                f.bytes,
                t.elapsed().as_millis()
            ),
            Ok(f) => println!(
                "{:<28} fetched {} bytes{} in {} ms, verified",
                e.path,
                f.transferred,
                if f.resumed_from > 0 {
                    format!(" (resumed from {})", f.resumed_from)
                } else {
                    String::new()
                },
                f.ms
            ),
            Err(err) => {
                failed += 1;
                println!("{:<28} FAILED: {err}", e.path);
            }
        }
    }
    if flag("--install") && failed == 0 {
        let a = Artefacts::in_cache(&network, cache).expect("the manifest");
        for key in m.proving_locations() {
            match a.install_key(&key.location, None) {
                Ok(i) => println!(
                    "{:<28} key index {} ({} columns, {} bytes, {} ms) at {}",
                    key.location,
                    if i.reused { "reopened" } else { "installed" },
                    i.columns,
                    i.bytes,
                    i.ms,
                    i.index_path.display()
                ),
                Err(e) => {
                    failed += 1;
                    println!("{:<28} INSTALL FAILED: {e}", key.location);
                }
            }
        }
    }
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
