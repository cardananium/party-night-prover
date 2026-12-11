//! The artefacts' acceptance: the three deployed locations resolve
//! from an **empty** cache against a local HTTP fixture server (no network
//! in tests), an interrupted fetch resumes with `Range` from the bytes on
//! disk, a corrupted file is refused by name, the key index installs beside
//! the fetched artefact in the layout `pnp_context_prepare` reopens
//! (`index_reused = 1`), and the deployed dust/spend proof through that
//! context reproduces its golden (`goldens/deployed.txt`, seed 42 — the
//! seeded path is `pnp::context_prove_seeded`, a conformance fixture, not
//! the C ABI).
//!
//! The fixture server serves copies of the deployed set out of the
//! zk-params cache (`~/.cache/midnight/zk-params`, `MIDNIGHT_PP`); without
//! them the tests skip by name under `PNP_ALLOW_NO_ARTEFACTS`, as every
//! artefact-dependent gate in this workspace does.
#![cfg(not(target_arch = "wasm32"))]

mod fixture_server;

use std::{
    ffi::CString,
    fs,
    path::{Path, PathBuf},
    sync::{atomic::AtomicBool, Arc, Mutex},
    time::Instant,
};

use fixture_server::Server;
use midnight_transient_crypto::proofs::{KeyLocation, ProvingKeyMaterial, Resolver};
use pnp_artefacts::{
    cache::sha256_file, Artefacts, Cache, DirSource, Error, Fetcher, HttpSource, Manifest, Status,
    Supplied,
};

const NETWORK: &str = "testnet-02";
const DUST: &str = "midnight/dust/spend";
/// The seed `goldens/deployed.txt` was recorded at.
const SEED: u8 = 42;

static SERIAL: Mutex<()> = Mutex::new(());

fn zk_params() -> PathBuf {
    pnp_zk_params::cache_dir()
}

/// A fixture directory holding copies of the manifest's deployed set, or
/// `None` (skip by name) when the cache lacks one of them.
fn fixture_dir(root: &Path) -> Option<PathBuf> {
    let m = Manifest::for_network(NETWORK).unwrap();
    let dir = root.join("bucket");
    for e in m.deployed_set() {
        let src = zk_params().join(&e.path);
        if !src.is_file() {
            if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
                eprintln!(
                    "SKIPPING (PNP_ALLOW_NO_ARTEFACTS is set): {} is not in {}",
                    e.path,
                    zk_params().display()
                );
                return None;
            }
            panic!(
                "{}: not in {}; run ./ci/fetch-artefacts.sh, or set PNP_ALLOW_NO_ARTEFACTS=1",
                e.path,
                zk_params().display()
            );
        }
        let dst = dir.join(&e.path);
        fs::create_dir_all(dst.parent().unwrap()).unwrap();
        fs::copy(&src, &dst).unwrap();
    }
    Some(dir)
}

/// A test's directory under the temp dir, removed when it is dropped: at the
/// end of a passing test and while a failing one unwinds (the gate's copy of
/// the deployed set, its caches and scratch come to about 500 MB).
struct Root(PathBuf);

impl std::ops::Deref for Root {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fresh_root(name: &str) -> Root {
    let root = std::env::temp_dir().join(format!("pnp-artefacts-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    Root(root)
}

fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// The whole acceptance in one process: one fixture server, one FFI
/// runtime, the steps in order (the FFI is process-global, so the test
/// binary takes them serially).
#[test]
fn the_deployed_set_resolves_resumes_refuses_and_installs_through_a_local_server() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let root = fresh_root("gate");
    let Some(bucket) = fixture_dir(&root) else {
        return;
    };
    let server = Server::serve(bucket.clone());
    let m = Manifest::for_network(NETWORK).unwrap();
    let load = fs::read_to_string("/proc/loadavg").ok().or_else(|| {
        std::process::Command::new("uptime")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
    });
    eprintln!(
        "fixture server {} over {} — load {}",
        server.base,
        bucket.display(),
        load.unwrap_or_default().trim()
    );

    // ---- 1. an empty cache: every deployed file fetched, verified, resolved.
    let cache = Cache::new(root.join("cache-a"));
    let progress: Arc<Mutex<Vec<(String, u64, u64)>>> = Default::default();
    let mut fetcher = Fetcher::new(cache.clone(), Box::new(HttpSource::new(&server.base)));
    let p = progress.clone();
    fetcher.progress = Some(Box::new(move |pr| {
        p.lock().unwrap().push((pr.path.clone(), pr.done, pr.total))
    }));
    let t = Instant::now();
    let fetched = fetcher.fetch_deployed(m).unwrap();
    let fetch_ms = t.elapsed().as_millis();
    assert_eq!(fetched.len(), 12, "3 SRS + 3 × 3 key files");
    let mut total = 0u64;
    for f in &fetched {
        let e = m.entry(&f.path).unwrap();
        assert_eq!(
            f.transferred, e.bytes,
            "{}: a fresh fetch transfers the whole file",
            f.path
        );
        assert_eq!((f.resumed_from, f.range_honoured), (0, true), "{}", f.path);
        assert!(
            f.file.is_file() && !cache.part_path(e).exists(),
            "{}: final name, no .part",
            f.path
        );
        assert_eq!(
            hex(&sha256_file(&f.file).unwrap()),
            e.sha256.clone().unwrap(),
            "{}: the cache holds the pinned bytes",
            f.path
        );
        assert_eq!(cache.status(e).unwrap(), Status::Verified);
        total += e.bytes;
    }
    // Every file reported its last byte.
    for e in m.deployed_set() {
        assert!(
            progress
                .lock()
                .unwrap()
                .iter()
                .any(|(p, d, t)| p == &e.path && d == t && *t == e.bytes),
            "{}: progress reached the end",
            e.path
        );
    }
    eprintln!(
        "fetched {} files, {} bytes, in {} ms over loopback",
        fetched.len(),
        total,
        fetch_ms
    );
    // Fetching again moves nothing: nothing is fetched twice.
    let requests_before = server.log().len();
    let again = fetcher.fetch_deployed(m).unwrap();
    assert!(
        again.iter().all(|f| f.transferred == 0),
        "a verified file is not refetched"
    );
    assert_eq!(
        server.log().len(),
        requests_before,
        "no request for a verified file"
    );

    // The resolver: the three locations from the cache, each file hashed.
    let artefacts = Artefacts::in_cache(NETWORK, cache.clone()).unwrap();
    for key in m.proving_locations() {
        let got = artefacts
            .resolve(&key.location)
            .unwrap()
            .unwrap_or_else(|| panic!("{}: resolves", key.location));
        assert_eq!(
            got.prover_key,
            fs::read(bucket.join(&key.prover().path)).unwrap(),
            "{}",
            key.location
        );
        assert_eq!(
            got.verifier_key,
            fs::read(bucket.join(&key.verifier().path)).unwrap()
        );
        assert_eq!(
            got.ir_source,
            fs::read(bucket.join(&key.ir().path)).unwrap()
        );
        // Through the trait upstream resolves by.
        let via_trait = pollster::block_on(
            artefacts.resolve_key(KeyLocation(std::borrow::Cow::Owned(key.location.clone()))),
        )
        .unwrap()
        .unwrap();
        assert_eq!(via_trait.prover_key, got.prover_key);
        assert_eq!(
            artefacts.srs_path(key.k.unwrap()).unwrap(),
            cache.dir.join(format!("bls_midnight_2p{}", key.k.unwrap()))
        );
    }
    assert!(artefacts
        .resolve("midnight/contract/nothing")
        .unwrap()
        .is_none());
    assert!(matches!(
        artefacts.install_key("midnight/contract/nothing", None),
        Err(Error::UnknownLocation(_))
    ));

    // Supplied material for an external location, and the ledger's shape.
    let dust_material = artefacts.resolve(DUST).unwrap().unwrap();
    let supplied = Supplied::from_iter([(
        "dapp/contract/circuit",
        ProvingKeyMaterial {
            prover_key: dust_material.prover_key.clone(),
            verifier_key: dust_material.verifier_key.clone(),
            ir_source: dust_material.ir_source.clone(),
        },
    )]);
    let with = artefacts.clone().with_supplied(supplied.clone());
    assert_eq!(
        with.resolve("dapp/contract/circuit")
            .unwrap()
            .unwrap()
            .verifier_key,
        dust_material.verifier_key
    );
    assert!(with.knows("dapp/contract/circuit") && with.knows(DUST) && !with.knows("dapp/other"));
    let external: midnight_ledger::prove::ExternalResolver =
        pnp_artefacts::external_resolver(supplied);
    let ext = pollster::block_on(external(KeyLocation(std::borrow::Cow::Borrowed(
        "dapp/contract/circuit",
    ))))
    .unwrap()
    .unwrap();
    assert_eq!(ext.ir_source, dust_material.ir_source);
    assert!(
        pollster::block_on(external(KeyLocation(std::borrow::Cow::Borrowed(DUST))))
            .unwrap()
            .is_none(),
        "the external resolver never answers for a built-in"
    );

    // ---- 2. an interrupted fetch resumes from the bytes on disk with Range.
    let cache_b = Cache::new(root.join("cache-b"));
    let fetcher_b = Fetcher::new(cache_b.clone(), Box::new(HttpSource::new(&server.base)));
    let srs13 = &m.srs(13).unwrap().file;
    const CUT: u64 = 700_000;
    let before = server.requests_for(&srs13.path).len();
    server.cut_next(&srs13.path, CUT);
    let err = fetcher_b.fetch(srs13).unwrap_err();
    assert!(
        matches!(err, Error::Transport { .. }),
        "a cut connection is a transport error: {err}"
    );
    let on_disk = fs::metadata(cache_b.part_path(srs13)).unwrap().len();
    assert!(
        on_disk > 0 && on_disk <= CUT,
        "the .part holds what was written: {on_disk} of {CUT}"
    );
    assert!(
        !cache_b.path(srs13).exists(),
        "nothing under the final name after a cut"
    );
    assert_eq!(cache_b.status(srs13).unwrap(), Status::Partial(on_disk));
    let resumed = fetcher_b.fetch(srs13).unwrap();
    assert_eq!(
        resumed.resumed_from, on_disk,
        "resumed from the part's length"
    );
    assert!(resumed.range_honoured);
    assert_eq!(
        resumed.transferred,
        srs13.bytes - on_disk,
        "only the rest was transferred"
    );
    let reqs = server.requests_for(&srs13.path)[before..].to_vec();
    assert_eq!(reqs.len(), 2, "one cut request, one resume: {reqs:?}");
    assert_eq!(reqs[0].range, None);
    assert_eq!(
        reqs[1].range.as_deref(),
        Some(format!("bytes={on_disk}-").as_str()),
        "the resume asked for the bytes it lacked"
    );
    assert_eq!(
        cache_b.status(srs13).unwrap(),
        Status::Verified,
        "the resumed file hashes to its pin"
    );
    assert!(!cache_b.part_path(srs13).exists());
    eprintln!(
        "resume: cut at {on_disk} of {} bytes, resumed with `Range: {}`, {} bytes more",
        srs13.bytes,
        reqs[1].range.as_deref().unwrap(),
        resumed.transferred
    );

    // A cancel keeps the part too, and the next call resumes it.
    let dust_pk = m.key(DUST).unwrap().prover();
    let cancel = Arc::new(AtomicBool::new(true));
    let mut cancelling = Fetcher::new(cache_b.clone(), Box::new(HttpSource::new(&server.base)));
    cancelling.cancel = Some(cancel.clone());
    assert!(matches!(
        cancelling.fetch(dust_pk).unwrap_err(),
        Error::Cancelled { .. }
    ));
    cancel.store(false, std::sync::atomic::Ordering::Relaxed);
    let after = cancelling.fetch(dust_pk).unwrap();
    assert_eq!(cache_b.status(dust_pk).unwrap(), Status::Verified);
    assert_eq!(after.transferred + after.resumed_from, dust_pk.bytes);

    // ---- 3. one flipped byte: refused by name; a wrong file under its name
    // is refused and never refetched.
    let cache_c = Cache::new(root.join("cache-c"));
    let fetcher_c = Fetcher::new(cache_c.clone(), Box::new(HttpSource::new(&server.base)));
    server.corrupt(&dust_pk.path, 1000);
    let err = fetcher_c.fetch(dust_pk).unwrap_err();
    match &err {
        Error::Mismatch {
            path,
            expected,
            actual,
            bytes,
            ..
        } => {
            assert_eq!(path, &dust_pk.path);
            assert_eq!(expected, dust_pk.sha256.as_ref().unwrap());
            assert_ne!(actual, expected);
            assert_eq!(*bytes, dust_pk.bytes);
        }
        other => panic!("a flipped byte is a mismatch by name, got {other}"),
    }
    let msg = err.to_string();
    assert!(
        msg.contains("dust/9/spend.prover") && msg.contains("refused"),
        "{msg}"
    );
    assert!(
        !cache_c.path(dust_pk).exists() && !cache_c.part_path(dust_pk).exists(),
        "a mismatched transfer leaves nothing"
    );
    server.clear_corrupt(&dust_pk.path);
    fetcher_c.fetch(dust_pk).unwrap();
    assert_eq!(cache_c.status(dust_pk).unwrap(), Status::Verified);
    // Corrupt the file under its final name: refused, kept, not refetched.
    {
        let p = cache_c.path(dust_pk);
        let mut bytes = fs::read(&p).unwrap();
        bytes[2000] ^= 0x01;
        fs::write(&p, bytes).unwrap();
    }
    fetcher_c.forget();
    let requests_before = server.requests_for(&dust_pk.path).len();
    let err = fetcher_c.fetch(dust_pk).unwrap_err();
    assert!(
        matches!(&err, Error::Mismatch { path, .. } if path == &dust_pk.path),
        "{err}"
    );
    assert!(matches!(
        cache_c.status(dust_pk).unwrap(),
        Status::Mismatch { .. }
    ));
    assert_eq!(
        server.requests_for(&dust_pk.path).len(),
        requests_before,
        "a mismatched file is never silently refetched"
    );
    assert!(
        cache_c.path(dust_pk).is_file(),
        "and is left in place for the app to decide"
    );
    let art_c = Artefacts::in_cache(NETWORK, cache_c.clone()).unwrap();
    let err = art_c
        .resolve(DUST)
        .err()
        .expect("the resolver refuses a mismatched file");
    assert!(
        matches!(&err, Error::Mismatch { path, .. } if path == &dust_pk.path),
        "the resolver refuses it by name too: {err}"
    );
    let io: std::io::Error =
        pollster::block_on(art_c.resolve_key(KeyLocation(std::borrow::Cow::Borrowed(DUST))))
            .err()
            .expect("an io::Error");
    assert_eq!(io.kind(), std::io::ErrorKind::InvalidData);
    assert!(io.to_string().contains("dust/9/spend.prover"), "{io}");
    assert!(
        matches!(art_c.install_key(DUST, None), Err(Error::Mismatch { .. })),
        "and the install refuses it"
    );
    cache_c.discard(dust_pk).unwrap();
    assert_eq!(cache_c.status(dust_pk).unwrap(), Status::Missing);
    fetcher_c.fetch(dust_pk).unwrap();
    assert_eq!(cache_c.status(dust_pk).unwrap(), Status::Verified);
    // A wrong length is a mismatch before any hashing.
    {
        let p = cache_c.path(dust_pk);
        let mut bytes = fs::read(&p).unwrap();
        bytes.push(0);
        fs::write(&p, bytes).unwrap();
    }
    assert!(
        matches!(cache_c.status(dust_pk).unwrap(), Status::Mismatch { actual, .. } if actual.contains("bytes"))
    );

    // ---- 4. the key index beside the fetched artefact, then the FFI reopens
    // it and the dust/spend proof through it is the golden.
    let t = Instant::now();
    let installed = artefacts.install_key(DUST, None).unwrap();
    let install_ms = t.elapsed().as_millis();
    assert!(!installed.reused, "the first install writes");
    assert_eq!(installed.k, 13);
    assert_eq!(
        installed.index_path.parent().unwrap(),
        cache.dir.join("dust/9/pnp-key-index"),
        "beside the artefact"
    );
    assert!(installed.index_path.is_file() && installed.head_path.is_file());
    assert_eq!(
        installed.digest,
        pnp_artefacts::index::digest_of(&cache.path(dust_pk)).unwrap()
    );
    assert!(installed.columns > 0 && installed.bytes > 0);
    let t = Instant::now();
    let reopened = artefacts.install_key(DUST, None).unwrap();
    let reopen_ms = t.elapsed().as_millis();
    assert!(reopened.reused, "the second install reopens");
    assert_eq!(
        (reopened.index_path.clone(), reopened.bytes),
        (installed.index_path.clone(), installed.bytes)
    );
    eprintln!("key index dust/spend: install {install_ms} ms ({} columns, {} bytes), reopen {reopen_ms} ms", installed.columns, installed.bytes);
    // A torn head is discarded and the index reinstalled.
    fs::write(
        &installed.head_path,
        &fs::read(&installed.head_path).unwrap()[..40],
    )
    .unwrap();
    let re = artefacts.install_key(DUST, None).unwrap();
    assert!(!re.reused && re.head_path.is_file());
    // All three proving locations install (zswap/spend at k=15 is the ~1 s one).
    let t = Instant::now();
    let all = artefacts.install_keys(None).unwrap();
    assert_eq!(all.len(), 3);
    assert!(
        all.iter().any(|i| i.reused) && all.iter().filter(|i| !i.reused).count() == 2,
        "{all:?}"
    );
    eprintln!(
        "install_keys (3 locations, dust reused): {} ms",
        t.elapsed().as_millis()
    );

    ffi_reopens_the_index_and_proves_the_golden(&artefacts, &root);
    drop(server);
}

/// The FFI's paged context over the fetched files: `index_reused = 1` on
/// the first prepare (the index this crate installed is the one it looks
/// for), then the seeded proof equals `goldens/deployed.txt`.
fn ffi_reopens_the_index_and_proves_the_golden(artefacts: &Artefacts, root: &Path) {
    use pnp::{
        context_prove_seeded, pnp_context_paged_stats, pnp_context_prepare, pnp_context_release,
        pnp_gpu_auto, pnp_set_profile, pnp_trim, PnpContextConfig, PnpGpuStatus, PnpPagedStats,
        PNP_OK,
    };
    use pnp_workload::deployed::{golden, preimage_bytes};
    use sha2::{Digest, Sha256};

    // The preimage is Midnight-derived: the fixture cache's, not the tree's.
    if !pnp_workload::deployed::fixtures_present() {
        return;
    }

    assert_eq!(pnp_trim(), PNP_OK);
    assert!(pnp_set_profile(1, 4) > 0);
    // The CPU backend, through the product's own entry (mode 0 of the GPU policy).
    let mut status = PnpGpuStatus::default();
    assert_eq!(unsafe { pnp_gpu_auto(0, 0, 0, 0, &mut status) }, PNP_OK);
    let key = artefacts.builtin(DUST).unwrap();
    let cstr = |p: &Path| CString::new(p.to_str().unwrap()).unwrap();
    let (ir, pk, vk) = (
        cstr(&artefacts.cache.path(key.ir())),
        cstr(&artefacts.cache.path(key.prover())),
        cstr(&artefacts.cache.path(key.verifier())),
    );
    let srs = cstr(&artefacts.srs_path(13).unwrap());
    let location = CString::new(DUST).unwrap();
    let scratch = root.join("scratch");
    fs::create_dir_all(&scratch).unwrap();
    let scratch_c = cstr(&scratch);
    let config = PnpContextConfig {
        abi_version: 3,
        k: 13,
        memory_bytes: 4 << 30,
        max_witness_bytes: 1 << 20,
        key_location: location.as_ptr(),
        ir_path: ir.as_ptr(),
        prover_path: pk.as_ptr(),
        verifier_path: vk.as_ptr(),
        srs_path: srs.as_ptr(),
        scratch_dir: scratch_c.as_ptr(),
        resident_budget_bytes: 256 << 20,
        scratch_budget_bytes: 0,
        threads: 0,
        reserved: 0,
        deadline_ms: 0,
    };
    let mut handle = 0u64;
    let t = Instant::now();
    let rc = unsafe { pnp_context_prepare(&config, &mut handle) };
    assert_eq!(rc, PNP_OK, "pnp_context_prepare over the fetched artefacts");
    let prepare_ms = t.elapsed().as_millis();
    let mut stats = PnpPagedStats::default();
    assert_eq!(
        unsafe { pnp_context_paged_stats(handle, &mut stats) },
        PNP_OK
    );
    assert_eq!(
        stats.index_reused, 1,
        "the FFI reopened the index pnp-artefacts installed (it did not reinstall): {stats:?}"
    );
    // The pinned preimage, as the proof server would receive it.
    let witness: &[u8] = preimage_bytes(DUST).expect("checked by fixtures_present");
    let t = Instant::now();
    let proof = context_prove_seeded(handle, witness, [SEED; 32], None).expect("the seeded proof");
    let prove_ms = t.elapsed().as_millis();
    let got = format!("{:x}", Sha256::digest(&proof));
    let want = golden(DUST, SEED).unwrap();
    assert_eq!(
        got, want,
        "dust/spend through the fetched, verified, pre-installed artefacts is the golden"
    );
    assert_eq!(pnp_context_release(handle), PNP_OK);
    eprintln!("ffi: prepare {prepare_ms} ms (index reused), dust/spend seed {SEED} prove {prove_ms} ms = golden {got}");
}

/// The same resolution from a directory source (a bundle the app ships):
/// no HTTP at all.
#[test]
fn a_directory_source_resolves_the_deployed_set() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let root = fresh_root("dir");
    let Some(bucket) = fixture_dir(&root) else {
        return;
    };
    let m = Manifest::for_network(NETWORK).unwrap();
    let cache = Cache::new(root.join("cache"));
    let fetcher = Fetcher::new(cache.clone(), Box::new(DirSource::new(&bucket)));
    let fetched = fetcher.fetch_deployed(m).unwrap();
    assert_eq!(fetched.len(), 12);
    let a = Artefacts::in_cache(NETWORK, cache).unwrap();
    for key in m.proving_locations() {
        assert!(
            a.resolve(&key.location).unwrap().is_some(),
            "{}",
            key.location
        );
    }
    // A file the source lacks is named.
    let missing = pnp_artefacts::Entry {
        path: "zswap/9/absent.prover".into(),
        bytes: 1,
        sha256: Some("00".repeat(32)),
    };
    assert!(
        matches!(fetcher.fetch(&missing).unwrap_err(), Error::NotAtSource { path, .. } if path == "zswap/9/absent.prover")
    );
    // An unpinned entry is refused before any transfer.
    let unpinned = pnp_artefacts::Entry {
        path: "bls_midnight_2p13".into(),
        bytes: 1,
        sha256: None,
    };
    assert!(
        matches!(fetcher.fetch(&unpinned).unwrap_err(), Error::Unpinned(p) if p == "bls_midnight_2p13")
    );
}

/// The pins are the files in the proof server's own cache on this box:
/// when the cache has a manifest entry under its name, it hashes to the
/// pin (skipped per file otherwise — a box without k=25 is not a failure).
#[test]
fn the_pins_are_the_cache_on_this_box() {
    let m = Manifest::for_network(NETWORK).unwrap();
    let cache = Cache::default();
    let (mut checked, mut absent) = (0, 0);
    for e in m.entries() {
        // The large SRS files take seconds each; this test hashes k ≤ 20
        // and the keys, `PNP_PIN_ALL=1` hashes everything (6.4 GB at k=25).
        let big = e
            .path
            .strip_prefix("bls_midnight_2p")
            .and_then(|k| k.parse::<u32>().ok())
            .is_some_and(|k| k > 20);
        if big && std::env::var_os("PNP_PIN_ALL").is_none() {
            continue;
        }
        if !cache.path(e).is_file() {
            absent += 1;
            continue;
        }
        assert_eq!(
            cache.status(e).unwrap(),
            Status::Verified,
            "{}: the cache's file is the pinned one",
            e.path
        );
        checked += 1;
    }
    eprintln!(
        "pins checked against {}: {checked} verified, {absent} absent",
        cache.dir.display()
    );
}
