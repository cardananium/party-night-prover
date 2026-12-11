//! The auto context: with `resident_budget_bytes =
//! 0` the context picks the budget and the store itself, proves the three
//! deployed circuits byte for byte (`goldens/deployed.txt`), and on a box
//! with memory to spare does **no disk I/O** — the scratch lives in the RAM
//! tier, the key index in memory — which the stats and the journal say in
//! bytes. With the host's memory reading forced small
//! (`PNP_CAPS_AVAILABLE_MEMORY`, pnp-caps' override) the same bytes come
//! out of the same prover with scratch past the tier on the sealed file:
//! disk I/O > 0, route "paged". The resident prover behind
//! `PNP_RESIDENT_PROVER=1` gives the same bytes again (the A/B).
//!
//! The paged prover is the context's own choice (`pnp_tx::prover_kind`), and it
//! reads a key index: where the volume has no room for one
//! (`PNP_CAPS_STORAGE_FREE`), the context proves on the resident prover when
//! that fits — and is refused, naming the index, where the caller asked
//! for what only the paged prover gives.
//!
//! Skips by name without the artefacts under `PNP_ALLOW_NO_ARTEFACTS`, as
//! every artefact-dependent gate here does.
#![cfg(not(target_arch = "wasm32"))]

use std::{
    ffi::CString,
    fs,
    path::{Path, PathBuf},
    time::Instant,
};

use pnp::{
    context_prove_seeded, pnp_context_paged_stats, pnp_context_prepare, pnp_context_release,
    pnp_gpu_auto, pnp_set_profile, pnp_trim, PnpContextConfig, PnpGpuStatus, PnpPagedStats,
    FLAG_RESUMABLE, PNP_CONTEXT_JOURNAL, PNP_ERR_BUDGET, PNP_OK, PNP_RESIDENT_PROVER_ENV,
    ROUTE_IN_CORE_TIERED, ROUTE_PAGED, ROUTE_RESIDENT_PROVER,
};
use pnp_workload::deployed::{golden, prover_key_path, CIRCUITS};
use sha2::{Digest, Sha256};

/// The seed `goldens/deployed.txt` was recorded at.
const SEED: u8 = 42;
/// pnp-caps' override of the host's memory reading.
const AVAILABLE_ENV: &str = "PNP_CAPS_AVAILABLE_MEMORY";
/// pnp-caps' override of a volume's free space.
const STORAGE_FREE_ENV: &str = "PNP_CAPS_STORAGE_FREE";

static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct Artefacts {
    k: u32,
    ir: CString,
    pk: CString,
    vk: CString,
    srs: CString,
    location: CString,
}

fn cstr(p: &Path) -> CString {
    CString::new(p.to_str().expect("utf-8 path")).expect("no NUL")
}

fn zk_params() -> PathBuf {
    std::env::var_os("MIDNIGHT_PP")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").unwrap()).join(".cache/midnight/zk-params")
        })
}

/// Copy `loc`'s key, IR and VK under `root`, so the index the context
/// installs lands beside the copies and never in the user's cache.
fn artefacts(loc: &'static str, root: &Path) -> Option<Artefacts> {
    let k = match loc {
        "midnight/dust/spend" => 13,
        "midnight/zswap/output" => 14,
        "midnight/zswap/spend" => 15,
        _ => return None,
    };
    let pk_src = prover_key_path(loc)?;
    if !pk_src.is_file() {
        return None;
    }
    let dir = root.join(loc.replace('/', "-"));
    fs::create_dir_all(&dir).unwrap();
    let mut copied = Vec::new();
    for ext in ["bzkir", "prover", "verifier"] {
        let dst = dir.join(pk_src.with_extension(ext).file_name().unwrap());
        fs::copy(pk_src.with_extension(ext), &dst).unwrap();
        copied.push(dst);
    }
    let srs = zk_params().join(format!("bls_midnight_2p{k}"));
    if !srs.is_file() {
        return None;
    }
    Some(Artefacts {
        k,
        ir: cstr(&copied[0]),
        pk: cstr(&copied[1]),
        vk: cstr(&copied[2]),
        srs: cstr(&srs),
        location: CString::new(loc).unwrap(),
    })
}

impl Artefacts {
    fn config(&self, scratch: Option<&CString>, memory_bytes: u64, flags: u32) -> PnpContextConfig {
        PnpContextConfig {
            abi_version: 2,
            k: self.k,
            memory_bytes,
            max_witness_bytes: 1 << 20,
            key_location: self.location.as_ptr(),
            ir_path: self.ir.as_ptr(),
            prover_path: self.pk.as_ptr(),
            verifier_path: self.vk.as_ptr(),
            srs_path: self.srs.as_ptr(),
            scratch_dir: scratch.map(|s| s.as_ptr()).unwrap_or(std::ptr::null()),
            resident_budget_bytes: 0,
            scratch_budget_bytes: 0,
            threads: 0,
            reserved: flags,
            deadline_ms: 0,
        }
    }

    fn prepare(&self, config: &PnpContextConfig) -> Result<u64, i32> {
        let mut handle = 0;
        let rc = unsafe { pnp_context_prepare(config, &mut handle) };
        if rc == PNP_OK {
            Ok(handle)
        } else {
            Err(rc)
        }
    }
}

fn stats(handle: u64) -> PnpPagedStats {
    let mut s = PnpPagedStats::default();
    assert_eq!(unsafe { pnp_context_paged_stats(handle, &mut s) }, PNP_OK);
    s
}

fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn scratch_files(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .map(|d| {
            d.flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with("pnp-store-"))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The last journal line of `event`.
fn last_event(dir: &Path, event: &str) -> Option<String> {
    let needle = format!("\"event\":\"{event}\"");
    fs::read_to_string(dir.join(PNP_CONTEXT_JOURNAL))
        .unwrap_or_default()
        .lines()
        .rfind(|l| l.contains(&needle))
        .map(str::to_string)
}

struct EnvGuard(&'static str, Option<std::ffi::OsString>);
impl EnvGuard {
    fn set(name: &'static str, value: Option<String>) -> Self {
        let was = std::env::var_os(name);
        match value {
            Some(v) => std::env::set_var(name, v),
            None => std::env::remove_var(name),
        }
        EnvGuard(name, was)
    }
}
impl Drop for EnvGuard {
    fn drop(&mut self) {
        match self.1.take() {
            Some(v) => std::env::set_var(self.0, v),
            None => std::env::remove_var(self.0),
        }
    }
}

#[test]
fn the_auto_context_proves_the_goldens_without_touching_the_disk_and_pages_when_the_device_is_small(
) {
    if !pnp_workload::deployed::fixtures_present() {
        return;
    }
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let _no_resident = EnvGuard::set(PNP_RESIDENT_PROVER_ENV, None);
    // Steps 1-3 are the paged auto context's, which is
    // the context's own choice (`auto::choose_prover_kind`): nothing pins the prover
    // here. Step 4's `PNP_RESIDENT_PROVER=1` is the A/B.
    let _no_override = EnvGuard::set(AVAILABLE_ENV, None);
    let _no_storage = EnvGuard::set(STORAGE_FREE_ENV, None);
    assert_eq!(pnp_trim(), PNP_OK);
    assert!(pnp_set_profile(1, 4) > 0);
    assert_eq!(cpu_backend(), PNP_OK);
    let root = std::env::temp_dir().join(format!("pnp-ffi-auto-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let scratch = root.join("scratch");
    fs::create_dir_all(&scratch).unwrap();
    let scratch_c = cstr(&scratch);

    let mut proved = 0;
    let mut table = Vec::new();
    for (loc, _) in CIRCUITS {
        let witness =
            pnp_workload::deployed::preimage_bytes(loc).expect("checked by fixtures_present");
        let Some(a) = artefacts(loc, &root) else {
            if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
                eprintln!(
                    "SKIPPING {loc} (PNP_ALLOW_NO_ARTEFACTS is set): not in the zk-params cache"
                );
                continue;
            }
            panic!("{loc}: not in the zk-params cache; run ./ci/fetch-artefacts.sh, or set PNP_ALLOW_NO_ARTEFACTS=1");
        };
        let want =
            golden(loc, SEED).unwrap_or_else(|| panic!("{loc}: no golden line at seed {SEED}"));
        let seed = [SEED; 32];
        let n = 1u64 << a.k;

        // 1. The auto context on this box: the device chooses, the tier
        //    covers the scratch and the index, nothing reaches the disk.
        let t = Instant::now();
        let h = a
            .prepare(&a.config(Some(&scratch_c), 0, 0))
            .unwrap_or_else(|rc| panic!("{loc}: auto prepare {rc}"));
        let prepare_ms = t.elapsed().as_millis();
        let s = stats(h);
        assert_eq!(
            s.budget_source, 2,
            "{loc}: the device's reading chose the total ({s:?})"
        );
        assert!(
            s.total_budget_bytes > 0 && s.resident_budget_bytes > 0,
            "{s:?}"
        );
        assert!(s.resident_budget_bytes <= s.total_budget_bytes);
        assert_eq!(
            s.block_rows, n,
            "{loc}: the auto budget buys block = n at k={}",
            a.k
        );
        assert!(
            s.window_rows >= n,
            "{loc}: and the whole numerator window ({} < {n})",
            s.window_rows
        );
        // The tier is capped at the store's scratch estimate; the stats'
        // estimate is the disk one (sealed, the index included when this
        // prepare installed it), so the comparison is against the measured
        // high-water after the proof, below.
        assert!(s.ram_tier_bytes > 0, "{s:?}");
        assert_eq!(s.route, ROUTE_IN_CORE_TIERED, "{loc}: route {}", s.route);
        assert_eq!(s.index_in_ram, 1, "{loc}: the index is in memory ({s:?})");
        let budget_line = last_event(&scratch, "budget").expect("a budget line");
        assert!(
            budget_line.contains(r#""mode":"auto""#)
                && budget_line.contains(r#""source":"device""#),
            "{budget_line}"
        );
        assert!(
            budget_line.contains(r#""route":"in-core (tiered)""#),
            "{budget_line}"
        );

        let t = Instant::now();
        let proof = context_prove_seeded(h, witness, seed, None)
            .unwrap_or_else(|rc| panic!("{loc}: auto prove {rc}"));
        let prove_ms = t.elapsed().as_millis();
        assert_eq!(
            sha(&proof),
            want,
            "{loc}: the auto context is not the golden"
        );
        let s1 = stats(h);
        assert_eq!(s1.proofs, 1);
        assert_eq!(
            (s1.scratch_disk_read, s1.scratch_disk_written),
            (0, 0),
            "{loc}: the proof did disk I/O ({s1:?})"
        );
        assert!(
            s1.scratch_read > 0 && s1.scratch_written > 0,
            "{loc}: the scratch moved bytes, in RAM ({s1:?})"
        );
        // Every byte the proof wrote: the committed instance column is all
        // zeros and is never written (a column of the high water the tier
        // never holds).
        assert!(
            s1.ram_tier_used > 0 && s1.ram_tier_used + 32 * n >= s1.scratch_high_water,
            "{loc}: the tier held the scratch ({s1:?})"
        );
        assert!(
            s1.ram_tier_bytes >= s1.scratch_high_water,
            "{loc}: the tier's cap covers the measured scratch ({s1:?})"
        );
        assert_eq!(s1.route, ROUTE_IN_CORE_TIERED);
        assert!(
            scratch_files(&scratch).is_empty(),
            "{loc}: scratch left behind"
        );
        let proof_line = last_event(&scratch, "proof").expect("a proof line");
        assert!(
            proof_line.contains(r#""disk_read":0,"disk_written":0"#),
            "{loc}: the journal must say no disk I/O: {proof_line}"
        );
        assert!(
            proof_line.contains(r#""route":"in-core (tiered)""#),
            "{proof_line}"
        );
        assert!(proof_line.contains(r#""index_in_ram":1"#), "{proof_line}");
        assert_eq!(pnp_context_release(h), PNP_OK);

        // 2. The same context through the version-1 layout: the auto
        //    context with scratch under the temp directory, the same bytes.
        let v1 = a.config(None, 1 << 30, 0);
        let v1 = PnpContextConfig {
            abi_version: 1,
            ..v1
        };
        let h = a
            .prepare(&v1)
            .unwrap_or_else(|rc| panic!("{loc}: v1 prepare {rc}"));
        let s_v1 = stats(h);
        assert!(
            s_v1.resident_budget_bytes > 0,
            "{loc}: version 1 is the auto context ({s_v1:?})"
        );
        assert!(matches!(s_v1.budget_source, 1 | 2), "{s_v1:?}");
        assert!(
            s_v1.total_budget_bytes <= 1 << 30,
            "{loc}: memory_bytes caps the total ({s_v1:?})"
        );
        assert_eq!(
            s_v1.index_reused, 1,
            "{loc}: the second prepare reopens the index"
        );
        let proof_v1 = context_prove_seeded(h, witness, seed, None)
            .unwrap_or_else(|rc| panic!("{loc}: v1 prove {rc}"));
        assert_eq!(sha(&proof_v1), want, "{loc}: version 1 is not the golden");
        let s_v1 = stats(h);
        assert_eq!(
            (s_v1.scratch_disk_read, s_v1.scratch_disk_written),
            (0, 0),
            "{loc}: v1 at 1 GiB still does no disk I/O ({s_v1:?})"
        );
        assert_eq!(pnp_context_release(h), PNP_OK);

        // 3. A small device: the host's reading forced to the floor plus a
        //    sliver, so the tier is smaller than the scratch — the same
        //    bytes, paged, with disk I/O the stats and the journal count.
        //    The sliver is found, not a constant: from the floor plus 64 MiB
        //    the reading comes down in 4 MiB steps until the tier the host
        //    leaves is below the first context's scratch high water. The
        //    class index (the install default at k ≤ 15)
        //    halves the scratch, and the former 40 MiB sliver then bought a
        //    tier the whole scratch fit in.
        let mut small = s1.resident_floor_bytes + (64 << 20);
        let mut guard = EnvGuard::set(AVAILABLE_ENV, Some(small.to_string()));
        let h = loop {
            let h = a
                .prepare(&a.config(Some(&scratch_c), 0, 0))
                .unwrap_or_else(|rc| {
                    panic!("{loc}: small-device prepare {rc} at {} MiB", small >> 20)
                });
            if stats(h).ram_tier_bytes < s1.scratch_high_water {
                break h;
            }
            assert_eq!(pnp_context_release(h), PNP_OK);
            small -= 4 << 20;
            assert!(small > s1.resident_floor_bytes, "{loc}: no reading above the floor leaves a tier below the scratch high water {} MiB", s1.scratch_high_water >> 20);
            // The old guard goes first: a guard restores what it found, and
            // one made over a live one would be undone by that one's drop.
            drop(guard);
            guard = EnvGuard::set(AVAILABLE_ENV, Some(small.to_string()));
        };
        let _override = guard;
        let s_small = stats(h);
        assert_eq!(s_small.budget_source, 2, "{s_small:?}");
        assert!(s_small.total_budget_bytes <= small, "{s_small:?}");
        assert!(s_small.ram_tier_bytes < s1.scratch_high_water, "{loc}: the tier {} MiB is not below the first context's scratch high water {} MiB ({s_small:?})", s_small.ram_tier_bytes >> 20, s1.scratch_high_water >> 20);
        assert_eq!(s_small.route, ROUTE_PAGED, "{loc}: route {}", s_small.route);
        assert_eq!(s_small.index_in_ram, 0);
        let t = Instant::now();
        let proof_small = context_prove_seeded(h, witness, seed, None)
            .unwrap_or_else(|rc| panic!("{loc}: small-device prove {rc}"));
        let prove_small_ms = t.elapsed().as_millis();
        assert_eq!(
            sha(&proof_small),
            want,
            "{loc}: the small device is not the golden"
        );
        let s_small = stats(h);
        assert!(
            s_small.scratch_disk_read > 0 && s_small.scratch_disk_written > 0,
            "{loc}: a tier below the scratch must reach the disk ({s_small:?})"
        );
        assert_eq!(s_small.route, ROUTE_PAGED);
        assert!(scratch_files(&scratch).is_empty());
        let proof_line = last_event(&scratch, "proof").expect("a proof line");
        assert!(proof_line.contains(r#""route":"paged""#), "{proof_line}");
        assert_eq!(pnp_context_release(h), PNP_OK);
        drop(_override);

        // 4. The A/B: the resident prover behind the environment switch, the
        //    same bytes.
        let _resident = EnvGuard::set(PNP_RESIDENT_PROVER_ENV, Some("1".into()));
        let h = a
            .prepare(&a.config(Some(&scratch_c), 4 << 30, 0))
            .unwrap_or_else(|rc| panic!("{loc}: resident prepare {rc}"));
        let s_res = stats(h);
        assert_eq!(s_res.route, ROUTE_RESIDENT_PROVER, "{s_res:?}");
        assert_eq!(s_res.resident_budget_bytes, 0);
        let t = Instant::now();
        let proof_res = context_prove_seeded(h, witness, seed, None)
            .unwrap_or_else(|rc| panic!("{loc}: resident prove {rc}"));
        let prove_res_ms = t.elapsed().as_millis();
        assert_eq!(
            sha(&proof_res),
            want,
            "{loc}: the resident prover is not the golden"
        );
        assert_eq!(pnp_context_release(h), PNP_OK);
        drop(_resident);

        table.push(format!(
            "{loc}: k={} | auto: prepare {prepare_ms} ms, total {} MiB (device), blocks budget {} MiB, floor {} MiB, tier {} MiB (used {} MiB), index {} MiB in RAM, B={} W={}; prove {prove_ms} ms, scratch hw {} MiB, RAM I/O {} / {} MiB, disk I/O {} / {} B, route in-core (tiered) | small device ({} MiB reading): total {} MiB, tier {} MiB, disk I/O {} / {} MiB, prove {prove_small_ms} ms, route paged | resident prover: prove {prove_res_ms} ms",
            a.k,
            s.total_budget_bytes >> 20,
            s.resident_budget_bytes >> 20,
            s.resident_floor_bytes >> 20,
            s.ram_tier_bytes >> 20,
            s1.ram_tier_used >> 20,
            s.key_index_bytes >> 20,
            s.block_rows,
            s.window_rows,
            s1.scratch_high_water >> 20,
            s1.scratch_read >> 20,
            s1.scratch_written >> 20,
            s1.scratch_disk_read,
            s1.scratch_disk_written,
            small >> 20,
            s_small.total_budget_bytes >> 20,
            s_small.ram_tier_bytes >> 20,
            s_small.scratch_disk_read >> 20,
            s_small.scratch_disk_written >> 20,
        ));
        proved += 1;
    }
    for line in &table {
        eprintln!("{line}");
    }
    let _ = fs::remove_dir_all(&root);
    if proved == 0 && std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_none() {
        panic!("no deployed circuit was proved; this gate passed vacuously");
    }
}

/// Every file under `dir`, by name.
fn files_under(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                out.push(p.file_name().unwrap().to_string_lossy().into_owned());
            }
        }
    }
    out
}

/// A device with no room for the key index. The context that would have
/// installed one proves on the resident prover where the resident forecast
/// fits — the golden, no index written — and its journal
/// says why; a caller that pinned the paged prover or asked for a resumable
/// proof is refused for the index, as it always was; with room again the
/// context is the paged one.
#[test]
fn no_room_for_the_key_index_leaves_the_resident_prover_where_it_fits() {
    if !pnp_workload::deployed::fixtures_present() {
        return;
    }
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let _no_resident = EnvGuard::set(PNP_RESIDENT_PROVER_ENV, None);
    let _no_override = EnvGuard::set(AVAILABLE_ENV, None);
    let _no_storage = EnvGuard::set(STORAGE_FREE_ENV, None);
    assert_eq!(pnp_trim(), PNP_OK);
    assert!(pnp_set_profile(1, 4) > 0);
    assert_eq!(cpu_backend(), PNP_OK);
    let root = std::env::temp_dir().join(format!("pnp-ffi-noroom-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let scratch = root.join("scratch");
    fs::create_dir_all(&scratch).unwrap();
    let scratch_c = cstr(&scratch);
    let (loc, _) = CIRCUITS[0];
    let witness = pnp_workload::deployed::preimage_bytes(loc).expect("checked by fixtures_present");
    let Some(a) = artefacts(loc, &root) else {
        if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() {
            eprintln!("SKIPPING {loc} (PNP_ALLOW_NO_ARTEFACTS is set): not in the zk-params cache");
            return;
        }
        panic!("{loc}: not in the zk-params cache; run ./ci/fetch-artefacts.sh, or set PNP_ALLOW_NO_ARTEFACTS=1");
    };
    let want = golden(loc, SEED).unwrap_or_else(|| panic!("{loc}: no golden line at seed {SEED}"));
    let seed = [SEED; 32];
    let index_files = |root: &Path| {
        files_under(root)
            .into_iter()
            .filter(|n| n.ends_with(".index") || n.ends_with(".head"))
            .collect::<Vec<_>>()
    };

    {
        // The volume says it has a mebibyte: no index fits.
        let _full = EnvGuard::set(STORAGE_FREE_ENV, Some((1u64 << 20).to_string()));

        // 1. Nothing asked: the resident prover, and the journal says why.
        let h = a
            .prepare(&a.config(Some(&scratch_c), 0, 0))
            .unwrap_or_else(|rc| panic!("{loc}: prepare with no room for the index {rc}"));
        let s = stats(h);
        assert_eq!(s.route, ROUTE_RESIDENT_PROVER, "{loc}: {s:?}");
        let body = last_event(&scratch, "prover_kind").expect("a prover_kind line");
        assert!(
            body.contains(r#""prover_kind":"resident""#)
                && body.contains("no room for the key index"),
            "{body}"
        );
        let proof = context_prove_seeded(h, witness, seed, None)
            .unwrap_or_else(|rc| panic!("{loc}: resident prove {rc}"));
        assert_eq!(
            sha(&proof),
            want,
            "{loc}: the resident prover with no room for the index is not the golden"
        );
        assert_eq!(pnp_context_release(h), PNP_OK);
        assert_eq!(
            index_files(&root),
            Vec::<String>::new(),
            "{loc}: an index was written on a volume with no room for it"
        );

        // 2. The paged prover pinned (the host's `request_prover_kind`): refused,
        // and the refusal names the index.
        {
            struct Pinned;
            impl Drop for Pinned {
                fn drop(&mut self) {
                    pnp_tx::prover_kind::request_prover_kind(None);
                }
            }
            pnp_tx::prover_kind::request_prover_kind(Some(pnp_tx::prover_kind::ProverKind::Paged));
            let _paged = Pinned;
            assert_eq!(
                a.prepare(&a.config(Some(&scratch_c), 0, 0)).err(),
                Some(PNP_ERR_BUDGET),
                "{loc}: the paged prover pinned, no room for its index"
            );
            let refused = last_event(&scratch, "refused").expect("a refusal");
            assert!(refused.contains(r#""resource":"index""#), "{refused}");
        }

        // 3. A resumable proof: its checkpoints are the paged prover's.
        assert_eq!(
            a.prepare(&a.config(Some(&scratch_c), 0, FLAG_RESUMABLE))
                .err(),
            Some(PNP_ERR_BUDGET),
            "{loc}: a resumable proof, no room for the index"
        );
        let refused = last_event(&scratch, "refused").expect("a refusal");
        assert!(refused.contains(r#""resource":"index""#), "{refused}");
        assert_eq!(index_files(&root), Vec::<String>::new());
    }

    // 4. With room: the paged prover, its index installed, the same bytes.
    let h = a
        .prepare(&a.config(Some(&scratch_c), 0, 0))
        .unwrap_or_else(|rc| panic!("{loc}: prepare with room {rc}"));
    let s = stats(h);
    assert_eq!(s.route, ROUTE_IN_CORE_TIERED, "{loc}: {s:?}");
    assert_eq!(
        s.index_reused, 0,
        "{loc}: this prepare installed the index ({s:?})"
    );
    let body = last_event(&scratch, "prover_kind").expect("a prover_kind line");
    assert!(body.contains(r#""prover_kind":"paged""#), "{body}");
    let proof = context_prove_seeded(h, witness, seed, None)
        .unwrap_or_else(|rc| panic!("{loc}: paged prove {rc}"));
    assert_eq!(
        sha(&proof),
        want,
        "{loc}: the paged prover is not the golden"
    );
    assert_eq!(pnp_context_release(h), PNP_OK);
    assert_eq!(
        index_files(&root).len(),
        2,
        "{loc}: the index and its head, once: {:?}",
        index_files(&root)
    );
    assert_eq!(pnp_trim(), PNP_OK);
    let _ = fs::remove_dir_all(&root);
}

/// The CPU backend, chosen through the product's own entry (`pnp_gpu_auto`, mode 0).
fn cpu_backend() -> i32 {
    let mut status = PnpGpuStatus::default();
    unsafe { pnp_gpu_auto(0, 0, 0, 0, &mut status) }
}
