//! The paged model against the paged prover: the tests reproduce the sweep
//! within the stated tolerance.
//!
//! The three deployed circuits are proved through `pnp_prover::v1::prove_paged`
//! exactly as a host would run it: the key streamed into a `FileBlob` index
//! (`Deployed::install`), the SRS read from the published `bls_midnight_2p<k>`
//! file (`SrsSource::Paged`), scratch on a second `FileBlob`, every block size
//! from the budget the admission derived — and the proof's SHA-256 must be the
//! golden's (`pnp-conformance/goldens/deployed.txt`), because a model of a
//! prover that produces different bytes is a model of nothing.
//!
//! Then what the model states is held against what happened:
//!
//! * the resident peak — `pnp_metrics::wasm::Tracking` over `System` as the
//!   global allocator, the same counter the browser build reports, so the
//!   number is the allocator's live bytes and not the kernel's page cache —
//!   against `floor.total`, **and per phase**: the prover's stage diagnostics
//!   (`pnp_prover::diagnostics`) give the allocator's peak at every stage
//!   boundary, so each phase's rise is held against its own term;
//! * the scratch high-water against `disk.scratch_bytes`, and the key index's
//!   reservation against `disk.key_index_bytes`, exactly;
//! * the bytes moved — the two stores' `io_bytes` and the SRS's `bytes_read`
//!   — against `io.total_bytes`.
//!
//! The floor and the I/O are bounds; the test asserts they bound, prints the
//! ratio, and that ratio is what `tests/calibration.rs` pins. Release build:
//! `cargo test --release -p pnp-admit --test paged_peak`. Skips by name
//! without the artefacts under `PNP_ALLOW_NO_ARTEFACTS`.
#![cfg(not(target_arch = "wasm32"))]

use std::sync::{Mutex, MutexGuard};

use pnp_admit::{KeyDescriptor, PagedForecast};
use pnp_keygen::v1::{PagedSrs, SrsSource};
use pnp_metrics::wasm::{peak_live_bytes, reset_peak_live, Tracking};
use pnp_prover::diagnostics;
use pnp_store::{Budget, FileBlob, Store};
use pnp_workload::deployed::{Deployed, PrepareError};
use sha2::{Digest, Sha256};

#[global_allocator]
static ALLOC: Tracking<std::alloc::System> = Tracking::new(std::alloc::System);

static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn mib(b: u64) -> f64 {
    b as f64 / 1_048_576.0
}

// ------------------------------------------------------------ the goldens

/// `pnp-conformance/goldens/deployed.txt`: seed 42, hex SHA-256 of the transcript.
const GOLDENS: &[(&str, &str)] = &[
    (
        "midnight/dust/spend",
        "b516424369aa25f7499e9125ae9f11ed4ea743f1335cbd519e5f3bcfd31f9fd8",
    ),
    (
        "midnight/zswap/output",
        "56668e2fe4437ac06850b503205b68b32f3b8a77b1756338e77fe9338b9565d3",
    ),
    (
        "midnight/zswap/spend",
        "1243ba9826aaf205e5785c60e77d4635f435b241c7224f00b8d04a5eb95d8b5d",
    ),
];

fn scratch_dir() -> std::path::PathBuf {
    std::env::var_os("PNP_SCRATCH_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct Run {
    proof: Vec<u8>,
    /// The allocator's peak over what was live at entry.
    peak: u64,
    /// `(stage, live at the boundary, peak so far)`, from the prover's
    /// diagnostics, both over what was live at entry — the phase that ends
    /// at `stage` is what the rise of the peak is.
    stages: Vec<(&'static str, u64, u64)>,
    scratch_high_water: u64,
    scratch_reserved: u64,
    key_index_reserved: u64,
    io_bytes: u64,
    /// `(scratch read, scratch written, index read, index written, SRS read)`.
    io_parts: (u64, u64, u64, u64, u64),
    /// The `Both` model: the bound the prover stays under.
    forecast: PagedForecast,
    /// The key index on disk as the model sizes it for the forms the install
    /// wrote (`KeyHead::forms`: the class forms at k ≤ 15).
    key_index_model_bytes: u64,
    /// The I/O the forms-aware model expects (`PagedForecast::with_forms`).
    io_model_forms_bytes: u64,
}

fn run(d: &Deployed, desc: &KeyDescriptor, budget_bytes: u64, threads: u32) -> Run {
    let forecast = desc
        .paged_forecast(budget_bytes, threads)
        .expect("the deployed keys have a shape");
    let dir = scratch_dir();
    let key_store: Store<midnight_curves_v1::Fq> =
        Store::new(Box::new(FileBlob::temp_in(&dir).expect("temp key index")));
    let head = d
        .install(&key_store, forecast.blocks.block_rows as usize)
        .expect("install the key index");
    let forms = match head.forms() {
        pnp_keygen::v1::Forms::Both => pnp_admit::IndexForms::Both,
        pnp_keygen::v1::Forms::LagrangeOnly => pnp_admit::IndexForms::LagrangeOnly,
        pnp_keygen::v1::Forms::WithClasses => pnp_admit::IndexForms::WithClasses,
    };
    let forms_forecast = desc
        .paged_forecast_with_forms(
            budget_bytes,
            threads,
            &pnp_admit::Calibration::native(),
            forms,
        )
        .expect("the deployed keys have a shape");
    let key_index_model_bytes = forms_forecast.disk.key_index_bytes;
    let io_model_forms_bytes = forms_forecast.io.total_bytes;
    let paged = PagedSrs::open_file(&d.srs_path()).expect("open the published SRS");
    let srs = SrsSource::Paged(paged);
    let scratch: Store<midnight_curves_v1::Fq> =
        Store::new(Box::new(FileBlob::temp_in(&dir).expect("temp scratch")));
    let budget = Budget {
        resident_bytes: budget_bytes,
        threads: threads as usize,
    };
    diagnostics::clear();
    diagnostics::set_enabled(true);
    reset_peak_live();
    let base = peak_live_bytes().expect("the tracking allocator is installed");
    let proof = d
        .prove_paged(42, &srs, &head, &key_store, &scratch, &budget)
        .expect("prove_paged");
    let peak = peak_live_bytes().expect("tracking").saturating_sub(base);
    diagnostics::set_enabled(false);
    let stages = stage_table(base);
    let (sr, sw) = scratch.io_bytes();
    let (kr, kw) = key_store.io_bytes();
    let srs_read = srs.paged().map_or(0, |p| p.bytes_read());
    Run {
        proof,
        peak,
        stages,
        scratch_high_water: scratch.high_water(),
        scratch_reserved: scratch.reserved(),
        key_index_reserved: key_store.reserved(),
        // The index's install I/O is once per key; the proof's reads of it
        // are what the per-proof model counts.
        io_bytes: sr + sw + kr + srs_read - kw.min(kr),
        io_parts: (sr, sw, kr, kw, srs_read),
        forecast,
        key_index_model_bytes,
        io_model_forms_bytes,
    }
}

/// The prover's stage boundaries as `(stage, live, peak)` over `base`.
fn stage_table(base: u64) -> Vec<(&'static str, u64, u64)> {
    diagnostics::take()
        .into_iter()
        .map(|s| {
            (
                s.stage,
                s.live_bytes.unwrap_or(base).saturating_sub(base),
                s.allocator_peak_bytes.unwrap_or(base).saturating_sub(base),
            )
        })
        .collect()
}

/// One line per phase: the peak the phase reached (absolute, over the
/// entry), what was live when it started, and the model's term + fixed; the
/// phases whose peak rose above the previous boundary's, which are the only
/// ones the monotone counter can see.
fn phase_lines(
    stages: &[(&'static str, u64, u64)],
    f: &pnp_admit::paged::Floor,
    synthesis_extra: u64,
) -> (String, Vec<String>) {
    let mut line = String::from("    phases (peak reached / live at start vs term + fixed):");
    let mut failures = Vec::new();
    let mut prev_peak = 0u64;
    let mut prev_live = 0u64;
    for &(stage, live, peak) in stages {
        if let Some((name, term)) = term_for(stage, f) {
            if peak > prev_peak {
                let bound = term
                    + f.fixed
                    + if name == "synthesis" {
                        synthesis_extra
                    } else {
                        0
                    };
                line.push_str(&format!(
                    " {name} {:.1}/{:.1} vs {:.1} ({:.2}x)",
                    mib(peak),
                    mib(prev_live),
                    mib(bound),
                    peak as f64 / bound as f64
                ));
                if peak > bound {
                    failures.push(format!(
                        "the {name} phase reached {:.1} MiB against a term of {:.1}",
                        mib(peak),
                        mib(bound)
                    ));
                }
            }
        }
        prev_peak = prev_peak.max(peak);
        prev_live = live;
    }
    (line, failures)
}

/// The phase term a stage boundary's rise belongs to: the boundary names
/// the point the prover has reached, so the rise since the previous one is
/// the phase that just ended (`advice.done` closes the advice commitment,
/// `quotient.numerator.done` the numerator, and so on).
fn term_for(stage: &str, f: &pnp_admit::paged::Floor) -> Option<(&'static str, u64)> {
    match stage {
        "advice.synthesized" => Some(("synthesis", f.advice_pages)),
        "advice.done" => Some(("advice commit", f.advice_commit)),
        // From `advice.done` the prover marks every phase boundary: the
        // lookups' permutations, the permutation products, the lookup
        // products, then the trash compressions (bands, the lookup permute's
        // term) with the vanishing polynomial, the boundary transforms, and
        // the numerator.
        "lookups.permute.done" => Some(("lookup permute", f.lookup_permute)),
        "products.done" => Some(("products", f.products)),
        "lookups.products.done" => Some(("lookup products", f.lookup_products)),
        "vanishing.done" => Some(("trash+vanishing", f.lookup_permute.max(f.vanishing))),
        "cosets.done" => Some(("cosets", f.numerator)),
        "quotient.numerator.done" => Some(("numerator", f.numerator)),
        "quotient.done" => Some(("quotient", f.quotient)),
        "multi_open.start" => Some(("evaluations", f.evaluations)),
        "proof.done" => Some(("multi-open", f.multi_open)),
        _ => None,
    }
}

#[test]
fn the_paged_model_bounds_the_paged_prover_on_the_deployed_keys() {
    let _g = serial();
    // The preimages come from the fixture cache: skipped by name without it
    // (a failure under PNP_REQUIRE_FIXTURES).
    if !pnp_workload::deployed::fixtures_present() {
        return;
    }
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get() as u32);
    let mut seen = 0;
    let mut failures: Vec<String> = Vec::new();
    for (loc, golden) in GOLDENS {
        let d = match Deployed::prepare(loc) {
            Ok(d) => d,
            Err(PrepareError::MissingArtefacts(what))
                if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() =>
            {
                eprintln!("{loc}: skipped, {what}");
                continue;
            }
            Err(e) => panic!("{loc}: {e:?}"),
        };
        let desc = KeyDescriptor::from_prover_path(&d.prover_path())
            .expect("read")
            .expect("describe");
        assert_eq!(desc.circuit.as_deref(), Some(*loc));
        // 1 GiB, 256 and 64 MiB run whole columns at these k (the budget only
        // moves the numerator window); 2 MiB forces B below n (2^13 at k=15:
        // four blocks per column, 13 volumes per scaled transform) and so
        // exercises the amplification term of the I/O model and every cut
        // block size, at a floor the page-cache constant alone exceeds — the
        // prover runs anyway, and the peak is what it is.
        for budget_mib in [2u64, 64, 256, 1024] {
            let r = run(&d, &desc, budget_mib << 20, threads);
            let f = &r.forecast;
            let digest = hex(&Sha256::digest(&r.proof));
            assert_eq!(
                &digest, golden,
                "{loc} at {budget_mib} MiB: the paged proof is not the golden"
            );
            eprintln!(
                "{loc} k={} at {budget_mib} MiB / {threads} threads: B={} W={} msm={} (advice {}, limbs {}) | peak {:.1} MiB vs floor {:.1} \
                 ({} {:.1} + fixed {:.1}) = {:.2}x | scratch high-water {:.1} MiB vs {:.1} ({:.2}x), reserved {:.1}; \
                 key index {:.1} MiB vs {:.1} | I/O {:.1} MiB vs {:.1} ({:.2}x; scratch r {:.0} w {:.0}, index r {:.0} w {:.0}, SRS {:.0})",
                desc.k,
                f.blocks.block_rows,
                f.blocks.window_rows,
                f.blocks.msm_block_rows,
                f.blocks.advice_msm_block_rows,
                f.blocks.limb_msm_block_rows,
                mib(r.peak),
                mib(f.floor.total),
                f.floor.largest_phase,
                mib(f.floor.working_set),
                mib(f.floor.fixed),
                r.peak as f64 / f.floor.total as f64,
                mib(r.scratch_high_water),
                mib(f.disk.scratch_bytes),
                r.scratch_high_water as f64 / f.disk.scratch_bytes as f64,
                mib(r.scratch_reserved),
                mib(r.key_index_reserved),
                mib(f.disk.key_index_bytes),
                mib(r.io_bytes),
                mib(f.io.total_bytes),
                r.io_bytes as f64 / f.io.total_bytes as f64,
                mib(r.io_parts.0),
                mib(r.io_parts.1),
                mib(r.io_parts.2),
                mib(r.io_parts.3),
                mib(r.io_parts.4),
            );
            // One line a calibration reads: the stores' bytes against the
            // `Both` model (the bound) and the forms-aware one (the plan).
            eprintln!(
                "CALIB {loc} k={} budget_mib={budget_mib} block={} io_mib={:.1} model_both_mib={:.1} model_forms_mib={:.1} ratio_both={:.3} ratio_forms={:.3}",
                desc.k,
                f.blocks.block_rows,
                mib(r.io_bytes),
                mib(f.io.total_bytes),
                mib(r.io_model_forms_bytes),
                r.io_bytes as f64 / f.io.total_bytes as f64,
                r.io_bytes as f64 / r.io_model_forms_bytes as f64
            );
            // Per phase: the allocator's peak at each stage boundary against
            // the phase's term plus the fixed memory budget.
            let (line, phase_failures) = phase_lines(&r.stages, &f.floor, 0);
            eprintln!("{line}");
            failures.extend(
                phase_failures
                    .into_iter()
                    .map(|m| format!("{loc} at {budget_mib} MiB: {m}")),
            );
            // The floor bounds the peak, the disk model bounds the scratch,
            // the index reservation is exact, and the I/O model bounds the
            // bytes moved.
            if r.peak > f.floor.total {
                failures.push(format!(
                    "{loc} at {budget_mib} MiB: peak {:.1} MiB above the floor {:.1}",
                    mib(r.peak),
                    mib(f.floor.total)
                ));
            }
            assert_eq!(f.fits, f.floor.total <= budget_mib << 20);
            if r.scratch_high_water > f.disk.scratch_bytes {
                failures.push(format!(
                    "{loc} at {budget_mib} MiB: scratch {:.1} MiB above the model's {:.1}",
                    mib(r.scratch_high_water),
                    mib(f.disk.scratch_bytes)
                ));
            }
            // The index holds exactly the forms' columns per key column (2
            // for `Both`, 2 + c with the class forms); installed at a block
            // below `n` the store parks one more column-sized region (the
            // install's in-place transform), which the disk figure allows for.
            let column = pnp_admit::paged::column_bytes(1u64 << desc.k);
            assert!(
                r.key_index_reserved >= r.key_index_model_bytes && r.key_index_reserved <= r.key_index_model_bytes + column,
                "{loc} at {budget_mib} MiB: key index reservation {:.1} MiB against {:.1} (+ one column)",
                mib(r.key_index_reserved),
                mib(r.key_index_model_bytes)
            );
            if r.io_bytes > f.io.total_bytes {
                failures.push(format!(
                    "{loc} at {budget_mib} MiB: I/O {:.1} MiB above the model's {:.1}",
                    mib(r.io_bytes),
                    mib(f.io.total_bytes)
                ));
            }
        }
        seen += 1;
    }
    assert!(seen == 3 || std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some());
    assert!(
        failures.is_empty(),
        "the model does not bound the prover:\n{}",
        failures.join("\n")
    );
}

// ------------------------------------------------------- the proxy keys

/// The production-shaped proxy (`ShaPreImageDyn`, arch row 4: 41 key
/// columns, 8 advice, 3 lookups) at k=18 and k=20 from the big-key generator's
/// key files (`[bytes u64][k u32][published SRS][pk]`), through
/// `pnp_workload::dynamic::prove_paged` on the 0.8 line with the SRS read
/// paged out of the file and the key installed into a `FileBlob` index. The
/// only keys above k=15 in the test set, and the points where a commitment
/// block is 2^18..2^20 rows — which is what pins the MSM terms. Opt-in:
/// `PNP_BIGKEYS=<dir>` names the directory (the k=20 install writes 2.6 GiB
/// and a proof at 64 MiB moves 130 GB through the scratch).
mod proxy {
    use super::*;
    use midnight_proofs::utils::SerdeFormat;
    use pnp_keygen::v2::{
        install_pk, KeyHead as KeyHead2, PagedSrs as PagedSrs2, SrsSource as SrsSource2,
    };
    use pnp_store::Blob;
    use rand_chacha::rand_core::SeedableRng;

    type F2 = midnight_curves::Fq;
    type Circuit =
        midnight_zk_stdlib::MidnightCircuit<'static, pnp_workload::dynamic::ShaPreImageDyn>;

    /// The SRS inside the key file, from its offset.
    struct OffsetBlob {
        inner: FileBlob,
        base: u64,
    }
    impl Blob for OffsetBlob {
        fn len(&self) -> u64 {
            self.inner.len().saturating_sub(self.base)
        }
        fn set_len(&self, len: u64) -> std::io::Result<()> {
            self.inner.set_len(len + self.base)
        }
        fn read_at(&self, off: u64, into: &mut [u8]) -> std::io::Result<()> {
            self.inner.read_at(off + self.base, into)
        }
        fn write_at(&self, off: u64, from: &[u8]) -> std::io::Result<()> {
            self.inner.write_at(off + self.base, from)
        }
    }

    struct KeyFile {
        path: std::path::PathBuf,
        k: u32,
        bytes: usize,
        pk_off: u64,
    }

    fn open(path: &std::path::Path) -> KeyFile {
        use std::io::Read;
        let mut f = std::fs::File::open(path).expect("key file");
        let mut b8 = [0u8; 8];
        f.read_exact(&mut b8).expect("bytes");
        let bytes = u64::from_le_bytes(b8) as usize;
        let mut b4 = [0u8; 4];
        f.read_exact(&mut b4).expect("k");
        let k = u32::from_le_bytes(b4);
        let srs_len = 4 + 2 * (1u64 << k) * 96 + 2 * 192;
        KeyFile {
            path: path.to_path_buf(),
            k,
            bytes,
            pk_off: 12 + srs_len,
        }
    }

    fn reader_at(kf: &KeyFile, off: u64) -> std::io::BufReader<std::fs::File> {
        use std::io::Seek;
        let mut f = std::fs::File::open(&kf.path).expect("key file");
        f.seek(std::io::SeekFrom::Start(off)).expect("seek");
        std::io::BufReader::with_capacity(1 << 20, f)
    }

    struct Proxy {
        kf: KeyFile,
        desc: KeyDescriptor,
        key_store: Store<F2>,
        head: KeyHead2,
        srs: SrsSource2,
    }

    /// Install once per key (at block = n, the largest block any of the
    /// budgets below buys, so the index is the same file for all of them).
    fn prepare(path: &std::path::Path) -> Proxy {
        let kf = open(path);
        // The descriptor: the proxy's architecture (SHA-256 only) at this k.
        let desc = synthetic_descriptor(kf.k);
        let dir = scratch_dir();
        let key_store: Store<F2> =
            Store::new(Box::new(FileBlob::temp_in(&dir).expect("temp key index")));
        let t = std::time::Instant::now();
        let head = install_pk::<_, Circuit>(
            &mut reader_at(&kf, kf.pk_off),
            SerdeFormat::RawBytes,
            pnp_workload::dynamic::params(kf.bytes, kf.k),
            &key_store,
            1 << kf.k,
        )
        .expect("install_pk");
        eprintln!(
            "proxy k={} ({} witness bytes): index installed, {:.1} MiB in {:.1} s",
            kf.k,
            kf.bytes,
            mib(key_store.reserved()),
            t.elapsed().as_secs_f64()
        );
        let srs = SrsSource2::Paged(
            PagedSrs2::open(Box::new(OffsetBlob {
                inner: FileBlob::open_read_only(&kf.path).expect("srs"),
                base: 12,
            }))
            .expect("paged srs"),
        );
        Proxy {
            kf,
            desc,
            key_store,
            head,
            srs,
        }
    }

    /// A descriptor for the proxy's shape at `k`: the SHA-256-only
    /// architecture, 41 key columns (32 fixed, 9 permutation).
    fn synthetic_descriptor(k: u32) -> KeyDescriptor {
        let shape = pnp_admit::Arch::from_ir(false, false, true)
            .shape()
            .expect("row 4");
        KeyDescriptor {
            k,
            max_bit_len: 8,
            columns: pnp_admit::Columns::Known {
                fixed: shape.key_fixed(),
                permutation: shape.permutation,
            },
            artefact_bytes: 0,
            inflated_bytes: None,
            ir_bytes: None,
            circuit: Some("proxy/sha-preimage".into()),
            ir: None,
            arch: Some(pnp_admit::Arch::from_ir(false, false, true)),
            shape: Some(shape),
            notes: vec!["synthetic descriptor for the ShaPreImageDyn proxy".into()],
        }
    }

    struct ProxyRun {
        peak: u64,
        stages: Vec<(&'static str, u64, u64)>,
        scratch_hw: u64,
        io: u64,
        forecast: PagedForecast,
        secs: f64,
    }

    fn run(p: &Proxy, budget_bytes: u64, threads: u32) -> ProxyRun {
        let forecast = p.desc.paged_forecast(budget_bytes, threads).expect("shape");
        let scratch: Store<F2> = Store::new(Box::new(
            FileBlob::temp_in(scratch_dir()).expect("temp scratch"),
        ));
        let budget = Budget {
            resident_bytes: budget_bytes,
            threads: threads as usize,
        };
        diagnostics::clear();
        diagnostics::set_enabled(true);
        reset_peak_live();
        let base = peak_live_bytes().expect("tracking");
        let t = std::time::Instant::now();
        let rng = rand_chacha::ChaCha8Rng::seed_from_u64(42 ^ 0x0005_DEEC_E66D);
        let proof = pnp_workload::dynamic::prove_paged(
            p.kf.bytes,
            p.kf.k,
            &p.srs,
            &p.head,
            &p.key_store,
            &scratch,
            &budget,
            7,
            rng,
        );
        let secs = t.elapsed().as_secs_f64();
        let peak = peak_live_bytes().expect("tracking").saturating_sub(base);
        diagnostics::set_enabled(false);
        let stages = stage_table(base);
        let (sr, sw) = scratch.io_bytes();
        let digest = hex(&Sha256::digest(&proof));
        eprintln!(
            "      proof {} bytes, sha256 {}",
            proof.len(),
            &digest[..16]
        );
        ProxyRun {
            peak,
            stages,
            scratch_hw: scratch.high_water(),
            io: sr + sw,
            forecast,
            secs,
        }
    }

    #[test]
    fn the_paged_model_bounds_the_paged_prover_on_the_proxy_keys_at_k18_and_k20() {
        let Some(dir) = std::env::var_os("PNP_BIGKEYS") else {
            eprintln!("PNP_BIGKEYS unset: skipped (set it to the directory holding real-k18.key and real-k20.key)");
            return;
        };
        let _g = serial();
        let threads = std::thread::available_parallelism().map_or(1, |n| n.get() as u32);
        let dir = std::path::PathBuf::from(dir);
        let mut failures: Vec<String> = Vec::new();
        for (name, budgets) in [
            ("real-k18.key", &[64u64, 256, 1024][..]),
            ("real-k20.key", &[64u64, 96, 512][..]),
        ] {
            let path = dir.join(name);
            if !path.exists() {
                eprintln!("{}: absent, skipped", path.display());
                continue;
            }
            let p = prepare(&path);
            for &budget_mib in budgets {
                let ProxyRun {
                    peak,
                    stages,
                    scratch_hw,
                    io,
                    forecast: f,
                    secs,
                } = run(&p, budget_mib << 20, threads);
                eprintln!(
                    "proxy k={} at {budget_mib} MiB / {threads} threads: B={} W={} msm={} (advice {}, limbs {}) lincomb={} | peak {:.1} MiB vs floor {:.1} \
                     ({} {:.1} + fixed {:.1}) = {:.2}x | scratch high-water {:.1} MiB vs {:.1} | scratch I/O {:.1} GiB | {:.1} s at load {}",
                    p.kf.k,
                    f.blocks.block_rows,
                    f.blocks.window_rows,
                    f.blocks.msm_block_rows,
                    f.blocks.advice_msm_block_rows,
                    f.blocks.limb_msm_block_rows,
                    f.blocks.lincomb_block_rows,
                    mib(peak),
                    mib(f.floor.total),
                    f.floor.largest_phase,
                    mib(f.floor.working_set),
                    mib(f.floor.fixed),
                    peak as f64 / f.floor.total as f64,
                    mib(scratch_hw),
                    mib(f.disk.scratch_bytes),
                    io as f64 / 1_073_741_824.0,
                    secs,
                    load_avg(),
                );
                // The SHA proxy fills its domain with the SHA-256 gadget, whose
                // synthesis state is ≈ 20 B/row and the circuit's own (1.2–1.6 MiB on
                // the deployed zkir circuits) — a
                // term the key cannot tell the model about, allowed here.
                let (line, phase_failures) = phase_lines(&stages, &f.floor, 20 << p.kf.k);
                eprintln!("{line}");
                failures.extend(
                    phase_failures
                        .into_iter()
                        .map(|m| format!("proxy k={} at {budget_mib} MiB: {m}", p.kf.k)),
                );
                if peak > f.floor.total {
                    failures.push(format!(
                        "proxy k={} at {budget_mib} MiB: peak {:.1} MiB above the floor {:.1}",
                        p.kf.k,
                        mib(peak),
                        mib(f.floor.total)
                    ));
                }
                if scratch_hw > f.disk.scratch_bytes {
                    failures.push(format!(
                        "proxy k={} at {budget_mib} MiB: scratch {:.1} MiB above the model's {:.1}",
                        p.kf.k,
                        mib(scratch_hw),
                        mib(f.disk.scratch_bytes)
                    ));
                }
            }
        }
        assert!(
            failures.is_empty(),
            "the model does not bound the prover:\n{}",
            failures.join("\n")
        );
    }

    fn load_avg() -> String {
        std::fs::read_to_string("/proc/loadavg")
            .ok()
            .map(|s| s.split_whitespace().take(3).collect::<Vec<_>>().join(" "))
            .or_else(|| {
                std::process::Command::new("sysctl")
                    .args(["-n", "vm.loadavg"])
                    .output()
                    .ok()
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            })
            .unwrap_or_else(|| "?".into())
    }
}
