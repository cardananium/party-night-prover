//! The committed goldens through the paged prover over a **tiered** scratch
//! (`pnp_store::TieredBlob` over a file): the same bytes at every tier size —
//! the tier is a blob, so this is the obvious assertion — and the disk I/O the
//! tier leaves, which at a tier the size of the scratch high-water must be
//! zero. Both lines, the two witness sizes of `goldens/proofs*.txt`, at the two
//! ends of the block ladder (`n` and `2^10`), the tier at 0 / 25 / 50 / 100 %
//! of the high-water a first pass over the same file measured, plain and sealed
//! (`TieredBlob<SealedBlob<FileBlob>>`, the hosts' composition).
#![cfg(not(target_arch = "wasm32"))]

use std::{collections::BTreeMap, path::PathBuf, sync::Arc};

use pnp_store::{
    Blob, Budget, Element, FileBlob, IoSplit, SealedBlob, SealedStats, Store, TieredBlob,
};
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};
use sha2::{Digest, Sha256};

const SEED: u64 = 7;
const PROVER_SEED: u64 = SEED ^ 0x9E37_79B9_7F4A_7C15;
const MIB: f64 = 1048576.0;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn goldens(file: &str) -> BTreeMap<(u32, u64), String> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test/pnp-conformance/goldens")
        .join(file);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(size), Some(seed), Some(hash)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        map.insert(
            (size.parse().unwrap(), seed.parse().unwrap()),
            hash.to_owned(),
        );
    }
    map
}

fn scratch_dir() -> PathBuf {
    std::env::var_os("PNP_SCRATCH_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
}

fn budget_for_block(block: usize) -> Budget {
    Budget {
        resident_bytes: 160 * block as u64,
        threads: rayon::current_num_threads(),
    }
}

/// The two compositions the hosts use, behind one type so the ladder has
/// one loop.
enum Tiered {
    Plain(TieredBlob<FileBlob>),
    Sealed(TieredBlob<SealedBlob<FileBlob>>),
}

impl Tiered {
    fn new(ram_cap: u64, sealed: bool) -> Self {
        let file = FileBlob::temp_in(scratch_dir()).expect("a temp file for scratch");
        if sealed {
            Tiered::Sealed(
                TieredBlob::new(SealedBlob::new(file).expect("a session key"), ram_cap).unwrap(),
            )
        } else {
            Tiered::Plain(TieredBlob::new(file, ram_cap).unwrap())
        }
    }

    /// The browser's composition: the sealed blob's I/O on the calling
    /// thread (its reads pipelined there, `SealedBlob::on_the_calling_thread`),
    /// a tier above it.
    fn sealed_on_the_calling_thread(ram_cap: u64) -> Self {
        let file = FileBlob::temp_in(scratch_dir()).expect("a temp file for scratch");
        Tiered::Sealed(
            TieredBlob::new(
                SealedBlob::new(file)
                    .expect("a session key")
                    .on_the_calling_thread(),
                ram_cap,
            )
            .unwrap(),
        )
    }

    fn ram_bytes(&self) -> u64 {
        match self {
            Tiered::Plain(t) => t.ram_bytes(),
            Tiered::Sealed(t) => t.ram_bytes(),
        }
    }

    fn ram_cap(&self) -> u64 {
        match self {
            Tiered::Plain(t) => t.ram_cap(),
            Tiered::Sealed(t) => t.ram_cap(),
        }
    }

    fn sealed_stats(&self) -> Option<SealedStats> {
        match self {
            Tiered::Plain(_) => None,
            Tiered::Sealed(t) => Some(t.inner().stats()),
        }
    }
}

macro_rules! either {
    ($self:ident, $t:ident => $e:expr) => {
        match $self {
            Tiered::Plain($t) => $e,
            Tiered::Sealed($t) => $e,
        }
    };
}

impl Blob for Tiered {
    fn len(&self) -> u64 {
        either!(self, t => t.len())
    }
    fn set_len(&self, len: u64) -> std::io::Result<()> {
        either!(self, t => t.set_len(len))
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> std::io::Result<()> {
        either!(self, t => t.read_at(off, into))
    }
    fn read_segments(&self, segs: &mut [(u64, &mut [u8])]) -> std::io::Result<()> {
        either!(self, t => t.read_segments(segs))
    }
    fn advise(&self, ranges: &[(u64, u64)]) {
        either!(self, t => t.advise(ranges))
    }
    fn prime(&self, off: u64) {
        either!(self, t => t.prime(off))
    }
    fn set_priming(&self, on: bool) -> bool {
        either!(self, t => t.set_priming(on))
    }
    fn write_at(&self, off: u64, from: &[u8]) -> std::io::Result<()> {
        either!(self, t => t.write_at(off, from))
    }
    fn flush(&self) -> std::io::Result<()> {
        either!(self, t => t.flush())
    }
    fn io_split(&self) -> Option<IoSplit> {
        either!(self, t => t.io_split())
    }
    fn whole_bytes(&self) -> usize {
        either!(self, t => t.whole_bytes())
    }
}

/// One row of the table: a proof over a tiered file at `ram_cap`.
struct Row {
    high_water: u64,
    reserved: u64,
    ram_bytes: u64,
    io: (u64, u64),
    disk: (u64, u64),
    ms: u128,
    hash: String,
}

fn run<F: Element>(
    ram_cap: u64,
    sealed: bool,
    budget: &Budget,
    prove: &dyn Fn(&Store<F>, &Budget) -> Vec<u8>,
) -> Row {
    let blob = Arc::new(Tiered::new(ram_cap, sealed));
    let scratch: Store<F> = Store::new(Box::new(Arc::clone(&blob)));
    let t = std::time::Instant::now();
    let bytes = prove(&scratch, budget);
    let ms = t.elapsed().as_millis();
    assert_eq!(scratch.bytes(), 0, "the proof left columns in scratch");
    Row {
        high_water: scratch.high_water(),
        reserved: scratch.reserved(),
        ram_bytes: blob.ram_bytes(),
        io: scratch.io_bytes(),
        disk: scratch
            .io_bytes_disk()
            .expect("a tiered blob reports its split"),
        ms,
        hash: hex(&Sha256::digest(&bytes)),
    }
}

/// The tier ladder for one producer at one block: a first pass at
/// `ram_cap = 0` measures the high-water, then 0 / 25 / 50 / 100 % of it,
/// plain and sealed. Every proof equals `want`; the 100 % rows do no disk
/// I/O; the 0 % rows do all of it; every row's resident tier is under its
/// cap and its high-water is the first pass's.
fn ladder<F: Element>(
    label: &str,
    want: &str,
    block: usize,
    prove: &dyn Fn(&Store<F>, &Budget) -> Vec<u8>,
) -> Vec<String> {
    let budget = budget_for_block(block);
    let mut failures = Vec::new();
    let hw = run(0, false, &budget, prove).high_water;
    for sealed in [false, true] {
        for cap in [0, hw / 4, hw / 2, hw] {
            let r = run(cap, sealed, &budget, prove);
            let ok = r.hash == want;
            eprintln!(
                "{label} block {block:>5} {} tier {:>5.1} MiB ({:>3} % of high-water {:.1} MiB, reserved {:.1}): resident {:>5.1} MiB, store I/O {:.1} / {:.1} MiB, disk I/O {:.1} / {:.1} MiB read / written, {} ms, {}",
                if sealed { "sealed" } else { "plain " },
                cap as f64 / MIB,
                (cap * 100).checked_div(hw).unwrap_or(0),
                hw as f64 / MIB,
                r.reserved as f64 / MIB,
                r.ram_bytes as f64 / MIB,
                r.io.0 as f64 / MIB,
                r.io.1 as f64 / MIB,
                r.disk.0 as f64 / MIB,
                r.disk.1 as f64 / MIB,
                r.ms,
                if ok { "== golden" } else { "!= golden" }
            );
            if !ok {
                failures.push(format!(
                    "{label} block {block} tier {cap}: expected {want}, got {}",
                    r.hash
                ));
            }
            assert!(
                r.ram_bytes <= cap,
                "{label}: {} resident bytes over the {cap} cap",
                r.ram_bytes
            );
            assert_eq!(
                r.high_water, hw,
                "{label}: the high-water does not depend on the tier"
            );
            if cap >= hw {
                assert_eq!(
                    r.disk,
                    (0, 0),
                    "{label} block {block}: a tier the size of the high-water still did disk I/O"
                );
            }
            if cap == 0 {
                assert_eq!(
                    r.disk, r.io,
                    "{label} block {block}: with no tier every byte is the disk's"
                );
                assert_eq!(r.ram_bytes, 0);
            }
        }
    }
    failures
}

fn check_0_8<const N: usize>(golden: &BTreeMap<(u32, u64), String>) -> Vec<String> {
    let prepared = pnp_workload::Prepared::<N>::seeded(SEED);
    let want = &golden[&(N as u32, SEED)];
    let n = 1usize << prepared.k;
    let prove = |scratch: &Store<midnight_curves::Fq>, budget: &Budget| {
        prepared.prove_paged_with_scratch_and_rng(
            scratch,
            budget,
            ChaCha8Rng::seed_from_u64(PROVER_SEED),
        )
    };
    let mut failures = Vec::new();
    for block in [n, 1 << 10] {
        failures.extend(ladder(
            &format!("0.8 witness {N:>3} k={}", prepared.k),
            want,
            block,
            &prove,
        ));
    }
    failures
}

fn check_0_7<const N: usize>(golden: &BTreeMap<(u32, u64), String>) -> Vec<String> {
    let prepared = pnp_relation::v1::Prepared::<N>::seeded(SEED);
    let want = &golden[&(N as u32, SEED)];
    let n = 1usize << prepared.k;
    let prove = |scratch: &Store<midnight_curves_v1::Fq>, budget: &Budget| {
        prepared.prove_paged_with_scratch_and_rng(
            scratch,
            budget,
            ChaCha8Rng::seed_from_u64(PROVER_SEED),
        )
    };
    let mut failures = Vec::new();
    for block in [n, 1 << 10] {
        failures.extend(ladder(
            &format!("0.7 witness {N:>3} k={}", prepared.k),
            want,
            block,
            &prove,
        ));
    }
    failures
}

/// The 0.8 line: `goldens/proofs.txt` over a tiered file scratch.
#[test]
fn the_0_8_goldens_hold_over_a_tiered_scratch_at_every_tier_size() {
    let golden = goldens("proofs.txt");
    let mut failures = check_0_8::<24>(&golden);
    failures.extend(check_0_8::<128>(&golden));
    assert!(
        failures.is_empty(),
        "tiered paged proofs differ from goldens/proofs.txt:\n{}",
        failures.join("\n")
    );
}

/// The 0.7 line: `goldens/proofs-v1.txt` over a tiered file scratch.
#[test]
fn the_0_7_goldens_hold_over_a_tiered_scratch_at_every_tier_size() {
    let golden = goldens("proofs-v1.txt");
    let mut failures = check_0_7::<24>(&golden);
    failures.extend(check_0_7::<128>(&golden));
    assert!(
        failures.is_empty(),
        "tiered paged proofs differ from goldens/proofs-v1.txt:\n{}",
        failures.join("\n")
    );
}

/// A budget whose numerator windows are two whole sealed chunks and half
/// the column (k=13, 63 bands at reach 6: `W = 4 096`): the window pass
/// carries the reach of the scratch's bands from window to window
/// (`pnp_store::for_each_window_carried`) — the goldens' own budgets give
/// windows of a few rows, which it does not — and the proof is the golden
/// on both lines, plain (no unit, nothing carried) and sealed, with no tier
/// and with one.
#[test]
fn the_goldens_hold_with_the_windows_reach_carried_over_a_sealed_scratch() {
    let budget = Budget {
        resident_bytes: 32 << 20,
        threads: rayon::current_num_threads(),
    };
    let mut failures = Vec::new();
    for sealed in [false, true] {
        for cap in [0, 4 << 20] {
            let p8 = pnp_workload::Prepared::<24>::seeded(SEED);
            let p7 = pnp_relation::v1::Prepared::<24>::seeded(SEED);
            assert_eq!(
                budget.window_rows(63, 6).min(1 << p8.k),
                4096,
                "the shape this test is for"
            );
            let blob = Arc::new(Tiered::new(cap, sealed));
            let s8: Store<midnight_curves::Fq> = Store::new(Box::new(Arc::clone(&blob)));
            let got = hex(&Sha256::digest(p8.prove_paged_with_scratch_and_rng(
                &s8,
                &budget,
                ChaCha8Rng::seed_from_u64(PROVER_SEED),
            )));
            if got != goldens("proofs.txt")[&(24, SEED)] {
                failures.push(format!("0.8 sealed {sealed} tier {cap}: {got}"));
            }
            assert_eq!(
                s8.carried_bands() > 0,
                sealed,
                "0.8 sealed {sealed} tier {cap}: carried {}",
                s8.carried_bands()
            );
            let blob = Arc::new(Tiered::new(cap, sealed));
            let s7: Store<midnight_curves_v1::Fq> = Store::new(Box::new(Arc::clone(&blob)));
            let got = hex(&Sha256::digest(p7.prove_paged_with_scratch_and_rng(
                &s7,
                &budget,
                ChaCha8Rng::seed_from_u64(PROVER_SEED),
            )));
            if got != goldens("proofs-v1.txt")[&(24, SEED)] {
                failures.push(format!("0.7 sealed {sealed} tier {cap}: {got}"));
            }
            assert_eq!(
                s7.carried_bands() > 0,
                sealed,
                "0.7 sealed {sealed} tier {cap}: carried {}",
                s7.carried_bands()
            );
        }
    }
    assert!(
        failures.is_empty(),
        "carried windows changed a proof:\n{}",
        failures.join("\n")
    );
}

/// The class columns left in the four-step's strips and read by the window
/// loop without the transpose: a paged proof of the synthetic circuit at k=18
/// on a budget the rule (`pnp_store::class_strips`) takes them at — two
/// transform blocks, windows of two runs of whole sealed chunks — equals the
/// resident proof byte for byte, over the hosts' composition
/// (`TieredBlob<SealedBlob<FileBlob>>`) with no tier and with one inside the
/// scratch, plain, and on memory, and as the browser has it — the sealed blob's
/// reads pipelined on the calling thread inside a pool (`Blob::read_segments`
/// through the tier), under a tier on a chunk and one off it; and every proof
/// read its class bands from the strips (the scratch's `strip_bands`). The key
/// is installed with both forms (`KeyHead::from_key`), so its fixed and
/// permutation bands are transformed per proof as well and take the strips
/// too.
#[test]
fn class_columns_in_strips_prove_the_resident_bytes() {
    use midnight_proofs::circuit::Value;
    use pnp_workload::synthetic::{keygen_seeded, prove, MyCircuit};
    type F = midnight_curves::Fq;

    let k = 18;
    let n = 1usize << k;
    let (srs, pk) = keygen_seeded(k, 5);
    let circuit: MyCircuit<F> = MyCircuit {
        a: Value::known(F::from(12345u64)),
        k,
    };
    let resident = prove(
        &srs,
        &pk,
        &circuit,
        pnp_prover::Quotient::ClassMajor,
        ChaCha8Rng::seed_from_u64(9),
    );
    let cs = &pk.circuit;
    let reach = pnp_prover::core::NumeratorPlans::compile(cs).reach(cs.blinding_factors);
    let bands = pk.fixed_values.len()
        + cs.num_advice
        + cs.num_instance
        + pk.permutations.len()
        + cs.permutation_columns.chunks(cs.degree - 2).count()
        + 3 * cs.lookups.len()
        + cs.trashcans.len();
    let budget = Budget {
        resident_bytes: 30 << 20,
        threads: rayon::current_num_threads(),
    };
    let (block, window) = (
        budget.block_rows(n),
        budget.window_rows(bands, reach).min(n),
    );
    let rule = pnp_store::class_strips(
        n,
        block,
        window,
        reach,
        bands,
        2 * block,
        pnp_store::STRIP_UNIT_ROWS,
    );
    eprintln!(
        "synthetic k={k}: {bands} bands at reach {reach}, block {block}, window {window}: {rule:?}"
    );
    let rule = rule.expect("the shape this test is for");
    assert_eq!(rule.runs, 2);
    let prove_on = |scratch: &Store<F>| -> Vec<u8> {
        use blake2b_simd::State as Blake2bState;
        use midnight_proofs::transcript::{CircuitTranscript, Transcript};
        let mut t = CircuitTranscript::<Blake2bState>::init();
        pnp_prover::v2::prove_paged_with_scratch(
            &srs,
            &pk,
            scratch,
            &budget,
            &circuit,
            0,
            &[],
            &mut t,
            &mut ChaCha8Rng::seed_from_u64(9),
        )
        .expect("paged proof");
        t.finalize()
    };
    let column = (n * 32) as u64;
    let mut failures = Vec::new();
    let on_tier = 3 * column + 5 * 65536;
    let mut calling_thread_part_reads = Vec::new();
    for (kind, cap) in [
        ("sealed", 0),
        ("sealed", on_tier),
        ("plain", 0),
        ("calling thread", 0),
        ("calling thread", on_tier),
        ("calling thread", on_tier + 33_280),
    ] {
        let blob = Arc::new(match kind {
            "sealed" => Tiered::new(cap, true),
            "plain" => Tiered::new(cap, false),
            _ => Tiered::sealed_on_the_calling_thread(cap),
        });
        assert_eq!(
            blob.ram_cap(),
            if kind == "plain" {
                cap
            } else {
                cap / 65536 * 65536
            },
            "{kind} tier {cap}: the cap on a sealed chunk"
        );
        let scratch: Store<F> = Store::new(Box::new(Arc::clone(&blob)));
        let paged = if kind == "calling thread" {
            // A thread of its own for each pool: a thread is in one pool for
            // good once it has been.
            std::thread::scope(|t| {
                t.spawn(|| {
                    let _pool = rayon::ThreadPoolBuilder::new()
                        .num_threads(4)
                        .use_current_thread()
                        .build()
                        .expect("a pool around this thread");
                    prove_on(&scratch)
                })
                .join()
                .expect("the proof's thread")
            })
        } else {
            prove_on(&scratch)
        };
        eprintln!(
            "{kind} tier {cap}: {} strip bands, {} carried bands, sealed {:?}: {}",
            scratch.strip_bands(),
            scratch.carried_bands(),
            blob.sealed_stats(),
            if paged == resident {
                "== resident"
            } else {
                "!= resident"
            }
        );
        if paged != resident {
            failures.push(format!("{kind} tier {cap}"));
        }
        assert!(
            scratch.strip_bands() > 0,
            "{kind} tier {cap}: the class columns were not read from strips"
        );
        if kind == "calling thread" && cap > 0 {
            calling_thread_part_reads
                .push(blob.sealed_stats().expect("a sealed scratch").part_reads);
        }
    }
    // Sub-chunk reads follow the offsets read, not the timing: a cap off a
    // chunk costs none beyond the one on it.
    assert_eq!(
        calling_thread_part_reads[0], calling_thread_part_reads[1],
        "part reads at a tier on a chunk and off it"
    );
    let mem: Store<F> = Store::new(Box::new(pnp_store::MemBlob::new()));
    if prove_on(&mem) != resident {
        failures.push("memory".into());
    }
    assert!(mem.strip_bands() > 0);
    assert!(
        failures.is_empty(),
        "class strips changed a proof: {}",
        failures.join(", ")
    );
}
