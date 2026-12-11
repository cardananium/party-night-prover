//! The deployed circuits (k=13..15) through the paged prover over a **tiered**
//! scratch — `pnp_store::TieredBlob` over a file, plain and sealed
//! — at a RAM tier of 0 / 25 / 50 / 100 % of the scratch
//! high-water a first pass measured: the same bytes as `goldens/deployed.txt`
//! at every tier, and the disk bytes each tier leaves, which at 100 % must
//! be none. Two budgets: what `Budget::split` gives the prover on a 1 GiB
//! device (block `n` on these keys) and 1 MiB (block 4 096, the paging
//! regime). Skips by name without the artefacts under
//! PNP_ALLOW_NO_ARTEFACTS, as `tests/deployed.rs` does.
#![cfg(feature = "deployed")]

use pnp_conformance::deployed::{goldens, CIRCUITS};
use pnp_keygen::v1::{KeyHead, SrsSource};
use pnp_store::{
    Blob, Budget, FileBlob, IoSplit, MemBlob, PhaseShape, SealedBlob, Store, TieredBlob,
};
use sha2::{Digest, Sha256};

const SEED: u8 = 42;
const MIB: f64 = 1048576.0;

fn scratch_dir() -> std::path::PathBuf {
    std::env::var_os("PNP_SCRATCH_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
}

fn prepared(loc: &'static str) -> Option<pnp_workload::deployed::Deployed> {
    use pnp_workload::deployed::{Deployed, PrepareError};
    match Deployed::prepare(loc) {
        Ok(d) => Some(d),
        Err(PrepareError::MissingArtefacts(_))
            if std::env::var_os("PNP_ALLOW_NO_ARTEFACTS").is_some() =>
        {
            eprintln!("{loc}: not in the zk-params cache; skipped by PNP_ALLOW_NO_ARTEFACTS");
            None
        }
        // The fixture rule already printed the skip (or panicked under PNP_REQUIRE_FIXTURES).
        Err(PrepareError::MissingFixture(_)) => None,
        Err(e) => panic!("{e}"),
    }
}

fn golden_of(loc: &str) -> String {
    goldens()
        .iter()
        .find(|(l, s, _)| l == loc && *s == SEED)
        .map(|(_, _, h)| h.clone())
        .unwrap_or_else(|| panic!("{loc}: no golden line"))
}

/// The two compositions the hosts use.
enum Tiered {
    Plain(TieredBlob<FileBlob>),
    Sealed(TieredBlob<SealedBlob<FileBlob>>),
}

macro_rules! either {
    ($self:ident, $t:ident => $e:expr) => {
        match $self {
            Tiered::Plain($t) => $e,
            Tiered::Sealed($t) => $e,
        }
    };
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
    fn ram_bytes(&self) -> u64 {
        either!(self, t => t.ram_bytes())
    }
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
    fn write_at(&self, off: u64, from: &[u8]) -> std::io::Result<()> {
        either!(self, t => t.write_at(off, from))
    }
    fn flush(&self) -> std::io::Result<()> {
        either!(self, t => t.flush())
    }
    fn io_split(&self) -> Option<IoSplit> {
        either!(self, t => t.io_split())
    }
}

/// The shape of a deployed circuit as the split wants it, from the key.
fn phase_shape(d: &pnp_workload::deployed::Deployed) -> PhaseShape {
    let key = d.key();
    let cs = &key.circuit;
    let plans = pnp_prover::core::NumeratorPlans::compile(cs);
    let bands = key.fixed_values.len()
        + cs.num_advice
        + cs.num_instance
        + key.permutations.len()
        + cs.permutation_columns.chunks(cs.degree - 2).count()
        + 3 * cs.lookups.len()
        + cs.trashcans.len();
    PhaseShape {
        bands,
        reach: plans.reach(cs.blinding_factors),
        advice: cs.num_advice,
        lookups: cs.lookups.len(),
        degree: cs.degree,
        // The multi-open's point sets: the model's five on these keys.
        point_sets: 5,
    }
}

struct Row {
    high_water: u64,
    reserved: u64,
    ram_bytes: u64,
    io: (u64, u64),
    disk: (u64, u64),
    ms: u128,
    hash: String,
    bytes: Vec<u8>,
}

fn run(
    d: &pnp_workload::deployed::Deployed,
    srs: &SrsSource,
    head: &KeyHead,
    key_store: &Store<midnight_curves_v1::Fq>,
    ram_cap: u64,
    sealed: bool,
    budget: &Budget,
) -> Row {
    let blob = std::sync::Arc::new(Tiered::new(ram_cap, sealed));
    let scratch: Store<midnight_curves_v1::Fq> = Store::new(Box::new(std::sync::Arc::clone(&blob)));
    let t = std::time::Instant::now();
    let bytes = d
        .prove_paged(SEED, srs, head, key_store, &scratch, budget)
        .unwrap_or_else(|e| panic!("paged prover error: {e}"));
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
        hash: pnp_conformance::hex(&Sha256::digest(&bytes)),
        bytes,
    }
}

/// The three deployed keys, the tier ladder at two budgets, plain and
/// sealed: every proof the golden, accepted by the shipped verifier; the
/// 100 % rows without disk I/O.
#[test]
fn deployed_proofs_over_a_tiered_scratch_match_their_goldens_at_every_tier_size() {
    let threads = rayon::current_num_threads();
    let mut printed = 0;
    for (loc, _) in CIRCUITS {
        let Some(d) = prepared(loc) else { continue };
        let want = golden_of(loc);
        let n = 1usize << d.k;
        let key_store: Store<midnight_curves_v1::Fq> = Store::new(Box::new(MemBlob::new()));
        let head = KeyHead::from_key(d.key(), &key_store).expect("the key into a MemBlob index");
        let srs = SrsSource::Resident(d.srs().clone());
        // The split on a 1 GiB device: the prover's budget and the tier it
        // would get, beside the measured high-water.
        let shape = phase_shape(&d);
        let split = Budget::split(1 << 30, n, &shape, threads);
        eprintln!(
            "{loc}: k={} split at 1 GiB / {threads} threads: budget {:.1} MiB (block {}), floor {:.1} MiB ({}), tier {:.1} MiB (estimate {:.1}), spare {:.1} MiB",
            d.k,
            split.budget.resident_bytes as f64 / MIB,
            split.budget.block_rows(n),
            split.floor as f64 / MIB,
            split.largest_phase,
            split.ram_tier as f64 / MIB,
            split.scratch_estimate as f64 / MIB,
            split.spare as f64 / MIB
        );
        for budget in [
            split.budget,
            Budget {
                resident_bytes: 1 << 20,
                threads,
            },
        ] {
            let block = budget.block_rows(n);
            let hw = run(&d, &srs, &head, &key_store, 0, false, &budget).high_water;
            assert!(
                split.ram_tier >= hw,
                "{loc}: the split's tier ({}) is under the measured high-water ({hw})",
                split.ram_tier
            );
            for sealed in [false, true] {
                for cap in [0, hw / 4, hw / 2, hw] {
                    let r = run(&d, &srs, &head, &key_store, cap, sealed, &budget);
                    let ok = r.hash == want;
                    eprintln!(
                        "{loc}: k={} block {block:>5} {} tier {:>6.1} MiB ({:>3} % of high-water {:.1} MiB, reserved {:.1}): resident {:>6.1} MiB, store I/O {:.1} / {:.1} MiB, disk I/O {:.1} / {:.1} MiB read / written, {} ms, {} golden",
                        d.k,
                        if sealed { "sealed" } else { "plain " },
                        cap as f64 / MIB,
                        cap * 100 / hw,
                        hw as f64 / MIB,
                        r.reserved as f64 / MIB,
                        r.ram_bytes as f64 / MIB,
                        r.io.0 as f64 / MIB,
                        r.io.1 as f64 / MIB,
                        r.disk.0 as f64 / MIB,
                        r.disk.1 as f64 / MIB,
                        r.ms,
                        if ok { "==" } else { "!=" }
                    );
                    printed += 1;
                    assert!(ok, "{loc} block {block} tier {cap} sealed {sealed}: proof bytes differ from goldens/deployed.txt");
                    assert!(
                        d.verify(&r.bytes),
                        "{loc}: the shipped verifier rejected the tiered proof"
                    );
                    assert!(
                        r.ram_bytes <= cap,
                        "{loc}: {} resident bytes over the {cap} cap",
                        r.ram_bytes
                    );
                    assert_eq!(
                        r.high_water, hw,
                        "{loc}: the high-water does not depend on the tier"
                    );
                    assert_eq!(
                        r.reserved, hw,
                        "{loc}: the store reserved past its live peak"
                    );
                    if cap >= hw {
                        assert_eq!(r.disk, (0, 0), "{loc} block {block}: a tier the size of the high-water still did disk I/O");
                    }
                    if cap == 0 {
                        assert_eq!(
                            r.disk, r.io,
                            "{loc} block {block}: with no tier every byte is the disk's"
                        );
                        assert_eq!(r.ram_bytes, 0);
                    }
                }
            }
        }
    }
    eprintln!("{printed} tiered proofs, all == golden");
}
