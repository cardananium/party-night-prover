//! A commitment's stream can be read again (`MsmBlocks::position` / `seek`).
//!
//! That is what a backend which leaves a block with its device relies on
//! when the device then refuses the block (the browser bridge's "one block
//! in flight", `pnp-wasm/src/gpu.rs`): by then the source's buffers hold the
//! NEXT block, and the refused one's rows are nowhere but in the column.
//!
//! The backend installed here refuses on purpose. It takes a block, takes the
//! one after it, then goes back to the first — through the seam's adapters,
//! to the paged SRS's own stream — and sums the commitment from there. The
//! element must be the commitment, whichever block it went back at, for a
//! paged and a resident SRS, a column and a slice, and for blocks the source
//! skips (all zeros) or gathers (nearly all zeros). The same for the
//! random polynomial's producer (`commit_blocks_again`) and for K columns
//! over one base block (`commit_cols`, `MsmManyBlocks`): every column its
//! own commitment, whichever block the stream went back at. Columns
//! committed together only to share requests (`commit_cols_whole`) are the
//! same elements, and their stream says so through the seam's adapters
//! (`MsmManyBlocks::whole_jobs`).
//!
//! Its own test binary, one test: the backend slot is the process's.

use std::sync::atomic::{AtomicUsize, Ordering};

use ff::Field;
use group::Group;
use midnight_curves::{Fq as F, G1Affine, G1Projective};
use midnight_proofs::utils::SerdeFormat;
use pnp_accel::{CpuBackend, MsmBackend, MsmBlocks, MsmManyBlocks};
use pnp_keygen::v2::{Basis, PagedSrs, Srs, SrsSource};
use pnp_store::{MemBlob, Store};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

/// The block (in the order a stream yields them) the backend goes back at,
/// to the block before it; `usize::MAX`: never.
static BACK_AT: AtomicUsize = AtomicUsize::new(usize::MAX);
/// Streams that were taken back, and streams that gave no position.
static WENT_BACK: AtomicUsize = AtomicUsize::new(0);
static NO_POSITION: AtomicUsize = AtomicUsize::new(0);
/// K-column streams that said their jobs go whole.
static WHOLE: AtomicUsize = AtomicUsize::new(0);

struct Rewinder(CpuBackend);

impl MsmBackend for Rewinder {
    fn name(&self) -> &'static str {
        "rewinder"
    }

    fn msm_g1(&self, scalars: &[F], bases: &[G1Affine]) -> G1Projective {
        self.0.msm_g1(scalars, bases)
    }

    fn msm_g1_blocks(&self, blocks: &mut dyn MsmBlocks) -> G1Projective {
        let at = BACK_AT.load(Ordering::Relaxed);
        let mut acc = G1Projective::identity();
        // The block before the current one: where it was read from, its sum.
        let mut before: Option<(u64, G1Projective)> = None;
        let mut back = at != usize::MAX;
        let mut i = 0usize;
        let mut positions = true;
        loop {
            let pos = blocks.position();
            positions &= pos.is_some();
            let Some(j) = blocks.next_block() else { break };
            let p = self.0.msm_g1(j.scalars, j.bases);
            if back && i == at {
                if let Some((from, sum)) = before.take() {
                    // "The block before this one was refused in flight":
                    // its sum is forgotten and the stream goes back to it —
                    // past the block just read, which is what the source's
                    // buffers hold now.
                    acc -= sum;
                    assert!(
                        blocks.seek(from),
                        "a source that gave a position takes it back"
                    );
                    WENT_BACK.fetch_add(1, Ordering::Relaxed);
                    back = false;
                    i -= 1;
                    continue;
                }
            }
            acc += p;
            before = pos.map(|x| (x, p));
            i += 1;
        }
        if !positions {
            NO_POSITION.fetch_add(1, Ordering::Relaxed);
        }
        acc
    }

    fn msm_g1_many_blocks(&self, acc: &mut [G1Projective], blocks: &mut dyn MsmManyBlocks) {
        if blocks.whole_jobs() {
            WHOLE.fetch_add(1, Ordering::Relaxed);
        }
        let at = BACK_AT.load(Ordering::Relaxed);
        // The block before the current one: where it was read from, its sums.
        let mut before: Option<(u64, Vec<G1Projective>)> = None;
        let mut back = at != usize::MAX;
        let mut i = 0usize;
        let mut positions = true;
        loop {
            let pos = blocks.position();
            positions &= pos.is_some();
            let Some(jobs) = blocks.next_block() else {
                break;
            };
            assert_eq!(jobs.len(), acc.len(), "one job per column");
            let shared = jobs
                .iter()
                .find(|j| !j.bases.is_empty())
                .expect("a block with rows")
                .bases
                .as_ptr();
            let sums: Vec<G1Projective> = jobs
                .iter()
                .map(|j| {
                    assert_eq!(j.scalars.len(), j.bases.len());
                    if j.scalars.is_empty() {
                        return G1Projective::identity();
                    }
                    assert!(
                        std::ptr::eq(j.bases.as_ptr(), shared),
                        "the columns share one base block"
                    );
                    self.0.msm_g1(j.scalars, j.bases)
                })
                .collect();
            if back && i == at {
                if let Some((from, was)) = before.take() {
                    // "The block before this one was refused in flight",
                    // past the block whose rows the buffers hold now.
                    for (a, s) in acc.iter_mut().zip(&was) {
                        *a -= *s;
                    }
                    assert!(
                        blocks.seek(from),
                        "a source that gave a position takes it back"
                    );
                    WENT_BACK.fetch_add(1, Ordering::Relaxed);
                    back = false;
                    i -= 1;
                    continue;
                }
            }
            for (a, s) in acc.iter_mut().zip(&sums) {
                *a += *s;
            }
            before = pos.map(|x| (x, sums));
            i += 1;
        }
        if !positions {
            NO_POSITION.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[test]
fn a_commitment_read_again_from_any_block_is_the_same_element() {
    assert!(
        pnp_accel::set_backend(Box::new(Rewinder(CpuBackend::default()))).is_ok(),
        "the slot is this test's"
    );
    let k = 12u32;
    let n = 1usize << k;
    let srs = Srs::unsafe_setup(k, ChaCha20Rng::from_seed([k as u8; 32]));
    let mut bytes = Vec::new();
    srs.write(&mut bytes, SerdeFormat::RawBytesUnchecked)
        .unwrap();
    let blob = MemBlob::new();
    pnp_store::Blob::write_at(&blob, 0, &bytes).unwrap();
    let paged = SrsSource::Paged(PagedSrs::open(Box::new(blob)).expect("open the in-memory SRS"));
    let resident = SrsSource::Resident(srs.clone());

    let mut rng = ChaCha20Rng::seed_from_u64(0x5EE4);
    let dense: Vec<F> = (0..n).map(|_| F::random(&mut rng)).collect();
    // A block of zeros (skipped by the paged source) and a nearly-zero one
    // (gathered: three rows of its 512), between dense blocks.
    let mut holes = dense.clone();
    for x in &mut holes[1024..1536] {
        *x = F::ZERO;
    }
    for (i, x) in holes[2560..3072].iter_mut().enumerate() {
        if i % 200 != 7 {
            *x = F::ZERO;
        }
    }

    for (name, poly) in [("dense", &dense), ("holes", &holes)] {
        let store = Store::<F>::new(Box::new(MemBlob::new()));
        let col = store.create_from(poly).unwrap();
        for basis in [Basis::Coeff, Basis::Lagrange] {
            let want = match basis {
                Basis::Coeff => srs.commit_coeff(poly),
                Basis::Lagrange => srs.commit_lagrange(poly),
            };
            assert_ne!(want, G1Projective::identity());
            for (which, source) in [("paged", &paged), ("resident", &resident)] {
                for block in [256usize, 512, 1024] {
                    // Never going back: the stream itself is right.
                    BACK_AT.store(usize::MAX, Ordering::Relaxed);
                    assert_eq!(
                        source.commit_col(basis, &store, col, block).unwrap(),
                        want,
                        "{name} {which} {basis:?} block {block}"
                    );
                    for at in 1..n / block {
                        BACK_AT.store(at, Ordering::Relaxed);
                        let went = WENT_BACK.load(Ordering::Relaxed);
                        let what =
                            format!("{name} {which} {basis:?} block {block}, back at block {at}");
                        assert_eq!(
                            source.commit_col(basis, &store, col, block).unwrap(),
                            want,
                            "{what}: column"
                        );
                        assert_eq!(
                            source.commit_slice(basis, poly, block),
                            want,
                            "{what}: slice"
                        );
                        if name == "dense" {
                            assert_eq!(
                                WENT_BACK.load(Ordering::Relaxed),
                                went + 2,
                                "{what}: both streams went back"
                            );
                        }
                    }
                }
            }
        }
    }

    // K columns over one base block: dense, with holes, shorter than the
    // table, all zeros, sparse in every block (two rows in three zero: a
    // column the seam's filter compacts, which the browser's flight sends
    // on its own). And a column all zeros past every other one's end — the
    // last block's bases end with the shorter columns' rows.
    let short: Vec<F> = dense[..n - 5].to_vec();
    let zeros = vec![F::ZERO; n];
    let sparse: Vec<F> = dense
        .iter()
        .enumerate()
        .map(|(i, &x)| if i % 3 == 0 { x } else { F::ZERO })
        .collect();
    let store = Store::<F>::new(Box::new(MemBlob::new()));
    let sets: Vec<Vec<&Vec<F>>> = vec![
        vec![&dense, &holes, &short, &zeros, &sparse],
        vec![&short, &zeros],
        vec![&dense, &sparse, &zeros],
    ];
    for polys in &sets {
        let cols: Vec<_> = polys
            .iter()
            .map(|p| store.create_from(p).unwrap())
            .collect();
        for basis in [Basis::Coeff, Basis::Lagrange] {
            let want: Vec<G1Projective> = polys
                .iter()
                .map(|p| match basis {
                    Basis::Coeff => srs.commit_coeff(p),
                    Basis::Lagrange => srs.commit_lagrange(p),
                })
                .collect();
            for (which, source) in [("paged", &paged), ("resident", &resident)] {
                for block in [256usize, 512, 1024] {
                    let what = format!("{} columns {which} {basis:?} block {block}", polys.len());
                    BACK_AT.store(usize::MAX, Ordering::Relaxed);
                    let whole = WHOLE.load(Ordering::Relaxed);
                    assert_eq!(
                        source.commit_cols(basis, &store, &cols, block).unwrap(),
                        want,
                        "{what}"
                    );
                    assert_eq!(WHOLE.load(Ordering::Relaxed), whole, "{what}: not whole");
                    assert_eq!(
                        source
                            .commit_cols_whole(basis, &store, &cols, block)
                            .unwrap(),
                        want,
                        "{what}, whole"
                    );
                    assert_eq!(
                        WHOLE.load(Ordering::Relaxed),
                        whole + 1,
                        "{what}: the stream says whole"
                    );
                    for at in 1..n / block {
                        BACK_AT.store(at, Ordering::Relaxed);
                        let went = WENT_BACK.load(Ordering::Relaxed);
                        assert_eq!(
                            source.commit_cols(basis, &store, &cols, block).unwrap(),
                            want,
                            "{what}, back at block {at}"
                        );
                        assert_eq!(
                            WENT_BACK.load(Ordering::Relaxed),
                            went + 1,
                            "{what}, back at block {at}: the stream went back"
                        );
                    }
                }
            }
        }
    }

    // The random polynomial's producer answers for a row again: its stream
    // gives a position, and goes back.
    for at in 1..n / 512 {
        BACK_AT.store(at, Ordering::Relaxed);
        let (went, none) = (
            WENT_BACK.load(Ordering::Relaxed),
            NO_POSITION.load(Ordering::Relaxed),
        );
        for (which, source) in [("paged", &paged), ("resident", &resident)] {
            let got = source
                .commit_blocks_again(Basis::Coeff, |start, buf| {
                    if start >= n {
                        return Ok(false);
                    }
                    buf.extend_from_slice(&dense[start..(start + 512).min(n)]);
                    Ok(true)
                })
                .unwrap();
            assert_eq!(got, srs.commit_coeff(&dense), "{which}: back at block {at}");
        }
        assert_eq!(
            WENT_BACK.load(Ordering::Relaxed),
            went + 2,
            "both streams went back at block {at}"
        );
        assert_eq!(NO_POSITION.load(Ordering::Relaxed), none);
    }

    // A producer of its own is not assumed to answer for a row twice: its
    // stream gives no position, and a backend never flies it.
    BACK_AT.store(1, Ordering::Relaxed);
    let (went, none) = (
        WENT_BACK.load(Ordering::Relaxed),
        NO_POSITION.load(Ordering::Relaxed),
    );
    let got = paged
        .commit_blocks(Basis::Coeff, |start, buf| {
            if start >= n {
                return Ok(false);
            }
            buf.clear();
            buf.extend_from_slice(&dense[start..(start + 512).min(n)]);
            Ok(true)
        })
        .unwrap();
    assert_eq!(got, srs.commit_coeff(&dense));
    assert_eq!(
        WENT_BACK.load(Ordering::Relaxed),
        went,
        "a producer's stream is not taken back"
    );
    assert_eq!(NO_POSITION.load(Ordering::Relaxed), none + 1);
    BACK_AT.store(usize::MAX, Ordering::Relaxed);
}
