//! Where the budget pairs (`Budget::commits_in_pairs`: a column of `2n`
//! rows would be one MSM block), the paged prover commits each lookup's
//! permuted pair, and the products two at a time, as K-column streams of
//! one block that say their jobs go whole (`SrsSource::commit_cols_whole`,
//! `MsmManyBlocks::whole_jobs`): one backend request where there were two.
//! Below that it commits them one at a time, as before. The bytes are the
//! resident prover's either way.
//!
//! Its own test binary, one test: the backend slot is the process's.
#![cfg(not(target_arch = "wasm32"))]

use std::sync::Mutex;

use pnp_accel_core::{CpuBackend, MsmBackend, MsmManyBlocks, Point, PointAffine, Scalar};
use pnp_keygen::v2::{KeyHead, SrsSource};
use pnp_store::{Budget, MemBlob, Store};
use pnp_workload::dynamic;
use rand_chacha::{rand_core::SeedableRng, ChaCha8Rng};

/// One K-column stream as the backend saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Seen {
    columns: usize,
    whole: bool,
    blocks: usize,
    /// The longest job of any block, in rows.
    rows: usize,
}

/// The CPU, recording every K-column stream.
struct Recorder {
    cpu: CpuBackend,
    streams: Mutex<Vec<Seen>>,
}

impl MsmBackend for Recorder {
    fn name(&self) -> &'static str {
        "paged-pairs-recorder"
    }

    fn msm_g1(&self, scalars: &[Scalar], bases: &[PointAffine]) -> Point {
        self.cpu.msm_g1(scalars, bases)
    }

    fn msm_g1_many_blocks(&self, acc: &mut [Point], blocks: &mut dyn MsmManyBlocks) {
        let mut seen = Seen {
            columns: acc.len(),
            whole: blocks.whole_jobs(),
            blocks: 0,
            rows: 0,
        };
        while let Some(jobs) = blocks.next_block() {
            seen.blocks += 1;
            seen.rows = jobs
                .iter()
                .map(|j| j.scalars.len())
                .fold(seen.rows, usize::max);
            pnp_accel_core::msm_g1_block_many_into_on(self, acc, &jobs);
        }
        self.streams.lock().unwrap().push(seen);
    }
}

#[test]
fn pairs_and_products_go_two_a_stream_with_the_same_bytes() {
    let recorder: &'static Recorder = Box::leak(Box::new(Recorder {
        cpu: CpuBackend::default(),
        streams: Mutex::new(Vec::new()),
    }));
    assert!(
        pnp_accel_core::set_backend(Box::new(recorder)).is_ok(),
        "the slot is this test's"
    );

    let (k, srs, key) = dynamic::keygen_seeded(24, 7);
    let resident = dynamic::prove(
        24,
        k,
        &srs,
        &key,
        7,
        pnp_prover::Quotient::ClassMajor,
        ChaCha8Rng::seed_from_u64(11),
    );
    let cs = &key.circuit;
    let (lookups, products) = (
        cs.lookups.len(),
        cs.permutation_columns.chunks(cs.degree - 2).count(),
    );
    // The shape this test is about: pairs, and products in twos with an odd one.
    assert!(
        lookups >= 1 && products >= 2,
        "{lookups} lookups, {products} products"
    );

    let key_store: Store<midnight_curves::Fq> = Store::new(Box::new(MemBlob::new()));
    let head = KeyHead::from_key(&key, &key_store).expect("key into the index");
    let srs = SrsSource::Resident(srs);
    let n = 1usize << k;
    // 1 GiB: the prover pairs, and a pair is one block of the whole column.
    // `160·n` and `160·2^10`: it commits one at a time.
    for resident_bytes in [1u64 << 30, 160 * n as u64, 160 << 10] {
        let budget = Budget {
            resident_bytes,
            threads: rayon::current_num_threads(),
        };
        let pairs = budget.commits_in_pairs(n);
        assert_eq!(pairs, resident_bytes == 1 << 30, "budget {resident_bytes}");
        if pairs {
            assert_eq!(budget.msm_block_rows_for(n, 2), n, "a pair is one block");
        }
        let prove = || {
            let scratch: Store<midnight_curves::Fq> = Store::new(Box::new(MemBlob::new()));
            let proof = dynamic::prove_paged(
                24,
                k,
                &srs,
                &head,
                &key_store,
                &scratch,
                &budget,
                7,
                ChaCha8Rng::seed_from_u64(11),
            );
            assert_eq!(
                scratch.bytes(),
                0,
                "budget {resident_bytes}: the proof left columns in scratch"
            );
            proof
        };

        recorder.streams.lock().unwrap().clear();
        let paired = prove();
        assert!(
            paired == resident,
            "budget {resident_bytes}: the paired proof is not the resident prover's bytes"
        );
        let streams = std::mem::take(&mut *recorder.streams.lock().unwrap());
        let whole: Vec<Seen> = streams.iter().copied().filter(|s| s.whole).collect();
        let want = if pairs {
            lookups + products / 2 + lookups / 2
        } else {
            0
        };
        assert_eq!(
            whole,
            vec![
                Seen {
                    columns: 2,
                    whole: true,
                    blocks: 1,
                    rows: n
                };
                want
            ],
            "budget {resident_bytes}: {streams:?}"
        );
    }
}
