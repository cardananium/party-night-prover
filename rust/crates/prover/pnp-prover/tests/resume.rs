//! A paged proof interrupted at every checkpoint and resumed reproduces the
//! committed golden — on both lines, at k=13 and k=15.
//!
//! What is held here:
//!
//! * **The interrupt harness.** `prove_paged_resumable` under a session
//!   whose `Interrupt` ends the proof at a chosen checkpoint — `After` it
//!   (the record is durable; the resume continues from it) and `Before` it
//!   (the phase's work is done but nothing is durable; the resume redoes
//!   the phase from the previous record, which is where the "a live column
//!   is never written again" rule is tested). Every checkpoint of the k=13
//!   goldens on both lines, both ways; every phase boundary of the k=15
//!   proof. The resumed run uses a **different budget** (block size) from
//!   the interrupted one — the bytes do not depend on it, and the record's
//!   fingerprint does not bind it.
//! * **The host's composition surviving a process death.** A
//!   `TieredBlob::write_through(SealedBlob::with_key(FileBlob))` scratch
//!   and a sealed `CheckpointJournal` on files; the proof interrupted;
//!   every in-memory object dropped (the RAM tier, the sealed blob's
//!   generation table, the journal); the files reopened under the same key
//!   from the journal's record alone; the proof resumed — the golden. The
//!   same with the wrong key reads no record.
//! * **The refusals**, by name: another witness, another key, a store
//!   whose layout is not the record's, a tampered squeeze.
//! * **The primitives**: the replay log replays into a byte-identical
//!   transcript and hands back the challenges; the checkpoint round-trips;
//!   `ChaCha8Rng` and `ChaCha20Rng` restore to the exact draw stream.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use pnp_store::{Blob, Budget, MemBlob, Store};
use sha2::{Digest, Sha256};

const SEED: u64 = 7;
const PROVER_SEED: u64 = SEED ^ 0x9E37_79B9_7F4A_7C15;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `goldens/<file>` of pnp-conformance, `(witness_bytes, seed) -> hash`.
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

/// A budget whose transform block is exactly `block` rows.
fn budget_for_block(block: usize) -> Budget {
    Budget {
        resident_bytes: 160 * block as u64,
        threads: rayon::current_num_threads(),
    }
}

/// The seed the goldens' `ChaCha8Rng::seed_from_u64(PROVER_SEED)` expands
/// to, as 32 bytes: what a session persists.
fn golden_seed() -> [u8; 32] {
    use rand_chacha::rand_core::SeedableRng;
    rand_chacha::ChaCha8Rng::seed_from_u64(PROVER_SEED).get_seed()
}

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "pnp-resume-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

macro_rules! resume_suite {
    ($module:ident, $prepared:path, $proofs:ident, $curves:ident, $resume:path, $golden_file:expr) => {
        mod $module {
            use super::*;
            use $curves::{Fq as F, G1Projective as G};
            use $proofs::transcript::{CircuitTranscript, Transcript};
            use $resume as resume;
            use ff::Field;
            use group::Group;
            use rand_chacha::rand_core::{RngCore, SeedableRng};
            use rand_chacha::{ChaCha20Rng, ChaCha8Rng};
            use resume::{Checkpoint, CheckpointSink, Interrupt, MemorySink, Phase, ReplayLog, ResumableRng, ResumeError, Session};
            use pnp_prover::Error;

            type Tr = CircuitTranscript<blake2b_simd::State>;
            type H = <Tr as Transcript>::Hash;
            type Prep<const N: usize> = $prepared;

            const KEY: [u8; 32] = [0xa5; 32];
            const WITNESS: [u8; 32] = [0x5a; 32];

            /// The scratch a "process" holds: a store over a shared blob,
            /// so the blob outlives the store as a file outlives a process.
            fn fresh_scratch(blob: &Arc<MemBlob>) -> Store<F> {
                Store::new(Box::new(blob.clone()))
            }

            /// Every checkpoint a resumable proof writes, in order.
            fn checkpoints<const N: usize>(p: &Prep<N>, budget: &Budget) -> (Vec<(Phase, u32)>, Vec<u8>) {
                let mut sink = MemorySink::default();
                let blob = Arc::new(MemBlob::new());
                let scratch = fresh_scratch(&blob);
                let mut rng = ChaCha8Rng::from_seed(golden_seed());
                let mut session = Session::new(&mut sink, golden_seed(), KEY, WITNESS);
                let proof = p.prove_paged_resumable(&scratch, budget, &mut rng, &mut session).expect("a resumable proof");
                assert_eq!(scratch.bytes(), 0, "the proof left columns in scratch");
                assert_eq!(session.stats.checkpoints as usize, sink.records.len());
                (sink.records.iter().map(|(p, s, _, _)| (*p, *s)).collect(), proof)
            }

            /// Interrupt at `at`, then resume from whatever record the sink
            /// holds (none: a fresh run) with a fresh transcript, RNG and
            /// store, under `resume_budget`. Returns the resumed proof and
            /// where it resumed from.
            fn interrupt_and_resume<const N: usize>(p: &Prep<N>, budget: &Budget, resume_budget: &Budget, at: Interrupt) -> (Vec<u8>, Option<(Phase, u32)>) {
                let mut sink = MemorySink::default();
                let blob = Arc::new(MemBlob::new());
                {
                    let scratch = fresh_scratch(&blob);
                    let mut rng = ChaCha8Rng::from_seed(golden_seed());
                    let mut session = Session::new(&mut sink, golden_seed(), KEY, WITNESS).interrupt(at);
                    let r = p.prove_paged_resumable(&scratch, budget, &mut rng, &mut session);
                    assert!(matches!(r, Err(Error::Interrupted)), "the interrupt must end the proof: {r:?}");
                    // The "process" dies: the store goes, the blob stays.
                    drop(scratch);
                }
                let record = sink.latest();
                let scratch = match &record {
                    Some(cp) => Store::open(Box::new(blob.clone()), &cp.layout()).expect("reopen the scratch with the record's layout"),
                    None => fresh_scratch(&blob),
                };
                let mut sink2 = MemorySink::default();
                // The seed is the session's; a resume takes the record's.
                let mut rng = ChaCha8Rng::from_seed([0u8; 32]);
                let mut session = Session::new(&mut sink2, [0u8; 32], KEY, WITNESS);
                if let Some(cp) = record {
                    session = session.resuming(cp);
                } else {
                    rng = ChaCha8Rng::from_seed(golden_seed());
                    session.seed = golden_seed();
                }
                let proof = p.prove_paged_resumable(&scratch, resume_budget, &mut rng, &mut session).expect("the resumed proof");
                assert_eq!(scratch.bytes(), 0, "the resumed proof left columns in scratch");
                (proof, session.stats.resumed_from)
            }

            fn check_every_checkpoint<const N: usize>(boundaries_only: bool) {
                let golden = goldens($golden_file);
                let p = Prep::<N>::seeded(SEED);
                let want = &golden[&(N as u32, SEED)];
                let n = 1usize << p.k;
                let budget = budget_for_block(n / 4);
                let resume_budget = budget_for_block(1 << 10);
                let (points, proof) = checkpoints(&p, &budget);
                assert_eq!(hex(&Sha256::digest(&proof)), *want, "an uninterrupted resumable proof must equal the golden");
                let boundaries: Vec<(Phase, u32)> = points.iter().copied().filter(|(_, s)| *s == 0).collect();
                assert_eq!(boundaries.len(), Phase::ALL.len(), "one boundary record per phase: {points:?}");
                assert_eq!(boundaries.iter().map(|(p, _)| *p).collect::<Vec<_>>(), Phase::ALL.to_vec(), "the boundaries in order");
                let substeps = points.len() - boundaries.len();
                eprintln!("{} witness {N} k={}: {} checkpoints ({} boundaries + {substeps} sub-steps): {points:?}", stringify!($module), p.k, points.len(), boundaries.len());
                let chosen: Vec<(Phase, u32)> = if boundaries_only { boundaries } else { points };
                let mut runs = 0;
                for &(phase, step) in &chosen {
                    for at in [Interrupt::After { phase, step }, Interrupt::Before { phase, step }] {
                        let (resumed, from) = interrupt_and_resume(&p, &budget, &resume_budget, at);
                        let got = hex(&Sha256::digest(&resumed));
                        assert_eq!(got, *want, "{}: witness {N}: interrupted {at:?}, resumed from {from:?}: bytes differ from the golden", stringify!($module));
                        runs += 1;
                    }
                }
                eprintln!("{} witness {N}: {runs} interrupted-and-resumed proofs, every one the golden {want}", stringify!($module));
            }

            /// The deployed-shape k=13 golden, every checkpoint, both ways.
            #[test]
            fn interrupted_at_every_checkpoint_the_k13_golden_is_reproduced() {
                check_every_checkpoint::<24>(false);
            }

            /// The k=15 proof, every phase boundary, both ways.
            #[test]
            fn interrupted_at_every_boundary_the_k15_proof_is_reproduced() {
                check_every_checkpoint::<128>(true);
            }

            // ---- the host's composition across a process death ----------------

            /// What `pnp-ffi` composes for a resumable context: the sealed
            /// scratch under a write-through tier, its state snapshotted
            /// into a sealed journal at every checkpoint.
            struct FileSink {
                tier: Arc<pnp_store::TieredBlob<pnp_store::SealedBlob<pnp_store::FileBlob>>>,
                journal: pnp_store::CheckpointJournal<pnp_store::FileBlob>,
            }

            impl CheckpointSink for FileSink {
                fn checkpoint(&mut self, _: Phase, _: u32, record: &[u8], layout: &[pnp_store::ColumnLayout]) -> std::io::Result<()> {
                    // The tier's dirty chunks down, the sealed blob's open and
                    // pending chunks written, the device flushed; then the
                    // sealed state for exactly the record's columns.
                    self.tier.flush()?;
                    let live: Vec<(u64, u64)> = layout.iter().map(|l| (l.off, l.len as u64 * 32)).collect();
                    let state = self.tier.inner().state_for(&live)?;
                    let mut env = state.encode();
                    env.extend_from_slice(record);
                    self.journal.write(&env)
                }
            }

            fn entropy(buf: &mut [u8]) -> std::io::Result<()> {
                rand_chacha::rand_core::OsRng.try_fill_bytes(buf).map_err(|e| std::io::Error::other(e.to_string()))
            }

            fn open_composition(dir: &std::path::Path, key: &[u8; 32], ram_cap: u64) -> (Option<Checkpoint>, Arc<pnp_store::TieredBlob<pnp_store::SealedBlob<pnp_store::FileBlob>>>, Store<F>, pnp_store::CheckpointJournal<pnp_store::FileBlob>) {
                use pnp_store::{CheckpointJournal, FileBlob, SealedBlob, SealedState, TieredBlob};
                let scratch_path = dir.join("scratch");
                let journal_path = dir.join("journal");
                let jf = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&journal_path).unwrap();
                let journal = CheckpointJournal::open_sealed(FileBlob::from_file(jf).unwrap(), key, entropy).unwrap();
                let latest = journal.read_latest().unwrap();
                let sf = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&scratch_path).unwrap();
                let file = FileBlob::from_file(sf).unwrap();
                match latest {
                    Some(env) => {
                        let (state, used) = SealedState::decode(&env).expect("the sealed state");
                        let cp = Checkpoint::decode(&env[used..]).expect("the record");
                        let sealed = SealedBlob::reopen(file, key, &state, entropy).expect("reopen the sealed scratch");
                        let tier = Arc::new(TieredBlob::write_through(sealed, ram_cap).unwrap());
                        let store = Store::open(Box::new(tier.clone()), &cp.layout()).expect("reopen the store");
                        (Some(cp), tier, store, journal)
                    }
                    None => {
                        let sealed = SealedBlob::with_key(file, key, entropy).unwrap();
                        let tier = Arc::new(TieredBlob::write_through(sealed, ram_cap).unwrap());
                        let store = Store::new(Box::new(tier.clone()));
                        (None, tier, store, journal)
                    }
                }
            }

            #[test]
            fn the_sealed_tiered_scratch_and_journal_survive_a_process_death() {
                let golden = goldens($golden_file);
                let p = Prep::<24>::seeded(SEED);
                let want = &golden[&(24, SEED)];
                let n = 1usize << p.k;
                // Block = n: whole-column blocks and sub-chunk tail writes
                // (the pads, the blinds) — the rig's shape, where a chunk a
                // record vouches for but the interrupted phase re-sealed
                // is read back on a partial write.
                let budget = budget_for_block(n);
                let key = [0x42u8; 32];
                // A tier that holds part of the scratch (so both the RAM tier
                // and the device carry live columns across the death).
                let ram_cap = 6 << 20;
                let (points, _) = checkpoints(&p, &budget);
                let picks: Vec<Interrupt> = [
                    Interrupt::After { phase: Phase::Advice, step: 0 },
                    Interrupt::After { phase: Phase::LookupProduct, step: 0 },
                    Interrupt::After { phase: Phase::Vanishing, step: 0 },
                    Interrupt::Before { phase: Phase::Numerator, step: 0 },
                    Interrupt::After { phase: Phase::Quotient, step: 0 },
                    Interrupt::After { phase: Phase::Evals, step: 0 },
                ]
                .into_iter()
                .chain(points.iter().filter(|(_, s)| *s > 0).take(3).map(|&(phase, step)| Interrupt::After { phase, step }))
                .chain(points.iter().filter(|(_, s)| *s > 0).skip(3).take(1).map(|&(phase, step)| Interrupt::Before { phase, step }))
                .collect();
                for at in picks {
                    let dir = temp_dir("death");
                    {
                        let (cp, tier, store, journal) = open_composition(&dir, &key, ram_cap);
                        assert!(cp.is_none());
                        let mut sink = FileSink { tier, journal };
                        let mut rng = ChaCha8Rng::from_seed(golden_seed());
                        let mut session = Session::new(&mut sink, golden_seed(), KEY, WITNESS).interrupt(at);
                        let r = p.prove_paged_resumable(&store, &budget, &mut rng, &mut session);
                        assert!(matches!(r, Err(Error::Interrupted)), "{r:?}");
                        // The process dies: the store, the tier (its RAM chunks),
                        // the sealed blob (its generation table) and the journal
                        // handle all go. Only the files and the key remain.
                        drop(store);
                        drop(sink);
                    }
                    // The wrong key reads no record (the journal alone: a
                    // fresh start would truncate the scratch, as it should).
                    {
                        use pnp_store::{CheckpointJournal, FileBlob};
                        let jf = std::fs::OpenOptions::new().read(true).write(true).open(dir.join("journal")).unwrap();
                        let j = CheckpointJournal::open_sealed(FileBlob::from_file(jf).unwrap(), &[0x43u8; 32], entropy).unwrap();
                        assert!(j.read_latest().unwrap().is_none(), "another key must read no record");
                    }
                    let (cp, tier, store, journal) = open_composition(&dir, &key, ram_cap);
                    let (resumed_from, proof) = match cp {
                        Some(cp) => {
                            let from = (cp.phase, cp.step);
                            let mut sink = FileSink { tier, journal };
                            let mut rng = ChaCha8Rng::from_seed([0u8; 32]);
                            let mut session = Session::new(&mut sink, [0u8; 32], KEY, WITNESS).resuming(cp);
                            let proof = p.prove_paged_resumable(&store, &budget_for_block(1 << 11), &mut rng, &mut session).expect("the resumed proof");
                            let ram_after = sink.tier.ram_bytes();
                            let (disk_read, _) = sink.tier.disk_bytes();
                            eprintln!("{} death {at:?}: resumed from {from:?}; tier {ram_after} B resident after, {disk_read} B read from the device (the tier refilled from it)", stringify!($module));
                            sink.journal.clear().unwrap();
                            (Some(from), proof)
                        }
                        None => panic!("the journal must hold a record after {at:?}"),
                    };
                    assert_eq!(scratch_bytes(&store), 0);
                    assert_eq!(hex(&Sha256::digest(&proof)), *want, "death at {at:?}, resumed from {resumed_from:?}: bytes differ from the golden");
                    drop(store);
                    std::fs::remove_dir_all(&dir).unwrap();
                }
            }

            fn scratch_bytes(s: &Store<F>) -> u64 {
                s.bytes()
            }

            // ---- the refusals ------------------------------------------------

            #[test]
            fn a_record_for_another_witness_key_or_layout_is_refused_by_name() {
                let p = Prep::<24>::seeded(SEED);
                let n = 1usize << p.k;
                let budget = budget_for_block(n / 4);
                let at = Interrupt::After { phase: Phase::Permutation, step: 0 };
                let mut sink = MemorySink::default();
                let blob = Arc::new(MemBlob::new());
                {
                    let scratch = fresh_scratch(&blob);
                    let mut rng = ChaCha8Rng::from_seed(golden_seed());
                    let mut session = Session::new(&mut sink, golden_seed(), KEY, WITNESS).interrupt(at);
                    assert!(matches!(p.prove_paged_resumable(&scratch, &budget, &mut rng, &mut session), Err(Error::Interrupted)));
                }
                let cp = sink.latest().unwrap();
                let refusal = |cp: Checkpoint, key: [u8; 32], witness: [u8; 32], layout: bool| -> String {
                    let scratch = if layout { Store::open(Box::new(blob.clone()), &cp.layout()).unwrap() } else { fresh_scratch(&blob) };
                    let mut sink2 = MemorySink::default();
                    let mut rng = ChaCha8Rng::from_seed([0u8; 32]);
                    let mut session = Session::new(&mut sink2, [0u8; 32], key, witness).resuming(cp);
                    match p.prove_paged_resumable(&scratch, &budget, &mut rng, &mut session) {
                        Err(Error::Resume(e)) => {
                            assert!(sink2.records.is_empty(), "a refused resume writes nothing");
                            e.to_string()
                        }
                        other => panic!("expected a named refusal, got {other:?}"),
                    }
                };
                let e = refusal(cp.clone(), KEY, [0u8; 32], true);
                assert!(e.contains("witness digest"), "{e}");
                let e = refusal(cp.clone(), [0u8; 32], WITNESS, true);
                assert!(e.contains("key digest"), "{e}");
                let e = refusal(cp.clone(), KEY, WITNESS, false);
                assert!(e.contains("layout"), "{e}");
                let mut wrong_fp = cp.clone();
                wrong_fp.run_fingerprint[0] ^= 1;
                let e = refusal(wrong_fp, KEY, WITNESS, true);
                assert!(e.contains("run fingerprint"), "{e}");
                // A squeeze the log disagrees with: the replay refuses before
                // anything is touched.
                let mut bytes = cp.encode();
                let mut tampered = Checkpoint::decode(&bytes).unwrap();
                let mut log = ReplayLog::new();
                log.field::<H, F>(&F::from(7u64), false);
                log.squeeze::<H, F>(&F::from(123456789u64));
                tampered.log = log;
                bytes = tampered.encode();
                let e = refusal(Checkpoint::decode(&bytes).unwrap(), KEY, WITNESS, true);
                assert!(e.contains("squeeze"), "{e}");
            }

            // ---- the primitives ----------------------------------------------

            #[test]
            fn a_recorded_log_replays_into_the_same_transcript_and_returns_the_challenges() {
                let mut rng = ChaCha20Rng::from_seed([9u8; 32]);
                let mut live = Tr::init();
                let mut log = ReplayLog::new();
                let a = F::random(&mut rng);
                live.common(&a).unwrap();
                log.field::<H, F>(&a, false);
                let g = G::generator() * F::random(&mut rng);
                live.write(&g).unwrap();
                log.group::<H, G>(&g, true);
                let c: F = live.squeeze_challenge();
                log.squeeze::<H, F>(&c);
                let b = F::random(&mut rng);
                live.write(&b).unwrap();
                log.field::<H, F>(&b, true);
                let c2: F = live.squeeze_challenge();
                log.squeeze::<H, F>(&c2);
                let want = live.finalize();
                let (replayed, squeezes) = log.replay_into::<Tr, F, G>(Tr::init()).expect("replay");
                assert_eq!(replayed.finalize(), want, "the replayed proof buffer must match");
                assert_eq!(squeezes, vec![c, c2], "the challenges, in order");
            }

            #[test]
            fn a_tampered_squeeze_is_refused_by_name() {
                let mut log = ReplayLog::new();
                log.field::<H, F>(&F::from(7u64), false);
                log.squeeze::<H, F>(&F::from(123456789u64));
                let err = log.replay_into::<Tr, F, G>(Tr::init()).unwrap_err();
                assert!(matches!(err, ResumeError::SqueezeMismatch { at: 1 }), "{err}");
            }

            #[test]
            fn the_checkpoint_round_trips_through_bytes() {
                use resume::{LiveColumn, Role};
                let mut rng = ChaCha20Rng::from_seed([3u8; 32]);
                let mut log = ReplayLog::new();
                log.field::<H, F>(&F::random(&mut rng), false);
                log.group::<H, G>(&(G::generator() * F::random(&mut rng)), true);
                log.field::<H, F>(&F::random(&mut rng), true);
                log.squeeze::<H, F>(&F::random(&mut rng));
                let cp = Checkpoint {
                    phase: Phase::Numerator,
                    step: 3,
                    key_digest: [1u8; 32],
                    witness_digest: [2u8; 32],
                    run_fingerprint: [3u8; 32],
                    rng_seed: [4u8; 32],
                    rng_word_pos: 12345678901234567890u128,
                    random_seeds: vec![[5u8; 32], [6u8; 32]],
                    columns: vec![
                        LiveColumn { role: Some(Role::Advice(0)), id: 0, off: 0, len: 8192, extent: 8192 },
                        LiveColumn { role: Some(Role::Nu(2)), id: 7, off: 65536, len: 8192, extent: 100 },
                        LiveColumn { role: None, id: 9, off: 131072, len: 8192, extent: 8192 },
                    ],
                    log,
                };
                let bytes = cp.encode();
                let back = Checkpoint::decode(&bytes).expect("decode");
                assert_eq!(back, cp);
                assert!(back.matches(&[1u8; 32], &[2u8; 32], &[3u8; 32]));
                assert!(!back.matches(&[0u8; 32], &[2u8; 32], &[3u8; 32]), "a different key never resumes");
                assert_eq!(back.layout().len(), 3);
                assert_eq!(back.roles().len(), 2);
            }

            #[test]
            fn every_chacha_rng_restores_to_the_exact_draw_stream() {
                fn check<R: ResumableRng>() {
                    let seed = [42u8; 32];
                    let mut rng = R::from_seed(seed);
                    for _ in 0..37 {
                        rng.next_u32();
                    }
                    let (s, pos) = resume::rng_position(seed, &rng);
                    let want: Vec<u64> = (0..20).map(|_| rng.next_u64()).collect();
                    let mut resumed: R = resume::restore_rng(s, pos);
                    let got: Vec<u64> = (0..20).map(|_| resumed.next_u64()).collect();
                    assert_eq!(got, want, "the resumed RNG must continue the identical stream");
                }
                check::<ChaCha8Rng>();
                check::<ChaCha20Rng>();
            }
        }
    };
}

resume_suite!(
    line_v1,
    pnp_relation::v1::Prepared<N>,
    midnight_proofs_v1,
    midnight_curves_v1,
    pnp_prover::v1::resume,
    "proofs-v1.txt"
);
resume_suite!(
    line_v2,
    pnp_workload::Prepared<N>,
    midnight_proofs,
    midnight_curves,
    pnp_prover::v2::resume,
    "proofs.txt"
);
