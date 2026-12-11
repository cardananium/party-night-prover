//! The transforms' flight (`device::Flight`) against the resident twins:
//! a class's list of one-block columns (`coeff_to_class_cols_across`) and
//! the four-step's block pass, with the device's transform of one in flight
//! while its neighbours are read and written. A binary of its own: the
//! hook and the flight are installed once per process.
//!
//! The device is the stand-in of `flight_standin` — the CPU transform —
//! refusing submits and lands by pattern, so every fallback runs; it
//! asserts that the elements in flight are untouched until they land and
//! that every submit lands once. The stores log the reads and writes made
//! while a transform is in flight: the overlap the flight is for.
//!
//! Where the device's request carries several transforms
//! (`Flight::batch_capacity`), a list goes in batches: the same columns,
//! each written once and only after its batch came back, whatever the
//! device refuses at the open, at a put, at the run or at a take.

use pnp_flight_standin as flight_standin;

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use ff::Field;
use flight_standin::{always, begin, begin_batched, end, never, Batches, Refuse};
use midnight_curves::Fq as F;
use pnp_domain::{four_step_fits, strip_row, tile_row, Domain};
use pnp_store::{Blob, ColId, ColLayout, MemBlob, Store};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

/// A memory blob that counts its reads and writes made while this thread
/// has a transform in flight, and fails the read or write numbered
/// `fail_read` / `fail_write` (from 0) when asked.
#[derive(Default)]
struct Watched {
    inner: MemBlob,
    reads: AtomicU64,
    writes: AtomicU64,
    reads_flying: AtomicU64,
    writes_flying: AtomicU64,
    /// Writes made while a batch of this thread's is open and has not come
    /// back from the device.
    writes_unlanded: AtomicU64,
    fail_read: Option<u64>,
    fail_write: Option<u64>,
}

impl Blob for Watched {
    fn len(&self) -> u64 {
        self.inner.len()
    }
    fn set_len(&self, len: u64) -> io::Result<()> {
        self.inner.set_len(len)
    }
    fn read_at(&self, off: u64, into: &mut [u8]) -> io::Result<()> {
        let i = self.reads.fetch_add(1, Ordering::Relaxed);
        if flight_standin::holding() {
            self.reads_flying.fetch_add(1, Ordering::Relaxed);
        }
        if self.fail_read == Some(i) {
            return Err(io::Error::other("a read refused by the test"));
        }
        self.inner.read_at(off, into)
    }
    fn write_at(&self, off: u64, from: &[u8]) -> io::Result<()> {
        let i = self.writes.fetch_add(1, Ordering::Relaxed);
        if flight_standin::holding() {
            self.writes_flying.fetch_add(1, Ordering::Relaxed);
        }
        if flight_standin::batch_unlanded() {
            self.writes_unlanded.fetch_add(1, Ordering::Relaxed);
        }
        if self.fail_write == Some(i) {
            return Err(io::Error::other("a write refused by the test"));
        }
        self.inner.write_at(off, from)
    }
}

fn watched(w: Watched) -> (Arc<Watched>, Store<F>) {
    let w = Arc::new(w);
    (w.clone(), Store::new(Box::new(w)))
}

fn random(rng: &mut ChaCha20Rng, n: usize) -> Vec<F> {
    (0..n).map(|_| F::random(&mut *rng)).collect()
}

fn class_ref(domain: &Domain<F>, input: &[F], s: usize) -> Vec<F> {
    let mut out = vec![F::ONE; domain.n()];
    domain.coeff_to_class_into(input, s, &mut out);
    out
}

fn mod3_is_1(j: u64) -> bool {
    j % 3 == 1
}
fn mod5_is_2(j: u64) -> bool {
    j % 5 == 2
}
fn first(j: u64) -> bool {
    j == 0
}

thread_local! {
    /// The number of the last submit (and land) of the case this thread
    /// runs: what `last` refuses.
    // Already `const`; clippy asks again on targets with native thread-local storage.
    #[allow(clippy::missing_const_for_thread_local)]
    static LAST: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn last(j: u64) -> bool {
    LAST.with(|l| j == l.get())
}

/// `(name, refuse submit, refuse land)`.
const PATTERNS: [(&str, Refuse, Refuse); 8] = [
    ("none refused", never, never),
    ("every submit refused", always, never),
    ("every land refused", never, always),
    ("submit 1 mod 3, land 2 mod 5", mod3_is_1, mod5_is_2),
    ("the first submit", first, never),
    ("the first land", never, first),
    ("the last submit", last, never),
    ("the last land", never, last),
];

/// A class's one-block columns as one list: every entry the resident
/// class transform, whatever the device refuses; one transform in flight;
/// the next one read and the one before written while it flies. Lists of
/// 0 to 21, across two stores and with an entry in place.
#[test]
fn a_list_of_one_block_columns_lands_every_class_column() {
    let mut rng = ChaCha20Rng::from_seed([41; 32]);
    for k in (3..=12).chain([14]) {
        let domain = Domain::<F>::new(5, k);
        let n = domain.n();
        let inputs: Vec<Vec<F>> = (0..21).map(|_| random(&mut rng, n)).collect();
        let mut scratch = vec![F::ZERO; 2 * n];
        for len in [0usize, 1, 2, 3, 5, 21] {
            for in_place in [false, true] {
                for (name, rs, rl) in PATTERNS {
                    let s = (len + k as usize) % domain.extended_classes();
                    let (wa, a) = watched(Watched::default());
                    let (wb, b) = watched(Watched::default());
                    let srcs: Vec<ColId> = inputs[..len]
                        .iter()
                        .map(|v| a.create_from(v).unwrap())
                        .collect();
                    let dsts: Vec<(&Store<F>, ColId)> = (0..len)
                        .map(|j| {
                            if in_place && j == 0 {
                                (&a, srcs[0])
                            } else {
                                (&b, b.create(n).unwrap())
                            }
                        })
                        .collect();
                    let pairs: Vec<_> = (0..len).map(|j| ((&a, srcs[j]), dsts[j])).collect();
                    LAST.with(|l| l.set(len.saturating_sub(1) as u64));
                    begin(rs, rl);
                    domain
                        .coeff_to_class_cols_across(&pairs, s, k, &mut scratch)
                        .unwrap();
                    let seen = end();
                    for (j, &(st, col)) in dsts.iter().enumerate() {
                        assert_eq!(
                            st.to_vec(col).unwrap(),
                            class_ref(&domain, &inputs[j], s),
                            "k={k} list of {len} (in place {in_place}), {name}: entry {j}"
                        );
                    }
                    let what =
                        format!("k={k} list of {len} (in place {in_place}), {name}: {seen:?}");
                    if len >= 2 {
                        assert_eq!(
                            (seen.sync, seen.submits),
                            (0, len as u64),
                            "{what}: every entry offered to the flight"
                        );
                        assert_eq!(
                            seen.prepares,
                            len as u64 - 1,
                            "{what}: the next twist prepared before each land"
                        );
                        if name.starts_with("the last") {
                            assert_eq!(
                                seen.submits_refused + seen.lands_refused,
                                1,
                                "{what}: the last one alone refused"
                            );
                        }
                        if seen.submits_refused == 0 && seen.lands_refused == 0 {
                            let flying = |w: &Watched| {
                                (
                                    w.reads_flying.load(Ordering::Relaxed),
                                    w.writes_flying.load(Ordering::Relaxed),
                                )
                            };
                            let (ra, wa_) = flying(&wa);
                            let (rb, wb_) = flying(&wb);
                            assert!(ra + rb >= len as u64 - 1 && wa_ + wb_ >= len as u64 - 1, "{what}: the next column read and the last written while one flies ({} reads, {} writes)", ra + rb, wa_ + wb_);
                        }
                    } else {
                        assert_eq!(
                            (seen.sync, seen.submits),
                            (len as u64, 0),
                            "{what}: a list of one is one call"
                        );
                    }
                }
            }
        }
    }
}

/// The four-step's block pass on the flight, at 2 to 16 blocks: the
/// class transform (natural and in strips) and the in-place inverse with
/// its `1/n` against the resident twins, whatever the device refuses.
#[test]
fn the_block_pass_flies_its_blocks_and_lands_the_resident_transform() {
    let mut rng = ChaCha20Rng::from_seed([43; 32]);
    for k in 8..=14u32 {
        let domain = Domain::<F>::new(5, k);
        let n = domain.n();
        let input = random(&mut rng, n);
        let want_l2c = domain.lagrange_to_coeff(input.clone());
        for log_nb in [1u32, 2, 3, 4] {
            let log_block = k - log_nb;
            if !four_step_fits(k, log_block) {
                continue;
            }
            let nb = 1u64 << log_nb;
            let mut scratch = vec![F::ZERO; 2 << log_block];
            LAST.with(|l| l.set(nb - 1));
            for (name, rs, rl) in [
                PATTERNS[0],
                PATTERNS[1],
                PATTERNS[3],
                PATTERNS[5],
                PATTERNS[6],
                PATTERNS[7],
            ] {
                let what = format!("k={k} N_b={nb}, {name}");
                let st = Store::<F>::new(Box::new(MemBlob::new()));
                let s = k as usize % domain.extended_classes();
                let want = class_ref(&domain, &input, s);
                let src = st.create_from(&input).unwrap();

                begin(rs, rl);
                let dst = st.create(n).unwrap();
                domain
                    .coeff_to_class_col_across((&st, src), s, (&st, dst), log_block, &mut scratch)
                    .unwrap();
                let seen = end();
                assert_eq!(st.to_vec(dst).unwrap(), want, "{what}: class transform");
                assert_eq!(
                    (seen.sync, seen.submits, seen.prepares),
                    (0, nb, nb - 1),
                    "{what}: every block offered to the flight: {seen:?}"
                );
                if name.starts_with("the last") {
                    assert_eq!(
                        seen.submits_refused + seen.lands_refused,
                        1,
                        "{what}: the last block alone refused: {seen:?}"
                    );
                }
                st.release(dst);

                begin(rs, rl);
                let laid = st.create(n).unwrap();
                domain
                    .coeff_to_class_col_strips((&st, src), s, (&st, laid), log_block, &mut scratch)
                    .unwrap();
                end();
                let got = st.to_vec(laid).unwrap();
                for (t, w) in want.iter().enumerate() {
                    assert_eq!(
                        got[strip_row(k, log_block, t)],
                        *w,
                        "{what}: strips, row {t}"
                    );
                }
                st.release(laid);

                // In tiles: the same blocks on the flight, their outputs
                // written one, two and three at a time — a tile of `N_b`
                // rows, of two blocks (the strips' rows), of the column.
                for (log_tile, group) in [
                    (log_nb, 1usize),
                    (log_nb, 2),
                    (log_block + 1, 2),
                    (k, 3),
                    (k - 1, 1),
                ] {
                    let mut wide = vec![F::ZERO; (group + 1) << log_block];
                    begin(rs, rl);
                    let (spare, laid) = (st.create(n).unwrap(), st.create(n).unwrap());
                    let layout = domain
                        .coeff_to_class_col_tiles(
                            (&st, src),
                            s,
                            spare,
                            (&st, laid),
                            log_block,
                            log_tile,
                            group,
                            &mut wide,
                        )
                        .unwrap();
                    let seen = end();
                    assert_eq!(
                        layout,
                        ColLayout::Tiles {
                            log_block,
                            log_tile
                        },
                        "{what}"
                    );
                    let got = st.to_vec(laid).unwrap();
                    for (t, w) in want.iter().enumerate() {
                        assert_eq!(
                            got[tile_row(k, log_block, log_tile, t)],
                            *w,
                            "{what}: tiles of 2^{log_tile}, {group} at a time, row {t}"
                        );
                    }
                    assert_eq!((seen.sync, seen.submits, seen.prepares), (0, nb, nb - 1), "{what}: tiles of 2^{log_tile}, {group} at a time: every block offered to the flight: {seen:?}");
                    st.release(spare);
                    st.release(laid);
                    if name == "none refused" {
                        // The overlap the grouped flight is for, on a store
                        // that logs it: every block after the first is read
                        // while the one before it flies, and every group of
                        // outputs but the last is written while the next
                        // block flies — the last with nothing left to fly.
                        let (watch, logged) = watched(Watched::default());
                        let from = logged.create_from(&input).unwrap();
                        let (spare, laid) = (logged.create(n).unwrap(), logged.create(n).unwrap());
                        begin(rs, rl);
                        domain
                            .coeff_to_class_col_tiles(
                                (&logged, from),
                                s,
                                spare,
                                (&logged, laid),
                                log_block,
                                log_tile,
                                group,
                                &mut wide,
                            )
                            .unwrap();
                        end();
                        assert_eq!(logged.to_vec(laid).unwrap(), got, "{what}: tiles of 2^{log_tile}, {group} at a time, on a store that logs");
                        let (reads, writes) = (
                            watch.reads_flying.load(Ordering::Relaxed),
                            watch.writes_flying.load(Ordering::Relaxed),
                        );
                        let groups = nb.div_ceil(group as u64);
                        assert!(reads >= nb - 1, "{what}: tiles of 2^{log_tile}, {group} at a time: {reads} reads with a block in flight");
                        assert!(writes >= groups - 1 && (writes == 0) == (groups == 1), "{what}: tiles of 2^{log_tile}, {group} at a time: {writes} writes with a block in flight, {groups} groups");
                    }
                }

                begin(rs, rl);
                let col = st.create_from(&input).unwrap();
                domain
                    .lagrange_to_coeff_col(&st, col, log_block, &mut scratch)
                    .unwrap();
                end();
                assert_eq!(
                    st.to_vec(col).unwrap(),
                    want_l2c,
                    "{what}: in place, with its 1/n"
                );
            }
        }
    }
}

/// A store that fails between the halves: the call returns the error, and
/// the transform in flight is brought back from the device on the way out.
#[test]
fn a_store_error_between_the_halves_lands_the_transform_in_flight() {
    let mut rng = ChaCha20Rng::from_seed([47; 32]);
    let k = 10;
    let domain = Domain::<F>::new(5, k);
    let n = domain.n();
    let mut scratch = vec![F::ZERO; 2 * n];
    for at in 0..5u64 {
        for fail_read in [true, false] {
            let (_, a) = watched(Watched {
                fail_read: fail_read.then_some(at),
                ..Default::default()
            });
            let (_, b) = watched(Watched {
                fail_write: (!fail_read).then_some(at),
                ..Default::default()
            });
            let pairs: Vec<_> = (0..5)
                .map(|_| {
                    (
                        (&a, a.create_from(&random(&mut rng, n)).unwrap()),
                        (&b, b.create(n).unwrap()),
                    )
                })
                .collect();
            begin(never, never);
            let r = domain.coeff_to_class_cols_across(&pairs, 1, k, &mut scratch);
            let seen = end();
            assert!(
                r.is_err(),
                "{} {at} refused: the list must fail",
                if fail_read { "read" } else { "write" }
            );
            assert_eq!(seen.submits >= 1, !(fail_read && at == 0), "the first read refused submits nothing, any later refusal follows a submit: {seen:?}");
        }
    }
    // The block pass: a write of the spare's runs refused mid-pass.
    let log_block = k - 2;
    let mut scratch = vec![F::ZERO; 2 << log_block];
    for at in 2..8u64 {
        let (_, st) = watched(Watched {
            fail_write: Some(at),
            ..Default::default()
        });
        let src = st.create_from(&random(&mut rng, n)).unwrap();
        let dst = st.create(n).unwrap();
        begin(never, never);
        let r =
            domain.coeff_to_class_col_across((&st, src), 0, (&st, dst), log_block, &mut scratch);
        end();
        assert!(r.is_err(), "write {at} refused: the transform must fail");
    }
    // The block pass that writes tiles, two outputs at a time: a refused
    // write — of pass 1's strips, of a group's pieces — and a refused read
    // of a block's runs, each with a transform in flight or about to be.
    let mut wide = vec![F::ZERO; 3 << log_block];
    for at in 0..12u64 {
        for fail_read in [true, false] {
            let (_, st) = watched(Watched {
                fail_read: fail_read.then_some(at),
                fail_write: (!fail_read).then_some(at + 1),
                ..Default::default()
            });
            let src = st.create_from(&random(&mut rng, n)).unwrap();
            let (spare, dst) = (st.create(n).unwrap(), st.create(n).unwrap());
            begin(never, never);
            let r = domain.coeff_to_class_col_tiles(
                (&st, src),
                0,
                spare,
                (&st, dst),
                log_block,
                4,
                2,
                &mut wide,
            );
            end();
            assert!(
                r.is_err(),
                "{} {at} refused: the transform in tiles must fail",
                if fail_read { "read" } else { "write" }
            );
        }
    }
}

thread_local! {
    /// The ordinal `at` refuses, of the case this thread runs.
    // Already `const`; clippy asks again on targets with native thread-local storage.
    #[allow(clippy::missing_const_for_thread_local)]
    static AT: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn at(j: u64) -> bool {
    AT.with(|a| j == a.get())
}

/// How a list of `len` is cut for a device whose request carries `cap`:
/// `ceil(len / cap)` batches whose sizes differ by one at most, the larger
/// first (the rule under test, written again from its statement).
fn cut(len: usize, cap: usize) -> Vec<usize> {
    if len == 0 {
        return Vec::new();
    }
    let batches = len.div_ceil(cap);
    (0..batches)
        .map(|b| len / batches + usize::from(b < len % batches))
        .collect()
}

/// A list where the device's request carries several transforms: every
/// entry is the resident class transform and is written exactly once,
/// after its batch came back — with nothing refused, the batches are the
/// balanced cut and a batch of one is a request of its own; a refused
/// open, put or run sends that batch's transforms through the
/// single-transform flight from their sources; a refused take sends that
/// transform and the rest of its batch there, the ones before it staying
/// as the batch wrote them. Lists of 0 to 22, capacities 2 to "any",
/// across two stores and with an entry in place.
#[test]
fn a_list_in_batches_lands_every_class_column() {
    let mut rng = ChaCha20Rng::from_seed([53; 32]);
    let blob_writes = |w: &Watched| w.writes.load(Ordering::Relaxed);
    for k in [3u32, 6, 9, 11] {
        let domain = Domain::<F>::new(5, k);
        let n = domain.n();
        let inputs: Vec<Vec<F>> = (0..22).map(|_| random(&mut rng, n)).collect();
        let mut scratch = vec![F::ZERO; 2 * n];
        for len in [0usize, 1, 2, 3, 5, 21, 22] {
            for in_place in [false, true] {
                let s = (len + k as usize) % domain.extended_classes();
                // One run of the list under `batches` and the single
                // flight's patterns: what the device saw, the writes made
                // to either store, and the check of every column.
                let mut run = |batches: Batches, rs: Refuse, rl: Refuse, what: &str| {
                    let (wa, a) = watched(Watched::default());
                    let (wb, b) = watched(Watched::default());
                    let srcs: Vec<ColId> = inputs[..len]
                        .iter()
                        .map(|v| a.create_from(v).unwrap())
                        .collect();
                    let created = blob_writes(&wa);
                    let dsts: Vec<(&Store<F>, ColId)> = (0..len)
                        .map(|j| {
                            if in_place && j == 0 {
                                (&a, srcs[0])
                            } else {
                                (&b, b.create(n).unwrap())
                            }
                        })
                        .collect();
                    let pairs: Vec<_> = (0..len).map(|j| ((&a, srcs[j]), dsts[j])).collect();
                    LAST.with(|l| l.set(len.saturating_sub(1) as u64));
                    begin_batched(batches, rs, rl);
                    domain
                        .coeff_to_class_cols_across(&pairs, s, k, &mut scratch)
                        .unwrap();
                    let seen = end();
                    for (j, &(st, col)) in dsts.iter().enumerate() {
                        assert_eq!(
                            st.to_vec(col).unwrap(),
                            class_ref(&domain, &inputs[j], s),
                            "{what}: entry {j}: {seen:?}"
                        );
                    }
                    assert_eq!(
                        wa.writes_unlanded.load(Ordering::Relaxed)
                            + wb.writes_unlanded.load(Ordering::Relaxed),
                        0,
                        "{what}: a column written before its batch came back: {seen:?}"
                    );
                    (seen, blob_writes(&wa) - created + blob_writes(&wb))
                };
                // Without batches: the writes a list makes, one a column.
                let (_, writes) = run(Batches::NONE, never, never, "no batches");
                for cap in [2usize, 3, 7, 21, usize::MAX] {
                    let sizes = cut(len, cap);
                    let batched: Vec<usize> = sizes.iter().copied().filter(|&z| z >= 2).collect();
                    let ones = sizes.iter().filter(|&&z| z == 1).count() as u64;
                    let cols: u64 = batched.iter().sum::<usize>() as u64;
                    let what = |case: &str| {
                        format!("k={k} list of {len} (in place {in_place}), capacity {cap}, {case}")
                    };

                    // Nothing refused: the balanced cut, a batch of one on
                    // the single flight.
                    let w = what("nothing refused");
                    let (seen, wr) = run(Batches::of(cap), never, never, &w);
                    if len >= 2 {
                        assert_eq!(seen.batch_sizes, batched, "{w}: the batches: {seen:?}");
                        assert_eq!(
                            (seen.opens, seen.puts, seen.runs, seen.takes),
                            (batched.len() as u64, cols, batched.len() as u64, cols),
                            "{w}: {seen:?}"
                        );
                        assert_eq!(
                            (seen.sync, seen.submits),
                            (0, ones),
                            "{w}: only a batch of one is a request of its own: {seen:?}"
                        );
                    } else {
                        assert_eq!(
                            (seen.opens, seen.sync, seen.submits),
                            (0, len as u64, 0),
                            "{w}: a list of one is one call: {seen:?}"
                        );
                    }
                    assert_eq!(wr, writes, "{w}: each column written once");
                    if len < 2 {
                        continue;
                    }

                    // Every open refused: every transform on the single flight.
                    let w = what("every open refused");
                    let (seen, wr) = run(
                        Batches {
                            refuse_open: always,
                            ..Batches::of(cap)
                        },
                        never,
                        never,
                        &w,
                    );
                    assert_eq!(
                        (seen.opens, seen.opens_refused, seen.puts, seen.batch_cols),
                        (batched.len() as u64, batched.len() as u64, 0, 0),
                        "{w}: {seen:?}"
                    );
                    assert_eq!(
                        seen.submits, len as u64,
                        "{w}: every entry offered to the single flight: {seen:?}"
                    );
                    assert_eq!(wr, writes, "{w}: each column written once");

                    // One open, one put, one run or one take refused — the
                    // first, one inside and the last of each — with the
                    // single flight taking everything and refusing by pattern.
                    let nb = batched.len() as u64;
                    for (rs, rl, flight) in [
                        (
                            never as Refuse,
                            never as Refuse,
                            "the single flight takes all",
                        ),
                        (mod3_is_1, mod5_is_2, "the single flight refuses by pattern"),
                    ] {
                        for (stage, total) in
                            [("open", nb), ("put", cols), ("run", nb), ("take", cols)]
                        {
                            let mut ats = vec![0, total / 2, total.saturating_sub(1)];
                            ats.dedup();
                            for a in ats {
                                AT.with(|x| x.set(a));
                                let b = match stage {
                                    "open" => Batches {
                                        refuse_open: at,
                                        ..Batches::of(cap)
                                    },
                                    "put" => Batches {
                                        refuse_put: at,
                                        ..Batches::of(cap)
                                    },
                                    "run" => Batches {
                                        refuse_run: at,
                                        ..Batches::of(cap)
                                    },
                                    _ => Batches {
                                        refuse_take: at,
                                        ..Batches::of(cap)
                                    },
                                };
                                let w = what(&format!("{stage} {a} of {total} refused, {flight}"));
                                let (seen, wr) = run(b, rs, rl, &w);
                                assert_eq!(
                                    seen.opens_refused
                                        + seen.puts_refused
                                        + seen.runs_refused
                                        + seen.takes_refused,
                                    1,
                                    "{w}: one refusal: {seen:?}"
                                );
                                assert_eq!(
                                    wr, writes,
                                    "{w}: each column written once, whoever computed it"
                                );
                                // The batch the refusal fell in gave the single
                                // flight its transforms: all of them, or — at
                                // a take — the one refused and those after it.
                                let hit = match stage {
                                    "open" | "run" => batched[a as usize] as u64,
                                    _ => {
                                        let (mut before, mut left) = (0u64, 0u64);
                                        for &z in &batched {
                                            if a < before + z as u64 {
                                                left = if stage == "put" {
                                                    z as u64
                                                } else {
                                                    before + z as u64 - a
                                                };
                                                break;
                                            }
                                            before += z as u64;
                                        }
                                        left
                                    }
                                };
                                assert_eq!(seen.submits, ones + hit, "{w}: the single flight is offered the refused batch's {hit} and the batches of one: {seen:?}");
                            }
                        }
                    }
                }
            }
        }
    }
}

/// A store that fails inside a batch — a read between the puts, a write
/// between the takes: the call returns the error and the batch is closed
/// on the way out (the stand-in's `end` holds every opened batch to one
/// close).
#[test]
fn a_store_error_inside_a_batch_closes_it() {
    let mut rng = ChaCha20Rng::from_seed([59; 32]);
    let k = 9;
    let domain = Domain::<F>::new(5, k);
    let n = domain.n();
    let mut scratch = vec![F::ZERO; 2 * n];
    for cap in [2usize, 5, 7] {
        for fail_at in 0..7u64 {
            for fail_read in [true, false] {
                let (_, a) = watched(Watched::default());
                let srcs: Vec<ColId> = (0..7)
                    .map(|_| a.create_from(&random(&mut rng, n)).unwrap())
                    .collect();
                // The sources are in place; the failing store is the
                // destinations' (writes) or a second copy of the sources (reads).
                let (_, r) = watched(Watched {
                    fail_read: fail_read.then_some(fail_at),
                    ..Default::default()
                });
                let (_, b) = watched(Watched {
                    fail_write: (!fail_read).then_some(fail_at),
                    ..Default::default()
                });
                let from: Vec<ColId> = if fail_read {
                    srcs.iter()
                        .map(|&c| r.create_from(&a.to_vec(c).unwrap()).unwrap())
                        .collect()
                } else {
                    Vec::new()
                };
                let pairs: Vec<_> = (0..7)
                    .map(|j| {
                        (
                            if fail_read {
                                (&r, from[j])
                            } else {
                                (&a, srcs[j])
                            },
                            (&b, b.create(n).unwrap()),
                        )
                    })
                    .collect();
                begin_batched(Batches::of(cap), never, never);
                let got = domain.coeff_to_class_cols_across(&pairs, 2, k, &mut scratch);
                let seen = end();
                assert!(
                    got.is_err(),
                    "capacity {cap}, {} {fail_at} refused: the list must fail: {seen:?}",
                    if fail_read { "read" } else { "write" }
                );
                assert!(
                    seen.opens >= 1,
                    "capacity {cap}: the failure is inside or after a batch: {seen:?}"
                );
            }
        }
    }
}
