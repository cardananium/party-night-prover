//! The lists' floor (`device::set_list_floor`): a host whose device is not
//! worth a request for ONE transform of a size, but is for a request that
//! carries several, sends a class's list there in batches and nothing else
//! of that size. A binary of its own: the hook's floor is the process's,
//! and here it is above the sizes under test (`flight_standin::hook_from`),
//! so a transform offered to the device on its own — the hook in one call,
//! or the single flight's submit — is a failure the stand-in counts.
//!
//! Held, against the resident transform of every column: at a size from
//! the lists' floor up and below the hook's, a list goes in the balanced
//! batches and what they leave — a batch of one, a batch refused at its
//! open, at a put or at its run, the outputs after a refused take — is
//! made on the CPU, each column written once and none before its batch
//! came back; a device whose request carries one transform leaves the list
//! where it was (one pool transform each); below the lists' floor nothing
//! goes anywhere; at the hook's sizes the list is the device's as before,
//! a batch of one on the single flight.

use pnp_flight_standin as flight_standin;

use std::cell::Cell;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use ff::Field;
use flight_standin::{always, begin_batched, end, never, Batches, Seen};
use midnight_curves::Fq as F;
use pnp_domain::Domain;
use pnp_store::{Blob, ColId, MemBlob, Store};
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};

/// The hook's floor of this binary, and the lists' floor under it.
const HOOK_FROM: u32 = 10;
const LISTS_FROM: u32 = 5;

fn start(batches: Batches) {
    flight_standin::hook_from(HOOK_FROM);
    pnp_domain::device::set_list_floor(LISTS_FROM);
    begin_batched(batches, never, never);
}

/// A memory blob that counts its writes, and the ones made while a batch
/// of this thread's is open and has not come back; fails the write
/// numbered `fail_write` when asked.
#[derive(Default)]
struct Watched {
    inner: MemBlob,
    writes: AtomicU64,
    writes_unlanded: AtomicU64,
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
        self.inner.read_at(off, into)
    }
    fn write_at(&self, off: u64, from: &[u8]) -> io::Result<()> {
        let i = self.writes.fetch_add(1, Ordering::Relaxed);
        if flight_standin::batch_unlanded() {
            self.writes_unlanded.fetch_add(1, Ordering::Relaxed);
        }
        if self.fail_write == Some(i) {
            return Err(io::Error::other("the watched store's write fails"));
        }
        self.inner.write_at(off, from)
    }
    fn flush(&self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn watched(w: Watched) -> (Arc<Watched>, Store<F>) {
    let w = Arc::new(w);
    (w.clone(), Store::new(Box::new(w)))
}

fn random(rng: &mut ChaCha20Rng, n: usize) -> Vec<F> {
    (0..n).map(|_| F::random(&mut *rng)).collect()
}

/// Class `s` of `input` by the resident transform.
fn class_ref(domain: &Domain<F>, input: &[F], s: usize) -> Vec<F> {
    let mut out = vec![F::ZERO; domain.n()];
    domain.coeff_to_class_into(input, s, &mut out);
    out
}

thread_local! {
    // Already `const`; clippy asks again on targets with native thread-local storage.
    #[allow(clippy::missing_const_for_thread_local)]
    static AT: Cell<u64> = const { Cell::new(0) };
}
fn at(j: u64) -> bool {
    AT.with(|x| x.get()) == j
}

/// `batch_sizes` of the library, restated: `ceil(len / cap)` batches whose
/// sizes differ by one at most, the larger first.
fn cut(len: usize, cap: usize) -> Vec<usize> {
    if len == 0 {
        return Vec::new();
    }
    let batches = len.div_ceil(cap);
    (0..batches)
        .map(|b| len / batches + usize::from(b < len % batches))
        .collect()
}

/// One list of `len` columns of `2^k` elements into class `s` under
/// `batches`: what the device saw and the writes made, every column held
/// to the resident transform.
fn run(
    domain: &Domain<F>,
    k: u32,
    inputs: &[Vec<F>],
    len: usize,
    in_place: bool,
    batches: Batches,
    what: &str,
) -> (Seen, u64) {
    let n = domain.n();
    let s = (len + k as usize) % domain.extended_classes();
    let mut scratch = vec![F::ZERO; 2 * n];
    let (wa, a) = watched(Watched::default());
    let (wb, b) = watched(Watched::default());
    let srcs: Vec<ColId> = inputs[..len]
        .iter()
        .map(|v| a.create_from(v).unwrap())
        .collect();
    let created = wa.writes.load(Ordering::Relaxed);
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
    start(batches);
    domain
        .coeff_to_class_cols_across(&pairs, s, k, &mut scratch)
        .unwrap();
    let seen = end();
    for (j, &(st, col)) in dsts.iter().enumerate() {
        assert_eq!(
            st.to_vec(col).unwrap(),
            class_ref(domain, &inputs[j], s),
            "{what}: entry {j}: {seen:?}"
        );
    }
    assert_eq!(
        wa.writes_unlanded.load(Ordering::Relaxed) + wb.writes_unlanded.load(Ordering::Relaxed),
        0,
        "{what}: a column written before its batch came back: {seen:?}"
    );
    (
        seen,
        wa.writes.load(Ordering::Relaxed) - created + wb.writes.load(Ordering::Relaxed),
    )
}

/// Nothing of the list was offered to the device on its own.
fn no_singles(seen: &Seen, what: &str) {
    assert_eq!(
        (seen.sync, seen.submits, seen.prepares),
        (0, 0, 0),
        "{what}: a transform below the hook's floor was offered to the device on its own: {seen:?}"
    );
}

#[test]
fn a_list_below_the_hooks_floor_goes_in_batches_and_nothing_else_does() {
    let mut rng = ChaCha20Rng::from_seed([71; 32]);
    for k in [LISTS_FROM, 7, HOOK_FROM - 1] {
        let domain = Domain::<F>::new(5, k);
        let inputs: Vec<Vec<F>> = (0..22).map(|_| random(&mut rng, domain.n())).collect();
        for len in [0usize, 1, 2, 3, 5, 21, 22] {
            for in_place in [false, true] {
                // The device's request carries one transform: the list is
                // the pool's, one transform each, as without a lists' floor.
                let w = format!("k={k} list of {len} (in place {in_place}), no batches");
                let (seen, writes) = run(&domain, k, &inputs, len, in_place, Batches::NONE, &w);
                no_singles(&seen, &w);
                assert_eq!((seen.opens, seen.batch_cols), (0, 0), "{w}: {seen:?}");
                for cap in [2usize, 3, 7, 21, usize::MAX] {
                    let sizes = cut(len, cap);
                    let batched: Vec<usize> = sizes.iter().copied().filter(|&z| z >= 2).collect();
                    let cols: u64 = batched.iter().sum::<usize>() as u64;
                    let nb = batched.len() as u64;
                    let what = |case: &str| {
                        format!("k={k} list of {len} (in place {in_place}), capacity {cap}, {case}")
                    };

                    // Nothing refused: the balanced cut; a batch of one is
                    // the CPU's here, not a request of its own.
                    let w = what("nothing refused");
                    let (seen, wr) = run(&domain, k, &inputs, len, in_place, Batches::of(cap), &w);
                    no_singles(&seen, &w);
                    assert_eq!(seen.batch_sizes, batched, "{w}: the batches: {seen:?}");
                    assert_eq!(
                        (seen.opens, seen.puts, seen.runs, seen.takes),
                        (nb, cols, nb, cols),
                        "{w}: {seen:?}"
                    );
                    assert_eq!(wr, writes, "{w}: each column written once");
                    if len < 2 {
                        continue;
                    }

                    // Every open refused: every transform on the CPU.
                    let w = what("every open refused");
                    let (seen, wr) = run(
                        &domain,
                        k,
                        &inputs,
                        len,
                        in_place,
                        Batches {
                            refuse_open: always,
                            ..Batches::of(cap)
                        },
                        &w,
                    );
                    no_singles(&seen, &w);
                    assert_eq!(
                        (seen.opens, seen.opens_refused, seen.puts, seen.batch_cols),
                        (nb, nb, 0, 0),
                        "{w}: {seen:?}"
                    );
                    assert_eq!(wr, writes, "{w}: each column written once");

                    // One open, one put, one run or one take refused: the
                    // first, one inside and the last of each.
                    for (stage, total) in [("open", nb), ("put", cols), ("run", nb), ("take", cols)]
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
                            let w = what(&format!("{stage} {a} of {total} refused"));
                            let (seen, wr) = run(&domain, k, &inputs, len, in_place, b, &w);
                            no_singles(&seen, &w);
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
                            // The other batches ran whole.
                            let lost: u64 = match stage {
                                "open" | "run" => batched[a as usize] as u64,
                                "put" => {
                                    let mut before = 0u64;
                                    batched
                                        .iter()
                                        .map(|&z| z as u64)
                                        .find(|&z| {
                                            before += z;
                                            a < before
                                        })
                                        .unwrap()
                                }
                                _ => 0,
                            };
                            assert_eq!(
                                seen.batch_cols,
                                cols - lost,
                                "{w}: the batches that were not refused ran: {seen:?}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn below_the_lists_floor_nothing_goes_to_the_device() {
    let mut rng = ChaCha20Rng::from_seed([72; 32]);
    for k in [2u32, LISTS_FROM - 1] {
        let domain = Domain::<F>::new(5, k);
        let inputs: Vec<Vec<F>> = (0..22).map(|_| random(&mut rng, domain.n())).collect();
        for len in [2usize, 5, 22] {
            for cap in [2usize, 7, usize::MAX] {
                let w = format!("k={k} list of {len}, capacity {cap}");
                let (seen, _) = run(&domain, k, &inputs, len, false, Batches::of(cap), &w);
                no_singles(&seen, &w);
                assert_eq!(
                    (seen.opens, seen.batch_cols),
                    (0, 0),
                    "{w}: a list below the lists' floor reached the device: {seen:?}"
                );
            }
        }
    }
}

/// A flight that says it is not enabled (a native host's switch for a
/// measurement, `Flight::enabled`) takes no list: the lists' floor asks of
/// the flight what the single transform's path asks of it.
#[test]
fn a_flight_switched_off_takes_no_list_between_the_floors() {
    let mut rng = ChaCha20Rng::from_seed([75; 32]);
    let k = LISTS_FROM + 1;
    let domain = Domain::<F>::new(5, k);
    let inputs: Vec<Vec<F>> = (0..7).map(|_| random(&mut rng, domain.n())).collect();
    let w = "k between the floors, a list of 7, capacity 3, the flight switched off";
    flight_standin::switch_off(true);
    let (seen, _) = run(&domain, k, &inputs, 7, false, Batches::of(3), w);
    flight_standin::switch_off(false);
    no_singles(&seen, w);
    assert_eq!(
        (seen.opens, seen.batch_cols),
        (0, 0),
        "{w}: a list reached a flight that is switched off: {seen:?}"
    );
    // On again, the same list goes in its batches.
    let w = "the same list, the flight on again";
    let (seen, _) = run(&domain, k, &inputs, 7, false, Batches::of(3), w);
    no_singles(&seen, w);
    assert_eq!(seen.batch_cols, 7, "{w}: {seen:?}");
}

#[test]
fn at_the_hooks_sizes_a_list_is_the_devices_as_before() {
    let mut rng = ChaCha20Rng::from_seed([73; 32]);
    let k = HOOK_FROM;
    let domain = Domain::<F>::new(5, k);
    let inputs: Vec<Vec<F>> = (0..5).map(|_| random(&mut rng, domain.n())).collect();
    // Batches of two and a batch of one: the one is a request of its own.
    let w = "k at the hook's floor, a list of 5, capacity 2";
    let (seen, _) = run(&domain, k, &inputs, 5, false, Batches::of(2), w);
    assert_eq!(seen.batch_sizes, [2, 2], "{w}: {seen:?}");
    assert_eq!(
        (seen.sync, seen.submits),
        (0, 1),
        "{w}: the batch of one on the single flight: {seen:?}"
    );
    // No batches: every transform on the single flight.
    let w = "k at the hook's floor, a list of 5, no batches";
    let (seen, _) = run(&domain, k, &inputs, 5, false, Batches::NONE, w);
    assert_eq!((seen.opens, seen.submits), (0, 5), "{w}: {seen:?}");
}

#[test]
fn a_store_error_in_what_a_batch_leaves_ends_the_list_with_nothing_open() {
    let mut rng = ChaCha20Rng::from_seed([74; 32]);
    let k = 7u32;
    let domain = Domain::<F>::new(5, k);
    let n = domain.n();
    let inputs: Vec<Vec<F>> = (0..5).map(|_| random(&mut rng, n)).collect();
    let mut scratch = vec![F::ZERO; 2 * n];
    let a = Store::<F>::new(Box::new(MemBlob::new()));
    let srcs: Vec<ColId> = inputs.iter().map(|v| a.create_from(v).unwrap()).collect();
    // The destination store's third column write fails: with every open
    // refused that is a write of the CPU's loop.
    let (_wb, b) = watched(Watched {
        fail_write: Some(2),
        ..Watched::default()
    });
    let dsts: Vec<ColId> = (0..5).map(|_| b.create(n).unwrap()).collect();
    let pairs: Vec<_> = (0..5).map(|j| ((&a, srcs[j]), (&b, dsts[j]))).collect();
    start(Batches {
        refuse_open: always,
        ..Batches::of(2)
    });
    let r = domain.coeff_to_class_cols_across(&pairs, 1, k, &mut scratch);
    let seen = end();
    assert!(r.is_err(), "the store's error must end the list: {seen:?}");
    no_singles(&seen, "a store error in the CPU's loop");
}
