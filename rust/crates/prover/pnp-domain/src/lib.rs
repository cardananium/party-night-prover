// Copyright 2025-2026 The Party Night Prover authors
// SPDX-License-Identifier: Apache-2.0
//
// Derived from midnight-proofs 0.7.2 and 0.8.2 (poly/domain.rs, EvaluationDomain)
// and from midnight-curves 0.3.1 (src/fft.rs: the bit reversal and the recursive
// radix-2 butterfly), both MIT OR Apache-2.0, used here under the Apache-2.0
// terms. Modified: over plain slices, with its own parallel schedule, twiddle
// tables and out-of-core transforms. See NOTICE.

//! The prover's evaluation domain and FFT, generic over the field.
//!
//! A transcription of `midnight_proofs::poly::EvaluationDomain` over plain
//! slices, generic over `ff::WithSmallOrderMulGroup<3>`, with its own FFT. It
//! exists for one reason beyond ownership: `midnight-curves` once needed a
//! patch to the serial cutoff in its `fft.rs`, and this crate is what makes
//! that patch unnecessary — the prover and keygen do not call the curves' FFT
//! at all.
//!
//! Every transform here is value-identical to upstream's: field arithmetic is
//! exact and a DFT is a DFT, so the parallel schedule is free. What is *not*
//! free is the constants — `extended_k`, `omega`, `t_evaluations`, the coset
//! shift — and the `Debug` form of `pinned()`, which is hashed into the
//! verifying key's transcript representative. `tests/agree.rs` holds all of
//! it to upstream on both lines.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

use std::ops::{Add, Mul, Sub};
use std::sync::OnceLock;

use ff::{BatchInvert, Field, PrimeField, WithSmallOrderMulGroup};
use rayon::prelude::*;

/// The transforms over a store column, for the paged prover: `Domain`'s `*_col`
/// methods and [`classes_to_limbs`](Domain::classes_to_limbs).
pub mod device;

pub mod blocked;
/// Host-free numerator program ABI shared by the prover and native kernels.
pub mod window;
pub use blocked::ColBlocks;

/// A relative row offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rotation(pub i32);

/// What an FFT needs of its elements. Field elements and curve points both
/// qualify, as in the curves crate's `FftGroup`.
pub trait FftElement<F>:
    Copy + Send + Sync + Add<Output = Self> + Sub<Output = Self> + Mul<F, Output = Self>
{
}
impl<F, G> FftElement<F> for G where
    G: Copy + Send + Sync + Add<Output = G> + Sub<Output = G> + Mul<F, Output = G>
{
}

fn bitreverse(mut n: usize, l: u32) -> usize {
    let mut r = 0;
    for _ in 0..l {
        r = (r << 1) | (n & 1);
        n >>= 1;
    }
    r
}

/// In-place radix-2 FFT of `a` (length `2^log_n`) by the `2^log_n`-th root of
/// unity `omega`.
///
/// Bit-reversal, then the recursive butterfly: each half in parallel through
/// `rayon::join` down to a leaf of at most [`SERIAL_CUTOFF`] elements, serial
/// below it — the shape a serial-cutoff patch to the curves once gave
/// upstream's FFT, with the leaf shrunk on a small array so that every thread
/// of the pool has leaves to take. This entry builds its tables per call; a
/// [`Domain`] keeps them.
pub fn fft<F: Field, G: FftElement<F>>(a: &mut [G], omega: F, log_n: u32) {
    let n = a.len();
    assert_eq!(n, 1 << log_n, "fft: length is not 2^log_n");
    if n == 1 {
        return;
    }
    let tw = twiddles(omega, n);
    let rev = bitrev_pairs(log_n);
    fft_with(a, log_n, &tw, &rev);
}

/// The twiddle table for an FFT of `n` points on `omega`: `omega^i` for
/// `i < n/2`, filled in parallel chunks. A `Domain` builds each of its four
/// once and reuses them (built per call, the table was 9-14 % of a 2^15..2^17
/// FFT).
pub fn twiddles<F: Field>(omega: F, n: usize) -> Vec<F> {
    let half = n / 2;
    let mut twiddles = vec![F::ONE; half];
    twiddles
        .par_chunks_mut(4096)
        .enumerate()
        .for_each(|(ci, chunk)| {
            let mut w = omega.pow_vartime([(ci * 4096) as u64]);
            for t in chunk.iter_mut() {
                *t = w;
                w *= omega;
            }
        });
    twiddles
}

/// The bit-reversal permutation of `2^log_n` as the swaps it takes: every
/// `(k, rev(k))` with `k < rev(k)`. Half the entries of the arithmetic loop,
/// none of the arithmetic (6 % of a 2^15 FFT).
pub fn bitrev_pairs(log_n: u32) -> Vec<(u32, u32)> {
    let n = 1usize << log_n;
    (0..n)
        .filter_map(|k| {
            let rk = bitreverse(k, log_n);
            (k < rk).then_some((k as u32, rk as u32))
        })
        .collect()
}

/// The FFT with its tables supplied: `tw` from [`twiddles`] on the same
/// omega and size, `rev` from [`bitrev_pairs`] on the same `log_n`. The
/// arithmetic per element is exactly [`fft`]'s, so the bytes are the same.
pub fn fft_with<F: Field, G: FftElement<F>>(a: &mut [G], log_n: u32, tw: &[F], rev: &[(u32, u32)]) {
    let n = a.len();
    assert_eq!(n, 1 << log_n, "fft: length is not 2^log_n");
    if n == 1 {
        return;
    }
    debug_assert_eq!(tw.len(), n / 2, "fft: twiddle table is for another size");
    // The root the table was built on; below four elements neither the
    // device (not offered) nor a table build (supplied) needs it.
    let omega = if n >= 4 { tw[1] } else { F::ONE };
    transform_in_core(a, log_n, omega, Tables::Cached(tw, rev), None);
}

/// CPU reference with cached tables and an optional input twist `[scale, ratio]`.
/// Bypasses the device hook, including when called by that hook's calibration.
/// Table construction is separate so CPU/device comparisons can time warm work.
pub fn fft_on_cpu<F: Field, G: FftElement<F>>(
    a: &mut [G],
    log_n: u32,
    tw: &[F],
    rev: &[(u32, u32)],
    twist: Option<[F; 2]>,
) {
    assert_eq!(a.len(), 1usize << log_n, "fft: length is not 2^log_n");
    assert_eq!(
        tw.len(),
        a.len() / 2,
        "fft: twiddle table is for another size"
    );
    in_core_on_cpu(a, log_n, Tables::Cached(tw, rev), twist);
}

/// The twiddle table of a CPU transform on `omega` and `n`, built on first
/// use and kept — so a pass whose blocks the device takes never builds
/// it. (It used to be built per call: `2^21` sequential multiplies a 2^22
/// block, ≈ 0.2 s in the browser, 114 times a k=22 proof — 24 s of a
/// stage whose transforms the device did in 23.)
struct LazyTwiddles<F> {
    omega: F,
    n: usize,
    table: Option<Vec<F>>,
}

impl<F: Field> LazyTwiddles<F> {
    fn new(omega: F, n: usize) -> Self {
        LazyTwiddles {
            omega,
            n,
            table: None,
        }
    }
    fn get(&mut self) -> &[F] {
        if self.table.is_none() {
            self.table = Some(twiddles(self.omega, self.n));
        }
        self.table.as_deref().expect("built just above")
    }
}

/// Where a CPU transform's tables come from: the domain's cache (the
/// twiddles of [`twiddles`] on the transform's omega and `n`, the swaps of
/// [`bitrev_pairs`] on its `log_n`), or a [`LazyTwiddles`] for the pass
/// with the swaps computed.
enum Tables<'a, F> {
    Cached(&'a [F], &'a [(u32, u32)]),
    Lazy(&'a mut LazyTwiddles<F>),
}

/// The in-memory transform with an input twist folded in: element `i`
/// times `c · r^i` (`twist = [c, r]`) first, then the DFT on `omega`. A
/// device transform, when the host installed one (`device`), takes both
/// — the twist is two multiplies an element the browser is slowest at,
/// and the device keeps its own twiddle table per (omega, n) — so it is
/// offered the root alone, and the CPU tables are touched only when it
/// declines: then the twist is applied here and the CPU transform follows
/// on `tables`. The same elements either way: the twist is one product
/// per element, the DFT one function of its input.
fn transform_in_core<F: Field, G: FftElement<F>>(
    a: &mut [G],
    log_n: u32,
    omega: F,
    tables: Tables<'_, F>,
    twist: Option<[F; 2]>,
) {
    if a.len() >= 4 && device::try_transform(a, log_n, &omega, twist.as_ref()) {
        return;
    }
    in_core_on_cpu(a, log_n, tables, twist);
}

/// [`transform_in_core`] when the device declined: the twist applied
/// here, then the CPU transform on `tables`.
fn in_core_on_cpu<F: Field, G: FftElement<F>>(
    a: &mut [G],
    log_n: u32,
    tables: Tables<'_, F>,
    twist: Option<[F; 2]>,
) {
    let n = a.len();
    debug_assert_eq!(n, 1 << log_n);
    if n == 1 {
        if let Some([c, _]) = twist {
            a[0] = a[0] * c;
        }
        return;
    }
    if let Some([c, r]) = twist {
        twist_in_place(a, c, r);
    }
    let tw: &[F] = match tables {
        Tables::Cached(tw, rev) => {
            for &(k, rk) in rev {
                a.swap(k as usize, rk as usize);
            }
            tw
        }
        Tables::Lazy(lazy) => {
            let shift = usize::BITS - log_n;
            for k in 0..n {
                let rk = k.reverse_bits() >> shift;
                if k < rk {
                    a.swap(k, rk);
                }
            }
            lazy.get()
        }
    };
    debug_assert_eq!(tw.len(), n / 2, "fft: twiddle table is for another size");
    let (low_levels, low) = low_twiddles(tw, log_n);
    butterfly(a, n, 1, tw, leaf_len(n), &low, low_levels);
}

/// How far below the top level a transform's factors come from the one
/// table (`n/2` entries, level `l`'s `2^(log_n - l)` apart) rather than from
/// a contiguous copy of that level's: the top 5 levels read the table at a
/// stride of at most 16 entries (512 bytes); every level below reads its own
/// copy. Measured on the transform of `2^22`: the lower levels' factors 32 KiB
/// and more apart — a page each — cost a recent laptop CPU half its time (1430
/// -> 710 ms on one thread, 262 -> 138 ms on six with every level copied; this
/// gap keeps 93 % of that for copies of 1/16 of the table).
const LOW_TWIDDLE_GAP: u32 = 5;

/// The smallest transform that takes the copies: below it the whole table
/// is a few pages.
const LOW_TWIDDLE_MIN_LOG: u32 = 14;

/// The contiguous copies of the lower levels' factors, built from the one
/// table `tw` (so the very same elements): level `l` (a sub-transform of
/// `2^l` points) at offset `2^(l-1) - 1`, its `2^(l-1)` factors
/// `tw[i << (log_n - l)]` next to each other, for `l` up to the returned
/// count; `(0, [])` where none are worth making. `2^levels - 1` entries:
/// `1/16` of the table. Built per transform, on the pool: a few milliseconds
/// at `2^22` against the hundred the stride costs.
fn low_twiddles<F: Field>(tw: &[F], log_n: u32) -> (u32, Vec<F>) {
    if log_n < LOW_TWIDDLE_MIN_LOG {
        return (0, Vec::new());
    }
    let levels = log_n - LOW_TWIDDLE_GAP;
    let mut low = vec![F::ZERO; (1usize << levels) - 1];
    for l in 1..=levels {
        let off = (1usize << (l - 1)) - 1;
        let shift = log_n - l;
        low[off..off + (1usize << (l - 1))]
            .par_chunks_mut(4096)
            .enumerate()
            .for_each(|(ci, chunk)| {
                for (j, v) in chunk.iter_mut().enumerate() {
                    *v = tw[(ci * 4096 + j) << shift];
                }
            });
    }
    (levels, low)
}

/// The twist `c · r^i` a transform's input takes from the scalings that
/// fold into it — `scale` the constant, `ratio` the step — or `None` when
/// there is nothing to apply.
fn twist_of<F: Field>(scale: Option<F>, ratio: Option<F>) -> Option<[F; 2]> {
    if scale.is_none() && ratio.is_none() {
        None
    } else {
        Some([scale.unwrap_or(F::ONE), ratio.unwrap_or(F::ONE)])
    }
}

/// A transform of [`in_flight`]: with the device, or here for the CPU (the
/// device declined it at the submit).
enum Slot<'a, G> {
    Flying(device::InFlight<'a, G>),
    Here(&'a mut [G]),
}

/// Offer `a` to the device's flight: in flight, or here.
fn launch<'a, F: Field, G>(
    a: &'a mut [G],
    log_n: u32,
    omega: &F,
    twist: Option<[F; 2]>,
) -> Slot<'a, G> {
    match device::submit(a, log_n, omega, twist.as_ref()) {
        Ok(f) => Slot::Flying(f),
        Err(a) => Slot::Here(a),
    }
}

/// `count` in-memory transforms of `2^log_n` elements one after another,
/// the device's transform of one in flight while the one before it is
/// written and the one after it read (`device::Flight`): `read(io, j, half)`
/// fills a half of `halves` (two halves of `2^log_n`) with transform `j`'s
/// input, transform `j` is on `omega` after its twist `twist(j)`, and
/// `write(io, j, half)` takes its output. A transform the device declines —
/// at the submit or as it lands — runs on the CPU ([`in_core_on_cpu`], on
/// `cached` or `lazy`) from its input, untouched in its half until then:
/// the same elements either way. The reads and writes go `r0 r1 w0 r2 w1 …`
/// instead of `r0 w0 r1 w1 …`, which every caller allows: no transform's
/// write is another's read. The next transform's twist is handed to the
/// device (`device::prepare`) before the one in flight lands. `marks`: the
/// one-block transform's pass marks, 0 before each and 2 after its write.
/// Only where `device::can_fly`.
#[allow(clippy::too_many_arguments)]
fn in_flight<F, G, E, S>(
    io: &mut S,
    mut read: impl FnMut(&mut S, usize, &mut [G]) -> Result<(), E>,
    mut write: impl FnMut(&mut S, usize, &[G]) -> Result<(), E>,
    count: usize,
    log_n: u32,
    omega: F,
    halves: &mut [G],
    cached: CachedTables<'_, F>,
    lazy: &mut LazyTwiddles<F>,
    twist: impl Fn(usize) -> Option<[F; 2]>,
    marks: bool,
) -> Result<(), E>
where
    F: Field,
    G: FftElement<F>,
{
    let n = 1usize << log_n;
    assert_eq!(
        halves.len(),
        2 * n,
        "in_flight: two halves of the transform's size"
    );
    if count == 0 {
        return Ok(());
    }
    let mut on_cpu = |a: &mut [G], tw: Option<[F; 2]>| {
        let tables = match cached {
            Some((t, rev)) => Tables::Cached(t, rev),
            None => Tables::Lazy(&mut *lazy),
        };
        in_core_on_cpu(a, log_n, tables, tw);
    };
    let (first, mut free) = halves.split_at_mut(n);
    if marks {
        device::pass_done(0);
    }
    use device::parts;
    let t = parts::start();
    read(io, 0, first)?;
    let t = parts::end(parts::FLIGHT_READ, t);
    let mut tw = twist(0);
    let mut cur = Some(launch(first, log_n, &omega, tw));
    parts::end(parts::FLIGHT_SUBMIT, t);
    for j in 0..count {
        let next = j + 1 < count;
        let tw_next = if next { twist(j + 1) } else { None };
        if next {
            let t = parts::start();
            read(io, j + 1, free)?;
            let t = parts::end(parts::FLIGHT_READ, t);
            device::prepare::<F>(n, tw_next.as_ref());
            parts::end(parts::FLIGHT_PREPARE, t);
        }
        let t = parts::start();
        let done = match cur.take().expect("one transform at a time") {
            Slot::Flying(f) => {
                let (a, ok) = f.land();
                let t = parts::end(parts::FLIGHT_LAND, t);
                if !ok {
                    on_cpu(a, tw);
                    parts::end(parts::FLIGHT_CPU, t);
                }
                a
            }
            Slot::Here(a) => {
                on_cpu(a, tw);
                parts::end(parts::FLIGHT_CPU, t);
                a
            }
        };
        if next {
            let t = parts::start();
            cur = Some(launch(free, log_n, &omega, tw_next));
            parts::end(parts::FLIGHT_SUBMIT, t);
            tw = tw_next;
        }
        let t = parts::start();
        write(io, j, done)?;
        parts::end(parts::FLIGHT_WRITE, t);
        if marks {
            device::pass_done(2);
            if next {
                device::pass_done(0);
            }
        }
        free = done;
    }
    Ok(())
}

/// [`in_flight`] with the outputs written `group` at a time:
/// `write(io, j, outputs)` takes the outputs of transforms `j, j + 1, …` —
/// `group` of them, fewer only at the end of a `count` that is not a
/// multiple — once the last of them has come back from the device, and until
/// then each stays in its half. `halves` is `group + 1` halves: one with the
/// device, the outputs held, and one for the next transform's input, so the
/// device's transform is in flight under every read and every write as in
/// [`in_flight`], which this is at a group of one. What the block pass of
/// [`fft_four_step_tiles_from`] needs where a block's rows of a tile are
/// half a unit of the store: two blocks' go out as one whole unit. The
/// reads and writes go `r0 r1 r2 w(0,1) r3 r4 w(2,3) …` at a group of two;
/// no transform's write may be another's read. Only where
/// `device::can_fly`.
#[allow(clippy::too_many_arguments)]
fn in_flight_grouped<F, G, E, S>(
    io: &mut S,
    mut read: impl FnMut(&mut S, usize, &mut [G]) -> Result<(), E>,
    mut write: impl FnMut(&mut S, usize, &[&[G]]) -> Result<(), E>,
    count: usize,
    group: usize,
    log_n: u32,
    omega: F,
    halves: &mut [G],
    lazy: &mut LazyTwiddles<F>,
    twist: impl Fn(usize) -> Option<[F; 2]>,
) -> Result<(), E>
where
    F: Field,
    G: FftElement<F>,
{
    let n = 1usize << log_n;
    assert!(
        group >= 1,
        "in_flight_grouped: a group of one output or more"
    );
    assert_eq!(
        halves.len(),
        (group + 1) * n,
        "in_flight_grouped: a half for every output of a group and one more"
    );
    if count == 0 {
        return Ok(());
    }
    let mut on_cpu =
        |a: &mut [G], tw: Option<[F; 2]>| in_core_on_cpu(a, log_n, Tables::Lazy(&mut *lazy), tw);
    let mut free: Vec<&mut [G]> = halves.chunks_mut(n).collect();
    let mut held: Vec<&mut [G]> = Vec::with_capacity(group);
    use device::parts;
    let t = parts::start();
    let first = free.pop().expect("group + 1 halves");
    read(io, 0, first)?;
    let t = parts::end(parts::FLIGHT_READ, t);
    let mut tw = twist(0);
    let mut cur = Some(launch(first, log_n, &omega, tw));
    parts::end(parts::FLIGHT_SUBMIT, t);
    for j in 0..count {
        let next = j + 1 < count;
        let tw_next = if next { twist(j + 1) } else { None };
        // One half is with the device and fewer than `group` hold outputs.
        let mut input = None;
        if next {
            let half = free.pop().expect("a half free for the next transform");
            let t = parts::start();
            read(io, j + 1, half)?;
            let t = parts::end(parts::FLIGHT_READ, t);
            device::prepare::<F>(n, tw_next.as_ref());
            parts::end(parts::FLIGHT_PREPARE, t);
            input = Some(half);
        }
        let t = parts::start();
        let done = match cur.take().expect("one transform at a time") {
            Slot::Flying(f) => {
                let (a, ok) = f.land();
                let t = parts::end(parts::FLIGHT_LAND, t);
                if !ok {
                    on_cpu(a, tw);
                    parts::end(parts::FLIGHT_CPU, t);
                }
                a
            }
            Slot::Here(a) => {
                on_cpu(a, tw);
                parts::end(parts::FLIGHT_CPU, t);
                a
            }
        };
        if let Some(half) = input {
            let t = parts::start();
            cur = Some(launch(half, log_n, &omega, tw_next));
            parts::end(parts::FLIGHT_SUBMIT, t);
            tw = tw_next;
        }
        held.push(done);
        if held.len() == group || !next {
            let t = parts::start();
            let outputs: Vec<&[G]> = held.iter().map(|h| &**h).collect();
            write(io, j + 1 - outputs.len(), &outputs)?;
            parts::end(parts::FLIGHT_WRITE, t);
            free.append(&mut held);
        }
    }
    Ok(())
}

/// How a list of `len` transforms goes to a device whose request carries
/// `cap` of them: as few requests as hold it, of sizes that differ by one
/// at most — `ceil(len / cap)` batches, the larger ones first. A list cut
/// greedily (`cap, cap, …, rest`) would leave a last request of one or two
/// to pay a request's whole fixed cost for them.
fn batch_sizes(len: usize, cap: usize) -> impl Iterator<Item = usize> {
    let batches = if len == 0 {
        0
    } else {
        len.div_ceil(cap.max(1))
    };
    let (base, larger) = match len.checked_div(batches) {
        Some(base) => (base, len % batches),
        None => (0, 0),
    };
    (0..batches).map(move |b| base + usize::from(b < larger))
}

#[cfg(test)]
mod batch_sizes_tests {
    use super::batch_sizes;

    /// Every list length against every capacity: the sizes sum to the
    /// list, none passes the capacity, they differ by one at most with the
    /// larger first, and there are no more batches than the capacity needs.
    #[test]
    fn batch_sizes_are_balanced_and_within_capacity() {
        for len in 0..64usize {
            for cap in 1..len + 3 {
                let sizes: Vec<usize> = batch_sizes(len, cap).collect();
                let what = format!("a list of {len}, capacity {cap}: {sizes:?}");
                assert_eq!(sizes.iter().sum::<usize>(), len, "{what}");
                assert_eq!(
                    sizes.len(),
                    len.div_ceil(cap),
                    "{what}: as few batches as hold the list"
                );
                if let (Some(max), Some(min)) = (sizes.iter().max(), sizes.iter().min()) {
                    assert!(*max <= cap && *min >= 1 && max - min <= 1, "{what}");
                    assert!(
                        sizes.windows(2).all(|w| w[0] >= w[1]),
                        "{what}: the larger first"
                    );
                }
            }
        }
        // The product's lists on the product's ring (19, 9 and 4 columns a
        // request at 2^13, 2^14 and 2^15).
        assert_eq!(batch_sizes(21, 19).collect::<Vec<_>>(), [11, 10]);
        assert_eq!(batch_sizes(21, 9).collect::<Vec<_>>(), [7, 7, 7]);
        assert_eq!(batch_sizes(22, 4).collect::<Vec<_>>(), [4, 4, 4, 4, 3, 3]);
        // A capacity of zero is a device without batches, as one is.
        assert_eq!(batch_sizes(3, 0).collect::<Vec<_>>(), [1, 1, 1]);
    }
}

/// [`in_flight`] for a list whose transforms share one twist, where the
/// device's request carries several of them (`device::Flight::batch_capacity`
/// of 2 or more): the list is cut into [`batch_sizes`], and a batch's
/// inputs are read one after another into the request, the request made,
/// and its outputs written one after another — one request's fixed cost for
/// the batch instead of one a transform. The same elements land in the same
/// places: each transform is the device's on the same root and twist, or —
/// when the device declines the batch at any point before its first output
/// is taken, or an output cannot be taken — [`in_flight`]'s from the
/// transform's source, which is untouched (no entry's write is another's
/// read, and an entry is written only after its batch came back).
///
/// The reads and writes of a batch go `r r … r w w … w`; nothing is read or
/// written while the request is with the device (the thread waits in it).
/// Where the capacity is below 2 — no batches on this host, the default —
/// or the list is a single transform, this is [`in_flight`] itself.
/// `marks`: 0 before a batch's first read and 2 after its last write (a
/// batch is one pass to the observer; a stage's figure a transform divides
/// by the transforms, not by the marks).
///
/// `singles`: whether a transform of this size is the device's on its own
/// (`device::can_fly`). Where it is not — a list the device takes only in
/// batches, `device::can_batch_below` — what the batches leave is not
/// offered to the device one by one: each such transform is read, made on
/// the CPU and written, as [`in_flight`] makes a declined one.
#[allow(clippy::too_many_arguments)]
fn in_flight_batched<F, G, E, S>(
    io: &mut S,
    mut read: impl FnMut(&mut S, usize, &mut [G]) -> Result<(), E>,
    mut write: impl FnMut(&mut S, usize, &[G]) -> Result<(), E>,
    count: usize,
    log_n: u32,
    omega: F,
    halves: &mut [G],
    cached: CachedTables<'_, F>,
    lazy: &mut LazyTwiddles<F>,
    twist: Option<[F; 2]>,
    marks: bool,
    singles: bool,
) -> Result<(), E>
where
    F: Field,
    G: FftElement<F>,
{
    let n = 1usize << log_n;
    assert_eq!(
        halves.len(),
        2 * n,
        "in_flight_batched: two halves of the transform's size"
    );
    let cap = if count < 2 {
        1
    } else {
        device::batch_capacity::<F, G>(n, twist.as_ref())
    };
    if cap < 2 && singles {
        return in_flight(
            io,
            read,
            write,
            count,
            log_n,
            omega,
            halves,
            cached,
            lazy,
            |_| twist,
            marks,
        );
    }
    let mut at = 0;
    for size in batch_sizes(count, cap) {
        // How many of this batch's transforms the device's request has put
        // in their places.
        let mut written = 0;
        let batch = if size < 2 {
            None
        } else {
            device::batch_open::<F, G>(size, n, log_n, &omega, twist.as_ref())
        };
        if let Some(batch) = batch {
            if marks {
                device::pass_done(0);
            }
            let half = &mut halves[..n];
            let mut made = true;
            for slot in 0..size {
                read(io, at + slot, half)?;
                if !batch.put(slot, half) {
                    made = false;
                    break;
                }
            }
            if made && batch.run() {
                while written < size && batch.take(written, half) {
                    write(io, at + written, half)?;
                    written += 1;
                }
            }
            // The device is given back before anything else is offered to it.
            drop(batch);
            if written == size && marks {
                device::pass_done(2);
            }
        }
        // A batch of one, a batch the device did not take, and what is left
        // of one whose output could not be taken: each transform on the
        // single-transform flight, from its source — or, at a size the
        // device takes only in batches, on the CPU.
        if written < size && singles {
            let from = at + written;
            in_flight(
                io,
                |io: &mut S, j, half: &mut [G]| read(io, from + j, half),
                |io: &mut S, j, half: &[G]| write(io, from + j, half),
                size - written,
                log_n,
                omega,
                halves,
                cached,
                lazy,
                |_| twist,
                marks,
            )?;
        } else if written < size {
            let half = &mut halves[..n];
            for j in at + written..at + size {
                if marks {
                    device::pass_done(0);
                }
                read(io, j, half)?;
                let tables = match cached {
                    Some((t, rev)) => Tables::Cached(t, rev),
                    None => Tables::Lazy(&mut *lazy),
                };
                in_core_on_cpu(half, log_n, tables, twist);
                write(io, j, half)?;
                if marks {
                    device::pass_done(2);
                }
            }
        }
        at += size;
    }
    Ok(())
}

/// The largest leaf: a butterfly of at most this many elements runs on one
/// thread whatever the pool.
pub const SERIAL_CUTOFF: usize = 4096;

/// The smallest leaf [`leaf_len`] goes down to.
const MIN_LEAF: usize = 512;

/// The leaf of a transform of `n` elements on the current pool: the
/// butterfly's serial cutoff and the twist's rows per task. A fixed 4 096
/// left `n / 4096` leaves — two at `2^13`, four at `2^14` — so a pool of
/// eight ran a k=13 transform on two threads. About four leaves a thread,
/// so a busy or slower core's share is taken by the others, between
/// [`MIN_LEAF`] and [`SERIAL_CUTOFF`]: from `2^14` elements a thread up the
/// leaf is 4 096 as before. Which leaf runs changes only where the work is
/// split — every butterfly is the same operation on the same elements, and
/// a twist chunk restarts its sequence at the same power — so the elements
/// are the same at any pool (`tests/leaves.rs`).
fn leaf_len(n: usize) -> usize {
    (n / (4 * rayon::current_num_threads())).clamp(MIN_LEAF, SERIAL_CUTOFF)
}

/// The recursive butterfly. A sub-transform of `2^l` points combines with
/// level `l`'s factors: from `low` (the contiguous copies of
/// [`low_twiddles`]) where `l <= low_levels`, from `twiddles` at stride
/// `twiddle_chunk` above — the same elements either way.
fn butterfly<F: Field, G: FftElement<F>>(
    a: &mut [G],
    n: usize,
    twiddle_chunk: usize,
    twiddles: &[F],
    leaf: usize,
    low: &[F],
    low_levels: u32,
) {
    if n == 2 {
        let t = a[1];
        a[1] = a[0];
        a[0] = a[0] + t;
        a[1] = a[1] - t;
        return;
    }
    let (left, right) = a.split_at_mut(n / 2);
    if n > leaf {
        rayon::join(
            || {
                butterfly(
                    left,
                    n / 2,
                    twiddle_chunk * 2,
                    twiddles,
                    leaf,
                    low,
                    low_levels,
                )
            },
            || {
                butterfly(
                    right,
                    n / 2,
                    twiddle_chunk * 2,
                    twiddles,
                    leaf,
                    low,
                    low_levels,
                )
            },
        );
    } else {
        butterfly(
            left,
            n / 2,
            twiddle_chunk * 2,
            twiddles,
            leaf,
            low,
            low_levels,
        );
        butterfly(
            right,
            n / 2,
            twiddle_chunk * 2,
            twiddles,
            leaf,
            low,
            low_levels,
        );
    }
    // Level `l`'s factor `idx`: its own copy, or the table at the stride.
    let level = n.trailing_zeros();
    let (table, stride): (&[F], usize) = if level <= low_levels {
        (&low[(1usize << (level - 1)) - 1..], 1)
    } else {
        (twiddles, twiddle_chunk)
    };
    // combine
    if n > leaf {
        // The combine of the levels the join parallelised was the one serial
        // loop left in the transform; at 2^17 it was most of the wall (1.83x
        // with it parallel). The same operation per element, in the same order
        // per element, so the result is bit-identical.
        const CHUNK: usize = 1024;
        left.par_chunks_mut(CHUNK)
            .zip(right.par_chunks_mut(CHUNK))
            .enumerate()
            .for_each(|(ci, (l, r))| {
                let base = ci * CHUNK;
                for i in 0..l.len() {
                    let idx = base + i;
                    let t = if idx == 0 {
                        r[0]
                    } else {
                        r[i] * table[idx * stride]
                    };
                    r[i] = l[i] - t;
                    l[i] = l[i] + t;
                }
            });
        return;
    }
    let t = right[0];
    right[0] = left[0] - t;
    left[0] = left[0] + t;
    for i in 1..n / 2 {
        let t = right[i] * table[i * stride];
        right[i] = left[i] - t;
        left[i] = left[i] + t;
    }
}

// ---------------------------------------------------------------------------
// Out of core
// ---------------------------------------------------------------------------

/// Where the array lives when it does not fit.
///
/// One block at a time, addressed by index. Deliberately smaller than `Blob`:
/// this crate has no business knowing about OPFS, files or the browser, and a
/// trait with two methods is one anybody can implement — `pnp-wasm` over the
/// host store, a test over a `Vec`.
pub trait Blocks<G> {
    /// What a store can fail with.
    type Error;
    /// Fill `into` with block `index`. `into.len()` is the block size and does
    /// not vary.
    fn load(&mut self, index: usize, into: &mut [G]) -> Result<(), Self::Error>;
    /// Write `from` back as block `index`.
    fn store(&mut self, index: usize, from: &[G]) -> Result<(), Self::Error>;
}

/// A `Vec` as its own block store, for tests and for hosts with room.
impl<G: Copy> Blocks<G> for Vec<G> {
    type Error = core::convert::Infallible;
    fn load(&mut self, index: usize, into: &mut [G]) -> Result<(), Self::Error> {
        let b = into.len();
        into.copy_from_slice(&self[index * b..(index + 1) * b]);
        Ok(())
    }
    fn store(&mut self, index: usize, from: &[G]) -> Result<(), Self::Error> {
        let b = from.len();
        self[index * b..(index + 1) * b].copy_from_slice(from);
        Ok(())
    }
}

/// The transform with at most two blocks resident, whatever `log_n` is.
///
/// # The decomposition
///
/// [`butterfly`] is a decimation-in-time radix-2 transform written as a
/// recursive halving: it splits into two contiguous halves, transforms each
/// **independently**, and combines them with one pairwise pass. Nothing crosses
/// between the halves until that combine, and the combine is two sequential
/// streams. So the recursion can stop at a block that fits a budget and the
/// levels above it can be passes — **the same operations on the same elements
/// in the same order**, which is the argument [`fft_with`]'s parallel combine
/// already rests on.
///
/// `tests/out_of_core_fft.rs` holds this to bit-identity against [`fft_with`]
/// at every block size from two elements to the whole array.
///
/// # What is NOT carried in
///
/// [`twiddles`] is `n/2` field elements — 512 MiB at k=25 — and
/// [`bitrev_pairs`] is up to `n/2` pairs. Carrying either would defeat the
/// bound this function exists to provide, so neither is taken: the combine at
/// depth `d` reads `tw[i * 2^d]`, which is `(omega^(2^d))^i`, one geometric
/// sequence generated with one multiply per element; and bit reversal is bit
/// arithmetic. Field arithmetic is exact, so a value reached another way is the
/// same value and the bytes do not move.
///
/// `scratch` must be two blocks long. `log_block` is the block size; passing
/// `log_n` degenerates to one in-memory transform, which is a legitimate call
/// and is tested.
pub fn fft_blocked<F, G, B>(
    store: &mut B,
    log_n: u32,
    omega: F,
    log_block: u32,
    scratch: &mut [G],
) -> Result<(), B::Error>
where
    F: Field,
    G: FftElement<F>,
    B: Blocks<G>,
{
    assert!(
        log_block <= log_n,
        "fft_blocked: block larger than the array"
    );
    let n = 1usize << log_n;
    let block = 1usize << log_block;
    assert_eq!(
        scratch.len(),
        2 * block,
        "fft_blocked: scratch must be two blocks"
    );

    bitreverse_blocked(store, log_n, log_block, scratch)?;

    // The bottom: each block transformed on its own, with the twiddle stride
    // the recursion would have reached at this depth.
    let depth = log_n - log_block;
    let chunk_at_block = 1usize << depth;
    if block > 1 {
        let tw = geometric(omega, chunk_at_block, block / 2);
        let (buf, _) = scratch.split_at_mut(block);
        for i in 0..(n / block) {
            store.load(i, buf)?;
            // `geometric` above is indexed by the SAME i * twiddle_chunk the
            // in-memory recursion uses, so `butterfly` can be called with
            // stride 1 over it.
            butterfly(buf, block, 1, &tw, leaf_len(block), &[], 0);
            store.store(i, buf)?;
        }
    }

    // The top: one pass per level, pairing block j of the left half with block
    // j of the right half. Two blocks resident, and the pass is sequential.
    for d in (0..depth).rev() {
        let m = n >> d; // sub-array size at this depth
        let chunk = 1usize << d; // twiddle stride
        let half_blocks = (m / 2) / block;
        let (left, right) = scratch.split_at_mut(block);
        // The pass reads `tw[i * chunk]` for i across the sub-array, which is
        // `(omega^chunk)^i` — ONE multiply per element, carried across blocks.
        // Recomputing it per element with `pow_vartime` is a modular
        // exponentiation where a multiply belongs, and it is 94x on the wall
        // (measured at k=20 before this line was what it is).
        let step = omega.pow_vartime([chunk as u64]);
        for s in (0..n).step_by(m) {
            let base = s / block;
            let mut w = F::ONE;
            for j in 0..half_blocks {
                store.load(base + j, left)?;
                store.load(base + half_blocks + j, right)?;
                let off = j * block;
                // The carry makes the loop look sequential, but the sequence is
                // geometric: chunk `c` starts at `step^(off + c*CHUNK)`, so each
                // chunk can restart it and run on its own thread. Same operation
                // per element in the same order per element, so the bytes do not
                // move — the argument `butterfly`'s parallel combine already
                // makes, and `twiddles` already uses to build its table.
                //
                // Worth it: the passes above the block level are most of a
                // blocked transform's wall, and they were the one part of it
                // running on one thread while `fft_with` used all of them.
                if block > COMBINE_CHUNK {
                    let base = w;
                    left.par_chunks_mut(COMBINE_CHUNK)
                        .zip(right.par_chunks_mut(COMBINE_CHUNK))
                        .enumerate()
                        .for_each(|(ci, (l, r))| {
                            let mut wc = base * step.pow_vartime([(ci * COMBINE_CHUNK) as u64]);
                            for i in 0..l.len() {
                                let t = if off + ci * COMBINE_CHUNK + i == 0 {
                                    r[i]
                                } else {
                                    r[i] * wc
                                };
                                r[i] = l[i] - t;
                                l[i] = l[i] + t;
                                wc *= step;
                            }
                        });
                    w *= step.pow_vartime([block as u64]);
                } else {
                    for i in 0..block {
                        // Index 0 of the sub-array carries twiddle one; the
                        // in-memory loop special-cases it and so must this.
                        let t = if off + i == 0 { right[i] } else { right[i] * w };
                        right[i] = left[i] - t;
                        left[i] = left[i] + t;
                        w *= step;
                    }
                }
                store.store(base + j, left)?;
                store.store(base + half_blocks + j, right)?;
            }
        }
    }
    Ok(())
}

/// Elements per thread in a blocked combine. The same 1 024 `butterfly`'s own
/// parallel combine uses, for the same reason: below it the join costs more
/// than the work.
const COMBINE_CHUNK: usize = 1024;

/// `omega^(stride * i)` for `i < len`: one multiply per element, no table.
fn geometric<F: Field>(omega: F, stride: usize, len: usize) -> Vec<F> {
    let step = omega.pow_vartime([stride as u64]);
    let mut out = Vec::with_capacity(len);
    let mut w = F::ONE;
    for _ in 0..len {
        out.push(w);
        w *= step;
    }
    out
}

/// The bit-reversal permutation, a block at a time.
///
/// # Why this is the expensive pass
///
/// Bit reversal is an all-to-all shuffle: writing `k = hi * block + lo`, the
/// destination is `rev(lo) * n_blocks + rev(hi)`, so the partner of an element
/// depends on its position **within** the block. Walked naively, a source block
/// reloads a different partner for nearly every element — measured at k=16 with
/// 64 blocks: 32 753 loads where 64 blocks were read.
///
/// So the swaps are grouped by partner block and each pair is brought in once.
/// For a permutation with two blocks resident that is the shape of an
/// out-of-core transpose, `O(n_blocks^2)` block transfers, and it is what the
/// pass costs — 4 096 for that same case, an 8x reduction.
///
/// **This is still the pass that decides whether large `k` is affordable**, and
/// `O(n_blocks^2)` grows quadratically as the block shrinks. Reducing it
/// further is a multi-pass radix permutation, not a tweak; the shape above is
/// not the end of it, and this is the open item.
fn bitreverse_blocked<F, G, B>(
    store: &mut B,
    log_n: u32,
    log_block: u32,
    scratch: &mut [G],
) -> Result<(), B::Error>
where
    F: Field,
    G: FftElement<F>,
    B: Blocks<G>,
{
    let n = 1usize << log_n;
    let block = 1usize << log_block;
    let (left, right) = scratch.split_at_mut(block);
    // The swaps this source block owns, grouped by the block they land in.
    // At most one entry per element, so this is the same order as a block and
    // does not break the residency bound.
    let mut swaps: Vec<(usize, usize)> = Vec::with_capacity(block);
    for bi in 0..(n / block) {
        swaps.clear();
        for i in 0..block {
            let k = bi * block + i;
            let rk = bitreverse(k, log_n);
            // `k < rk` is what makes the permutation a set of disjoint
            // transpositions: every pair is owned by exactly one side.
            if k < rk {
                swaps.push((i, rk));
            }
        }
        if swaps.is_empty() {
            continue;
        }
        swaps.sort_unstable_by_key(|&(_, rk)| rk);

        store.load(bi, left)?;
        let mut dirty = false;
        let mut loaded: Option<usize> = None;
        let mut right_dirty = false;
        for &(i, rk) in &swaps {
            let bj = rk / block;
            if bj == bi {
                left.swap(i, rk - bi * block);
                dirty = true;
                continue;
            }
            if loaded != Some(bj) {
                if let (Some(prev), true) = (loaded, right_dirty) {
                    store.store(prev, right)?;
                }
                store.load(bj, right)?;
                loaded = Some(bj);
                // Freshly loaded and untouched: nothing to write back yet. The
                // flag is read on the next partner change and at the end.
                right_dirty = false;
            }
            let _ = right_dirty;
            core::mem::swap(&mut left[i], &mut right[rk - bj * block]);
            dirty = true;
            right_dirty = true;
        }
        if let (Some(prev), true) = (loaded, right_dirty) {
            store.store(prev, right)?;
        }
        if dirty {
            store.store(bi, left)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Out of core, four-step
// ---------------------------------------------------------------------------

/// Rows of an array by position: what [`fft_four_step`] reads and writes.
///
/// [`Blocks`] addresses whole blocks; the four-step transform also reads and
/// writes *strips* — a run of rows at an arbitrary offset — so it asks for
/// the more general shape, which every store already has (`Store::read` and
/// `Store::write` are positional). A `Vec` is its own rows, for tests.
pub trait Rows<G> {
    /// What a store can fail with.
    type Error;
    /// Fill `into` with rows `start..start + into.len()`.
    fn read(&mut self, start: usize, into: &mut [G]) -> Result<(), Self::Error>;
    /// Write `from` as rows `start..start + from.len()`.
    fn write(&mut self, start: usize, from: &[G]) -> Result<(), Self::Error>;
    /// Fill `into` with `into.len() / run` runs of `run` rows, run `i` being
    /// rows `first + i·stride ..` of the array: the gathers of the
    /// four-step's passes — a strip's rows of every block, a block's runs,
    /// an output block's pieces. The same rows as that many [`read`](Self::read)s
    /// in order, which is what this is unless a store has a better way: a
    /// store column whose device takes reads from any thread reads the runs
    /// side by side on the pool (`blocked::ColBlocks`). `into` is a whole
    /// number of runs.
    fn read_runs(
        &mut self,
        first: usize,
        stride: usize,
        run: usize,
        into: &mut [G],
    ) -> Result<(), Self::Error> {
        debug_assert!(
            run > 0 && into.len().is_multiple_of(run),
            "read_runs: a whole number of runs"
        );
        for (i, piece) in into.chunks_mut(run).enumerate() {
            self.read(first + i * stride, piece)?;
        }
        Ok(())
    }
    /// Rows of one whole unit of the store's device (a sealed chunk): a write
    /// of a whole number of them at a multiple of them is whole units. 1
    /// where there is no unit.
    fn whole_rows(&self) -> usize {
        1
    }
    /// Every row will be written before any is read: no gap fill for rows
    /// written out of order ([`pnp_store`-like stores' `cover`]). A no-op
    /// where writes cost nothing extra out of order.
    fn cover(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
    /// Write `parts` — slices of one length, a whole number of pieces of
    /// `piece` rows — a piece of every part at a time: piece `q` of
    /// `parts[0]`, of `parts[1]`, … put one after another are rows
    /// `first + q·stride ..` of the array. What the block pass of
    /// [`fft_four_step_tiles_from`] writes: a group of blocks' rows of
    /// every tile. The same rows as one [`write`](Self::write) a `q` of the
    /// pieces put together, which is what this is unless a store has a
    /// better way: a store column whose device takes calls from any thread
    /// writes the pieces side by side on the pool (`blocked::ColBlocks`).
    fn write_pieces(
        &mut self,
        first: usize,
        stride: usize,
        piece: usize,
        parts: &[&[G]],
    ) -> Result<(), Self::Error>
    where
        G: Copy,
    {
        let len = parts.first().map_or(0, |p| p.len());
        debug_assert!(
            piece > 0 && len.is_multiple_of(piece) && parts.iter().all(|p| p.len() == len),
            "write_pieces: parts of one length, a whole number of pieces"
        );
        if let [only] = parts {
            for (q, from) in only.chunks(piece).enumerate() {
                self.write(first + q * stride, from)?;
            }
            return Ok(());
        }
        let mut stage: Vec<G> = Vec::with_capacity(parts.len() * piece);
        for q in 0..len / piece {
            stage.clear();
            for part in parts {
                stage.extend_from_slice(&part[q * piece..(q + 1) * piece]);
            }
            self.write(first + q * stride, &stage)?;
        }
        Ok(())
    }
}

impl<G: Copy> Rows<G> for Vec<G> {
    type Error = core::convert::Infallible;
    fn read(&mut self, start: usize, into: &mut [G]) -> Result<(), Self::Error> {
        into.copy_from_slice(&self[start..start + into.len()]);
        Ok(())
    }
    fn write(&mut self, start: usize, from: &[G]) -> Result<(), Self::Error> {
        self[start..start + from.len()].copy_from_slice(from);
        Ok(())
    }
}

/// The per-element scalings a transform folds into its own passes, so that
/// neither costs a pass over the array of its own: `pre` is the coset twist
/// (`a[i] *= pre^i` before the transform — `coeff_to_class_into`'s
/// `class_shift(s)`), `post` the constant every output is multiplied by
/// after it (an inverse transform's `1/n`). Field arithmetic is exact, so
/// the twisted-then-transformed element is the element whichever pass
/// applies the twist.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Scalings<F> {
    /// `a[i] *= pre^i` before the transform.
    pub pre: Option<F>,
    /// `out[j] *= post` after it.
    pub post: Option<F>,
}

impl<F> Scalings<F> {
    /// Neither.
    pub const NONE: Self = Scalings {
        pre: None,
        post: None,
    };
    /// The input twist alone.
    pub fn twist(pre: F) -> Self {
        Scalings {
            pre: Some(pre),
            post: None,
        }
    }
    /// The output scale alone.
    pub fn scale(post: F) -> Self {
        Scalings {
            pre: None,
            post: Some(post),
        }
    }
}

/// Whether [`fft_four_step`] can run `2^log_n` rows at `2^log_block` rows a
/// block: the block count `N_b = n / B` must not exceed the block
/// (`n ≤ B²`, i.e. `B ≥ √n`), because the transpose pass holds one run of
/// `B / N_b` rows from every block at once — `N_b` of them in one block of
/// scratch. A production budget is far inside this (k=25 at `B = 2^19` has
/// `N_b = 64`); a block below `√n` takes [`fft_blocked`].
pub fn four_step_fits(log_n: u32, log_block: u32) -> bool {
    log_block <= log_n && log_n <= 2 * log_block
}

/// The transform with two blocks resident and **six** column volumes of
/// I/O — three reads and three writes — whatever the block count.
///
/// # Why [`fft_blocked`] is not enough
///
/// `fft_blocked` moves `N_b + 2·log2(N_b) + 3` column volumes at
/// `N_b = n / B` blocks: its bit-reversal pass is an all-to-all shuffle that
/// costs `O(N_b²)` block transfers, and each of the `log2(N_b)` levels above
/// the block is a pass of its own. 17× at `N_b = 8`, 79× at 64; at k=25 a
/// production proof's ~320 transforms of 1 GiB were ~5 TB of scratch I/O.
///
/// # The decomposition
///
/// Cooley–Tukey with `n = N_b · B`, the block count as the first factor and
/// the block as the second. Input index `i = o + B·b` (block `b`, offset
/// `o`), output index `j = N_b·j1 + j2`, `ω` the `n`-th root:
///
/// ```text
/// A[N_b·j1 + j2] = Σ_o ω_B^{o·j1} · ω^{o·j2} · Σ_b a[o + B·b] · ω_{N_b}^{b·j2}
///                                   ω_B = ω^{N_b},  ω_{N_b} = ω^B
/// ```
///
/// (`ω^{B·b·N_b·j1} = 1` drops out.) Read inside out:
///
/// 1. **Column pass.** For each offset `o`, a size-`N_b` DFT over the block
///    index `b` — the column `a[o], a[o + B], …` of the array seen as an
///    `N_b × B` matrix — then the twiddle `ω^{o·j2}` on output `j2`. The
///    columns are gathered a strip at a time: `w = 2B / N_b` consecutive
///    offsets from every block fill the two blocks of scratch, the `w` DFTs
///    run on the rows of that strip at once (one operation per row pair,
///    rayon over the strip's columns), and the finished strip goes to the
///    spare as **one contiguous run** — strip `s` at `s·2B`, row `b` of it
///    at `b·w` within. One read of the array in runs of `w`, one write in
///    runs of `2B`. Of `pre` (the coset twist `a[i] *= pre^i`,
///    `pre^{o + B·b} = pre^{B·b} · pre^o`) only the per-block factor
///    `pre^{B·b}` is applied here, to row `b` of the strip as it arrives
///    — one multiply an element, no pass of its own. The per-offset
///    factor `pre^o` is constant down a column, so it commutes with the
///    column DFT, and the twiddle `ω^{o·j2}` is a function of the same
///    `o`: both are left to the block pass, where they are one geometric
///    sequence. (They used to be applied here, two multiplies an element
///    each with the sequence's step — 5.5 multiplies an element against
///    2.5 now at `N_b = 8`; the browser pays ~100 ns a multiply, and at
///    k=25 the column pass was 305 s of a 2 963 s proof.)
/// 2. **Block pass.** Block `j2` of the matrix — `Y[·][j2]` — is now the
///    `N_b/2` runs `spare[s·2B + j2·w ..][..w]`; gathered they are one
///    block. Its element `o` is first multiplied by
///    `post · (pre · ω^{j2})^o` — the column twist's per-offset factor,
///    the decomposition's twiddle, and the output scale, which the
///    transform's linearity lets ride on its input — one geometric
///    sequence a block, which a device transform takes with the block
///    (`device`: two table lookups an element there, two multiplies here
///    without one). Then the size-`B` DFT on `ω_B`, one in-memory
///    transform (bit reversal computed, twiddles `B/2` — the 16·B the
///    budget already carries), written back to the same runs. One read
///    and one write in runs of `w`.
/// 3. **Transpose pass.** Output `N_b·j1 + j2` is `Z[j2][j1]`; with
///    `m = B / N_b` and `j1 = m·j1a + j1b`, output block `j1a` is the `N_b`
///    runs `Z[j2][m·j1a ..][..m]`, interleaved (`out[N_b·j1b + j2]`). Each
///    run is `m` consecutive rows of one spare run, so the gather is `N_b`
///    reads of `m` into one block of scratch, the interleave fills the
///    other, and the block is written to its place in the destination.
///    Pure data movement: `post` (the `1/n`) went in with the block pass.
///    One read in runs of `m`,
///    one write of whole blocks, in order — a fresh destination column
///    extends sequentially, and the spare was filled sequentially by pass
///    1, so no store ever zero-fills a gap.
///
/// The spare is `n` rows of the *store*, not of memory: a transform costs
/// one column of scratch disk while it runs (the transpose cannot be done
/// in place a block at a time — writing output block `j1a` destroys rows
/// every later output block still needs — and the in-place alternative,
/// a tile transpose plus an interleave pass, is eight volumes). The
/// destination is read only in pass 1 and written only in pass 3, so it
/// may be the source.
///
/// Every element reached is the one the formula names; the arithmetic is
/// exact; so the output equals [`fft_with`]'s byte for byte, and
/// `tests/four_step.rs` holds it there — and to [`fft_blocked`] — at every
/// legal block size at k ∈ {4, 8, 12, 14, 16}, with and without the
/// scalings.
///
/// # What is resident
///
/// `scratch` (two blocks, `2 << log_block`), the size-`B` twiddle table of
/// the block pass (`B/2` elements, built only when the device declines a
/// block — `LazyTwiddles` — and freed before the transpose), and
/// `O(N_b)` small tables. Nothing of size `n`. I/O is on the calling
/// thread; rayon works inside a strip or a block — the rule the wasm threads
/// build needs.
///
/// `N_b = 1` (the column is one block) is the in-memory transform with the
/// scalings fused as its input twist `post · pre^i` (the device's, when
/// there is one): one read, one write, the spare untouched; the table
/// and the swaps are built per call here, and taken from the domain's
/// cache by the `*_col` transforms up to [`FFT_CACHE_MAX_LOG_N`]. Requires
/// [`four_step_fits`].
pub fn fft_four_step<F, G, E, R, X>(
    store: &mut R,
    spare: &mut X,
    log_n: u32,
    omega: F,
    log_block: u32,
    scratch: &mut [G],
    scalings: Scalings<F>,
) -> Result<(), E>
where
    F: Field,
    G: FftElement<F>,
    R: Rows<G, Error = E>,
    X: Rows<G, Error = E>,
{
    four_step_impl(
        store,
        spare,
        |d: &mut R, first, stride, run, into| d.read_runs(first, stride, run, into),
        log_n,
        omega,
        log_block,
        scratch,
        scalings,
        None,
    )
}

/// [`fft_four_step`] reading its input from `src` and leaving the result in
/// `dst`, which must already have `2^log_n` rows: pass 1 reads `src`, pass
/// 3 writes `dst`, and nothing else touches either. `src` is not written.
/// Same I/O as the in-place form — the copy is free.
#[allow(clippy::too_many_arguments)]
pub fn fft_four_step_from<F, G, E, S, D, X>(
    src: &mut S,
    dst: &mut D,
    spare: &mut X,
    log_n: u32,
    omega: F,
    log_block: u32,
    scratch: &mut [G],
    scalings: Scalings<F>,
) -> Result<(), E>
where
    F: Field,
    G: FftElement<F>,
    S: Rows<G, Error = E>,
    D: Rows<G, Error = E>,
    X: Rows<G, Error = E>,
{
    four_step_impl(
        dst,
        spare,
        |_: &mut D, first, stride, run, into| src.read_runs(first, stride, run, into),
        log_n,
        omega,
        log_block,
        scratch,
        scalings,
        None,
    )
}

/// Elements per rayon leaf of the column pass: a leaf is `COLUMN_LEAF / N_b`
/// columns of `N_b` rows — 1 MiB of field elements, whatever the shape.
const COLUMN_LEAF: usize = 1 << 15;

/// Output rows per rayon task of the transpose pass's interleave. (The
/// browser's interleave runs at 1.5 GB/s where its store copies run at 5;
/// 256 KiB tasks instead of these 16 KiB ones changed nothing — k=22 at 256
/// MiB: 22.4 / 21.7 s against 22.0 / 21.7 — so the task size is not where that
/// goes.)
const TRANSPOSE_TILE: usize = 64;

/// Up to this `log_n` the one-block transform (`N_b = 1`) runs on the
/// domain's cached tables ([`Domain::fft_cache_built`]) instead of building
/// the twiddle table per call and computing the bit-reversal swaps: the
/// per-call table measures 9-14 % of a 2^15..2^17 transform and the swaps 6 %,
/// and the paged prover at k=13..15 was 1.13-1.17× the resident one with the
/// tables among the differences. What is retained per domain: the `omega` and
/// `omega_inv` tables (`16·n` bytes each) and the swaps (`8·n` bytes at most) —
/// `40·n` against the `16·n` the budget model charges a transform for its
/// transient table (`pnp_admit::paged::TRANSFORM_BYTES_PER_ROW`, `80·B` = two
/// blocks + the twiddles), i.e. 768 KiB over the model at k=15 and 3 MiB at
/// k=17, under any reserve. Above it (k=25's one-block columns do not exist; a
/// one-block column at k=18+ is a gigabyte budget's) nothing of size `n` is
/// retained, so the paged path's memory does not grow with `n`.
pub const FFT_CACHE_MAX_LOG_N: u32 = 17;

/// The cached tables of a one-block transform, when the caller has them:
/// the twiddles of [`twiddles`] on the same omega and `n`, and the swaps
/// of [`bitrev_pairs`] on the same `log_n`.
pub(crate) type CachedTables<'a, F> = Option<(&'a [F], &'a [(u32, u32)])>;

/// [`fft_four_step`] with the one-block case on cached tables (`None`:
/// built per call, as the public entry does).
#[allow(clippy::too_many_arguments)]
pub(crate) fn fft_four_step_cached<F, G, E, R, X>(
    store: &mut R,
    spare: &mut X,
    log_n: u32,
    omega: F,
    log_block: u32,
    scratch: &mut [G],
    scalings: Scalings<F>,
    tables: CachedTables<'_, F>,
) -> Result<(), E>
where
    F: Field,
    G: FftElement<F>,
    R: Rows<G, Error = E>,
    X: Rows<G, Error = E>,
{
    four_step_impl(
        store,
        spare,
        |d: &mut R, first, stride, run, into| d.read_runs(first, stride, run, into),
        log_n,
        omega,
        log_block,
        scratch,
        scalings,
        tables,
    )
}

/// [`fft_four_step_from`] with the one-block case on cached tables.
#[allow(clippy::too_many_arguments)]
pub(crate) fn fft_four_step_from_cached<F, G, E, S, D, X>(
    src: &mut S,
    dst: &mut D,
    spare: &mut X,
    log_n: u32,
    omega: F,
    log_block: u32,
    scratch: &mut [G],
    scalings: Scalings<F>,
    tables: CachedTables<'_, F>,
) -> Result<(), E>
where
    F: Field,
    G: FftElement<F>,
    S: Rows<G, Error = E>,
    D: Rows<G, Error = E>,
    X: Rows<G, Error = E>,
{
    four_step_impl(
        dst,
        spare,
        |_: &mut D, first, stride, run, into| src.read_runs(first, stride, run, into),
        log_n,
        omega,
        log_block,
        scratch,
        scalings,
        tables,
    )
}

#[allow(clippy::too_many_arguments)]
fn four_step_impl<F, G, E, D, X>(
    dst: &mut D,
    spare: &mut X,
    // The source's runs ([`Rows::read_runs`]: first row, stride, rows a run).
    mut read_src: impl FnMut(&mut D, usize, usize, usize, &mut [G]) -> Result<(), E>,
    log_n: u32,
    omega: F,
    log_block: u32,
    scratch: &mut [G],
    scalings: Scalings<F>,
    tables: CachedTables<'_, F>,
) -> Result<(), E>
where
    F: Field,
    G: FftElement<F>,
    D: Rows<G, Error = E>,
    X: Rows<G, Error = E>,
{
    assert!(
        four_step_fits(log_n, log_block),
        "fft_four_step: block below the square root of the array"
    );
    let n = 1usize << log_n;
    let block = 1usize << log_block;
    assert_eq!(
        scratch.len(),
        2 * block,
        "fft_four_step: scratch must be two blocks"
    );
    device::pass_done(0);
    let log_nb = log_n - log_block;
    let nb = 1usize << log_nb;
    let Scalings { pre, post } = scalings;

    if nb == 1 {
        // One block: the in-memory transform, the scalings on the way in
        // and out. On cached tables it is `fft_with` — the same swaps
        // (`bitrev_pairs` lists every `(k, rev k)` with `k < rev k` in the
        // order `fft_in_core` visits them) and the same table (`twiddles`
        // on the same omega and `n`) — so the element arithmetic is the
        // same either way.
        let buf = &mut scratch[..n];
        let t = device::parts::start();
        read_src(dst, 0, n, n, buf)?;
        let t = device::parts::end(device::parts::BLOCK_READ, t);
        let twist = twist_of(post, pre);
        match tables {
            Some((tw, rev)) => {
                debug_assert_eq!(
                    tw.len(),
                    n / 2,
                    "fft_four_step: cached twiddle table is for another size"
                );
                transform_in_core(buf, log_n, omega, Tables::Cached(tw, rev), twist);
            }
            None => {
                // The table only if the device declines (`LazyTwiddles`).
                let mut lazy = LazyTwiddles::new(omega, n);
                transform_in_core(buf, log_n, omega, Tables::Lazy(&mut lazy), twist);
                drop(lazy);
            }
        }
        let t = device::parts::end(device::parts::BLOCK_TRANSFORM, t);
        let r = dst.write(0, buf);
        device::parts::end(device::parts::BLOCK_WRITE, t);
        device::pass_done(2);
        return r;
    }

    four_step_strips(
        spare,
        |first, stride, run, into| read_src(dst, first, stride, run, into),
        log_n,
        omega,
        log_block,
        scratch,
        scalings,
    )?;
    four_step_transpose(spare, dst, log_n, log_block, scratch)
}

/// Passes 1 and 2 of the four-step (`N_b ≥ 2`) from `read_src` into
/// `spare`: what the transpose reads. After them output row
/// `t = N_b·j1 + j2` of the transform is at row [`strip_row`]`(t)` of
/// `spare` — the layout [`fft_four_step_strips_from`] leaves.
#[allow(clippy::too_many_arguments)]
fn four_step_strips<F, G, E, X>(
    spare: &mut X,
    // The source's runs ([`Rows::read_runs`]: first row, stride, rows a run).
    mut read_src: impl FnMut(usize, usize, usize, &mut [G]) -> Result<(), E>,
    log_n: u32,
    omega: F,
    log_block: u32,
    scratch: &mut [G],
    scalings: Scalings<F>,
) -> Result<(), E>
where
    F: Field,
    G: FftElement<F>,
    X: Rows<G, Error = E>,
{
    let block = 1usize << log_block;
    let nb = 1usize << (log_n - log_block);
    let Scalings { pre, post } = scalings;
    let w = 2 * block / nb;
    let strips = block / w; // = N_b / 2
                            // Pass 2 writes its blocks back into the strips in place, and what
                            // follows reads them as strips: the spare stays in strip order here.
    four_step_columns(
        spare,
        &mut read_src,
        log_n,
        omega,
        log_block,
        scratch,
        pre,
        false,
    )?;

    // Pass 2: one in-memory transform per block on ω_B = ω^{N_b}; block
    // `j2` is its `N_b/2` runs in the spare, read and written in place —
    // its input twisted by `post · (pre · ω^{j2})^o` on the way (the
    // column twist's per-offset factor, the decomposition's twiddle, the
    // output scale), which the device takes with the block.
    {
        // The block table (`B/2` elements, the 16·B the budget carries) only
        // if the device declines a block, and once for the pass then.
        let mut tw_b = LazyTwiddles::new(omega.pow_vartime([nb as u64]), block);
        // ω^{j2} for `j2 < N_b`: the twiddle's ratio from one offset to the next.
        let omega_pows: Vec<F> = geometric(omega, 1, nb);
        let ratio = |j2: usize| match (pre, j2) {
            (None, 0) => None,
            (None, _) => Some(omega_pows[j2]),
            (Some(p), 0) => Some(p),
            (Some(p), _) => Some(p * omega_pows[j2]),
        };
        if device::can_fly::<F, G>(log_block) {
            // The device transforms block `j2` while `j2 − 1` is written
            // and `j2 + 1` read: their runs are disjoint, and the second
            // block of scratch is idle in this pass.
            let omega_b = tw_b.omega;
            in_flight(
                spare,
                // Block `j2`'s runs, one a strip: `N_b / 2` runs two blocks apart.
                |sp, j2, buf| sp.read_runs(j2 * w, 2 * block, w, buf),
                |sp, j2, buf| {
                    (0..strips).try_for_each(|s| {
                        sp.write(s * 2 * block + j2 * w, &buf[s * w..(s + 1) * w])
                    })
                },
                nb,
                log_block,
                omega_b,
                scratch,
                None,
                &mut tw_b,
                |j2| twist_of(post, ratio(j2)),
                false,
            )?;
        } else {
            let buf = &mut scratch[..block];
            for j2 in 0..nb {
                let t = device::parts::start();
                spare.read_runs(j2 * w, 2 * block, w, buf)?;
                let t = device::parts::end(device::parts::BLOCK_READ, t);
                transform_in_core(
                    buf,
                    log_block,
                    tw_b.omega,
                    Tables::Lazy(&mut tw_b),
                    twist_of(post, ratio(j2)),
                );
                let t = device::parts::end(device::parts::BLOCK_TRANSFORM, t);
                for s in 0..strips {
                    spare.write(s * 2 * block + j2 * w, &buf[s * w..(s + 1) * w])?;
                }
                device::parts::end(device::parts::BLOCK_WRITE, t);
            }
        }
    }
    device::pass_done(2);
    Ok(())
}

/// Pass 1 of the four-step (`N_b ≥ 2`) from `read_src` into `spare`: the
/// column DFTs, a strip of `w = 2B / N_b` offsets from every block at a
/// time, read from the source, written to the spare strip-major. Of the
/// twist only the per-block factor is applied here, `pre^{B·b}` to row `b`
/// of the strip; the rest goes in with the block pass. `scratch` is two
/// blocks.
#[allow(clippy::too_many_arguments)]
fn four_step_columns<F, G, E, X>(
    spare: &mut X,
    // The source's runs ([`Rows::read_runs`]: first row, stride, rows a run).
    read_src: &mut impl FnMut(usize, usize, usize, &mut [G]) -> Result<(), E>,
    log_n: u32,
    omega: F,
    log_block: u32,
    scratch: &mut [G],
    pre: Option<F>,
    // The spare in block order (`BLOCK_MAJOR_RUNS`): strip `s`'s run of block
    // `j` at `j·B + s·w`, so that block `j` is rows `j·B ..` whole.
    block_major: bool,
) -> Result<(), E>
where
    F: Field,
    G: FftElement<F>,
    X: Rows<G, Error = E>,
{
    let block = 1usize << log_block;
    let nb = 1usize << (log_n - log_block);
    let w = 2 * block / nb;
    let strips = block / w; // = N_b / 2
    let omega_nb = omega.pow_vartime([block as u64]);
    let tw_nb = twiddles(omega_nb, nb);
    let row_scales: Option<Vec<F>> = pre.map(|p| geometric(p, block, nb));
    if block_major {
        spare.cover()?;
    }
    for s in 0..strips {
        let o0 = s * w;
        let t = device::parts::start();
        // The strip's `w` rows of every block: `N_b` runs a block apart.
        read_src(o0, block, w, scratch)?;
        let t = device::parts::end(device::parts::P1_READ, t);
        column_pass(scratch, nb, w, &tw_nb, row_scales.as_deref());
        let t = device::parts::end(device::parts::P1_CPU, t);
        if block_major && spare.whole_rows() > 1 {
            // Run `j` (block `j`'s `w` rows) at `j·B + s·w`: `N_b` writes a
            // block apart. On a store with a unit (a sealed chunk) in turn on
            // this thread - as the strip order's one write is - so that the
            // sealed store's write-behind seals them on the pool's other
            // threads. Side by side (`write_pieces`) every thread of the pool
            // was a writer, the write-behind's 16 MiB filled at once and the
            // writers sealed it themselves (37 302 write-behinds claimed by
            // writers at k=23 against 6 289), and the pass's writes cost twice
            // the strip order's (k=25: 90-101 s against 45).
            for j in 0..nb {
                spare.write(o0 + j * block, &scratch[j * w..(j + 1) * w])?;
            }
        } else if block_major {
            // A store without a unit (a plain file, memory) has no
            // write-behind: in turn, this thread waited on every write
            // (k=25 plain: the first pass's writes 101-105 s against 28 sealed,
            // the proof 667-692 s against 655-663 in strip order). Side by side
            // on the pool, as `write_pieces` puts them where the device takes
            // calls from any thread.
            spare.write_pieces(o0, block, w, &[&scratch[..nb * w]])?;
        } else {
            spare.write(s * 2 * block, scratch)?;
        }
        device::parts::end(device::parts::P1_WRITE, t);
    }
    device::pass_done(1);
    Ok(())
}

/// The four-step with tiles keeps its spare in block order wherever a strip's
/// run is whole units of the store (the strip order otherwise): the first
/// pass writes strip `s`'s run of block `j` at `j·B + s·w` (`N_b` writes
/// of `w` rows a strip, whole units of the store, in turn) and the block pass
/// reads block `j` as rows `j·B ..`, one range (its `N_b / 2` runs adjacent,
/// still read side by side where the store takes that), where it gathered them
/// `2B` apart (16 reads of 2 MiB from 16 places at k=25). The same rows, the
/// same arithmetic: the same output. Measured on a recent laptop under 1 GiB:
/// k=25 796.6 / 815.0 s in strip order against 773.6 / 770.3 s, k=23 180.5 /
/// 179.4 s against 177.9 / 174.4 s, every digest the same.
static BLOCK_MAJOR_RUNS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Four-step transforms with tiles whose spare went in block order so far
/// in this process.
pub fn four_step_block_major_runs() -> u64 {
    BLOCK_MAJOR_RUNS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Passes 1 and 2 of the four-step (`N_b ≥ 2`) with the block pass writing
/// **tiles**: pass 1 from `read_src` into `spare` as
/// [`four_step_strips`] makes it; pass 2 reads block `j2`'s runs from
/// `spare` and writes its output into `dst`, row `j1` of it at tile
/// `j1 div v`, rows `j2·v + (j1 mod v)` of the tile (`v = tile / N_b`) —
/// [`tile_row`]. A block's rows of a tile are one piece of `v` rows; the
/// outputs of `group` consecutive blocks are written together, a tile's
/// pieces of them as one write of `group·v` rows ([`Rows::write_pieces`]),
/// so that a write is whole units of the store where a piece is not.
/// `scratch` is `group + 1` blocks; pass 1 uses the first two, a block pass
/// without a device the first `group`.
#[allow(clippy::too_many_arguments)]
fn four_step_tiles<F, G, E, X, D>(
    spare: &mut X,
    dst: &mut D,
    mut read_src: impl FnMut(usize, usize, usize, &mut [G]) -> Result<(), E>,
    log_n: u32,
    omega: F,
    log_block: u32,
    log_tile: u32,
    group: usize,
    scratch: &mut [G],
    scalings: Scalings<F>,
) -> Result<(), E>
where
    F: Field,
    G: FftElement<F>,
    X: Rows<G, Error = E>,
    D: Rows<G, Error = E>,
{
    let block = 1usize << log_block;
    let nb = 1usize << (log_n - log_block);
    let Scalings { pre, post } = scalings;
    let w = 2 * block / nb;
    let tile = 1usize << log_tile;
    let v = tile / nb;
    // The spare is the two passes' alone here (the block pass writes into
    // `dst`): in block order where asked and its runs are whole units of the
    // store, so that the block pass reads a block in one range (`BLOCK_MAJOR_RUNS`).
    let by_block = w.is_multiple_of(spare.whole_rows().max(1));
    if by_block {
        BLOCK_MAJOR_RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    four_step_columns(
        spare,
        &mut read_src,
        log_n,
        omega,
        log_block,
        &mut scratch[..2 * block],
        pre,
        by_block,
    )?;

    // Pass 2 as in `four_step_strips` — the same blocks, the same twists —
    // and each group's outputs into the tiles.
    let mut tw_b = LazyTwiddles::new(omega.pow_vartime([nb as u64]), block);
    let omega_pows: Vec<F> = geometric(omega, 1, nb);
    let ratio = |j2: usize| match (pre, j2) {
        (None, 0) => None,
        (None, _) => Some(omega_pows[j2]),
        (Some(p), 0) => Some(p),
        (Some(p), _) => Some(p * omega_pows[j2]),
    };
    if device::can_fly::<F, G>(log_block) {
        let omega_b = tw_b.omega;
        in_flight_grouped(
            &mut (spare, dst),
            // Block `j2`'s runs, one a strip: `N_b / 2` runs two blocks apart;
            // in block order, one range.
            // in block order, one range (still as `N_b / 2` runs, read side by
            // side where the store takes that).
            |io, j2, buf| {
                if by_block {
                    io.0.read_runs(j2 * block, w, w, buf)
                } else {
                    io.0.read_runs(j2 * w, 2 * block, w, buf)
                }
            },
            // The group's rows of every tile: blocks `j2 ..` one after another.
            |io, j2, outputs| io.1.write_pieces(j2 * v, tile, v, outputs),
            nb,
            group,
            log_block,
            omega_b,
            scratch,
            &mut tw_b,
            |j2| twist_of(post, ratio(j2)),
        )?;
    } else {
        let mut bufs: Vec<&mut [G]> = scratch.chunks_mut(block).take(group).collect();
        for first in (0..nb).step_by(group) {
            let count = group.min(nb - first);
            for (i, buf) in bufs[..count].iter_mut().enumerate() {
                let j2 = first + i;
                let t = device::parts::start();
                if by_block {
                    spare.read_runs(j2 * block, w, w, buf)?;
                } else {
                    spare.read_runs(j2 * w, 2 * block, w, buf)?;
                }
                let t = device::parts::end(device::parts::BLOCK_READ, t);
                transform_in_core(
                    buf,
                    log_block,
                    tw_b.omega,
                    Tables::Lazy(&mut tw_b),
                    twist_of(post, ratio(j2)),
                );
                device::parts::end(device::parts::BLOCK_TRANSFORM, t);
            }
            let t = device::parts::start();
            let outputs: Vec<&[G]> = bufs[..count].iter().map(|b| &**b).collect();
            dst.write_pieces(first * v, tile, v, &outputs)?;
            device::parts::end(device::parts::BLOCK_WRITE, t);
        }
    }
    device::pass_done(2);
    Ok(())
}

/// Pass 3 of the four-step: the transpose of what [`four_step_strips`] left
/// in `spare` into `dst` in natural order. Output block `j1a` is `m` rows
/// of every block — half of one spare run each — interleaved; the scale
/// rode in with pass 2; the destination is written block by block, in
/// order. Pure data movement: no element changes, only where it is.
fn four_step_transpose<G, E, D, X>(
    spare: &mut X,
    dst: &mut D,
    log_n: u32,
    log_block: u32,
    scratch: &mut [G],
) -> Result<(), E>
where
    G: Copy + Send + Sync,
    D: Rows<G, Error = E>,
    X: Rows<G, Error = E>,
{
    let block = 1usize << log_block;
    let nb = 1usize << (log_n - log_block);
    let w = 2 * block / nb;
    let m = block / nb;
    let (gathered, out) = scratch.split_at_mut(block);
    for j1a in 0..nb {
        let base = (j1a / 2) * 2 * block + (j1a % 2) * m;
        let t = device::parts::start();
        // The output block's `m` rows of every block's run: `N_b` pieces a run apart.
        spare.read_runs(base, w, m, gathered)?;
        let t = device::parts::end(device::parts::P3_READ, t);
        interleave(gathered, out, nb, m);
        let t = device::parts::end(device::parts::P3_CPU, t);
        dst.write(j1a * block, out)?;
        device::parts::end(device::parts::P3_WRITE, t);
    }
    device::pass_done(3);
    Ok(())
}

/// Where passes 1 and 2 of the four-step leave output row `t` of a
/// `2^log_n`-row transform at blocks of `2^log_block` (`N_b ≥ 2`): with
/// `t = N_b·j1 + j2` and strips of `w = 2B / N_b` rows, row
/// `(j1 div w)·2B + j2·w + (j1 mod w)` of the column they wrote. What
/// [`fft_four_step_strips_from`] leaves and the transpose undoes;
/// `pnp_store::ColLayout::pos` restates it and `tests/four_step.rs` holds
/// the two equal.
pub fn strip_row(log_n: u32, log_block: u32, t: usize) -> usize {
    let block = 1usize << log_block;
    let nb = 1usize << (log_n - log_block);
    let w = 2 * block / nb;
    let (j1, j2) = (t / nb, t % nb);
    (j1 / w) * 2 * block + j2 * w + j1 % w
}

/// [`fft_four_step_from`] without its transpose: passes 1 and 2 read `src`
/// and write `strips` (`2^log_n` rows, not `src`), and the transform's
/// output row `t` is left at row [`strip_row`]`(t)` of `strips` — the same
/// element the transpose would have put at row `t`, two column volumes of
/// I/O fewer. Only from two blocks (`N_b ≥ 2`) up, where there is a
/// transpose to leave out; requires [`four_step_fits`].
#[allow(clippy::too_many_arguments)]
pub fn fft_four_step_strips_from<F, G, E, S, X>(
    src: &mut S,
    strips: &mut X,
    log_n: u32,
    omega: F,
    log_block: u32,
    scratch: &mut [G],
    scalings: Scalings<F>,
) -> Result<(), E>
where
    F: Field,
    G: FftElement<F>,
    S: Rows<G, Error = E>,
    X: Rows<G, Error = E>,
{
    assert!(
        four_step_fits(log_n, log_block),
        "fft_four_step: block below the square root of the array"
    );
    assert!(
        log_n > log_block,
        "fft_four_step_strips_from: a column of one block has no strips"
    );
    assert_eq!(
        scratch.len(),
        2 << log_block,
        "fft_four_step: scratch must be two blocks"
    );
    device::pass_done(0);
    four_step_strips(
        strips,
        |first, stride, run, into| src.read_runs(first, stride, run, into),
        log_n,
        omega,
        log_block,
        scratch,
        scalings,
    )?;
    // The transpose is the reader's now; its pass ends here, so an
    // observer sees every transform end (an empty pass 3) as before.
    device::pass_done(3);
    Ok(())
}

/// Where [`fft_four_step_tiles_from`] leaves output row `t` of a
/// `2^log_n`-row transform at blocks of `2^log_block` (`N_b ≥ 2`) and tiles
/// of `2^log_tile` rows: with `t = N_b·j1 + j2` and `v = tile / N_b` rows
/// of a block a tile, row `(j1 div v)·tile + j2·v + (j1 mod v)` — the rows
/// of the column's tile `t div tile` are that tile of the store, run `j2`
/// of it the tile's rows `N_b·q + j2`. At a tile of two blocks it is
/// [`strip_row`]. `pnp_store::ColLayout::pos` restates it and
/// `tests/four_step.rs` holds the two equal.
pub fn tile_row(log_n: u32, log_block: u32, log_tile: u32, t: usize) -> usize {
    let nb = 1usize << (log_n - log_block);
    let tile = 1usize << log_tile;
    let v = tile / nb;
    let (j1, j2) = (t / nb, t % nb);
    (j1 / v) * tile + j2 * v + j1 % v
}

/// [`fft_four_step_strips_from`] with the block pass writing the result a
/// **tile** of `2^log_tile` rows at a time: pass 1 reads `src` and writes
/// `spare`, pass 2 reads `spare` and writes `dst` (three different arrays
/// of `2^log_n` rows), and the transform's output row `t` is left at row
/// [`tile_row`]`(t)` of `dst`. The same four column volumes of I/O as the
/// strips, and the same elements; what changes is where pass 2 puts them: a
/// reader that takes the column a tile at a time finds a tile's rows
/// together — one read of consecutive rows — where the strips have them in
/// `N_b` places (a window of a column at 32 blocks is 32 runs of half a sealed
/// chunk there). `group` blocks' outputs are written together
/// ([`four_step_tiles`]) and `scratch` is `group + 1` blocks. A tile is `N_b`
/// rows or more and the column or less; from two blocks (`N_b ≥ 2`) up;
/// requires [`four_step_fits`].
#[allow(clippy::too_many_arguments)]
pub fn fft_four_step_tiles_from<F, G, E, S, X, D>(
    src: &mut S,
    spare: &mut X,
    dst: &mut D,
    log_n: u32,
    omega: F,
    log_block: u32,
    log_tile: u32,
    group: usize,
    scratch: &mut [G],
    scalings: Scalings<F>,
) -> Result<(), E>
where
    F: Field,
    G: FftElement<F>,
    S: Rows<G, Error = E>,
    X: Rows<G, Error = E>,
    D: Rows<G, Error = E>,
{
    assert!(
        four_step_fits(log_n, log_block),
        "fft_four_step: block below the square root of the array"
    );
    assert!(
        log_n > log_block,
        "fft_four_step_tiles_from: a column of one block has no tiles"
    );
    assert!(
        log_n - log_block <= log_tile && log_tile <= log_n,
        "fft_four_step_tiles_from: a tile of N_b rows or more, the column or less"
    );
    assert!(
        group >= 1,
        "fft_four_step_tiles_from: a group of one block or more"
    );
    assert_eq!(
        scratch.len(),
        (group + 1) << log_block,
        "fft_four_step_tiles_from: scratch must be a block more than the group"
    );
    device::pass_done(0);
    four_step_tiles(
        spare,
        dst,
        |first, stride, run, into| src.read_runs(first, stride, run, into),
        log_n,
        omega,
        log_block,
        log_tile,
        group,
        scratch,
        scalings,
    )?;
    // The transpose is the reader's; its pass ends here (an empty pass 3),
    // as the strips' does.
    device::pass_done(3);
    Ok(())
}

/// `a[i] *= scale · ratio^i`: a geometric sequence restarted at every
/// [`leaf_len`] rows for rayon, as `coeff_to_class_into` does it.
fn twist_in_place<F: Field, G: FftElement<F>>(a: &mut [G], scale: F, ratio: F) {
    let chunk_len = leaf_len(a.len());
    a.par_chunks_mut(chunk_len)
        .enumerate()
        .for_each(|(ci, chunk)| {
            let mut g = scale * ratio.pow_vartime([(ci * chunk_len) as u64]);
            for v in chunk.iter_mut() {
                *v = *v * g;
                g *= ratio;
            }
        });
}

/// The column pass on one gathered strip: `strip` is `nb` rows of `w`
/// elements, row `b` being `w` consecutive offsets of block `b`. For every
/// column: the twist's per-block factor on row `b` (`row_scales[b] =
/// pre^{B·b}`, when there is a twist), then the size-`nb` DFT over the
/// rows. The decomposition's twiddle and the twist's per-offset factor
/// are the block pass's (one geometric sequence a block, where a device
/// takes them). Rayon over the columns.
fn column_pass<F: Field, G: FftElement<F>>(
    strip: &mut [G],
    nb: usize,
    w: usize,
    tw_nb: &[F],
    row_scales: Option<&[F]>,
) {
    let log_nb = nb.trailing_zeros();
    let leaf = (COLUMN_LEAF / nb).max(1);
    let rows: Vec<&mut [G]> = strip.chunks_mut(w).collect();
    par_columns(rows, 0, leaf, &|_c0: usize, rows: &mut [&mut [G]]| {
        // Row `b` holds `a[b·B + o]`, whose twist is `pre^{b·B} · pre^o`:
        // the first factor here (row 0's is one), the second in pass 2.
        if let Some(scales) = row_scales {
            for (row, &scale) in rows.iter_mut().zip(scales).skip(1) {
                for v in row.iter_mut() {
                    *v = *v * scale;
                }
            }
        }
        // The DFT over the rows, decimation in time as `fft_with`: the rows
        // in bit-reversed order, then the levels, each butterfly applied
        // to a pair of rows across the leaf's columns.
        for b in 0..nb {
            let rb = bitreverse(b, log_nb);
            if b < rb {
                let (lo, hi) = rows.split_at_mut(rb);
                lo[b].swap_with_slice(&mut *hi[0]);
            }
        }
        let mut span = 2;
        while span <= nb {
            let half = span / 2;
            let stride = nb / span;
            for s in (0..nb).step_by(span) {
                let (lo, hi) = rows.split_at_mut(s + half);
                for i in 0..half {
                    let (u, v) = (&mut *lo[s + i], &mut *hi[i]);
                    if i == 0 {
                        for (x, y) in u.iter_mut().zip(v.iter_mut()) {
                            let t = *y;
                            *y = *x - t;
                            *x = *x + t;
                        }
                    } else {
                        let tw = tw_nb[i * stride];
                        for (x, y) in u.iter_mut().zip(v.iter_mut()) {
                            let t = *y * tw;
                            *y = *x - t;
                            *x = *x + t;
                        }
                    }
                }
            }
            span *= 2;
        }
    });
}

/// `f` over column ranges of at most `leaf` columns of every row in `rows`
/// at once, with the range's first column as the first argument.
/// `rayon::join` on halves, so no row is aliased and no `unsafe` is needed
/// to hand one column range of several rows to one task.
fn par_columns<G: Send>(
    rows: Vec<&mut [G]>,
    c0: usize,
    leaf: usize,
    f: &(dyn Fn(usize, &mut [&mut [G]]) + Sync),
) {
    let len = rows.first().map_or(0, |r| r.len());
    if len <= leaf {
        let mut rows = rows;
        f(c0, &mut rows);
        return;
    }
    let mid = len / 2;
    let (left, right): (Vec<_>, Vec<_>) = rows.into_iter().map(|r| r.split_at_mut(mid)).unzip();
    rayon::join(
        || par_columns(left, c0, leaf, f),
        || par_columns(right, c0 + mid, leaf, f),
    );
}

/// `out[q·nb + j2] = gathered[j2·m + q]`: `nb` rows of `m` become `m` rows
/// of `nb`. Rayon over tiles of output rows; each tile reads a short run
/// of every input row.
fn interleave<G: Copy + Send + Sync>(gathered: &[G], out: &mut [G], nb: usize, m: usize) {
    out.par_chunks_mut(nb * TRANSPOSE_TILE)
        .enumerate()
        .for_each(|(ti, tile)| {
            let q0 = ti * TRANSPOSE_TILE;
            let rows = tile.len() / nb;
            for j2 in 0..nb {
                let src = &gathered[j2 * m + q0..j2 * m + q0 + rows];
                for (q, v) in src.iter().enumerate() {
                    tile[q * nb + j2] = *v;
                }
            }
        });
}

/// The tables a domain's transforms reuse: twiddles for omega, omega_inv,
/// extended_omega, extended_omega_inv, and the bit-reversal swaps for `k` and
/// `extended_k`. Built on first use, per domain: 3·n field elements at most
/// (about 5 MiB at k=15 with the extension), against a peak of hundreds.
#[derive(Clone, Debug, Default)]
struct FftCache<F> {
    tw: [OnceLock<Vec<F>>; 4],
    rev: [OnceLock<Vec<(u32, u32)>>; 2],
}

/// Evaluation domain of size `2^k` for constraints of degree `j`, with the
/// extended coset domain the quotient lives on.
#[derive(Clone, Debug)]
pub struct Domain<F> {
    n: u64,
    k: u32,
    extended_k: u32,
    omega: F,
    omega_inv: F,
    extended_omega: F,
    extended_omega_inv: F,
    g_coset: F,
    g_coset_inv: F,
    quotient_poly_degree: u64,
    ifft_divisor: F,
    extended_ifft_divisor: F,
    t_evaluations: Vec<F>,
    barycentric_weight: F,
    cache: FftCache<F>,
}

impl<F: WithSmallOrderMulGroup<3>> Domain<F> {
    /// Twiddles for one of the four transforms: 0 omega, 1 omega_inv (size
    /// `k`), 2 extended_omega, 3 extended_omega_inv (size `extended_k`).
    fn tw(&self, which: usize) -> &[F] {
        // Built outside the cell, then set: `get_or_init` would hold the cell
        // while `twiddles` runs on the rayon pool, and a second rayon task
        // waiting on the same cell — two proofs on one domain, or one proof's
        // own join — parks a worker the initialiser needs. That deadlocked the
        // conformance determinism test at 0 % CPU. Two threads may build the
        // same table once each; the first `set` wins.
        if let Some(t) = self.cache.tw[which].get() {
            return t;
        }
        let t = match which {
            0 => twiddles(self.omega, 1 << self.k),
            1 => twiddles(self.omega_inv, 1 << self.k),
            2 => twiddles(self.extended_omega, 1 << self.extended_k),
            _ => twiddles(self.extended_omega_inv, 1 << self.extended_k),
        };
        let _ = self.cache.tw[which].set(t);
        self.cache.tw[which].get().expect("just set")
    }

    fn rev(&self, extended: bool) -> &[(u32, u32)] {
        let i = usize::from(extended);
        if let Some(r) = self.cache.rev[i].get() {
            return r;
        }
        let r = bitrev_pairs(if extended { self.extended_k } else { self.k });
        let _ = self.cache.rev[i].set(r);
        self.cache.rev[i].get().expect("just set")
    }

    /// As `EvaluationDomain::new(j, k)`.
    pub fn new(j: u32, k: u32) -> Self {
        let quotient_poly_degree = (j - 1) as u64;
        let n = 1u64 << k;
        let mut extended_k = k;
        while (1 << extended_k) < (n * quotient_poly_degree) {
            extended_k += 1;
        }
        assert!(extended_k <= F::S);
        let mut extended_omega = F::ROOT_OF_UNITY;
        for _ in extended_k..F::S {
            extended_omega = extended_omega.square();
        }
        let mut extended_omega_inv = extended_omega;
        let mut omega = extended_omega;
        for _ in k..extended_k {
            omega = omega.square();
        }
        let mut omega_inv = omega;
        let g_coset = F::ZETA;
        let g_coset_inv = g_coset.square();
        let mut t_evaluations = Vec::with_capacity(1 << (extended_k - k));
        {
            let orig = g_coset.pow_vartime([n, 0, 0, 0]);
            let step = extended_omega.pow_vartime([n, 0, 0, 0]);
            let mut cur = orig;
            loop {
                t_evaluations.push(cur);
                cur *= &step;
                if cur == orig {
                    break;
                }
            }
            assert_eq!(t_evaluations.len(), 1 << (extended_k - k));
            for c in &mut t_evaluations {
                *c -= &F::ONE;
            }
        }
        let mut ifft_divisor = F::from(1 << k);
        let mut extended_ifft_divisor = F::from(1 << extended_k);
        let mut barycentric_weight = F::from(n);
        t_evaluations
            .iter_mut()
            .chain(Some(&mut ifft_divisor))
            .chain(Some(&mut extended_ifft_divisor))
            .chain(Some(&mut barycentric_weight))
            .chain(Some(&mut extended_omega_inv))
            .chain(Some(&mut omega_inv))
            .batch_invert();
        Domain {
            n,
            k,
            extended_k,
            omega,
            omega_inv,
            extended_omega,
            extended_omega_inv,
            g_coset,
            g_coset_inv,
            quotient_poly_degree,
            ifft_divisor,
            extended_ifft_divisor,
            t_evaluations,
            barycentric_weight,
            cache: FftCache::default(),
        }
    }

    /// `2^k`.
    pub fn n(&self) -> usize {
        self.n as usize
    }
    /// k.
    pub fn k(&self) -> u32 {
        self.k
    }
    /// Extended k.
    pub fn extended_k(&self) -> u32 {
        self.extended_k
    }
    /// `2^extended_k`.
    pub fn extended_len(&self) -> usize {
        1 << self.extended_k
    }
    /// The `2^k`-th root of unity.
    pub fn omega(&self) -> F {
        self.omega
    }
    /// Its inverse.
    pub fn omega_inv(&self) -> F {
        self.omega_inv
    }
    /// The `2^extended_k`-th root of unity.
    pub fn extended_omega(&self) -> F {
        self.extended_omega
    }
    /// The coset shift, `zeta`.
    pub fn g_coset(&self) -> F {
        self.g_coset
    }
    /// Degree of the quotient polynomial in units of `n`.
    pub fn quotient_poly_degree(&self) -> usize {
        self.quotient_poly_degree as usize
    }
    /// Number of residue classes of the extended domain, `2^(extended_k - k)`.
    pub fn extended_classes(&self) -> usize {
        1 << (self.extended_k - self.k)
    }
    /// `zeta * extended_omega^s`.
    pub fn class_shift(&self, s: usize) -> F {
        self.g_coset * self.extended_omega.pow_vartime([s as u64])
    }

    /// Whether any of the cached tables has been built. The blocked
    /// transforms (`blocked.rs`) never build one at two blocks or more, and
    /// `tests/blocked.rs` holds them to it: a domain that has only run the
    /// paged path at `N_b ≥ 2` answers `false`. A one-block column up to
    /// [`FFT_CACHE_MAX_LOG_N`] shares the `omega` / `omega_inv` tables and the
    /// swaps with the resident path.
    pub fn fft_cache_built(&self) -> bool {
        self.cache.tw.iter().any(|t| t.get().is_some())
            || self.cache.rev.iter().any(|r| r.get().is_some())
    }

    fn scale(a: &mut [F], by: F) {
        a.par_iter_mut().for_each(|x| *x *= by);
    }

    /// Lagrange form -> coefficient form (inverse FFT).
    pub fn lagrange_to_coeff(&self, mut a: Vec<F>) -> Vec<F> {
        assert_eq!(a.len(), self.n());
        fft_with(&mut a, self.k, self.tw(1), self.rev(false));
        Self::scale(&mut a, self.ifft_divisor);
        a
    }

    /// Coefficient form -> Lagrange form (FFT).
    pub fn coeff_to_lagrange(&self, mut a: Vec<F>) -> Vec<F> {
        assert_eq!(a.len(), self.n());
        fft_with(&mut a, self.k, self.tw(0), self.rev(false));
        a
    }

    fn distribute_powers_zeta(&self, a: &mut [F], into_coset: bool) {
        let powers = if into_coset {
            [self.g_coset, self.g_coset_inv]
        } else {
            [self.g_coset_inv, self.g_coset]
        };
        a.par_iter_mut().enumerate().for_each(|(i, x)| {
            let r = i % 3;
            if r != 0 {
                *x *= powers[r - 1];
            }
        });
    }

    /// Coefficient form -> evaluations on the extended coset domain.
    pub fn coeff_to_extended(&self, mut a: Vec<F>) -> Vec<F> {
        assert_eq!(a.len(), self.n());
        self.distribute_powers_zeta(&mut a, true);
        a.resize(self.extended_len(), F::ZERO);
        fft_with(&mut a, self.extended_k, self.tw(2), self.rev(true));
        a
    }

    /// Evaluations on the extended coset domain -> coefficient form
    /// (`extended_len` coefficients). Normalisation and the inverse coset
    /// twist share one pass.
    pub fn extended_to_coeff(&self, mut a: Vec<F>) -> Vec<F> {
        assert_eq!(a.len(), self.extended_len());
        fft_with(&mut a, self.extended_k, self.tw(3), self.rev(true));
        // zeta has order three, so the normalisation and inverse twist
        // combine into three constants. One multiply and one traversal
        // per coefficient, with exactly the same field value.
        let divisor = self.extended_ifft_divisor;
        let factors = [divisor, divisor * self.g_coset_inv, divisor * self.g_coset];
        a.par_iter_mut()
            .enumerate()
            .for_each(|(i, x)| *x *= factors[i % 3]);
        a
    }

    /// Divide evaluations on the extended coset domain by `X^n - 1`.
    pub fn divide_by_vanishing_poly(&self, a: &mut [F]) {
        assert_eq!(a.len(), self.extended_len());
        let t = &self.t_evaluations;
        a.par_iter_mut()
            .enumerate()
            .for_each(|(i, x)| *x *= t[i % t.len()]);
    }

    /// Class `s` of the extended domain: the size-`n` transform of `a`
    /// twisted by `class_shift(s)`, into `out`. The copy and twist share one
    /// pass.
    pub fn coeff_to_class_into(&self, a: &[F], s: usize, out: &mut [F]) {
        let n = self.n();
        assert_eq!(a.len(), n);
        assert_eq!(out.len(), n);
        assert!(s < self.extended_classes());
        let shift = self.class_shift(s);
        let chunk_len = leaf_len(n);
        out.par_chunks_mut(chunk_len)
            .zip(a.par_chunks(chunk_len))
            .enumerate()
            .for_each(|(ci, (chunk, input))| {
                let mut g = shift.pow_vartime([(ci * chunk_len) as u64]);
                for (v, coefficient) in chunk.iter_mut().zip(input) {
                    *v = *coefficient * g;
                    g *= shift;
                }
            });
        fft_with(out, self.k, self.tw(0), self.rev(false));
    }

    /// `value * omega^rotation`.
    pub fn rotate_omega(&self, value: F, rotation: Rotation) -> F {
        if rotation.0 >= 0 {
            value * self.omega.pow_vartime([rotation.0 as u64])
        } else {
            value
                * self
                    .omega_inv
                    .pow_vartime([(rotation.0 as i64).unsigned_abs()])
        }
    }

    /// Lagrange basis polynomials `l_i(x)` for `i` in `rotations`, as
    /// `EvaluationDomain::l_i_range`.
    pub fn l_i_range<I: IntoIterator<Item = i32> + Clone>(
        &self,
        x: F,
        xn: F,
        rotations: I,
    ) -> Vec<F> {
        let mut results: Vec<F> = rotations
            .clone()
            .into_iter()
            .map(|r| x - self.rotate_omega(F::ONE, Rotation(r)))
            .collect();
        results.iter_mut().batch_invert();
        let common = (xn - F::ONE) * self.barycentric_weight;
        for (r, result) in rotations.into_iter().zip(results.iter_mut()) {
            *result = self.rotate_omega(*result * common, Rotation(r));
        }
        results
    }

    /// The `Debug` form of upstream's `pinned()`, byte for byte — it is part
    /// of what the verifying key's transcript representative hashes.
    pub fn pinned_debug(&self) -> String
    where
        F: std::fmt::Debug,
    {
        format!(
            "PinnedEvaluationDomain {{ k: {:?}, extended_k: {:?}, omega: {:?} }}",
            self.k, self.extended_k, self.omega
        )
    }
}

/// `l_0`, `l_last`, `1 - (l_last + l_blind)` over the extended domain, as
/// `compute_lagrange_polys` — in closed form.
///
/// On the coset point `X_j = g · ω_ext^j` the Lagrange basis polynomial is
/// `L_i(X) = ω^i (X^n − 1) / (n (X − ω^i))`; the three selectors are `L_0`,
/// `L_{n−bf−1}` and `1 − L_{n−bf−1} − Σ_{i=n−bf}^{n−1} L_i`. `X^n − 1` depends
/// only on the residue class of `j`, `X − ω^i` is never zero on the coset,
/// and every `L_i` at a point is `L_0` at a point `i` rows back, so one
/// denominator a point is inverted (`selector_values_into`), with one batch
/// inversion per chunk. The same field elements the six FFTs produced —
/// a field evaluation is one element however it is computed — without the
/// intermediate FFT buffers. The three outputs still span the extended
/// domain; [`lagrange_selectors_class`] holds only one class at a time.
/// `lagrange_selectors_fft` is the reference form for `tests/selectors.rs`.
pub fn lagrange_selectors<F: WithSmallOrderMulGroup<3> + Send + Sync>(
    domain: &Domain<F>,
    blinding_factors: usize,
) -> [Vec<F>; 3] {
    selector_values(domain, blinding_factors, 0, 1, 0, domain.extended_len())
}

/// `l_0`, `l_last` and `l_active_row` for just class `s` of the extended
/// domain. Output position `t` is extended position
/// `s + domain.extended_classes() * t`, so each output has only `n` values.
///
/// The formula and blinding rows are the same as [`lagrange_selectors`].
/// A class-major quotient can drop these three vectors before generating
/// the next class, saving `3 * (extended_len - n)` field elements.
pub fn lagrange_selectors_class<F: WithSmallOrderMulGroup<3> + Send + Sync>(
    domain: &Domain<F>,
    blinding_factors: usize,
    s: usize,
) -> [Vec<F>; 3] {
    assert!(
        s < domain.extended_classes(),
        "selector class is outside the domain"
    );
    selector_values(
        domain,
        blinding_factors,
        s,
        domain.extended_classes(),
        0,
        domain.n(),
    )
}

/// Rows `start..start + len` of [`lagrange_selectors_class`]`(domain,
/// blinding_factors, s)`, and nothing else: what the paged numerator's row
/// loop needs for one window, `len` values per selector instead of `n`. The
/// window must lie inside the class; a rotation never reaches a selector, so it
/// needs no reach.
///
/// The same closed form evaluated at the same points gives the same
/// elements — every denominator's inverse is the one inverse, whichever
/// batch it was inverted in — so the slices are equal byte for byte;
/// `tests/blocked.rs` checks it.
pub fn lagrange_selectors_window<F: WithSmallOrderMulGroup<3> + Send + Sync>(
    domain: &Domain<F>,
    blinding_factors: usize,
    s: usize,
    start: usize,
    len: usize,
) -> [Vec<F>; 3] {
    let mut out = [vec![F::ZERO; len], vec![F::ZERO; len], vec![F::ZERO; len]];
    let [l0, l_last, l_active] = &mut out;
    lagrange_selectors_window_into(domain, blinding_factors, s, start, [l0, l_last, l_active]);
    out
}

/// [`lagrange_selectors_window`] into buffers the caller keeps: the window
/// is `out[0].len()` rows from `start` (all three the same length). The
/// paged numerator walks `n / W` windows per class and reuses one triple
/// rather than allocating three vectors per window.
pub fn lagrange_selectors_window_into<F: WithSmallOrderMulGroup<3> + Send + Sync>(
    domain: &Domain<F>,
    blinding_factors: usize,
    s: usize,
    start: usize,
    out: [&mut [F]; 3],
) {
    let len = out[0].len();
    assert!(
        out[1].len() == len && out[2].len() == len,
        "selector window: three buffers of one length"
    );
    assert!(
        s < domain.extended_classes(),
        "selector class is outside the domain"
    );
    assert!(
        start + len <= domain.n(),
        "selector window is outside the class"
    );
    selector_values_into(
        domain,
        blinding_factors,
        s,
        domain.extended_classes(),
        start,
        out,
    )
}

/// The three selectors at output positions `offset..offset + size` of the
/// sequence `first + stride * j`: the whole extended domain (`first = 0`,
/// `stride = 1`), one class (`first = s`, `stride = classes`), or a window of
/// one.
fn selector_values<F: WithSmallOrderMulGroup<3> + Send + Sync>(
    domain: &Domain<F>,
    blinding_factors: usize,
    first: usize,
    stride: usize,
    offset: usize,
    size: usize,
) -> [Vec<F>; 3] {
    let mut out = [
        vec![F::ZERO; size],
        vec![F::ZERO; size],
        vec![F::ZERO; size],
    ];
    let [l0, l_last, l_active] = &mut out;
    selector_values_into(
        domain,
        blinding_factors,
        first,
        stride,
        offset,
        [l0, l_last, l_active],
    );
    out
}

/// [`selector_values`] into the caller's three buffers, `size = out[0].len()`.
///
/// One inversion a point, not `bf + 2`. `L_i(X) = ω^i (X^n − 1) / (n (X − ω^i))
/// = v(X) / (X ω^{−i} − 1)` with `v(X) = (X^n − 1) / n`, and along this
/// sequence multiplying a point by `ω^{−1}` is stepping back `d` positions —
/// `d = 1` on a class, whose consecutive points differ by ω; `d = classes` on
/// the whole extended domain, whose consecutive points differ by ω_ext — into
/// the same residue class, so under the same `v`. With
/// `E[u] = v_u / (X_u − 1)`, then, `L_i(X_j) = E[j − d i]`, and because the
/// sequence has period `d n`:
///
/// ```text
/// l_0[j]     = E[j]
/// l_last[j]  = E[j + d (bf + 1)]             (i = n − bf − 1)
/// l_blind[j] = Σ_{q = 1..bf} E[j + d q]      (i = n − q)
/// ```
///
/// A chunk of `len` points needs `E` at `len + d (bf + 1)` consecutive
/// positions: one batch inversion of that many denominators, where the form
/// this replaced built `(bf + 2) len` of them and multiplied each inverse by
/// `ω^i v` — 41 multiplications a point at `bf = 6` against 5 here. In a k=25
/// browser proof that was 34.8 s of the numerator's windows, in a k=22 one 4.3
/// s.
///
/// The same field elements — each selector value is one rational function
/// at one point and field arithmetic is exact, whatever the route — hence
/// the same bytes: `tests/selectors.rs`, `tests/selector_classes.rs` and
/// `tests/blocked.rs` hold the three entry points to the six-FFT form and
/// to each other.
fn selector_values_into<F: WithSmallOrderMulGroup<3> + Send + Sync>(
    domain: &Domain<F>,
    blinding_factors: usize,
    first: usize,
    stride: usize,
    offset: usize,
    out: [&mut [F]; 3],
) {
    let [l0, l_last, l_active] = out;
    let n = domain.n();
    let bf = blinding_factors;
    assert!(bf < n, "blinding rows leave no last row");
    let omega = domain.omega();
    let ext_omega = domain.extended_omega();
    let g = domain.g_coset();
    let classes = domain.extended_classes();
    assert!(
        stride == 1 || stride == classes,
        "selectors run over the whole extended domain or over one class"
    );
    // Consecutive points differ by `step`; a factor of ω is `d` positions.
    let (step, d) = if stride == 1 {
        (ext_omega, classes)
    } else {
        (omega, 1)
    };
    let n_inv = F::from(n as u64)
        .invert()
        .expect("n is a power of two, nonzero in the field");
    // X_j^n = g^n · (ω_ext^n)^j: ω_ext^n has order `classes`, so this cycles.
    let g_n = g.pow_vartime([n as u64]);
    let w_n = ext_omega.pow_vartime([n as u64]);
    let v_class: Vec<F> = (0..classes)
        .scan(F::ONE, |acc, _| {
            let v = (g_n * *acc - F::ONE) * n_inv;
            *acc *= w_n;
            Some(v)
        })
        .collect();
    // How far past a point its l_last reaches, in positions.
    let reach = d * (bf + 1);

    const CHUNK: usize = 1024;
    l0.par_chunks_mut(CHUNK)
        .zip(l_last.par_chunks_mut(CHUNK))
        .zip(l_active.par_chunks_mut(CHUNK))
        .enumerate()
        .for_each(|(ci, ((c0, cl), ca))| {
            let start = offset + ci * CHUNK;
            let len = c0.len();
            // E over the chunk's positions and `reach` past them (the
            // sequence wraps by itself: ω_ext has order d·n·stride): the
            // denominators X_u − 1, one batch inversion, then v_u.
            let mut x = g * ext_omega.pow_vartime([(first + stride * start) as u64]);
            let mut e = Vec::with_capacity(len + reach);
            for _ in 0..len + reach {
                e.push(x - F::ONE);
                x *= step;
            }
            batch_invert(&mut e);
            for (u, e) in e.iter_mut().enumerate() {
                *e *= v_class[(first + stride * (start + u)) % classes];
            }
            for j in 0..len {
                c0[j] = e[j];
                let last = e[j + reach];
                let mut blind = F::ZERO;
                for q in 1..=bf {
                    blind += e[j + d * q];
                }
                cl[j] = last;
                ca[j] = F::ONE - (last + blind);
            }
        });
}

/// Montgomery's trick: every element inverted with one field inversion.
/// All inputs must be nonzero, which the coset guarantees for the selectors.
fn batch_invert<F: Field>(xs: &mut [F]) {
    let mut prefix = Vec::with_capacity(xs.len());
    let mut acc = F::ONE;
    for x in xs.iter() {
        prefix.push(acc);
        acc *= *x;
    }
    let mut inv = acc.invert().expect("a product of nonzero elements");
    for (x, p) in xs.iter_mut().zip(prefix).rev() {
        let xi = inv * p;
        inv *= *x;
        *x = xi;
    }
}

/// The selectors through six FFTs, as upstream's `compute_lagrange_polys`:
/// the form the closed form above replaced, kept for the equality test.
pub fn lagrange_selectors_fft<F: WithSmallOrderMulGroup<3>>(
    domain: &Domain<F>,
    blinding_factors: usize,
) -> [Vec<F>; 3] {
    let n = domain.n();
    let mut l0 = vec![F::ZERO; n];
    l0[0] = F::ONE;
    let l0 = domain.coeff_to_extended(domain.lagrange_to_coeff(l0));
    let mut l_blind = vec![F::ZERO; n];
    for v in l_blind.iter_mut().rev().take(blinding_factors) {
        *v = F::ONE;
    }
    let l_blind = domain.coeff_to_extended(domain.lagrange_to_coeff(l_blind));
    let mut l_last = vec![F::ZERO; n];
    l_last[n - blinding_factors - 1] = F::ONE;
    let l_last = domain.coeff_to_extended(domain.lagrange_to_coeff(l_last));
    let l_active_row: Vec<F> = (0..l0.len())
        .map(|i| F::ONE - (l_last[i] + l_blind[i]))
        .collect();
    [l0, l_last, l_active_row]
}

/// Keeps `PrimeField` in the public bounds so callers need not name it.
pub fn _prime<F: PrimeField>() {}
