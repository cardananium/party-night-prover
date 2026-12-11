// Included into `v1` and `v2` after `line.rs`, so `self::dep::*`, `F`, the
// upstream types and every helper of `line.rs` are in scope, and this line's
// `ADVICE_QUERIES_FIRST` / `SORT_POINT_SETS` decide the opening order.
//
// The paged prover.
//
// `prove_with` (`line.rs`) holds every polynomial as a resident `Vec<F>` of
// `n` or `c·n` elements. This is the same proof with every one of them as a
// column of a `pnp_store::Store`: the key's columns in a persistent index,
// the witness's in scratch, each phase a pass over blocks or wrapped windows
// whose size the caller's `Budget` decides. What decides the bytes is kept
// exactly where `prove_with` has it — the list below is the checklist, and each
// item is marked in the prover:
//
// * every `rng` draw at the same place, in the same order and count (the
//   advice tails per column ascending within a phase, the lookup pads input
//   then table after `permute_pair`'s failure point, the product tails, the
//   random polynomial's seeds, the limb blinds);
// * every transcript `common` / `write` / `squeeze_challenge` in the same
//   order, the twelve squeeze sites included;
// * the polynomial identity of the multi-open by **handle** (`Src::Col`,
//   `Src::Fixed`, `Src::Perm`, `Src::Random`) with `id_of` unchanged, and
//   the per-line `ADVICE_QUERIES_FIRST` / `SORT_POINT_SETS`;
// * `last_z` from row `n − bf − 1`; the limbs' row `n − 1` as the appended
//   blind; the random polynomial regenerated from its seeds for the commit,
//   the evaluation and the multi-open — never a column.
//
// Everything else is exact field arithmetic reached in another association
// (a DFT, a prefix product, an inverse, a Horner evaluation each denote one
// element), and the streams this prover is built from are each held to their
// resident twin at every block size by `tests/stream_*.rs`,
// `pnp-domain/tests/blocked.rs` and `pnp-keygen/tests/srs_paged.rs`.
//
// Memory: nothing here is a `Vec<F>` of length `n`. The resident buffers are
// the transform scratch (`2·B`, allocated once at the first transform,
// reused by every blocked transform after it and freed after the last one,
// the quotient's), the numerator's window (`S` bands of `W + 2R` rows and
// one output block of `W`), the MSM block (cut for the number of columns it
// commits together), the blocks of the row maps that hold several columns
// at once (the lookup permutation's passes at 224 bytes a row, the
// products, the linear combinations — each cut for what it holds,
// `Budget::row_block_rows`), the sort runs, the witness's page cache — all
// sized from the budget. Everything after the quotient — the `h` fold, the
// forward evaluations, Kate's divisions, the multi-open's sums — runs at
// the linear combinations' block, three pooled blocks of it, and never
// beside the transform scratch. The blocks a pass holds are lent by the
// store's pool and given back, so a phase allocates its blocks once; the
// pool is emptied at every phase boundary, on either side of the
// multi-open's two commitments, and when the proof ends (`pnp_store::Store`
// §"Row buffers are lent"). I/O happens on the calling thread; rayon runs
// inside a block or a window and never touches the store.
//
// Every scratch column is created through `Owned`, which releases whatever
// is still live when the prover returns early — a bad witness, a synthesis
// error, a store failure — so a failed proof leaves the host's persistent
// scratch as it found it.
//
// # Resume after the process dies
//
// `prove_paged_resumable` is this prover under a `resume::Session`: after
// every `phase_done` (and after every sub-step that moves a live column) it
// hands the session's sink a `resume::Checkpoint` — the transcript's replay
// log, the RNG's position, the random polynomial's seeds, every scratch
// column by role — and on a resume it replays the transcript, restores the
// RNG, rebinds the columns and skips what the record says is done. Two
// rules make a redo of the interrupted phase produce the same bytes:
//
// * **a column live at a checkpoint is never written again.** The four
//   transforms that were in place on a live column — the permuted columns'
//   IFFTs after the LookupProduct boundary, the witness IFFTs of the Cosets
//   phase, the class IFFTs of the quotient, the `h` fold — go out of place
//   into a fresh column under a session, with a sub-checkpoint after each
//   that rebinds the role to the new column; a kill mid-transform leaves
//   the source exactly as the last record vouched for it.
// * **a release of a live column is deferred to the next checkpoint**, so
//   its bytes cannot be reused by a column of the interrupted phase before
//   the record that no longer names it is durable. The record lists such a
//   column with no role; the resume releases it.
//
// Both rules cost the session one column of scratch at a time and nothing
// without a session, where the prover is byte for byte what it was.

use pnp_domain::lagrange_selectors_window_into;
use pnp_store::{class_strips, class_tiles, for_each_window_layout, map_into_across, Budget, ColId, ColLayout, MemBlob, PhaseShape, Store, STRIP_UNIT_ROWS};

use self::dep::keygen::{Basis, Forms, KeyHead, SrsSource};
use self::resume::{Checkpoint, Interrupt, LiveColumn, Phase, ResumableRng, ResumeError, Role, Session};
use crate::core::{numerator_class_window, Band, ClassBands, ClassRow, NumeratorPlans};
use crate::stream::{
    compress_windowed, eval_forward, fold_cols, fold_quotients, kate_division_fold, lookup_product_streamed, ColRef,
    LookupScan, permutation_product_streamed, permute_pair_streamed, PagedAdvice, PermutationScan, PermuteError, RandomPoly,
    SEED_CHUNK,
};

/// A store failure, as the prover reports it.
fn st<X>(r: std::io::Result<X>) -> Result<X, Error> {
    r.map_err(Error::Store)
}

/// A phase's Lagrange columns committed as one stream — one request where
/// there were one a column (`SrsSource::commit_cols_whole`) — when `pairs`
/// (`Budget::commits_in_pairs`: the block for two columns is the whole
/// column, so `block` serves both), else each alone (`commit_col`), as a
/// lone one always is. The points in the columns' order.
fn commit_paired(srs: &SrsSource, store: &Store<F>, cols: &[ColId], block: usize, pairs: bool) -> Result<Vec<G1Projective>, Error> {
    if pairs && cols.len() > 1 {
        st(srs.commit_cols_whole(Basis::Lagrange, store, cols, block))
    } else {
        cols.iter().map(|&col| st(srs.commit_col(Basis::Lagrange, store, col, block))).collect()
    }
}

/// How the class transforms at a block leave their columns
/// ([`class_layout_at`]): in strips, in tiles, or — neither — in order.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct ClassLayout {
    /// In the four-step's strips (`pnp_store::class_strips`): the shape and
    /// how many of the transformed bands (all of them).
    strips: Option<(pnp_store::ClassStrips, usize)>,
    /// In tiles of the window (`pnp_store::class_tiles`), every transformed
    /// band.
    tiles: Option<pnp_store::ClassTiles>,
}

/// How the prover leaves the class columns it transforms at a block of
/// `block` rows, the window pass's work area the transforms' two blocks:
/// in the strips wherever their reader has room for the `transformed`
/// bands; in tiles of the window under a native accelerator's plan
/// (`native`) where it has not; otherwise in order, the transpose paid.
/// One rule for the prover and for the plan's block probe, which times what
/// the prover would run.
fn class_layout_at(n: usize, block: usize, window: usize, reach: usize, transformed: usize, native: bool) -> ClassLayout {
    let work = 2 * block;
    let strips = class_strips(n, block, window, reach, transformed, work, STRIP_UNIT_ROWS).map(|shape| (shape, transformed));
    let tiles = (native && strips.is_none()).then(|| class_tiles(n, block, window, reach, transformed, work, STRIP_UNIT_ROWS)).flatten();
    ClassLayout { strips: if tiles.is_some() { None } else { strips }, tiles }
}

/// What the plan's block probe (`native_plan::choose_fft`) times at a
/// block: the transform that leaves a column the way the prover leaves its
/// class columns there — in tiles of the window, in the four-step's strips,
/// or in order.
fn class_laid(layout: ClassLayout, window: usize, transformed: usize) -> crate::native_plan::Laid {
    match (layout.tiles, layout.strips) {
        (Some(t), _) => crate::native_plan::Laid::Tiles { log_tile: window.ilog2(), group: t.group },
        (None, Some((_, count))) if count == transformed => crate::native_plan::Laid::Strips,
        _ => crate::native_plan::Laid::Natural,
    }
}

/// How the prover decides to stream each product's commitment from its scan.
enum ProductStreams {
    /// Never.
    Off,
    /// At the lesser of the scan block and the MSM block wherever the
    /// column is two MSM blocks or more and the budget does not pair.
    Forced,
    /// `Budget::product_streams` whatever the backend.
    Rule,
    /// `Budget::product_streams` where the installed backend leaves a block
    /// in flight (`stream::blocks_in_flight`), else never.
    Device,
}

/// The product streams of a proof, read at every proof: the rule where
/// the backend flies a block, unless the host switched the streams off
/// (`stream::set_product_streams`, the browser's A/B on one module) or a
/// test asked for them (`stream::set_product_streams_for_test`: forced at
/// small `k`, or the budget's rule on a backend that flies no block).
fn product_streams_mode() -> ProductStreams {
    use crate::stream::ProductStreamsForTest;
    match crate::stream::products::product_streams_for_test() {
        Some(ProductStreamsForTest::Forced) => ProductStreams::Forced,
        Some(ProductStreamsForTest::Rule) => ProductStreams::Rule,
        None if !crate::stream::product_streams() => ProductStreams::Off,
        None => ProductStreams::Device,
    }
}

/// The window loop's read-ahead primer (`prime::Primer`) on the scratch
/// and the key index for one numerator class, switched as the primer says
/// window by window, and off again when this drops — however the loop
/// ends: done, an error, a refusal, a cancel unwinding — so no other stage
/// primes. Unlike [`Owned`] it clears during a panic too: the switch takes
/// none of the store's locks. (A cancel on wasm32 aborts the instance, and
/// the loader never proves on it again.) A store is switched only when its
/// state changes: nothing at all for a class that primes neither. One
/// store as both primes when either asks.
struct Primed<'s> {
    stores: [&'s Store<F>; 2],
    on: [bool; 2],
}

impl<'s> Primed<'s> {
    fn on(scratch: &'s Store<F>, key_store: &'s Store<F>, want: [bool; 2]) -> Self {
        let mut p = Primed { stores: [scratch, key_store], on: [false; 2] };
        p.set(want);
        p
    }

    fn set(&mut self, want: [bool; 2]) {
        let want = if std::ptr::eq(self.stores[0], self.stores[1]) { [want[0] || want[1], false] } else { want };
        for ((store, on), want) in self.stores.iter().zip(self.on.iter_mut()).zip(want) {
            if *on != want {
                store.set_prime(want);
                *on = want;
            }
        }
    }
}

impl Drop for Primed<'_> {
    fn drop(&mut self) {
        self.set([false; 2]);
    }
}

fn resume_err(e: ResumeError) -> Error {
    Error::Resume(Box::new(e))
}

// ---- a numerator window left with the device ---------------------------------

/// The numerator's window output, and the window whose last pieces were
/// left with the device (`window::Offer::Left`): `(start, rows)` of
/// `rows`, which land there at the next collect. Every piece's bands and
/// locals went to the device when it was offered, so the pass reads the
/// next window's bands over them meanwhile; only `rows` waits. Dropped with
/// a window left — an unwind, a store error — it collects first, so the
/// device never writes into memory the prover has freed.
struct WindowOut {
    rows: Vec<F>,
    left: Option<(usize, usize)>,
}

impl WindowOut {
    /// Land the window left, if any, and write it to `nu`; one the device
    /// lost goes to `lost` instead, to be computed again.
    fn settle(&mut self, scratch: &Store<F>, nu: ColId, lost: &mut Vec<usize>) -> std::io::Result<()> {
        let Some((start, len)) = self.left.take() else { return Ok(()) };
        let t = crate::window::now_ms();
        let ok = crate::window::collect();
        let t_collected = crate::window::now_ms();
        crate::window::add_phase(4, t_collected - t);
        if !ok {
            lost.push(start);
            return Ok(());
        }
        let r = scratch.write(nu, start, &self.rows[..len]);
        crate::window::add_phase(3, crate::window::now_ms() - t_collected);
        r
    }
}

impl Drop for WindowOut {
    fn drop(&mut self) {
        if self.left.take().is_some() {
            crate::window::collect();
        }
    }
}

/// A class whose window pass is over: its output column, the bands it read
/// (in the pass's layouts), the columns to release, and the windows the
/// device lost at a collect.
struct ClassDone<'s> {
    s: usize,
    nu: ColId,
    refs: Vec<(&'s Store<F>, ColId, ColLayout)>,
    cols: Vec<ColId>,
    /// The class columns in the public store ([`PUBLIC_STORE`]).
    public_cols: Vec<ColId>,
    lost: Vec<usize>,
}

/// The window function of the class loop (`paged.rs`'s numerator):
/// `(class, start, the pass's bands, the window's output, leave)`.
type WindowRows<'a> = dyn FnMut(usize, usize, &[Vec<F>], &mut [F], bool) -> crate::window::Offer + 'a;

/// A class's windows finished: the window left with the device collected
/// and written; the windows the device lost at a collect computed again by
/// a second pass over the class's bands — read as the first pass read
/// them, only the lost windows evaluated, none left — and only then the
/// class's columns released. A refusal at a collect is the only way here
/// to a second pass: by then the first pass had read later bands over the
/// lost window's.
#[allow(clippy::too_many_arguments)]
fn finish_class(
    done: ClassDone<'_>,
    wo: &mut WindowOut,
    scratch: &Store<F>,
    owned: &mut Owned<'_>,
    owned_public: &mut Option<Owned<'_>>,
    work: &mut [F],
    window: usize,
    reach: usize,
    window_rows: &mut WindowRows<'_>,
) -> Result<(), Error> {
    let ClassDone { s, nu, refs, cols, public_cols, mut lost } = done;
    st(wo.settle(scratch, nu, &mut lost))?;
    if !lost.is_empty() {
        let n = scratch.len(nu);
        let mut failed: Option<std::io::Error> = None;
        st(for_each_window_layout(&refs, window, reach, work, |start, band_rows| {
            if failed.is_some() || !lost.contains(&start) {
                return;
            }
            let len = window.min(n - start);
            let got = window_rows(s, start, band_rows, &mut wo.rows[..len], false);
            debug_assert_ne!(got, crate::window::Offer::Left);
            if let Err(e) = scratch.write(nu, start, &wo.rows[..len]) {
                failed = Some(e);
            }
            crate::window::count_redone();
        }))?;
        if let Some(e) = failed {
            return Err(Error::Store(e));
        }
    }
    for c in cols {
        owned.release(c);
    }
    if let Some(o) = owned_public.as_mut() {
        for c in public_cols {
            o.release(c);
        }
        // Its pool too: a second store's buffers and stages kept from class
        // to class beside the scratch's were the proof's peak (measured: 571 ->
        // 600 MiB at k=22 under 1 GiB).
        o.store.drain_buffers();
    } else {
        debug_assert!(public_cols.is_empty());
    }
    Ok(())
}

// ---- the RNG as the prover sees it ---------------------------------------------

/// The proof's RNG with, under a session, a position a checkpoint can
/// persist. `prove_paged` wraps any `RngCore + CryptoRng` (no position);
/// `prove_paged_resumable` wraps a `ResumableRng`.
trait ProverRng: RngCore + CryptoRng {
    /// The word position, or 0 without a session.
    fn word_pos(&self) -> u128;
    /// Rebuild from `seed` at `pos`.
    fn restore(&mut self, seed: [u8; 32], pos: u128);
}

struct PlainRng<'a, R: RngCore + CryptoRng>(&'a mut R);

impl<R: RngCore + CryptoRng> RngCore for PlainRng<'_, R> {
    fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }
    fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill_bytes(dest)
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.0.try_fill_bytes(dest)
    }
}
impl<R: RngCore + CryptoRng> CryptoRng for PlainRng<'_, R> {}
impl<R: RngCore + CryptoRng> ProverRng for PlainRng<'_, R> {
    fn word_pos(&self) -> u128 {
        0
    }
    fn restore(&mut self, _: [u8; 32], _: u128) {
        unreachable!("prove_paged: a resume needs a ResumableRng")
    }
}

struct SessionRng<'a, R: ResumableRng>(&'a mut R);

impl<R: ResumableRng> RngCore for SessionRng<'_, R> {
    fn next_u32(&mut self) -> u32 {
        self.0.next_u32()
    }
    fn next_u64(&mut self) -> u64 {
        self.0.next_u64()
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.fill_bytes(dest)
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.0.try_fill_bytes(dest)
    }
}
impl<R: ResumableRng> CryptoRng for SessionRng<'_, R> {}
impl<R: ResumableRng> ProverRng for SessionRng<'_, R> {
    fn word_pos(&self) -> u128 {
        self.0.word_pos()
    }
    fn restore(&mut self, seed: [u8; 32], pos: u128) {
        *self.0 = R::from_seed(seed);
        self.0.set_word_pos(pos);
    }
}

// ---- the transcript as the prover sees it --------------------------------------

/// The transcript, with the replay log a session keeps beside it: every
/// `common`/`write`/`squeeze` goes to both, so the log is exactly what
/// replays the transcript.
struct Tx<'a, T> {
    t: &'a mut T,
    log: Option<resume::ReplayLog>,
}

impl<T> Tx<'_, T>
where
    T: Transcript,
    F: Hashable<T::Hash> + Sampleable<T::Hash>,
    G1Projective: Hashable<T::Hash>,
{
    fn common_f(&mut self, f: &F) -> Result<(), Error> {
        self.t.common(f)?;
        if let Some(l) = &mut self.log {
            l.field::<T::Hash, F>(f, false);
        }
        Ok(())
    }
    fn write_f(&mut self, f: &F) -> Result<(), Error> {
        self.t.write(f)?;
        if let Some(l) = &mut self.log {
            l.field::<T::Hash, F>(f, true);
        }
        Ok(())
    }
    fn common_g(&mut self, g: &G1Projective) -> Result<(), Error> {
        self.t.common(g)?;
        if let Some(l) = &mut self.log {
            l.group::<T::Hash, G1Projective>(g, false);
        }
        Ok(())
    }
    fn write_g(&mut self, g: &G1Projective) -> Result<(), Error> {
        self.t.write(g)?;
        if let Some(l) = &mut self.log {
            l.group::<T::Hash, G1Projective>(g, true);
        }
        Ok(())
    }
    fn squeeze(&mut self) -> F {
        let c: F = self.t.squeeze_challenge();
        if let Some(l) = &mut self.log {
            l.squeeze::<T::Hash, F>(&c);
        }
        c
    }
}

// ---- the proof's columns ------------------------------------------------------

/// The scratch columns a proof owns. Every column is created (or adopted
/// from a stream that created it) and released through this, so that when
/// the prover returns early — a bad witness, a synthesis error, a store
/// failure — whatever is still live is released on the way out. On success
/// the prover releases the last columns itself and [`finish`](Owned::finish)
/// checks that nothing was forgotten. A panic releases nothing: the store's
/// lock may be the thing that panicked.
///
/// Under a session, a column that was live at the last checkpoint
/// (`inherited`) is not released when the prover says so but **deferred** to
/// the next checkpoint (the module doc's second rule).
struct Owned<'a> {
    store: &'a Store<F>,
    live: Vec<ColId>,
    session: bool,
    inherited: Vec<ColId>,
    deferred: Vec<ColId>,
}

impl<'a> Owned<'a> {
    fn new(store: &'a Store<F>, session: bool) -> Self {
        Owned { store, live: Vec::new(), session, inherited: Vec::new(), deferred: Vec::new() }
    }

    fn create(&mut self, len: usize) -> Result<ColId, Error> {
        let c = st(self.store.create(len))?;
        self.live.push(c);
        Ok(c)
    }

    /// A column a stream created in this store, now the proof's to release.
    fn adopt(&mut self, c: ColId) {
        self.live.push(c);
    }

    fn release(&mut self, c: ColId) {
        let i = self.live.iter().position(|&x| x == c).expect("prove_paged: released a column it does not own");
        self.live.swap_remove(i);
        if self.session && self.inherited.contains(&c) {
            self.deferred.push(c);
        } else {
            self.store.release(c);
        }
    }

    /// The checkpoint is durable: the deferred releases happen, and what is
    /// live now is what the next phase inherits.
    fn committed(&mut self) {
        for c in self.deferred.drain(..) {
            self.store.release(c);
        }
        self.inherited = self.live.clone();
    }

    fn finish(mut self) {
        debug_assert!(self.live.is_empty(), "prove_paged: {} columns still live at the end", self.live.len());
        self.release_all();
    }

    fn release_all(&mut self) {
        for c in self.live.drain(..).chain(self.deferred.drain(..)) {
            self.store.release(c);
        }
    }
}

impl Drop for Owned<'_> {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            self.release_all();
        }
    }
}

/// The prover's column bindings, by role — what a checkpoint records and a
/// resume rebinds.
#[derive(Clone, Default)]
struct Roles {
    instance: Vec<ColId>,
    advice: Vec<ColId>,
    compressed_input: Vec<ColId>,
    compressed_table: Vec<ColId>,
    permuted_input: Vec<ColId>,
    permuted_table: Vec<ColId>,
    zs: Vec<ColId>,
    lookup_products: Vec<ColId>,
    trash: Vec<ColId>,
    nu: Vec<ColId>,
    limbs: Vec<ColId>,
    derived: Vec<ColId>,
    h_poly: Option<ColId>,
}

impl Roles {
    fn entries(&self) -> Vec<(Role, ColId)> {
        let mut out = Vec::new();
        let mut push = |f: fn(u32) -> Role, v: &Vec<ColId>| {
            out.extend(v.iter().enumerate().map(|(i, &c)| (f(i as u32), c)));
        };
        push(Role::Instance, &self.instance);
        push(Role::Advice, &self.advice);
        push(Role::CompressedInput, &self.compressed_input);
        push(Role::CompressedTable, &self.compressed_table);
        push(Role::PermutedInput, &self.permuted_input);
        push(Role::PermutedTable, &self.permuted_table);
        push(Role::PermutationZ, &self.zs);
        push(Role::LookupProduct, &self.lookup_products);
        push(Role::Trash, &self.trash);
        push(Role::Nu, &self.nu);
        push(Role::Limb, &self.limbs);
        push(Role::DerivedKeyCoeff, &self.derived);
        if let Some(h) = self.h_poly {
            out.push((Role::HPoly, h));
        }
        out
    }

    /// The bindings a record carries. Every indexed role must be contiguous
    /// from 0.
    fn from_checkpoint(cp: &Checkpoint) -> Result<Roles, ResumeError> {
        let map = cp.roles();
        let seq = |f: fn(u32) -> Role| -> Result<Vec<ColId>, ResumeError> {
            let mut v = Vec::new();
            while let Some(&c) = map.get(&f(v.len() as u32)) {
                v.push(c);
            }
            let named = map.keys().filter(|r| std::mem::discriminant(*r) == std::mem::discriminant(&f(0))).count();
            if named != v.len() {
                return Err(ResumeError::State("a role's indices are not contiguous"));
            }
            Ok(v)
        };
        Ok(Roles {
            instance: seq(Role::Instance)?,
            advice: seq(Role::Advice)?,
            compressed_input: seq(Role::CompressedInput)?,
            compressed_table: seq(Role::CompressedTable)?,
            permuted_input: seq(Role::PermutedInput)?,
            permuted_table: seq(Role::PermutedTable)?,
            zs: seq(Role::PermutationZ)?,
            lookup_products: seq(Role::LookupProduct)?,
            trash: seq(Role::Trash)?,
            nu: seq(Role::Nu)?,
            limbs: seq(Role::Limb)?,
            derived: seq(Role::DerivedKeyCoeff)?,
            h_poly: map.get(&Role::HPoly).copied(),
        })
    }
}

// ---- witness collection into the page cache ----------------------------------

/// `Witness` (`line.rs`) with the advice behind a [`PagedAdvice`]: the same
/// checks in the same order, the cell landing in a page instead of a `Vec`.
struct PagedWitness<'a> {
    k: u32,
    phase: u8,
    advice: PagedAdvice<'a, F>,
    fractions: pnp_keygen::core::SparseFractions<F>,
    instances: &'a [&'a [F]],
    challenges: &'a HashMap<usize, F>,
    usable_rows: usize,
}

impl Assignment<F> for PagedWitness<'_> {
    fn enter_region<NR, N>(&mut self, _: N) where NR: Into<String>, N: FnOnce() -> NR {}
    fn exit_region(&mut self) {}
    fn annotate_column<A, AR>(&mut self, _: A, _: Column<Any>) where A: FnOnce() -> AR, AR: Into<String> {}
    fn push_namespace<NR, N>(&mut self, _: N) where NR: Into<String>, N: FnOnce() -> NR {}
    fn pop_namespace(&mut self, _: Option<String>) {}
    fn enable_selector<A, AR>(&mut self, _: A, _: &Selector, _: usize) -> Result<(), PlonkError>
    where A: FnOnce() -> AR, AR: Into<String> { Ok(()) }
    fn query_instance(&self, column: Column<Instance>, row: usize) -> Result<Value<F>, PlonkError> {
        if row >= self.usable_rows {
            return Err(PlonkError::NotEnoughRowsAvailable { current_k: self.k });
        }
        self.instances
            .get(column.index())
            .and_then(|c| c.get(row))
            .map(|v| Value::known(*v))
            .ok_or(PlonkError::BoundsFailure)
    }
    fn assign_advice<V, VR, A, AR>(&mut self, _: A, column: Column<Advice>, row: usize, to: V) -> Result<(), PlonkError>
    where V: FnOnce() -> Value<VR>, VR: Into<Rational<F>>, A: FnOnce() -> AR, AR: Into<String> {
        if self.phase != column.column_type().phase() {
            return Ok(());
        }
        if row >= self.usable_rows {
            return Err(PlonkError::NotEnoughRowsAvailable { current_k: self.k });
        }
        if column.index() >= self.advice.columns() || row >= self.advice.len() {
            return Err(PlonkError::BoundsFailure);
        }
        let value = known(to().into_field())?;
        let v = self.fractions.assign(column.index(), row, value.numerator(), value.denominator());
        self.advice
            .set(column.index(), row, v)
            .map_err(|e| PlonkError::Synthesis(format!("advice page cache: {e}")))
    }
    fn assign_fixed<V, VR, A, AR>(&mut self, _: A, _: Column<Fixed>, _: usize, _: V) -> Result<(), PlonkError>
    where V: FnOnce() -> Value<VR>, VR: Into<Rational<F>>, A: FnOnce() -> AR, AR: Into<String> { Ok(()) }
    fn copy(&mut self, _: Column<Any>, _: usize, _: Column<Any>, _: usize) -> Result<(), PlonkError> { Ok(()) }
    fn fill_from_row(&mut self, _: Column<Fixed>, _: usize, _: Value<Rational<F>>) -> Result<(), PlonkError> { Ok(()) }
    fn get_challenge(&self, c: Challenge) -> Value<F> {
        self.challenges.get(&c.index()).copied().map(Value::known).unwrap_or_else(Value::unknown)
    }
}

// ---- helpers over columns -----------------------------------------------------

/// `(store, column)` pairs for a list of ids in one store.
fn refs<'s>(store: &'s Store<F>, cols: &[ColId]) -> Vec<(&'s Store<F>, ColId)> {
    cols.iter().map(|&c| (store, c)).collect()
}

/// A copy of `src` as a new column of `owned`'s store, `block` rows at a time.
fn copy_col(src: (&Store<F>, ColId), owned: &mut Owned<'_>, block: usize) -> Result<ColId, Error> {
    let dst = owned.create(src.0.len(src.1))?;
    st(map_into_across(&[src], (owned.store, dst), block, |_, ins, out| out.copy_from_slice(ins[0])))?;
    Ok(dst)
}

/// One row of a column.
fn read_row(store: &Store<F>, col: ColId, row: usize) -> Result<F, Error> {
    let mut v = [F::ZERO];
    st(store.read(col, row, &mut v))?;
    Ok(v[0])
}

// ---- the session as the prover sees it ------------------------------------------

/// Where the run is relative to the record it resumed from.
#[derive(Copy, Clone, PartialEq, Eq)]
enum Progress {
    /// The phase must run from its start.
    Fresh,
    /// The phase must run from after `steps` of its sub-steps.
    Steps(u32),
    /// The phase is done; rebind its results.
    Done,
}

/// The resumed record, decoded: the record and the challenges its replay
/// squeezed, in order.
struct Resumed {
    cp: Checkpoint,
    squeezes: Vec<F>,
}

impl Resumed {
    fn progress(&self, phase: Phase) -> Progress {
        if self.cp.phase >= phase {
            Progress::Done
        } else if self.cp.phase.next() == phase {
            Progress::Steps(self.cp.step)
        } else {
            Progress::Fresh
        }
    }

    fn squeeze(&self, i: usize) -> Result<F, Error> {
        self.squeezes.get(i).copied().ok_or_else(|| resume_err(ResumeError::State("too few squeezes")))
    }
}

/// Write one checkpoint: the record from the prover's state, through the
/// session's sink; then the deferred releases. A test's `Interrupt` ends
/// the proof here.
#[allow(clippy::too_many_arguments)]
fn checkpoint<T, R>(
    session: &mut Session<'_>,
    phase: Phase,
    step: u32,
    tx: &Tx<'_, T>,
    rng: &R,
    random: Option<&RandomPoly>,
    roles: &Roles,
    scratch: &Store<F>,
    owned: &mut Owned<'_>,
) -> Result<(), Error>
where
    T: Transcript,
    R: ProverRng,
{
    if session.interrupt == Some(Interrupt::Before { phase, step }) {
        return Err(Error::Interrupted);
    }
    let layout = scratch.layout();
    let by_id: HashMap<u32, Role> = roles.entries().into_iter().map(|(r, c)| (c.raw(), r)).collect();
    let columns: Vec<LiveColumn> = layout
        .iter()
        .map(|l| LiveColumn { role: by_id.get(&l.id.raw()).copied(), id: l.id.raw(), off: l.off, len: l.len as u64, extent: l.extent as u64 })
        .collect();
    let cp = Checkpoint {
        phase,
        step,
        key_digest: session.key_digest,
        witness_digest: session.witness_digest,
        run_fingerprint: session.stats.run_fingerprint,
        rng_seed: session.seed,
        rng_word_pos: rng.word_pos(),
        random_seeds: random.map(|r| r.seeds().to_vec()).unwrap_or_default(),
        columns,
        log: tx.log.clone().unwrap_or_default(),
    };
    let record = cp.encode();
    // What the sink vouches for: the columns the resumed proof reads — the
    // bound ones. A deferred release is in the record so the reopened store
    // parks its space, but its bytes are nobody's: the interrupted phase may
    // have reused the region and re-sealed its chunks past the record's
    // generations, and a resume that trusted those would refuse them
    // ("stale") on the first sub-chunk write there. Unvouched chunks read
    // as never sealed after a reopen — zeros, no device read — which is
    // what a freshly created column expects of its rows.
    let vouched: Vec<pnp_store::ColumnLayout> = layout.iter().copied().filter(|l| by_id.contains_key(&l.id.raw())).collect();
    st(session.sink.checkpoint(phase, step, &record, &vouched))?;
    session.stats.checkpoints += 1;
    session.stats.last = Some((phase, step));
    owned.committed();
    if session.interrupt == Some(Interrupt::After { phase, step }) {
        return Err(Error::Interrupted);
    }
    Ok(())
}

/// The run fingerprint (`Checkpoint::run_fingerprint`): `k` and the circuit
/// shape — what fixes the phase structure and the roles' counts. Not the
/// budget, not the threads (the bytes do not depend on them).
fn run_fingerprint(key: &KeyHead, nb_committed_instances: usize, instances: &[&[F]]) -> [u8; 32] {
    use sha2::Digest;
    let cs = &key.circuit;
    let mut h = sha2::Sha256::new();
    h.update(b"pnp-resume-run\x01");
    for v in [
        key.k as u64,
        cs.num_advice as u64,
        cs.num_instance as u64,
        cs.num_challenges as u64,
        cs.lookups.len() as u64,
        cs.trashcans.len() as u64,
        cs.permutation_columns.len() as u64,
        cs.degree as u64,
        cs.blinding_factors as u64,
        key.fixed_lagrange.len() as u64,
        key.perm_lagrange.len() as u64,
        nb_committed_instances as u64,
        instances.len() as u64,
    ] {
        h.update(v.to_le_bytes());
    }
    for i in instances {
        h.update((i.len() as u64).to_le_bytes());
    }
    h.finalize().into()
}

// ---- the prover ---------------------------------------------------------------

/// The store the class forms of the key's own columns go to: the fixed and the
/// permutation columns' class columns — functions of the proving key alone,
/// which is public — written there instead of the scratch, where everything
/// derived from the witness stays. `None`, the default and every native host's,
/// is the one-scratch prover, byte for byte. The browser sets it to a store over
/// a plain host blob: the scratch there is sealed with XChaCha20-Poly1305 in
/// wasm (no AES instructions), and the key's columns' share of its volume need
/// not be. The proof's bytes do not depend on it.
///
/// The process's (the module's instance's), for every proof after the call
/// until the next; a store that is the proof's scratch is ignored. Only the
/// numerator uses it, and it releases every column it created there before
/// the phase's checkpoint: a resume starts it empty.
static PUBLIC_STORE: std::sync::Mutex<Option<std::sync::Arc<Store<F>>>> = std::sync::Mutex::new(None);

/// Set (or clear) the store for the key's own class forms ([`PUBLIC_STORE`]).
/// Returns the store it replaces.
pub fn set_public_store(store: Option<std::sync::Arc<Store<F>>>) -> Option<std::sync::Arc<Store<F>>> {
    std::mem::replace(&mut *PUBLIC_STORE.lock().unwrap_or_else(|e| e.into_inner()), store)
}

/// The store [`set_public_store`] set, if any.
pub fn public_store() -> Option<std::sync::Arc<Store<F>>> {
    PUBLIC_STORE.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// [`prove`] over a paged store: the same proof — byte for byte — with the
/// key's columns in `key_store` (a [`KeyHead`], from `install_pk` or
/// [`KeyHead::from_key`]), every witness polynomial in `scratch`, the SRS
/// read through `srs` (resident or the published file), and every block and
/// window size derived from `budget`. Nothing of size `n` is resident.
///
/// `instances` is one slice per instance column; the first
/// `nb_committed_instances` columns are sent to the verifier as commitments
/// rather than values, exactly as in [`prove`]. On return — `Ok` or `Err` —
/// every scratch column this proof created is released and the stores'
/// buffer pools are empty: a host's persistent scratch holds nothing between
/// proofs.
#[allow(clippy::too_many_arguments)]
pub fn prove_paged<C, T, R>(
    srs: &SrsSource,
    key: &KeyHead,
    key_store: &Store<F>,
    scratch: &Store<F>,
    budget: &Budget,
    circuit: &C,
    nb_committed_instances: usize,
    instances: &[&[F]],
    transcript: &mut T,
    rng: &mut R,
) -> Result<(), Error>
where
    C: PlonkCircuit<F>,
    T: Transcript,
    R: RngCore + CryptoRng,
    F: Hashable<T::Hash> + Sampleable<T::Hash>,
    G1Projective: Hashable<T::Hash>,
{
    let mut rng = PlainRng(rng);
    prove_paged_session(srs, key, key_store, scratch, budget, circuit, nb_committed_instances, instances, transcript, &mut rng, None)
}

/// [`prove_paged`] under a resumable [`Session`]: a checkpoint through the
/// session's sink after every phase boundary and every sub-step that moves a
/// live column, and — when the session carries a record — the transcript
/// replayed, the RNG restored, the columns rebound and the proof continued from
/// the record. The same bytes as the uninterrupted proof for the same seed; a
/// record that cannot be resumed safely is refused by name (`Error::Resume`)
/// and nothing is written.
///
/// `rng` is the proof's RNG as the caller built it from `session.seed`; on a
/// resume the prover rebuilds it from the record's seed and position. On a
/// resume `scratch` must have been opened with the record's layout
/// (`Checkpoint::layout`, `Store::open`).
#[allow(clippy::too_many_arguments)]
pub fn prove_paged_resumable<C, T, R>(
    srs: &SrsSource,
    key: &KeyHead,
    key_store: &Store<F>,
    scratch: &Store<F>,
    budget: &Budget,
    circuit: &C,
    nb_committed_instances: usize,
    instances: &[&[F]],
    transcript: &mut T,
    rng: &mut R,
    session: &mut Session<'_>,
) -> Result<(), Error>
where
    C: PlonkCircuit<F>,
    T: Transcript,
    R: ResumableRng,
    F: Hashable<T::Hash> + Sampleable<T::Hash>,
    G1Projective: Hashable<T::Hash>,
{
    let mut rng = SessionRng(rng);
    prove_paged_session(srs, key, key_store, scratch, budget, circuit, nb_committed_instances, instances, transcript, &mut rng, Some(session))
}

#[allow(clippy::too_many_arguments)]
fn prove_paged_session<C, T, R>(
    srs: &SrsSource,
    key: &KeyHead,
    key_store: &Store<F>,
    scratch: &Store<F>,
    budget: &Budget,
    circuit: &C,
    nb_committed_instances: usize,
    instances: &[&[F]],
    transcript: &mut T,
    rng: &mut R,
    session: Option<&mut Session<'_>>,
) -> Result<(), Error>
where
    C: PlonkCircuit<F>,
    T: Transcript,
    R: ProverRng,
    F: Hashable<T::Hash> + Sampleable<T::Hash>,
    G1Projective: Hashable<T::Hash>,
{
    // The stores' traffic is the proof's progress: the scratch's and the key
    // index's, on for the prover, off again whichever way it returns. The SRS
    // bases are read from the published file, not a store, and are not counted.
    scratch.report_progress(true);
    key_store.report_progress(true);
    // The key's class forms' store, unless it is one of the proof's own.
    let public = public_store().filter(|p| !std::ptr::eq(&**p, scratch) && !std::ptr::eq(&**p, key_store));
    if let Some(p) = &public {
        p.report_progress(true);
    }
    let r = prove_paged_body(srs, key, key_store, scratch, public.as_deref(), budget, circuit, nb_committed_instances, instances, transcript, rng, session);
    scratch.report_progress(false);
    key_store.report_progress(false);
    scratch.drain_buffers();
    key_store.drain_buffers();
    if let Some(p) = &public {
        p.report_progress(false);
        p.drain_buffers();
    }
    if let Some(p) = srs.paged() {
        p.drain_buffers();
    }
    r
}

#[allow(clippy::too_many_arguments)]
fn prove_paged_body<C, T, R>(
    srs: &SrsSource,
    key: &KeyHead,
    key_store: &Store<F>,
    scratch: &Store<F>,
    public: Option<&Store<F>>,
    budget: &Budget,
    circuit: &C,
    nb_committed_instances: usize,
    instances: &[&[F]],
    transcript: &mut T,
    rng: &mut R,
    mut session: Option<&mut Session<'_>>,
) -> Result<(), Error>
where
    C: PlonkCircuit<F>,
    T: Transcript,
    R: ProverRng,
    F: Hashable<T::Hash> + Sampleable<T::Hash>,
    G1Projective: Hashable<T::Hash>,
{
    pnp_accel::execution::checkpoint();
    let memory = crate::diagnostics::Trace::start();
    memory.record("proof.start");
    let cs = &key.circuit;
    let domain = &key.domain;
    let n = 1usize << key.k;
    let bf = cs.blinding_factors;
    let unusable_rows_start = n - (bf + 1);
    // The multi-open pads every polynomial to `2^srs.k` and sums them with
    // the `n`-row ones: the resident prover asserts the two agree there, this
    // one up front.
    assert_eq!(srs.k(), key.k, "prove_paged: the SRS is 2^{} and the key 2^{}", srs.k(), key.k);
    assert!(cs.degree >= 3);

    if instances.len() != cs.num_instance || instances.len() < nb_committed_instances {
        return Err(Error::Instances("wrong number of instance columns"));
    }
    // An instance column with no nonzero value is the zero column in every
    // form it takes here — its coefficients, each of its class columns —
    // and a scratch column never written reads as exactly that (a chunk
    // never sealed is zeros without a device call or the cipher). So such a
    // column is never written, never transformed and never copied: the one
    // column stands for all its forms. Both transaction sources leave the
    // committed instance column empty, which made it an IFFT and a
    // transform a class of `n` zeros in every proof. Recomputed from the
    // instances on a resume (the run's fingerprint binds them).
    let zero_instance: Vec<bool> = instances.iter().map(|v| v.iter().all(|x| x.is_zero_vartime())).collect();

    // -- sizes, all from the budget
    let gpu_cap = crate::native_plan::gpu_bytes();
    // The MSM block for one column, and for K committed together.
    let msm_block = budget.msm_block_rows_for(n, 1);
    let msm_block_for = |columns: usize| budget.msm_block_rows_for(n, columns);
    // Each lookup's permuted pair, and the products, two a stream: only
    // where a column of `2n` rows would be one block (then a pair is one
    // block at `msm_block`, and holds less than that column). Below that a
    // pair would stream in blocks of half the rows — no request saved, the
    // CPU's per-block cost paid twice — or hold a block more than a larger
    // `n` does.
    let pairs = budget.commits_in_pairs(n);
    let permute_block = budget.permute_block_rows(n);
    let sort_runs = budget.sort_run_rows();
    let plans = NumeratorPlans::compile(cs);
    let reach = plans.reach(bf);
    let chunk_len = cs.degree - 2;
    // The row maps that hold several columns a block: a permutation product
    // reads its set's columns and their permutations beside its output, a
    // lookup product four columns and its output, a linear combination
    // (`axpy`, the `h` fold) two and its output.
    let products_block = budget.row_block_rows(n, 2 * chunk_len + 1);
    let lookup_products_block = budget.row_block_rows(n, 5);
    let lincomb_block = budget.row_block_rows(n, 3);
    let n_products = cs.permutation_columns.chunks(chunk_len).count();
    let n_fixed = key.fixed_lagrange.len();
    let n_perm = key.perm_lagrange.len();
    let bands = n_fixed + cs.num_advice + cs.num_instance + n_perm + n_products + 3 * cs.lookups.len() + cs.trashcans.len();
    let host_window = budget.window_rows(bands, reach).min(n);
    let tile = if crate::window::available() {
        crate::native_plan::window_rows(host_window, n, bands, reach, gpu_cap)
    } else { None };
    let window = tile.unwrap_or(host_window);
    let original = budget.block_rows(n);
    let candidate = crate::native_plan::fft_rows(original, gpu_cap);
    let public_col = key.fixed_coeff.first().or(key.perm_coeff.first()).copied();
    let block = match public_col {
        Some(col) if candidate != original && session.is_none() => {
            let transformed = if key.forms() == Forms::WithClasses { bands - n_fixed - n_perm } else { bands };
            // What the prover would leave a class column in at each block
            // the probe tries: its transform is the one timed.
            crate::native_plan::choose_fft(domain, (key_store, col), scratch, original, candidate, |rows| {
                class_laid(class_layout_at(n, rows, window, reach, transformed, tile.is_some()), window, transformed)
            })
        }
        _ => candidate,
    };
    let log_block = block.trailing_zeros();
    // Each product's commitment streamed from its scan, at the scan step
    // the budget gives (`Budget::product_streams`: where the scan's blocks
    // and the commitment's fit together under the floor), on a backend that
    // commits a block while the scan computes the next — elsewhere nothing
    // overlaps and the step is only shorter. The rule reads the phase terms
    // only, not the scratch estimate the point sets size.
    let shape = PhaseShape { bands, reach, advice: cs.num_advice, lookups: cs.lookups.len(), degree: cs.degree, point_sets: 0 };
    let product_mode = product_streams_mode();
    let native_products = if gpu_cap > 0 && matches!(product_mode, ProductStreams::Device) {
        budget.native_product_tiles(n, &shape, gpu_cap)
    } else { None };
    let (products_stream, lookup_products_stream) = match (product_mode, native_products) {
        (_, Some((_, perm, lookup))) => (perm, lookup),
        (ProductStreams::Forced, _) if !pairs && n >= 2 * msm_block => {
            (Some(products_block.min(msm_block)), Some(lookup_products_block.min(msm_block)))
        }
        (ProductStreams::Rule, _) => budget.product_streams(n, &shape),
        (ProductStreams::Device, _) if crate::stream::blocks_in_flight() => budget.product_streams(n, &shape),
        _ => (None, None),
    };
    if std::env::var_os("PNP_TRACE_STAGES").is_some() {
        // The blocked transforms' split by part, for the lines below the
        // stages made of transforms (never on on wasm32).
        pnp_domain::device::parts::enable(true);
        eprintln!("PNP_NATIVE_PLAN gpu_bytes={gpu_cap} fft_log={log_block} window_rows={window} window_overlap={} product_tile={:?}",
            tile.is_some(), native_products.map(|p| p.0));
        eprintln!(
            "PNP_PAGED k={} block={block} window={window} msm_block={msm_block} (advice {}) permute_block={permute_block} products_block={products_block} lookup_products_block={lookup_products_block} lincomb_block={lincomb_block} sort_runs={sort_runs} reach={reach} bands={bands} products_stream={products_stream:?} lookup_products_stream={lookup_products_stream:?}",
            key.k,
            msm_block_for(cs.num_advice)
        );
    }
    // The transform scratch: two blocks, allocated once — at the first
    // transform, after the lookup permutation's sort has had the budget to
    // itself — reused by every blocked transform of the proof (a fresh
    // allocation per transform fragments dlmalloc), and freed after the last of
    // them, the quotient's: the limbs' commitment, the evaluations and the
    // multi-open run without it.
    let mut fft_scratch: Vec<F> = Vec::new();
    // The proof's scratch columns, released on every exit.
    let resumable = session.is_some();
    let mut owned = Owned::new(scratch, resumable);
    // The bindings, by role.
    let mut roles = Roles::default();
    // The pooled blocks of a stretch of passes, freed: at a phase boundary
    // (the next phase's blocks are another size) and on either side of a
    // commitment that would otherwise stack its scalar block, its bases and
    // its copies on the blocks the passes before it left pooled.
    let paged_srs = srs.paged();
    let drain_pools = || {
        scratch.drain_buffers();
        key_store.drain_buffers();
        if let Some(p) = paged_srs {
            p.drain_buffers();
        }
    };
    // A phase boundary: the pools drained, the stage timer read.
    let phase_done = |name: &str, t: Option<std::time::Instant>| {
        drain_pools();
        stage(name, t);
    };
    // The transcript, logged under a session.
    let mut tx = Tx { t: transcript, log: session.as_ref().map(|_| resume::ReplayLog::new()) };
    // The random polynomial, from the Vanishing phase on.
    let mut random: Option<RandomPoly> = None;

    // -- the session: the fingerprint, and the record to resume from
    let mut resumed: Option<Resumed> = None;
    if let Some(s) = session.as_deref_mut() {
        s.stats.run_fingerprint = run_fingerprint(key, nb_committed_instances, instances);
        if let Some(cp) = s.resume.take() {
            if cp.key_digest != s.key_digest {
                return Err(resume_err(ResumeError::Mismatch("key digest")));
            }
            if cp.witness_digest != s.witness_digest {
                return Err(resume_err(ResumeError::Mismatch("witness digest")));
            }
            if cp.run_fingerprint != s.stats.run_fingerprint {
                return Err(resume_err(ResumeError::Mismatch("run fingerprint")));
            }
            if cp.phase == Phase::Done {
                return Err(resume_err(ResumeError::State("phase")));
            }
            // The scratch is exactly the record's columns.
            let have = scratch.layout();
            let want = cp.layout();
            if have != want {
                return Err(resume_err(ResumeError::Layout(format!("{} columns in the store, {} in the record", have.len(), want.len()))));
            }
            for c in &want {
                if c.len != n {
                    return Err(resume_err(ResumeError::Layout(format!("column {} is {} rows, not n", c.id.raw(), c.len))));
                }
            }
            // The transcript by replay, the RNG by position, the columns by
            // role; a column with no role is a deferred release.
            let (t, squeezes) = cp.log.replay_into::<T, F, G1Projective>(T::init()).map_err(resume_err)?;
            *tx.t = t;
            tx.log = Some(cp.log.clone());
            rng.restore(cp.rng_seed, cp.rng_word_pos);
            s.seed = cp.rng_seed;
            roles = Roles::from_checkpoint(&cp).map_err(resume_err)?;
            let bound: Vec<ColId> = roles.entries().into_iter().map(|(_, c)| c).collect();
            for c in &want {
                if bound.contains(&c.id) {
                    owned.adopt(c.id);
                } else {
                    scratch.release(c.id);
                }
            }
            owned.committed();
            if cp.phase >= Phase::Vanishing {
                random = Some(RandomPoly::from_seeds(cp.random_seeds.clone(), n).ok_or_else(|| resume_err(ResumeError::State("random seeds")))?);
            }
            s.stats.resumed_from = Some((cp.phase, cp.step));
            memory.record("resume.restored");
            resumed = Some(Resumed { cp, squeezes });
        }
    }
    let progress = |phase: Phase| resumed.as_ref().map_or(Progress::Fresh, |r| r.progress(phase));
    macro_rules! ckpt {
        ($phase:expr, $step:expr) => {
            if let Some(s) = session.as_deref_mut() {
                checkpoint(s, $phase, $step, &tx, &*rng, random.as_ref(), &roles, scratch, &mut owned)?;
            }
        };
    }
    let squeezes_before_theta = cs.num_challenges;
    // At the last record every column is released: no binding to check.
    let all_done = progress(Phase::MultiOpen) == Progress::Done;

    // -- vk into the transcript
    let t_instances = stage_start();
    if progress(Phase::Instances) != Progress::Done {
        tx.common_f(&key.transcript_repr)?;
        // -- instances
        // Lagrange form now; the coefficient form replaces it at the
        // boundary where the resident prover drops `instance_values`.
        let mut instance_cols: Vec<ColId> = Vec::with_capacity(instances.len());
        for (i, values) in instances.iter().enumerate() {
            let committed = i < nb_committed_instances;
            if values.len() > unusable_rows_start {
                return Err(Error::Instances("instance column longer than the usable rows"));
            }
            if !committed {
                tx.common_f(&F::from_u128(values.len() as u128))?;
            }
            let col = owned.create(n)?;
            if !zero_instance[i] {
                st(scratch.write(col, 0, values))?;
            }
            if !committed {
                for v in values.iter() {
                    tx.common_f(v)?;
                }
            }
            if committed {
                tx.common_g(&st(srs.commit_col(Basis::Lagrange, scratch, col, msm_block))?)?;
            }
            instance_cols.push(col);
        }
        roles.instance = instance_cols;
        phase_done("instances", t_instances);
        ckpt!(Phase::Instances, 0);
    } else if !all_done && roles.instance.len() != instances.len() {
        return Err(resume_err(ResumeError::Column(Role::Instance(roles.instance.len() as u32))));
    }

    let t_advice = stage_start();
    memory.record("advice.start");
    // -- advice, phase by phase
    let (upstream_cs, config) = lower::configure_with_params::<F, C>(circuit.params());
    let constants = upstream_cs.constants().clone();
    let max_phase = cs.advice_phase.iter().chain(cs.challenge_phase.iter()).copied().max().unwrap_or(0);
    let unblinded: BTreeSet<usize> = cs.unblinded_advice.iter().copied().collect();
    let challenges: Vec<F>;
    let theta: F;
    if progress(Phase::Advice) != Progress::Done {
        let mut advice_cols: Vec<Option<ColId>> = vec![None; cs.num_advice];
        let mut challenges_by_index: HashMap<usize, F> = HashMap::new();
        for phase in 0..=max_phase {
            pnp_accel::execution::checkpoint();
            let column_indices: BTreeSet<usize> = cs
                .advice_phase
                .iter()
                .enumerate()
                .filter_map(|(i, p)| (*p == phase).then_some(i))
                .collect();
            let mut witness = PagedWitness {
                k: key.k,
                phase,
                advice: PagedAdvice::new(scratch, n, cs.num_advice),
                fractions: Default::default(),
                instances,
                challenges: &challenges_by_index,
                usable_rows: unusable_rows_start,
            };
            if let Err(e) = C::FloorPlanner::synthesize(&mut witness, circuit, config.clone(), constants.clone()) {
                // The columns the cache's evicted pages had reached are released
                // here; everything older, by `owned`.
                witness.advice.abandon();
                return Err(Error::Synthesis(format!("{e:?}")));
            }
            memory.record("advice.synthesized");
            // the fractions: one batch inversion, cells in `(column, row)`
            // order, each multiplied in place.
            let PagedWitness { advice: mut pages, fractions, .. } = witness;
            let mut failed: Option<std::io::Error> = None;
            fractions.resolve_with(|col, row, inv| {
                if failed.is_none() {
                    if let Err(e) = pages.update(col, row, |x| *x *= inv) {
                        failed = Some(e);
                    }
                }
            });
            memory.record("advice.fractions.done");
            // the blinding tail: `bf + 1` draws per column, the phase's columns
            // in ascending order, rows `[n − bf − 1, n)`.
            if failed.is_none() {
                for &column in &column_indices {
                    if !unblinded.contains(&column) {
                        let tail: Vec<F> = (0..bf + 1).map(|_| F::random(&mut *rng)).collect();
                        if let Err(e) = pages.write_tail(column, unusable_rows_start, &tail) {
                            failed = Some(e);
                            break;
                        }
                    }
                }
            }
            // a configured but never assigned column is still committed (as
            // zeros) and takes its place in column order.
            let ids = if failed.is_none() { pages.flush_all() } else { Err(failed.take().expect("failed")) };
            let ids = match ids {
                Ok(ids) => ids,
                Err(e) => {
                    pages.abandon();
                    return Err(Error::Store(e));
                }
            };
            drop(pages);
            for id in ids.iter().flatten() {
                owned.adopt(*id);
            }
            let mut cols: Vec<ColId> = Vec::with_capacity(column_indices.len());
            for &column in &column_indices {
                cols.push(match ids[column] {
                    Some(id) => id,
                    None => owned.create(n)?,
                });
            }
            // commitments in column order, then the writes.
            let commitments = st(srs.commit_cols(Basis::Lagrange, scratch, &cols, msm_block_for(cols.len())))?;
            for c in &commitments {
                tx.write_g(c)?;
            }
            for (column, col) in column_indices.iter().zip(cols) {
                advice_cols[*column] = Some(col);
            }
            // the phase's challenges, in challenge-index order.
            for (index, p) in cs.challenge_phase.iter().enumerate() {
                if *p == phase {
                    let existing = challenges_by_index.insert(index, tx.squeeze());
                    assert!(existing.is_none());
                }
            }
        }
        assert_eq!(challenges_by_index.len(), cs.num_challenges);
        challenges = (0..cs.num_challenges).map(|i| challenges_by_index[&i]).collect();
        roles.advice = advice_cols.into_iter().map(|c| c.expect("every advice column has a phase")).collect();
        // `theta`: the first squeeze of the lookup argument, taken here so the
        // boundary's record carries it (the transcript order is the same:
        // nothing is absorbed between).
        theta = tx.squeeze();
        phase_done("advice", t_advice);
        memory.record("advice.done");
        ckpt!(Phase::Advice, 0);
    } else {
        let r = resumed.as_ref().expect("done means resumed");
        if !all_done && roles.advice.len() != cs.num_advice {
            return Err(resume_err(ResumeError::Column(Role::Advice(roles.advice.len() as u32))));
        }
        // The squeezes, in the order the live phase made them: the
        // challenges by index (each phase's in index order — index order
        // overall, since a challenge's phase is fixed), then `theta`.
        let mut by_phase: Vec<(usize, usize)> = cs.challenge_phase.iter().enumerate().map(|(i, p)| (*p as usize, i)).collect();
        by_phase.sort();
        let mut ch = vec![F::ZERO; cs.num_challenges];
        for (k, (_, index)) in by_phase.into_iter().enumerate() {
            ch[index] = r.squeeze(k)?;
        }
        challenges = ch;
        theta = r.squeeze(squeezes_before_theta)?;
    }

    // The Lagrange forms the row-local phases read: the key's from the
    // index, the witness's from scratch.
    // A fixed column only gates read has no Lagrange form in the index
    // (`pnp_keygen::lagrange_readers`): `None`, which no reader here names.
    let fixed_lag: Vec<Option<ColRef<'_, F>>> = key.fixed_lagrange.iter().map(|c| c.map(|c| (key_store, c))).collect();
    let advice_lag = refs(scratch, &roles.advice);
    let instance_lag = refs(scratch, &roles.instance);

    let t_lookup_permute = stage_start();
    // -- lookups: permuted pairs
    let beta: F;
    let gamma: F;
    if progress(Phase::LookupPermute) != Progress::Done {
        roles.compressed_input.clear();
        roles.compressed_table.clear();
        roles.permuted_input.clear();
        roles.permuted_table.clear();
        // The phase's split, for the trace and the hosts' sub-stage marks
        // (`pnp_accel::progress::mark`): the pairing (the two sorts, the
        // two passes) and the two commitments, per lookup.
        let (mut ms_paired, mut ms_committed) = (0.0f64, 0.0f64);
        for (li, l) in cs.lookups.iter().enumerate() {
            pnp_accel::execution::checkpoint();
            let compressed_input = owned.create(n)?;
            st(compress_windowed(&l.inputs, theta, n, &fixed_lag, &advice_lag, &instance_lag, &challenges, reach, window, (scratch, compressed_input)))?;
            let compressed_table = owned.create(n)?;
            st(compress_windowed(&l.tables, theta, n, &fixed_lag, &advice_lag, &instance_lag, &challenges, reach, window, (scratch, compressed_table)))?;
            // `Missing` is `permute_pair`'s `Err(())`: before any draw. The pads
            // — `bf + 1` for the input, then `bf + 1` for the table — follow.
            // The permutation's passes run at their own block (224 bytes a row)
            // and its sort runs have the budget's quarter: the compression's
            // pooled bands are freed first, so the window and the sort never
            // coexist, as the budget assumes. The stream releases its own
            // columns on either error.
            scratch.drain_buffers();
            key_store.drain_buffers();
            let t_pair = stage_start();
            let (permuted_input, permuted_table) =
                permute_pair_streamed(scratch, compressed_input, compressed_table, n, bf, rng, sort_runs, permute_block).map_err(|e| match e {
                    PermuteError::Missing => Error::LookupFailure,
                    PermuteError::Io(e) => Error::Store(e),
                })?;
            if let Some(t) = t_pair {
                ms_paired += t.elapsed().as_secs_f64() * 1e3;
            }
            pnp_accel::progress::mark("lookups.permute.paired", li as u64);
            owned.adopt(permuted_input);
            owned.adopt(permuted_table);
            let t_commit = stage_start();
            // The pair as one stream where the budget pairs (`commit_paired`):
            // one request where there were two. Nothing is drawn or absorbed
            // between the two points, which are written in their order.
            let pair = commit_paired(srs, scratch, &[permuted_input, permuted_table], msm_block, pairs)?;
            if let Some(t) = t_commit {
                ms_committed += t.elapsed().as_secs_f64() * 1e3;
            }
            pnp_accel::progress::mark("lookups.permute.committed", li as u64);
            tx.write_g(&pair[0])?;
            tx.write_g(&pair[1])?;
            roles.compressed_input.push(compressed_input);
            roles.compressed_table.push(compressed_table);
            roles.permuted_input.push(permuted_input);
            roles.permuted_table.push(permuted_table);
        }
        // taken at the boundary, for its record.
        beta = tx.squeeze();
        gamma = tx.squeeze();
        if t_lookup_permute.is_some() {
            eprintln!("PNP_STAGE lookup_permute.paired {ms_paired:.3} ms");
            eprintln!("PNP_STAGE lookup_permute.committed {ms_committed:.3} ms");
        }
        phase_done("lookup_permute", t_lookup_permute);
        memory.record("lookups.permute.done");
        ckpt!(Phase::LookupPermute, 0);
    } else {
        let r = resumed.as_ref().expect("done means resumed");
        if !all_done && (roles.permuted_input.len() != cs.lookups.len() || roles.permuted_table.len() != cs.lookups.len()) {
            return Err(resume_err(ResumeError::Column(Role::PermutedInput(roles.permuted_input.len() as u32))));
        }
        beta = r.squeeze(squeezes_before_theta + 1)?;
        gamma = r.squeeze(squeezes_before_theta + 2)?;
    }

    let t_permutation = stage_start();
    // -- permutation products
    if progress(Phase::Permutation) != Progress::Done {
        // The first transform is next: the scratch, once.
        fft_scratch.resize(2 * block, F::ZERO);
        let omega = domain.omega();
        let mut deltaomega = F::ONE;
        let mut last_z = F::ONE;
        roles.zs.clear();
        let perm_lag = refs(key_store, &key.perm_lagrange);
        // Two products a stream where the budget pairs (`commit_paired`): a
        // product's commitment and its IFFT wait for the next product, whose
        // scan reads neither (`last_z` is a value of the first's) and draws
        // after the first's.
        let mut pending: Vec<ColId> = Vec::with_capacity(2);
        let mut sets = cs.permutation_columns.chunks(chunk_len).zip(perm_lag.chunks(chunk_len)).peekable();
        while let Some((columns, perms)) = sets.next() {
            pnp_accel::execution::checkpoint();
            let z = owned.create(n)?;
            if let Some(step) = products_stream {
                // The scan is the commitment's block source: each MSM block
                // of `z` is scanned, written and handed over in turn, its
                // `bf` draws in the last after every scan row, and the
                // commitment written where it is written below.
                let mut scan = st(PermutationScan::new(
                    columns, perms, &fixed_lag, &advice_lag, &instance_lag,
                    beta, gamma, omega, &mut deltaomega, last_z, n, bf, step, (scratch, z),
                ))?;
                let mut produce = |start, buf: &mut [F]| scan.rows(start, buf, &mut *rng);
                let c = st(match native_products {
                    Some((tile, _, _)) => srs.commit_product_tiles(Basis::Lagrange, scratch, z, tile, &mut produce),
                    None => srs.commit_col_produced(Basis::Lagrange, scratch, z, msm_block, &mut produce),
                })?;
                last_z = st(scan.last_z())?;
                // The scan's blocks go before the product's transform: its
                // phase holds the twiddles beside neither the stream nor
                // the commitment (`Budget::phases`).
                drop(scan);
                crate::stream::note_product_streamed();
                tx.write_g(&c)?;
                st(domain.lagrange_to_coeff_col(scratch, z, log_block, &mut fft_scratch))?;
                roles.zs.push(z);
                continue;
            }
            // `bf` draws after the scan; `last_z` read back from row `n − bf − 1`.
            last_z = st(permutation_product_streamed(
                columns, perms, &fixed_lag, &advice_lag, &instance_lag,
                beta, gamma, omega, &mut deltaomega, last_z, n, bf, rng, products_block, (scratch, z),
            ))?;
            pending.push(z);
            if pairs && pending.len() < 2 && sets.peek().is_some() {
                continue;
            }
            for c in commit_paired(srs, scratch, &pending, msm_block, pairs)? {
                tx.write_g(&c)?;
            }
            // The Lagrange `z` is consumed by its IFFT, as `lag_to_coeff(domain, z)`
            // (a column born in this phase: in place is safe under a session).
            for z in pending.drain(..) {
                st(domain.lagrange_to_coeff_col(scratch, z, log_block, &mut fft_scratch))?;
                roles.zs.push(z);
            }
        }
        phase_done("permutation", t_permutation);
        memory.record("products.done");
        ckpt!(Phase::Permutation, 0);
    } else if !all_done && roles.zs.len() != n_products {
        return Err(resume_err(ResumeError::Column(Role::PermutationZ(roles.zs.len() as u32))));
    }

    let t_lookup_product = stage_start();
    // -- lookup products
    if progress(Phase::LookupProduct) != Progress::Done {
        if fft_scratch.is_empty() {
            fft_scratch.resize(2 * block, F::ZERO);
        }
        roles.lookup_products.clear();
        // Two products a stream, as the permutation's: a lookup's product
        // reads its own four columns, never the product before it.
        let mut pending: Vec<ColId> = Vec::with_capacity(2);
        for l in 0..cs.lookups.len() {
            pnp_accel::execution::checkpoint();
            let z = owned.create(n)?;
            if let Some(step) = lookup_products_stream {
                // Streamed from its scan, as a permutation product.
                let mut scan = st(LookupScan::new(
                    (scratch, roles.compressed_input[l]), (scratch, roles.compressed_table[l]),
                    (scratch, roles.permuted_input[l]), (scratch, roles.permuted_table[l]),
                    beta, gamma, n, bf, step, (scratch, z),
                ))?;
                let mut produce = |start, buf: &mut [F]| scan.rows(start, buf, &mut *rng);
                let c = st(match native_products {
                    Some((tile, _, _)) => srs.commit_product_tiles(Basis::Lagrange, scratch, z, tile, &mut produce),
                    None => srs.commit_col_produced(Basis::Lagrange, scratch, z, msm_block, &mut produce),
                })?;
                drop(scan);
                crate::stream::note_product_streamed();
                tx.write_g(&c)?;
                st(domain.lagrange_to_coeff_col(scratch, z, log_block, &mut fft_scratch))?;
                roles.lookup_products.push(z);
                continue;
            }
            st(lookup_product_streamed(
                (scratch, roles.compressed_input[l]), (scratch, roles.compressed_table[l]),
                (scratch, roles.permuted_input[l]), (scratch, roles.permuted_table[l]),
                beta, gamma, n, bf, rng, lookup_products_block, (scratch, z),
            ))?;
            pending.push(z);
            if pairs && pending.len() < 2 && l + 1 < cs.lookups.len() {
                continue;
            }
            for c in commit_paired(srs, scratch, &pending, msm_block, pairs)? {
                tx.write_g(&c)?;
            }
            for z in pending.drain(..) {
                st(domain.lagrange_to_coeff_col(scratch, z, log_block, &mut fft_scratch))?;
                roles.lookup_products.push(z);
            }
        }
        // The compressed Lagrange forms served the permutation and the
        // product and are read no more: released before the boundary, so
        // the record does not carry them.
        for c in roles.compressed_input.drain(..).chain(roles.compressed_table.drain(..)) {
            owned.release(c);
        }
        phase_done("lookup_product", t_lookup_product);
        memory.record("lookups.products.done");
        ckpt!(Phase::LookupProduct, 0);
    } else if !all_done && roles.lookup_products.len() != cs.lookups.len() {
        return Err(resume_err(ResumeError::Column(Role::LookupProduct(roles.lookup_products.len() as u32))));
    }

    // -- the permuted columns become their own coefficient forms (the
    // resident `permuted_input_poly`), trash, vanishing
    let t_vanishing = stage_start();
    let trash_challenge: F;
    let y: F;
    match progress(Phase::Vanishing) {
        Progress::Done => {
            let r = resumed.as_ref().expect("done means resumed");
            trash_challenge = r.squeeze(squeezes_before_theta + 3)?;
            y = r.squeeze(squeezes_before_theta + 4)?;
            if !all_done && roles.trash.len() != cs.trashcans.len() {
                return Err(resume_err(ResumeError::Column(Role::Trash(roles.trash.len() as u32))));
            }
        }
        p => {
            if fft_scratch.is_empty() {
                fft_scratch.resize(2 * block, F::ZERO);
            }
            let steps_done = match p {
                Progress::Steps(s) => s,
                _ => 0,
            };
            // Sub-steps: input then table per lookup, each moved out of
            // place under a session and recorded, in place otherwise.
            let mut step = 0u32;
            for l in 0..cs.lookups.len() {
                for which in 0..2 {
                    step += 1;
                    if step <= steps_done {
                        continue;
                    }
                    let src = if which == 0 { roles.permuted_input[l] } else { roles.permuted_table[l] };
                    if resumable {
                        let dst = owned.create(n)?;
                        st(domain.lagrange_to_coeff_col_across((scratch, src), (scratch, dst), log_block, &mut fft_scratch))?;
                        if which == 0 {
                            roles.permuted_input[l] = dst;
                        } else {
                            roles.permuted_table[l] = dst;
                        }
                        owned.release(src);
                        drain_pools();
                        ckpt!(Phase::LookupProduct, step);
                    } else {
                        st(domain.lagrange_to_coeff_col(scratch, src, log_block, &mut fft_scratch))?;
                    }
                }
            }
            if steps_done > step {
                return Err(resume_err(ResumeError::State("step past the phase's sub-steps")));
            }
            // -- trash
            trash_challenge = tx.squeeze();
            roles.trash.clear();
            for t in &cs.trashcans {
                let compressed = owned.create(n)?;
                st(compress_windowed(&t.constraints, trash_challenge, n, &fixed_lag, &advice_lag, &instance_lag, &challenges, reach, window, (scratch, compressed)))?;
                let c = st(srs.commit_col(Basis::Lagrange, scratch, compressed, msm_block))?;
                tx.write_g(&c)?;
                st(domain.lagrange_to_coeff_col(scratch, compressed, log_block, &mut fft_scratch))?;
                roles.trash.push(compressed);
            }
            // -- vanishing: the random polynomial as its seeds
            // `ceil(n / 4096)` seeds drawn serially, in order; the chunks are
            // regenerated for the commitment here, the evaluation at `x` and the
            // multi-open's term — never a column.
            let rp = RandomPoly::draw_seeds(n, rng);
            let random_msm_block = msm_block.max(SEED_CHUNK).next_multiple_of(SEED_CHUNK);
            // `rp.block` is a function of `start` alone: the stream can go
            // back to a block, so a backend may leave one in flight.
            let random_commitment = st(srs.commit_blocks_again(Basis::Coeff, |start, buf| {
                if start >= n {
                    return Ok(false);
                }
                buf.resize(random_msm_block.min(n - start), F::ZERO);
                rp.block(start, buf);
                Ok(true)
            }))?;
            tx.write_g(&random_commitment)?;
            random = Some(rp);
            // taken at the boundary, for its record.
            y = tx.squeeze();
            phase_done("vanishing", t_vanishing);
            memory.record("vanishing.done");
            ckpt!(Phase::Vanishing, 0);
        }
    }
    let random_poly = random.as_ref().expect("the random polynomial exists from the Vanishing boundary on");

    let t_cosets = stage_start();
    // -- the boundary: Lagrange forms become coefficient forms
    // The witness's Lagrange columns were last read by the trash compression;
    // each is consumed by its IFFT, as `advice_values.into_iter()
    // .map(lag_to_coeff)` consumes the resident ones — in place, or under a
    // session out of place with a record after each (the module doc's first
    // rule). The key's Lagrange columns stay in the index (nothing of ours to
    // release).
    match progress(Phase::Cosets) {
        Progress::Done => {
            if !all_done && key.forms() == Forms::LagrangeOnly && roles.derived.len() != n_fixed + n_perm {
                return Err(resume_err(ResumeError::Column(Role::DerivedKeyCoeff(roles.derived.len() as u32))));
            }
        }
        p => {
            if fft_scratch.is_empty() {
                fft_scratch.resize(2 * block, F::ZERO);
            }
            let steps_done = match p {
                Progress::Steps(s) => s,
                _ => 0,
            };
            let total = (roles.advice.len() + roles.instance.len()) as u32;
            for step in 1..=total {
                if step <= steps_done {
                    continue;
                }
                let j = (step - 1) as usize;
                let (which, i) = if j < roles.advice.len() { (0, j) } else { (1, j - roles.advice.len()) };
                let src = if which == 0 { roles.advice[i] } else { roles.instance[i] };
                if which == 1 && zero_instance[i] {
                    // Its own coefficient form (`zero_instance`); the step is
                    // recorded like any other.
                    if resumable {
                        ckpt!(Phase::Vanishing, step);
                    }
                    continue;
                }
                if resumable {
                    let dst = owned.create(n)?;
                    st(domain.lagrange_to_coeff_col_across((scratch, src), (scratch, dst), log_block, &mut fft_scratch))?;
                    if which == 0 {
                        roles.advice[i] = dst;
                    } else {
                        roles.instance[i] = dst;
                    }
                    owned.release(src);
                    drain_pools();
                    ckpt!(Phase::Vanishing, step);
                } else {
                    st(domain.lagrange_to_coeff_col(scratch, src, log_block, &mut fft_scratch))?;
                }
            }
            if steps_done > total {
                return Err(resume_err(ResumeError::State("step past the phase's sub-steps")));
            }
            // The key's coefficient forms: from the index, or — for a Lagrange-only
            // index — derived once here into scratch (one IFFT per column) and
            // released at the end. Born in this phase: a redo recreates them.
            roles.derived.clear();
            if key.forms() == Forms::LagrangeOnly {
                let fixed = (0..n_fixed).map(|i| key.fixed_lagrange_col(i)).collect::<std::io::Result<Vec<_>>>();
                for &l in st(fixed)?.iter().chain(key.perm_lagrange.iter()) {
                    let c = copy_col((key_store, l), &mut owned, lincomb_block)?;
                    st(domain.lagrange_to_coeff_col(scratch, c, log_block, &mut fft_scratch))?;
                    roles.derived.push(c);
                }
            }
            phase_done("cosets", t_cosets);
            memory.record("cosets.done");
            ckpt!(Phase::Cosets, 0);
        }
    }
    let advice_polys = roles.advice.clone();
    let instance_polys = roles.instance.clone();
    let (coeff_store, fixed_polys, permutation_polys): (&Store<F>, Vec<ColId>, Vec<ColId>) = match key.forms() {
        Forms::Both | Forms::WithClasses => (key_store, key.fixed_coeff.clone(), key.perm_coeff.clone()),
        Forms::LagrangeOnly if all_done => (scratch, Vec::new(), Vec::new()),
        Forms::LagrangeOnly => (scratch, roles.derived[..n_fixed].to_vec(), roles.derived[n_fixed..].to_vec()),
    };

    let t_numerator = stage_start();
    // -- the quotient numerator, class-major
    // For each class `s`: every column of the nine sets twisted and
    // transformed into a scratch class column (sequentially, I/O on this
    // thread); then the row loop over windows of `W` rows with the reach on
    // either side, rayon inside the window, this window's selectors from the
    // closed form; the rows written into class column `s` of the numerator.
    // No rng, no transcript: exact arithmetic, the same Horner chain in `y`.
    let c = domain.extended_classes();
    if progress(Phase::Numerator) != Progress::Done {
        if fft_scratch.is_empty() {
            fft_scratch.resize(2 * block, F::ZERO);
        }
        roles.nu.clear();
        for _ in 0..c {
            roles.nu.push(owned.create(n)?);
        }
        // The nine sets, in `ClassSpill`'s order: (store, coefficient column).
        let mut coeff_sets: Vec<(&Store<F>, ColId)> = Vec::with_capacity(bands);
        let counts = [n_fixed, advice_polys.len(), instance_polys.len(), n_perm, roles.zs.len(), roles.lookup_products.len(), cs.lookups.len(), cs.lookups.len(), roles.trash.len()];
        coeff_sets.extend(fixed_polys.iter().map(|&c| (coeff_store, c)));
        coeff_sets.extend(advice_polys.iter().map(|&c| (scratch, c)));
        coeff_sets.extend(instance_polys.iter().map(|&c| (scratch, c)));
        coeff_sets.extend(permutation_polys.iter().map(|&c| (coeff_store, c)));
        coeff_sets.extend(roles.zs.iter().map(|&c| (scratch, c)));
        coeff_sets.extend(roles.lookup_products.iter().map(|&c| (scratch, c)));
        coeff_sets.extend(roles.permuted_input.iter().map(|&c| (scratch, c)));
        coeff_sets.extend(roles.permuted_table.iter().map(|&c| (scratch, c)));
        coeff_sets.extend(roles.trash.iter().map(|&c| (scratch, c)));
        debug_assert_eq!(coeff_sets.len(), bands);
        let row = ClassRow {
            circuit: cs,
            challenges: &challenges,
            y,
            beta,
            gamma,
            theta,
            trash_challenge,
            omega: domain.omega(),
            extended_omega: domain.extended_omega(),
            g_coset: F::ZETA,
            n,
        };
        // The window's output rows and its three selectors: one set of buffers
        // for the whole numerator (the bands are the pass's, lent by the store
        // and reused from class to class).
        let mut wo = WindowOut { rows: vec![F::ZERO; window], left: None };
        let mut sel: [Vec<F>; 3] = [vec![F::ZERO; window], vec![F::ZERO; window], vec![F::ZERO; window]];
        // The row loop as a program (`window`): compiled once per proof when
        // a device is installed; its fourth local, `beta_term`, is a buffer
        // beside the selectors. Otherwise the row loop runs as it is.
        let program = crate::window::available().then(|| crate::window::WindowProgram::compile(&row, &plans, &counts));
        let mut beta_term: Vec<F> = vec![F::ZERO; if program.is_some() { window } else { 0 }];
        if let (Some(prog), true) = (&program, t_numerator.is_some()) {
            eprintln!("PNP_ROW_PROGRAM ops={} muls={} consts={} rotations={} regs={} bands={}", prog.ops.len(), prog.muls(), prog.consts.len(), prog.rotations.len(), prog.regs, prog.bands);
        }
        let mut class_cols: Vec<ColId> = Vec::with_capacity(bands);
        // The key's own bands — fixed and permutation, in `coeff_sets`'
        // order — whose class columns go to the public store when there is
        // one; every other band's stay in the scratch.
        let n_advice_instance = advice_polys.len() + instance_polys.len();
        let public_band = |b: usize| public.is_some() && (b < n_fixed || (n_fixed + n_advice_instance..n_fixed + n_advice_instance + n_perm).contains(&b));
        let mut owned_public: Option<Owned<'_>> = public.map(|p| Owned::new(p, false));
        let mut class_cols_public: Vec<ColId> = Vec::new();
        // The class forms the key holds (`Forms::WithClasses`): a fixed or a
        // permutation band's class column is read from the index as it is —
        // no transform, no scratch column — and only the witness's bands are
        // transformed per proof. `key_class[b]` is `(fixed?, column)` for
        // such a band, in `coeff_sets`' order.
        let key_class: Vec<Option<(bool, usize)>> = {
            let with = key.forms() == Forms::WithClasses;
            let mut v: Vec<Option<(bool, usize)>> = Vec::with_capacity(bands);
            v.extend((0..fixed_polys.len()).map(|i| with.then_some((true, i))));
            v.extend(std::iter::repeat_n(None, advice_polys.len() + instance_polys.len()));
            v.extend((0..permutation_polys.len()).map(|i| with.then_some((false, i))));
            v.resize(coeff_sets.len(), None);
            v
        };
        // The class columns in the strips the four-step's first two passes
        // leave, read by the window loop without the transpose (four volumes a
        // transform instead of six), wherever the shape and the transform
        // scratch — idle through the window loop, the gather and the carries'
        // work area — allow it: once per proof, by the rule the I/O model
        // prices (`pnp_store::class_strips`), over the bands transformed per
        // proof (the zero instance columns included, as the model counts them).
        let transformed = key_class.iter().filter(|k| k.is_none()).count();
        let work = fft_scratch.len();
        debug_assert_eq!(work, 2 * block, "the window pass's work area is the transforms' two blocks");
        // The strips keep the original all-band decision where it fits; a
        // native proof asked to can also leave just its first eligible
        // transforms in them. In tiles of a window instead, under a native
        // accelerator's plan (the block and the window are the device's: a
        // column of many blocks, a window of few rows), where the strips'
        // reader has no shape or no room: at 32 blocks a column a window's
        // run of one is half a sealed chunk, 63 bands of them do not fit
        // the scratch, and a reader of whole chunks from 32 places a band
        // costs the device more than the transpose it saves (measured). The
        // block pass writes a window's rows together — whole chunks, two
        // blocks' pieces at a time where one is half a chunk, which takes a
        // third block of scratch — and the window loop reads a tile as it reads
        // a window of a column in order (`pnp_store::class_tiles`). One rule,
        // the probe's too: `class_layout_at`.
        let ClassLayout { strips, tiles } = class_layout_at(n, block, window, reach, transformed, tile.is_some());
        let strip_count = strips.map_or(0, |(_, count)| count);
        // The transforms' scratch through a class's transforms: two blocks,
        // and one more where the block pass holds an output for its pair.
        let class_scratch = tiles.map_or(2, |t| t.group + 1) * block;
        // What the window loop takes of work area under the tiles: every
        // band's carry and a gather for each group of bands read side by
        // side — a fifth of the transforms' scratch at k=25 under 1 GiB.
        // Where that is less than the transforms' scratch (a small column
        // read on many threads can ask for more: the scratch then stays as
        // it is, and the pass reads on the lanes it has room for) the
        // scratch is not held through the loop at the transforms' size, and
        // the bands a pass lent are not held, pooled, through the next
        // class's transforms: of the two — the transforms' blocks, a
        // window's bands twice — the numerator holds one at a time.
        let tiles_work = tiles.map(|t| {
            let lanes = rayon::current_num_threads().clamp(1, bands.max(1));
            bands * t.carry_rows + lanes * t.gather_rows
        });
        if t_numerator.is_some() {
            match (strips, tiles) {
                (_, Some(t)) => eprintln!(
                    "PNP_CLASS_LAYOUT tiles runs={} piece={} group={} head={} bands={transformed} work={} of {} (the transforms' scratch {class_scratch})",
                    t.runs,
                    t.piece_rows,
                    t.group,
                    t.head_rows,
                    t.gather_rows + transformed * t.carry_rows,
                    tiles_work.unwrap_or(0)
                ),
                (Some((k, count)), None) => eprintln!("PNP_CLASS_LAYOUT strips runs={} L={} H={} bands={count} eligible={transformed} work={} of {work}", k.runs, k.run_rows, k.lookahead, k.gather_rows + count * k.carry_rows),
                (None, None) => eprintln!("PNP_CLASS_LAYOUT natural block={block} window={window} bands={transformed}"),
            }
        }
        // The column the tiled transform before this one wrote its first
        // pass into: every row of it is on the store, so the next
        // transform's block pass writes it — a chunk here, a chunk there —
        // with no gap to fill (`Domain::coeff_to_class_col_tiles`).
        let mut tiles_spare: Option<ColId> = None;
        // The public store's own (a transform's spare is in its
        // destination's store).
        let mut tiles_spare_public: Option<ColId> = None;
        // The two halves of the phase, for the trace: the class transforms
        // (one blocked transform per band per class, I/O included) and the
        // window loop (the gate arithmetic over the class columns).
        let (mut ms_class_cols, mut ms_windows) = (0.0f64, 0.0f64);
        // The class columns' transforms by part (`pnp_domain::device::parts`).
        let mut parts_class_cols = [(0.0f64, 0u64); pnp_domain::device::parts::N];
        let phases_before = crate::window::phase_ms();
        // One window over the pass's bands into `out`: the locals, then the
        // device or the CPU. `Left` (only with `leave`) when the device kept
        // the window's last pieces; otherwise `out` holds its rows.
        let mut native_piece = window;
        let mut window_rows = |s: usize, start: usize, band_rows: &[Vec<F>], out: &mut [F], leave: bool| -> crate::window::Offer {
            let t_in = crate::window::now_ms();
            let len = out.len();
            // Band index `i` is global row `(start + i − reach) mod n`: what
            // `Band::window` at this base reads (a band wider than `n` tiles
            // the column; its first `n` rows already hold every row).
            let base = (start + n - reach % n) % n;
            let mut it = band_rows.iter().map(|b| Band::window(&b[..b.len().min(n)], base, n));
            let mut sets: [Vec<Band<'_, F>>; 9] = Default::default();
            for (set, &count) in sets.iter_mut().zip(counts.iter()) {
                set.extend(it.by_ref().take(count));
            }
            let [fixed, advice, instance, perm, products, lk_product, lk_input, lk_table, trash] = sets;
            let w = ClassBands { fixed, advice, instance, perm, products, lk_product, lk_input, lk_table, trash };
            let [l0, l_last, l_active] = &mut sel;
            lagrange_selectors_window_into(domain, bf, s, start, [&mut l0[..len], &mut l_last[..len], &mut l_active[..len]]);
            let mut done = false;
            if program.is_some() {
                let omega_s = row.extended_omega.pow_vartime([s as u64]);
                crate::window::beta_terms(row.omega, omega_s, start, &mut beta_term[..len]);
            }
            let t_locals = crate::window::now_ms();
            crate::window::add_phase(1, t_locals - t_in);
            if let Some(prog) = &program {
                let locals = [&l0[..len], &l_last[..len], &l_active[..len], &beta_term[..len]];
                // The device is offered the bands as the pass lent them:
                // `len + 2·reach` rows from `base`, tiled past `n` when
                // the window is the whole column. A piece's rows and
                // their reach are consecutive in such a band, so the
                // device cuts any window into pieces by rows; from a
                // band of exactly `n` rows it can only take the column
                // whole, all or nothing. The evaluators index under the
                // mask and read the first `n` rows either way.
                let lent: Vec<&[F]> = band_rows.iter().map(|b| &b[..]).collect();
                let offered = if tile.is_some() {
                    crate::window::offer_native_tiles(&mut native_piece, prog, &lent, locals, reach, n, start, out)
                } else { crate::window::offer(prog, &lent, locals, base, n, start, out, leave) };
                match offered {
                    crate::window::Offer::Left => {
                        crate::window::add_phase(2, crate::window::now_ms() - t_locals);
                        return crate::window::Offer::Left;
                    }
                    crate::window::Offer::Done => done = true,
                    crate::window::Offer::Declined => {}
                }
            }
            if !done {
                numerator_class_window(&row, &plans, s, &w, [&l0[..len], &l_last[..len], &l_active[..len]], start, out);
            }
            crate::window::add_phase(2, crate::window::now_ms() - t_locals);
            crate::window::Offer::Done
        };
        // A class whose last window was left with the device is finished
        // once the next class's first transform has run: that transform's
        // request, on a device that takes it, collected the window first
        // (the bridge lands a window left before any other request of the
        // ring), and otherwise the window ran under it. Its columns are
        // released only then — a window the device lost is computed again
        // from them — so for that stretch the scratch holds one column of
        // the next class beside them. The last class is finished at once.
        // In the natural layout that first transform is therefore made in
        // the walk, on its own, and only the class's other columns go to
        // the list after it: the list runs once every column is created,
        // which would hold a whole class beside the one unfinished.
        let mut deferred: Option<ClassDone<'_>> = None;
        // What each window primes: the mask's classes, or under "auto" the
        // trial in class 0's first windows and its choice after them. One
        // store as both is tried once, as the scratch. In the strips every
        // `2·block / window`-th window reads a lookahead of its own, which
        // the trial does not keep.
        let mut primer = crate::prime::Primer::new(
            crate::prime::Mode::current(),
            [scratch.has_primer(), !std::ptr::eq(scratch, key_store) && key_store.has_primer()],
            n.div_ceil(window),
            strips.map_or(0, |_| 2 * block / window),
            crate::window::now_ms() > 0.0,
        );
        // The process's footprint at the loop's two halves and what each
        // half took, for the trace: a slow run is placed in time by it.
        let class_memory = |s: usize, after: &str, t: Option<std::time::Instant>| {
            // Under the stage trace alone: the footprint is a snapshot of
            // the process, which a proof that traces nothing does not take.
            let Some(t) = t else { return };
            if let Some((now, peak)) = crate::diagnostics::footprint() {
                eprintln!(
                    "PNP_CLASS_MEMORY class={s} after={after} now={:.0} peak={:.0} MiB in {:.1} s",
                    now as f64 / 1048576.0,
                    peak as f64 / 1048576.0,
                    t.elapsed().as_secs_f64()
                );
            }
        };
        for (s, &nu_s) in roles.nu.iter().enumerate() {
            pnp_accel::execution::checkpoint();
            class_cols.clear();
            class_cols_public.clear();
            if tiles.is_some() {
                // The bands the pass before this one lent go back to the
                // allocator, and the scratch is the transforms' again.
                scratch.drain_buffers();
                key_store.drain_buffers();
                if let Some(p) = public {
                    p.drain_buffers();
                }
            }
            if fft_scratch.len() != class_scratch {
                // Not a copy: nothing in it is kept from one use to the next.
                fft_scratch = Vec::new();
                fft_scratch.resize(class_scratch, F::ZERO);
            }
            let t_cols = stage_start();
            let parts_before = t_cols.map(|_| pnp_domain::device::parts::snapshot());
            let mut class_refs: Vec<(&Store<F>, ColId, ColLayout)> = Vec::with_capacity(bands);
            // The class's natural transforms, made as one list after the
            // walk: the device has one while the one before it is written
            // and the one after it read (`Domain::coeff_to_class_cols_across`).
            let mut natural: Vec<pnp_domain::blocked::ColPair<'_, F>> = Vec::new();
            let mut strips_left = strip_count;
            for (b, &src) in coeff_sets.iter().enumerate() {
                if let Some((fixed, i)) = key_class[b] {
                    let id = if fixed { key.fixed_class[s][i] } else { key.perm_class[s][i] };
                    class_refs.push((key_store, id, ColLayout::Natural));
                    continue;
                }
                if b.checked_sub(n_fixed + advice_polys.len()).is_some_and(|i| i < instance_polys.len() && zero_instance[i]) {
                    // The zero column is every class column of itself.
                    class_refs.push((src.0, src.1, ColLayout::Natural));
                    continue;
                }
                // Where this band's class column lives: the public store
                // for the key's own bands when there is one, the scratch
                // otherwise — its columns, its spare, its releases.
                let to_public = public_band(b);
                let (dst_store, o, spare_slot) = match (to_public, public, owned_public.as_mut()) {
                    (true, Some(p), Some(o)) => (p, o, &mut tiles_spare_public),
                    _ => (scratch, &mut owned, &mut tiles_spare),
                };
                let (dst, layout) = if let Some(t) = tiles {
                    let dst = match spare_slot.take() {
                        Some(written) => written,
                        None => o.create(n)?,
                    };
                    let spare = o.create(n)?;
                    *spare_slot = Some(spare);
                    (dst, st(domain.coeff_to_class_col_tiles(src, s, spare, (dst_store, dst), log_block, window.ilog2(), t.group, &mut fft_scratch[..class_scratch]))?)
                } else if strips_left > 0 {
                    strips_left -= 1;
                    let dst = o.create(n)?;
                    (dst, st(domain.coeff_to_class_col_strips(src, s, (dst_store, dst), log_block, &mut fft_scratch[..2 * block]))?)
                } else if deferred.is_some() {
                    let dst = o.create(n)?;
                    st(domain.coeff_to_class_col_across(src, s, (dst_store, dst), log_block, &mut fft_scratch[..2 * block]))?;
                    (dst, ColLayout::Natural)
                } else {
                    let dst = o.create(n)?;
                    natural.push((src, (dst_store, dst)));
                    (dst, ColLayout::Natural)
                };
                if to_public && public.is_some() {
                    class_cols_public.push(dst);
                } else {
                    class_cols.push(dst);
                }
                class_refs.push((dst_store, dst, layout));
                if let Some(done) = deferred.take() {
                    finish_class(done, &mut wo, scratch, &mut owned, &mut owned_public, &mut fft_scratch, window, reach, &mut window_rows)?;
                }
            }
            if let Some(done) = deferred.take() {
                finish_class(done, &mut wo, scratch, &mut owned, &mut owned_public, &mut fft_scratch, window, reach, &mut window_rows)?;
            }
            st(domain.coeff_to_class_cols_across(&natural, s, log_block, &mut fft_scratch[..2 * block]))?;
            if let Some(t) = t_cols {
                ms_class_cols += t.elapsed().as_secs_f64() * 1e3;
            }
            if let Some(before) = parts_before {
                for ((sum, now), was) in parts_class_cols.iter_mut().zip(pnp_domain::device::parts::snapshot()).zip(before) {
                    sum.0 += now.0 - was.0;
                    sum.1 += now.1 - was.1;
                }
            }
            pnp_accel::progress::mark("numerator.class_cols", s as u64);
            class_memory(s, "transforms", t_cols);
            if let Some(rows) = tiles_work.filter(|&rows| rows < fft_scratch.len()) {
                // The window loop's work area and no more: the transforms'
                // blocks come back with the next class.
                fft_scratch = Vec::new();
                fft_scratch.resize(rows, F::ZERO);
            }
            let t_win = stage_start();
            let mut failed: Option<std::io::Error> = None;
            let mut lost: Vec<usize> = Vec::new();
            // The loop's phases (`window::phase_ms`): the bands' reads are
            // the stretch between callbacks, the rest is inside one. The
            // transforms' scratch is idle until the next class: it gathers
            // the strips' runs and carries the bands' reach from window to
            // window (whole sealed chunks, no part of one read twice).
            let mut last_end = crate::window::now_ms();
            let mut primed = Primed::on(scratch, key_store, primer.state(s));
            st(pnp_store::pass::window_layout_pipeline(&class_refs, window, reach, &mut fft_scratch, tile.is_some(), |start, band_rows| {
                if failed.is_some() {
                    return;
                }
                let bands_ms = crate::window::now_ms() - last_end;
                crate::window::add_phase(0, bands_ms);
                // The next window's reads prime as the primer says; this
                // window's are done.
                primed.set(primer.window_read(s, bands_ms));
                // The window left with the device lands first, before this
                // window's pieces touch `out`.
                if let Err(e) = wo.settle(scratch, nu_s, &mut lost) {
                    failed = Some(e);
                    return;
                }
                let len = window.min(n - start);
                // A cancel already asked for is not met with a window left.
                let leave = crate::window::leave_enabled() && !pnp_accel::execution::cancelled();
                let left = window_rows(s, start, band_rows, &mut wo.rows[..len], leave) == crate::window::Offer::Left;
                let t_hook = crate::window::now_ms();
                if left {
                    wo.left = Some((start, len));
                } else if let Err(e) = scratch.write(nu_s, start, &wo.rows[..len]) {
                    failed = Some(e);
                }
                last_end = crate::window::now_ms();
                crate::window::add_phase(3, last_end - t_hook);
            }))?;
            drop(primed);
            if let Some(e) = failed {
                return Err(Error::Store(e));
            }
            if let Some(t) = t_win {
                ms_windows += t.elapsed().as_secs_f64() * 1e3;
            }
            pnp_accel::progress::mark("numerator.windows", s as u64);
            class_memory(s, "windows", t_win);
            let done = ClassDone { s, nu: nu_s, refs: class_refs, cols: std::mem::take(&mut class_cols), public_cols: std::mem::take(&mut class_cols_public), lost };
            if wo.left.is_some() && s + 1 < roles.nu.len() {
                deferred = Some(done);
            } else {
                finish_class(done, &mut wo, scratch, &mut owned, &mut owned_public, &mut fft_scratch, window, reach, &mut window_rows)?;
            }
        }
        debug_assert!(deferred.is_none() && wo.left.is_none());
        if let Some(spare) = tiles_spare.take() {
            owned.release(spare);
        }
        if let (Some(spare), Some(o)) = (tiles_spare_public.take(), owned_public.as_mut()) {
            o.release(spare);
        }
        // Every column the numerator made in the public store is released:
        // nothing of it crosses the phase's checkpoint.
        if let Some(o) = owned_public.take() {
            o.finish();
        }
        // The stages after this one take the transforms' scratch at two blocks.
        if fft_scratch.len() != 2 * block {
            fft_scratch = Vec::new();
            fft_scratch.resize(2 * block, F::ZERO);
        }
        drop(wo);
        drop(sel);
        drop(beta_term);
        if program.is_some() && t_numerator.is_some() {
            let (taken, declined) = crate::window::stats();
            eprintln!("PNP_ROW_PROGRAM device windows taken={taken} declined={declined}");
        }
        if t_numerator.is_some() && primer.record().mode == crate::prime::Mode::Auto {
            eprintln!("PNP_PRIMER {}", primer.record().json());
        }
        if t_numerator.is_some() {
            eprintln!("PNP_BAND_READS side_by_side={} (scratch {}, key store {})", scratch.side_bands() + if std::ptr::eq(scratch, key_store) { 0 } else { key_store.side_bands() }, scratch.reads_anywhere(), key_store.reads_anywhere());
            eprintln!("PNP_GATHER_READS side_by_side={} (runs of the four-step's gathers read beside others, the process so far)", pnp_domain::blocked::side_runs());
            eprintln!(
                "PNP_TILE_READS strips={} tiles={} pieces_side_by_side={} (bands of the scratch read from the four-step's strips and from tiles of a window; pieces of the block pass's tile writes written beside others, the process so far)",
                scratch.strip_bands(),
                scratch.tile_bands(),
                pnp_domain::blocked::side_pieces()
            );
            eprintln!("PNP_STAGE numerator.class_cols {ms_class_cols:.3} ms");
            // What the stage's transforms spent where, on the thread that
            // runs them; `other` is the stage's time outside them (a window
            // left with the device landing, the columns' bookkeeping).
            let timed: f64 = parts_class_cols.iter().map(|p| p.0).sum();
            let split: Vec<String> = pnp_domain::device::parts::NAMES.iter().zip(parts_class_cols.iter()).filter(|(_, p)| p.1 > 0).map(|(name, (ms, calls))| format!("{name}={ms:.3}/{calls}")).collect();
            eprintln!("PNP_STAGE numerator.class_cols.parts {} other={:.3} (ms/calls)", split.join(" "), ms_class_cols - timed);
            eprintln!("PNP_STAGE numerator.windows {ms_windows:.3} ms");
            let split: Vec<String> = crate::window::PHASE_NAMES.iter().zip(crate::window::phase_ms().iter().zip(phases_before.iter())).map(|(name, (now, before))| format!("{name}={:.3}", now - before)).collect();
            eprintln!("PNP_STAGE numerator.windows.phases {} ms", split.join(" "));
        }
        phase_done("numerator", t_numerator);
        memory.record("quotient.numerator.done");
        ckpt!(Phase::Numerator, 0);
    } else if progress(Phase::Quotient) != Progress::Done && roles.nu.len() != c {
        return Err(resume_err(ResumeError::Column(Role::Nu(roles.nu.len() as u32))));
    }

    let t_quotient = stage_start();
    // -- h(X): divide, split, blind, commit
    // `classes_to_limbs` is `divide_by_vanishing_poly` + `extended_to_coeff`
    // + `truncate` + the split, on the class columns, into `qd` limb columns
    // of `n` rows whose row `n − 1` is the zero `blind_quotient_limbs`
    // appends and then overwrites. Its first half — one unnormalised IFFT
    // per class column — is the phase's sub-steps under a session.
    let qd = domain.quotient_poly_degree();
    let x: F;
    match progress(Phase::Quotient) {
        Progress::Done => {
            let r = resumed.as_ref().expect("done means resumed");
            x = r.squeeze(squeezes_before_theta + 5)?;
            if progress(Phase::Evals) != Progress::Done && roles.limbs.len() != qd {
                return Err(resume_err(ResumeError::Column(Role::Limb(roles.limbs.len() as u32))));
            }
            drop(fft_scratch);
        }
        p => {
            if fft_scratch.is_empty() {
                fft_scratch.resize(2 * block, F::ZERO);
            }
            let steps_done = match p {
                Progress::Steps(s) => s,
                _ => 0,
            };
            if steps_done > c as u32 {
                return Err(resume_err(ResumeError::State("step past the phase's sub-steps")));
            }
            if resumable {
                for s in 0..c {
                    let step = s as u32 + 1;
                    if step <= steps_done {
                        continue;
                    }
                    let src = roles.nu[s];
                    let dst = owned.create(n)?;
                    st(domain.class_ifft_col_across((scratch, src), (scratch, dst), log_block, &mut fft_scratch))?;
                    roles.nu[s] = dst;
                    owned.release(src);
                    drain_pools();
                    ckpt!(Phase::Numerator, step);
                }
            } else {
                for &cls in &roles.nu {
                    st(domain.class_ifft_col(scratch, cls, log_block, &mut fft_scratch))?;
                }
            }
            roles.limbs.clear();
            for _ in 0..qd {
                roles.limbs.push(owned.create(n)?);
            }
            st(domain.limbs_from_ifft_classes(scratch, &roles.nu, &roles.limbs, &mut fft_scratch))?;
            for cc in roles.nu.drain(..) {
                owned.release(cc);
            }
            // That was the proof's last transform: the scratch goes now, so the
            // limbs' commitment below, the evaluations and the multi-open hold
            // their own blocks and nothing of the transforms' (the multi-open's
            // resident set is `(Q+2)·B`, not that beside `2·B` of scratch).
            drop(fft_scratch);
            // `blind_quotient_limbs`: `qd − 1` draws in order, each appended to
            // limb `i − 1` (row `n − 1`) and subtracted from row 0 of limb `i`;
            // the last limb keeps its appended zero.
            assert!(qd >= 2);
            for i in 1..qd {
                let t = F::random(&mut *rng);
                st(scratch.write(roles.limbs[i - 1], n - 1, &[t]))?;
                let first = read_row(scratch, roles.limbs[i], 0)? - t;
                st(scratch.write(roles.limbs[i], 0, &[first]))?;
            }
            st(scratch.write(roles.limbs[qd - 1], n - 1, &[F::ZERO]))?;
            // The limbs' shared-base commitment holds `qd` scalar blocks beside
            // the bases: the stages the row pass left pooled are freed first.
            drain_pools();
            let limb_commitments = st(srs.commit_cols(Basis::Coeff, scratch, &roles.limbs, msm_block_for(roles.limbs.len())))?;
            for cm in &limb_commitments {
                tx.write_g(cm)?;
            }
            // taken at the boundary, for its record.
            x = tx.squeeze();
            phase_done("quotient", t_quotient);
            memory.record("quotient.done");
            ckpt!(Phase::Quotient, 0);
        }
    }

    let t_evals = stage_start();
    // -- evaluations
    let x_next = rotate(domain, x, 1);
    let x_last = rotate(domain, x, -((bf + 1) as i32));
    let x_inv = rotate(domain, x, -1);
    let splitting_factor = x.pow_vartime([(n - 1) as u64]);
    if progress(Phase::Evals) != Progress::Done {
        // `h_poly = Σ_t sf^t · limb_t`, Horner from the top limb: the top limb
        // becomes `h` in place, then `h = h · sf + limb_t` per lower limb —
        // per element the resident `*a * splitting_factor + b`. Nothing reads
        // the limbs after this. From here to the end every pass runs at the
        // linear-combination block: the fold, the forward evaluations, Kate's
        // division, the `q`/`f`/`final` sums — three pooled blocks of it serve
        // them all (a forward evaluation takes one, Kate two), and the random
        // polynomial's regenerated block is one more beside them. Under a
        // session the fold's accumulator is a fresh column (the top limb is
        // live at the Quotient record).
        let limbs = roles.limbs.clone();
        let h_poly = if resumable { owned.create(n)? } else { limbs[qd - 1] };
        let mut acc = limbs[qd - 1];
        for &limb in limbs[..qd - 1].iter().rev() {
            st(map_into_across(&[(scratch, acc), (scratch, limb)], (scratch, h_poly), lincomb_block, |_, ins, out| {
                let (a, l) = (ins[0], ins[1]);
                out.par_iter_mut().enumerate().for_each(|(j, o)| *o = a[j] * splitting_factor + l[j]);
            }))?;
            acc = h_poly;
            owned.release(limb);
        }
        if resumable {
            owned.release(limbs[qd - 1]);
        }
        roles.limbs.clear();
        roles.h_poly = Some(h_poly);

        // A polynomial the post-quotient stages read, by handle: a scratch
        // column, a key column by its number, or the regenerated random
        // polynomial. Identity is what the thing *is*, as in `prove_with`.
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Src {
            Col(ColId),
            Fixed(usize),
            Perm(usize),
            Random,
        }
        let src_ref = |src: Src| -> (&Store<F>, ColId) {
            match src {
                Src::Col(c) => (scratch, c),
                Src::Fixed(i) => (coeff_store, fixed_polys[i]),
                Src::Perm(i) => (coeff_store, permutation_polys[i]),
                Src::Random => unreachable!("the random polynomial has no column"),
            }
        };
        // `Σ aᵢ·xⁱ` at every point, one forward pass over the column.
        let eval = |src: Src, points: &[F]| -> Result<Vec<F>, Error> {
            match src {
                Src::Random => st(random_poly.eval(points, lincomb_block)),
                other => {
                    let (s, c) = src_ref(other);
                    st(eval_forward(s, c, points, lincomb_block))
                }
            }
        };

        // the query list, in the transcript's order.
        let mut queries: Vec<(Src, F)> = Vec::new();
        for &(column, r) in &cs.instance_queries {
            if column < nb_committed_instances {
                queries.push((Src::Col(instance_polys[column]), rotate(domain, x, r.0)));
            }
        }
        for &(column, r) in &cs.advice_queries {
            queries.push((Src::Col(advice_polys[column]), rotate(domain, x, r.0)));
        }
        for &(column, r) in &cs.fixed_queries {
            queries.push((Src::Fixed(column), rotate(domain, x, r.0)));
        }
        queries.push((Src::Random, x));
        for i in 0..permutation_polys.len() {
            queries.push((Src::Perm(i), x));
        }
        for (i, z) in roles.zs.iter().enumerate() {
            queries.push((Src::Col(*z), x));
            queries.push((Src::Col(*z), x_next));
            if i + 1 < roles.zs.len() {
                queries.push((Src::Col(*z), x_last));
            }
        }
        for l in 0..cs.lookups.len() {
            let z = roles.lookup_products[l];
            queries.push((Src::Col(z), x));
            queries.push((Src::Col(z), x_next));
            queries.push((Src::Col(roles.permuted_input[l]), x));
            queries.push((Src::Col(roles.permuted_input[l]), x_inv));
            queries.push((Src::Col(roles.permuted_table[l]), x));
        }
        for t in &roles.trash {
            queries.push((Src::Col(*t), x));
        }
        // One pass per polynomial at every point it is queried at (a
        // polynomial's queries grouped in first-seen order), then the writes in
        // query order — the order is the transcript.
        let mut groups: Vec<(Src, Vec<F>)> = Vec::new();
        let mut slot: Vec<(usize, usize)> = Vec::with_capacity(queries.len());
        for &(src, pt) in &queries {
            let g = match groups.iter().position(|(s, _)| *s == src) {
                Some(g) => g,
                None => {
                    groups.push((src, Vec::new()));
                    groups.len() - 1
                }
            };
            groups[g].1.push(pt);
            slot.push((g, groups[g].1.len() - 1));
        }
        let mut group_values: Vec<Vec<F>> = Vec::with_capacity(groups.len());
        for (src, pts) in &groups {
            group_values.push(eval(*src, pts)?);
        }
        for &(g, j) in &slot {
            tx.write_f(&group_values[g][j])?;
        }
        drop(group_values);
        phase_done("evals", t_evals);
        ckpt!(Phase::Evals, 0);
    } else if !all_done && roles.h_poly.is_none() {
        return Err(resume_err(ResumeError::Column(Role::HPoly)));
    }

    let t_multi_open = stage_start();
    if !all_done {
        let h_poly = roles.h_poly.expect("h exists from the Evals boundary on");
        // -- queries, in upstream's order, over a table of polynomials by handle
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Src {
            Col(ColId),
            Fixed(usize),
            Perm(usize),
            Random,
        }
        let src_ref = |src: Src| -> (&Store<F>, ColId) {
            match src {
                Src::Col(c) => (scratch, c),
                Src::Fixed(i) => (coeff_store, fixed_polys[i]),
                Src::Perm(i) => (coeff_store, permutation_polys[i]),
                Src::Random => unreachable!("the random polynomial has no column"),
            }
        };
        let mut polys: Vec<Src> = Vec::new();
        let mut queries: Vec<Query<F>> = Vec::new();
        fn id_of(polys: &mut Vec<Src>, p: Src) -> usize {
            match polys.iter().position(|q| *q == p) {
                Some(i) => i,
                None => {
                    polys.push(p);
                    polys.len() - 1
                }
            }
        }
        macro_rules! q {
            ($src:expr, $point:expr) => {{
                let id = id_of(&mut polys, $src);
                queries.push(Query { poly: id, point: $point });
            }};
        }
        macro_rules! advice_queries {
            () => {
                for &(column, r) in &cs.advice_queries {
                    q!(Src::Col(advice_polys[column]), rotate(domain, x, r.0));
                }
            };
        }
        macro_rules! instance_queries {
            () => {
                for &(column, r) in &cs.instance_queries {
                    if column < nb_committed_instances {
                        q!(Src::Col(instance_polys[column]), rotate(domain, x, r.0));
                    }
                }
            };
        }
        if ADVICE_QUERIES_FIRST {
            advice_queries!();
            instance_queries!();
        } else {
            instance_queries!();
            advice_queries!();
        }
        for z in &roles.zs {
            q!(Src::Col(*z), x);
            q!(Src::Col(*z), x_next);
        }
        for z in roles.zs.iter().rev().skip(1) {
            q!(Src::Col(*z), x_last);
        }
        for l in 0..cs.lookups.len() {
            q!(Src::Col(roles.lookup_products[l]), x);
            q!(Src::Col(roles.permuted_input[l]), x);
            q!(Src::Col(roles.permuted_table[l]), x);
            q!(Src::Col(roles.permuted_input[l]), x_inv);
            q!(Src::Col(roles.lookup_products[l]), x_next);
        }
        for t in &roles.trash {
            q!(Src::Col(*t), x);
        }
        for &(column, r) in &cs.fixed_queries {
            q!(Src::Fixed(column), rotate(domain, x, r.0));
        }
        for i in 0..permutation_polys.len() {
            q!(Src::Perm(i), x);
        }
        q!(Src::Col(h_poly), x);
        q!(Src::Random, x);

        memory.record("multi_open.start");
        // -- multi-open
        let x1: F = tx.squeeze();
        let x2: F = tx.squeeze();
        let (poly_sets, mut point_sets) = intermediate_sets(&queries).map_err(|()| Error::DuplicatedQuery)?;
        // `Σ x1^i · poly_i` per set, as `inner_product_refs`: the set's columns
        // folded in one pass (a block's sum in memory, each polynomial read
        // once), then the random polynomial's term, regenerated, on top — a
        // sum of exact products, whatever its order.
        let mut q_polys: Vec<ColId> = Vec::with_capacity(poly_sets.len());
        for ids in &poly_sets {
            let out = owned.create(n)?;
            let mut terms: Vec<(ColRef<'_, F>, F)> = Vec::with_capacity(ids.len());
            let mut random: Option<F> = None;
            for (i, sc) in ids.iter().zip(powers(x1)) {
                match polys[*i] {
                    Src::Random => random = Some(sc),
                    other => terms.push((src_ref(other), sc)),
                }
            }
            st(fold_cols((scratch, out), &terms, lincomb_block))?;
            if let Some(sc) = random {
                st(random_poly.axpy_into((scratch, out), sc, lincomb_block))?;
            }
            q_polys.push(out);
        }
        pnp_accel::progress::mark("multi_open.q_polys", 0);
        if SORT_POINT_SETS {
            let mut order: Vec<usize> = (0..point_sets.len()).collect();
            order.sort_by_key(|&i| (point_sets[i].len(), i));
            q_polys = order.iter().map(|&i| q_polys[i]).collect();
            point_sets = order.iter().map(|&i| point_sets[i].clone()).collect();
        }
        // `f_polys`: each `q` divided by `(X − point)` over its set's points (the
        // surplus rows zero — the `resize(2^k)`), and `f_poly = Σ x2^i · f_i`,
        // in one top-down pass: every division carries two elements from block
        // to block, so a block of each `q` is divided down its set's chain in
        // memory and the block of `f_poly` written once. Three blocks of the
        // linear combinations' size whatever the sets (the pool's three).
        let f_poly = owned.create(n)?;
        let sets: Vec<(ColRef<'_, F>, &[F], F)> = point_sets
            .iter()
            .zip(q_polys.iter())
            .zip(powers(x2))
            .map(|((points, &q), sc)| ((scratch, q), points.as_slice(), sc))
            .collect();
        st(fold_quotients((scratch, f_poly), &sets, lincomb_block))?;
        pnp_accel::progress::mark("multi_open.f_poly", 0);
        // A commitment holds its scalar block, its bases and the seam's copies;
        // the pooled combination blocks are freed on either side of it so the
        // two never stack (the multi-open's floor is the larger of them, not
        // their sum).
        drain_pools();
        tx.write_g(&st(srs.commit_col(Basis::Coeff, scratch, f_poly, msm_block))?)?;
        drain_pools();
        pnp_accel::progress::mark("multi_open.f_commit", 0);
        let x3: F = tx.squeeze();
        for &q in &q_polys {
            let v = st(eval_forward(scratch, q, &[x3], lincomb_block))?;
            tx.write_f(&v[0])?;
        }
        pnp_accel::progress::mark("multi_open.q_evals", 0);
        let x4: F = tx.squeeze();
        // `final_poly = Σ x4^i · (q_polys ++ f_poly)`, in that order.
        let terms: Vec<(ColRef<'_, F>, F)> =
            q_polys.iter().chain(std::iter::once(&f_poly)).zip(powers(x4)).map(|(&p, sc)| ((scratch, p), sc)).collect();
        memory.record("proof.done");
        // `π = commit(kate_division(final_poly − v, x3))`, `v = final_poly(x3)`:
        // the quotient's `n − 1` rows and a zero, which commits to the same
        // point. Upstream evaluates `v` and subtracts it from the constant
        // term first; the division reads rows `n − 1` down to 1 and never
        // row 0 (the remainder's row, `kate_division_col`), so `v` — a pass
        // over the whole polynomial — changes nothing it computes and is
        // not computed. The fold and the division are one top-down pass;
        // `final_poly` is never a column.
        let pi_poly = owned.create(n)?;
        st(kate_division_fold((scratch, pi_poly), &terms, x3, lincomb_block))?;
        pnp_accel::progress::mark("multi_open.pi_division", 0);
        drain_pools();
        let pi = st(srs.commit_col(Basis::Coeff, scratch, pi_poly, msm_block))?;
        tx.write_g(&pi)?;

        // -- release everything this proof created
        for cc in [pi_poly, f_poly, h_poly] {
            owned.release(cc);
        }
        for cc in q_polys {
            owned.release(cc);
        }
        let Roles { instance, advice, permuted_input, permuted_table, zs, lookup_products, trash, derived, .. } = std::mem::take(&mut roles);
        for cc in advice.into_iter().chain(instance).chain(zs).chain(lookup_products).chain(trash).chain(permuted_input).chain(permuted_table).chain(derived) {
            owned.release(cc);
        }
        owned.finish();
        owned = Owned::new(scratch, resumable);
        phase_done("multi_open", t_multi_open);
        if t_multi_open.is_some() {
            // Every blocked transform of the proof, by part: the stages
            // before and after the numerator beside its class columns.
            let split: Vec<String> = pnp_domain::device::parts::NAMES.iter().zip(pnp_domain::device::parts::snapshot().iter()).filter(|(_, p)| p.1 > 0).map(|(name, (ms, calls))| format!("{name}={ms:.3}/{calls}")).collect();
            eprintln!("PNP_TRANSFORM_PARTS {} (ms/calls, the process so far)", split.join(" "));
        }
        ckpt!(Phase::MultiOpen, 0);
    } else {
        // The record is the proof: the replayed transcript holds every write.
        // Whatever the store still names was a deferred release.
        owned.release_all();
    }
    drop(owned);
    Ok(())
}

/// [`prove_paged`] over resident inputs: the key's columns copied into a
/// [`MemBlob`] store ([`KeyHead::from_key`]), the SRS as
/// [`SrsSource::Resident`], scratch on a second `MemBlob` — the small-`k`
/// path, and the tests' way of holding the paged prover to the goldens at
/// every block size. The same code runs; only where the bytes live differs.
#[allow(clippy::too_many_arguments)]
pub fn prove_paged_in_memory<C, T, R>(
    srs: &Srs,
    key: &Key,
    budget: &Budget,
    circuit: &C,
    nb_committed_instances: usize,
    instances: &[&[F]],
    transcript: &mut T,
    rng: &mut R,
) -> Result<(), Error>
where
    C: PlonkCircuit<F>,
    T: Transcript,
    R: RngCore + CryptoRng,
    F: Hashable<T::Hash> + Sampleable<T::Hash>,
    G1Projective: Hashable<T::Hash>,
{
    let scratch: Store<F> = Store::new(Box::new(MemBlob::new()));
    prove_paged_with_scratch(srs, key, &scratch, budget, circuit, nb_committed_instances, instances, transcript, rng)
}

/// [`prove_paged_in_memory`] with the scratch store of the caller's choosing
/// — a `TieredBlob` over a file, a sealed file, a blob that refuses writes —
/// and the key and SRS resident as there. What holds the goldens to the
/// paged prover over every blob the hosts compose (`tests/tiered_goldens.rs`).
/// On return the scratch holds no columns, as after [`prove_paged`].
#[allow(clippy::too_many_arguments)]
pub fn prove_paged_with_scratch<C, T, R>(
    srs: &Srs,
    key: &Key,
    scratch: &Store<F>,
    budget: &Budget,
    circuit: &C,
    nb_committed_instances: usize,
    instances: &[&[F]],
    transcript: &mut T,
    rng: &mut R,
) -> Result<(), Error>
where
    C: PlonkCircuit<F>,
    T: Transcript,
    R: RngCore + CryptoRng,
    F: Hashable<T::Hash> + Sampleable<T::Hash>,
    G1Projective: Hashable<T::Hash>,
{
    let key_store: Store<F> = Store::new(Box::new(MemBlob::new()));
    let head = KeyHead::from_key(key, &key_store).map_err(|e| match e {
        pnp_keygen::Error::Io(e) => Error::Store(e),
        other => Error::Store(std::io::Error::new(std::io::ErrorKind::InvalidData, other.to_string())),
    })?;
    let srs = SrsSource::Resident(srs.clone());
    let r = prove_paged(&srs, &head, &key_store, scratch, budget, circuit, nb_committed_instances, instances, transcript, rng);
    debug_assert!(scratch.bytes() == 0, "prove_paged left {} bytes in scratch", scratch.bytes());
    r
}

/// [`prove_paged_with_scratch`] under a resumable [`Session`]: the key and
/// SRS resident, the scratch the caller's (reopened with the record's layout
/// on a resume). The in-process interrupt-and-resume harness of
/// `tests/resume.rs` runs on this.
#[allow(clippy::too_many_arguments)]
pub fn prove_paged_with_scratch_resumable<C, T, R>(
    srs: &Srs,
    key: &Key,
    scratch: &Store<F>,
    budget: &Budget,
    circuit: &C,
    nb_committed_instances: usize,
    instances: &[&[F]],
    transcript: &mut T,
    rng: &mut R,
    session: &mut Session<'_>,
) -> Result<(), Error>
where
    C: PlonkCircuit<F>,
    T: Transcript,
    R: ResumableRng,
    F: Hashable<T::Hash> + Sampleable<T::Hash>,
    G1Projective: Hashable<T::Hash>,
{
    let key_store: Store<F> = Store::new(Box::new(MemBlob::new()));
    let head = KeyHead::from_key(key, &key_store).map_err(|e| match e {
        pnp_keygen::Error::Io(e) => Error::Store(e),
        other => Error::Store(std::io::Error::new(std::io::ErrorKind::InvalidData, other.to_string())),
    })?;
    let srs = SrsSource::Resident(srs.clone());
    prove_paged_resumable(&srs, &head, &key_store, scratch, budget, circuit, nb_committed_instances, instances, transcript, rng, session)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_plan::Laid;

    /// The block probe is asked for the transform the prover runs at each
    /// block it tries: one rule, [`class_layout_at`], for both. At the
    /// shapes of the measured proofs — 63 bands transformed, reach 6, a
    /// window of 32 768 rows — a column of 2^25 rows in blocks of 2^20 is
    /// left in tiles of the window, two blocks' pieces of half a chunk
    /// written together; in blocks of 2^22 the strips' reader has room and
    /// the tiles are not taken; in blocks of 2^19 a piece is a quarter of a
    /// chunk: neither, the transpose. Columns of 2^24 and 2^23 rows in
    /// blocks of 2^20 are tiles a block at a time, one of 2^22 rows is the
    /// strips'. Without a native plan nothing is in tiles.
    #[test]
    fn the_block_probe_times_what_the_prover_leaves_a_class_column_in() {
        let (window, reach, bands) = (32768usize, 6usize, 63usize);
        let layout = |log_n: u32, log_block: u32, native: bool| class_layout_at(1 << log_n, 1 << log_block, window, reach, bands, native);
        let laid = |log_n: u32, log_block: u32, native: bool| class_laid(layout(log_n, log_block, native), window, bands);
        let tiles = |group| Laid::Tiles { log_tile: 15, group };
        for (log_n, log_block, native, want) in [
            (25u32, 20u32, true, tiles(2)),
            (25, 22, true, Laid::Strips),
            (25, 19, true, Laid::Natural),
            (24, 20, true, tiles(1)),
            (23, 20, true, tiles(1)),
            (22, 20, true, Laid::Strips),
            (25, 20, false, Laid::Natural),
            (25, 22, false, Laid::Strips),
            (24, 20, false, Laid::Natural),
            (22, 20, false, Laid::Strips),
        ] {
            assert_eq!(laid(log_n, log_block, native), want, "2^{log_n} rows in blocks of 2^{log_block}, native plan: {native}");
            let l = layout(log_n, log_block, native);
            assert!(l.strips.is_none() || l.tiles.is_none(), "2^{log_n} rows in blocks of 2^{log_block}: strips or tiles, never both");
            assert!(l.strips.is_none_or(|(_, count)| count == bands), "2^{log_n} rows in blocks of 2^{log_block}: every band in strips");
        }
        // The rule the prover takes its tiles by is the one the probe asks.
        let t = layout(25, 20, true).tiles.expect("tiles at k=25 under the device's block");
        assert_eq!((t.runs, t.piece_rows, t.group, t.head_rows), (32, 1024, 2, 6144));
        assert_eq!(layout(25, 20, false), ClassLayout { strips: None, tiles: None }, "no native plan: the transpose, as it was");
    }
}
