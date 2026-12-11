//! A device transform, when the host has one.
//!
//! The in-memory FFT ([`fft_with`](crate::fft_with), the block pass of every
//! blocked transform of the paged prover) is the arithmetic the browser is
//! slowest at: at k=22 on eight wasm threads with the MSMs already on the
//! GPU, the numerator's transforms are 45 % of the proof (measured). A host
//! with a device that transforms a block — `pnp-webgpu`'s NTT, reached from the
//! browser through the agent and the ring — installs it here once; every
//! transform at or above its size then goes to the device, and the rest stays
//! as it was. A DFT is one function of its input, so the bytes are the CPU's.
//!
//! The hook is type-erased: it sees the elements' bytes. It is only ever
//! installed by a host whose field is `midnight_curves::Fq` (32 bytes,
//! Montgomery form), and the call sites refuse any other element size, so
//! a host of another field simply never reaches it.
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::OnceLock;

/// `(elements, count, log_n, omega, twist)`: transform `count` elements of
/// 32 bytes at `elements` in place on the root `omega` (32 bytes) — after
/// multiplying element `i` by `c · r^i` when `twist` is not null (64
/// bytes: the scale `c`, then the ratio `r`, in the elements' form; the
/// four-step transform's coset twist, its decomposition's twiddle and
/// its output scale arrive this way) — returning `true`; or `false` to
/// leave them untouched for the CPU, twist included. Must not panic.
pub type Hook = Box<dyn Fn(*mut u8, usize, u32, *const u8, *const u8) -> bool + Send + Sync>;

static HOOK: OnceLock<(Hook, u32)> = OnceLock::new();
static TAKEN: AtomicU64 = AtomicU64::new(0);
static DECLINED: AtomicU64 = AtomicU64::new(0);

/// Install the device transform for sizes `2^log_n` with `log_n >= min_log_n`.
/// Once per process; `false` when one is already installed.
pub fn install(hook: Hook, min_log_n: u32) -> bool {
    HOOK.set((hook, min_log_n)).is_ok()
}

/// Whether a device transform is installed.
pub fn installed() -> bool {
    HOOK.get().is_some()
}

/// `(transforms the device took, transforms it declined)` since process start.
pub fn stats() -> (u64, u64) {
    (
        TAKEN.load(Ordering::Relaxed),
        DECLINED.load(Ordering::Relaxed),
    )
}

/// Offer `a` (on `omega`, size `2^log_n`, its input twist `[c, r]` if
/// any) to the device: `true` when it transformed it, twist included. The
/// element and field types must both be 32 bytes.
#[inline]
pub(crate) fn try_transform<F, G>(
    a: &mut [G],
    log_n: u32,
    omega: &F,
    twist: Option<&[F; 2]>,
) -> bool {
    if std::mem::size_of::<G>() != 32
        || std::mem::size_of::<F>() != 32
        || std::mem::align_of::<G>() > 8
    {
        return false;
    }
    let Some((hook, min)) = HOOK.get() else {
        return false;
    };
    if log_n < *min {
        return false;
    }
    let twist = twist.map_or(std::ptr::null(), |t| t.as_ptr() as *const u8);
    let ok = hook(
        a.as_mut_ptr() as *mut u8,
        a.len(),
        log_n,
        omega as *const F as *const u8,
        twist,
    );
    if ok {
        TAKEN.fetch_add(1, Ordering::Relaxed);
    } else {
        DECLINED.fetch_add(1, Ordering::Relaxed);
    }
    ok
}

/// The device transform in two halves, so the thread that runs a pass
/// reads and writes its neighbours while the device has one: what a host
/// whose device sits behind a request (the browser's agent and ring)
/// installs beside the [`Hook`], for the hook's sizes. The arguments are
/// the hook's, type-erased the same way. Used only by the thread that runs
/// the transforms' loop, one transform in flight at a time; none of it
/// may panic.
pub trait Flight: Send + Sync {
    /// Whether to use the pipelined path. A disabled flight keeps the
    /// synchronous transform hook available (for native A/B measurements).
    fn enabled(&self) -> bool {
        true
    }
    /// A later [`submit`](Self::submit) of `count` elements will carry
    /// `twist` (as the hook's, or null): whatever the host derives from it
    /// may be made now, while the transform before it is still with the
    /// device.
    fn prepare(&self, _count: usize, _twist: *const u8) {}
    /// Hand the transform of `count` elements at `elements` to the device
    /// and return without waiting: `true` when it is in flight — the
    /// elements, the root and the twist copied, the elements still the
    /// caller's and untouched until [`land`](Self::land); `false` when
    /// nothing is in flight.
    fn submit(
        &self,
        elements: *const u8,
        count: usize,
        log_n: u32,
        omega: *const u8,
        twist: *const u8,
    ) -> bool;
    /// The transform in flight, over the `count` elements at `elements`
    /// (the ones submitted): `true` with them transformed, twist included,
    /// or `false` with them untouched. The device is given back either way.
    fn land(&self, elements: *mut u8, count: usize) -> bool;

    /// How many transforms of `count` elements each, all on one root after
    /// one `twist` (as the hook's, or null), one request to the device
    /// carries: what a list of such transforms is cut into. Below 2 — the
    /// default, a host without batches — every transform is a request of
    /// its own ([`submit`](Self::submit) / [`land`](Self::land)).
    fn batch_capacity(&self, _count: usize, _twist: *const u8) -> usize {
        1
    }
    /// Open a request for `slots` transforms of `count` elements each on
    /// `omega` after `twist`: `true` with the device the caller's until
    /// [`batch_close`](Self::batch_close) — which then follows on every
    /// path —, `false` with nothing open (and nothing to close).
    fn batch_open(
        &self,
        _slots: usize,
        _count: usize,
        _log_n: u32,
        _omega: *const u8,
        _twist: *const u8,
    ) -> bool {
        false
    }
    /// Copy transform `slot`'s input (`count` elements at `elements`) into
    /// the open request. `false`: the request cannot be made; close it.
    fn batch_put(&self, _slot: usize, _elements: *const u8, _count: usize) -> bool {
        false
    }
    /// Hand the open request, every slot put, to the device and wait for
    /// it: `true` with every transform done — each to be taken —, `false`
    /// with none of them (the inputs are the caller's to transform from
    /// their sources; nothing of the request is to be trusted).
    fn batch_run(&self) -> bool {
        false
    }
    /// Copy transform `slot`'s output over the `count` elements at
    /// `elements`, after a `true` [`batch_run`](Self::batch_run). `false`
    /// leaves them unspecified: that transform and the ones not yet taken
    /// are the caller's again, from their sources.
    fn batch_take(&self, _slot: usize, _elements: *mut u8, _count: usize) -> bool {
        false
    }
    /// The open request is over, whatever became of it: the device is
    /// given back.
    fn batch_close(&self) {}
}

static FLIGHT: OnceLock<Box<dyn Flight>> = OnceLock::new();

/// Install the transforms' flight, for the sizes the hook takes ([`install`]
/// first). Once per process; `false` when one is installed or no hook is.
pub fn install_flight(flight: Box<dyn Flight>) -> bool {
    installed() && FLIGHT.set(flight).is_ok()
}

/// Whether a transform of `2^log_n` elements can go to the device in two
/// halves: the sizes [`try_transform`] offers, and a flight installed.
pub(crate) fn can_fly<F, G>(log_n: u32) -> bool {
    std::mem::size_of::<G>() == 32
        && std::mem::size_of::<F>() == 32
        && std::mem::align_of::<G>() <= 8
        && log_n >= 2
        && FLIGHT.get().is_some_and(|f| f.enabled())
        && HOOK.get().is_some_and(|(_, min)| log_n >= *min)
}

/// The size from which a LIST of transforms goes to the device in batches
/// although one transform of that size alone does not: below the hook's
/// floor a request's fixed cost is more than the transform it carries, and
/// a request that carries several ([`Flight::batch_capacity`] of 2 or
/// more) shares it between them. `u32::MAX`: unset — a list goes to the
/// device at the hook's sizes only.
static LIST_MIN: AtomicU32 = AtomicU32::new(u32::MAX);

/// Let a list's transforms of `2^min_log_n` elements and up go to the
/// device where its request carries two or more of them, below the hook's
/// own floor too (at and above it they already do): the host's answer
/// about its device for transforms in batches, as [`install`]'s floor is
/// its answer for one alone. `u32::MAX` takes it back. A transform of such
/// a size that no batch carries — a list of one, a batch the device
/// declines — stays the CPU's.
pub fn set_list_floor(min_log_n: u32) {
    LIST_MIN.store(min_log_n, Ordering::Relaxed);
}

/// The floor [`set_list_floor`] set, if one is.
pub fn list_floor() -> Option<u32> {
    let min = LIST_MIN.load(Ordering::Relaxed);
    (min != u32::MAX).then_some(min)
}

/// Whether a list of transforms of `2^log_n` elements may go to the device
/// in batches where one of them alone may not ([`can_fly`] says no): a
/// flight installed and enabled ([`Flight::enabled`], as `can_fly` asks),
/// and the size from the lists' floor up but below the hook's.
pub(crate) fn can_batch_below<F, G>(log_n: u32) -> bool {
    std::mem::size_of::<G>() == 32
        && std::mem::size_of::<F>() == 32
        && std::mem::align_of::<G>() <= 8
        && log_n >= 2
        && log_n >= LIST_MIN.load(Ordering::Relaxed)
        && FLIGHT.get().is_some_and(|f| f.enabled())
        && HOOK.get().is_some_and(|(_, min)| log_n < *min)
}

/// What the next submit will carry ([`Flight::prepare`]).
pub(crate) fn prepare<F>(count: usize, twist: Option<&[F; 2]>) {
    if let Some(f) = FLIGHT.get() {
        f.prepare(
            count,
            twist.map_or(std::ptr::null(), |t| t.as_ptr() as *const u8),
        );
    }
}

/// A transform the device holds: its elements, borrowed until it lands.
pub(crate) struct InFlight<'a, G> {
    a: Option<&'a mut [G]>,
}

impl<'a, G> InFlight<'a, G> {
    /// The transform lands: the elements, and whether the device
    /// transformed them (counted taken) or left them as they were (counted
    /// declined).
    pub(crate) fn land(mut self) -> (&'a mut [G], bool) {
        let a = self.a.take().expect("a transform in flight lands once");
        let ok = land_raw(a);
        (a, ok)
    }
}

/// A transform still in flight when its guard goes — a read or a write
/// failed between the halves, or a panic — lands with its answer dropped,
/// so the device (the ring and its lock) is given back on every exit.
impl<G> Drop for InFlight<'_, G> {
    fn drop(&mut self) {
        if let Some(a) = self.a.take() {
            land_raw(a);
        }
    }
}

fn land_raw<G>(a: &mut [G]) -> bool {
    let f = FLIGHT.get().expect("a transform in flight has a flight");
    let ok = f.land(a.as_mut_ptr() as *mut u8, a.len());
    if ok {
        TAKEN.fetch_add(1, Ordering::Relaxed);
    } else {
        DECLINED.fetch_add(1, Ordering::Relaxed);
    }
    ok
}

/// Offer `a` (as [`try_transform`] does) to the device without waiting:
/// `Ok` while it is in flight, `Err(a)` untouched when the device declined
/// (counted). Only where [`can_fly`].
pub(crate) fn submit<'a, F, G>(
    a: &'a mut [G],
    log_n: u32,
    omega: &F,
    twist: Option<&[F; 2]>,
) -> Result<InFlight<'a, G>, &'a mut [G]> {
    debug_assert!(can_fly::<F, G>(log_n));
    let Some(f) = FLIGHT.get() else { return Err(a) };
    let twist = twist.map_or(std::ptr::null(), |t| t.as_ptr() as *const u8);
    if f.submit(
        a.as_ptr() as *const u8,
        a.len(),
        log_n,
        omega as *const F as *const u8,
        twist,
    ) {
        Ok(InFlight { a: Some(a) })
    } else {
        DECLINED.fetch_add(1, Ordering::Relaxed);
        Err(a)
    }
}

/// What one request to the device carries of a list of transforms of
/// `count` elements with this twist ([`Flight::batch_capacity`]); 1 where
/// there is no flight or the elements are not the device's.
pub(crate) fn batch_capacity<F, G>(count: usize, twist: Option<&[F; 2]>) -> usize {
    if std::mem::size_of::<G>() != 32
        || std::mem::size_of::<F>() != 32
        || std::mem::align_of::<G>() > 8
    {
        return 1;
    }
    FLIGHT.get().map_or(1, |f| {
        f.batch_capacity(
            count,
            twist.map_or(std::ptr::null(), |t| t.as_ptr() as *const u8),
        )
        .max(1)
    })
}

/// A request for several transforms, open: the device is this thread's
/// until the guard goes, on every exit — a refusal, a store error between
/// the puts or the takes, a panic.
pub(crate) struct Batch {
    slots: usize,
    count: usize,
}

/// Open a request for `slots` transforms of `count = 2^log_n` elements on
/// `omega` after `twist` ([`Flight::batch_open`]); `None` when the device
/// takes none (nothing is open). Only where [`can_fly`] or
/// [`can_batch_below`].
pub(crate) fn batch_open<F, G>(
    slots: usize,
    count: usize,
    log_n: u32,
    omega: &F,
    twist: Option<&[F; 2]>,
) -> Option<Batch> {
    debug_assert!(
        (can_fly::<F, G>(log_n) || can_batch_below::<F, G>(log_n)) && count == 1 << log_n
    );
    let f = FLIGHT.get()?;
    let twist = twist.map_or(std::ptr::null(), |t| t.as_ptr() as *const u8);
    // Not `then_some`: a guard made for a request that was not opened
    // would close one on its way out.
    if f.batch_open(slots, count, log_n, omega as *const F as *const u8, twist) {
        Some(Batch { slots, count })
    } else {
        None
    }
}

impl Batch {
    /// Transform `slot`'s input into the request ([`Flight::batch_put`]).
    pub(crate) fn put<G>(&self, slot: usize, a: &[G]) -> bool {
        debug_assert!(slot < self.slots && a.len() == self.count);
        FLIGHT
            .get()
            .is_some_and(|f| f.batch_put(slot, a.as_ptr() as *const u8, a.len()))
    }
    /// The request to the device and back ([`Flight::batch_run`]): `true`
    /// with every transform done (each counted taken), `false` with none
    /// (the caller's fallback counts them as it offers or computes them).
    pub(crate) fn run(&self) -> bool {
        let ok = FLIGHT.get().is_some_and(|f| f.batch_run());
        if ok {
            TAKEN.fetch_add(self.slots as u64, Ordering::Relaxed);
        }
        ok
    }
    /// Transform `slot`'s output over `a` ([`Flight::batch_take`]).
    pub(crate) fn take<G>(&self, slot: usize, a: &mut [G]) -> bool {
        debug_assert!(slot < self.slots && a.len() == self.count);
        FLIGHT
            .get()
            .is_some_and(|f| f.batch_take(slot, a.as_mut_ptr() as *mut u8, a.len()))
    }
}

impl Drop for Batch {
    fn drop(&mut self) {
        if let Some(f) = FLIGHT.get() {
            f.batch_close();
        }
    }
}

/// A host's observer of the four-step transform's passes (`fft_four_step`):
/// called with 0 as the transform starts (so the column pass can be told
/// from whatever produced the column), 1 after the column pass, 2 after
/// the block pass, 3 after the transpose (right after the block pass
/// where the transform leaves strips, `fft_four_step_strips_from`) — the
/// split a host without a clock of its own cannot take
/// (the browser's sub-stage marks, `EventKind::Mark`). Nothing else; the
/// transform's bytes are not its business. Installed once per process.
pub type PassObserver = fn(u32);

static PASS_OBSERVER: OnceLock<PassObserver> = OnceLock::new();

/// Install the pass observer. Once per process; `false` when one is
/// already installed.
pub fn observe_passes(f: PassObserver) -> bool {
    PASS_OBSERVER.set(f).is_ok()
}

/// A pass of a four-step transform ended (0: the transform started).
#[inline]
pub(crate) fn pass_done(pass: u32) {
    if let Some(f) = PASS_OBSERVER.get() {
        f(pass);
    }
}

/// Where a blocked transform's wall time goes on the thread that runs it:
/// the reads of its input, the CPU's part, the device's submit and landing,
/// the writes — the split the stage trace prints under a stage made of
/// transforms (`PNP_STAGE numerator.class_cols.parts`). The pass observer
/// above tells the passes apart and no more; a pass that reads, computes and
/// writes in turn needs its own clock readings. Off until a host turns it on
/// ([`parts::enable`]: the prover's stage trace does), and never on wasm32,
/// where this crate has no clock: then every call below is one load of a
/// flag. A transform's bytes are not its business.
pub mod parts {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::Instant;

    /// How many parts there are.
    pub const N: usize = 15;
    /// The parts, in [`snapshot`]'s order. `p1`, `p3`: the four-step's column
    /// pass and its transpose. `block`: its block pass where no transform is
    /// left with the device, and a one-block transform's three steps — the
    /// transform is the device's where it takes one and waits for it, the
    /// CPU's otherwise. `flight`: transforms one after another with the
    /// device's one in flight (the block pass where the device takes blocks;
    /// a list of one-block transforms) — `prepare` is the next transform's
    /// twist handed over, `submit` the hand-over of its rows (the copy to the
    /// device included), `land` the wait for the one in flight and the copy
    /// back, `cpu` a transform the device declined.
    pub const NAMES: [&str; N] = [
        "p1.read",
        "p1.cpu",
        "p1.write",
        "block.read",
        "block.transform",
        "block.write",
        "flight.read",
        "flight.prepare",
        "flight.submit",
        "flight.land",
        "flight.cpu",
        "flight.write",
        "p3.read",
        "p3.cpu",
        "p3.write",
    ];
    pub(crate) const P1_READ: usize = 0;
    pub(crate) const P1_CPU: usize = 1;
    pub(crate) const P1_WRITE: usize = 2;
    pub(crate) const BLOCK_READ: usize = 3;
    pub(crate) const BLOCK_TRANSFORM: usize = 4;
    pub(crate) const BLOCK_WRITE: usize = 5;
    pub(crate) const FLIGHT_READ: usize = 6;
    pub(crate) const FLIGHT_PREPARE: usize = 7;
    pub(crate) const FLIGHT_SUBMIT: usize = 8;
    pub(crate) const FLIGHT_LAND: usize = 9;
    pub(crate) const FLIGHT_CPU: usize = 10;
    pub(crate) const FLIGHT_WRITE: usize = 11;
    pub(crate) const P3_READ: usize = 12;
    pub(crate) const P3_CPU: usize = 13;
    pub(crate) const P3_WRITE: usize = 14;

    static ON: AtomicBool = AtomicBool::new(false);
    static NS: [AtomicU64; N] = [const { AtomicU64::new(0) }; N];
    static CALLS: [AtomicU64; N] = [const { AtomicU64::new(0) }; N];

    /// Turn the split on or off for the process. Never on on wasm32.
    pub fn enable(on: bool) {
        ON.store(on && cfg!(not(target_arch = "wasm32")), Ordering::Relaxed);
    }

    /// A part begins: the clock's reading, or nothing while the split is off.
    #[inline]
    pub(crate) fn start() -> Option<Instant> {
        if ON.load(Ordering::Relaxed) {
            Some(Instant::now())
        } else {
            None
        }
    }

    /// What began at `t` was part `i`. Returns the clock's reading now, for
    /// the part that follows at once.
    #[inline]
    pub(crate) fn end(i: usize, t: Option<Instant>) -> Option<Instant> {
        let t = t?;
        let now = Instant::now();
        NS[i].fetch_add(now.duration_since(t).as_nanos() as u64, Ordering::Relaxed);
        CALLS[i].fetch_add(1, Ordering::Relaxed);
        Some(now)
    }

    /// `(milliseconds, calls)` a part since the process began, in
    /// [`NAMES`]' order. A stage's share is the difference of two snapshots.
    pub fn snapshot() -> [(f64, u64); N] {
        std::array::from_fn(|i| {
            (
                NS[i].load(Ordering::Relaxed) as f64 / 1e6,
                CALLS[i].load(Ordering::Relaxed),
            )
        })
    }
}

/// Device data + one root table + the largest split twist table; a calibration
/// also holds a CPU result, its root table and bit-reversal pairs. This whole
/// peak must fit the accelerator's reservation, not only the device buffers.
pub fn native_ntt_bytes(log_n: u32, probe: bool) -> Option<u64> {
    if !(1..=30).contains(&log_n) {
        return None;
    }
    let n = 1u64 << log_n;
    let twists = ((1u64 << log_n.div_ceil(2)) + (1u64 << (log_n / 2))) * 32;
    Some(n * if probe { 100 } else { 48 } + 2 * twists)
}
