//! The route of a stream is one decision at its start, not one per block.
//!
//! Every GPU backend in this workspace routes a call on its length against
//! a point floor. Under the trait's per-block default that floor is applied
//! to every block of a stream separately, so a commitment streamed in
//! blocks below the floor never reaches the device, a stream whose tail is
//! short hops to the CPU for the tail, and — because the seam's guarded
//! zero filter runs per block too — a block with enough zeros compacts to
//! below the floor and hops as well. A backend that keeps its buckets on
//! the device cannot hop: the partial sum is on the device.
//!
//! [`route_stream`] is the one rule, and this file shows the two shapes on
//! a mock backend that records where each block went: the default flips,
//! the override does not, and both return the same element.

use pnp_accel_core::{
    msm_g1_block_into_on, msm_g1_blocks, route_stream, stream, to_affine_vec, CpuBackend,
    MsmBackend, MsmBlocks, MsmJob, Point, PointAffine, Scalar, SliceBlocks, StreamRoute, WithTotal,
};
use rand::{RngCore, SeedableRng};
use std::cell::RefCell;
use std::sync::Mutex;

fn random_fr(rng: &mut impl RngCore) -> Scalar {
    let mut wide = [0u8; 64];
    rng.fill_bytes(&mut wide);
    let mut scalar = blst::blst_scalar::default();
    let mut out = blst::blst_fr::default();
    unsafe {
        blst::blst_scalar_from_be_bytes(&mut scalar, wide.as_ptr(), 64);
        blst::blst_fr_from_scalar(&mut out, &scalar);
    }
    out
}

fn random_point(rng: &mut impl RngCore) -> Point {
    let mut msg = [0u8; 32];
    rng.fill_bytes(&mut msg);
    let mut p = blst::blst_p1::default();
    unsafe {
        blst::blst_hash_to_g1(
            &mut p,
            msg.as_ptr(),
            msg.len(),
            std::ptr::null(),
            0,
            std::ptr::null(),
            0,
        )
    };
    p
}

fn setup(seed: u64, n: usize) -> (Vec<Scalar>, Vec<PointAffine>) {
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
    let mut scalars: Vec<Scalar> = (0..n).map(|_| random_fr(&mut rng)).collect();
    // A run of zeros long enough that one block of 512 compacts below a
    // floor of 400 under the seam's guarded filter (it drops a term when
    // the copy is worth it), and a short tail.
    for s in scalars.iter_mut().skip(n / 2).take(200) {
        *s = Scalar::default();
    }
    let proj: Vec<Point> = (0..n).map(|_| random_point(&mut rng)).collect();
    (scalars, to_affine_vec(&proj))
}

fn eq(a: &Point, b: &Point) -> bool {
    unsafe { blst::blst_p1_is_equal(a, b) }
}

/// Where a call went: the "device" (a CPU MSM wearing a badge) or the
/// fallback. A point floor, like every real accelerator's.
struct Mock {
    floor: usize,
    log: Mutex<RefCell<Vec<(&'static str, usize)>>>,
    inner: CpuBackend,
    /// `true`: route the stream once at its start and keep it there.
    route_once: bool,
}

impl Mock {
    fn new(floor: usize, route_once: bool) -> Self {
        Mock {
            floor,
            log: Mutex::new(RefCell::new(Vec::new())),
            inner: CpuBackend::default(),
            route_once,
        }
    }
    fn log(&self) -> Vec<(&'static str, usize)> {
        self.log.lock().unwrap().borrow().clone()
    }
    fn reset(&self) {
        self.log.lock().unwrap().borrow_mut().clear();
    }
}

impl MsmBackend for Mock {
    fn name(&self) -> &'static str {
        "mock"
    }
    fn msm_g1(&self, scalars: &[Scalar], bases: &[PointAffine]) -> Point {
        let side = if scalars.len() >= self.floor {
            "device"
        } else {
            "cpu"
        };
        self.log
            .lock()
            .unwrap()
            .borrow_mut()
            .push((side, scalars.len()));
        self.inner.msm_g1(scalars, bases)
    }
    fn msm_g1_blocks(&self, blocks: &mut dyn MsmBlocks) -> Point {
        if !self.route_once {
            // The trait's default, restated: every block its own call.
            let mut acc = pnp_accel_core::identity();
            while let Some(j) = blocks.next_block() {
                msm_g1_block_into_on(self, &mut acc, j.scalars, j.bases);
            }
            return acc;
        }
        let total = blocks.total_len();
        let Some(first) = blocks.next_block() else {
            return pnp_accel_core::identity();
        };
        let route = route_stream(total, first.scalars.len(), self.floor);
        let side = match route {
            StreamRoute::Accelerator => "device",
            StreamRoute::Cpu => "cpu",
        };
        // Every block on the chosen side, the first included; a
        // bucket-keeping backend would fold into device buckets here.
        let mut acc = pnp_accel_core::identity();
        let mut fold = |j: MsmJob<'_>| {
            self.log
                .lock()
                .unwrap()
                .borrow_mut()
                .push((side, j.scalars.len()));
            let part = self.inner.msm_g1(j.scalars, j.bases);
            unsafe { blst::blst_p1_add_or_double(&mut acc, &acc, &part) };
        };
        fold(first);
        while let Some(j) = blocks.next_block() {
            fold(j);
        }
        acc
    }
}

#[test]
fn the_rule_is_the_announced_length_else_the_first_block_never_less_than_it() {
    assert_eq!(
        route_stream(Some(1 << 20), 1 << 10, 16_384),
        StreamRoute::Accelerator
    );
    assert_eq!(route_stream(None, 1 << 10, 16_384), StreamRoute::Cpu);
    assert_eq!(route_stream(None, 16_384, 16_384), StreamRoute::Accelerator);
    assert_eq!(
        route_stream(Some(100), 16_384, 16_384),
        StreamRoute::Accelerator,
        "a first block longer than the announced length still counts"
    );
    assert_eq!(route_stream(Some(16_383), 1, 16_384), StreamRoute::Cpu);
    assert_eq!(route_stream(Some(0), 0, 1), StreamRoute::Cpu);
    assert_eq!(
        route_stream(None, 0, 0),
        StreamRoute::Accelerator,
        "a floor of zero routes everything to the device"
    );
}

#[test]
fn the_default_flips_per_block_and_the_routed_stream_does_not() {
    let n = 4096;
    let (scalars, bases) = setup(9, n);
    let want = CpuBackend::default().msm_g1(&scalars, &bases);
    let block = 512;
    let floor = 400;

    // The default: each block is routed on its own length after the zero
    // filter. The block holding the 200-row zero run compacts to 312 rows
    // and goes to the CPU; its neighbours go to the device.
    let flipping = Mock::new(floor, false);
    let got = msm_g1_blocks_on(&flipping, &mut SliceBlocks::new(&scalars, &bases, block));
    assert!(eq(&got, &want));
    let log = flipping.log();
    assert_eq!(log.len(), n / block);
    let sides: Vec<&str> = log.iter().map(|(s, _)| *s).collect();
    assert!(
        sides.contains(&"device") && sides.contains(&"cpu"),
        "the default flips mid-stream: {log:?}"
    );
    assert_eq!(
        log[n / 2 / block],
        ("cpu", block - 200),
        "the compacted block is the one that flipped: {log:?}"
    );

    // Routed once on the announced length: every block on the device, the
    // compacted one included, and the tail too.
    let routed = Mock::new(floor, true);
    let got = msm_g1_blocks_on(&routed, &mut SliceBlocks::new(&scalars, &bases, block));
    assert!(eq(&got, &want));
    let log = routed.log();
    assert_eq!(log.len(), n / block);
    assert!(log.iter().all(|(s, _)| *s == "device"), "{log:?}");

    // Blocks below the floor, the whole stream above it: the default sends
    // everything to the CPU; the route sends everything to the device.
    let tiny = 256;
    flipping.reset();
    let got = msm_g1_blocks_on(&flipping, &mut SliceBlocks::new(&scalars, &bases, tiny));
    assert!(eq(&got, &want));
    assert!(
        flipping.log().iter().all(|(s, _)| *s == "cpu"),
        "{:?}",
        flipping.log()
    );
    routed.reset();
    let got = msm_g1_blocks_on(&routed, &mut SliceBlocks::new(&scalars, &bases, tiny));
    assert!(eq(&got, &want));
    assert!(
        routed.log().iter().all(|(s, _)| *s == "device"),
        "{:?}",
        routed.log()
    );

    // A source that cannot announce its length is routed on its first
    // block — to the CPU here — unless the caller wraps it in `WithTotal`.
    struct Mute<'a>(SliceBlocks<'a>);
    impl MsmBlocks for Mute<'_> {
        fn next_block(&mut self) -> Option<MsmJob<'_>> {
            self.0.next_block()
        }
    }
    routed.reset();
    let got = msm_g1_blocks_on(&routed, &mut Mute(SliceBlocks::new(&scalars, &bases, tiny)));
    assert!(eq(&got, &want));
    assert!(
        routed.log().iter().all(|(s, _)| *s == "cpu"),
        "{:?}",
        routed.log()
    );
    routed.reset();
    let mut inner = Mute(SliceBlocks::new(&scalars, &bases, tiny));
    let got = msm_g1_blocks_on(&routed, &mut WithTotal::new(&mut inner, n));
    assert!(eq(&got, &want));
    assert!(
        routed.log().iter().all(|(s, _)| *s == "device"),
        "{:?}",
        routed.log()
    );

    // A stream shorter than the floor stays on the CPU whole, however it
    // is cut.
    let short = 300;
    routed.reset();
    let got = msm_g1_blocks_on(
        &routed,
        &mut SliceBlocks::new(&scalars[..short], &bases[..short], 64),
    );
    assert!(eq(
        &got,
        &CpuBackend::default().msm_g1(&scalars[..short], &bases[..short])
    ));
    assert!(
        routed.log().iter().all(|(s, _)| *s == "cpu"),
        "{:?}",
        routed.log()
    );

    // `total_len` reaches a backend through the installed slot's stream
    // entry unchanged: the resident source announces its length.
    assert_eq!(SliceBlocks::new(&scalars, &bases, 7).total_len(), Some(n));
    assert_eq!(
        WithTotal::new(&mut Mute(SliceBlocks::new(&scalars, &bases, 7)), 5).total_len(),
        Some(5)
    );
    let _ = msm_g1_blocks; // the slot entry; not installed here, so not called
    let _ = stream::SliceBlocks::new(&scalars, &bases, 1);
}

/// The trait method on a named backend — what `msm_g1_blocks` does on the
/// installed one.
fn msm_g1_blocks_on(b: &Mock, blocks: &mut dyn MsmBlocks) -> Point {
    b.msm_g1_blocks(blocks)
}
