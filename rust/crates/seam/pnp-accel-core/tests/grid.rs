//! The capped MSM on blst's tile grid against blst's own uncapped MSM, at
//! the sizes where the window changes (`pippenger_window_size` steps at
//! every power of two) and either side of them, under caps from 2 to 16:
//! the cap changes the grid (`breakdown` takes the pool's size), the point
//! must not change with it.

use pnp_accel_core::{CpuBackend, MsmBackend, Point, PointAffine, Scalar};
use rand::{RngCore, SeedableRng};

fn random_fr(rng: &mut impl RngCore) -> Scalar {
    let mut wide = [0u8; 64];
    rng.fill_bytes(&mut wide);
    let mut scalar = blst::blst_scalar::default();
    let mut out = Scalar::default();
    unsafe {
        blst::blst_scalar_from_be_bytes(&mut scalar, wide.as_ptr(), 64);
        blst::blst_fr_from_scalar(&mut out, &scalar);
    }
    out
}

fn random_affine(rng: &mut impl RngCore) -> PointAffine {
    let mut msg = [0u8; 32];
    rng.fill_bytes(&mut msg);
    let mut p = Point::default();
    let mut a = PointAffine::default();
    unsafe {
        blst::blst_hash_to_g1(
            &mut p,
            msg.as_ptr(),
            msg.len(),
            std::ptr::null(),
            0,
            std::ptr::null(),
            0,
        );
        blst::blst_p1_to_affine(&mut a, &p);
    }
    a
}

#[test]
fn every_capped_grid_gives_blst_s_point() {
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(0x9121d);
    let max = (1 << 16) + 1;
    let bases: Vec<PointAffine> = (0..max).map(|_| random_affine(&mut rng)).collect();
    let scalars: Vec<Scalar> = (0..max).map(|_| random_fr(&mut rng)).collect();
    for n in [
        32usize, 33, 4095, 4096, 4097, 8191, 8192, 8193, 16383, 16384, 32767, 32768, 32769, 65536,
        65537,
    ] {
        let want = CpuBackend { thread_cap: None }.msm_g1(&scalars[..n], &bases[..n]);
        for cap in [2usize, 3, 4, 6, 8, 12, 16] {
            let got = CpuBackend {
                thread_cap: Some(cap),
            }
            .msm_g1(&scalars[..n], &bases[..n]);
            assert!(
                unsafe { blst::blst_p1_is_equal(&got, &want) },
                "n={n} cap={cap}: a different point"
            );
        }
    }
}
