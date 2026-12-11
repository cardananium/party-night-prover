//! Shared by the integration tests: deterministic rows on both lines.

#![allow(dead_code)]

use ff::Field;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;

pub type Fq2 = midnight_curves::Fq;
pub type Fq1 = midnight_curves_v1::Fq;

pub fn rows_v2(n: usize, seed: u64) -> Vec<Fq2> {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    (0..n).map(|_| Fq2::random(&mut rng)).collect()
}

pub fn rows_v1(n: usize, seed: u64) -> Vec<Fq1> {
    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    (0..n).map(|_| Fq1::random(&mut rng)).collect()
}

pub fn temp_dir() -> std::path::PathBuf {
    std::env::temp_dir()
}
