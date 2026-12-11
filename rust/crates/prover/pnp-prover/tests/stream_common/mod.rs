//! Shared by the `stream_*` tests: a store over memory, the block sweep, and
//! random columns.

#![allow(dead_code)]

use ff::Field;
use pnp_store::{Element, MemBlob, Store};
use rand_core::RngCore;

/// A store over `MemBlob`.
pub fn mem_store<F: Element>() -> Store<F> {
    Store::new(Box::new(MemBlob::new()))
}

/// Every power of two from `2^6` to `n` inclusive — the block and window
/// sizes every stream is held to its twin at.
pub fn blocks(n: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let mut b = 64;
    while b < n {
        out.push(b);
        b *= 2;
    }
    out.push(n);
    out
}

/// `n` random elements.
pub fn random_vec<F: Field>(rng: &mut impl RngCore, n: usize) -> Vec<F> {
    (0..n).map(|_| F::random(&mut *rng)).collect()
}

/// The `k` values the streams are swept at.
pub const KS: [u32; 3] = [10, 12, 14];
