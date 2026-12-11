//! This crate's scalar encoder is the shared one, spelled with rayon.
//!
//! Both exist on purpose: `pnp_accel::words::scalar_words` must compile for
//! `wasm32-unknown-unknown`, where a rayon pool is a thread pool that does not
//! exist, so it is serial. This crate is native and parallelises it.
//!
//! What must NOT differ is the convention. Canonical, out of Montgomery, is
//! what the shader's window decomposition needs; the struct's own bytes are
//! Montgomery form and decompose a different integer. A crate that drifted to
//! the other convention would keep agreeing with itself and stop agreeing with
//! everything that crosses a boundary — which is exactly what happened to the
//! browser bridge, and cost a whole wrong proof to find.

#![cfg(not(target_arch = "wasm32"))]

use ff::Field;
use midnight_curves::Fq;
use rand::SeedableRng;

#[test]
fn it_agrees_with_the_shared_codec() {
    let mut r = rand_chacha::ChaCha8Rng::seed_from_u64(0x5CA1);
    for n in [0usize, 1, 7, 64, 1000] {
        let s: Vec<Fq> = (0..n).map(|_| Fq::random(&mut r)).collect();
        assert_eq!(
            pnp_vulkan::scalars_as_u32(&s),
            pnp_accel::words::scalar_words(&s),
            "n={n}"
        );
    }
}
