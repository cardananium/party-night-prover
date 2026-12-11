//! The word codec: canonical going out, exact coming back.

use ff::Field;
use group::{prime::PrimeCurveAffine, Curve, Group};
use midnight_curves::{Fq, G1Affine, G1Projective};
use pnp_accel::words;
use rand::SeedableRng;

fn rng(seed: u64) -> rand_chacha::ChaCha8Rng {
    rand_chacha::ChaCha8Rng::seed_from_u64(seed)
}

#[test]
fn a_point_has_one_word_pattern_however_it_was_reached() {
    let mut r = rng(0xC0DEC);
    let raw = |p: &G1Projective| -> [u32; 36] {
        // Deliberately the NON-canonical read: what a memcpy of the struct
        // would see, which is what every naive byte comparison sees.
        unsafe { std::mem::transmute_copy(p) }
    };
    let mut reached_differently = 0;
    for _ in 0..64 {
        let (a, b, c) = (
            G1Projective::random(&mut r),
            G1Projective::random(&mut r),
            G1Projective::random(&mut r),
        );
        // The two ways a parallel reduction actually reaches the same sum:
        // a different association order, and a different operand order. Both
        // are exact — this is an abelian group and the arithmetic is exact —
        // so the POINTS are equal by construction.
        for (x, y) in [((a + b) + c, a + (b + c)), (a + b, b + a)] {
            assert_eq!(x, y, "the group law disagrees with itself");
            if raw(&x) != raw(&y) {
                reached_differently += 1;
            }
            assert_eq!(
                words::point_words(x),
                words::point_words(y),
                "one point, two representatives, two word patterns — the \
                 encoding is not canonical and every byte comparison \
                 downstream is a lie"
            );
        }
    }
    // Without this the test above would pass vacuously on a backend that
    // happened to normalise anyway, and would stop guarding anything the day
    // one did. Measured on blst: 128 of 128.
    assert_eq!(
        reached_differently, 128,
        "the two orders produced identical raw bytes, so this test never \
         exercised the case it exists for"
    );
}

#[test]
fn points_survive_the_round_trip() {
    let mut r = rng(0xC0DED);
    for _ in 0..64 {
        let p = G1Projective::random(&mut r);
        let w = words::point_words(p);
        assert_eq!(words::point_from_words(&w), p);
    }
    // The identity is the case a normalisation is most likely to lose.
    let id = G1Projective::identity();
    assert_eq!(words::point_from_words(&words::point_words(id)), id);
}

#[test]
fn point_from_words_does_not_require_alignment() {
    let mut r = rng(0xC0DEE);
    let p = G1Projective::random(&mut r);
    let w = words::point_words(p);
    // Sit the words at an odd offset in a larger buffer, which is what a
    // shared-memory ring with a 4-word header does.
    let mut buf = [0u32; words::POINT_WORDS + 5];
    buf[5..].copy_from_slice(&w);
    let mut at = [0u32; words::POINT_WORDS];
    at.copy_from_slice(&buf[5..]);
    assert_eq!(words::point_from_words(&at), p);
}

#[test]
fn scalars_and_bases_have_the_widths_the_protocol_assumes() {
    let mut r = rng(0xC0DEF);
    let n = 7;
    let scalars: Vec<Fq> = (0..n).map(|_| Fq::random(&mut r)).collect();
    let proj: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut r)).collect();
    let mut bases = vec![G1Affine::identity(); n];
    G1Projective::batch_normalize(&proj, &mut bases);

    assert_eq!(words::scalar_words(&scalars).len(), n * words::SCALAR_WORDS);
    assert_eq!(words::base_words(&bases).len(), n * words::BASE_WORDS);
}

#[test]
fn scalar_words_are_out_of_montgomery_form() {
    // One is the value where Montgomery and canonical forms differ most
    // visibly: canonically it is 1, in Montgomery form it is R mod p.
    let w = words::scalar_words(&[Fq::ONE]);
    assert_eq!(
        w[0], 1,
        "scalar words are in Montgomery form; the window \
                         decomposition downstream would decompose the wrong \
                         integer"
    );
    assert!(w[1..].iter().all(|&x| x == 0));
}

#[test]
fn scalars_round_trip_and_are_not_a_transmute() {
    let mut r = rng(0xC0FFEE);
    let scalars: Vec<Fq> = (0..64).map(|_| Fq::random(&mut r)).collect();
    let w = words::scalar_words(&scalars);
    assert_eq!(words::scalars_from_words(&w).unwrap(), scalars);

    // The bug this pair exists to prevent: reading the canonical words back as
    // if they were the struct's own bytes. If that ever coincided, the two
    // conventions would be interchangeable and nothing downstream would care —
    // it does not, and code that assumed otherwise proved with wrong scalars.
    let raw: Vec<u32> = scalars
        .iter()
        .flat_map(|s| {
            let a: [u32; 8] = unsafe { std::mem::transmute_copy(s) };
            a
        })
        .collect();
    assert_ne!(
        raw, w,
        "Montgomery and canonical words coincide for these scalars; this test \
         cannot distinguish the two conventions and must be re-seeded"
    );
}

#[test]
fn bases_round_trip() {
    let mut r = rng(0xC0FFEF);
    let n = 33;
    let proj: Vec<G1Projective> = (0..n).map(|_| G1Projective::random(&mut r)).collect();
    let mut bases = vec![G1Affine::identity(); n];
    G1Projective::batch_normalize(&proj, &mut bases);
    let w = words::base_words(&bases).to_vec();
    assert_eq!(words::bases_from_words(&w).unwrap(), bases);
}
