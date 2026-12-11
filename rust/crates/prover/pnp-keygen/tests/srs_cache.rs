use std::sync::Arc;

macro_rules! check_line {
    ($name:ident,$keygen:path,$proofs:ident) => {
        #[test]
        fn $name() {
            use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
            use $keygen as keygen;
            use $proofs::utils::SerdeFormat;
            let source = keygen::Srs::unsafe_setup(7, ChaCha20Rng::from_seed([7; 32]));
            let other = keygen::Srs::unsafe_setup(7, ChaCha20Rng::from_seed([8; 32]));
            for format in [
                SerdeFormat::Processed,
                SerdeFormat::RawBytes,
                SerdeFormat::RawBytesUnchecked,
            ] {
                let mut bytes = Vec::new();
                source.write(&mut bytes, format).unwrap();
                let mut other_bytes = Vec::new();
                other.write(&mut other_bytes, format).unwrap();
                let mut cache = keygen::SrsCache::new(1 << 20);
                let a = cache.prepare(&bytes, format, 5).unwrap();
                let identity = cache.identity().unwrap();
                let b = cache.prepare(&bytes, format, 5).unwrap();
                assert!(Arc::ptr_eq(&a, &b));
                assert_eq!(cache.counts(), (1, 1));
                let mut expected = source.clone();
                expected.downsize(5);
                expected.compact();
                let mut actual_bytes = Vec::new();
                a.write(&mut actual_bytes, format).unwrap();
                let mut expected_bytes = Vec::new();
                expected.write(&mut expected_bytes, format).unwrap();
                assert_eq!(
                    actual_bytes, expected_bytes,
                    "Lagrange basis must be recomputed, not truncated"
                );
                assert!(cache.retained_bytes() <= 1 << 20);
                cache.trim();
                assert_eq!(cache.retained_bytes(), 0);
                assert!(cache.live_bytes() > 0);
                assert_eq!(
                    cache.prepare(&other_bytes, format, 5).unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock
                );
                assert_eq!(
                    cache.prepare(&bytes, format, 6).unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock
                );
                drop(a);
                drop(b);
                assert_eq!(cache.live_bytes(), 0);
                let changed = cache.prepare(&other_bytes, format, 5).unwrap();
                assert_ne!(cache.identity().unwrap(), identity);
                drop(changed);
                cache.trim();
                assert_eq!(cache.live_bytes(), 0);
                assert!(cache.identity().is_none());
                assert!(cache.prepare(&bytes, format, 8).is_err());
                let mut trailing = bytes.clone();
                trailing.push(0);
                assert!(cache.prepare(&trailing, format, 5).is_err());
                assert!(cache.prepare(&bytes[..bytes.len() - 1], format, 5).is_err());
                let mut tiny = keygen::SrsCache::new(1024);
                assert_eq!(
                    tiny.prepare(&bytes, format, 1).unwrap_err().kind(),
                    std::io::ErrorKind::OutOfMemory
                );
                assert_eq!(tiny.live_bytes(), 0);
                // A weak caller reference must not resurrect the old table
                // after a successful identity replacement.
                let previous = cache.prepare(&bytes, format, 5).unwrap();
                let weak = Arc::downgrade(&previous);
                drop(previous);
                let replacement = cache.prepare(&other_bytes, format, 5).unwrap();
                assert!(weak.upgrade().is_none());
                assert!(cache.live_bytes() > 0);
                drop(replacement);
                cache.trim();
            }
        }
    };
}

check_line!(cache_v1, pnp_keygen::v1, midnight_proofs_v1);
check_line!(cache_v2, pnp_keygen::v2, midnight_proofs);

#[test]
fn identity_includes_curve_line_and_serialization_format() {
    use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
    let source = pnp_keygen::v2::Srs::unsafe_setup(4, ChaCha20Rng::from_seed([9; 32]));
    let mut bytes = Vec::new();
    source
        .write(&mut bytes, midnight_proofs::utils::SerdeFormat::RawBytes)
        .unwrap();
    let mut a = pnp_keygen::v1::SrsCache::new(1 << 20);
    let mut b = pnp_keygen::v2::SrsCache::new(1 << 20);
    drop(
        a.prepare(&bytes, midnight_proofs_v1::utils::SerdeFormat::RawBytes, 4)
            .unwrap(),
    );
    drop(
        b.prepare(&bytes, midnight_proofs::utils::SerdeFormat::RawBytes, 4)
            .unwrap(),
    );
    assert_ne!(
        a.identity().unwrap().digest(),
        b.identity().unwrap().digest()
    );
    let checked = b.identity().unwrap();
    drop(
        b.prepare(
            &bytes,
            midnight_proofs::utils::SerdeFormat::RawBytesUnchecked,
            4,
        )
        .unwrap(),
    );
    assert_ne!(checked, b.identity().unwrap());
}
