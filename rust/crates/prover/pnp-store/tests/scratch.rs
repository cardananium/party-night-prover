//! The same rows through a store under every sealing policy — a fresh key, the
//! host's key, plain — read back the same, over a memory blob and over a temp
//! file; the tier composes over any of them; a plain file holds the rows and a
//! sealed one does not.

mod common;

use std::sync::Arc;

use common::*;
use pnp_store::{Blob, FileBlob, MemBlob, Scratch, SealKey, Sealing, Store, TieredBlob, CHUNK};

fn entropy(b: &mut [u8]) -> std::io::Result<()> {
    use rand_core::RngCore;
    rand_chacha::rand_core::OsRng
        .try_fill_bytes(b)
        .map_err(std::io::Error::other)
}

fn policies() -> Vec<Sealing> {
    vec![
        Sealing::Fresh,
        Sealing::Key(SealKey::new([0x42u8; 32])),
        Sealing::Plain,
    ]
}

#[test]
fn every_policy_reads_back_the_rows_it_wrote() {
    let rows = rows_v1(3 * CHUNK / 32 + 17, 11);
    for sealing in policies() {
        for file in [false, true] {
            let scratch: Box<dyn Blob> = if file {
                Box::new(
                    Scratch::open(FileBlob::temp_in(temp_dir()).unwrap(), &sealing, entropy)
                        .unwrap(),
                )
            } else {
                Box::new(Scratch::open(MemBlob::new(), &sealing, entropy).unwrap())
            };
            let store = Store::<Fq1>::new(scratch);
            let c = store.create_from(&rows).unwrap();
            store.flush().unwrap();
            assert_eq!(store.to_vec(c).unwrap(), rows, "{sealing:?} file={file}");
            // Rewrite part of it: the open path of a sealed blob, a plain write otherwise.
            store.write(c, 5, &rows[100..140]).unwrap();
            let mut back = vec![Fq1::default(); 40];
            store.read(c, 5, &mut back).unwrap();
            assert_eq!(back, rows[100..140], "{sealing:?} file={file} rewrite");
        }
    }
}

#[test]
fn the_tier_composes_over_any_policy_and_the_device_shows_the_policy() {
    let rows = rows_v1(2 * CHUNK / 32, 5);
    for sealing in policies() {
        let raw = Arc::new(MemBlob::new());
        let scratch = Scratch::open(raw.clone(), &sealing, entropy).unwrap();
        assert_eq!(scratch.is_sealed(), sealing.is_sealed());
        let tier = Arc::new(TieredBlob::new(scratch, 0).unwrap());
        let store = Store::<Fq1>::new(Box::new(tier.clone()));
        let c = store.create_from(&rows).unwrap();
        store.flush().unwrap();
        assert_eq!(store.to_vec(c).unwrap(), rows);
        // The first row's raw bytes, as the store encodes them.
        let mut first = [0u8; 32];
        tier.inner().read_at(0, &mut first).unwrap();
        let mut device = [0u8; 32];
        raw.read_at(0, &mut device).unwrap();
        if sealing.is_plain() {
            assert_eq!(device, first, "{sealing:?}: the device holds the row");
        } else {
            assert_ne!(device, first, "{sealing:?}: the device holds ciphertext");
        }
    }
}

#[test]
fn a_host_key_seals_two_sessions_without_sharing_a_nonce() {
    // Two sessions under one key: each draws its own session id, so the
    // same chunk at the same generation is sealed differently.
    let key = Sealing::Key(SealKey::new([7u8; 32]));
    let rows = rows_v1(CHUNK / 32, 3);
    let mut devices = Vec::new();
    for _ in 0..2 {
        let raw = Arc::new(MemBlob::new());
        let s = Scratch::open(raw.clone(), &key, entropy).unwrap();
        let store = Store::<Fq1>::new(Box::new(s));
        store.create_from(&rows).unwrap();
        store.flush().unwrap();
        let mut d = vec![0u8; CHUNK];
        raw.read_at(0, &mut d).unwrap();
        devices.push(d);
    }
    assert_ne!(
        devices[0], devices[1],
        "the same rows under the same key seal differently per session"
    );
}
