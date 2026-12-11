//! The sealed scratch's two ciphers. Each chunk's bytes on the device are the
//! documented construction, checked against independent implementations (the
//! `chacha20poly1305` crate for XChaCha20-Poly1305 — the bytes every earlier
//! build wrote, so their sets reopen — and ring for AES-256-GCM's HKDF subkey
//! and GCM); both ciphers round-trip and refuse a tampered payload or tag; a
//! state names its cipher (XChaCha in the v2 encoding earlier builds read, AES
//! under v3) and a reopen keeps it, whatever this CPU prefers; a set does not
//! open under the other cipher.

#![cfg(not(any(target_arch = "wasm32", target_env = "musl")))]

use std::io::ErrorKind;
use std::sync::Arc;

use pnp_store::{
    sealed_data_off, sealed_tag_off, Blob, MemBlob, SealCipher, SealedBlob, SealedState,
    AES_SUBKEY_INFO, CHUNK, TAG,
};

const KEY: [u8; 32] = [0x5a; 32];
const SESSION: [u8; 8] = *b"session1";

fn entropy(byte: u8) -> impl FnMut(&mut [u8]) -> std::io::Result<()> {
    move |b: &mut [u8]| {
        b.fill(byte);
        Ok(())
    }
}

fn plaintext(chunks: usize, seed: u8) -> Vec<u8> {
    (0..chunks * CHUNK)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

fn blob(cipher: SealCipher) -> (SealedBlob<Arc<MemBlob>>, Arc<MemBlob>) {
    let raw = Arc::new(MemBlob::new());
    let s = SealedBlob::with_key_and_cipher(raw.clone(), &KEY, cipher, |b: &mut [u8]| {
        b.copy_from_slice(&SESSION[..b.len()]);
        Ok(())
    })
    .unwrap();
    (s, raw)
}

fn device(raw: &MemBlob, i: u64) -> (Vec<u8>, [u8; TAG]) {
    let mut body = vec![0u8; CHUNK];
    raw.read_at(sealed_data_off(i), &mut body).unwrap();
    let mut tag = [0u8; TAG];
    raw.read_at(sealed_tag_off(i), &mut tag).unwrap();
    (body, tag)
}

/// `(session, chunk, count)` as the store lays its 24 bytes out.
fn tuple(chunk: u64, count: u32) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[..8].copy_from_slice(&SESSION);
    n[8..16].copy_from_slice(&chunk.to_le_bytes());
    n[16..].copy_from_slice(&(count as u64).to_le_bytes());
    n
}

#[test]
fn aes_chunks_are_hkdf_subkeys_and_gcm_over_chunk_and_count() {
    let (s, raw) = blob(SealCipher::Aes256Gcm);
    assert_eq!(s.cipher(), SealCipher::Aes256Gcm);
    let data = plaintext(3, 1);
    s.write_at(0, &data).unwrap();
    let state = s.state().unwrap();
    assert_eq!(state.cipher, SealCipher::Aes256Gcm);
    let prk = ring::hkdf::Prk::new_less_safe(ring::hkdf::HKDF_SHA256, &KEY);
    let info: [&[u8]; 2] = [AES_SUBKEY_INFO, &SESSION];
    let key = ring::aead::LessSafeKey::new(ring::aead::UnboundKey::from(
        prk.expand(&info, &ring::aead::AES_256_GCM).unwrap(),
    ));
    for i in 0..3u64 {
        let g = state.gens[i as usize];
        assert_eq!(g >> 24, 0, "the first session");
        let count = g & 0xff_ffff;
        assert!(count >= 1);
        let mut nonce = [0u8; 12];
        nonce[..8].copy_from_slice(&i.to_le_bytes());
        nonce[8..].copy_from_slice(&count.to_le_bytes());
        let mut want = data[i as usize * CHUNK..(i as usize + 1) * CHUNK].to_vec();
        let tag = key
            .seal_in_place_separate_tag(
                ring::aead::Nonce::assume_unique_for_key(nonce),
                ring::aead::Aad::from(tuple(i, count)),
                &mut want,
            )
            .unwrap();
        let (body, on_device) = device(&raw, i);
        assert!(
            body == want,
            "chunk {i}: the ciphertext is AES-256-GCM under the session's HKDF subkey"
        );
        assert_eq!(&on_device[..], tag.as_ref(), "chunk {i}: the tag");
    }
}

/// After a reopen a chunk is sealed under the *new* session's subkey —
/// HKDF over that session's id — at its own count: were every life sealed
/// under session 0's subkey, a chunk the record did not vouch for, sealed
/// again at count 1, would repeat a (key, nonce) of the first life, which
/// GCM does not survive.
#[test]
fn aes_chunks_sealed_after_a_reopen_are_under_the_new_sessions_subkey() {
    let (s, raw) = blob(SealCipher::Aes256Gcm);
    s.write_at(0, &plaintext(2, 2)).unwrap();
    // The record vouches for chunk 0 only: chunk 1 reads as never sealed
    // after the reopen and is sealed afresh.
    let state = s.state_for(&[(0, CHUNK as u64)]).unwrap();
    drop(s);
    const NEW: [u8; 8] = [0xee; 8];
    let s = SealedBlob::reopen(raw.clone(), &KEY, &state, entropy(0xee)).unwrap();
    let data = plaintext(1, 3);
    s.write_at(CHUNK as u64, &data).unwrap();
    let after = s.state().unwrap();
    assert_eq!(after.sessions, vec![SESSION, NEW]);
    let g = after.gens[1];
    assert_eq!(g >> 24, 1, "chunk 1 sealed under the second session");
    let count = g & 0xff_ffff;
    let prk = ring::hkdf::Prk::new_less_safe(ring::hkdf::HKDF_SHA256, &KEY);
    let info: [&[u8]; 2] = [AES_SUBKEY_INFO, &NEW];
    let key = ring::aead::LessSafeKey::new(ring::aead::UnboundKey::from(
        prk.expand(&info, &ring::aead::AES_256_GCM).unwrap(),
    ));
    let mut nonce = [0u8; 12];
    nonce[..8].copy_from_slice(&1u64.to_le_bytes());
    nonce[8..].copy_from_slice(&count.to_le_bytes());
    let mut aad = [0u8; 24];
    aad[..8].copy_from_slice(&NEW);
    aad[8..16].copy_from_slice(&1u64.to_le_bytes());
    aad[16..].copy_from_slice(&(count as u64).to_le_bytes());
    let mut want = data.clone();
    let tag = key
        .seal_in_place_separate_tag(
            ring::aead::Nonce::assume_unique_for_key(nonce),
            ring::aead::Aad::from(aad),
            &mut want,
        )
        .unwrap();
    let (body, on_device) = device(&raw, 1);
    assert!(
        body == want,
        "the ciphertext is GCM under the second session's subkey"
    );
    assert_eq!(&on_device[..], tag.as_ref());
    // And chunk 0, sealed in the first life, still opens under the first.
    let mut back = vec![0u8; CHUNK];
    s.read_at(0, &mut back).unwrap();
    assert!(back[..] == plaintext(2, 2)[..CHUNK]);
}

#[test]
fn xchacha_chunks_are_the_bytes_every_earlier_build_wrote() {
    use chacha20poly1305::aead::AeadInPlace;
    use chacha20poly1305::KeyInit;
    let (s, raw) = blob(SealCipher::XChaCha20Poly1305);
    assert_eq!(s.cipher(), SealCipher::XChaCha20Poly1305);
    let data = plaintext(2, 9);
    s.write_at(0, &data).unwrap();
    let state = s.state().unwrap();
    let c = chacha20poly1305::XChaCha20Poly1305::new_from_slice(&KEY).unwrap();
    for i in 0..2u64 {
        let count = state.gens[i as usize] & 0xff_ffff;
        let n = tuple(i, count);
        let mut want = data[i as usize * CHUNK..(i as usize + 1) * CHUNK].to_vec();
        let tag = c
            .encrypt_in_place_detached(&n.into(), &n, &mut want)
            .unwrap();
        let (body, on_device) = device(&raw, i);
        assert!(
            body == want,
            "chunk {i}: XChaCha20-Poly1305, nonce = additional data = (session, chunk, count)"
        );
        assert_eq!(&on_device[..], &tag[..], "chunk {i}: the tag");
    }
}

#[test]
fn both_ciphers_round_trip_and_refuse_a_tampered_payload_or_tag() {
    for cipher in [SealCipher::XChaCha20Poly1305, SealCipher::Aes256Gcm] {
        for (what, off) in [
            ("payload", sealed_data_off(1) + 77),
            ("tag", sealed_tag_off(1) + 3),
        ] {
            let (s, raw) = blob(cipher);
            let data = plaintext(3, 4);
            s.write_at(0, &data).unwrap();
            s.flush().unwrap();
            let mut back = vec![0u8; data.len()];
            s.read_at(0, &mut back).unwrap();
            assert!(back == data, "{cipher:?}: round trip");
            // A fresh blob over the same device, so nothing is cached.
            let state = s.state().unwrap();
            drop(s);
            let mut b = [0u8; 1];
            raw.read_at(off, &mut b).unwrap();
            b[0] ^= 0x20;
            raw.write_at(off, &b).unwrap();
            let s = SealedBlob::reopen(raw.clone(), &KEY, &state, entropy(3)).unwrap();
            let mut one = vec![0u8; CHUNK];
            s.read_at(0, &mut one).unwrap();
            assert!(one[..] == data[..CHUNK], "{cipher:?}: chunk 0 untouched");
            let err = s.read_at(CHUNK as u64, &mut one).unwrap_err();
            assert_eq!(
                err.kind(),
                ErrorKind::InvalidData,
                "{cipher:?}: a flipped {what} bit is refused"
            );
        }
    }
}

#[test]
fn a_state_names_its_cipher_xchacha_in_the_encoding_earlier_builds_read() {
    for cipher in [SealCipher::XChaCha20Poly1305, SealCipher::Aes256Gcm] {
        let (s, _) = blob(cipher);
        s.write_at(0, &plaintext(2, 5)).unwrap();
        let state = s.state().unwrap();
        let bytes = state.encode();
        let magic: &[u8] = match cipher {
            SealCipher::XChaCha20Poly1305 => b"PNPSEAL\x02",
            SealCipher::Aes256Gcm => b"PNPSEAL\x03",
        };
        assert_eq!(&bytes[..8], magic, "{cipher:?}");
        let (back, used) = SealedState::decode(&bytes).unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(back, state);
        assert_eq!(back.cipher, cipher);
    }
    // The plain marker keeps its encoding, and is refused under AES's magic.
    let plain = SealedState::plain();
    let (back, _) = SealedState::decode(&plain.encode()).unwrap();
    assert!(back.is_plain());
    let mut env = plain.encode();
    assert_eq!(&env[..8], b"PNPSEAL\x02");
    env[7] = 3;
    assert!(
        SealedState::decode(&env).is_err(),
        "a plain marker under a cipher's magic"
    );
}

#[test]
fn a_reopen_keeps_the_sets_cipher_and_seals_under_a_fresh_session() {
    for cipher in [SealCipher::XChaCha20Poly1305, SealCipher::Aes256Gcm] {
        let (s, raw) = blob(cipher);
        let first = plaintext(2, 6);
        s.write_at(0, &first).unwrap();
        let state = s.state().unwrap();
        drop(s);
        let s = SealedBlob::reopen(raw.clone(), &KEY, &state, entropy(0xee)).unwrap();
        assert_eq!(
            s.cipher(),
            cipher,
            "a reopen takes the state's cipher, not the CPU's preference"
        );
        let mut back = vec![0u8; first.len()];
        s.read_at(0, &mut back).unwrap();
        assert!(back == first);
        // Chunk 1 again and chunk 2 afresh, under the new session.
        let second = plaintext(2, 7);
        s.write_at(CHUNK as u64, &second).unwrap();
        let state2 = s.state().unwrap();
        assert_eq!(state2.sessions.len(), 2);
        assert_eq!(state2.gens[1] >> 24, 1);
        assert_eq!(state2.gens[0] >> 24, 0);
        drop(s);
        let s = SealedBlob::reopen(raw, &KEY, &state2, entropy(0xdd)).unwrap();
        let mut all = vec![0u8; 3 * CHUNK];
        s.read_at(0, &mut all).unwrap();
        assert!(
            all[..CHUNK] == first[..CHUNK],
            "{cipher:?}: the first session's chunk"
        );
        assert!(
            all[CHUNK..] == second[..],
            "{cipher:?}: the second session's chunks"
        );
    }
}

#[test]
fn a_set_does_not_open_under_the_other_cipher() {
    for (cipher, other) in [
        (SealCipher::XChaCha20Poly1305, SealCipher::Aes256Gcm),
        (SealCipher::Aes256Gcm, SealCipher::XChaCha20Poly1305),
    ] {
        let (s, raw) = blob(cipher);
        s.write_at(0, &plaintext(1, 8)).unwrap();
        let mut state = s.state().unwrap();
        drop(s);
        state.cipher = other;
        let s = SealedBlob::reopen(raw, &KEY, &state, entropy(1)).unwrap();
        let mut b = vec![0u8; CHUNK];
        assert_eq!(
            s.read_at(0, &mut b).unwrap_err().kind(),
            ErrorKind::InvalidData,
            "{cipher:?} read as {other:?}"
        );
    }
}

#[test]
fn the_preferred_cipher_is_aes_where_the_cpu_has_it() {
    if std::env::var_os("PNP_SEAL_CIPHER").is_some() {
        return;
    }
    let want = if SealCipher::Aes256Gcm.hardware() {
        SealCipher::Aes256Gcm
    } else {
        SealCipher::XChaCha20Poly1305
    };
    assert_eq!(SealCipher::preferred(), want);
    let (s, _) = (SealedBlob::new(Arc::new(MemBlob::new())).unwrap(), ());
    assert_eq!(
        s.cipher(),
        want,
        "a new blob seals with the preferred cipher"
    );
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    eprintln!(
        "this CPU: AES in hardware {}",
        SealCipher::Aes256Gcm.hardware()
    );
}

/// A blob that authenticates without encrypting
/// (`SealedBlob::authenticated_only`). Under either cipher the device holds
/// the rows as they are; each chunk's tag is the AEAD's over an empty
/// message with the chunk as additional data (checked against the
/// `chacha20poly1305` crate and ring); the rows read back; a flipped
/// payload byte, a flipped tag byte and a chunk put back from an earlier
/// generation are refused.
#[test]
fn an_authenticated_only_blob_holds_the_rows_and_refuses_them_altered() {
    for cipher in [SealCipher::XChaCha20Poly1305, SealCipher::Aes256Gcm] {
        let (s, raw) = blob(cipher);
        let s = s.authenticated_only();
        assert!(s.is_authenticated_only());
        let first = plaintext(2, 11);
        s.write_at(0, &first).unwrap();
        let state = s.state().unwrap();
        // The rows on the device as they are, and each tag the MAC's.
        for i in 0..2u64 {
            let (body, tag) = device(&raw, i);
            let rows = &first[i as usize * CHUNK..(i as usize + 1) * CHUNK];
            assert!(
                body == rows,
                "{cipher:?} chunk {i}: the rows on the device as they are"
            );
            let count = state.gens[i as usize] & 0xff_ffff;
            let n = tuple(i, count);
            let want: [u8; TAG] = match cipher {
                SealCipher::XChaCha20Poly1305 => {
                    use chacha20poly1305::aead::AeadInPlace;
                    use chacha20poly1305::KeyInit;
                    let c = chacha20poly1305::XChaCha20Poly1305::new_from_slice(&KEY).unwrap();
                    c.encrypt_in_place_detached(&n.into(), rows, &mut [])
                        .unwrap()
                        .into()
                }
                SealCipher::Aes256Gcm => {
                    let prk = ring::hkdf::Prk::new_less_safe(ring::hkdf::HKDF_SHA256, &KEY);
                    let info: [&[u8]; 2] = [AES_SUBKEY_INFO, &SESSION];
                    let key = ring::aead::LessSafeKey::new(ring::aead::UnboundKey::from(
                        prk.expand(&info, &ring::aead::AES_256_GCM).unwrap(),
                    ));
                    let mut nonce = [0u8; 12];
                    nonce[..8].copy_from_slice(&i.to_le_bytes());
                    nonce[8..].copy_from_slice(&count.to_le_bytes());
                    key.seal_in_place_separate_tag(
                        ring::aead::Nonce::assume_unique_for_key(nonce),
                        ring::aead::Aad::from(rows),
                        &mut [],
                    )
                    .unwrap()
                    .as_ref()
                    .try_into()
                    .unwrap()
                }
            };
            assert_eq!(tag, want, "{cipher:?} chunk {i}: the tag is the AEAD's over no message, the rows as additional data");
        }
        let mut back = vec![0u8; first.len()];
        s.read_at(0, &mut back).unwrap();
        assert!(back == first, "{cipher:?}: the rows read back");
        // Chunk 0 written again: its first generation, put back whole, is refused.
        let old = device(&raw, 0);
        let second = plaintext(1, 12);
        s.write_at(0, &second).unwrap();
        s.flush().unwrap();
        let state = s.state().unwrap();
        drop(s);
        let reopen = |raw: &Arc<MemBlob>| {
            SealedBlob::reopen(raw.clone(), &KEY, &state, entropy(5))
                .unwrap()
                .authenticated_only()
        };
        let s = reopen(&raw);
        let mut one = vec![0u8; CHUNK];
        s.read_at(0, &mut one).unwrap();
        assert!(one == second, "{cipher:?}: the second generation");
        drop(s);
        let new = device(&raw, 0);
        raw.write_at(sealed_data_off(0), &old.0).unwrap();
        raw.write_at(sealed_tag_off(0), &old.1).unwrap();
        assert_eq!(
            reopen(&raw).read_at(0, &mut one).unwrap_err().kind(),
            ErrorKind::InvalidData,
            "{cipher:?}: an earlier generation put back"
        );
        raw.write_at(sealed_data_off(0), &new.0).unwrap();
        raw.write_at(sealed_tag_off(0), &new.1).unwrap();
        for (what, off) in [
            ("a row", sealed_data_off(1) + 4097),
            ("the tag", sealed_tag_off(1) + 9),
        ] {
            let mut b = [0u8; 1];
            raw.read_at(off, &mut b).unwrap();
            b[0] ^= 1;
            raw.write_at(off, &b).unwrap();
            assert_eq!(
                reopen(&raw)
                    .read_at(CHUNK as u64, &mut one)
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidData,
                "{cipher:?}: {what} altered"
            );
            b[0] ^= 1;
            raw.write_at(off, &b).unwrap();
        }
        reopen(&raw).read_at(0, &mut back).unwrap();
        assert!(
            back[..CHUNK] == second[..] && back[CHUNK..] == first[CHUNK..],
            "{cipher:?}: restored, read again"
        );
    }
}
