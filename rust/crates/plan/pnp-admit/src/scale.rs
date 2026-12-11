// Copyright (C) Midnight Foundation
// Copyright 2025-2026 The Party Night Prover authors
// SPDX-License-Identifier: Apache-2.0
//
// Adapted from midnight-serialize 1.0.0 (src/util.rs, ScaleBigInt::deserialize),
// Apache-2.0, https://github.com/midnightntwrk/midnight-ledger. Modified:
// narrowed to the u64 range, with a skip function that steps over wider integers
// without decoding them. See NOTICE.

//! SCALE compact integers, the length prefix in every Midnight artefact.
//!
//! Midnight's serialisation frames a `Vec<u8>` — and therefore the gzip blob
//! inside a `.prover` file — with a SCALE compact length. The marker is the
//! **low two bits** of the first byte, which is why the naive reading of those
//! four bytes as a little-endian `u32` comes out at almost exactly four times
//! the real length and looks like a plausible number for long enough to waste
//! an afternoon.
//!
//! This is a transcription of `ScaleBigInt::deserialize` in `midnight-serialize`
//! 1.0.0 (`src/util.rs`), narrowed to the `u64` range. It is a transcription
//! and not a dependency because the point of this crate is to answer "can I
//! prove this?" *without* linking the prover, its curve, or its serialisation
//! stack — a wallet asks before it downloads eleven megabytes, not after.
//! `tests/deployed_keys.rs` holds it to the real artefacts, which is what keeps
//! a transcription from drifting into a fork.

/// Why a compact integer could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The buffer ends inside the encoding.
    Truncated,
    /// A multi-byte form whose top byte is zero: the encoder would have used a
    /// shorter form, so these bytes were not written by this encoder.
    NonCanonical,
    /// The big-integer form, which this crate does not need and will not guess at.
    TooWide,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Truncated => write!(f, "buffer ends inside a compact integer"),
            Error::NonCanonical => write!(f, "non-canonical compact integer"),
            Error::TooWide => write!(f, "compact integer wider than 8 bytes"),
        }
    }
}

impl std::error::Error for Error {}

/// Decode one compact integer at `at`. Returns the value and the offset just
/// past it.
pub fn compact(bytes: &[u8], at: usize) -> Result<(u64, usize), Error> {
    let first = *bytes.get(at).ok_or(Error::Truncated)?;
    let top6 = |b: u8| ((b & 0b1111_1100) >> 2) as u64;
    let bot2 = |b: u8| ((b & 0b0000_0011) as u64) << 6;
    match first & 0b11 {
        0b00 => Ok((top6(first), at + 1)),
        0b01 => {
            let second = *bytes.get(at + 1).ok_or(Error::Truncated)?;
            if second == 0 {
                return Err(Error::NonCanonical);
            }
            Ok(((top6(first) | bot2(second)) | (top6(second) << 8), at + 2))
        }
        0b10 => {
            let b = bytes.get(at + 1..at + 4).ok_or(Error::Truncated)?;
            let (second, third, fourth) = (b[0], b[1], b[2]);
            if third == 0 && fourth == 0 {
                return Err(Error::NonCanonical);
            }
            let v = (top6(first) | bot2(second))
                | ((top6(second) | bot2(third)) << 8)
                | ((top6(third) | bot2(fourth)) << 16)
                | (top6(fourth) << 24);
            Ok((v, at + 4))
        }
        // `n`-byte form. Everything this crate reads as a *number* is a file
        // length or a count, so anything above eight bytes is not a value we
        // could act on anyway; [`skip`] walks past the wide ones.
        _ => {
            let n = top6(first) as usize + 4;
            let b = bytes.get(at + 1..at + 1 + n).ok_or(Error::Truncated)?;
            if b[n - 1] == 0 {
                return Err(Error::NonCanonical);
            }
            if n > 8 {
                return Err(Error::TooWide);
            }
            let mut v = [0u8; 8];
            v[..n].copy_from_slice(b);
            Ok((u64::from_le_bytes(v), at + 1 + n))
        }
    }
}

/// Step over one compact integer of any width, returning the offset just past
/// it. The value is not decoded.
///
/// This is how the IR walk passes a `LoadImm`: a field element is serialised
/// as the same `ScaleBigInt` (`midnight-transient-crypto`'s `field_serialize!`
/// goes through `ScaleBigInt::from(repr)`), which for a 32-byte value is the
/// `n`-byte form with `n` up to 32 — and the walk needs its length, never its
/// value.
pub fn skip(bytes: &[u8], at: usize) -> Result<usize, Error> {
    let first = *bytes.get(at).ok_or(Error::Truncated)?;
    let width = match first & 0b11 {
        0b00 => 1,
        0b01 => 2,
        0b10 => 4,
        _ => 1 + (((first & 0b1111_1100) >> 2) as usize + 4),
    };
    let end = at + width;
    if bytes.len() < end {
        return Err(Error::Truncated);
    }
    // The canonicality rules of `compact`, so a skipped integer is one the
    // encoder could have written.
    match width {
        2 if bytes[at + 1] == 0 => Err(Error::NonCanonical),
        4 if bytes[at + 2] == 0 && bytes[at + 3] == 0 => Err(Error::NonCanonical),
        w if w > 4 && bytes[end - 1] == 0 => Err(Error::NonCanonical),
        _ => Ok(end),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_four_forms_round_trip_against_hand_encodings() {
        // 1-byte: value in the top six bits.
        assert_eq!(compact(&[0b0000_0000], 0), Ok((0, 1)));
        assert_eq!(compact(&[0b1111_1100], 0), Ok((63, 1)));
        // 2-byte: the length prefix on dust/spend's `.verifier`, from the real
        // file — 1 351 bytes less a 26-byte tag and this 2-byte prefix.
        assert_eq!(compact(&[0xad, 0x14], 0), Ok((1_323, 2)));
        // A second byte of zero is the shorter form written the long way, which
        // the encoder never emits; reading it would accept bytes it did not write.
        assert_eq!(compact(&[0x01, 0x00], 0), Err(Error::NonCanonical));
        // 4-byte: the length prefix on dust/spend's gzip blob, from the real file.
        assert_eq!(compact(&[0x32, 0xca, 0x84, 0x00], 0), Ok((2_175_628, 4)));
        // Truncation is an error, never a partial read.
        assert_eq!(compact(&[0x32, 0xca], 0), Err(Error::Truncated));
        assert_eq!(compact(&[], 0), Err(Error::Truncated));
    }

    #[test]
    fn skip_walks_every_width_and_agrees_with_compact_on_the_narrow_ones() {
        for bytes in [
            &[0b1111_1100u8][..],
            &[0xad, 0x14],
            &[0x32, 0xca, 0x84, 0x00],
        ] {
            let (_, end) = compact(bytes, 0).unwrap();
            assert_eq!(skip(bytes, 0), Ok(end));
        }
        // A 32-byte field element: marker byte `(32 - 4) << 2 | 0b11`, then
        // 32 bytes whose last is nonzero.
        let mut fe = vec![(28u8 << 2) | 0b11];
        fe.extend(std::iter::repeat_n(0x11u8, 32));
        assert_eq!(skip(&fe, 0), Ok(33));
        assert_eq!(compact(&fe, 0), Err(Error::TooWide));
        fe.pop();
        assert_eq!(skip(&fe, 0), Err(Error::Truncated));
        fe.push(0);
        assert_eq!(skip(&fe, 0), Err(Error::NonCanonical));
        assert_eq!(skip(&[], 0), Err(Error::Truncated));
    }
}
