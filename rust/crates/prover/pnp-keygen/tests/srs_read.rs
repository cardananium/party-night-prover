//! Raw SRS decoding stays byte-identical across bounded input chunks, including
//! checked parsing, truncated input, short reads and both prover lines.

use std::io::{self, Read};

/// A streaming reader that makes short reads and records the largest requested
/// raw-table slice. A whole-table read cannot silently pass the chunk tests.
struct ShortReads<'a> {
    bytes: &'a [u8],
    pos: usize,
    table_end: usize,
    table_limit: usize,
    largest_table_read: usize,
    fail_at: Option<usize>,
}

impl Read for ShortReads<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.fail_at.is_some_and(|at| self.pos >= at) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "injected read failure",
            ));
        }
        if (4..self.table_end).contains(&self.pos) {
            assert!(
                out.len() <= self.table_limit,
                "unbounded raw-table read: {}",
                out.len()
            );
            self.largest_table_read = self.largest_table_read.max(out.len());
        }
        let before_failure = self.fail_at.map_or(usize::MAX, |at| at - self.pos);
        let len = out
            .len()
            .min(37)
            .min(self.bytes.len() - self.pos)
            .min(before_failure);
        out[..len].copy_from_slice(&self.bytes[self.pos..self.pos + len]);
        self.pos += len;
        Ok(len)
    }
}

macro_rules! line_tests {
    ($name:ident, $keygen:path, $proofs:ident, $curves:ident) => {
        mod $name {
            use super::*;
            use ff::PrimeField;
            use keygen::Srs;
            use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
            use $keygen as keygen;
            use $proofs::{poly::kzg::params::ParamsKZG, utils::SerdeFormat};

            const K: u32 = 4;
            const N: usize = 1 << K;
            const POINT: usize = 96;

            fn encoded(format: SerdeFormat) -> Vec<u8> {
                let params =
                    ParamsKZG::<$curves::Bls12>::unsafe_setup(K, ChaCha20Rng::from_seed([61; 32]));
                let mut bytes = Vec::new();
                params.write_custom(&mut bytes, format).unwrap();
                bytes
            }

            #[test]
            fn upstream_roundtrip_across_formats_and_chunk_boundaries() {
                for format in [
                    SerdeFormat::Processed,
                    SerdeFormat::RawBytes,
                    SerdeFormat::RawBytesUnchecked,
                ] {
                    let bytes = encoded(format);
                    // Seven points does not divide either table; the extra
                    // bytes must be rounded down, not split a point.
                    for chunk in [POINT, 2 * POINT, 7 * POINT + 23, 8 << 20, usize::MAX] {
                        let mut input = &bytes[..];
                        let srs = Srs::read_with_chunk_bytes(&mut input, format, chunk).unwrap();
                        assert!(input.is_empty());
                        assert_eq!(srs.k, K);
                        assert_eq!(srs.n(), N);
                        let mut output = Vec::new();
                        srs.write(&mut output, format).unwrap();
                        assert_eq!(output, bytes, "format={format:?}, chunk={chunk}");
                    }
                    let mut output = Vec::new();
                    Srs::read(&mut &bytes[..], format)
                        .unwrap()
                        .write(&mut output, format)
                        .unwrap();
                    assert_eq!(output, bytes);
                }
            }

            #[test]
            fn chunk_limit_survives_short_reads_and_partial_final_chunks() {
                for format in [SerdeFormat::RawBytes, SerdeFormat::RawBytesUnchecked] {
                    let bytes = encoded(format);
                    let mut input = ShortReads {
                        bytes: &bytes,
                        pos: 0,
                        table_end: 4 + 2 * N * POINT,
                        table_limit: 7 * POINT,
                        largest_table_read: 0,
                        fail_at: None,
                    };
                    let srs =
                        Srs::read_with_chunk_bytes(&mut input, format, 7 * POINT + 23).unwrap();
                    assert_eq!(input.pos, bytes.len());
                    assert_eq!(input.largest_table_read, 7 * POINT);
                    let mut output = Vec::new();
                    srs.write(&mut output, format).unwrap();
                    assert_eq!(output, bytes);
                }
            }

            #[test]
            fn checked_raw_rejects_invalid_points_on_each_side_of_chunk_boundaries() {
                let original = encoded(SerdeFormat::RawBytes);
                for point in [0, 6, 7, 15, 16, 22, 23, 31] {
                    let mut bytes = original.clone();
                    bytes[4 + point * POINT..4 + (point + 1) * POINT].fill(0xff);
                    let error = Srs::read_with_chunk_bytes(
                        &mut &bytes[..],
                        SerdeFormat::RawBytes,
                        7 * POINT,
                    )
                    .unwrap_err();
                    assert_eq!(error.kind(), io::ErrorKind::InvalidData, "point={point}");
                }
            }

            #[test]
            fn truncated_headers_tables_and_trailing_g2_return_io_errors() {
                for format in [
                    SerdeFormat::Processed,
                    SerdeFormat::RawBytes,
                    SerdeFormat::RawBytesUnchecked,
                ] {
                    let bytes = encoded(format);
                    for end in [
                        0,
                        1,
                        3,
                        4,
                        4 + POINT - 1,
                        4 + 7 * POINT - 1,
                        4 + 7 * POINT,
                        bytes.len() / 2,
                        bytes.len() - 192,
                        bytes.len() - 1,
                    ] {
                        let error =
                            Srs::read_with_chunk_bytes(&mut &bytes[..end], format, 7 * POINT)
                                .unwrap_err();
                        assert_eq!(
                            error.kind(),
                            io::ErrorKind::UnexpectedEof,
                            "format={format:?}, end={end}"
                        );
                    }
                }
            }

            #[test]
            fn underlying_io_error_is_preserved_after_a_chunk() {
                for format in [SerdeFormat::RawBytes, SerdeFormat::RawBytesUnchecked] {
                    let bytes = encoded(format);
                    let mut input = ShortReads {
                        bytes: &bytes,
                        pos: 0,
                        table_end: 4 + 2 * N * POINT,
                        table_limit: 7 * POINT,
                        largest_table_read: 0,
                        fail_at: Some(4 + 7 * POINT + 1),
                    };
                    let error =
                        Srs::read_with_chunk_bytes(&mut input, format, 7 * POINT).unwrap_err();
                    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                    assert_eq!(error.to_string(), "injected read failure");
                }
            }

            #[test]
            fn invalid_k_and_chunk_are_rejected_before_table_reads() {
                for format in [
                    SerdeFormat::Processed,
                    SerdeFormat::RawBytes,
                    SerdeFormat::RawBytesUnchecked,
                ] {
                    for k in [<$curves::Fq as PrimeField>::S + 1, 64, u32::MAX] {
                        let header = k.to_le_bytes();
                        let error = Srs::read(&mut &header[..], format).unwrap_err();
                        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "k={k}");
                    }
                    for chunk in [0, 1, 95] {
                        let error =
                            Srs::read_with_chunk_bytes(&mut &[][..], format, chunk).unwrap_err();
                        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
                    }
                }
            }

            #[test]
            fn valid_large_header_without_input_returns_eof() {
                // The checked header is representable on all supported hosts.
                // Only a bounded raw chunk is allocated before the EOF.
                let header = 20u32.to_le_bytes();
                for format in [SerdeFormat::RawBytes, SerdeFormat::RawBytesUnchecked] {
                    let error =
                        Srs::read_with_chunk_bytes(&mut &header[..], format, POINT).unwrap_err();
                    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
                }
            }
        }
    };
}

line_tests!(
    line_0_7,
    pnp_keygen::v1,
    midnight_proofs_v1,
    midnight_curves_v1
);
line_tests!(line_0_8, pnp_keygen::v2, midnight_proofs, midnight_curves);
