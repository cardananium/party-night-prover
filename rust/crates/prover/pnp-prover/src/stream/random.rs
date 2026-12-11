//! The vanishing argument's random polynomial without a column.
//!
//! `line.rs` draws one 32-byte seed per 4096-row chunk from the proof's RNG,
//! serially and in order, and fills chunk `j` from
//! `ChaCha20Rng::from_seed(seed_j)` with `F::random` — each chunk its own
//! stream. The seeds are the whole state: 256 KiB at k=25. So the polynomial
//! is **regenerable**: the commitment, the evaluation at `x` and its term in
//! the multi-open recompute chunks as they need them and keep none.
//!
//! Regeneration is deterministic per chunk (rejection sampling stays inside
//! the chunk's own RNG), so any block boundary gives the same rows; the only
//! side effect on the proof's RNG is the seed draws, made once, in
//! [`RandomPoly::draw_seeds`].

use std::io;

use ff::Field;
use pnp_store::Element;
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use rayon::prelude::*;

use super::{check_block, starts, ColRef};

/// Rows per seed, as `line.rs` has it.
pub const SEED_CHUNK: usize = 4096;

/// The random polynomial as its seeds. Not generic over the field: the seeds
/// are bytes, and the field is chosen where the rows are regenerated.
#[derive(Clone, Debug)]
pub struct RandomPoly {
    seeds: Vec<[u8; 32]>,
    n: usize,
}

impl RandomPoly {
    /// Draw the seeds for an `n`-row polynomial: `ceil(n / 4096)` calls of
    /// `rng.fill_bytes` on a 32-byte buffer, in order — exactly the resident
    /// draws, and the only ones this type ever makes on `rng`.
    pub fn draw_seeds(n: usize, rng: &mut impl RngCore) -> Self {
        let seeds = (0..n.div_ceil(SEED_CHUNK))
            .map(|_| {
                let mut seed = [0u8; 32];
                rng.fill_bytes(&mut seed);
                seed
            })
            .collect();
        RandomPoly { seeds, n }
    }

    /// The polynomial a checkpoint persisted: its seeds, in chunk order, for
    /// `n` rows — exactly what [`draw_seeds`](Self::draw_seeds) would have
    /// drawn, so the regenerated chunks are the same rows. Refuses a seed count
    /// that does not match `n`.
    pub fn from_seeds(seeds: Vec<[u8; 32]>, n: usize) -> Option<Self> {
        (seeds.len() == n.div_ceil(SEED_CHUNK)).then_some(RandomPoly { seeds, n })
    }

    /// Rows.
    pub fn len(&self) -> usize {
        self.n
    }

    /// Whether there are no rows.
    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    /// The seeds, in chunk order.
    pub fn seeds(&self) -> &[[u8; 32]] {
        &self.seeds
    }

    /// How many chunks.
    pub fn chunks(&self) -> usize {
        self.seeds.len()
    }

    /// Rows of chunk `j`: `4096`, or fewer for the last.
    pub fn chunk_len(&self, j: usize) -> usize {
        SEED_CHUNK.min(self.n - j * SEED_CHUNK)
    }

    /// Regenerate chunk `j` into `out`, which is exactly `chunk_len(j)` rows:
    /// `F::random` from `ChaCha20Rng::from_seed(seed_j)`, in row order.
    pub fn chunk<F: Field>(&self, j: usize, out: &mut [F]) {
        assert_eq!(
            out.len(),
            self.chunk_len(j),
            "RandomPoly::chunk: wrong length"
        );
        let mut chunk_rng = ChaCha20Rng::from_seed(self.seeds[j]);
        for v in out.iter_mut() {
            *v = F::random(&mut chunk_rng);
        }
    }

    /// Rows `start..start + out.len()`, regenerated into `out`: every chunk
    /// the range covers whole is generated straight into its place, in
    /// parallel across chunks (each has its own RNG, as the resident fill
    /// does); a chunk the range only partly covers — at most one at either
    /// end — is generated into `held` (the caller's, reused: a chunk kept
    /// from a previous call under `held_at` is copied, not regenerated) and
    /// the part copied out. No buffer is allocated per chunk.
    fn fill<F: Field + Send + Sync>(
        &self,
        start: usize,
        out: &mut [F],
        held: &mut Vec<F>,
        held_at: &mut usize,
    ) {
        if out.is_empty() {
            return;
        }
        let end = start + out.len();
        assert!(end <= self.n, "RandomPoly::fill: past the polynomial");
        let first = start / SEED_CHUNK;
        let last = (end - 1) / SEED_CHUNK;
        // Split `out` at chunk boundaries so each piece is one chunk's rows.
        let mut pieces: Vec<(usize, &mut [F])> = Vec::with_capacity(last - first + 1);
        let mut rest = out;
        let mut at = start;
        for j in first..=last {
            let c_end = ((j + 1) * SEED_CHUNK).min(end);
            let (piece, tail) = rest.split_at_mut(c_end - at);
            pieces.push((j, piece));
            rest = tail;
            at = c_end;
        }
        let mut partial: Vec<(usize, &mut [F])> = Vec::with_capacity(2);
        let mut whole: Vec<(usize, &mut [F])> = Vec::with_capacity(pieces.len());
        for (j, piece) in pieces {
            if piece.len() == self.chunk_len(j) {
                whole.push((j, piece));
            } else {
                partial.push((j, piece));
            }
        }
        whole
            .into_par_iter()
            .for_each(|(j, piece)| self.chunk(j, piece));
        for (j, piece) in partial {
            if *held_at != j {
                held.clear();
                held.resize(self.chunk_len(j), F::ZERO);
                self.chunk(j, held);
                *held_at = j;
            }
            let c_start = j * SEED_CHUNK;
            let lo = start.max(c_start);
            piece.copy_from_slice(&held[lo - c_start..lo - c_start + piece.len()]);
        }
    }

    /// Rows `start..start + out.len()` into `out` — what a commitment stream
    /// pulls a block at a time. A chunk the block only partly covers is
    /// regenerated whole and cut; blocks that are multiples of 4096 rows
    /// (the prover's) never need to.
    pub fn block<F: Field + Send + Sync>(&self, start: usize, out: &mut [F]) {
        let mut held = Vec::new();
        let mut held_at = usize::MAX;
        self.fill(start, out, &mut held, &mut held_at);
    }

    /// The rows in blocks of `block`, bottom up: `f(start, rows)`. Chunks are
    /// regenerated in parallel inside a block (each has its own RNG, as the
    /// resident fill does) and each chunk once per pass, whatever `block`
    /// is: a chunk straddling two blocks is kept for the second. One block
    /// buffer and one held chunk for the whole pass.
    pub fn for_blocks<F: Field + Send + Sync>(
        &self,
        block: usize,
        mut f: impl FnMut(usize, &[F]),
    ) -> io::Result<()> {
        check_block(block)?;
        let n = self.n;
        let mut rows: Vec<F> = vec![F::ZERO; block.min(n)];
        // The chunk straddling the previous block's end, if any.
        let mut held: Vec<F> = Vec::new();
        let mut held_at = usize::MAX;
        for start in starts(n, block) {
            let len = block.min(n - start);
            self.fill(start, &mut rows[..len], &mut held, &mut held_at);
            f(start, &rows[..len]);
        }
        Ok(())
    }

    /// The whole polynomial, resident: what `line.rs` builds. Tests and
    /// small-`k` paths only.
    pub fn to_vec<F: Field + Send + Sync>(&self) -> Vec<F> {
        let mut out = vec![F::ZERO; self.n];
        out.par_chunks_mut(SEED_CHUNK)
            .enumerate()
            .for_each(|(j, chunk)| self.chunk(j, chunk));
        out
    }

    /// `dst += scalar · random_poly`, the term the multi-open's `q_polys`
    /// accumulation needs (`line.rs` reads `random_poly` at L962/L982) —
    /// [`axpy_col`](super::axpy_col) with the source regenerated.
    pub fn axpy_into<F: Field + Element + Send + Sync>(
        &self,
        dst: ColRef<'_, F>,
        scalar: F,
        block: usize,
    ) -> io::Result<()> {
        assert_eq!(dst.0.len(dst.1), self.n, "RandomPoly::axpy_into: length");
        let mut d: Vec<F> = dst.0.take_buf(block.min(self.n).max(1));
        let mut failed: Option<io::Error> = None;
        let r = self.for_blocks(block, |start, rows: &[F]| {
            if failed.is_some() {
                return;
            }
            let d = &mut d[..rows.len()];
            if let Err(e) = dst.0.read(dst.1, start, d) {
                failed = Some(e);
                return;
            }
            d.par_iter_mut()
                .zip(rows)
                .for_each(|(o, r)| *o += *r * scalar);
            if let Err(e) = dst.0.write(dst.1, start, d) {
                failed = Some(e);
            }
        });
        dst.0.give_buf(d);
        r?;
        match failed {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// `Σ aᵢ·xⁱ` at each point, as [`eval_forward`](super::eval_forward)
    /// computes it for a column — the same element `eval_at` gives.
    pub fn eval<F: Field + Send + Sync>(&self, points: &[F], block: usize) -> io::Result<Vec<F>> {
        const CHUNK: usize = 4096;
        let mut acc = vec![F::ZERO; points.len()];
        let mut parts: Vec<F> = Vec::new();
        self.for_blocks(block, |start, rows: &[F]| {
            let len = rows.len();
            let chunks = len.div_ceil(CHUNK);
            parts.clear();
            parts.resize(points.len() * chunks, F::ZERO);
            parts.par_iter_mut().enumerate().for_each(|(t, part)| {
                let (j, c) = (t / chunks, t % chunks);
                let x = points[j];
                let off = c * CHUNK;
                *part = super::eval::horner_shifted(
                    &rows[off..(off + CHUNK).min(len)],
                    x,
                    (start + off) as u64,
                );
            });
            for (j, a) in acc.iter_mut().enumerate() {
                for part in &parts[j * chunks..(j + 1) * chunks] {
                    *a += part;
                }
            }
        })?;
        Ok(acc)
    }
}
