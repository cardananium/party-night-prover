// Copyright 2025-2026 The Party Night Prover authors
// SPDX-License-Identifier: Apache-2.0
//
// Derived from midnight-proofs 0.7.2 and 0.8.2 (MIT OR Apache-2.0, used here under
// the Apache-2.0 terms): keygen_vk and keygen_pk in plonk/keygen.rs. Modified:
// written against this repository's key type and included once per prover line.
// See NOTICE.

// Included into `v1` and `v2`; `self::dep::*` is that line's crates.

use std::io::{self, Read, Write};

use ff::{Field, FromUniformBytes, PrimeField};
use group::{Curve, Group};
use rand_core::RngCore;
use rayon::prelude::*;

use self::dep::{
    accel,
    curves::{serde::SerdeObject, Bls12, Fq as F, G1Affine, G1Projective, G2Projective},
    lower,
    proofs::{
        circuit::Value,
        plonk::{
            Advice, Any, Assignment, Challenge, Circuit as PlonkCircuit, Column, ConstraintSystem,
            Error as PlonkError, Fixed, FloorPlanner, Instance, Selector,
        },
        poly::kzg::params::{ParamsKZG, ParamsVerifierKZG},
        utils::{
            arithmetic::g_to_lagrange, helpers::ProcessedSerdeObject, rational::Rational,
            SerdeFormat,
        },
    },
};
use pnp_domain::Domain;

use crate::{
    core::{permutation_polys, resolve_fractions, u32_be, u32_le, Cycles},
    Error,
};

/// Version byte of the verifying-key encoding, as upstream's `VERSION`.
pub const VK_VERSION: u8 = 0x03;

/// Maximum raw SRS input scratch used by [`Srs::read`], rounded down to a
/// whole number of 96-byte affine points. The two output tables are separate.
pub const SRS_READ_CHUNK_BYTES: usize = 8 * 1024 * 1024;

/// The structured reference string, read from the proof server's
/// `bls_midnight_2p<k>` files in the format `ParamsKZG::write_custom` emits.
#[derive(Clone, Debug)]
pub struct Srs {
    /// log2 of the number of bases.
    pub k: u32,
    /// Powers of tau in G1, projective as the file holds them. Empty after
    /// [`Srs::compact`]; only `downsize` needs them.
    pub g: Vec<G1Projective>,
    /// The same, in Lagrange basis. Empty after [`Srs::compact`].
    pub g_lagrange: Vec<G1Projective>,
    /// `g`, affine: what every commitment actually multiplies against. Built
    /// once at load.
    pub g_affine: Vec<G1Affine>,
    /// `g_lagrange`, affine.
    pub g_lagrange_affine: Vec<G1Affine>,
    /// G2 generator.
    pub g2: G2Projective,
    /// tau times the G2 generator.
    pub s_g2: G2Projective,
}

include!("srs_cache.rs");
include!("srs_paged.rs");

impl Srs {
    /// Read in `format` — the published files use `RawBytesUnchecked`.
    ///
    /// Raw formats decode directly into affine tables in parallel, using at
    /// most [`SRS_READ_CHUNK_BYTES`] of reusable input scratch.
    pub fn read<R: Read>(reader: &mut R, format: SerdeFormat) -> io::Result<Self> {
        Self::read_with_chunk_bytes(reader, format, SRS_READ_CHUNK_BYTES)
    }

    /// Read with an explicit raw-input scratch limit. `chunk_bytes` must hold
    /// at least one 96-byte point and is rounded down to whole points. It does
    /// not limit the two resulting affine tables. `Processed` keeps its
    /// compressed-point reader and does not use raw scratch.
    ///
    /// This also supports A/B measurements: `usize::MAX` reads a whole table
    /// at a time, while smaller limits keep transient input memory bounded.
    pub fn read_with_chunk_bytes<R: Read>(
        reader: &mut R,
        format: SerdeFormat,
        chunk_bytes: usize,
    ) -> io::Result<Self> {
        const POINT: usize = 96;
        if chunk_bytes < POINT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SRS chunk must hold a 96-byte point",
            ));
        }
        let mut k = [0u8; 4];
        reader.read_exact(&mut k)?;
        let k = u32::from_le_bytes(k);
        let invalid_size = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "SRS k exceeds the field or addressable table size",
            )
        };
        if k > F::S {
            return Err(invalid_size());
        }
        let n = 1usize.checked_shl(k).ok_or_else(invalid_size)?;
        // Validate every table layout before allocating or shifting from an
        // untrusted file header. Vec cannot hold more than isize::MAX bytes.
        let cache_affine = accel::srs_cache_enabled();
        let point_size = if cache_affine {
            std::mem::size_of::<G1Affine>().max(POINT)
        } else {
            std::mem::size_of::<G1Projective>().max(POINT)
        };
        if n.checked_mul(point_size)
            .filter(|&bytes| bytes <= isize::MAX as usize)
            .is_none()
        {
            return Err(invalid_size());
        }
        let points_per_chunk = (chunk_bytes / POINT).min(n);
        let mut scratch = Vec::new();
        let mut raw = |reader: &mut R| -> io::Result<Vec<G1Affine>> {
            match format {
                SerdeFormat::Processed => (0..n)
                    .map(|_| {
                        <G1Projective as ProcessedSerdeObject>::read(reader, format)
                            .map(|p| p.into())
                    })
                    .collect(),
                SerdeFormat::RawBytes | SerdeFormat::RawBytesUnchecked => {
                    let mut out = Vec::new();
                    if scratch.is_empty() {
                        scratch
                            .try_reserve_exact(points_per_chunk * POINT)
                            .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
                        scratch.resize(points_per_chunk * POINT, 0);
                    }
                    while out.len() < n {
                        let count = points_per_chunk.min(n - out.len());
                        let bytes = &mut scratch[..count * POINT];
                        reader.read_exact(bytes)?;
                        // A header without even one chunk must fail before it
                        // reserves a potentially huge output table. Reserve
                        // once to avoid growing and copying the affine Vec.
                        if out.is_empty() {
                            out.try_reserve_exact(n)
                                .map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
                        }
                        if matches!(format, SerdeFormat::RawBytes) {
                            let start = out.len();
                            out.resize_with(start + count, G1Affine::default);
                            out[start..]
                                .par_iter_mut()
                                .zip(bytes.par_chunks_exact(POINT))
                                .try_for_each(|(point, encoded)| -> io::Result<()> {
                                    *point =
                                        <G1Affine as SerdeObject>::read_raw(&mut &encoded[..])?;
                                    Ok(())
                                })?;
                        } else {
                            // Indexed par_extend writes into final spare
                            // capacity: no projective or decoded-chunk copy.
                            out.par_extend(bytes.par_chunks_exact(POINT).map(|c| {
                                <G1Affine as SerdeObject>::read_raw_unchecked(&mut &c[..])
                            }));
                        }
                    }
                    Ok(out)
                }
            }
        };
        let g_affine = raw(reader)?;
        let g_lagrange_affine = raw(reader)?;
        drop(scratch);
        let read_g2 = |reader: &mut R| -> io::Result<G2Projective> {
            if matches!(format, SerdeFormat::Processed) {
                <G2Projective as ProcessedSerdeObject>::read(reader, format)
            } else {
                // The upstream unchecked reader unwraps short reads. Keep
                // truncated SRS files as I/O errors for the trailing G2s too.
                let mut bytes = [0u8; 192];
                reader.read_exact(&mut bytes)?;
                <G2Projective as ProcessedSerdeObject>::read(&mut &bytes[..], format)
            }
        };
        let g2 = read_g2(reader)?;
        let s_g2 = read_g2(reader)?;
        if cache_affine {
            Ok(Srs {
                k,
                g: Vec::new(),
                g_lagrange: Vec::new(),
                g_affine,
                g_lagrange_affine,
                g2,
                s_g2,
            })
        } else {
            let g: Vec<G1Projective> = g_affine
                .par_iter()
                .map(|a| G1Projective::from(*a))
                .collect();
            let g_lagrange: Vec<G1Projective> = g_lagrange_affine
                .par_iter()
                .map(|a| G1Projective::from(*a))
                .collect();
            Ok(Srs {
                k,
                g,
                g_lagrange,
                g_affine: Vec::new(),
                g_lagrange_affine: Vec::new(),
                g2,
                s_g2,
            })
        }
    }

    /// Bases held once, affine. Returns the bytes released — or 0 and no
    /// change when the seam's SRS cache is off (built without the feature,
    /// or the conformance tests' hook), because then the projective copy is
    /// the only one.
    pub fn compact(&mut self) -> usize {
        if self.g_affine.is_empty() {
            return 0;
        }
        let freed = (self.g.len() + self.g_lagrange.len()) * std::mem::size_of::<G1Projective>();
        self.g = Vec::new();
        self.g_lagrange = Vec::new();
        freed
    }

    /// Whether the projective copies are gone.
    pub fn is_compact(&self) -> bool {
        self.g.is_empty() && !self.g_affine.is_empty()
    }

    /// Number of bases.
    pub fn n(&self) -> usize {
        self.g_affine.len().max(self.g.len())
    }

    /// Bytes owned by decoded SRS tables, including vector capacity. This is
    /// retained Rust storage, not allocator metadata or GPU residency.
    pub fn resident_bytes(&self) -> u64 {
        std::mem::size_of::<Self>() as u64
            + (self.g.capacity() as u64 + self.g_lagrange.capacity() as u64)
                * std::mem::size_of::<G1Projective>() as u64
            + (self.g_affine.capacity() as u64 + self.g_lagrange_affine.capacity() as u64)
                * std::mem::size_of::<G1Affine>() as u64
    }

    /// A trapdoor SRS from `rng`, exactly as `ParamsKZG::unsafe_setup`: one
    /// field element drawn, everything else derived — so a seeded rng gives
    /// the same points here and there, which the committed goldens rely on.
    /// MUST NOT be used in production.
    pub fn unsafe_setup<R: RngCore>(k: u32, rng: R) -> Self {
        assert!(k <= F::S);
        let n: u64 = 1 << k;
        let g1 = G1Projective::generator();
        let s = F::random(rng);
        let mut g = vec![G1Projective::identity(); n as usize];
        g.par_chunks_mut(4096).enumerate().for_each(|(ci, chunk)| {
            let mut cur = g1 * s.pow_vartime([(ci * 4096) as u64]);
            for x in chunk.iter_mut() {
                *x = cur;
                cur *= s;
            }
        });
        let mut root = F::ROOT_OF_UNITY;
        for _ in k..F::S {
            root = root.square();
        }
        let n_inv = F::from(n).invert().expect("n is invertible");
        let multiplier = (s.pow_vartime([n]) - F::ONE) * n_inv;
        let mut g_lagrange = vec![G1Projective::identity(); n as usize];
        g_lagrange.par_iter_mut().enumerate().for_each(|(i, x)| {
            let root_pow = root.pow_vartime([i as u64]);
            let scalar = multiplier * root_pow * (s - root_pow).invert().unwrap();
            *x = g1 * scalar;
        });
        let g2 = G2Projective::generator();
        let s_g2 = g2 * s;
        let (g_affine, g_lagrange_affine) = affine_pair(&g, &g_lagrange);
        Srs { k, g, g_lagrange, g_affine, g_lagrange_affine, g2, s_g2 }
    }

    /// Write in `ParamsKZG::write_custom`'s format, from whichever copy is
    /// held.
    pub fn write<W: Write>(&self, w: &mut W, format: SerdeFormat) -> io::Result<()> {
        w.write_all(&self.k.to_le_bytes())?;
        if self.g_affine.is_empty() {
            for p in &self.g {
                p.write(w, format)?;
            }
            for p in &self.g_lagrange {
                p.write(w, format)?;
            }
        } else {
            for a in &self.g_affine {
                G1Projective::from(*a).write(w, format)?;
            }
            for a in &self.g_lagrange_affine {
                G1Projective::from(*a).write(w, format)?;
            }
        }
        self.g2.write(w, format)?;
        self.s_g2.write(w, format)
    }

    /// Upstream's params from the same points — for the verifier side
    /// (`verifier_params()`) and for anything that still speaks `ParamsKZG`.
    pub fn to_params(&self) -> ParamsKZG<Bls12> {
        let mut bytes = Vec::new();
        self.write(&mut bytes, SerdeFormat::RawBytesUnchecked).expect("in-memory write");
        ParamsKZG::<Bls12>::read_custom(&mut &bytes[..], SerdeFormat::RawBytesUnchecked).expect("round trip")
    }

    /// Upstream verifier parameters using only this SRS's two G2 points.
    ///
    /// Upstream keeps these fields private. A constant-size k=0 parameter
    /// encoding supplies them through its public reader; its two dummy G1
    /// points are discarded immediately and never used for proving. Unlike
    /// `ParamsVerifierKZG::read`, this also preserves a nonstandard `g2`.
    /// No G1 table is cloned, serialized or decoded.
    pub fn verifier_params(&self) -> ParamsVerifierKZG<Bls12> {
        let format = SerdeFormat::RawBytesUnchecked;
        let mut bytes = Vec::with_capacity(580);
        bytes.extend_from_slice(&0u32.to_le_bytes());
        for _ in 0..2 {
            G1Projective::identity().write(&mut bytes, format).expect("in-memory G1 write");
        }
        self.g2.write(&mut bytes, format).expect("in-memory G2 write");
        self.s_g2.write(&mut bytes, format).expect("in-memory G2 write");
        ParamsKZG::<Bls12>::read_custom(&mut &bytes[..], format)
            .expect("constant-size verifier parameters")
            .verifier_params()
    }

    /// Our SRS from upstream's params: the same points.
    pub fn from_params(params: &ParamsKZG<Bls12>) -> Self {
        let mut bytes = Vec::new();
        params.write_custom(&mut bytes, SerdeFormat::RawBytesUnchecked).expect("in-memory write");
        Self::read(&mut &bytes[..], SerdeFormat::RawBytesUnchecked).expect("round trip")
    }

    /// Read a `bls_midnight_2p<k>` file.
    pub fn read_file(path: &std::path::Path) -> io::Result<Self> {
        let mut r = io::BufReader::new(std::fs::File::open(path)?);
        Self::read(&mut r, SerdeFormat::RawBytesUnchecked)
    }

    /// Shrink to `2^new_k` bases, rebuilding the Lagrange basis as
    /// `ParamsKZG::downsize` does.
    pub fn downsize(&mut self, new_k: u32) {
        if new_k == self.k {
            return;
        }
        assert!(new_k < self.k, "cannot grow an SRS");
        // From the affine points when that is all there is (a freshly read or
        // compacted SRS): the first 2^new_k of `g`, projective for the
        // Lagrange rebuild, and back to the form the SRS was in.
        let was_compact = self.is_compact();
        if was_compact {
            self.g = self.g_affine[..1 << new_k].par_iter().map(|a| G1Projective::from(*a)).collect();
        } else {
            self.g.truncate(1 << new_k);
        }
        self.k = new_k;
        self.g_lagrange = g_to_lagrange(&self.g, new_k);
        let (a, b) = affine_pair(&self.g, &self.g_lagrange);
        self.g_affine = a;
        self.g_lagrange_affine = b;
        if was_compact {
            self.compact();
        }
    }

    /// Commit to a polynomial in Lagrange form, through the seam — the cached
    /// affine path when the SRS cache is on (the default), the per-call
    /// normalising path when it is switched off. Same engine, same
    /// zero-scalar filter, same group element either way.
    pub fn commit_lagrange(&self, poly: &[F]) -> G1Projective {
        assert!(poly.len() <= self.n(), "polynomial longer than the SRS");
        if self.g_lagrange_affine.is_empty() {
            accel::msm_g1_projective(poly, &self.g_lagrange[..poly.len()])
        } else {
            accel::msm_g1_cached_affine(poly, &self.g_lagrange_affine[..poly.len()])
        }
    }

    /// Commit to a polynomial in coefficient form.
    pub fn commit_coeff(&self, poly: &[F]) -> G1Projective {
        assert!(poly.len() <= self.n(), "polynomial longer than the SRS");
        if self.g_affine.is_empty() {
            accel::msm_g1_projective(poly, &self.g[..poly.len()])
        } else {
            accel::msm_g1_cached_affine(poly, &self.g_affine[..poly.len()])
        }
    }

    /// Independent Lagrange commitments in input order. The seam bounds dense
    /// batches at four jobs and preserves sparse compaction. With no affine
    /// cache, projective conversion remains serial and uses one job's scratch.
    pub fn commit_lagrange_many(&self, polys: &[&[F]]) -> Vec<G1Projective> {
        if self.g_lagrange_affine.is_empty() {
            return polys.iter().map(|p| self.commit_lagrange(p)).collect();
        }
        let jobs: Vec<_> = polys.iter().map(|poly| {
            assert!(poly.len() <= self.n(), "polynomial longer than the SRS");
            accel::MsmJob { scalars: poly, bases: &self.g_lagrange_affine[..poly.len()] }
        }).collect();
        accel::msm_g1_cached_affine_many(&jobs)
    }

    /// Independent coefficient commitments, with the same ordering and bounds
    /// as [`Srs::commit_lagrange_many`].
    pub fn commit_coeff_many(&self, polys: &[&[F]]) -> Vec<G1Projective> {
        if self.g_affine.is_empty() {
            return polys.iter().map(|p| self.commit_coeff(p)).collect();
        }
        let jobs: Vec<_> = polys.iter().map(|poly| {
            assert!(poly.len() <= self.n(), "polynomial longer than the SRS");
            accel::MsmJob { scalars: poly, bases: &self.g_affine[..poly.len()] }
        }).collect();
        accel::msm_g1_cached_affine_many(&jobs)
    }
}

/// The affine copies, or none when the seam's SRS cache is switched off.
fn affine_pair(g: &[G1Projective], g_lagrange: &[G1Projective]) -> (Vec<G1Affine>, Vec<G1Affine>) {
    if accel::srs_cache_enabled() {
        (accel::to_affine_vec(g), accel::to_affine_vec(g_lagrange))
    } else {
        (Vec::new(), Vec::new())
    }
}

/// Everything keygen produces. `fixed_values` and `permutations` are in
/// Lagrange form and are what the `.prover` file carries; the rest is derived
/// and pinned against upstream by the tests.
#[derive(Clone, Debug)]
pub struct Key {
    /// Domain size, log2.
    pub k: u32,
    /// The lowered constraint system, after selector conversion.
    pub circuit: pnp_ir::Circuit<F>,
    /// The evaluation domain — ours.
    pub domain: Domain<F>,
    /// Fixed columns, selectors last, in Lagrange form.
    pub fixed_values: Vec<Vec<F>>,
    /// Permutation polynomials in Lagrange form, one per permuted column.
    pub permutations: Vec<Vec<F>>,
    /// Commitments to `fixed_values`.
    pub fixed_commitments: Vec<G1Projective>,
    /// Commitments to `permutations`.
    pub permutation_commitments: Vec<G1Projective>,
    /// The verifying key's representative in transcripts.
    pub transcript_repr: F,
    /// `fixed_values` in coefficient form — what the prover evaluates and
    /// opens; built once here as upstream's `fixed_polys` is.
    pub fixed_polys: Vec<Vec<F>>,
    /// `permutations` in coefficient form.
    pub permutation_polys: Vec<Vec<F>>,
}

fn coeff_forms(domain: &Domain<F>, lagrange: &[Vec<F>]) -> Vec<Vec<F>> {
    use rayon::prelude::*;
    lagrange.par_iter().map(|v| domain.lagrange_to_coeff(v.clone())).collect()
}

/// Records what synthesis assigns: fixed cells, selectors, copies. Advice and
/// instances are ignored, as in upstream's keygen `Assembly`.
struct Assembly {
    k: u32,
    fixed: Vec<Vec<Rational<F>>>,
    selectors: Vec<Vec<bool>>,
    columns: Vec<Column<Any>>,
    cycles: Cycles,
    usable_rows: std::ops::Range<usize>,
}

impl Assembly {
    fn not_enough_rows(&self) -> PlonkError {
        PlonkError::NotEnoughRowsAvailable { current_k: self.k }
    }
    fn column_position(&self, c: Column<Any>) -> Result<usize, PlonkError> {
        self.columns.iter().position(|x| *x == c).ok_or(PlonkError::ColumnNotInPermutation(c))
    }
}

fn known<V>(v: Value<V>) -> Result<V, PlonkError> {
    let mut out = None;
    v.map(|x| out = Some(x));
    out.ok_or_else(|| PlonkError::Synthesis("unknown value assigned to a fixed cell".into()))
}

impl Assignment<F> for Assembly {
    fn enter_region<NR, N>(&mut self, _: N)
    where
        NR: Into<String>,
        N: FnOnce() -> NR,
    {
    }
    fn exit_region(&mut self) {}
    fn annotate_column<A, AR>(&mut self, _: A, _: Column<Any>)
    where
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
    }
    fn push_namespace<NR, N>(&mut self, _: N)
    where
        NR: Into<String>,
        N: FnOnce() -> NR,
    {
    }
    fn pop_namespace(&mut self, _: Option<String>) {}

    fn enable_selector<A, AR>(&mut self, _: A, selector: &Selector, row: usize) -> Result<(), PlonkError>
    where
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        if !self.usable_rows.contains(&row) {
            return Err(self.not_enough_rows());
        }
        self.selectors[selector.index()][row] = true;
        Ok(())
    }

    fn query_instance(&self, _: Column<Instance>, row: usize) -> Result<Value<F>, PlonkError> {
        if !self.usable_rows.contains(&row) {
            return Err(self.not_enough_rows());
        }
        Ok(Value::unknown())
    }

    fn assign_advice<V, VR, A, AR>(&mut self, _: A, _: Column<Advice>, _: usize, _: V) -> Result<(), PlonkError>
    where
        V: FnOnce() -> Value<VR>,
        VR: Into<Rational<F>>,
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        Ok(())
    }

    fn assign_fixed<V, VR, A, AR>(&mut self, _: A, column: Column<Fixed>, row: usize, to: V) -> Result<(), PlonkError>
    where
        V: FnOnce() -> Value<VR>,
        VR: Into<Rational<F>>,
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        if !self.usable_rows.contains(&row) {
            return Err(self.not_enough_rows());
        }
        let cell = self
            .fixed
            .get_mut(column.index())
            .and_then(|c| c.get_mut(row))
            .ok_or(PlonkError::BoundsFailure)?;
        *cell = known(to().into_field())?;
        Ok(())
    }

    fn copy(&mut self, lc: Column<Any>, lr: usize, rc: Column<Any>, rr: usize) -> Result<(), PlonkError> {
        if !self.usable_rows.contains(&lr) || !self.usable_rows.contains(&rr) {
            return Err(self.not_enough_rows());
        }
        let (l, r) = (self.column_position(lc)?, self.column_position(rc)?);
        self.cycles.copy(l, lr, r, rr).map_err(|()| PlonkError::BoundsFailure)
    }

    fn fill_from_row(&mut self, column: Column<Fixed>, from_row: usize, to: Value<Rational<F>>) -> Result<(), PlonkError> {
        if !self.usable_rows.contains(&from_row) {
            return Err(self.not_enough_rows());
        }
        let col = self.fixed.get_mut(column.index()).ok_or(PlonkError::BoundsFailure)?;
        let filler = known(to)?;
        for row in self.usable_rows.clone().skip(from_row) {
            col[row] = filler;
        }
        Ok(())
    }

    fn get_challenge(&self, _: Challenge) -> Value<F> {
        Value::unknown()
    }
}

/// Blake2b-512 personalised `Halo2-Verify-Key` over exactly what
/// `VerifyingKey::from_parts` hashes.
fn transcript_repr(
    k: u32,
    fixed: &[G1Projective],
    perm: &[G1Projective],
    domain: &Domain<F>,
    cs: &ConstraintSystem<F>,
) -> io::Result<F> {
    let mut buf = Vec::new();
    buf.push(VK_VERSION);
    buf.push(k as u8);
    buf.extend_from_slice(&u32_le(fixed.len()));
    for c in fixed {
        c.write(&mut buf, SerdeFormat::RawBytesUnchecked)?;
    }
    buf.extend_from_slice(&u32_le(perm.len()));
    for c in perm {
        c.write(&mut buf, SerdeFormat::RawBytesUnchecked)?;
    }
    buf.extend_from_slice(domain.pinned_debug().as_bytes());
    buf.extend_from_slice(format!("{:?}", cs.pinned()).as_bytes());
    let mut h = blake2b_simd::Params::new().hash_length(64).personal(b"Halo2-Verify-Key").to_state();
    h.update(&buf);
    Ok(F::from_uniform_bytes(h.finalize().as_array()))
}

/// Build the key for `circuit` at size `2^k` on `srs`, exactly as
/// `keygen_vk_with_k` + `keygen_pk` would.
pub fn keygen<C: PlonkCircuit<F>>(srs: &Srs, k: u32, circuit: &C) -> Result<Key, Error> {
    if srs.k < k {
        return Err(Error::SrsTooSmall { have: srs.k, need: k });
    }
    let (cs, config) = lower::configure_with_params::<F, C>(circuit.params());
    let domain = Domain::<F>::new(cs.degree() as u32, k);
    let n = 1usize << k;
    if n < cs.minimum_rows() {
        return Err(Error::NotEnoughRows { k, needed: cs.minimum_rows() });
    }
    let columns = cs.permutation().get_columns();
    let mut assembly = Assembly {
        k,
        fixed: vec![vec![Rational::Zero; n]; cs.num_fixed_columns()],
        selectors: vec![vec![false; n]; cs.num_selectors()],
        cycles: Cycles::new(columns.len(), n),
        columns,
        usable_rows: 0..n - (cs.blinding_factors() + 1),
    };
    C::FloorPlanner::synthesize(&mut assembly, circuit, config, cs.constants().clone())
        .map_err(|e| Error::Synthesis(format!("{e:?}")))?;

    let mut fixed_values = resolve_fractions(
        assembly
            .fixed
            .into_iter()
            .map(|col| col.into_iter().map(|r| (r.numerator(), r.denominator())).collect())
            .collect(),
    );
    let (cs, selector_polys) = cs.directly_convert_selectors_to_fixed(assembly.selectors);
    fixed_values.extend(selector_polys);

    let permutations = permutation_polys(
        assembly.columns.len(),
        n,
        domain.omega(),
        |i, j| assembly.cycles.mapping(i, j),
    );
    let fixed_commitments: Vec<_> = fixed_values.iter().map(|p| srs.commit_lagrange(p)).collect();
    let permutation_commitments: Vec<_> = permutations.iter().map(|p| srs.commit_lagrange(p)).collect();
    let transcript_repr = transcript_repr(k, &fixed_commitments, &permutation_commitments, &domain, &cs)?;
    let fixed_polys = coeff_forms(&domain, &fixed_values);
    let permutation_polys = coeff_forms(&domain, &permutations);
    Ok(Key {
        k,
        circuit: lower::lower(&cs)?,
        domain,
        fixed_values,
        permutations,
        fixed_commitments,
        permutation_commitments,
        transcript_repr,
        fixed_polys,
        permutation_polys,
    })
}

/// Bytes of the verifying key, as `VerifyingKey::write`.
pub fn write_vk<W: Write>(key: &Key, w: &mut W, format: SerdeFormat) -> io::Result<()> {
    w.write_all(&[VK_VERSION, key.k as u8])?;
    w.write_all(&u32_le(key.fixed_commitments.len()))?;
    for c in &key.fixed_commitments {
        c.write(w, format)?;
    }
    for c in &key.permutation_commitments {
        c.write(w, format)?;
    }
    Ok(())
}

fn write_polys<W: Write>(polys: &[Vec<F>], w: &mut W) -> io::Result<()> {
    w.write_all(&u32_be(polys.len()))?;
    for p in polys {
        w.write_all(&u32_be(p.len()))?;
        for x in p {
            x.write_raw(w)?;
        }
    }
    Ok(())
}

fn read_polys<R: Read>(r: &mut R, format: SerdeFormat, columns: usize, rows: usize) -> io::Result<Vec<Vec<F>>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    if u32::from_be_bytes(len) as usize != columns {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "wrong polynomial column count"));
    }
    (0..u32::from_be_bytes(len))
        .map(|_| {
            let mut plen = [0u8; 4];
            r.read_exact(&mut plen)?;
            if u32::from_be_bytes(plen) as usize != rows {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "wrong polynomial row count"));
            }
            let mut out = Vec::new();
            out.try_reserve_exact(rows).map_err(|e| io::Error::new(io::ErrorKind::OutOfMemory, e))?;
            for _ in 0..rows {
                out.push(match format {
                    SerdeFormat::RawBytesUnchecked => F::read_raw_unchecked(r),
                    _ => F::read_raw(r)?,
                });
            }
            Ok(out)
        })
        .collect()
}

impl Key {
    /// Give up the coefficient forms, keeping the Lagrange ones.
    ///
    /// What is left is a Lagrange-only key: `KeyHead::from_key` installs it as
    /// a `Forms::LagrangeOnly` index, and the paged prover derives the
    /// coefficient forms it needs into scratch.
    ///
    /// The key is unusable with the ordinary `prove` afterwards: the columns
    /// it would read are gone, and the indexing panics rather than proving
    /// from nothing.
    pub fn take_coeffs(&mut self) -> (Vec<Vec<F>>, Vec<Vec<F>>) {
        (
            std::mem::take(&mut self.fixed_polys),
            std::mem::take(&mut self.permutation_polys),
        )
    }

    /// Move the Lagrange forms of the fixed and permutation columns out.
    ///
    /// What is left keeps the coefficient forms only. No prover entry point
    /// takes such a key (`prove_releasing`, which did, went with the paged
    /// prover): `KeyHead::from_key` refuses it, and the ordinary `prove` would
    /// index into nothing and panic. It exists so that refusal can be tested,
    /// and for a caller that wants the columns themselves.
    pub fn take_lagrange(&mut self) -> (Vec<Vec<F>>, Vec<Vec<F>>) {
        (
            std::mem::take(&mut self.fixed_values),
            std::mem::take(&mut self.permutations),
        )
    }
}

/// Bytes of the proving key, as `ProvingKey::write`: the verifying key, then
/// the fixed columns, then the permutation polynomials.
pub fn write_pk<W: Write>(key: &Key, w: &mut W, format: SerdeFormat) -> io::Result<()> {
    write_vk(key, w, format)?;
    write_polys(&key.fixed_values, w)?;
    write_polys(&key.permutations, w)
}

/// Read a proving key written by `ProvingKey::write` (ours or upstream's).
/// The circuit type and its params are needed for the same reason upstream
/// needs them: the constraint system is not in the bytes.
pub fn read_pk<R: Read, C: PlonkCircuit<F>>(r: &mut R, format: SerdeFormat, params: C::Params) -> Result<Key, Error> {
    let (cs, _) = lower::configure_with_params::<F, C>(params);
    let mut hdr = [0u8; 2];
    r.read_exact(&mut hdr)?;
    if hdr[0] != VK_VERSION {
        return Err(Error::Format("unexpected verifying-key version byte"));
    }
    let k = hdr[1] as u32;
    let extension = (cs.degree().saturating_sub(1)).next_power_of_two().trailing_zeros();
    let n = 1usize.checked_shl(k).ok_or(Error::Format("unsupported key domain"))?;
    if k.checked_add(extension).is_none_or(|v| v > F::S) || n < cs.minimum_rows()
        || n.checked_mul(std::mem::size_of::<F>()).is_none_or(|v| v > isize::MAX as usize) {
        return Err(Error::Format("unsupported key domain"));
    }
    let domain = Domain::<F>::new(cs.degree() as u32, k);
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    if u32::from_le_bytes(len) as usize != cs.num_fixed_columns() + cs.num_selectors() {
        return Err(Error::Format("wrong fixed commitment count"));
    }
    let fixed_commitments = (0..u32::from_le_bytes(len))
        .map(|_| <G1Projective as ProcessedSerdeObject>::read(r, format))
        .collect::<io::Result<Vec<_>>>()?;
    let permutation_commitments = (0..cs.permutation().get_columns().len())
        .map(|_| <G1Projective as ProcessedSerdeObject>::read(r, format))
        .collect::<io::Result<Vec<_>>>()?;
    // As `read_from_cs`: selectors become fixed columns with no values.
    let fake = vec![vec![]; cs.num_selectors()];
    let (cs, _) = cs.directly_convert_selectors_to_fixed(fake);
    let transcript_repr = transcript_repr(k, &fixed_commitments, &permutation_commitments, &domain, &cs)?;
    let fixed_values = read_polys(r, format, fixed_commitments.len(), n)?;
    let permutations = read_polys(r, format, permutation_commitments.len(), n)?;
    if fixed_values.len() != fixed_commitments.len() || permutations.len() != permutation_commitments.len() {
        return Err(Error::Format("column count does not match commitment count"));
    }
    let fixed_polys = coeff_forms(&domain, &fixed_values);
    let permutation_polys = coeff_forms(&domain, &permutations);
    Ok(Key {
        k,
        circuit: lower::lower(&cs)?,
        domain,
        fixed_values,
        permutations,
        fixed_commitments,
        permutation_commitments,
        transcript_repr,
        fixed_polys,
        permutation_polys,
    })
}

/// Affine forms of the commitments, for comparison and inspection.
pub fn affine(points: &[G1Projective]) -> Vec<G1Affine> {
    points.iter().map(|p| p.to_affine()).collect()
}
