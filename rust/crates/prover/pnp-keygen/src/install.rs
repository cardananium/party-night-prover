// Included into `v1` and `v2` after `line.rs`, so `self::dep::*`, `F`,
// `Key`, `read_pk`'s helpers and the `use`s of `line.rs` are in scope.
//
// The key on disk, both forms. `read_pk` holds every column of the key resident
// twice — Lagrange and coefficient — which is 94 GiB at k=25 for the production
// shape. `install_pk` walks the same bytes in the same order and lands each
// column in a `pnp_store::Store` as it arrives, one block at a time, and
// derives the coefficient column by the blocked IFFT in place on the store.
// What comes back is a [`KeyHead`]: kilobytes, plus the column ids.

use pnp_store::{ColId, Store};

/// Which forms of the key an install writes.
///
/// The prover's early phase reads the Lagrange half, the late phase the
/// coefficient half. A host short of disk installs Lagrange only — half the
/// index, 47 GiB instead of 94 at k=25 for the production shape — and the
/// prover derives each coefficient column per proof instead: one blocked
/// IFFT per column into a scratch column, before the `c` class transforms it
/// runs either way: one transform, not `c` more, because the class transforms
/// start from the coefficient form whichever half is on disk. A flag, not a
/// fork.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forms {
    /// Every key column's coefficient form, and its Lagrange form where
    /// something reads that form ([`lagrange_readers`](crate::lagrange_readers)):
    /// every permutation polynomial, and the fixed columns a lookup, a trash
    /// argument or the permutation names. A fixed column only gates name
    /// has no Lagrange column; [`KeyHead::to_key`] derives it.
    Both,
    /// Lagrange columns only; the coefficient ids in the head are empty.
    LagrangeOnly,
    /// Both (the Lagrange forms as there), and the `c` class forms of every
    /// fixed and permutation column:
    /// the coset evaluations the paged numerator otherwise transforms per
    /// proof (`c` transforms per key column — 164 of the 252 class transforms
    /// of a k=22 proof, which measured half its wall on four threads). `c` more
    /// columns per key column on disk, written once per key; the proof then
    /// transforms only the witness's bands and reads the key's class columns
    /// as they are. The same bytes: the class column is the transform's
    /// output, stored instead of recomputed.
    WithClasses,
}

/// The largest `k` at which [`Forms::default_for`] chooses the class forms:
/// the product's ladder (the deployed keys are k=13..15), where the class
/// index is 0.06–0.24 GiB. Above it the index is 3× a `Both` one — 30.75
/// GiB at k=22, 247 at k=25 — and a host that wants the −30 % there says so
/// (`PNP_KEY_INDEX_FORMS=classes`, `pnpw_key_index_forms(2)`).
pub const CLASS_FORMS_MAX_K: u32 = 15;

impl Forms {
    /// The forms a host installs when it has no choice of its own: the
    /// class forms up to [`CLASS_FORMS_MAX_K`], [`Both`](Self::Both) above.
    /// Measured: on the paged prover in Chrome the class index proves −17…−21 %
    /// faster on the CPU and −28…−33 % on the WebGPU ring at k=13, 14 and 15
    /// against `Both`, the same bytes; the index is 3× (0.24 GiB at k=15), the
    /// scratch high water half. The resident prover (kept only as the A/B's arm,
    /// `pnp_tx::prover_kind`) reads no index.
    pub fn default_for(k: u32) -> Forms {
        if k <= CLASS_FORMS_MAX_K { Forms::WithClasses } else { Forms::Both }
    }

    /// The host's override, natively: `PNP_KEY_INDEX_FORMS=lagrange|classes|both`
    /// (a browser has no environment; `pnpw_key_index_forms` is its switch).
    /// `None` leaves the choice to [`default_for`](Self::default_for). Every
    /// host installs through [`install_pk`] and reopens the index by what
    /// the head says it holds ([`KeyHead::forms`]), so an index installed
    /// one way is proved from as such by any later process, with or without
    /// the variable.
    pub fn from_env() -> Option<Forms> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            if let Some(v) = std::env::var_os("PNP_KEY_INDEX_FORMS") {
                if v.eq_ignore_ascii_case("lagrange") {
                    return Some(Forms::LagrangeOnly);
                }
                if v.eq_ignore_ascii_case("classes") {
                    return Some(Forms::WithClasses);
                }
                if v.eq_ignore_ascii_case("both") {
                    return Some(Forms::Both);
                }
            }
        }
        None
    }

    /// What [`install_pk`] writes for a key of `k`: the environment's
    /// choice, else [`default_for`](Self::default_for).
    pub fn for_install(k: u32) -> Forms {
        Forms::from_env().unwrap_or_else(|| Forms::default_for(k))
    }
}

/// What stays resident of an installed key: everything in [`Key`] but the
/// columns, which are in a [`Store`] under the ids here.
///
/// The four id vectors index as the [`Key`] vectors they stand for, so the
/// prover's `Src::Fixed(i)` / `Src::Perm(i)` keep their meaning: `i` is a
/// position in `fixed_lagrange` / `fixed_coeff` or `perm_lagrange` /
/// `perm_coeff`. The coefficient vectors are empty after a
/// [`Forms::LagrangeOnly`] install; `fixed_lagrange` has an entry per
/// column, `None` where the index holds no Lagrange form (nothing reads it,
/// [`lagrange_readers`](crate::lagrange_readers)).
///
/// The head is not persisted by this crate. A host that keeps the index
/// across proofs (keyed by the artefact's digest, [`index_digest`]) stores the
/// store's [`Store::layout`] and these ids beside it, and rebuilds the rest
/// with [`read_head`] from the first kilobytes of the key.
#[derive(Clone, Debug)]
pub struct KeyHead {
    /// Domain size, log2.
    pub k: u32,
    /// The lowered constraint system, after selector conversion.
    pub circuit: pnp_ir::Circuit<F>,
    /// The evaluation domain — ours.
    pub domain: Domain<F>,
    /// Commitments to the fixed columns, selectors last.
    pub fixed_commitments: Vec<G1Projective>,
    /// Commitments to the permutation polynomials.
    pub permutation_commitments: Vec<G1Projective>,
    /// The verifying key's representative in transcripts.
    pub transcript_repr: F,
    /// Fixed columns in Lagrange form, one entry per commitment: `None` for
    /// a column only gates read, whose coefficient form is in the index.
    pub fixed_lagrange: Vec<Option<ColId>>,
    /// Fixed columns in coefficient form; empty when Lagrange only.
    pub fixed_coeff: Vec<ColId>,
    /// Permutation polynomials in Lagrange form.
    pub perm_lagrange: Vec<ColId>,
    /// Permutation polynomials in coefficient form; empty when Lagrange only.
    pub perm_coeff: Vec<ColId>,
    /// The fixed columns' class forms, `[class][column]` — `c` vectors of one
    /// id per fixed column — for a [`Forms::WithClasses`] index; empty
    /// otherwise.
    pub fixed_class: Vec<Vec<ColId>>,
    /// The permutation polynomials' class forms, as `fixed_class`.
    pub perm_class: Vec<Vec<ColId>>,
}

impl KeyHead {
    /// Which forms the index holds.
    pub fn forms(&self) -> Forms {
        if !self.fixed_class.is_empty() || !self.perm_class.is_empty() {
            Forms::WithClasses
        } else if self.fixed_coeff.is_empty() && self.perm_coeff.is_empty()
            && !(self.fixed_lagrange.is_empty() && self.perm_lagrange.is_empty())
        {
            Forms::LagrangeOnly
        } else {
            Forms::Both
        }
    }

    /// `2^k`, the rows of every column.
    pub fn n(&self) -> usize {
        1usize << self.k
    }

    /// The Lagrange column of fixed column `i`, or the error a reader of an
    /// absent one gets (`InvalidData`, naming the column) — never another
    /// column.
    pub fn fixed_lagrange_col(&self, i: usize) -> io::Result<ColId> {
        self.fixed_lagrange.get(i).copied().flatten().ok_or_else(|| crate::index::absent_lagrange(i))
    }

    /// Every column id the head holds, in install order: per fixed column its
    /// Lagrange id (when it has one) then its coefficient id, then the same
    /// for each permutation column. What a host releases, or lists against
    /// [`Store::layout`].
    pub fn columns(&self) -> Vec<ColId> {
        let mut out = Vec::with_capacity(
            self.fixed_lagrange.len() + self.fixed_coeff.len() + self.perm_lagrange.len() + self.perm_coeff.len(),
        );
        let perm_lagrange: Vec<Option<ColId>> = self.perm_lagrange.iter().map(|&c| Some(c)).collect();
        for (lagrange, coeff) in [(&self.fixed_lagrange, &self.fixed_coeff), (&perm_lagrange, &self.perm_coeff)] {
            for (i, l) in lagrange.iter().enumerate() {
                out.extend(*l);
                if let Some(c) = coeff.get(i) {
                    out.push(*c);
                }
            }
        }
        // The class forms, class-major, after the pairs.
        for classes in [&self.fixed_class, &self.perm_class] {
            for ids in classes {
                out.extend(ids.iter().copied());
            }
        }
        out
    }

    /// Check the ids against the commitments and the store: one Lagrange
    /// entry per commitment, the coefficient columns all or none, every
    /// column `2^k` rows long and live. A fixed column's Lagrange entry may
    /// be absent only where the coefficient forms are there and nothing
    /// reads that column in Lagrange form ([`lagrange_readers`](crate::lagrange_readers)).
    /// What a host runs after reopening an index it kept, before trusting it.
    pub fn check(&self, store: &Store<F>) -> Result<(), Error> {
        let n = self.n();
        let shape = |lagrange: usize, coeff: &[ColId], count: usize| -> Result<(), Error> {
            if lagrange != count {
                return Err(Error::Format("key index: column count does not match commitment count"));
            }
            if !coeff.is_empty() && coeff.len() != count {
                return Err(Error::Format("key index: coefficient columns are neither all nor none"));
            }
            Ok(())
        };
        shape(self.fixed_lagrange.len(), &self.fixed_coeff, self.fixed_commitments.len())?;
        shape(self.perm_lagrange.len(), &self.perm_coeff, self.permutation_commitments.len())?;
        if self.fixed_lagrange.iter().any(Option::is_none) {
            if self.fixed_coeff.is_empty() {
                return Err(Error::Format("key index: a fixed column has neither its Lagrange nor its coefficient form"));
            }
            let readers = crate::lagrange_readers(&self.circuit);
            if readers.len() != self.fixed_lagrange.len() {
                return Err(Error::Format("key index: column count does not match the circuit's fixed columns"));
            }
            if self.fixed_lagrange.iter().zip(&readers).any(|(l, &read)| l.is_none() && read) {
                return Err(Error::Format("key index: a fixed column something reads in Lagrange form has no Lagrange column"));
            }
        }
        if (self.fixed_coeff.is_empty() != self.perm_coeff.is_empty())
            && !self.fixed_lagrange.is_empty() && !self.perm_lagrange.is_empty()
        {
            return Err(Error::Format("key index: coefficient columns are neither all nor none"));
        }
        // The class forms: none, or `c` vectors of one id per column on
        // both sets, over an index that holds the coefficient forms.
        let c = self.domain.extended_classes();
        for (classes, count) in [(&self.fixed_class, self.fixed_commitments.len()), (&self.perm_class, self.permutation_commitments.len())] {
            if !classes.is_empty() && (classes.len() != c || classes.iter().any(|ids| ids.len() != count)) {
                return Err(Error::Format("key index: class columns are neither all nor none"));
            }
        }
        if (self.fixed_class.is_empty() != self.perm_class.is_empty())
            && !self.fixed_lagrange.is_empty() && !self.perm_lagrange.is_empty()
        {
            return Err(Error::Format("key index: class columns are neither all nor none"));
        }
        if !self.fixed_class.is_empty() && self.fixed_coeff.is_empty() && !self.fixed_lagrange.is_empty() {
            return Err(Error::Format("key index: class columns without coefficient columns"));
        }
        // `Store::len` panics on a released id; the layout is the same fact
        // as a question.
        let layout = store.layout();
        for c in self.columns() {
            match layout.iter().find(|l| l.id == c) {
                Some(l) if l.len == n => {}
                Some(_) => return Err(Error::Format("key index: column is not 2^k rows")),
                None => return Err(Error::Format("key index: column is not in the store")),
            }
        }
        Ok(())
    }

    /// Put a resident key's columns into `store` and keep the rest: the
    /// small-`k` path, where the key was read or generated in memory and the
    /// paged prover wants ids. A key with both forms goes in as an install
    /// with [`Forms::Both`] lands — no Lagrange column for a fixed column
    /// nothing reads in Lagrange form — so every paged proof from a resident
    /// key proves through such a head. A key whose coefficient forms were
    /// taken ([`Key::take_coeffs`]) installs as [`Forms::LagrangeOnly`],
    /// every Lagrange column; one whose Lagrange forms were taken
    /// ([`Key::take_lagrange`]) is refused, since the Lagrange half is the
    /// one nothing else can rebuild.
    pub fn from_key(key: &Key, store: &Store<F>) -> Result<KeyHead, Error> {
        let n = 1usize << key.k;
        if key.fixed_values.len() != key.fixed_commitments.len()
            || key.permutations.len() != key.permutation_commitments.len()
        {
            return Err(Error::Format("key without its Lagrange columns"));
        }
        let with_coeff = !(key.fixed_polys.is_empty() && key.permutation_polys.is_empty())
            || (key.fixed_values.is_empty() && key.permutations.is_empty());
        if with_coeff
            && (key.fixed_polys.len() != key.fixed_values.len()
                || key.permutation_polys.len() != key.permutations.len())
        {
            return Err(Error::Format("key with some but not all coefficient columns"));
        }
        // With the coefficient forms, a fixed column only gates read keeps
        // no Lagrange column; without them every Lagrange column stays.
        let readers = crate::lagrange_readers(&key.circuit);
        if with_coeff && readers.len() != key.fixed_values.len() {
            return Err(Error::Format("key: fixed column count does not match the circuit's"));
        }
        let mut created = Vec::new();
        let mut put = |lagrange: &[Vec<F>], coeff: &[Vec<F>], keep: &dyn Fn(usize) -> bool| -> io::Result<(Vec<Option<ColId>>, Vec<ColId>)> {
            let mut l_ids = Vec::with_capacity(lagrange.len());
            let mut c_ids = Vec::with_capacity(coeff.len());
            for (i, col) in lagrange.iter().enumerate() {
                if col.len() != n {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "key column is not 2^k rows"));
                }
                if keep(i) {
                    let l = store.create_from(col)?;
                    created.push(l);
                    l_ids.push(Some(l));
                } else {
                    l_ids.push(None);
                }
                if with_coeff {
                    if coeff[i].len() != n {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "key column is not 2^k rows"));
                    }
                    let c = store.create_from(&coeff[i])?;
                    created.push(c);
                    c_ids.push(c);
                }
            }
            Ok((l_ids, c_ids))
        };
        let result = (|| -> io::Result<KeyHead> {
            let (fixed_lagrange, fixed_coeff) = put(&key.fixed_values, &key.fixed_polys, &|i| !with_coeff || readers[i])?;
            let (perm_lagrange, perm_coeff) = put(&key.permutations, &key.permutation_polys, &|_| true)?;
            let perm_lagrange = perm_lagrange.into_iter().flatten().collect();
            Ok(KeyHead {
                k: key.k,
                circuit: key.circuit.clone(),
                domain: key.domain.clone(),
                fixed_commitments: key.fixed_commitments.clone(),
                permutation_commitments: key.permutation_commitments.clone(),
                transcript_repr: key.transcript_repr,
                fixed_lagrange,
                fixed_coeff,
                perm_lagrange,
                perm_coeff,
                fixed_class: Vec::new(),
                perm_class: Vec::new(),
            })
        })();
        match result {
            Ok(head) => Ok(head),
            Err(e) => {
                for c in created {
                    store.release(c);
                }
                Err(e.into())
            }
        }
    }

    /// The resident key back: every column read whole out of `store`. Tests
    /// and small-`k` paths only — this is the allocation the index exists to
    /// avoid. After a [`Forms::LagrangeOnly`] install the coefficient forms are
    /// derived here, as `read_pk` derives them; a fixed column the index
    /// holds no Lagrange form of gets it from its coefficient form by one
    /// forward transform — exact arithmetic, so the column `read_pk` read.
    pub fn to_key(&self, store: &Store<F>) -> Result<Key, Error> {
        self.check(store)?;
        let read = |ids: &[ColId]| -> io::Result<Vec<Vec<F>>> { ids.iter().map(|&c| store.to_vec(c)).collect() };
        let permutations = read(&self.perm_lagrange)?;
        let (fixed_values, fixed_polys, permutation_polys) = match self.forms() {
            Forms::Both | Forms::WithClasses => {
                let fixed_polys = read(&self.fixed_coeff)?;
                let fixed_values = self
                    .fixed_lagrange
                    .iter()
                    .zip(&fixed_polys)
                    .map(|(l, coeff)| match l {
                        Some(c) => store.to_vec(*c),
                        None => Ok(self.domain.coeff_to_lagrange(coeff.clone())),
                    })
                    .collect::<io::Result<Vec<_>>>()?;
                (fixed_values, fixed_polys, read(&self.perm_coeff)?)
            }
            Forms::LagrangeOnly => {
                let fixed_values =
                    (0..self.fixed_lagrange.len()).map(|i| store.to_vec(self.fixed_lagrange_col(i)?)).collect::<io::Result<Vec<_>>>()?;
                let fixed_polys = coeff_forms(&self.domain, &fixed_values);
                (fixed_values, fixed_polys, coeff_forms(&self.domain, &permutations))
            }
        };
        Ok(Key {
            k: self.k,
            circuit: self.circuit.clone(),
            domain: self.domain.clone(),
            fixed_values,
            permutations,
            fixed_commitments: self.fixed_commitments.clone(),
            permutation_commitments: self.permutation_commitments.clone(),
            transcript_repr: self.transcript_repr,
            fixed_polys,
            permutation_polys,
        })
    }
}

/// The head of a proving key's bytes — the verifying key, as `read_pk` reads
/// it up to the first column: version, `k`, the commitments, and from those
/// the domain, the lowered circuit and the transcript representative.
/// The column ids come back empty. `r` is left at the first byte of the
/// fixed columns.
///
/// This is what a host runs to rebuild a [`KeyHead`] over an index it kept
/// from an earlier [`install_pk`]: the first kilobytes of the artefact, then
/// the ids it saved, then [`KeyHead::check`].
pub fn read_head<R: Read, C: PlonkCircuit<F>>(r: &mut R, format: SerdeFormat, params: C::Params) -> Result<KeyHead, Error> {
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
    Ok(KeyHead {
        k,
        circuit: lower::lower(&cs)?,
        domain,
        fixed_commitments,
        permutation_commitments,
        transcript_repr,
        fixed_lagrange: Vec::new(),
        fixed_coeff: Vec::new(),
        perm_lagrange: Vec::new(),
        perm_coeff: Vec::new(),
        fixed_class: Vec::new(),
        perm_class: Vec::new(),
    })
}

/// The lowered circuit a key of `C` with `params` has — what [`read_head`]
/// lowers, selectors converted to fixed columns — from the parameters
/// alone, no key bytes: what a model that sizes an index per architecture
/// asks [`lagrange_readers`](crate::lagrange_readers) of.
pub fn key_circuit<C: PlonkCircuit<F>>(params: C::Params) -> Result<pnp_ir::Circuit<F>, Error> {
    let (cs, _) = lower::configure_with_params::<F, C>(params);
    let fake = vec![vec![]; cs.num_selectors()];
    let (cs, _) = cs.directly_convert_selectors_to_fixed(fake);
    Ok(lower::lower(&cs)?)
}

/// Read a proving key written by `ProvingKey::write` into `store`, both
/// forms, holding at most two blocks of one column at a time.
///
/// The same bytes as [`read_pk`], walked in the same order — the checks are
/// the same and fail on the same input — but each Lagrange column goes into
/// a store column `block` rows at a time as it is read, copied into a second
/// column alongside, and that second column is transformed in place by
/// `Domain::lagrange_to_coeff_col` (`fft_blocked` with `omega_inv`, then
/// `1/n` per row): the same field elements `Domain::lagrange_to_coeff`
/// computes, bit for bit at every block size, which `tests/install.rs` holds
/// it to on the three deployed keys.
///
/// `block` is rows; it is rounded down to a power of two and clamped to
/// `2^k` (a `Budget::block_rows` is already both). Resident: about
/// `80·block` bytes — two blocks of scratch and the transform's half-block
/// of twiddles (its block of swap pairs is gone before those are built) —
/// plus the store's 1 MiB staging and the head; none of it a function of
/// `k`. `tests/install.rs` measures it: 0.33 MiB at 2^10 rows on every
/// deployed key, 3.67 MiB at `block = n` on zswap/spend (k=15), against
/// 94.8 MiB for `read_pk`.
///
/// On success the store is flushed. On an error the columns written so far
/// are released; the store is as it was.
///
/// Writes the forms of [`Forms::for_install`] for the key's `k` — the
/// class forms up to [`CLASS_FORMS_MAX_K`], both above, or what
/// `PNP_KEY_INDEX_FORMS` says; a host with a choice of its own calls
/// [`install_pk_as`], one that decides by `k` [`install_pk_with`].
pub fn install_pk<R: Read, C: PlonkCircuit<F>>(
    r: &mut R,
    format: SerdeFormat,
    params: C::Params,
    store: &Store<F>,
    block: usize,
) -> Result<KeyHead, Error> {
    install_pk_with::<R, C>(r, format, params, store, block, Forms::for_install)
}

/// [`install_pk`] with a choice of forms: [`Forms::LagrangeOnly`] skips the
/// coefficient columns and the transforms, for a host short of disk;
/// [`Forms::WithClasses`] adds the class forms of every key column.
pub fn install_pk_as<R: Read, C: PlonkCircuit<F>>(
    r: &mut R,
    format: SerdeFormat,
    params: C::Params,
    store: &Store<F>,
    block: usize,
    forms: Forms,
) -> Result<KeyHead, Error> {
    install_pk_with::<R, C>(r, format, params, store, block, |_| forms)
}

/// [`install_pk`] with the forms chosen from the key's `k` once the head is
/// read — what a host does that keeps an override but otherwise follows
/// [`Forms::default_for`].
pub fn install_pk_with<R: Read, C: PlonkCircuit<F>>(
    r: &mut R,
    format: SerdeFormat,
    params: C::Params,
    store: &Store<F>,
    block: usize,
    choose: impl FnOnce(u32) -> Forms,
) -> Result<KeyHead, Error> {
    let mut head = read_head::<R, C>(r, format, params)?;
    let forms = choose(head.k);
    let log_block = log_block_for(block, head.k);
    let block = 1usize << log_block;
    // One allocation for the whole install: the read staging is the first
    // half, the transform's scratch is both.
    let mut scratch = vec![F::ZERO; 2 * block];
    let mut created: Vec<ColId> = Vec::new();
    let classes = if forms == Forms::WithClasses { head.domain.extended_classes() } else { 0 };
    head.fixed_class = vec![Vec::new(); classes];
    head.perm_class = vec![Vec::new(); classes];
    // Which fixed columns keep their Lagrange form: every one on a
    // Lagrange-only index (the gates read it there), else the ones
    // something reads in that form. The permutation polynomials keep all.
    let readers = crate::lagrange_readers(&head.circuit);
    if readers.len() != head.fixed_commitments.len() {
        return Err(Error::Format("key: fixed commitment count does not match the circuit's fixed columns"));
    }
    let keep_fixed: Vec<bool> = readers.iter().map(|&read| read || forms == Forms::LagrangeOnly).collect();
    let keep_perm = vec![true; head.permutation_commitments.len()];
    let mut fixed_lagrange = Vec::with_capacity(keep_fixed.len());
    let mut perm_lagrange = Vec::with_capacity(keep_perm.len());
    let result = (|| -> Result<(), Error> {
        for (keep, lagrange, coeff, class) in [
            (&keep_fixed, &mut fixed_lagrange, &mut head.fixed_coeff, &mut head.fixed_class),
            (&keep_perm, &mut perm_lagrange, &mut head.perm_coeff, &mut head.perm_class),
        ] {
            // As `read_polys`: the column count, then per column its row
            // count and its rows.
            let mut len = [0u8; 4];
            r.read_exact(&mut len)?;
            if u32::from_be_bytes(len) as usize != keep.len() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "wrong polynomial column count").into());
            }
            for &keep_lagrange in keep {
                let (l, c, cls) = install_column(r, format, &head.domain, store, log_block, &mut scratch, forms, keep_lagrange, &mut created)?;
                lagrange.push(l);
                if let Some(c) = c {
                    coeff.push(c);
                }
                for (s, id) in cls.into_iter().enumerate() {
                    class[s].push(id);
                }
            }
        }
        Ok(())
    })();
    head.fixed_lagrange = fixed_lagrange;
    head.perm_lagrange = perm_lagrange.into_iter().flatten().collect();
    match result {
        Ok(()) => {
            debug_assert_eq!(created.len(), head.columns().len());
            // The index is meant to outlive the process: the bytes are on
            // the device before the head — and the layout a host records
            // next to it — says they are.
            store.flush()?;
            Ok(head)
        }
        Err(e) => {
            for c in created {
                store.release(c);
            }
            Err(e)
        }
    }
}

/// The bytes an index installed by [`install_pk_with`] from this key may
/// reserve on its store, read from the key's head alone (nothing installed,
/// nothing written): per fixed column its Lagrange form where something
/// reads it (every one on a Lagrange-only index), its coefficient form and
/// its class forms; per permutation column all three; each a column of
/// `2^k` rows on [`pnp_store::COLUMN_ALIGN`] boundaries — the store's
/// `bytes()` after the install — and, where the install transforms (every
/// form but Lagrange-only), one column more: the blocked transform's working
/// column at an install block under `2^k`, released after it but still
/// reserved on the blob, so `reserved()` is that much over `bytes()` at the
/// small blocks a small memory budget gives. A host makes room for it before an
/// install the storage might refuse.
pub fn index_bytes_with<R: Read, C: PlonkCircuit<F>>(
    r: &mut R,
    format: SerdeFormat,
    params: C::Params,
    choose: impl FnOnce(u32) -> Forms,
) -> Result<u64, Error> {
    let head = read_head::<R, C>(r, format, params)?;
    Ok(index_bytes_of(&head, choose(head.k)))
}

/// [`index_bytes_with`] for a head already read.
pub fn index_bytes_of(head: &KeyHead, forms: Forms) -> u64 {
    let n = 1u64 << head.k;
    let align = pnp_store::COLUMN_ALIGN;
    let column = (n * std::mem::size_of::<F>() as u64).div_ceil(align) * align;
    let classes = if forms == Forms::WithClasses { head.domain.extended_classes() as u64 } else { 0 };
    let derived = if forms == Forms::LagrangeOnly { 0 } else { 1 + classes };
    let readers = crate::lagrange_readers(&head.circuit);
    let fixed: u64 = readers.iter().map(|&read| u64::from(read || forms == Forms::LagrangeOnly) + derived).sum();
    let perm = head.permutation_commitments.len() as u64 * (1 + derived);
    let working = u64::from(forms != Forms::LagrangeOnly);
    (fixed + perm + working) * column
}

/// `log2` of the block `install_pk` actually uses: `block` rounded down to a
/// power of two, clamped to `[1, 2^k]`.
fn log_block_for(block: usize, k: u32) -> u32 {
    let log = if block == 0 { 0 } else { usize::BITS - 1 - block.leading_zeros() };
    log.min(k)
}

/// One column of the key: its row count, then `2^k` rows into a fresh
/// Lagrange column block by block — and, for [`Forms::Both`], the same rows
/// into a second column that is then transformed in place. With
/// `keep_lagrange` false (a fixed column nothing reads in Lagrange form, on
/// an index with the coefficient forms) the rows go into the second column
/// only: the transform never read the first.
#[allow(clippy::too_many_arguments)]
// Spelled out where it is used; an alias would only rename it.
#[allow(clippy::type_complexity)]
fn install_column<R: Read>(
    r: &mut R,
    format: SerdeFormat,
    domain: &Domain<F>,
    store: &Store<F>,
    log_block: u32,
    scratch: &mut [F],
    forms: Forms,
    keep_lagrange: bool,
    created: &mut Vec<ColId>,
) -> Result<(Option<ColId>, Option<ColId>, Vec<ColId>), Error> {
    let n = domain.n();
    let block = 1usize << log_block;
    let mut plen = [0u8; 4];
    r.read_exact(&mut plen)?;
    if u32::from_be_bytes(plen) as usize != n {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "wrong polynomial row count").into());
    }
    debug_assert!(keep_lagrange || forms != Forms::LagrangeOnly, "a Lagrange-only index keeps every Lagrange column");
    let lagrange = if keep_lagrange {
        let l = store.create(n)?;
        created.push(l);
        Some(l)
    } else {
        None
    };
    let coeff = match forms {
        Forms::Both | Forms::WithClasses => {
            let c = store.create(n)?;
            created.push(c);
            Some(c)
        }
        Forms::LagrangeOnly => None,
    };
    let buf = &mut scratch[..block];
    let mut start = 0;
    while start < n {
        let take = block.min(n - start);
        for x in &mut buf[..take] {
            *x = match format {
                SerdeFormat::RawBytesUnchecked => F::read_raw_unchecked(r),
                _ => F::read_raw(r)?,
            };
        }
        if let Some(l) = lagrange {
            store.write(l, start, &buf[..take])?;
        }
        if let Some(c) = coeff {
            store.write(c, start, &buf[..take])?;
        }
        start += take;
    }
    if let Some(c) = coeff {
        // The blocked transform: the same bytes as `Domain::lagrange_to_coeff`,
        // two blocks resident, no twiddle cache.
        domain.lagrange_to_coeff_col(store, c, log_block, scratch)?;
    }
    // The class forms: the coefficient column through the class transform
    // the paged numerator would run per proof, once per class, into its own
    // column — the same call, so the same bytes.
    let mut classes = Vec::new();
    if forms == Forms::WithClasses {
        let c = coeff.expect("class forms need the coefficient form");
        for s in 0..domain.extended_classes() {
            let cc = store.create(n)?;
            created.push(cc);
            domain.coeff_to_class_col_across((store, c), s, (store, cc), log_block, scratch)?;
            classes.push(cc);
        }
    }
    Ok((lagrange, coeff, classes))
}

/// The digest a key index is keyed by: BLAKE2b-256, personalised, over this
/// line's tag and then every byte of `r` — the `.prover` artefact as
/// published, or whatever bytes the host holds the key as. Streams in 64 KiB;
/// nothing resident.
///
/// Two artefacts with one digest install to one index on one line; a host
/// keeps `digest → (Store::layout, the head's ids)` and reopens rather than
/// reinstalls. The policy — where, for how long, whether at all — is the
/// host's. The digest does not cover the build: the store's encoding is the
/// curve's raw form and not a wire format, so a host that ships a new
/// build should mix its own version into the key it uses, or reinstall.
pub fn index_digest<R: Read>(r: &mut R) -> io::Result<[u8; 32]> {
    let mut h = blake2b_simd::Params::new().hash_length(32).personal(b"pnp-key-index").to_state();
    h.update(dep::SRS_CACHE_LINE);
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let got = r.read(&mut buf)?;
        if got == 0 {
            break;
        }
        h.update(&buf[..got]);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(h.finalize().as_bytes());
    Ok(out)
}
