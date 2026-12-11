//! What a key index holds, line-independent: which fixed columns anything
//! reads in Lagrange form, and how a host writes a head whose Lagrange ids
//! may name no column.
//!
//! A key index ([`v1::install_pk`](crate::v1::install_pk) and the 0.8
//! line's) stores each fixed column in the form the gates read — the
//! coefficient form, and the class forms beside it under
//! `Forms::WithClasses` — and its Lagrange form only where something reads
//! that form: a lookup's inputs or tables, a trash argument's selector or
//! constraints, or the permutation argument (the product reads its
//! columns' values). A column only gates name is read through the gates'
//! form alone, so its Lagrange column would be read by nothing; the install
//! does not create it. The permutation polynomials all keep their Lagrange
//! form (the permutation product reads every one), and a Lagrange-only
//! index keeps every Lagrange column (there the gates read them too).

use std::collections::BTreeSet;

use pnp_ir::{Circuit, Expr, Kind};
use pnp_store::ColId;

/// The first eight bytes of every key index head a host keeps beside the
/// index (`pnp-ffi`, `pnp-artefacts`, `pnp-tx`, the browser's index header).
///
/// The last byte is the format. `\x01` heads named a Lagrange column for
/// every fixed column; `\x02` heads may name none ([`ABSENT`]) for a column
/// without a Lagrange reader. A head of another format is "not installed":
/// every host then reinstalls over the same file, as on any digest
/// mismatch, so an index written before the change is never read by this
/// code and an index written by it is never read by an older one.
pub const KEY_INDEX_MAGIC: &[u8; 8] = b"PNPKIDX\x02";

/// A head's raw id for a Lagrange column the index does not hold. A store
/// numbers its columns from zero and never reaches it.
pub const ABSENT: u32 = u32::MAX;

/// For every fixed column of `cs` (selectors converted, in column order):
/// whether anything reads it in Lagrange form — a lookup's inputs or
/// tables, a trash argument's selector or constraints, or the permutation
/// argument. `false` is a column only gates name (or nothing at all): an
/// index with the coefficient form need not hold its Lagrange form.
///
/// A virtual selector in one of those expressions names no fixed column a
/// lowered key circuit has (they were converted to fixed columns before
/// lowering); if one is ever met, every column counts as read.
pub fn lagrange_readers<F>(cs: &Circuit<F>) -> Vec<bool> {
    fn fixed_in<F>(e: &Expr<F>, out: &mut BTreeSet<usize>, selector: &mut bool) {
        match e {
            Expr::Fixed { column, .. } => {
                out.insert(*column);
            }
            Expr::Selector { .. } => *selector = true,
            Expr::Negated(x) | Expr::Scaled(x, _) => fixed_in(x, out, selector),
            Expr::Sum(x, y) | Expr::Product(x, y) => {
                fixed_in(x, out, selector);
                fixed_in(y, out, selector);
            }
            Expr::Constant(_)
            | Expr::Advice { .. }
            | Expr::Instance { .. }
            | Expr::Challenge { .. } => {}
        }
    }
    let mut read = BTreeSet::new();
    let mut selector = false;
    for l in &cs.lookups {
        for e in l.inputs.iter().chain(&l.tables) {
            fixed_in(e, &mut read, &mut selector);
        }
    }
    for t in &cs.trashcans {
        fixed_in(&t.selector, &mut read, &mut selector);
        for e in &t.constraints {
            fixed_in(e, &mut read, &mut selector);
        }
    }
    read.extend(
        cs.permutation_columns
            .iter()
            .filter(|c| matches!(c.kind, Kind::Fixed))
            .map(|c| c.index),
    );
    (0..cs.num_fixed)
        .map(|i| selector || read.contains(&i))
        .collect()
}

/// The raw ids of a head's Lagrange vector, [`ABSENT`] where the index
/// holds no column: what a host writes.
pub fn raw_lagrange_ids(ids: &[Option<ColId>]) -> Vec<u32> {
    ids.iter().map(|c| c.map_or(ABSENT, |c| c.raw())).collect()
}

/// The inverse of [`raw_lagrange_ids`]: what a host reads back. Whether
/// each id names a live column, and whether an absent one may be absent,
/// is `KeyHead::check`'s question.
pub fn lagrange_ids_from_raw(raws: &[u32]) -> Vec<Option<ColId>> {
    raws.iter()
        .map(|&r| (r != ABSENT).then(|| ColId::from_raw(r)))
        .collect()
}

/// The error a reader meets when it asks for the Lagrange form of fixed
/// column `i` and the index does not hold it.
pub fn absent_lagrange(i: usize) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!(
            "key index: fixed column {i} has no Lagrange form installed (only the gates read it)"
        ),
    )
}
