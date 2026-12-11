// Copyright 2025-2026 The Party Night Prover authors
// SPDX-License-Identifier: Apache-2.0
//
// Derived from midnight-proofs 0.7.2 and 0.8.2 (MIT OR Apache-2.0, used here under
// the Apache-2.0 terms): the expression tree, its evaluation and degree rule follow
// plonk::Expression, and the circuit's fields follow the accessors of
// ConstraintSystem (plonk/circuit.rs). Modified: plain data generic over the field,
// with no dependency on any midnight crate. See NOTICE.

//! The prover's own constraint-system IR: plain data, generic over the field and
//! independent of any Midnight crate, that `pnp-lower` fills from
//! `midnight-proofs`' public getters.
//!
//! `midnight-proofs` keeps every field of `ConstraintSystem` and `ProvingKey`
//! `pub(crate)`, but exposes the whole constraint system through getters
//! (`gates()`, `lookups()`, `permutation()`, the query lists, the counts). This
//! crate is what those getters are lowered *into*: plain data, generic over the
//! field, with no dependency on any `midnight-*` crate at all.
//!
//! That last property is the point. The 0.7 and 0.8 prover lines are two
//! unrelated crates to the type system, so anything written against their
//! types has to exist twice. Anything written against this IR exists once.
//! `pnp-lower` is the thin, per-line adapter that fills it in; everything
//! downstream — keygen, quotient, lookups, permutation, opening — reads it.
//!
//! Semantics follow `midnight_proofs::plonk::Expression` exactly, including
//! the degree rule, and `pnp-lower`'s tests hold the two to the same random
//! assignment.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

use ff::PrimeField;

/// A relative row offset, as in `midnight_proofs::poly::Rotation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Rotation(pub i32);

/// Which kind of column, as in `plonk::Any`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// An advice (witness) column, with its phase.
    Advice {
        /// The phase the column is assigned in.
        phase: u8,
    },
    /// A fixed column.
    Fixed,
    /// An instance (public input) column.
    Instance,
}

/// A column reference: kind plus index within that kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Column {
    /// Kind of column.
    pub kind: Kind,
    /// Index among columns of that kind.
    pub index: usize,
}

/// A polynomial expression over the columns, mirroring `plonk::Expression`.
///
/// Every query carries its `query` index — the position in the matching
/// `*_queries` list of [`Circuit`] — because that is what a prover indexes its
/// evaluation tables by. A lowered expression with no index is an error at
/// lowering time, never a `None` here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr<F> {
    /// A constant.
    Constant(F),
    /// A virtual selector, by index. Present until selectors are converted
    /// to fixed columns at keygen.
    Selector {
        /// Selector index.
        index: usize,
        /// Whether it is a simple selector (only ever multiplied in).
        simple: bool,
    },
    /// A fixed column at a rotation.
    Fixed {
        /// Position in `fixed_queries`.
        query: usize,
        /// Column index.
        column: usize,
        /// Rotation.
        rotation: Rotation,
    },
    /// An advice column at a rotation.
    Advice {
        /// Position in `advice_queries`.
        query: usize,
        /// Column index.
        column: usize,
        /// Rotation.
        rotation: Rotation,
        /// Phase of the column.
        phase: u8,
    },
    /// An instance column at a rotation.
    Instance {
        /// Position in `instance_queries`.
        query: usize,
        /// Column index.
        column: usize,
        /// Rotation.
        rotation: Rotation,
    },
    /// A verifier challenge, by index.
    Challenge {
        /// Challenge index.
        index: usize,
        /// Phase after which it is usable.
        phase: u8,
    },
    /// Negation.
    Negated(Box<Expr<F>>),
    /// Sum.
    Sum(Box<Expr<F>>, Box<Expr<F>>),
    /// Product.
    Product(Box<Expr<F>>, Box<Expr<F>>),
    /// Scaled by a constant.
    Scaled(Box<Expr<F>>, F),
}

/// Values to evaluate an [`Expr`] against.
pub trait Assignment<F> {
    /// Value of selector `index`.
    fn selector(&self, index: usize) -> F;
    /// Value of fixed `column` at `rotation`.
    fn fixed(&self, column: usize, rotation: Rotation) -> F;
    /// Value of advice `column` at `rotation`.
    fn advice(&self, column: usize, rotation: Rotation) -> F;
    /// Value of instance `column` at `rotation`.
    fn instance(&self, column: usize, rotation: Rotation) -> F;
    /// Value of challenge `index`.
    fn challenge(&self, index: usize) -> F;
}

impl<F: PrimeField> Expr<F> {
    /// Evaluate against an assignment.
    pub fn evaluate<A: Assignment<F>>(&self, a: &A) -> F {
        match self {
            Expr::Constant(c) => *c,
            Expr::Selector { index, .. } => a.selector(*index),
            Expr::Fixed {
                column, rotation, ..
            } => a.fixed(*column, *rotation),
            Expr::Advice {
                column, rotation, ..
            } => a.advice(*column, *rotation),
            Expr::Instance {
                column, rotation, ..
            } => a.instance(*column, *rotation),
            Expr::Challenge { index, .. } => a.challenge(*index),
            Expr::Negated(x) => -x.evaluate(a),
            Expr::Sum(x, y) => x.evaluate(a) + y.evaluate(a),
            Expr::Product(x, y) => x.evaluate(a) * y.evaluate(a),
            Expr::Scaled(x, k) => x.evaluate(a) * k,
        }
    }

    /// Degree, by the same rule as `Expression::degree`: columns and selectors
    /// are degree 1, constants and challenges 0.
    pub fn degree(&self) -> usize {
        match self {
            Expr::Constant(_) | Expr::Challenge { .. } => 0,
            Expr::Selector { .. }
            | Expr::Fixed { .. }
            | Expr::Advice { .. }
            | Expr::Instance { .. } => 1,
            Expr::Negated(x) | Expr::Scaled(x, _) => x.degree(),
            Expr::Sum(x, y) => x.degree().max(y.degree()),
            Expr::Product(x, y) => x.degree() + y.degree(),
        }
    }
}

/// One gate: named polynomials that must vanish on every row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gate<F> {
    /// Gate name.
    pub name: String,
    /// One name per polynomial.
    pub constraint_names: Vec<String>,
    /// The polynomials.
    pub polys: Vec<Expr<F>>,
}

/// One lookup argument: each input tuple must appear among the table tuples.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lookup<F> {
    /// Argument name.
    pub name: String,
    /// Input expressions.
    pub inputs: Vec<Expr<F>>,
    /// Table expressions.
    pub tables: Vec<Expr<F>>,
}

/// One trash argument: when `selector` is on, every constraint is zero,
/// enforced additively through a trash column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trash<F> {
    /// Argument name.
    pub name: String,
    /// The selector expression.
    pub selector: Expr<F>,
    /// The constrained expressions.
    pub constraints: Vec<Expr<F>>,
}

/// A lowered constraint system.
///
/// The three `*_queries` lists are what an `Expr`'s `query` field indexes.
/// `degree`, `blinding_factors` and `minimum_rows` are copied from upstream's
/// own accounting rather than recomputed; a prover that disagreed with the
/// verifying key on any of them would produce nothing useful, so they are
/// data here and pinned against upstream by `pnp-lower`'s tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Circuit<F> {
    /// Number of fixed columns.
    pub num_fixed: usize,
    /// Number of advice columns.
    pub num_advice: usize,
    /// Number of instance columns.
    pub num_instance: usize,
    /// Number of virtual selectors (before conversion to fixed).
    pub num_selectors: usize,
    /// Number of challenges.
    pub num_challenges: usize,
    /// Phase of each advice column.
    pub advice_phase: Vec<u8>,
    /// Phase of each challenge.
    pub challenge_phase: Vec<u8>,
    /// Gates.
    pub gates: Vec<Gate<F>>,
    /// Advice queries: (column, rotation), indexed by `Expr::Advice::query`.
    pub advice_queries: Vec<(usize, Rotation)>,
    /// Instance queries.
    pub instance_queries: Vec<(usize, Rotation)>,
    /// Fixed queries.
    pub fixed_queries: Vec<(usize, Rotation)>,
    /// Columns in the permutation argument, in order.
    pub permutation_columns: Vec<Column>,
    /// Lookup arguments.
    pub lookups: Vec<Lookup<F>>,
    /// Trash arguments.
    pub trashcans: Vec<Trash<F>>,
    /// Fixed columns usable for constants.
    pub constants: Vec<usize>,
    /// Advice columns left unblinded. `midnight-proofs` exposes no getter for
    /// this list and it is absent from `pinned()`; no published circuit uses
    /// `unblinded_advice_column`, so lowering records it empty and
    /// `pnp-lower` asserts that assumption.
    pub unblinded_advice: Vec<usize>,
    /// Maximum constraint degree, per upstream's `degree()`.
    pub degree: usize,
    /// Blinding factors per column, per upstream's `blinding_factors()`.
    pub blinding_factors: usize,
    /// Minimum rows, per upstream's `minimum_rows()`.
    pub minimum_rows: usize,
}

impl<F> Circuit<F> {
    /// Every expression in the system, with a label, in a fixed order:
    /// gates, then lookups (inputs then tables), then trashcans (selector then
    /// constraints).
    pub fn expressions(&self) -> Vec<(String, &Expr<F>)> {
        let mut out = Vec::new();
        for g in &self.gates {
            for (i, p) in g.polys.iter().enumerate() {
                out.push((
                    format!("gate `{}` / `{}`", g.name, g.constraint_names[i]),
                    p,
                ));
            }
        }
        for l in &self.lookups {
            for (i, e) in l.inputs.iter().enumerate() {
                out.push((format!("lookup `{}` input {i}", l.name), e));
            }
            for (i, e) in l.tables.iter().enumerate() {
                out.push((format!("lookup `{}` table {i}", l.name), e));
            }
        }
        for t in &self.trashcans {
            out.push((format!("trash `{}` selector", t.name), &t.selector));
            for (i, e) in t.constraints.iter().enumerate() {
                out.push((format!("trash `{}` constraint {i}", t.name), e));
            }
        }
        out
    }
}
