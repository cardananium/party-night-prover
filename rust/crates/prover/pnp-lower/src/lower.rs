// Included into `v1` and `v2`; `self::dep::proofs` is that line's crate.

use std::{cell::RefCell, collections::HashMap};

use ff::PrimeField;
use pnp_ir::{Assignment, Circuit, Column, Expr, Gate, Kind, Lookup, Rotation, Trash};

use self::dep::proofs::plonk::{Any, Circuit as PlonkCircuit, ConstraintSystem, Expression};

use crate::Error;

/// Configure a fresh constraint system exactly as `keygen_vk` does.
///
/// `circuit-params` is ON in this workspace — `midnight-zk-stdlib` enables it
/// on both lines — so keygen calls `configure_with_params(cs, circuit.params())`,
/// never bare `configure`. For a `MidnightCircuit<R>` the params are
/// `R::used_chips()`, and the two differ: bare `configure` builds the default
/// `ZkStdLibArch`, which is not the circuit the verifying key was derived
/// from. Lowering the wrong one would agree with upstream on itself and still
/// be the wrong circuit, so the bare form is deliberately not offered.
pub fn configure_with_params<F: PrimeField, C: PlonkCircuit<F>>(
    params: C::Params,
) -> (ConstraintSystem<F>, C::Config) {
    let mut cs = ConstraintSystem::default();
    let config = C::configure_with_params(&mut cs, params);
    (cs, config)
}

fn rot(r: self::dep::proofs::poly::Rotation) -> Rotation {
    Rotation(r.0)
}

fn expr<F: PrimeField>(e: &Expression<F>) -> Result<Expr<F>, Error> {
    Ok(match e {
        Expression::Constant(c) => Expr::Constant(*c),
        Expression::Selector(s) => Expr::Selector { index: s.index(), simple: s.is_simple() },
        Expression::Fixed(q) => Expr::Fixed {
            query: q.index().ok_or(Error::UnindexedQuery("fixed"))?,
            column: q.column_index(),
            rotation: rot(q.rotation()),
        },
        Expression::Advice(q) => Expr::Advice {
            query: q.index.ok_or(Error::UnindexedQuery("advice"))?,
            column: q.column_index(),
            rotation: rot(q.rotation()),
            phase: q.phase(),
        },
        Expression::Instance(q) => Expr::Instance {
            query: q.index.ok_or(Error::UnindexedQuery("instance"))?,
            column: q.column_index(),
            rotation: rot(q.rotation()),
        },
        Expression::Challenge(c) => Expr::Challenge { index: c.index(), phase: c.phase() },
        Expression::Negated(x) => Expr::Negated(Box::new(expr(x)?)),
        Expression::Sum(x, y) => Expr::Sum(Box::new(expr(x)?), Box::new(expr(y)?)),
        Expression::Product(x, y) => Expr::Product(Box::new(expr(x)?), Box::new(expr(y)?)),
        Expression::Scaled(x, k) => Expr::Scaled(Box::new(expr(x)?), *k),
    })
}

fn exprs<F: PrimeField>(es: &[Expression<F>]) -> Result<Vec<Expr<F>>, Error> {
    es.iter().map(expr).collect()
}

/// Lower a configured constraint system.
pub fn lower<F: PrimeField>(cs: &ConstraintSystem<F>) -> Result<Circuit<F>, Error> {
    let gates = cs
        .gates()
        .iter()
        .map(|g| {
            Ok(Gate {
                name: g.name().to_string(),
                constraint_names: (0..g.polynomials().len())
                    .map(|i| g.constraint_name(i).to_string())
                    .collect(),
                polys: exprs(g.polynomials())?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let lookups = cs
        .lookups()
        .iter()
        .map(|l| {
            Ok(Lookup {
                name: l.name().to_string(),
                inputs: exprs(l.input_expressions())?,
                tables: exprs(l.table_expressions())?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let trashcans = cs
        .trashcans()
        .iter()
        .map(|t| {
            Ok(Trash {
                name: t.name().to_string(),
                selector: expr(t.selector())?,
                constraints: exprs(t.constraint_expressions())?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let permutation_columns = cs
        .permutation()
        .get_columns()
        .iter()
        .map(|c| Column {
            index: c.index(),
            kind: match c.column_type() {
                Any::Advice(a) => Kind::Advice { phase: a.phase() },
                Any::Fixed => Kind::Fixed,
                Any::Instance => Kind::Instance,
            },
        })
        .collect();
    Ok(Circuit {
        num_fixed: cs.num_fixed_columns(),
        num_advice: cs.num_advice_columns(),
        num_instance: cs.num_instance_columns(),
        num_selectors: cs.num_selectors(),
        num_challenges: cs.num_challenges(),
        advice_phase: cs.advice_column_phase(),
        challenge_phase: cs.challenge_phase(),
        gates,
        advice_queries: cs.advice_queries().iter().map(|(c, r)| (c.index(), rot(*r))).collect(),
        instance_queries: cs.instance_queries().iter().map(|(c, r)| (c.index(), rot(*r))).collect(),
        fixed_queries: cs.fixed_queries().iter().map(|(c, r)| (c.index(), rot(*r))).collect(),
        permutation_columns,
        lookups,
        trashcans,
        constants: cs.constants().iter().map(|c| c.index()).collect(),
        unblinded_advice: Vec::new(),
        degree: cs.degree(),
        blinding_factors: cs.blinding_factors(),
        minimum_rows: cs.minimum_rows(),
    })
}

/// One random value per (kind, column, rotation), per selector and per
/// challenge, drawn on first touch and then fixed — so the upstream and the
/// lowered evaluation of the same expression see the same world.
struct Random<F, R> {
    rng: RefCell<R>,
    cells: RefCell<HashMap<(u8, usize, i32), F>>,
}

impl<F: PrimeField, R: rand_core::RngCore> Random<F, R> {
    fn at(&self, kind: u8, column: usize, rotation: i32) -> F {
        *self
            .cells
            .borrow_mut()
            .entry((kind, column, rotation))
            .or_insert_with(|| F::random(&mut *self.rng.borrow_mut()))
    }
}

impl<F: PrimeField, R: rand_core::RngCore> Assignment<F> for Random<F, R> {
    fn selector(&self, index: usize) -> F { self.at(0, index, 0) }
    fn fixed(&self, column: usize, rotation: Rotation) -> F { self.at(1, column, rotation.0) }
    fn advice(&self, column: usize, rotation: Rotation) -> F { self.at(2, column, rotation.0) }
    fn instance(&self, column: usize, rotation: Rotation) -> F { self.at(3, column, rotation.0) }
    fn challenge(&self, index: usize) -> F { self.at(4, index, 0) }
}

/// The agreement check: `ir` is `lower(cs)`, and it agrees with `cs` on every
/// expression, every count and every list. Returns the first disagreement.
pub fn agrees_with_upstream<F: PrimeField>(
    cs: &ConstraintSystem<F>,
    ir: &Circuit<F>,
    rng: impl rand_core::RngCore,
    rounds: usize,
) -> Result<(), String> {
    let world = Random { rng: RefCell::new(rng), cells: RefCell::new(HashMap::new()) };
    let up = |e: &Expression<F>| -> F {
        e.evaluate(
            &|c| c,
            &|s| world.selector(s.index()),
            &|q| world.fixed(q.column_index(), rot(q.rotation())),
            &|q| world.advice(q.column_index(), rot(q.rotation())),
            &|q| world.instance(q.column_index(), rot(q.rotation())),
            &|c| world.challenge(c.index()),
            &|x| -x,
            &|x, y| x + y,
            &|x, y| x * y,
            &|x, k| x * k,
        )
    };

    // Structure.
    let count = |name: &str, a: usize, b: usize| -> Result<(), String> {
        (a == b).then_some(()).ok_or_else(|| format!("{name}: upstream {a}, lowered {b}"))
    };
    count("num_fixed", cs.num_fixed_columns(), ir.num_fixed)?;
    count("num_advice", cs.num_advice_columns(), ir.num_advice)?;
    count("num_instance", cs.num_instance_columns(), ir.num_instance)?;
    count("num_selectors", cs.num_selectors(), ir.num_selectors)?;
    count("num_challenges", cs.num_challenges(), ir.num_challenges)?;
    count("gates", cs.gates().len(), ir.gates.len())?;
    count("lookups", cs.lookups().len(), ir.lookups.len())?;
    count("trashcans", cs.trashcans().len(), ir.trashcans.len())?;
    count("advice_queries", cs.advice_queries().len(), ir.advice_queries.len())?;
    count("instance_queries", cs.instance_queries().len(), ir.instance_queries.len())?;
    count("fixed_queries", cs.fixed_queries().len(), ir.fixed_queries.len())?;
    count("permutation columns", cs.permutation().get_columns().len(), ir.permutation_columns.len())?;
    count("degree", cs.degree(), ir.degree)?;
    count("blinding_factors", cs.blinding_factors(), ir.blinding_factors)?;
    count("minimum_rows", cs.minimum_rows(), ir.minimum_rows)?;
    if cs.advice_column_phase() != ir.advice_phase {
        return Err("advice phases differ".into());
    }
    if cs.challenge_phase() != ir.challenge_phase {
        return Err("challenge phases differ".into());
    }

    // Every expression: same degree, same value on `rounds` random worlds.
    let upstream: Vec<(String, &Expression<F>)> = {
        let mut v = Vec::new();
        for g in cs.gates() {
            for (i, p) in g.polynomials().iter().enumerate() {
                v.push((format!("gate `{}` / `{}`", g.name(), g.constraint_name(i)), p));
            }
        }
        for l in cs.lookups() {
            for (i, e) in l.input_expressions().iter().enumerate() {
                v.push((format!("lookup `{}` input {i}", l.name()), e));
            }
            for (i, e) in l.table_expressions().iter().enumerate() {
                v.push((format!("lookup `{}` table {i}", l.name()), e));
            }
        }
        for t in cs.trashcans() {
            v.push((format!("trash `{}` selector", t.name()), t.selector()));
            for (i, e) in t.constraint_expressions().iter().enumerate() {
                v.push((format!("trash `{}` constraint {i}", t.name()), e));
            }
        }
        v
    };
    let ours = ir.expressions();
    count("expressions", upstream.len(), ours.len())?;
    for ((label_u, eu), (label_o, eo)) in upstream.iter().zip(ours.iter()) {
        if label_u != label_o {
            return Err(format!("expression order differs: upstream `{label_u}`, lowered `{label_o}`"));
        }
        if eu.degree() != eo.degree() {
            return Err(format!("{label_u}: degree upstream {}, lowered {}", eu.degree(), eo.degree()));
        }
    }
    for round in 0..rounds {
        world.cells.borrow_mut().clear();
        for ((label, eu), (_, eo)) in upstream.iter().zip(ours.iter()) {
            let (a, b) = (up(eu), eo.evaluate(&world));
            if a != b {
                return Err(format!("{label}: value differs on random world {round}: upstream {a:?}, lowered {b:?}"));
            }
        }
    }
    Ok(())
}
