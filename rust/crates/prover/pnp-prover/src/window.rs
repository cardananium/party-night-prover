//! The class-major numerator's row as a straight-line program, and a
//! device that runs it over a window.
//!
//! [`numerator_class_window`](crate::core::numerator_class_window) is the
//! paged prover's hottest loop: at k=25 in Chrome on eight wasm threads its
//! windows are 565 s of a 3 102 s proof, with the key's class columns
//! already on disk and the transforms on the device
//! (measured). Every row of a window runs the same arithmetic — the compiled
//! gate plans, the permutation products, the lookups, the trashcans — over that
//! row's bands and selectors, and nothing crosses a row. So the row is compiled
//! **once per proof** into a [`WindowProgram`]: a list of [`WOp`]s over a small
//! register file, reading the window's bands at the rotations the plans
//! name and the four window-local inputs (the three selectors and the
//! permutation's `beta_term`), and a device runs one thread per row
//! (`pnp-webgpu`'s interpreter, reached through the agent and the ring as
//! the transforms are). The ops are the row loop's ops in the row loop's
//! order — the same field multiplications and additions, which are exact —
//! so the window's rows are the same elements whichever evaluator wrote
//! them, and the proof is the same proof. [`eval_window`] is the program's
//! reference evaluator on the CPU: what the tests hold the row loop to.
//!
//! The hook is type-erased like the transform's
//! (`pnp_domain::device`): it sees 32-byte elements and is only ever
//! installed by a host whose field is `midnight_curves::Fq`.
use crate::core::{rotation_idx, ClassRow, NumeratorPlans, Op, Plan};
use ff::{Field, PrimeField, WithSmallOrderMulGroup};
use rayon::prelude::*;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;

// The host-free kernel ABI is shared by the compiler and native backends.
pub use pnp_domain::window::{
    WOp, WindowCall, LOCALS, OP_ADD, OP_BAND, OP_CONST, OP_LOCAL, OP_MUL, OP_NEG, OP_SUB,
};

/// The window-local inputs: `l0`, `l_last`, `l_active_row` (the three
/// selectors `lagrange_selectors_window_into` writes) and `beta_term` —
/// `extended_omega^s · omega^t` for the window's row `t`, the permutation
/// argument's per-row factor the row loop carries geometrically.
/// `l0`.
pub const LOCAL_L0: u32 = 0;
/// `l_last`.
pub const LOCAL_L_LAST: u32 = 1;
/// `l_active_row`.
pub const LOCAL_L_ACTIVE: u32 = 2;
/// `beta_term`.
pub const LOCAL_BETA_TERM: u32 = 3;
/// The numerator row as a program. Built by [`WindowProgram::compile`] from
/// what the row loop is given; run by [`eval_window`] or the device.
#[derive(Clone, Debug)]
pub struct WindowProgram<F> {
    /// The ops, in order.
    pub ops: Vec<WOp>,
    /// The constants [`OP_CONST`] loads: the challenges, the plans'
    /// constants and scale factors, `y`, `beta`, `gamma`, `theta`, ... —
    /// each once.
    pub consts: Vec<F>,
    /// The distinct rotations [`OP_BAND`] applies, by slot.
    pub rotations: Vec<i32>,
    /// How many bands the program reads: the row loop's nine sets flat,
    /// in their order — what the paged prover's `band_rows` holds.
    pub bands: usize,
    /// Registers the program needs.
    pub regs: usize,
    /// The register holding the row's value when the ops are done.
    pub out: u16,
}

/// The nine band sets' sizes, in the row loop's order: fixed, advice,
/// instance, permutation, products, lookup products, lookup inputs, lookup
/// tables, trash.
pub type SetCounts = [usize; 9];

// -- the compiler -------------------------------------------------------------

/// A value of the program while it is built: its SSA index.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Val(u32);

/// An op before register allocation: operands are SSA values.
struct SsaOp {
    code: u8,
    a: u32,
    b: u32,
    c: u32,
}

struct Builder<F> {
    ops: Vec<SsaOp>,
    consts: Vec<F>,
    const_memo: HashMap<Vec<u8>, u32>,
    load_memo: HashMap<(u32, u32), Val>,
    local_memo: HashMap<u32, Val>,
    arithmetic_memo: HashMap<(u8, u32, u32), Val>,
    rotations: Vec<i32>,
    optimize: bool,
}

impl<F: PrimeField> Builder<F> {
    fn new() -> Self {
        Self::with_optimization(true)
    }

    /// `optimize: false` builds the program as the plan spells it, no
    /// folding, memo or dead-code pass: the reference the tests hold the
    /// optimiser to.
    fn with_optimization(optimize: bool) -> Self {
        Builder {
            ops: Vec::new(),
            consts: Vec::new(),
            const_memo: HashMap::new(),
            load_memo: HashMap::new(),
            local_memo: HashMap::new(),
            arithmetic_memo: HashMap::new(),
            rotations: Vec::new(),
            optimize,
        }
    }

    fn push(&mut self, code: u8, a: u32, b: u32, c: u32) -> Val {
        self.ops.push(SsaOp { code, a, b, c });
        Val(self.ops.len() as u32 - 1)
    }

    /// A constant, once: the same element is the same register load.
    fn constant(&mut self, v: F) -> Val {
        let key = v.to_repr().as_ref().to_vec();
        if let Some(&i) = self.const_memo.get(&key) {
            return Val(i);
        }
        let ci = self.consts.len() as u32;
        self.consts.push(v);
        let val = self.push(OP_CONST, 0, 0, ci);
        self.const_memo.insert(key, val.0);
        val
    }

    fn slot(&mut self, r: i32) -> u32 {
        match self.rotations.iter().position(|x| *x == r) {
            Some(i) => i as u32,
            None => {
                self.rotations.push(r);
                self.rotations.len() as u32 - 1
            }
        }
    }

    /// Band `band` at rotation `r`, loaded once per (band, rotation).
    fn band(&mut self, band: usize, r: i32) -> Val {
        let slot = self.slot(r);
        if let Some(&v) = self.load_memo.get(&(band as u32, slot)) {
            return v;
        }
        let v = self.push(OP_BAND, slot, 0, band as u32);
        self.load_memo.insert((band as u32, slot), v);
        v
    }

    fn local(&mut self, which: u32) -> Val {
        if let Some(&v) = self.local_memo.get(&which) {
            return v;
        }
        let v = self.push(OP_LOCAL, 0, 0, which);
        self.local_memo.insert(which, v);
        v
    }

    fn known(&self, a: Val) -> Option<F> {
        let op = &self.ops[a.0 as usize];
        (op.code == OP_CONST).then(|| self.consts[op.c as usize])
    }

    fn arithmetic(&mut self, code: u8, a: Val, b: Val) -> Val {
        if !self.optimize {
            return self.push(code, a.0, b.0, 0);
        }
        let (a, b) = if matches!(code, OP_ADD | OP_MUL) && a.0 > b.0 {
            (b, a)
        } else {
            (a, b)
        };
        let key = (code, a.0, b.0);
        if let Some(&v) = self.arithmetic_memo.get(&key) {
            return v;
        }
        let v = self.push(code, a.0, b.0, 0);
        self.arithmetic_memo.insert(key, v);
        v
    }

    fn neg(&mut self, a: Val) -> Val {
        if self.optimize {
            if let Some(a) = self.known(a) {
                return self.constant(-a);
            }
            let op = &self.ops[a.0 as usize];
            if op.code == OP_NEG {
                return Val(op.a);
            }
        }
        self.arithmetic(OP_NEG, a, Val(0))
    }
    fn add(&mut self, a: Val, b: Val) -> Val {
        if self.optimize {
            match (self.known(a), self.known(b)) {
                (Some(a), Some(b)) => return self.constant(a + b),
                (Some(a), _) if a == F::ZERO => return b,
                (_, Some(b)) if b == F::ZERO => return a,
                _ => {}
            }
        }
        self.arithmetic(OP_ADD, a, b)
    }
    fn sub(&mut self, a: Val, b: Val) -> Val {
        if self.optimize {
            if a == b {
                return self.constant(F::ZERO);
            }
            match (self.known(a), self.known(b)) {
                (Some(a), Some(b)) => return self.constant(a - b),
                (_, Some(b)) if b == F::ZERO => return a,
                (Some(a), _) if a == F::ZERO => return self.neg(b),
                _ => {}
            }
        }
        self.arithmetic(OP_SUB, a, b)
    }
    fn mul(&mut self, a: Val, b: Val) -> Val {
        if self.optimize {
            match (self.known(a), self.known(b)) {
                (Some(a), Some(b)) => return self.constant(a * b),
                (Some(a), _) if a == F::ZERO => return self.constant(F::ZERO),
                (_, Some(b)) if b == F::ZERO => return self.constant(F::ZERO),
                (Some(a), _) if a == F::ONE => return b,
                (_, Some(b)) if b == F::ONE => return a,
                _ => {}
            }
        }
        self.arithmetic(OP_MUL, a, b)
    }

    /// `acc * y + x`, the row loop's accumulation step.
    fn acc(&mut self, v: Val, y: Val, x: Val) -> Val {
        let t = self.mul(v, y);
        self.add(t, x)
    }

    /// A compiled plan's roots at the row: its ops over the program's
    /// bands, the challenges as constants.
    fn plan(&mut self, plan: &Plan<F>, challenges: &[F], offsets: &SetOffsets) -> Vec<Val> {
        let mut vals: Vec<Val> = Vec::with_capacity(plan.ops.len());
        for op in &plan.ops {
            let v = match op {
                Op::Const(c) => self.constant(*c),
                Op::Fixed(c, s) => self.band(offsets.fixed + *c, plan.rotations[*s]),
                Op::Advice(c, s) => self.band(offsets.advice + *c, plan.rotations[*s]),
                Op::Instance(c, s) => self.band(offsets.instance + *c, plan.rotations[*s]),
                Op::Challenge(i) => self.constant(challenges[*i]),
                Op::Neg(a) => self.neg(vals[*a]),
                Op::Add(a, b) => self.add(vals[*a], vals[*b]),
                Op::Mul(a, b) => self.mul(vals[*a], vals[*b]),
                Op::Scale(a, k) => {
                    let k = self.constant(*k);
                    self.mul(vals[*a], k)
                }
            };
            vals.push(v);
        }
        plan.roots.iter().map(|&r| vals[r]).collect()
    }

    /// Allocate registers by last use and lay the ops out.
    fn finish(self, out: Val) -> WindowProgram<F> {
        let n = self.ops.len();
        // Folding can discard an entire already-built subtree. Mark backwards
        // from the output before allocating registers: dead uses must not keep
        // a register alive (or read one that has already been recycled).
        let mut live = vec![!self.optimize; n];
        live[out.0 as usize] = true;
        for (i, op) in self.ops.iter().enumerate().rev() {
            if !live[i] {
                continue;
            }
            if matches!(op.code, OP_NEG | OP_ADD | OP_SUB | OP_MUL) {
                live[op.a as usize] = true;
                if op.code != OP_NEG {
                    live[op.b as usize] = true;
                }
            }
        }
        let mut last_use = vec![u32::MAX; n];
        for (i, op) in self.ops.iter().enumerate() {
            if !live[i] {
                continue;
            }
            match op.code {
                OP_NEG => last_use[op.a as usize] = i as u32,
                OP_ADD | OP_SUB | OP_MUL => {
                    last_use[op.a as usize] = i as u32;
                    last_use[op.b as usize] = i as u32;
                }
                _ => {}
            }
        }
        last_use[out.0 as usize] = u32::MAX;
        let mut reg_of = vec![u16::MAX; n];
        let mut free: Vec<u16> = Vec::new();
        let mut next: u16 = 0;
        let mut ops = Vec::with_capacity(n);
        let mut consts = Vec::new();
        let mut const_indices = HashMap::new();
        for (i, op) in self.ops.iter().enumerate() {
            if !live[i] {
                continue;
            }
            // Operands whose last use is this op give their register back
            // before the destination is chosen: `a + b` may land in `a`.
            let (ra, rb) = match op.code {
                OP_NEG => (reg_of[op.a as usize], 0),
                OP_ADD | OP_SUB | OP_MUL => (reg_of[op.a as usize], reg_of[op.b as usize]),
                OP_BAND => (op.a as u16, 0),
                _ => (0, 0),
            };
            if matches!(op.code, OP_NEG | OP_ADD | OP_SUB | OP_MUL) {
                if last_use[op.a as usize] == i as u32 {
                    free.push(ra);
                }
                if matches!(op.code, OP_ADD | OP_SUB | OP_MUL)
                    && last_use[op.b as usize] == i as u32
                    && op.b != op.a
                {
                    free.push(rb);
                }
            }
            let dst = if last_use[i] == u32::MAX && Val(i as u32) != out {
                // A value nobody reads (a root the row loop folds nowhere —
                // there are none, but the allocator must not leak): a
                // scratch register, given back at once.
                let r = free.pop().unwrap_or_else(|| {
                    next += 1;
                    next - 1
                });
                free.push(r);
                r
            } else {
                free.pop().unwrap_or_else(|| {
                    next += 1;
                    next - 1
                })
            };
            reg_of[i] = dst;
            let c = if op.code == OP_CONST {
                *const_indices.entry(op.c).or_insert_with(|| {
                    let c = consts.len() as u32;
                    consts.push(self.consts[op.c as usize]);
                    c
                })
            } else {
                op.c
            };
            ops.push(WOp {
                code: op.code,
                dst,
                a: ra,
                b: rb,
                c,
            });
        }
        // Keep the input layout even when a zero challenge removes its last
        // band. Hosts flatten the same nine band sets for either program.
        let bands = self
            .ops
            .iter()
            .filter(|o| o.code == OP_BAND)
            .map(|o| o.c as usize + 1)
            .max()
            .unwrap_or(0);
        WindowProgram {
            ops,
            consts,
            rotations: self.rotations,
            bands,
            regs: next as usize,
            out: reg_of[out.0 as usize],
        }
    }
}

/// Where each band set starts in the flat band list.
struct SetOffsets {
    fixed: usize,
    advice: usize,
    instance: usize,
    perm: usize,
    products: usize,
    lk_product: usize,
    lk_input: usize,
    lk_table: usize,
    trash: usize,
}

impl SetOffsets {
    fn new(counts: &SetCounts) -> Self {
        let mut at = 0;
        let mut next = |n: usize| {
            let here = at;
            at += n;
            here
        };
        SetOffsets {
            fixed: next(counts[0]),
            advice: next(counts[1]),
            instance: next(counts[2]),
            perm: next(counts[3]),
            products: next(counts[4]),
            lk_product: next(counts[5]),
            lk_input: next(counts[6]),
            lk_table: next(counts[7]),
            trash: next(counts[8]),
        }
    }
}

impl<F: WithSmallOrderMulGroup<3>> WindowProgram<F> {
    /// Compile the row loop of [`numerator_class_window`](crate::core::numerator_class_window)
    /// for the proof `p` describes, over bands of the sizes `counts` names.
    /// Class-independent: the class enters through the `beta_term` local
    /// and the selectors, both inputs of every window.
    pub fn compile(p: &ClassRow<'_, F>, plans: &NumeratorPlans<F>, counts: &SetCounts) -> Self {
        let cs = p.circuit;
        let off = SetOffsets::new(counts);
        let mut b = Builder::<F>::new();
        let one = b.constant(F::ONE);
        let y = b.constant(p.y);
        let beta = b.constant(p.beta);
        let gamma = b.constant(p.gamma);
        let bf = cs.blinding_factors;
        let last_rotation = -((bf + 1) as i32);
        let chunk_len = cs.degree - 2;
        let delta_start = p.beta * p.g_coset;

        let col = |b: &mut Builder<F>, cc: &pnp_ir::Column, r: i32| -> Val {
            match cc.kind {
                pnp_ir::Kind::Advice { .. } => b.band(off.advice + cc.index, r),
                pnp_ir::Kind::Fixed => b.band(off.fixed + cc.index, r),
                pnp_ir::Kind::Instance => b.band(off.instance + cc.index, r),
            }
        };

        // The gates: every root folded under `y`.
        let mut v = b.constant(F::ZERO);
        let gates = b.plan(&plans.gates, p.challenges, &off);
        for g in gates {
            v = b.acc(v, y, g);
        }

        // The permutation argument, as the row loop writes it.
        let n_products = counts[4];
        if n_products > 0 {
            let l0 = b.local(LOCAL_L0);
            let l_last = b.local(LOCAL_L_LAST);
            let l_active = b.local(LOCAL_L_ACTIVE);
            let first = b.band(off.products, 0);
            let last = b.band(off.products + n_products - 1, 0);
            let t = b.sub(one, first);
            let t = b.mul(t, l0);
            v = b.acc(v, y, t);
            let sq = b.mul(last, last);
            let t = b.sub(sq, last);
            let t = b.mul(t, l_last);
            v = b.acc(v, y, t);
            for set_idx in 1..n_products {
                let cur = b.band(off.products + set_idx, 0);
                let prev = b.band(off.products + set_idx - 1, last_rotation);
                let t = b.sub(cur, prev);
                let t = b.mul(t, l0);
                v = b.acc(v, y, t);
            }
            let delta_start_c = b.constant(delta_start);
            let beta_term = b.local(LOCAL_BETA_TERM);
            let mut current_delta = b.mul(delta_start_c, beta_term);
            let delta_c = b.constant(F::DELTA);
            for (pi, (columns, cosets)) in cs
                .permutation_columns
                .chunks(chunk_len)
                .zip((0..counts[3]).collect::<Vec<_>>().chunks(chunk_len))
                .enumerate()
            {
                if pi >= n_products {
                    break;
                }
                let mut left = b.band(off.products + pi, 1);
                for (cc, &pp) in columns.iter().zip(cosets.iter()) {
                    let c = col(&mut b, cc, 0);
                    let perm = b.band(off.perm + pp, 0);
                    let bp = b.mul(beta, perm);
                    let t = b.add(c, bp);
                    let t = b.add(t, gamma);
                    left = b.mul(left, t);
                }
                let mut right = b.band(off.products + pi, 0);
                for cc in columns {
                    let c = col(&mut b, cc, 0);
                    let t = b.add(c, current_delta);
                    let t = b.add(t, gamma);
                    right = b.mul(right, t);
                    current_delta = b.mul(current_delta, delta_c);
                }
                let t = b.sub(left, right);
                let t = b.mul(t, l_active);
                v = b.acc(v, y, t);
            }
        }

        // The lookups.
        if !plans.lookups.is_empty() {
            let l0 = b.local(LOCAL_L0);
            let l_last = b.local(LOCAL_L_LAST);
            let l_active = b.local(LOCAL_L_ACTIVE);
            let theta = b.constant(p.theta);
            let zero = b.constant(F::ZERO);
            for (ln, (pl, n_inputs)) in plans.lookups.iter().enumerate() {
                let outs = b.plan(pl, p.challenges, &off);
                let (inputs, tables) = outs.split_at(*n_inputs);
                let horner = |b: &mut Builder<F>, xs: &[Val]| -> Val {
                    let mut acc = zero;
                    for &x in xs {
                        let t = b.mul(acc, theta);
                        acc = b.add(t, x);
                    }
                    acc
                };
                let h_in = horner(&mut b, inputs);
                let h_tab = horner(&mut b, tables);
                let a = b.add(h_in, beta);
                let c = b.add(h_tab, gamma);
                let table_value = b.mul(a, c);
                let pin_t = b.band(off.lk_input + ln, 0);
                let ptab_t = b.band(off.lk_table + ln, 0);
                let prod_t = b.band(off.lk_product + ln, 0);
                let a_minus_s = b.sub(pin_t, ptab_t);
                let t = b.sub(one, prod_t);
                let t = b.mul(t, l0);
                v = b.acc(v, y, t);
                let sq = b.mul(prod_t, prod_t);
                let t = b.sub(sq, prod_t);
                let t = b.mul(t, l_last);
                v = b.acc(v, y, t);
                let prod_next = b.band(off.lk_product + ln, 1);
                let pb = b.add(pin_t, beta);
                let tg = b.add(ptab_t, gamma);
                let lhs = b.mul(prod_next, pb);
                let lhs = b.mul(lhs, tg);
                let rhs = b.mul(prod_t, table_value);
                let t = b.sub(lhs, rhs);
                let t = b.mul(t, l_active);
                v = b.acc(v, y, t);
                let t = b.mul(a_minus_s, l0);
                v = b.acc(v, y, t);
                let pin_prev = b.band(off.lk_input + ln, -1);
                let d = b.sub(pin_t, pin_prev);
                let t = b.mul(a_minus_s, d);
                let t = b.mul(t, l_active);
                v = b.acc(v, y, t);
            }
        }

        // The trashcans.
        if !plans.trash.is_empty() {
            let tc = b.constant(p.trash_challenge);
            let zero = b.constant(F::ZERO);
            for (tn, (pl, q_col)) in plans.trash.iter().enumerate() {
                let outs = b.plan(pl, p.challenges, &off);
                let mut compressed = zero;
                for x in outs {
                    let t = b.mul(compressed, tc);
                    compressed = b.add(t, x);
                }
                let q = b.band(off.fixed + *q_col, 0);
                let tr = b.band(off.trash + tn, 0);
                let t = b.sub(one, q);
                let t = b.mul(t, tr);
                let t = b.sub(compressed, t);
                v = b.acc(v, y, t);
            }
        }
        let mut prog = b.finish(v);
        // Every band the row loop is given is the program's, read or not.
        prog.bands = counts.iter().sum();
        prog
    }

    /// How many ops are field multiplications, for the trace.
    pub fn muls(&self) -> usize {
        self.ops.iter().filter(|o| o.code == OP_MUL).count()
    }
}

// -- the reference evaluator ---------------------------------------------------

/// Run `prog` over the window: `bands[i]` is band `i`'s rows from global
/// row `base` (modulo `n`), `locals` the four window-local inputs and
/// `out` the window's rows from global row `start`, all of `out.len()`
/// rows. Rows are split into chunks of 1 024 across threads as the row
/// loop does; the values are the row loop's.
pub fn eval_window<F: Field + Send + Sync>(
    prog: &WindowProgram<F>,
    bands: &[&[F]],
    locals: [&[F]; LOCALS],
    base: usize,
    n: usize,
    start: usize,
    out: &mut [F],
) {
    assert!(
        bands.len() >= prog.bands,
        "window program: {} bands for a program of {}",
        bands.len(),
        prog.bands
    );
    let isize = n as i32;
    let mask = n - 1;
    const CHUNK: usize = 1024;
    out.par_chunks_mut(CHUNK)
        .enumerate()
        .for_each(|(chunk_i, chunk)| {
            let chunk_start = start + chunk_i * CHUNK;
            let mut regs = vec![F::ZERO; prog.regs.max(1)];
            let mut offs = vec![0usize; prog.rotations.len()];
            for (i, value) in chunk.iter_mut().enumerate() {
                let t = chunk_start + i;
                let local_idx = t - start;
                for (s, r) in prog.rotations.iter().enumerate() {
                    offs[s] = rotation_idx(t, *r, 1, isize).wrapping_sub(base) & mask;
                }
                for op in &prog.ops {
                    let r = match op.code {
                        OP_CONST => prog.consts[op.c as usize],
                        OP_BAND => bands[op.c as usize][offs[op.a as usize]],
                        OP_LOCAL => locals[op.c as usize][local_idx],
                        OP_NEG => -regs[op.a as usize],
                        OP_ADD => regs[op.a as usize] + regs[op.b as usize],
                        OP_SUB => regs[op.a as usize] - regs[op.b as usize],
                        OP_MUL => regs[op.a as usize] * regs[op.b as usize],
                        _ => unreachable!("window program: unknown op"),
                    };
                    regs[op.dst as usize] = r;
                }
                *value = regs[prog.out as usize];
            }
        });
}

/// `beta_term` for the window's rows: `extended_omega^s · omega^t` for
/// `t` in `start..start + out.len()`, restarted every 1 024 rows as the
/// row loop restarts it (the elements are the same either way: a power is
/// a power).
pub fn beta_terms<F: Field + Send + Sync>(omega: F, omega_s: F, start: usize, out: &mut [F]) {
    const CHUNK: usize = 1024;
    out.par_chunks_mut(CHUNK)
        .enumerate()
        .for_each(|(chunk_i, chunk)| {
            let chunk_start = start + chunk_i * CHUNK;
            let mut g = omega_s * omega.pow_vartime([chunk_start as u64]);
            for v in chunk.iter_mut() {
                *v = g;
                g *= omega;
            }
        });
}

// -- the device ----------------------------------------------------------------

/// Run the window, returning `true`; or `false` to leave it to the CPU.
/// Must not panic.
pub type Hook = Box<dyn Fn(&WindowCall<'_>) -> bool + Send + Sync>;

/// What a [`Device`] made of a window it was offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Offer {
    /// `out` holds the window's rows.
    Done,
    /// The window's last pieces still run on the device; its rows land in
    /// `out` at [`Device::collect`]. Only when the offer allowed it.
    Left,
    /// Not taken: `out` is the caller's to fill.
    Declined,
}

/// The device behind the window loop. Must not panic.
pub trait Device: Send + Sync {
    /// Whether this device is currently enabled. A host that selected CPU
    /// can skip compiling the program and preparing its additional locals.
    fn enabled(&self) -> bool {
        true
    }
    /// Run the window. With `leave` the device may return [`Offer::Left`]
    /// once it holds every input of the window (the bands and the locals
    /// copied out of the call), while its last pieces still run; without
    /// `leave`, never.
    fn window(&self, call: &WindowCall<'_>, leave: bool) -> Offer;
    /// Land the window last left: its rows into the `out` its call named,
    /// which the caller keeps alive and untouched until this returns.
    /// `false`: the window is lost, and those rows of `out` are unspecified.
    fn collect(&self) -> bool;
}

/// A host's device installed by reference (`pnp-wasm`'s bridge is a
/// `&'static`).
impl<D: Device> Device for &'static D {
    fn enabled(&self) -> bool {
        (**self).enabled()
    }
    fn window(&self, call: &WindowCall<'_>, leave: bool) -> Offer {
        (**self).window(call, leave)
    }
    fn collect(&self) -> bool {
        (**self).collect()
    }
}

/// [`install`]'s hook as a device: done or declined, never left.
struct HookDevice(Hook, Option<Box<dyn Fn() -> bool + Send + Sync>>);

impl Device for HookDevice {
    fn enabled(&self) -> bool {
        self.1.as_ref().is_none_or(|enabled| enabled())
    }
    fn window(&self, call: &WindowCall<'_>, _leave: bool) -> Offer {
        if (self.0)(call) {
            Offer::Done
        } else {
            Offer::Declined
        }
    }
    fn collect(&self) -> bool {
        false
    }
}

static DEVICE: OnceLock<Box<dyn Device>> = OnceLock::new();
static TAKEN: AtomicU64 = AtomicU64::new(0);
static DECLINED: AtomicU64 = AtomicU64::new(0);
static LEFT: AtomicU64 = AtomicU64::new(0);
static LOST: AtomicU64 = AtomicU64::new(0);
static REDONE: AtomicU64 = AtomicU64::new(0);
static LEAVE: AtomicBool = AtomicBool::new(false);

/// A millisecond clock for the window loop's phase timers ([`phase_ms`])
/// and the primer's trial (`prime`): natively `Instant`; on
/// `wasm32-unknown-unknown`, where `Instant` does not exist, the host's
/// `performance.now()` that the module installs once with [`set_clock`] —
/// until then 0, and the timers stay at 0.
static CLOCK: OnceLock<fn() -> f64> = OnceLock::new();

/// Install the clock: the host's on wasm32; natively it takes the place
/// of `Instant` (a test's clock, which moves only when the test moves it).
/// Once per process; `false` when one is.
pub fn set_clock(f: fn() -> f64) -> bool {
    CLOCK.set(f).is_ok()
}

/// The clock, ms from an arbitrary origin; 0 where there is none.
pub fn now_ms() -> f64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        if let Some(f) = CLOCK.get() {
            return f();
        }
        static ANCHOR: OnceLock<std::time::Instant> = OnceLock::new();
        ANCHOR
            .get_or_init(std::time::Instant::now)
            .elapsed()
            .as_secs_f64()
            * 1e3
            + 1.0
    }
    #[cfg(target_arch = "wasm32")]
    {
        CLOCK.get().map_or(0.0, |f| f())
    }
}

/// The window loop's phases (`paged.rs`): the bands' reads (the stretch between
/// the reader's callbacks), the locals (the Lagrange selectors and the β
/// terms), the hook or the CPU row loop, the output's write, and the wait for a
/// window left with the device ([`collect`]). Cumulative over the process, like
/// [`stats`]; a host reports the deltas.
pub const PHASES: usize = 5;
/// The phases' names, in [`phase_ms`]'s order.
pub const PHASE_NAMES: [&str; PHASES] = ["bands", "locals", "hook", "write", "collect"];
static PHASE_US: [AtomicU64; PHASES] = [const { AtomicU64::new(0) }; PHASES];

/// Add `ms` to a phase's time.
pub fn add_phase(phase: usize, ms: f64) {
    if ms > 0.0 {
        PHASE_US[phase].fetch_add((ms * 1e3) as u64, Ordering::Relaxed);
    }
}

/// The phases' cumulative time, ms, in [`PHASE_NAMES`]'s order.
pub fn phase_ms() -> [f64; PHASES] {
    std::array::from_fn(|i| PHASE_US[i].load(Ordering::Relaxed) as f64 / 1e3)
}

/// Install the device. Once per process; `false` when one is installed.
pub fn install(hook: Hook) -> bool {
    install_device(Box::new(HookDevice(hook, None)))
}

/// Install a synchronous hook whose availability follows a host's GPU policy.
pub fn install_when(hook: Hook, enabled: Box<dyn Fn() -> bool + Send + Sync>) -> bool {
    install_device(Box::new(HookDevice(hook, Some(enabled))))
}

/// Install a device that may be left with a window ([`Offer::Left`]).
/// Once per process, as [`install`]; `false` when one is installed.
pub fn install_device(device: Box<dyn Device>) -> bool {
    DEVICE.set(device).is_ok()
}

/// Whether a device is installed.
pub fn installed() -> bool {
    DEVICE.get().is_some()
}

/// Whether the installed device is enabled for the next numerator program.
pub fn available() -> bool {
    DEVICE.get().is_some_and(|d| d.enabled())
}

/// Let the window loop leave a window's last pieces with the device while
/// it reads the next window's bands (`paged.rs`). Off by default — every
/// window's output is waited for before the next window's bands are read —
/// and a host turns it on for its A/B (`pnpw_gpu_window_leave`).
pub fn set_leave(on: bool) {
    LEAVE.store(on, Ordering::Relaxed);
}

/// Whether [`set_leave`] turned leaving on.
pub fn leave_enabled() -> bool {
    LEAVE.load(Ordering::Relaxed)
}

/// `(windows the device took, windows it declined)` since process start;
/// a window left and then collected counts as taken when it lands.
pub fn stats() -> (u64, u64) {
    (
        TAKEN.load(Ordering::Relaxed),
        DECLINED.load(Ordering::Relaxed),
    )
}

/// `(windows left with the device, of those the ones it lost at the
/// collect, windows computed again because they were lost)` since process
/// start.
pub fn tail_stats() -> (u64, u64, u64) {
    (
        LEFT.load(Ordering::Relaxed),
        LOST.load(Ordering::Relaxed),
        REDONE.load(Ordering::Relaxed),
    )
}

/// A lost window computed again (`paged.rs`'s redo pass).
pub(crate) fn count_redone() {
    REDONE.fetch_add(1, Ordering::Relaxed);
}

/// The primer mask [`set_prime_mask`] set, or [`PRIME_AUTO`]; `u64::MAX`
/// until either is called.
static PRIME_MASK: AtomicU64 = AtomicU64::new(u64::MAX);

/// The switch's third state ([`set_prime_auto`]), past the mask's bits.
const PRIME_AUTO: u64 = 0x100;

/// Which window loops prime the OS read-ahead of the stores they read
/// (`pnp_store::Store::set_prime`), by numerator class: bit `2c` the
/// scratch's in the loop of class `c` (taken mod 4), bit `2c + 1` the key
/// index's — `0xFF` everything, `0x55` the scratch alone, `0xAA` the key
/// index alone, `0xE4` none, scratch, key index and both in classes 0 to 3
/// of one proof. 0 primes nothing. A measurement's switch:
/// what it changes is when the OS reads a file, never a byte read. Only
/// the low eight bits count. A browser's module sets it through
/// `pnpw_window_prime`. The switch's third state is [`set_prime_auto`];
/// this call leaves it.
pub fn set_prime_mask(mask: u32) {
    PRIME_MASK.store(u64::from(mask & 0xFF), Ordering::Relaxed);
}

/// The primer's third state, and its default: each proof finds out in its
/// first window loop whether priming pays, for the scratch and the key index apart (or
/// together, where the class has the windows of one trial only), and the
/// rest of the proof primes what it chose (`prime::Primer`).
/// Where it cannot find out — a class of fewer windows than one trial, a
/// store whose primes reach no device, no clock — it primes nothing, as
/// mask 0 does. [`set_prime_mask`] leaves it. A browser's module through
/// `pnpw_window_prime(0x100)`.
pub fn set_prime_auto() {
    PRIME_MASK.store(PRIME_AUTO, Ordering::Relaxed);
}

/// The switch as set: `PRIME_AUTO` or the mask. The switch nobody set is
/// `PRIME_AUTO`, the state that finds out for itself: where it cannot (no
/// store with a primer — every native blob, a transaction's slot —, a
/// class too short, no clock) it primes nothing, and where it can it was
/// never behind the unprimed loop and level with the forced primer
/// (measured: −1.7 % of a k=22 proof at 1 GiB and at 256 MiB, −3…−4 % at
/// k=25, Chrome on a recent laptop).
fn prime_switch() -> u64 {
    match PRIME_MASK.load(Ordering::Relaxed) {
        u64::MAX => PRIME_AUTO,
        m => m,
    }
}

/// Whether the switch is [`set_prime_auto`]'s.
pub fn prime_auto() -> bool {
    prime_switch() == PRIME_AUTO
}

/// `(scratch, key index)`: whether the window loop of class `class` primes
/// each by the mask ([`set_prime_mask`]); neither under
/// [`set_prime_auto`], where the loop's trial decides.
pub fn primes(class: usize) -> (bool, bool) {
    let mask = match prime_switch() {
        PRIME_AUTO => 0,
        m => m,
    };
    let bits = mask >> (2 * (class % 4));
    (bits & 1 != 0, bits & 2 != 0)
}

/// Offer the window to the device: [`Offer::Done`] when it wrote `out`,
/// [`Offer::Left`] (only with `leave`) when its rows land in `out` at the
/// next [`collect`] — `out` kept and untouched until then; the bands and
/// the locals are the caller's again at once. Elements must be 32 bytes.
#[allow(clippy::too_many_arguments)]
pub fn offer<F>(
    prog: &WindowProgram<F>,
    bands: &[&[F]],
    locals: [&[F]; LOCALS],
    base: usize,
    n: usize,
    start: usize,
    out: &mut [F],
    leave: bool,
) -> Offer {
    if std::mem::size_of::<F>() != 32 || std::mem::align_of::<F>() > 8 {
        return Offer::Declined;
    }
    let Some(device) = DEVICE.get() else {
        return Offer::Declined;
    };
    if !device.enabled() {
        return Offer::Declined;
    }
    let band_ptrs: Vec<(*const u8, usize)> = bands
        .iter()
        .map(|b| (b.as_ptr() as *const u8, b.len()))
        .collect();
    let call = WindowCall {
        ops: &prog.ops,
        consts: prog.consts.as_ptr() as *const u8,
        consts_len: prog.consts.len(),
        rotations: &prog.rotations,
        regs: prog.regs,
        out_reg: prog.out,
        bands: &band_ptrs,
        locals: [
            locals[0].as_ptr() as *const u8,
            locals[1].as_ptr() as *const u8,
            locals[2].as_ptr() as *const u8,
            locals[3].as_ptr() as *const u8,
        ],
        base,
        n,
        start,
        rows: out.len(),
        out: out.as_mut_ptr() as *mut u8,
    };
    let got = device.window(&call, leave);
    match got {
        Offer::Done => TAKEN.fetch_add(1, Ordering::Relaxed),
        Offer::Left => LEFT.fetch_add(1, Ordering::Relaxed),
        Offer::Declined => DECLINED.fetch_add(1, Ordering::Relaxed),
    };
    debug_assert!(
        leave || got != Offer::Left,
        "window: a device left a window it was not allowed to"
    );
    got
}

/// On a time- or memory-limited native backend, find a piece the backend admits.
/// The next tile reuses the successful size. All lends are synchronous, the
/// store reads the next tile in parallel. If a later piece fails, the caller
/// overwrites the entire output with its CPU oracle.
#[allow(clippy::too_many_arguments)]
pub(crate) fn offer_native_tiles<F>(
    max_rows: &mut usize,
    prog: &WindowProgram<F>,
    bands: &[&[F]],
    locals: [&[F]; LOCALS],
    reach: usize,
    n: usize,
    start: usize,
    out: &mut [F],
) -> Offer {
    let mut at = 0;
    while at < out.len() && *max_rows >= 1024 {
        let rows = (*max_rows).min(out.len() - at);
        let end = at + rows;
        let piece: Vec<_> = bands.iter().map(|b| &b[at..end + 2 * reach]).collect();
        let local = locals.map(|v| &v[at..end]);
        let first = start + at;
        let base = (first + n - reach % n) % n;
        if offer(
            prog,
            &piece,
            local,
            base,
            n,
            first,
            &mut out[at..end],
            false,
        ) == Offer::Done
        {
            at = end;
        } else {
            *max_rows /= 2;
        }
    }
    if at == out.len() {
        Offer::Done
    } else {
        Offer::Declined
    }
}

/// Land the window [`offer`] last returned [`Offer::Left`] for: `true`
/// when its rows are in the `out` it was offered, `false` when the device
/// lost it (the caller computes it again).
pub fn collect() -> bool {
    let ok = DEVICE.get().is_some_and(|d| d.collect());
    if ok {
        TAKEN.fetch_add(1, Ordering::Relaxed);
    } else {
        LOST.fetch_add(1, Ordering::Relaxed);
    }
    ok
}

#[cfg(test)]
mod compiler_tests {
    use super::*;
    use midnight_curves::Fq;
    use rand_chacha::{
        rand_core::{RngCore, SeedableRng},
        ChaCha20Rng,
    };

    #[test]
    fn native_tiles_shrink_once_and_keep_the_rotation_halo() {
        let n = 8192;
        let reach = 6;
        let start = 4096;
        let band = vec![Fq::ZERO; start + 2 * reach];
        let base_ptr = band.as_ptr() as usize;
        let local = vec![Fq::ZERO; start];
        let local_ptr = local.as_ptr() as usize;
        let mut out = vec![Fq::ZERO; start];
        let output_ptr = out.as_ptr() as usize;
        let sizes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let calls = sizes.clone();
        assert!(install(Box::new(move |c| {
            let at = c.start - start;
            calls.lock().unwrap().push(c.rows);
            assert_eq!(
                c.bands[0],
                ((base_ptr + at * 32) as *const u8, c.rows + 2 * reach)
            );
            assert_eq!(c.locals[0] as usize, local_ptr + at * 32);
            assert_eq!(c.out as usize, output_ptr + at * 32);
            assert_eq!(c.base, (n + c.start - reach) % n);
            c.rows <= 1024
        })));
        let prog = WindowProgram {
            ops: vec![],
            consts: vec![],
            rotations: vec![],
            regs: 1,
            out: 0,
            bands: 1,
        };
        let mut width = start;
        assert_eq!(
            offer_native_tiles(
                &mut width,
                &prog,
                &[&band],
                [&local; LOCALS].map(|v| v.as_slice()),
                reach,
                n,
                start,
                &mut out
            ),
            Offer::Done
        );
        assert_eq!(width, 1024);
        assert_eq!(
            *sizes.lock().unwrap(),
            vec![4096, 2048, 1024, 1024, 1024, 1024]
        );
    }

    fn evaluate(b: Builder<Fq>, out: Val, inputs: &[Fq]) -> (WindowProgram<Fq>, Vec<Fq>) {
        let program = b.finish(out);
        let mut answer = vec![Fq::ZERO; inputs.len()];
        eval_window(
            &program,
            &[inputs],
            [inputs; LOCALS],
            0,
            inputs.len(),
            0,
            &mut answer,
        );
        (program, answer)
    }

    #[test]
    fn known_challenges_fold_modulo_the_field_and_dead_bands_are_not_read() {
        let mut b = Builder::<Fq>::with_optimization(true);
        let x = b.band(0, -1);
        let zero = b.constant(Fq::ZERO);
        let one = b.constant(Fq::ONE);
        let minus_one = b.constant(-Fq::ONE);
        let discarded = b.mul(x, zero);
        let challenge = b.add(minus_one, one);
        let cancelled = b.sub(x, x);
        let root = b.add(challenge, discarded);
        let root = b.add(root, cancelled);
        let p = b.finish(root);
        assert_eq!(p.ops.len(), 1);
        assert_eq!(p.consts, [Fq::ZERO]);
        // No band is evaluated, even though the band's input slot is retained.
        let mut answer = [Fq::ONE; 8];
        eval_window(&p, &[&[]], [&[]; LOCALS], 0, 8, 0, &mut answer);
        assert_eq!(answer, [Fq::ZERO; 8]);
    }

    #[test]
    fn randomized_programs_match_without_folding_with_reused_registers() {
        let mut rng = ChaCha20Rng::from_seed([83; 32]);
        let inputs: Vec<_> = (0..128).map(|_| Fq::random(&mut rng)).collect();
        for trial in 0..64 {
            let mut plain = Builder::<Fq>::with_optimization(false);
            let mut folded = Builder::<Fq>::with_optimization(true);
            let mut values = Vec::new();
            for c in [Fq::ZERO, Fq::ONE, -Fq::ONE, Fq::random(&mut rng)] {
                values.push((plain.constant(c), folded.constant(c)));
            }
            values.push((plain.band(0, 0), folded.band(0, 0)));
            values.push((plain.local(LOCAL_L0), folded.local(LOCAL_L0)));
            for _ in 0..256 {
                let (a, fa) = values[rng.next_u32() as usize % values.len()];
                let (b, fb) = values[rng.next_u32() as usize % values.len()];
                let v = match rng.next_u32() % 6 {
                    0 => (plain.neg(a), folded.neg(fa)),
                    1 => (plain.sub(a, b), folded.sub(fa, fb)),
                    2 | 3 => (plain.add(a, b), folded.add(fa, fb)),
                    _ => (plain.mul(a, b), folded.mul(fa, fb)),
                };
                values.push(v);
            }
            // Sum many roots, keeping both long-lived aliases and dead branches.
            let mut root = values[0];
            for &(a, fa) in values.iter().skip(8).step_by(3) {
                root = (plain.add(root.0, a), folded.add(root.1, fa));
            }
            let (p, expected) = evaluate(plain, root.0, &inputs);
            let (f, actual) = evaluate(folded, root.1, &inputs);
            assert_eq!(actual, expected, "random DAG {trial}");
            assert!(f.ops.len() < p.ops.len());
        }
    }
}
