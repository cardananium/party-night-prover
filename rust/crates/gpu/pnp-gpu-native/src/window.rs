//! Shared admission and exact CPU oracle for native numerator kernels.
use ff::Field;
use midnight_curves::Fq;
use pnp_domain::window::{
    WOp, WindowCall, LOCALS, OP_ADD, OP_BAND, OP_CONST, OP_LOCAL, OP_MUL, OP_NEG, OP_SUB,
};
use rayon::prelude::*;
use std::{collections::VecDeque, time::Instant};

pub const MAX_REGS: usize = 128;

#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub calls: u64,
    pub declined: u64,
    pub calibrations: u64,
    pub mismatches: u64,
    pub failures: u64,
    pub gpu_wall_ms: f64,
    pub cpu_probe_ms: f64,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Shape {
    pub ops: Vec<WOp>,
    pub rotations: Vec<i32>,
    pub regs: usize,
    pub out: u16,
}

impl Shape {
    pub fn new(c: &WindowCall<'_>) -> Self {
        Self {
            ops: c.ops.to_vec(),
            rotations: c.rotations.to_vec(),
            regs: c.regs,
            out: c.out_reg,
        }
    }
    pub fn matches(&self, c: &WindowCall<'_>) -> bool {
        self.ops == c.ops
            && self.rotations == c.rotations
            && self.regs == c.regs
            && self.out == c.out_reg
    }
}

/// Borrowed inputs and their packed device layout. Parsing validates all
/// indexed accesses, including a halo that crosses the end of the domain.
pub struct Inputs<'a> {
    pub call: &'a WindowCall<'a>,
    pub consts: &'a [Fq],
    pub bands: Vec<&'a [Fq]>,
    pub locals: [&'a [Fq]; LOCALS],
    pub offsets: Vec<u32>,
    pub elements: usize,
}

unsafe fn slice<'a>(ptr: *const u8, len: usize) -> Option<&'a [Fq]> {
    if len == 0 {
        return Some(&[]);
    }
    if ptr.is_null()
        || !(ptr as usize).is_multiple_of(std::mem::align_of::<Fq>())
        || len > isize::MAX as usize / 32
    {
        return None;
    }
    Some(unsafe { std::slice::from_raw_parts(ptr.cast::<Fq>(), len) })
}

impl<'a> Inputs<'a> {
    /// # Safety
    /// The call's pointers denote live Fq buffers for their declared lengths;
    /// its output is exclusive until this call returns.
    pub unsafe fn parse(c: &'a WindowCall<'a>) -> Option<Self> {
        if c.n < 2
            || !c.n.is_power_of_two()
            || c.n > 1 << 30
            || c.base >= c.n
            || c.start >= c.n
            || c.rows == 0
            || c.rows > c.n
            || c.regs == 0
            || c.regs > MAX_REGS
            || c.out_reg as usize >= c.regs
            || c.ops.is_empty()
            // Bound native shader compilation and the first trial dispatch.
            // Larger row programs keep the established CPU evaluator.
            || c.ops.len() > 2048
            || c.bands.len() > 4096
            || c.out.is_null()
            || !(c.out as usize).is_multiple_of(std::mem::align_of::<Fq>())
        {
            return None;
        }
        let consts = unsafe { slice(c.consts, c.consts_len)? };
        let bands: Vec<_> = c
            .bands
            .iter()
            .map(|&(p, n)| unsafe { slice(p, n) })
            .collect::<Option<_>>()?;
        let mut locals = [&[][..]; LOCALS];
        for (i, ptr) in c.locals.iter().enumerate() {
            locals[i] = unsafe { slice(*ptr, c.rows)? };
        }
        let mut used = vec![false; bands.len()];
        let mut initialized = vec![false; c.regs];
        for op in c.ops {
            if op.dst as usize >= c.regs {
                return None;
            }
            match op.code {
                OP_CONST if (op.c as usize) < consts.len() => {}
                OP_LOCAL if (op.c as usize) < LOCALS => {}
                OP_BAND if (op.c as usize) < bands.len() && (op.a as usize) < c.rotations.len() => {
                    let first = (c.start as u32)
                        .wrapping_add(c.rotations[op.a as usize] as u32)
                        .wrapping_sub(c.base as u32) as usize
                        & (c.n - 1);
                    let max = if first + c.rows <= c.n {
                        first + c.rows - 1
                    } else {
                        c.n - 1
                    };
                    if max >= bands[op.c as usize].len() {
                        return None;
                    }
                    used[op.c as usize] = true;
                }
                OP_NEG if initialized.get(op.a as usize) == Some(&true) => {}
                OP_ADD | OP_SUB | OP_MUL
                    if initialized.get(op.a as usize) == Some(&true)
                        && initialized.get(op.b as usize) == Some(&true) => {}
                _ => return None,
            }
            initialized[op.dst as usize] = true;
        }
        if !initialized[c.out_reg as usize] {
            return None;
        }
        let mut elements = consts.len().checked_add(LOCALS.checked_mul(c.rows)?)?;
        let mut offsets: Vec<u32> = (0..LOCALS)
            .map(|i| u32::try_from(consts.len() + i * c.rows))
            .collect::<Result<_, _>>()
            .ok()?;
        for (band, used) in bands.iter().zip(used) {
            offsets.push(if used {
                u32::try_from(elements).ok()?
            } else {
                u32::MAX
            });
            if used {
                elements = elements.checked_add(band.len())?;
            }
        }
        u32::try_from(elements).ok()?;
        Some(Self {
            call: c,
            consts,
            bands,
            locals,
            offsets,
            elements,
        })
    }

    pub fn bytes(&self, probe: bool) -> Option<u64> {
        let cpu_regs = self.call.regs.checked_mul(rayon::current_num_threads())?;
        let fields = self
            .elements
            .checked_add(self.call.rows.checked_mul(if probe { 2 } else { 1 })?)?
            .checked_add(cpu_regs)?;
        (fields as u64)
            .checked_mul(32)?
            .checked_add((self.offsets.len() * 4 + self.call.ops.len() * 16) as u64)
    }

    pub fn pack_into(&self, out: &mut [Fq]) {
        assert_eq!(out.len(), self.elements);
        out[..self.consts.len()].copy_from_slice(self.consts);
        for i in 0..LOCALS {
            let start = self.offsets[i] as usize;
            out[start..start + self.call.rows].copy_from_slice(self.locals[i]);
        }
        for (i, band) in self.bands.iter().enumerate() {
            let off = self.offsets[LOCALS + i];
            if off != u32::MAX {
                out[off as usize..off as usize + band.len()].copy_from_slice(band);
            }
        }
    }

    pub fn reference(&self, out: &mut [Fq]) {
        let c = self.call;
        let ops = c.ops;
        let rotations = c.rotations;
        let (base, start, mask, regs, out_reg) = (c.base, c.start, c.n - 1, c.regs, c.out_reg);
        // Capture typed borrows only: the type-erased call's raw pointers need
        // not be Send/Sync to evaluate its independent rows on the CPU pool.
        let (consts, bands, locals) = (self.consts, &self.bands, &self.locals);
        out.par_chunks_mut(1024)
            .enumerate()
            .for_each(|(chunk_i, chunk)| {
                let mut regs = vec![Fq::ZERO; regs];
                for (i, value) in chunk.iter_mut().enumerate() {
                    let row = chunk_i * 1024 + i;
                    for op in ops {
                        let r = match op.code {
                            OP_CONST => consts[op.c as usize],
                            OP_BAND => {
                                let off = (start as u32)
                                    .wrapping_add(row as u32)
                                    .wrapping_add(rotations[op.a as usize] as u32)
                                    .wrapping_sub(base as u32)
                                    as usize
                                    & mask;
                                bands[op.c as usize][off]
                            }
                            OP_LOCAL => locals[op.c as usize][row],
                            OP_NEG => -regs[op.a as usize],
                            OP_ADD => regs[op.a as usize] + regs[op.b as usize],
                            OP_SUB => regs[op.a as usize] - regs[op.b as usize],
                            OP_MUL => regs[op.a as usize] * regs[op.b as usize],
                            _ => unreachable!(),
                        };
                        regs[op.dst as usize] = r;
                    }
                    *value = regs[out_reg as usize];
                }
            });
    }
}

pub trait Kernel {
    type Error;
    fn execute(&mut self, input: &Inputs<'_>) -> Result<(), Self::Error>;
    fn output(&self) -> &[Fq];
}

struct Decision {
    shape: Shape,
    rows: usize,
    elements: usize,
    threads: usize,
    ms: u64,
    take: bool,
}

#[derive(Default)]
pub struct Policy {
    decisions: VecDeque<Decision>,
    dead: bool,
    pub stats: Stats,
}

impl Policy {
    pub fn disable(&mut self) {
        self.dead = true;
    }
    /// A shape the device had no room for: declined from now on, as one
    /// whose probe the device lost, without the probe's CPU pass — the
    /// device stays, for the shapes it has room for. (`force` asks the
    /// device whatever was decided, as it does of a lost probe.) The
    /// refusal may have been of the moment — the host's headroom, not the
    /// device's GPU memory budget — and the shape is declined all the same until
    /// sixteen newer decisions push this one out or the backend is built
    /// anew: a window the CPU does is slower, not wrong, and asking again
    /// costs the probe's CPU pass each time.
    pub fn refuse(&mut self, input: &Inputs<'_>, submission_ms: u64) {
        let c = input.call;
        let threads = rayon::current_num_threads();
        self.decisions.retain(|d| {
            !(d.rows == c.rows
                && d.elements == input.elements
                && d.threads == threads
                && d.ms == submission_ms
                && d.shape.matches(c))
        });
        if self.decisions.len() == 16 {
            self.decisions.pop_front();
        }
        self.decisions.push_back(Decision {
            shape: Shape::new(c),
            rows: c.rows,
            elements: input.elements,
            threads,
            ms: submission_ms,
            take: false,
        });
    }
    pub fn run<K: Kernel>(
        &mut self,
        kernel: &mut K,
        input: &Inputs<'_>,
        budget: u64,
        submission_ms: u64,
    ) -> Result<bool, K::Error> {
        let mode = std::env::var("PNP_NATIVE_WINDOW").unwrap_or_else(|_| "auto".into());
        let c = input.call;
        let threads = rayon::current_num_threads();
        let force = mode == "force";
        let decision = self
            .decisions
            .iter()
            .find(|d| {
                d.rows == c.rows
                    && d.elements == input.elements
                    && d.threads == threads
                    && d.ms == submission_ms
                    && d.shape.matches(c)
            })
            .map(|d| d.take);
        let probe = !force && decision.is_none();
        if self.dead
            || mode == "off"
            || (!force && (c.rows < 1024 || decision == Some(false)))
            || input.bytes(probe).is_none_or(|b| b > budget)
        {
            self.stats.declined += 1;
            return Ok(false);
        }
        let cpu = if probe {
            let mut result = vec![Fq::ZERO; c.rows];
            let now = Instant::now();
            input.reference(&mut result);
            let ms = now.elapsed().as_secs_f64() * 1e3;
            self.stats.cpu_probe_ms += ms;
            self.stats.calibrations += 1;
            Some((result, ms))
        } else {
            None
        };
        let mut gpu_ms = 0.0;
        for _ in 0..if probe { 2 } else { 1 } {
            let now = Instant::now();
            if let Err(e) = kernel.execute(input) {
                self.stats.failures += 1;
                return Err(e);
            }
            gpu_ms = now.elapsed().as_secs_f64() * 1e3;
            self.stats.gpu_wall_ms += gpu_ms;
            if let Some((reference, _)) = &cpu {
                if reference != kernel.output() {
                    self.stats.mismatches += 1;
                    self.dead = true;
                    return Ok(false);
                }
            }
        }
        if let Some((mut reference, cpu_ms)) = cpu {
            // A sample that loses is taken again, up to `probe_samples()`
            // in all (`ntt::probe_samples` says why): a window the
            // device loses on a cold start is lost for the process.
            let mut samples = 1;
            let take = loop {
                let now = Instant::now();
                reference.copy_from_slice(kernel.output());
                std::hint::black_box(&reference);
                let copy_ms = now.elapsed().as_secs_f64() * 1e3;
                gpu_ms += copy_ms;
                self.stats.gpu_wall_ms += copy_ms;
                // The reference interpreter may be slower than the original row
                // loop; require a material margin before enabling a new shape.
                let take = gpu_ms < cpu_ms * 0.65
                    && (submission_ms == 0 || gpu_ms <= submission_ms as f64);
                if take || samples >= crate::ntt::probe_samples() {
                    break take;
                }
                let now = Instant::now();
                if let Err(e) = kernel.execute(input) {
                    self.stats.failures += 1;
                    return Err(e);
                }
                gpu_ms = now.elapsed().as_secs_f64() * 1e3;
                self.stats.gpu_wall_ms += gpu_ms;
                // `reference` is the validated result: every later output
                // is held to it too.
                if &reference[..] != kernel.output() {
                    self.stats.mismatches += 1;
                    self.dead = true;
                    return Ok(false);
                }
                samples += 1;
            };
            if self.decisions.len() == 16 {
                self.decisions.pop_front();
            }
            self.decisions.push_back(Decision {
                shape: Shape::new(c),
                rows: c.rows,
                elements: input.elements,
                threads,
                ms: submission_ms,
                take,
            });
            if std::env::var_os("PNP_TRACE_STAGES").is_some() {
                eprintln!("PNP_NATIVE_WINDOW_PROBE rows={} ops={} regs={} cpu_ms={cpu_ms:.3} gpu_ms={gpu_ms:.3} take={take} samples={samples}", c.rows, c.ops.len(), c.regs);
            }
            if !take {
                self.stats.declined += 1;
                return Ok(false);
            }
        }
        let now = Instant::now();
        unsafe {
            std::ptr::copy_nonoverlapping(kernel.output().as_ptr(), c.out.cast::<Fq>(), c.rows);
        }
        self.stats.gpu_wall_ms += now.elapsed().as_secs_f64() * 1e3;
        self.stats.calls += 1;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The window probe takes a losing sample again, as the transform
    /// probe does (`ntt::probe_samples`): a stand-in device that
    /// sleeps what its script says a call and holds the right answer, over
    /// a program heavy enough for the CPU's side to take milliseconds —
    /// forty-eight squarings of a local a row, 16 384 rows.
    #[test]
    fn a_window_probe_asks_a_losing_device_again_and_a_winning_one_once() {
        struct Scripted {
            right: Vec<Fq>,
            out: Vec<Fq>,
            sleeps_ms: Vec<u64>,
            wrong_from: usize,
            calls: usize,
        }
        impl Kernel for Scripted {
            type Error = ();
            fn execute(&mut self, _: &Inputs<'_>) -> Result<(), ()> {
                let ms = self
                    .sleeps_ms
                    .get(self.calls)
                    .or(self.sleeps_ms.last())
                    .copied()
                    .unwrap_or(0);
                self.calls += 1;
                std::thread::sleep(std::time::Duration::from_millis(ms));
                self.out.copy_from_slice(&self.right);
                if self.calls >= self.wrong_from {
                    self.out[0] += Fq::ONE;
                }
                Ok(())
            }
            fn output(&self) -> &[Fq] {
                &self.out
            }
        }
        assert_eq!(crate::ntt::probe_samples(), 4, "the test is of the default");
        const ROWS: usize = 1 << 14;
        let mut ops = vec![WOp {
            code: OP_LOCAL,
            dst: 0,
            a: 0,
            b: 0,
            c: 0,
        }];
        for i in 0..48u16 {
            ops.push(WOp {
                code: OP_MUL,
                dst: (i + 1) % 2,
                a: i % 2,
                b: i % 2,
                c: 0,
            });
        }
        let consts = [Fq::ONE];
        let locals: Vec<Fq> = (0..ROWS as u64).map(|i| Fq::from(3 * i + 2)).collect();
        let mut out = vec![Fq::ZERO; ROWS];
        let call = WindowCall {
            ops: &ops,
            consts: consts.as_ptr().cast(),
            consts_len: 1,
            rotations: &[],
            regs: 2,
            out_reg: 0,
            bands: &[],
            locals: [locals.as_ptr().cast(); LOCALS],
            base: 0,
            n: ROWS,
            start: 0,
            rows: ROWS,
            out: out.as_mut_ptr().cast(),
        };
        let input = unsafe { Inputs::parse(&call).unwrap() };
        let mut right = vec![Fq::ZERO; ROWS];
        input.reference(&mut right);
        assert_ne!(right[1], right[2], "the program computes something a row");
        let device = |sleeps_ms: &[u64]| Scripted {
            right: right.clone(),
            out: vec![Fq::ZERO; ROWS],
            sleeps_ms: sleeps_ms.to_vec(),
            wrong_from: usize::MAX,
            calls: 0,
        };
        let budget = 1u64 << 30;
        // Woken a moment ago: slow twice, then what it is.
        let (mut p, mut k) = (Policy::default(), device(&[300, 300, 0]));
        assert!(
            p.run(&mut k, &input, budget, 0).unwrap(),
            "the third call answers for the device"
        );
        assert_eq!(
            k.calls, 3,
            "the warm-up, the sample that lost, the sample that won"
        );
        assert_eq!(
            (p.stats.calibrations, p.stats.declined, p.stats.mismatches),
            (1, 0, 0)
        );
        // One that wins at once: the warm-up and one sample, as before.
        let (mut p, mut k) = (Policy::default(), device(&[0]));
        assert!(p.run(&mut k, &input, budget, 0).unwrap());
        assert_eq!(k.calls, 2);
        // One that loses every time: the warm-up and four samples, then
        // "slower" for this shape, and nothing asked of it after that.
        let (mut p, mut k) = (Policy::default(), device(&[300]));
        assert!(!p.run(&mut k, &input, budget, 0).unwrap());
        assert_eq!(k.calls, 5);
        assert!(!p.run(&mut k, &input, budget, 0).unwrap());
        assert_eq!(k.calls, 5);
        assert_eq!(p.stats.declined, 2);
        // Right in the warm-up and the first sample, wrong from the third
        // call: a later sample's answer is held to the reference too, and
        // the device is retired; the caller's rows are untouched.
        let (mut p, mut k) = (Policy::default(), device(&[300]));
        k.wrong_from = 3;
        assert_eq!(out, right, "the winning devices above delivered the rows");
        out.fill(Fq::ZERO);
        assert!(!p.run(&mut k, &input, budget, 0).unwrap());
        assert_eq!(k.calls, 3);
        assert_eq!(p.stats.mismatches, 1);
        assert!(!p.run(&mut k, &input, budget, 0).unwrap());
        assert_eq!(k.calls, 3, "retired: nothing more is asked of it");
        assert_eq!(out, vec![Fq::ZERO; ROWS]);
    }

    /// A shape the device had no room for is declined from then on — no
    /// kernel call, no CPU pass of a probe — and the device keeps another
    /// shape; a device switched off keeps none.
    #[test]
    fn a_refused_shape_is_declined_and_the_device_keeps_the_others() {
        struct NoRoom {
            right: Vec<Fq>,
            room_for_rows: usize,
            calls: usize,
        }
        impl Kernel for NoRoom {
            type Error = &'static str;
            fn execute(&mut self, input: &Inputs<'_>) -> Result<(), &'static str> {
                self.calls += 1;
                if input.call.rows > self.room_for_rows {
                    return Err("no room");
                }
                // The answer is computed once a shape: every later call
                // holds it already, which is how this stand-in is faster
                // than the CPU and wins its probe.
                if self.right.len() != input.call.rows {
                    self.right.resize(input.call.rows, Fq::ZERO);
                    input.reference(&mut self.right);
                }
                Ok(())
            }
            fn output(&self) -> &[Fq] {
                &self.right
            }
        }
        // The serial lock of this module's tests is the variable itself:
        // both read it as "auto", and neither is in force mode.
        let saved = std::env::var_os("PNP_NATIVE_WINDOW");
        std::env::set_var("PNP_NATIVE_WINDOW", "auto");
        // Heavy enough a row that the CPU's pass takes milliseconds, which
        // the stand-in's later calls — it holds the answer after the first
        // of a shape — do not.
        let mut ops = vec![WOp {
            code: OP_LOCAL,
            dst: 0,
            a: 0,
            b: 0,
            c: 0,
        }];
        for i in 0..48u16 {
            ops.push(WOp {
                code: OP_MUL,
                dst: (i + 1) % 2,
                a: i % 2,
                b: i % 2,
                c: 0,
            });
        }
        let consts = [Fq::ONE];
        const BIG: usize = 1 << 14;
        let locals: Vec<Fq> = (0..BIG as u64).map(|i| Fq::from(5 * i + 3)).collect();
        let mut out = vec![Fq::ZERO; BIG];
        let call = |rows: usize, out: &mut [Fq]| WindowCall {
            ops: &ops,
            consts: consts.as_ptr().cast(),
            consts_len: 1,
            rotations: &[],
            regs: 2,
            out_reg: 0,
            bands: &[],
            locals: [locals.as_ptr().cast(); LOCALS],
            base: 0,
            n: BIG,
            start: 0,
            rows,
            out: out.as_mut_ptr().cast(),
        };
        let budget = 1u64 << 30;
        let mut kernel = NoRoom {
            right: Vec::new(),
            room_for_rows: BIG / 2,
            calls: 0,
        };
        let mut policy = Policy::default();
        let big = call(BIG, &mut out);
        let big_input = unsafe { Inputs::parse(&big).unwrap() };
        // The first window of the large shape: the probe's CPU pass, then
        // the device says it has no room.
        assert_eq!(
            policy.run(&mut kernel, &big_input, budget, 0),
            Err("no room")
        );
        assert_eq!(
            (
                kernel.calls,
                policy.stats.calibrations,
                policy.stats.failures,
                policy.stats.declined
            ),
            (1, 1, 1, 0)
        );
        policy.refuse(&big_input, 0);
        // From then on: declined at once.
        for n in 1..=3 {
            assert_eq!(policy.run(&mut kernel, &big_input, budget, 0), Ok(false));
            assert_eq!(
                (
                    kernel.calls,
                    policy.stats.calibrations,
                    policy.stats.declined
                ),
                (1, 1, n),
                "nothing asked of the device, no CPU pass"
            );
        }
        // Refused twice is one decision, not two of the sixteen.
        policy.refuse(&big_input, 0);
        assert_eq!(policy.decisions.len(), 1);
        // Another budget is another question.
        assert_eq!(
            policy.run(&mut kernel, &big_input, budget, 16),
            Err("no room")
        );
        assert_eq!(kernel.calls, 2);
        // The shape the device has room for is its own decision.
        let mut small_out = vec![Fq::ZERO; BIG / 2];
        let small = call(BIG / 2, &mut small_out);
        let small_input = unsafe { Inputs::parse(&small).unwrap() };
        let mut want = vec![Fq::ZERO; BIG / 2];
        small_input.reference(&mut want);
        let before = kernel.calls;
        assert_eq!(
            policy.run(&mut kernel, &small_input, budget, 0),
            Ok(true),
            "the device has it"
        );
        assert!(kernel.calls > before, "the device was asked");
        assert_eq!(policy.stats.mismatches, 0);
        assert_eq!(small_out, want);
        // And keeps it: the next window of the shape is the device's with
        // one call.
        small_out.fill(Fq::ZERO);
        let before = kernel.calls;
        assert_eq!(policy.run(&mut kernel, &small_input, budget, 0), Ok(true));
        assert_eq!((kernel.calls, &small_out), (before + 1, &want));
        // Switched off, it is asked nothing.
        policy.disable();
        let before = (kernel.calls, policy.stats.declined);
        small_out.fill(Fq::ZERO);
        assert_eq!(policy.run(&mut kernel, &small_input, budget, 0), Ok(false));
        assert_eq!(
            (kernel.calls, policy.stats.declined),
            (before.0, before.1 + 1)
        );
        assert_eq!(
            small_out,
            vec![Fq::ZERO; BIG / 2],
            "and the caller's rows are untouched"
        );
        match saved {
            Some(v) => std::env::set_var("PNP_NATIVE_WINDOW", v),
            None => std::env::remove_var("PNP_NATIVE_WINDOW"),
        }
    }

    #[test]
    fn a_wrong_result_never_reaches_the_caller_and_retires_the_kernel() {
        struct Wrong(Vec<Fq>);
        impl Kernel for Wrong {
            type Error = ();
            fn execute(&mut self, _: &Inputs<'_>) -> Result<(), ()> {
                Ok(())
            }
            fn output(&self) -> &[Fq] {
                &self.0
            }
        }
        let saved = std::env::var_os("PNP_NATIVE_WINDOW");
        std::env::set_var("PNP_NATIVE_WINDOW", "auto");
        let ops = [WOp {
            code: OP_CONST,
            dst: 0,
            a: 0,
            b: 0,
            c: 0,
        }];
        let consts = [Fq::ONE];
        let locals = vec![Fq::ONE; 1024];
        let mut out = vec![-Fq::ONE; 1024];
        let call = WindowCall {
            ops: &ops,
            consts: consts.as_ptr().cast(),
            consts_len: 1,
            rotations: &[],
            regs: 1,
            out_reg: 0,
            bands: &[],
            locals: [locals.as_ptr().cast(); LOCALS],
            base: 0,
            n: 1024,
            start: 0,
            rows: 1024,
            out: out.as_mut_ptr().cast(),
        };
        let input = unsafe { Inputs::parse(&call).unwrap() };
        let mut policy = Policy::default();
        let mut kernel = Wrong(vec![Fq::ZERO; 1024]);
        assert!(!policy.run(&mut kernel, &input, 1 << 20, 0).unwrap());
        assert_eq!(out, vec![-Fq::ONE; 1024]);
        assert_eq!(policy.stats.mismatches, 1);
        kernel.0.fill(Fq::ONE);
        assert!(!policy.run(&mut kernel, &input, 1 << 20, 0).unwrap());
        assert_eq!(policy.stats.calls, 0);
        if let Some(v) = saved {
            std::env::set_var("PNP_NATIVE_WINDOW", v);
        } else {
            std::env::remove_var("PNP_NATIVE_WINDOW");
        }
    }
}
