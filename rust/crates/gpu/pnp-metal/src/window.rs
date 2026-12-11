//! A native MSL numerator kernel specialized to the proof's register program.
use crate::{
    gpu::{Dispatch, Gpu, GpuError, SubmissionState},
    window_common::{Inputs, Kernel, Shape},
};
use midnight_curves::Fq;
use pnp_domain::window::{LOCALS, OP_ADD, OP_BAND, OP_CONST, OP_LOCAL, OP_MUL, OP_NEG, OP_SUB};
use std::{collections::VecDeque, fmt::Write, sync::Arc};

struct Program {
    shape: Shape,
    gpu: Gpu,
    pipeline: metal::ComputePipelineState,
}

pub(crate) struct Window {
    programs: VecDeque<Program>,
    state: Arc<SubmissionState>,
    data: Option<metal::Buffer>,
    meta: Option<metal::Buffer>,
    out: Option<metal::Buffer>,
    rows: usize,
}
unsafe impl Send for Window {}

impl Window {
    pub(crate) fn new(state: Arc<SubmissionState>) -> Self {
        Self {
            programs: VecDeque::new(),
            state,
            data: None,
            meta: None,
            out: None,
            rows: 0,
        }
    }
    pub(crate) fn trim(&mut self) {
        self.data = None;
        self.meta = None;
        self.out = None;
        self.rows = 0;
    }
    pub(crate) fn bytes(&self) -> u64 {
        [&self.data, &self.meta, &self.out]
            .into_iter()
            .filter_map(|x| x.as_ref())
            .map(|x| x.length())
            .sum()
    }
    fn exact(gpu: &Gpu, slot: &mut Option<metal::Buffer>, bytes: u64) -> Result<(), GpuError> {
        if slot.as_ref().is_none_or(|b| b.length() != bytes.max(4)) {
            *slot = None;
            *slot = Some(gpu.try_buf_zeroed(bytes)?);
        }
        Ok(())
    }
}

fn source(shape: &Shape) -> String {
    // Keep Montgomery multiply as a native function. Inlining its fully
    // unrolled 8x8 limbs hundreds of times makes compilation and instruction
    // memory dominate the row kernel on a phone.
    let mut src = include_str!("shaders/fr.metal")
        .replace("inline Fr fr_mul", "__attribute__((noinline)) Fr fr_mul");
    src.push_str("\nkernel void numerator_window(device const Fr* data [[buffer(0)]], device Fr* out [[buffer(1)]], device const uint* meta [[buffer(2)]], constant uint4& p [[buffer(3)]], uint row [[thread_position_in_grid]]) {\nif (row >= p.x) return;\nuint t = p.w + row;\n");
    for i in 0..shape.regs {
        writeln!(src, "Fr r{i};").unwrap();
    }
    for o in &shape.ops {
        let rhs = match o.code {
            OP_CONST => format!("data[{}u]", o.c),
            OP_LOCAL => format!("data[meta[{}u] + row]", o.c),
            OP_BAND => format!(
                "data[meta[{}u] + ((t + {}u - p.z) & (p.y - 1u))]",
                LOCALS + o.c as usize,
                shape.rotations[o.a as usize] as u32
            ),
            OP_NEG => format!("fr_sub(Fr{{}}, r{})", o.a),
            OP_ADD => format!("fr_add(r{}, r{})", o.a, o.b),
            OP_SUB => format!("fr_sub(r{}, r{})", o.a, o.b),
            OP_MUL => format!("fr_mul(r{}, r{})", o.a, o.b),
            _ => unreachable!(),
        };
        writeln!(src, "r{} = {rhs};", o.dst).unwrap();
    }
    writeln!(src, "out[row] = r{};\n}}", shape.out).unwrap();
    src
}

impl Kernel for Window {
    type Error = GpuError;
    fn execute(&mut self, input: &Inputs<'_>) -> Result<(), GpuError> {
        let index = self
            .programs
            .iter()
            .position(|p| p.shape.matches(input.call));
        let p = if let Some(i) = index {
            self.programs.remove(i).unwrap()
        } else {
            let shape = Shape::new(input.call);
            let mut gpu = Gpu::new(&source(&shape))?;
            gpu.submission_state = self.state.clone();
            let pipeline = gpu.pipeline("numerator_window")?;
            Program {
                shape,
                gpu,
                pipeline,
            }
        };
        if self.programs.len() == 4 {
            self.programs.pop_front();
        }
        self.programs.push_back(p);
        let p = self.programs.back().unwrap();
        let c = input.call;
        Self::exact(&p.gpu, &mut self.data, (input.elements * 32) as u64)?;
        Self::exact(&p.gpu, &mut self.meta, (input.offsets.len() * 4) as u64)?;
        Self::exact(&p.gpu, &mut self.out, (c.rows * 32) as u64)?;
        input.pack_into(unsafe {
            std::slice::from_raw_parts_mut(
                self.data.as_ref().unwrap().contents().cast::<Fq>(),
                input.elements,
            )
        });
        p.gpu.write(self.meta.as_ref().unwrap(), &input.offsets);
        Dispatch::new(&p.gpu, &p.pipeline, c.rows as u64)
            .buf(0, self.data.as_ref().unwrap())
            .buf(1, self.out.as_ref().unwrap())
            .buf(2, self.meta.as_ref().unwrap())
            .params(
                3,
                [c.rows as u32, c.n as u32, c.base as u32, c.start as u32],
            )
            .group(64.min(p.pipeline.max_total_threads_per_threadgroup()))
            .run()?;
        self.rows = c.rows;
        Ok(())
    }
    fn output(&self) -> &[Fq] {
        unsafe {
            std::slice::from_raw_parts(
                self.out.as_ref().unwrap().contents().cast::<Fq>(),
                self.rows,
            )
        }
    }
}
