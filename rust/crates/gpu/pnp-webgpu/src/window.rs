//! The numerator window on the device: `shaders/window_kernel.wgsl`, one
//! thread per row of a window running the row loop's program
//! (`pnp_prover::window::WindowProgram`) over the window's bands.
//!
//! Why it exists: at k=25 in Chrome with the transforms and the MSMs on
//! the device, the numerator's windows are 565 s of compute on eight wasm
//! threads — the largest stretch left on the CPU. The program's ops are
//! the row loop's field operations, which are exact, so the window's rows
//! are the row loop's rows whichever side wrote them; `tests/window.rs`
//! holds the kernel to a CPU interpretation of the same program, and
//! `pnp-prover`'s window test holds the program to the row loop.
//!
//! The shape of a call: the program (ops and rotations) and the constants
//! go up — small, once per window — the bands and the locals go up through
//! staging views the host fills (one copy in, from the ring in the
//! browser), one dispatch of `rows` threads runs, and the output comes
//! back through the staging buffer. One submission per window, like one
//! transform.
//!
//! Two pieces in flight: the output and its staging buffer
//! come in two slots, so a second piece can be encoded and submitted while
//! the first's readback is still mapping — the inputs are single buffers,
//! because the queue orders their writes after the earlier dispatch
//! ([`Gpu::window_submit_async`](crate::WebgpuBackend::window_submit_async),
//! [`window_finish_async`](crate::WebgpuBackend::window_finish_async)). A
//! third piece before the first is finished is refused.
use crate::gpu::{Encoded, Gpu, GpuError, Grow};
use std::borrow::Cow;

/// Threads per workgroup, `WGW` in the shader.
const WG: u32 = 64;
/// The register file the module is built with: a program past it is
/// refused. The deployed circuits take 80 (zswap) and 40 (dust) registers.
pub const WINDOW_REGS: u32 = 128;
/// Rotation slots the kernel holds, `WP_MAXROT` in the shader.
pub const WINDOW_MAX_ROTATIONS: usize = 16;

/// What one window call carries besides its elements: the program's shape
/// and the window's place in the column. Counts are in elements.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowShape {
    /// Ops in the program.
    pub ops: usize,
    /// Constants the program loads.
    pub consts: usize,
    /// Rotation slots.
    pub rotations: usize,
    /// Bands the window carries, each `band_rows` elements.
    pub bands: usize,
    /// Rows per band.
    pub band_rows: usize,
    /// Rows of the window: locals and output are this many elements each.
    pub rows: usize,
    /// The bands' global row at index 0.
    pub base: u32,
    /// The window's first global row.
    pub start: u32,
    /// `n − 1` for the column's `n` rows (a power of two).
    pub mask: u32,
    /// Registers the program needs.
    pub regs: u32,
    /// The register holding the row's value.
    pub out_reg: u32,
}

/// Slots of output and staging a [`Window`] holds: pieces that may be in
/// flight at once.
pub const WINDOW_SLOTS: usize = 2;

impl WindowShape {
    /// The shape as the ring carries it: 16 words, in this order. Word 11
    /// is the ring's, not the device's: where the piece's output goes in
    /// the ring (`pnp-ring.mjs`'s `windowSlots`), which `from_words`
    /// ignores.
    pub const WORDS: usize = 16;

    /// Encode as the ring's 16 words.
    pub fn to_words(&self) -> [u32; Self::WORDS] {
        [
            self.ops as u32,
            self.consts as u32,
            self.rotations as u32,
            self.bands as u32,
            self.band_rows as u32,
            self.rows as u32,
            self.base,
            self.start,
            self.mask,
            self.regs,
            self.out_reg,
            0,
            0,
            0,
            0,
            0,
        ]
    }

    /// Decode the ring's 16 words.
    pub fn from_words(w: &[u32]) -> Option<WindowShape> {
        if w.len() < Self::WORDS {
            return None;
        }
        Some(WindowShape {
            ops: w[0] as usize,
            consts: w[1] as usize,
            rotations: w[2] as usize,
            bands: w[3] as usize,
            band_rows: w[4] as usize,
            rows: w[5] as usize,
            base: w[6],
            start: w[7],
            mask: w[8],
            regs: w[9],
            out_reg: w[10],
        })
    }

    /// Words of program (ops then rotations), constants, bands, locals and
    /// output a call of this shape moves.
    pub fn prog_words(&self) -> usize {
        self.ops * 4 + self.rotations
    }
    /// Words of constants.
    pub fn const_words(&self) -> usize {
        self.consts * 8
    }
    /// Words of bands.
    pub fn band_words(&self) -> usize {
        self.bands * self.band_rows * 8
    }
    /// Words of locals (four per row).
    pub fn local_words(&self) -> usize {
        4 * self.rows * 8
    }
    /// Words of output.
    pub fn out_words(&self) -> usize {
        self.rows * 8
    }
}

/// The device half of the window: its pipeline and buffers.
pub(crate) struct Window {
    bgl: wgpu::BindGroupLayout,
    pipeline: wgpu::ComputePipeline,
    prog: Grow,
    consts: Grow,
    bands: Grow,
    locals: Grow,
    out: [Grow; WINDOW_SLOTS],
    params: wgpu::Buffer,
    staging: [Grow; WINDOW_SLOTS],
    /// Slots whose readback is in flight (`encode_with` takes a free one,
    /// `release` frees it).
    busy: [bool; WINDOW_SLOTS],
}

impl Window {
    pub(crate) fn new(gpu: &Gpu) -> Window {
        let device = &gpu.device;
        let storage = |ro: bool, binding: u32| wgpu::BindGroupLayoutEntry {
            binding,
            visibility: wgpu::ShaderStages::COMPUTE,
            ty: wgpu::BindingType::Buffer {
                ty: wgpu::BufferBindingType::Storage { read_only: ro },
                has_dynamic_offset: false,
                min_binding_size: None,
            },
            count: None,
        };
        let bgl = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("pnp-webgpu window"),
            entries: &[
                storage(true, 0),  // prog
                storage(true, 1),  // consts
                storage(true, 2),  // bands
                storage(true, 3),  // locals
                storage(false, 4), // out
                wgpu::BindGroupLayoutEntry {
                    binding: 5,
                    visibility: wgpu::ShaderStages::COMPUTE,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: false,
                        min_binding_size: std::num::NonZeroU64::new(48),
                    },
                    count: None,
                },
            ],
        });
        let pl = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("pnp-webgpu window"),
            bind_group_layouts: &[Some(&bgl)],
            immediate_size: 0,
        });
        let module = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("pnp-webgpu window"),
            source: wgpu::ShaderSource::Wgsl(Cow::Owned(crate::shaders::window_module(
                gpu.kernels(),
                WINDOW_REGS,
            ))),
        });
        let pipeline = device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
            label: Some("k_window"),
            layout: Some(&pl),
            module: &module,
            entry_point: Some("k_window"),
            compilation_options: wgpu::PipelineCompilationOptions::default(),
            cache: None,
        });
        let params = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("pnp-webgpu window params"),
            size: 48,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let up = wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_DST;
        Window {
            bgl,
            pipeline,
            prog: Grow::new("pnp-webgpu window prog", up),
            consts: Grow::new("pnp-webgpu window consts", up),
            bands: Grow::new("pnp-webgpu window bands", up),
            locals: Grow::new("pnp-webgpu window locals", up),
            out: std::array::from_fn(|_| {
                Grow::new(
                    "pnp-webgpu window out",
                    wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_SRC,
                )
            }),
            params,
            staging: std::array::from_fn(|_| {
                Grow::new(
                    "pnp-webgpu window staging",
                    wgpu::BufferUsages::MAP_READ | wgpu::BufferUsages::COPY_DST,
                )
            }),
            busy: [false; WINDOW_SLOTS],
        }
    }

    /// The staging buffer `slot`'s `encode_with` copies into.
    pub(crate) fn staging(&self, slot: usize) -> &wgpu::Buffer {
        self.staging[slot].get()
    }

    /// The slot's readback is done: its output and staging may be reused.
    pub(crate) fn release(&mut self, slot: usize) {
        self.busy[slot] = false;
    }

    /// Bytes resident on the device for the last window.
    pub(crate) fn resident_bytes(&self) -> u64 {
        self.prog.size()
            + self.consts.size()
            + self.bands.size()
            + self.locals.size()
            + self
                .out
                .iter()
                .chain(self.staging.iter())
                .map(Grow::size)
                .sum::<u64>()
    }

    /// Whether no piece is in flight: every slot free.
    pub(crate) fn idle(&self) -> bool {
        !self.busy.iter().any(|b| *b)
    }

    /// Free everything but the pipeline. Nothing may be in flight.
    pub(crate) fn trim(&mut self) {
        self.prog.destroy();
        self.consts.destroy();
        self.bands.destroy();
        self.locals.destroy();
        for g in self.out.iter_mut().chain(self.staging.iter_mut()) {
            g.destroy();
        }
        self.busy = [false; WINDOW_SLOTS];
    }

    /// Whether a call of this shape fits the device: the register file,
    /// the rotation slots, and every buffer under the binding limit.
    pub(crate) fn check(gpu: &Gpu, shape: &WindowShape) -> Result<(), GpuError> {
        if shape.regs > WINDOW_REGS {
            return Err(GpuError::Unsupported(format!(
                "window: {} registers is past the kernel's {WINDOW_REGS}",
                shape.regs
            )));
        }
        if shape.rotations > WINDOW_MAX_ROTATIONS {
            return Err(GpuError::Unsupported(format!(
                "window: {} rotation slots is past the kernel's {WINDOW_MAX_ROTATIONS}",
                shape.rotations
            )));
        }
        if shape.out_reg >= shape.regs.max(1)
            || shape.rows == 0
            || shape.ops == 0
            || shape.bands == 0
            || shape.band_rows == 0
        {
            return Err(GpuError::Unsupported(
                "window: an empty or inconsistent shape".into(),
            ));
        }
        if (shape.mask + 1).count_ones() != 1 && shape.mask != u32::MAX {
            return Err(GpuError::Unsupported(
                "window: the column is not radix-two".into(),
            ));
        }
        let max: u64 = gpu.info().max_storage_buffer_binding_size;
        for (what, words) in [
            ("program", shape.prog_words()),
            ("constants", shape.const_words()),
            ("bands", shape.band_words()),
            ("locals", shape.local_words()),
            ("output", shape.out_words()),
        ] {
            let bytes = words as u64 * 4;
            if bytes > max {
                return Err(GpuError::Unsupported(format!(
                    "window: {bytes} bytes of {what} is past maxStorageBufferBindingSize = {max}"
                )));
            }
        }
        Ok(())
    }

    /// One window, encoded: the uploads, the dispatch, the copy to staging.
    /// `prog` is the ops (four words each) then the rotations, `consts` the
    /// constants (eight words each); the bands and the locals come through
    /// `fill_bands` and `fill_locals`, which write their bytes into the
    /// device's staging views — the one copy in. `Encoded::words` is the
    /// output's length; the slot is the output's and its staging's, busy
    /// until [`release`](Self::release). With every slot in flight the
    /// piece is refused: the caller finishes one first.
    pub(crate) fn encode_with(
        &mut self,
        gpu: &Gpu,
        shape: &WindowShape,
        prog: &[u32],
        consts: &[u32],
        fill_bands: impl FnOnce(&mut wgpu::QueueWriteBufferView),
        fill_locals: impl FnOnce(&mut wgpu::QueueWriteBufferView),
    ) -> Result<(Encoded, usize), GpuError> {
        Self::check(gpu, shape)?;
        if prog.len() != shape.prog_words() || consts.len() != shape.const_words() {
            return Err(GpuError::Unsupported(
                "window: the program or the constants are not the shape's size".into(),
            ));
        }
        let Some(slot) = self.busy.iter().position(|b| !b) else {
            return Err(GpuError::Unsupported(format!(
                "window: {WINDOW_SLOTS} pieces are already in flight"
            )));
        };
        let device = &gpu.device;
        let band_bytes = (shape.band_words() * 4) as u64;
        let local_bytes = (shape.local_words() * 4) as u64;
        let out_bytes = (shape.out_words() * 4) as u64;
        self.prog.ensure(device, (prog.len() * 4) as u64);
        self.consts.ensure(device, (consts.len() * 4) as u64);
        self.bands.ensure(device, band_bytes);
        self.locals.ensure(device, local_bytes);
        self.out[slot].ensure(device, out_bytes);
        self.staging[slot].ensure(device, out_bytes);
        gpu.queue
            .write_buffer(self.prog.get(), 0, crate::gpu::bytes_of_u32(prog));
        gpu.queue
            .write_buffer(self.consts.get(), 0, crate::gpu::bytes_of_u32(consts));
        {
            let size = std::num::NonZeroU64::new(band_bytes).expect("bands are not empty");
            let mut view = gpu
                .queue
                .write_buffer_with(self.bands.get(), 0, size)
                .ok_or_else(|| {
                    GpuError::Unsupported(format!(
                        "window: {band_bytes} bytes of bands cannot be staged"
                    ))
                })?;
            fill_bands(&mut view);
        }
        {
            let size = std::num::NonZeroU64::new(local_bytes).expect("rows are not empty");
            let mut view = gpu
                .queue
                .write_buffer_with(self.locals.get(), 0, size)
                .ok_or_else(|| {
                    GpuError::Unsupported(format!(
                        "window: {local_bytes} bytes of locals cannot be staged"
                    ))
                })?;
            fill_locals(&mut view);
        }
        let (gx, gy) = gpu.grid((shape.rows as u32).div_ceil(WG))?;
        let mut p = [0u8; 48];
        for (k, v) in [
            shape.rows as u32,
            shape.mask,
            shape.base,
            shape.start,
            shape.band_rows as u32,
            shape.ops as u32,
            shape.rotations as u32,
            shape.out_reg,
            gx,
            0,
            0,
            0,
        ]
        .into_iter()
        .enumerate()
        {
            p[4 * k..4 * k + 4].copy_from_slice(&v.to_le_bytes());
        }
        gpu.queue.write_buffer(&self.params, 0, &p);
        let bg = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("pnp-webgpu window"),
            layout: &self.bgl,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: self.prog.get().as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: self.consts.get().as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: self.bands.get().as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 3,
                    resource: self.locals.get().as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 4,
                    resource: self.out[slot].get().as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 5,
                    resource: self.params.as_entire_binding(),
                },
            ],
        });
        let mut enc = device.create_command_encoder(&wgpu::CommandEncoderDescriptor {
            label: Some("pnp-webgpu window"),
        });
        {
            let mut pass = enc.begin_compute_pass(&wgpu::ComputePassDescriptor {
                label: Some("pnp-webgpu window"),
                timestamp_writes: None,
            });
            pass.set_pipeline(&self.pipeline);
            pass.set_bind_group(0, &bg, &[]);
            pass.dispatch_workgroups(gx, gy, 1);
        }
        enc.copy_buffer_to_buffer(
            self.out[slot].get(),
            0,
            self.staging[slot].get(),
            0,
            out_bytes,
        );
        self.busy[slot] = true;
        Ok((
            Encoded {
                cmd: enc.finish(),
                words: shape.out_words(),
            },
            slot,
        ))
    }
}
