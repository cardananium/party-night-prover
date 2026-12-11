//! The number-theoretic transform on the device: one block's in-memory FFT
//! (`pnp_domain::fft_with`) run as `shaders/ntt_kernels.wgsl`'s kernels.
//!
//! Why it exists: at k=22 on four wasm threads the paged prover's class
//! transforms are half the proof, and on eight browser threads with the
//! MSMs already on the GPU the numerator's remaining transforms are 45 % of
//! what is left. A DFT
//! is one function of its input, so a block transformed here is byte for
//! byte the CPU's; the differential test holds it there at every size.
//!
//! The shape of a call: the elements go up (`data`), the twiddle table for
//! (omega, n) goes up once and stays (`tw`), the bit-reversal permutes
//! `data` in place, pair by pair — multiplying each element by its input
//! twist `c · r^i` on the way when the transform has one ([`NttTwist`],
//! two small tables), which is how the four-step transform's coset twist,
//! its decomposition's twiddle and its output scale reach the device
//! instead of costing the host two multiplies an element — `log_n` stage
//! dispatches run in place there too, and `data` comes back through the
//! staging buffer: no second buffer of the block's size. One submission
//! per transform, like one MSM.
//! The agent and the ring carry the same words across the browser's agent
//! boundary (`bridge`), and `pnp-wasm` installs it as `pnp_domain`'s device
//! hook; natively the backend's `ntt_words` is the test's and the bench's
//! door.
use crate::gpu::{Encoded, Gpu, GpuError, Grow};
use crate::shaders::{Kernels, NttMul};
use std::borrow::Cow;

/// Threads per workgroup, `WGN` in the shader.
const WG: u32 = 64;
/// The largest `log_n` the parameter buffer has a slot for (one per stage
/// plus the permutation).
const MAX_LOG_N: u32 = 30;

/// A transform's input twist, `c · r^i` on element `i`, as the two tables
/// the permutation kernel multiplies by: `2^lo` entries `r^j` for
/// `j < 2^lo`, then `2^(log_n - lo)` entries `c · r^(j · 2^lo)` — element
/// `i` takes entry `i & (2^lo - 1)` of the first and `i >> lo` of the
/// second. Eight words an entry, the elements' form, one table after the
/// other in `words`; [`twist_tables`] builds them with `lo = ⌈log_n / 2⌉`
/// (the kernel takes any split). Two multiplies an element on the device
/// where the host would pay two of its own, and `O(√n)` words up instead
/// of `n`.
#[derive(Clone, Copy, Debug)]
pub struct NttTwist<'a> {
    pub lo: u32,
    pub words: &'a [u32],
}

/// The tables of [`NttTwist`] for the twist `c · r^i` of `2^log_n`
/// elements (`c`, `r` as 8 Montgomery words each): `(lo, words)` with
/// `lo = ⌈log_n / 2⌉`, `2^lo + 2^(log_n - lo)` entries.
pub fn twist_tables(c: &[u32; 8], r: &[u32; 8], log_n: u32) -> (u32, Vec<u32>) {
    use ff::Field;
    use midnight_curves::Fq;
    // SAFETY: as `twiddle_words`: `Fq` is 8 little-endian words in Montgomery form.
    let c: Fq = unsafe { std::mem::transmute::<[u32; 8], Fq>(*c) };
    let r: Fq = unsafe { std::mem::transmute::<[u32; 8], Fq>(*r) };
    let lo = log_n.div_ceil(2);
    let hi = log_n - lo;
    let mut out = Vec::with_capacity(((1usize << lo) + (1usize << hi)) * 8);
    let mut push = |v: Fq| {
        let words: [u32; 8] = unsafe { std::mem::transmute::<Fq, [u32; 8]>(v) };
        out.extend_from_slice(&words);
    };
    let mut acc = Fq::ONE;
    for _ in 0..1usize << lo {
        push(acc);
        acc *= r;
    }
    // `acc` is now `r^(2^lo)`, the high table's step.
    let step = acc;
    let mut acc = c;
    for _ in 0..1usize << hi {
        push(acc);
        acc *= step;
    }
    (lo, out)
}

/// The device half of a transform: its pipelines and buffers.
pub(crate) struct Ntt {
    bgl: wgpu::BindGroupLayout,
    bitrev: wgpu::ComputePipeline,
    stage: wgpu::ComputePipeline,
    data: Grow,
    /// The twiddle tables kept on the device, the most recently used last:
    /// each its `(omega, n)`, its buffer and the buffer's bytes. One by
    /// default; where requests of two roots or two sizes alternate (two
    /// proofs sharing the agent) every turn rebuilds `n/2` powers on this
    /// thread and uploads them ([`twiddle_words`]) unless more are kept.
    tws: Vec<(([u32; 8], usize), wgpu::Buffer, u64)>,
    /// How many tables are kept at most ([`Ntt::set_twiddle_room`]); 1 is
    /// the table of the transform before and no other.
    tw_tables: usize,
    /// The bytes the kept tables may take together; the table a transform
    /// needs is kept whatever its size.
    tw_room: u64,
    /// Tables built — a root or a size no kept table has — and the time
    /// building and uploading them took, in microseconds (0 where the
    /// target has no clock).
    tw_builds: u64,
    tw_build_us: u64,
    /// The input twist's tables ([`NttTwist`]), in the multiplier's form;
    /// a 32-byte placeholder when the transform has none.
    twist: Grow,
    params: wgpu::Buffer,
    align: u64,
    staging: Grow,
    /// The multiplier the module was built with; the twiddle table's form.
    mul: NttMul,
}

impl Ntt {
    pub(crate) fn new(gpu: &Gpu, mul: NttMul) -> Ntt {
        // The rolled module is `fr.wgsl`, 16-bit CIOS by 2^256: its table is
        // the plain one whatever was asked.
        let mul = if gpu.kernels() == Kernels::Rolled {
            NttMul::Cios16
        } else {
            mul
        };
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
            label: Some("pnp-webgpu ntt"),
            entries: &[
                storage(false, 0), // data
                storage(true, 2),  // tw
                storage(true, 4),  // twist
                wgpu::BindGroupLayoutEntry {
                    binding: 3,
                    visibility: wgpu::ShaderStages::COMPUTE,
                    ty: wgpu::BindingType::Buffer {
                        ty: wgpu::BufferBindingType::Uniform,
                        has_dynamic_offset: true,
                        min_binding_size: std::num::NonZeroU64::new(32),
                    },
                    count: None,
                },
            ],
        });
        let pl = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("pnp-webgpu ntt"),
            bind_group_layouts: &[Some(&bgl)],
            immediate_size: 0,
        });
        let module = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("pnp-webgpu ntt"),
            source: wgpu::ShaderSource::Wgsl(Cow::Owned(crate::shaders::ntt_module(
                gpu.kernels(),
                mul,
            ))),
        });
        let mk = |ep: &'static str| {
            device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
                label: Some(ep),
                layout: Some(&pl),
                module: &module,
                entry_point: Some(ep),
                compilation_options: wgpu::PipelineCompilationOptions::default(),
                cache: None,
            })
        };
        let align = (gpu.info().min_uniform_offset_alignment as u64).max(32);
        let params = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("pnp-webgpu ntt params"),
            size: align * (MAX_LOG_N as u64 + 1),
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        Ntt {
            bgl,
            bitrev: mk("k_ntt_bitrev"),
            stage: mk("k_ntt_stage"),
            // COPY_SRC: the result is copied from here to staging.
            data: Grow::new(
                "pnp-webgpu ntt data",
                wgpu::BufferUsages::STORAGE
                    | wgpu::BufferUsages::COPY_DST
                    | wgpu::BufferUsages::COPY_SRC,
            ),
            tws: Vec::new(),
            tw_tables: 1,
            tw_room: 0,
            tw_builds: 0,
            tw_build_us: 0,
            twist: Grow::new(
                "pnp-webgpu ntt twist",
                wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_DST,
            ),
            params,
            align,
            staging: Grow::new(
                "pnp-webgpu ntt staging",
                wgpu::BufferUsages::MAP_READ | wgpu::BufferUsages::COPY_DST,
            ),
            mul,
        }
    }

    /// The staging buffer the last `encode` copies into.
    pub(crate) fn staging(&self) -> &wgpu::Buffer {
        self.staging.get()
    }

    /// Bytes resident on the device: the last transform's buffers and every
    /// twiddle table kept.
    pub(crate) fn resident_bytes(&self) -> u64 {
        self.data.size() + self.twiddle_bytes() + self.twist.size() + self.staging.size()
    }

    /// The kept twiddle tables' bytes.
    fn twiddle_bytes(&self) -> u64 {
        self.tws.iter().map(|t| t.2).sum()
    }

    /// How many twiddle tables to keep and in how many bytes together
    /// (`tables` of at least 1; the table a transform needs is kept whatever
    /// `bytes` says). Tables past the new room go now, the least recently
    /// used first.
    pub(crate) fn set_twiddle_room(&mut self, tables: usize, bytes: u64) {
        self.tw_tables = tables.max(1);
        self.tw_room = bytes;
        while self.tws.len() > 1
            && (self.tws.len() > self.tw_tables || self.twiddle_bytes() > self.tw_room)
        {
            self.tws.remove(0).1.destroy();
        }
    }

    /// `(tables built, microseconds building and uploading them)` since
    /// this transform was made.
    pub(crate) fn twiddle_stats(&self) -> (u64, u64) {
        (self.tw_builds, self.tw_build_us)
    }

    /// The table for `(omega, n)` at the end of the kept ones: the one a
    /// transform before left, or built now — into the least recently used
    /// table's buffer where the room is taken and that buffer is large
    /// enough, as the one table of before was rewritten in place.
    fn twiddles(&mut self, gpu: &Gpu, omega: &[u32; 8], n: usize) {
        let key = (*omega, n);
        if let Some(i) = self.tws.iter().position(|t| t.0 == key) {
            let hit = self.tws.remove(i);
            self.tws.push(hit);
            return;
        }
        let timer = crate::Timer::start();
        let tw = twiddle_words(omega, n, self.mul);
        let bytes = (tw.len() * 4) as u64;
        let alloc = crate::gpu::grow_to(bytes).expect("buffer size overflow");
        let mut reuse = None;
        while !self.tws.is_empty()
            && (self.tws.len() >= self.tw_tables || self.twiddle_bytes() + alloc > self.tw_room)
        {
            let old = self.tws.remove(0);
            match reuse {
                None if old.2 >= alloc => reuse = Some((old.1, old.2)),
                _ => old.1.destroy(),
            }
        }
        let (buffer, size) = reuse.unwrap_or_else(|| {
            let buffer = gpu.device.create_buffer(&wgpu::BufferDescriptor {
                label: Some("pnp-webgpu ntt twiddles"),
                size: alloc,
                usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_DST,
                mapped_at_creation: false,
            });
            (buffer, alloc)
        });
        gpu.queue
            .write_buffer(&buffer, 0, crate::gpu::bytes_of_u32(&tw));
        self.tws.push((key, buffer, size));
        self.tw_builds += 1;
        let took = timer.ms();
        if took.is_finite() && took > 0.0 {
            self.tw_build_us += (took * 1000.0) as u64;
        }
    }

    /// Free everything but the pipelines.
    pub(crate) fn trim(&mut self) {
        self.data.destroy();
        for t in self.tws.drain(..) {
            t.1.destroy();
        }
        self.twist.destroy();
        self.staging.destroy();
    }

    /// The bytes `data` and `staging` would be grown by for a request of
    /// `bytes` (each to [`grow_to`](crate::gpu::grow_to) of it, as
    /// `Grow::ensure` allocates; nothing where the buffer is large enough).
    pub(crate) fn growth_for(&self, bytes: u64) -> u64 {
        let alloc = crate::gpu::grow_to(bytes).unwrap_or(u64::MAX);
        [self.data.size(), self.staging.size()]
            .into_iter()
            .map(|have| if have < alloc { alloc } else { 0 })
            .fold(0u64, u64::saturating_add)
    }

    /// `cols` transforms of `words / 8 / cols` elements each (8 words an
    /// element, Montgomery form), one column after the other, on `omega`
    /// (the same form), with the input twist `twist` if any — every column
    /// the same root, size and twist — encoded as one submission: the
    /// uploads, the permutation (which applies the twist, column by
    /// column), the `log_n` stages over all the columns and the copy to
    /// staging. The elements come through `fill`, which writes their bytes
    /// into the device's staging view (`copy_from_slice`, or a raw copy
    /// from a JS array) — the one copy in, from wherever the host holds
    /// them. `Encoded::words` is the result's length, which is `words`.
    /// With `cols = 1` this is the single transform's request: the same
    /// parameter words, grids and buffers ([`dispatch_plan`]).
    pub(crate) fn encode_with(
        &mut self,
        gpu: &Gpu,
        words: usize,
        cols: usize,
        omega: &[u32; 8],
        twist: Option<NttTwist<'_>>,
        fill: impl FnOnce(&mut wgpu::QueueWriteBufferView),
    ) -> Result<Encoded, GpuError> {
        if cols == 0 || !words.is_multiple_of(8 * cols) {
            return Err(GpuError::Unsupported(format!(
                "ntt: {words} words are not {cols} columns of whole elements"
            )));
        }
        let n = words / 8 / cols;
        if n < 2 || !n.is_power_of_two() {
            return Err(GpuError::Unsupported(format!(
                "ntt: n = {n} is not a power of two of at least 2"
            )));
        }
        let log_n = n.trailing_zeros();
        if log_n > MAX_LOG_N {
            return Err(GpuError::Unsupported(format!(
                "ntt: log_n = {log_n} is past {MAX_LOG_N}"
            )));
        }
        let max = gpu.info().max_storage_buffer_binding_size;
        let bytes = (words * 4) as u64;
        if bytes > max {
            return Err(GpuError::Unsupported(format!(
                "ntt: {bytes} bytes of elements is past maxStorageBufferBindingSize = {max}"
            )));
        }
        let device = &gpu.device;
        self.data.ensure(device, bytes);
        self.staging.ensure(device, bytes);
        self.twiddles(gpu, omega, n);
        let twist_lo = match twist {
            Some(t) => {
                if t.lo == 0
                    || t.lo > log_n
                    || t.words.len() != ((1usize << t.lo) + (1usize << (log_n - t.lo))) * 8
                {
                    return Err(GpuError::Unsupported(format!("ntt: a twist of {} words with lo = {} is not two tables for 2^{log_n} elements", t.words.len(), t.lo)));
                }
                let in_form = in_mul_form(t.words, self.mul);
                self.twist.ensure(device, (in_form.len() * 4) as u64);
                gpu.queue
                    .write_buffer(self.twist.get(), 0, crate::gpu::bytes_of_u32(&in_form));
                t.lo
            }
            None => {
                self.twist.ensure(device, 32);
                0
            }
        };
        {
            let size = std::num::NonZeroU64::new(bytes).expect("n >= 2");
            let mut view = gpu
                .queue
                .write_buffer_with(self.data.get(), 0, size)
                .ok_or_else(|| {
                    GpuError::Unsupported(format!("ntt: {bytes} bytes cannot be staged"))
                })?;
            fill(&mut view);
        }
        let dispatches = dispatch_plan(n, cols);
        let mut p = vec![0u8; (self.align as usize) * dispatches.len()];
        let mut grids = Vec::with_capacity(dispatches.len());
        for (d, &(half, stride, threads, stages)) in dispatches.iter().enumerate() {
            let (gx, gy) = gpu.grid(threads.div_ceil(WG))?;
            grids.push((gx, gy, stages));
            let at = d * self.align as usize;
            for (k, v) in slot_words((n * cols) as u32, half, stride, log_n, gx, twist_lo)
                .into_iter()
                .enumerate()
            {
                p[at + 4 * k..at + 4 * k + 4].copy_from_slice(&v.to_le_bytes());
            }
        }
        gpu.queue.write_buffer(&self.params, 0, &p);
        let bg = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("pnp-webgpu ntt"),
            layout: &self.bgl,
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: self.data.get().as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: self
                        .tws
                        .last()
                        .expect("the transform's table")
                        .1
                        .as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 4,
                    resource: self.twist.get().as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 3,
                    resource: wgpu::BindingResource::Buffer(wgpu::BufferBinding {
                        buffer: &self.params,
                        offset: 0,
                        size: std::num::NonZeroU64::new(32),
                    }),
                },
            ],
        });
        let mut enc = device.create_command_encoder(&wgpu::CommandEncoderDescriptor {
            label: Some("pnp-webgpu ntt"),
        });
        {
            let mut pass = enc.begin_compute_pass(&wgpu::ComputePassDescriptor {
                label: Some("pnp-webgpu ntt"),
                timestamp_writes: None,
            });
            for (d, &(gx, gy, stages)) in grids.iter().enumerate() {
                pass.set_pipeline(match stages {
                    0 => &self.bitrev,
                    _ => &self.stage,
                });
                pass.set_bind_group(0, &bg, &[(d as u64 * self.align) as u32]);
                pass.dispatch_workgroups(gx, gy, 1);
            }
        }
        enc.copy_buffer_to_buffer(self.data.get(), 0, self.staging.get(), 0, bytes);
        Ok(Encoded {
            cmd: enc.finish(),
            words,
        })
    }
}

/// The dispatches of `cols` transforms of `n` elements (`n` a power of
/// two), as `(half, stride, threads, stages)`: first the permutation
/// (`cols·n` threads, stages 0), then the stages from half = 1 up, one a
/// dispatch (`cols·n/2` threads, stages 1). `half` and `stride` are the
/// column's: a butterfly never leaves
/// its column, and the twiddle table is the column's (`omega^i`, `i <
/// n/2`). Only the thread counts grow with the columns.
pub(crate) fn dispatch_plan(n: usize, cols: usize) -> Vec<(u32, u32, u32, usize)> {
    let log_n = n.trailing_zeros();
    let total = n * cols;
    let mut dispatches: Vec<(u32, u32, u32, usize)> = vec![(0, 0, total as u32, 0)];
    for s in 1..=log_n {
        let half = 1u32 << (s - 1);
        let stride = ((n / 2) as u32) / half;
        dispatches.push((half, stride, (total / 2) as u32, 1));
    }
    dispatches
}

/// One dispatch's parameter slot (`NttParams` in the shader): `n` is every
/// column's elements together (the kernels' thread bound), `log_n` the
/// column's (the permutation's width).
pub(crate) fn slot_words(
    total: u32,
    half: u32,
    stride: u32,
    log_n: u32,
    groups_x: u32,
    twist_lo: u32,
) -> [u32; 8] {
    [total, half, stride, log_n, groups_x, twist_lo, 0, 0]
}

/// Elements in the form the multiplier's table operands take: as they are
/// for `Cios16`; each times 2^4 for `Comba13`, which reduces by 2^260 and
/// so lands `fr_mont_mul(x, t · 2^4)` in the elements' form (as the
/// twiddle table, [`twiddle_words`]).
// Chunk loop kept as written; `as_chunks` would only reshape it.
#[allow(clippy::chunks_exact_to_as_chunks)]
fn in_mul_form(words: &[u32], mul: NttMul) -> Cow<'_, [u32]> {
    use midnight_curves::Fq;
    match mul {
        NttMul::Cios16 => Cow::Borrowed(words),
        NttMul::Comba13 => {
            let scale = Fq::from(16u64);
            Cow::Owned(
                words
                    .chunks_exact(8)
                    .flat_map(|c| {
                        // SAFETY: as `twiddle_words`.
                        let v: Fq =
                            unsafe { std::mem::transmute::<[u32; 8], Fq>(c.try_into().unwrap()) };
                        unsafe { std::mem::transmute::<Fq, [u32; 8]>(v * scale) }
                    })
                    .collect(),
            )
        }
    }
}

/// `omega^i` for `i < n/2`, as 8 words each — the table
/// `pnp_domain::twiddles` builds, in the form the multiplier wants: the
/// elements' own (by 2^256) for `Cios16`; for `Comba13`, which reduces by
/// 2^260, each entry times 2^4, so that `fr_mont_mul(x, t) = x * omega^i`
/// lands in the elements' form.
pub(crate) fn twiddle_words(omega: &[u32; 8], n: usize, mul: NttMul) -> Vec<u32> {
    use ff::Field;
    use midnight_curves::Fq;
    // SAFETY: `Fq` is `#[repr(transparent)]` over `blst_fr`, four little-endian
    // u64 limbs in Montgomery form — the eight words the shader reads.
    let w: Fq = unsafe { std::mem::transmute::<[u32; 8], Fq>(*omega) };
    let scale = match mul {
        NttMul::Cios16 => Fq::ONE,
        NttMul::Comba13 => Fq::from(16u64),
    };
    let half = n / 2;
    let mut out = Vec::with_capacity(half * 8);
    let mut acc = Fq::ONE;
    for _ in 0..half {
        let words: [u32; 8] = unsafe { std::mem::transmute::<Fq, [u32; 8]>(acc * scale) };
        out.extend_from_slice(&words);
        acc *= w;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ff::Field;
    use midnight_curves::Fq;

    #[test]
    fn the_twist_tables_multiply_to_the_sequence() {
        let c = Fq::from(5u64);
        let r = Fq::from(7u64).pow_vartime([11u64]);
        let cw: [u32; 8] = unsafe { std::mem::transmute(c) };
        let rw: [u32; 8] = unsafe { std::mem::transmute(r) };
        for log_n in [1u32, 2, 3, 5, 8] {
            let (lo, words) = twist_tables(&cw, &rw, log_n);
            assert_eq!(lo, log_n.div_ceil(2));
            let hi = log_n - lo;
            assert_eq!(words.len(), ((1 << lo) + (1 << hi)) * 8);
            let entry = |j: usize| -> Fq {
                unsafe {
                    std::mem::transmute::<[u32; 8], Fq>(words[j * 8..j * 8 + 8].try_into().unwrap())
                }
            };
            let mut want = c;
            for i in 0..1usize << log_n {
                let got = entry(i & ((1 << lo) - 1)) * entry((1 << lo) + (i >> lo));
                assert_eq!(got, want, "log_n={log_n} element {i}");
                want *= r;
            }
        }
    }

    /// The single transform's dispatches and parameter words as they were
    /// computed before columns existed, kept here verbatim: a transform of one
    /// column must be that request.
    fn single_transform_before(
        n: usize,
        twist_lo: u32,
        grid: impl Fn(u32) -> u32,
    ) -> Vec<(u32, [u32; 8])> {
        let log_n = n.trailing_zeros();
        let mut dispatches: Vec<(u32, u32, u32, usize)> = vec![(0, 0, n as u32, 0)];
        let mut s = 1u32;
        while s <= log_n {
            let half = 1u32 << (s - 1);
            let stride = ((n / 2) as u32) / half;
            dispatches.push((half, stride, (n / 2) as u32, 1));
            s += 1;
        }
        dispatches
            .iter()
            .map(|&(half, stride, threads, _)| {
                let gx = grid(threads.div_ceil(WG));
                (threads, [n as u32, half, stride, log_n, gx, twist_lo, 0, 0])
            })
            .collect()
    }

    #[test]
    fn one_column_encodes_the_single_transforms_parameters() {
        // A grid of any shape: the slot carries `groups_x`, so a device
        // whose limit splits the grid writes what the single transform did.
        let grid = |groups: u32| groups.min(65535);
        for log_n in 1u32..=22 {
            let n = 1usize << log_n;
            for twist_lo in [0, log_n.div_ceil(2)] {
                let want = single_transform_before(n, twist_lo, grid);
                let got: Vec<(u32, [u32; 8])> = dispatch_plan(n, 1)
                    .iter()
                    .map(|&(half, stride, threads, _)| {
                        let gx = grid(threads.div_ceil(WG));
                        (
                            threads,
                            slot_words(n as u32, half, stride, log_n, gx, twist_lo),
                        )
                    })
                    .collect();
                assert_eq!(
                    got, want,
                    "log_n={log_n} lo={twist_lo}: one column is not the single transform's request"
                );
            }
            // K columns: the column's half, stride and log_n, every
            // column's threads, and the total in the bound word.
            for cols in [2usize, 3, 5, 8] {
                let one = dispatch_plan(n, 1);
                let many = dispatch_plan(n, cols);
                assert_eq!(one.len(), many.len(), "the same stages");
                for (a, b) in one.iter().zip(&many) {
                    assert_eq!(
                        (a.0, a.1, a.3),
                        (b.0, b.1, b.3),
                        "log_n={log_n} cols={cols}: the column's half and stride"
                    );
                    assert_eq!(b.2 as usize, a.2 as usize * cols, "every column's threads");
                }
                assert_eq!(
                    slot_words((n * cols) as u32, 1, 2, log_n, 3, 0)[0],
                    (n * cols) as u32
                );
                assert_eq!(slot_words((n * cols) as u32, 1, 2, log_n, 3, 0)[3], log_n);
            }
        }
    }

    #[test]
    fn the_twiddle_table_is_the_powers_of_omega() {
        let omega = Fq::from(7u64).pow_vartime([3u64]);
        let ow: [u32; 8] = unsafe { std::mem::transmute(omega) };
        let tw = twiddle_words(&ow, 16, NttMul::Cios16);
        let tw13 = twiddle_words(&ow, 16, NttMul::Comba13);
        assert_eq!(tw.len(), 8 * 8);
        let mut acc = Fq::ONE;
        for i in 0..8 {
            let w: [u32; 8] = unsafe { std::mem::transmute(acc) };
            assert_eq!(&tw[i * 8..i * 8 + 8], &w, "power {i}");
            let w16: [u32; 8] = unsafe { std::mem::transmute(acc * Fq::from(16u64)) };
            assert_eq!(&tw13[i * 8..i * 8 + 8], &w16, "power {i} times 2^4");
            acc *= omega;
        }
    }
}
