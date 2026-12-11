//! A thin wrapper over `metal`: runtime shader compilation and dispatch.
//!
//! Deliberately small. Everything interesting is in the shaders and in
//! [`crate::MetalBackend`]; this file exists so those two do not have to think
//! about command buffers.

#[allow(unused_imports)]
use objc::{msg_send, sel, sel_impl};

use metal::{Buffer, CommandQueue, ComputePipelineState, Device, MTLResourceOptions, MTLSize};

#[derive(Default)]
pub struct SubmissionState {
    pub active: std::sync::atomic::AtomicBool,
    pub submitted: std::sync::atomic::AtomicU64,
    pub completed_gpu_ns: std::sync::atomic::AtomicU64,
}

pub struct Gpu {
    pub device: Device,
    pub queue: CommandQueue,
    pub lib: metal::Library,
    program: Option<std::sync::Arc<crate::shader_cache::Program>>,
    cache_info: crate::shader_cache::CacheInfo,
    pub submission_state: std::sync::Arc<SubmissionState>,
}

// `MTLDevice` and `MTLCommandQueue` are documented as thread-safe, and
// `MTLComputePipelineState` is immutable once built. `metal` does not assert
// that for us, so it is asserted here — and constrained by construction:
// `MetalBackend` serialises every dispatch behind a mutex, so the only
// cross-thread access is the shared, immutable device and pipeline handles.
unsafe impl Send for Gpu {}
unsafe impl Sync for Gpu {}

/// Why a Metal backend could not be created.
#[derive(Debug, Clone)]
pub enum GpuError {
    /// No Metal device. Happens on machines without one, and in some sandboxes.
    NoDevice,
    /// Cooperative cancellation; never a reason to retry on CPU.
    Cancelled,
    /// Allocation or configured memory limit, before submission.
    ResourceLimit(String),
    /// The shader source did not compile. Carries the compiler's message.
    ShaderCompile(String),
    /// A kernel named in the source was not found, or its pipeline failed.
    Pipeline(String),
    /// A submitted command buffer did not complete: the device faulted, the
    /// buffer was never committed, or the fault was injected
    /// (`fault-injection` feature, `PNP_METAL_FAULT=report`). The caller must
    /// not read the outputs.
    Faulted(String),
}

impl std::fmt::Display for GpuError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GpuError::NoDevice => write!(f, "no Metal device is available"),
            GpuError::Cancelled => write!(f, "Metal MSM cancelled"),
            GpuError::ResourceLimit(m) => write!(f, "Metal resource limit: {m}"),
            GpuError::Faulted(m) => write!(f, "metal command buffer faulted: {m}"),
            GpuError::ShaderCompile(m) => write!(f, "Metal shader compilation failed: {m}"),
            GpuError::Pipeline(m) => write!(f, "Metal pipeline creation failed: {m}"),
        }
    }
}

impl std::error::Error for GpuError {}

impl Gpu {
    /// Compile `src` for the system default device.
    ///
    /// Runtime compilation, not an offline `.metallib`, so the kernel can be
    /// specialised by textual substitution — the window width is a `#define`.
    /// It is not free: measured at 31.6–34.9 ms, which is why
    /// [`crate::MetalBackend::new`] is documented as a warm-up step rather than
    /// a constructor to call on the critical path.
    pub fn new(src: &str) -> Result<Self, GpuError> {
        let device = Device::system_default().ok_or(GpuError::NoDevice)?;
        let queue = device.new_command_queue();
        let opts = metal::CompileOptions::new();
        let lib = device
            .new_library_with_source(src, &opts)
            .map_err(GpuError::ShaderCompile)?;
        Ok(Gpu {
            device,
            queue,
            lib,
            program: None,
            submission_state: Default::default(),
            cache_info: crate::shader_cache::CacheInfo {
                origin: crate::shader_cache::CacheOrigin::RuntimeSource,
                fallback_reason: None,
            },
        })
    }

    pub fn new_sorted(
        source: &str,
        window: u32,
        signed: bool,
        scan: u64,
    ) -> Result<Self, GpuError> {
        let (program, cache_info) = crate::shader_cache::load(
            source,
            crate::shader_cache::profile_name(window, signed, scan),
        )?;
        Ok(Self {
            device: program.device.clone(),
            queue: program.device.new_command_queue(),
            lib: program.library.clone(),
            program: Some(program),
            submission_state: Default::default(),
            cache_info,
        })
    }

    pub(crate) fn new_ntt(source: &str) -> Result<Self, GpuError> {
        let (program, cache_info) = crate::shader_cache::load_named(
            source,
            Some("ntt.pnpmetallib".into()),
            &["ntt_bitrev", "ntt_stage", "ntt_stage2"],
        )?;
        Ok(Self {
            device: program.device.clone(),
            queue: program.device.new_command_queue(),
            lib: program.library.clone(),
            program: Some(program),
            submission_state: Default::default(),
            cache_info,
        })
    }

    pub fn cache_info(&self) -> crate::shader_cache::CacheInfo {
        self.cache_info.clone()
    }

    pub fn pipeline(&self, name: &str) -> Result<ComputePipelineState, GpuError> {
        if let Some(program) = &self.program {
            if let Some((_, pipeline)) = program.pipelines.iter().find(|(n, _)| *n == name) {
                return Ok(pipeline.clone());
            }
        }
        let f = self
            .lib
            .get_function(name, None)
            .map_err(|e| GpuError::Pipeline(format!("{name}: {e}")))?;
        self.device
            .new_compute_pipeline_state_with_function(&f)
            .map_err(|e| GpuError::Pipeline(format!("{name}: {e}")))
    }

    /// A shared (unified-memory) buffer holding a copy of `data`.
    ///
    /// Copying rather than aliasing is deliberate here. Aliasing the caller's
    /// pages with `newBufferWithBytesNoCopy` was measured at 4.4 µs for 2^14
    /// and 29 µs for 2^20 against 0.19 ms for the copy — but it requires
    /// page-aligned pointers and page-multiple lengths, which the slices the
    /// seam hands us do not have. The copy is 0.9 % of a 2^14 MSM; the
    /// alignment dance is not where this backend's problem lies.
    pub fn buf_from<T: Copy>(&self, data: &[T]) -> Buffer {
        let bytes = std::mem::size_of_val(data) as u64;
        self.device.new_buffer_with_data(
            data.as_ptr() as *const std::ffi::c_void,
            bytes.max(4),
            MTLResourceOptions::StorageModeShared,
        )
    }

    pub fn buf_zeroed(&self, bytes: usize) -> Buffer {
        self.device
            .new_buffer(bytes.max(4) as u64, MTLResourceOptions::StorageModeShared)
    }

    /// Fallible shared allocation: Metal's nil must not become a Rust handle.
    pub fn try_buf_zeroed(&self, bytes: u64) -> Result<Buffer, GpuError> {
        use metal::foreign_types::ForeignType;
        let ptr: *mut metal::MTLBuffer = unsafe {
            msg_send![self.device, newBufferWithLength:bytes.max(4) options:MTLResourceOptions::StorageModeShared]
        };
        if ptr.is_null() {
            Err(GpuError::ResourceLimit(format!(
                "allocation of {bytes} bytes failed"
            )))
        } else {
            Ok(unsafe { Buffer::from_ptr(ptr) })
        }
    }

    pub fn write<T: Copy>(&self, buffer: &metal::BufferRef, data: &[T]) {
        let bytes = std::mem::size_of_val(data);
        assert!(bytes as u64 <= buffer.length());
        // Caller owns the completed submission lock; shared storage is coherent.
        unsafe {
            std::ptr::copy_nonoverlapping(
                data.as_ptr().cast::<u8>(),
                buffer.contents().cast::<u8>(),
                bytes,
            )
        };
    }

    /// The scalars' canonical little-endian words, written straight into
    /// `buffer` — the words [`write`] would copy from `scalars_as_u32`'s
    /// `Vec`, at the same positions, without the `Vec` and the memcpy. The
    /// scalar buffer is the one upload that is not a reinterpretation of
    /// what the prover holds (the bases are), so it was the one
    /// host-side pass per submission on the streamed path's serial
    /// read → convert → copy → submit → wait chain.
    ///
    /// [`write`]: Gpu::write
    pub fn write_scalars(&self, buffer: &metal::BufferRef, scalars: &[midnight_curves::Fq]) {
        let words = scalars.len() * 8;
        assert!((words * 4) as u64 <= buffer.length());
        let base = buffer.contents().cast::<u32>();
        assert_eq!(base as usize % std::mem::align_of::<u32>(), 0);
        // SAFETY: caller owns the completed submission lock, so nothing on the
        // device reads the buffer while it is written; the length was checked
        // against the buffer's; shared storage is coherent and u32-aligned.
        let dst = unsafe { std::slice::from_raw_parts_mut(base, words) };
        crate::scalars_into_u32(scalars, dst);
    }

    /// What this device will actually accept.
    ///
    /// Metal has got away without asking because it runs on one vendor, and
    /// the numbers happen to be generous on every Apple GPU shipped so far. The
    /// Vulkan sibling queries all of this because it has to; not querying it
    /// here means a constant that is right on one Apple GPU is a silent wrong
    /// answer on whatever is next, and a buffer that is one byte too large is a
    /// nil return rather than an error.
    pub fn limits(&self) -> Limits {
        limits_of(&self.device)
    }

    /// # Safety
    /// `b` must hold at least `n` values of type `T`, written by a completed
    /// dispatch.
    pub unsafe fn read<T: Copy>(&self, b: &Buffer, n: usize) -> Vec<T> {
        std::slice::from_raw_parts(b.contents() as *const T, n).to_vec()
    }

    /// [`read`], starting `offset` values of `T` into the buffer.
    ///
    /// # Safety
    /// `b` must hold at least `offset + n` values of type `T`, the last `n`
    /// of them written by a completed dispatch.
    ///
    /// [`read`]: Gpu::read
    pub unsafe fn read_at<T: Copy>(&self, b: &Buffer, offset: usize, n: usize) -> Vec<T> {
        assert!(((offset + n) * std::mem::size_of::<T>()) as u64 <= b.length());
        unsafe { std::slice::from_raw_parts((b.contents() as *const T).add(offset), n).to_vec() }
    }
}

/// The default device's limits, without compiling anything.
///
/// Shader specialisation has to happen before the library is built, and one of
/// the things it specialises is sized by these numbers, so they have to be
/// readable before there is a [`Gpu`] to ask.
pub fn device_limits() -> Result<Limits, GpuError> {
    let d = Device::system_default().ok_or(GpuError::NoDevice)?;
    Ok(limits_of(&d))
}

fn limits_of(d: &Device) -> Limits {
    Limits {
        threadgroup_memory: d.max_threadgroup_memory_length(),
        max_threads_per_threadgroup: d.max_threads_per_threadgroup().width,
        max_buffer: d.max_buffer_length(),
        unified_memory: d.has_unified_memory(),
    }
}

/// The device's own numbers, read rather than assumed.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Bytes of on-chip threadgroup memory. 32 KiB on Apple GPUs — and real
    /// scratchpad, unlike mobile Vulkan GPUs whose shared memory is backed by
    /// cache, which is why a Metal kernel may park things
    /// here that the Vulkan one deliberately does not.
    pub threadgroup_memory: u64,
    /// Device-wide ceiling. A compiled pipeline may allow fewer, depending on
    /// its register pressure, so this is an upper bound and not the answer.
    pub max_threads_per_threadgroup: u64,
    /// Largest single `MTLBuffer`. Exceeding it returns nil, not an error.
    pub max_buffer: u64,
    pub unified_memory: bool,
}

/// What `wait_until_completed` does not say: whether the work completed.
/// A command buffer that faulted (an out-of-bounds access the driver caught,
/// a device reset, a watchdog kill) reaches `Error`; one never committed
/// stays `NotEnqueued`. Either way the output buffers hold whatever was
/// there before — zeros, which the reduction reads as identity, which the
/// verifier rejects with no signal (a silent fault). So the status
/// is read after every wait and a non-`Completed` buffer is an error the
/// backend answers on the CPU and counts.
fn completed(cb: &metal::CommandBufferRef) -> Result<(), GpuError> {
    use metal::MTLCommandBufferStatus as S;
    match cb.status() {
        S::Completed => Ok(()),
        other => Err(GpuError::Faulted(format!(
            "status {other:?}, label {:?}",
            cb.label()
        ))),
    }
}

/// `PNP_METAL_FAULT=report` under the `fault-injection` feature: after a
/// real, completed run, report a fault anyway — the deterministic arm of
/// `tests/fault.rs`, which checks that the caller discards the output,
/// answers on the CPU, counts the recovery, and stops using the device
/// after a second one.
fn injected_fault() -> Result<(), GpuError> {
    #[cfg(feature = "fault-injection")]
    if std::env::var("PNP_METAL_FAULT").as_deref() == Ok("report") {
        return Err(GpuError::Faulted("injected: PNP_METAL_FAULT=report".into()));
    }
    Ok(())
}

/// One kernel launch: bind, encode, commit, wait.
pub struct Dispatch<'a> {
    gpu: &'a Gpu,
    pso: &'a ComputePipelineState,
    buffers: Vec<(u64, &'a Buffer)>,
    words: Vec<(u64, u32)>,
    blocks: Vec<(u64, [u32; 4])>,
    tg: Vec<(u64, u64)>,
    group: Option<u64>,
    threads: u64,
}

impl<'a> Dispatch<'a> {
    pub fn new(gpu: &'a Gpu, pso: &'a ComputePipelineState, threads: u64) -> Self {
        Dispatch {
            gpu,
            pso,
            buffers: vec![],
            words: vec![],
            blocks: vec![],
            tg: vec![],
            group: None,
            threads,
        }
    }

    pub fn buf(mut self, idx: u64, b: &'a Buffer) -> Self {
        self.buffers.push((idx, b));
        self
    }

    pub fn u32(mut self, idx: u64, v: u32) -> Self {
        self.words.push((idx, v));
        self
    }

    /// Four `uint`s as one `constant` struct.
    ///
    /// The sorted-bucket pipeline passes the same four-word parameter block to
    /// every kernel, with the last three meaning different things per kernel —
    /// the same shape the Vulkan sibling gets from a push-constant range.
    pub fn params(mut self, idx: u64, p: [u32; 4]) -> Self {
        self.blocks.push((idx, p));
        self
    }

    /// Threadgroup memory for a `[[threadgroup]]` argument, in bytes.
    ///
    /// Metal wants this declared at encode time; the shader only sees a
    /// pointer. The block scan is the one kernel here that needs it.
    pub fn threadgroup(mut self, idx: u64, bytes: u64) -> Self {
        self.tg.push((idx, bytes));
        self
    }

    /// Override the threadgroup width.
    ///
    /// `run` otherwise picks `min(maxTotalThreadsPerThreadgroup, 256)`, which
    /// is wrong for a block scan: its `sums[]` write is indexed by threadgroup
    /// position, so the host and the shader must agree on the block size
    /// exactly.
    pub fn group(mut self, w: u64) -> Self {
        self.group = Some(w);
        self
    }

    /// Returns the GPU's own execution time in seconds.
    ///
    /// `GPUStartTime`/`GPUEndTime` are not wrapped by `metal` 0.33, so they are
    /// read through `objc`. They agree with wall clock to under 0.5 %, and are
    /// preferred because they exclude host-side queueing.
    pub fn run(&self) -> Result<f64, GpuError> {
        let cb = self.gpu.queue.new_command_buffer();
        let enc = cb.new_compute_command_encoder();
        enc.set_compute_pipeline_state(self.pso);
        for (i, b) in &self.buffers {
            enc.set_buffer(*i, Some(b), 0);
        }
        for (i, v) in &self.words {
            let bytes = v.to_le_bytes();
            enc.set_bytes(*i, 4, bytes.as_ptr() as *const std::ffi::c_void);
        }
        for (i, p) in &self.blocks {
            enc.set_bytes(*i, 16, p.as_ptr() as *const std::ffi::c_void);
        }
        for (i, b) in &self.tg {
            enc.set_threadgroup_memory_length(*i, *b);
        }
        let width = self.pso.thread_execution_width().min(self.threads.max(1));
        let group = match self.group {
            Some(g) => g,
            None => self
                .pso
                .max_total_threads_per_threadgroup()
                .min(256)
                .max(width),
        };
        enc.dispatch_threads(MTLSize::new(self.threads, 1, 1), MTLSize::new(group, 1, 1));
        enc.end_encoding();
        cb.commit();
        cb.wait_until_completed();
        completed(cb)?;
        injected_fault()?;
        Ok(unsafe {
            let s: f64 = msg_send![cb, GPUStartTime];
            let e: f64 = msg_send![cb, GPUEndTime];
            e - s
        })
    }
}

/// Many dispatches, one command buffer, one wait.
///
/// [`Dispatch::run`] commits and blocks, which is right for a one-shot kernel
/// and wrong for a pipeline. The sorted-bucket MSM issues fifteen dispatches;
/// paying a submission round trip for each of them put a floor of 17 ms under
/// the whole thing at n=1024, against 6 ms for the single-kernel design it
/// replaces and 4.2 ms for the Vulkan sibling, which batches.
///
/// One `MTLComputeCommandEncoder` is enough for the ordering: Metal's default
/// dispatch type is serial, so each dispatch sees the previous one's writes
/// with no barrier of our own. That is the whole reason this is fifteen lines
/// and not a dependency graph.
pub struct Batch<'a> {
    gpu: &'a Gpu,
    cb: &'a metal::CommandBufferRef,
    enc: &'a metal::ComputeCommandEncoderRef,
}

impl<'a> Batch<'a> {
    pub fn new(gpu: &'a Gpu) -> Self {
        let cb = gpu.queue.new_command_buffer();
        let enc = cb.new_compute_command_encoder();
        Batch { gpu, cb, enc }
    }

    /// One command buffer with a CONCURRENT encoder: dispatches only order at
    /// explicit [`Batch::barrier`] calls, nowhere else.
    ///
    /// The serial encoder above is what makes a single pipeline fifteen lines,
    /// and it is also what stops B independent pipelines from overlapping —
    /// `examples/batch_overlap` measured B pipelines in one serial encoder at
    /// exactly B times one pipeline, against 2.8x less for the same dispatches
    /// interleaved on a concurrent encoder at B=8, n=8192. The caller takes on
    /// the ordering obligation the serial encoder used to provide: every
    /// read-after-write between dispatches must have a barrier between them.
    pub fn concurrent(gpu: &'a Gpu) -> Self {
        let cb = gpu.queue.new_command_buffer();
        let enc = cb.compute_command_encoder_with_dispatch_type(metal::MTLDispatchType::Concurrent);
        Batch { gpu, cb, enc }
    }

    /// Writes encoded before this are visible to dispatches encoded after it.
    ///
    /// `MTLBarrierScopeBuffers` — everything this crate touches is an
    /// `MTLBuffer`. `metal` 0.33 does not wrap `memoryBarrierWithScope:`, so
    /// it goes through `objc`, like the GPU timestamps in `run`.
    pub fn barrier(&self) {
        unsafe {
            let _: () = msg_send![self.enc, memoryBarrierWithScope: 1u64];
        }
    }

    /// Encode one dispatch. Same builder as [`Dispatch`], minus the commit.
    pub fn add(&self, d: Dispatch<'_>) {
        let enc = self.enc;
        enc.set_compute_pipeline_state(d.pso);
        for (i, b) in &d.buffers {
            enc.set_buffer(*i, Some(b), 0);
        }
        for (i, v) in &d.words {
            let bytes = v.to_le_bytes();
            enc.set_bytes(*i, 4, bytes.as_ptr() as *const std::ffi::c_void);
        }
        for (i, p) in &d.blocks {
            enc.set_bytes(*i, 16, p.as_ptr() as *const std::ffi::c_void);
        }
        for (i, b) in &d.tg {
            enc.set_threadgroup_memory_length(*i, *b);
        }
        let width = d.pso.thread_execution_width().min(d.threads.max(1));
        let group = match d.group {
            Some(g) => g,
            None => d
                .pso
                .max_total_threads_per_threadgroup()
                .min(256)
                .max(width),
        };
        enc.dispatch_threads(MTLSize::new(d.threads, 1, 1), MTLSize::new(group, 1, 1));
    }

    /// Close the encoder, submit, and wait. Returns GPU execution time, or
    /// the fault: a buffer whose status is not `Completed` after the wait.
    pub fn run(self) -> Result<f64, GpuError> {
        self.submit().wait()
    }

    /// Commit while retaining the command buffer until its completion guard
    /// is waited or dropped. Shared buffers remain owned by the caller.
    pub(crate) fn submit(self) -> Submission {
        self.enc.end_encoding();
        self.cb.commit();
        self.gpu
            .submission_state
            .submitted
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.gpu
            .submission_state
            .active
            .store(true, std::sync::atomic::Ordering::Release);
        Submission {
            cb: self.cb.to_owned(),
            state: self.gpu.submission_state.clone(),
            waited: false,
        }
    }
}

pub(crate) struct Submission {
    cb: metal::CommandBuffer,
    state: std::sync::Arc<SubmissionState>,
    waited: bool,
}

unsafe impl Send for Submission {}

impl Submission {
    pub(crate) fn wait(mut self) -> Result<f64, GpuError> {
        self.complete();
        completed(&self.cb)?;
        injected_fault()?;
        let elapsed = unsafe {
            let s: f64 = msg_send![self.cb, GPUStartTime];
            let e: f64 = msg_send![self.cb, GPUEndTime];
            e - s
        };
        self.state
            .completed_gpu_ns
            .fetch_add((elapsed * 1e9) as u64, std::sync::atomic::Ordering::Relaxed);
        Ok(elapsed)
    }

    fn complete(&mut self) {
        if !self.waited {
            self.cb.wait_until_completed();
            self.state
                .active
                .store(false, std::sync::atomic::Ordering::Release);
            self.waited = true;
        }
    }
}

impl Drop for Submission {
    fn drop(&mut self) {
        self.complete();
    }
}
