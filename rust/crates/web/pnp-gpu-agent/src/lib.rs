//! The wasm module that owns the WebGPU device in the browser's two-agent
//! bridge: one MSM over words, a device description, a readiness flag and a CPU
//! reference for the agent's own self-check.
//!
//! # The surface
//!
//! The surface here is exactly what the GPU agent calls and nothing else: one
//! MSM over words, one device string, one readiness flag, and one CPU reference
//! for the agent's own self-check. Measurement helpers, generated inputs and
//! reproducers of past defects stay out of the artefact a wallet loads.
//!
//! # The words
//!
//! [`pnp_accel::words`] on both sides — canonical little-endian scalars out of
//! Montgomery form, `blst_p1_affine` bytes for bases, and a Z=1 normalised point
//! coming back. Two conventions under one name is what made this path return a
//! wrong proof once already; there is one definition and both banks of the
//! bridge use it.

use pnp_accel::{words, CpuBackend, MsmBackend};
use pnp_webgpu::CanonicalMsm;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = console, js_name = error)]
    fn console_error(s: &str);
}

/// The last panic's text: a panic aborts (a trap the host sees as
/// "unreachable"), and the text is what says which.
static LAST_PANIC: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

/// Kept once per module: the panic's text to the console and to
/// [`last_panic`], before the abort.
fn keep_panics() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        std::panic::set_hook(Box::new(|info| {
            let text = info.to_string();
            if let Ok(mut last) = LAST_PANIC.lock() {
                last.clone_from(&text);
            }
            console_error(&format!("pnp-gpu-agent panicked: {text}"));
        }));
    });
}

/// The out-of-memory errors the device has reported in this module's life
/// (`pnp_webgpu::out_of_memory_errors`): a failed request after one more of
/// them failed for the device's memory.
#[wasm_bindgen]
pub fn out_of_memory_errors() -> u32 {
    pnp_webgpu::out_of_memory_errors() as u32
}

/// The last panic's text, or empty: what a trap in this module was. A free
/// function, so it answers while the agent's object is still borrowed by
/// the call that trapped.
#[wasm_bindgen]
pub fn last_panic() -> String {
    LAST_PANIC.lock().map(|s| s.clone()).unwrap_or_default()
}

#[wasm_bindgen]
pub struct Agent {
    gpu: Option<pnp_webgpu::WebgpuBackend>,
    cpu: CpuBackend,
    raw_words: bool,
    batch_limit: usize,
    /// Window pieces submitted and not yet finished, by ticket
    /// (`window_submit` / `window_finish`).
    windows: std::cell::RefCell<Vec<(u32, PendingWindow)>>,
    next_window: std::cell::Cell<u32>,
}

/// A window piece in flight: the device's ticket, where its output goes
/// in the ring, and the copy-in time the finish reports with the rest.
struct PendingWindow {
    ticket: pnp_webgpu::WindowTicket,
    out: js_sys::Uint8Array,
    copy_in_ms: f64,
}

#[wasm_bindgen]
impl Agent {
    /// Acquire an adapter and compile the pipelines.
    ///
    /// Returns an `Agent` either way. A missing adapter is a supported state,
    /// not an error: the prover's own backend falls back to blst when the bridge
    /// reports one, and an agent that refused to exist would leave the prover
    /// blocked on a ring nobody serves.
    pub async fn create() -> Agent {
        keep_panics();
        let gpu = pnp_webgpu::WebgpuBackend::new_async().await.ok();
        Agent {
            gpu,
            // One thread: this is the reference the agent checks ITSELF against
            // and the fallback for a request the device cannot take. It is not
            // the prover's CPU path, which lives in the other agent.
            cpu: CpuBackend {
                thread_cap: Some(1),
            },
            raw_words: true,
            batch_limit: 4,
            windows: Default::default(),
            next_window: Default::default(),
        }
    }

    /// Profile-aware construction bounds launch scratch before self-test.
    pub async fn create_with_profile(memory_bytes: u32, budget_ms: u32, batch_limit: u32) -> Agent {
        keep_panics();
        let cfg = pnp_webgpu::Config {
            budget_ms: budget_ms.max(1) as u64,
            ..Default::default()
        };
        let gpu = pnp_webgpu::WebgpuBackend::with_memory_budget_async(cfg, memory_bytes as u64)
            .await
            .ok();
        Agent {
            gpu,
            cpu: CpuBackend {
                thread_cap: Some(1),
            },
            raw_words: true,
            batch_limit: batch_limit.clamp(1, 4) as usize,
            windows: Default::default(),
            next_window: Default::default(),
        }
    }

    pub fn ready(&self) -> bool {
        self.gpu.as_ref().is_some_and(|g| !g.is_dead())
    }

    /// Whether the device is gone (its lost callback ran): the host's
    /// liveness check reads it, so a device lost between requests is known
    /// before the next one.
    pub fn device_lost(&self) -> bool {
        self.gpu.as_ref().is_some_and(|g| g.device_lost())
    }

    /// Whether the device holds `bytes` of buffers now (created, cleared,
    /// drained and destroyed, the device's errors counted after a round trip
    /// and a task turn: `pnp_webgpu`'s `probe_memory_async`): the device's
    /// words where it does not, "out of memory: …" when it said so. Asked at
    /// attach for a budget the host is about to rely on, so an agent without
    /// the room is not reported ready. `provoke_invalid` adds a buffer the
    /// device must refuse: the test that its error is seen in time.
    pub async fn probe_memory(&self, bytes: f64, provoke_invalid: bool) -> Result<(), JsValue> {
        let g = self
            .gpu
            .as_ref()
            .ok_or_else(|| JsValue::from_str("no device"))?;
        if !(bytes.is_finite() && bytes >= 0.0) {
            return Err(JsValue::from_str("bad size"));
        }
        g.probe_memory_async(bytes as u64, provoke_invalid)
            .await
            .map_err(|e| {
                JsValue::from_str(&match e {
                    pnp_webgpu::gpu::GpuError::Device(s) => s,
                    other => other.to_string(),
                })
            })
    }

    /// Keep the previous typed route available for an alternating browser A/B.
    /// Set this before starting requests; both routes share GPU execution.
    pub fn set_raw_words(&mut self, enabled: bool) {
        self.raw_words = enabled;
    }

    /// How many twiddle tables the transform keeps (`pnp_webgpu`'s
    /// `ntt_set_twiddle_tables`; 1 is one table, as before): the A/B switch
    /// of the tables kept across a proof's two roots and a pair's two sizes.
    pub fn set_ntt_twiddle_tables(&self, tables: u32) {
        if let Some(g) = &self.gpu {
            g.ntt_set_twiddle_tables(tables);
        }
    }

    /// What the adapter says it is. A measurement without the device it was
    /// taken on is not one, and a failure report without it is not one either.
    pub fn device(&self) -> String {
        match &self.gpu {
            Some(g) => format!("{:?}", g.device_info()),
            None => "no adapter".to_string(),
        }
    }

    /// Apply the host profile before requests start (or after an idle trim).
    pub async fn configure(&mut self, memory_bytes: u32, budget_ms: u32, batch_limit: u32) {
        self.batch_limit = (batch_limit as usize).clamp(1, 4);
        if let Some(g) = &self.gpu {
            g.trim_async().await;
            g.set_memory_budget(memory_bytes as u64);
            let mut cfg = g.config();
            cfg.budget_ms = (budget_ms as u64).max(1);
            g.set_config(cfg);
        }
    }

    pub fn set_base_cache_budget(&self, bytes: u32) {
        if let Some(g) = &self.gpu {
            g.set_base_cache_budget(bytes as u64);
        }
    }

    pub async fn register_bases(&self, bases: &[u32]) -> Result<u32, JsValue> {
        let g = self
            .gpu
            .as_ref()
            .filter(|g| !g.is_dead())
            .ok_or_else(|| JsValue::from_f64(-1.0))?;
        g.register_bases_async(bases)
            .await
            .map_err(|_| JsValue::from_f64(-2.0))
    }

    pub async fn release_bases(&self, id: u32) -> bool {
        match &self.gpu {
            Some(g) => g.release_bases_async(id).await,
            None => false,
        }
    }

    pub async fn try_registered_words(
        &self,
        scalars: &[u32],
        id: u32,
        offset: u32,
        n: u32,
        jobs: u32,
    ) -> Result<Vec<u32>, JsValue> {
        let g = self
            .gpu
            .as_ref()
            .filter(|g| !g.is_dead())
            .ok_or_else(|| JsValue::from_f64(-1.0))?;
        let jobs = jobs as usize;
        let n = n as usize;
        if jobs == 0
            || jobs > 4
            || scalars.len()
                != n.checked_mul(jobs)
                    .and_then(|v| v.checked_mul(8))
                    .unwrap_or(usize::MAX)
        {
            return Err(JsValue::from_f64(-2.0));
        }
        let mut out = Vec::with_capacity(jobs * words::POINT_WORDS);
        for start in (0..jobs).step_by(self.batch_limit) {
            let count = (jobs - start).min(self.batch_limit);
            let points = g
                .execute_registered_words_async(
                    &scalars[start * n * 8..(start + count) * n * 8],
                    id,
                    offset as usize,
                    n,
                    count,
                )
                .await
                .map_err(|_| JsValue::from_f64(if g.is_dead() { -1.0 } else { -2.0 }))?;
            for point in points {
                out.extend(words::point_words(point));
            }
        }
        Ok(out)
    }

    /// One in-memory transform on the device: `data` is `n` elements of 8
    /// Montgomery words, `omega` the root (8 words); the result is the `n`
    /// transformed elements — of the input twisted first by `c · r^i` when
    /// `twist_lo` is not 0 (`twist` the two tables of
    /// `pnp_webgpu::ntt::NttTwist`, as the ring carries them). `-1` when
    /// the device is gone, `-2` on a refusal.
    pub async fn ntt_words(
        &self,
        data: &[u32],
        omega: &[u32],
        twist: &[u32],
        twist_lo: u32,
    ) -> Result<Vec<u32>, JsValue> {
        let g = self
            .gpu
            .as_ref()
            .filter(|g| !g.is_dead())
            .ok_or_else(|| JsValue::from_f64(-1.0))?;
        let omega: [u32; 8] = omega.try_into().map_err(|_| JsValue::from_f64(-2.0))?;
        let twist = (twist_lo != 0).then_some(pnp_webgpu::ntt::NttTwist {
            lo: twist_lo,
            words: twist,
        });
        g.ntt_words_async(data, &omega, twist)
            .await
            .map_err(|_| JsValue::from_f64(if g.is_dead() { -1.0 } else { -2.0 }))
    }
    /// One transform straight through the ring: `data` is a byte view of
    /// `n` elements (32 bytes each, Montgomery form) where the ring holds
    /// them, `omega` the root (8 words); the transform is written back over
    /// the view. One copy in (the view into the device's staging buffer)
    /// and one out (the mapped result into the view), where `ntt_words`
    /// paid two more each way through wasm-bindgen's slices and a `Vec`.
    /// `twist` and `twist_lo` as [`ntt_words`](Self::ntt_words): the input
    /// twist's tables from the ring, `twist_lo = 0` for none. `-1` when
    /// the device is gone, `-2` on a refusal.
    pub async fn ntt_into(
        &self,
        data: &js_sys::Uint8Array,
        omega: &[u32],
        twist: &[u32],
        twist_lo: u32,
    ) -> Result<(), JsValue> {
        let g = self
            .gpu
            .as_ref()
            .filter(|g| !g.is_dead())
            .ok_or_else(|| JsValue::from_f64(-1.0))?;
        let omega: [u32; 8] = omega.try_into().map_err(|_| JsValue::from_f64(-2.0))?;
        let twist = (twist_lo != 0).then_some(pnp_webgpu::ntt::NttTwist {
            lo: twist_lo,
            words: twist,
        });
        let bytes = data.length() as usize;
        if !bytes.is_multiple_of(32) {
            return Err(JsValue::from_f64(-2.0));
        }
        let fill = |view: &mut pnp_webgpu::StagingView| {
            let mut staging = view.slice(..);
            assert_eq!(
                staging.len(),
                bytes,
                "the staging view is the request's size"
            );
            // SAFETY: the view has `bytes` bytes, the array `bytes` elements,
            // and the raw copy only writes — the write-only view's contract.
            unsafe { data.raw_copy_to_ptr(staging.as_raw_ptr().as_ptr() as *mut u8) };
        };
        g.ntt_with_async(bytes / 4, &omega, twist, fill, |src| data.copy_from(src))
            .await
            .map_err(|_| JsValue::from_f64(if g.is_dead() { -1.0 } else { -2.0 }))
    }
    /// Several transforms in one request (`OP_NTT_MANY`): `data` is a byte
    /// view of `cols` columns of `n` elements each, one after the other,
    /// where the ring holds them; every column is transformed on `omega`
    /// with the same input twist (`twist`, `twist_lo` as
    /// [`ntt_into`](Self::ntt_into)) and written back over itself. The
    /// device splits the columns into several submissions where its binding
    /// size or its memory budget asks for it
    /// (`WebgpuBackend::ntt_cols_with_async`); each submission copies its
    /// columns' bytes from the view into the device's staging and its
    /// result back, as `ntt_into` does for one. `-1` when the device is
    /// gone, `-2` on a refusal (a view that is not `cols` columns of whole
    /// elements among them).
    pub async fn ntt_many_into(
        &self,
        data: &js_sys::Uint8Array,
        omega: &[u32],
        twist: &[u32],
        twist_lo: u32,
        cols: u32,
    ) -> Result<(), JsValue> {
        let g = self
            .gpu
            .as_ref()
            .filter(|g| !g.is_dead())
            .ok_or_else(|| JsValue::from_f64(-1.0))?;
        let omega: [u32; 8] = omega.try_into().map_err(|_| JsValue::from_f64(-2.0))?;
        let twist = (twist_lo != 0).then_some(pnp_webgpu::ntt::NttTwist {
            lo: twist_lo,
            words: twist,
        });
        let bytes = data.length() as usize;
        let cols = cols as usize;
        if cols == 0 || !bytes.is_multiple_of(cols * 32) {
            return Err(JsValue::from_f64(-2.0));
        }
        let col_bytes = bytes / cols;
        let fill = |c: std::ops::Range<usize>, view: &mut pnp_webgpu::StagingView| {
            let mut staging = view.slice(..);
            let (from, to) = (c.start * col_bytes, c.end * col_bytes);
            assert_eq!(
                staging.len(),
                to - from,
                "the staging view is the submission's columns"
            );
            // SAFETY: the view has `to − from` bytes, the subarray as many
            // elements, and the raw copy only writes — the write-only
            // view's contract.
            unsafe {
                data.subarray(from as u32, to as u32)
                    .raw_copy_to_ptr(staging.as_raw_ptr().as_ptr() as *mut u8)
            };
        };
        let take = |c: std::ops::Range<usize>, src: &[u8]| {
            data.subarray((c.start * col_bytes) as u32, (c.end * col_bytes) as u32)
                .copy_from(src)
        };
        g.ntt_cols_with_async(bytes / 4, cols, &omega, twist, fill, take)
            .await
            .map_err(|_| JsValue::from_f64(if g.is_dead() { -1.0 } else { -2.0 }))
    }

    /// One numerator window straight through the ring (`OP_WINDOW`):
    /// [`window_submit`](Self::window_submit) then
    /// [`window_finish`](Self::window_finish).
    pub async fn window_ring(
        &self,
        data: &js_sys::Uint8Array,
    ) -> Result<js_sys::Float64Array, JsValue> {
        let id = self.window_submit(data).await?;
        self.window_finish(id).await
    }

    /// The first half of a window piece through the ring: `data` is the
    /// request from its shape words on — the shape, the program, the
    /// constants, the locals, the bands, laid out as `pnp-ring.mjs`'s
    /// `windowSlots` says, and the output region, at shape word 11 (words
    /// from the shape's start; 0 for "after the bands"). The inputs are
    /// copied into the device's staging and the piece submitted; the call
    /// resolves with a ticket while the readback is in flight, so the
    /// ring is the requester's again and the next piece can go up. Two
    /// pieces may be in flight; a third is refused (−2) until one is
    /// finished. −1 for a lost device, −2 for a refusal.
    // Chunk loop kept as written; `as_chunks` would only reshape it.
    #[allow(clippy::chunks_exact_to_as_chunks)]
    pub async fn window_submit(&self, data: &js_sys::Uint8Array) -> Result<u32, JsValue> {
        use pnp_webgpu::window::WindowShape;
        let g = self
            .gpu
            .as_ref()
            .filter(|g| !g.is_dead())
            .ok_or_else(|| JsValue::from_f64(-1.0))?;
        let total = data.length() as usize;
        if total < WindowShape::WORDS * 4 {
            return Err(JsValue::from_f64(-2.0));
        }
        let mut shape_words = [0u32; WindowShape::WORDS];
        {
            let mut bytes = [0u8; WindowShape::WORDS * 4];
            data.subarray(0, (WindowShape::WORDS * 4) as u32)
                .copy_to(&mut bytes);
            for (i, w) in shape_words.iter_mut().enumerate() {
                *w = u32::from_le_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap());
            }
        }
        let shape = WindowShape::from_words(&shape_words).ok_or_else(|| JsValue::from_f64(-2.0))?;
        let prog_at = WindowShape::WORDS * 4;
        let consts_at = prog_at + shape.prog_words() * 4;
        let locals_at = consts_at + shape.const_words() * 4;
        let bands_at = locals_at + shape.local_words() * 4;
        let bands_end = bands_at + shape.band_words() * 4;
        let out_at = if shape_words[11] != 0 {
            shape_words[11] as usize * 4
        } else {
            bands_end
        };
        let out_end = out_at + shape.out_words() * 4;
        if out_at < bands_end || out_end.max(bands_end) != total {
            return Err(JsValue::from_f64(-2.0));
        }
        let read_words = |from: usize, to: usize| -> Vec<u32> {
            let mut bytes = vec![0u8; to - from];
            data.subarray(from as u32, to as u32).copy_to(&mut bytes);
            bytes
                .chunks_exact(4)
                .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
                .collect()
        };
        let prog = read_words(prog_at, consts_at);
        let consts = read_words(consts_at, locals_at);
        let copy_in_ms = std::cell::Cell::new(0.0f64);
        let copy_into = |from: usize, to: usize| {
            let copy_in_ms = &copy_in_ms;
            move |view: &mut pnp_webgpu::StagingView| {
                let t = pnp_webgpu::Timer::start();
                let mut staging = view.slice(..);
                assert_eq!(
                    staging.len(),
                    to - from,
                    "the staging view is the region's size"
                );
                // SAFETY: the view has `to − from` bytes, the subarray as
                // many elements, and the raw copy only writes — the
                // write-only view's contract.
                unsafe {
                    data.subarray(from as u32, to as u32)
                        .raw_copy_to_ptr(staging.as_raw_ptr().as_ptr() as *mut u8)
                };
                copy_in_ms.set(copy_in_ms.get() + t.ms());
            }
        };
        let ticket = g
            .window_submit_async(
                &shape,
                &prog,
                &consts,
                copy_into(bands_at, bands_end),
                copy_into(locals_at, bands_at),
            )
            .await
            .map_err(|_| JsValue::from_f64(if g.is_dead() { -1.0 } else { -2.0 }))?;
        let id = self.next_window.get().wrapping_add(1).max(1);
        self.next_window.set(id);
        self.windows.borrow_mut().push((
            id,
            PendingWindow {
                ticket,
                out: data.subarray(out_at as u32, out_end as u32),
                copy_in_ms: copy_in_ms.get(),
            },
        ));
        Ok(id)
    }

    /// The second half: wait for the ticket's readback and write the
    /// piece's output into its region of the ring. Resolves with the
    /// phases `[copy_in, upload_encode, submit, wait, copy_out]` in ms;
    /// −1 for a lost device, −2 for an unknown ticket or a failed readback.
    pub async fn window_finish(&self, id: u32) -> Result<js_sys::Float64Array, JsValue> {
        let g = self.gpu.as_ref().ok_or_else(|| JsValue::from_f64(-1.0))?;
        let pending = {
            let mut windows = self.windows.borrow_mut();
            let at = windows
                .iter()
                .position(|(i, _)| *i == id)
                .ok_or_else(|| JsValue::from_f64(-2.0))?;
            windows.remove(at).1
        };
        let PendingWindow {
            ticket,
            out,
            copy_in_ms: ci,
        } = pending;
        let copy_out_ms = std::cell::Cell::new(0.0f64);
        let phases = g
            .window_finish_async(ticket, |src| {
                let t = pnp_webgpu::Timer::start();
                out.copy_from(src);
                copy_out_ms.set(t.ms());
            })
            .await
            .map_err(|_| JsValue::from_f64(if g.is_dead() { -1.0 } else { -2.0 }))?;
        let co = copy_out_ms.get();
        Ok(js_sys::Float64Array::from(
            &[
                ci,
                phases.encode_ms - ci,
                phases.submit_read_ms - phases.wait_ms - co,
                phases.wait_ms,
                co,
            ][..],
        ))
    }
    pub async fn trim(&self) {
        if let Some(g) = &self.gpu {
            g.trim_async().await;
        }
    }

    /// Every MSM submission's phases summed since the agent was made, ms:
    /// `[convert, encode, submit, wait, read, host_combine, total,
    /// submissions]` — `encode` is the wait for the submission lock, the
    /// scalars' upload and the command encoder; `submit` the `submit` and
    /// `map_async` calls; `wait` the device, from the submit to the
    /// readback's mapping; `read` the copy out of the mapped result;
    /// `host_combine` the Horner tail in this module. `gpu-agent.js`
    /// differences consecutive readings into the meter.
    pub fn msm_phases(&self) -> js_sys::Float64Array {
        let p = self
            .gpu
            .as_ref()
            .map(|g| g.phase_totals())
            .unwrap_or_default();
        let read = (p.submit_and_read - p.submit - p.wait).max(0.0);
        js_sys::Float64Array::from(
            &[
                p.convert,
                p.encode,
                p.submit,
                p.wait,
                read,
                p.host_combine,
                p.total,
                p.submissions as f64,
            ][..],
        )
    }

    pub fn diagnostics(&self) -> String {
        let Some(g) = &self.gpu else {
            return "{\"ready\":false}".into();
        };
        let p = g.last_phases();
        let counts = g.call_counts();
        let (submissions, fused, point_jobs) = g.submission_stats();
        let (resident_bytes, uploaded_bytes) = g.base_cache_stats();
        let (twiddle_builds, twiddle_us) = g.ntt_twiddle_stats();
        serde_json::json!({ "ready": !g.is_dead(), "gpu": counts.0, "cpu": counts.1,
            "recovered": counts.2, "cancelled": counts.3, "deviceBytes": g.device_bytes(),
            "nttDeviceBytes": g.ntt_resident_bytes(), "windowDeviceBytes": g.window_resident_bytes(),
            "allDeviceBytes": g.device_bytes_all(),
            "phases": { "convert": p.convert, "encode": p.encode, "submitAndRead": p.submit_and_read,
                "hostCombine": p.host_combine, "total": p.total, "submissions": p.submissions,
                "dispatches": p.dispatches, "deviceBytes": p.device_bytes },
            "submissions":submissions, "fusedSubmissions":fused, "submittedPointJobs":point_jobs,
            "batchLimit": self.batch_limit, "residentBaseBytes": resident_bytes, "uploadedBaseBytes": uploaded_bytes,
            "nttTwiddleBuilds": twiddle_builds, "nttTwiddleMs": twiddle_us as f64 / 1000.0 }).to_string()
    }

    /// Shipping request: -1 permanently disables transport, -2 is a temporary
    /// refusal. CPU fallback belongs to the prover's bounded pool.
    pub async fn try_msm_words_many(
        &self,
        scalars: &[u32],
        bases: &[u32],
        jobs: u32,
    ) -> Result<Vec<u32>, JsValue> {
        let g = self
            .gpu
            .as_ref()
            .filter(|g| !g.is_dead())
            .ok_or_else(|| JsValue::from_f64(-1.0))?;
        let jobs = jobs as usize;
        let n = bases.len() / words::BASE_WORDS;
        if jobs == 0
            || jobs > 4
            || !bases.len().is_multiple_of(words::BASE_WORDS)
            || scalars.len()
                != n.checked_mul(jobs)
                    .and_then(|v| v.checked_mul(words::SCALAR_WORDS))
                    .unwrap_or(usize::MAX)
        {
            return Err(JsValue::from_f64(-2.0));
        }
        let mut out = Vec::with_capacity(jobs * words::POINT_WORDS);
        for start in (0..jobs).step_by(self.batch_limit) {
            let count = (jobs - start).min(self.batch_limit);
            let chunk = &scalars[start * n * 8..(start + count) * n * 8];
            // Retain typed conversion solely as an explicit A/B instrument.
            let encoded;
            let chunk = if !self.raw_words {
                let typed =
                    words::scalars_from_words(chunk).ok_or_else(|| JsValue::from_f64(-2.0))?;
                encoded = words::scalar_words(&typed);
                encoded.as_slice()
            } else {
                chunk
            };
            let points = g
                .execute_words_async(chunk, bases, count)
                .await
                .map_err(|_| JsValue::from_f64(if g.is_dead() { -1.0 } else { -2.0 }))?;
            for point in points {
                out.extend(words::point_words(point));
            }
        }
        Ok(out)
    }

    /// One MSM. `scalars` is n*8 words, `bases` n*24; the answer is 36.
    ///
    /// Falls back to blst rather than returning an error, for the same reason
    /// `create` does: the caller is a ring the prover is blocked on.
    pub async fn msm_words(&self, scalars: &[u32], bases: &[u32]) -> Vec<u32> {
        let Some(input) = CanonicalMsm::new(scalars, bases) else {
            return vec![0u32; words::POINT_WORDS];
        };
        if input.is_empty() {
            return vec![0u32; words::POINT_WORDS];
        }
        let out = match &self.gpu {
            Some(g) if self.raw_words => g.msm_g1_words_async(input).await,
            Some(g) => {
                let (sc, bs) = input.decode();
                g.msm_g1_async(&sc, &bs).await
            }
            None => {
                let (sc, bs) = input.decode();
                self.cpu.msm_g1(&sc, &bs)
            }
        };
        words::point_words(out).to_vec()
    }

    /// blst's answer for the SAME words the agent received.
    ///
    /// This separates the two ways a bridge result can be wrong — the words
    /// arrived wrong, or the device computed wrong — and it can only do that
    /// from inside the agent, on the bytes the agent actually got. It computes a
    /// whole second MSM, so a caller that runs it on every request has doubled
    /// the work and is no longer measuring the GPU.
    pub fn blst_words(&self, scalars: &[u32], bases: &[u32]) -> Vec<u32> {
        let Some(input) = CanonicalMsm::new(scalars, bases) else {
            return vec![0u32; words::POINT_WORDS];
        };
        let (sc, bs) = input.decode();
        words::point_words(self.cpu.msm_g1(&sc, &bs)).to_vec()
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use midnight_curves::{Fq, G1Affine};
    use std::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };

    // With no GPU, this future completes on its first poll. No executor or
    // adapter is needed to pin the production entry point's CPU fallback.
    fn without_gpu<F: Future>(future: F) -> F::Output {
        let mut future = pin!(future);
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("no-GPU fallback must not await a device"),
        }
    }

    #[test]
    fn absent_gpu_and_diagnostic_reference_agree_for_canonical_words() {
        let agent = Agent {
            gpu: None,
            cpu: CpuBackend {
                thread_cap: Some(1),
            },
            raw_words: true,
            batch_limit: 4,
            windows: Default::default(),
            next_window: Default::default(),
        };
        let scalars = words::scalar_words(&[Fq::from(7), Fq::from(19)]);
        // All-zero affine words encode infinity, including when the scalar
        // is non-zero. Decoding must preserve it rather than reject it.
        let bases = vec![0; 2 * words::BASE_WORDS];
        let expected = agent.blst_words(&scalars, &bases);
        assert_eq!(without_gpu(agent.msm_words(&scalars, &bases)), expected);
        assert_eq!(expected, vec![0; words::POINT_WORDS]);
        // Keep the ABI size assumption visible next to the input above.
        assert_eq!(std::mem::size_of::<G1Affine>(), words::BASE_WORDS * 4);
    }

    #[test]
    fn both_entry_points_refuse_trailing_and_noncanonical_words() {
        let agent = Agent {
            gpu: None,
            cpu: CpuBackend {
                thread_cap: Some(1),
            },
            raw_words: true,
            batch_limit: 4,
            windows: Default::default(),
            next_window: Default::default(),
        };
        for (scalars, bases) in [
            (vec![0; 9], vec![0; 24]),
            (vec![0; 8], vec![0; 25]),
            (vec![u32::MAX; 8], vec![0; 24]),
            (vec![], vec![]),
        ] {
            assert_eq!(
                without_gpu(agent.msm_words(&scalars, &bases)),
                vec![0; words::POINT_WORDS]
            );
            assert_eq!(
                agent.blst_words(&scalars, &bases),
                vec![0; words::POINT_WORDS]
            );
        }
    }
}
