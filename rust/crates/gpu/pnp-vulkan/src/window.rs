//! Native Vulkan numerator interpreter; selected only after an exact CPU probe.
use super::*;
use crate::window_common::{Inputs, Kernel};
use pnp_domain::window::WindowCall;

struct WindowKernel<'a> {
    inner: &'a mut Inner,
    rows: usize,
}

impl VulkanBackend {
    pub fn try_window(&self, call: &WindowCall<'_>) -> bool {
        if self.is_dead()
            || pnp_accel::execution::cancelled()
            || std::env::var("PNP_NATIVE_WINDOW").as_deref() == Ok("off")
        {
            return false;
        }
        let Some(input) = (unsafe { Inputs::parse(call) }) else {
            return false;
        };
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(budget) = inner.compute_budget() else {
            return false;
        };
        let mut policy = std::mem::take(&mut inner.window_policy);
        let result = policy.run(
            &mut WindowKernel {
                inner: &mut inner,
                rows: call.rows,
            },
            &input,
            budget,
            self.cfg.budget_ms,
        );
        inner.window_policy = policy;
        if !matches!(result, Ok(true)) {
            let _ = inner.trim();
        }
        match result {
            Ok(take) => take,
            Err(VkError::DeviceLost) | Err(VkError::Timeout { .. }) => {
                self.dead.store(true, Ordering::Release);
                self.recovered_calls.fetch_add(1, Ordering::Relaxed);
                false
            }
            // No room for this shape — its buffers against the device's
            // GPU memory budget, the host's headroom —: the shape is declined from
            // now on, and the device keeps the windows it has room for. (A
            // refusal used to switch the windows off for the process: one
            // circuit of 2^15 rows cost the 2^13- and 2^14-row circuits
            // proved after it their windows.)
            Err(VkError::BudgetExceeded) => {
                inner.window_policy.refuse(&input, self.cfg.budget_ms);
                if std::env::var_os("PNP_TRACE_STAGES").is_some() {
                    eprintln!("PNP_NATIVE_WINDOW_REFUSED rows={} elements={} packed_bytes={} budget={budget}", call.rows, input.elements, input.elements as u64 * 32);
                }
                false
            }
            Err(e) => {
                inner.window_policy.disable();
                if std::env::var_os("PNP_TRACE_STAGES").is_some() {
                    eprintln!("PNP_NATIVE_WINDOW_ERROR {e}");
                }
                false
            }
        }
    }
    pub fn window_stats(&self) -> window_common::Stats {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .window_policy
            .stats
    }
}

impl Kernel for WindowKernel<'_> {
    type Error = VkError;
    fn execute(&mut self, input: &Inputs<'_>) -> Result<(), VkError> {
        let i = &mut *self.inner;
        if i.pipes.window == vkr::Pipeline::null() {
            crate::vk::set_label("window");
            i.pipes.window = i.g.pipeline(
                spirv(i.variant, "window")
                    .ok_or_else(|| VkError::Unsupported("missing window kernel".into()))?,
                i.main_pl,
                &SpecConsts(vec![(10, i.cfg.local_size)]),
            )?;
            i.g.save_cache();
        }
        let c = input.call;
        let mut meta = vec![
            c.ops.len() as u32,
            c.out_reg as u32,
            c.rotations.len() as u32,
            (4 + input.offsets.len()) as u32,
        ];
        meta.extend_from_slice(&input.offsets);
        meta.extend(c.rotations.iter().map(|r| *r as u32));
        let ops: Vec<_> = c.ops.iter().map(|op| op.words()).collect();
        let mut sizes = main_sizes();
        sizes[b::SCALARS] = (input.elements * 32) as u64;
        sizes[b::BASES] = (c.rows * 32) as u64;
        sizes[b::COUNTS] = (ops.len() * 16) as u64;
        sizes[b::OFFS] = (meta.len() * 4) as u64;
        i.prepare_buffers_kind(
            sizes,
            (c.rows * 32 + ops.len() * 16 + meta.len() * 4) as u64,
            BufferKind::Window,
        )?;
        let data = i.bufs[b::SCALARS].get();
        input.pack_into(unsafe {
            std::slice::from_raw_parts_mut(data.ptr.cast::<Fq>(), input.elements)
        });
        data.flush()?;
        unsafe {
            i.bufs[b::COUNTS].get().write(&ops);
            i.bufs[b::OFFS].get().write(&meta);
        }
        let set = i.alloc_main_set()?;
        let cmd = i.g.begin()?;
        i.dispatch(
            cmd,
            set,
            i.pipes.window,
            [c.rows as u32, c.n as u32, c.base as u32, c.start as u32],
            c.rows as u64,
        )?;
        i.g.host_read_barrier(cmd);
        i.g.submit_and_wait(cmd)?;
        i.bufs[b::BASES].get().invalidate()?;
        Ok(())
    }
    fn output(&self) -> &[Fq] {
        unsafe {
            std::slice::from_raw_parts(self.inner.bufs[b::BASES].get().ptr.cast::<Fq>(), self.rows)
        }
    }
}
