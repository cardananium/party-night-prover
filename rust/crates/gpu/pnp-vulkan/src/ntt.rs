//! NTT shares the MSM device, command lifetime, buffers and memory admission.
use super::*;
use crate::ntt_common::{self, Kernel};

struct NttKernel<'a> {
    inner: &'a mut Inner,
    n: usize,
}

impl VulkanBackend {
    pub fn try_ntt(&self, a: &mut [Fq], log_n: u32, omega: Fq, twist: Option<[Fq; 2]>) -> bool {
        if self.is_dead()
            || pnp_accel::execution::cancelled()
            || std::env::var("PNP_NATIVE_NTT").as_deref() == Ok("off")
        {
            return false;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.ntt_policy.disabled() {
            return false;
        }
        if inner.ntt_flight.is_some() {
            return false;
        }
        let Some(budget) = inner.ntt_budget(a.len()) else {
            return false;
        };
        let mut policy = std::mem::take(&mut inner.ntt_policy);
        let result = policy.run(
            &mut NttKernel {
                inner: &mut inner,
                n: a.len(),
            },
            a,
            log_n,
            omega,
            twist,
            budget,
            self.cfg.budget_ms,
        );
        inner.ntt_policy = policy;
        if matches!(result, Ok(true)) && inner.ntt_cache_dirty {
            inner.g.save_cache();
            inner.ntt_cache_dirty = false;
        }
        if result.is_err()
            && (inner.pipes.ntt_bitrev == vkr::Pipeline::null()
                || inner.pipes.ntt_stage == vkr::Pipeline::null()
                || inner.pipes.ntt_stage2 == vkr::Pipeline::null())
        {
            inner.ntt_policy.disable();
        }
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
            Err(e) => {
                if std::env::var_os("PNP_TRACE_STAGES").is_some() {
                    eprintln!("PNP_NATIVE_NTT_ERROR {e}");
                }
                false
            }
        }
    }

    pub fn ntt_stats(&self) -> ntt_common::Stats {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ntt_policy
            .stats
    }

    pub fn begin_ntt(
        &self,
        a: &[Fq],
        log_n: u32,
        omega: Fq,
        twist: Option<[Fq; 2]>,
    ) -> Option<u64> {
        if self.is_dead()
            || pnp_accel::execution::cancelled()
            || log_n > 30
            || a.len() != 1usize.checked_shl(log_n)?
        {
            return None;
        }
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.ntt_flight.is_some() {
            return None;
        }
        let budget = inner.ntt_budget(a.len())?;
        let ready = inner
            .ntt_policy
            .ready(log_n, twist.is_some(), budget, self.cfg.budget_ms);
        if ready == Some(false) {
            inner.ntt_policy.stats.declined += 1;
            return None;
        }
        let started = std::time::Instant::now();
        let mut policy = std::mem::take(&mut inner.ntt_policy);
        let mut kernel = NttKernel {
            inner: &mut inner,
            n: a.len(),
        };
        let result = if ready == Some(true) {
            kernel.enqueue(a, log_n, omega, twist).map(|_| true)
        } else {
            policy.evaluate(
                &mut kernel,
                a,
                log_n,
                omega,
                twist,
                budget,
                self.cfg.budget_ms,
            )
        };
        inner.ntt_policy = policy;
        match result {
            Ok(true) => {
                let tag =
                    ntt_common::FlightTag::new(a.len(), (ready == Some(true)).then_some(started));
                let id = tag.id;
                inner.ntt_flight = Some(tag);
                Some(id)
            }
            other => {
                if ready == Some(true) && other.is_err() {
                    inner.ntt_policy.stats.failures += 1;
                }
                if other.is_err()
                    && (inner.pipes.ntt_bitrev == vkr::Pipeline::null()
                        || inner.pipes.ntt_stage == vkr::Pipeline::null()
                        || inner.pipes.ntt_stage2 == vkr::Pipeline::null())
                {
                    inner.ntt_policy.disable();
                }
                if matches!(
                    other,
                    Err(VkError::DeviceLost) | Err(VkError::Timeout { .. })
                ) {
                    self.dead.store(true, Ordering::Release);
                    self.recovered_calls.fetch_add(1, Ordering::Relaxed);
                }
                let _ = inner.trim();
                None
            }
        }
    }

    pub fn land_ntt(&self, ticket: u64, a: &mut [Fq]) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !inner
            .ntt_flight
            .as_ref()
            .is_some_and(|f| f.id == ticket && f.count == a.len())
        {
            return false;
        }
        let tag = inner.ntt_flight.take().unwrap();
        let copied = std::time::Instant::now();
        let result = inner
            .g
            .wait()
            .and_then(|_| inner.bufs[b::SCALARS].get().invalidate());
        if result.is_ok() {
            let output = unsafe {
                std::slice::from_raw_parts(inner.bufs[b::SCALARS].get().ptr.cast::<Fq>(), a.len())
            };
            a.copy_from_slice(output);
            inner.ntt_policy.stats.calls += 1;
            if tag.started.is_some() {
                inner.ntt_policy.stats.flights += 1;
            }
            if inner.ntt_cache_dirty {
                inner.g.save_cache();
                inner.ntt_cache_dirty = false;
            }
        } else {
            inner.ntt_policy.stats.failures += 1;
            self.dead.store(true, Ordering::Release);
            self.recovered_calls.fetch_add(1, Ordering::Relaxed);
            let _ = inner.trim();
        }
        inner.ntt_policy.stats.gpu_wall_ms +=
            tag.started.unwrap_or(copied).elapsed().as_secs_f64() * 1e3;
        result.is_ok()
    }

    pub fn cancel_ntt(&self, ticket: u64) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.ntt_flight.as_ref().is_some_and(|f| f.id == ticket) && inner.trim().is_err() {
            self.dead.store(true, Ordering::Release);
        }
    }
}

impl ntt_common::FlightBackend for VulkanBackend {
    fn begin_ntt(&self, a: &[Fq], k: u32, w: Fq, t: Option<[Fq; 2]>) -> Option<u64> {
        self.begin_ntt(a, k, w, t)
    }
    fn land_ntt(&self, ticket: u64, a: &mut [Fq]) -> bool {
        self.land_ntt(ticket, a)
    }
    fn cancel_ntt(&self, ticket: u64) {
        self.cancel_ntt(ticket)
    }
}

impl NttKernel<'_> {
    fn enqueue(
        &mut self,
        input: &[Fq],
        log_n: u32,
        omega: Fq,
        twist: Option<[Fq; 2]>,
    ) -> Result<(), VkError> {
        let i = &mut *self.inner;
        if i.pipes.ntt_bitrev == vkr::Pipeline::null()
            || i.pipes.ntt_stage == vkr::Pipeline::null()
            || i.pipes.ntt_stage2 == vkr::Pipeline::null()
        {
            let spec = SpecConsts(vec![(10, i.cfg.local_size)]);
            for (name, slot) in [
                ("ntt_bitrev", &mut i.pipes.ntt_bitrev),
                ("ntt_stage", &mut i.pipes.ntt_stage),
                ("ntt_stage2", &mut i.pipes.ntt_stage2),
            ] {
                if *slot == vkr::Pipeline::null() {
                    crate::vk::set_label(name);
                    *slot = i.g.pipeline(
                        spirv(i.variant, name)
                            .ok_or_else(|| VkError::Unsupported(format!("missing {name}")))?,
                        i.main_pl,
                        &spec,
                    )?;
                    i.ntt_cache_dirty = true;
                }
            }
        }
        let (lo, twist) = twist
            .map(|t| ntt_common::twist_table(t, log_n))
            .unwrap_or((0, Vec::new()));
        let mut sizes = main_sizes();
        sizes[b::SCALARS] = (self.n * 32) as u64;
        sizes[b::BASES] = (self.n * 16) as u64;
        sizes[b::COUNTS] = (twist.len() * 32).max(4) as u64;
        i.prepare_buffers_for(sizes, (twist.len() * 32) as u64, true)?;
        let data = i.bufs[b::SCALARS].get();
        unsafe {
            std::ptr::copy_nonoverlapping(input.as_ptr(), data.ptr.cast::<Fq>(), self.n);
        }
        data.flush()?;
        if i.ntt_key != Some((omega, self.n)) {
            let tw = i.bufs[b::BASES].get();
            let out = unsafe { std::slice::from_raw_parts_mut(tw.ptr.cast::<Fq>(), self.n / 2) };
            ntt_common::fill_twiddles(out, omega);
            tw.flush()?;
            i.ntt_key = Some((omega, self.n));
        }
        if !twist.is_empty() {
            unsafe {
                i.bufs[b::COUNTS].get().write(&twist);
            }
        }
        let set = i.alloc_main_set()?;
        let cmd = i.g.begin()?;
        i.dispatch(
            cmd,
            set,
            i.pipes.ntt_bitrev,
            [self.n as u32, log_n, 0, lo],
            self.n as u64,
        )?;
        i.g.barrier(cmd);
        let mut s = 0;
        while s < log_n {
            let two = s + 1 < log_n;
            i.dispatch(
                cmd,
                set,
                if two {
                    i.pipes.ntt_stage2
                } else {
                    i.pipes.ntt_stage
                },
                [self.n as u32, log_n, 1 << s, lo],
                (self.n >> if two { 2 } else { 1 }) as u64,
            )?;
            i.g.barrier(cmd);
            s += if two { 2 } else { 1 };
        }
        i.g.host_read_barrier(cmd);
        i.g.submit(cmd)?;
        Ok(())
    }
}

impl Kernel for NttKernel<'_> {
    type Error = VkError;
    fn execute(
        &mut self,
        input: &[Fq],
        log_n: u32,
        omega: Fq,
        twist: Option<[Fq; 2]>,
    ) -> Result<(), VkError> {
        self.enqueue(input, log_n, omega, twist)?;
        self.inner.g.wait()?;
        self.inner.bufs[b::SCALARS].get().invalidate()?;
        Ok(())
    }

    fn output(&self) -> &[Fq] {
        unsafe {
            std::slice::from_raw_parts(self.inner.bufs[b::SCALARS].get().ptr.cast::<Fq>(), self.n)
        }
    }
}

impl Inner {
    fn ntt_budget(&mut self, n: usize) -> Option<u64> {
        // A previous MSM or another transform size must not survive beside
        // the calibration's CPU reference and tables.
        if (self.buffer_kind != BufferKind::Ntt || self.ntt_key.is_none_or(|(_, size)| size != n))
            && self.trim().is_err()
        {
            return None;
        }
        self.compute_budget()
    }

    pub(super) fn compute_budget(&mut self) -> Option<u64> {
        self.caps.refresh_memory();
        let memory = &self.caps.memory;
        if (self.budget.process_bytes.is_some()
            || memory.process_cap.is_some()
            || memory.injected_process_cap.is_some())
            && memory.in_use.is_none()
        {
            return None;
        }
        let process_remaining = self
            .budget
            .process_bytes
            .map(|cap| cap.saturating_sub(memory.in_use.unwrap_or(0)));
        let host = match (memory.headroom(), process_remaining) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let available = host
            .map(|h| {
                h.saturating_sub(self.budget.host_reserve_bytes)
                    .saturating_add(self.g.memory_stats().live_bytes)
            })
            .unwrap_or(u64::MAX);
        Some(available.min(self.budget.device_bytes.unwrap_or(u64::MAX)))
    }
}
