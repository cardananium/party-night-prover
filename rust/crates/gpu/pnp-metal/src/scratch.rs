//! One bounded buffer layout, shared by single MSM and fused jobs. All entries
//! are idle before prepare/trim: the caller holds submission ownership and has
//! drained the completed command buffer's autorelease pool.
use crate::gpu::{Gpu, GpuError};

#[derive(Debug, Default, Clone, Copy)]
pub struct ScratchStats {
    pub retained_bytes: u64,
    pub peak_bytes: u64,
    pub allocations: u64,
    pub reused: u64,
    pub trims: u64,
}

#[derive(Default)]
pub(crate) struct Scratch {
    buffers: Vec<Option<metal::Buffer>>,
    stats: ScratchStats,
}
impl Scratch {
    pub fn stats(&self) -> ScratchStats {
        self.stats
    }
    pub fn trim(&mut self) {
        if !self.buffers.is_empty() {
            self.stats.trims += 1;
        }
        self.buffers.clear();
        self.stats.retained_bytes = 0;
    }
    pub fn prepare(
        &mut self,
        gpu: &Gpu,
        requested: &[u64],
        budget: u64,
    ) -> Result<Vec<metal::Buffer>, GpuError> {
        let needed = requested
            .iter()
            .try_fold(0u64, |s, n| s.checked_add(*n))
            .ok_or_else(|| GpuError::ResourceLimit("scratch size overflow".into()))?;
        if needed > budget {
            return Err(GpuError::ResourceLimit(format!(
                "scratch requires {needed} bytes; budget {budget}"
            )));
        }
        // Drop unused batch slots and oversize capacities when they would
        // exceed the total budget. There is no retired allocation list.
        self.buffers.truncate(requested.len());
        let grown = requested
            .iter()
            .enumerate()
            .map(|(i, n)| {
                self.buffers
                    .get(i)
                    .and_then(|b| b.as_ref())
                    .map_or(*n, |b| b.length().max(*n))
            })
            .sum::<u64>();
        if grown > budget {
            self.trim();
        }
        self.buffers.resize_with(requested.len(), || None);
        // Release replaced buffers BEFORE allocating their replacements.
        for (slot, n) in self.buffers.iter_mut().zip(requested) {
            if slot.as_ref().is_some_and(|b| b.length() < *n) {
                *slot = None;
            }
        }
        self.stats.retained_bytes = self.buffers.iter().flatten().map(|b| b.length()).sum();
        for (slot, n) in self.buffers.iter_mut().zip(requested) {
            if slot.is_some() {
                self.stats.reused += 1;
                continue;
            }
            let b = gpu.try_buf_zeroed(*n)?;
            self.stats.allocations += 1;
            self.stats.retained_bytes += b.length();
            self.stats.peak_bytes = self.stats.peak_bytes.max(self.stats.retained_bytes);
            *slot = Some(b);
        }
        Ok(self
            .buffers
            .iter()
            .map(|b| b.as_ref().unwrap().clone())
            .collect())
    }
}
