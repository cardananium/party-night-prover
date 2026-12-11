//! Direct Metal NTT over the scalar field. Input is untouched on refusal/fault.
use crate::gpu::{Batch, Dispatch, Gpu, GpuError, Submission};
use crate::ntt_common::{self, Kernel};
use midnight_curves::Fq;

pub(crate) struct Ntt {
    gpu: Gpu,
    bitrev: metal::ComputePipelineState,
    stage: metal::ComputePipelineState,
    stage2: metal::ComputePipelineState,
    data: Option<metal::Buffer>,
    tw: Option<metal::Buffer>,
    twist: Option<metal::Buffer>,
    key: Option<(Fq, usize)>,
    n: usize,
    pending: Option<Submission>,
    pub(crate) flight: Option<ntt_common::FlightTag>,
}
unsafe impl Send for Ntt {}

impl crate::ntt_common::FlightBackend for crate::sorted::SortedBackend {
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

impl Ntt {
    pub(crate) fn new(
        state: std::sync::Arc<crate::gpu::SubmissionState>,
    ) -> Result<Self, GpuError> {
        let source = format!(
            "{}\n{}",
            include_str!("shaders/fr.metal"),
            include_str!("shaders/ntt.metal")
        );
        let mut gpu = Gpu::new_ntt(&source)?;
        gpu.submission_state = state;
        Ok(Self {
            bitrev: gpu.pipeline("ntt_bitrev")?,
            stage: gpu.pipeline("ntt_stage")?,
            stage2: gpu.pipeline("ntt_stage2")?,
            gpu,
            data: None,
            tw: None,
            twist: None,
            key: None,
            n: 0,
            pending: None,
            flight: None,
        })
    }

    pub(crate) fn trim(&mut self) {
        // A pressure trim invalidates the ticket, but first waits for every
        // command using these buffers. The domain still owns its CPU input.
        self.pending = None;
        self.flight = None;
        self.data = None;
        self.tw = None;
        self.twist = None;
        self.key = None;
        self.n = 0;
    }

    pub(crate) fn prepare_for(&mut self, n: usize, budget: u64) {
        if self.n != n || self.bytes() > budget {
            self.trim();
        }
    }

    pub(crate) fn bytes(&self) -> u64 {
        [&self.data, &self.tw, &self.twist]
            .iter()
            .filter_map(|b| b.as_ref())
            .map(|b| b.length())
            .sum()
    }

    fn exact(gpu: &Gpu, slot: &mut Option<metal::Buffer>, bytes: u64) -> Result<(), GpuError> {
        if slot.as_ref().is_none_or(|b| b.length() != bytes.max(4)) {
            *slot = None;
            *slot = Some(gpu.try_buf_zeroed(bytes)?);
        }
        Ok(())
    }
    pub(crate) fn enqueue(
        &mut self,
        input: &[Fq],
        log_n: u32,
        omega: Fq,
        twist: Option<[Fq; 2]>,
    ) -> Result<(), GpuError> {
        self.n = input.len();
        Self::exact(&self.gpu, &mut self.data, (self.n * 32) as u64)?;
        if self.key != Some((omega, self.n)) {
            self.tw = None;
            self.key = None;
            Self::exact(&self.gpu, &mut self.tw, (self.n * 16) as u64)?;
            let tw = self.tw.as_ref().unwrap();
            // Metal's shared allocation is suitably aligned and no submission
            // is pending while these CPU writes are made.
            let out =
                unsafe { std::slice::from_raw_parts_mut(tw.contents().cast::<Fq>(), self.n / 2) };
            ntt_common::fill_twiddles(out, omega);
            self.key = Some((omega, self.n));
        }
        let (lo, table) = twist
            .map(|t| ntt_common::twist_table(t, log_n))
            .unwrap_or((0, Vec::new()));
        Self::exact(&self.gpu, &mut self.twist, (table.len() * 32).max(4) as u64)?;
        if !table.is_empty() {
            self.gpu.write(self.twist.as_ref().unwrap(), &table);
        }
        let data = self.data.as_ref().unwrap();
        let tw = self.tw.as_ref().unwrap();
        let twist = self.twist.as_ref().unwrap();
        self.gpu.write(data, input);
        let dispatch = |pso, threads, half| {
            Dispatch::new(&self.gpu, pso, threads)
                .buf(0, data)
                .buf(1, tw)
                .buf(2, twist)
                .params(3, [self.n as u32, log_n, half, lo])
        };
        let batch = Batch::new(&self.gpu);
        batch.add(dispatch(&self.bitrev, self.n as u64, 0));
        let mut s = 0;
        while s < log_n {
            let two = s + 1 < log_n;
            batch.add(dispatch(
                if two { &self.stage2 } else { &self.stage },
                (self.n >> if two { 2 } else { 1 }) as u64,
                1 << s,
            ));
            s += if two { 2 } else { 1 };
        }
        self.pending = Some(batch.submit());
        Ok(())
    }

    pub(crate) fn wait(&mut self) -> Result<(), GpuError> {
        if let Some(pending) = self.pending.take() {
            pending.wait()?;
        }
        Ok(())
    }
}

impl Kernel for Ntt {
    type Error = GpuError;

    fn execute(
        &mut self,
        input: &[Fq],
        log_n: u32,
        omega: Fq,
        twist: Option<[Fq; 2]>,
    ) -> Result<(), GpuError> {
        self.enqueue(input, log_n, omega, twist)?;
        self.wait()
    }

    fn output(&self) -> &[Fq] {
        unsafe {
            std::slice::from_raw_parts(self.data.as_ref().unwrap().contents().cast::<Fq>(), self.n)
        }
    }
}
