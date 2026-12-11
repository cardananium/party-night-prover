//! The Vulkan host layer: loader, device, memory, pipelines, dispatch geometry.
//!
//! Raw `ash` rather than `wgpu` because the interesting decisions here are
//! memory placement, submission granularity and specialization constants, and
//! `wgpu` would put WGSL and a translation layer between the SPIR-V and the
//! driver — on a fleet where the driver ships in the system image and never
//! updates, that is an extra compiler nobody can patch.
//!
//! # The C string boundary
//!
//! `c_char` is `i8` on Apple and `u8` on `aarch64-linux-android`. The MSM
//! prototype declared its extension-name array as `Vec<*const i8>`, which
//! compiled on the machine it was written on and made the crate unbuildable for
//! the platform it was written for. Everything here goes through
//! `std::os::raw::c_char` and `CStr`, so the sign is the target's business.
//! `tests` alone would not have caught it; `cargo build --target
//! aarch64-linux-android` does, and that is now the first thing CI runs.
//!
//! # Dispatch geometry
//!
//! [`Gpu::grid_1d`] is the whole story: `maxComputeWorkGroupCount[0]` is 65535
//! on a large share of the fleet — the Vulkan-mandated minimum, and exactly what
//! SwiftShader reports — and `vkCmdDispatch` past it is undefined behaviour, not
//! a clamp. Every dispatch in this crate goes through it, and the kernels read
//! their linear index through `pnp_gid()` in `shaders/grid.glsl`.

use std::ffi::CStr;
use std::os::raw::c_char;

use crate::{cache, memory};
use ash::{vk, Device, Entry, Instance};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

// ------------------------------------------------------------------- errors

/// What can go wrong before or during a dispatch.
///
/// `DeviceLost` is first-class rather than folded into a generic API error
/// because it is the one failure a mobile GPU actually produces in the field —
/// a watchdog kill, a driver reset, an app backgrounded mid-submission — and
/// the only correct response is different from every other error: drop the
/// device, fall back to the CPU, and finish the proof.
#[derive(Debug)]
pub enum VkError {
    /// No Vulkan loader, or it refused to initialise.
    Loader(String),
    /// A loader exists but no physical device offers a compute queue.
    NoDevice,
    /// The device was lost. See the type-level note.
    DeviceLost,
    /// A dispatch did not complete inside the fence timeout.
    Timeout { waited_ms: u64 },
    /// The device cannot run this configuration, and says why.
    Unsupported(String),
    /// A preflight refused allocations; no GPU work was submitted.
    BudgetExceeded,
    /// Any other Vulkan call.
    Api(vk::Result),
}

impl std::fmt::Display for VkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VkError::Loader(m) => write!(f, "Vulkan loader: {m}"),
            VkError::NoDevice => write!(f, "no Vulkan device with a compute queue"),
            VkError::DeviceLost => write!(
                f,
                "the Vulkan device was lost (watchdog, driver reset, or the app \
                 was backgrounded mid-submission)"
            ),
            VkError::Timeout { waited_ms } => {
                write!(f, "a dispatch did not complete within {waited_ms} ms")
            }
            VkError::Unsupported(m) => write!(f, "unsupported: {m}"),
            VkError::BudgetExceeded => write!(
                f,
                "Vulkan allocation exceeds the device, host, or application budget"
            ),
            VkError::Api(r) => write!(f, "Vulkan call failed: {r:?}"),
        }
    }
}

impl std::error::Error for VkError {}

impl From<vk::Result> for VkError {
    fn from(r: vk::Result) -> Self {
        // Fold the loss at the boundary rather than at every call site: any
        // Vulkan entry point may return it once the device is gone, and a
        // caller that matched on `Api(ERROR_DEVICE_LOST)` in one place and not
        // another would recover in one place and not another.
        if r == vk::Result::ERROR_DEVICE_LOST {
            VkError::DeviceLost
        } else {
            VkError::Api(r)
        }
    }
}

pub type Result<T> = std::result::Result<T, VkError>;

// -------------------------------------------------------------- device info

/// What the device says about itself, in the terms this backend plans in.
/// A physical device with a compute queue, as seen before one is chosen.
#[derive(Debug, Clone)]
pub struct Candidate {
    /// Position in `enumerate_physical_devices`, which is what
    /// `PNP_VULKAN_DEVICE=<n>` names.
    pub index: usize,
    pub phys: vk::PhysicalDevice,
    pub qfi: u32,
    pub timestamp_valid_bits: u32,
    pub device_type: vk::PhysicalDeviceType,
    pub vendor_id: u32,
    pub name: String,
}

/// The vendor behind a PCI vendor id, for reports and for `PNP_VULKAN_DEVICE`.
pub fn vendor_name(vendor_id: u32) -> &'static str {
    match vendor_id {
        0x10DE => "nvidia",
        0x1002 => "amd",
        0x8086 => "intel",
        0x106B => "apple",
        0x13B5 => "arm",
        0x5143 => "qualcomm",
        0x1010 => "imagination",
        0x10005 => "mesa",
        _ => "unknown",
    }
}

/// Rank of a device type: discrete first, then integrated, then whatever
/// else can run a compute queue. Ties keep enumeration order.
fn type_rank(t: vk::PhysicalDeviceType) -> u8 {
    match t {
        vk::PhysicalDeviceType::DISCRETE_GPU => 0,
        vk::PhysicalDeviceType::INTEGRATED_GPU => 1,
        vk::PhysicalDeviceType::VIRTUAL_GPU => 2,
        vk::PhysicalDeviceType::CPU => 3,
        _ => 4,
    }
}

/// The device policy, pure so it can be tested without a Vulkan instance.
///
/// `want` is `PNP_VULKAN_DEVICE`: an enumeration index, a vendor name
/// (`nvidia`, `amd`, `intel`, `apple`, ...), or a case-insensitive substring
/// of the device name. Unset: the highest-ranked type, first among equals.
/// An override that matches nothing is an error surfaced as "no device",
/// not a silent fallback — a policy that quietly proves on the wrong GPU is
/// exactly what this exists to prevent.
pub fn choose_device<'a>(candidates: &'a [Candidate], want: Option<&str>) -> Option<&'a Candidate> {
    if let Some(w) = want.map(str::trim).filter(|w| !w.is_empty()) {
        if let Ok(i) = w.parse::<usize>() {
            return candidates.iter().find(|c| c.index == i);
        }
        let w = w.to_ascii_lowercase();
        return candidates
            .iter()
            .find(|c| vendor_name(c.vendor_id) == w)
            .or_else(|| {
                candidates
                    .iter()
                    .find(|c| c.name.to_ascii_lowercase().contains(&w))
            });
    }
    candidates
        .iter()
        .min_by_key(|c| (type_rank(c.device_type), c.index))
}

#[derive(Debug, Clone)]
pub struct DeviceInfo {
    pub name: String,
    /// The vendor, from the PCI vendor id.
    pub vendor: &'static str,
    /// Position in the instance's device enumeration.
    pub index: usize,
    pub api_version: (u32, u32, u32),
    pub device_type: &'static str,
    /// `maxComputeWorkGroupCount`. **`[0]` is 65535 on a large part of the
    /// Android fleet and on SwiftShader**, which is why [`Gpu::grid_1d`] exists.
    pub max_workgroup_count: [u32; 3],
    pub max_workgroup_size: [u32; 3],
    pub max_workgroup_invocations: u32,
    pub max_shared_memory: u32,
    pub max_storage_buffer_range: u32,
    /// `VkPhysicalDeviceSubgroupProperties::subgroupSize`, when the device
    /// reports it (Vulkan 1.1+). 16, 32, 64 and 128 are all present in the
    /// Android fleet.
    pub subgroup_size: Option<u32>,
    /// A memory type that is both `DEVICE_LOCAL` and `HOST_VISIBLE` exists.
    /// True on every integrated part, which is every Android GPU.
    pub unified_memory: bool,
    /// A `HOST_VISIBLE | HOST_CACHED` memory type exists, so readback
    /// buffers ([`Gpu::buffer_readback`]) are read through the CPU cache
    /// instead of uncached mappings. Absent on SwiftShader and some older
    /// drivers; then readback buffers get the upload buffers' flags.
    pub cached_readback: bool,
    /// `shaderInt64`. Present on roughly a third of the fleet; SwiftShader
    /// reports false. Nothing on the shipping path may require it.
    pub shader_int64: bool,
    pub timestamp_valid_bits: u32,
    pub timestamp_period_ns: f32,
}

impl std::fmt::Display for DeviceInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} [{} {} #{}] vk{}.{}.{} subgroup={} unified={} cached_rb={} wg<={} grid_x<={} shared={}KiB int64={} ts_bits={} ts_period={}",
            self.name,
            self.vendor,
            self.device_type,
            self.index,
            self.api_version.0,
            self.api_version.1,
            self.api_version.2,
            self.subgroup_size
                .map(|s| s.to_string())
                .unwrap_or_else(|| "?".into()),
            self.unified_memory,
            self.cached_readback,
            self.max_workgroup_invocations,
            self.max_workgroup_count[0],
            self.max_shared_memory / 1024,
            self.shader_int64,
            self.timestamp_valid_bits,
            self.timestamp_period_ns
        )
    }
}

// --------------------------------------------------------------------- Gpu

/// One physical device, one compute queue, one command buffer.
/// Timestamp slots. Ten dispatches plus a base and headroom.
const STAMP_SLOTS: u32 = 16;

pub struct Gpu {
    #[allow(dead_code)]
    entry: std::mem::ManuallyDrop<Entry>,
    pub instance: Instance,
    pub phys: vk::PhysicalDevice,
    pub device: Device,
    pub queue: vk::Queue,
    pub qfi: u32,
    pub pool: vk::CommandPool,
    pub cmd: vk::CommandBuffer,
    pub fence: vk::Fence,
    /// Timestamp query pool, when the queue supports one.
    stamps: Option<vk::QueryPool>,
    pub mem_props: vk::PhysicalDeviceMemoryProperties,
    pub info: DeviceInfo,
    /// Overrides `info.max_workgroup_count[0]` for [`Gpu::grid_1d`].
    ///
    /// This is a *test* hook with a real job. The fold past
    /// `maxComputeWorkGroupCount[0]` is the one piece of Android-specific
    /// geometry that no Apple device will ever exercise: MoltenVK reports a
    /// limit in the millions, so on the machine this crate is developed on the
    /// folded path is dead code, and dead code is where defects live. Forcing
    /// the limit down to Vulkan's mandated minimum makes the fold reachable on
    /// any device, which is what `tests/grid.rs` does.
    forced_max_groups_x: Option<u32>,
    memory_budget_ext: bool,
    pub max_allocations: u32,
    pending: AtomicBool,
    lost: AtomicBool,
    abandon: bool,
    #[cfg(feature = "fault-injection")]
    fail_allocation_after: AtomicU64,
    live_bytes: AtomicU64,
    live_allocations: AtomicU64,
    allocated_bytes: AtomicU64,
    freed_bytes: AtomicU64,
    allocations: AtomicU64,
    peak_bytes: AtomicU64,
    pipeline_cache: vk::PipelineCache,
    cache_file: Option<cache::PipelineCacheConfig>,
    cache_key: [u8; 32],
    pub cache_stats: cache::PipelineCacheStats,
}

// Every handle is an opaque `u64` and every use is serialised behind the
// backend's mutex, but for the pipelines a backend's construction builds on
// threads of its own through a `PipelineMaker` (the device and the pipeline
// cache, which Vulkan synchronises itself); `Gpu` owns no thread-affine state.
unsafe impl Send for Gpu {}

/// How long to wait on a fence before declaring the dispatch wedged.
///
/// A phone's compute watchdog fires in the low seconds; a wait that cannot time
/// out hangs the prover instead of reporting the loss. Thirty seconds is far
/// above any legitimate MSM here and far below "wedged forever".
pub const FENCE_TIMEOUT_NS: u64 = 30_000_000_000;

struct InstanceBuild(Option<Instance>);
impl Drop for InstanceBuild {
    fn drop(&mut self) {
        if let Some(i) = self.0.take() {
            unsafe { i.destroy_instance(None) };
        }
    }
}
struct DeviceBuild {
    device: Option<Device>,
    pool: vk::CommandPool,
    fence: vk::Fence,
    stamps: Option<vk::QueryPool>,
}
impl Drop for DeviceBuild {
    fn drop(&mut self) {
        if let Some(d) = self.device.take() {
            unsafe {
                if let Some(p) = self.stamps {
                    d.destroy_query_pool(p, None);
                }
                d.destroy_fence(self.fence, None);
                d.destroy_command_pool(self.pool, None);
                d.destroy_device(None);
            }
        }
    }
}

impl Gpu {
    pub fn new() -> Result<Self> {
        let entry = load_entry()?;

        let app = vk::ApplicationInfo::default()
            .application_name(c"pnp-vulkan")
            .api_version(vk::API_VERSION_1_1);
        let ci = vk::InstanceCreateInfo::default().application_info(&app);
        let instance = unsafe { entry.create_instance(&ci, None)? };
        let mut instance_build = InstanceBuild(Some(instance.clone()));

        // Every device with a compute queue is a candidate. On a phone there
        // is one; on a desktop there may be an integrated Intel or AMD part
        // enumerated before the discrete card, and "first with compute" would
        // silently pick the slower one. The policy is in `choose_device`,
        // pure and unit-tested; `PNP_VULKAN_DEVICE` overrides it.
        let devices = unsafe { instance.enumerate_physical_devices()? };
        let mut candidates: Vec<Candidate> = Vec::new();
        for (index, d) in devices.into_iter().enumerate() {
            let qs = unsafe { instance.get_physical_device_queue_family_properties(d) };
            if let Some((i, q)) = qs
                .iter()
                .enumerate()
                .find(|(_, q)| q.queue_flags.contains(vk::QueueFlags::COMPUTE))
            {
                let p = unsafe { instance.get_physical_device_properties(d) };
                candidates.push(Candidate {
                    index,
                    phys: d,
                    qfi: i as u32,
                    timestamp_valid_bits: q.timestamp_valid_bits,
                    device_type: p.device_type,
                    vendor_id: p.vendor_id,
                    name: unsafe { CStr::from_ptr(p.device_name.as_ptr()) }
                        .to_string_lossy()
                        .into_owned(),
                });
            }
        }
        let want = std::env::var("PNP_VULKAN_DEVICE").ok();
        let pick = choose_device(&candidates, want.as_deref());
        let (phys, qfi, timestamp_valid_bits, device_index) = match pick {
            Some(c) => (c.phys, c.qfi, c.timestamp_valid_bits, c.index),
            None => {
                return Err(VkError::NoDevice);
            }
        };

        // MoltenVK advertises VK_KHR_portability_subset; Vulkan requires it be
        // enabled when present. On Android it simply is not there.
        //
        // `Vec<*const c_char>`, NOT `Vec<*const i8>`. That single character is
        // the difference: `c_char` is `u8` on aarch64-linux-android, so the `i8`
        // spelling makes the crate unbuildable for the only platform it targets.
        let exts = unsafe { instance.enumerate_device_extension_properties(phys)? };
        let mut ext_ptrs: Vec<*const c_char> = Vec::new();
        let memory_budget_ext = exts.iter().any(|e| {
            e.extension_name_as_c_str()
                .is_ok_and(|s| s == c"VK_EXT_memory_budget")
        });
        if memory_budget_ext {
            ext_ptrs.push(c"VK_EXT_memory_budget".as_ptr());
        }
        if exts.iter().any(|e| {
            e.extension_name_as_c_str()
                .map(|s| s == c"VK_KHR_portability_subset")
                .unwrap_or(false)
        }) {
            ext_ptrs.push(c"VK_KHR_portability_subset".as_ptr());
        }
        // `PNP_VULKAN_PIPELINE_STATS=1`: the driver's own statistics of every
        // pipeline built (VK_KHR_pipeline_executable_properties, where the
        // device has it), a `PNP_PIPELINE_STATS {json}` line each on stderr -
        // the registers, the occupancy and the spills a compiler chose, which
        // no count of the source tells (measured on two recent phones: every
        // MSM kernel at the register ceiling on one, 48 vec4 and 12 % of the
        // shader processor for k_accum; at 64 registers and spilling on the
        // other). Off: nothing asked, nothing enabled.
        // The extension and its feature both, asked of the device: an
        // extension listed whose feature is off would fail `create_device`.
        let stats_ext = std::env::var("PNP_VULKAN_PIPELINE_STATS").as_deref() == Ok("1")
            && exts.iter().any(|e| {
                e.extension_name_as_c_str()
                    .is_ok_and(|s| s == c"VK_KHR_pipeline_executable_properties")
            })
            && {
                let mut has = vk::PhysicalDevicePipelineExecutablePropertiesFeaturesKHR::default();
                let mut f2 = vk::PhysicalDeviceFeatures2::default().push_next(&mut has);
                unsafe { instance.get_physical_device_features2(phys, &mut f2) };
                has.pipeline_executable_info == vk::TRUE
            };
        if std::env::var("PNP_VULKAN_PIPELINE_STATS").as_deref() == Ok("1") {
            eprintln!("PNP_PIPELINE_STATS {{\"extension\":{stats_ext}}}");
        }
        if stats_ext {
            ext_ptrs.push(c"VK_KHR_pipeline_executable_properties".as_ptr());
        }
        let mut pep = vk::PhysicalDevicePipelineExecutablePropertiesFeaturesKHR::default()
            .pipeline_executable_info(true);

        let avail = unsafe { instance.get_physical_device_features(phys) };
        // `shaderInt64` is requested only where the device has it, and nothing
        // in the shipping kernels uses it. It exists so the 64-bit-accumulator
        // spelling of the CIOS loop can be *measured* against the native-carry
        // one on hardware that has both.
        let features =
            vk::PhysicalDeviceFeatures::default().shader_int64(avail.shader_int64 == vk::TRUE);

        let prio = [1.0f32];
        let qci = [vk::DeviceQueueCreateInfo::default()
            .queue_family_index(qfi)
            .queue_priorities(&prio)];
        let mut dci = vk::DeviceCreateInfo::default()
            .queue_create_infos(&qci)
            .enabled_extension_names(&ext_ptrs)
            .enabled_features(&features);
        if stats_ext {
            dci = dci.push_next(&mut pep);
        }
        let device = unsafe { instance.create_device(phys, &dci, None)? };
        if stats_ext {
            *STATS.lock().unwrap() = Some((
                device.handle(),
                ash::khr::pipeline_executable_properties::Device::new(&instance, &device),
            ));
        }
        let mut device_build = DeviceBuild {
            device: Some(device.clone()),
            pool: vk::CommandPool::null(),
            fence: vk::Fence::null(),
            stamps: None,
        };
        let queue = unsafe { device.get_device_queue(qfi, 0) };

        let pool = unsafe {
            device.create_command_pool(
                &vk::CommandPoolCreateInfo::default()
                    .queue_family_index(qfi)
                    .flags(vk::CommandPoolCreateFlags::RESET_COMMAND_BUFFER),
                None,
            )?
        };
        device_build.pool = pool;
        let cmd = unsafe {
            device.allocate_command_buffers(
                &vk::CommandBufferAllocateInfo::default()
                    .command_pool(pool)
                    .level(vk::CommandBufferLevel::PRIMARY)
                    .command_buffer_count(1),
            )?[0]
        };
        let fence = unsafe { device.create_fence(&vk::FenceCreateInfo::default(), None)? };
        device_build.fence = fence;

        // A timestamp pool, so the per-dispatch breakdown exists.
        //
        // `Phases` has carried fields for the histogram, sort, accumulate and
        // reduce since this crate was written and nothing ever filled them —
        // the wall-clock split says 87-98 % of an MSM is inside one submission,
        // and without these there is no way to see which dispatch that is. The
        // Metal sibling's three largest wins all came from exactly this view.
        //
        // `None` when the queue reports no valid timestamp bits, which is legal
        // and which some mobile drivers do; the breakdown then reports zeros
        // rather than the backend refusing to run.
        let stamps = if timestamp_valid_bits > 0 {
            let ci = vk::QueryPoolCreateInfo::default()
                .query_type(vk::QueryType::TIMESTAMP)
                .query_count(STAMP_SLOTS);
            unsafe { device.create_query_pool(&ci, None).ok() }
        } else {
            None
        };

        let mem_props = unsafe { instance.get_physical_device_memory_properties(phys) };
        device_build.stamps = stamps;
        let props = unsafe { instance.get_physical_device_properties(phys) };

        // Subgroup size is a Vulkan 1.1 property; chain it only if the device
        // reports 1.1 or better, because querying an unsupported struct is
        // undefined rather than merely empty.
        let subgroup_size = if props.api_version >= vk::API_VERSION_1_1 {
            let mut sub = vk::PhysicalDeviceSubgroupProperties::default();
            let mut p2 = vk::PhysicalDeviceProperties2::default().push_next(&mut sub);
            unsafe { instance.get_physical_device_properties2(phys, &mut p2) };
            (sub.subgroup_size > 0).then_some(sub.subgroup_size)
        } else {
            None
        };

        let hv = vk::MemoryPropertyFlags::HOST_VISIBLE | vk::MemoryPropertyFlags::HOST_COHERENT;
        let unified_memory = (0..mem_props.memory_type_count).any(|i| {
            mem_props.memory_types[i as usize]
                .property_flags
                .contains(hv | vk::MemoryPropertyFlags::DEVICE_LOCAL)
        });
        let cached_readback = (0..mem_props.memory_type_count).any(|i| {
            mem_props.memory_types[i as usize].property_flags.contains(
                vk::MemoryPropertyFlags::HOST_VISIBLE | vk::MemoryPropertyFlags::HOST_CACHED,
            )
        });

        let l = props.limits;
        let info = DeviceInfo {
            name: unsafe { CStr::from_ptr(props.device_name.as_ptr()) }
                .to_string_lossy()
                .into_owned(),
            vendor: vendor_name(props.vendor_id),
            index: device_index,
            api_version: (
                vk::api_version_major(props.api_version),
                vk::api_version_minor(props.api_version),
                vk::api_version_patch(props.api_version),
            ),
            device_type: match props.device_type {
                vk::PhysicalDeviceType::INTEGRATED_GPU => "integrated",
                vk::PhysicalDeviceType::DISCRETE_GPU => "discrete",
                vk::PhysicalDeviceType::VIRTUAL_GPU => "virtual",
                vk::PhysicalDeviceType::CPU => "cpu",
                _ => "other",
            },
            max_workgroup_count: l.max_compute_work_group_count,
            max_workgroup_size: l.max_compute_work_group_size,
            max_workgroup_invocations: l.max_compute_work_group_invocations,
            max_shared_memory: l.max_compute_shared_memory_size,
            max_storage_buffer_range: l.max_storage_buffer_range,
            subgroup_size,
            unified_memory,
            cached_readback,
            shader_int64: avail.shader_int64 == vk::TRUE,
            timestamp_valid_bits,
            timestamp_period_ns: l.timestamp_period,
        };

        device_build.device = None;
        instance_build.0 = None;
        Ok(Gpu {
            entry: std::mem::ManuallyDrop::new(entry),
            instance,
            phys,
            device,
            queue,
            qfi,
            pool,
            cmd,
            fence,
            stamps,
            mem_props,
            info,
            forced_max_groups_x: None,
            memory_budget_ext,
            max_allocations: l.max_memory_allocation_count,
            pending: AtomicBool::new(false),
            lost: AtomicBool::new(false),
            abandon: false,
            #[cfg(feature = "fault-injection")]
            fail_allocation_after: AtomicU64::new(u64::MAX),
            live_bytes: AtomicU64::new(0),
            live_allocations: AtomicU64::new(0),
            allocated_bytes: AtomicU64::new(0),
            freed_bytes: AtomicU64::new(0),
            allocations: AtomicU64::new(0),
            peak_bytes: AtomicU64::new(0),
            pipeline_cache: vk::PipelineCache::null(),
            cache_file: None,
            cache_key: [0; 32],
            cache_stats: cache::PipelineCacheStats::default(),
        })
    }

    pub fn info(&self) -> &DeviceInfo {
        &self.info
    }

    pub(crate) fn configure_cache(
        &mut self,
        config: Option<cache::PipelineCacheConfig>,
        shader_key: &[u8],
    ) {
        use sha2::{Digest, Sha256};
        let props = unsafe { self.instance.get_physical_device_properties(self.phys) };
        let mut hash = Sha256::new();
        hash.update(b"pnp-vulkan-pipelines-v1");
        for n in [
            props.vendor_id,
            props.device_id,
            props.driver_version,
            props.api_version,
        ] {
            hash.update(n.to_le_bytes());
        }
        hash.update(props.pipeline_cache_uuid);
        hash.update(shader_key);
        self.cache_key = hash.finalize().into();
        let mut data = Vec::new();
        if let Some(file) = &config {
            match cache::load(file, &self.cache_key) {
                Ok(Some(bytes))
                    if cache::validate_payload(
                        &bytes,
                        props.vendor_id,
                        props.device_id,
                        &props.pipeline_cache_uuid,
                    ) =>
                {
                    data = bytes
                }
                Ok(_) => self.cache_stats.rejected = file.path.exists(),
                Err(_) => self.cache_stats.io_failed = true,
            }
        }
        let created = unsafe {
            self.device.create_pipeline_cache(
                &vk::PipelineCacheCreateInfo::default().initial_data(&data),
                None,
            )
        };
        self.pipeline_cache = match created {
            Ok(cache) => {
                self.cache_stats.loaded_bytes = data.len() as u64;
                cache
            }
            Err(_) => {
                self.cache_stats.rejected = !data.is_empty();
                unsafe {
                    self.device
                        .create_pipeline_cache(&vk::PipelineCacheCreateInfo::default(), None)
                }
                .unwrap_or(vk::PipelineCache::null())
            }
        };
        self.cache_file = config;
    }

    pub(crate) fn save_cache(&mut self) {
        let Some(file) = &self.cache_file else { return };
        if self.pipeline_cache == vk::PipelineCache::null() {
            return;
        }
        // Bound the allocation before reading the driver blob. INCOMPLETE is
        // discarded rather than growing beyond the configured file limit.
        let mut length = 0usize;
        let get = self.device.fp_v1_0().get_pipeline_cache_data;
        let first = unsafe {
            get(
                self.device.handle(),
                self.pipeline_cache,
                &mut length,
                std::ptr::null_mut(),
            )
        };
        if first != vk::Result::SUCCESS || length > file.payload_limit() {
            return;
        }
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(length).is_err() {
            return;
        }
        bytes.resize(length, 0);
        let second = unsafe {
            get(
                self.device.handle(),
                self.pipeline_cache,
                &mut length,
                bytes.as_mut_ptr().cast(),
            )
        };
        if second != vk::Result::SUCCESS || length > bytes.len() {
            return;
        }
        bytes.truncate(length);
        match cache::save(file, &self.cache_key, &bytes) {
            Ok(true) => self.cache_stats.saved_bytes = length as u64,
            Ok(false) => (),
            Err(_) => self.cache_stats.io_failed = true,
        }
    }

    /// Pretend `maxComputeWorkGroupCount[0]` is this. See the field's docs.
    pub fn force_max_workgroup_count_x(&mut self, n: u32) {
        self.forced_max_groups_x = Some(n);
    }

    pub fn max_groups_x(&self) -> u32 {
        self.forced_max_groups_x
            .unwrap_or(self.info.max_workgroup_count[0])
            .max(1)
    }

    /// Split a 1-D launch of `groups` workgroups into a legal `(x, y, z)` grid.
    ///
    /// **This is the Android trap Metal does not have.** `dispatchThreads` in
    /// the Metal wrapper takes an arbitrary thread count and clamps nothing
    /// because it needs nothing clamped; `vkCmdDispatch` with a count above
    /// `maxComputeWorkGroupCount[0]` is undefined behaviour, which in practice
    /// means a hang, a `VK_ERROR_DEVICE_LOST`, or silently missing output.
    ///
    /// Folding into y is why every kernel computes its linear index as
    /// `gl_GlobalInvocationID.y * (gl_NumWorkGroups.x * gl_WorkGroupSize.x) +
    /// gl_GlobalInvocationID.x` — see `shaders/grid.glsl`. The y extent may
    /// overshoot `groups`, so each kernel's `if (gid >= n) return;` is
    /// mandatory, not defensive.
    pub fn grid_1d(&self, groups: u32) -> Result<[u32; 3]> {
        let groups = groups.max(1);
        let max_x = self.max_groups_x();
        if groups <= max_x {
            return Ok([groups, 1, 1]);
        }
        let max_y = self.info.max_workgroup_count[1].max(1);
        let y = groups.div_ceil(max_x);
        if y > max_y {
            return Err(VkError::Unsupported(format!(
                "dispatch of {groups} workgroups exceeds maxComputeWorkGroupCount \
                 [{max_x}, {max_y}, {}]; the kernel must process more than one \
                 element per invocation",
                self.info.max_workgroup_count[2]
            )));
        }
        Ok([max_x, y, 1])
    }

    /// Workgroup size to specialise a pipeline with, given a preference.
    ///
    /// Clamped to `maxComputeWorkGroupInvocations` (the Vulkan 1.0 floor is 128,
    /// and Android parts really do report exactly 128) and to
    /// `maxComputeWorkGroupSize[0]`. Rounded down to a multiple of the subgroup
    /// size where that is known, because a workgroup that is not a whole number
    /// of subgroups wastes a fraction of every one it launches — and the
    /// fraction is large when the subgroup is 64 or 128, as on some mobile
    /// GPUs.
    pub fn workgroup_size(&self, preferred: u32) -> u32 {
        let cap = self
            .info
            .max_workgroup_invocations
            .min(self.info.max_workgroup_size[0]);
        let mut n = preferred.min(cap).max(1);
        if let Some(sg) = self.info.subgroup_size {
            if sg > 0 && n >= sg {
                n -= n % sg;
            }
        }
        n.max(1)
    }

    fn find_mem(&self, type_bits: u32, want: vk::MemoryPropertyFlags) -> Option<u32> {
        (0..self.mem_props.memory_type_count).find(|&i| {
            (type_bits & (1 << i)) != 0
                && self.mem_props.memory_types[i as usize]
                    .property_flags
                    .contains(want)
        })
    }

    /// Allocate a host-visible storage buffer.
    ///
    /// Every Android GPU is integrated, so a memory type that is both
    /// `DEVICE_LOCAL` and `HOST_VISIBLE` is the normal case and is preferred;
    /// the plain host-visible fallback exists so this does not fail on a driver
    /// that reports the two separately. Chosen at runtime from
    /// `VkPhysicalDeviceMemoryProperties` rather than from a compile-time guess
    /// about the platform, because the same binary runs on both topologies.
    pub fn buffer(&self, bytes: u64, indirect: bool) -> Result<Buf> {
        let request = self.prepare_buffer(bytes, indirect)?;
        self.allocate_prepared(request)
    }

    /// A storage buffer the device writes and the host reads back.
    ///
    /// Every buffer here used to be `HOST_VISIBLE | HOST_COHERENT`, which on
    /// many mobile GPUs maps uncached: fine for the uploads, which are written
    /// once and never read on the host, and the wrong thing for `OUT`, whose
    /// `nw × nchunks × 36` words per job the host reads word by word through
    /// an uncached mapping (`Phases::readback`). This asks for `HOST_CACHED`
    /// first and falls back to what [`buffer`] gets when the device has no
    /// such type. A cached type that is not coherent needs the mapping
    /// invalidated before each host read; [`Buf::read`] does that.
    ///
    /// [`buffer`]: Gpu::buffer
    pub fn buffer_readback(&self, bytes: u64) -> Result<Buf> {
        let request = self.prepare_buffer_kind(bytes, false, true)?;
        self.allocate_prepared(request)
    }

    pub(crate) fn prepare_buffer(&self, bytes: u64, indirect: bool) -> Result<BufferRequest> {
        self.prepare_buffer_kind(bytes, indirect, false)
    }

    pub(crate) fn prepare_buffer_kind(
        &self,
        bytes: u64,
        indirect: bool,
        readback: bool,
    ) -> Result<BufferRequest> {
        let bytes = bytes.max(4);
        if bytes > self.info.max_storage_buffer_range as u64 {
            return Err(VkError::Unsupported(format!(
                "a {bytes}-byte storage buffer exceeds maxStorageBufferRange \
                 ({})",
                self.info.max_storage_buffer_range
            )));
        }
        let mut usage = vk::BufferUsageFlags::STORAGE_BUFFER
            | vk::BufferUsageFlags::TRANSFER_DST
            | vk::BufferUsageFlags::TRANSFER_SRC;
        if indirect {
            usage |= vk::BufferUsageFlags::INDIRECT_BUFFER;
        }
        let buf = unsafe {
            self.device.create_buffer(
                &vk::BufferCreateInfo::default()
                    .size(bytes)
                    .usage(usage)
                    .sharing_mode(vk::SharingMode::EXCLUSIVE),
                None,
            )?
        };
        let mut request = BufferRequest {
            device: self.device.clone(),
            buf,
            size: bytes,
            allocation_size: 0,
            heap: 0,
            memory_type: 0,
            coherent: true,
        };
        let req = unsafe { self.device.get_buffer_memory_requirements(buf) };
        let hv = vk::MemoryPropertyFlags::HOST_VISIBLE | vk::MemoryPropertyFlags::HOST_COHERENT;
        let hc = vk::MemoryPropertyFlags::HOST_VISIBLE | vk::MemoryPropertyFlags::HOST_CACHED;
        let local = vk::MemoryPropertyFlags::DEVICE_LOCAL;
        // In order of preference, each with whether the host sees device
        // writes without an invalidate. Uploads keep the two they always had;
        // a readback buffer tries the cached types first, device-local before
        // not, coherent before not, and ends on the upload types.
        let upload: [(vk::MemoryPropertyFlags, bool); 2] = [(hv | local, true), (hv, true)];
        let cached: [(vk::MemoryPropertyFlags, bool); 4] = [
            (hc | vk::MemoryPropertyFlags::HOST_COHERENT | local, true),
            (hc | local, false),
            (hc | vk::MemoryPropertyFlags::HOST_COHERENT, true),
            (hc, false),
        ];
        let order: Vec<(vk::MemoryPropertyFlags, bool)> = if readback {
            cached.iter().chain(upload.iter()).copied().collect()
        } else {
            upload.to_vec()
        };
        let (idx, coherent) = order
            .iter()
            .find_map(|&(want, coherent)| {
                self.find_mem(req.memory_type_bits, want)
                    .map(|idx| (idx, coherent))
            })
            .ok_or(VkError::NoDevice)?;
        request.coherent = coherent;
        request.allocation_size = req.size;
        request.heap = self.mem_props.memory_types[idx as usize].heap_index as usize;
        request.memory_type = idx;
        Ok(request)
    }

    pub(crate) fn allocate_prepared(&self, mut request: BufferRequest) -> Result<Buf> {
        let buf = request.buf;
        let mut build = BufferBuild {
            gpu: self,
            buf,
            mem: vk::DeviceMemory::null(),
            mapped: false,
            allocation_size: request.allocation_size,
            armed: true,
        };
        request.buf = vk::Buffer::null();
        let mem = unsafe {
            self.device.allocate_memory(
                &vk::MemoryAllocateInfo::default()
                    .allocation_size(request.allocation_size)
                    .memory_type_index(request.memory_type),
                None,
            )?
        };
        build.mem = mem;
        self.live_allocations.fetch_add(1, Ordering::Relaxed);
        self.allocations.fetch_add(1, Ordering::Relaxed);
        self.allocated_bytes
            .fetch_add(request.allocation_size, Ordering::Relaxed);
        let live = self
            .live_bytes
            .fetch_add(request.allocation_size, Ordering::Relaxed)
            + request.allocation_size;
        self.peak_bytes.fetch_max(live, Ordering::Relaxed);
        #[cfg(feature = "fault-injection")]
        {
            let remaining = self.fail_allocation_after.load(Ordering::Relaxed);
            if remaining != u64::MAX {
                if remaining == 0 {
                    self.fail_allocation_after
                        .store(u64::MAX, Ordering::Relaxed);
                    return Err(vk::Result::ERROR_OUT_OF_DEVICE_MEMORY.into());
                }
                self.fail_allocation_after
                    .store(remaining - 1, Ordering::Relaxed);
            }
        }
        unsafe { self.device.bind_buffer_memory(buf, mem, 0)? };
        let ptr = unsafe {
            self.device
                .map_memory(mem, 0, vk::WHOLE_SIZE, vk::MemoryMapFlags::empty())?
        } as *mut u8;
        build.mapped = true;
        build.armed = false;
        Ok(Buf {
            buf,
            mem,
            size: request.size,
            ptr,
            allocation_size: request.allocation_size,
            heap: request.heap,
            coherent: request.coherent,
            device: self.device.clone(),
        })
    }

    pub fn destroy_buffer(&self, b: &Buf) {
        unsafe {
            self.device.unmap_memory(b.mem);
            self.device.destroy_buffer(b.buf, None);
            self.device.free_memory(b.mem, None);
        }
        self.released(b.allocation_size);
    }

    fn released(&self, bytes: u64) {
        self.live_bytes.fetch_sub(bytes, Ordering::Relaxed);
        self.live_allocations.fetch_sub(1, Ordering::Relaxed);
        self.freed_bytes.fetch_add(bytes, Ordering::Relaxed);
    }

    #[cfg(feature = "fault-injection")]
    pub(crate) fn fail_allocation_after(&self, successful_allocations: u64) {
        self.fail_allocation_after
            .store(successful_allocations, Ordering::Relaxed);
    }

    pub(crate) fn memory_stats(&self) -> memory::MemoryStats {
        memory::MemoryStats {
            live_bytes: self.live_bytes.load(Ordering::Relaxed),
            live_allocations: self.live_allocations.load(Ordering::Relaxed),
            allocations: self.allocations.load(Ordering::Relaxed),
            allocated_bytes: self.allocated_bytes.load(Ordering::Relaxed),
            freed_bytes: self.freed_bytes.load(Ordering::Relaxed),
            peak_allocated_bytes: self.peak_bytes.load(Ordering::Relaxed),
            ..memory::MemoryStats::default()
        }
    }

    pub(crate) fn heap_headroom(&self, live_per_heap: &[u64]) -> Vec<u64> {
        let mut remaining: Vec<_> = (0..self.mem_props.memory_heap_count as usize)
            .map(|i| {
                self.mem_props.memory_heaps[i]
                    .size
                    .saturating_sub(live_per_heap.get(i).copied().unwrap_or(0))
            })
            .collect();
        if !self.memory_budget_ext {
            return remaining;
        }
        let mut budget = vk::PhysicalDeviceMemoryBudgetPropertiesEXT::default();
        let mut props = vk::PhysicalDeviceMemoryProperties2::default().push_next(&mut budget);
        unsafe {
            self.instance
                .get_physical_device_memory_properties2(self.phys, &mut props)
        };
        for (i, remaining) in remaining.iter_mut().enumerate() {
            *remaining =
                (*remaining).min(budget.heap_budget[i].saturating_sub(budget.heap_usage[i]));
        }
        remaining
    }

    /// Build a compute pipeline from pre-compiled SPIR-V.
    ///
    /// `spirv` is bytes rather than words because that is what `include_bytes!`
    /// gives; the alignment is fixed up here once instead of at every call site.
    pub fn pipeline(
        &self,
        spirv: &[u8],
        layout: vk::PipelineLayout,
        spec: &SpecConsts,
    ) -> Result<vk::Pipeline> {
        self.pipeline_maker().pipeline(spirv, layout, spec)
    }

    /// What builds this device's pipelines, for threads of their own: `Gpu`
    /// is not `Sync`, the device and its pipeline cache are.
    pub fn pipeline_maker(&self) -> PipelineMaker<'_> {
        PipelineMaker {
            device: self.device.clone(),
            cache: self.pipeline_cache,
            _gpu: std::marker::PhantomData,
        }
    }

    /// A global compute-to-compute memory barrier.
    ///
    /// One `VkMemoryBarrier`, which is what the specification asks for.
    ///
    /// The MSM prototype used a per-buffer `VkBufferMemoryBarrier` array
    /// instead, and its comment said the global form "is not what MoltenVK acts
    /// on" — `k_accum`'s writes invisible to `k_combine`, silently. That
    /// diagnosis was wrong. Both that workaround and the `k_touch` residency
    /// dispatch were artefacts of MoltenVK's Metal *argument buffers*; with
    /// `MVK_CONFIG_USE_METAL_ARGUMENT_BUFFERS=0` the whole suite passes with the
    /// plain global barrier and with `k_touch` deleted. Shipping an Apple
    /// workaround as though it were portable practice is worse than shipping
    /// nothing: it is a false claim about other drivers, carried in code that
    /// nobody can test on them. See the crate docs, "The two MoltenVK
    /// workarounds were one Apple artefact".
    pub fn barrier(&self, cmd: vk::CommandBuffer) {
        let mb = vk::MemoryBarrier::default()
            .src_access_mask(vk::AccessFlags::SHADER_WRITE | vk::AccessFlags::TRANSFER_WRITE)
            .dst_access_mask(
                vk::AccessFlags::SHADER_READ
                    | vk::AccessFlags::SHADER_WRITE
                    | vk::AccessFlags::INDIRECT_COMMAND_READ
                    | vk::AccessFlags::TRANSFER_READ
                    | vk::AccessFlags::TRANSFER_WRITE,
            );
        unsafe {
            self.device.cmd_pipeline_barrier(
                cmd,
                vk::PipelineStageFlags::COMPUTE_SHADER | vk::PipelineStageFlags::TRANSFER,
                vk::PipelineStageFlags::COMPUTE_SHADER
                    | vk::PipelineStageFlags::DRAW_INDIRECT
                    | vk::PipelineStageFlags::TRANSFER,
                vk::DependencyFlags::empty(),
                &[mb],
                &[],
                &[],
            )
        };
    }

    /// Publish compute writes to host reads before signalling the fence.
    /// Waiting for completion and invalidating non-coherent memory are still
    /// required; neither replaces the device-to-host memory dependency.
    /// https://docs.vulkan.org/guide/latest/synchronization_examples.html
    pub fn host_read_barrier(&self, cmd: vk::CommandBuffer) {
        let mb = vk::MemoryBarrier::default()
            .src_access_mask(vk::AccessFlags::SHADER_WRITE)
            .dst_access_mask(vk::AccessFlags::HOST_READ);
        unsafe {
            self.device.cmd_pipeline_barrier(
                cmd,
                vk::PipelineStageFlags::COMPUTE_SHADER,
                vk::PipelineStageFlags::HOST,
                vk::DependencyFlags::empty(),
                &[mb],
                &[],
                &[],
            )
        };
    }

    pub fn begin(&self) -> Result<vk::CommandBuffer> {
        self.ensure_completed()?;
        unsafe {
            self.device
                .reset_command_buffer(self.cmd, vk::CommandBufferResetFlags::empty())?;
            self.device.begin_command_buffer(
                self.cmd,
                &vk::CommandBufferBeginInfo::default()
                    .flags(vk::CommandBufferUsageFlags::ONE_TIME_SUBMIT),
            )?;
        }
        // Every query must be reset in the command buffer that records it, or
        // its result is never available: were the pool not reset, no slot 0 or
        // 1 would be recorded and `read_stamps` would get NOT_READY on every
        // driver — not only MoltenVK's — and the phase breakdown would read
        // 0.00 everywhere.
        self.reset_stamps(self.cmd);
        Ok(self.cmd)
    }

    /// Whether a submission has lost the device (`VkError::DeviceLost` from
    /// then on).
    pub(crate) fn is_lost(&self) -> bool {
        self.lost.load(Ordering::Acquire)
    }

    pub(crate) fn ensure_completed(&self) -> Result<()> {
        if self.lost.load(Ordering::Acquire) {
            return Err(VkError::DeviceLost);
        }
        if self.pending.load(Ordering::Acquire) {
            match unsafe { self.device.get_fence_status(self.fence) } {
                Ok(true) => self.pending.store(false, Ordering::Release),
                Ok(false) => return Err(VkError::Timeout { waited_ms: 0 }),
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    pub(crate) fn reset_completed_commands(&self) -> Result<()> {
        self.ensure_completed()?;
        unsafe {
            self.device
                .reset_command_pool(self.pool, vk::CommandPoolResetFlags::RELEASE_RESOURCES)?;
        }
        Ok(())
    }

    pub(crate) fn finish_for_drop(&mut self) -> bool {
        if self.abandon {
            return false;
        }
        if !self.pending.load(Ordering::Acquire) {
            return true;
        }
        match unsafe { self.device.device_wait_idle() } {
            // Vulkan's Lost Device rule explicitly treats DEVICE_LOST like
            // SUCCESS for whether submitted commands still use resources.
            Ok(()) | Err(vk::Result::ERROR_DEVICE_LOST) => {
                self.pending.store(false, Ordering::Release);
                true
            }
            Err(_) => {
                // A wait allocation error proves nothing about completion.
                // Quarantine handles AND the loader until process teardown,
                // instead of freeing memory a still-running command may use.
                self.abandon = true;
                false
            }
        }
    }

    /// End, submit and wait. Returns wall-clock seconds for the submission.
    /// Reset the timestamp pool. Must be recorded before any [`Gpu::stamp`].
    pub fn reset_stamps(&self, cmd: vk::CommandBuffer) {
        if let Some(pool) = self.stamps {
            unsafe { self.device.cmd_reset_query_pool(cmd, pool, 0, STAMP_SLOTS) };
        }
    }

    /// Record a timestamp at slot `i`, after all previously recorded compute
    /// work has finished.
    ///
    /// `BOTTOM_OF_PIPE` rather than `TOP_OF_PIPE`: the question is when a
    /// dispatch ENDED, and a top-of-pipe stamp answers when the next one was
    /// allowed to begin, which on a pipelined device is a different number.
    pub fn stamp(&self, cmd: vk::CommandBuffer, i: u32) {
        if let Some(pool) = self.stamps {
            if i < STAMP_SLOTS {
                unsafe {
                    self.device.cmd_write_timestamp(
                        cmd,
                        vk::PipelineStageFlags::BOTTOM_OF_PIPE,
                        pool,
                        i,
                    )
                };
            }
        }
    }

    /// Read back `count` timestamps as milliseconds since slot 0.
    ///
    /// Empty when the device has no timestamp support, which callers must treat
    /// as "no breakdown available" rather than as "every phase took no time".
    pub fn read_stamps(&self, count: u32) -> Vec<f64> {
        let Some(pool) = self.stamps else {
            return Vec::new();
        };
        let count = count.min(STAMP_SLOTS);
        if count == 0 {
            return Vec::new();
        }
        let mut raw = vec![0u64; count as usize];
        // WAIT is deliberately absent: the fence has already signalled, so the
        // queries are complete, and asking the driver to wait again buys
        // nothing. MoltenVK returns NOT_READY here regardless — see the note on
        // `stamps` — and an empty result is the contract for that.
        let ok = unsafe {
            self.device
                .get_query_pool_results(pool, 0, &mut raw, vk::QueryResultFlags::TYPE_64)
                .is_ok()
        };
        if !ok {
            return Vec::new();
        }
        let period = self.info.timestamp_period_ns as f64;
        let base = raw[0];
        raw.iter()
            .map(|t| t.saturating_sub(base) as f64 * period / 1e6)
            .collect()
    }

    pub fn submit_and_wait(&self, cmd: vk::CommandBuffer) -> Result<f64> {
        let t0 = std::time::Instant::now();
        self.submit(cmd)?;
        self.wait()?;
        Ok(t0.elapsed().as_secs_f64())
    }

    pub(crate) fn submit(&self, cmd: vk::CommandBuffer) -> Result<()> {
        unsafe {
            self.device.end_command_buffer(cmd)?;
            self.device.reset_fences(&[self.fence])?;
            let cmds = [cmd];
            let si = vk::SubmitInfo::default().command_buffers(&cmds);
            self.pending.store(true, Ordering::Release);
            if let Err(error) = self.device.queue_submit(self.queue, &[si], self.fence) {
                self.lost.store(true, Ordering::Release);
                return Err(error.into());
            }
        }
        Ok(())
    }

    pub(crate) fn wait(&self) -> Result<()> {
        if !self.pending.load(Ordering::Acquire) {
            return self.ensure_completed();
        }
        unsafe {
            match self
                .device
                .wait_for_fences(&[self.fence], true, FENCE_TIMEOUT_NS)
            {
                Ok(()) => {
                    self.pending.store(false, Ordering::Release);
                    Ok(())
                }
                Err(vk::Result::TIMEOUT) => Err(VkError::Timeout {
                    waited_ms: FENCE_TIMEOUT_NS / 1_000_000,
                }),
                Err(r) => {
                    if r == vk::Result::ERROR_DEVICE_LOST {
                        self.lost.store(true, Ordering::Release);
                    }
                    Err(VkError::from(r))
                }
            }
        }
    }
}

impl Drop for Gpu {
    fn drop(&mut self) {
        if !self.finish_for_drop() {
            return;
        }
        unsafe {
            if let Some(pool) = self.stamps {
                self.device.destroy_query_pool(pool, None);
            }
            self.device
                .destroy_pipeline_cache(self.pipeline_cache, None);
            self.device.destroy_fence(self.fence, None);
            self.device.destroy_command_pool(self.pool, None);
            self.device.destroy_device(None);
            self.instance.destroy_instance(None);
            std::mem::ManuallyDrop::drop(&mut self.entry);
        }
    }
}

/// Load the Vulkan entry points.
///
/// On macOS this is MoltenVK, statically linked by `ash-molten`, so Vulkan
/// compute runs with nothing installed system-wide — and it is Metal
/// underneath, which is why every timing taken there is a Metal number
/// wearing a Vulkan costume. Everywhere else the loader is the system's:
/// `libvulkan.so` on Android, which is present from API 24 on every device with
/// a Vulkan driver.
fn load_entry() -> Result<Entry> {
    #[cfg(target_os = "macos")]
    {
        Ok(ash_molten::load())
    }
    #[cfg(not(target_os = "macos"))]
    {
        unsafe { Entry::load().map_err(|e| VkError::Loader(e.to_string())) }
    }
}

// ------------------------------------------------------------------ buffers

pub struct Buf {
    pub buf: vk::Buffer,
    pub mem: vk::DeviceMemory,
    pub size: u64,
    pub ptr: *mut u8,
    pub allocation_size: u64,
    pub heap: usize,
    /// The memory type is `HOST_COHERENT`: host and device see each other's
    /// writes through the mapping with no flush or invalidate. False only
    /// for a readback buffer on a cached, non-coherent type
    /// (`Gpu::buffer_readback`), where [`Buf::read`] invalidates and
    /// [`Buf::write`] flushes the whole mapping.
    pub coherent: bool,
    device: Device,
}

pub(crate) struct BufferRequest {
    device: Device,
    buf: vk::Buffer,
    pub size: u64,
    pub allocation_size: u64,
    pub heap: usize,
    memory_type: u32,
    coherent: bool,
}
impl Drop for BufferRequest {
    fn drop(&mut self) {
        unsafe { self.device.destroy_buffer(self.buf, None) };
    }
}
struct BufferBuild<'a> {
    gpu: &'a Gpu,
    buf: vk::Buffer,
    mem: vk::DeviceMemory,
    mapped: bool,
    allocation_size: u64,
    armed: bool,
}
impl Drop for BufferBuild<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        unsafe {
            if self.mapped {
                self.gpu.device.unmap_memory(self.mem);
            }
            self.gpu.device.destroy_buffer(self.buf, None);
            if self.mem != vk::DeviceMemory::null() {
                self.gpu.device.free_memory(self.mem, None);
                self.gpu.released(self.allocation_size);
            }
        }
    }
}

impl Buf {
    pub(crate) fn flush(&self) -> Result<()> {
        if !self.coherent {
            unsafe {
                self.device
                    .flush_mapped_memory_ranges(&[self.whole_range()])?;
            }
        }
        Ok(())
    }
    pub(crate) fn invalidate(&self) -> Result<()> {
        if !self.coherent {
            unsafe {
                self.device
                    .invalidate_mapped_memory_ranges(&[self.whole_range()])?;
            }
        }
        Ok(())
    }
    /// # Safety
    /// `data` must fit; the buffer must not be in use by the GPU.
    pub unsafe fn write<T: Copy>(&self, data: &[T]) {
        let n = std::mem::size_of_val(data);
        assert!(
            n as u64 <= self.size,
            "buffer too small: {n} > {}",
            self.size
        );
        std::ptr::copy_nonoverlapping(data.as_ptr() as *const u8, self.ptr, n);
        if !self.coherent {
            unsafe {
                self.device
                    .flush_mapped_memory_ranges(&[self.whole_range()])
                    .expect("vkFlushMappedMemoryRanges")
            };
        }
    }

    /// # Safety
    /// The buffer must hold at least `n` values of `T`, written by a completed
    /// dispatch.
    pub unsafe fn read<T: Copy>(&self, n: usize) -> Vec<T> {
        assert!((n * std::mem::size_of::<T>()) as u64 <= self.size);
        if !self.coherent {
            // Offset 0 and WHOLE_SIZE: the one range shape that needs no
            // `nonCoherentAtomSize` arithmetic.
            unsafe {
                self.device
                    .invalidate_mapped_memory_ranges(&[self.whole_range()])
                    .expect("vkInvalidateMappedMemoryRanges")
            };
        }
        std::slice::from_raw_parts(self.ptr as *const T, n).to_vec()
    }

    fn whole_range(&self) -> vk::MappedMemoryRange<'static> {
        vk::MappedMemoryRange::default()
            .memory(self.mem)
            .offset(0)
            .size(vk::WHOLE_SIZE)
    }
}

// ---------------------------------------------------------- specialization

/// Builds compute pipelines on one device, from any thread: the device's
/// functions and its pipeline cache, which Vulkan synchronises itself (it is
/// never created externally synchronised here). What lets a backend's
/// pipelines compile side by side; `Gpu::pipeline` is this on one thread.
/// It borrows the `Gpu`: the device and the cache are its, and outlive no use.
/// The last device built with the statistics on, and its entry points: a
/// pipeline asks only where it is that device's (another device, built
/// later without the extension or beside it, is left alone).
static STATS: std::sync::Mutex<
    Option<(vk::Device, ash::khr::pipeline_executable_properties::Device)>,
> = std::sync::Mutex::new(None);
thread_local! {
    // Already `const`; clippy asks again on targets with native thread-local storage.
    #[allow(clippy::missing_const_for_thread_local)]
    static LABEL: std::cell::Cell<&'static str> = const { std::cell::Cell::new("?") };
}
/// The kernel the next pipeline built on this thread is, for
/// `PNP_VULKAN_PIPELINE_STATS`'s lines.
pub fn set_label(label: &'static str) {
    LABEL.with(|l| l.set(label));
}

fn print_stats(device: vk::Device, pipeline: vk::Pipeline, spec: &SpecConsts) {
    let guard = STATS.lock().unwrap();
    let Some((_, ext)) = guard.as_ref().filter(|(d, _)| *d == device) else {
        return;
    };
    // The label is the next pipeline's only: one built unlabelled says so.
    let label = LABEL.with(|l| l.replace("?"));
    let props = match unsafe {
        ext.get_pipeline_executable_properties(&vk::PipelineInfoKHR::default().pipeline(pipeline))
    } {
        Ok(p) => p,
        Err(e) => {
            eprintln!("PNP_PIPELINE_STATS {{\"kernel\":\"{label}\",\"error\":\"{e:?}\"}}");
            return;
        }
    };
    for (i, p) in props.iter().enumerate() {
        let name = p
            .name_as_c_str()
            .map(|c| c.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut out = Vec::new();
        if let Ok(st) = unsafe {
            ext.get_pipeline_executable_statistics(
                &vk::PipelineExecutableInfoKHR::default()
                    .pipeline(pipeline)
                    .executable_index(i as u32),
            )
        } {
            for x in st {
                let n = x
                    .name_as_c_str()
                    .map(|c| c.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let v = unsafe {
                    match x.format {
                        vk::PipelineExecutableStatisticFormatKHR::BOOL32 => {
                            format!("{}", x.value.b32)
                        }
                        vk::PipelineExecutableStatisticFormatKHR::INT64 => {
                            format!("{}", x.value.i64)
                        }
                        vk::PipelineExecutableStatisticFormatKHR::UINT64 => {
                            format!("{}", x.value.u64)
                        }
                        _ => format!("{}", x.value.f64),
                    }
                };
                out.push(format!("\"{}\":{v}", n.replace('"', "'")));
            }
        }
        eprintln!("PNP_PIPELINE_STATS {{\"kernel\":\"{label}\",\"spec\":\"{:?}\",\"executable\":\"{}\",\"subgroup\":{},{}}}", spec.0, name.replace('"', "'"), p.subgroup_size, out.join(","));
    }
}

#[derive(Clone)]
pub struct PipelineMaker<'a> {
    device: Device,
    cache: vk::PipelineCache,
    _gpu: std::marker::PhantomData<&'a ()>,
}

impl PipelineMaker<'_> {
    /// Build a compute pipeline from pre-compiled SPIR-V.
    // Chunk loop kept as written; `as_chunks` would only reshape it.
    #[allow(clippy::chunks_exact_to_as_chunks)]
    pub fn pipeline(
        &self,
        spirv: &[u8],
        layout: vk::PipelineLayout,
        spec: &SpecConsts,
    ) -> Result<vk::Pipeline> {
        if !spirv.len().is_multiple_of(4) || spirv.len() < 20 {
            return Err(VkError::Unsupported(format!(
                "SPIR-V module is {} bytes, which is not a whole number of words \
                 with a header",
                spirv.len()
            )));
        }
        let words: Vec<u32> = spirv
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();

        let module = unsafe {
            self.device
                .create_shader_module(&vk::ShaderModuleCreateInfo::default().code(&words), None)?
        };
        let entries = spec.entries();
        let data = spec.data();
        let si = vk::SpecializationInfo::default()
            .map_entries(&entries)
            .data(&data);
        let stage = vk::PipelineShaderStageCreateInfo::default()
            .stage(vk::ShaderStageFlags::COMPUTE)
            .module(module)
            .name(c"main")
            .specialization_info(&si);
        let stats_on = STATS
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|(d, _)| *d == self.device.handle());
        let ci = vk::ComputePipelineCreateInfo::default()
            .stage(stage)
            .layout(layout)
            .flags(if stats_on {
                vk::PipelineCreateFlags::CAPTURE_STATISTICS_KHR
            } else {
                vk::PipelineCreateFlags::empty()
            });
        let result = unsafe {
            self.device
                .create_compute_pipelines(self.cache, &[ci], None)
        };
        unsafe { self.device.destroy_shader_module(module, None) };
        match result {
            Ok(p) => {
                if stats_on {
                    print_stats(self.device.handle(), p[0], spec);
                }
                Ok(p[0])
            }
            Err((partial, error)) => {
                for p in partial {
                    unsafe { self.device.destroy_pipeline(p, None) };
                }
                Err(VkError::from(error))
            }
        }
    }
}

/// Specialization constants, as (id, value) pairs of `u32`.
#[derive(Default, Clone)]
pub struct SpecConsts(pub Vec<(u32, u32)>);

impl SpecConsts {
    fn entries(&self) -> Vec<vk::SpecializationMapEntry> {
        self.0
            .iter()
            .enumerate()
            .map(|(i, (id, _))| {
                vk::SpecializationMapEntry::default()
                    .constant_id(*id)
                    .offset((i * 4) as u32)
                    .size(4)
            })
            .collect()
    }
    fn data(&self) -> Vec<u8> {
        self.0.iter().flat_map(|(_, v)| v.to_le_bytes()).collect()
    }
}

#[cfg(test)]
mod tests {
    /// The fold arithmetic, without a device.
    ///
    /// `grid_1d` needs a `Gpu`, so the arithmetic is factored here and checked
    /// directly — a machine with no Vulkan device must still be able to prove
    /// the fold is right, because the devices that need it are exactly the ones
    /// CI does not have.
    fn fold(groups: u32, max_x: u32, max_y: u32) -> Option<[u32; 3]> {
        let groups = groups.max(1);
        if groups <= max_x {
            return Some([groups, 1, 1]);
        }
        let y = groups.div_ceil(max_x);
        (y <= max_y).then_some([max_x, y, 1])
    }

    #[test]
    fn the_fold_covers_every_thread_and_stays_legal() {
        let max_x = 65535u32;
        let max_y = 65535u32;
        // 65535 * 65535 = 4 294 836 225 is the largest count two dimensions of
        // the mandated minimum can carry, so it is the last entry.
        for groups in [
            1u32,
            2,
            64,
            65534,
            65535,
            65536,
            65537,
            131_070,
            131_071,
            1_000_003,
            4_294_836_225,
        ] {
            let g = fold(groups, max_x, max_y).unwrap_or_else(|| panic!("{groups} rejected"));
            assert!(g[0] <= max_x && g[1] <= max_y, "{groups} -> {g:?} illegal");
            let covered = g[0] as u64 * g[1] as u64 * g[2] as u64;
            assert!(
                covered >= groups as u64,
                "{groups} -> {g:?} covers only {covered}"
            );
            // And never wastes more than one row.
            assert!(
                covered < groups as u64 + g[0] as u64,
                "{groups} -> {g:?} over-launches by more than a row"
            );
        }
    }

    #[test]
    fn one_over_the_limit_folds_rather_than_overflowing() {
        // The exact case this crate hits: n = 2^17 with a 32-window signed
        // recoding at a 64-wide workgroup is 65 536 groups, one past the
        // Vulkan-mandated minimum.
        assert_eq!(fold(65_535, 65_535, 65_535), Some([65_535, 1, 1]));
        assert_eq!(fold(65_536, 65_535, 65_535), Some([65_535, 2, 1]));
    }

    #[test]
    fn a_grid_too_large_for_two_dimensions_is_an_error_not_a_truncation() {
        assert_eq!(fold(1_000_000, 10, 10), None);
        // One past what two dimensions of the Vulkan-mandated minimum can
        // carry. A backend that needs this many workgroups has to make each
        // invocation do more work; silently dropping the excess would be a
        // wrong group element with no error, which is the failure mode this
        // whole crate is arranged against.
        assert_eq!(fold(4_294_836_226, 65_535, 65_535), None);
    }
}

#[cfg(test)]
mod device_policy {
    use super::*;

    fn cand(index: usize, t: vk::PhysicalDeviceType, vendor_id: u32, name: &str) -> Candidate {
        Candidate {
            index,
            phys: vk::PhysicalDevice::null(),
            qfi: 0,
            timestamp_valid_bits: 0,
            device_type: t,
            vendor_id,
            name: name.into(),
        }
    }

    fn laptop() -> Vec<Candidate> {
        vec![
            cand(
                0,
                vk::PhysicalDeviceType::INTEGRATED_GPU,
                0x8086,
                "Intel(R) Iris(R) Xe Graphics",
            ),
            cand(
                1,
                vk::PhysicalDeviceType::DISCRETE_GPU,
                0x10DE,
                "NVIDIA GeForce RTX 4070",
            ),
            cand(
                2,
                vk::PhysicalDeviceType::CPU,
                0x10005,
                "llvmpipe (LLVM 17.0.6, 256 bits)",
            ),
        ]
    }

    #[test]
    fn unset_prefers_the_discrete_card_over_the_first_enumerated() {
        assert_eq!(choose_device(&laptop(), None).unwrap().index, 1);
    }

    #[test]
    fn ties_keep_enumeration_order() {
        let two = vec![
            cand(
                0,
                vk::PhysicalDeviceType::DISCRETE_GPU,
                0x1002,
                "AMD Radeon RX 7900",
            ),
            cand(
                1,
                vk::PhysicalDeviceType::DISCRETE_GPU,
                0x10DE,
                "NVIDIA GeForce RTX 4070",
            ),
        ];
        assert_eq!(choose_device(&two, None).unwrap().index, 0);
    }

    #[test]
    fn an_override_names_by_index_vendor_or_substring() {
        let l = laptop();
        assert_eq!(choose_device(&l, Some("2")).unwrap().index, 2);
        assert_eq!(choose_device(&l, Some("intel")).unwrap().index, 0);
        assert_eq!(choose_device(&l, Some("NVIDIA")).unwrap().index, 1);
        assert_eq!(choose_device(&l, Some("iris")).unwrap().index, 0);
        assert_eq!(choose_device(&l, Some(" llvmpipe ")).unwrap().index, 2);
    }

    #[test]
    fn an_override_that_matches_nothing_is_no_device_not_a_fallback() {
        assert!(choose_device(&laptop(), Some("amd")).is_none());
        assert!(choose_device(&laptop(), Some("7")).is_none());
        assert_eq!(choose_device(&laptop(), Some("")).unwrap().index, 1);
    }

    #[test]
    fn vendors_by_pci_id() {
        assert_eq!(vendor_name(0x10DE), "nvidia");
        assert_eq!(vendor_name(0x1002), "amd");
        assert_eq!(vendor_name(0x8086), "intel");
        assert_eq!(vendor_name(0x106B), "apple");
        assert_eq!(vendor_name(0x13B5), "arm");
        assert_eq!(vendor_name(0x5143), "qualcomm");
        assert_eq!(vendor_name(0xBEEF), "unknown");
    }
}
