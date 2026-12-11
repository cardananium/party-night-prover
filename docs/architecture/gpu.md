# GPU acceleration

The prover uses a GPU only where a probe on the device finds it exact and faster than the
CPU. The CPU is the default and the fallback, and the proof's bytes never depend on which
of them did the work. Read this page when you turn the GPU on, or want to know why a device
stays on the CPU: how work reaches a GPU, what each backend runs, and how the choice is made
on each device.

- [The backend seam](#the-backend-seam)
- [What the GPU can take](#what-the-gpu-can-take)
- [Choosing between the GPU and the CPU](#choosing-between-the-gpu-and-the-cpu)

## The backend seam

The *seam* is the boundary between the prover and hardware. `pnp-accel-core` is its core.
It holds:

- **`MsmBackend`**, the trait every backend implements: a single multi-scalar
  multiplication (MSM), a batch of jobs that may share bases, a streaming MSM over blocks
  that lends each block until the next call, and capability flags (whether the backend
  fuses batches, whether it batches distinct bases). The CPU backend is `blst`-based
  Pippenger and is always present.
- **One slot.** `install` puts a backend in the slot once, and every commitment of
  either proof line goes through it. The seam also owns the thread cap and a force-CPU
  switch, which win over any installed backend.
- **The periphery.** A guarded zero-scalar filter that compacts only calls where it
  pays, and an SRS affine cache. They change which calls the backend sees, not any
  result.
- **Calibration.** A host may measure itself once and install the result. The seam then
  routes by measured crossover points and not by a constant from another machine. The
  result is a short string that the application stores wherever it likes.
- **Thread and QoS policy.** A power mode (performance, balanced or efficient) fixes how
  many threads run and at what priority. On Apple platforms it sets the thread QoS
  class, which decides whether a proof makes progress at all in the background: under
  background QoS an MSM runs many times slower.
- **The executor.** One bounded pool and one active job at a time, with a cancel token
  installed on every worker. `checkpoint()` is called once per store block, at every
  phase boundary and at every GPU submission site. It is where cancellation unwinds
  (natively) or traps (wasm32), and where a pause parks. The progress counter ticks at
  the same place.

A GPU backend carries no policy. It implements the seam's trait and hooks. Whether it is
installed, and from which size it is used, is decided by the host on the device
([below](#choosing-between-the-gpu-and-the-cpu)).

## What the GPU can take

Three kinds of work can go to a GPU.

| work | native | browser |
| --- | --- | --- |
| MSM (commitments, opening) | `pnp-metal` on Apple, `pnp-vulkan` on Android and desktops that ask for it | `pnp-webgpu` in the GPU agent |
| scalar-field transforms | the same GPUs, through the transform hook | the same worker, through the GPU ring |
| numerator windows | the same GPUs, through the window hook | the same worker, through the GPU ring |

- **Metal.** A bucket MSM with a counting sort. A histogram and a prefix scan place each
  point in its bucket's run, and each run is accumulated by a single thread in extended
  Jacobian (XYZZ) coordinates. The window width is decoupled from the thread count.
- **Vulkan.** The same sort-based design in SPIR-V compute shaders. A long bucket run is
  split into sub-tasks that are folded in parallel, so a skewed call (thousands of
  scalars equal to one) does not serialise behind one thread. The limb loops are
  unrolled in the SPIR-V handed to the driver, which keeps mobile drivers' compilers
  correct. Shaders are compiled to SPIR-V at build time with `glslc`, or taken from
  checked-in blobs.
- **WebGPU.** WGSL with 16-bit limbs, which fit a 32-bit accumulator exactly. The WebGPU
  device lives in a second worker, the *GPU agent*, and the prover reaches it through a
  shared-memory queue, the *GPU ring*.
  [In the browser](browser.md#the-gpu-agent-and-the-gpu-ring) describes both.

### The transform and window hooks

`pnp-domain` exposes two hooks that a host installs once. The transform hook takes a
block of 32-byte elements, a root and an optional input twist, and returns whether the
GPU took it. The flight interface splits a transform into submit and land, so that I/O
overlaps the GPU's work, with batches for lists of equal-size transforms. `pnp-prover`
exposes the window hook, which hands the GPU the
[numerator's windows](paged-prover.md#transforms-windows-strips-and-tiles).

A GPU that declines leaves the data untouched for the CPU. A DFT is a function of its
input, so the bytes are the CPU's whichever side computed them.

## Choosing between the GPU and the CPU

No constant measured on one machine is baked into a shared table. Each host runs a
*probe* on the device it is on, and checks every answer of the GPU against the CPU.

```mermaid
flowchart TD
  %% site: gpu-probe
  start(["The auto policy finds a GPU backend"]) --> msm["Run one 32,768-point MSM on the GPU and on the CPU"]
  msm --> equal{"Are the answers equal?"}
  equal -->|"no"| cpu(["Use the CPU, with a reason the application can read"])
  equal -->|"yes"| time["Warm the GPU and time three alternating runs"]
  time --> faster{"Is the GPU at least 10 % faster by the medians?"}
  faster -->|"no"| cpu
  faster -->|"yes"| keep["Keep the GPU for MSMs"]
  keep --> shapes["Probe each transform size and each window shape the same way"]
  shapes --> done(["Each kernel is used only where it is exact and faster"])
```

### The probe on native hosts

The React Native package's default policy is `auto`, which the C ABI offers as
`pnp_gpu_auto`. (The library by default uses the CPU.) The probe runs a 32,768-point MSM
over public synthetic data on the candidate backend and compares the answer with the
CPU's. It then warms the GPU and times three alternating runs. The GPU is kept only if it
is exact and at least 10 % faster by the medians. A missing GPU, a refusal, a wrong
answer or too little memory resolves to the CPU, with a reason the application can read.

Each transform size and each numerator window shape is probed the same way before it is
trusted. Its result must equal the CPU's. Its time, copy-back included, must be under
0.90 of the CPU's for a transform and under 0.65 for a window shape. One mismatch retires
that kernel. Metal is the candidate on Apple platforms and Vulkan on Android. The probe's
constants are the package's policy and are the same on every device; the outcome differs
from device to device.

### Phones

On iPhone and iPad the candidate is Metal, the only GPU API there, used directly. On
Android it is Vulkan, and only Vulkan. **The Vulkan backend on Android is experimental.**
Whether it runs is not assumed from the API's presence: it depends on the result of the
probe on the device, per process. On the phones measured it usually keeps the CPU, because the CPU is faster
there.
The backend's results on those phones are exact (every kernel builds and every check
agrees with the CPU), only slower. The checks in the next section are what make it safe
to offer a GPU whose driver might miscompile. A CPU-only Android library is a build
option ([Building](../building.md#android)).

Why only Vulkan: it is Android's GPU API. The Android compatibility definition requires
Vulkan 1.1 or higher of 64-bit handhelds that are not low-RAM devices, and the kernels need
only SPIR-V that validates for Vulkan 1.1. OpenCL is not a platform API on Android, and
WebGPU inside the native library would be a layer over the same Vulkan driver, so neither is
built in.

### When a driver is wrong

A driver that miscompiles a kernel costs a fallback to the CPU and never a wrong proof.
Four checks ensure it:

1. The Vulkan backend runs a launch self-test before anything else.
2. The probes compare against the CPU.
3. A wrong MSM marks the GPU backend unhealthy for the process.
4. A proof made on an auto-selected GPU that fails its verification is made again on
   the CPU, under the same cancellation token and deadline.

The second attempt also settles the cause. If it is accepted, the GPU backend was wrong
and stays off. If it is rejected again, the keys or the witness were at fault, and the
GPU backend comes back.

### The probe in the browser

When the prover is created, the page runs one MSM of the smallest built-in circuit's size
on the GPU and on the thread pool. It requires the answers to be equal and keeps the GPU
only if it wins. The *transform floor*, the smallest transform sent to the GPU, is probed
the same way at the sizes the circuits use. A list of equal transforms may be batched
below that floor, where one request carries several.

### Time budgets for a submission

A GPU submission must not starve the interface or trip a driver watchdog.

- **The frame budget, natively.** The native `auto` path gives every submission a time
  budget: a display frame, 16 ms by default. The router cuts an MSM that would exceed the
  frame budget into pieces, sized from the estimator's measured rate and from the scalars
  that are not zero. It accumulates the pieces in the GPU's buckets and reduces once. An
  MSM whose smallest piece cannot meet the frame budget goes back to the CPU, and the
  router asks the GPU again after a growing delay. The frame budget is feedback-based
  sizing, not a hard deadline.
- **The submission budget, in the browser.** An MSM request is cut into submissions of
  100 ms by default, so that the page and a cancellation stay responsive
  ([Performance](../performance/adapting.md#time-budgets-for-a-gpu-submission)).

Both are settings, not constants of the design (see
[Configuration](../configuration.md)).

### Switching the GPU off

`gpu: false` in the packages, the force-CPU switch in the seam and `pnp_gpu_auto` with
mode 0 on the C ABI make a process CPU-only. Setting `gpu: true` keeps an available and
exact GPU even where the probe found it slower, for measurement.
