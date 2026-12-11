# Adapting to the device

The prover adapts to the device it runs on: it uses the GPU only where that is exact and
faster, keeps a GPU submission short, and grows its memory in a browser only as far as
the device holds. Read this page to know why one device uses its GPU and another does not.

The library carries no table of constants measured on someone else's machine. Each
device is probed where it runs, every answer from its GPU is checked against the CPU, and
the CPU stays the default and the fallback (see
[Architecture](../architecture/gpu.md#choosing-between-the-gpu-and-the-cpu)). The techniques on this page
made that adaptation cheaper and safer.

## The GPU probe

**Problem.** Whether a GPU helps depends on the device, its driver and its state. A
probe that is too expensive costs every launch. One that measures once can be wrong,
because a GPU just woken answers its first calls slowly.

**How it works.** Natively, the `auto` GPU policy runs one 32,768-point multi-scalar
multiplication (MSM) over public synthetic data on the candidate GPU and on the CPU. It
requires equal answers, and keeps the GPU only if it is at least 10 % faster by the
medians of three alternating runs. Each transform size and each numerator window shape is
probed the same way before it is trusted.

The probe is kept cheap. It stops early when the GPU's first answer is already hopeless
(as slow as eight CPU MSMs). It tries two MSM window sizes on the GPU, 4-bit and 8-bit
buckets, and keeps the faster, but it skips the second when the first is far off. A
losing transform or window measurement is repeated, up to four times, before it decides.
A winning one is accepted at once, so a GPU that wins pays nothing extra.

In the browser, the page runs one MSM of the smallest built-in circuit's size on the GPU
and on the thread pool at start-up. It also probes the *transform floor*, the smallest
transform worth sending to the GPU, at the sizes the circuits use. The transforms are
timed in blocks, as a proof runs them, and a tie goes to the GPU.

The probe's steps on native hosts are drawn in
[Architecture](../architecture/gpu.md#choosing-between-the-gpu-and-the-cpu).

**Where.** Every host with a GPU: Metal on Apple platforms, Vulkan on Android, WebGPU in
browsers.

**Trade-off.** The first launch on a phone still pays the cold build of the GPU
pipelines; later launches read them from a cache file.

## Time budgets for a GPU submission

**Problem.** A GPU submission that runs too long freezes the display, delays a
cancellation, or trips the driver's watchdog.

**How it works.**

- **Natively, the frame budget.** The React Native package gives every submission a
  display frame, 16 ms by default. An MSM that would take longer is cut into pieces. The
  pieces accumulate in the GPU's buckets and are reduced once, so cutting does not force
  a smaller MSM window. Each piece is as large as the frame budget allows, not the power
  of two below it.
- **When the GPU cannot meet the frame budget, the MSM goes to the CPU.** If even the
  smallest piece cannot finish within the frame budget, that MSM runs on the CPU, and the
  GPU is asked again after a growing pause. Without this rule, a phone GPU forced under
  the frame budget made a transaction many times slower than the CPU.
- **In the browser, the MSM submission budget.** A request is cut into submissions of
  100 ms by default: long enough that the fixed cost per submission is small, short
  enough that the page and a cancellation stay responsive.

```mermaid
flowchart TD
  %% site: frame-budget
  msm["An MSM for the GPU"] --> fits{"Does it fit one frame budget?"}
  fits -->|"yes"| whole["Submit it whole"]
  fits -->|"no"| cut["Cut it into pieces, each as large as the frame budget allows"]
  cut --> small{"Can the smallest piece finish within the frame budget?"}
  small -->|"yes"| acc["Submit the pieces: they accumulate in the GPU's buckets and are reduced once"]
  small -->|"no"| cpu["Run this MSM on the CPU, and ask the GPU again after a growing pause"]
```

**Where.** The frame budget on native hosts under `auto`; the submission budget in the
browser.

**Trade-off.** A time budget costs time against an unbounded submission. It is a setting,
not a constant of the design (see [Configuration](../configuration.md)).

## The browser's GPU ring: a canary and a ladder

**Problem.** WebGPU's read-back resolves on the event loop of the worker that owns the
WebGPU device, so that device lives in a second worker, the *GPU agent*. The prover
talks to it through a `SharedArrayBuffer` request queue, the *GPU ring* (see
[Architecture](../architecture/browser.md#the-gpu-agent-and-the-gpu-ring)). A ring sized for the
built-in circuits (2^15 rows) cannot carry the MSM blocks of a larger circuit, so that
work went to the CPU. A larger ring, though, costs memory the browser may not have, and a
tab that runs out of memory is killed.

**How it works.** When a call brings a circuit whose block the ring cannot hold, the page
grows the ring, but only after a *canary*: a throwaway worker holds the extra memory for
about a second. A killed tab, or a refusal that repeats, is remembered for the origin for
7 days. The page steps down a ladder of smaller memory budgets, keeping the circuit's
block, until one fits. The rules are under `gpuRing` in
[Configuration](../configuration.md#13-browser-package-cardananiumprover-web) and in
[Storage formats](../storage-formats.md#the-gpu-rings-marks-and-limits).

The canary and the ladder are drawn in
[Architecture](../architecture/browser.md#growing-the-gpu-ring-the-canary-and-the-ladder).

**Where.** The browser, for circuits larger than the built-in circuits (for example a
`k = 20` contract). With the grown ring, such a proof keeps its MSMs and transforms on
the GPU, which made it much faster in Chrome and in Safari.

**Trade-off.** The grown ring and its GPU memory budget take hundreds of MiB. That is why
the page tests the device before it grows the ring, and why a device that cannot spare
the memory keeps the small ring and the CPU.

## Phone GPUs

**Problem.** On the first two Android phones tried, the Vulkan MSM did not run at all.
On an Adreno 740 the driver miscompiled loops that carry a curve point through function
calls: a scalar multiplication returned wrong values, and the reduction kernel hung until
the GPU watchdog reset the GPU. On a Mali-G715 the driver inlined every call and unrolled
hundreds of limb loops while compiling the accumulation kernel, ran out of memory maps
and aborted the process.

**How it works.** The shipped SPIR-V has the limb loops already unrolled, keeps the outer
loop of the Montgomery multiplication as a loop, and marks that function as not to be
inlined. The arithmetic is word for word the same. The driver receives straight-line limb
code and one multiplication function per kernel. The pipelines are built on several
threads and cached in a file.

The figure follows a phone's driver from the failure to the probe's decision.

```mermaid
flowchart TD
  %% site: phone-gpus
  adreno["Adreno 740: loops that carry a curve point through function calls were miscompiled"] --> spirv["Shipped SPIR-V: limb loops unrolled, the multiplication's outer loop kept and marked not to be inlined"]
  mali["Mali-G715: every call inlined and hundreds of limb loops unrolled, until the compiler ran out of memory maps"] --> spirv
  spirv --> works["Both phones: every kernel builds, passes the launch self-test and agrees with the CPU"]
  works --> rate["Inside the MSM kernel: field elements are multiplied at about the rate of the phone's CPU, and registers limit the kernel"]
  rate --> probe{"Is the GPU faster than the CPU?"}
  probe -->|"no"| cpu["The probe keeps the CPU"]
  probe -->|"yes"| gpu["The same Vulkan backend, under the frame budget"]
```

**Where.** Vulkan on Android. Both phones now build every kernel, pass the launch
self-test and agree with the CPU.

**What the phone GPUs can do.** They compute correctly, but more slowly than the phones'
CPUs. Inside the MSM kernel they multiply field elements at about the rate of their CPUs,
the drivers' statistics show the MSM kernels limited by registers, and none of the
changes tried within a kernel made them faster than the CPU
([Tried and not kept](tried-and-not-kept.md)). On these phones
the probe therefore keeps the CPU. Where the GPU does win (measured through MoltenVK on a
Mac), the probe takes the same Vulkan backend under the frame budget.

**Trade-off.** Correctness first: the Vulkan path on Android is offered, checked and
usually declined by the probe.

## Threads and page priority

- **The browser's thread pool.** The default is `min(cores, max(8, cores − 4), 12)`:
  eight threads up to twelve logical cores, then all but four, at most twelve. More
  threads helped large proofs on a desktop. Using every core, efficiency cores included,
  was slower than eight.
- **Pages the user cannot see.** Chrome's performance manager moves a renderer whose
  frames are all hidden to the background priority band. That covers a tab behind
  another, a minimised or occluded window and a locked screen. On Apple silicon the band
  runs on the efficiency cores only, and the switch `--disable-renderer-backgrounding`
  does not prevent the move. A proof on an ordinary web page then runs its CPU stages
  several times slower whenever the user switches away; the GPU process is not affected.
  Nor is the Chrome extension: its offscreen document is created visible and never
  hidden. For long proofs in a browser, the extension is the reliable host.
