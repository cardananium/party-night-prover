# Speed within the budget

Once a proof fits the memory budget, these techniques make it faster: on the CPU, on the
GPU and in the browser. Read this page to know where a proof's time goes and what was done
about each part. None of them changes a proof's bytes.

## A 32-bit Montgomery multiplication for wasm32 (the `blst` fork)

**Problem.** Without assembly, `blst`'s portable code is the browser's only field
multiplier. It is one loop whose limb count is a run-time argument, which the compiler
does not specialise. That one function dominated the time of a single-threaded browser
proof. Compiler flags did not help.

**How it works.** A fork of `blst` writes the multiplication out for 32-bit limbs (12
for the base field, 8 for the scalar field) with lazy carries, in the portable path only.
It is bit-identical to the generic loop for every input in `blst`'s contract, and it is
constant-time. The same fork unrolls modular addition and subtraction. See
[Building from source](../building.md#the-two-forks).

The figure sets the portable code's loop beside the fork's limbs, one box to a limb.

```mermaid
gantt
  %% site: montgomery-limbs
  %%{init: {"gantt": {"displayMode": "compact", "leftPadding": 310}}}%%
  dateFormat x
  axisFormat .
  section Portable code of blst / Any field
  One loop, the limb count passed at run time :active, loop, 0, 12ms
  section The fork, 32-bit limbs / Base field, 12 limbs
  1 :active, base1, 0, 1ms
  2 :active, 1, 1ms
  3 :active, 2, 1ms
  4 :active, 3, 1ms
  5 :active, 4, 1ms
  6 :active, 5, 1ms
  7 :active, 6, 1ms
  8 :active, 7, 1ms
  9 :active, 8, 1ms
  10 :active, 9, 1ms
  11 :active, 10, 1ms
  12 :active, 11, 1ms
  section The fork, 32-bit limbs / Scalar field, 8 limbs
  1 :active, scalar1, 0, 1ms
  2 :active, 1, 1ms
  3 :active, 2, 1ms
  4 :active, 3, 1ms
  5 :active, 4, 1ms
  6 :active, 5, 1ms
  7 :active, 6, 1ms
  8 :active, 7, 1ms
```

**Where.** Every wasm32 build: the browser, the extension and Node. Native targets keep
`blst`'s assembly.

**Effect and trade-off.** This is the largest single gain for a browser proof on the
CPU. The cost is a fork to keep in step with upstream; it is written in the shape of an
upstream pull request.

## Transforms on phone CPUs

- **Inline scalar-field addition and subtraction on aarch64** (a fork of
  `midnight-curves`). The transform butterfly called a non-inlined function for every
  addition and subtraction. Inline, branch-free versions with the same values make the
  butterfly shorter on phones. A version with branches was slower, from branch
  misprediction.
- **Twiddle tables copied for the lower levels.** The lower levels of a transform read
  their twiddle factors from a large table at long strides. Copying the factors each
  level needs into a compact table keeps them in cache. It helps most on desktop CPUs; on
  phones the arithmetic is the bottleneck.

**Where.** Native CPU transforms; the `midnight-curves` change applies on aarch64 only.

## The scratch cipher

**Problem.** The scratch holds the witness in transformed form, so it is sealed:
authenticated-encrypted under a per-session key in 64 KiB chunks (see
[Architecture](../architecture/paged-prover.md#sealing)). At large `k` terabytes pass through the
cipher. The general-purpose crates have no vector code for wasm32 and no vector Poly1305
on ARM, and with them the cipher became one of the largest costs of a large proof.

**How it works.**

- **XChaCha20-Poly1305 on WebAssembly SIMD.** The project's own implementation runs
  eight ChaCha blocks and four Poly1305 blocks per step in 128-bit lanes. The loader
  feature-detects SIMD and loads the plain module where an engine lacks it.
- **The same cipher on NEON** for native ARM hosts.
- **AES-256-GCM where the CPU has AES and carry-less multiply**, with a subkey per
  session; XChaCha elsewhere. Hardware AES seals much faster per core, and with
  it a sealed scratch costs about as much as a plain one (no cipher).
- **The key's class forms in a second store, authenticated but not encrypted** (in the
  browser). The class forms are a function of the public key alone. They need integrity,
  because an altered form would be multiplied into the witness's columns, but not
  confidentiality. Only the encryption is dropped for them, never the tag.

The figure follows a scratch chunk to the cipher that seals it.

```mermaid
flowchart TD
  %% site: scratch-cipher
  chunk(["A scratch chunk to seal"]) --> aes{"Does the CPU have AES and carry-less multiply?"}
  aes -->|"yes"| gcm["AES-256-GCM: a subkey per session"]
  aes -->|"no"| xchacha["XChaCha20-Poly1305: everywhere else"]
  xchacha --> neon["Native ARM: the project's own cipher on NEON"]
  xchacha --> simd["Browser: WebAssembly SIMD, eight ChaCha blocks and four Poly1305 blocks per step"]
```

**Where.** AES natively, on the CPUs that have it. The SIMD cipher and the public store
in the browser, which has no AES instructions and keeps XChaCha.

**Trade-off.** Encryption costs time wherever there is no AES. In the browser it remains
a noticeable share of a large proof, reduced by the SIMD code and by keeping the public
forms out of it. An application whose storage is already encrypted may choose a plain
scratch; with AES it rarely pays.

## Smaller CPU changes

- **The sealed store pipelines its calls** (browser). In wasm only the entering thread may
  touch the host's file, so reading a span and decrypting it would otherwise alternate:
  the pool waits for the file, then the file waits for the pool. Span `i + 1` is read while
  the pool decrypts span `i`.
- **Multi-open in one pass.** Each block of the opening's combination sums every
  polynomial in memory and is written once, instead of an accumulator being read and
  written once per polynomial. The Kate division runs in parallel across chunks (the carry
  is affine in its input), and evaluations use Horner's rule.
- **Lagrange selectors with one inversion per row**, the MSM's scalar conversion on the
  thread pool instead of one thread, and an all-zero instance column that is no longer
  written or transformed.
- **One witness pass per transaction.** The circuits' programs run once, not three times
  (a check, the plan, the proof).

**Where.** Every host; the first only in the browser.

## The MSM skew fold

**Problem.** The prover's scalars are not random: bits, bytes, small constants, and
values that repeat across unused rows. Equal scalars fall into the same bucket of every
window, and each bucket's partial sums were added by **one** GPU thread in sequence, at a
small fraction of the GPU's throughput.

**How it works.** A pass between accumulation and combination folds the
partial sums in parallel, in levels of 16, before a bucket is combined. A launch
self-test exercises the fold on every device before the first real call. Alongside it,
extended Jacobian (XYZZ) coordinates in the accumulation save one multiplication per
addition.

The figure follows one bucket of equal scalars, with and without the fold.

```mermaid
gantt
  %% site: msm-skew-fold
  %%{init: {"gantt": {"displayMode": "compact", "leftPadding": 320}}}%%
  dateFormat x
  axisFormat .
  section One thread per bucket / Bucket of equal scalars
  One thread adds the partial sums in sequence :long, 0, 8ms
  section One thread per bucket / Other buckets
  Add their points :0, 2ms
  Idle :done, 2, 6ms
  section With the fold / Equal scalars, thread 1
  Fold groups of 16 :active, fold1, 0, 2ms
  Fold the results :active, 2, 2ms
  section With the fold / Equal scalars, thread 2
  Fold groups of 16 :active, 0, 2ms
  section With the fold / Other buckets
  Add their points :other, 0, 2ms
```

**Where.** WebGPU and Vulkan. Metal's sorted kernel has a separate fold.

**Effect.** Skewed MSMs became far cheaper on the GPU, random
ones are unchanged, and the commitments of large proofs became a much smaller share of
the proof. No trade-off was found.

## Transforms on the GPU

**Problem.** A large proof runs hundreds of transforms of up to 2^22 points. On a
browser's CPU they are a large share of the proof.

**How it works.** Scalar-field transforms run on WebGPU, Metal and Vulkan through the
transform hook. The twist and the twiddles of the four-step transform are applied inside
the GPU's permutation kernel. A request has a fixed cost, so below the
[transform floor](adapting.md#the-gpu-probe) a transform stays on the CPU.

The figure follows a transform from the request to the GPU or to the CPU.

```mermaid
flowchart TD
  %% site: transforms-on-the-gpu
  request(["A scalar-field transform of a block"]) --> floor{"Is it at or above the transform floor?"}
  floor -->|"no"| cpu["Stays on the CPU"]
  floor -->|"yes"| copyin["Copy the block to the GPU"]
  copyin --> kernel["The transform on the GPU: the twist and the twiddles of the four-step transform are applied inside the permutation kernel"]
  kernel --> copyout["Copy the result back"]
```

**Where.** Every host whose probe accepts the GPU, at the sizes the probe accepts.

**Trade-off.** Copies to and from the GPU. At small sizes they outweigh the transform,
which is what the transform floor accounts for.

## The numerator's windows on the GPU

**Problem.** After the MSMs and the transforms, the numerator's windows were the largest
CPU cost left in a large proof.

**How it works.** Every row of a window is the same arithmetic, so the row loop is
compiled once per proof into a register program, which the GPU runs one thread per row.
In the browser the GPU ring carries two window pieces in flight, so the GPU computes one
while the next is copied in. At small `k`, where a window is a whole column, the window
is handed over in pieces cut by rows. Natively, Metal and Vulkan run the windows with
their I/O in flight and a constant-folded program. On an iPhone the transform block size
is chosen on the device, as the size that lets its transforms and windows run on the GPU.

The figure follows the row loop to the GPU or to the CPU.

```mermaid
flowchart TD
  %% site: numerator-window-program
  loop["The row loop: the same arithmetic for every row of a window"] --> compile["Compiled once per proof into a register program"]
  compile --> probe{"Is the GPU under 0.65 of the CPU's time for this window shape?"}
  probe -->|"yes"| gpu["The GPU runs the program, one thread per row"]
  probe -->|"no"| cpu["The CPU runs the row loop"]
```

**Where.** Every host whose probe accepts window shapes. The probe requires the GPU to be
clearly faster than the CPU: under 0.65 of the CPU's time.

**Trade-off.** A block size chosen on the device can raise the peak memory a little. The
probe keeps windows on the CPU where the GPU is slower, as on the Android phones
measured.

## Commitments in flight

**Problem.** In the browser, preparing an MSM block (reading scalars, scanning for
zeros, reading and decoding SRS bases) left the GPU idle, and the GPU's work left the
prover idle.

**How it works.** The request is split into submit and wait, and the next block is
prepared while the GPU works on the current one. A block the GPU refuses is read again
and computed on the CPU. The block in flight lives in the GPU ring, so it adds no
resident memory.

The figure sets three blocks prepared in turn beside three prepared in flight.

```mermaid
gantt
  %% site: commitments-in-flight
  %%{init: {"gantt": {"displayMode": "compact", "leftPadding": 260}}}%%
  dateFormat x
  axisFormat .
  section Each block in turn / Prover
  Prepare 1 :prep1, 0, 2ms
  Wait :done, 2, 2ms
  Prepare 2 :4, 2ms
  Wait :done, 6, 2ms
  Prepare 3 :8, 2ms
  Wait :done, 10, 2ms
  section Each block in turn / GPU
  Idle :done, 0, 2ms
  MSM 1 :2, 2ms
  Idle :done, 4, 2ms
  MSM 2 :6, 2ms
  Idle :done, 8, 2ms
  MSM 3 :10, 2ms
  section Next block prepared in flight / Prover
  Prepare 1 :0, 2ms
  Prepare 2 :active, prepB, 2, 2ms
  Prepare 3 :active, 4, 2ms
  Wait :done, 6, 2ms
  section Next block prepared in flight / GPU
  Idle :done, 0, 2ms
  MSM 1 :active, gpuB, 2, 2ms
  MSM 2 :active, 4, 2ms
  MSM 3 :active, 6, 2ms
```

**Where.** The browser, for streamed commitments. No trade-off was found.

## Batched transforms in the browser

**Problem.** A transform request through the GPU ring has a fixed cost whatever it
carries, and most requests in a built-in circuit's proof are lists of columns with the
same root, size and twist.

**How it works.** A list is cut into batches that fit the ring, and a batch travels as one
request. The GPU processes each column in a separate lane. A batch of one column is the
old request, word for word.

The figure sets one request per column beside one request per batch.

```mermaid
gantt
  %% site: batched-transforms
  %%{init: {"gantt": {"displayMode": "compact", "leftPadding": 260}}}%%
  dateFormat x
  axisFormat .
  section One request per column / The requests
  Fixed cost :done, fixed1, 0, 2ms
  Column 1 :col1, 2, 2ms
  Fixed cost :done, 4, 2ms
  Column 2 :6, 2ms
  Fixed cost :done, 8, 2ms
  Column 3 :10, 2ms
  section One request per batch / The request
  Fixed cost :done, 0, 2ms
  section One request per batch / GPU lane 1
  Column 1 :active, lane1, 2, 2ms
  section One request per batch / GPU lane 2
  Column 2 :active, 2, 2ms
  section One request per batch / GPU lane 3
  Column 3 :active, 2, 2ms
```

**Where.** The browser, at the sizes of the built-in circuits. It is the package default
(`gpuNttMany`). Above the block size a list goes through the four-step transform and is
not batched. The gain is largest for the smallest circuit, and no trade-off was found.
