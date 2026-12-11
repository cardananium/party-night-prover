# Performance

Party Night Prover proves within the resources a device has: you set a memory budget, a
proof stays inside it whatever the circuit's size, and the prover adapts to the device.
These pages describe the techniques that keep a proof inside the budget and make it fast
there, with what each one trades. Read them when you want to know what a proof costs on
your users' devices, and why.

The budget does not grow with the circuit. A circuit of size `k` has `2^k` rows. From the
built-in circuits (Midnight's Zswap and Dust circuits, `k = 13` to `15`) up to `k = 25`, a
proof works within the budget it is given: natively, in a container with a hard memory
limit, in a browser and on a phone. A GPU and spare memory are used where the device has
them and where they help, and they are checked before they are trusted. Nothing beyond
that is assumed.

Measured comparisons with Midnight's own provers, in a browser and on a phone, are on
[the benchmark page](benchmarks.md). Internal before-and-after timings are left out here,
because they depend on the machine, the session and the load.

> **No optimisation on these pages changes a proof.** Every change was checked against
> the committed golden digests before it was kept. The same circuit, witness and seed
> give the same proof bytes before and after it, on every host (see
> [Conformance](conformance.md)). The protocol is untouched: the same field operations
> reach the same values, arranged differently.
> [Architecture](architecture.md#the-constraint) explains why that space is both large
> and safe.

## The pages of this section

| page | what it covers |
| --- | --- |
| [Within a memory budget](performance/memory-budget.md) | The paged prover, the RAM tier, the key index's forms, the order of writes and reads, and what the budget costs in disk and time. |
| [Adapting to the device](performance/adapting.md) | The GPU probe, the time budgets of a GPU submission, the browser's GPU ring, phone GPUs, threads and page priority. |
| [Speed within the budget](performance/speed.md) | The field arithmetic in WebAssembly, transforms on phone CPUs, the scratch cipher, and the MSMs, transforms and numerator windows on the GPU. |
| [Tried and not kept](performance/tried-and-not-kept.md) | Ideas that measured neutral or worse, each with the reason. |

## End to end

### A transaction

A shielded transfer is four proofs (`k = 13, 14, 14, 15`) plus the work around them.

- **In the browser and the extension**, the proofs run on the paged prover, with the
  key's [class forms from the key index](performance/memory-budget.md#class-forms-in-the-key-index)
  and the [scratch in the RAM tier](performance/memory-budget.md#the-scratch-in-a-ram-tier), so
  nothing touches the disk. The GPU is kept only if the start-up
  [probe](performance/adapting.md#the-gpu-probe) finds it exact and faster; then the commitments, the transforms in
  batches and the numerator windows go to it. The circuits' programs
  [run once](performance/speed.md#smaller-cpu-changes). The paged prover is faster here than the resident prover even without a
  GPU, because it reads the class forms instead of transforming the key's columns. It
  also uses less memory.
- **Natively**, the same prover runs through the C ABI. On Apple devices Metal is used
  under the frame budget where the probe keeps it.
- **On the Android phones measured**, the probe keeps the CPU, and the CPU MSM is a
  large part of a transaction's time.

### A large circuit

At `k = 22` to `25` under a 1 GiB budget, the proof streams everything of size `n`
through the store ([the paged prover](performance/memory-budget.md#the-paged-prover)). The key index and the scratch are on disk. The scratch
is sealed, with AES natively and the SIMD XChaCha in the browser
([the scratch cipher](performance/speed.md#the-scratch-cipher)), and the class columns are
written [in tiles](performance/memory-budget.md#class-columns-in-tiles) where a column spans
several blocks.

Where the probe keeps the GPU, it takes the MSMs in pieces under the
[frame budget](performance/adapting.md#time-budgets-for-a-gpu-submission), the
[transforms](performance/speed.md#transforms-on-the-gpu) and the
[numerator windows](performance/speed.md#the-numerators-windows-on-the-gpu). The
[skew fold](performance/speed.md#the-msm-skew-fold) keeps skewed commitments from running
serially. In the browser the
[GPU ring grows](performance/adapting.md#the-browsers-gpu-ring-a-canary-and-a-ladder) to
carry the blocks when the device has the memory.

```mermaid
flowchart TD
  %% site: large-proof-work
  store[("Key index and sealed scratch, on disk")] <-->|"blocks, through the cipher"| prover["Paged prover, inside the memory budget"]
  prover --> kept{"Did the probe keep the GPU?"}
  kept -->|"yes"| gpu["GPU: MSMs in pieces under the frame budget, transforms, numerator windows"]
  kept -->|"no"| cpu["CPU: the same work on the thread pool"]
```

What remains is mostly I/O and the cipher, which is why a larger budget, where a device
has it, still buys time ([what the budget costs](performance/memory-budget.md#what-the-budget-costs)).
