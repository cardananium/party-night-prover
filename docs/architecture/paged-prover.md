# The paged prover and the memory budget

A proof stays inside the memory budget you set, whatever the circuit's size: the prover keeps
a block at a time in memory and the rest on the device's storage, so its memory does not grow
with the circuit. Read this page when you choose a memory budget, or want to know what a large
proof costs in disk and time.

- [One proof, end to end](#one-proof-end-to-end)
- [What is in memory and what is on storage](#what-is-in-memory-and-what-is-on-storage)
- [The resident budget and what it buys](#the-resident-budget-and-what-it-buys)
- [Where the scratch lives](#where-the-scratch-lives)
- [Measured memory](#measured-memory)
- [Transforms, windows, strips and tiles](#transforms-windows-strips-and-tiles)
- [Sealing](#sealing)

## One proof, end to end

A proof needs a key, an SRS, a witness and a source of randomness.

1. **Key.** A `.prover` artefact as the network publishes it, with its `.bzkir` circuit
   description and its `.verifier` key. `pnp-keygen` reads it, and `pnp-lower` turns the
   circuit's constraint system into the prover's own representation (the IR).
   [Artefacts, keys and the key index](artefacts-and-keys.md) describes the files.
2. **Witness.** The application hands over a proof preimage. The out-of-circuit
   interpreter (`pnp-zkir-vm` for ZKIR 2, `pnp-zkir-v3-vm` for ZKIR 3) runs the program on
   concrete values and yields the assignment. Midnight's interpreter is crate-private, so
   these crates mirror it. Differential tests hold them to it: the same accept or reject
   result, the same skip map, and a proof built from their witness must verify under the
   shipped key.
3. **Proof.** `pnp-prover` runs the PLONK-with-KZG prover over the IR in eleven phases:
   instances, advice, lookup permutation, permutation products, lookup products,
   vanishing argument (trash and the random polynomial), cosets, numerator, quotient,
   evaluations and multi-open. The phases are recorded as boundaries that a
   [resumable proof](transactions.md#resume-after-the-process-dies) can restart from.
4. **Self-check.** Every proof returned to an application is first verified against the
   circuit's verifier key. A wrong key or witness fails here, not on the network.

**Randomness.** In production the prover draws its randomness from a `ChaCha20Rng` that
is seeded once from 32 bytes of operating-system entropy and never reused across proofs.
Seeded entry points exist for conformance fixtures only
([Conformance](../conformance.md#reproducible-bytes)).

**Two forms of one prover.** The prover comes in two forms that run the same arithmetic
to the same bytes. The **resident prover** keeps every
polynomial in memory, as the reference algorithm does. It is kept for comparison and for
tests. The **paged prover** is the one every context and transaction proves with unless
asked otherwise.

## What is in memory and what is on storage

A proof at circuit size `k` involves dozens to hundreds of polynomials of `n = 2^k` field
elements, several of them over an extended domain several times larger. A resident
prover's memory grows with `n`, and that is what keeps a phone from proving a large
circuit.

The paged prover removes the dependency: **nothing of size `n` is resident at any `k`.**
Everything of that size is a *column* of a store, on disk or in a RAM tier, and each
phase is a pass over blocks or windows of rows. What the prover holds in memory depends
on the memory budget, not on the circuit.

```mermaid
flowchart TB
  %% site: memory-and-storage
  subgraph memory["In memory, inside the memory budget"]
    block["One block or window of rows"]
    tier["RAM tier: the first bytes of the scratch"]
  end
  subgraph storage["On the device's storage"]
    index[("Key index")]
    srs[("SRS file")]
    file[("Scratch file, sealed")]
  end
  index -->|"read a block"| block
  srs -->|"stream the bases"| block
  block <-->|"read and write"| tier
  tier <-->|"what the tier does not hold"| file
```

**The store (`pnp-store`).** The store is one abstraction: typed columns of fixed-size
elements over a `Blob`, a byte device that is read and written by position.

| blob | where |
| --- | --- |
| `MemBlob` | memory; tests and small circuits |
| `FileBlob` | a file; every host with a filesystem |
| `OpfsBlob` | an OPFS synchronous access handle; the browser module |
| `SealedBlob` | wraps any blob; authenticated encryption per 64 KiB chunk ([Sealing](#sealing)) |
| `TieredBlob` | keeps the first bytes in RAM and sends the rest to the blob beneath |

**A pass.** The prover holds column ids, never a vector of length `n`. A pass reads a
block on the calling thread, hands it to a callback and writes the results back. Instead
of a block it may read a window of rows that wraps around, with a reach on both sides.
Parallelism, through rayon, happens inside a block and never around the I/O. That one
rule lets the same code run in a browser thread pool, where only the entering instance
may touch the host's blob.

```mermaid
flowchart TD
  %% site: paged-pass
  start(["A phase starts"]) --> read["Read the next block from the store"]
  read --> compute["Compute on the block, on every thread"]
  compute --> write["Write the results back to the store"]
  write --> check{"Checkpoint: cancelled or paused?"}
  check -->|"no, more blocks"| read
  check -->|"no, last block"| done(["The next phase"])
  check -->|"cancelled"| stop(["The call returns the error"])
```

A pass checks for cancellation and reports progress once per block, which makes those
features cheap ([Controlling a call](transactions.md#controlling-a-call)).

## The resident budget and what it buys

The host gives the prover a number of bytes it may keep resident, and a thread count.
That number is the *resident budget*; the split described
[below](#where-the-scratch-lives) takes it out of the memory budget. Every block and
window size is derived from it by pure functions in the `pnp-budget` crate, which
`pnp-store` re-exports as `pnp_store::Budget`. The [planning](planning.md) model builds on
the same crate. The crate has no dependencies, so it also builds for wasm32 and the
mobile libraries, and the prover and the planner cannot disagree about what a budget
buys.

| quantity | rule |
| --- | --- |
| transform block `B` rows | largest power of two with `80·B ≤ 0.5·budget`, at most `n` |
| numerator window `W` rows | largest power of two with `bands·(W + 2·reach)·32 ≤ 0.35·budget` |
| external sort run | `0.25·budget / 64` rows |
| MSM block | `min(B, 2^20)` rows, cut for the columns committed together |
| advice page cache | 2 pages of `2^15` rows per advice column |

The least resident budget the paged prover runs at is its *memory floor*, and it does
not contain `n`. With an unbounded budget every block is the whole column, and the paged
prover costs one block copy per pass more than the resident one. That is the small-`k`
path, and it is the same code.

## Where the scratch lives

The scratch store holds the witness's columns and everything derived from them. A device
with memory to spare keeps it in a RAM tier, and what does not fit goes to a sealed
(encrypted and authenticated) file.

`Budget::split` divides the memory budget:

1. The prover's blocks come first, sized so that every block reaches its cap, or as
   large as the budget buys.
2. The RAM tier comes next, up to the scratch estimate.
3. What the tier does not need grows the prover's windows.
4. Whatever is left after that is the host's to use.

A proof whose scratch fits the tier does no disk I/O at all, and the proof is identical
either way.

**Disk.** Memory is traded for disk and time. For a production-shaped proof the scratch
peaks at roughly a hundred columns of `32·n` bytes (the numerator's bands dominate). The
key index holds every key column in more than one form, and the SRS is a file read in
place. [Planning](planning.md) reports these numbers before a proof starts. A device
without the space is refused, and the refusal names the resource and the shortfall.

**The scratch ceiling.** A transaction can also carry a *scratch ceiling*: the
application's limit on the scratch its proofs may put on the device at once
(`scratch_limit_bytes`,
[Configuration](../configuration.md#15-the-scratch-ceiling-of-a-transaction)). The plan
divides it between the proofs in flight, as it divides the memory. It takes the largest
concurrency that fits both, and it refuses a transaction that no concurrency fits before
any proof begins. While a proof runs, the blob under its scratch store cannot grow
past the proof's share, and a proof that outgrows it stops with the scratch-ceiling error.

## Measured memory

At a fixed memory budget the paged prover's peak stays near the budget at every `k`. The
resident prover's peak grows with `n`, and it is killed under a hard limit that the paged
prover proves within.

The table gives the peak memory of one proof, measured on three hosts:

- natively on an M-series MacBook Pro with 16 CPU cores and 64 GiB ("the MacBook"
  below), as the process footprint;
- in Linux in a container with a hard memory limit, as the resident set;
- in Node running the browser module, as the module's live bytes.

| circuit | `k` | host | hard limit | resident prover | paged prover (memory budget) |
| --- | ---: | --- | --- | --- | --- |
| `midnight/dust/spend` | 13 | the MacBook, natively, 16 threads | none | 45.3 MiB | 26.5 MiB (1 GiB) |
| `midnight/zswap/output` | 14 | the MacBook, natively, 16 threads | none | 120.7 MiB | 58.5 MiB (1 GiB) |
| `midnight/zswap/spend` | 15 | the MacBook, natively, 16 threads | none | 222.0 MiB | 98.8 MiB (1 GiB) |
| production-shaped | 18 | the MacBook, natively, 16 threads | none | 1473.4 MiB | 301.6 MiB (1 GiB) |
| production-shaped | 20 | the MacBook, natively, 16 threads | none | 5870.6 MiB | 532.4 MiB (1 GiB) |
| production-shaped | 22 | the MacBook, natively, 16 threads | none | not run | 940.4 MiB (1 GiB) |
| production-shaped | 25 | the MacBook, natively, 16 threads | none | not run | 941.7 MiB (1 GiB) |
| production-shaped | 18 | Linux in a container, 8 threads | 1 GiB | killed at the limit | 154.6 MiB (256 MiB, under a 512 MiB limit) |
| production-shaped | 20 | Linux in a container, 8 threads | 1 GiB | killed at the limit | 364.6 MiB (512 MiB) |
| production-shaped | 25 | Linux in a container, 8 threads | 1 GiB | not run | 533.8 MiB (512 MiB) |
| production-shaped | 22 to 25 | Node, the browser module, 4 threads | 1299 MiB | not run | 866.4 to 868.4 MiB live (1 GiB) |

## Transforms, windows, strips and tiles

The heavy passes are transforms and the quotient's numerator. Each is arranged so that
it reads and writes whole blocks.

- **Blocked transforms.** The block-level FFT in `pnp-domain` runs a transform with only
  two blocks resident. The simple form (`fft_blocked`) moves a number of column volumes
  that grows with the block count. The **four-step** form (`fft_four_step`) moves six,
  whatever the block count. It has three passes: a column pass over strips of rows
  gathered from every block, a block pass that applies the twiddles and the in-memory
  transform, and a transpose pass. It needs the block to be at least the square root of
  `n`, which any production budget satisfies.
- **Strips and tiles.** The transform's last pass transposes the data back into natural
  order, which is pure data movement. The numerator does not need natural order, only
  windows of consecutive rows of each class column. So the class transforms can leave
  their output **in strips**: runs of rows, one per block, which the window pass reads as
  `N_b` runs. Where a storage device's read pattern makes that slow, they leave it **in
  tiles of a window** instead. The block pass then writes the rows of a window together,
  a window is one read, and only an interleave in memory remains. The paged prover
  chooses by a single rule shared with the I/O model (`class_strips`, `class_tiles`).
- **The numerator's windows.** For each class, the row loop runs over windows of `W`
  rows of every **band** (a column in class form) plus the reach needed for rotations,
  wrapping modulo `n`. The loop body is the same arithmetic for every row. It is
  therefore also compiled once per proof into a straight-line register program of adds,
  subtracts, multiplies and loads, in the order the row loop does them. A GPU may run
  that program with one thread per row. The CPU runs the equivalent row loop, and the
  tests hold the loop to a CPU evaluator of the program.
- **Priming.** The window pass can also **prime** the next window's reads: a discarded
  read that makes the storage device read ahead. Whether that pays depends on how much
  of a file the machine's page cache holds, which a browser cannot ask. So each proof
  times a short primed-and-unprimed trial in its first class and keeps what wins. A
  prime changes when the storage device reads, never a byte the proof reads.

Class forms are explained with the [key index](artefacts-and-keys.md#class-forms). A GPU
takes transforms and windows through two hooks, described under
[GPU acceleration](gpu.md#the-transform-and-window-hooks).

## Sealing

The scratch holds the witness in transformed form, so every scratch chunk (64 KiB) is
*sealed*: authenticated-encrypted under a key drawn from the platform's CSPRNG for each
session and held only in memory. The nonce is built from the session, the chunk and a
generation that is bumped on every write, so a stale, moved or altered chunk fails its tag
before the prover reads it. A session ends when the proof completes, is cancelled or its
context is released; the key is then wiped and the files are removed, and a new session
gets a new key and cannot read the previous session's scratch (the one exception is the
opt-in [resumable session](transactions.md#resume-after-the-process-dies)). If entropy or
the cipher fails, the proof fails: there is no weaker key and no plaintext fallback.

- **Policy.** `Sealing::Fresh`, the default, draws a key per session. `Sealing::Key` takes a
  32-byte key from the application, for one that already derives per-session secrets and
  keeps them in hardware-backed storage. `Sealing::Plain` writes rows unencrypted, for an
  application whose storage is already encrypted under a key it trusts, and for
  measurement; it is chosen explicitly and is never a fallback. A reopen under a different
  policy is refused with an error that says so, and the proof's bytes do not depend on the
  policy.
- **Cipher.** AES-256-GCM where the CPU has AES and carry-less multiply, and
  XChaCha20-Poly1305 elsewhere and in every browser build, where it runs on a SIMD
  implementation in `pnp-store`. AES-GCM with the CPU's instructions seals much faster per
  core, which shortens a large native proof, and the browser has no AES instructions. The
  proof's bytes do not depend on the cipher, and a reopened set always uses the cipher it
  was written with.
- **Public class forms.** In the browser the cipher is still a large share of a large
  proof. The class forms of the key's columns are a function of the public key alone and
  need no confidentiality, but they need integrity, because an altered form would be
  multiplied into the witness's columns in the numerator. So they can go to a second store
  that is *authenticated but not encrypted*: each chunk keeps its tag, and only the
  encryption is dropped. This makes a large proof in a browser faster than sealing
  everything, and it is used when the host supplies a second blob for it. Native hosts do
  not use it, because with AES a sealed scratch is about as fast as a plain one there.

[Security](../security.md) gives the project's status and what it does and does not protect.
