# Within a memory budget

These techniques keep a proof inside the memory budget you set, whatever the circuit's
size, and reduce what that costs in disk and time. Read this page when you choose a budget
for a large circuit, or want to know where a large proof spends its disk.

A circuit of size `k` has `2^k` rows. The *built-in circuits* are Midnight's Zswap and
Dust circuits, `k = 13` to `15`. Each technique is given with the problem it addresses,
how it works, where it is used and what it trades.

## The paged prover

**Problem.** A proof at circuit size `k` handles dozens to hundreds of polynomials of
`n = 2^k` field elements, several of them over an extended domain several times larger.
A prover that keeps them in memory needs memory that grows with `n`, and at `k = 25` a
single column is already 1 GiB. A browser adds a hard platform limit: a wasm32 module
addresses at most 4 GiB, and a browser grants far less.

**How it works.** The prover is written over a paged store, so nothing of size `n` is
held in memory at any `k`. Every column lives in a store, on disk or in a RAM tier. Each
phase is a pass over blocks or windows of rows, and every block and window size is a pure
function of the memory budget. Transforms run in blocks with a four-step decomposition,
which moves a fixed number of column volumes (six) whatever the block count. Commitments
stream the SRS from its file in blocks instead of decoding it into memory.
[Architecture](../architecture/paged-prover.md) has the design. Its
[measured memory](../architecture/paged-prover.md#measured-memory) table sets the paged prover against a
resident prover, one that holds every column in memory.

The figure shows one column under the same memory budget, at a built-in circuit and at a
larger one: the prover works on one block at a time, and the rest of the column is in the store.

```mermaid
gantt
  %% site: blocks-and-budget
  %%{init: {"gantt": {"displayMode": "compact", "leftPadding": 230}}}%%
  dateFormat x
  axisFormat .
  section A built-in circuit (k = 13 to 15)
  The whole column is one block, in memory :active, whole, 0, 6ms
  section A larger circuit (up to k = 25)
  In the store :b1, 0, 1ms
  In the store :b2, 1, 1ms
  In memory :active, held, 2, 1ms
  In the store :b4, 3, 1ms
  In the store :other, 4, 1ms
  In the store :b6, 5, 1ms
```

**Where.** Every host and every `k`. The built-in circuits run the same prover, with
blocks that cover a whole column.

**Trade-off.** Memory is traded for disk and I/O. Under a small budget at large `k`,
every pass reads and writes its columns through the store. The time grows linearly with
`n`, but a large proof moves terabytes through the disk ([What the budget costs](#what-the-budget-costs)).

## The scratch in a RAM tier

**Problem.** For small circuits on a machine with memory to spare, writing the scratch
to disk is pure cost.

**How it works.** The scratch store keeps its first bytes in RAM and sends only the rest
to the sealed (encrypted and authenticated) file. The memory budget is split between the
prover's blocks and this tier, and what the tier does not need makes the blocks larger.

**Where.** Every host. The proofs of the built-in circuits fit the tier entirely, so they
do no disk I/O and the [scratch cipher](speed.md#the-scratch-cipher) is never called for them. At larger
`k` the tier holds the first part of the scratch and the rest goes to the file. The tier
is part of the memory budget you set, so it costs the proof nothing.

## Only the forms that are read

**Problem.** The *key index* is the installed, on-disk form of a proving key that the
paged prover reads. Storing the Lagrange form of every fixed column wastes disk, because
the paged prover reads that form only for the columns that lookups, the trash argument or
the permutation refer to.

**How it works.** Installing a key writes the Lagrange forms that something reads and no
others.

**Where.** Every host and every `k`. The saving is largest at large `k`, where each
column is largest.

**Trade-off.** None: proof times are unchanged, and the index and the disk peak are
smaller.

## Class forms in the key index

**Problem.** The quotient's numerator is evaluated one residue class of the extended
domain at a time, from each column's *class form*: its evaluation over one class. Every
proof recomputed the class forms of the key's columns, which depend only on the key.

**How it works.** The key index stores those class forms when it is installed, and
proofs read them instead of transforming the key's columns.

The figure follows a key from installation to the numerator, with the class forms stored
and without them.

```mermaid
flowchart TD
  %% site: key-index-forms
  key[("Proving key: installed once as a key index")] --> with[("Index with class forms: by default up to k = 15")]
  key --> without[("Index without class forms: by default above k = 15, smaller")]
  with --> read["Read the class forms: no transform of the key's columns"]
  without --> compute["Transform the key's columns into class forms in every proof"]
  read --> numerator["The numerator: one residue class of the extended domain at a time"]
  compute --> numerator
```

**Where.** By default up to `k = 15`, which covers the built-in circuits, where it was a
large part of the numerator's time. Above `k = 15` an application may ask for it.

**Trade-off.** Disk for time: the index is about three times larger. At the sizes of the
built-in circuits that is small. At `k = 22` and above it is tens to hundreds of GiB,
which is why it is not the default there.

## Class columns in tiles

**Problem.** At `k = 23` to `25` under a 1 GiB budget with a GPU, a column spans many
transform blocks. The last pass of the four-step transform transposes the whole column
back into natural order, which is pure data movement, and the numerator then reads
windows of rows out of it.

**How it works.** The block pass writes each class column in tiles of a numerator
window. The rows of one window lie together, the transpose disappears, and a window
becomes one read.

**Where.** Native hosts, at the sizes where a class column spans many blocks. No cost in
time was found, and the tiles write less to the scratch, which matters for flash wear on
a phone.

## Product commitments streamed from their scans

**Problem.** The permutation and lookup products were scanned into a column, then read
back and committed. The phase that held the blocks of a scan together with the blocks of
a commitment set the proof's peak memory.

**How it works.** Each block of the product is committed as the scan produces it, so the
column is not read back for the commitment.

**Where.** The paged prover, wherever the memory budget allows a block in flight and the
backend accepts it. It does not engage at the sizes of the built-in circuits. The peak
memory of a large proof is lower and the phase is shorter, with no trade-off.

## Write order and write-behind

**Problem.** The second pass of the four-step transform read each block as many pieces
scattered over a temporary column. Writing that column in block order lets the second
pass read each block as one range, but the scattered writes then cost much more. The
pieces, written in parallel by every thread, filled the sealed store's write-behind (a
fixed 16 MiB of deferred writes) at once and left no thread free to seal them.

**How it works.** The first pass writes in block order, one piece at a time on the
calling thread, while the rest of the thread pool seals what is deferred. On a store
without encryption, which has no write-behind, the pieces are written in parallel.

The figure sets the pieces written by every thread beside the pieces written in block
order.

```mermaid
gantt
  %% site: write-behind
  %%{init: {"gantt": {"displayMode": "compact", "leftPadding": 280}}}%%
  dateFormat x
  axisFormat .
  section Parallel writes / Every thread
  Every thread writes :fill, 0, 6ms
  No thread free to seal :done, 6, 4ms
  Seal what is deferred :10, 4ms
  section Writes in block order / Calling thread
  Write 1 :active, first, 0, 2ms
  Write 2 :active, 2, 2ms
  Write 3 :active, 4, 2ms
  Write 4 :active, 6, 2ms
  section Writes in block order / Rest of the pool
  Seal 1 :seal1, 2, 2ms
  Seal 2 :4, 2ms
  Seal 3 :6, 2ms
  Seal 4 :8, 2ms
```

**Where.** Native hosts at large `k`, where a column spans several blocks. On by
default. No trade-off was found.

## Read-ahead only for announced reads

**Problem.** A sealed store that guesses the next piece of a column to read, at large `k`,
reads and decrypts many chunks that are never used.

**How it works.** The store reads ahead only what a pass announces it will read.

**Where.** Native hosts with a sealed scratch on disk. Fewer bytes are read and
decrypted, which also saves energy and flash wear on a phone. There is no trade-off.

## What the budget costs

- **Disk and I/O.** Under a small budget at large `k`, the key index and the scratch
  live on disk, and a proof reads and writes its columns many times. At `k = 25` that is
  over a hundred GiB of free space for the key index and the scratch, and the better part
  of a terabyte written per proof. On a phone the disk, not the memory, is the limit.
- **Memory.** The process stays within the budget, with one known exception: with a
  GPU in use, the process footprint can exceed a 1 GiB budget by a few percent. It was
  seen at `k = 22`, and the gap does not grow with `k`.
- **Time.** Less than the I/O suggests, because the work is arranged around it. On the
  phone measured, a budget several times larger changed a large proof's time only
  slightly, in either direction: the CPU, not the budget, is the limit there. On a
  desktop, a budget large enough to hold whole columns cuts the disk traffic and, with
  the threads such a machine has, shortens a `k = 25` proof considerably.
