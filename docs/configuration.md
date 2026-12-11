# Configuration

Every supported setting of Party Night Prover is listed here by host, with its default, and
so are the environment variables that a native process or a build reads. Use the page to
look up what an option means, or to check whether something that looks like a setting is
supported.

You configure the prover through the API of the host you use. No environment variable is a
supported setting of the prover: [section 2](#2-environment-variables) lists the
diagnostics a native process reads and the settings an application's build reads. Anything
else that looks like a setting is internal
([section 3](#3-everything-else-is-internal)).

Two settings matter most on a constrained device:

- The *memory budget* is the memory a transaction's proofs may use. It is `memory_bytes`
  in C ([section 1.1](#11-c-abi-libpnp-pnph)), `totalBytes` in the JavaScript packages
  (sections 1.2 to 1.4) and `memoryBytes` in Swift and Kotlin
  ([section 1.6](#16-swift-partynightprover), [section 1.7](#17-kotlin-prover-android)). The Rust options are in the
  [Rust](getting-started/rust.md#memory-threads-and-scratch) guide.
- The *scratch ceiling* is the most scratch a transaction's proofs may hold on the device
  at once. Scratch is the temporary files a proof pages to disk. The option is
  `scratchLimitBytes` or `scratch_limit_bytes` on every host
  ([section 1.5](#15-the-scratch-ceiling-of-a-transaction)).

Some settings are process-wide, because that part of the prover is: every proof in a
process shares the thread pool, the GPU backend and the memory budget.

## 1. Supported settings

### 1.1 C ABI (`libpnp`, `pnp.h`)

`PnpContextConfig` describes a proving context, and `PnpTxConfig` a whole transaction.
Both start with `abi_version`. The library reads a structure only as far as the layout of
that version reaches, so an application built for an older layout keeps working with a
newer library.

`PnpContextConfig`

| Field | Meaning | Default |
|---|---|---|
| `abi_version` | Layout version, 1 to 3. | required |
| `k` | Circuit size the key was built for. | required |
| `memory_bytes` | Memory budget of the whole job: the context, the proof's temporaries and the memory reserved for the selected GPU. | 0: what the device reports |
| `max_witness_bytes` | Largest witness accepted, from 1 byte to 16 MiB. | required |
| `key_location`, `ir_path`, `prover_path`, `verifier_path`, `srs_path` | The circuit's key location and its artefact files. | required |
| `scratch_dir` (v2) | Directory of the scratch files, which are sealed (encrypted and authenticated) by default, and of the proof journal. Required when `resident_budget_bytes` is not 0. | `pnp-scratch-<uid>` in the process's temp directory, the user's own (mode 0700) |
| `resident_budget_bytes` (v2) | The resident budget: bytes the paged prover may keep in memory for its blocks. | 0: derived from the device (the auto context) |
| `scratch_budget_bytes` (v2) | The most scratch one proof may occupy, in bytes. The install of the key index (the on-disk form of the proving key that the paged prover reads) is included. | 0: the volume's free space |
| `threads` (v2) | The thread count the budget is derived for. `pnp_set_profile` sets the pool that runs the proof. | 0: the runtime's profile |
| `reserved` (v2) | Flags word: `PNP_CONTEXT_FLAG_RESUMABLE` (checkpoint so that a killed proof resumes), `PNP_CONTEXT_FLAG_PLAIN_SCRATCH` (no cipher on the scratch, for storage the application already trusts). | 0 |
| `deadline_ms` (v3) | Milliseconds each `pnp_context_prove` may take before it stops with `PNP_ERR_DEADLINE`. | 0: none |

`PnpTxConfig`

| Field | Meaning | Default |
|---|---|---|
| `abi_version` | Layout version, 1 to 4. | required |
| `threads` | Threads for the transaction. | 0: the runtime's profile |
| `memory_bytes` | Memory budget of the whole transaction. | 0: what the device reports |
| `deadline_ms` | Time limit for the call. The clock starts inside the call. | 0: none |
| `artefact_dir` | Where the proving keys and SRS files are looked up. | the directory `pnp_set_artefact_dir` set, else the user cache |
| `scratch_dir` | The scratch and the proof journal. | `pnp-tx-<uid>` in the process's temp directory, the user's own (mode 0700) |
| `flags` | `PNP_TX_FLAG_PLAIN_SCRATCH` (v2). | 0 |
| `scratch_key` (v2) | A 32-byte key that the application supplies to seal every scratch of the transaction. | NULL: a fresh key per proof |
| `ledger` (v3) | The ledger epoch of the transaction: `PNP_LEDGER_V9` or `PNP_LEDGER_V8`. Pass `PNP_LEDGER_V9` yourself: a zero field is a ledger 8 call. | 0: `PNP_LEDGER_V8` |
| `reserved` (v3) | Must be 0. | 0 |
| `scratch_limit_bytes` (v4) | The scratch ceiling: the most scratch the transaction's proofs may put on the device at once ([section 1.5](#15-the-scratch-ceiling-of-a-transaction)). | 0: no scratch ceiling |

#### `ledger`: the ledger epoch

Ledger 9 (`PNP_LEDGER_V9`) is the ledger of every public Midnight network. Ledger 8
(`PNP_LEDGER_V8`) is legacy, for local networks. One set of entries (`pnp_prove_tx`,
`pnp_check_tx`, `pnp_estimate_tx`) serves both. A config of version 1 or 2 is a ledger 8
call, and so is a zero field.

#### `scratch_limit_bytes`: the scratch ceiling

A transaction that does not fit under the scratch ceiling is refused with
`PNP_ERR_SCRATCH_LIMIT` before the first proof begins. A proof that outgrows its share is
refused with the same error. `pnp_estimate_tx` reports the prediction that the ceiling is
compared with in `PnpTxEstimate.scratch_bytes`.

#### A dApp's keys: bytes or files

A dApp's keys reach the transaction entries in one of two forms. One call may use both
forms, but a location may appear in only one of them.

| Form | Entries | What is held in memory |
|---|---|---|
| the keys blob (`keys`, `keys_len`): per key its location, `.bzkir`, `.prover` and `.verifier` as bytes | `pnp_prove_tx`, `pnp_check_tx`, `pnp_estimate_tx` | every part, the proving key included |
| key files (`PnpTxKeyFile`: the location and the paths of the three parts) | `pnp_prove_tx_files`, `pnp_check_tx_files`, `pnp_estimate_tx_files` | the `.bzkir` and the `.verifier` only; the `.prover` is streamed into its key index from the file |

A contract's proving key is 113 MB at `k = 17`, 0.9 GB at `k = 20` and about 3.6 GB at
`k = 22`, so give a large key as files.

Nothing is written beside your key file. The key index and a record of its digest go under
`scratch_dir`, in `pnp-key-index/`, and a later call reopens the index without hashing the
key while the file is unchanged. Once a day, when a call opens a key, the prover sweeps
`scratch_dir`: it removes an index whose key file is gone or replaced after 7 days without
use, and the scratch files that a killed process left.
[Storage formats](storage-formats.md#the-sweep-of-the-scratch-directory) gives the rule in
full.

A key file whose `flags` carry `PNP_TX_KEY_FILE_BESIDE` keeps both beside its `.prover`
instead. This is for a directory that the host owns and removes as a whole, such as React
Native's key store. Every key of a call whose `scratch_dir` is NULL is kept beside its
`.prover` too.

A missing file is `PNP_ERR_ARTEFACTS`, with its path in `pnp_tx_last_error`. The `_files`
entries called without files behave as the entries above, and the proof's bytes do not
depend on the form.

#### Process-wide calls

| Call | Effect |
|---|---|
| `pnp_version()` | The library's version as a static NUL-terminated string. |
| `pnp_set_profile(mode, threads)` | Sets the power mode (`PNP_POWER_PERFORMANCE`, `PNP_POWER_BALANCED`, `PNP_POWER_EFFICIENT`) and the worker count in one step, and returns the effective worker count. `pnp_set_power_mode` and `pnp_set_threads` set one half each. |
| `pnp_gpu_auto(mode, total_bytes, gpu_bytes, threads, out)` | GPU policy: 0 CPU only, 1 auto (keep the GPU only after a correct and faster probe), 2 GPU when available and correct. `gpu_bytes` caps the GPU's buffers; 0 selects the default. |
| `pnp_force_cpu_backend()` | Every multi-scalar multiplication (MSM) runs on the CPU from now on. |
| `pnp_set_artefact_dir(path)` | Default directory of the proving artefacts. |
| `pnp_set_metal_library_dir(path)` | Directory of prebuilt Metal libraries. |
| `pnp_set_vulkan_cache_file(path)` | The Vulkan pipeline cache file of the application. |
| `pnp_set_progress_callback(cb, user, min_interval_ms)` | Progress and event callback with a minimum interval. |
| `pnp_pause`, `pnp_resume`, `pnp_cancel` | Control a running proof. |

### 1.2 JavaScript core (`@cardananium/prover-core`)

`load(bytes, store, ring, opts)` instantiates the WebAssembly module. In a browser the
WebGPU device lives in a second worker, the *GPU agent*. The *GPU ring* is the
shared-memory request queue between the prover's worker and the GPU agent.

| Option | Meaning | Default |
|---|---|---|
| `maxPages` | The module's maximum memory, in 64 KiB pages of linear memory. | the package default |
| `gpuBusy`, `gpuNttBusy` | What a thread does when another thread holds the GPU ring, at an MSM or at a transform: `"wait"` or `"cpu"`. | `"wait"` |
| `gpuMeter` | A meter (`makeMeter()`) that receives request and GPU times. | none |
| `scratchSealing` | How scratch is stored: `"sealed"`, `"plain"` or `{ key }`. | `"sealed"` |

`provePaged` and `proveTransactionSeeded` run only on a `stand` build of the module, which the
project's gates load and which is not packaged
(see [In the browser](architecture/browser.md#the-module-the-loader-and-the-workers)). The modules that
the packages ship return an error that names the missing export.

`proveTransaction({ tx, keys, signal, deadlineMs, totalBytes, scratchLimitBytes, onProgress, onEvent })`
proves every proof of a transaction. `scratchLimitBytes` is the transaction's scratch
ceiling ([section 1.5](#15-the-scratch-ceiling-of-a-transaction)). `estimateTransaction`
takes the same option, and so does `attachTxKeys`, where it is the default for the
transactions that follow. On a module that cannot keep a scratch ceiling, a call that asks
for one fails with an error that says so; the ceiling is not ignored.

Experimental tuning functions, for example
`keyIndexForms(pnp, "auto" | "lagrange" | "classes" | "both")`, are exported from
`@cardananium/prover-core/unstable`. They may change or disappear in any release.

`executionProfile(browser, options)` sizes the GPU ring and the thread pool for a browser.
Its options are `mode`, `memoryBudgetBytes`, `maxN`, `msmBlockRows`, `maxBatch`,
`gpuMemoryBytes`, `baseCacheBytes` and `submissionMs`.

### 1.3 Browser package (`@cardananium/prover-web`)

`Prover.create(options)`:

| Option | Meaning | Default |
|---|---|---|
| `assets` | Base URL, or URLs per file, of the worker, the module, the GPU agent and the canary of the GPU ring (`assets.canary`). | the package's `assets/` |
| `network` | Artefact manifest and transaction format: `"ledger-9"`, or `"testnet-02"` for ledger 8. | `"ledger-9"` |
| `source` | Base URL of the artefact mirror. | the network's bucket |
| `threads` | Pool size. | 0: the execution profile's choice (1 without cross-origin isolation) |
| `totalBytes`, `maxPages` | The transaction's memory budget, or the module's maximum memory directly. | derived from `navigator.deviceMemory` |
| `scratchLimitBytes` | The scratch ceiling: the most scratch the transaction's proofs may put on the pool's scratch file at once ([section 1.5](#15-the-scratch-ceiling-of-a-transaction)). A `proveTransaction` or `estimateTransaction` call may override it. | 0: no scratch ceiling |
| `gpu` | `"auto"` keeps the GPU agent only if it wins a probe at start-up; true keeps it; false does not start it. | `"auto"` |
| `unstable` | Tuning options, outside the package's semantic versioning: `UnstableProverOptions` of `@cardananium/prover-web/unstable` (below). A tuning option given at the top level is refused, and the error names the option. | none |
| `scratchSealing` | `"sealed"`, `"plain"` or `{ key }`. | `"sealed"` |
| `fetch`, `paths`, `signal`, `onArtefact` | Fetch and verify the deployed artefact set at creation; limit it to some paths; abort it; per-file progress. | fetch |
| `store`, `worker`, `log`, `profile`, `ledger`, `compile` | Storage module, worker factory, log sink, execution-profile options, the durable record of verified artefacts, and who compiles the module. | OPFS, `new Worker`, none, defaults, IndexedDB, the page |

The *canary* that `assets` names is a throwaway worker. It holds the extra memory of a
larger GPU ring for one second before the ring grows. The rules are under
[`gpuRing`](#gpuring-growing-the-gpu-ring) below.

`prover.resetRingLimits()` forgets the GPU ring sizes that this origin and this session
were found short of (`caps.gpu.ringLimit`). It clears the origin's remembered limit and
the leftover markers for the prover's store, and the session's limits. The next call that
brings a larger circuit may grow the ring again, after its canary.

The `unstable` options change how a proof is computed, not what it computes: the proof's
bytes are the same at every setting. They are for an application that measures, and they
may change or disappear in any release.

| `unstable` option | Meaning | Default |
|---|---|---|
| `gpuMinPoints` | MSMs below this many points stay on the CPU. The supported way to set it is the execution profile's `minPoints`. | 8192 (the execution profile's) |
| `gpuNttMinLogN`, `gpuNttListMinLogN` | The smallest transform (log2) sent to the GPU, and the size from which lists of transforms go in batches: a number, `"auto"` (probe) or 0/null (CPU). | `"auto"` |
| `gpuNttProbe` | The probe's settings under `"auto"`: `kept` runs per block and the `tie` side (`"device"` or `"pool"`). | the module's |
| `gpuNttFlight`, `gpuNttMany`, `gpuWindows` | GPU transforms in flight, GPU transforms batched, and the numerator windows on the GPU. | true |
| `gpuSplit` | The GPU and the CPU share every MSM. | false |
| `txProverKind` | The prover that runs a transaction's proofs: `"paged"`, `"resident"` or `"auto"` (the module's rule). | `"paged"` |
| `keyIndexForms` | The forms the key indexes are installed with, as in the core: `"auto"`, `"both"`, `"lagrange"` or `"classes"`. | `"auto"` |
| `gpuRing` | `"grow"` enlarges the GPU ring when a call brings a circuit whose paged block the ring cannot hold. `"fixed"` keeps the ring made at create. Details: [`gpuRing`](#gpuring-growing-the-gpu-ring). | `"grow"` |
| `ringCanary` | The canary that runs before the GPU ring grows: `false` skips it, and `{ holdMs, timeoutMs }` sets its timing. Details: [`ringCanary`](#ringcanary-the-canary-before-the-ring-grows). | `{ holdMs: 1000, timeoutMs: 20000 }` |
| `suppliedKeyBlobMinBytes` | Supplied keys whose proving key has at least this many bytes are written once to the pool (OPFS) and attached from there, instead of being framed into the call. Details: [`suppliedKeyBlobMinBytes`](#suppliedkeyblobminbytes-large-supplied-keys-in-the-pool). | 16 MiB |

`proveTransaction(tx, options)` on a page and in an extension takes an `unstable` object
too. It has one switch, for the conformance gates: a fixed seed for the proof's
randomness. The switch works only on a stand module, which a wallet does not load, and it
makes the proof's blinding predictable.

#### `gpuRing`: growing the GPU ring

In a browser the WebGPU device lives in a second worker, the *GPU agent*. The prover's
worker sends it work through the *GPU ring*, a shared-memory request queue. The ring made
at create is sized for circuits of `k ≤ 15`.

- `"grow"` (the default). A transaction, or `prepareKeys`, may bring a circuit whose paged
  block the GPU ring cannot hold. The page then grows the ring as far as the device holds
  it, restarts the agent and the worker on it once, and keeps it.
- `"fixed"`. The prover keeps the ring made at create, and the blocks that ring cannot hold
  run on the CPU.

[In the browser](architecture/browser.md#growing-the-gpu-ring-the-canary-and-the-ladder)
explains the growth in short, with a diagram. The rest of this section is the full set of
rules.

**Plans.** A *plan* is a ring together with the memory budget and the module's maximum
memory that the worker runs at. The page reads the `k` of a circuit from the first bytes of
its key and tries plans in this order:

1. The *full plan*: exactly the block the circuit needs at the memory budget given at
   create, from `pagedMsmBlockRows`: no larger block for `k ≤ 15`, 2^17 rows at `k = 17`,
   2^20 rows at `k = 20` and 1 GiB, with 160 MiB of ring, 160 MiB of the agent's copy and a
   256 MiB GPU memory budget, all outside linear memory.
2. Where the full plan is refused: for `k ≤ 19` the same block at a smaller memory budget,
   for `k ≥ 20` half the block (the ladders, below).
3. The ring made at create.

A plan is tried only where the prover's total under it (the module's maximum memory, the
ring, the agent's copy and the GPU memory budget) fits a pinned
`profile.memoryBudgetBytes`, or else a quarter of `navigator.deviceMemory`. Where the
browser does not report `navigator.deviceMemory` (Safari, Firefox), plans of 2^19 rows or
fewer are tried, and the canary is their guard; a page that knows the device's memory pins
`profile.memoryBudgetBytes`. A pinned `gpuMemoryBytes` is kept. A limit in force skips the
plans whose total is at least the total of the plan that was found short, compared by rows
where that total is not known and for the signals of the GPU agent (the GPU out of memory
or lost, its buffers refused, its worker gone, its silence).

**The canary.** Before the ring grows to a plan not yet tried in the session, a *canary*
runs: a throwaway worker in the same renderer that holds, for one second and in bytes that
do not compress, the memory the plan holds beyond what the page holds already (the module's
maximum memory at the plan's memory budget, the ring and the agent's copy, less the
worker's linear memory and the ring in use). It does not cover the GPU memory budget, which
the grown agent asks the GPU for (*Refused at growth*, below).

- A pass holds for the session.
- An allocation refused (`RangeError`), a canary that dies while it holds the memory, no
  answer in 20 s, or a ring the page could not allocate is a limit for the session at that
  plan, and the search goes on below it. Such a limit becomes a limit for the origin when
  the same plan is refused again within the period given below; a first refusal is not
  kept, because a 32-bit renderer refuses allocations that its device would hold.
- A canary that does not load gives no verdict, and the ring grows. A cancel, a deadline or
  `close()` stops a holding canary at once, with no verdict and nothing recorded.
- A marker with phase `"canary"` is written while the canary runs.

**Refused at growth.** The grown agent asks the GPU for its GPU memory budget before it
reports that it is ready. A GPU that reports an out-of-memory for that budget is a limit for
the origin at once, by rows, and a plan of fewer rows is tried next. Any other refusal is
not a memory signal (a WebGPU device that will not start, a validation error, an agent that
did not load or answer): the agent is tried again after 30 s, and the wait doubles up to
15 min.

**The ladder for `k ≤ 19`.** Where the full plan is refused, the page keeps the circuit's
block and runs the worker at the largest smaller memory budget the device holds. The ring
and the proof's bytes are the same, and more memory budget means less scratch on disk.

- The candidates are memory budgets halving from the full plan's down to the least whose
  block still holds the circuit's: 512, 256, 128, 64 and 40 MiB for `k = 17` at 1 GiB.
- They are bisected by their canaries, the largest first and the least last, and at most
  three are tried below the refused plan. With the canary of the refused plan, a growth
  holds four canaries at most.
- The memory budget found holds for the session, and for the origin where the plan above it
  was refused for the origin. After a refusal or a loss that counts for the session alone,
  the next session tries the full plan again.

**A transaction over the memory budget found.** A transaction may have a memory floor (the
smallest budget at which it runs, counting the threads and every proof) over the memory
budget found, and the module then refuses it before any proof. The page raises the memory
budget to the least value at which the module's estimate fits, doubling from the budget in
force up to the one given at create, remembers the raised floor for the origin and tries the
call again. Where no value fits, the call fails at once. A call of another circuit that is
refused this way (a transfer, a smaller circuit, a registered key not sized yet) goes back to
the plan made at create, and nothing is recorded. Pooled keys that an attempt let go for
room are still reported by the call as `evicted`.

**The ladder for `k ≥ 20`.** The 2^20-row block is the cap that the memory budget sets.
Where the full plan is refused, the page goes at once to half the block, at the largest
memory budget that gives it (2^19 rows at 319 MiB for `k = 20`), with a canary: a growth
holds two canaries at most. Plans of 2^20 rows on less memory are not tried, because they
read the same scratch as half the block, are no faster and hold more memory.

**Which plan a call runs on.** A plan serves every circuit it holds: a call runs on the
ring in force, as it is, when that ring holds the blocks of the call's circuits at the
memory budget in force, and nothing is restarted for a transfer or a smaller circuit. A
larger circuit grows a plan for itself. Where no plan holds, a plan at a smaller memory
budget made for another circuit gives way to the plan made at create, before the proof,
which takes a new GPU agent and a new worker, about a second. A plan that changes only the
memory budget keeps the agent and its ring and restarts only the worker. The circuit size
of a registered key (`keyIds`) comes from the worker the first time a call names it. A loss
of the GPU agent, a trap or `close()` ends any plan. Nothing is fetched to change plans; a
module for another maximum memory is compiled again from the bytes kept at create, and each
further module that was kept held about 26 MiB.

**Lost in the middle of a proof.** The agent counts as lost after a worker error, a lost
GPU, a trap that the agent reports, or three pings in a row unanswered for 5 s while the
page kept time. The page pings the agent every second while a call runs, and the count
starts again after a late tick of the page (a busy thread, throttled timers, a hidden or
frozen page, a machine asleep).

- The requests waiting on the ring are answered at once, as a permanent loss, so the rest of
  the proof runs on the CPU and does not wait out the 60 s timeout of the bridge between the
  worker and the agent.
- When the call ends, the prover goes back to the ring, the memory budget and the module's
  maximum memory given at create, with a new agent and a fresh worker. A call that failed
  because of the loss is tried once more there; a call that failed for another reason, such
  as a witness the circuit rejects, is not posted a second time.
- A loss that the GPU reported as out of memory, and an out-of-memory trap of the agent's
  module, are remembered for the origin. Another loss that the agent or the browser reported
  (a lost GPU, a worker error) is remembered for the session. A first silence is not
  remembered, and the silence of a grown agent is remembered for the session on its second
  time at that size.
- A worker that traps on a grown ring and cannot grow its memory 64 MiB more goes back to the
  ring made at create in the same way, and the size is remembered for the origin. A trap with
  memory to spare, or at the module's maximum memory, is not a memory signal.

**A killed page and its marker.** A page can be killed while it grows the ring or proves on
a grown ring (a low-memory kill, a crashed renderer: Android's low-memory killer and an "Aw,
Snap" page are such kills), and then it leaves a marker.

- The marker is written before growth and before each proof on a grown ring, and cleared
  when the call ends, on `close()` and on `pagehide`.
- The next create takes a leftover marker as a size not to grow to, for the origin: at once
  when the context of the marker cleared markers synchronously (a page with localStorage),
  otherwise on its repeat at that size or a smaller one (a worker, or a page whose
  localStorage refuses writes). A page and a worker-hosted prover of one origin keep
  separate marks and limits.
- A kill for another reason at that size is still taken for a memory kill: an unrelated
  renderer crash, two tabs of one origin on one pool, or Android ending a backgrounded
  browser. A whole-browser kill in the second or so after the marker is written may lose the
  marker.

**What is remembered, and for how long.** Three things are remembered for the origin: a
size, and for a circuit its memory budget and its memory floor. A circuit's next growth
starts at its remembered memory budget, with one canary, and that canary is held once a
session, so the full plan is not tried again within the period even where the memory it was
short of is free again. All three hold for 7 days from when they were found, or until the
browser's major version or the device's memory changes, or until `prover.resetRingLimits()`,
which clears the floors with the rest; after a reset, the next transaction over the memory
budget found is refused once and raised again. They are kept in the origin's localStorage
where the context has a window, and in IndexedDB otherwise.
[Storage formats](storage-formats.md#the-gpu-rings-marks-and-limits) has the records.

**What `caps.gpu` reports.**

- `caps.gpu.ringCanary`: what the canary held, its time and its verdict.
- `caps.gpu.ringPlan`: the plan in force, with the canaries its growth held and whether it
  was the remembered plan. The plan is given as its rows, its memory budget, the module's
  maximum memory, the total and the step.
- `caps.gpu.ringLimit`: the size, the reason, until when, and whether the limit is for the
  origin or the session.
- `caps.gpu.ringReason`: why a ring was not grown or went back.

#### `ringCanary`: the canary before the ring grows

- `false` grows the GPU ring without its canary.
- `{ holdMs, timeoutMs }` sets how long the canary holds the memory and how long the page
  waits for its answer.
- `refuseRows` and `refuseBytes` are test hooks. A canary for a ring of `refuseRows` rows
  or more, or one that holds `refuseBytes` bytes or more, is taken as refused once it has
  held its memory. The plans below the full one can then be measured on a device that
  would hold the full plan.

#### `suppliedKeyBlobMinBytes`: large supplied keys in the pool

A supplied key whose proving key has at least this many bytes is written once to the pool:
files in OPFS, named by SHA-256. The key is attached from there and has a separate
key-index slot. A smaller key is framed into the call and held in linear memory with its
index.

- 0 puts every supplied key in the pool, and `Infinity` none.
- A key written with `prover.uploadKey` and named by reference is in the pool at any size.
- The pool records what it holds in itself, so later workers neither resend nor orphan a
  key.
- `prover.keys` lists the pooled keys as `supplied:<location>`.

The origin's storage may refuse the parts of a key (a `QuotaExceededError`), or the index
slot of a pooled key. The pool then makes room, but only when what it may let go, with the
room the storage estimate reports, reaches the need:

- The pool lets go of its least recently used copies of keys passed as bytes, until what
  the write needs is freed. For an index slot, the need is the size of the index as the
  module reads it from the key's head.
- The pool does not let go of a registered key, a key the call names, a key the worker
  holds attached, a pinned key, or a file another worker holds open. It lets nothing go
  where the pins cannot be read.
- The pool then tries the write once more.
- The call that let keys go lists them as `evicted` in its result, or in its error. A
  later call does not list them. The calls are `proveTransaction`, `checkTransaction`,
  `estimateTransaction` and `prepareKeys`.
- In a long-lived worker, such as the extension's offscreen prover, the keys that the
  worker wrote stay until the key manager prunes, removes or clears them, or until a new
  worker opens the pool.
- Where the pool cannot make room, a key goes into the call if the module's memory holds
  it. All the keys that the call frames must fit: about four times their size beside the
  memory budget. Otherwise the call fails with `PnpStorageFullError`.

[Storage formats](storage-formats.md#the-supplied-key-pool) describes the pool's files.

#### Chrome extension package (`@cardananium/prover-chrome`)

The Chrome extension package takes a `ClientOptions` object:

- `offscreenUrl`;
- `prover`, with the options above, `unstable` included;
- `via: "offscreen" | "relay"`;
- `readyTimeoutMs`;
- `keyUploadMinBytes`.

Each call takes `ProveOptions`: `keys`, `keyIds`, `signal`, `deadlineMs`,
`scratchLimitBytes`, `onProgress`, `onEvent`, `onLog`, `onKeyUpload` and `unstable`.
`estimateTransaction` takes `scratchLimitBytes` too. The types of `unstable` are in
`@cardananium/prover-chrome/unstable`.

A key passed in `keys` is uploaded to the pool of the offscreen prover before the call in
two cases:

- its three parts together are `keyUploadMinBytes` or more (8 MiB by default);
- the key would take the call's message past 32 MiB of key and transaction bytes.

The upload goes in pieces of at most 16 MiB, and the call names the key by its digests.
Chrome refuses a message over 64 MiB. A key that the pool holds is not sent again.
`keys.register` refuses material over 32 MiB.

### 1.4 React Native (`@cardananium/prover-react-native`)

`Prover.create(options)` configures a transaction prover:

| Option | Meaning | Default |
|---|---|---|
| `network`, `source` | The artefact manifest (`"ledger-9"`, or `"testnet-02"` for ledger 8), and the base URL or directory the artefacts come from. | `"ledger-9"`, its bucket |
| `cacheDir` | The artefact cache on the device. | `<files dir>/zk-params` |
| `scratchDir` | The scratch and the proof journal. | `pnp-scratch` under the app's cache directory |
| `totalBytes` | The memory budget of the whole transaction. | 0: what the device reports |
| `scratchLimitBytes` | The scratch ceiling: the most scratch the transaction's proofs may put on the device at once ([section 1.5](#15-the-scratch-ceiling-of-a-transaction)). A `proveTransaction` or `estimateTransaction` call may override it. | 0: no scratch ceiling |
| `threads` | Pool size. | 0: the runtime's profile |
| `gpu` | `'auto'` follows the result of the probe on the device. true keeps an available, exact GPU even where the probe found it slower; false uses no GPU. | `'auto'` |
| `gpuMemoryBytes` | Cap on the GPU's buffers, further bounded by the memory policy. | 0: automatic |
| `scratchSealing` | `'sealed'`, `'plain'` or `{ key }`. | `'sealed'` |
| `pauseInBackground` | Pauses the transaction in flight when the app goes to the background, and resumes it when the app is active again. `false` installs no `AppState` subscription. | `true` |
| `fetch`, `onFetchProgress`, `signal` | Native fetch of the artefact set (false to manage the cache yourself, or a function for your own fetcher), its progress, and abort. | native fetch |

On Android the Vulkan backend is experimental. Under `'auto'` the probe commonly keeps the
CPU there, because the CPU is faster.

`proveTransaction(bytes, { keys, keyIds, signal, deadlineMs, scratchLimitBytes, onProgress, onEvent })`
runs a transaction. `keys` gives each location's key in one of two forms:

- As bytes: `Uint8Array`s, at most `MAX_INLINE_KEY_BYTES` (64 MiB) in a call, because
  bytes cross the bridge as base64.
- As files: absolute paths or `file://` URIs, at any size. `pnp_prove_tx_files` reads them
  natively. Their key index goes under `scratchDir`, which a call with key files needs.

`keys.register` takes either form. A registered key (`keyIds`) is always proved from its
stored files, with its key index beside them in the key store.

For one circuit at a time, `prepare(options)` accepts `keyLocation`, `k`, `proverKeyPath`,
`srsPath`, `irPath`, `verifierKeyPath`, `artefactDir`, `scratchDir`,
`residentBudgetBytes`, `scratchBudgetBytes`, `memoryBytes`, `threads`, `maxWitnessBytes`,
`gpu`, `gpuMemoryBytes`, `pauseInBackground` (default `true`), `resumable` and
`scratchSealing`. They map onto `PnpContextConfig`.

Process-wide: `setProfile(mode, threads)`,
`configureGpu({ gpu, gpuMemoryBytes, totalBytes, threads })`, `trim()` and
`forceCpuBackend()`.

### 1.5 The scratch ceiling of a transaction

A transaction's proofs write scratch: to a RAM tier first, then to files on the device,
which are sealed by default. The *scratch ceiling* is the most those files may hold on the
device at once. It is optional. With 0, or with no ceiling given, a call behaves as it did
before the option existed.

| Host | Option | Failure |
|---|---|---|
| C ABI | `PnpTxConfig.scratch_limit_bytes` (layout version 4) | `PNP_ERR_SCRATCH_LIMIT` (-18) |
| JavaScript core, web, Chrome extension | `scratchLimitBytes` | `PnpScratchLimitError`, `code` -30 |
| React Native | `scratchLimitBytes` | `ProverError`, `ErrorCode.ScratchLimit` (-18) |
| Swift | `TransactionProver(scratchLimitBytes:)` | `TransactionProver.Failure`, `code` `PNP_ERR_SCRATCH_LIMIT` (-18) |
| Rust (`pnp-tx`) | `Options::scratch_limit_bytes` | `Kind::ScratchLimit` |

#### What the ceiling counts

- It counts the bytes that the proofs' scratch files hold at once, as the device holds
  them. A sealed scratch carries a tag per 64 KiB.
- It does not count the RAM tier. It does not count the key index or the SRS either: those
  are installed once and kept.
- It counts the length of the scratch file, which is the address space the store has
  reserved on it. A sparse file occupies at most that much, so the ceiling stays on the
  safe side of what the volume really holds.
- It is the application's ceiling, not a check of free space. A volume that fills up under
  the ceiling is still an I/O error.

#### How the ceiling is kept

**Before anything is proved**, the ceiling is part of the plan. The plan predicts what each
proof puts on the device at its share of the memory budget (the scratch estimate less the RAM
tier) and divides the ceiling in equal shares, as it divides the memory: `c` proofs in flight
get `limit / c` each. The concurrency is the largest `c` at which every proof fits both
shares. Fewer proofs at once leave each a larger RAM tier and so less on the device, which is
why smaller counts are tried before the transaction is refused. A transaction that fits at no
count is refused, with nothing written, and the error names the proof that needs most, its
`k`, what it needs and the ceiling. `estimateTransaction` and `pnp_estimate_tx` give the same
refusal or, when they do not refuse, the prediction (`scratchBytes` / `scratch_bytes`), and
`scratchLimitBytes` echoes the ceiling the plan was made under.

**While a proof runs**, the ceiling is enforced on its scratch file, which is held to the
proof's share. A write that would make the file longer than the share is refused before any
byte of it is written. The proof then unwinds like any failed proof: the other proofs stop,
its scratch file is unlinked or its slot emptied, the prover stays usable, and the call fails
with the error in the table above.

A refusal because the memory budget is too small stays a memory refusal (`PNP_ERR_BUDGET`,
`Budget`). The scratch-ceiling error is only for the ceiling.

A resumable call (Rust only) cannot be given a ceiling. Its scratch is a named set that
the ceiling does not hold, and the call is refused with an error that says so.

### 1.6 Swift (`PartyNightProver`)

`TransactionProver(...)` configures a transaction prover:

| Option | Meaning | Default |
|---|---|---|
| `network` | `.ledger9`, or `.testnet02` for ledger 8: the transaction format and the generation of the built-in keys. | `.ledger9` |
| `artefactDir` | The artefact cache that `ArtefactFetch.fetch(network:into:)` filled. | the directory `pnp_set_artefact_dir` named, else the user cache |
| `scratchDir` | The scratch, the journal and the key indexes of keys given as files. | `TransactionProver.defaultScratchDir`: `pnp-tx` under Caches |
| `memoryBytes` | The memory budget of the whole transaction. | 0: what the device reports |
| `threads` | Pool size. | 0: the runtime's profile |
| `deadlineMs` | One deadline over the whole call (`PNP_ERR_DEADLINE`). A proof is stopped at its next checkpoint; the GPU probe is not interrupted, but its time counts. | 0: none |
| `scratchLimitBytes` | The scratch ceiling: the most scratch the transaction's proofs may put on the device at once ([section 1.5](#15-the-scratch-ceiling-of-a-transaction)). | 0: no scratch ceiling |
| `gpu` | `.processDefault` keeps the process's choice: the probe on the device at the first proof, unless the app chose with `Gpu.select`. `.cpu`, `.auto` and `.gpu` ask for that mode before each of this prover's proofs; `.unchanged` leaves the GPU backend as it is. | `.processDefault` |
| `gpuMemoryBytes` | Cap on the GPU's buffers, further bounded by the memory policy. | 0: automatic |
| `pauseInBackground` | Pause a proof in flight when the app enters the background and resume it when the app becomes active (`UIApplication` notifications). A pause keeps the memory. | `true` |

`proveTransaction(_:keys:keyFiles:)`, `checkTransaction(_:keys:keyFiles:)` and
`estimateTransaction(_:keys:keyFiles:)`, and their `async` versions, take a dApp's keys in
two forms:

- `ProvingKeyMaterial`: the key as `Data`.
- `ProvingKeyFiles`: file URLs, read in place through the `_files` entries. Their key
  index goes under `scratchDir`, or else under `TransactionProver.defaultScratchDir`, which
  is `pnp-tx` under Caches.

Give a large key as files. iOS purges Caches when the device runs low on storage, and every
key index is then installed again, so give a prover with large keys a `scratchDir` that the
app keeps.

`ArtefactFetch.fetch(network:into:source:progress:)` and
`fetchSrs(k:network:into:source:progress:)` fetch from the network's source by default.
`source` names a mirror or a directory.

Process-wide: `Gpu.select(_:memoryBytes:gpuBytes:threads:)`, `Gpu.status()` and
`Gpu.setMetalLibraryDirectory(_:)`, which replaces the Metal libraries the package
carries.

### 1.7 Kotlin (`prover-android`)

`TransactionProver(context, ...)` configures a transaction prover. `context` is used for the
default directories only and is not kept.

| Option | Meaning | Default |
|---|---|---|
| `network` | `Network.Ledger9`, or `Network.Testnet02` for ledger 8: the transaction format and the generation of the built-in keys. | `Network.Ledger9` |
| `artefactDir` | The artefact cache that `ArtefactFetch.fetch` filled, with the key indexes of the built-in circuits and the Vulkan pipeline cache file. | `TransactionProver.defaultArtefactDir(context)`: `zk-params` in `noBackupFilesDir` |
| `scratchDir` | The scratch, the journal and the key indexes of keys given as files. | `TransactionProver.defaultScratchDir(context)`: `pnp-tx` in `cacheDir` |
| `memoryBytes` | The memory budget of the whole transaction. | 0: what the device reports |
| `threads` | Pool size. | 0: the runtime's profile |
| `deadlineMs` | One deadline over the whole call (`ProverException.Deadline`). A proof is stopped at its next checkpoint; the GPU probe is not interrupted, but its time counts. | 0: none |
| `scratchLimitBytes` | The scratch ceiling: the most scratch the transaction's proofs may put on the device at once ([section 1.5](#15-the-scratch-ceiling-of-a-transaction)). | 0: no scratch ceiling |
| `gpu` | `GpuSelection.ProcessDefault` keeps the process's choice: the probe on the device at the first proof, unless the app chose with `Gpu.select`. `Cpu`, `Auto` and `Gpu` ask for that mode before each of this prover's proofs; `Unchanged` leaves the GPU backend as it is. | `ProcessDefault` |
| `gpuMemoryBytes` | Cap on the GPU's buffers, further bounded by the memory policy. | 0: automatic |
| `pauseInBackground` | Pause a proof in flight when the app goes to the background and resume it when the app is started again (`ProcessLifecycleOwner`: `ON_STOP`, `ON_START`). A pause keeps the memory. | `true` |
| `lifecycle` | The `Lifecycle` that `pauseInBackground` follows. | null: the process's |

`proveTransaction(tx, keys, progress)`, `checkTransaction(tx, keys)` and
`estimateTransaction(tx, keys)` are suspending functions, queued behind one another in the process
and cancelled with their coroutine. `keys` maps a key location to a dApp's key in one of two forms:

- `ProvingKeyMaterial`: the key as `ByteArray`s, at most 64 MiB of them in a call.
- `ProvingKeyFiles`: `File`s, read in place through the `_files` entries. Their key index goes
  under `scratchDir`.

Give a large key as files. Android empties `cacheDir` when the device runs low on storage, and
every key index is then installed again, so give a prover with large keys a `scratchDir` that the
app keeps, such as one in `noBackupFilesDir`.

`ArtefactFetch.fetch(into, network, source, progress)` and
`fetchSrs(k, into, network, source, progress)` fetch from the network's source by default.
`source` names a mirror or a directory. The progress callback runs in the caller's coroutine
context.

Process-wide: `Gpu.select(mode, memoryBytes, gpuBytes, threads)`, `Gpu.status()` and
`Gpu.setVulkanCacheFile(file)`. A prover hands the library `vulkan-pipelines.cache` in its
`artefactDir` when the app has not named a file.

The AAR is built with Gradle properties, which [Building from source](building.md#the-android-library-aar)
lists: `pnp.version`, `pnp.abis` and `pnp.bench`.

## 2. Environment variables

No environment variable is a supported setting of the prover: every setting is in the API
above. The variables that are read fall into four groups:

- **Supported build settings** (sections 2.1 and 2.2). What is supported is a handful of
  variables, and Gradle properties, that an application's build reads: to find the
  prebuilt libraries, or to build the React Native package's library from source.
- **Variables shared with Midnight's tools** (section 2.3).
- **Diagnostics** (section 2.4). A native process reads a few variables as diagnostics,
  with no compatibility promise. A browser has no process environment at all.
- **Variables for building this repository** (section 2.5).

### 2.1 Supported: the prebuilt libraries in an application's build

The Swift package, the React Native podspec and the React Native Gradle module take the
native library of their version from its GitHub release. They verify it against the
SHA-256 the package carries. These settings point them elsewhere:

| Setting | Read by | Effect | Default |
|---|---|---|---|
| `PNP_PREBUILT_DIR` | `Package.swift`, the podspec (`pod install`), the Gradle module | An absolute path to a directory that holds `Pnp.xcframework` (Swift, CocoaPods) or `prover-android-<version>.aar` (Gradle). It is used in place of the release's library, without a checksum. For a build from a checkout, and for tests. | unset: the release |
| `PartyNightProver_prebuiltDir` (Gradle property) | the Gradle module | The same, relative to the app's `android/` directory; `PNP_PREBUILT_DIR` wins. | unset |
| `PNP_RELEASE_BASE_URL` | the podspec, the Gradle module | The root of a mirror of the releases: the archive is read from `<root>/v<version>/`. | the GitHub releases |
| `PartyNightProver_releaseBaseUrl` (Gradle property) | the Gradle module | The directory of this version's AAR on a mirror; wins over `PNP_RELEASE_BASE_URL`. | unset |
| `PNP_ALLOW_INSECURE_RELEASE_URL` | the podspec, the Gradle module | `1` admits an `http:` base (Gradle: `http:` or `file:`), for a mirror under test. | https only |
| `PartyNightProver_allowInsecureReleaseUrl` (Gradle property) | the Gradle module | `true`: the same as `PNP_ALLOW_INSECURE_RELEASE_URL=1`. | `false` |
| `PNP_DOWNLOAD_CACHE` | the podspec | The directory the downloaded archive is kept in. | `~/Library/Caches/cardananium-prover` |

Precedence:

- **Swift package:** `PNP_PREBUILT_DIR`, else the release's archive.
- **Podspec:** `PNP_PREBUILT_DIR`, else a verified archive in the download cache, else a
  download from `PNP_RELEASE_BASE_URL` or the GitHub release.
- **Gradle:** `PNP_PREBUILT_DIR`, else `PartyNightProver_prebuiltDir`, else a verified copy
  in Gradle's cache (`<Gradle home>/caches/cardananium-prover/<version>/`), else a download
  from `PartyNightProver_releaseBaseUrl`, else from `PNP_RELEASE_BASE_URL`, else from the
  GitHub release.

A download is accepted only when its SHA-256 is the one the package carries. One
environment with `PNP_RELEASE_BASE_URL` points both platforms at the same mirror.

The Chrome package's `pnp-copy-assets` takes the WebAssembly from `--wasm`. `PNP_WASM_DIR`
is its development fallback.

### 2.2 Supported: the React Native package built from source

The `@cardananium/prover-react-native-src` package builds `libpnp` from the sources it
carries while the application builds: a pod script phase on iOS, the Gradle task
`pnpProverSource` on Android. It builds with the release's flags. The
[package's README](../packages/react-native/README.md#building-the-prover-from-source)
lists what the build needs and what it passes on. These settings steer it:

| Setting | Read by | Effect | Default |
|---|---|---|---|
| `PNP_BUILD_FROM_SOURCE` | the podspec (`pod install`), the Gradle module | `1`: the `@cardananium/prover-react-native` package in a checkout of the repository builds from the sources as the `-src` package does. | unset: the release library (the `-src` package always builds) |
| `PartyNightProver_buildFromSource` (Gradle property) | the Gradle module | `true`: the same as `PNP_BUILD_FROM_SOURCE=1`. | `false` |
| `PNP_PROVER_SOURCE` | the podspec (`pod install`), the Gradle module | An absolute path to the root of the prover's sources (a checkout, or an unpacked source tree), taken first. | the package's `prover-src/pnp`, else the checkout the package lies in |
| `PNP_CARGO_TARGET_DIR` | the pod script phase, the Gradle module | cargo's target directory; absolute on iOS. | `~/Library/Caches/cardananium-prover/cargo-target/<version>` on macOS, `$XDG_CACHE_HOME/cardananium-prover/cargo-target/<version>` (`~/.cache/...`) on Linux |
| `PartyNightProver_cargoTargetDir` (Gradle property) | the Gradle module | The same, relative to the app's `android/` directory; `PNP_CARGO_TARGET_DIR` wins. | unset |
| `PNP_IOS_DEPLOYMENT_TARGET` | the pod script phase | The oldest iOS the library links for. | `16.0`, the podspec's |
| `PNP_ANDROID_NDK_REVISION` | the Gradle module | The NDK revision to build with, for when you deliberately want another than the releases'. The NDK itself comes from the app's SDK, or from `ANDROID_NDK_HOME`. | `27.2.12479018` (r27c) |

Precedence:

- The source build is chosen by the `package.json` of the `-src` package, else by
  `PNP_BUILD_FROM_SOURCE=1`, else (Gradle) by `PartyNightProver_buildFromSource=true`. A
  source build ignores `PNP_PREBUILT_DIR` and the release settings of section 2.1.
- The sources are `PNP_PROVER_SOURCE`, else the package's `prover-src/pnp`, else the
  checkout.
- On Android an environment variable wins over the Gradle property of the same meaning.
- `PNP_BENCH=1` (or `PartyNightProver_bench=true`) makes a measurement build, not one to
  ship (section 2.5).

### 2.3 Shared with Midnight's tools

| Variable | Effect |
|---|---|
| `MIDNIGHT_PP` | Directory of the zero-knowledge parameter cache (keys, SRS, circuit IR). |
| `XDG_CACHE_HOME`, `HOME` | Where the default cache (`midnight/zk-params`) lives when `MIDNIGHT_PP` is not set. |
| `MIDNIGHT_PARAM_SOURCE` | URL or directory the artefact fetcher takes parameters from. |
| `MIDNIGHT_PROOF_SERVER_PORT`, `MIDNIGHT_PROOF_SERVER_VERBOSE`, `MIDNIGHT_PROOF_SERVER_JOB_CAPACITY` | For the example proof-server binary, `pnp-proof-server`: the port (default 6300), request logging, and the `jobCapacity` that `/ready` reports (default 10 for ledger 9). |
| `MVK_CONFIG_USE_METAL_ARGUMENT_BUFFERS` | A MoltenVK setting: an application on macOS sets it to `0` before the Vulkan device is created. |

`pnp-proof-server` takes options as well, and none of them is a variable by design: it
listens on `127.0.0.1` unless `--bind <addr>` or `--all-interfaces` says otherwise.
[Networks and artefacts](networks.md#the-proof-server) lists every option.

### 2.4 Diagnostics (no compatibility promise)

These are for an operator who is looking into a native process, and for tests. They may
change meaning, be renamed or be removed in any release. None of them changes a proof's
bytes.

Traces and GPU triage:

| Variable | Effect |
|---|---|
| `PNP_TRACE_STAGES` | Any value prints per-stage wall times and the native plan on standard error. |
| `PNP_TRACE_MEMORY` | Any value prints allocator and process memory at the prover's phase marks. |
| `PNP_SEALED_TRACE` | Any value prints the sealed scratch's counters when it closes. |
| `PNP_GPU_AUTO_TRACE` | `1` prints the verdict lines of the probe under the automatic GPU policy. |
| `PNP_METAL_STREAM_TRACE` | Prints the Metal stream's final reduction. |
| `PNP_VULKAN_TRACE_CHUNKS`, `PNP_VULKAN_TRACE_INIT` | Trace Vulkan submissions, and the steps of backend construction. |
| `PNP_VULKAN_PIPELINE_STATS` | `1` prints the driver's statistics of every pipeline (registers, occupancy, spills) where the GPU reports them. |
| `PNP_VULKAN_COMPILE_EACH`, `PNP_VULKAN_NO_WARMUP`, `PNP_VULKAN_SPLIT_SUBMIT` | Find which Vulkan kernel a GPU refuses or hangs on: compile each kernel alone, leave out the warm-up, one submission per kernel. |
| `PNP_NO_QOS` | Any value stops the prover from changing a thread's quality-of-service class. |

Overrides of what the prover would probe or choose:

| Variable | Effect | Default |
|---|---|---|
| `PNP_FORCE_CPU` | `1` makes every MSM run on the CPU, even when a GPU backend is installed; read once. The API for it is `pnp_force_cpu_backend`. | off |
| `PNP_GPU_FRAME_MS` | The frame budget: the time one submission to the automatically selected GPU backend may take, 0 to 1000 ms. 0 means no frame budget. | 16 |
| `PNP_GPU_BUDGET_MIB` | Pins, and can only lower, the memory Metal's GPU buffers may take, in MiB. The API for it is `gpu_bytes` of `pnp_gpu_auto`. | the GPU's |
| `PNP_HOST_BUDGET_MIB` | Pins the system memory headroom, in MiB, that bounds the memory a unified-memory GPU may take. | probed |
| `PNP_KEY_INDEX_FORMS` | `lagrange`, `classes` or `both`: the forms a native host installs into the key index. | class forms up to k=15, both above |
| `PNP_SEAL_CIPHER` | `aes` or `xchacha`: the scratch cipher. | AES-256-GCM where the CPU has AES, XChaCha20-Poly1305 otherwise |
| `PNP_NATIVE_NTT`, `PNP_NATIVE_WINDOW` | `off`, `auto` or `force` for the transform on the GPU and for the numerator window on the GPU. `off` keeps that work off the GPU; `force` skips the speed probe. | `auto` |
| `PNP_NATIVE_BLOCK` | `off`, or a log2 size from 13 to 30: caps the block a GPU transform may take. | the largest that fits |
| `PNP_VULKAN_DEVICE` | Selects the GPU that Vulkan uses, by enumeration index, vendor name or a substring of its name. A value that matches nothing means no GPU. | the highest-ranked device type |
| `PNP_VULKAN_PROFILE` | `fast` or `default`: the compiled shader set a Vulkan GPU runs. `fast` runs only where the GPU can run it; Android builds carry only `default`. | `fast` where it can run |
| `PNP_VULKAN_SERIAL_PIPELINES` | Builds the Vulkan pipelines one at a time: lower peak memory at first launch, slower start. | up to 4 threads, 1 with a warm cache file |
| `PNP_ALLOC_THRESHOLD` | `pnp-alloc`: allocation size in bytes from which a request is mapped directly; read once, at the first allocation. | 131072 |
| `PNP_CAPS_JSON` | A path to a JSON file, or a literal JSON object, that replaces probed capabilities. The variables below are applied after it. | unset |
| `PNP_CAPS_TOTAL_MEMORY`, `PNP_CAPS_AVAILABLE_MEMORY`, `PNP_CAPS_PROCESS_CAP` | Total memory, available memory and the per-process cap, in bytes. | probed |
| `PNP_CAPS_RECLAIM` | What freed memory does on this host: `to-os`, `retained-by-allocator` or `grow-only`. | probed |
| `PNP_CAPS_LOGICAL_CPUS`, `PNP_CAPS_PERFORMANCE_CPUS` | CPU counts the planner assumes. | probed |
| `PNP_CAPS_SCRATCH_DIR`, `PNP_CAPS_STORAGE_FREE` | The scratch directory whose free space is probed, and the free space in bytes. | probed |
| `PNP_CAPS_MSM_CROSSOVER` | MSM size at which this host's GPU beats its CPU. | the policy table's |
| `PNP_ALLOCATOR_PROFILE` | Which allocator the binary linked: `system`, `mmap` or `wasm`. | inferred |

Test hooks that a crate compiles only with its `fault-injection` feature are not listed.

### 2.5 Building this repository

The build scripts and the crates' `build.rs` files read these variables. A running prover
does not. They are for developers of this repository and carry no compatibility promise.

| Variable | Effect |
|---|---|
| `PNP_XLTO` | `build-wasm.sh`: `1` compiles blst to bitcode and links with link-time optimisation across languages. |
| `PNP_SEAL_SIMD` | `build-wasm.sh`: `0` builds only the plain module and leaves out the SIMD scratch-cipher variant. |
| `PNP_WASM_LLVM` | Prefix of an LLVM whose clang can target wasm32 (also `LLVM_PREFIX`, `CC_wasm32_unknown_unknown`, `AR_wasm32_unknown_unknown`). |
| `PNP_WASM_NIGHTLY` | Nightly toolchain name for the shared-memory build (default `nightly-2026-11-01`, the dated nightly the release builds with). |
| `PNP_WASM_MAX_PAGES` | Maximum linear-memory pages of the shared-memory module (default 65536). |
| `PNP_WASM_TARGET_DIR`, `PNP_WASM_THREADS_TARGET_DIR` | Cargo target directories of the wasm builds. |
| `CFLAGS_wasm32_unknown_unknown`, `CARGO_TARGET_<TRIPLE>_RUSTFLAGS` | Extra C flags for the wasm builds, and per-target Rust flags (for example `CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS`). The scripts append their flags to what is set. |
| `PNP_WASM_OPT`, `PNP_WASM_OPT_ARMS`, `PNP_WASM_OPT_EXTRA`, `PNP_WASM_OPT_FEATURES`, `PNP_BINARYEN` | Optional binaryen size pass over the host module: switch, levels to compare, extra flags, feature flags, and the binaryen version used when none is installed. |
| `PNP_WASM_KEEP_NAMES` | `build-wasm.sh`: keep the name section (for a CPU profile). |
| `PNP_WASM_DIR` | Directory of the wasm modules the extension asset copier and the browser gates take. |
| `CHROME` | The Chrome or Chromium binary the browser gates in `e2e/browser` start (`run-web.mjs`, `run-ext.mjs`); unset, the platform's usual install is used. |
| `PNP_IOS_SYSROOT` | `scripts/build-rust.sh`: an alternative sysroot for compiling the C objects when no iOS SDK is installed. |
| `PNP_LTO_STATICLIB` | iOS builds: `0` builds the plain static library instead of the fat-LTO one. |
| `PNP_IOS_KEEP_DEBUG`, `PNP_IOS_LLVM_STRIP`, `PNP_BUNDLE_METAL` | iOS builds: keep debug info (release builds carry none), path of `llvm-strip` (`scripts/build-xcframework.sh` defaults to the toolchain's `llvm-tools`), and `0` to skip bundling the Metal library. |
| `IPHONEOS_DEPLOYMENT_TARGET`, `MACOSX_DEPLOYMENT_TARGET`, `SDKROOT`, `DEVELOPER_DIR` | Minimum iOS and macOS versions, the SDK the C objects compile against, and the Xcode developer directory (the scripts search `/Applications` when it is not set). |
| `PNP_ANDROID_API`, `PNP_ANDROID_GPU`, `PNP_ANDROID_TARGETS`, `PNP_NM` | Android builds: API level (default 24), `0` for a CPU-only library, the targets (both ABIs), and the `nm` used to list native exports. `PNP_ANDROID_NDK_REVISION` (section 2.2) names the NDK revision these builds insist on too. |
| `PNP_BENCH` | `1` builds the measurement library (`pnp-ffi`'s `bench` feature, `pnp_bench.h`) instead of the shipped one; the React Native source build reads it as well. |
| `PNP_VULKAN` | `cross-build.sh`: `1` adds a `libpnp-vulkan.so` variant (a measurement build, not the package's). A build-time diagnostic, not a supported setting. |
| `PNP_PACK_WITHOUT_BINARIES` | The pack check: allows a source-only tarball when native outputs are missing. |
| `PNP_TEAM`, `PNP_BUNDLE_PREFIX` | `scripts/test-swift-package.sh --device`: the development team that signs the test host (default: the first Apple Development identity's), and the prefix of its bundle identifiers (default `com.cardananium.prover`). |
| `PNP_ARTEFACT_SOURCE` | `scripts/test-swift-package.sh`: where the Swift tests fetch the artefacts from: a directory, an `http(s)://` base, or `network` for each network's source. Default: the Mac's artefact cache when it exists (on a device, a copy of it in the test host's bundle). |
| `PNP_TEST_STRICT`, `PNP_TEST_OUTPUT_DIR` | For the Swift tests; the script's `--strict` and `--output` pass them as `TEST_RUNNER_*`. With `PNP_TEST_STRICT`, a test that cannot run fails instead of skipping. `PNP_TEST_OUTPUT_DIR` is where the proven ledger 9 transaction is written. |
| `PNP_TEST_NETWORK` | `scripts/test-swift-package.sh`: `0` leaves out the live HTTPS check of the Swift tests (`FetchTests`). |
| `PNP_FIXTURES` | `ci/fetch-fixtures.sh`, the Rust tests and, for the Kotlin API's instrumented tests, Gradle (`pnpTestFixtures`): the directory of the fixture cache the transactions are copied from into the test APK. Default: `$XDG_CACHE_HOME/party-night/fixtures`, else `~/.cache/party-night/fixtures`. |
| `PNP_ALLOW_NO_ARTEFACTS`, `PNP_ALLOW_NO_GPU` | Tests: where the artefacts, or a usable GPU, are missing, a test prints that it is skipped instead of failing. |
| `PNP_FETCH_VIA` | `ci/fetch-artefacts.sh`: `crate` uses the Rust fetcher instead of `curl`. |
| `PNP_CARGO_FLAGS`, `PNP_JOBS` | `website/scripts/rustdoc.sh`: extra cargo flags (`--locked` in CI), and cargo's `-j`. |
| `PNP_EXAMPLE_DIR`, `PNP_EXAMPLE_PROVER` | `packages/scripts/{android,ios}-example.sh`: the example app the smokes build (default `packages/react-native/example`), and where its prover comes from: `prebuilt` (the release's AAR or xcframework, the default) or `source` (the package's source build). |
| `PNP_VULKAN_FORCE_PREBUILT`, `PNP_VULKAN_REFRESH_PREBUILT`, `PNP_VULKAN_ALLOW_STALE_PREBUILT` | `pnp-vulkan` build script: use the checked-in SPIR-V even when a compiler is present, rewrite the checked-in blobs, or build though they do not match the source. |
| `PNP_VULKAN_SPV_OPT` | `perf` or `size` runs `spirv-opt` on the modules (default none). |
| `PNP_VULKAN_FP_VARIANT`, `PNP_VULKAN_LIMB_FORM` | `pnp-vulkan` build script, where it compiles the shaders itself (a `glslc` present and the prebuilt SPIR-V not forced): the variant of the field arithmetic, and the limb form of the kernels. The defaults (the native carry builtins; limb loops unrolled with `mont_mul` kept a call) are what the shipped SPIR-V is built at. |
| `GLSLC`, `SPIRV_OPT`, `VULKAN_SDK` | Locations of `glslc`, `spirv-opt` and the Vulkan SDK. |
| `ANDROID_NDK_HOME`, `ANDROID_NDK_ROOT`, `NDK_HOME`, `ANDROID_NDK`, `ANDROID_HOME`, `ANDROID_SDK_ROOT` | Android NDK and SDK roots (any spelling). |
| `CARGO_TARGET_DIR`, `LLVM_BIN`, `LLVM_NM`, `USE_FRAMEWORKS` | Cargo target directory, LLVM tool directory, fallback `nm`, and the CocoaPods linkage mode of the React Native example. |

Cargo's variables (`OUT_DIR`, `CARGO_MANIFEST_DIR`, `CARGO_PKG_VERSION`,
`CARGO_FEATURE_*`) are read by build scripts and are not settings.

## 3. Everything else is internal

Other `PNP_*` variables exist in the source: test hooks, and parameters of the test
scripts, the harness scripts and the measurement tools. They are internal and unstable.
They are not part of the supported surface. They may change meaning, be renamed or be
removed in any release without notice. The defaults they depart from are the ones that
ship.
