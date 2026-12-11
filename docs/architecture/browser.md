# In the browser

In a web page or an extension the prover is one WebAssembly module in a dedicated worker,
with its files in OPFS, a thread pool on shared memory and, where the page has it, WebGPU
in a second worker. Read this page when you host the prover in a page or an extension and want
to know what it starts, what it stores and why, and how it fits the memory a browser will
give it.

- [The module, the loader and the workers](#the-module-the-loader-and-the-workers)
- [The GPU agent and the GPU ring](#the-gpu-agent-and-the-gpu-ring)
- [Growing the GPU ring: the canary and the ladder](#growing-the-gpu-ring-the-canary-and-the-ladder)
- [The Chrome extension](#the-chrome-extension)

## The module, the loader and the workers

The browser host is one `wasm32-unknown-unknown` module, built without `wasm-bindgen`,
that does what the native host does. Its import namespace is `pnpw_host`: the OPFS
synchronous access-handle calls, the GPU ring calls, the host's CSPRNG, and the cancel,
progress and event imports. The module exports a versioned ABI. A host that instantiates
the module directly must supply every import, and a change that adds an import the
module calls unconditionally is a breaking version bump.

```mermaid
flowchart LR
  %% site: browser-runtime
  page["Page or offscreen document"] -->|messages| worker["Prover worker: module, loader, OPFS handles"]
  worker -. rayon threads .-> pool["Thread workers on shared memory"]
  worker <-->|"SharedArrayBuffer ring"| agent["GPU agent worker: WebGPU device"]
  worker -->|"sync access handles"| opfs[("OPFS: scratch, key indexes, SRS, journal")]
```

- **The loader** (`pnp-loader.mjs` in `prover-core`) instantiates the module, implements
  the imports, drives the `pnpw_*` exports, runs the thread pool, owns the cancel cell,
  and carries the artefact fetcher and manifests. It has no `fetch` and no `Worker` of
  its own: every host-specific capability is an argument.
- **The page prover** (`prover-web`) wraps the loader as `Prover.create` and
  `proveTransaction`. A dedicated worker opens the OPFS pool: the journal, the scratch,
  one blob per artefact and one key-index slot per proving location. It has to be a
  dedicated worker, because `createSyncAccessHandle` exists only there. The worker loads
  the module with a fixed maximum memory, fetches and verifies artefacts, and runs one
  job at a time.
- **Module variants.** There is a plain build and a threads build, each with and without
  a SIMD cipher. The loader picks the best one that the WebAssembly engine validates and
  the server serves, so nothing needs configuring. Threads need cross-origin isolation
  (`Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Embedder-Policy:
  require-corp`). Without it the pool is one thread, and the proof still runs.
- **Memory.** Linear memory only grows, so a peak is permanent for the life of the
  instance. The loader sets the module's maximum memory up front (`maxPages`, derived
  from the budget and the thread count), and the allocator reuses freed blocks inside
  it.
- **Transactions** run `pnp_tx::Prover` over an OPFS host. The scratch, journal and
  key-index blobs are the pool's slots, and the lock is the sync handle's exclusivity.
  There is one slot: proofs run one after another, with threads inside each, and the
  calling thread computes during the poll.

**Two builds of the module.** The one the packages ship carries the transaction prover
and what a wallet needs around it. The `stand` build adds what only the conformance
gates, the measurements and the tests use:

- the golden, synthetic and production-shaped circuits;
- the handle-based paged prover over them (stores, budgets, resumable sessions and the
  public class-forms store, which prove only those circuits);
- the seeded transaction entry point and the A/B switches.

The `stand` build has other file names (`pnp_wasm_stand.wasm`, ...) and is never
packaged. Transactions in the shipped module run on the same paged prover.

## The GPU agent and the GPU ring

WebGPU's read-back resolves on the event loop of the worker that owns the WebGPU device,
so a prover that blocks on `Atomics.wait` would deadlock itself. That device therefore
lives in a second worker, the *GPU agent*: a second wasm module (`pnp-gpu-agent`, built
with `wasm-bindgen` over `pnp-webgpu`).

The prover talks to the agent through the **GPU ring**, a `SharedArrayBuffer` that holds
a state word, a sequence number, a capability word, a lock the prover's threads take
with compare-exchange, and a payload. Its operations are: MSM, register or release a
base table, trim, a transform, several transforms in one request, and numerator window
pieces with two pieces in flight. The protocol's specification is `pnp_webgpu::bridge`,
and its JavaScript transcription is `pnp-ring.mjs` in `prover-core`. Neither side can
drift, because the word indices are the contract.

The agent is best-effort. With no adapter, no cross-origin isolation or no ready signal,
every operation stays on the CPU. Whether the GPU is kept at all is decided by
[a probe when the prover is created](gpu.md#the-probe-in-the-browser).

## Growing the GPU ring: the canary and the ladder

The ring made at create is sized for the built-in circuits. It cannot carry the MSM
blocks of a larger circuit, so without a larger ring that work stays on the CPU. A larger
ring costs memory the browser may not have, and a tab that runs out of memory is killed.
So the page grows the ring only as far as the device holds it, and tests first.

```mermaid
flowchart TD
  %% site: ring-growth
  call(["A call brings a circuit whose block the ring cannot hold"]) --> full["Plan the full block at the memory budget given at create"]
  full --> canary{"Canary: does a throwaway worker hold the plan's extra memory for one second?"}
  canary -->|"held"| grow["Grow the ring; restart the GPU agent and the worker on it"]
  canary -->|"refused"| size{"Circuit size"}
  size -->|"k ≤ 19"| halve["The same block at the largest smaller memory budget that holds, each tested by a canary"]
  size -->|"k ≥ 20"| half["Half the block: 2^19 rows at 319 MiB"]
  halve -->|"one holds"| grow
  half -->|"held"| grow
  halve -->|"none holds"| keep(["Keep the ring made at create; larger blocks run on the CPU"])
  half -->|"refused"| keep
  grow --> done(["The plan holds for the session"])
```

- **The full plan.** A transaction (or `prepareKeys`) may bring a circuit whose paged
  block the ring cannot hold. The page first plans exactly the block that circuit needs
  at the memory budget given at create: 2^20 rows at `k = 20` and 1 GiB, for example,
  which takes 160 MiB of ring, 160 MiB for the agent's copy and a 256 MiB GPU memory
  budget, all outside the module's linear memory.
- **The canary.** Before growing to a plan not yet tried in the session, the page starts
  a *canary*: a throwaway worker in the same renderer. For one second it holds, in bytes
  that do not compress, the memory the plan needs beyond what the page already holds.
  Then it is terminated. A pass holds for the session.
- **The ladder.** Where the full plan is refused, the page steps down. For `k ≤ 19` it
  keeps the circuit's block and looks for the largest smaller memory budget the device
  holds. The candidates halve from the full plan's budget down to the least whose block
  still holds the circuit's; for `k = 17` at 1 GiB they are 512, 256, 128, 64 and
  40 MiB. The search bisects them with canaries and tries at most three below the
  refused plan. A larger budget means less scratch on disk. For `k ≥ 20` it goes straight
  to half the block at the largest budget whose block that is: 2^19 rows at 319 MiB for
  `k = 20`.
- **The ring made at create.** If nothing larger holds, the prover keeps the ring it was
  created with, and the blocks that ring cannot hold run on the CPU. `gpuRing: "fixed"`
  asks for this from the start.
- **Reuse.** A call whose blocks fit the ring in force runs on it as it is; a larger
  circuit grows its own plan.
- **Loss in the middle of a proof.** The agent or the GPU can be lost while a proof
  runs. The requests waiting on the ring are then answered at once, and the rest of the
  proof runs on the CPU. The prover goes back to the ring made at create. The proof's
  bytes are the same.

### Remembered limits

What the device refused is remembered, so the next call does not test it again.

- A refusal is a limit for the session. It becomes a limit for the origin when the same
  plan is refused again within the period below, when the device reports that it is out
  of memory, or when a tab is killed while growing or proving on a grown ring. The page
  learns of a kill from a marker that it writes before growing and before each such
  proof and clears when the call ends.
- A limit for the origin, and the memory budget found for a circuit, hold for 7 days
  from when they were found, or until the browser's major version or the device's memory
  changes, or until `prover.resetRingLimits()`.
- They are kept in the origin's `localStorage` where the context has a window, and in
  IndexedDB otherwise.

`prover.caps.gpu` reports the plan in force (`ringPlan`), what the canary held and its
verdict (`ringCanary`), a limit with its reason and expiry (`ringLimit`), and why a ring
was not grown or went back (`ringReason`). The full rules are under `gpuRing` in
[Configuration](../configuration.md#gpuring-growing-the-gpu-ring), and the
stored records are in
[Storage formats](../storage-formats.md#the-gpu-rings-marks-and-limits).

## The Chrome extension

`prover-chrome` hosts the page prover where an extension can use it. A service worker
cannot host the proof: it has no `Worker` constructor, and it is terminated after about
a minute of unbroken synchronous work. An **offscreen document** is a real page that can
spawn workers, so the extension keeps one, and it hosts the `prover-web` worker and its
OPFS pool.

A client that any extension context can call (`PnpClient`) sends requests over
`chrome.runtime` messaging and receives the progress relayed back. A relay lets a
content script use it. The manifest fragment sets the content-security policy for
WebAssembly and the cross-origin isolation policies that extension pages need for
threads and the GPU ring. A copy tool lays the wasm modules, the loader and the worker
into the extension bundle, since MV3 forbids reaching outside it.
