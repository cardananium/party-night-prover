# `@cardananium/prover-core`

> **Status: experimental.** Party Night Prover is a 0.x preview and has not had a security
> audit. It is provided as is, without warranty, and the authors accept no liability for its
> use: use it at your own risk. Report a problem as a GitHub issue or through the repository's
> private vulnerability reporting
> ([Security](https://cardananium.github.io/party-night-prover/docs/security/)).

`@cardananium/prover-core` is the WebAssembly loader of Party Night Prover, a
zero-knowledge prover for Midnight transactions that runs on the user's own device. Use
it to build a host of your own: a Node service, a custom worker pool, or an application
with custom storage.

Most applications do not use this package directly. A web page uses
[`@cardananium/prover-web`](../web/README.md), and a Chrome extension uses
[`@cardananium/prover-chrome`](../chrome/README.md). Both are built on this package.

The package contains:

- **The loader.** It instantiates the prover module and drives its `pnpw_*` C ABI.
- **The GPU ring protocol.** The *GPU ring* is the shared-memory request queue between
  the prover's worker and the *GPU agent*. The GPU agent is the second worker, which
  owns the WebGPU device in a browser.
- **The artefact manifests and their verifying fetcher.** An *artefact* is a public file
  a proof needs: a proving key, a verifier key, an IR or an SRS (structured reference
  string).
- **The persistent key manager**, for the keys of contract circuits.
- **The types** over all of it.

The package brings no `fetch` and no `Worker`, and it assumes no bundler. Everything
that depends on the host is an argument.

## Install and import

```sh
npm install @cardananium/prover-core
```

The package ships no WebAssembly module. You serve the modules yourself
([Choose a module variant](#choose-a-module-variant)), and `scripts/build-wasm.sh` in the
repository builds them ([Building from source](../../docs/building.md#webassembly)). A
module has to be built for the loader's ABI version (7), so rebuild the modules together
with this package when you upgrade.

```js
import { load, POOL, manifestFor, txBlobIds, pagedMaxPages, fetchArtefacts } from "@cardananium/prover-core";
import { makeRing, ringBytes } from "@cardananium/prover-core/ring";
import { KeyManager } from "@cardananium/prover-core/keys";
import type { PagedProver, BlobStore, ProofProgress } from "@cardananium/prover-core/paged";
import type { TransactionProver, TxEstimate } from "@cardananium/prover-core/tx";
```

| Entry | What it is |
| --- | --- |
| `.` | The loader, with the typed facade. Its exports are listed below the table. |
| `./loader` | The same file, with the types derived from its JSDoc. |
| `./ring` | The GPU ring protocol (`makeRing`, `ringBytes`). |
| `./paged` | Types of the paged prover's contract: `BlobStore`, progress, events, stats, cancellation. |
| `./tx` | Types of the transaction contract: `proveTransaction`, `checkTransaction`, `estimateTransaction`, `attachTxKeys`, `installDeployedKey`. |
| `./keys` | `KeyManager`, `KeyStorage` and the key-manager types. |
| `./manifest`, `./sha256` | The embedded artefact manifests and a streaming SHA-256. |
| `./unstable` | Tuning functions outside semantic versioning ([The unstable subpath](#the-unstable-subpath)). |

The main entry exports `load`, `compileModule`, `pickModule`, `manifestFor`,
`fetchArtefacts`, `resolveKeys`, `pagedMaxPages`, `autoBudget`, `executionProfile`,
`probeBrowser`, `startThreadPool`, `ProverCancel`, `PnpCancelledError`,
`PnpScratchLimitError` and `POOL`. Its types are `Pnp`, `Manifest`, `LoadOptions`,
`BrowserProbe`, `ExecutionProfile` and `ArtefactRecord`.

## Load the module and prove a transaction

A proof is one synchronous WebAssembly call, and the event loop does not turn while it
runs. The module therefore runs in a worker: a dedicated worker in a browser, a worker
thread in Node. For the same reason the storage that a proof reads and writes must be
synchronous: it cannot return a promise.

```js
const manifest = manifestFor("ledger-9");            // artefact manifest and transaction format
const blobs = txBlobIds(manifest);                   // a blob id per artefact, SRS file and key-index slot

const pnp = await load(wasmBytes, store, ring, {     // wasmBytes: the module; store: a BlobStore; ring: or null
  maxPages: pagedMaxPages({ budgetBytes: 1024 * 1048576, threads: 1 }),
  scratchSealing: "sealed",
});
pnp.setLedgerVersion(9);                             // 9 (the default) or 8, before attaching keys

await pnp.fetchArtefacts({ network: "ledger-9", ids: blobs.ids });          // verified, resumed, not fetched twice
pnp.attachTxKeys({ keys: blobs.keys, srs: blobs.srs, indexes: blobs.indexes });  // optional: totalBytes, scratchLimitBytes (the default of the calls below)
pnp.installDeployedKey({ location: "midnight/zswap/spend" });               // the key index into its slot, or reopened

const proven = pnp.proveTransaction({
  tx: unprovenBytes,                                 // Uint8Array
  keys: { "my/dapp/circuit": { proverKey, verifierKey, irSource } },   // the keys of a contract circuit, by location
  signal, deadlineMs: 120_000,
  totalBytes: 512 * 1048576,                         // this call's memory budget (optional)
  scratchLimitBytes: 4 * 1073741824,                 // this call's scratch ceiling (optional, below)
  onProgress: (p) => console.log(p.proofs, p.phaseName),
});
proven.bytes; proven.digest;                         // the proven, unsealed transaction and its SHA-256
```

In the sample:

- `store` is a `BlobStore`, the synchronous storage you supply
  ([The blob store](#the-blob-store)).
- `ring` is the GPU ring, or `null` to prove on the CPU ([The GPU](#the-gpu)).
- `setLedgerVersion` and `network` select the ledger epoch
  ([The ledger epoch](#the-ledger-epoch)).
- `installDeployedKey` installs the *key index* of a built-in circuit into its slot, or
  reopens it. A key index is the installed, on-disk form of a proving key that the paged
  prover reads. The built-in circuits are Midnight's Zswap and Dust circuits.

The other two transaction calls take the same `tx` and `keys`:

- `checkTransaction({ tx, keys })` walks the transaction without proving: every witness
  goes through its circuit's check.
- `estimateTransaction({ tx, keys, totalBytes, threads, scratchLimitBytes })` returns the
  wall time with a band, the peak memory, the number of proofs admitted at once, and the
  scratch the plan predicts (`scratchBytes`). *Scratch* is the temporary storage that a
  proof pages to.

Production proofs take their randomness from the host's `crypto.getRandomValues`,
through the module's `pnpw_entropy` import. A supplied key for a built-in location is
refused, and the error names the location.

## The memory budget

The *memory budget* is the memory the proofs of a transaction may use. A proof stays
inside it at any circuit size: the *paged prover* pages what does not fit in memory to
the scratch in the `BlobStore`. You set the budget in two places:

- **The module's maximum memory.** `pagedMaxPages({ budgetBytes, threads })` computes
  the maximum of the module's linear memory from a memory budget, and
  `load({ maxPages })` rewrites it into the module.
- **The budget of a transaction.** Pass `totalBytes` to `attachTxKeys` for every call,
  or to `proveTransaction` or `estimateTransaction` for one call. Without it the loader
  uses `autoBudget({ maxPages, threads, profile })`, which derives the total a paged
  proof may hold from the module's maximum memory, the execution profile and the
  device-memory hint.

`probeBrowser(context)` and `executionProfile(browser, options)` size the GPU ring and
the thread pool for a browser.

Linear memory only grows, so a peak is permanent for the life of an instance. The
allocator reuses freed blocks inside the module's maximum memory.

### The scratch ceiling

The *scratch ceiling*, `scratchLimitBytes`, is the most scratch the proofs of a transaction
may hold in the scratch slot of the `BlobStore` at once. Set it for every call with
`attachTxKeys({ scratchLimitBytes })`, or for one call with `proveTransaction` or
`estimateTransaction`; the call's value wins, and 0, `null` or no value means no ceiling.
`estimateTransaction` echoes the ceiling its plan was made under in `scratchLimitBytes`.

A transaction that fits at no number of proofs in flight is refused before any proof
begins, and a proof that outgrows its share fails. Both throw `PnpScratchLimitError`, whose
`code` is -30 and whose `detail` carries the module's text. It is an ordinary failure, not a
cancel: the scratch is released and the instance stays usable. A module built without the
export for the ceiling refuses a non-zero value, and the error names the missing export.
[Configuration](../../docs/configuration.md#15-the-scratch-ceiling-of-a-transaction) has
the rules for every host.

## Reference

### The ledger epoch

A *ledger epoch* is a major version of Midnight's ledger and its transaction format.
Ledger 9, the default, is the ledger of every public Midnight network. Ledger 8 is
legacy, for local networks. Two settings select the epoch:

- `setLedgerVersion(9 | 8)` selects the epoch the transaction calls run for. The
  module's entry points take it as their first argument. An instance starts on 9. A
  module without the transaction prover has only 8.
- `network` selects the artefact manifest. `"ledger-9"` is the default of `manifestFor`,
  `fetchArtefacts` and `resolveKeys`, and selects the ledger 9 manifest, with the
  generation 10 built-in keys. `"testnet-02"` selects the ledger 8 manifest.

For ledger 8, set both: `setLedgerVersion(8)` and `network: "testnet-02"`.

### The blob store

A circuit of size `k` has `2^k` rows. Everything of size `2^k` lives in a `BlobStore`:
the key index, the SRS and the scratch. The SRS is read where it lies in the published
file. All methods are synchronous and take a view over the module's linear memory:

```
readInto(id, off, view) -> bytes read       writeFrom(id, off, view) -> bytes written
flush(id)                size(id)           truncate(id, len)             close?()
```

In a browser the store is an OPFS `FileSystemSyncAccessHandle` pool in a dedicated
worker, and `@cardananium/prover-web` supplies it. For Node, the repository's
`packages/core/test/support/blob-store.mjs` is a file-backed example. `POOL` holds the
fixed ids (`journal`, `key`, `keyIndex`, `srs`, `scratch`, `checkpoint`), and
`txBlobIds` assigns the rest from `TX_POOL_BASE`.

### Choose a module variant

You serve `pnp_wasm.wasm` and `pnp_wasm_threads.wasm`, each with a `_simd` variant.

- `pickModule(dirOrResolve, { threads })` asks with one `HEAD` request for the best
  variant the WebAssembly engine validates (SIMD, threads), and falls back to the plain
  one.
- `compileModule` compiles the module once per page, streamed where the build allows. A
  worker that is replaced after a cancel then instantiates instead of compiling.

Threads need `SharedArrayBuffer`. A page has it only when it is cross-origin isolated:
`Cross-Origin-Opener-Policy: same-origin` and
`Cross-Origin-Embedder-Policy: require-corp`. Without isolation the pool is one thread,
and the proof still runs.

### Threads, cancel, progress

- **Threads.** `startThreadPool(pnp, n)` starts the rayon pool on Web Workers. The
  page's side is `ThreadWorkerSupervisor`, which spawns the workers the module asks for.
- **Cancel.** `announceCancelCell(pnp)` publishes the cancel cell. The page's
  `ProverCancel` stores into it, and the proof, which is blocked inside the WebAssembly
  call, sees it at its next checkpoint. With no shared memory the only way to stop a
  proof is `worker.terminate()`. A stopped proof rejects with `PnpCancelledError`, whose
  `reason` is `cancelled`, `deadline` or `terminated`. The instance cannot be used after
  that: start a fresh one over the same store.
- **Progress.** `onProgress(snapshot)` receives the phase (one of 14 marks), the bytes
  done and planned, the blocks done, and the time elapsed and paused. `onEvent(event)`
  receives named events: `route`, `tier_spilled`, `gpu_refused`, `gpu_fallback`,
  `phase`, `paused`, `resumed`, and `tx_proof` when a proof of the transaction is done.

### Scratch sealing

By default every scratch the module opens is sealed, under a fresh key from
`crypto.getRandomValues` that is held only in the module's memory. The option is for a host
that wants to supply the key, or wants no cipher:

```js
load(bytes, store, ring, { scratchSealing: "plain" });   // this instance
pnp.scratchSealing({ key });                             // every scratch from now on; key: Uint8Array(32)
pnp.scratchSealing("sealed");                            // back to the default
```

`"plain"` writes the witness-derived rows as they are, for storage the host already trusts;
the module never falls back to it. See [Security](../../docs/security.md).

### The GPU

With a `ring` (a `SharedArrayBuffer` that the GPU agent serves), part of a proof can run
on the GPU:

- `gpuInstall` sends the multi-scalar multiplications above a size to the GPU.
- `gpuInstallNtt` and `gpuInstallWindows` extend that to the paged prover's transforms
  and numerator windows.
- `gpuStats()` reports what the GPU did, and `gpuDisable()` gives the GPU up for the
  instance.

A `null` ring is a supported configuration: every operation runs on the CPU. The proof's
bytes are the same with or without the GPU.

### Artefacts

`fetchArtefacts({ network, source, ids, paths, signal, onProgress, ledger })` downloads
the network's files into the store. It resumes an interrupted transfer with `Range`,
hashes the whole file while it streams, and keeps the file only when it matches the
SHA-256 pinned in the manifest. A mismatch is refused with an error that names the file,
and the file is not fetched again automatically.

- `source` is the base URL of a mirror. The default is the network's bucket.
- `ledger` remembers verified blobs, so that a blob present at full length is not hashed
  again on the next start.
- `paths` selects files. A contract circuit at a `k` that the built-in circuits do not
  use needs its SRS fetched first: pass `paths: ["bls_midnight_2p11"]`.

`resolveKeys` resolves a transaction's locations to the fetched built-in artefacts and
the supplied key material. `manifestFor`, `manifestKey`, `manifestSrs`, `manifestEntry`
and `deployedSet` read the manifests the package embeds.

## Managing proving keys

`@cardananium/prover-core/keys` is the persistent key manager for the public proving
material of a dApp: the proving key, the verifier key and the IR of each contract
circuit. The web, Chrome and React Native packages expose it as `prover.keys`
(`client.keys` in Chrome):

```ts
await prover.keys.register({
  id: "counter:v2", location: "my/counter", version: "2",
  material: { proverKey, verifierKey, irSource },
  pinned: true,
  // Optional SHA-256 pins from trusted application configuration:
  // sha256: { proverKey: "...", verifierKey: "...", irSource: "..." },
});
const installed = await prover.keys.list();
const metadata = await prover.keys.get("counter:v2");
const estimate = await prover.estimateTransaction(tx, { keyIds: ["counter:v2"] });
const result = await prover.proveTransaction(tx, { keyIds: ["counter:v2"] });
await prover.keys.setQuota(256 * 1024 * 1024);
await prover.keys.pin("counter:v2", false);
await prover.keys.prune({ maxBytes: 128 * 1024 * 1024 });
await prover.keys.remove("counter:v2");
const usage = await prover.keys.stats();
```

**Selecting keys.** Prove, check and estimate accept `keyIds`. Select one registered
version per circuit location. Selecting two versions of a location is an error, and so
is supplying that location through `keys` as well.

**Registration.** An ID is immutable. Registering it again with identical material is a
no-op. Different bytes, another location or another version need a new ID or an explicit
removal. Registration checks the integrity of the bytes and the optional SHA-256 pins.
The prover checks that the material describes the intended circuit when it uses the key.

**Metadata.** A key's metadata is `id`, `location`, `version`, `kind`, `bytes`, a SHA-256
per part, `createdAt`, `lastUsedAt` and `pinned`.

**Built-in keys.** `list()` also reports the complete built-in key sets found in the
store. They are named `builtin:<location>` and pinned by default. To evict one, unpin it
first or use `remove(id, { force: true })`. The next create or fetch restores a removed
built-in. Registered material cannot replace the `midnight/` namespace or a `builtin:`
ID.

**Quota and eviction.** The quota counts the bytes of the proving key, the verifier key
and the IR. Shared SRS files, generated key indexes, filesystem overhead and proof
scratch are outside it. Registration and `setQuota` evict unpinned keys in
least-recently-used order. A registration that the quota cannot hold next to the pinned
keys fails before it evicts anything. `setQuota(null)` removes the limit. `clear()`
removes the unpinned keys, and `clear({ includePinned: true })` removes all. Removal
deletes the stored bytes.

**What persists.** Material and metadata survive closing and reopening a prover.
Witnesses and transactions are not persisted here. A host serialises a change to the
cache with any proof that uses the cache.

**A host of your own.** Construct `KeyManager` over a `KeyStorage`. The storage provides
atomic `read`, `write`, `remove` and `list`, a stable `scope`, and a `withLock` when
workers or processes share the namespace. The web package keeps these files in a
separate OPFS directory under Web Locks. React Native uses its app directory, atomic
rename and a file lock.

### Large keys as files

`register` also takes a key as files: `material: { proverKey, verifierKey, irSource }`
with each part a path (`ProvingKeyFiles`). This works where the host's storage can
import files (`KeyStorage.importFiles`).

- The host streams the files into the stored file itself. It returns the name of that
  file, its digest, and the digest and length of each part.
- The digest is the one that the same key gets when it is registered as bytes, with the
  parts framed as `write` stores them. The two forms therefore make one record.
- React Native imports natively, so a key of any size is registered without crossing
  into JavaScript.
- A host without `importFiles` refuses a key given as files with a `TypeError`.

`isKeyFiles(material)` tells the two forms apart.

In a browser or an extension a large key takes another route. See
[Large contracts](../../docs/getting-started/browser.md#large-contracts) in the Browser
guide and [Large keys](../../docs/getting-started/chrome-extension.md#large-keys) in the Chrome
extension guide.

## The unstable subpath

`@cardananium/prover-core/unstable` is outside semantic versioning and may change in any
release. It is for a host that measures, not for one that only proves. It holds probes
of the GPU, the transform floors chosen from their results, and switches. The switches
set how the GPU, the paged prover and the key index are used, and whether a
transaction's proofs run on the paged or the resident prover.

Each function takes the `Pnp` instance first. It changes how a proof is computed and not
what it computes. On a module that lacks the export behind it, a function returns
`false` or `null`, or does nothing.

`@cardananium/prover-web` and `@cardananium/prover-chrome` expose the same tuning as an
`unstable` option and an `unstable` subpath. The supported API is the main entry.

## For maintainers

### The stand modules

The modules a wallet loads carry the transaction prover and nothing for measurement. The
`stand` builds (`scripts/build-wasm.sh stand` and `stand-threads`) add three things: the
conformance circuits, the handle-based paged prover over them, and the entry points that
fix a proof's randomness. The repository's gates and tests load the stand builds, and
they are not packaged.

A call that needs a stand build (`prove`, `provePaged`) throws on a product module, and
the error names the missing export. Fixed randomness is for stand builds only: such a
proof has predictable blinding and must never process real private inputs.

The loader's tests are in `packages/core/test`, and the gates that need a `stand` module or
the built-in circuits' artefacts are in `e2e/node`.
[Building from source](../../docs/building.md#the-npm-packages) covers the build, the
modules and the tests.

## License

Apache-2.0. See the repository's [LICENSE](../../LICENSE) and
[NOTICE](../../NOTICE).
