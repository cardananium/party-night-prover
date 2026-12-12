# Swift

Use this guide to prove Midnight transactions in an iOS app written in Swift. Proving is paged,
so memory use stays inside the memory budget you set at any circuit size.

`PartyNightProver` is a Swift package over the C library. A wallet hands it an unproven Midnight
transaction and gets a proven one back. The built-in circuits' keys and the SRS are fetched,
verified and cached on the device. Ledger 9 is the default, and
[ledger 8](#ledger-8-for-local-networks) is available when you name it.
[Getting started](README.md) explains the ideas that every guide uses.

## Requirements

- iOS 16.0 or newer, on a device (`arm64`) or the simulator on an Apple silicon Mac. The package
  has no macOS slice.
- Xcode 16 or newer (Swift tools 6.0). The package compiles in the Swift 6 language mode.
- Room on the device: about 30 MiB for the built-in circuits' artefacts, the
  [key index](../networks.md#the-key-index) installed for each of them (about half a GiB in all
  at the defaults), and the scratch of large proofs.

## Install

The package is the repository itself, [`cardananium/party-night-prover`](https://github.com/cardananium/party-night-prover),
with its versions as tags. Add it to your app, in Xcode (File → Add Package Dependencies…) or in a
`Package.swift`:

```swift
dependencies: [
    // 0.x: a minor release may change the API, so take patch releases only.
    .package(url: "https://github.com/cardananium/party-night-prover", .upToNextMinor(from: "0.1.0")),
],
targets: [
    .target(name: "Wallet", dependencies: [
        .product(name: "PartyNightProver", package: "party-night-prover"),
    ]),
]
```

The C library comes with the package as a binary target. SwiftPM downloads `Pnp.xcframework.zip`
from the GitHub release of the version you resolve (the tag `v<version>`), and checks it against
the SHA-256 recorded in the package's manifest. The library is static: it is linked into the app
and not embedded. The package declares the system frameworks and libraries it needs (Metal,
CoreGraphics, CoreFoundation, Security, libiconv), so you add nothing by hand.

The package's resource bundle carries the Metal libraries, prebuilt for iPhones, and a privacy
manifest (`PrivacyInfo.xcprivacy`). The manifest declares the two kinds of required-reason API
that the library calls: file timestamps (`C617.1`), which the cache, the key index and the
scratch stat, and disk space (`E174.1`), which the prover checks before it writes scratch.

`import PartyNightProver` brings the Swift API and the C library's types and codes (`PnpTxCheck`,
`PnpProgress`, `PNP_ERR_*`), which some calls return.

## Fetch the artefacts

```swift
import PartyNightProver

let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
let artefacts = support.appendingPathComponent("zk-params")
try FileManager.default.createDirectory(at: artefacts, withIntermediateDirectories: true)

// Off the main thread: it blocks for the whole transfer, and calls back on that thread
// with an ArtefactFetch.Progress (the file's path, its bytes, the set's bytes, the step).
try ArtefactFetch.fetch(into: artefacts) { report in
    let fraction = Double(report.setDone) / Double(report.setTotal)
    DispatchQueue.main.async { showProgress(fraction) }
    return true            // false cancels; the part is kept and the next call resumes it
}
```

The fetch takes the network's deployed set from the network's source: the three built-in
circuits' keys and the SRS of their sizes, twelve files and about 30 MB. It verifies each file
against the SHA-256 pinned in the library's manifest before the file gets its name. It then
installs each circuit's key index, so the first transaction does not pay for that.

A file that is already there under its pin is not transferred again, so call the fetch at every
start. `source:` points at your own mirror: an `https://` base laid out like the network's
source, or a directory, such as one your app bundles.

Keep the artefacts in Application Support, which survives the system's purges of Caches. Exclude
the directory from backups if you do not want the files in them.

## Prove a transaction

```swift
let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
let prover = TransactionProver(
    artefactDir: artefacts,                              // what the fetch above filled
    scratchDir: caches.appendingPathComponent("pnp-tx"), // the proofs' sealed scratch files
    memoryBytes: 0,        // the transaction's memory budget; 0 = what the device reports it can spare
    deadlineMs: 120_000,   // 0 = none
    scratchLimitBytes: 0   // the scratch ceiling, the most scratch on the device at once; 0 = none
)

// Off the main thread: the call blocks until every proof is made and checked.
let proven: Data = try prover.proveTransaction(unprovenTx, keys: dAppKeys)
```

`unprovenTx` is the serialised unproven transaction your wallet SDK produces: `tagged_serialize`
of a transaction whose proofs are still preimages. The result is the proven, **unsealed**
transaction. Binding it is the wallet's step, as it is after Midnight's proof server.

The blocking calls (`proveTransaction`, `checkTransaction`, `estimateTransaction` and the
fetch) must run off the main thread. A user-initiated queue is right for a transaction the user
waits on. In async code, use the [async versions](#async-calls) instead.

## The memory budget and the scratch

`memoryBytes` is the *memory budget* of the whole transaction: the memory its proofs may use.
The default, 0, takes what the device reports it can spare. A transaction that does not fit the
budget fails with `PNP_ERR_BUDGET`.

A proof pages what does not fit in the budget to *scratch*: temporary files under `scratchDir`.
The scratch files are sealed (encrypted and authenticated).
[Sealing](../architecture/paged-prover.md#sealing) describes what sealing protects.

`scratchLimitBytes` is the *scratch ceiling*: the most scratch the proofs may put on the device
at once. The default, 0, sets none. A transaction whose proofs would put more scratch on the
device is refused with `PNP_ERR_SCRATCH_LIMIT` before the first proof begins. See
[the scratch ceiling](../configuration.md#15-the-scratch-ceiling-of-a-transaction).

### Where the files live

| What | Where |
| --- | --- |
| The artefacts | `artefactDir`. The guide uses `zk-params` in Application Support. |
| The scratch | `scratchDir`. The guide uses `pnp-tx` in Caches. |
| The key index and the digest record of a key passed as files | Under the scratch directory. |

When `scratchDir` is nil, the prover uses `TransactionProver.defaultScratchDir`, which is
`pnp-tx` under Caches. iOS empties the temporary directory while the app is not running, so the
default is not there.

iOS purges Caches when the device runs low on storage. The scratch is per proof, so nothing is
lost, but every key index is installed again after a purge. A prover with large keys should get a
`scratchDir` that the app keeps, such as a directory in Application Support excluded from backups.
[Native and mobile hosts](../architecture/native-hosts.md#where-the-files-live) lists what each
directory holds and for how long.

## Check and estimate first

```swift
let check = try prover.checkTransaction(unprovenTx, keys: dAppKeys)
// check.proofs, check.k_min, check.k_max, check.external
let estimate = try prover.estimateTransaction(unprovenTx, keys: dAppKeys)
// estimate.fits, estimate.concurrency, estimate.peak_bytes, estimate.wall_ms (with wall_ms_lo, wall_ms_hi)
```

`checkTransaction` walks every preimage through its circuit's witness check, without proving.
`estimateTransaction` also warms the circuits, which installs a key index the first time. It
then returns the prover's plan under your memory budget, so the estimate and the run agree by
construction. `estimate.fits` reports whether the transaction fits.

## Async calls

Each blocking call has an `async` version with the same parameters, `keys` and `keyFiles`
included:

```swift
let proven = try await prover.proveTransaction(unprovenTx, keys: dAppKeys)
let check = try await prover.checkTransaction(unprovenTx, keys: dAppKeys)
let estimate = try await prover.estimateTransaction(unprovenTx, keys: dAppKeys)
```

In an `async` function the name resolves to the async version, so the call needs `await`. The
blocking version stays for synchronous code.

- **Threads.** The call runs the library's blocking entry on a thread of its own, at
  user-initiated quality of service, and suspends the Task meanwhile. It holds no thread of
  Swift Concurrency's cooperative pool for the minutes a proof takes, and the main actor stays
  free.
- **One call at a time.** The library runs one transaction at a time per process, so the async
  calls of every `TransactionProver` in the process wait for their turn in one first-come
  first-served queue. You may start several at once, and none is refused with `PNP_ERR_BUSY`.
  A check and an estimate wait behind a proof in flight too, because an estimate installs key
  indexes and warms contexts under the same memory budget.
- **One style per process.** A blocking call made on another thread while an async call runs
  is refused with `PNP_ERR_BUSY`, or makes the async call fail with it.

### Cancel a Task

Cancelling the Task cancels the call:

```swift
let task = Task { try await prover.proveTransaction(unprovenTx, keys: dAppKeys) }
// The user taps Cancel:
task.cancel()
do {
    let proven = try await task.value
    // The proof finished before the cancel reached a checkpoint.
} catch is CancellationError {
    // The proof was stopped.
}
```

- **The error.** A cancelled Task makes the call throw `CancellationError`, while the call
  waits for its turn, before it starts and while the proof runs. A deadline is still
  `PNP_ERR_DEADLINE`. `TransactionProver.Failure` with `PNP_ERR_CANCELLED` is what the call
  throws when the app stopped it with `cancel()` and the Task was not cancelled, as the
  blocking call does.
- **When it stops.** The cancel reaches a running proof at its next checkpoint, so the call
  returns a little after `task.cancel()`. A proof that finishes before then returns its
  proven transaction.
- **Other calls.** A cancelled call that waits in the queue leaves it at once, and the proof
  in flight goes on. The cancel of a running proof does not reach the call behind it.
- **Check and estimate.** Nothing can stop one that has begun. A cancel stops one that waits
  or has not started.

### Progress as a stream

Pass the continuation of an `AsyncStream` as `progress` to receive snapshots while the proofs
run:

```swift
let (updates, progress) = AsyncStream.makeStream(of: PnpProgress.self)
Task {
    for await snapshot in updates where snapshot.proofs_total > 0 {
        showProgress(Double(snapshot.proofs_done) / Double(snapshot.proofs_total))
    }
}
let proven = try await prover.proveTransaction(unprovenTx, keys: dAppKeys, progress: progress)
```

- **What it yields.** A snapshot of the whole transaction about every 250 ms while a proof
  runs, and one more, with `proofs_done == proofs_total`, when the call succeeds. The fields
  are those of [`progress()`](#cancel-deadline-pause-and-progress): `proofs_done` and
  `proofs_total` count the transaction's proofs, `bytes_done` and `bytes_planned` the running
  proof's, and `state` is `PNP_PROGRESS_PAUSED` while the proof is parked.
- **When it ends.** The call finishes the stream when it ends, however it ends, so `for await`
  ends with it. A call that waits for its turn yields nothing until its proof starts. The GPU
  probe that the first proof of a process may run is not in the stream.
- **Slow consumers.** `AsyncStream.makeStream(of:bufferingPolicy:)` with
  `.bufferingNewest(1)` keeps only the latest snapshot for a consumer that cannot keep up.

## Large contracts

A large contract circuit needs room on the device for its key index and its scratch, and its keys
are too big to hold in memory.
[Storage formats](../storage-formats.md#the-key-index) gives the sizes of a key index.

### Keys as files

A contract's proving key is 113 MB at `k = 17`, 0.9 GB at `k = 20` and about 3.6 GB at `k = 22`.
That is too large to hold as `Data`. Give such a key as files: the `.bzkir`, the `.prover` and
the `.verifier`, where the app saved them.

```swift
let heavy = ProvingKeyFiles(irSource: keys.appendingPathComponent("heavy.bzkir"),
                            proverKey: keys.appendingPathComponent("heavy.prover"),
                            verifierKey: keys.appendingPathComponent("heavy.verifier"))
let proven = try prover.proveTransaction(unprovenTx, keyFiles: [location: heavy])
```

- **Calls.** `checkTransaction` and `estimateTransaction` take `keyFiles` too. A call may pass
  `keys` and `keyFiles` together, for different locations. A location in both is refused with
  `PNP_ERR_FORMAT`.
- **Reading and the key index.** The library streams the `.prover` into its key index and does
  not hold it whole in memory. The `.bzkir` and the `.verifier` are small and are read whole.
  Nothing is written beside the app's files: the index is installed once under the prover's
  scratch directory (`scratchDir`, or `TransactionProver.defaultScratchDir` when it is nil), so
  none lands in `Documents/`, which is backed up and shown in Files, or in the bundle. Later
  calls reopen it without hashing the key while the file keeps its length and modification
  time, so do not change a file while a call that uses it runs. An index whose key file is gone
  or replaced is removed after 7 days without use
  ([Storage formats](../storage-formats.md#the-index-of-a-dapps-key)).

The proof's bytes are the same as with `Data`.

## Cancel, deadline, pause and progress

With the blocking `proveTransaction`, which blocks the thread that calls it, call the same prover
from another thread, such as the main thread or a timer. These calls return at once and address
the job that runs, whichever it is:

```swift
let snapshot = try prover.progress()   // proofs_done / proofs_total, and the running proof's bytes_done / bytes_planned
let events = try prover.events()       // the plan, each proof's end, the phases
try prover.pause()                     // park every proof in flight at its next checkpoint
try prover.resume()
try prover.cancel()                    // the blocked call throws PNP_ERR_CANCELLED
```

- **Deadline.** `deadlineMs` is one deadline for the whole call, and a call that passes it fails
  with `PNP_ERR_DEADLINE`. It covers the GPU probe when the call runs it, the check, a first key
  index install, the proofs, and a second proving when the output buffer was short. Once the
  deadline passes, the runtime stops a proof at its next checkpoint. The probe runs once per
  process and is not interrupted, but its time counts. A call whose probe used up the deadline
  fails before any proof starts.
- **Progress.** `progress()` starts with the walk of the transaction, after the probe.
- **One transaction at a time.** One transaction runs at a time in a process. A second call
  while one runs fails with `PNP_ERR_BUSY`.

### Pause and the background

`pause()` parks every proof in flight at its next checkpoint, and `resume()` releases them.

By default the prover does this for you. A proof in flight is parked when the app enters the
background and released when the app becomes active again. iOS does not allow GPU (Metal) work
to be submitted from the background, and a backgrounded app is soon suspended, so parking the
proof at its next checkpoint is the safer course. To opt out, for an app that proves under a background task and
wants the proof to keep running, pass `pauseInBackground: false`:

```swift
let prover = TransactionProver(artefactDir: artefacts, pauseInBackground: false)
```

- **What it follows.** `UIApplication.didEnterBackgroundNotification` parks the proof, and
  `didBecomeActiveNotification` releases it. `inactive` (a call, the app switcher) is left
  alone. In an app extension, which does not post these, nothing happens.
- **What it parks.** Only a proof of this prover that is in flight when the app enters the
  background. A call that begins while the app is already in the background is not parked. A
  proof that you parked with `pause()` is not released when the app becomes active, even one you
  paused after the package had parked it for the background; call `resume()` yourself.
- **What a pause does not do.** A pause keeps the memory: the proof's RAM tier, its blocks and
  its key index stay resident. The system may therefore still end a suspended app, and when it
  does the proof is lost. `TransactionProver` has no resumable mode, so the next call proves
  from the start. [Resume after the process dies](../architecture/transactions.md#resume-after-the-process-dies)
  describes the resumable proof that other hosts have.
- **The deadline.** `deadlineMs` keeps running while the proof is parked, so a long stay in the
  background can end the call with `PNP_ERR_DEADLINE` when the app returns.
- **Doing it yourself.** With `pauseInBackground: false`, call `pause()` and `resume()` from
  your own lifecycle hooks, such as SwiftUI's `scenePhase`, or `cancel()` when the app will be
  evicted for its size.

[Native and mobile hosts](../architecture/native-hosts.md#background-pause-and-resume) explains
why a pause cannot protect a backgrounded process.

## The GPU

On iOS the GPU is Metal. The prover uses it only when a *probe* on the device keeps it. The
probe runs the same multi-scalar multiplication on the CPU and on Metal, and keeps Metal only
when its answer is correct and it is faster.

The choice is made once per process. The first proof runs the probe, and every later proof, of
any prover, keeps the result. If the GPU fails during a proof, its work goes back to the CPU.
The proof's bytes are the same either way.
[GPU acceleration](../architecture/gpu.md#choosing-between-the-gpu-and-the-cpu) explains the
probe.

To choose yourself, call `Gpu.select` once, early, off the main thread. Provers made with the
default, `gpu: .processDefault`, keep your choice and do not probe:

```swift
try Gpu.select(.cpu)            // or .auto (the probe now, not at the first proof) or .gpu
let status = try Gpu.status()   // status.backend: PNP_BACKEND_CPU or PNP_BACKEND_METAL; status.reason says why
```

A prover can also ask for a mode before each of its proofs, with `gpu: .cpu`, `.auto` or `.gpu`.
That replaces the process's choice. `gpu: .unchanged` leaves the GPU selection alone.

### The Metal libraries

The package carries the Metal libraries prebuilt for iPhones. It points the C library at them
before the first selection, so that a device need not compile the shaders. In the simulator they
do not load, and the shaders are compiled from source the first time Metal is used in a process.

To use libraries you built yourself:

1. Build them with
   `rust/crates/gpu/pnp-metal/tools/build_metallibs.py --sdk iphoneos --output MetalProfiles`.
2. Add the directory to your app's resources.
3. Call `Gpu.setMetalLibraryDirectory(_:)` with its URL before the first proof.

A library built from shader sources other than those of the linked C library is refused by its
fingerprint, and the shaders are compiled instead.

## The circuits of your own dApp

The keys of the three built-in circuits come from the artefact cache. The keys of a contract's
circuits come with each call:

```swift
let dAppKeys: [String: ProvingKeyMaterial] = [
    location: ProvingKeyMaterial(irSource: bzkir, proverKey: proverKey, verifierKey: verifierKey),
]
try ArtefactFetch.fetchSrs(k: 17, into: artefacts)   // the SRS of a circuit of another size than 13, 14 or 15
```

`location` is the circuit's key location, as the transaction names it. A key supplied for a
built-in location is refused with `PNP_ERR_FORMAT`. A location that no key resolves is
`PNP_ERR_ARTEFACTS`. The prover keeps a key's context warm across calls while the key's bytes
stay the same.

A circuit of a size other than 13, 14 or 15 also needs its SRS, which
`ArtefactFetch.fetchSrs(k:into:)` fetches. A key too large to hold as `Data` goes as files; see
[Keys as files](#keys-as-files).

## Ledger 8, for local networks

The package proves ledger 9 transactions unless you name another network. Ledger 8
(`"testnet-02"`) is legacy and kept for local networks. Name it in the fetch and in the prover,
so that the artefacts (generation 9 instead of 10) and the transaction format agree:

```swift
try ArtefactFetch.fetch(network: .testnet02, into: artefacts)
let legacy = TransactionProver(network: .testnet02, artefactDir: artefacts,
                               scratchDir: caches.appendingPathComponent("pnp-tx"))
```

A transaction of one ledger given to a prover of the other is refused with `PNP_ERR_FORMAT`
before any proof starts. `Network(named: "testnet-02")` maps a manifest name to its network, and
`ArtefactFetch.deployedSet(network:)` lists the files a network's transactions need. The calls,
the errors and the layout of the artefact cache are the same for both ledgers, and one cache
directory holds both networks' files side by side.

## Errors

Every call throws `TransactionProver.Failure`, which is the same type as `NativeProver.Failure`
and `ArtefactFetch.Failure`:

- `code` is the C library's `PNP_ERR_*` code;
- `name` is the name of that code;
- `what` is the library's text for a failed transaction or fetch: the location or the file, and
  the reason. It never holds a witness.

When calls fail on several threads at once, `what` may describe another call's failure. `code`
is always the call's own. The [C ABI reference](../api/c-abi.md) documents the
codes.

## Troubleshooting

- **A proof is far slower than expected.** Check the queue it runs on. A background-QoS queue is
  far slower than a user-initiated one. The async calls run at user-initiated quality of
  service.
- **A proof stops advancing when the app leaves the foreground.** That is the pause in the
  background, on by default; see [Pause and the background](#pause-and-the-background).
- **`PNP_ERR_BUSY` from an async call.** A blocking call was running on another thread. The
  async calls queue behind one another but not behind a blocking call.
- **`PNP_ERR_FORMAT` for a ledger 8 transaction.** A prover made without a network proves
  ledger 9, and it refuses a transaction of the other ledger. Name the network in the fetch and
  in the prover; see [Ledger 8, for local networks](#ledger-8-for-local-networks).
- **`PNP_ERR_DEADLINE` before any proof starts.** By default the first proof of a process runs
  the GPU probe, and the probe's time counts against `deadlineMs`. `Gpu.select(.auto)` runs the
  probe earlier; see [The GPU](#the-gpu).
- **`PNP_ERR_ARTEFACTS` from a call with `keyFiles`.** A path is not there. A file that is
  there but cannot be read is `PNP_ERR_IO`, and a URL that is not a file URL is
  `PNP_ERR_FORMAT`.

## Beyond this guide

`NativeProver`, the context of a single circuit, is experimental. `TransactionProver` is the
supported API.

- [Networks and artefacts](../networks.md): the networks, their sources and the artefact cache.
- [Configuration](../configuration.md): every option, on every host.
- [Building from source](../building.md#the-swift-package): build the xcframework and run the
  package's tests in a simulator or on an iPhone.
