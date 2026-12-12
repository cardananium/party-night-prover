# Kotlin (Android)

Use this guide to prove Midnight transactions in an Android app written in Kotlin. Proving is
paged, so memory use stays inside the memory budget you set at any circuit size.

`prover-android` is an Android library (an AAR) with a Kotlin API over the C library. A wallet
hands it an unproven Midnight transaction and gets a proven one back. The built-in circuits' keys
and the SRS are fetched, verified and cached on the device. The calls are suspending functions,
and cancelling a coroutine cancels the proof. Ledger 9 is the default, and
[ledger 8](#ledger-8-for-local-networks) is available when you name it.
[Getting started](README.md) explains the ideas that every guide uses.

## Requirements

- Android 7.0 (API level 24) or newer, on a phone (`arm64-v8a`) or an emulator (`arm64-v8a` or
  `x86_64`). The library has no 32-bit ABIs: the prover's field arithmetic is 64-bit.
- Kotlin 2.0 or newer and `kotlinx-coroutines`. The AAR is built against Kotlin 2.2 with language
  version 2.0, and an app's `compileSdk` must be 34 or newer, which `androidx.lifecycle:lifecycle-process`
  asks for.
- Room on the device: about 30 MiB for the built-in circuits' artefacts, the
  [key index](../networks.md#the-key-index) installed for each of them (about half a GiB in all
  at the defaults), and the scratch of large proofs.

## Install

The AAR is on the [latest release](https://github.com/cardananium/party-night-prover/releases/latest) ([all releases](https://github.com/cardananium/party-night-prover/releases)).
The GitHub release of a version (the tag `v<version>`) has `prover-android-<version>.aar` and
`prover-android-<version>.pom`. Take the AAR as a file and add the dependencies it needs, which
the POM names:

<!-- snippet: unchecked: the app's Gradle file, not a call of the API -->
```kotlin
dependencies {
    implementation(files("libs/prover-android-0.1.2.aar"))
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    implementation("androidx.lifecycle:lifecycle-process:2.8.7")
}
```

Or put the AAR and the POM into a directory laid out as a Maven repository, and Gradle takes the
dependencies from the POM:

<!-- snippet: unchecked: the app's Gradle file, not a call of the API -->
```kotlin
repositories {
    // libs/repo/com/cardananium/prover/prover-android/0.1.2/prover-android-0.1.2.aar and .pom
    maven { url = uri("libs/repo") }
}
dependencies {
    implementation("com.cardananium.prover:prover-android:0.1.2")
}
```

The AAR is not shaded: the Kotlin standard library, coroutines and `lifecycle-process` stay
dependencies, so your app and the library share one copy of each.

The AAR carries:

- the Kotlin API, in the package `com.cardananium.prover`;
- `libpnp.so`, the C library, and `libpnp_jni.so`, a small C layer that joins the two, for
  `arm64-v8a` and `x86_64`. Both are stripped, and aligned to 16 KiB pages, as Android 15 asks;
- the C header and a [prefab](https://google.github.io/prefab/) package, for an app that also
  calls the C library from its own native code
  ([the AAR's README](../../bindings/android/README.md#use-from-cmake));
- the `INTERNET` permission, which the artefact fetch needs;
- the rules an app that shrinks with R8 needs, which keep the JNI layer. You add none.

`libpnp.so` includes the Vulkan backend (experimental; see [The GPU](#the-gpu)). If your app
limits `abiFilters`, keep the ABI of the devices you run on.

## Fetch the artefacts

<!-- snippet: unchecked: compiled in bindings/android/prover-android/src/test/kotlin/com/cardananium/prover/GuideExamples.kt#imports -->
```kotlin
import android.content.Context
import com.cardananium.prover.ArtefactFetch
import com.cardananium.prover.TransactionProver
```

<!-- snippet: unchecked: compiled in bindings/android/prover-android/src/test/kotlin/com/cardananium/prover/GuideExamples.kt#fetch -->
```kotlin
val artefacts = TransactionProver.defaultArtefactDir(context)   // zk-params, in the app's no-backup files directory

// A suspend function: it waits for the transfer on a thread of its own. The callback runs
// in the caller's coroutine context (the main thread, when that is where this is called from).
ArtefactFetch.fetch(into = artefacts) { report ->
    showProgress(report.fraction)   // report.path, report.setDone, report.setTotal, report.file, report.files
}
```

The fetch takes the network's deployed set from the network's source: the three built-in
circuits' keys and the SRS of their sizes, twelve files and about 30 MB. It verifies each file
against the SHA-256 pinned in the library's manifest before the file gets its name. It then
installs each circuit's key index, so the first transaction does not pay for that.

- **The call.** `fetch` suspends until the transfer is done and runs on a thread of its own. The
  progress callback runs in the coroutine context of the caller, so it may touch the UI when the
  caller is on the main thread; a callback that cannot keep up sees the latest report, not every
  one. Cancelling the coroutine stops the fetch at the next chunk (every 1 MiB), keeps the part
  and leaves the next call to resume it.
- **A file that is already there** under its pin is not transferred again, so call the fetch at
  every start. `source` points at your own mirror: an `https://` base laid out like the network's
  source, or a directory, such as one your app unpacked.
- **HTTPS** needs no setup. The fetch checks a server against the system's CA certificates, less
  the ones the user switched off. CAs that the user added, and an app's network security
  configuration, are not applied. Every file is checked against its pinned SHA-256 either way.
- **Errors.** A file that does not match its pin is `ProverException.Artefacts` and names the
  file. A connection that fails is `ProverException.Io`.

Keep the artefacts where the system does not purge them. The default directory is `zk-params` in
`noBackupFilesDir`: `cacheDir` is emptied when the device runs low on storage, and Auto Backup
copies `filesDir` but not `noBackupFilesDir`.

## Prove a transaction

<!-- snippet: unchecked: compiled in bindings/android/prover-android/src/test/kotlin/com/cardananium/prover/GuideExamples.kt#prove -->
```kotlin
val prover = TransactionProver(
    context,
    artefactDir = artefacts,                          // what the fetch above filled
    scratchDir = File(context.cacheDir, "pnp-tx"),    // the proofs' sealed scratch files
    memoryBytes = 0,        // the transaction's memory budget; 0 = what the device reports it can spare
    deadlineMs = 120_000,   // 0 = none
    scratchLimitBytes = 0,  // the scratch ceiling, the most scratch on the device at once; 0 = none
)

// Call it from any coroutine, the main thread's included: the call suspends, and the work
// runs on a thread of the prover's own.
val proven: ByteArray = prover.proveTransaction(unprovenTx, keys = dAppKeys)
```

`unprovenTx` is the serialised unproven transaction your wallet SDK produces: `tagged_serialize`
of a transaction whose proofs are still preimages. The result is the proven, **unsealed**
transaction. Binding it is the wallet's step, as it is after Midnight's proof server.

The transaction is secret input: it holds the witness. The call copies it into native memory for
its duration and wipes that copy afterwards. The array you pass is yours, and the library does
not change it.

## The memory budget and the scratch

`memoryBytes` is the *memory budget* of the whole transaction: the memory its proofs may use. The
default, 0, takes what the device reports it can spare, less a reserve. A transaction that does
not fit the budget fails with `ProverException.Budget`.

A proof pages what does not fit in the budget to *scratch*: temporary files under `scratchDir`.
The scratch files are sealed (encrypted and authenticated).
[Sealing](../architecture/paged-prover.md#sealing) describes what sealing protects.

`scratchLimitBytes` is the *scratch ceiling*: the most scratch the proofs may put on the device at
once. The default, 0, sets none. A transaction whose proofs would put more scratch on the device
is refused with `ProverException.ScratchLimit` before the first proof begins. See
[the scratch ceiling](../configuration.md#15-the-scratch-ceiling-of-a-transaction).

### Where the files live

| What | Where |
| --- | --- |
| The artefacts and the key indexes of the built-in circuits | `artefactDir`. The default is `zk-params` in `noBackupFilesDir`. |
| The scratch | `scratchDir`. The default is `pnp-tx` in `cacheDir`. |
| The key index and the digest record of a key passed as files | Under the scratch directory. |
| The Vulkan pipeline cache | `vulkan-pipelines.cache` in `artefactDir` (see [The GPU](#the-gpu)). |

<!-- snippet: unchecked: compiled in bindings/android/prover-android/src/test/kotlin/com/cardananium/prover/GuideExamples.kt#directories -->
```kotlin
val artefacts = TransactionProver.defaultArtefactDir(context)  // noBackupFilesDir/zk-params
val scratch = TransactionProver.defaultScratchDir(context)     // cacheDir/pnp-tx
```

Android empties `cacheDir` when the device runs low on storage, and the user can clear it. The
scratch is per proof, so nothing is lost, but every key index under it is installed again. A
prover with large keys should get a `scratchDir` that the app keeps, such as a directory in
`noBackupFilesDir`:

<!-- snippet: unchecked: compiled in bindings/android/prover-android/src/test/kotlin/com/cardananium/prover/GuideExamples.kt#scratch-kept -->
```kotlin
val prover = TransactionProver(
    context,
    scratchDir = File(context.noBackupFilesDir, "pnp-scratch"),   // kept by the app: the system does not empty it
)
```

[Native and mobile hosts](../architecture/native-hosts.md#where-the-files-live) lists what each
directory holds and for how long.

## Check and estimate first

<!-- snippet: unchecked: compiled in bindings/android/prover-android/src/test/kotlin/com/cardananium/prover/GuideExamples.kt#check-estimate -->
```kotlin
val check = prover.checkTransaction(unprovenTx, keys = dAppKeys)
// check.proofs, check.kMin, check.kMax, check.external
val estimate = prover.estimateTransaction(unprovenTx, keys = dAppKeys)
// estimate.fits, estimate.concurrency, estimate.peakBytes, estimate.wallMs (with wallMsLo, wallMsHi)
```

`checkTransaction` walks every preimage through its circuit's witness check, without proving.
`estimateTransaction` also warms the circuits, which installs a key index the first time. It then
returns the prover's plan under your memory budget, so the estimate and the run agree by
construction. `estimate.fits` reports whether the transaction fits.

## Calls, threads and cancelling

`proveTransaction`, `checkTransaction` and `estimateTransaction` are suspending functions.

- **Threads.** Each call runs the library's blocking entry on a thread of its own
  (`party-night-prover`, with an 8 MiB stack) and suspends the coroutine meanwhile. It holds no
  thread of `Dispatchers.Default` or `Dispatchers.IO` for the minutes a proof takes, and the main
  thread stays free, so you may call from `viewModelScope` or `lifecycleScope` directly.
- **One call at a time.** The library runs one transaction at a time per process and addresses it
  only as "the active job". The calls of every `TransactionProver` in the process therefore wait
  for their turn in one first-come first-served queue. You may start several at once, and none is
  refused with `ProverException.Busy`. A check and an estimate wait behind a proof in flight too,
  because an estimate installs key indexes and warms contexts under the same memory budget.
- **Native code beside it.** A call into `libpnp.so` from your own native code while one of these
  runs is refused with `Busy`, or makes the Kotlin call fail with it. Go through the Kotlin API,
  or keep to one at a time.

### Cancel a coroutine

Cancelling the coroutine cancels the call:

<!-- snippet: unchecked: compiled in bindings/android/prover-android/src/test/kotlin/com/cardananium/prover/GuideExamples.kt#cancel -->
```kotlin
val job = scope.launch {
    try {
        val proven = prover.proveTransaction(unprovenTx, keys = dAppKeys)
        // The proof finished and was not cancelled.
    } catch (e: CancellationException) {
        // The proof was stopped (or the call was cancelled before it began). Rethrow it,
        // as any coroutine does.
        throw e
    }
}
// The user taps Cancel:
job.cancel()
```

- **The error.** A cancelled coroutine makes the call throw `CancellationException`, while the
  call waits for its turn, before it starts and while the proof runs. A deadline is still
  `ProverException.Deadline`. `ProverException.Cancelled` is what the call throws when the app
  stopped it with `prover.cancel()` and the coroutine was not cancelled.
- **When it stops.** The cancel reaches a running proof at its next checkpoint, so the call
  returns a little after `job.cancel()`, once the proof has stopped. A proof that finishes before
  then is dropped with the cancellation: a cancelled coroutine has no result.
- **Other calls.** A cancelled call that waits in the queue leaves it at once, and the proof in
  flight goes on. The cancel of a running proof does not reach the call behind it.
- **Check and estimate.** Nothing can stop one that has begun. A cancel stops one that waits or
  has not started, and one that is running is waited for, then ends with the cancellation.

## Progress

Pass a callback as `progress` to receive snapshots while the proofs run:

<!-- snippet: unchecked: compiled in bindings/android/prover-android/src/test/kotlin/com/cardananium/prover/GuideExamples.kt#progress -->
```kotlin
val proven = prover.proveTransaction(unprovenTx, keys = dAppKeys, progress = { snapshot ->
    // Called about every 250 ms, in the context of the caller: on the main thread,
    // when the call is made from it.
    showProgress(snapshot.fraction)   // snapshot.proofsDone / snapshot.proofsTotal
})
```

- **What it receives.** A snapshot of the whole transaction about every 250 ms while a proof runs,
  and one more, with `proofsDone == proofsTotal`, when the call succeeds. `proofsDone` and
  `proofsTotal` count the transaction's proofs, `bytesDone` and `bytesPlanned` the running
  proof's, and `state` is `Progress.State.PAUSED` while the proof is parked.
- **Where it runs.** In the coroutine context of the caller: on the main thread when the call is
  made from it, so the callback may update the UI.
- **When it ends.** The reports stop when the call ends, however it ends. A call that waits for
  its turn reports nothing until its proof starts. The GPU probe that the first proof of a process
  may run is not in the reports.

A `Flow` carries the same snapshots, and the proven transaction as its last value. Collecting
starts the call, and cancelling the collection cancels the proof:

<!-- snippet: unchecked: compiled in bindings/android/prover-android/src/test/kotlin/com/cardananium/prover/GuideExamples.kt#progress-flow -->
```kotlin
prover.proveTransactionFlow(unprovenTx, keys = dAppKeys).collect { update ->
    when (update) {
        is ProveUpdate.Snapshot -> showProgress(update.progress.fraction)
        is ProveUpdate.Done -> save(update.provenTx)
    }
}
```

A collector that cannot keep up sees the latest snapshot, never a stale one before
`ProveUpdate.Done`.

## Large contracts

A large contract circuit needs room on the device for its key index and its scratch, and its keys
are too big to hold in memory.
[Storage formats](../storage-formats.md#the-key-index) gives the sizes of a key index.

### Keys as files

A contract's proving key is 113 MB at `k = 17`, 0.9 GB at `k = 20` and about 3.6 GB at `k = 22`.
That is too large to hold as a `ByteArray`. Give such a key as files: the `.bzkir`, the `.prover`
and the `.verifier`, where the app saved them.

<!-- snippet: unchecked: compiled in bindings/android/prover-android/src/test/kotlin/com/cardananium/prover/GuideExamples.kt#keys-files -->
```kotlin
val heavy = ProvingKeyFiles(
    irSource = File(keys, "heavy.bzkir"),
    proverKey = File(keys, "heavy.prover"),
    verifierKey = File(keys, "heavy.verifier"),
)
val proven = prover.proveTransaction(unprovenTx, keys = mapOf(location to heavy))
```

- **Calls.** `keys` is a map from a key location to a `ProvingKeyFiles` or a `ProvingKeyMaterial`,
  and `checkTransaction` and `estimateTransaction` take it too. One map holds both forms for
  different locations, and a location is in it once. A key supplied for a built-in location is
  refused with `ProverException.Format`.
- **Reading and the key index.** The library streams the `.prover` into its key index and does not
  hold it whole in memory, and the file's bytes never enter the JVM. The `.bzkir` and the
  `.verifier` are small and are read whole. Nothing is written beside the app's files: the index
  is installed once under the prover's scratch directory (`scratchDir`), so none lands in the
  directory the key came from. Later calls reopen it without hashing the key while the file keeps
  its length and modification time, so do not change a file while a call that uses it runs. An
  index whose key file is gone or replaced is removed after 7 days without use
  ([Storage formats](../storage-formats.md#the-index-of-a-dapps-key)).
- **Bytes** (`ProvingKeyMaterial`) are for a key of a few MiB. A call takes at most
  `ProvingKeyMaterial.MAX_INLINE_BYTES` (64 MiB) of them, and refuses more with
  `ProverException.Format` before anything is copied. The key, its framed copy and the native copy
  that lives for the call are in memory together.

The proof's bytes are the same with files and with bytes.

## Cancel, deadline, pause and progress, from another thread

`cancel()`, `pause()`, `resume()`, `progress()` and `events()` return at once and address the
job that runs, whichever it is. They are not queued, and they may be called from any thread:

<!-- snippet: unchecked: compiled in bindings/android/prover-android/src/test/kotlin/com/cardananium/prover/GuideExamples.kt#controls -->
```kotlin
val snapshot = prover.progress()   // proofsDone / proofsTotal, and the running proof's bytesDone / bytesPlanned
val events = prover.events()       // the plan, each proof's end, the phases
prover.pause()                     // park every proof in flight at its next checkpoint
prover.resume()
prover.cancel()                    // the call that proves throws ProverException.Cancelled
```

- **Deadline.** `deadlineMs` is one deadline for the whole call, and a call that passes it fails
  with `ProverException.Deadline`. It covers the GPU probe when the call runs it, the check, a
  first key index install, the proofs, and a second proving when the output buffer was short. Once
  the deadline passes, the runtime stops a proof at its next checkpoint. The probe runs once per
  process and is not interrupted, but its time counts. A call whose probe used up the deadline
  fails before any proof starts.
- **Progress.** `progress()` starts with the walk of the transaction, after the probe.

### Pause and the background

`pause()` parks every proof in flight at its next checkpoint, and `resume()` releases them.

By default the prover does this for you. A proof in flight is parked when the app goes to the
background and released when the app is started again. The prover follows `ProcessLifecycleOwner`
of `androidx.lifecycle:lifecycle-process`: `ON_STOP`, which comes about 700 ms after the last
activity has stopped, parks the proof, and `ON_START` releases it. The reason is Android's: a
backgrounded app is throttled, and soon frozen or ended. To opt out, for an app that proves in a
foreground service and wants the proof to keep running, pass `pauseInBackground = false`:

<!-- snippet: unchecked: compiled in bindings/android/prover-android/src/test/kotlin/com/cardananium/prover/GuideExamples.kt#pause-off -->
```kotlin
val prover = TransactionProver(context, pauseInBackground = false)
```

- **What it follows.** `pauseInBackground` follows the process, not an activity: a screen that
  another activity of your app replaces does not park the proof. To follow another `Lifecycle`,
  such as a service's, pass it as `lifecycle`:

<!-- snippet: unchecked: compiled in bindings/android/prover-android/src/test/kotlin/com/cardananium/prover/GuideExamples.kt#pause-lifecycle -->
```kotlin
val prover = TransactionProver(context, lifecycle = lifecycle)   // follow this lifecycle, not the process's
```

- **What it parks.** Only a proof of this prover that is in flight when the app goes to the
  background. A call that begins while the app is already in the background is not parked. A proof
  that you parked with `pause()` is not released when the app is started again, even one you
  paused after the prover had parked it for the background; call `resume()` yourself. The prover
  is on the lifecycle only while one of its calls is in flight, so a prover that you drop holds
  nothing.
- **What a pause does not do.** A pause keeps the memory: the proof's RAM tier, its blocks and its
  key index stay resident. Android may therefore still freeze the process (the system freezes apps
  that stay cached) or end it (the low-memory killer, when the device needs the memory), and when
  it does the proof is lost. `TransactionProver` has no resumable mode, so the next call proves
  from the start. [Resume after the process dies](../architecture/transactions.md#resume-after-the-process-dies)
  describes the resumable proof that other hosts have.
- **A proof that must outlast the screen** belongs in a foreground service (an app that targets
  Android 14 or newer declares a foreground service type for it), with `pauseInBackground = false`.
  The notification is what keeps the process in a state the system does not freeze.
- **The deadline.** `deadlineMs` keeps running while the proof is parked, so a long stay in the
  background can end the call with `ProverException.Deadline` when the app returns.

[Native and mobile hosts](../architecture/native-hosts.md#background-pause-and-resume) explains why
a pause cannot protect a backgrounded process.

## The GPU

On Android the GPU is Vulkan, and the backend is experimental. The prover uses it only when a
*probe* on the device keeps it. The probe runs the same multi-scalar multiplication on the CPU and
on Vulkan, and keeps Vulkan only when its answer is correct and it is faster. The probe
commonly keeps the CPU there, because the CPU is faster.

The choice is made once per process. The first proof runs the probe, and every later proof, of any
prover, keeps the result. If the GPU fails during a proof, its work goes back to the CPU. The
proof's bytes are the same either way.
[GPU acceleration](../architecture/gpu.md#choosing-between-the-gpu-and-the-cpu) explains the
probe.

To choose yourself, call `Gpu.select` once, early. It waits behind a transaction in flight, takes
seconds on a phone, and the first time more, while the driver compiles its pipelines. Provers made
with the default, `gpu = GpuSelection.ProcessDefault`, keep your choice and do not probe:

<!-- snippet: unchecked: compiled in bindings/android/prover-android/src/test/kotlin/com/cardananium/prover/GuideExamples.kt#gpu -->
```kotlin
Gpu.setVulkanCacheFile(File(context.cacheDir, "vulkan-pipelines.cache"))   // before the first selection
Gpu.select(GpuMode.CPU)            // or GpuMode.AUTO (the probe now, not at the first proof) or GpuMode.GPU
val status = Gpu.status()          // status.backend: GpuBackend.CPU or VULKAN; status.reason says why
```

A prover can also ask for a mode before each of its proofs, which replaces the process's choice.
`GpuSelection.Unchanged` leaves the GPU selection alone:

<!-- snippet: unchecked: compiled in bindings/android/prover-android/src/test/kotlin/com/cardananium/prover/GuideExamples.kt#gpu-prover -->
```kotlin
val prover = TransactionProver(context, gpu = GpuSelection.Auto)   // asked for before each of this prover's proofs
```

### The pipeline cache

The driver compiles the GPU's pipelines, and the cache file keeps them between runs, so a later
launch does not pay for the compile. A prover hands the library `vulkan-pipelines.cache` in its
`artefactDir` before the first selection, unless the app named another file with
`Gpu.setVulkanCacheFile`. The library checks the file against the GPU, the driver and the shaders
before it uses it. An emulator's Vulkan is a software rasteriser, which proves nothing about
speed: use `GpuSelection.Cpu` there.

## The circuits of your own dApp

The keys of the three built-in circuits come from the artefact cache. The keys of a contract's
circuits come with each call:

<!-- snippet: unchecked: compiled in bindings/android/prover-android/src/test/kotlin/com/cardananium/prover/GuideExamples.kt#dapp-keys -->
```kotlin
val dAppKeys: Map<String, ProvingKey> = mapOf(
    location to ProvingKeyMaterial(irSource = bzkir, proverKey = proverKey, verifierKey = verifierKey),
)
prover.fetchSrs(k = 17)   // the SRS of a circuit of another size than 13, 14 or 15
```

`location` is the circuit's key location, as the transaction names it. A key supplied for a
built-in location is refused with `ProverException.Format`. A location that no key resolves is
`ProverException.Artefacts`. The prover keeps a key's context warm across calls while the key's
bytes stay the same.

A circuit of a size other than 13, 14 or 15 also needs its SRS, which `fetchSrs` fetches into the
same cache. A key too large to hold as a `ByteArray` goes as files; see
[Keys as files](#keys-as-files).

## Ledger 8, for local networks

The library proves ledger 9 transactions unless you name another network. Ledger 8
(`"testnet-02"`) is legacy and kept for local networks. Name it in the fetch and in the prover, so
that the artefacts (generation 9 instead of 10) and the transaction format agree:

<!-- snippet: unchecked: compiled in bindings/android/prover-android/src/test/kotlin/com/cardananium/prover/GuideExamples.kt#ledger8 -->
```kotlin
ArtefactFetch.fetch(into = artefacts, network = Network.Testnet02)
val legacy = TransactionProver(context, network = Network.Testnet02, artefactDir = artefacts)
```

A transaction of one ledger given to a prover of the other is refused with `ProverException.Format`
before any proof starts. `Network.named("testnet-02")` maps a manifest name to its network, and
`ArtefactFetch.deployedSet(network)` lists the files a network's transactions need. The calls, the
errors and the layout of the artefact cache are the same for both ledgers, and one cache directory
holds both networks' files side by side.

## Errors

Every call throws `ProverException`, a sealed class with one subclass per code of the C library:

- `code` is the C library's `PNP_ERR_*` code, and `name` is the name of that code;
- `what` is the library's text for a failed transaction or fetch: the location or the file, and the
  reason. It never holds a witness.

<!-- snippet: unchecked: compiled in bindings/android/prover-android/src/test/kotlin/com/cardananium/prover/GuideExamples.kt#errors -->
```kotlin
try {
    prover.proveTransaction(unprovenTx)
} catch (e: ProverException.Budget) {
    // The memory budget cannot hold the transaction's largest circuit; e.what names it.
} catch (e: ProverException.Deadline) {
    // deadlineMs passed.
} catch (e: ProverException) {
    // e.code is the C library's PNP_ERR_* code, e.name its name, e.what the library's text.
    println("${e.name}: ${e.what}")
}
```

| Subclass | Code | When |
| --- | --- | --- |
| `Format` | -12 | Bytes that are not a transaction, bytes of the other ledger, a torn key, a key for a built-in location, key bytes over the cap. |
| `Artefacts` | -5 | A location that no key resolves, no SRS for its `k`, a key file that is not there, a file that does not match its pin. |
| `Budget` | -10 | The transaction does not fit the memory budget. |
| `ScratchLimit` | -18 | The proofs would put more scratch on the device than the scratch ceiling allows. |
| `Witness` | -13 | A preimage that its circuit rejects. |
| `Verify` | -16 | A proof that the verifier key rejects. |
| `Deadline` | -17 | `deadlineMs` passed. |
| `Cancelled` | -7 | The app stopped the call with `cancel()`. |
| `Busy` | -8 | The runtime runs another job. |
| `Io` | -4 | A file cannot be read or written, or the connection failed. |

The rest of the codes have their own subclasses too (`UnsupportedSize`, `NullArg`, `Panic`,
`BackendTaken`, `Handle`, `UnsupportedBackend`, `Random`, `Buffer`), and a code that a newer
library adds is `Unknown`. The [C ABI reference](../api/c-abi.md) documents the codes.

When calls fail on several threads at once, `what` may describe another call's failure. `code` is
always the call's own. A negative number in an option (`memoryBytes` and the others) is an
`IllegalArgumentException` when the prover is made. A cancelled coroutine is a
`CancellationException`, not a `ProverException`.

## Troubleshooting

- **`UnsatisfiedLinkError` for `libpnp.so` or `libpnp_jni.so`.** The app packages no library for
  the device's ABI: a 32-bit device, or an `abiFilters` that leaves the ABI out. The library ships
  `arm64-v8a` and `x86_64`.
- **A proof is far slower than expected.** Check where it runs. An emulator has no GPU worth
  using and few cores, and checks bytes, not speed. On a phone, a proof that the app's process
  throttles in the background is slow by design: see [Pause and the background](#pause-and-the-background).
- **A proof stops advancing when the app leaves the foreground.** That is the pause in the
  background, on by default.
- **`ProverException.Busy`.** Native code of your own called into the library while a Kotlin call
  ran, or `Gpu.status()` was called while a proof owned the runtime.
- **`ProverException.Format` for a ledger 8 transaction.** A prover made without a network proves
  ledger 9, and it refuses a transaction of the other ledger. Name the network in the fetch and in
  the prover; see [Ledger 8, for local networks](#ledger-8-for-local-networks).
- **`ProverException.Deadline` before any proof starts.** By default the first proof of a process
  runs the GPU probe, and the probe's time counts against `deadlineMs`. `Gpu.select(GpuMode.AUTO)`
  runs the probe earlier; see [The GPU](#the-gpu).
- **`ProverException.Artefacts` from a call with key files.** A path is not there. A file that is
  there but cannot be read is `Io`.

## Beyond this guide

- [Networks and artefacts](../networks.md): the networks, their sources and the artefact cache.
- [Configuration](../configuration.md#17-kotlin-prover-android): every option, on every host.
- [Building from source](../building.md#the-android-library-aar): build the AAR and run the
  library's tests on an emulator.
- [The AAR's README](../../bindings/android/README.md): what is in the AAR, and how an app's own
  native code links the C library.
