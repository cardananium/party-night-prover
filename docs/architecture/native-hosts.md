# Native and mobile hosts

On a desktop, an iPhone or an Android phone the prover is one C library, `libpnp`, and
every binding is a thin layer over it. Read this page when you embed the prover in a native
or mobile application: it covers that library, the React Native, Swift and Kotlin layers on top, and
where the prover's files live on the device.

Every host is the same prover over the same store, with the platform's blobs, entropy,
clock, threads and optional GPU.

```mermaid
flowchart TB
  %% site: native-hosts
  rn["React Native app"] --> turbo["prover-react-native: C++ TurboModule"]
  swift["Swift app"] --> pkg["PartyNightProver: Swift package"]
  c["C or C++ program"] --> lib
  turbo --> lib["libpnp: the C ABI of pnp.h"]
  pkg --> lib
  lib --> prover["Transaction layer and paged prover"]
  prover --> metal["Metal, on Apple platforms"]
  prover --> vulkan["Vulkan, on Android (experimental)"]
  prover --> files[("Artefact directory, key indexes, scratch directory")]
```

A Rust program links the crates directly and needs no C layer; see the
[Rust guide](../getting-started/rust.md).

## The C ABI

The native library (`libpnp`, the crate `pnp-ffi`) is a static library for iOS and a
shared library for Android and desktops, with the header in `pnp.h`. All buffers are
caller-owned, and no Rust allocation crosses the boundary. Errors are small negative
integers. Configuration structs carry a version and are read only as far as that
version's layout reaches, so a struct can grow without breaking a caller.

- **Contexts.** `pnp_context_prepare` takes explicit paths to the trusted key artefacts
  and the SRS. It checks framing, dimensions and agreement of the key with its IR before
  it publishes a handle. `pnp_context_prove` proves a preimage with fresh OS entropy and
  verifies the result. `pnp_context_release` frees the context. A zero resident budget
  selects the *auto* context, which reads the device and derives a budget and a RAM tier as
  [the paged prover](paged-prover.md#where-the-scratch-lives) describes.
- **Transactions and artefacts.** `pnp_prove_tx`, `pnp_check_tx` and `pnp_estimate_tx`
  ([one API on every host](transactions.md#one-api-on-every-host)), and an artefact
  fetch entry with a cancellable progress callback.
- **Controls.** Cancel, pause, resume, progress, events, estimate and the entries for a
  resumable session's key ([controlling a call](transactions.md#controlling-a-call)).
- **GPU.** `pnp_gpu_auto` and its status call apply
  [the probe](gpu.md#choosing-between-the-gpu-and-the-cpu).
- **A journal.** Each context appends JSON lines, flushed before each attempt, so a proof the
  OS killed is on record with the budget it ran under
  ([Storage formats](../storage-formats.md#on-a-native-react-native-swift-or-kotlin-host)).

The library is built with `pnp-alloc` as its allocator by default. See the
[C ABI reference](../api/c-abi.md) and
[`pnp-ffi`'s README](../../rust/crates/host/pnp-ffi/README.md).

## React Native

`prover-react-native` is a C++ TurboModule over `pnp.h`. iOS links the static library
through an `xcframework`, with Metal available. Android loads `libpnp.so` per ABI. The
experimental Vulkan backend is included there and is used only where the probe on the
device keeps it ([GPU acceleration](gpu.md#phones)).

The TypeScript API mirrors the web one (`Prover.create`, `proveTransaction`, cancel,
pause and resume, progress, estimate) and defaults to `gpu: 'auto'`. It also pauses a
proof when the app goes to the background and resumes it when the app is active again
([Background, pause and resume](#background-pause-and-resume)). Artefacts are fetched by
the native fetcher into the app's directory.

## Swift

Swift has a wrapper over the C ABI as well: the `PartyNightProver` package, whose binary
target is the same static library. The [Swift guide](../getting-started/swift.md) and the
package's [README](../../bindings/swift/README.md) describe it.

## Kotlin

On Android a Kotlin app uses the `prover-android` AAR, which carries a Kotlin API over the same C
ABI. The [Kotlin guide](../getting-started/kotlin.md) and the AAR's
[README](../../bindings/android/README.md) describe it. The layers are:

- **`libpnp.so`**, the C library, for `arm64-v8a` and `x86_64`, with the Vulkan backend
  compiled in.
- **`libpnp_jni.so`**, a C shim that holds no prover logic. It copies what Kotlin hands over into
  native memory, calls the entry of `pnp.h`, checks the return code and converts the result: the C
  ABI stays the one native API, and Kotlin and a C or C++ app's own native code (which links the
  prefab package) call the same entries.
- **The Kotlin API**: suspending calls that run the library's blocking entries on a thread of
  their own, queued one at a time because the C ABI addresses "the active job", with the
  coroutine's cancellation sent to the job as `pnp_cancel(0)`, and progress as a callback or a
  `Flow`. The pause in the background follows `ProcessLifecycleOwner`.

A dApp's key goes to the library as files and is read in place: the `.prover` never enters the
JVM. A transaction is copied into native memory for the call and wiped after it.

## Where the files live

| what | where | how long |
| --- | --- | --- |
| Artefacts: proving keys, verifier keys, IR, SRS | The artefact directory: `artefact_dir` in C (by default the one set with `pnp_set_artefact_dir`, else the user cache), `cacheDir` in React Native (by default `<files dir>/zk-params`), `artefactDir` in Swift and in Kotlin (in Kotlin by default `zk-params` in the app's no-backup files directory). | Until the application removes them. |
| Key index | Beside the artefact it was installed from. The key index of a key given as files or as bytes, and of an artefact in a read-only directory, goes under the scratch directory, in `pnp-key-index/`. | Installed once, reopened by later processes. Under the scratch directory, a key index whose key file is gone or changed is removed once it has gone 7 days without use. |
| Scratch and the journal | The scratch directory: `scratch_dir` (`scratchDir` in Swift, Kotlin and React Native). By default `pnp-tx-<uid>` in the process's temporary directory for a transaction, the user's own; `pnp-tx` under Caches in Swift; `pnp-tx` in the app's cache directory in Kotlin; `pnp-scratch` under the app's cache directory in React Native. | The scratch files are removed when the session ends. The files of a killed process are removed by a later call, at most once a day. |
| The scratch's session key | In memory only. For a resumable session, the platform keystore. | Wiped when the session ends. |

[Storage formats](../storage-formats.md) lists each file's size, lifetime and what removes it, and
[Configuration](../configuration.md) lists the settings.

## Background, pause and resume

A pause parks every worker at the next checkpoint. In React Native the package does this by
default: `Prover.create` and `prepare` subscribe to `AppState` (`pauseInBackground`, on unless
the app passes `false`), pause the proof when the app goes to the background and resume it when
the app is active again. The Swift package's `TransactionProver` does the same by default
(`pauseInBackground`, from the `UIApplication` notifications), and so does the Kotlin API's
(`pauseInBackground`, from `ProcessLifecycleOwner`: `ON_STOP` parks, `ON_START` releases). On iOS, GPU (Metal) work cannot
be submitted from the background, and a backgrounded app is soon suspended. On Android, a
backgrounded app is throttled and can be frozen or killed. A pause does not shrink the process:
the RAM tier and the blocks stay resident. So a pause cannot make a backgrounded process safe
from eviction.

To survive a kill, a proof needs a
[resumable session](transactions.md#resume-after-the-process-dies). It keeps its session
key through the platform keystore glue on iOS, or through an app-supplied store.
