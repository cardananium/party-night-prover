# `prover-android`

> **Status: experimental.** Party Night Prover is a 0.x preview and has not had a security
> audit. It is provided as is, without warranty, and the authors accept no liability for its
> use: use it at your own risk. Report a problem as a GitHub issue or through the repository's
> private vulnerability reporting
> ([Security](https://cardananium.github.io/party-night-prover/docs/security/)).

The prover as an Android library: an AAR that carries `libpnp.so` (the `pnp.h` C ABI of
`rust/crates/host/pnp-ffi`) for `arm64-v8a` and `x86_64`, the header as a
[prefab](https://google.github.io/prefab/) package, and a Kotlin API over the library. An
Android app in Kotlin uses the API ([the Kotlin guide](../../docs/getting-started/kotlin.md) shows
how, from the install to a proven transaction). The React Native package
(`@cardananium/prover-react-native`) consumes this AAR for the library, and a native Android app
that calls the C ABI itself links it from CMake.

| Type | What it is |
| --- | --- |
| `TransactionProver` | An unproven Midnight transaction in, a proven one out: suspending calls, queued one at a time, cancelled with their coroutine, with progress as a callback or a `Flow`. |
| `ArtefactFetch` | Fetches the built-in circuits' keys and the SRS, verified against pinned SHA-256s. |
| `Network`, `Ledger` | Ledger 9 by default, ledger 8 when named. |
| `ProvingKeyFiles`, `ProvingKeyMaterial` | A dApp circuit's key as three files, read in place, or as bytes. |
| `Gpu`, `GpuSelection` | The accelerator that the device's probe selects. |
| `ProverException` | One subclass per code of the C library. |

## What the AAR carries

| path | what |
| --- | --- |
| `classes.jar` | the Kotlin API, package `com.cardananium.prover`, built with language version 2.0 and explicit API mode; the Kotlin standard library, coroutines and lifecycle are dependencies, not shaded into it |
| `jni/arm64-v8a/libpnp.so`, `jni/x86_64/libpnp.so` | the prover: a release build (fat LTO, no debug info), stripped, every LOAD segment aligned to 16 KiB, soname `libpnp.so`, the Vulkan backend compiled in (experimental; a probe on the device decides whether it is used) |
| `jni/<abi>/libpnp_jni.so` | the JNI layer of the Kotlin API, 18 KB: a C shim (`prover-android/src/main/cpp/pnp_jni.c`) over the C ABI, linking `libpnp.so`; stripped, 16 KiB aligned, soname `libpnp_jni.so`, exporting `JNI_OnLoad` and one `Java_` function per native method of `com.cardananium.prover.internal.Native` and nothing else |
| `proguard.txt` | the keep rules an app that shrinks with R8 needs for the JNI layer |
| `prefab/modules/pnp/include/pnp.h` | the C ABI |
| `prefab/modules/pnp/libs/android.<abi>/` | the same libraries for CMake, with `abi.json` (API 24, the NDK major, no C++ runtime) |
| `AndroidManifest.xml` | `android.permission.INTERNET`, which the artefact fetch (`pnp_artefacts_fetch`, `pnp_artefacts_fetch_srs`) needs |

Beside the AAR, the build writes `prover-android-<version>.pom`: the coordinates
(`com.cardananium.prover:prover-android`) and the three dependencies of the Kotlin API
(`kotlin-stdlib`, `kotlinx-coroutines-android`, `androidx.lifecycle:lifecycle-process`), from the
same list the module compiles against. An app that takes the AAR as a file lists them itself.

Minimum Android API level: 24. There are no 32-bit ABIs: the prover's field arithmetic is
64-bit.

HTTPS needs no setup and no JNI init: the artefact fetch verifies a server against the
system's CA certificates, which it reads itself (the Conscrypt module's set on Android 14
and later, else `/system/etc/security/cacerts`), less the ones the device's user switched
off; user-added CAs and an app's network security configuration are not applied, and
every file is checked against the manifest's pinned SHA-256 either way. The ledger crates
link a second HTTP client, `midnight-base-crypto`'s `MidnightDataProvider` (the proof
server's fetcher, reqwest 0.13), which the library never calls: on Android it verifies
through `rustls-platform-verifier`, whose JNI init nothing here performs, and it would
panic at its first HTTPS handshake.

Sizes of the 0.1.0 build: `libpnp.so` is 37.5 MB for `arm64-v8a` and 41.1 MB for `x86_64`
uncompressed; `libpnp_jni.so` is 18 KB for each; `classes.jar` is 135 KB. The AAR, which carries
each `libpnp.so` twice (`jni/` and the prefab package), is 69.5 MB: the Kotlin API, its JNI layer
and the keep rules add 139 KB (0.2 %) to what the library alone made. An app's APK packages one
copy of the libraries per ABI. The builds remap the build machine's paths out of the libraries
(`scripts/path-remap.sh`; the shim has none to remap). Two builds of the same commit in different
checkouts produced the same `libpnp.so`, byte for byte, and a clean rebuild in one checkout
reproduces `libpnp_jni.so`, `classes.jar` and the AAR.

## The JNI layer

The C ABI stays the one native API: `pnp_jni.c` holds no prover logic. It copies what Kotlin hands
over into native memory, calls the entry of `pnp.h`, checks the return code and converts the result.

- **Strings are UTF-8 byte arrays.** JNI's own string functions speak modified UTF-8, which differs
  for characters outside the Basic Multilingual Plane and which CheckJNI aborts on when it is not
  valid. A path with an emoji in it reaches the library as it is.
- **Transactions are copied for the call, and wiped after it.** A call lasts minutes, and pinning a
  Java array that long (`GetPrimitiveArrayCritical`) would stall the garbage collector. The copy of
  an unproven transaction holds the witness, so it is zeroed before it is freed.
- **Keys are files.** `ProvingKeyFiles` cross as one framed blob of NUL-terminated paths, which
  `pnp_prove_tx_files` and its two siblings read in place. A key as bytes crosses as the keys blob
  of `pnp.h`, framed in Kotlin and capped at 64 MiB.
- **Structs are long arrays.** `PnpProgress`, `PnpTxCheck`, `PnpTxEstimate` and `PnpGpuStatus` come
  back as their 64-bit words in declaration order, doubles as their bits; `_Static_assert`s pin the
  sizes the Kotlin decoders assume, so a header that grows breaks the build, not a decoder.
- **Every code is checked.** A failure is thrown as the Kotlin class `NativeFailure(code, text,
  value)`, with the library's own last-error text where the entry has one, and Kotlin turns it into
  the `ProverException` of that code. The shim never swallows a code. The control entries
  (`pnp_cancel`, `pnp_pause`, `pnp_resume`) return theirs, because the callers decide on them.
- **The measurement entry is found at run time.** `pnp_fixture_prove_tx` exists only in a library
  built with `-Ppnp.bench=true`, so the shim looks it up with `dlsym`. The release AAR's shim has no
  import of a measurement symbol, and the Kotlin API's `proveFixture` answers
  `ProverException.UnsupportedSize` there, as the Swift package's answers.
- **The fetch's callback is called on the calling thread**, which is why the shim's `JNIEnv` is valid
  inside it. A callback that throws stops the fetch, and its exception is the call's.

## Build

Needs JDK 17 or newer, the Android SDK with an NDK (r27 is what the build is exercised
with), the Rust toolchain of `rust-toolchain.toml` with the two Android targets, and node
(the export check). The NDK is found as `docs/building.md` describes.

```sh
cd bindings/android
./gradlew assembleRelease
```

writes to `prover-android/build/outputs/pnp/release/`:

- `prover-android-<version>.aar` and `prover-android-<version>.aar.sha256`;
- `prover-android-<version>-native-symbols.zip`: the unstripped libraries (symbol tables,
  no DWARF), for symbolising a native crash.

The `pnpNative` task runs `scripts/build-android.sh`, which builds `pnp-ffi` with
`ci/cross-build.sh android-ffi`, strips the libraries and checks them: the exports a ledger
9 package needs, the 16 KiB alignment, the soname, and that no symbol table or debug
section is left. CMake then builds `libpnp_jni.so` against that `libpnp.so` and `pnp.h`
(`prover-android/src/main/cpp`), and Kotlin compiles the API. `scripts/ci/check-aar.sh` checks the
AAR the way a release ships it, `libpnp_jni.so` and `classes.jar` included.

| property | default | meaning |
| --- | --- | --- |
| `pnp.version` | `0.1.1` | the AAR's version; it moves in lockstep with the npm packages |
| `pnp.abis` | `arm64-v8a,x86_64` | the ABIs to build; `-Ppnp.abis=arm64-v8a` builds the phone ABI alone |
| `pnp.bench` | `false` | `true` builds the measurement library (the entries of `pnp_bench.h`, among them the conformance fixtures, embedded from the cache `ci/fetch-fixtures.sh` makes) into `build/outputs/pnp/bench/prover-android-<version>-bench.aar`, for golden checks on a device; it is never published |

`PNP_ANDROID_GPU=0` in the environment builds the library without the Vulkan backend.

## Use from CMake

```groovy
// app/build.gradle
android {
    buildFeatures { prefab true }
}
dependencies {
    implementation files("libs/prover-android-<version>.aar")
}
```

```cmake
find_package(pnp REQUIRED CONFIG)
target_link_libraries(your-library pnp::pnp)
```

The app then packages `libpnp.so` from the AAR, once per ABI. `System.loadLibrary` of your
own library loads it through its `DT_NEEDED` entry.

`prefab-check/` is such an app, included with `-Ppnp.prefabCheck=true`: a JNI library that
links `pnp::pnp` and an instrumented test that loads it and calls `pnp_version()`. A second test
calls the Kotlin API of the same AAR, with the dependencies the POM beside the AAR names: the AAR
as shipped loads its JNI layer and maps a code to its exception. With `-Ppnp.prefabCheckMinified=true`
the app is shrunk and obfuscated by R8 (`:prefab-check:connectedMinifiedAndroidTest`), and only
the Kotlin API's public entry points are kept by the app's own rules (`prefab-check/minified-rules.pro`):
the AAR's consumer rules must keep the JNI layer, and the test fails if R8 renamed or removed it, or if it
renamed nothing.

```sh
./gradlew -Ppnp.prefabCheck=true :prefab-check:assembleDebug                 # links
./gradlew -Ppnp.prefabCheck=true :prefab-check:connectedDebugAndroidTest     # loads, on a device
```

It checks this tree's release AAR, or the one `-Ppnp.prefabCheckAar=<file>` names.

## Use from React Native

`@cardananium/prover-react-native` does not carry the library. Its Gradle module takes the
AAR of its own version, before the app's native build:

1. from the directory that `PNP_PREBUILT_DIR` (environment) or the Gradle property
   `PartyNightProver_prebuiltDir` names, when one is set;
2. otherwise from the project's GitHub release of that version, downloaded once into
   Gradle's cache and used only if its SHA-256 equals the one recorded in the npm package
   (`android/prover-android.aar.sha256`).

`packages/scripts/android-example.sh` builds the measurement AAR, builds the React Native
example against it and checks a seeded transaction proof against the goldens on an
emulator or a device.

## Tests

- `./gradlew :prover-android:testDebugUnitTest` runs the unit tests of the pure Kotlin parts on
  the JVM, with no device: the key blobs, the exceptions, the decoders of the library's structs, the
  call queue and its cancellation over a fake library, the pause in the background over a
  lifecycle the test drives, and the accelerator's policy. It also compiles `GuideExamples.kt`, the
  code of the Kotlin guide, which `website/scripts/snippets.mjs` holds the page to.
- `./gradlew :prover-android:connectedDebugAndroidTest` runs the instrumented tests on an emulator
  or a device (`-Ppnp.abis=<its ABI>`; `-Ppnp.bench=true` for the golden digests): proofs on both
  ledgers and a contract call with its key as files and as bytes, cancelling mid-proof and the
  next call, calls queued one at a time, progress as a callback and as a `Flow`, a call from the
  main thread, the pause in the background through a lifecycle the test drives and through the
  process's own (an activity started and finished), the artefact fetch over HTTPS, and the
  embedded fixtures at seed 42 against `goldens/tx.txt`. The transactions are the fixtures that
  `ci/fetch-fixtures.sh` makes (`PNP_FIXTURES`, else `~/.cache/party-night/fixtures`), which
  Gradle copies into the test APK. `-Pandroid.testInstrumentationRunnerArguments.pnpStrict=1`
  fails a test that would skip, `...pnpArtefactSource=<directory or URL>` names where the
  artefacts come from (default: each network's own HTTPS source), and `...pnpGpu=1` adds the
  accelerator's tests, which are for a phone: an emulator's Vulkan is a software rasteriser.
  `...pnpPhone=1` adds `PhoneTest`, which a host with adb drives (it stages the inputs and presses
  the keys; the test logs what it measures under the tag `PnpPhone`): a large contract call with its
  key as files and its key index under a scratch directory the app keeps, read back with the ledger's
  deserializer; and the real Home key, which must park a proof in flight and release it when the activity is
  started again, every digest of the fixture at seed 42 staying the golden's, also when the app pauses a proof
  that the hook has parked.
- `:prefab-check:connectedDebugAndroidTest` (above) loads the library through the AAR.
- `node packages/scripts/android-smoke.mjs` drives the C ABI of the AAR's `libpnp.so` on
  an emulator or a device: a paged proof, and the transaction entries with fresh entropy
  (`PNP_ANDROID_LIBRARY` names an AAR or a `.so`). `PNP_SMOKE_LEGS=fetch` fetches each
  network's deployed set from its own HTTPS bucket on the device, and
  `PNP_SMOKE_FETCH_UNTRUSTED=1` adds a self-signed server whose fetch must be refused.
- `packages/scripts/android-example.sh` runs the React Native example on one (see the
  package's `example/README.md`).

`scripts/ci/android-emulator-checks.sh` runs all of these, headless, on the emulator the nightly
starts. An emulator checks bytes, not speed.

## License

Apache-2.0. See the repository's [LICENSE](../../LICENSE) and [NOTICE](../../NOTICE).
