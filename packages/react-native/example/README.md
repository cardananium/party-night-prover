# `@cardananium/prover-react-native`: the example app

One screen over the package. It is a React Native 0.87.1 app (React 19.2.3, TypeScript,
the new architecture, Hermes), scaffolded with `@react-native-community/cli` 20.2.0, and
it depends on the package by `file:..`, so that `node_modules/@cardananium/prover-react-native`
points at `../..`. The podspec is autolinked from the checkout, the codegen runs over
`src/spec`, and the TurboModule (`cpp/`) compiles inside the app against React's real
headers.

It is the integration test of the package on a simulator or a device, not a template for a
wallet: it proves a fixture whose seed is fixed, which no wallet should ever do with a real
transaction. The package's own [README](../README.md) is the documentation to build an
application from.

```sh
cd packages/react-native
npm run smoke:ios        # runs packages/scripts/ios-example.sh: everything below, end to end
```

The script needs macOS with a licensed Xcode that has the iOS SDK, CocoaPods, Node 22 or
newer, and the deployed circuits' artefacts in the artefact cache (`~/.cache/midnight/zk-params`
or `PNP_ARTEFACT_CACHE`; `node packages/scripts/sync-artefacts.mjs` and
[docs/building.md](../../../docs/building.md#fetching-artefacts) say how to fill it).

## What the script does

1. Builds the package's `dist/`, and builds `Pnp.xcframework` as a measurement build
   (`PNP_BENCH=1`: the golden check below proves an embedded fixture, an entry of
   `pnp_bench.h`) when the framework is missing or does not export it
   (`PNP_IOS_SKIP_RUST=1` never rebuilds).
2. Runs `npm install` in the example and `pod install`, which autolinks the podspec and
   runs the codegen of `src/spec`.
3. Starts a fixture server on the host (`packages/scripts/ios-fixture-server.mjs`): the
   twelve deployed files with `Range` support, and `POST /report` for the app's result.
   Its address, the fixture and its golden line are written into the app by
   `tools/generate.mjs`.
4. Builds the app for the simulator in Release, with the JavaScript bundled into the app,
   so Metro is not needed at run time.
5. Boots the simulator, installs and launches the app twice, `fresh` (the cache empty, so
   `Prover.create` fetches the set) and `warm` (the cache present, so it is verified in
   place and nothing is transferred), streams the app's log, and waits for its report.
6. Prints the verdict and exits 0 only if both launches reported success and the digests
   matched.

## What the app does (`src/smoke.ts`, `App.tsx`)

On launch (or on the button) it runs the smoke and prints every line to the console and
the screen, then posts the JSON report to the collector:

1. `Prover.create({ network: 'testnet-02', source })`: the native fetch of the deployed
   set from the fixture server into the app's `Application Support/zk-params`, every
   progress report counted. On the second launch the cache is verified in place.
2. `checkTransaction` and `estimateTransaction` of the bundled shielded transfer
   (the fixture cache's `conformance/tx/shielded-transfer.unproven`, which
   `ci/fetch-fixtures.sh` makes, embedded as base64 in `src/generated/fixture.ts`; the
   fixture is Midnight-derived and is not in the repository).
3. `proveFixture(prover, 'shielded-transfer', 42)` from the package's `/testing` entry:
   the embedded fixture proved at the golden's seed, whose SHA-256 must equal the
   committed line of `goldens/tx.txt`. This holds the shipped static library, the pod, the
   codegen and the JavaScript against the goldens.
4. `proveTransaction(fixtureBytes)` three times: the wallet's entry, with operating-system
   randomness. The result has the same length as the golden's and a different digest each
   time; the progress ticks and the `TxProof` events are counted and the wall time is
   reported per run.
5. `availableMemory()` before and after. A simulator answers 0.

`tools/generate.mjs` writes `src/generated/{fixture,config}.ts` before a build. The fixture
and its golden line are read from `rust/crates/test/pnp-conformance`, so there is one
goldens file and no copy in git, and `src/generated/` is ignored. It also checks the
pure-TypeScript SHA-256 of `src/sha256.ts` (Hermes has no WebCrypto) against Node's.

## The pieces

| file | what |
| --- | --- |
| `package.json` | React Native 0.87.1, React 19.2.3, the package by `file:..`, and `smoke:ios` |
| `metro.config.js` | watches the package's directory and pins the peers (`react`, `react-native`) to this app's `node_modules`: the package sits inside the `packages/` npm workspace, whose hoisted copy of React Native would otherwise be found from the package's real path and give the app two React instances |
| `react-native.config.js` | names the package's root for autolinking |
| `ios/Podfile`, `ios/Podfile.lock` | the template's, at `platform :ios, '16.0'`, the deployment target of the static library; the lock file records the pod versions the smoke runs with |
| `src/smoke.ts`, `src/sha256.ts`, `App.tsx` | the smoke, the digest, the screen |
| `tools/generate.mjs` | the generated sources |
| `android/` | the template's Android project, with `reactNativeArchitectures=arm64-v8a,x86_64` and `PartyNightProver_prebuiltDir` naming `bindings/android`'s release output, and a network security configuration that lets the smoke post its report to `127.0.0.1` over plain HTTP |

Ignored by git: the `build` directory under `ios` (DerivedData, the codegen's output, the
smoke's logs and reports), CocoaPods' `Pods` directory and the generated workspace there,
Xcode's `.xcode.env.local`, `node_modules/` and `src/generated/`.

## Notes for an application that links the package

- **The simulator slice is arm64 only.** The podspec sets `EXCLUDED_ARCHS[sdk=iphonesimulator*]`
  to `x86_64` on the pod and the app target, because there is no `x86_64-apple-ios` build of
  the library; otherwise a Release build for the simulator asks for both architectures and
  `[CP] Copy XCFrameworks` finds no matching slice. The script passes `ONLY_ACTIVE_ARCH=YES`.
- **The deployment target is iOS 16.0**, the one the static library is built for; an app
  target must not be below it.
- **A symlinked package needs Metro's help**, as in `metro.config.js` above, whenever the
  package lives in a workspace with its own copy of React Native.

## Environment

| variable | meaning | default |
| --- | --- | --- |
| `PNP_IOS_SIM`, `PNP_IOS_SIM_UDID` | the simulator, by name or by identifier | `iPhone 17 Pro` |
| `PNP_IOS_RUNS` | production `proveTransaction` runs per launch | 3 |
| `PNP_IOS_THREADS`, `PNP_IOS_TOTAL_MIB` | `Prover.create`'s `threads` and `totalBytes` (in MiB) | 0: the profile's and the device's |
| `PNP_IOS_LAUNCHES` | which launches to run, `fresh` and `warm` | `fresh,warm` |
| `PNP_IOS_TIMEOUT` | seconds to wait for each report | 900 |
| `PNP_IOS_SKIP_RUST`, `PNP_IOS_SKIP_PODS`, `PNP_IOS_SKIP_BUILD` | reuse the framework, the pods, the app built last time | off |
| `PNP_IOS_PORT`, `PNP_IOS_DEBUG` | the fixture server's port (0 = any free) and its request log | 0, off |
| `PNP_IOS_SHUTDOWN` | shut the simulator down at the end | off |
| `PNP_IOS_OUT` | logs and reports | the `smoke` directory inside the `build` directory under `ios` |

A simulator runs on the host's CPU and memory, so what its run establishes is that the
package builds, autolinks, generates its codegen and links, that the TurboModule answers,
and that the bytes match the goldens. It says nothing about a phone's speed or footprint.

## Android

```sh
cd packages/react-native
npm run smoke:android-example   # packages/scripts/android-example.sh
```

The same smoke on Android, on the attached device or the first AVD booted headless. It
needs JDK 17 or newer (`JAVA_HOME`), the Android SDK with an NDK, the Rust toolchain and the
artefact cache, and:

1. builds the measurement AAR of `bindings/android` for the device's ABI
   (`-Ppnp.bench=true`: `proveFixture` proves an embedded fixture, an entry of
   `pnp_bench.h`);
2. builds the package's `dist/` and installs the example's `node_modules`;
3. starts the fixture server on the host and reaches it from the device as `127.0.0.1`
   through `adb reverse`;
4. runs `app:assembleRelease` with `PNP_PREBUILT_DIR` naming the AAR, so the module's
   Gradle task extracts it, the codegen runs and the TurboModule links against it, with
   the JavaScript bundled into the APK;
5. installs the APK, launches it twice (`fresh` and `warm`), keeps the app's log, and
   waits for the report;
6. exits 0 only if both launches reported success and the digests matched the goldens.

`PNP_ANDROID_RUNS`, `PNP_ANDROID_LAUNCHES`, `PNP_ANDROID_TIMEOUT`, `PNP_ANDROID_AAR_DIR`,
`PNP_ANDROID_SKIP_BUILD`, `PNP_ANDROID_PORT`, `PNP_AVD`, `ANDROID_SERIAL` and
`PNP_ANDROID_OUT` are described at the top of the script. An emulator says that the bytes
match, not how fast a phone is.

## A phone

The same script has a device path: `PNP_IOS_DEVICE_UDID` (from `xcrun devicectl list devices`)
and `PNP_IOS_TEAM` (an Apple developer team identifier) make it build for `iphoneos` with
automatic signing, install and launch through `devicectl`, and reach the fixture server at
the host's LAN address (`PNP_IOS_HOST`). It needs a signing identity and an Apple ID in
Xcode, and therefore a person at the machine.
