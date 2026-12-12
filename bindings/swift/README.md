# PartyNightProver, the Swift package

> **Status: experimental.** Party Night Prover is a 0.x preview and has not had a security
> audit. It is provided as is, without warranty, and the authors accept no liability for its
> use: use it at your own risk. Report a problem as a GitHub issue or through the repository's
> private vulnerability reporting
> ([Security](https://cardananium.github.io/party-night-prover/docs/security/)).

`PartyNightProver` is the Swift API of the Party Night Prover for iOS apps. It proves Midnight
transactions on the phone, inside a memory budget you set.
[The Swift guide](../../docs/getting-started/swift.md) shows how to use it, from installing the
package to a proven transaction.

| Type | What it is |
| --- | --- |
| `TransactionProver` | An unproven Midnight transaction in, a proven one out, blocking or `async`. |
| `ArtefactFetch` | Fetches the built-in circuits' keys and the SRS, verified against pinned SHA-256s. |
| `Network`, `Ledger` | Ledger 9 by default, ledger 8 when named. |
| `Gpu` | The GPU backend that the device's probe selects. |
| `NativeProver` | Experimental: proves a single circuit. |

## Use it

1. Add the package by its repository URL and depend on the library product `PartyNightProver`.
   The C library comes with it as a prebuilt binary; the app's build needs no Rust toolchain.
2. Fetch the artefacts with `ArtefactFetch.fetch(into:)`.
3. Create a `TransactionProver` over that directory and call `proveTransaction(_:keys:)`: with
   `await` in async code, or off the main thread when it is blocking.

The guide has the code for each step.

The guide covers the [async calls, cancelling and progress](../../docs/getting-started/swift.md#async-calls),
[the memory budget and the scratch](../../docs/getting-started/swift.md#the-memory-budget-and-the-scratch)
and [pausing in the background](../../docs/getting-started/swift.md#pause-and-the-background).
[Configuration](../../docs/configuration.md#16-swift-partynightprover) lists the parameters of
`TransactionProver`.

## What is where

The rest of this README is for work on the package itself: its layout, how it is built and
tested, and how it is released.

| path | what |
| --- | --- |
| [`../../Package.swift`](../../Package.swift) | the manifest (SwiftPM reads a package from the repository root only) |
| `Sources/PartyNightProver/` | the Swift API over [`pnp.h`](../../rust/crates/host/pnp-ffi/include/pnp.h), the privacy manifest (`PrivacyInfo.xcprivacy`) and the prebuilt Metal libraries (`MetalProfiles/`, with `SOURCES.sha256`) |
| `Tests/PartyNightProverTests/` | the tests: the networks, the fetch beside URLSession, the ledger 9 path, ledger 8 named, the GPU's selection, the deadline and the controls, the async calls (cancelling, progress, the queue, the pause in the background), the bundled Metal libraries, the byte gate |
| `DeviceTestHost/` | an XcodeGen spec of the app that hosts the same tests on an iPhone (Xcode runs a package's tests on a device only inside a host application) |
| `Pnp.xcframework` | not in git: what `scripts/build-xcframework.sh` builds for local development |

## The package's shape

- **Two targets and a product.** The binary target `Pnp` is `Pnp.xcframework`. It holds
  `libpnp.a` (`rust/crates/host/pnp-ffi` as a static library) for `ios-arm64` and
  `ios-arm64-simulator`, with `pnp.h` and the module map of the `Pnp` clang module. The Swift
  target `PartyNightProver` imports `Pnp` and re-exports it, because its types and codes are
  part of the API. The target's `linkerSettings` name the system libraries the archive needs.
  The product is the library `PartyNightProver`.
- **The binary comes from the release.** An app that depends on the package by its URL gets
  `Pnp.xcframework.zip` from the GitHub release of the version it resolves. SwiftPM checks the
  archive against `releaseChecksum` in `Package.swift`. Nothing is built at the app's build
  time, and no Rust toolchain is needed there.
- **Local builds take precedence.** `Package.swift` takes the first of: the directory named by
  `PNP_PREBUILT_DIR`, `bindings/swift/Pnp.xcframework`, the release archive.
  [Building](../../docs/building.md#the-swift-package) describes the two cautions: that
  `PNP_PREBUILT_DIR` replaces the binary of whatever resolves the package, and SwiftPM's manifest
  cache.
- **No published binary, no silent fallback.** Until a release records its checksum, the
  manifest refuses to resolve the remote binary. Its message says how to build one.
- **Resources.** The Swift target's resource bundle carries `PrivacyInfo.xcprivacy` and the five
  Metal libraries for iPhones, which `Gpu` hands to the C library before the first selection.
  `SOURCES.sha256` records the compiler that built them and, per library, the source's
  fingerprint and the library's SHA-256; every run of the script, CI and the tests check both.
  The libraries are committed, not built by the release, because SwiftPM takes a package's
  resources from its source tree at the tag. The iOS jobs therefore pin the Xcode that built them
  (`XCODE_VERSION`), which is also the one a release's checksum depends on.
- **iOS only.** There is no macOS slice, so `swift build` on a Mac does not build the package.
  The tests run in an iOS simulator or on an iPhone, through `xcodebuild`.
- **No debug symbols and no paths of the build machine in the binary.** Every slice is stripped
  of debug sections, the source paths that rustc writes into panic locations are remapped
  (`scripts/path-remap.sh`), and the build fails if a debug section or a path of the build machine
  is left. `--zip` makes the archive deterministic, so the same slices give the same checksum on
  any machine ([Building](../../docs/building.md#the-swift-package)).

## Build and test

```sh
scripts/build-xcframework.sh --bench    # the measurement build, with the embedded fixtures
scripts/test-swift-package.sh --strict  # in the first available iPhone simulator
scripts/test-swift-package.sh --device  # on a paired iPhone, signed for PNP_TEAM (needs XcodeGen)
```

### What the tests do

The tests are described in [Building](../../docs/building.md#the-swift-package). The digests
and fixtures they carry are held to the repository's files wherever the tests can read the
repository: on the Mac and in the simulator.

With `--output DIR`, the proven ledger 9 transaction is written to
`DIR/ledger9-shielded-transfer.proven` (from a device, it is copied out of the host app's
container). The ledger's state application accepts it:

```sh
cd rust
cargo run --release -p pnp-ledger9-fixtures --example verify -- \
  shielded-transfer DIR/ledger9-shielded-transfer.proven
```

### On a device

The device host's bundle identifiers are `com.cardananium.prover.testhost` and `.tests`. Set
`PNP_BUNDLE_PREFIX` for a team that registers its own.

A device run carries both networks' deployed sets in the host's bundle (about 49 MB, copied
from the Mac's artefact cache), so the phone needs no network for them. With
`PNP_ARTEFACT_SOURCE=network` the host carries none, and the phone fetches both sets from their
sources into an emptied cache, as an app does.

The developer certificate must be trusted on the phone once (Settings → General → VPN & Device
Management), and the phone must be unlocked when the run starts. Deleting the host app takes
that trust with it when it was the developer's last app on the phone. The next run's launch
then fails until the trust is given again.

### The pause check on a device

The pause in the background follows the app's life cycle, so the check is a UI test on a phone:

```sh
scripts/test-swift-package.sh --device --pause-check --prebuilt DIR
```

The test starts the check app (`DeviceTestHost/PauseCheck`), which proves an embedded fixture at
seed 42 fifteen times through the async API, presses Home, waits six seconds and brings the app
back. The app samples the library's progress state itself while it is in the background and shows
its verdict (`RESULT PASS` or `RESULT FAIL`, with the timeline) once it is active again. The
verdict requires that:

- a proof was in flight when the app entered the background;
- the library reported `PNP_PROGRESS_PAUSED` within three seconds, and the proof's `bytes_done`
  did not move once the park had settled;
- the proof ran again after the app was active, with `ms_paused` covering most of the time in
  the background;
- every proof is the golden digest of the fixture at seed 42.

With `--output DIR` the verdict is copied to `DIR/pause-check.txt`. The phone must be unlocked and
stay so. `--build-only` builds with no phone, and `--no-build` then runs what was built. The check
app has the test host's bundle identifier and replaces it on the phone, because a free developer
profile lets a phone hold three apps; the next run of the package's tests installs the host again.

### The fetch test

`FetchTests` fetches one small SRS file from both networks' hosts, through the library and
through URLSession, from the same URL. It records both results (with `--output DIR`, in
`DIR/fetch-beside-urlsession.txt`).

- If the system reaches the file and the library does not, the fault is the library's, not the
  phone's network, and the test fails.
- If neither reaches either host, it is an outage, and the test is skipped with that reason.

It is the one test that needs the internet; `PNP_TEST_NETWORK=0` leaves it out.

## Releasing

`Package.swift` at the tag must already name the release's archive, and SwiftPM reads `v` tags
as versions. So the steps go in this order:

1. **The checksum, before the tag, from CI.** Run the nightly workflow on the commit to
   release (by hand: Actions, nightly, Run workflow). Its `ios-packages` job builds the release
   archive on the same runner image as the release workflow, prints its SHA-256 in the job's
   summary and uploads it as the artifact `swift-archive-<commit>`. Two CI builds of one commit
   give the same bytes. A build on another Mac does not, even with the same Xcode: the C
   objects' debug information records the Xcode path, which shifts the stripped objects'
   sections, and the object names carry a hash of the source paths. So take the checksum
   from CI, not from `scripts/build-xcframework.sh --zip` on a workstation.
2. **The checksum commit.** In `Package.swift`, set `releaseVersion` and `releaseChecksum` to
   that version and digest. The version is written without the `v`. There is one version for
   every package of the project, and the first is `0.1.0`. This commit changes `Package.swift`
   only, so the archive's code is its code.
3. **The tag.** Push `v<version>` on that commit. The release workflow builds the archive again
   from the tag, and `scripts/ci/check-swift-release.sh` stops the release unless the tag, the
   archive's checksum and `Package.swift` agree. The workflow then creates a draft GitHub
   Release with `Pnp.xcframework.zip` under
   `https://github.com/cardananium/party-night-prover/releases/download/v<version>/Pnp.xcframework.zip`
   and its line in `SHA256SUMS`.
4. **Publish the draft.** Never publish a release, or upload its archive, before the tag exists:
   GitHub would create the tag on the default branch's head, the commit with the placeholder.
5. **Check from outside.** A new app that depends on the tag
   (`.upToNextMinor(from: "<version>")` for 0.x) resolves the package, downloads the archive and
   builds for a device and for the simulator.
