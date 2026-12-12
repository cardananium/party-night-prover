# Getting started

Party Night Prover proves Midnight transactions on the user's own device, inside a memory
budget you set. An unproven transaction goes in and a proven one comes out. Pick the guide
for your host; each one takes you from an empty project to that call.

| Host | Package | Guide |
| --- | --- | --- |
| A native program or service, or a replacement for Midnight's proof server | the Rust crates, built from the [repository](https://github.com/cardananium/party-night-prover) | [Rust](rust.md) |
| A React Native wallet on iOS or Android | [`@cardananium/prover-react-native`](https://www.npmjs.com/package/@cardananium/prover-react-native) | [React Native](react-native.md) |
| An iOS app in Swift | the Swift package `https://github.com/cardananium/party-night-prover` | [Swift](swift.md) |
| An Android app in Kotlin | `prover-android-<version>.aar` from the [latest release](https://github.com/cardananium/party-night-prover/releases/latest) | [Kotlin](kotlin.md) |
| A web page | [`@cardananium/prover-web`](https://www.npmjs.com/package/@cardananium/prover-web) | [Browser](browser.md) |
| A Chrome extension (Manifest V3) | [`@cardananium/prover-chrome`](https://www.npmjs.com/package/@cardananium/prover-chrome) | [Chrome extension](chrome-extension.md) |
| A C or C++ program | the C library, built from the [repository](https://github.com/cardananium/party-night-prover) | the [C ABI reference](../api/c-abi.md) and the C library's [README](../../rust/crates/host/pnp-ffi/README.md) |

## What goes in and what comes out

The input is the serialised unproven transaction that the wallet SDK already has: the
bytes of `UnprovenTransaction.serialize()` (`tagged_serialize` of a transaction whose
proofs are still preimages). The output is the same transaction with its proofs, also
serialised, and **unsealed**. Binding it is the wallet's step, as it is after Midnight's
proof server. The prover does not sign, submit or store the transaction.

The unproven transaction carries the private witness of each proof, so treat it as secret
input (see [Security](../security.md)). The keys the prover uses are public: the circuits'
proving and verifier keys.

Every proof is made with fresh randomness from the operating system and checked against
its circuit's verifier key before it is returned, so a wrong key fails in the prover and
not on chain. Two calls on the same bytes return two different proven transactions, and
both are accepted. [Conformance](../conformance.md) says what is held fixed and what is
not.

## The ideas every guide uses

**The memory budget.** You set it, and a proof stays inside it, whatever the circuit's
size. What does not fit in memory is paged to scratch files on the device; this is the
*paged prover*, which [Architecture](../architecture/paged-prover.md) explains. When the
largest circuit of a transaction cannot run inside the budget, the call is refused before
any work starts, and the error names the circuit. Leave the budget unset and the host
picks one from what the device reports.

**The scratch ceiling.** A large circuit's scratch is far bigger than the memory
budget. The *scratch ceiling*, `scratchLimitBytes` (`scratch_limit_bytes` in Rust and C),
is the most the proofs may put on the device at once. A transaction that does not fit is
refused before the first proof starts. See
[the scratch ceiling](../configuration.md#15-the-scratch-ceiling-of-a-transaction).

**Scratch encryption.** The scratch is sealed by default, under a key that exists only in
memory, and you do nothing for this. [Security](../security.md) says what it protects and
what it does not.

**The network setting.** A *network* names an artefact manifest and the transaction format
that goes with it, so the setting selects the ledger epoch. `"ledger-9"` is the default and
the ledger of every public Midnight network. `"testnet-02"` selects ledger 8, which is
legacy and meant for local networks. The chain ID stays in your transaction.
[Networks and artefacts](../networks.md) has the details.

**Artefacts.** The built-in circuits' keys and the structured reference string (SRS) are
public files, the *artefacts*. Every file is checked against a SHA-256 pinned in the
manifest before it is kept. In the JavaScript packages and in React Native, `Prover.create`
downloads them on first use, and later calls work offline. In Rust and C you fetch them
once, with `pnp-artefacts` or `pnp_artefacts_fetch`, and in Swift and Kotlin with
`ArtefactFetch.fetch`. The circuits of your dApp's contracts
are different: you pass their keys to each call, or register them once with the key
manager.

**Control of long calls.** Every host can cancel a proof, give it a deadline and report
its progress. It can also estimate the time and memory a transaction needs before it
starts. None of this changes the proof's bytes.

## Before you start

- **Network.** Read [Networks and artefacts](../networks.md) once, to know which network
  string and which artefact source your application needs.
- **Disk.** The built-in circuits take about 30 MiB. The key index installed for
  each of them comes on top, about half a GiB in all at the defaults. A contract circuit
  at a larger `k` needs its SRS, which grows as `2^k * 192` bytes, and a very large
  circuit needs far more scratch. See [Configuration](../configuration.md).
- **Stability.** The project is a 0.x preview, and interfaces may change between
  releases. Tuning options under an `unstable` subpath are outside semantic versioning.
