# Conformance

The prover's proofs verify under Midnight's unmodified verifier keys, and the same input
gives the same proof bytes on every host and backend. This page says what that means, how
it is checked and where the checks stop. Read it before you rely on the proofs.

## Compatibility with Midnight's verifiers

- A proof is accepted by the unmodified verifier of its proof line, `midnight-proofs` 0.7
  or 0.8, and each built-in circuit's proof is accepted by the verifier key the network
  publishes for it.
- A proven transaction applies to the ledger's state under the ledger's own checks.
- Both hold for ledger 9, the ledger of every public Midnight network, and for ledger 8,
  kept as legacy for local networks.

The prover also verifies every proof against its circuit's verifier key before it returns
it, so a wrong key or witness fails in the prover and not on the network.

## Reproducible bytes

The same circuit, witness and seed give the same proof bytes:

- across repetitions, processes and thread counts;
- on the resident prover, which holds every column in memory, and on the paged prover, at
  any block size;
- with the scratch in the RAM tier or in a file, under every sealing policy and cipher;
- after a proof killed at a checkpoint is resumed;
- on the CPU and on any GPU backend;
- natively, in WebAssembly with one thread or many, on Android and on iOS.

This is a property of seeded test runs. Seeded proving is for tests only. A production
proof always draws fresh randomness from the operating system and is not compared with
anything. The seeded entry points exist only for the test suite and for measurements, and
only behind the `seeded-for-tests` feature of the Rust crates (`pnp-tx`, `pnp-tx-v9` and
`pnp-ffi`). A build without the feature has no seeded path at all, and the WebAssembly
module that the npm packages ship is built without it. Never pass a real witness to a
seeded entry point: its blinding is predictable, which breaks zero knowledge.

## Comparison with Midnight's prover

The proofs are not byte-identical to those of Midnight's prover, and there is nothing to
be identical to. Midnight's published prover (`midnight-proofs`) returns a different valid
proof every time it runs, even from the same seed, for two reasons:

- it places the leftover entries of a lookup table in the iteration order of a hash map;
- it samples the blinding polynomial in chunks whose size depends on the thread count.

Neither is a soundness problem, and every one of those proofs verifies. This prover fixes
both choices, which is what makes its bytes testable. The parts of Midnight's code that
are deterministic are compared directly: key generation, the evaluation domain and its
FFT, the lowered constraint system, and the witness interpreter's accept or reject result.

## How it is checked

- **Golden digests and the byte gate.** A golden is the SHA-256 of a proof made from a
  public seed, committed to the repository. The goldens were recorded from Midnight's
  published prover with the two choices above pinned, and they are the specification of
  the prover's bytes. `ci/byte-gate.sh` runs on every change, on both proof lines and at
  several circuit sizes, and fails when a digest differs from its golden. Bytes are
  compared because verification alone is too weak a check: a verifier accepts many
  proofs, so it cannot tell whether the prover computed the one it was meant to.
- **Verification.** Every golden input is proved and then verified with the proof line's
  unmodified verifier. A tampered proof must be rejected, and so must the other proof
  line's proof.
- **The built-in circuits.** The three built-in circuits are proved from preimages made by
  the ledger's test utilities, with the network's keys and SRS, and verified under the
  published verifier keys.
- **The ledger's check of proven transactions.** Transactions of both ledger epochs are
  walked by the ledger's own code with this prover as the provider. The proven bytes are
  then applied to the ledger's state with the ledger's checks.
- **The proof server's wire format.** `pnp-proof-server` answers what Midnight's proof
  server answers. Its requests and responses are pinned as fixtures recorded from
  Midnight's proof server and checked for drift against it.
- **Every host.** The same seeded fixtures run through each host's entry point and must
  give the native bytes: WebAssembly in Node, the extension in a real Chrome, an Android
  emulator, an iOS simulator and the packed npm packages.
- **GPU backends.** A differential suite compares each backend with the CPU on the call
  shapes the prover issues, and deliberately broken variants of a backend must be caught.
  At run time a GPU is used only after
  [a probe](architecture/gpu.md#choosing-between-the-gpu-and-the-cpu) finds it exact.
- **Test data from public inputs.** The fixtures are generated from Midnight's code and
  data, and each file is checked against a size and a SHA-256 kept in the repository.

[Building](building.md#goldens-and-the-byte-gate) has the files, the commands and the
rules for changing a golden.

## Limits of the checks

The checks above cover the circuits, sizes and hosts in the test suite. They are not a
complete map of what the prover's behaviour is checked for: which cases they reach and
which they miss has not been worked out in full, and the project has not had an
independent review or audit. Read them as evidence that the prover agrees with Midnight's,
not as a guarantee. [Security](security.md) gives the project's status.

## If you see a mismatch

If a proof from this prover is rejected on the network, or two hosts give different bytes
for the same seeded input, report it. [Security](security.md#reporting-a-problem)
says how.
