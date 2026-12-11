# Security

## Status

Party Night Prover is experimental. It has not had a security audit, and that includes
the XChaCha20-Poly1305 implementation written for this project, which seals the scratch in
browsers and on aarch64 without AES: it has not been externally reviewed. The project is
provided as is, without warranty of any kind, as the "AS IS" clause of its
[Apache-2.0 licence](../LICENSE) says. The authors accept no liability for its use. Use it at
your own risk.

## Reporting a problem

If you find a problem, please [open an issue](https://github.com/cardananium/party-night-prover/issues/new).
If it should not be public, use GitHub's private vulnerability reporting instead: open the
repository's Security tab and choose "Report a vulnerability".

## What to know before you integrate

- **The witness stays on the device.** The library sends no witness anywhere. It makes
  network requests only to fetch public artefacts, and it has no automatic remote proving
  fallback.
- **Proofs use the operating system's randomness.** Seeded proving is for tests only. A
  production proof draws its randomness from the operating system, and no public API takes
  a seed for bytes you supply: not the C ABI, Swift, Kotlin, React Native or the browser
  packages, and not the Rust crates unless they are built with the `seeded-for-tests`
  feature, which is for tests and measurements. The few seed options that remain (the web
  package's `unstable.seed`, the React Native `testing` fixtures) belong to the test stand
  and the measurement builds, and a shipped module or library refuses them. A seeded
  proof's blinding is predictable, so never give one a real witness.
- **The scratch is sealed by default.** What the prover writes to disk or to browser storage
  is encrypted and authenticated, under a key that by default lives only in memory for the
  session. An application can supply its own key, keep one for a resumable session, or turn
  sealing off for storage it already trusts.
  [Sealing](architecture/paged-prover.md#sealing) has the details.
- **Artefacts are pinned.** The SRS, the proving and verifier keys and the circuit
  descriptions are fetched with a pinned SHA-256 and length, and a file that does not match
  is refused. Keys that an application supplies are the application's to pin.
- **Every proof is verified before it is returned.** It is checked against the circuit's
  verifier key, so a wrong key or witness fails inside the prover.
- **Not protected:** the memory of a running proof, which is not locked and may reach swap or
  a dump; side channels, because nothing is constant-time; and a compromised device,
  operating system or browser. `pnp-proof-server` has no authentication or TLS; see
  [Networks and artefacts](networks.md#security).
