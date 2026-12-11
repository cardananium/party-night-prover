# pnp-artefacts: where the keys come from

The deployed circuits' artefacts as a library: the network's manifest with a pinned
SHA-256 per file, a fetcher that resumes and verifies, a resolver over the cache, and the
key index installed beside each proving key. A wallet needs the same four things on a
phone, in a browser and on a desktop, and this crate (with its browser twin in
`packages/core/src/pnp-loader.mjs`) is where they live:

| piece | native (this crate) | browser (`packages/core/src/pnp-loader.mjs`) |
| --- | --- | --- |
| the manifest | `Manifest::for_network("ledger-9" | "testnet-02")`, embedded JSON | `MANIFESTS` / `manifestFor(network)`: the same JSON, generated into `packages/core/src/manifests.mjs` by `manifests/to-mjs.mjs` and pinned to it by `e2e/node/tests/artefacts.test.mjs` |
| the fetch | `Fetcher { cache, source }`: `Range` resume into `<path>.part`, SHA-256 over the whole file, rename on match, a mismatch refused by name | `fetchArtefacts({network, source, store, ids})` over `fetchToBlob` / `streamToBlob` into the store, the digest on the streamed bytes, `Range` resume from the blob's length |
| the source | `default_source_for(manifest)`, `HttpSource::new(base)`, `DirSource`, or your own `impl Source` | `source`, a base URL, and `fetchImpl`, the fetch |
| the resolver | `Artefacts`, a `transient_crypto::proofs::Resolver`; `external_resolver(Supplied)` has the shape of the ledger's `external_resolver` | `resolveKeys({artefacts, supplied})`, then `resolve(location)` |
| the key index | `Artefacts::install_key(location)`: the paged install beside the artefact, in the layout `pnp_context_prepare` reopens (`index_reused = 1`) | the `install(entry, id)` hook, or `Pnp.fetchArtefacts({installTo})`, then `installKey` |

Nothing here proves, and nothing here seeds a random generator. The cache holds public
parameters and keys only: no witness, no proof, nothing private.

```rust
let a = Artefacts::new("ledger-9")?;                         // the default cache directory
let f = Fetcher::new(a.cache.clone(), default_source_for(a.manifest));
f.fetch_deployed(a.manifest)?;                              // 3 SRS + 3 x 3 key files, resumable, verified
a.install_keys(None)?;                                      // the key index per proving location
let r = midnight_ledger::prove::Resolver::new(zswap, dust, a.external_resolver());
```

```sh
cargo run --release -p pnp-artefacts --example fetch -- --manifest            # the ledger-9 manifest (the default network) as a table
cargo run --release -p pnp-artefacts --example fetch -- --install             # the deployed set into the cache, then the indexes
cargo run --release -p pnp-artefacts --example fetch -- --status              # what the cache holds; nothing is fetched
cargo run --release -p pnp-artefacts --example fetch -- --network testnet-02 --manifest   # ledger 8 (legacy): the table below
cargo test --release -p pnp-artefacts                                         # the gate: a local fixture server, no network
```

The cache directory is `MIDNIGHT_PP` when set, else `midnight/zk-params` under
`XDG_CACHE_HOME` or `~/.cache`. `MIDNIGHT_PARAM_SOURCE` overrides the source with another
HTTP base or a local directory. Both are listed in
[docs/configuration.md](../../../../docs/configuration.md#2-environment-variables).

## The networks

A network is one manifest. `ledger-9` is the ledger 9 line (generation 10 key files under
`zswap/10` and `dust/10`), the line of every public Midnight network and the fetch
example's default; `testnet-02` is the ledger 8 line (`midnight-ledger 8.1.0`, generation 9,
under `zswap/9` and `dust/9`), legacy, for local networks. An unknown network is an error,
never a guess.

### `ledger-9`

`ledger-9` selects the published `midnight-ledger-v9 1.0.1` artefacts in
[`manifests/ledger-9.json`](manifests/ledger-9.json). Its source is
`https://srs.midnight.network`; `default_source_for` and the fetch example use the
selected manifest's source.

The ledger's `midnight-ledger-static 10.0.0` names generation 10: built-in locations
resolve below `zswap/10` and `dust/10`. All SRS pins for k = 10 to 25 and the Zswap key
bytes are shared with generation 9. Dust's prover, verifier and IR changed; the three new
pins and lengths come from the published ledger crate's static files and the matching
downloaded prover. The Dust key remains k = 13 and uses the retained ZKIR2 proof line.

```sh
cargo run -p pnp-artefacts --example fetch -- \
  --network ledger-9 --keys --k 11,12,13,14,15
cargo run -p pnp-artefacts --example fetch -- \
  --network ledger-9 --install
```

The first command includes the k = 11 SRS needed by the synthetic ZKIR3 `count`
fixture. A dApp supplies its own contract prover, verifier and IR bundle; it is not a
built-in location in this manifest. The ledger 9 transaction engine accepts both proof
lines and uses their separate index digest domains. The index installer in this crate
handles the manifest's retained built-in keys, including the legacy `ir-source[v2]`
framing; current contract indexes are handled by the transaction engine.

`tests/ledger9.rs` fetches the twelve files in the deployed set from a local mirror,
checks their pins, installs Dust, reopens the same index, and verifies that a second
fetch transfers no bytes. Run it with `PNP_LEDGER9_ARTEFACTS` naming a complete
generation 10 cache. The transaction and browser proof and state gates live in
[`pnp-ledger9-fixtures`](../../test/pnp-ledger9-fixtures/README.md) and
`rust/crates/web/pnp-wasm/src/tx_v9.rs`.

### The `testnet-02` manifest (ledger 8, legacy, for local networks)

Each pin is the SHA-256 of the file as published, and every one equals upstream's own
pin: the SRS pins in `midnight-base-crypto 1.0.0` (`src/data_provider.rs`,
`EXPECTED_DATA`), the key pins in `midnight-ledger 8.1.0` (`static/dust/*.sha256`) and
`midnight-zswap 8.1.0` (`static/*.sha256`). The manifest pins all sixteen SRS files
(k = 10 to 25) and all twelve key files.

| bucket path | what | bytes | sha256 |
| --- | --- | ---: | --- |
| `bls_midnight_2p10` | SRS k=10 | 196,996 | `46b2290933cbed4c378889e4ba971f1a92888331ffb09466acd4ff61a1e2cb42` |
| `bls_midnight_2p11` | SRS k=11 | 393,604 | `9901589d7956ff58be0d85569b2f455b77b58c3758026ffb5bbe4807000b96d1` |
| `bls_midnight_2p12` | SRS k=12 | 786,820 | `ef08eb3fcf62df8f72c515cffa027e681808b530cb016eea104115545ef6d5c8` |
| `bls_midnight_2p13` | SRS k=13 | 1,573,252 | `d3324910969c4cc54143b8045b649e5c3a4bd5fb7b8f85fe1b770f640ce1c803` |
| `bls_midnight_2p14` | SRS k=14 | 3,146,116 | `fc253016885ec830e97808c9ec920bb5cab5c21af590380a6cb5eb0538e2b244` |
| `bls_midnight_2p15` | SRS k=15 | 6,291,844 | `724c7c3d779148bb113c7ee9c034b2f27db16e6bdf315fde90105a9bad00b1de` |
| `bls_midnight_2p16` | SRS k=16 | 12,583,300 | `09c877216d6589b370263e18af40a030a901b41a7a7c37ef58c9901db41f05c6` |
| `bls_midnight_2p17` | SRS k=17 | 25,166,212 | `4a9ef6c7c0619aab74eede44b13e753e3ba54508a02dd3b7106a949aabb73b74` |
| `bls_midnight_2p18` | SRS k=18 | 50,332,036 | `e8436dc5d8b598f169c127c745135d889744007e6d384ff126df8d1332522f86` |
| `bls_midnight_2p19` | SRS k=19 | 100,663,684 | `8e8dc15c4362f05c912f1e770559a3945db3e58a374def416ed5d3e65ad5b10e` |
| `bls_midnight_2p20` | SRS k=20 | 201,326,980 | `1cc62978558fdc1e445cd70cfd9a86ec3c2e2151b6d74811232d37faf9133ff1` |
| `bls_midnight_2p21` | SRS k=21 | 402,653,572 | `9cf1644a87f0f027ae5fc6278f91d823a6334ff3e338a29e2f2ef57d071ed64d` |
| `bls_midnight_2p22` | SRS k=22 | 805,306,756 | `e8ad5eed936d657a0fb59d2a55ba19f81a3083bb3554ef88f464f5377e9b2c2f` |
| `bls_midnight_2p23` | SRS k=23 | 1,610,613,124 | `09399d05f9f50875dfdd87dc9903d40c897eaafa9ec8cbb08bace853ecc36c0c` |
| `bls_midnight_2p24` | SRS k=24 | 3,221,225,860 | `b0e6fa7a4ab4a79a1e6560966f267556409db44bab6d5fab3711ad6c6b623207` |
| `bls_midnight_2p25` | SRS k=25 | 6,442,451,332 | `3289a751c938988cd2f54154d8722d1eda2cd11593064afdde82099b24ff4a58` |
| `zswap/9/spend.prover` | midnight/zswap/spend (k=15) | 11,020,001 | `19d234b5c68b7212ad6b0ec9334a95594748154128f3704eb576bcc843cc5c45` |
| `zswap/9/spend.verifier` | midnight/zswap/spend (k=15) | 2,311 | `544554effd7ae9fb9063be52a9ec2a986756301071fcd97bb4598fb45a335658` |
| `zswap/9/spend.bzkir` | midnight/zswap/spend (k=15) | 1,294 | `7cb5bbcf67cb212a3336fb439a77e8f32f0aa8a56185c8e1247d6cbfc7300205` |
| `zswap/9/output.prover` | midnight/zswap/output (k=14) | 5,730,182 | `d992b04f13c3fd432f55fb8bfe6466d87bc181f1a2acf233ec228030bbdd4ed8` |
| `zswap/9/output.verifier` | midnight/zswap/output (k=14) | 2,311 | `72e8074856f2f5c504ade25a86a2b8902c64aeb9497c4c8e6b26dea842a0ab08` |
| `zswap/9/output.bzkir` | midnight/zswap/output (k=14) | 494 | `91dc8b401dd8385e8d29eaac018c70b578505f48c7952452ef319bc397fa1f1b` |
| `zswap/9/sign.prover` | midnight/zswap/sign (published, not proved with) | 2,814,823 | `fe7268dd2bdd107f862f881ac3c5bc71a6df77ce80bfed51cf71514648e660e0` |
| `zswap/9/sign.verifier` | midnight/zswap/sign (published, not proved with) | 2,023 | `e39a727caa0de167e6dd6122a9e3b758fecf48f9093ab77c0309648de8ce07e1` |
| `zswap/9/sign.bzkir` | midnight/zswap/sign (published, not proved with) | 114 | `37ea2094516e145a738126307cf92bd293f7cb524b1ccd49fa6f3225a9ec3a50` |
| `dust/9/spend.prover` | midnight/dust/spend (k=13) | 2,175,671 | `996602da7ca386284e656c78ea03e55bffdba29475e6a67965c50de05e13efc2` |
| `dust/9/spend.verifier` | midnight/dust/spend (k=13) | 1,351 | `3f1569ebcab0655c5c145b28947c74edc4e3f5c6b276e4404b661cf0905b49d3` |
| `dust/9/spend.bzkir` | midnight/dust/spend (k=13) | 2,555 | `904181287e75b0fb596ba5fcc116c882ee5d28e3115304c93ebd913722ce5841` |

The SRS length is `4 + 2 * 2^k * 96 + 384` bytes; the manifest carries it, and a wrong
length is a mismatch before any hashing.

## What the tests hold (`tests/fetch.rs`, `e2e/node/tests/artefacts.test.mjs`)

Against a local HTTP fixture server over copies of the deployed set (a
`std::net::TcpListener` in Rust, `node:http` in Node; nothing leaves `127.0.0.1`): the
twelve files resolve from an empty cache and hash to their pins; a connection cut at
700,000 bytes leaves exactly those on disk and the next call resumes with
`Range: bytes=700000-`, transferring only the rest; one flipped byte is refused by name
(`dust/9/spend.prover ... refused`) and leaves nothing; a wrong file under its final name
is refused, kept and never refetched (the request log does not move); the key index
installs beside the fetched `dust/9/spend.prover`, `pnp_context_prepare` reopens it
(`index_reused = 1`) and the seeded dust/spend proof through that context equals
`goldens/deployed.txt` at seed 42. Seeded proving is for tests only: the seeded path is
`pnp::context_prove_seeded`, a conformance fixture that exists only with the
`seeded-for-tests` feature of `pnp-ffi`; every production proving entry draws from
operating-system randomness.

The browser's deployed built-in keys use `pnpw_key_install` / `pnpw_key_open` and
attached index slots. Current ledger 9 contract contexts install and reopen their paged
indexes through the same host's attached slots.

## The HTTP client

`reqwest 0.12` is already an unconditional dependency of `midnight-base-crypto 1.0.0`
(its `data_provider.rs` is the proof server's own fetcher), so every build that resolves
a deployed key carries it with `rustls-tls-native-roots` and `stream` and tokio
`rt`/`net`/`time`. This crate reuses exactly those features, with no `blocking` feature
(it would recompile reqwest for the mobile static library), and bridges the async client
to a synchronous `Read` through one thread per open with a current-thread runtime of its
own, which is safe whether or not the caller is inside tokio.

On iOS (and Apple's other systems but macOS) the client takes its own TLS configuration:
the server's certificate goes to the system's trust evaluation (Security.framework's
`SecTrust`, through `rustls-platform-verifier`, already in the lock under the ledger 9
line's reqwest 0.13), with the crypto provider reqwest would take. `rustls-native-certs`
reads the roots through Security.framework on macOS only and elsewhere looks for OpenSSL's
files (`/etc/ssl/certs`), which an iOS app does not have and an iOS simulator finds empty
on the Mac, so every HTTPS fetch on an iPhone failed at the handshake (an unknown issuer)
until 2026-12.

On Android the client takes its own TLS configuration as well: the roots are the system's
CA certificates, read from `/apex/com.android.conscrypt/cacerts` (the Conscrypt module,
updatable, Android 14 and later) or else `/system/etc/security/cacerts`, one PEM file per
certificate, once a process, and rustls verifies against them. No roots at all refuse an
`https` source before a connection; a plain-HTTP source (a LAN mirror) needs none.
`rustls-native-certs` asks `openssl-probe`
there, whose paths (OpenSSL's, Termux's) a device does not have, so every HTTPS fetch on
Android failed with an unknown issuer until 2026-12. These are the CAs an app trusts by
default, as Conscrypt builds them: a system CA the device's user switched off in Settings
is left out, and user-added CAs, which an app targeting Android 7 or later trusts only
when its network security configuration says so, are not read (nor is that
configuration). The artefacts' integrity does not rest on the connection: every file is
checked against the manifest's pinned SHA-256.

A failed request's message carries the whole error chain under reqwest's own line: the
name lookup, the connection, the handshake, the certificate's reason.
