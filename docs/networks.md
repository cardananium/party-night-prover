# Networks and artefacts

Use this page to choose the `network` setting for your application and to plan for the public
files a proof needs, the *artefacts*: how large they are and where they are fetched from. It also
covers `pnp-proof-server`, which stands in for Midnight's proof server.

## Ledger epochs

The prover supports two epochs of Midnight's ledger, which differ in their transactions, the key
generations of their circuits and the proof systems behind them. Ledger 9 is the default and the
ledger of every public Midnight network (mainnet, preview and preprod). Ledger 8 is legacy, for
local networks. The *network* setting chooses the transaction format and the artefact manifest. It
is not a chain selector: the chain ID stays in the transaction, and your wallet and node decide
which chain it is for. An unknown network string is an error.

| | Ledger 9 (the default) | Ledger 8 (legacy) |
| --- | --- | --- |
| Midnight's proof server | `proof-server` 9.x | `proof-server` 8.1.x |
| Network setting | `"ledger-9"` | `"testnet-02"` |
| Built-in key generation | 10 (`zswap/10`, `dust/10`) | 9 (`zswap/9`, `dust/9`) |
| Proof line of the built-in circuits | 0.7 | 0.7 |
| Proof line of contract circuits | 0.7 or 0.8, by the circuit's IR: ZKIR 3 and the newest ZKIR 2 minor version are on 0.8 | 0.7 |
| Rust crate | `pnp-tx-v9` | `pnp-tx` |
| Swift | `Network.ledger9` (the default) | `Network.testnet02` |
| Kotlin | `Network.Ledger9` (the default) | `Network.Testnet02` |

Ledger 9 is the default of the `network` option of every package, of the fetch example's
`--network` and of the proof server's `--ledger`. In Rust the crate is the choice. In C it is
`PnpTxConfig.ledger`, and you must pass `PNP_LEDGER_V9`: a zero field, like a config of ABI
version 1 or 2, is read as a ledger 8 call, as the ABI always has. Ledger 8 is kept for tools that
still produce its transactions and for the project's fixtures, and works wherever you name it
(`network: "testnet-02"`, `.testnet02`, `Network.Testnet02`, `pnp-tx`, `PNP_LEDGER_V8`,
`--ledger 8`). Midnight's [support matrix](https://docs.midnight.network/relnotes/support-matrix)
lists which versions of the ledger, the proof server and the SDKs go together on each network.

### Proof lines

Midnight's proving stack exists in two *proof lines*, `midnight-proofs` 0.7 and 0.8, and each
verifier rejects the other's proofs. The built-in circuits are proved on the 0.7 line in both
epochs, ledger 9's current contract circuits on the 0.8 line, and a ledger 9 transaction can
contain both. You do not choose a line: the prover picks it for each circuit from its IR and minor
version ([Architecture](architecture/transactions.md#two-proof-lines-two-ledger-epochs)).

## Artefacts

An *artefact* is a public file a proof needs: a circuit's proving key, verifier key or IR, or the
structured reference string (SRS). Artefacts hold nothing private, and every file is checked
against a SHA-256 pinned in the network's manifest before it is used
([how](architecture/artefacts-and-keys.md)).

### What a manifest lists

- **The SRS**, one file per circuit size: `bls_midnight_2p<k>` for `k = 10` to `25`, of
  `4 + 2 * 2^k * 96 + 384` bytes: 6.0 MiB at `k = 15`, 192 MiB at `k = 20`, 768 MiB at `k = 22`
  and 6 GiB at `k = 25`. The manifest carries the length, so a wrong length is a mismatch before
  any hashing. SRS files are the same in both generations.
- **The built-in circuits**, each as `.prover`, `.verifier` and `.bzkir` (the IR):
  `midnight/zswap/spend` (`k = 15`), `midnight/zswap/output` (`k = 14`), `midnight/dust/spend`
  (`k = 13`), and `midnight/zswap/sign`, which is published but not proved with. They live under
  `zswap/<generation>/` and `dust/<generation>/` in the source.

The key *generation* is 10 for ledger 9 and 9 for ledger 8. Between them only the Dust bundle
changed, so the two manifests differ in those three files, and one cache can hold both under their
own directories. Do not copy generation 9's Dust bundle under the generation 10 path: its digests
are checked, and the file would be refused.

The *deployed set* is what the built-in circuits need: their three keys' files and the SRS of
their `k`. For ledger 9 it is twelve files and 29,947,618 bytes (28.6 MiB); for ledger 8 it is
29,947,382 bytes. Every other SRS is fetched when something asks for it. A large SRS costs disk,
not memory: the paged prover streams it from its file
([Performance](performance/memory-budget.md#the-paged-prover)).

### The key index

Beside each proving key the prover keeps a *key index*, installed once from the artefact and not
downloaded ([how it works](architecture/artefacts-and-keys.md#the-key-index), [where it
lives](storage-formats.md#the-key-index)). For the built-in circuits it is about 39 MiB (Dust
spend), 132 MiB (Zswap output) and 263 MiB (Zswap spend), so about 434 MiB with the three
installed. The C library's fetch and the JavaScript packages install the indexes right after the
files, so that the first transaction does not pay for it; in Rust, `Artefacts::install_keys` or
the fetch example's `--install` does.

### Where the files come from

Each manifest names a default source:

| Network | Default source |
| --- | --- |
| `ledger-9` | `https://srs.midnight.network` |
| `testnet-02` (ledger 8, legacy) | `https://midnight-s3-fileshare-dev-eu-west-1.s3.eu-west-1.amazonaws.com` |

Every host can fetch from another source instead: an HTTP base laid out like the default bucket
(an application's CDN, a mirror on your network) or a directory laid out the same way (a bundle
the app ships). React Native, Swift, Kotlin and the browser name it with `source`, Rust with
`MIDNIGHT_PARAM_SOURCE`.

| Host | How artefacts arrive |
| --- | --- |
| Rust | `pnp-artefacts` (`Artefacts`, `Fetcher`, `default_source_for`) or the `fetch` example. The cache is `MIDNIGHT_PP`, else `$XDG_CACHE_HOME/midnight/zk-params`, else `~/.cache/midnight/zk-params`. |
| C | `pnp_artefacts_fetch` and `pnp_artefacts_fetch_srs` into a directory you name, then `pnp_set_artefact_dir`. |
| React Native | `Prover.create` fetches into `cacheDir` (default `<files dir>/zk-params`); `fetchSrs(k)` adds an SRS. |
| Swift | `ArtefactFetch.fetch(network:into:source:)` into a directory you name (Application Support keeps it across Caches purges), then `TransactionProver(network:artefactDir:)`; `ArtefactFetch.fetchSrs(k:)` and `deployedSet(network:)`. |
| Kotlin | `ArtefactFetch.fetch(into, network, source, progress)` (suspending; `TransactionProver.fetchArtefacts` calls it) into a directory you name (`noBackupFilesDir` keeps it across purges of `cacheDir`), then `TransactionProver(context, network, artefactDir)`; `ArtefactFetch.fetchSrs(k, into)` and `deployedSet(network)`. |
| Browser and extension | `Prover.create` fetches into OPFS; `fetchArtefacts({ paths })` adds an SRS. |

All fetchers resume an interrupted transfer with `Range` into `<path>.part`, hash the whole file
as it streams and give it its final name only on a match. A mismatch is refused with an error that
names the file and is not fetched again silently, because deleting is the application's decision.
A verified cache costs no bytes on the wire, so a host works offline once the set is there. A
browser under cross-origin isolation (`require-corp`) needs the mirror to answer cross-origin
requests with `Access-Control-Allow-Origin: *` or `Cross-Origin-Resource-Policy: cross-origin`,
and to honour `Range` ([Browser](getting-started/browser.md#serve-the-page)).

### A dApp's own circuits

Contract circuits are not in any manifest. For each circuit location the dApp supplies the proving
key, the verifier key and the IR, with each call (`keys`) or once through the key manager
(`keyIds`). The SRS of its `k` is a manifest file, fetched on demand. A key supplied for a
built-in location is refused, and the error names the location.

## The proof server

`pnp-proof-server` is an HTTP server with the routes and bodies of Midnight's `proof-server`,
proving with this repository's prover, so a wallet or a test that talks to the reference server
can point at it instead. It is an example binary, not a published crate.

```sh
cd rust
cargo run --release -p pnp-proof-server -- --port 6300             # ledger 9, listening on 127.0.0.1
cargo run --release -p pnp-proof-server -- --ledger 8 --port 6300   # ledger 8 (legacy, for local networks)
```

It serves **one ledger epoch per process**. `--ledger 9` (the default) answers like the 9.x
`proof-server` and reports proof versions `["V2", "V3"]`; `--ledger 8` answers like `8.1.x` with
`["V2"]`. It reads the keys and the SRS from the Rust cache directory above, under `zswap/10` and
`dust/10` for ledger 9 and `zswap/9` and `dust/9` for ledger 8, so fill the cache first with the
fetch example (`--network ledger-9 --install`).

### Options

| Option | Effect |
| --- | --- |
| `-p`, `--port <PORT>` | The port, 6300 by default. Also `MIDNIGHT_PROOF_SERVER_PORT`; the option wins. |
| `--bind <ADDR>`, `--all-interfaces` | Where to listen. By default only `127.0.0.1`; `--all-interfaces` is `--bind 0.0.0.0` and prints a warning. |
| `--ledger <9\|8>` | The ledger epoch to answer for: 9 by default, 8 for the legacy epoch. |
| `--backend <host\|ledger>` | `host` (the default) proves with this repository's prover. `ledger` uses the ledger's in-process prover, which is what the 8.1.x container runs (ledger 8 only). |
| `-v`, `--verbose` | One line per request on stderr: route, status, milliseconds, and the reason a request was refused. Never a body. Also `MIDNIGHT_PROOF_SERVER_VERBOSE`. |
| `--report-version <V>` | The text that `GET /version` returns. |
| `--job-capacity <N>` | The `jobCapacity` that `/ready` reports (also `MIDNIGHT_PROOF_SERVER_JOB_CAPACITY`). The server has no queue; the number is only reported. |
| `--prove-tx-zkir3` | Ledger 9: prove a ZKIR 3 contract call on `/prove-tx`, which the container refuses there. |
| `--no-cors` | Send no CORS headers. By default the server answers every browser origin, as the container does, so browser wallets and dApps can call a local server. |
| `--num-workers`, `--job-timeout`, `--no-fetch-params` | Accepted and ignored, so a command line written for the container still parses. |

The routes are `/prove-tx`, `/prove`, `/check`, `/k`, `/version`, `/proof-versions`, `/health`
(and `/`), `/ready` and `/fetch-params/{k}`, with the reference server's status codes and body
formats, pinned by fixtures recorded from the reference containers (8.1.0 and 9.0.2) and held in
the conformance crate.

### Security

The server has no authentication and no TLS, and every proving request carries a private witness.
By default it listens on `127.0.0.1` only (the container listens on every interface), and it
answers every browser origin, as the container does, so any web page the user visits can post to a
running local server (`--no-cors` sends no CORS headers). In a container with a published port you
need `--all-interfaces`: do that only behind a boundary you control, such as a private network or
a reverse proxy that authenticates ([Security](security.md)).

### Where it differs from the container

- **`/version`** returns this server's version, not `9.0.2`, which is the container binary's
  number and not a statement about the wire format. `--report-version 9.0.2` returns the
  container's.
- **Rejected witnesses.** When a ZKIR 3 circuit, or a ZKIR 2 circuit at minor version 2, rejects
  its witness, the answer is a 400 ``bad input: `ZKIR v3 witness rejected` `` (or
  ``ZKIR v2 witness rejected``), without the container's reason, which can carry a value derived
  from the transcript. For older ZKIR 2 circuits the reasons are kept, values `<redacted>`.
- **No job queue.** The container refuses a request past its capacity with 429. This server
  proves one request at a time, on all threads, queues nobody and has no job timeout.
- **`/fetch-params/{k}` does not download.** It returns `success` only when the file is already in
  the cache.
- **Failures.** An internal failure, such as an unreadable key file or no entropy, is a 500
  `internal error` without the reason. A request that the paged prover refuses over the memory
  budget or the [scratch ceiling](configuration.md#15-the-scratch-ceiling-of-a-transaction) is a
  400 `bad input` with the refusal's text; the container has neither. Any other refused request
  is a 400 ``bad input: `<reason>` `` on ledger 9 and the bare `bad input` on ledger 8, and the
  reason never contains a request body.

The server's
[README](https://github.com/cardananium/party-night-prover/blob/main/rust/crates/tx/pnp-proof-server/README.md)
has the route-by-route comparison with 9.0.2 and the tests that hold it.
