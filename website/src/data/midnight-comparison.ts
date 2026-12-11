// The capability comparison with Midnight's provers on the home page. Every cell that says
// something about a Midnight prover has a note, and every note names what it was read from:
// a package and its version, or the command line or the routes of a container and its
// version. A cell for Midnight's side is only filled where its note can be checked; where it
// could not be, the row has no Midnight cell and the capability is listed with the library's
// own capabilities only. Wording is "not available in <version>", never "cannot".
//
// Read on 2026-12-10 from:
//   - midnightntwrk/proof-server:9.0.2: `--help`, and the routes of a running container
//     (every route probed with GET, POST and DELETE), and the strings of its binary;
//   - the npm packages, packed and read (their README, typings and source, not installed):
//     @midnightntwrk/wallet-sdk-prover-client 2.0.1, @midnightntwrk/ledger-v9 1.0.2,
//     @midnightntwrk/zkir-v3 3.2.1, @midnightntwrk/zkir-v2 2.2.0,
//     @midnightntwrk/midnight-js-http-client-proof-provider 6.0.0 and
//     @midnightntwrk/midnight-js-types 6.0.0;
//   - the benchmark page (docs/benchmarks.md) for measured outcomes.
import type { Source } from "./home-figures";

export const CHECKED_ON = "2026-12-10";

/** The three columns. `name` is the heading, `detail` the version line under it. */
export const COLUMNS = [
  { id: "ours", name: "This library", detail: "0.x preview" },
  { id: "server", name: "Midnight proof server", detail: "9.0.2" },
  { id: "wasm", name: "Midnight wasm prover", detail: "wallet SDK 2.0.1" },
] as const;
export type ColumnId = (typeof COLUMNS)[number]["id"];

/** yes: available. no: not available in that version. limited: available in part, see the note. */
export type Mark = "yes" | "no" | "limited";

export interface Cell {
  mark: Mark;
  /** A few words under the mark. */
  caption?: string;
  /** The notes that back it, by number. */
  notes?: number[];
}

export interface Row {
  capability: string;
  ours: Cell;
  server: Cell;
  wasm: Cell;
}

export interface Note {
  n: number;
  /** What was found, in the words of "not available in ...". Code is in backticks. */
  text: string;
  /** Where: a package and version, a command or the routes of a container. */
  from: string;
  /** A page of this site that says more. */
  more?: Source;
}

const yes = (caption?: string, notes?: number[]): Cell => ({ mark: "yes", caption, notes });
const no = (notes: number[], caption?: string): Cell => ({ mark: "no", caption, notes });
const limited = (notes: number[], caption?: string): Cell => ({ mark: "limited", caption, notes });

export const ROWS: Row[] = [
  {
    capability: "Check a witness without proving",
    ours: yes(),
    server: yes(undefined, [1]),
    wasm: yes(undefined, [1]),
  },
  {
    capability: "Set a memory budget",
    ours: yes(),
    server: no([2]),
    wasm: no([2]),
  },
  {
    capability: "Estimate time and memory before proving",
    ours: yes(),
    server: no([3]),
    wasm: no([3]),
  },
  {
    capability: "Progress of a running proof",
    ours: yes(),
    server: no([3]),
    wasm: no([3]),
  },
  {
    capability: "Cancel a running proof",
    ours: yes(),
    server: no([4]),
    wasm: no([4]),
  },
  {
    capability: "Time limit for one call",
    ours: yes(),
    server: limited([5], "per server"),
    wasm: limited([5], "fixed"),
  },
  {
    capability: "Pause and resume",
    ours: yes("native hosts"),
    server: no([3]),
    wasm: no([3]),
  },
  {
    capability: "GPU, kept only where a probe finds it exact and faster",
    ours: yes(),
    server: no([6]),
    wasm: no([6]),
  },
  {
    capability: "A key store: register once, prove by ID, with a quota",
    ours: yes("JavaScript hosts"),
    server: no([7]),
    wasm: no([7]),
  },
  {
    capability: "Keys larger than memory, from files or in pieces",
    ours: yes(),
    server: no([7]),
    wasm: no([7]),
  },
  {
    capability: "Proves inside the user's app or page",
    ours: yes("six hosts"),
    server: no([8], "a service"),
    wasm: limited([8], "browser, Node"),
  },
];

export const NOTES: Note[] = [
  {
    n: 1,
    text: "Both have a witness check: `POST /check` on the proof server, `check` in the wasm prover's proving provider.",
    from: "proof-server 9.0.2 routes; `@midnightntwrk/ledger-v9` 1.0.2 and `@midnightntwrk/zkir-v3` 3.2.1 typings",
  },
  {
    n: 2,
    text: "`--help` lists `--port`, `--verbose`, `--job-capacity`, `--num-workers`, `--job-timeout` and `--no-fetch-params`: no memory limit. The wasm prover has no memory setting, and a 32-bit WebAssembly module reaches at most 4 GiB. What each prover did at large k is measured on the benchmark page.",
    from: "`docker run midnightntwrk/proof-server:9.0.2 --help`; `@midnightntwrk/wallet-sdk-prover-client` 2.0.1 typings",
    more: { page: "benchmarks.md", anchor: "summary", section: "Benchmarks › Summary" },
  },
  {
    n: 3,
    text: "A running 9.0.2 container answers `GET /`, `/health`, `/ready`, `/version`, `/proof-versions`, `/fetch-params/{k}` and `POST /check`, `/prove`, `/prove-tx`, `/k`. `/ready` reports queue counts only. The wasm prover's proving provider has `check`, `prove` and `lookupKey`: no callback and no control.",
    from: "proof-server 9.0.2, a running container probed and its binary read; `@midnightntwrk/ledger-v9` 1.0.2 `ProvingProvider`",
  },
  {
    n: 4,
    text: "The proof server \"proves on a blocking worker thread and cannot cancel a job that has started\". The wallet SDK's client takes no abort signal, and its README says interrupting a proof does not withdraw the requests already asked for.",
    from: "`@midnightntwrk/midnight-js-http-client-proof-provider` 6.0.0 README; `@midnightntwrk/wallet-sdk-prover-client` 2.0.1 README and typings",
  },
  {
    n: 5,
    text: "`--job-timeout` (600 s by default) is set when the server starts, not per call. `WasmProver` gives each operation a fixed 10 minutes. The one per-call setting found is `ProveTxConfig.timeout`, a timeout of the client's request to the proof server.",
    from: "proof-server 9.0.2 `--help`; `@midnightntwrk/wallet-sdk-prover-client` 2.0.1; `@midnightntwrk/midnight-js-types` 6.0.0",
    more: { page: "benchmarks.md", anchor: "caveats", section: "Benchmarks › Caveats" },
  },
  {
    n: 6,
    text: "No GPU option in `--help`, and none of `cuda`, `opencl`, `vulkan`, `wgpu`, `webgpu` or `metal` in the strings of the 9.0.2 binary. No WebGPU in the JavaScript or the WebAssembly of the wasm packages.",
    from: "proof-server 9.0.2; `@midnightntwrk/ledger-v9` 1.0.2, `@midnightntwrk/zkir-v3` 3.2.1, `@midnightntwrk/zkir-v2` 2.2.0",
  },
  {
    n: 7,
    text: "The proof server has no route to register, list or remove keys; the HTTP client puts a contract's key material in the body of each `/prove` request. The wasm prover gets it from `lookupKey`, which returns the three parts as whole `Uint8Array`s, and the bundled key provider keeps checked files in memory.",
    from: "proof-server 9.0.2 routes; `@midnightntwrk/midnight-js-http-client-proof-provider` 6.0.0; `@midnightntwrk/ledger-v9` 1.0.2 `ProvingKeyMaterial`; `@midnightntwrk/wallet-sdk-prover-client` 2.0.1",
  },
  {
    n: 8,
    text: "The proof server is a native program in a Docker image that a wallet calls over HTTP. The wasm prover runs in a web worker of a browser or Node. Midnight publishes no native library for an Android app, and React Native's Hermes runs no WebAssembly, as the benchmark page notes.",
    from: "`midnightntwrk/proof-server:9.0.2`; `@midnightntwrk/wallet-sdk-prover-client` 2.0.1 (`HttpProverClient`, `WasmProver`)",
    more: { page: "benchmarks.md", anchor: "what-is-compared", section: "Benchmarks › What is compared" },
  },
];
