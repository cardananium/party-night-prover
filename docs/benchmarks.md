# Benchmarks

This page compares Party Night Prover with Midnight's own provers on the same transactions, a
shielded transfer and a contract call, in a browser and on an Android phone, and says what the
numbers do and do not show. The figures come from one run on 10 December 2026, made with the
drivers in [`bench/`](../bench/README.md): Chrome on an Apple M3 Max laptop, and a Samsung Galaxy
S23. The [caveats](#caveats) apply to all of them.

## Summary

Memory first, then time.

- **A shielded transfer, which every wallet proves, takes less memory and a fraction of the time
  here.** Its four proofs are Midnight's built-in circuits (k = 13 to 15). In Chrome this library
  held 524 MiB in the renderer against 1259 MiB for Midnight's wasm prover, which proves the four
  in four workers at once, and took 2.6 s against 47.2 s (6.1 s with the GPU off). On the S23,
  both on the CPU, the peaks were 411 MiB against 588 MiB and the times 5.6 s against 19.5 s
  (means of the warm runs).
- **In Chrome, Midnight's prover runs out of memory at k = 19; this library proves k = 22.**
  Midnight's wasm prover stopped at k = 19 with 4090 MiB of WebAssembly memory, within 6 MiB of
  the 4096 MiB a wasm32 module can address, in a trap consistent with an allocation failure; at
  k = 22 the page's fetch of the 3.6 GB key failed. This library proved k = 19 with 830 MiB of
  WebAssembly memory and k = 22 with 950 MiB, inside the package's default memory budget of 1 GiB.
- **On the phone, the phone went offline in 4 of 4 attempts of Midnight's prover at k = 22; this
  library proved k = 22 and k = 23.** Each attempt went offline within about a minute of the
  prover's start, with the prover at 4.6 to 4.8 GiB in the sampled ones, and in the one whose log
  was kept Android's low-memory killer ended every process it could before the phone dropped off
  `adb` ([details](#on-an-android-phone)). At k = 19 Midnight's prover held 4.3 GiB, against
  1.9 GiB here. This library proved k = 22 in 8.7 minutes and k = 23 in 22 minutes, its peak
  resident size no more than the memory budget it chose from the phone's free memory (3.0 to
  3.4 GiB) and the app's own. Under an explicit memory budget of 1 GiB it proved k = 23 within
  1032 MiB, and under 512 MiB k = 16 within 470 MiB.
- **Where both finish, this library is faster.** At k = 16 in Chrome: 2.42 s with WebGPU and
  6.01 s with the GPU off, against 77.2 s for Midnight's prover, which runs one thread per proof.
  At k = 19, where Midnight's prover stops, this library takes 19.2 s with WebGPU and 47.7 s
  without. On the S23, both on the CPU: 5.94 s against 12.3 s at k = 16, and 51.2 s against
  81.4 s at k = 19 (means of the warm runs).
- **The bound is paid for in disk and time.** A k = 23 proof on the phone held 40.5 GiB of its
  storage at the peak (the key, its index, the SRS and the scratch), and 21 GiB of it stayed
  after the proof. A phone's flash wears with what is written to it.

The records behind every table, sanitised (no paths, ports, serial numbers or full logs), are in
[`bench/results/2026-12-10/`](../bench/results/2026-12-10/NOTES.md); a few of Midnight's phone
records were corrected or written after the run, and its `NOTES.md` says which and how.

## What is compared

Midnight publishes a proof server (a native program in a Docker image, called over HTTP) and a
WebAssembly prover on npm, which its wallet SDK (`@midnightntwrk/wallet-sdk-prover-client` 2.0.1,
`WasmProver`) runs in a web worker. This page measures each where it runs: the wasm prover in the
browser, the native prover on the phone.

| | Midnight | this library |
| --- | --- | --- |
| browser (Chrome 158, WebGPU on) | the npm packages `@midnightntwrk/ledger-v9` 1.0.2 and `@midnightntwrk/zkir-v3` 3.2.1, in a harness of this repository that follows `WasmProver`'s scheme without the SDK package and without its 10-minute limit: the ledger proves the transaction in the page, and each circuit's check and proof run in a fresh web worker | `@cardananium/prover-web` in a cross-origin-isolated page, at the package's defaults (WebGPU where its probe wins), and the same with the GPU off |
| Android phone (Samsung Galaxy S23, Android 15) | the in-process prover of `midnight-ledger-v9` 1.0.2, built from crates.io for `aarch64-linux-android` at the crate versions of proof-server 9.0.2 (`midnight-proofs` 0.8.2 and 0.7.3), run as a command-line program under `adb` | `@cardananium/prover-react-native` in a release build of the package's example app, at the package's defaults (the device's own memory budget, GPU auto) |

- **A shielded transfer**, the transaction every wallet proves: four proofs of Midnight's built-in
  circuits of generation 10, a Dust spend (the fee, k = 13), two Zswap outputs (k = 14) and a
  Zswap spend (k = 15). It is built by this repository's ledger 9 fixtures (`pnp-ledger9-fixtures`:
  synthetic, from a fixed builder seed, not taken from a network).
- **A contract call**: a Compact contract written for this benchmark
  ([`bench/inputs/heavy.compact`](../bench/README.md#inputs): Poseidon hashing and Merkle paths),
  sized by two literals to k = 16, 19 and 22 (and 23, for this library alone;
  [sizes](#large-k-on-a-phone-ours-only-memory-against-k)), compiled with Compact 0.36.1, deployed
  and called on a local ledger 9 network, its unproven transaction captured with the dApp's keys
  and IR. Both provers get the same transaction and key files.

**Reading the tables.** Times are seconds per proof of the whole transaction: mean / median /
min–max over the warm runs, with n; the first proof of each session is apart. Memory is the
prover's WebAssembly memory at its largest and the peak resident size of the renderer process
(browser), or of the prover's process (`VmHWM`, phone).

**The two phone arms are hosted differently.** This library runs inside an app, as a wallet would
ship it. Midnight's prover runs as a command-line program started by `adb`, because Midnight
publishes no native library for an Android app (its wasm prover needs a browser engine, and
React Native's Hermes runs no WebAssembly). A process started by `adb`'s shell has
`oom_score_adj` -1000, so Android's low-memory killer leaves it alone where it would end an app,
and only the kernel's out-of-memory killer or a failed allocation stops it. Midnight's arm
therefore has more room on the phone than an app would get.

## A shielded transfer

Measured on the afternoon of the same day with the same harness, browser and phone model
([records](../bench/results/2026-12-10-transfer/NOTES.md)). In Chrome 158 on the M3 Max laptop
(this library at its default memory budget of 1 GiB):

| prover | warm proofs, s | first proof, s | WebAssembly memory, MiB | renderer, MiB | outcome |
| --- | --- | --- | --- | --- | --- |
| Midnight (wasm, one thread per proof) | 47.2 / 47.1 / 47.0–47.8, n = 4 | 47.1, 47.0 | 444 in the largest worker (four at once) | 1259 | proved; 6 of 6 ledger checks |
| this library, defaults (WebGPU) | 2.59 / 2.59 / 2.56–2.62, n = 10 | 2.78, 2.81 | 174 | 524 | proved; 12 of 12 |
| this library, GPU off | 6.09 / 6.09 / 5.90–6.38, n = 5 | 6.40 | 167 | 449 | proved; 6 of 6 |

On the Samsung Galaxy S23, both on the CPU (Midnight's command-line prover under `adb` on eight
threads, this library in the app on five):

| prover | memory budget | warm proofs, s | first proof, s | peak resident, MiB | outcome |
| --- | --- | --- | --- | --- | --- |
| Midnight (command line under `adb`) | none | 19.5 / 19.8 / 17.5–21.0, n = 5 | 18.4 | 588 | proved; 6 of 6 ledger checks |
| this library, defaults | 2.9 GiB | 5.59 / 5.58 / 5.49–5.71, n = 5 | 5.50 | 411 | proved; 6 of 6 |

- **Midnight's browser prover starts the four proofs together**, each in its own worker with one
  thread, so a transfer takes as long as its slowest proof, the Zswap spend (47.0 and 47.8 s in
  the two runs inspected; the Dust spend 9.2 s, the outputs 25.1 to 25.2 s). Its workers held
  72.5, 222.8, 222.8 and 444.1 MiB of WebAssembly memory; the renderer's peak is the figure to
  compare. **This library** proves the four within its memory budget, side by side where it
  allows, on the page's twelve threads and, by default, WebGPU, which took 84 of the transfer's
  112 MSMs in every run.
- **Reconstructed and excluded.** The phone's first app session proved the transfer six times out
  of six (5.8 to 6.0 s by the phone's log), but none of its results reached the laptop, so the
  record is a second start of the app in the same reservation, with the built-in keys already
  cached. One browser session ran while another job's tests ran outside the machine lock and is
  left out; the plan was run again once they had ended, and one of its sessions started with a
  desktop app at 27 % of a core, over the first limit of a quarter.

## In the browser

The contract call. Chrome 158, headless with WebGPU on, on an Apple M3 Max laptop (12 performance
and 4 efficiency cores, 64 GiB). This library ran at its default memory budget of 1 GiB in every
row.

| k | prover | warm proofs, s | first proof, s | WebAssembly memory, MiB | renderer, MiB | outcome |
| --- | --- | --- | --- | --- | --- | --- |
| 16 | Midnight (wasm, one thread per proof) | 77.2 / 77.4 / 76.3–77.7, n = 4 | 77.5, 77.3 | 648 | 1195 | proved; 6 of 6 ledger checks |
| 16 | this library, defaults (WebGPU) | 2.42 / 2.40 / 2.37–2.49, n = 10 | 4.18, 4.17 | 340 | 1727 | proved; 12 of 12 |
| 16 | this library, GPU off | 6.01 / 5.96 / 5.92–6.20, n = 5 | 6.36 | 332 | 780 | proved; 6 of 6 |
| 19 | Midnight | — | failed after 84.5 s | 4090 at the failure | 6076 | **out of memory**: the worker trapped (`RuntimeError: unreachable`) within 6 MiB of wasm32's 4096 MiB, consistent with an allocation failure |
| 19 | this library, defaults (WebGPU) | 19.2 / 19.2 / 19.1–19.3, n = 5 | 22.5 | 830 | 3327 | proved; 6 of 6 |
| 19 | this library, GPU off | 47.7 / 47.6 / 47.5–47.9, n = 5 | 50.5 | 865 | 2873 | proved; 6 of 6 |
| 22 | Midnight | — | failed after 1.8 s | — | 4530 | **did not start**: the page's fetch of the 3.6 GB key failed (`Failed to fetch`) |
| 22 | this library, defaults (WebGPU) | 135.6 / 123.8 / 123.4–159.7, n = 3 | 140.2 | 950 | 2238 | proved; 4 of 4 |
| 22 | this library, GPU off | 351.8 / 351.8 / 350.8–352.9, n = 2 | 370.5 | 927 | 1289 | proved; 3 of 3 |

- **Midnight's memory** doubles with each k (648 MiB at k = 16; 1296 and 2594 MiB at k = 17 and 18
  in an earlier run of this harness on 4 December), about 10 KiB per row of the domain. At k = 22
  its harness fetches the key into one buffer, and Chrome failed the 3.6 GB response with the
  renderer at 4.4 GiB.
- **This library at k = 22** wrote the 3.6 GB key into its pool once with `uploadKey` (18 s, apart
  from the proofs) and stayed under its 1 GiB memory budget in WebAssembly memory; the GPU's
  buffers live in Chrome's GPU process (1135 MiB). The last proof of its WebGPU session took
  159.7 s against 123.4 and 123.8 s before it; the cause is not known (the phone's 7 GB key
  download through this laptop overlapped all three), and the median is the steadier figure.
- **Sessions over the quiet limits.** Three sessions started over the limits first held to (a
  1-minute load of 3, no process above a quarter of a core): Midnight's second k = 16 session (the
  window server at 41 %), Midnight's k = 19 session (a chat app at 51 %; it failed on memory, not
  on time) and the GPU-off k = 22 session (load 3.4 while the phone's key download ran). The
  limits were loosened for the run (below), and every record keeps the load and the busiest
  processes it started with. A GPU-off k = 19 session that overlapped another job's headless
  Chrome is left out and was run again.

## On an Android phone

The contract call. A Samsung Galaxy S23 (SM-S911U1: Snapdragon 8 Gen 2, 8 GB of which Linux sees
6.9 GiB, 4 GiB of compressed swap, Android 15), reserved from Google's device platform, each
session on its own factory-reset unit with no app or files of an earlier session. Both provers
ran on the CPU: this library's GPU probe declined the phone's GPU (`gpu-refused`), so every proof
ran on five CPU threads (its balanced profile), against seven or eight for Midnight's prover (the
cores the phone had online).

| k | prover | memory budget | warm proofs, s | first proof, s | peak resident, MiB | outcome |
| --- | --- | --- | --- | --- | --- | --- |
| 16 | Midnight (command line under `adb`) | none | 12.3 / 12.3 / 11.9–12.8, n = 5 | 10.5 | 752 | proved; 6 of 6 ledger checks |
| 16 | this library, defaults | 2.7 GiB | 5.94 / 5.93 / 5.88–5.99, n = 5 | 6.15 | 766 | proved; 6 of 6 |
| 16 | this library, 512 MiB | 512 MiB | 6.55 / 6.48 / 6.47–6.70, n = 3 | 6.98 | 470 | proved; 4 of 4 |
| 19 | Midnight | none | 81.4 / 81.3 / 80.1–82.8, n = 3 | 75.2 | 4414 | proved; 4 of 4 |
| 19 | this library, defaults | 3.5 GiB | 51.2 / 52.7 / 47.4–53.7, n = 3 | 47.5 | 1986 | proved; 4 of 4 |
| 22 | Midnight | none | — | — | 4717–4887 at the last sample | **the phone went offline** in 4 of 4 attempts; in the 3 sampled, 47–55 s into the proof, with 442–453 MiB available and the swap spent; the first, unsampled, about 68 s after its key was pushed |
| 22 | this library, defaults | 3.0–3.4 GiB | 520.4 / 520.4 / 519.3–521.5, n = 2 | 537.3 | 3613 | proved; 3 of 3 |

- **The memory budget** is what the package chose from the phone's free memory when the prover was
  created, read again for every proof (3.0 to 3.4 GiB at k = 22). The app's peak resident size
  also counts the app itself, about 180 MiB at launch.
- **Midnight's arm starts a fresh process per proof** (its proof server is a long-lived process),
  so it has no warm state; its first proof of a session was its fastest, before the phone warmed
  (thermal status 0 to 1). At k = 19 it held 4.3 GiB, which an app could not count on.
- **Midnight at k = 22.** The sampled attempts reached 4.6 to 4.8 GiB within 47 to 55 s, while the
  phone's available memory fell to about 450 MiB and its 4 GiB of swap ran out. The first attempt
  ran in its own session before this library's k = 22 proofs, the second on a new reservation
  without the app or its files; the third and fourth kept evidence. In the fourth, whose log was
  streamed to the laptop, the low-memory killer and the activity manager logged 254 process deaths
  (75 distinct process names) in under a minute, cached apps first, then the home screen
  (`com.sec.android.app.launcher`, ten times), the phone service (`com.sec.phone`) and Google Play
  services; from 5 s in, `lmkd` logged `No processes to kill with adj score >= 0` 703 times. The
  samples, the log and the `adb` connection ended within a second of each other (17:24:27 on the
  phone's clock) and did not come back in the two sessions that waited (4 and 7 minutes), and the
  files a sampler wrote on the phone could not be fetched. Whether a phone rebooted or hung cannot
  be told from the laptop. Either way the proof did not finish, and an app, which the low-memory
  killer may end, could not have held that much memory at all.

## Large k on a phone: ours only, memory against k

This library alone on the S23, at the package's defaults unless the row says otherwise, with the
dApp's key given as files. The rows up to k = 22 are those above. The rows used are the circuit's
by the cost model of the `midnight-proofs` 0.8 line (206 + 723 × rounds + 518 × paths), and the k
of each compiled key agrees.

| k | rows used | prover key | memory budget | peak resident, MiB | storage at the peak | time per proof |
| --- | --- | --- | --- | --- | --- | --- |
| 16 | 60 118 | 57 MB | 2.7 GiB | 766 | — | 5.9 s |
| 16 | 60 118 | 57 MB | 512 MiB (set) | 470 | — | 6.6 s |
| 19 | 478 444 | 453 MB | 3.5 GiB | 1986 | — | 51 s |
| 22 | 2 908 782 | 3.6 GB | 3.0–3.4 GiB | 3613 | — | 8.7 min |
| 23 | 5 800 782 | 7.3 GB | 3.0 GiB | 3066 | 40.5 GiB | 22.0 min (the first proof: its key index installed in it) |
| 23 | 5 800 782 | 7.3 GB | 1 GiB (set) | 1032 | 41.4 GiB | 23.4 min (likewise) |

The resident size grows with k only until the prover reaches its memory budget; past that, the
circuit's size goes to storage and to time. From k = 22 to k = 23 the circuit doubled and the peak
stayed at the memory budget the package chose. Under an explicit 1 GiB the same k = 23 proof
peaked at 1032 MiB, the app's own 180 MiB included, and took 6 % longer than at 3.0 GiB: the
memory budget moves the working set between memory and storage at little cost in time. Each
k = 23 proof held about 41 GiB of the phone's 100 GiB of free storage at its peak (the 7.3 GB key,
its index, the SRS and the scratch; 21 GiB stayed after it, the scratch gone).

k = 23 is the largest k that fits one session on these phones: a reservation is a fresh S23 that
ends after about an hour, so a proof must fetch its key and SRS (about 9 GB at k = 23, 15 minutes),
install the key's index and prove within it. At k = 24 the key alone (about 14.6 GB) would take
half an hour to arrive, before a proof of about 50 minutes. Compact 0.36.1 cannot finish a compile
with a prover key over 4 GiB on its own; `bench/inputs/heavy-variant.sh` completes it.

## Caveats

- **The proofs are not the same bytes.** Midnight's prover is nondeterministic (a `HashMap` orders
  the lookup argument's remainders, the blinding is split by the number of threads, and production
  proofs draw on the operating system's randomness). This prover is deterministic under a given
  seed and reproduces goldens recorded with a patched, deterministic build of Midnight's
  ([conformance.md](conformance.md)). Compatibility is shown by structure: proofs of the same
  lengths, accepted by Midnight's shipped verification keys and applied to the ledger's state.
  Every proven transaction here is read back by `@midnightntwrk/ledger-v9`'s deserializer, and
  each prover verifies its own proofs before it returns them.
- **Several proofs run side by side on both sides of the browser.** The transfer's rows compare
  two parallel schemes; the contract call, one proof, shows the single-proof difference.
- **The GPU is only on this side.** Midnight's provers use the CPU. Each browser row of this
  library at its defaults has its GPU-off row beside it; compare CPU with CPU. On the S23 the
  device's own probe declined the GPU, so the phone rows are CPU against CPU.
- **The deployed circuits are small.** Midnight's built-in circuits are k = 13 to 15, and the
  transfer's rows are those circuits, from a synthetic transaction. The contract is real Compact,
  deployed and called on a local network, but written to reach k = 16 to 23: it shows what each
  prover does with a large circuit, not a workload that a Midnight network runs today.
- **The blst fork affects wasm32 only.** This prover links a fork of `blst` whose changed
  portable 32-bit code only the WebAssembly build uses; native builds use blst's assembly, as
  Midnight's do. Midnight's arms are its published npm packages and crates.io crates, unpatched.
- **One laptop and one phone model.** Other hosts and phones, the iPhone, the Chrome extension and
  iOS (which share this prover) were not measured. The phone sessions ran on several units of the
  same model. Phones throttle when hot: the first k = 23 proof ended at thermal status 2, 39 °C.
- **Controls are not timed.** A proof here can be cancelled (at its next checkpoint), reports
  progress, takes a deadline, can be paused and resumed and, with an opt-in, resume after its
  process was killed, and it estimates its time and memory first
  ([Controlling a call](architecture/transactions.md#controlling-a-call)). Midnight's wallet SDK
  gives a browser proof ten minutes (`WasmProver` in `@midnightntwrk/wallet-sdk-prover-client`
  2.0.1 refuses it after that), and proof-server 9.0.2 gives a job 600 seconds by default
  (`--job-timeout`).

## Method

- **The same input on both sides:** the unproven transaction, the dApp's keys and IR, and the SRS
  of its k from one parameter cache.
- **Cold apart from warm.** A session creates the prover and proves several times in a row; the
  first proof (keys read, a key index installed, the GPU ring sized) is the cold one, and the
  statistics are over the others. For the transfer and at k = 16 the browser sessions alternate
  this library, Midnight, Midnight, this library, so that drift falls on both. A Midnight session
  stops at its first failure and does not repeat it: an out-of-memory is an outcome, not a timing.
- **Keys as each library takes them.** In the browser this library gets a key of up to 1 GiB as
  bytes with every call; the 3.6 GB key of k = 22 is written into its pool once with `uploadKey`,
  in 16 MiB pieces (timed apart from the proofs), and each proof names it by reference. Midnight's
  browser arm fetches the key and passes it with every proof. On the phone both read the key as
  files (`ProvingKeyFiles`). For the transfer both take Midnight's published parameter files.
- **A quiet machine.** Every browser session holds a machine-wide lock that the other jobs on the
  laptop honour, and waits for the 1-minute load to fall under 3 and the thermal pressure to be
  nominal, with no process above a quarter of a core; in this run the wait was capped at 300 s
  and the per-process limit raised to 45 %, because another session stayed busy. The phone is
  reserved for the session alone, and its thermal status, battery temperature, free memory and
  free storage are recorded before each step. The laptop drove the phone over `adb` while the
  browser sessions ran, and the phone's downloads (up to 9 GB a session) passed through it.
- **A phone that goes offline.** Midnight's runs are watched from a second `adb` shell that reads
  the prover's `VmRSS` and `VmHWM` and the phone's available memory and free swap every second, so
  a lost run keeps its last sample; its k is not run again in that session.

## Environment

| | |
| --- | --- |
| Laptop | Apple M3 Max, 64 GiB, macOS 27.2, on mains power with `caffeinate`; Chrome 158.0.8127.108, headless, a fresh profile per session; Node 26.13 |
| Phone | Samsung Galaxy S23 (SM-S911U1), Android 15, 6.9 GiB visible to Linux, 4 GiB of swap, 100 GiB of free storage; a fresh unit for each reservation of about an hour, driven over `adb` |
| Midnight, browser | `@midnightntwrk/ledger-v9` 1.0.2, `@midnightntwrk/zkir-v3` 3.2.1 (contract circuits) and `@midnightntwrk/zkir-v2` 2.2.0 (built-in circuits) from npm |
| Midnight, phone | `midnight-ledger-v9` 1.0.2 with `midnight-proofs` 0.8.2 and 0.7.3, `midnight-circuits` 7.3.0 and 6.3.0, `midnight-zkir` 3.2.1 and `blst` 0.3.16, the versions of proof-server 9.0.2, built with Rust 1.99.1 for `aarch64-linux-android` |
| This library | this repository at the commit of the run, `@cardananium/prover-web` and `@cardananium/prover-react-native` 0.1.0 built from it (the Android library for `arm64-v8a`) |
| Inputs | the transfer of `pnp-ledger9-fixtures` (builder seed 5633) with Midnight's generation-10 built-in keys; the `heavy` contract compiled with Compact 0.36.1; the SRS files are Midnight's `bls_midnight_2p<k>` |
| When | the contract call in the night of 10 December 2026, the transfer that afternoon from a later commit with the same harness |

The records (one JSON line per session or phone run), `env.json`, the samples and the low-memory
killer's log lines of Midnight's k = 22 attempts are published, sanitised, in
[`bench/results/2026-12-10/`](../bench/results/2026-12-10/NOTES.md) with notes on what was
corrected after the run.

## Reproducing

The drivers, inputs and sequence are in [`bench/`](../bench/README.md), with the request format,
how to make the inputs (the transactions and keys come from Midnight's compiler and ledger and
are not stored here) and the exact builds of both provers. Midnight's phone build is
`bench/upstream` with its own lock file (crates.io `blst` 0.3.16, unpatched), `opt-level = 3`, fat
LTO, `codegen-units = 1`, Rust 1.99.1, NDK r27c and 16 KiB pages.

```sh
bench/build.sh wasm bundle upstream-android # the browser modules and Midnight's phone build
bench/inputs/heavy-variant.sh 16            # also 19, 22 and 23; needs a dApp scenario and a local ledger 9 network
bench/run-all.sh "$BENCH_WORK/results/<date>-<host>" web       # the browser sessions of bench/plans/web.txt
BENCH_WEB_PLAN=bench/plans/transfer.txt bench/run-all.sh "$BENCH_WORK/results/<date>-transfer" web
bench/android/run-upstream.sh <out.jsonl> 6 fx-shielded-transfer  # the transfer on the phone, likewise with run-rn.mjs
bench/android/build-apk.sh                  # the example app in its benchmark mode
bench/android/run-upstream.sh <out.jsonl> 6 heavy-k16          # Midnight on the phone; ANDROID_SERIAL names it
node bench/android/run-rn.mjs --apk "$BENCH_WORK/android/app-bench.apk" --install \
  --inputs heavy-k16 --runs 6 --key-files --out <rn.jsonl>     # this library on the phone; --total-mib 512 for a memory budget
node bench/report.mjs bench/results/2026-12-10                 # this page's tables, from the published records
node bench/report.mjs bench/results/2026-12-10-transfer        # and the transfer's
node bench/export-data.mjs bench/results/2026-12-10-transfer bench/results/2026-12-10 <chart-data.json>
```
