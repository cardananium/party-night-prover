# pnp-selfcheck

One binary that answers, on the host it runs on (macOS, Linux, Android, the iOS
simulator): does the memory machinery work here, and does a proof finish inside a
budget, byte for byte?

```sh
cargo run --release -p pnp-selfcheck                  # platform, planner, a proof, memory return
cargo run --release -p pnp-selfcheck -- --deployed midnight/zswap/spend
cargo run --release -p pnp-selfcheck -- --deployed midnight/zswap/spend --paged --budget-mib 256 --json
cargo run --release -p pnp-selfcheck -- --synthetic-k 18 --write-key --key-dir keys
cargo run --release -p pnp-selfcheck -- --synthetic-k 18 --paged --budget-mib 128 --key-dir keys --json
```

* With no target it prints what the platform reports about memory, what the planner
  decides for each circuit size on this device, one real proof checked against the
  committed golden, and whether freed memory goes back to the OS. `--limit-mib M`
  imposes `RLIMIT_AS` (or `RLIMIT_DATA` with `--limit-data`) first, and
  `--find-floor` bisects the smallest limit that still proves.
* `--deployed LOC` proves one of the circuits the network runs through its shipped
  key (the 0.7 proof line). The hash is held to the committed golden and the proof to
  the shipped verifying key. The keys and the SRS come from the parameter cache
  (`MIDNIGHT_PP`, else the platform's cache directory; `ci/fetch-artefacts.sh` fills it).
* `--synthetic-k K` proves the narrow synthetic circuit at any `k` (the 0.8 line).
  Its key is made once by `--write-key` against the published SRS of the cache and
  kept in `--key-dir`. The synthetic circuit has no golden: compare the `sha256` of
  two provers.
* The prover is resident (the key and the SRS read whole: the control) unless
  `--paged`: the key is streamed into a temporary index, the SRS file is read paged,
  the scratch is a temporary file (`--sealed` seals it), and every block size comes
  from `--budget-mib`. The same circuit and seed produce the same bytes either way.

One proof runs in one process. `--json` prints a single `PNP_RUN {...}` line: the
peak footprint (`peak_rss_mib`: `VmHWM`, or the peak `phys_footprint` on Apple), the
sampled anonymous peak and the container's cgroup `memory.peak` on Linux, the stores'
high-water marks and I/O, the walls, the proof's `sha256`, and the verdict (`golden`,
`verified`, `ok`). The exit status is 0 for a pass, 5 when the proof is not the
committed one or the verifying key rejects it, 4 when no proof was made, 2 for a usage
error or a missing artefact or key file.

`ci/linux-ceiling.sh` runs it inside a container under a cgroup memory limit, one
container per proof (exit status 137 is the kernel's kill); `ci/run-simulator.sh` runs
it in the iOS simulator; `ci/cross-build.sh` builds it for the phone targets.
