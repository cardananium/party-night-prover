# Notes on the records of the shielded-transfer run (2026-12-10, afternoon)

What was changed in these records after the run, and why. Everything else is as the
drivers wrote it; the published copy is also sanitised (`bench/publish-results.mjs`).

The input is `fx-shielded-transfer`, the same transaction as the run of 4 December: a
shielded transfer built by `pnp-ledger9-fixtures` (builder seed 5633), four proofs of the
built-in circuits of generation 10: `midnight/dust/spend` (k = 13), two
`midnight/zswap/output` (k = 14) and `midnight/zswap/spend` (k = 15).

## Browser (`web.jsonl`)

- The first session of the chain (this library at its defaults, started
  2026-12-10T13:34:09Z) ran while another job's test gate ran outside the machine lock
  (its test binaries at up to twelve cores; a 1-minute load of 21 at the start). It is kept
  in the file, named in `excluded.jsonl` and left out of the tables. The chain was stopped
  and the whole plan run again once that job had ended.

## Phone, this library (`rn-phone.jsonl`)

- The first app session (a fresh install) proved the transfer 6 times out of 6, but after
  its first proof every request from the app to the laptop failed ("Network request
  failed"), so none of its results reached the driver. Its proof times are only in the
  phone's log (5.8 to 6.0 s). The cause was not found.
- A second driver attached to that app, which was still running, and recorded nothing
  but a "died at start" line; that record is dropped here.
- The app was then stopped and started again in the same reservation, and this record is
  that third start: the built-in keys and the SRS were already in the app's cache from the
  first session, so its first proof fetched nothing.

## Phone, Midnight's command-line prover (`upstream-phone.jsonl`)

- As written. The phone's built-in keys (generation 10) and the SRS of k = 13 to 15 were
  pushed from the laptop's parameter cache before the runs.
