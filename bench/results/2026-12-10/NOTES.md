# Notes on the records of the 2026-12-10 run

What was changed in these records after the run, and why. Everything else is as the
drivers wrote it (the published copy under `bench/results/2026-12-10/` is also sanitised:
see `bench/publish-results.mjs`).

## Browser (`web.jsonl`)

- The GPU-off k = 19 session that started at 2026-12-10T00:30:04Z overlapped another job's
  headless Chrome on the laptop (01:28:28 to 01:31:28 local time). It is kept in the file,
  named in `excluded.jsonl` and left out of the tables; the same session was run again at
  the end of the chain.

## Phone, Midnight's command-line prover (`upstream-phone.jsonl`)

Midnight's prover was tried four times at k = 22. Each attempt took the phone offline.

- **Attempt 1** (session C, 2026-12-09T23:51Z; no sampler yet). The driver of that session
  read the empty exit status of a lost `adb` connection as 0 and wrote a second line for a
  retry that never ran (`adb: device offline`). In this file the retry line is dropped,
  the first line's `exit` is set from 0 to null, and the line is marked `lost` with the
  error "the adb connection was lost during the run: the phone went offline (no sampler in
  this session)". About 68 s passed between the end of the key's push and the session's
  end.
- **Attempt 2** (session C2, a new reservation that began a minute after this library's
  k = 22 session ended, on a unit without the app or its files). Its sampler listed the
  prover's `VmHWM` before `VmRSS` (the order of `/proc/<pid>/status`) but labelled them
  the other way round. The labels are corrected
  here (`maxHwmMiB` 4887, `lastRssMiB` 4847) and the record says `labelsCorrected: true`.
  The driver is fixed (`bench/android/run-upstream.sh`).
- **Attempts 3 and 4** (sessions C3 and C4) did not run through `run-upstream.sh`: they
  ran the same binary from scripts that also kept evidence on and off the phone. Their
  lines in this file were written afterwards from those sessions' samples
  (`samples-host.log`, the on-device sampler streamed to the laptop); their `sampled`
  fields name the file. In the published copy those samples are
  `midnight-k22-attempt-3-samples.txt` and `midnight-k22-attempt-4-samples.txt`, and the
  fourth attempt's low-memory killer and kill lines are `midnight-k22-attempt-4-lmk.txt`
  (only those lines of the phone's log).
- C3's session log reports "REBOOTED". That is a script bug: the phone never came back on
  `adb`, so the second boot id read returned adb's error text, and the check compared the
  first boot id against it. Whether the phone rebooted is unknown. C4's script reports
  "device not reachable" in that case.
