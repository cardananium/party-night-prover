# Storage formats

What the prover keeps on a device: where each item lives, whether it is secret, how large it is,
how long it stays and what removes it. Use the page when you plan an application's disk use,
clean up after it, or upgrade it. The layouts of the files are the prover's own and are not
described: nothing in them is stable or meant to be parsed. The rules for changing them are in
[Building](building.md#persisted-formats).

Each stored item is one of three kinds:

| Kind | Examples | Secret? | Lifetime | When its format changes |
| --- | --- | --- | --- | --- |
| **Public caches** | The artefacts, the key indexes, their digest records, a browser's pool of supplied keys. | No. They are derived from public files. | Until you delete them. | Read as "not installed" and rebuilt over the same file. |
| **Session data** | The scratch, the journals, the sets of a resumable session. | Yes. It is derived from the witness. | One proof, or one resumable transaction. | Refused with an error that names the format. The proof starts over. |
| **Registered keys** | The keys of a dApp, registered in the key manager (`keys.register`). | No. They are public material. | Until you remove them. | Managed by the package. |

An *artefact* is a public file a proof needs: a proving key, a verifier key, an IR or the SRS.
The prover never writes a witness, a transaction or a proof to storage in the clear, unless you
chose a plain scratch, which has no cipher. By default the scratch, the journals and the proofs
of a resumable transaction are *sealed*: encrypted and authenticated.

## On a native, React Native, Swift or Kotlin host

The four share one library, so the same files appear under different default directories
([Native and mobile hosts](architecture/native-hosts.md#where-the-files-live)).

| Host | Artefact directory | Scratch directory | Key manager |
| --- | --- | --- | --- |
| C | `artefact_dir`: by default the one set with `pnp_set_artefact_dir`, else the user cache | `scratch_dir`: by default `pnp-tx-<uid>` in the process's temporary directory | none |
| Rust | `MIDNIGHT_PP`, else `$XDG_CACHE_HOME/midnight/zk-params`, else `~/.cache/midnight/zk-params` | as C | none |
| React Native | `cacheDir`: `zk-params` under the app's files directory | `scratchDir`: `pnp-scratch` under the app's cache directory | `<cacheDir>/pnp-managed-keys/` |
| Swift | `artefactDir`, which you name (Application Support keeps it across Caches purges) | `scratchDir`: `pnp-tx` under Caches | none |
| Kotlin | `artefactDir`: `zk-params` in the app's no-backup files directory | `scratchDir`: `pnp-tx` in the app's cache directory | none |

What the prover keeps in them:

| What | Where | Secret? | Size | Stays until, and what removes it |
| --- | --- | --- | --- | --- |
| Artefacts | The artefact directory. | No | The built-in set is 28.6 MiB; an SRS is 6.0 MiB at `k = 15` and 6 GiB at `k = 25` ([Networks](networks.md#what-a-manifest-lists)). | You remove them. A file that fails its digest is kept and refused. |
| Key index and its digest record | Beside the artefact; under `scratch_dir/pnp-key-index/` for a dApp's key and for an artefact in a read-only directory ([below](#the-key-index)). | No | 39, 132 and 263 MiB for the built-in circuits; tens of GiB at `k = 25`. | You delete it, and it is installed again. Under `scratch_dir`, the daily sweep removes one whose key is gone or replaced, 7 days after its last use. |
| Scratch | `pnp-store-<pid>-*.scratch` in `scratch_dir`. | Yes, sealed by default | Set by the plan: `estimateTransaction` reports it, and the scratch ceiling bounds it. | The proof's end unlinks it. The daily sweep removes the files of a killed process. |
| Context journal | `scratch_dir/pnp-context.journal`: JSON lines of the budget, the plan's numbers, a refusal's missing resource and each attempt. It diagnoses a proof the OS killed. | No: sizes and counts, never a witness. | Small. | The sweep does not touch it. |
| Resumable set (opt-in) | `pnp-resume-<digest>.scratch`, `.journal` and `.lock` for a context; `pnp-tx-resume-<16 hex>.scratch`, `.journal` and `.proof` per proof of a resumable transaction. | Yes, sealed | A checkpoint is kilobytes at the built-in circuits and megabytes at `k = 25`. | The transaction's end (proven, cancelled, past its deadline or refused). Abandoned sets are swept by age. |
| Session key of a resumable proof | The host's keystore: `pnp_context_session_key` hands the key out, and React Native keeps it in the Keychain (`keychainSessionKeys`). A resumable transaction keeps a 64-byte session secret in the host's session store, under the name of the transaction. | Yes | 32 or 64 bytes. | The session's end. |

Swift and Kotlin have no resumable mode
([Resume after the process dies](architecture/transactions.md#resume-after-the-process-dies)).
The scratch ceiling (`scratchLimitBytes`, `scratch_limit_bytes`) caps what a transaction's
proofs hold on the device at once
([Configuration](configuration.md#15-the-scratch-ceiling-of-a-transaction)).

React Native's key manager keeps `catalogue.json`, a `.lock` held by every key-manager operation
and every proof that names a registered key, and one directory per key
(`key-<digest of the id>-<digest>.d/`: `key.prover`, `key.verifier`, `key.bzkir`, and the key's
index and digest record, removed with it). An import is renamed into place whole, so a kill
leaves no half key. A part is framed with a `u32` length, so a key over 4 GiB is not registered:
pass it as files to the call.

## The scratch

The *paged prover* keeps a proof inside the *memory budget* by paging its working data to the
*scratch* ([The paged prover and the memory budget](architecture/paged-prover.md)). The scratch
holds scalar-field elements in the field's internal representation, so it is **not a wire
format**. A build reads back what it wrote, and no other build, version or machine is expected
to. A proof whose scratch fits the RAM tier that the plan chooses writes nothing to storage: the
tier is process memory, not data at rest. In a browser the scratch is one OPFS file,
`scratch.bin`, which the next session truncates.

Unless the application chose a plain scratch, the file holds ciphertext, sealed in 64 KiB chunks
under a key that exists only in memory, which costs 16 bytes per chunk (0.02 %). A chunk that is
altered, moved or put back from an earlier write fails its tag before the prover reads it. The
cipher is AES-256-GCM where the CPU has AES and XChaCha20-Poly1305 elsewhere and in every
browser; a native process can pin one with `PNP_SEAL_CIPHER`, a diagnostic with no compatibility
promise. The application chooses the policy: a fresh key per session (the default), a 32-byte key
it supplies, or a plain scratch. A set is reopened only under the policy and the cipher it was
written with, and the proof's bytes depend on neither.
[Sealing](architecture/paged-prover.md#sealing) explains the scheme, and [Security](security.md)
says that the project's own XChaCha20-Poly1305 has not been externally reviewed.

## The key index

The `.prover` file of a proving key is large and is read column by column, so the prover
installs it once into a *key index*: a store in the shape the paged prover reads, kept beside the
artefact and reopened by every later process. It is public, derived data, is not sealed and is
checked against the artefact's digest. It is named by that digest and by the *proof line*
(`midnight-proofs` 0.7 or 0.8), so the two lines never share a file.

| File | What it holds |
| --- | --- |
| `pnp-key-index/<digest>.index` | The columns of the key. |
| `pnp-key-index/<digest>.head` | What is needed to reopen the index. |
| `<artefact>.pnp-index-digest` | The *digest record*: the artefact's digest, remembered against its length and modification time. |

`pnp-key-index/` sits beside the `.prover` file, or under `scratch_dir` when that directory
cannot be written. The digest record is only a cache: a missing or stale one costs one hash.

**Forms.** Up to `k = 15` the default index also holds the class forms, which makes a small proof
faster and the index about three times as large. Above `k = 15` it holds the coefficient forms,
and the Lagrange form where something reads it, and the class forms are recomputed for each proof
([what a class form is](architecture/artefacts-and-keys.md#class-forms)). `Forms` in Rust and the
`PNP_KEY_INDEX_FORMS` diagnostic select others. An index keeps the forms it was installed with: to
change them, delete it. The index of a `k = 25` circuit runs to tens of GiB, which the plan counts
before a proof starts, and its install is the slow first step of the first proof of a new circuit.

### The index of a dApp's key

Where a dApp's key goes depends on how it is passed:

- **As files** (`pnp_prove_tx_files` and its siblings, or the file form of React Native, Swift
  and Kotlin). Nothing is written beside your file. The `.prover` is streamed into the index,
  and the index and the digest record go under `scratch_dir/pnp-key-index/`, the record named
  by a BLAKE2b of the file's path. The record holds the file's length and modification time, so
  a key replaced under its path is hashed again. A `.path` note beside the record names that
  path, so the sweep can tell a record whose file is still there from one whose file is gone.
- **As a file flagged `PNP_TX_KEY_FILE_BESIDE`**, or any key of a call with no `scratch_dir`.
  The index and the record are kept beside the `.prover`. React Native's key store sets the
  flag, because it removes the directory of a key as a whole.
- **As bytes.** The key has no file, so its index goes under `scratch_dir/pnp-key-index/`.

### The sweep of the scratch directory

No application owns `scratch_dir/pnp-key-index/`, and a replaced or removed key would leave its
index there: gigabytes at large `k`. So the prover sweeps the scratch directory at most once a
day, when a call opens a key or a context is prepared (`pnp-key-index/.pnp-sweep` records the
last run). The sweep:

- never removes the index of the key being opened;
- keeps an index that a digest record names, however long unused, while the record's file is
  there with the recorded length and modification time;
- removes any other index (`<digest>.index`, `.head`) after 7 days without use; an open sets the
  modification time of its `.head`, and so does every call that uses a context;
- removes a digest record whose file is gone or changed, and a record without its `.path` note
  once it is 7 days old;
- removes the scratch files of a proof whose process is gone, such as one that iOS's jetsam or
  Android's low-memory killer ended, and leaves a live process's files alone;
- touches nothing else.

An index removed while a context holds it open stays readable through its open file, and the next
open installs it again.

## In the browser

The WebAssembly module sees no filesystem, so the loader hands it a pool of OPFS files. Their
names carry a prefix, `pnp-tx-` by default (`store: { prefix }` changes it). A *location* names a
circuit, such as `midnight/zswap/spend`, and `/` is written as `_` in file names.

| Item | Where | Size and lifetime |
| --- | --- | --- |
| Attempt journal | OPFS `<prefix>journal.bin` | Records what the page attempted, because a renderer kill or an extension service worker's timeout gives no signal. No witness. |
| Scratch | OPFS `<prefix>scratch.bin`, sealed with XChaCha20-Poly1305 | The session's. The next session truncates it. |
| Artefacts | OPFS `<prefix><path>.bin`, for example `zswap_9_spend.prover.bin` | Until you delete them or clear the site's data. |
| Key index of a built-in circuit | OPFS `<prefix><location>.index.bin` | 39, 132 and 263 MiB. A layout or digest the build does not read is installed over. |
| Registered keys | OPFS `<prefix>keys/`, guarded by a Web Lock named after the prefix | Until `remove`, `clear` or `prune`. |
| Supplied-key pool | OPFS `<prefix>supplied-<sha>.prover`, `.verifier`, `.bzkir`, `.index.bin`, and the record `supplied-pool.a.json` and `.b.json` | See [below](#the-supplied-key-pool). |
| Artefact ledger | IndexedDB `pnp-ledger`, store `records` | The fetched artefacts and each key's index digest, so a later `create` does not hash a multi-megabyte file again. With no IndexedDB, or `ledger: false`, the page hashes again: slower and no less correct. |
| Ring marker and limits | localStorage `pnp-ring-mark:<ns>` and `pnp-ring-limits:<ns>`; IndexedDB `pnp-ring-marks` where there is no window | A few hundred bytes, public. See [below](#the-gpu-rings-marks-and-limits). |

An application that supplies a second blob can keep the public class forms of a key in a store
that is authenticated but not encrypted ([Sealing](architecture/paged-prover.md#sealing)).
Clearing the site's data removes everything above, the pool included.

### The supplied-key pool

The pool keeps the large keys of contract circuits in OPFS, so that a call does not carry them.
A key whose proving key is 16 MiB or more (`unstable.suppliedKeyBlobMinBytes`), and any key given
to `prepareKeys`, is written to the pool once and attached by location, and the module reads it in
place. A `k = 20` contract's key is about 0.9 GB and its key index 1.5 GiB, which do not fit the
module's memory beside a proof. Built-in locations do not use the pool.

- **Files and record.** A key is three public files, stored without a cipher and each named by
  the SHA-256 of its bytes, and an index slot named by the SHA-256 of its proving key; two
  locations with the same proving key share one slot. The worker refuses a key whose digests are
  not the ones the page named it by, before anything is written. Two alternating JSON files
  record what the pool holds, so it works without IndexedDB, and a torn write leaves the newest
  record whole. Where the record is lost, it is rebuilt as calls come: every file is checked
  against its digest before use, and nothing is swept meanwhile.
- **Uploads.** `Prover.uploadKey` writes a key in pieces, and the Chrome extension's client uses
  it for keys of 8 MiB and up ([Browser](getting-started/browser.md#upload-a-key-in-pieces),
  [Chrome extension](getting-started/chrome-extension.md#large-keys)). Requesters that begin the
  same key share one upload. A begin whose key shares a part with another key's unfinished
  upload is answered busy (`PnpUploadBusyError`), and the extension's client retries for two
  minutes first. Wrong bytes in a shared upload fail it for every requester, and for ten minutes
  the uploads of that key go one at a time. An upload that takes no step for two minutes is
  dropped, and what it wrote is deleted. A call that names a key the pool no longer holds
  rejects with `PnpKeysWantedError`.
- **Sweeping.** A pool deletes every `supplied-*` file that nothing refers to when it opens (at
  `create`, after a cancel, after the GPU ring grows) and after `prune`, `clear`, `remove` and
  `setQuota` of the key manager. It keeps the recorded files, the index slot of every registered
  key and any file a worker of the origin has open. When a key changes, the old key's parts and
  slot are released unless another location uses them.
- **Storage that refuses a write.** The pool first tries once to make room by letting go of the
  least recently used keys that earlier workers pooled, never a registered key, a key the call
  names or holds attached, a pinned key (`prover.keys.pin("supplied:<location>")`) or a file
  another worker holds open; they are listed as `evicted: [{ location, bytes }]` in the call's
  result or error. If that is not enough, a refused index slot deletes what it wrote, and the key
  goes into the call where the module's memory holds it, else the call rejects with
  `PnpStorageFullError`. [Configuration](configuration.md#suppliedkeyblobminbytes-large-supplied-keys-in-the-pool)
  has the rules and [Browser](getting-started/browser.md#when-storage-runs-out) the handling.
- **In the key manager.** `prover.keys` lists a pooled key as `supplied:<location>`, kind
  `"supplied"`, unpinned unless you pin it. `remove`, `clear`, `prune` and a quota release its
  parts and slot, and a quota counts the three parts, not the slot. The built-in keys are pinned,
  so `clear()` without `includePinned` leaves them.
- **A registered key** (`prover.keys.register`) is one file in `<prefix>keys/`, its three parts
  each behind a `u32` length. When they total 16 MiB or more, calls that name it (`keyIds`) read
  it in place, and only its index slot is in the pool, kept while the key manager holds the key.

### The GPU ring's marks and limits

A page grows the GPU ring for a large circuit, which brings the prover a few hundred MiB outside
the module's memory. Where the device cannot give that, the browser kills the renderer and
returns no error, so the prover keeps two small public records in the origin's storage. They hold
no witness, key or proof.

- **The marker**, `pnp-ring-mark:<ns>`, is written before the canary, before the ring grows and
  before each proof on a grown ring, and removed when the call ends, on `close()` and on
  `pagehide`. While it is live, its context holds a Web Lock, so another tab's live marker is not
  taken for a dead one. A marker found at `create` whose lock nobody holds belongs to a killed tab
  and is turned into a limit.
- **The limits**, `pnp-ring-limits:<ns>`: the ring size the device was found short of, the
  markers left by contexts that could not clear them, the refusals that alone make no limit, and
  for each `k` the memory budget and the memory floor found for that circuit.
- **Where and how long.** localStorage where the context has a window (a page, an extension's
  offscreen document), IndexedDB otherwise, so a page and a worker-hosted prover of one origin
  keep separate records; `<ns>` is `opfs:<prefix>` (`opfs:pnp-tx-` by default) or `module:<url>`.
  A limit holds 7 days, and only while the browser's major version and the device's memory are
  unchanged. Nothing deletes an expired one: the next limit replaces it, or the site's data goes.
- **Reset.** `prover.resetRingLimits()` deletes the limit, the leftovers, the refusals and the
  plans with their floors, and takes a leftover marker that nobody holds.

[Growing the GPU ring, the canary and the ladder](architecture/browser.md#growing-the-gpu-ring-the-canary-and-the-ladder)
explains the growth, and the `gpuRing` row of
[Configuration](configuration.md#13-browser-package-cardananiumprover-web) gives the rules.

## Upgrades and compatibility

- **Public caches.** Every public format carries a version in its magic. A key index head, a
  digest record or an index slot in a format that the running build does not read is "not
  installed", and the index is installed over the same file, so a cache never fails a start. An
  upgrade costs one reinstall of each index, and so does a rollback: an older build refuses an
  index written by a newer one in the same way. For the three built-in keys a reinstall is about
  a second at `k = 15` natively and about two seconds in WebAssembly. It is long for a large
  circuit on a phone, which is why a fetch can install ahead of time.
- **Correctness.** A cache with wrong contents cannot lead to a wrong proof. The index is keyed
  by the digest of the artefact and the proof line, and every proof is verified against its
  circuit's verifier key before it is returned.
- **Session data** has no compatibility promise. The scratch is written and read by one build in
  one session. A journal record or sealed state of an earlier layout, or of one the build does
  not know, is refused with an error that names it, and the proof starts over. No record is
  half-read. A set sealed with AES-256-GCM has its own magic, so a build without the cipher
  refuses it, while one sealed with XChaCha20-Poly1305 keeps its old magic, so an older build
  reads what a newer one wrote.
- **Orphaned files** are swept as described above. A pool record of a version a build does not
  read is treated as torn: nothing is swept, every file is checked before use, and the build
  writes a record of its own version.
- **Interfaces.** The C library's configuration structs carry an `abi_version` and are read only
  as far as it reaches. The loader refuses a WebAssembly module of another ABI version.
