# Artefacts, keys and the key index

A proof needs public files: the circuit's proving key, verifier key and IR, and the SRS.
The prover gets them, checks them and turns a proving key into the form the paged prover
reads. Read this page when you plan an application's downloads and disk, or supply the keys
of your own contract circuits.
[Networks and artefacts](../networks.md) lists the files and their sizes, and
[Storage formats](../storage-formats.md#the-key-index) says where the key index lives and what
removes it.

```mermaid
flowchart TD
  %% site: artefact-fetch
  manifest["Manifest: every file with its length and pinned SHA-256"] --> fetch["Fetcher: download with Range resume into a .part file"]
  source[("Source: the network's bucket, a mirror or a directory")] --> fetch
  fetch --> hash{"Does the whole file match its SHA-256?"}
  hash -->|"no"| refuse(["Refused, and the error names the file"])
  hash -->|"yes"| cache[("Artefact cache: the file under its final name")]
  cache --> install["Install the proving key: stream its columns into a store"]
  install --> index[("Key index, beside the artefact: reopened for every later proof")]
```

## Manifests and fetching

`pnp-artefacts` is the library that lists, fetches and checks the artefacts.

- A **manifest** per network lists every file (the SRS files `bls_midnight_2p<k>` and
  the built-in circuits' `.prover`, `.verifier` and `.bzkir` files) with its length and
  a pinned SHA-256. The pins equal upstream's, which come from the published ledger and
  zswap crates.
- The **fetcher** downloads with `Range` resume into `<path>.part`, hashes the whole
  file, and renames it on a match. A mismatch is refused with an error that names the
  file, and is never refetched automatically. A wrong file under its final name is kept
  and refused, because deleting is the application's decision.
- The **source** is a base URL (the network's bucket by default, overridable by
  environment variable), a local directory, or any implementation of the `Source`
  trait. The browser loader carries the same manifest, generated from the same JSON by a
  script, and fetches into OPFS with the digest computed on the stream.
- `Artefacts::install_key` writes the key index beside the artefact, in the layout that
  contexts reopen.

The keys of a dApp's contract circuits are not in any manifest. The application supplies
them, as [Proving a transaction](transactions.md#contexts-built-in-circuits-and-contract-circuits)
describes.

## The key index

Installing a proving key streams its `.prover` payload, column by column, into a
persistent store. The store holds the coefficient form of every key column, the Lagrange
form where something reads it and, at small `k`, the *class forms* described below.

- The index is keyed by the artefact's digest and by the proof line's domain.
- Later processes reopen it instead of reinstalling it.
- A magic number in its head file gives its version. An index written by an older format
  reads as "not installed" and is reinstalled over the same file.
- What stays resident is a `KeyHead` of kilobytes: `k`, the lowered circuit, the domain,
  the commitments and the column ids.

## Class forms

The quotient's numerator is evaluated over an extended domain of `c·n` points, where
`n = 2^k` and `c` is a small power of two set by the circuit's degree. The prover never
builds that domain. It evaluates the quotient *class-major*: the extended domain splits
into `c` residue classes of `n` points, and a column's **class form** is its evaluation
over one class. To compute one, twist the coefficients by a power of the class's shift
and run an `n`-point transform.

The class forms of the key's columns (fixed and permutation) depend on the key alone. A
host can therefore store them in the key index (`Forms::WithClasses`, the default up to
`k = 15`) and read them instead of recomputing them for every proof. Above that size the
index keeps the coefficient forms, and the Lagrange forms where something reads them,
and the class forms are recomputed per proof. A host that prefers time to disk can ask
for class forms there too, at about three times the index size.

## The SRS

The published file, `bls_midnight_2p<k>`, holds `k`, then the monomial bases, then the
Lagrange bases, as uncompressed affine points. It is opened paged. Commitments stream
from it in blocks through the [backend seam](gpu.md#the-backend-seam)'s streaming MSM,
and no decoded copy exists.
