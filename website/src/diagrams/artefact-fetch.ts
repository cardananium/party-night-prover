// Artefacts, keys and the key index (docs/architecture/artefacts-and-keys.md): from the
// manifest and the source to a checked file in the cache, and the key index beside it.
import type { FlowSpec } from "@site/src/components/diagrams/kit/types";

export const artefactFetch: FlowSpec = {
  kind: "flow",
  id: "artefact-fetch",
  title: "Fetching and installing an artefact",
  cols: 3,
  narrowCols: 2,
  cards: [
    { id: "manifest", at: [0, 0], narrow: [0, 0], kicker: "pnp-artefacts", badge: 1 },
    { id: "fetch", at: [1, 0], narrow: [0, 1], narrowSpan: 2, kicker: "pnp-artefacts", accent: true, badge: 2 },
    { id: "source", at: [2, 0], narrow: [1, 0] },
    { id: "hash", at: [1, 1], narrow: [0, 2] },
    { id: "refuse", at: [2, 1], narrow: [1, 2], badge: 3 },
    { id: "cache", at: [0, 2], narrow: [0, 3], narrowSpan: 2 },
    { id: "install", at: [1, 2], narrow: [0, 4], narrowSpan: 2, badge: 4 },
    { id: "index", at: [2, 2], narrow: [0, 5], narrowSpan: 2 },
  ],
  edges: {
    "hash>refuse": { label: "above" },
  },
  notes: [
    {
      n: 1,
      title: "A manifest per network",
      text: "lists every file with its length and a pinned SHA-256. The pins equal upstream's, which come from the published ledger and zswap crates.",
    },
    {
      n: 2,
      title: "The fetcher",
      text: "downloads with Range resume into <path>.part, hashes the whole file, and renames it on a match.",
    },
    {
      n: 3,
      title: "A mismatch is refused",
      text: "with an error that names the file, and is never refetched automatically. A wrong file under its final name is kept and refused, because deleting is the application's decision.",
    },
    {
      n: 4,
      title: "Installing a proving key",
      text: "streams its .prover payload, column by column, into a persistent store. Later processes reopen it instead of reinstalling it.",
    },
  ],
};
