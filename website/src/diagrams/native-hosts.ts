// Native and mobile hosts (docs/architecture/native-hosts.md): every binding over one C
// library, and what the library runs on.
import type { FlowSpec } from "@site/src/components/diagrams/kit/types";

export const nativeHosts: FlowSpec = {
  kind: "flow",
  id: "native-hosts",
  title: "Native and mobile hosts over libpnp",
  cols: 3,
  narrowCols: 2,
  cards: [
    { id: "rn", at: [0, 0], narrow: [0, 0], kicker: "app" },
    { id: "swift", at: [1, 0], narrow: [1, 0], kicker: "app" },
    { id: "c", at: [2, 0], narrow: [0, 2], kicker: "program" },
    { id: "turbo", at: [0, 1], narrow: [0, 1], kicker: "binding" },
    { id: "pkg", at: [1, 1], narrow: [1, 1], kicker: "binding" },
    { id: "lib", at: [1, 2], narrow: [1, 2], kicker: "pnp-ffi", accent: true, badge: 1 },
    { id: "prover", at: [1, 3], narrow: [0, 3], badge: 2 },
    { id: "metal", at: [0, 4], narrow: [0, 4], kicker: "GPU" },
    { id: "vulkan", at: [1, 4], narrow: [1, 4], kicker: "GPU" },
    { id: "files", at: [2, 4], narrow: [1, 3], badge: 3 },
  ],
  edges: {
    "c>lib": { via: [[2, 1]] },
  },
  notes: [
    {
      n: 1,
      title: "The C ABI",
      text: "libpnp (the crate pnp-ffi) is a static library for iOS and a shared library for Android and desktops, with the header in pnp.h. All buffers are caller-owned, and no Rust allocation crosses the boundary.",
    },
    {
      n: 2,
      title: "The same prover on every host",
      text: "Every host is the same prover over the same store, with the platform's blobs, entropy, clock, threads and optional GPU.",
    },
    {
      n: 3,
      title: "The files",
      text: "The artefact directory, the key indexes and the scratch directory live on the device; a Rust program links the crates directly and needs no C layer.",
    },
  ],
};
