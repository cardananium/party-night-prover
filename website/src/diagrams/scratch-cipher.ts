// Performance › Speed within the budget (docs/performance/speed.md), "The scratch cipher": the
// cipher a host seals the scratch with, by what its CPU has.
import type { FlowSpec } from "@site/src/components/diagrams/kit/types";

export const scratchCipher: FlowSpec = {
  kind: "flow",
  id: "scratch-cipher",
  title: "The cipher that seals a scratch chunk, by the CPU's instructions",
  cols: 3,
  narrowCols: 2,
  gapX: 50,
  narrowGapX: 24,
  cards: [
    { id: "chunk", at: [1, 0], narrow: [0, 0], narrowSpan: 2 },
    { id: "aes", at: [1, 1], narrow: [0, 1], narrowSpan: 2 },
    { id: "gcm", at: [0, 2], narrow: [0, 2], accent: true, badge: 1 },
    { id: "xchacha", at: [2, 2], narrow: [1, 2], badge: 2 },
    { id: "neon", at: [1, 3], narrow: [0, 3] },
    { id: "simd", at: [2, 3], narrow: [1, 3], badge: 3 },
  ],
  edges: {
    "aes>gcm": { label: "above" },
    "aes>xchacha": { label: "above" },
    "xchacha>neon": { from: "bottom", to: "top" },
    "xchacha>simd": { from: "bottom", to: "top" },
  },
  notes: [
    {
      n: 1,
      title: "AES where the CPU has it",
      text: "Hardware AES seals much faster per core, and with it a sealed scratch costs about as much as a plain one (no cipher). The key is a subkey per session.",
    },
    {
      n: 2,
      title: "An implementation of its own",
      text: "The general-purpose crates have no vector code for wasm32 and no vector Poly1305 on ARM, so on WebAssembly SIMD and on NEON the cipher is the project's own implementation.",
    },
    {
      n: 3,
      title: "In the browser",
      text: "The browser has no AES instructions, so it keeps XChaCha. The loader feature-detects SIMD and loads the plain module where an engine lacks it. The key's class forms are kept in a second store, authenticated but not encrypted, because they are a function of the public key alone.",
    },
  ],
};
