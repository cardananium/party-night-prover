#!/usr/bin/env node
// Regenerate the artefact manifests embedded in packages/core/src/manifests.mjs (@cardananium/prover-core)
// from the JSON files in this directory — the one source the Rust crate
// `include_str!`s. The loader stays one file (scripts/build-wasm.sh copies it
// alone into web/ext), so the manifests are a generated block between two
// markers, replaced in place; running this twice is a no-op.
// `e2e/node/tests/artefacts.test.mjs` fails when the block and the JSON drift.
//
//   node rust/crates/tx/pnp-artefacts/manifests/to-mjs.mjs [--check]

import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const LOADER = join(HERE, "..", "..", "..", "..", "..", "packages", "core", "src", "manifests.mjs");
const BEGIN = "// -- artefact manifests: BEGIN GENERATED (rust/crates/tx/pnp-artefacts/manifests/to-mjs.mjs) --";
const END = "// -- artefact manifests: END GENERATED --";

export function manifestsBlock() {
  const files = readdirSync(HERE).filter((f) => f.endsWith(".json")).sort();
  const entries = files.map((f) => {
    const m = JSON.parse(readFileSync(join(HERE, f), "utf8"));
    return `  ${JSON.stringify(m.network)}: ${JSON.stringify(m, null, 2).split("\n").join("\n  ")},`;
  });
  return [
    BEGIN,
    "/**",
    " * The networks' artefact manifests: bucket paths, exact lengths and the",
    " * SHA-256 pinned per file, generated from the JSON the Rust crate embeds",
    " * (`pnp_artefacts::Manifest`). Do not edit here; edit the JSON and rerun",
    " * the generator.",
    " */",
    "export const MANIFESTS = Object.freeze({",
    ...entries,
    "});",
    END,
  ].join("\n");
}

export function apply(text) {
  const block = manifestsBlock();
  const b = text.indexOf(BEGIN);
  const e = text.indexOf(END);
  if (b === -1 || e === -1 || e < b) throw new Error(`manifests.mjs: the manifest markers are missing (${BEGIN} … ${END})`);
  return text.slice(0, b) + block + text.slice(e + END.length);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const before = readFileSync(LOADER, "utf8");
  const after = apply(before);
  if (process.argv.includes("--check")) {
    if (before !== after) {
      console.error("packages/core/src/manifests.mjs: the embedded manifests differ from manifests/*.json; rerun without --check");
      process.exit(1);
    }
    console.log("packages/core/src/manifests.mjs: manifests up to date");
  } else if (before === after) {
    console.log("packages/core/src/manifests.mjs: manifests already up to date");
  } else {
    writeFileSync(LOADER, after);
    console.log("packages/core/src/manifests.mjs: manifests regenerated");
  }
}
