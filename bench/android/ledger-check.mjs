#!/usr/bin/env node
// The ledger check of one proven transaction, as the other arms do it: read back by
// @midnightntwrk/ledger-v9's own deserializer (`Transaction.deserialize("signature", "proof",
// "pre-binding", bytes)`). Prints one JSON line {"ledgerCheck": true|false, "bytes": n, "error"?}.
//
//   node bench/android/ledger-check.mjs <proven.bin>
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(path.join(HERE, "..", "web", "package.json"));
const { Transaction } = await import(require.resolve("@midnightntwrk/ledger-v9"));
const out = { ledgerCheck: false, bytes: 0 };
try {
  const bytes = readFileSync(process.argv[2]);
  out.bytes = bytes.length;
  Transaction.deserialize("signature", "proof", "pre-binding", new Uint8Array(bytes));
  out.ledgerCheck = true;
} catch (e) {
  out.error = String(e?.message ?? e).slice(0, 300);
}
console.log(JSON.stringify(out));
