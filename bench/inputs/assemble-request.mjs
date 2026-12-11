#!/usr/bin/env node
// A "pnp-unproven-tx/1" input for a captured contract call whose hook could not write its
// manifest (the scenario's hook reads each key file whole to hash it, and Node reads at most
// 2 GiB at once: a k = 22 prover key is 3.6 GB). The files are hashed as streams.
//
//   node bench/inputs/assemble-request.mjs <out dir> <tx.unproven.bin> <the compiled contract: contracts/managed/heavy> <contract address> <k>
import { copyFileSync, createReadStream, mkdirSync, statSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import path from "node:path";

const [out, tx, managed, address, k] = process.argv.slice(2);
if (!k) { console.error("usage: assemble-request.mjs <out dir> <tx> <managed dir> <address> <k>"); process.exit(2); }
const sha = (f) => new Promise((resolve, reject) => { const h = createHash("sha256"); createReadStream(f).on("data", (d) => h.update(d)).on("end", () => resolve(h.digest("hex"))).on("error", reject); });
mkdirSync(path.join(out, "keys"), { recursive: true });
copyFileSync(tx, path.join(out, "tx.unproven.bin"));
const entry = async (rel) => ({ file: rel, bytes: statSync(path.join(out, rel)).size, sha256: await sha(path.join(out, rel)) });
for (const ext of ["prover", "verifier"]) copyFileSync(path.join(managed, "keys", `heavy.${ext}`), path.join(out, "keys", `heavy.${ext}`));
copyFileSync(path.join(managed, "zkir", "heavy.bzkir"), path.join(out, "keys", "heavy.bzkir"));
const vk = await entry("keys/heavy.verifier");
const request = {
  format: "pnp-unproven-tx/1", era: "v9", label: path.basename(out),
  ledger: { package: "@midnightntwrk/ledger-v9", version: "1.0.2" },
  tx: await entry("tx.unproven.bin"),
  calls: [{ keyLocation: `contract:${address}/heavy?vk=${vk.sha256}`, contractAddress: address, circuitId: "heavy", verifierKeyHash: vk.sha256, k: Number(k), proverKey: await entry("keys/heavy.prover"), verifierKey: vk, ir: await entry("keys/heavy.bzkir") }],
  builtins: [], params: [{ k: Number(k), file: `bls_midnight_2p${k}` }],
};
writeFileSync(path.join(out, "request.json"), JSON.stringify(request, null, 2) + "\n");
console.log(`${out}: heavy k=${k}, ${request.calls[0].keyLocation}`);
