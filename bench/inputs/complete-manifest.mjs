#!/usr/bin/env node
// Completes a Compact contract's compiler/contract-manifest.json with the files a `--skip-zk`
// compile does not list: keys/* and zkir/*.bzkir, each with its size and SHA-256 (streamed, so a
// key over 4 GiB is hashed too). heavy-variant.sh uses it at k = 23 and 24, where Compact 0.36.1
// writes the keys but cannot hash a file that large for its own manifest; midnight-js refuses an
// artifact the manifest does not list.
//
//   node bench/inputs/complete-manifest.mjs <contracts/managed/<name>>
import { createHash } from "node:crypto";
import { createReadStream, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";

const dir = path.resolve(process.argv[2] ?? ".");
const file = path.join(dir, "compiler", "contract-manifest.json");
const manifest = JSON.parse(readFileSync(file, "utf8"));
const sha = (f) => new Promise((resolve, reject) => { const h = createHash("sha256"); createReadStream(f).on("data", (d) => h.update(d)).on("end", () => resolve(h.digest("hex"))).on("error", reject); });
const entry = async (f) => ({ type: "file", size: statSync(f).size, hash: await sha(f) });
manifest.zkir ??= { type: "directory" };
for (const n of readdirSync(path.join(dir, "zkir")).sort()) if (!manifest.zkir[n]) manifest.zkir[n] = await entry(path.join(dir, "zkir", n));
const zkir = { type: "directory" };
for (const n of Object.keys(manifest.zkir).filter((n) => n !== "type").sort()) zkir[n] = manifest.zkir[n];
manifest.zkir = zkir;
manifest.keys = { type: "directory" };
for (const n of readdirSync(path.join(dir, "keys")).sort()) manifest.keys[n] = await entry(path.join(dir, "keys", n));
writeFileSync(file, JSON.stringify(manifest, null, 2) + "\n");
console.log(`${file}: ${Object.keys(manifest.keys).length - 1} keys, ${Object.keys(manifest.zkir).length - 1} zkir files`);
