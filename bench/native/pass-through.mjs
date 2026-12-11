#!/usr/bin/env node
// Prove a "pnp-unproven-tx/1" request through a proof server over HTTP, as a wallet does,
// using only the files the request names; print one JSON line.
//
//   node bench/native/pass-through.mjs <request.json> --server URL [--mode check-prove|prove-tx] [--label TEXT]
//
//   check-prove (default): the ledger's Transaction.prove() (@midnightntwrk/ledger-v9 1.0.2, Node)
//                with a provider posting /check and /prove per proof: midnight-js's
//                httpClientProofProvider and the wallet SDK's HttpProverClient.
//   prove-tx:   one POST /prove-tx (createProvingTransactionPayload); proof-server 9.0.2 refuses a
//                ZKIR 3 contract call there, pnp-proof-server proves it with --prove-tx-zkir3.
// The line: wall of the whole proving (client side, including the payloads' encoding and
// transfer), every request's route, status, size and time, the proven length, and the
// ledger's deserialization of the answer as a check.
import { readFileSync } from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "web", "package.json"));
const { CostModel, Transaction, createCheckPayload, createProvingPayload, createProvingTransactionPayload, parseCheckResult } = await import(require.resolve("@midnightntwrk/ledger-v9"));

const args = process.argv.slice(2);
const flag = (name, dflt) => { const i = args.indexOf(`--${name}`); return i >= 0 ? args[i + 1] : dflt; };
const requestPath = path.resolve(args[0]);
const dir = path.dirname(requestPath);
const m = JSON.parse(readFileSync(requestPath, "utf8"));
const server = flag("server");
const mode = flag("mode", "check-prove");
const read = (f) => new Uint8Array(readFileSync(path.join(dir, f.file)));
const material = new Map((m.calls ?? []).map((c) => [c.keyLocation, { proverKey: read(c.proverKey), verifierKey: read(c.verifierKey), ir: read(c.ir) }]));
const requests = [];
async function post(route, body) {
  const t0 = performance.now();
  const r = await fetch(new URL(route, server), { method: "POST", headers: { "content-type": "application/octet-stream" }, body });
  const bytes = new Uint8Array(await r.arrayBuffer());
  const ms = performance.now() - t0;
  requests.push({ route, status: r.status, reqBytes: body.length, resBytes: bytes.length, ms: Math.round(ms) });
  if (!r.ok) throw new Error(`${route}: HTTP ${r.status}: ${Buffer.from(bytes).toString("utf8").slice(0, 500)}`);
  return bytes;
}
const line = { bench: "server", server, mode, label: flag("label", null), request: requestPath, ok: false };
const t0 = performance.now();
try {
  const tx = Transaction.deserialize("signature", "pre-proof", "pre-binding", read(m.tx));
  let proven;
  if (mode === "prove-tx") proven = await post("/prove-tx", createProvingTransactionPayload(tx, material));
  else {
    const provider = {
      check: async (preimage, loc) => parseCheckResult(await post("/check", createCheckPayload(preimage, material.get(loc)?.ir))),
      prove: (preimage, loc, binding) => post("/prove", createProvingPayload(preimage, binding, material.get(loc))),
      lookupKey: async (loc) => material.get(loc),
    };
    proven = (await tx.prove(provider, CostModel.initialCostModel())).serialize();
  }
  line.wall_ms = Math.round(performance.now() - t0);
  Transaction.deserialize("signature", "proof", "pre-binding", proven);
  line.proven_bytes = proven.length;
  line.ok = true;
} catch (err) {
  line.wall_ms = Math.round(performance.now() - t0);
  line.error = String(err?.message ?? err).slice(0, 1000);
}
line.requests = requests;
line.proofs = requests.filter((r) => r.route === "/prove").length;
line.prove_ms = requests.filter((r) => r.route === "/prove" || r.route === "/prove-tx").reduce((a, r) => a + r.ms, 0);
console.log(JSON.stringify(line));
process.exit(line.ok ? 0 : 1);
