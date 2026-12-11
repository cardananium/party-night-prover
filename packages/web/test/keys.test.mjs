import assert from "node:assert/strict";
import { test } from "node:test";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Prover } from "@cardananium/prover-web";
import { nodeWorkerFactory } from "./node-worker.mjs";
import { fixtureDir, missingFixture } from "../../core/test/support/fixtures.mjs";

const root = process.env.PNP_ROOT ?? fileURLToPath(new URL("../../../", import.meta.url));
const wasm = process.env.PNP_WASM ?? join(root, "web/out/pnp_wasm.wasm");
// The ledger 8 transaction fixtures: the fixture cache's (ci/fetch-fixtures.sh).
const fixtures = fixtureDir("conformance/tx");
const skip = !existsSync(wasm) || missingFixture("conformance/tx", "claim-rewards.unproven", "contract-call.unproven") || false;

test("worker key manager persists registration and quota, resolves keyIds and removes stored bytes", { skip, timeout: 120_000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-web-keys-"));
  // The fixtures are ledger 8 transactions: the network is named (the default is ledger 9).
  const options = { network: "testnet-02", assets: { wasm: pathToFileURL(wasm) }, fetch: false, gpu: false, threads: 1, ledger: false, store: { kind: "module", url: new URL("./file-store.mjs", import.meta.url).href, args: { dir } }, worker: nodeWorkerFactory() };
  let prover;
  try {
    prover = await Prover.create(options);
    const material = { proverKey: new Uint8Array([1, 2, 3]), verifierKey: new Uint8Array([4]), irSource: new Uint8Array([5]) };
    await prover.keys.register({ id: "counter:v1", location: "count", version: "1", material });
    await prover.keys.setQuota(5);
    assert.equal((await prover.keys.list())[0].id, "counter:v1");
    prover.close();
    prover = await Prover.create(options);
    assert.equal((await prover.keys.get("counter:v1")).version, "1");
    assert.equal((await prover.keys.stats()).quotaBytes, 5);
    const tx = new Uint8Array(readFileSync(join(fixtures, "claim-rewards.unproven")));
    await assert.rejects(prover.checkTransaction(tx, { keyIds: ["missing"] }), /unknown key/);
    assert.equal((await prover.checkTransaction(tx, { keyIds: ["counter:v1"] })).proofs, 0);
    const contract = new Uint8Array(readFileSync(join(fixtures, "contract-call.unproven")));
    let missing, supplied;
    await assert.rejects(prover.checkTransaction(contract), e => { missing = e.message; return true; });
    await assert.rejects(prover.checkTransaction(contract, { keyIds: ["counter:v1"] }), e => { supplied = e.message; return true; });
    assert.notEqual(supplied, missing, "registered material reaches the circuit checker instead of a missing-key error");
    assert.equal(await prover.keys.remove("counter:v1"), true);
    assert.equal((await prover.keys.list()).length, 0);
    const { readdirSync } = await import("node:fs");
    assert.equal(readdirSync(join(dir, "managed-keys")).some(n => n.endsWith(".bin")), false);
  } finally { prover?.close(); rmSync(dir, { recursive: true, force: true }); }
});
