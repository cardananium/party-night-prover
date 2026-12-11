import assert from "node:assert/strict";
import { test } from "node:test";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { spawnSync } from "node:child_process";
import { Prover } from "@cardananium/prover-web";
import { nodeWorkerFactory } from "./node-worker.mjs";
import { fixtureServer } from "./fixture-server.mjs";
import { fixtureDir, missingFixture } from "../../core/test/support/fixtures.mjs";

const root = process.env.PNP_ROOT ?? fileURLToPath(new URL("../../../", import.meta.url));
// The stand build of the host module: the proofs are seeded (`seed: 42`), which only its entry point takes.
const wasm = process.env.PNP_WASM ?? join(root, "web/out/pnp_wasm_stand.wasm");
const cache = process.env.PNP_LEDGER9_ARTEFACTS ?? process.env.MIDNIGHT_PP ?? join(process.env.XDG_CACHE_HOME ?? join(homedir(), ".cache"), "midnight/zk-params");
// The ledger 9 fixtures are Midnight-derived: the fixture cache's (ci/fetch-fixtures.sh).
const fixtures = fixtureDir("ledger9");
const verifier = process.env.PNP_LEDGER9_VERIFY ?? join(root, "rust/target/debug/examples/verify");
const missing = [wasm, verifier, join(cache, "dust/10/spend.prover")].filter(p => !existsSync(p));
const noFixture = missingFixture("ledger9", "contract-call.unproven", "keys/count.prover", "keys/count.verifier", "keys/count.bzkir");
const v9 = !missing.length && !noFixture && WebAssembly.Module.exports(new WebAssembly.Module(readFileSync(wasm))).some(e => e.name === "pnpw_prove_tx_seeded");

test("ledger9 web SDK proves a registered ZKIR3 contract, reopens its cache and applies under the ledger", { skip: missing.length ? `missing: ${missing.join(", ")}` : noFixture ? noFixture : !v9 ? "build the stand module (./scripts/build-wasm.sh stand)" : false, timeout: 180_000 }, async t => {
  const dir = mkdtempSync(join(tmpdir(), "pnp-sdk-ledger9-"));
  const server = await fixtureServer(cache);
  const options = {
    network: "ledger-9", source: server.base,
    assets: { wasm: pathToFileURL(wasm) }, gpu: false, threads: 1, ledger: false,
    totalBytes: 512 * 1048576,
    store: { kind: "module", url: new URL("./file-store.mjs", import.meta.url).href, args: { dir } },
    worker: nodeWorkerFactory(),
  };
  let prover;
  try {
    prover = await Prover.create(options);
    assert.equal(prover.caps.module.tx, true);
    assert.equal(prover.caps.attached.locations, 3);
    // This circuit uses k11, while all built-in proofs use k13..15.
    await prover.fetchArtefacts({ paths: ["bls_midnight_2p11"] });
    assert.equal(prover.caps.attached.locations, 3);
    assert.equal(prover.caps.attached.indexes, 3);
    assert.equal(prover.caps.attached.srs, 4);
    const material = Object.fromEntries([["proverKey", "prover"], ["verifierKey", "verifier"], ["irSource", "bzkir"]].map(([name, ext]) => [name, new Uint8Array(readFileSync(join(fixtures, `keys/count.${ext}`)))]));
    await prover.keys.register({ id: "ledger9-count:v1", location: "count", version: "1", material });
    const tx = new Uint8Array(readFileSync(join(fixtures, "contract-call.unproven")));
    const selected = { keyIds: ["ledger9-count:v1"] };
    const check = await prover.checkTransaction(tx, selected);
    assert.equal(check.external, 1);
    assert.ok(check.walk.some(p => p.location === "count"));
    assert.ok(check.walk.some(p => p.location === "midnight/dust/spend"));
    const estimate = await prover.estimateTransaction(tx, selected);
    assert.equal(estimate.proofs, check.proofs);
    assert.equal(estimate.fits, true);
    const events = [];
    const proven = await prover.proveTransaction(tx, { ...selected, unstable: { seed: 42 }, onProgress: p => events.push(p) });
    assert.ok(proven.proofStats.every(p => p.proverKind === "paged"));
    assert.deepEqual(proven.proofs, { done: check.proofs, total: check.proofs });
    assert.ok(events.length > 0);
    const output = join(dir, "contract-call.proven");
    writeFileSync(output, proven.bytes);
    const applied = spawnSync(verifier, ["contract-call", output], { env: { ...process.env, MIDNIGHT_PP: cache, RAYON_NUM_THREADS: "4" }, encoding: "utf8", timeout: 90_000 });
    assert.equal(applied.status, 0, `${applied.stdout}\n${applied.stderr}`);
    t.diagnostic(applied.stdout.trim());
    prover.close();
    prover = await Prover.create(options);
    await prover.fetchArtefacts({ paths: ["bls_midnight_2p11"] });
    assert.equal((await prover.keys.get("ledger9-count:v1")).version, "1");
    assert.equal(Object.keys(prover.caps.attached.installed).length, 3);
    assert.ok(Object.values(prover.caps.attached.installed).every(p => p.reopened));
    const repeated = await prover.proveTransaction(tx, { ...selected, unstable: { seed: 42 } });
    assert.deepEqual(repeated.bytes, proven.bytes);
    t.diagnostic(`ledger9: ${check.proofs} proofs, ${proven.ms} ms, retained and current circuits`);
  } finally {
    prover?.close();
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
