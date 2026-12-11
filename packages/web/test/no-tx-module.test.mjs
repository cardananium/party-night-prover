// A module without the transaction prover (the product module with its
// `pnpw_prove_tx` export renamed, so the loader sees none) still opens under
// every network: the worker selects a ledger epoch only for a module that has
// the transaction prover, keeps the artefacts and attaches nothing
// (`caps.module.tx` false). The default network is ledger 9, which such a
// module cannot select, so this is what keeps it opening by default.
import assert from "node:assert/strict";
import { test } from "node:test";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Prover } from "@cardananium/prover-web";
import { nodeWorkerFactory } from "./node-worker.mjs";

const root = process.env.PNP_ROOT ?? fileURLToPath(new URL("../../../", import.meta.url));
const wasm = process.env.PNP_WASM ?? join(root, "web/out/pnp_wasm.wasm");

/** Read an unsigned LEB128 at `at`: `[value, next offset]`. */
function leb(bytes, at) {
  let value = 0, shift = 0, b;
  do { b = bytes[at++]; value += (b & 0x7f) * 2 ** shift; shift += 7; } while (b & 0x80);
  return [value, at];
}

/** `bytes` with the export named `from` renamed to `to` (the same length), in the export section only. */
function renameExport(bytes, from, to) {
  assert.equal(from.length, to.length);
  const out = new Uint8Array(bytes);
  const want = new TextEncoder().encode(from);
  let at = 8; // magic and version
  while (at < out.length) {
    const id = out[at];
    const [size, body] = leb(out, at + 1);
    if (id === 7) {
      let [count, p] = leb(out, body);
      for (; count > 0; count--) {
        const [len, name] = leb(out, p);
        if (len === want.length && want.every((c, i) => out[name + i] === c)) {
          out.set(new TextEncoder().encode(to), name);
          return out;
        }
        p = leb(out, name + len + 1)[1]; // kind byte, then the index
      }
      break;
    }
    at = body + size;
  }
  throw new Error(`no export ${from}`);
}

for (const network of [undefined, "testnet-02"]) {
  test(`a module without the transaction prover opens under ${network ?? "the default network"}, keeping its artefacts and attaching nothing`, { skip: !existsSync(wasm), timeout: 120_000 }, async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "pnp-web-no-tx-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const bare = join(dir, "bare.wasm");
    writeFileSync(bare, renameExport(readFileSync(wasm), "pnpw_prove_tx", "xnpw_prove_tx"));
    assert.ok(!WebAssembly.Module.exports(new WebAssembly.Module(readFileSync(bare))).some((e) => e.name === "pnpw_prove_tx"));
    const prover = await Prover.create({
      ...(network ? { network } : {}),
      assets: { wasm: pathToFileURL(bare) }, fetch: false, gpu: false, threads: 1, ledger: false,
      store: { kind: "module", url: new URL("./file-store.mjs", import.meta.url).href, args: { dir } },
      worker: nodeWorkerFactory(),
    });
    try {
      assert.equal(prover.network, network ?? "ledger-9");
      assert.equal(prover.caps.module.tx, false);
    } finally {
      prover.close();
    }
  });
}
