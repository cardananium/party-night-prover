// The network `Prover.create` asks the worker for: ledger 9 when none is named,
// ledger 8 (`"testnet-02"`, legacy, for local networks) when it is. No module,
// no device — a stand-in worker records each `{pnpInit}` and answers
// `{pnpReady}` with the caps a worker would. The worker selects the ledger
// epoch from the manifest the init names (`prover-worker.ts`).
import assert from "node:assert/strict";
import { test } from "node:test";
import { deployedSet, manifestFor } from "@cardananium/prover-core";
import { Prover } from "@cardananium/prover-web";

/** A worker that answers every init at once, as a plain worker without a device would. */
function standInWorker() {
  const inits = [];
  const factory = () => {
    const w = {
      onmessage: null, onerror: null, onmessageerror: null,
      terminate() {},
      postMessage(m) {
        if (!m?.pnpInit) return;
        inits.push({ ...m.pnpInit });
        const ready = {
          abi: 7, tx: true, moduleBytes: 0, compiled: "worker", ledger: null, ledgerReason: "none", maxPages: m.pnpInit.maxPages,
          threads: 1, threadsReason: null, gpu: false, ntt: false, cancelCell: false, storeKind: "opfs", attached: null, artefacts: null,
        };
        queueMicrotask(() => w.onmessage?.({ data: { pnpReady: ready } }));
      },
    };
    return w;
  };
  return { factory, inits };
}

const create = (worker, extra = {}) => Prover.create({ worker: worker.factory, fetch: false, compile: "worker", ledger: false, gpu: false, ...extra });

test("no network named: ledger 9 and its deployed set (generation 10)", async () => {
  const w = standInWorker();
  const prover = await create(w);
  try {
    const l9 = manifestFor("ledger-9");
    assert.equal(prover.network, "ledger-9");
    assert.equal(w.inits[0].network, "ledger-9", "the worker opens the ledger 9 manifest and selects epoch 9");
    assert.deepEqual(prover.deployedPaths(), deployedSet(l9));
    assert.ok(prover.deployedPaths().some((p) => p.startsWith("dust/10/")));
  } finally {
    prover.close();
  }
});

test('ledger 8 stays reachable by naming "testnet-02"', async () => {
  const w = standInWorker();
  const prover = await create(w, { network: "testnet-02" });
  try {
    assert.equal(prover.network, "testnet-02");
    assert.equal(w.inits[0].network, "testnet-02");
    assert.deepEqual(prover.deployedPaths(), deployedSet(manifestFor("testnet-02")));
    assert.ok(prover.deployedPaths().some((p) => p.startsWith("dust/9/")));
  } finally {
    prover.close();
  }
});
