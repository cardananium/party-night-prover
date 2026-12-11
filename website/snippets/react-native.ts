// The code blocks of docs/getting-started/react-native.md, but the one with ProverError
// (react-native-limits.ts). Each `#region` is shown by the page (`npm run snippets` rewrites the
// page from it, and the site's build fails when the page and this file differ); the whole file
// is type-checked against the declaration files of @cardananium/prover-react-native by
// `npm run check-snippets`. What is outside the regions is only checked.
// #region prove
import { Prover } from '@cardananium/prover-react-native';
// #endregion

declare const unprovenTxBytes: Uint8Array, location: string;
declare const proverKey: Uint8Array, verifierKey: Uint8Array, irSource: Uint8Array;
declare const abortController: AbortController;
declare const ui: { set(done: number, total?: number | null, fraction?: number): void };

async function prove() {
  // #region prove
  const prover = await Prover.create({
    network: 'ledger-9',   // the manifest and the transaction format; 'ledger-9' is the default, 'testnet-02' is ledger 8
    totalBytes: 0,         // the memory budget of the whole transaction; 0 = what the device reports it can spare
    scratchLimitBytes: 0,  // the scratch ceiling: the most scratch the proofs may put on the device at once; 0 = none
  });

  const proven: Uint8Array = await prover.proveTransaction(unprovenTxBytes, {
    keys: { [location]: { proverKey, verifierKey, irSource } },   // your dApp's circuits, by location
    signal: abortController.signal,
    deadlineMs: 120_000,
    onProgress: (p) => ui.set(p.proofs.done, p.proofs.total, p.bytesDone / p.bytesPlanned),
  });

  prover.release();
  // #endregion
  void proven;
}

async function mirror() {
  // #region mirror
  const prover = await Prover.create({
    network: 'ledger-9',
    source: 'https://mirror.example/zk-params',   // a base URL, or a directory laid out like the bucket
    onFetchProgress: (p) => ui.set(p.setDone / p.setTotal),
    signal: abortController.signal,
  });
  await prover.fetchSrs(11, {});                  // the SRS of a contract circuit at another k
  // #endregion
  prover.release();
}

async function checkAndEstimate(prover: Prover) {
  const keys = { [location]: { proverKey, verifierKey, irSource } };
  // #region check-estimate
  const check = await prover.checkTransaction(unprovenTxBytes, { keys });
  // { proofs, kMax, kMin, external, bytesIn, checkMs }: every witness went through its circuit's check

  const est = await prover.estimateTransaction(unprovenTxBytes, { keys });
  // wallMs with a band (wallMsLo, wallMsHi), peakBytes, concurrency, fits, scratchBytes
  // #endregion
  console.log(check.proofs, check.kMax, check.checkMs, est.wallMs, est.wallMsLo, est.peakBytes, est.concurrency, est.fits, est.scratchBytes);
}

async function keyManager(prover: Prover) {
  // #region register-keys
  await prover.keys.register({
    id: 'counter:v1', location: 'my/counter', version: '1',
    material: { proverKey, verifierKey, irSource },
  });
  const proven = await prover.proveTransaction(unprovenTxBytes, { keyIds: ['counter:v1'] });
  await prover.keys.setQuota(256 * 1024 * 1024);
  // #endregion
  void proven;
}

declare const dir: string;

async function keyFiles(prover: Prover) {
  // #region key-files
  // The contract's keys where the app saved them: absolute paths or file:// URIs.
  const heavy = {
    proverKey: `file://${dir}/heavy.prover`,   // 113 MB at k = 17, 0.9 GB at k = 20: read natively, in place
    verifierKey: `${dir}/heavy.verifier`,
    irSource: `${dir}/heavy.bzkir`,
  };
  const proven = await prover.proveTransaction(unprovenTxBytes, { keys: { [location]: heavy } });

  // Or import it into the key store once (streamed natively) and prove by ID.
  await prover.keys.register({ id: 'heavy:v1', location, material: heavy });
  const again = await prover.proveTransaction(unprovenTxBytes, { keyIds: ['heavy:v1'] });
  // #endregion
  void [proven, again];
}

async function background() {
  // #region pause-in-background
  // On by default: the transaction in flight pauses when the app goes to the background and
  // resumes when the app is active again. false installs no AppState subscription.
  const prover = await Prover.create({ pauseInBackground: false });

  // Then the app chooses the moments itself.
  prover.pause();    // parks the transaction in flight at its next checkpoint
  prover.resume();   // releases it
  // #endregion
  prover.release();
}

// The calls the page describes in prose.
function control(prover: Prover) {
  prover.cancel();
  prover.pause();
  prover.resume();
  console.log(prover.gpuStatus(), prover.lastError());
}

void [prove, mirror, checkAndEstimate, keyManager, keyFiles, background, control];
