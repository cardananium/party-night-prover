// The block of docs/getting-started/react-native.md that names ProverError, in a file of its
// own because it imports another set of names from the same module than the first block does.
// See react-native.ts for how a region reaches the page.
// #region limits
import { Prover, ProverError } from '@cardananium/prover-react-native';
// #endregion

declare const tx: Uint8Array, location: string;
declare const proverKey: Uint8Array, verifierKey: Uint8Array, irSource: Uint8Array;

async function limits() {
  const keys = { [location]: { proverKey, verifierKey, irSource } };
  // #region limits
  const prover = await Prover.create({
    network: 'ledger-9',
    totalBytes: 768 * 2 ** 20,       // what the app can really spend, not the whole device
    scratchLimitBytes: 8 * 2 ** 30,
  });
  try {
    await prover.proveTransaction(tx, { keys });
  } catch (e) {
    if (e instanceof ProverError && e.codeName === 'ScratchLimit') {
      // the transaction needs more scratch than the scratch ceiling allows: free space, or raise it
    } else if (e instanceof ProverError && e.codeName === 'Budget') {
      // the memory budget is too small for the largest circuit
    } else {
      throw e;
    }
  }
  // #endregion
  prover.release();
}

void limits;
