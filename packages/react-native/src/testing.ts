/**
 * `@cardananium/prover-react-native/testing` — what a test of the integration
 * itself reaches for and a wallet does not: the transaction fixtures a test
 * build of the native library embeds and the call that proves one, the
 * allocator the library was linked with, and the switch that puts every MSM
 * on the CPU. None of it is needed to prove, and none of it is covered by the
 * package's semantic versioning.
 *
 * ```ts
 * import { TX_FIXTURES, proveFixture, linkedAllocator, forceCpuBackend } from '@cardananium/prover-react-native/testing';
 * ```
 */
import Native from './spec/NativePartyNightProver.js';
import { ErrorCode, ProverError } from './index.js';
import type { Prover, TxOptions } from './index.js';

/**
 * The transaction fixtures a test build of the native library embeds
 * (`pnp_fixture_prove_tx`): what `proveFixture` accepts. `contract-call` is
 * not among them (its dApp key is rebuilt by keygen at test time). The
 * goldens are `pnp-conformance/goldens/tx.txt` (seed 42).
 */
export const TX_FIXTURES = ['shielded-transfer', 'fallible-transfer', 'claim-rewards', 'empty-offer', 'guaranteed-only'] as const;

/**
 * Proves one of the embedded transaction fixtures at `seed`, through `pnp_fixture_prove_tx`. It is
 * the seeded counterpart of `Prover.proveTransaction`, over bytes that the application cannot
 * choose, so nothing private crosses the bridge. An app on a phone can use it to check its binary
 * against `goldens/tx.txt` (`shielded-transfer` at seed 42).
 *
 * It uses the same config and errors as `proveTransaction`, and the same controls: `cancel`,
 * `pause`, `resume`, `progress`, `onProgress` and `onEvent`.
 *
 * - Only a library built with the `bench` feature of `pnp-ffi` embeds fixtures. In a shipped
 *   library every name rejects with `UnsupportedSize`, and so does a name that is not embedded.
 * - The fixtures are ledger 8 transactions, so create `prover` with `network: 'testnet-02'` (ledger
 *   8, legacy, for local networks). A ledger 9 prover, the default, rejects with `Format`.
 * - A seed fixes the blinding of the proof, so do not use this for a real transaction. A wallet
 *   calls `Prover.proveTransaction`, whose root RNG is seeded from the CSPRNG of the operating
 *   system.
 */
export function proveFixture(
  prover: Prover,
  name: string,
  seed = 42,
  options: Pick<TxOptions, 'signal' | 'deadlineMs' | 'onProgress' | 'onEvent'> = {},
): Promise<Uint8Array> {
  // `runFixture` is the class's own private method: this entry is its only caller.
  return prover['runFixture'](name, seed, options);
}

/** `pnp_linked_allocator`: 1 system, 2 mmap (3 was pnp-spill, removed). */
export function linkedAllocator(): number {
  return Native.linkedAllocator();
}

/** `pnp_force_cpu_backend`: every MSM on the CPU from now on. */
export function forceCpuBackend(): void {
  const rc = Native.forceCpuBackend();
  if (rc !== ErrorCode.Ok) throw new ProverError(rc, 'forceCpuBackend');
}
