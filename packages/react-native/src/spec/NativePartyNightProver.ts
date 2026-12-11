/**
 * The TurboModule spec for `@cardananium/prover-react-native`: one method per C
 * entry point of `rust/crates/host/pnp-ffi/include/pnp.h` the JS API uses,
 * with the C types flattened into what codegen accepts (numbers for every
 * integer — byte counts stay below 2^53 — strings for paths and base64 for
 * byte buffers, since codegen has no `Uint8Array`).
 *
 * The native side (`cpp/PartyNightProver.cpp`) is registration and
 * marshalling only; every rule below is the C ABI's:
 *
 * - `prepare` → `pnp_context_prepare` with a `PnpContextConfig` at
 *   `abi_version = 2`: `scratchDir`/`residentBudgetBytes`/`scratchBudgetBytes`/
 *   `threads`/`flags` fill the version-2 tail. A zero `residentBudgetBytes`
 *   (the default) is the AUTO context: the paged
 *   prover under a budget the device chooses — the native side reads the
 *   device's memory, keeps the policy's reserve, caps by `memoryBytes` when
 *   non-zero, splits the rest between the blocks and a RAM tier, holds the
 *   index in memory when the tier covers scratch + index. A non-zero budget
 *   pins the blocks' budget. Either way: the key index installed beside the
 *   `.prover` (or under `scratchDir` when that directory is read-only), the
 *   SRS opened paged, a tiered scratch store per proof (RAM first, sealed
 *   files in `scratchDir` after). `flags` bit 0 (`PNP_CONTEXT_FLAG_RESIDENT_PROVER`)
 *   is the A/B: the resident prover. The memory hints — `memoryBytes` and
 *   `residentBudgetBytes` — pass through as `memory_bytes` and
 *   `resident_budget_bytes`, unchanged. Blocks for the whole call and must
 *   run on the module's background executor; the promise resolves to the
 *   handle or rejects with the `PNP_ERR_*` code.
 * - `prove` → `pnp_context_prove`. Blocks for the whole proof: background
 *   executor, never the JS thread. The native side allocates
 *   `PNP_CONTEXT_PROOF_CAPACITY` (1 MiB, also `info().proofCapacity`) and
 *   returns the `written` bytes; fresh OS entropy on every call; the proof is
 *   verified against the supplied VK before its bytes come back. There is no
 *   seed parameter, by design (the randomness is secret and fresh).
 * - `cancel` → `pnp_cancel(handle)`, called from the JS thread while `prove`
 *   runs on the executor — the reason the module keeps the handle.
 * - `release` → `pnp_context_release`; `trim` → `pnp_trim` (idle only).
 * - `estimate` → `pnp_estimate`: the paged model's estimate
 *   with a band for the proof the context would run — the split prepare
 *   made, the floor, the volumes and I/O, the wall for the selected backend
 *   with `wallMsLo..wallMsHi` around it; a resident context answers zeros
 *   with `route` 3.
 * - `info` → `pnp_context_info`; `pagedStats` → `pnp_context_paged_stats`
 *   (the budget, the admission floor, the block sizes, the scratch store's
 *   high water / reserved / I/O bytes of the last proof, whether the index
 *   was reused, and the prepare/prove walls).
 * - `setProfile` → `pnp_set_profile(mode, threads)`; `PNP_POWER_*` is
 *   `PowerMode` in `index.ts`. `PNP_ERR_BUSY` is a real return.
 * - `setArtefactDir` → `pnp_set_artefact_dir` (where the deployed fixtures'
 *   keys live, for the measurement entry points).
 * - `availableMemory` → `pnp_available_memory`;
 *   `linkedAllocator` → `pnp_linked_allocator`;
 *   `forceCpuBackend` → `pnp_force_cpu_backend`.
 *
 * Synchronous methods return the C return code (`0` = `PNP_OK`, negative =
 * `PNP_ERR_*`); `info` and `pagedStats` throw a `{ code }` error instead
 * because their value is a struct.
 * - `proveTx` / `checkTx` / `estimateTx` → `pnp_prove_tx_files` /
 *   `pnp_check_tx_files` / `pnp_estimate_tx_files` (the keys blob and the
 *   keys given as files, `NativeTxConfig.keyFiles`): the transaction as a wallet sees it, on
 *   the executor, either ledger epoch (`ledgerVersion` → `PnpTxConfig.ledger`,
 *   ABI version 3); `txLastError` → `pnp_tx_last_error`; `proveFixtureTx` →
 *   `pnp_fixture_prove_tx` of `pnp_bench.h` (only in a library built with the
 *   `bench` feature; `UnsupportedSize` in the shipped one): an embedded
 *   fixture at a seed, the golden on a device.
 * - `fetchArtefacts` → `pnp_artefacts_fetch`: the
 *   network's deployed set into the cache directory, verified against the
 *   manifest's pins, on the executor; `cancelFetch` flips the flag the C
 *   progress callback returns; `artefactsLastError` → `pnp_artefacts_last_error`.
 */
import type { TurboModule } from 'react-native';
import { TurboModuleRegistry } from 'react-native';

/** `PnpContextConfig`, ABI version 2. */
export type NativePrepareConfig = {
  /** The application's key location the witness must name (`key_location`). */
  keyLocation: string;
  /** Expected `k`, 3..25. */
  k: number;
  /** `.bzkir` path. */
  irPath: string;
  /** `.prover` path. The key index is installed beside it. */
  proverKeyPath: string;
  /** `.verifier` path. */
  verifierKeyPath: string;
  /** `bls_midnight_2p<k>` path. */
  srsPath: string;
  /** The memory budget of the whole job (`memory_bytes`). */
  memoryBytes: number;
  /** Largest witness accepted (`max_witness_bytes`), 1..16 MiB. */
  maxWitnessBytes: number;
  /** `scratch_dir`; the empty string maps to NULL. */
  scratchDir: string;
  /**
   * `resident_budget_bytes`, the resident budget. 0 = the context derives it from the device (the
   * auto context).
   */
  residentBudgetBytes: number;
  /** `scratch_budget_bytes`; 0 = the volume's free space only. */
  scratchBudgetBytes: number;
  /** `threads`; 0 = the runtime's profile. */
  threads: number;
  /** The flags word (`reserved` in `pnp.h`): `PNP_CONTEXT_FLAG_RESIDENT_PROVER` (1), `PNP_CONTEXT_FLAG_RESUMABLE` (2), `PNP_CONTEXT_FLAG_PLAIN_SCRATCH` (4: no cipher on the scratch) or 0. Optional: an older native side passes 0. */
  flags?: number;
  /** 0 CPU, 1 auto (default), 2 GPU when available and correct. */
  gpuMode?: number;
  gpuMemoryBytes?: number;
};

/** `PnpContextInfo`. */
export type NativeContextInfo = {
  k: number;
  reservedBytes: number;
  maxWitnessBytes: number;
  proofCapacity: number;
};

/** `PnpPagedStats`, field for field. */
export type NativePagedStats = {
  residentBudgetBytes: number;
  residentFloorBytes: number;
  blockRows: number;
  windowRows: number;
  msmRows: number;
  scratchEstimateBytes: number;
  scratchFreeBytes: number;
  scratchHighWater: number;
  scratchReserved: number;
  scratchRead: number;
  scratchWritten: number;
  keyIndexBytes: number;
  keyIndexRead: number;
  srsRead: number;
  indexReused: number;
  prepareMs: number;
  proveMs: number;
  proofs: number;
  // ---- the fastest path; optional: an older
  // native side does not marshal them ----
  /** The whole memory budget, which was split into the resident budget and the RAM tier. */
  totalBudgetBytes?: number;
  /**
   * Where the budget came from: 1 the application's `memoryBytes`, 2 the memory reading of the
   * device, 3 assumed, 0 an explicit `residentBudgetBytes`.
   */
  budgetSource?: number;
  /** The cap of the RAM tier of the scratch store. */
  ramTierBytes?: number;
  /** Last proof: bytes the tier held at the end. */
  ramTierUsed?: number;
  /**
   * Last proof: the bytes read from the sealed files under the scratch store. `scratchDiskWritten`
   * is the bytes written to them. 0 and 0 mean no disk I/O.
   */
  scratchDiskRead?: number;
  scratchDiskWritten?: number;
  /** 1 when the key index is held in memory. */
  indexInRam?: number;
  /** `Route`: 1 in-core (tiered), 2 paged, 3 the resident prover. */
  route?: number;
  // ---- pause; optional for the same reason ----
  /**
   * Last proof: the milliseconds paused by `pause()`. Each pause counts from the first thread that
   * stops to `resume()`, and the pauses are summed. `proveMs` leaves them out.
   */
  msPaused?: number;
};

/** `PnpEstimate`, field for field. */
export type NativeEstimate = {
  k: number;
  /** Threads the budget was derived for. */
  threads: number;
  /**
   * 0 the CPU, 1 a GPU backend (`pnp_select_backend`). The GPU estimate is the CPU model multiplied by
   * the measured Metal ratio.
   */
  backend: number;
  /** 0 a block the model was fitted at; 1 a block below 2^17 rows (the small-block band). */
  regime: number;
  /** `Route`. 0 when the memory floor does not fit. */
  route: number;
  /** 1: the disk part of the scratch is sealed, and the estimate includes the cost. */
  sealed: number;
  /** 1: the memory floor fits the memory budget. */
  fits: number;
  totalBytes: number;
  budgetBytes: number;
  floorBytes: number;
  tierBytes: number;
  scratchEstimateBytes: number;
  keyIndexBytes: number;
  blockRows: number;
  blocksPerColumn: number;
  /**
   * The scratch I/O in column volumes of `32·n` bytes. `ioBytes` is the same in bytes (RAM tier and
   * disk), and `diskIoBytes` is the disk part alone.
   */
  volumes: number;
  ioBytes: number;
  diskIoBytes: number;
  /**
   * The modelled time for the backend, in milliseconds. `wallMsLo` and `wallMsHi` are
   * `wallMs · [bandLo, bandHi]`.
   */
  wallMs: number;
  wallMsLo: number;
  wallMsHi: number;
  /** The cipher's part of `wallMs`. */
  sealedMs: number;
  /** The width of the band (its larger side). `bandLo` and `bandHi` are its two multipliers. */
  band: number;
  bandLo: number;
  bandHi: number;
  /** The scratch rate that the time was computed with (an assumption of the calibration). */
  ioBandwidthBytesPerS: number;
  /** 1: no row was measured for this host, backend and regime, and the band is carried over. */
  bandAssumed: number;
};

/** `PnpProgress`, field for field. */
export type NativeProgress = {
  /** The largest phase index reached, `0..phases`. */
  phase: number;
  /** `PNP_PROGRESS_PHASES` (14). */
  phases: number;
  /** Bytes the proof's stores moved: the scratch's reads + writes and the key index's reads. */
  bytesDone: number;
  /** The split's model for the same; 0 when nothing was planned. */
  bytesPlanned: number;
  /** Store-pass blocks completed. */
  blocksDone: number;
  /** MSM blocks the GPU computed. Filled in when the proof returns. */
  gpuBlocksDone: number;
  /**
   * Wall-clock milliseconds since the first mark of the proof, paused time included. It stops at
   * the last mark.
   */
  msElapsed: number;
  /** Of those, the milliseconds paused (`pause`). */
  msPaused: number;
  /** `PNP_PROGRESS_IDLE` 0 / `_RUNNING` 1 / `_PAUSED` 2. */
  state: number;
  /** The context handle the proof runs (ran) under. */
  job: number;
  /** The phase's name, e.g. `advice.done`. */
  phaseName: string;
  /** Proofs of the running (or last) `proveTx` completed so far; 0 outside one. Optional: an older native side does not marshal it. */
  proofsDone?: number;
  /** The proofs that transaction's walk yields; 0 outside one. */
  proofsTotal?: number;
};

/**
 * `PnpTxConfig`: the configuration of a transaction call. An empty `artefactDir` or `scratchDir`
 * maps to NULL. For `artefactDir`, NULL means the directory that `setArtefactDir` set, else the
 * user cache. For `scratchDir`, NULL means the temporary directory of the process.
 */
export type NativeTxConfig = {
  /** Threads the proofs may use; 0 = the runtime's profile. */
  threads: number;
  /** The memory budget of the whole transaction. 0 = the memory reading of the device alone. */
  memoryBytes: number;
  /**
   * Milliseconds the call may take before it is stopped (`Deadline`, -17). 0 = none. The native
   * watchdog measures it, not a JS timer.
   */
  deadlineMs: number;
  /**
   * The artefact cache. For ledger 9: `<dir>/zswap/10/*`, `<dir>/dust/10/*`,
   * `<dir>/bls_midnight_2p<k>`. For ledger 8: `<dir>/zswap/9/*`, `<dir>/dust/9/*`.
   */
  artefactDir: string;
  /** The scratch and the journal. */
  scratchDir: string;
  /** 0, or `PNP_TX_FLAG_PLAIN_SCRATCH` (1: no cipher on the proofs' scratch). */
  flags?: number;
  /**
   * The app's 32-byte sealing key, as base64, for `PnpTxConfig.scratch_key` (ABI version 2). Every
   * scratch and resumable set of the proofs of the transaction is sealed under it. Absent = a fresh
   * key per proof. It is refused together with the plain flag.
   */
  scratchKeyBase64?: string;
  /**
   * The ledger epoch: 9, or 8 for ledger 8 (legacy, for local networks). Absent is 9. The package
   * always sets it.
   */
  ledgerVersion?: number;
  /** 0 CPU, 1 auto, 2 GPU when available and correct. Absent = auto. */
  gpuMode?: number;
  /** An optional limit on the GPU's buffers, in bytes. 0 = automatic, bounded by the native memory policy. */
  gpuMemoryBytes?: number;
  /**
   * `PnpTxConfig.scratch_limit_bytes` (ABI version 4), the scratch ceiling: the most scratch that
   * the proofs of the transaction may hold on the device at once. Absent or 0 = no scratch ceiling. A
   * transaction that does not fit is refused before the first proof (`ScratchLimit`, -18). A proof
   * that outgrows its share fails with the same code.
   */
  scratchLimitBytes?: number;
  /**
   * The dApp's keys given as files, for `pnp_prove_tx_files` and its siblings. Each key is five
   * strings, and the array is flat:
   *
   * 1. the location;
   * 2. the path of its `.bzkir`;
   * 3. the path of its `.prover`;
   * 4. the path of its `.verifier`;
   * 5. `'1'` for `PNP_TX_KEY_FILE_BESIDE` (a key of the key store, whose key index stays beside
   *    it), or `'0'` (a file of the app: the key index and the digest record go under
   *    `scratchDir`).
   *
   * The array is flat because an array of strings is the plainest form that the codegen of every
   * platform bridges. The native side passes the keys as `PnpTxKeyFile`s. The `.prover` is read in
   * place and does not pass through JavaScript. Absent or empty = no key files: the call then uses
   * the entries without files.
   */
  keyFiles?: string[];
};

/** Native GPU selection and counters. Reasons are decoded by the public API. */
export type NativeGpuStatus = {
  mode: number;
  backend: number;
  reason: number;
  totalBytes: number;
  gpuMemoryBytes: number;
  threads: number;
  probePoints: number;
  cpuMs: number;
  gpuMs: number;
  cached: number;
  gpuCalls: number;
  cpuCalls: number;
  recoveredCalls: number;
};

/** `PnpTxCheck`, field for field. */
export type NativeTxCheck = {
  /** Proofs the walk yields (0 for a ClaimRewards or an empty offer). */
  proofs: number;
  kMax: number;
  kMin: number;
  /** Of `proofs`, those whose key came from the supplied keys. */
  external: number;
  bytesIn: number;
  checkMs: number;
};

/** `PnpTxEstimate`, field for field: the sum of the proofs' estimates with the band. */
export type NativeTxEstimate = {
  proofs: number;
  kMax: number;
  threads: number;
  /** 0 the CPU, 1 a GPU backend. */
  backend: number;
  totalBytes: number;
  /** The sum of the memory floors of the `concurrency` largest proofs, each at its share. */
  peakBytes: number;
  /** The number of proofs that the plan runs at once under `totalBytes`. */
  concurrency: number;
  ioBytes: number;
  diskIoBytes: number;
  /**
   * The time of the proofs run one after another (N=1), in milliseconds. `wallMsLo` and `wallMsHi`
   * are the band around it.
   */
  wallMs: number;
  wallMsLo: number;
  wallMsHi: number;
  bandLo: number;
  bandHi: number;
  bandAssumed: number;
  fits: number;
  /**
   * The scratch that the `concurrency` largest proofs are predicted to hold on the device at once,
   * without the RAM tiers. The plan compares it with `scratchLimitBytes`. 0 when the scratch of
   * every proof stays in memory.
   */
  scratchBytes: number;
};

/**
 * `PnpArtefactsProgress`: one report of the artefact fetch. It gives the file in flight (`path`,
 * with `done` of `total` bytes on disk) and the whole set (`setDone` of `setTotal` bytes, file
 * `file` of `files`). It is emitted as the `PartyNightProverFetch` device event while a listener is
 * registered.
 */
export type NativeFetchProgress = {
  path: string;
  done: number;
  total: number;
  setDone: number;
  setTotal: number;
  file: number;
  files: number;
};

/** What `fetchArtefacts` resolves with: the number of files in the set, their bytes and the time taken. */
export type NativeFetchReport = {
  /** Files in the deployed set (12 for `ledger-9`, as for `testnet-02`). */
  files: number;
  /** Their bytes, every one verified in place when the promise resolves. */
  bytes: number;
  /** Wall-clock milliseconds of the call. For a cache that is already verified, this is the hashing alone. */
  ms: number;
};

/** `PnpEvent`: one event of the proof (`kind` is `PNP_EVENT_*`). */
export type NativeEvent = {
  kind: number;
  a: number;
  b: number;
  /** Milliseconds since the proof's first mark. */
  ms: number;
};

export interface Spec extends TurboModule {
  /**
   * Atomic public-key store operations, on the auxiliary executor, in
   * `<cacheDir>/pnp-managed-keys/`: `read` / `write` (base64 of the packed
   * stored file; a registered key's is kept as its three parts in
   * `<name>.d/`), `remove`, `list`, `artifactSize` / `artifactRemove` (the
   * deployed keys), `import` (a key given as files: `name` the stored file's
   * prefix, `value` the prover key's, the verifier key's and the IR's paths,
   * one a line; streamed into the store, never into memory; answers JSON
   * `{file, digest, bytes, sha256}`) and `files` (a registered key's three
   * paths: `name` its stored file, `value` the record's total length and
   * the verifier key's and the IR's SHA-256, one a line, checked against
   * the files; answers the IR's, the prover key's and the verifier key's
   * paths, one a line).
   */
  keyStore(cacheDir: string, op: string, name: string, value: string): Promise<string>;
  /** Non-blocking namespace file lock; 0 means another process owns it. */
  keyStoreTryLock(cacheDir: string): number;
  keyStoreUnlock(handle: number): void;
  /** `pnp_context_prepare`: resolves to the handle. */
  prepare(config: NativePrepareConfig): Promise<number>;
  /** `pnp_context_prove`: `witnessBase64` is the tagged `ProofPreimage`; resolves to the proof bytes, base64. */
  prove(handle: number, witnessBase64: string): Promise<string>;
  /** `pnp_cancel`. */
  cancel(handle: number): number;
  /**
   * `pnp_pause` / `pnp_resume`: park the proof in flight
   * at its next checkpoint / release it. Synchronous, from the JS thread
   * while `prove` blocks the executor (they take the C runtime's job lock
   * only). `PNP_ERR_HANDLE` when no proof runs under the handle.
   */
  pause(handle: number): number;
  resume(handle: number): number;
  /** `pnp_context_release`. */
  release(handle: number): number;
  /**
   * For a context prepared with flag 2:
   * `pnp_context_session_key` — the 32-byte session key, base64 (drawn at
   * the first call when the host set none); `pnp_context_set_session_key`
   * — the keystore's key back, base64; `pnp_context_has_checkpoint` — 1
   * when a killed proof's record waits under the key, 0 when none, else an
   * error code. `sessionKey` throws `{ code }` (`Handle` on the resident
   * prover, `Format` on a plain-scratch context). Both work
   * on ANY paged context: the key seals every scratch of the context.
   */
  sessionKey(handle: number): string;
  setSessionKey(handle: number, keyBase64: string): number;
  hasCheckpoint(handle: number): number;
  /**
 * The platform keystore the session key lives in between processes: iOS
 * Keychain items of `service`/`account`, accessibility
   * `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, never synced or backed
   * up. `keychainGet` resolves to the base64 value or `null`; `keychainSet`
   * / `keychainDelete` return 0, or a negative code — `-100` where the
   * platform has no keystore glue yet (Android: the app supplies a
   * `SessionKeyStore` over the Android Keystore).
   */
  keychainGet(service: string, account: string): string | null;
  keychainSet(service: string, account: string, valueBase64: string): number;
  keychainDelete(service: string, account: string): number;
  /** `pnp_context_info`. */
  info(handle: number): NativeContextInfo;
  /** `pnp_context_paged_stats`. */
  pagedStats(handle: number): NativePagedStats;
  /** `pnp_estimate`: the estimate with a band; throws `{ code }` on error. */
  estimate(handle: number): NativeEstimate;
  /** `pnp_set_profile`: effective workers (> 0) or an error code. */
  setProfile(mode: number, threads: number): number;
  /** `pnp_set_artefact_dir`. */
  setArtefactDir(path: string): number;
  /** `pnp_trim`. */
  trim(): number;
  /** `pnp_available_memory`. */
  availableMemory(): number;
  /** `pnp_linked_allocator`: 1 system, 2 mmap (3 was pnp-spill, removed). */
  linkedAllocator(): number;
  /** `pnp_force_cpu_backend`. */
  forceCpuBackend(): number;
  /** Bounded GPU probe/selection, on the proving executor while idle. */
  configureGpu(mode: number, totalBytes: number, gpuMemoryBytes: number, threads: number): Promise<NativeGpuStatus>;
  /** Process-wide selection/counters; BUSY while a proof is running. */
  gpuStatus(): NativeGpuStatus;
  /** `pnp_progress`: the running (or last) proof's snapshot, without the runtime lock; throws `{ code }`. */
  progress(handle: number): NativeProgress;
  /** `pnp_events`: drain the ring (the last 64 unread), oldest first; throws `{ code }`. */
  events(handle: number): NativeEvent[];
  /**
   * The `NativeEventEmitter` contract. The native side keeps a listener
   * count: with none, the C callback (`pnp_set_progress_callback`, 100 ms)
   * crosses nothing to JS; with one or more, every callback becomes a
   * `PartyNightProverProgress` device event (the snapshot, plus `event`
   * when one caused it) and each event a `PartyNightProverEvent` — emitted
   * through the CallInvoker (`emitDeviceEvent`), never from the proving
   * thread directly.
   */
  addListener(eventName: string): void;
  removeListeners(count: number): void;
  /**
   * The transaction. `proveTx` → `pnp_prove_tx_files` on the
   * executor: `txBase64` the unproven transaction's bytes (the wallet's
   * `tagged_serialize`), `keysBase64` the framed dApp material (`pnp.h`'s
   * keys blob; the empty string for none) and `config.keyFiles` the keys
   * given as files (read in place); resolves to the proven,
   * unsealed transaction, base64, or rejects with the `PNP_ERR_*` code. The
   * root RNG is the OS CSPRNG's, once per call; no seed parameter. The
   * output buffer is `tx.length + PNP_TX_PROOF_SLACK`. Both buffers are
   * zeroed after the call. `checkTx` → `pnp_check_tx` and `estimateTx` →
   * `pnp_estimate_tx`, on the module's auxiliary lane (they walk the
   * transaction and read every key it names without the runtime's job
   * lock, so they answer beside a proof in flight rather than behind it);
   * they reject with the code. `cancel(0)`,
   * `pause(0)`, `resume(0)`, `progress(0)` address the transaction in
   * flight (handle 0 = the runtime's active job). `txLastError` →
   * `pnp_tx_last_error`: the last failure's text (a location, a reason;
   * never a witness).
   */
  proveTx(config: NativeTxConfig, txBase64: string, keysBase64: string): Promise<string>;
  checkTx(config: NativeTxConfig, txBase64: string, keysBase64: string): Promise<NativeTxCheck>;
  estimateTx(config: NativeTxConfig, txBase64: string, keysBase64: string): Promise<NativeTxEstimate>;
  txLastError(): string;
  /**
   * `proveFixtureTx` → `pnp_fixture_prove_tx` (`pnp_bench.h`, built only with
   * pnp-ffi's `bench` feature; every name is `UnsupportedSize` in a library
   * without it): one of the transaction fixtures the library EMBEDS (`shielded-transfer`,
   * `fallible-transfer`, `claim-rewards`, `empty-offer`,
   * `guaranteed-only`) proved at `seed` — the seeded twin of `proveTx`
   * over bytes the caller cannot choose (no witness, no transaction
   * crosses), so a device can hold `goldens/tx.txt` through the shipped
   * binary: the Swift surface's `TransactionProver.proveFixture`, the
   * Android smoke's leg. The config, the channels (handle 0) and the
   * codes are `proveTx`'s; `UnsupportedSize` for a name not embedded.
   * `seed` is a JS number (the C `uint64_t`; exact below 2^53 — the
   * goldens' is 42). Not the wallet's entry: the production path is
   * `proveTx`, whose root RNG is the OS CSPRNG's.
   */
  proveFixtureTx(config: NativeTxConfig, name: string, seed: number): Promise<string>;
  /**
   * The artefact fetch: `pnp_artefacts_fetch` on the
   * module's auxiliary lane (it takes no runtime lock, so it runs beside a
   * proof, not behind it) — `network`'s deployed set (the three proving locations' keys
   * and the SRS of their `k`, twelve files) from `source` (a base URL; a
   * directory laid out like the bucket; the empty string for the network's
   * bucket) into `cacheDir`, every file verified against the manifest's
   * pinned SHA-256 before it gets its name, a `.part` resumed with
   * `Range`, a wrong file under its final name refused by name (rejects
   * `Artefacts`, the path in `artefactsLastError`). Nothing crosses the
   * wire for a cache already verified. Resolves to the report; rejects
   * with the `PNP_ERR_*` code (`Format` for an unknown network, `Io` for
   * a transport or filesystem failure — the part kept — `Cancelled`).
   * `cancelFetch` stops the transfer in flight at its next chunk (the C
   * callback returns non-zero); it is synchronous, from the JS thread.
   * With a `PartyNightProverFetch` listener every C progress report
   * crosses as a `NativeFetchProgress` device event.
   */
  fetchArtefacts(network: string, cacheDir: string, source: string): Promise<NativeFetchReport>;
  /** One pinned SRS for a dApp circuit; the same progress and cancel channel. */
  fetchSrs(network: string, k: number, cacheDir: string, source: string): Promise<NativeFetchReport>;
  cancelFetch(): number;
  artefactsLastError(): string;
}

/** The device event names the native side emits (see `addListener`). */
export const PROGRESS_EVENT = 'PartyNightProverProgress';
export const EVENT_EVENT = 'PartyNightProverEvent';
/** The artefact fetch's progress (`NativeFetchProgress`). */
export const FETCH_EVENT = 'PartyNightProverFetch';

export default TurboModuleRegistry.getEnforcing<Spec>('PartyNightProver');
