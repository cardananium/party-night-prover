/*
 * The TurboModule behind `@cardananium/prover-react-native`: one C++ class over the
 * `pnp.h` C ABI, shared by iOS and Android. The
 * per-platform code is registration only — `../ios/PartyNightProverModule.mm` hands
 * this object to RCTTurboModuleManager, and on Android the autolinking
 * generator instantiates it by the name in `react-native.config.cjs`
 * (`cxxModuleHeaderName`), which is why the class is called exactly
 * `PartyNightProver` and lives in `facebook::react`.
 *
 * The method surface is `src/spec/NativePartyNightProver.ts`; the generated
 * `NativePartyNightProverCxxSpec` template checks every signature here
 * against it at compile time. Every rule the implementation follows is the C
 * ABI's (see the spec's comment and pnp.h):
 *
 *   - `pnp_context_prepare` and `pnp_context_prove` block for the whole
 *     install / proof. They run on this module's proving executor — one
 *     thread, jobs in order — and hand a Promise back to JS at once. Never
 *     the JS thread.
 *   - The calls that take no runtime lock (`pnp_artefacts_fetch`,
 *     `pnp_check_tx`, `pnp_estimate_tx`: artefacts.rs and tx.rs run them
 *     through `runtime::boundary`, not `runtime::job`) run on a second,
 *     auxiliary executor, so a fetch, a check or an estimate does not
 *     wait behind a proof in flight. Each lane is a queue of its own;
 *     the proving lane alone owns
 *     the active handle.
 *   - `pnp_cancel(handle)` is designed to be called from another thread
 *     while a job runs: `cancel` is synchronous and calls it on the JS
 *     thread directly.
 *   - The C runtime serialises jobs itself and answers PNP_ERR_BUSY to a
 *     second caller; the executor makes that a queue for JS callers, so two
 *     `prove` calls from one app run one after the other instead of the
 *     second failing.
 *   - The proof buffer is `PNP_CONTEXT_PROOF_CAPACITY` bytes allocated here,
 *     once per proof, and no allocation crosses the ABI.
 *
 * Errors: a rejected promise carries the message `pnp:CODE:PNP_ERR_NAME`
 * (the bridging layer's `Error` is a message, nothing else), and the
 * synchronous struct getters throw a JS Error with a numeric `code`
 * property; `src/index.ts` turns both into `ProverError`.
 *
 * Secrets: the witness is a caller-supplied `ProofPreimage`. Its base64 copy
 * and its decoded bytes are zeroed here as soon as the C call returns,
 * success or failure; the proof buffer is zeroed after it is encoded. What
 * this module cannot erase is the JS string the caller built (the JS heap
 * owns it) — documented in the package README.
 */
#pragma once
#include <set>
#include <map>

#include <RNPartyNightProverSpecJSI.h>

#include "PartyNightCodec.h"

/** `PnpProgress` / `PnpEvent` as this header carries them (pnp.h is
 *  included by the .cpp only, so the module's users need no C header). */
struct PnpProgressView {
  uint64_t phase, phases, bytesDone, bytesPlanned, blocksDone, gpuBlocksDone, msElapsed, msPaused, state, job;
  std::string phaseName;
  /** The transaction's counters (the two trailing words of `PnpProgress`). */
  uint64_t proofsDone = 0, proofsTotal = 0;
};
struct PnpEventView {
  uint64_t kind, a, b, ms;
};
/** `PnpArtefactsProgress`: one report of the artefact fetch. */
struct PnpFetchView {
  std::string path;
  uint64_t done, total, setDone, setTotal, file, files;
};

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace facebook::react {

/** `NativePrepareConfig` (codegen: strings and doubles, in spec order; the
 *  optional `flags` word last — `PNP_CONTEXT_FLAG_RESIDENT_PROVER` or 0). */
using PartyNightPrepareConfig = NativePartyNightProverNativePrepareConfig<
    std::string, double, std::string, std::string, std::string, std::string,
    double, double, std::string, double, double, double, std::optional<double>, std::optional<double>, std::optional<double>>;
template <>
struct Bridging<PartyNightPrepareConfig>
    : NativePartyNightProverNativePrepareConfigBridging<PartyNightPrepareConfig> {};

/** `NativeContextInfo`. */
using PartyNightContextInfo =
    NativePartyNightProverNativeContextInfo<double, double, double, double>;
template <>
struct Bridging<PartyNightContextInfo>
    : NativePartyNightProverNativeContextInfoBridging<PartyNightContextInfo> {};

/** `NativePagedStats`: `PnpPagedStats`, field for field — 18 doubles, then
 *  the 8 the fastest path appended, then
 *  `msPaused`, optional in the spec so an older native
 *  side still types. */
using PartyNightPagedStats = NativePartyNightProverNativePagedStats<
    double, double, double, double, double, double, double, double, double,
    double, double, double, double, double, double, double, double, double,
    std::optional<double>, std::optional<double>, std::optional<double>, std::optional<double>,
    std::optional<double>, std::optional<double>, std::optional<double>, std::optional<double>,
    std::optional<double>>;
template <>
struct Bridging<PartyNightPagedStats>
    : NativePartyNightProverNativePagedStatsBridging<PartyNightPagedStats> {};

/** `NativeEstimate`: `PnpEstimate`, field for field — 27 doubles (the C
 *  struct's four `double`s cross as they are). */
using PartyNightEstimate = NativePartyNightProverNativeEstimate<
    double, double, double, double, double, double, double, double, double,
    double, double, double, double, double, double, double, double, double,
    double, double, double, double, double, double, double, double, double>;
template <>
struct Bridging<PartyNightEstimate>
    : NativePartyNightProverNativeEstimateBridging<PartyNightEstimate> {};

/** `NativeProgress`: `PnpProgress`, field for field — 10 doubles, the
 *  phase's name, and the transaction's two counters (optional in
 *  the spec so an older native side still types). */
using PartyNightProgress = NativePartyNightProverNativeProgress<
    double, double, double, double, double, double, double, double, double, double, std::string,
    std::optional<double>, std::optional<double>>;
template <>
struct Bridging<PartyNightProgress>
    : NativePartyNightProverNativeProgressBridging<PartyNightProgress> {};

/** `NativeEvent`: `PnpEvent`. */
using PartyNightEvent = NativePartyNightProverNativeEvent<double, double, double, double>;
template <>
struct Bridging<PartyNightEvent>
    : NativePartyNightProverNativeEventBridging<PartyNightEvent> {};

/** `NativeTxConfig`: `PnpTxConfig` — threads, memoryBytes,
 *  deadlineMs, artefactDir, scratchDir, the optional flags word, the
 *  optional base64 sealing key (`scratch_key` under ABI v2), the
 *  ledger epoch, the GPU mode and memory, the optional scratch ceiling
 *  (`scratch_limit_bytes` under ABI v4), and the keys given as files (per
 *  key its location, three paths and "0" or "1" — its index under
 *  scratchDir, or beside it as `PNP_TX_KEY_FILE_BESIDE` — flattened: the
 *  `PnpTxKeyFile`s of `pnp_*_tx_files`). */
using PartyNightTxConfig = NativePartyNightProverNativeTxConfig<
    double, double, double, std::string, std::string, std::optional<double>, std::optional<std::string>, std::optional<double>, std::optional<double>, std::optional<double>, std::optional<double>,
    std::optional<std::vector<std::string>>>;
template <>
struct Bridging<PartyNightTxConfig>
    : NativePartyNightProverNativeTxConfigBridging<PartyNightTxConfig> {};

using PartyNightGpuStatus = NativePartyNightProverNativeGpuStatus<
    double, double, double, double, double, double, double, double, double,
    double, double, double, double>;
template <>
struct Bridging<PartyNightGpuStatus>
    : NativePartyNightProverNativeGpuStatusBridging<PartyNightGpuStatus> {};

/** `NativeTxCheck`: `PnpTxCheck`, 6 doubles. */
using PartyNightTxCheck = NativePartyNightProverNativeTxCheck<double, double, double, double, double, double>;
template <>
struct Bridging<PartyNightTxCheck>
    : NativePartyNightProverNativeTxCheckBridging<PartyNightTxCheck> {};

/** `NativeTxEstimate`: `PnpTxEstimate`, 17 doubles (the C struct's two
 *  `double`s cross as they are). */
using PartyNightTxEstimate = NativePartyNightProverNativeTxEstimate<
    double, double, double, double, double, double, double, double, double,
    double, double, double, double, double, double, double, double>;
template <>
struct Bridging<PartyNightTxEstimate>
    : NativePartyNightProverNativeTxEstimateBridging<PartyNightTxEstimate> {};

/** `NativeFetchReport`: files, bytes, ms. */
using PartyNightFetchReport = NativePartyNightProverNativeFetchReport<double, double, double>;
template <>
struct Bridging<PartyNightFetchReport>
    : NativePartyNightProverNativeFetchReportBridging<PartyNightFetchReport> {};

class PartyNightProver : public NativePartyNightProverCxxSpec<PartyNightProver> {
 public:
  explicit PartyNightProver(std::shared_ptr<CallInvoker> jsInvoker);
  ~PartyNightProver() override;
  AsyncPromise<std::string> keyStore(jsi::Runtime& rt, std::string cacheDir, std::string op, std::string name, std::string value);
  double keyStoreTryLock(jsi::Runtime& rt, std::string cacheDir);
  void keyStoreUnlock(jsi::Runtime& rt, double handle);

  /** `pnp_context_prepare` on the executor; resolves to the handle. */
  AsyncPromise<double> prepare(jsi::Runtime& rt, PartyNightPrepareConfig config);
  /** `pnp_context_prove` on the executor; resolves to the proof, base64. */
  AsyncPromise<std::string> prove(jsi::Runtime& rt, double handle, std::string witnessBase64);
  /** `pnp_cancel`, synchronous, from the calling (JS) thread. */
  double cancel(jsi::Runtime& rt, double handle);
  /** `pnp_pause` / `pnp_resume`, synchronous, from the JS
   *  thread while `prove` blocks the executor: they take the C runtime's job
   *  lock only, never the runtime lock the proof holds. */
  double pause(jsi::Runtime& rt, double handle);
  double resume(jsi::Runtime& rt, double handle);
  /** `pnp_context_release`. */
  double release(jsi::Runtime& rt, double handle);
  /** `pnp_context_session_key` (base64 of 32 bytes;
   *  throws `{ code }`), `pnp_context_set_session_key`,
   *  `pnp_context_has_checkpoint`. */
  std::string sessionKey(jsi::Runtime& rt, double handle);
  double setSessionKey(jsi::Runtime& rt, double handle, std::string keyBase64);
  double hasCheckpoint(jsi::Runtime& rt, double handle);
  /** The platform keystore (`PartyNightKeystore.h`): iOS Keychain, or
   *  `-100` where there is no glue. `keychainGet` returns base64 or null. */
  std::optional<std::string> keychainGet(jsi::Runtime& rt, std::string service, std::string account);
  double keychainSet(jsi::Runtime& rt, std::string service, std::string account, std::string valueBase64);
  double keychainDelete(jsi::Runtime& rt, std::string service, std::string account);
  /** `pnp_context_info`; throws `{ code }` on error. */
  PartyNightContextInfo info(jsi::Runtime& rt, double handle);
  /** `pnp_context_paged_stats`; throws `{ code }` on error. */
  PartyNightPagedStats pagedStats(jsi::Runtime& rt, double handle);
  /** `pnp_estimate`; throws `{ code }` on error. */
  PartyNightEstimate estimate(jsi::Runtime& rt, double handle);
  /** `pnp_set_profile`. */
  double setProfile(jsi::Runtime& rt, double mode, double threads);
  /** `pnp_set_artefact_dir`. */
  double setArtefactDir(jsi::Runtime& rt, std::string path);
  /** `pnp_trim`. */
  double trim(jsi::Runtime& rt);
  /** `pnp_available_memory`. */
  double availableMemory(jsi::Runtime& rt);
  /** `pnp_linked_allocator`. */
  double linkedAllocator(jsi::Runtime& rt);
  /** `pnp_force_cpu_backend`. */
  double forceCpuBackend(jsi::Runtime& rt);
  AsyncPromise<PartyNightGpuStatus> configureGpu(jsi::Runtime& rt, double mode, double totalBytes, double gpuMemoryBytes, double threads);
  PartyNightGpuStatus gpuStatus(jsi::Runtime& rt);
  /** `pnp_progress`; throws `{ code }` on error. Any thread's snapshot, no runtime lock. */
  PartyNightProgress progress(jsi::Runtime& rt, double handle);
  /** `pnp_events`: drain the ring; throws `{ code }` on error. */
  std::vector<PartyNightEvent> events(jsi::Runtime& rt, double handle);
  /** `NativeEventEmitter`'s contract: the listener count decides whether callbacks cross to JS. */
  void addListener(jsi::Runtime& rt, std::string eventName);
  void removeListeners(jsi::Runtime& rt, double count);
  /**
   * The transaction, on the executor: `pnp_prove_tx`
   * over the unproven bytes and the framed dApp keys (base64 in, the
   * proven, unsealed transaction base64 out; both decoded buffers zeroed
   * after the call; the output buffer is `tx.size() + PNP_TX_PROOF_SLACK`);
   * `pnp_check_tx` and `pnp_estimate_tx`, which walk the transaction and
   * read every key it names without the runtime lock (`pnp_tx::Prover` is
   * shared and synchronised; the estimate warms the same contexts the
   * proof reuses), run on the auxiliary lane beside a proof in flight.
   * The active handle while a transaction runs is 0 — `cancel(0)` /
   * `pause(0)` / `resume(0)` / `progress(0)` address it.
   */
  AsyncPromise<std::string> proveTx(jsi::Runtime& rt, PartyNightTxConfig config, std::string txBase64, std::string keysBase64);
  AsyncPromise<PartyNightTxCheck> checkTx(jsi::Runtime& rt, PartyNightTxConfig config, std::string txBase64, std::string keysBase64);
  AsyncPromise<PartyNightTxEstimate> estimateTx(jsi::Runtime& rt, PartyNightTxConfig config, std::string txBase64, std::string keysBase64);
  /** `pnp_tx_last_error`: the last transaction failure's text. */
  std::string txLastError(jsi::Runtime& rt);
  /**
   * `pnp_fixture_prove_tx` (`pnp_bench.h`; a library built without the
   * `bench` feature answers `PNP_ERR_UNSUPPORTED_SIZE`), on the executor: an EMBEDDED
   * transaction fixture (`shielded-transfer`, …) at `seed` — the seeded
   * twin of `proveTx` over bytes the caller cannot choose, so a device can
   * hold `goldens/tx.txt` through the shipped binary. Same config, buffer
   * contract, channels (handle 0) and codes as `proveTx`; the output
   * buffer is `PNP_TX_PROOF_SLACK` (no input length to add). `seed` is the
   * spec's JS number, truncated to `uint64_t` (exact below 2^53).
   */
  AsyncPromise<std::string> proveFixtureTx(jsi::Runtime& rt, PartyNightTxConfig config, std::string name, double seed);
  /**
   * The artefact fetch, on the executor:
   * `pnp_artefacts_fetch` of `network`'s deployed set from `source` (the
   * empty string: the bucket) into `cacheDir`, the C progress callback
   * relayed as `PartyNightProverFetch` device events while a listener is
   * registered, its return value the cancel flag `cancelFetch` sets. One
   * fetch at a time (the auxiliary lane is a queue); the fetch takes no
   * runtime lock and holds no pool thread, so it runs beside a proof
   * rather than behind it. Resolves to `{files, bytes, ms}`; rejects with
   * `pnp:CODE:NAME`.
   */
  AsyncPromise<PartyNightFetchReport> fetchArtefacts(jsi::Runtime& rt, std::string network, std::string cacheDir, std::string source);
  /** One manifest-pinned SRS, using the same fetch lane, progress and cancel flag. */
  AsyncPromise<PartyNightFetchReport> fetchSrs(jsi::Runtime& rt, std::string network, double k, std::string cacheDir, std::string source);
  /** Stops the fetch in flight at its next chunk (the part kept). Synchronous, any thread. */
  double cancelFetch(jsi::Runtime& rt);
  /** `pnp_artefacts_last_error`: the last fetch failure's text. */
  std::string artefactsLastError(jsi::Runtime& rt);

  /**
   * The progress channel: the C callback installed in the
   * constructor (`pnp_set_progress_callback`, 100 ms) runs on the PROVING
   * thread and lands here; with a JS listener the snapshot and the event
   * go out as device events through the CallInvoker (`emitDeviceEvent` →
   * `jsInvoker_->invokeAsync`), so the native thread never touches the
   * runtime. The destructor clears the callback, which waits for a call
   * in flight — `this` outlives every delivery.
   */
  void deliver(const PnpProgressView& p, const PnpEventView* e);
  /** A fetch report, from the executor thread, out as a device event when a listener is registered. */
  void deliverFetch(const PnpFetchView& p);

  /**
   * The fetch in flight: the cancel flag `cancelFetch` sets and
   * the C callback reads, and the module the callback reports through —
   * nulled by the destructor under the mutex, so a fetch that outlives a
   * reload (the executor's worker holds the job) reports to nobody rather
   * than to a freed module.
   */
  struct FetchState {
    std::mutex mutex;
    PartyNightProver* owner = nullptr;
    std::atomic<bool> cancel{false};
  };

  /**
   * An executor: one detached worker thread that drains a queue in order.
   * Jobs own everything they touch (config strings, the promise's shared
   * state); the worker holds the queue through a shared_ptr, so the module
   * can be destroyed (a reload) while a proof is still running — the proof
   * finishes or is cancelled, and its promise settles into a runtime that
   * no longer listens, which the bridging layer tolerates.
   *
   * Two instances: `executor_`, the proving lane (prepare, prove, the
   * transaction and the fixture proofs — everything that is a job of the
   * C runtime), and `auxExecutor_`, the auxiliary lane for the calls the
   * runtime does not serialise (the artefact fetch, the transaction's
   * check and estimate). `cancel` is on neither: it is synchronous on the
   * JS thread, straight into `pnp_cancel`, which the C runtime takes under
   * a lock of its own so it never waits for the job.
   */
  class Executor {
   public:
    Executor() : state_(std::make_shared<State>()) {}
    ~Executor();
    void post(std::function<void()> job);
    /** The context handle a running `prove` is using, or 0. */
    uint64_t activeHandle() const;

   private:
    struct State {
      struct GpuRequest { uint32_t mode; uint64_t total, bytes; uint32_t threads; };
      std::map<uint64_t, GpuRequest> contextGpu;
      std::mutex mutex;
      std::condition_variable wake;
      std::deque<std::function<void()>> queue;
      bool started = false;
      bool stop = false;
      uint64_t active = 0;
    };
    friend class PartyNightProver;
    std::shared_ptr<State> state_;
  };

 private:
  AsyncPromise<PartyNightFetchReport> fetchVerified(jsi::Runtime& rt, std::string network, std::string cacheDir, std::string source, std::optional<uint32_t> k);
  /** The proving lane: the C runtime's jobs, in order. */
  Executor executor_;
  /** The auxiliary lane: fetch, check, estimate — beside a proof, not behind it. */
  Executor auxExecutor_;
  std::set<int> keyLocks_;
  /** JS listeners on the device events (`addListener` / `removeListeners`). */
  std::atomic<int> listeners_{0};
  std::shared_ptr<FetchState> fetch_ = std::make_shared<FetchState>();
};

} // namespace facebook::react
