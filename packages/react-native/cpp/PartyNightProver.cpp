/*
 * See PartyNightProver.h. Everything below is marshalling around pnp.h; the
 * threading rules are in the header's comment and in the spec.
 */
#include "PartyNightProver.h"

#include "PartyNightCodec.h"
#include "PartyNightPublicKeys.h"
#include "PartyNightKeystore.h"

#include <pnp.h>
// The measurement entries (pnp_fixture_prove_tx) exist only in a library built
// with pnp-ffi's `bench` feature, whose build copies pnp_bench.h beside pnp.h;
// the shipped library's headers do not carry it.
#if __has_include(<pnp_bench.h>)
#include <pnp_bench.h>
#define PNP_HAS_BENCH 1
#endif

#include <chrono>
#include <cmath>
#include <cstring>
#include <limits>
#include <utility>
#include <vector>

namespace facebook::react {

// Public-key storage runs on the auxiliary executor; the algorithm lives in
// the shared TypeScript KeyManager, and the platform only owns files/locks.
AsyncPromise<std::string> PartyNightProver::keyStore(jsi::Runtime& rt, std::string cacheDir, std::string op, std::string name, std::string value) {
  AsyncPromise<std::string> promise(rt, jsInvoker_);
  auxExecutor_.post([cacheDir = std::move(cacheDir), op = std::move(op), name = std::move(name), value = std::move(value), promise]() mutable {
    try { promise.resolve(partyNightKeyStore(cacheDir, op, name, value)); }
    catch (const std::exception& e) { promise.reject(Error(std::string("pnp keys: ") + e.what())); }
  });
  return promise;
}

double PartyNightProver::keyStoreTryLock(jsi::Runtime& rt, std::string cacheDir) {
  try {
    int fd = partyNightKeyStoreTryLock(cacheDir);
    if (fd < 0) return 0;
    keyLocks_.insert(fd);
    return static_cast<double>(fd) + 1;
  } catch (const std::exception& e) { throw jsi::JSError(rt, std::string("pnp keys: ") + e.what()); }
}

void PartyNightProver::keyStoreUnlock(jsi::Runtime& rt, double handle) {
  if (!std::isfinite(handle) || handle < 1 || std::floor(handle) != handle || handle > std::numeric_limits<int>::max()) throw jsi::JSError(rt, "pnp keys: invalid lock handle");
  auto found = keyLocks_.find(static_cast<int>(handle) - 1);
  if (found == keyLocks_.end()) throw jsi::JSError(rt, "pnp keys: invalid lock handle");
  partyNightKeyStoreUnlock(*found); keyLocks_.erase(found);
}

namespace {

/**
 * A JS number that must be a non-negative integer below 2^53 (a byte count,
 * a row count, a handle). Anything else is a caller bug, reported as a JS
 * RangeError from the call itself, before any work is queued.
 */
uint64_t toU64(jsi::Runtime& rt, double value, const char* what) {
  if (std::isnan(value) || value < 0 || value > 9007199254740992.0 || std::floor(value) != value) {
    throw jsi::JSError(rt, std::string("PartyNightProver: ") + what + " must be a non-negative safe integer");
  }
  return static_cast<uint64_t>(value);
}

uint32_t toU32(jsi::Runtime& rt, double value, const char* what) {
  uint64_t v = toU64(rt, value, what);
  if (v > std::numeric_limits<uint32_t>::max()) {
    throw jsi::JSError(rt, std::string("PartyNightProver: ") + what + " does not fit 32 bits");
  }
  return static_cast<uint32_t>(v);
}

/** A JS `Error` carrying a numeric `code`, for the synchronous getters. */
jsi::JSError codedError(jsi::Runtime& rt, int32_t code, const char* where) {
  auto ctor = rt.global().getPropertyAsFunction(rt, "Error");
  auto err = ctor.callAsConstructor(rt, jsi::String::createFromUtf8(rt, std::string(where) + ": " + partyNightErrorMessage(code)));
  auto obj = err.asObject(rt);
  obj.setProperty(rt, "code", jsi::Value(static_cast<double>(code)));
  return jsi::JSError(rt, jsi::Value(rt, obj));
}

/** The C callback: `user` is the module. Runs on the proving thread. */
void onNativeProgress(void* user, const PnpProgress* p, const PnpEvent* e) {
  auto* self = static_cast<PartyNightProver*>(user);
  PnpProgressView v{p->phase, p->phases, p->bytes_done, p->bytes_planned, p->blocks_done, p->gpu_blocks_done,
                    p->ms_elapsed, p->ms_paused, p->state, p->job, std::string(reinterpret_cast<const char*>(p->phase_name)),
                    p->proofs_done, p->proofs_total};
  if (e == nullptr) {
    self->deliver(v, nullptr);
  } else {
    PnpEventView ev{e->kind, e->a, e->b, e->ms};
    self->deliver(v, &ev);
  }
}

jsi::Object progressObject(jsi::Runtime& rt, const PnpProgressView& p) {
  jsi::Object o(rt);
  auto d = [](uint64_t v) { return jsi::Value(static_cast<double>(v)); };
  o.setProperty(rt, "phase", d(p.phase));
  o.setProperty(rt, "phases", d(p.phases));
  o.setProperty(rt, "bytesDone", d(p.bytesDone));
  o.setProperty(rt, "bytesPlanned", d(p.bytesPlanned));
  o.setProperty(rt, "blocksDone", d(p.blocksDone));
  o.setProperty(rt, "gpuBlocksDone", d(p.gpuBlocksDone));
  o.setProperty(rt, "msElapsed", d(p.msElapsed));
  o.setProperty(rt, "msPaused", d(p.msPaused));
  o.setProperty(rt, "state", d(p.state));
  o.setProperty(rt, "job", d(p.job));
  o.setProperty(rt, "phaseName", jsi::String::createFromUtf8(rt, p.phaseName));
  // The transaction's counters, always present (0 outside one).
  o.setProperty(rt, "proofsDone", d(p.proofsDone));
  o.setProperty(rt, "proofsTotal", d(p.proofsTotal));
  return o;
}

jsi::Object eventObject(jsi::Runtime& rt, const PnpEventView& e) {
  jsi::Object o(rt);
  auto d = [](uint64_t v) { return jsi::Value(static_cast<double>(v)); };
  o.setProperty(rt, "kind", d(e.kind));
  o.setProperty(rt, "a", d(e.a));
  o.setProperty(rt, "b", d(e.b));
  o.setProperty(rt, "ms", d(e.ms));
  return o;
}

} // namespace

// ---- the executor -----------------------------------------------------------

PartyNightProver::Executor::~Executor() {
  std::shared_ptr<State> st = state_;
  uint64_t active;
  {
    std::lock_guard<std::mutex> lock(st->mutex);
    st->stop = true;
    st->queue.clear();
    active = st->active;
  }
  // A proof still running belongs to a runtime that is going away (reload):
  // ask the C runtime to stop it; the worker exits when the job returns.
  if (active != 0) {
    pnp_cancel(active);
  }
  st->wake.notify_all();
}

void PartyNightProver::Executor::post(std::function<void()> job) {
  std::shared_ptr<State> st = state_;
  bool start = false;
  {
    std::lock_guard<std::mutex> lock(st->mutex);
    if (st->stop) {
      return;
    }
    st->queue.push_back(std::move(job));
    if (!st->started) {
      st->started = true;
      start = true;
    }
  }
  if (start) {
    std::thread([st] {
      for (;;) {
        std::function<void()> next;
        {
          std::unique_lock<std::mutex> lock(st->mutex);
          st->wake.wait(lock, [&] { return st->stop || !st->queue.empty(); });
          if (st->queue.empty()) {
            return;
          }
          next = std::move(st->queue.front());
          st->queue.pop_front();
        }
        next();
      }
    }).detach();
  }
  st->wake.notify_one();
}

uint64_t PartyNightProver::Executor::activeHandle() const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  return state_->active;
}

// ---- the module -------------------------------------------------------------

PartyNightProver::PartyNightProver(std::shared_ptr<CallInvoker> jsInvoker)
    : NativePartyNightProverCxxSpec(std::move(jsInvoker)) {
  // The progress channel: one callback per process, this module's for as
  // long as it lives; 100 ms between ticks, every event as it happens.
  pnp_set_progress_callback(&onNativeProgress, this, 100);
  fetch_->owner = this;
}

PartyNightProver::~PartyNightProver() {
  for (int fd : keyLocks_) partyNightKeyStoreUnlock(fd);
  // Waits for a delivery in flight on the proving thread, so `this` is
  // never dereferenced after it returns.
  pnp_set_progress_callback(nullptr, nullptr, 100);
  // A fetch still running on the executor reports to nobody from here on
  // (and is told to stop at its next chunk).
  {
    std::lock_guard<std::mutex> lock(fetch_->mutex);
    fetch_->owner = nullptr;
  }
  fetch_->cancel.store(true, std::memory_order_relaxed);
}

void PartyNightProver::deliver(const PnpProgressView& p, const PnpEventView* e) {
  if (listeners_.load(std::memory_order_relaxed) <= 0) {
    return;
  }
  // Copies: the views live on the proving thread's stack; the factories
  // run later, on the JS thread, through the CallInvoker.
  PnpProgressView pc = p;
  std::optional<PnpEventView> ec = e ? std::optional<PnpEventView>(*e) : std::nullopt;
  emitDeviceEvent("PartyNightProverProgress", [pc, ec](jsi::Runtime& rt, std::vector<jsi::Value>& args) {
    jsi::Object o = progressObject(rt, pc);
    if (ec) {
      o.setProperty(rt, "event", eventObject(rt, *ec));
    }
    args.emplace_back(std::move(o));
  });
  if (ec) {
    emitDeviceEvent("PartyNightProverEvent", [ev = *ec](jsi::Runtime& rt, std::vector<jsi::Value>& args) {
      args.emplace_back(eventObject(rt, ev));
    });
  }
}

void PartyNightProver::deliverFetch(const PnpFetchView& p) {
  if (listeners_.load(std::memory_order_relaxed) <= 0) {
    return;
  }
  PnpFetchView pc = p;
  emitDeviceEvent("PartyNightProverFetch", [pc](jsi::Runtime& rt, std::vector<jsi::Value>& args) {
    jsi::Object o(rt);
    auto d = [](uint64_t v) { return jsi::Value(static_cast<double>(v)); };
    o.setProperty(rt, "path", jsi::String::createFromUtf8(rt, pc.path));
    o.setProperty(rt, "done", d(pc.done));
    o.setProperty(rt, "total", d(pc.total));
    o.setProperty(rt, "setDone", d(pc.setDone));
    o.setProperty(rt, "setTotal", d(pc.setTotal));
    o.setProperty(rt, "file", d(pc.file));
    o.setProperty(rt, "files", d(pc.files));
    args.emplace_back(std::move(o));
  });
}

AsyncPromise<double> PartyNightProver::prepare(jsi::Runtime& rt, PartyNightPrepareConfig config) {
  // Validate on the JS thread, so a bad number is the caller's exception,
  // not a rejected promise from a job that never should have been queued.
  struct Owned {
    std::string location, ir, pk, vk, srs, scratch;
    uint32_t k, threads, flags;
    uint32_t gpuMode;
    uint64_t gpuBytes;
    uint64_t memory, maxWitness, budget, scratchBudget;
  };
  auto owned = std::make_shared<Owned>();
  owned->location = std::move(config.keyLocation);
  owned->ir = std::move(config.irPath);
  owned->pk = std::move(config.proverKeyPath);
  owned->vk = std::move(config.verifierKeyPath);
  owned->srs = std::move(config.srsPath);
  owned->scratch = std::move(config.scratchDir);
  owned->k = toU32(rt, config.k, "k");
  owned->threads = toU32(rt, config.threads, "threads");
  owned->gpuMode = toU32(rt, config.gpuMode.value_or(1), "GPU mode");
  if (owned->gpuMode > 2) throw jsi::JSError(rt, "PartyNightProver: invalid GPU mode");
  owned->gpuBytes = toU64(rt, config.gpuMemoryBytes.value_or(0), "gpuMemoryBytes");
  // The flags word: bit 0 is the resident prover,
  // the A/B; absent is 0, the paged prover under the device's own budget.
  owned->flags = config.flags ? toU32(rt, *config.flags, "flags") : 0;
  owned->memory = toU64(rt, config.memoryBytes, "memoryBytes");
  owned->maxWitness = toU64(rt, config.maxWitnessBytes, "maxWitnessBytes");
  owned->budget = toU64(rt, config.residentBudgetBytes, "residentBudgetBytes");
  owned->scratchBudget = toU64(rt, config.scratchBudgetBytes, "scratchBudgetBytes");

  AsyncPromise<double> promise(rt, jsInvoker_);
  auto st = executor_.state_;
  executor_.post([owned, st, promise]() mutable {
    PnpContextConfig cfg;
    std::memset(&cfg, 0, sizeof cfg);
    cfg.abi_version = PNP_CONTEXT_ABI_V2;
    cfg.k = owned->k;
    cfg.memory_bytes = owned->memory;
    cfg.max_witness_bytes = owned->maxWitness;
    cfg.key_location = owned->location.c_str();
    cfg.ir_path = owned->ir.c_str();
    cfg.prover_path = owned->pk.c_str();
    cfg.verifier_path = owned->vk.c_str();
    cfg.srs_path = owned->srs.c_str();
    // The spec: the empty string maps to NULL. A paged context needs a
    // directory and pnp_context_prepare says so (PNP_ERR_NULL_ARG).
    cfg.scratch_dir = owned->scratch.empty() ? nullptr : owned->scratch.c_str();
    cfg.resident_budget_bytes = owned->budget;
    cfg.scratch_budget_bytes = owned->scratchBudget;
    cfg.threads = owned->threads;
    cfg.reserved = owned->flags;
    uint64_t handle = 0;
    PnpGpuStatus gpu{};
    int32_t rc = pnp_gpu_auto(owned->gpuMode, owned->memory, owned->gpuBytes, owned->threads, &gpu);
    if (rc == PNP_OK) rc = pnp_context_prepare(&cfg, &handle);
    if (rc == PNP_OK) {
      // Admission may have fallen back to CPU to fit the context.
      pnp_gpu_status(&gpu);
      std::lock_guard<std::mutex> lock(st->mutex);
      st->contextGpu.clear(); // The C runtime owns one prepared context.
      // A prepared context's budget was admitted with this GPU reservation.
      // Reusing it may shrink that cap, but must never grow it afterwards.
      st->contextGpu[handle] = {gpu.backend == 0 ? 0u : owned->gpuMode, gpu.total_bytes, gpu.gpu_bytes, owned->threads};
      promise.resolve(static_cast<double>(handle));
    } else {
      promise.reject(Error(partyNightErrorMessage(rc)));
    }
  });
  return promise;
}

AsyncPromise<std::string> PartyNightProver::prove(jsi::Runtime& rt, double handle, std::string witnessBase64) {
  uint64_t h = toU64(rt, handle, "handle");
  auto text = std::make_shared<std::string>(std::move(witnessBase64));
  AsyncPromise<std::string> promise(rt, jsInvoker_);
  std::shared_ptr<Executor::State> st = executor_.state_;
  executor_.post([st, h, text, promise]() mutable {
    std::vector<uint8_t> witness;
    bool ok = partyNightFromBase64(*text, witness);
    partyNightSecureZero(text->data(), text->size());
    text->clear();
    if (!ok) {
      partyNightSecureZero(witness.data(), witness.size());
      promise.reject(Error(partyNightErrorMessage(PNP_ERR_FORMAT)));
      return;
    }
    std::vector<uint8_t> out(PNP_CONTEXT_PROOF_CAPACITY);
    size_t written = 0;
    {
      std::lock_guard<std::mutex> lock(st->mutex);
      st->active = h;
    }
    int32_t rc = PNP_OK;
    Executor::State::GpuRequest gpuRequest{1, 0, 0, 0};
    bool haveGpuRequest = false;
    {
      std::lock_guard<std::mutex> lock(st->mutex);
      auto found = st->contextGpu.find(h);
      if (found != st->contextGpu.end()) { gpuRequest = found->second; haveGpuRequest = true; }
    }
    PnpGpuStatus gpu{};
    if (haveGpuRequest) rc = pnp_gpu_auto(gpuRequest.mode, gpuRequest.total, gpuRequest.bytes, gpuRequest.threads, &gpu);
    if (rc == PNP_OK) rc = pnp_context_prove(h, witness.data(), witness.size(), out.data(), out.size(), &written);
    {
      std::lock_guard<std::mutex> lock(st->mutex);
      st->active = 0;
    }
    partyNightSecureZero(witness.data(), witness.size());
    if (rc == PNP_OK && written <= out.size()) {
      std::string proof = partyNightToBase64(out.data(), written);
      partyNightSecureZero(out.data(), out.size());
      promise.resolve(std::move(proof));
    } else {
      partyNightSecureZero(out.data(), out.size());
      promise.reject(Error(partyNightErrorMessage(rc == PNP_OK ? PNP_ERR_BUFFER : rc)));
    }
  });
  return promise;
}

double PartyNightProver::cancel(jsi::Runtime& rt, double handle) {
  return pnp_cancel(toU64(rt, handle, "handle"));
}

double PartyNightProver::pause(jsi::Runtime& rt, double handle) {
  return pnp_pause(toU64(rt, handle, "handle"));
}

double PartyNightProver::resume(jsi::Runtime& rt, double handle) {
  return pnp_resume(toU64(rt, handle, "handle"));
}

double PartyNightProver::release(jsi::Runtime& rt, double handle) {
  auto h = toU64(rt, handle, "handle");
  int32_t rc = pnp_context_release(h);
  if (rc == PNP_OK || rc == PNP_ERR_HANDLE) {
    std::lock_guard<std::mutex> lock(executor_.state_->mutex);
    executor_.state_->contextGpu.erase(h);
  }
  return rc;
}

// ---- Resumable proofs ----

std::string PartyNightProver::sessionKey(jsi::Runtime& rt, double handle) {
  uint8_t key[32];
  const int32_t rc = pnp_context_session_key(toU64(rt, handle, "handle"), key);
  if (rc != PNP_OK) {
    throw codedError(rt, rc, "sessionKey");
  }
  std::string out = partyNightToBase64(key, sizeof key);
  std::memset(key, 0, sizeof key);
  return out;
}

double PartyNightProver::setSessionKey(jsi::Runtime& rt, double handle, std::string keyBase64) {
  std::vector<uint8_t> key;
  if (!partyNightFromBase64(keyBase64, key) || key.size() != 32) {
    return PNP_ERR_NULL_ARG;
  }
  const int32_t rc = pnp_context_set_session_key(toU64(rt, handle, "handle"), key.data());
  std::fill(key.begin(), key.end(), 0);
  return rc;
}

double PartyNightProver::hasCheckpoint(jsi::Runtime& rt, double handle) {
  return pnp_context_has_checkpoint(toU64(rt, handle, "handle"));
}

std::optional<std::string> PartyNightProver::keychainGet(jsi::Runtime& rt, std::string service, std::string account) {
  (void)rt;
  std::vector<uint8_t> value;
  const int rc = partyNightKeystoreGet(service.c_str(), account.c_str(), value);
  if (rc != 0 || value.empty()) {
    return std::nullopt;
  }
  std::string out = partyNightToBase64(value.data(), value.size());
  std::fill(value.begin(), value.end(), 0);
  return out;
}

double PartyNightProver::keychainSet(jsi::Runtime& rt, std::string service, std::string account, std::string valueBase64) {
  (void)rt;
  std::vector<uint8_t> value;
  if (!partyNightFromBase64(valueBase64, value)) {
    return PNP_ERR_NULL_ARG;
  }
  const int rc = partyNightKeystoreSet(service.c_str(), account.c_str(), value.data(), value.size());
  std::fill(value.begin(), value.end(), 0);
  return rc;
}

double PartyNightProver::keychainDelete(jsi::Runtime& rt, std::string service, std::string account) {
  (void)rt;
  return partyNightKeystoreDelete(service.c_str(), account.c_str());
}

PartyNightContextInfo PartyNightProver::info(jsi::Runtime& rt, double handle) {
  PnpContextInfo out;
  std::memset(&out, 0, sizeof out);
  int32_t rc = pnp_context_info(toU64(rt, handle, "handle"), &out);
  if (rc != PNP_OK) {
    throw codedError(rt, rc, "info");
  }
  return PartyNightContextInfo{
      static_cast<double>(out.k), static_cast<double>(out.reserved_bytes),
      static_cast<double>(out.max_witness_bytes), static_cast<double>(out.proof_capacity)};
}

PartyNightPagedStats PartyNightProver::pagedStats(jsi::Runtime& rt, double handle) {
  PnpPagedStats s;
  std::memset(&s, 0, sizeof s);
  int32_t rc = pnp_context_paged_stats(toU64(rt, handle, "handle"), &s);
  if (rc != PNP_OK) {
    throw codedError(rt, rc, "pagedStats");
  }
  auto d = [](uint64_t v) { return static_cast<double>(v); };
  auto o = [](uint64_t v) { return std::optional<double>(static_cast<double>(v)); };
  return PartyNightPagedStats{
      d(s.resident_budget_bytes), d(s.resident_floor_bytes), d(s.block_rows), d(s.window_rows),
      d(s.msm_rows), d(s.scratch_estimate_bytes), d(s.scratch_free_bytes), d(s.scratch_high_water),
      d(s.scratch_reserved), d(s.scratch_read), d(s.scratch_written), d(s.key_index_bytes),
      d(s.key_index_read), d(s.srs_read), d(s.index_reused), d(s.prepare_ms), d(s.prove_ms),
      d(s.proofs),
      // The fastest path's eight: the total and
      // its source, the RAM tier and what it held, the disk half of the
      // scratch I/O, the index's place, the route.
      o(s.total_budget_bytes), o(s.budget_source), o(s.ram_tier_bytes), o(s.ram_tier_used),
      o(s.scratch_disk_read), o(s.scratch_disk_written), o(s.index_in_ram), o(s.route),
      // The last proof's parked milliseconds, left out
      // of prove_ms.
      o(s.ms_paused)};
}

PartyNightEstimate PartyNightProver::estimate(jsi::Runtime& rt, double handle) {
  PnpEstimate e;
  std::memset(&e, 0, sizeof e);
  int32_t rc = pnp_estimate(toU64(rt, handle, "handle"), &e);
  if (rc != PNP_OK) {
    throw codedError(rt, rc, "estimate");
  }
  auto d = [](uint64_t v) { return static_cast<double>(v); };
  // pnp.h's PnpEstimate, in field order: the
  // integers as doubles (byte counts stay below 2^53), the band's
  // doubles as they are.
  return PartyNightEstimate{
      d(e.k), d(e.threads), d(e.backend), d(e.regime), d(e.route), d(e.sealed), d(e.fits),
      d(e.total_bytes), d(e.budget_bytes), d(e.floor_bytes), d(e.tier_bytes),
      d(e.scratch_estimate_bytes), d(e.key_index_bytes), d(e.block_rows), d(e.blocks_per_column),
      d(e.volumes), d(e.io_bytes), d(e.disk_io_bytes),
      d(e.wall_ms), d(e.wall_ms_lo), d(e.wall_ms_hi), d(e.sealed_ms),
      e.band, e.band_lo, e.band_hi, e.io_bandwidth_bytes_per_s, d(e.band_assumed)};
}

double PartyNightProver::setProfile(jsi::Runtime& rt, double mode, double threads) {
  return pnp_set_profile(toU32(rt, mode, "mode"), toU32(rt, threads, "threads"));
}

double PartyNightProver::setArtefactDir(jsi::Runtime& /*rt*/, std::string path) {
  const double rc = pnp_set_artefact_dir(path.c_str());
  // The Vulkan backend's pipeline cache lives beside the artefacts: the
  // first backend on a device compiles its pipelines (92 s on a desktop NVIDIA GPU under its
  // driver), every
  // later process loads them from this file in well under a second, and the
  // driver's own cache is keyed by the executable, so it misses after every
  // app update. Android only in effect (iOS proves on Metal); harmless
  // elsewhere. Not measured on a phone.
  if (rc == PNP_OK) {
    (void)pnp_set_vulkan_cache_file((path + "/vulkan-pipelines.cache").c_str());
  }
  return rc;
}

double PartyNightProver::trim(jsi::Runtime& /*rt*/) {
  return pnp_trim();
}

double PartyNightProver::availableMemory(jsi::Runtime& /*rt*/) {
  return static_cast<double>(pnp_available_memory());
}

double PartyNightProver::linkedAllocator(jsi::Runtime& /*rt*/) {
  return static_cast<double>(pnp_linked_allocator());
}

double PartyNightProver::forceCpuBackend(jsi::Runtime& /*rt*/) {
  return pnp_force_cpu_backend();
}

namespace {
PartyNightGpuStatus gpuView(const PnpGpuStatus& s) {
  auto d = [](uint64_t v) { return static_cast<double>(v); };
  return {d(s.mode), d(s.backend), d(s.reason), d(s.total_bytes), d(s.gpu_bytes),
          d(s.threads), d(s.probe_points), s.cpu_ms, s.gpu_ms, d(s.cached),
          d(s.gpu_calls), d(s.cpu_calls), d(s.recovered_calls)};
}
}

AsyncPromise<PartyNightGpuStatus> PartyNightProver::configureGpu(jsi::Runtime& rt, double mode, double totalBytes, double gpuMemoryBytes, double threads) {
  auto m = toU32(rt, mode, "GPU mode"), t = toU32(rt, threads, "threads");
  auto total = toU64(rt, totalBytes, "totalBytes"), bytes = toU64(rt, gpuMemoryBytes, "gpuMemoryBytes");
  AsyncPromise<PartyNightGpuStatus> promise(rt, jsInvoker_);
  executor_.post([m, t, total, bytes, promise]() mutable {
    PnpGpuStatus status{};
    int32_t rc = pnp_gpu_auto(m, total, bytes, t, &status);
    if (rc != PNP_OK) promise.reject(Error(partyNightErrorMessage(rc)));
    else promise.resolve(gpuView(status));
  });
  return promise;
}

PartyNightGpuStatus PartyNightProver::gpuStatus(jsi::Runtime& rt) {
  PnpGpuStatus status{};
  int32_t rc = pnp_gpu_status(&status);
  if (rc != PNP_OK) throw codedError(rt, rc, "gpuStatus");
  return gpuView(status);
}

PartyNightProgress PartyNightProver::progress(jsi::Runtime& rt, double handle) {
  PnpProgress p;
  std::memset(&p, 0, sizeof p);
  int32_t rc = pnp_progress(toU64(rt, handle, "handle"), &p);
  if (rc != PNP_OK) {
    throw codedError(rt, rc, "progress");
  }
  auto d = [](uint64_t v) { return static_cast<double>(v); };
  return PartyNightProgress{
      d(p.phase), d(p.phases), d(p.bytes_done), d(p.bytes_planned), d(p.blocks_done), d(p.gpu_blocks_done),
      d(p.ms_elapsed), d(p.ms_paused), d(p.state), d(p.job), std::string(reinterpret_cast<const char*>(p.phase_name)),
      d(p.proofs_done), d(p.proofs_total)};
}

std::vector<PartyNightEvent> PartyNightProver::events(jsi::Runtime& rt, double handle) {
  std::vector<PnpEvent> buf(64);
  int32_t n = pnp_events(toU64(rt, handle, "handle"), buf.data(), static_cast<uint32_t>(buf.size()));
  if (n < 0) {
    throw codedError(rt, n, "events");
  }
  std::vector<PartyNightEvent> out;
  out.reserve(static_cast<size_t>(n));
  auto d = [](uint64_t v) { return static_cast<double>(v); };
  for (int32_t i = 0; i < n; i++) {
    out.push_back(PartyNightEvent{d(buf[i].kind), d(buf[i].a), d(buf[i].b), d(buf[i].ms)});
  }
  return out;
}

void PartyNightProver::addListener(jsi::Runtime& /*rt*/, std::string /*eventName*/) {
  listeners_.fetch_add(1, std::memory_order_relaxed);
}

void PartyNightProver::removeListeners(jsi::Runtime& /*rt*/, double count) {
  int n = count > 0 ? static_cast<int>(count) : 0;
  int now = listeners_.fetch_sub(n, std::memory_order_relaxed) - n;
  if (now < 0) {
    listeners_.store(0, std::memory_order_relaxed);
  }
}

// ---- The transaction ----

namespace {

/** `PnpTxConfig` from the spec's flat config; the strings and the sealing
 *  key live in the out-params for the call (the key's bytes must
 *  outlive the call; the caller zero-fills `scratchKey` after). Empty
 *  strings map to NULL, as the C header documents. ABI version 4 always:
 *  `scratch_key` NULL is version 1's meaning exactly, `ledger` carries
 *  the ledger epoch (9 unless the config says 8: ledger 8 is legacy, for
 *  local networks; the package's JavaScript always names it) and `scratch_limit_bytes`
 *  the app's scratch ceiling (0 = none, an absent field). A key that is not
 *  32 bytes of base64 is refused with PNP_ERR_NULL_ARG, as a bad witness
 *  is, before any work. */
PnpTxConfig txConfig(const PartyNightTxConfig& c, std::string& artefactDir, std::string& scratchDir, std::vector<uint8_t>& scratchKey, int32_t& rc) {
  artefactDir = c.artefactDir;
  scratchDir = c.scratchDir;
  rc = PNP_OK;
  if (c.ledgerVersion && *c.ledgerVersion != 8 && *c.ledgerVersion != 9) rc = PNP_ERR_FORMAT;
  if (c.gpuMode && (!std::isfinite(*c.gpuMode) || *c.gpuMode < 0 || *c.gpuMode > 2 || std::floor(*c.gpuMode) != *c.gpuMode)) rc = PNP_ERR_FORMAT;
  if (c.gpuMemoryBytes && (!std::isfinite(*c.gpuMemoryBytes) || *c.gpuMemoryBytes < 0 || *c.gpuMemoryBytes > 9007199254740991.0 || std::floor(*c.gpuMemoryBytes) != *c.gpuMemoryBytes)) rc = PNP_ERR_FORMAT;
  if (c.scratchLimitBytes && (!std::isfinite(*c.scratchLimitBytes) || *c.scratchLimitBytes < 0 || *c.scratchLimitBytes > 9007199254740991.0 || std::floor(*c.scratchLimitBytes) != *c.scratchLimitBytes)) rc = PNP_ERR_FORMAT;
  PnpTxConfig cfg;
  std::memset(&cfg, 0, sizeof cfg);
  cfg.abi_version = PNP_TX_ABI_V4;
  cfg.scratch_limit_bytes = rc == PNP_OK && c.scratchLimitBytes ? static_cast<uint64_t>(*c.scratchLimitBytes) : 0u;
  cfg.ledger = c.ledgerVersion.value_or(9) == 8 ? PNP_LEDGER_V8 : PNP_LEDGER_V9;
  cfg.threads = c.threads < 0 ? 0u : static_cast<uint32_t>(c.threads);
  cfg.memory_bytes = c.memoryBytes < 0 ? 0u : static_cast<uint64_t>(c.memoryBytes);
  cfg.deadline_ms = c.deadlineMs < 0 ? 0u : static_cast<uint64_t>(c.deadlineMs);
  cfg.artefact_dir = artefactDir.empty() ? nullptr : artefactDir.c_str();
  cfg.scratch_dir = scratchDir.empty() ? nullptr : scratchDir.c_str();
  cfg.flags = c.flags.has_value() && *c.flags > 0 ? static_cast<uint64_t>(*c.flags) : 0u;
  scratchKey.clear();
  if (c.scratchKeyBase64.has_value() && !c.scratchKeyBase64->empty()) {
    if (!partyNightFromBase64(*c.scratchKeyBase64, scratchKey) || scratchKey.size() != 32) {
      std::fill(scratchKey.begin(), scratchKey.end(), 0);
      scratchKey.clear();
      rc = PNP_ERR_NULL_ARG;
    } else {
      cfg.scratch_key = scratchKey.data();
    }
  }
  return cfg;
}

/** `NativeTxConfig.keyFiles` (per key five strings: the location, the
 *  IR's, the prover key's and the verifier key's paths, and "1" for
 *  PNP_TX_KEY_FILE_BESIDE or "0") as the `PnpTxKeyFile`s of
 *  `pnp_*_tx_files`, borrowing the config's strings, which outlive the call
 *  (the lambda holds the config). A count that is not a multiple of five,
 *  or a flag that is neither, is PNP_ERR_FORMAT, before any work. */
std::vector<PnpTxKeyFile> txKeyFiles(const PartyNightTxConfig& c, int32_t& rc) {
  std::vector<PnpTxKeyFile> out;
  if (!c.keyFiles || c.keyFiles->empty()) return out;
  const std::vector<std::string>& s = *c.keyFiles;
  if (s.size() % 5 != 0) {
    if (rc == PNP_OK) rc = PNP_ERR_FORMAT;
    return out;
  }
  out.reserve(s.size() / 5);
  for (size_t i = 0; i < s.size(); i += 5) {
    if (s[i + 4] != "0" && s[i + 4] != "1") {
      if (rc == PNP_OK) rc = PNP_ERR_FORMAT;
      out.clear();
      return out;
    }
    PnpTxKeyFile f{};
    f.location = s[i].c_str();
    f.ir_path = s[i + 1].c_str();
    f.prover_path = s[i + 2].c_str();
    f.verifier_path = s[i + 3].c_str();
    f.flags = s[i + 4] == "1" ? PNP_TX_KEY_FILE_BESIDE : 0u;
    out.push_back(f);
  }
  return out;
}

/** The sealing key wiped once the call is over. */
void wipe(std::vector<uint8_t>& key) {
  std::fill(key.begin(), key.end(), 0);
  key.clear();
}

/** Both base64 inputs decoded (the keys may be empty), the texts zeroed. */
bool txInputs(std::string& txText, std::string& keysText, std::vector<uint8_t>& tx, std::vector<uint8_t>& keys) {
  bool ok = partyNightFromBase64(txText, tx);
  partyNightSecureZero(txText.data(), txText.size());
  txText.clear();
  if (ok && !keysText.empty()) {
    ok = partyNightFromBase64(keysText, keys);
  }
  partyNightSecureZero(keysText.data(), keysText.size());
  keysText.clear();
  if (!ok || tx.empty()) {
    partyNightSecureZero(tx.data(), tx.size());
    partyNightSecureZero(keys.data(), keys.size());
    return false;
  }
  return true;
}

} // namespace

AsyncPromise<std::string> PartyNightProver::proveTx(jsi::Runtime& rt, PartyNightTxConfig config, std::string txBase64, std::string keysBase64) {
  auto cfgIn = std::make_shared<PartyNightTxConfig>(std::move(config));
  auto txText = std::make_shared<std::string>(std::move(txBase64));
  auto keysText = std::make_shared<std::string>(std::move(keysBase64));
  AsyncPromise<std::string> promise(rt, jsInvoker_);
  std::shared_ptr<Executor::State> st = executor_.state_;
  executor_.post([st, cfgIn, txText, keysText, promise]() mutable {
    std::vector<uint8_t> tx, keys;
    if (!txInputs(*txText, *keysText, tx, keys)) {
      promise.reject(Error(partyNightErrorMessage(PNP_ERR_FORMAT)));
      return;
    }
    std::string artefactDir, scratchDir;
    std::vector<uint8_t> scratchKey;
    int32_t cfgRc = PNP_OK;
    PnpTxConfig cfg = txConfig(*cfgIn, artefactDir, scratchDir, scratchKey, cfgRc);
    const std::vector<PnpTxKeyFile> files = txKeyFiles(*cfgIn, cfgRc);
    std::vector<uint8_t> out(tx.size() + PNP_TX_PROOF_SLACK);
    size_t written = 0;
    {
      std::lock_guard<std::mutex> lock(st->mutex);
      st->active = 0;
    }
    PnpGpuStatus gpu{};
    // The proving executor owns selection and the following proof in one
    // turn, so another Prover instance cannot leave its GPU policy behind.
    int32_t rc = cfgRc;
    if (rc == PNP_OK) rc = pnp_gpu_auto(static_cast<uint32_t>(cfgIn->gpuMode.value_or(1)), cfg.memory_bytes, static_cast<uint64_t>(cfgIn->gpuMemoryBytes.value_or(0)), cfg.threads, &gpu);
    if (rc == PNP_OK) rc = pnp_prove_tx_files(&cfg, tx.data(), tx.size(), keys.empty() ? nullptr : keys.data(), keys.size(), files.empty() ? nullptr : files.data(), files.size(), out.data(), out.size(), &written);
    wipe(scratchKey);
    partyNightSecureZero(tx.data(), tx.size());
    partyNightSecureZero(keys.data(), keys.size());
    if (rc == PNP_OK && written <= out.size()) {
      std::string proven = partyNightToBase64(out.data(), written);
      partyNightSecureZero(out.data(), out.size());
      promise.resolve(std::move(proven));
    } else {
      partyNightSecureZero(out.data(), out.size());
      promise.reject(Error(partyNightErrorMessage(rc == PNP_OK ? PNP_ERR_BUFFER : rc)));
    }
  });
  return promise;
}

AsyncPromise<std::string> PartyNightProver::proveFixtureTx(jsi::Runtime& rt, PartyNightTxConfig config, std::string name, double seed) {
  auto cfgIn = std::make_shared<PartyNightTxConfig>(std::move(config));
  auto fixture = std::make_shared<std::string>(std::move(name));
  // The spec's number → the C uint64_t: exact for every seed below 2^53
  // (the goldens' is 42); a negative or non-finite seed is a FORMAT error
  // before any C call.
  const bool seedOk = std::isfinite(seed) && seed >= 0 && seed <= 18446744073709551615.0;
  const uint64_t seedBits = seedOk ? static_cast<uint64_t>(seed) : 0u;
  AsyncPromise<std::string> promise(rt, jsInvoker_);
  std::shared_ptr<Executor::State> st = executor_.state_;
  executor_.post([st, cfgIn, fixture, seedOk, seedBits, promise]() mutable {
    if (!seedOk || fixture->empty()) {
      promise.reject(Error(partyNightErrorMessage(PNP_ERR_FORMAT)));
      return;
    }
    std::string artefactDir, scratchDir;
    std::vector<uint8_t> scratchKey;
    int32_t cfgRc = PNP_OK;
    PnpTxConfig cfg = txConfig(*cfgIn, artefactDir, scratchDir, scratchKey, cfgRc);
    // The embedded fixtures are at most a few KiB; the slack alone holds
    // every proven form (pnp.h: tx_len + PNP_TX_PROOF_SLACK).
    std::vector<uint8_t> out(PNP_TX_PROOF_SLACK);
    size_t written = 0;
    {
      std::lock_guard<std::mutex> lock(st->mutex);
      st->active = 0;
    }
    PnpGpuStatus gpu{};
    int32_t rc = cfgRc;
    if (rc == PNP_OK) rc = pnp_gpu_auto(static_cast<uint32_t>(cfgIn->gpuMode.value_or(1)), cfg.memory_bytes, static_cast<uint64_t>(cfgIn->gpuMemoryBytes.value_or(0)), cfg.threads, &gpu);
#ifdef PNP_HAS_BENCH
    if (rc == PNP_OK) rc = pnp_fixture_prove_tx(&cfg, fixture->c_str(), seedBits, out.data(), out.size(), &written);
#else
    // A library built without the measurement entries embeds no fixtures:
    // the answer for a name that is not embedded.
    (void)seedBits;
    if (rc == PNP_OK) rc = PNP_ERR_UNSUPPORTED_SIZE;
#endif
    wipe(scratchKey);
    if (rc == PNP_OK && written <= out.size()) {
      std::string proven = partyNightToBase64(out.data(), written);
      partyNightSecureZero(out.data(), out.size());
      promise.resolve(std::move(proven));
    } else {
      partyNightSecureZero(out.data(), out.size());
      promise.reject(Error(partyNightErrorMessage(rc == PNP_OK ? PNP_ERR_BUFFER : rc)));
    }
  });
  return promise;
}

AsyncPromise<PartyNightTxCheck> PartyNightProver::checkTx(jsi::Runtime& rt, PartyNightTxConfig config, std::string txBase64, std::string keysBase64) {
  auto cfgIn = std::make_shared<PartyNightTxConfig>(std::move(config));
  auto txText = std::make_shared<std::string>(std::move(txBase64));
  auto keysText = std::make_shared<std::string>(std::move(keysBase64));
  AsyncPromise<PartyNightTxCheck> promise(rt, jsInvoker_);
  // The auxiliary lane: pnp_check_tx takes no runtime lock (tx.rs:
  // runtime::boundary), so the walk answers beside a proof in flight.
  auxExecutor_.post([cfgIn, txText, keysText, promise]() mutable {
    std::vector<uint8_t> tx, keys;
    if (!txInputs(*txText, *keysText, tx, keys)) {
      promise.reject(Error(partyNightErrorMessage(PNP_ERR_FORMAT)));
      return;
    }
    std::string artefactDir, scratchDir;
    std::vector<uint8_t> scratchKey;
    int32_t cfgRc = PNP_OK;
    PnpTxConfig cfg = txConfig(*cfgIn, artefactDir, scratchDir, scratchKey, cfgRc);
    const std::vector<PnpTxKeyFile> files = txKeyFiles(*cfgIn, cfgRc);
    PnpTxCheck c;
    std::memset(&c, 0, sizeof c);
    int32_t rc = cfgRc != PNP_OK ? cfgRc : pnp_check_tx_files(&cfg, tx.data(), tx.size(), keys.empty() ? nullptr : keys.data(), keys.size(), files.empty() ? nullptr : files.data(), files.size(), &c);
    wipe(scratchKey);
    partyNightSecureZero(tx.data(), tx.size());
    partyNightSecureZero(keys.data(), keys.size());
    if (rc != PNP_OK) {
      promise.reject(Error(partyNightErrorMessage(rc)));
      return;
    }
    auto d = [](uint64_t v) { return static_cast<double>(v); };
    promise.resolve(PartyNightTxCheck{d(c.proofs), d(c.k_max), d(c.k_min), d(c.external), d(c.bytes_in), d(c.check_ms)});
  });
  return promise;
}

AsyncPromise<PartyNightTxEstimate> PartyNightProver::estimateTx(jsi::Runtime& rt, PartyNightTxConfig config, std::string txBase64, std::string keysBase64) {
  auto cfgIn = std::make_shared<PartyNightTxConfig>(std::move(config));
  auto txText = std::make_shared<std::string>(std::move(txBase64));
  auto keysText = std::make_shared<std::string>(std::move(keysBase64));
  AsyncPromise<PartyNightTxEstimate> promise(rt, jsInvoker_);
  // The auxiliary lane, as checkTx: the estimate warms the contexts the
  // proof would (the shared `pnp_tx::Prover`'s cache, under its own
  // locks). An explicit GPU policy first changes the process-wide backend;
  // serialize that case with proofs instead of changing a running job.
  auto task = [cfgIn, txText, keysText, promise]() mutable {
    std::vector<uint8_t> tx, keys;
    if (!txInputs(*txText, *keysText, tx, keys)) {
      promise.reject(Error(partyNightErrorMessage(PNP_ERR_FORMAT)));
      return;
    }
    std::string artefactDir, scratchDir;
    std::vector<uint8_t> scratchKey;
    int32_t cfgRc = PNP_OK;
    PnpTxConfig cfg = txConfig(*cfgIn, artefactDir, scratchDir, scratchKey, cfgRc);
    const std::vector<PnpTxKeyFile> files = txKeyFiles(*cfgIn, cfgRc);
    PnpTxEstimate e;
    std::memset(&e, 0, sizeof e);
    int32_t rc = cfgRc;
    if (rc == PNP_OK && (cfgIn->gpuMode || cfgIn->gpuMemoryBytes)) {
      PnpGpuStatus gpu{};
      rc = pnp_gpu_auto(static_cast<uint32_t>(cfgIn->gpuMode.value_or(1)), cfg.memory_bytes, static_cast<uint64_t>(cfgIn->gpuMemoryBytes.value_or(0)), cfg.threads, &gpu);
    }
    if (rc == PNP_OK) rc = pnp_estimate_tx_files(&cfg, tx.data(), tx.size(), keys.empty() ? nullptr : keys.data(), keys.size(), files.empty() ? nullptr : files.data(), files.size(), &e);
    wipe(scratchKey);
    partyNightSecureZero(tx.data(), tx.size());
    partyNightSecureZero(keys.data(), keys.size());
    if (rc != PNP_OK) {
      promise.reject(Error(partyNightErrorMessage(rc)));
      return;
    }
    auto d = [](uint64_t v) { return static_cast<double>(v); };
    // pnp.h's PnpTxEstimate, in field order: the integers as doubles, the
    // band's two doubles as they are.
    promise.resolve(PartyNightTxEstimate{
        d(e.proofs), d(e.k_max), d(e.threads), d(e.backend), d(e.total_bytes), d(e.peak_bytes), d(e.concurrency),
        d(e.io_bytes), d(e.disk_io_bytes), d(e.wall_ms), d(e.wall_ms_lo), d(e.wall_ms_hi),
        e.band_lo, e.band_hi, d(e.band_assumed), d(e.fits), d(e.scratch_bytes)});
  };
  if (cfgIn->gpuMode || cfgIn->gpuMemoryBytes) executor_.post(std::move(task));
  else auxExecutor_.post(std::move(task));
  return promise;
}

std::string PartyNightProver::txLastError(jsi::Runtime&) {
  size_t n = pnp_tx_last_error(nullptr, 0);
  std::string out(n + 1, '\0');
  pnp_tx_last_error(reinterpret_cast<uint8_t*>(out.data()), out.size());
  out.resize(n);
  return out;
}

// ---- The artefact fetch ----

namespace {

/** What the C progress callback sees: the fetch state (the cancel flag,
 *  the module to report through) and the running totals for the report. */
struct FetchJob {
  std::shared_ptr<PartyNightProver::FetchState> state;
  uint64_t files = 0;
  uint64_t bytes = 0;
};

/** The C callback (`PnpArtefactsCallback`): runs on the auxiliary lane's
 *  thread inside `pnp_artefacts_fetch`. Returns non-zero to cancel. */
int32_t onNativeFetch(void* user, const PnpArtefactsProgress* p) {
  auto* job = static_cast<FetchJob*>(user);
  job->files = p->files;
  job->bytes = p->set_total;
  {
    std::lock_guard<std::mutex> lock(job->state->mutex);
    if (job->state->owner != nullptr) {
      PnpFetchView v{p->path ? std::string(p->path) : std::string(), p->done, p->total, p->set_done, p->set_total, p->file, p->files};
      job->state->owner->deliverFetch(v);
    }
  }
  return job->state->cancel.load(std::memory_order_relaxed) ? 1 : 0;
}

} // namespace

AsyncPromise<PartyNightFetchReport> PartyNightProver::fetchArtefacts(jsi::Runtime& rt, std::string network, std::string cacheDir, std::string source) {
  return fetchVerified(rt, std::move(network), std::move(cacheDir), std::move(source), std::nullopt);
}

AsyncPromise<PartyNightFetchReport> PartyNightProver::fetchSrs(jsi::Runtime& rt, std::string network, double k, std::string cacheDir, std::string source) {
  if (!std::isfinite(k) || k < 0 || k > std::numeric_limits<uint32_t>::max() || std::floor(k) != k) {
    throw jsi::JSError(rt, "PartyNightProver: SRS k must be an unsigned 32-bit integer");
  }
  return fetchVerified(rt, std::move(network), std::move(cacheDir), std::move(source), static_cast<uint32_t>(k));
}

AsyncPromise<PartyNightFetchReport> PartyNightProver::fetchVerified(jsi::Runtime& rt, std::string network, std::string cacheDir, std::string source, std::optional<uint32_t> k) {
  if (network.empty() || cacheDir.empty()) {
    throw jsi::JSError(rt, "PartyNightProver: fetchArtefacts needs a network and a cache directory");
  }
  auto owned = std::make_shared<FetchJob>();
  owned->state = fetch_;
  auto net = std::make_shared<std::string>(std::move(network));
  auto dir = std::make_shared<std::string>(std::move(cacheDir));
  auto src = std::make_shared<std::string>(std::move(source));
  AsyncPromise<PartyNightFetchReport> promise(rt, jsInvoker_);
  // A cancel asked before this fetch started is not this fetch's.
  fetch_->cancel.store(false, std::memory_order_relaxed);
  // The auxiliary lane: the fetch takes no runtime lock and holds no pool
  // thread (artefacts.rs), so it runs beside a proof instead of waiting
  // for it; its cancel is the flag above, read by the C callback.
  auxExecutor_.post([owned, net, dir, src, promise, k]() mutable {
    auto t0 = std::chrono::steady_clock::now();
    int32_t rc = k
      ? pnp_artefacts_fetch_srs(net->c_str(), *k, dir->c_str(), src->empty() ? nullptr : src->c_str(), &onNativeFetch, owned.get())
      : pnp_artefacts_fetch(net->c_str(), dir->c_str(), src->empty() ? nullptr : src->c_str(), &onNativeFetch, owned.get());
    double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    if (rc == PNP_OK) {
      promise.resolve(PartyNightFetchReport{static_cast<double>(owned->files), static_cast<double>(owned->bytes), ms});
    } else {
      promise.reject(Error(partyNightErrorMessage(rc)));
    }
  });
  return promise;
}

double PartyNightProver::cancelFetch(jsi::Runtime& /*rt*/) {
  fetch_->cancel.store(true, std::memory_order_relaxed);
  return PNP_OK;
}

std::string PartyNightProver::artefactsLastError(jsi::Runtime&) {
  size_t n = pnp_artefacts_last_error(nullptr, 0);
  std::string out(n + 1, '\0');
  pnp_artefacts_last_error(reinterpret_cast<uint8_t*>(out.data()), out.size());
  out.resize(n);
  return out;
}

} // namespace facebook::react
