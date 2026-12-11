// See cpp-build-test.sh: the host run of the TurboModule
// against the stub jsi / TurboModule / bridging headers and the native
// libpnp — the module constructed the way the app's runtime constructs it,
// its methods reached the way JS reaches them (the generated host
// functions), the executor and the promises exercised, the fetch entries
// against directory sources, and a real mixed ledger9 contract proof.
#include "PartyNightKeystore.h"
#include "PartyNightCodec.h"
#include "PartyNightProver.h"

#include <pnp.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <thread>

#if defined(__APPLE__)
// On Apple hosts cpp/PartyNightKeystore.cpp compiles to nothing (the iOS
// Keychain glue in ios/PartyNightKeystore.mm takes its place in an app);
// this host test stands in for it with the same "unsupported" answer.
int partyNightKeystoreGet(const char*, const char*, std::vector<uint8_t>&) { return PARTY_NIGHT_KEYSTORE_UNSUPPORTED; }
int partyNightKeystoreSet(const char*, const char*, const uint8_t*, size_t) { return PARTY_NIGHT_KEYSTORE_UNSUPPORTED; }
int partyNightKeystoreDelete(const char*, const char*) { return PARTY_NIGHT_KEYSTORE_UNSUPPORTED; }
#endif

using namespace facebook;

static int failures = 0;
#define CHECK(cond, what)                                              \
  do {                                                                 \
    if (!(cond)) {                                                     \
      std::printf("FAIL %s (%s:%d)\n", what, __FILE__, __LINE__);      \
      failures++;                                                      \
    }                                                                  \
  } while (0)

/** Drain the invoker until the promise settles (or `ms` pass). */
static bool settle(react::QueueCallInvoker& inv, jsi::Runtime& rt, const std::shared_ptr<react::AsyncPromiseState>& st, int ms) {
  auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
  for (;;) {
    inv.drain(rt);
    {
      std::lock_guard<std::mutex> lock(st->mutex);
      if (st->done) return true;
    }
    if (std::chrono::steady_clock::now() > deadline) return false;
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
  }
}

static bool readBytes(const std::filesystem::path& path, std::vector<uint8_t>& bytes) {
  std::ifstream input(path, std::ios::binary);
  if (!input) return false;
  bytes.assign(std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>());
  return !input.bad() && !bytes.empty();
}

static void appendU32(std::vector<uint8_t>& bytes, uint32_t value) {
  for (unsigned shift = 0; shift < 32; shift += 8) bytes.push_back(static_cast<uint8_t>(value >> shift));
}

static void appendPart(std::vector<uint8_t>& bytes, const std::vector<uint8_t>& part) {
  appendU32(bytes, static_cast<uint32_t>(part.size()));
  bytes.insert(bytes.end(), part.begin(), part.end());
}

int main(int argc, char** argv) {
  const char* artefacts = argc > 1 ? argv[1] : nullptr;  // a bucket-shaped directory (the zk-params cache), optional
  const char* ledger9Artefacts = argc > 2 ? argv[2] : nullptr;
  const char* ledger9Fixtures = argc > 3 ? argv[3] : nullptr;
  const char* ledger9Proven = argc > 4 ? argv[4] : nullptr;
  jsi::Runtime rt;
  auto invoker = std::make_shared<react::QueueCallInvoker>();
  auto module = std::make_shared<react::PartyNightProver>(invoker);

  // 1. Every spec method is in the module's method map (the generated Delegate's).
  auto names = module->getPropertyNames(rt);
  const char* expected[] = {"keyStore", "keyStoreTryLock", "keyStoreUnlock", "prepare", "prove", "cancel", "pause", "resume", "release", "sessionKey", "setSessionKey", "hasCheckpoint",
                            "keychainGet", "keychainSet", "keychainDelete", "info", "pagedStats", "estimate", "setProfile", "setArtefactDir",
                            "trim", "availableMemory", "linkedAllocator", "forceCpuBackend", "configureGpu", "gpuStatus", "progress", "events", "addListener",
                            "removeListeners", "proveTx", "checkTx", "estimateTx", "txLastError", "proveFixtureTx", "fetchArtefacts", "fetchSrs", "cancelFetch", "artefactsLastError"};
  for (const char* e : expected) {
    bool found = false;
    for (auto& n : names) found = found || n.utf8(rt) == e;
    CHECK(found, e);
  }
  std::printf("methods: %zu in the map, %zu expected\n", names.size(), sizeof expected / sizeof expected[0]);

  // 2. Synchronous entries through the JS path (the generated host functions).
  auto fn = [&](const char* name) { return module->get(rt, jsi::PropNameID::forUtf8(rt, name)).asObject(rt).asFunction(rt); };
  double alloc = fn("linkedAllocator").call(rt).asNumber();
  CHECK(alloc >= 1 && alloc <= 3, "linkedAllocator in 1..3");
  double avail = fn("availableMemory").call(rt).asNumber();
  CHECK(avail >= 0, "availableMemory");
  CHECK(fn("txLastError").call(rt).asString(rt).utf8(rt).empty(), "txLastError empty at start");
  CHECK(fn("artefactsLastError").call(rt).asString(rt).utf8(rt).empty(), "artefactsLastError empty at start");
  CHECK(fn("cancelFetch").call(rt).asNumber() == 0, "cancelFetch returns PNP_OK");
  CHECK(fn("keychainGet").call(rt, "svc", "acct").isNull(), "keychainGet null where unsupported");
  CHECK(fn("keychainSet").call(rt, "svc", "acct", "AAAA").asNumber() == PARTY_NIGHT_KEYSTORE_UNSUPPORTED, "keychainSet unsupported");
  CHECK(fn("pause").call(rt, 0.0).asNumber() == PNP_ERR_HANDLE, "pause(0) with nothing running: Handle");
  // A struct getter on a dead handle throws a coded JS error.
  bool threw = false;
  try {
    fn("info").call(rt, 12345.0);
  } catch (const jsi::JSError& e) {
    threw = true;
    auto v = e.value();
    CHECK(v.isObject() && v.asObject(rt).getProperty(rt, "code").asNumber() == PNP_ERR_HANDLE, "info: code = Handle");
    CHECK(e.getMessage().find("pnp:-9:PNP_ERR_HANDLE") != std::string::npos, "info: message names the code");
  }
  CHECK(threw, "info on a dead handle throws");
  // A bad number is refused on the JS thread, before any job.
  threw = false;
  try {
    fn("cancel").call(rt, -1.0);
  } catch (const jsi::JSError& e) {
    threw = e.getMessage().find("non-negative safe integer") != std::string::npos;
  }
  CHECK(threw, "cancel(-1) is a RangeError-shaped JSError");
  std::printf("sync: allocator %g, available %g\n", alloc, avail);

  // Selection is asynchronous; an unsupported or memory-limited device
  // resolves to a CPU status instead of rejecting Prover.create().
  auto disabled = module->configureGpu(rt, 0, 512.0 * 1024 * 1024, 0, 2);
  CHECK(settle(*invoker, rt, disabled.state(), 120000), "CPU selection settles");
  CHECK(disabled.state()->ok, "CPU selection resolves");
  auto gpuStatus = fn("gpuStatus").call(rt).asObject(rt);
  CHECK(gpuStatus.getProperty(rt, "backend").asNumber() == 0, "CPU policy selects CPU");
  CHECK(gpuStatus.getProperty(rt, "reason").asNumber() == 0, "CPU policy has disabled reason");
  auto bounded = module->configureGpu(rt, 1, 32.0 * 1024 * 1024, 0, 2);
  CHECK(settle(*invoker, rt, bounded.state(), 120000) && bounded.state()->ok, "constrained auto selection resolves");
  gpuStatus = fn("gpuStatus").call(rt).asObject(rt);
  CHECK(gpuStatus.getProperty(rt, "backend").asNumber() == 0, "small budget retains CPU");

  // 3. The transaction entries on the executor: bytes that are not a
  //    transaction reject Format, and txLastError says so — on ledger 9,
  //    the epoch an absent ledgerVersion means, and on ledger 8 named.
  {
    auto p = module->checkTx(rt, react::PartyNightTxConfig{0, 0, 0, "", "", std::nullopt, std::nullopt, std::nullopt, std::nullopt, std::nullopt, std::nullopt, std::nullopt}, "AAAA", "");
    CHECK(settle(*invoker, rt, p.state(), 60000), "checkTx settles");
    CHECK(!p.state()->ok && p.state()->error == "pnp:-12:PNP_ERR_FORMAT", "checkTx(garbage) rejects Format");
    CHECK(fn("txLastError").call(rt).asString(rt).utf8(rt).find("transaction") != std::string::npos, "txLastError names the reason");
    auto p8 = module->checkTx(rt, react::PartyNightTxConfig{0, 0, 0, "", "", std::nullopt, std::nullopt, 8.0, std::nullopt, std::nullopt, std::nullopt, std::nullopt}, "AAAA", "");
    CHECK(settle(*invoker, rt, p8.state(), 60000), "checkTx (ledger 8) settles");
    CHECK(!p8.state()->ok && p8.state()->error == "pnp:-12:PNP_ERR_FORMAT", "checkTx(garbage) on ledger 8 rejects Format");
    CHECK(fn("txLastError").call(rt).asString(rt).utf8(rt).find("transaction bytes") != std::string::npos, "txLastError names ledger 8's reason");
    auto bad = module->proveTx(rt, react::PartyNightTxConfig{0, 0, 0, "", "", std::nullopt, std::nullopt, std::nullopt, std::nullopt, std::nullopt, std::nullopt, std::nullopt}, "not base64!", "");
    CHECK(settle(*invoker, rt, bad.state(), 60000), "proveTx settles");
    CHECK(!bad.state()->ok && bad.state()->error == "pnp:-12:PNP_ERR_FORMAT", "proveTx(bad base64) rejects Format without a C call");
    // The embedded fixture entry — a name the library does not
    // embed is UnsupportedSize from the C side; a bad seed is Format from
    // the module, before any C call.
    auto notEmbedded = module->proveFixtureTx(rt, react::PartyNightTxConfig{0, 0, 0, "", "", std::nullopt, std::nullopt, std::nullopt, std::nullopt, std::nullopt, std::nullopt, std::nullopt}, "contract-call", 42);
    CHECK(settle(*invoker, rt, notEmbedded.state(), 60000), "proveFixtureTx settles");
    CHECK(!notEmbedded.state()->ok && notEmbedded.state()->error == "pnp:-1:PNP_ERR_UNSUPPORTED_SIZE", "proveFixtureTx(contract-call) rejects UnsupportedSize");
    auto badSeed = module->proveFixtureTx(rt, react::PartyNightTxConfig{0, 0, 0, "", "", std::nullopt, std::nullopt, std::nullopt, std::nullopt, std::nullopt, std::nullopt, std::nullopt}, "empty-offer", -1);
    CHECK(settle(*invoker, rt, badSeed.state(), 60000), "proveFixtureTx(bad seed) settles");
    CHECK(!badSeed.state()->ok && badSeed.state()->error == "pnp:-12:PNP_ERR_FORMAT", "proveFixtureTx(seed -1) rejects Format without a C call");
    // Unknown eras are rejected before a native transaction call. Test
    // each entry, so none silently routes an unknown era to ledger8.
    auto unknownEra = react::PartyNightTxConfig{0, 0, 0, "", "", std::nullopt, std::nullopt, 10.0, std::nullopt, std::nullopt, std::nullopt, std::nullopt};
    auto unknownCheck = module->checkTx(rt, unknownEra, "AAAA", "");
    auto unknownEstimate = module->estimateTx(rt, unknownEra, "AAAA", "");
    auto unknownProve = module->proveTx(rt, unknownEra, "AAAA", "");
    for (auto& state : {unknownCheck.state(), unknownEstimate.state(), unknownProve.state()}) {
      CHECK(settle(*invoker, rt, state, 60000), "unknown ledgerVersion settles");
      CHECK(!state->ok && state->error == "pnp:-12:PNP_ERR_FORMAT", "unknown ledgerVersion rejects Format");
    }
  }

  // 4. The fetch entry: an empty directory source names the first missing
  //    file; the report and the events when a bucket-shaped directory is given.
  auto tmp = ledger9Proven != nullptr ? std::filesystem::path(ledger9Proven).parent_path() / "runtime" : std::filesystem::temp_directory_path() / "pnp-cpp-build-test";

  std::filesystem::remove_all(tmp);
  std::filesystem::create_directories(tmp / "empty-src");
  {
    threw = false;
    try {
      module->fetchArtefacts(rt, "", (tmp / "cache").string(), "");
    } catch (const jsi::JSError&) {
      threw = true;
    }
    CHECK(threw, "fetchArtefacts without a network throws on the JS thread");
    auto p = module->fetchArtefacts(rt, "testnet-02", (tmp / "cache").string(), (tmp / "empty-src").string());
    CHECK(settle(*invoker, rt, p.state(), 60000), "fetch settles");
    CHECK(!p.state()->ok && p.state()->error == "pnp:-5:PNP_ERR_ARTEFACTS", "fetch from an empty source rejects Artefacts");
    auto text = fn("artefactsLastError").call(rt).asString(rt).utf8(rt);
    CHECK(text.rfind("bls_midnight_2p13: not at", 0) == 0, "artefactsLastError names the file and the source");
    auto unknown = module->fetchArtefacts(rt, "mainnet-99", (tmp / "cache").string(), "");
    CHECK(settle(*invoker, rt, unknown.state(), 60000), "unknown network settles");
    CHECK(!unknown.state()->ok && unknown.state()->error == "pnp:-12:PNP_ERR_FORMAT", "an unknown network rejects Format");
  }
  if (artefacts != nullptr && std::filesystem::is_regular_file(std::filesystem::path(artefacts) / "zswap/9/spend.prover")) {
    fn("addListener").call(rt, "PartyNightProverFetch");
    react::TurboModule::emitted().clear();
    auto p = module->fetchArtefacts(rt, "testnet-02", (tmp / "cache").string(), std::string(artefacts));
    CHECK(settle(*invoker, rt, p.state(), 600000), "fetch from the cache settles");
    CHECK(p.state()->ok, "fetch from a bucket-shaped directory resolves");
    if (p.state()->ok) {
      auto r = p.state()->value.asObject(rt);
      double files = r.getProperty(rt, "files").asNumber(), bytes = r.getProperty(rt, "bytes").asNumber(), ms = r.getProperty(rt, "ms").asNumber();
      // 12 files, then the three proving locations' key indices as steps 12..14
      // (`pnp_artefacts_fetch` installs them inside the job); the
      // bytes stay the files'.
      CHECK(files == 15 && bytes == 29947382, "the report: 15 steps (12 files + 3 indices), 29,947,382 bytes");
      size_t events = 0;
      double lastSetDone = 0;
      for (auto& e : react::TurboModule::emitted()) {
        if (e.name == "PartyNightProverFetch") {
          events++;
          lastSetDone = e.args.at(0).asObject(rt).getProperty(rt, "setDone").asNumber();
        }
      }
      CHECK(events >= 12, "at least one PartyNightProverFetch event per file");
      CHECK(lastSetDone == 29947382, "the last event's setDone is the set");
      std::printf("fetch: %g files, %g bytes in %.0f ms, %zu PartyNightProverFetch events\n", files, bytes, ms, events);
      // Verified in place: a second call, no transfer, one event per file.
      react::TurboModule::emitted().clear();
      auto again = module->fetchArtefacts(rt, "testnet-02", (tmp / "cache").string(), std::string(artefacts));
      CHECK(settle(*invoker, rt, again.state(), 600000) && again.state()->ok, "the second fetch resolves");
      CHECK(react::TurboModule::emitted().size() == 15, "verified in place: one report per file and per index (reopened, not rewritten)");
      // Cancel: a fresh cache, cancelFetch as soon as the first report lands.
      std::filesystem::remove_all(tmp / "cache2");
      auto cancelled = module->fetchArtefacts(rt, "testnet-02", (tmp / "cache2").string(), std::string(artefacts));
      fn("cancelFetch").call(rt);
      CHECK(settle(*invoker, rt, cancelled.state(), 600000), "cancelled fetch settles");
      // Either it was cancelled at a chunk, or the set was small enough to finish first — both honest.
      CHECK(!cancelled.state()->ok ? cancelled.state()->error == "pnp:-7:PNP_ERR_CANCELLED" : true, "a cancelled fetch rejects Cancelled");
      std::printf("cancel: %s\n", cancelled.state()->ok ? "finished before the flag was read" : cancelled.state()->error.c_str());
    }
    fn("removeListeners").call(rt, 1.0);
  } else {
    std::printf("fetch from the cache: SKIPPED (no artefact directory given, or no zswap/9/spend.prover in it)\n");
  }
  // 5. The actual RN C++ transaction methods, with the generated config
  // bridge carrying ledgerVersion=9. The fixture mixes an upstream ZKIR3
  // contract proof and a retained Dust fee proof; both PK/IR/VK triples
  // travel through the same base64 codecs the application uses.
  std::string missing;
  if (ledger9Artefacts == nullptr || ledger9Fixtures == nullptr || ledger9Proven == nullptr) {
    missing = "ledger9 cache/fixture/output arguments are absent";
  } else {
    const std::filesystem::path cache(ledger9Artefacts), fixture(ledger9Fixtures);
    for (const auto& file : {cache / "dust/10/spend.prover", cache / "dust/10/spend.verifier", cache / "dust/10/spend.bzkir",
                             cache / "bls_midnight_2p11", cache / "bls_midnight_2p13", fixture / "contract-call.unproven",
                             fixture / "keys/count.prover", fixture / "keys/count.verifier", fixture / "keys/count.bzkir"}) {
      if (!std::filesystem::is_regular_file(file)) { missing = file.string(); break; }
    }
  }
  if (!missing.empty()) {
    std::printf("ledger9 mixed contract: SKIPPED (%s)\n", missing.c_str());
  } else {
    const auto srsCache = tmp / "ledger9-srs-cache";
    auto srs = module->fetchSrs(rt, "ledger-9", 11, srsCache.string(), ledger9Artefacts);
    CHECK(settle(*invoker, rt, srs.state(), 120000), "ledger9 fetchSrs(k11) settles");
    CHECK(srs.state()->ok, "ledger9 fetchSrs(k11) resolves from a fresh cache");
    if (srs.state()->ok) {
      auto report = srs.state()->value.asObject(rt);
      CHECK(report.getProperty(rt, "files").asNumber() == 1, "ledger9 fetchSrs reports one file");
      CHECK(report.getProperty(rt, "bytes").asNumber() == 393604, "ledger9 fetchSrs reports the pinned k11 length");
      CHECK(std::filesystem::is_regular_file(srsCache / "bls_midnight_2p11"), "ledger9 fetchSrs persists the verified SRS");
    }
    std::vector<uint8_t> tx, ir, pk, vk;
    const std::filesystem::path fixture(ledger9Fixtures);
    bool loaded = readBytes(fixture / "contract-call.unproven", tx) && readBytes(fixture / "keys/count.bzkir", ir) &&
                  readBytes(fixture / "keys/count.prover", pk) && readBytes(fixture / "keys/count.verifier", vk);
    CHECK(loaded, "ledger9 fixture and supplied keys load");
    if (loaded) {
      // frameTxKeys: LE count, then location/IR/PK/VK as LE length + bytes.
      std::vector<uint8_t> keys;
      appendU32(keys, 1);
      appendPart(keys, std::vector<uint8_t>{'c', 'o', 'u', 'n', 't'});
      appendPart(keys, ir); appendPart(keys, pk); appendPart(keys, vk);
      const auto txBase64 = react::partyNightToBase64(tx.data(), tx.size());
      const auto keysBase64 = react::partyNightToBase64(keys.data(), keys.size());
      const auto scratch = tmp / "ledger9-scratch";
      std::filesystem::create_directories(scratch);
      auto config = react::PartyNightTxConfig{2, 1024.0 * 1024 * 1024, 120000, ledger9Artefacts, scratch.string(), std::nullopt, std::nullopt, 9.0, std::nullopt, std::nullopt, std::nullopt, std::nullopt};
      if (std::getenv("PNP_TEST_GPU")) {
        config.gpuMode = 2;
        config.gpuMemoryBytes = 64.0 * 1024 * 1024;
      }
      auto jsConfig = react::Bridging<react::PartyNightTxConfig>::toJs(rt, config, invoker);
      CHECK(jsConfig.getProperty(rt, "ledgerVersion").asNumber() == 9, "ledgerVersion=9 crosses the generated struct bridge");
      config = react::Bridging<react::PartyNightTxConfig>::fromJs(rt, jsConfig, invoker);

      auto checked = module->checkTx(rt, config, txBase64, keysBase64);
      CHECK(settle(*invoker, rt, checked.state(), 120000), "ledger9 checkTx settles");
      CHECK(checked.state()->ok, "ledger9 checkTx resolves");
      if (!checked.state()->ok) std::printf("ledger9 checkTx: %s\n", checked.state()->error.c_str());
      if (checked.state()->ok) {
        auto check = checked.state()->value.asObject(rt);
        CHECK(check.getProperty(rt, "proofs").asNumber() == 2, "ledger9 mixed check reports two proofs");
        CHECK(check.getProperty(rt, "external").asNumber() == 1, "ledger9 check reports the supplied contract key");
        CHECK(check.getProperty(rt, "bytesIn").asNumber() == tx.size(), "ledger9 check reports decoded transaction length");
      }
      auto estimated = module->estimateTx(rt, config, txBase64, keysBase64);
      CHECK(settle(*invoker, rt, estimated.state(), 120000), "ledger9 estimateTx settles");
      CHECK(estimated.state()->ok, "ledger9 estimateTx resolves");
      if (!estimated.state()->ok) std::printf("ledger9 estimateTx: %s\n", estimated.state()->error.c_str());
      if (estimated.state()->ok) {
        auto estimate = estimated.state()->value.asObject(rt);
        CHECK(estimate.getProperty(rt, "proofs").asNumber() == 2, "ledger9 estimate reports two proofs");
        CHECK(estimate.getProperty(rt, "fits").asNumber() == 1, "ledger9 estimate admits the transaction");
        CHECK(estimate.getProperty(rt, "ioBytes").asNumber() > 0, "ledger9 estimate models real proof IO");
      }
      {
        // The scratch ceiling (`scratchLimitBytes`, PnpTxConfig version 4): at a
        // memory budget that keeps part of the scratch off the RAM tier the estimate
        // reports it (`scratchBytes`); a ceiling of one byte is refused with its
        // own code, by the estimate and by the prove, before any proof; one that
        // holds is answered; a value that is not a ceiling is a format error.
        auto tight = config;
        tight.gpuMode = 0.0;  // the CPU backend alone: no accelerator share moves the plan between the calls below
        double need = 0;
        for (double mib = 16.0; mib <= 256.0 && need == 0; mib += 8.0) {
          tight.memoryBytes = mib * 1024 * 1024;
          auto open = module->estimateTx(rt, tight, txBase64, keysBase64);
          if (!settle(*invoker, rt, open.state(), 120000) || !open.state()->ok) continue;  // below the floor: the memory's refusal
          need = open.state()->value.asObject(rt).getProperty(rt, "scratchBytes").asNumber();
          if (need > 0) std::printf("ledger9 contract-call at %.0f MiB: %.0f KiB of scratch on the device\n", mib, need / 1024);
        }
        CHECK(need > 0, "ledger9 estimate reports scratch on the device (scratchBytes) at some memory budget");
        auto refusalOf = [&](double limit, bool prove) {
          auto c = tight;
          c.scratchLimitBytes = limit;
          if (prove) {
            auto p = module->proveTx(rt, c, txBase64, keysBase64);
            return settle(*invoker, rt, p.state(), 120000) && !p.state()->ok ? p.state()->error : std::string("resolved");
          }
          auto p = module->estimateTx(rt, c, txBase64, keysBase64);
          return settle(*invoker, rt, p.state(), 120000) && !p.state()->ok ? p.state()->error : std::string("resolved");
        };
        CHECK(refusalOf(1.0, false).find("PNP_ERR_SCRATCH_LIMIT") != std::string::npos, "ledger9 estimate refuses a one-byte scratch ceiling with its own code");
        CHECK(refusalOf(1.0, true).find("PNP_ERR_SCRATCH_LIMIT") != std::string::npos, "ledger9 prove refuses it before any proof");
        CHECK(refusalOf(-1.0, false).find("PNP_ERR_FORMAT") != std::string::npos, "a negative ceiling is a format error");
        tight.scratchLimitBytes = need + 8.0 * 1024 * 1024;
        auto held = module->estimateTx(rt, tight, txBase64, keysBase64);
        CHECK(settle(*invoker, rt, held.state(), 120000) && held.state()->ok, "ledger9 estimate under a ceiling that holds resolves");
        if (held.state()->ok) CHECK(held.state()->value.asObject(rt).getProperty(rt, "scratchBytes").asNumber() == need, "and predicts what it did without one");
      }
      {
        // The keys given as files (`NativeTxConfig.keyFiles` → `pnp_*_tx_files`):
        // the same transaction with the contract's key read in place from copies
        // of its three files, the blob empty; nothing is written beside them
        // (the index goes under the scratch directory). A count that is not five
        // strings a key, or a flag that is neither "0" nor "1", is a format
        // error before any work; a file that is not there is the C library's
        // Artefacts.
        const auto keyDir = tmp / "ledger9-key-files";
        std::filesystem::create_directories(keyDir);
        for (const char* part : {"count.prover", "count.verifier", "count.bzkir"}) {
          std::filesystem::copy_file(fixture / "keys" / part, keyDir / part, std::filesystem::copy_options::overwrite_existing);
        }
        std::vector<uint8_t> none;
        appendU32(none, 0);
        const auto noKeys = react::partyNightToBase64(none.data(), none.size());
        auto byFiles = config;
        byFiles.keyFiles = std::vector<std::string>{"count", (keyDir / "count.bzkir").string(), (keyDir / "count.prover").string(), (keyDir / "count.verifier").string(), "0"};
        auto jsFiles = react::Bridging<react::PartyNightTxConfig>::toJs(rt, byFiles, invoker);
        byFiles = react::Bridging<react::PartyNightTxConfig>::fromJs(rt, jsFiles, invoker);
        CHECK(byFiles.keyFiles && byFiles.keyFiles->size() == 5, "keyFiles crosses the generated struct bridge");
        auto checkedFiles = module->checkTx(rt, byFiles, txBase64, noKeys);
        CHECK(settle(*invoker, rt, checkedFiles.state(), 120000) && checkedFiles.state()->ok, "ledger9 checkTx with the key as files resolves");
        if (checkedFiles.state()->ok) CHECK(checkedFiles.state()->value.asObject(rt).getProperty(rt, "external").asNumber() == 1, "and counts the file's key as supplied");
        auto estimatedFiles = module->estimateTx(rt, byFiles, txBase64, noKeys);
        CHECK(settle(*invoker, rt, estimatedFiles.state(), 120000) && estimatedFiles.state()->ok, "ledger9 estimateTx with the key as files resolves");
        CHECK(!std::filesystem::exists(keyDir / "pnp-key-index") && !std::filesystem::exists(keyDir / "count.prover.pnp-index-digest"), "nothing is written beside the app's key file");
        CHECK(std::filesystem::is_directory(scratch / "pnp-key-index"), "its key index is under the scratch directory");
        auto provenFiles = module->proveTx(rt, byFiles, txBase64, noKeys);
        CHECK(settle(*invoker, rt, provenFiles.state(), 120000) && provenFiles.state()->ok, "ledger9 proveTx with the key as files resolves");
        if (!provenFiles.state()->ok) std::printf("ledger9 proveTx (files): %s\n", provenFiles.state()->error.c_str());
        auto torn = byFiles;
        torn.keyFiles->pop_back();
        auto tornCheck = module->checkTx(rt, torn, txBase64, noKeys);
        CHECK(settle(*invoker, rt, tornCheck.state(), 120000) && !tornCheck.state()->ok && tornCheck.state()->error == "pnp:-12:PNP_ERR_FORMAT", "keyFiles not five strings a key is a format error");
        auto badFlag = byFiles;
        (*badFlag.keyFiles)[4] = "2";
        auto badFlagCheck = module->checkTx(rt, badFlag, txBase64, noKeys);
        CHECK(settle(*invoker, rt, badFlagCheck.state(), 120000) && !badFlagCheck.state()->ok && badFlagCheck.state()->error == "pnp:-12:PNP_ERR_FORMAT", "a key file's flag that is neither 0 nor 1 is a format error");
        auto gone = byFiles;
        (*gone.keyFiles)[2] = (keyDir / "nowhere.prover").string();
        auto goneCheck = module->checkTx(rt, gone, txBase64, noKeys);
        CHECK(settle(*invoker, rt, goneCheck.state(), 120000) && !goneCheck.state()->ok && goneCheck.state()->error == "pnp:-5:PNP_ERR_ARTEFACTS", "a key file that is not there is Artefacts");
        std::printf("ledger9 mixed contract with the key as files: check/estimate/prove resolved\n");
      }
      auto proven = module->proveTx(rt, config, txBase64, keysBase64);
      CHECK(settle(*invoker, rt, proven.state(), 120000), "ledger9 proveTx settles");
      CHECK(proven.state()->ok, "ledger9 proveTx resolves");
      if (!proven.state()->ok) std::printf("ledger9 proveTx: %s\n", proven.state()->error.c_str());
      if (proven.state()->ok) {
        auto status = fn("gpuStatus").call(rt).asObject(rt);
        if (std::getenv("PNP_TEST_GPU")) {
          CHECK(status.getProperty(rt, "backend").asNumber() > 0, "RN transaction selected the actual GPU");
          CHECK(status.getProperty(rt, "gpuCalls").asNumber() > 4, "RN transaction issued GPU work beyond the probe");
          CHECK(status.getProperty(rt, "recoveredCalls").asNumber() == 0, "GPU proof completed without recovery");
        }
        std::vector<uint8_t> bytes;
        CHECK(react::partyNightFromBase64(proven.state()->value.asString(rt).utf8(rt), bytes), "ledger9 proven result decodes through the module codec");
        CHECK(!bytes.empty() && bytes != tx, "ledger9 prove returns a nonempty proven transaction");
        std::ofstream output(ledger9Proven, std::ios::binary);
        output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        output.close();
        CHECK(output.good(), "ledger9 proven transaction is written for independent ledger verification");
        std::printf("ledger9 mixed contract: check/estimate/prove resolved, %zu proven bytes\n", bytes.size());
      }
    }
  }
  std::filesystem::remove_all(tmp);

  // 6. Progress: the callback is installed for the module's life; the
  //    snapshot of handle 0 reads without a job.
  auto snap = fn("progress").call(rt, 0.0).asObject(rt);
  CHECK(snap.getProperty(rt, "phases").asNumber() == PNP_PROGRESS_PHASES, "progress(0).phases");
  CHECK(snap.getProperty(rt, "proofsDone").isNumber() && snap.getProperty(rt, "proofsTotal").isNumber(), "progress carries the tx counters");
  auto events = fn("events").call(rt, 0.0).asObject(rt);
  CHECK(events.isArray(rt), "events(0) is an array");

  module.reset();  // the destructor clears the C callback and nulls the fetch owner
  std::printf(failures == 0 ? "ok: the TurboModule compiles against the stubs, links libpnp, and %zu spec methods answer\n" : "FAILED: %zu\n", failures == 0 ? sizeof expected / sizeof expected[0] : static_cast<size_t>(failures));
  return failures == 0 ? 0 : 1;
}
