#include "PartyNightPublicKeys.h"
#include "PartyNightCodec.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <regex>
#include <system_error>
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>

// The key store under <cacheDir>/pnp-managed-keys/: the shared TypeScript
// KeyManager's catalogue and stored files, and the deployed keys' sizes.
//
// A registered key's stored file `key-<id>-<digest>.bin` is kept as its
// three parts in the directory `key-<id>-<digest>.d/` (`key.prover`,
// `key.verifier`, `key.bzkir`), so a proof reads it in place, by path
// (`files`), and its key index — which the native prover installs in
// `pnp-key-index/` beside the `.prover` — lives and goes with it. `read` and
// `write` speak the packed form the KeyManager frames (each part behind its
// u32 little-endian length: prover key, verifier key, IR); `import` streams
// a key given as files into the directory form without holding it, hashing
// it as the KeyManager would have hashed its packed bytes. A store written
// by an earlier version keeps packed files; `files` splits one into the
// directory form the first time a proof needs it.

namespace {

namespace fs = std::filesystem;

// ---- SHA-256 (FIPS 180-4), streamed ----------------------------------------

class Sha256 {
 public:
  Sha256() { reset(); }
  void update(const uint8_t* p, size_t n) {
    total_ += n;
    while (n > 0) {
      const size_t take = std::min(n, sizeof block_ - fill_);
      std::memcpy(block_ + fill_, p, take);
      fill_ += take;
      p += take;
      n -= take;
      if (fill_ == sizeof block_) {
        compress(block_);
        fill_ = 0;
      }
    }
  }
  std::string hex() {
    const uint64_t bits = total_ * 8;
    const uint8_t one = 0x80;
    update(&one, 1);
    const uint8_t zero = 0;
    while (fill_ != 56) update(&zero, 1);
    uint8_t len[8];
    for (int i = 0; i < 8; i++) len[i] = static_cast<uint8_t>(bits >> (56 - 8 * i));
    update(len, 8);
    static const char* digits = "0123456789abcdef";
    std::string out;
    for (uint32_t w : h_) {
      for (int i = 28; i >= 0; i -= 4) out += digits[(w >> i) & 15];
    }
    reset();
    return out;
  }

 private:
  void reset() {
    static const uint32_t init[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                     0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    std::memcpy(h_, init, sizeof h_);
    fill_ = 0;
    total_ = 0;
  }
  static uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }
  void compress(const uint8_t* b) {
    static const uint32_t k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
      w[i] = (uint32_t(b[4 * i]) << 24) | (uint32_t(b[4 * i + 1]) << 16) | (uint32_t(b[4 * i + 2]) << 8) | uint32_t(b[4 * i + 3]);
    }
    for (int i = 16; i < 64; i++) {
      const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
      const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = h_[0], bb = h_[1], c = h_[2], d = h_[3], e = h_[4], f = h_[5], g = h_[6], h = h_[7];
    for (int i = 0; i < 64; i++) {
      const uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const uint32_t ch = (e & f) ^ (~e & g);
      const uint32_t t1 = h + s1 + ch + k[i] + w[i];
      const uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const uint32_t maj = (a & bb) ^ (a & c) ^ (bb & c);
      const uint32_t t2 = s0 + maj;
      h = g; g = f; f = e; e = d + t1; d = c; c = bb; bb = a; a = t1 + t2;
    }
    h_[0] += a; h_[1] += bb; h_[2] += c; h_[3] += d; h_[4] += e; h_[5] += f; h_[6] += g; h_[7] += h;
  }
  uint32_t h_[8];
  uint8_t block_[64];
  size_t fill_ = 0;
  uint64_t total_ = 0;
};

// ---- files -----------------------------------------------------------------

/** The parts of a stored key, in the KeyManager's packed order. */
constexpr std::array<const char*, 3> kParts = {"key.prover", "key.verifier", "key.bzkir"};
/** The verifier key's and the IR's caps (pnp.h: as the keys blob's). */
constexpr uint64_t kMaxVk = 1ull << 20;
constexpr uint64_t kMaxIr = 1ull << 30;
/** A part's length is a u32 in the packed form. */
constexpr uint64_t kMaxPart = 0xffffffffull;
constexpr size_t kChunk = 1 << 20;

bool isKeyName(const std::string& name) {
  static const std::regex re("key-[0-9a-f]{64}-[0-9a-f]{64}\\.bin");
  return std::regex_match(name, re);
}

/** `key-<id>-<digest>.bin` → `<root>/key-<id>-<digest>.d`. */
fs::path dirOf(const fs::path& root, const std::string& name) {
  return root / (name.substr(0, name.size() - 4) + ".d");
}

void syncPath(const fs::path& p) {
  int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd >= 0) { ::fsync(fd); ::close(fd); }
}

/** A fresh scratch directory under `root` for a write in flight (renamed into place when whole). */
fs::path tempDir(const fs::path& root, const char* what) {
  static std::atomic<unsigned> counter{0};
  for (;;) {
    fs::path p = root / ("." + std::string(what) + "-" + std::to_string(::getpid()) + "-" + std::to_string(counter++));
    std::error_code ec;
    if (fs::create_directory(p, ec)) return p;
    if (ec) throw std::system_error(ec, "create key-store directory");
  }
}

/** The leftovers of a write that died before its rename: removed under the namespace lock. */
void sweepTemps(const fs::path& root) {
  std::error_code ec;
  for (const auto& entry : fs::directory_iterator(root, ec)) {
    const std::string n = entry.path().filename().string();
    if (entry.is_directory() && (n.rfind(".import-", 0) == 0 || n.rfind(".write-", 0) == 0 || n.rfind(".split-", 0) == 0)) {
      fs::remove_all(entry.path(), ec);
    }
  }
}

int openNew(const fs::path& p) {
  int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (fd < 0) throw std::system_error(errno, std::generic_category(), "open " + p.filename().string());
  return fd;
}

void writeAll(int fd, const uint8_t* p, size_t n) {
  while (n > 0) {
    auto w = ::write(fd, p, n);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) throw std::system_error(errno, std::generic_category(), "write key store");
    p += w;
    n -= static_cast<size_t>(w);
  }
}

/** Copy `len` bytes from `in` into a new file `to`, through `hashes`; fsynced. */
void copyPart(std::istream& in, uint64_t len, const fs::path& to, std::initializer_list<Sha256*> hashes) {
  int fd = openNew(to);
  std::vector<uint8_t> buf(kChunk);
  try {
    uint64_t left = len;
    while (left > 0) {
      const size_t want = static_cast<size_t>(std::min<uint64_t>(left, buf.size()));
      in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(want));
      const size_t got = static_cast<size_t>(in.gcount());
      if (got != want) throw std::runtime_error("a key part ended early (the file changed while it was read)");
      for (Sha256* h : hashes) h->update(buf.data(), got);
      writeAll(fd, buf.data(), got);
      left -= got;
    }
    if (::fsync(fd) != 0) throw std::system_error(errno, std::generic_category(), "fsync key store");
  } catch (...) {
    ::close(fd);
    throw;
  }
  ::close(fd);
}

void u32le(uint8_t out[4], uint64_t n) {
  for (int i = 0; i < 4; i++) out[i] = static_cast<uint8_t>(n >> (8 * i));
}

/** The SHA-256 of a whole file, streamed. */
std::string fileSha(const fs::path& p) {
  std::ifstream in(p, std::ios::binary);
  if (!in) throw std::runtime_error("cannot read " + p.filename().string());
  Sha256 h;
  std::vector<uint8_t> buf(kChunk);
  while (in) {
    in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
    h.update(buf.data(), static_cast<size_t>(in.gcount()));
  }
  if (in.bad()) throw std::runtime_error("cannot read " + p.filename().string());
  return h.hex();
}

/** Move a finished directory into place; an existing one of the same name (the same bytes) is kept. */
void install(const fs::path& temp, const fs::path& dir, const fs::path& root) {
  std::error_code ec;
  syncPath(temp);
  if (fs::exists(dir)) {
    fs::remove_all(temp, ec);
    return;
  }
  fs::rename(temp, dir);
  syncPath(root);
}

/** `text` split at '\n'. */
std::vector<std::string> lines(const std::string& text) {
  std::vector<std::string> out;
  size_t at = 0;
  for (;;) {
    size_t nl = text.find('\n', at);
    out.push_back(text.substr(at, nl == std::string::npos ? std::string::npos : nl - at));
    if (nl == std::string::npos) return out;
    at = nl + 1;
  }
}

/** The packed digest and each part's SHA-256 of three files of known lengths, streamed (nothing kept). */
void hashFiles(const std::vector<std::string>& paths, const uint64_t lens[3], const char* const names[3], std::string& digest, std::string shas[3]) {
  Sha256 packed;
  std::vector<uint8_t> buf(kChunk);
  for (int i = 0; i < 3; i++) {
    std::ifstream in(paths[i], std::ios::binary);
    if (!in) throw std::runtime_error(std::string("cannot read ") + names[i] + " " + paths[i]);
    uint8_t n[4];
    u32le(n, lens[i]);
    packed.update(n, 4);
    Sha256 part;
    uint64_t left = lens[i];
    while (left > 0) {
      const size_t want = static_cast<size_t>(std::min<uint64_t>(left, buf.size()));
      in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(want));
      if (static_cast<size_t>(in.gcount()) != want) throw std::runtime_error(std::string(names[i]) + " " + paths[i] + ": the file changed while it was read");
      part.update(buf.data(), want);
      packed.update(buf.data(), want);
      left -= want;
    }
    // A file that grew since it was measured is not the key that was measured.
    in.peek();
    if (!in.eof()) throw std::runtime_error(std::string(names[i]) + " " + paths[i] + ": the file changed while it was read");
    shas[i] = part.hex();
  }
  digest = packed.hex();
}

/**
 * `import`: the key at three paths (`value`: prover, verifier, IR, one a
 * line) streamed into `<prefix>-<digest>.d/`, the digest the SHA-256 of the
 * packed form. The files are hashed first: a key the store already holds
 * under that name (the same id and bytes, registered again) is answered
 * without a copy; a new one is copied, hashed again as it is, and refused
 * if the second pass is not the first (the file changed meanwhile).
 * Answers the record's JSON.
 */
std::string importFiles(const fs::path& root, const std::string& prefix, const std::string& value) {
  static const std::regex re("key-[0-9a-f]{64}");
  if (!std::regex_match(prefix, re)) throw std::runtime_error("invalid key prefix");
  const auto paths = lines(value);
  if (paths.size() != 3) throw std::runtime_error("import needs three paths");
  const uint64_t caps[3] = {kMaxPart, kMaxVk, kMaxIr};
  const char* names[3] = {"prover key", "verifier key", "IR"};
  uint64_t lens[3];
  for (int i = 0; i < 3; i++) {
    std::error_code ec;
    const fs::path p(paths[i]);
    if (paths[i].empty() || !p.is_absolute()) throw std::runtime_error(std::string(names[i]) + ": not an absolute path");
    if (!fs::is_regular_file(p, ec)) throw std::runtime_error(std::string(names[i]) + " " + paths[i] + ": not a file");
    lens[i] = fs::file_size(p);
    if (lens[i] == 0) throw std::runtime_error(std::string(names[i]) + " " + paths[i] + ": empty");
    if (lens[i] > caps[i]) throw std::runtime_error(std::string(names[i]) + " " + paths[i] + ": " + std::to_string(lens[i]) + " bytes exceeds the cap of " + std::to_string(caps[i]));
  }
  std::string first, shas[3];
  hashFiles(paths, lens, names, first, shas);
  const auto record = [&](const std::string& digest) {
    return "{\"file\":\"" + prefix + "-" + digest + ".bin\",\"digest\":\"" + digest + "\",\"bytes\":[" + std::to_string(lens[0]) + "," +
           std::to_string(lens[1]) + "," + std::to_string(lens[2]) + "],\"sha256\":{\"proverKey\":\"" + shas[0] +
           "\",\"verifierKey\":\"" + shas[1] + "\",\"irSource\":\"" + shas[2] + "\"}}";
  };
  if (fs::is_directory(dirOf(root, prefix + "-" + first + ".bin"))) return record(first);
  sweepTemps(root);
  const fs::path temp = tempDir(root, "import");
  Sha256 packed;
  try {
    for (int i = 0; i < 3; i++) {
      std::ifstream in(paths[i], std::ios::binary);
      if (!in) throw std::runtime_error(std::string("cannot read ") + names[i] + " " + paths[i]);
      uint8_t n[4];
      u32le(n, lens[i]);
      packed.update(n, 4);
      Sha256 part;
      copyPart(in, lens[i], temp / kParts[i], {&part, &packed});
      // A file that grew while it was read is not the key that was measured.
      in.peek();
      if (!in.eof() || part.hex() != shas[i]) throw std::runtime_error(std::string(names[i]) + " " + paths[i] + ": the file changed while it was read");
    }
    if (packed.hex() != first) throw std::runtime_error("the key's files changed while they were read");
  } catch (...) {
    std::error_code ec;
    fs::remove_all(temp, ec);
    throw;
  }
  install(temp, dirOf(root, prefix + "-" + first + ".bin"), root);
  return record(first);
}

/** A stored key's packed file split into its directory form (once, in place), streamed. */
void splitPacked(const fs::path& root, const fs::path& packedFile, const fs::path& dir) {
  std::ifstream in(packedFile, std::ios::binary);
  if (!in) throw std::runtime_error("cannot read the stored key");
  const uint64_t whole = fs::file_size(packedFile);
  const fs::path temp = tempDir(root, "split");
  try {
    uint64_t at = 0;
    for (int i = 0; i < 3; i++) {
      uint8_t n[4];
      in.read(reinterpret_cast<char*>(n), 4);
      if (in.gcount() != 4) throw std::runtime_error("the stored key is cut short");
      const uint64_t len = uint64_t(n[0]) | (uint64_t(n[1]) << 8) | (uint64_t(n[2]) << 16) | (uint64_t(n[3]) << 24);
      at += 4 + len;
      if (len == 0 || at > whole) throw std::runtime_error("the stored key is cut short");
      copyPart(in, len, temp / kParts[i], {});
    }
    if (at != whole) throw std::runtime_error("the stored key has trailing bytes");
  } catch (...) {
    std::error_code ec;
    fs::remove_all(temp, ec);
    throw;
  }
  install(temp, dir, root);
  std::error_code ec;
  fs::remove(packedFile, ec);
  syncPath(root);
}

/**
 * `files`: a registered key's three paths (`ir\nprover\nverifier`), its
 * stored form split first when an earlier version left it packed. `value`
 * (`bytes\nverifierSha\nirSha`) is the record: the parts' total length and
 * the two small parts' digests are checked on every call; the prover key
 * was hashed when it was stored, and a wrong one fails the proof's own
 * verification against the verifier key.
 */
std::string storedFiles(const fs::path& root, const std::string& name, const std::string& value) {
  if (!isKeyName(name)) throw std::runtime_error("not a stored key");
  const auto want = lines(value);
  if (want.size() != 3) throw std::runtime_error("files needs the record's length and digests");
  const fs::path dir = dirOf(root, name);
  if (!fs::is_directory(dir)) {
    const fs::path packedFile = root / name;
    if (!fs::is_regular_file(packedFile)) throw std::runtime_error("the stored key is missing");
    sweepTemps(root);
    splitPacked(root, packedFile, dir);
  }
  uint64_t total = 0;
  for (const char* part : kParts) {
    std::error_code ec;
    if (!fs::is_regular_file(dir / part, ec)) throw std::runtime_error("the stored key is missing a part");
    total += fs::file_size(dir / part);
  }
  if (std::to_string(total) != want[0]) throw std::runtime_error("the stored key is not the length it was registered with");
  if (fileSha(dir / kParts[1]) != want[1] || fileSha(dir / kParts[2]) != want[2]) throw std::runtime_error("the stored key's verifier key or IR is not the one registered");
  return (dir / kParts[2]).string() + "\n" + (dir / kParts[0]).string() + "\n" + (dir / kParts[1]).string();
}

/** The packed bytes of a stored key kept as a directory. */
std::vector<uint8_t> readPacked(const fs::path& dir) {
  std::vector<uint8_t> out;
  for (const char* part : kParts) {
    std::ifstream in(dir / part, std::ios::binary);
    if (!in) throw std::runtime_error("cannot read key store");
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)), {});
    if (in.bad()) throw std::runtime_error("cannot read key store");
    uint8_t n[4];
    u32le(n, bytes.size());
    out.insert(out.end(), n, n + 4);
    out.insert(out.end(), bytes.begin(), bytes.end());
  }
  return out;
}

/** A packed key written in its directory form. */
void writeSplit(const fs::path& root, const std::string& name, const std::vector<uint8_t>& bytes) {
  size_t at = 0;
  size_t spans[3][2];
  for (int i = 0; i < 3; i++) {
    if (at + 4 > bytes.size()) throw std::runtime_error("invalid key-store bytes");
    const uint64_t len = uint64_t(bytes[at]) | (uint64_t(bytes[at + 1]) << 8) | (uint64_t(bytes[at + 2]) << 16) | (uint64_t(bytes[at + 3]) << 24);
    at += 4;
    if (len == 0 || at + len > bytes.size()) throw std::runtime_error("invalid key-store bytes");
    spans[i][0] = at;
    spans[i][1] = static_cast<size_t>(len);
    at += static_cast<size_t>(len);
  }
  if (at != bytes.size()) throw std::runtime_error("invalid key-store bytes");
  sweepTemps(root);
  const fs::path temp = tempDir(root, "write");
  try {
    for (int i = 0; i < 3; i++) {
      int fd = openNew(temp / kParts[i]);
      try {
        writeAll(fd, bytes.data() + spans[i][0], spans[i][1]);
        if (::fsync(fd) != 0) throw std::system_error(errno, std::generic_category(), "fsync key store");
      } catch (...) {
        ::close(fd);
        throw;
      }
      ::close(fd);
    }
  } catch (...) {
    std::error_code ec;
    fs::remove_all(temp, ec);
    throw;
  }
  // The same name is the same bytes (the digest is in it): an existing
  // directory stays, and install() lets this one go.
  std::error_code ec;
  install(temp, dirOf(root, name), root);
  fs::remove(root / name, ec);
}

} // namespace

std::string partyNightKeyStore(const std::string& cacheDir, const std::string& op, const std::string& name, const std::string& value) {
  if (cacheDir.empty()) throw std::runtime_error("cacheDir is required");
  fs::path root = fs::path(cacheDir) / "pnp-managed-keys";
  fs::create_directories(root);
  const bool artifact = op == "artifactSize" || op == "artifactRemove";
  if (artifact) {
    if (!std::regex_match(name, std::regex("(zswap|dust)/(9|10)/(spend|output|sign)\\.(prover|verifier|bzkir)"))) throw std::runtime_error("invalid artefact name");
  } else if (op != "list" && (!std::regex_match(name, std::regex("[a-z0-9.-]+")) || name.find("..") != std::string::npos)) {
    throw std::runtime_error("invalid storage name");
  }
  fs::path file = (artifact ? fs::path(cacheDir) : root) / name;
  if (op == "list") {
    std::string names;
    std::vector<std::string> seen;
    for (const auto& entry : fs::directory_iterator(root)) {
      std::string n = entry.path().filename().string();
      if (entry.is_directory()) {
        // A stored key kept as its parts answers by its stored file's name.
        if (n.size() > 2 && n.compare(n.size() - 2, 2, ".d") == 0 && isKeyName(n.substr(0, n.size() - 2) + ".bin")) n = n.substr(0, n.size() - 2) + ".bin";
        else continue;
      } else if (!entry.is_regular_file()) {
        continue;
      }
      if (std::find(seen.begin(), seen.end(), n) != seen.end()) continue;
      seen.push_back(n);
      names += n + "\n";
    }
    return names;
  } else if (op == "artifactSize") {
    return fs::is_regular_file(file) ? std::to_string(fs::file_size(file)) : "-1";
  } else if (op == "remove" || op == "artifactRemove") {
    fs::remove(file);
    if (!artifact && isKeyName(name)) fs::remove_all(dirOf(root, name));
    return "";
  } else if (op == "read") {
    if (isKeyName(name) && !fs::exists(file) && fs::is_directory(dirOf(root, name))) {
      const auto bytes = readPacked(dirOf(root, name));
      return facebook::react::partyNightToBase64(bytes.data(), bytes.size());
    }
    if (!fs::exists(file)) { return ""; }
    std::ifstream input(file, std::ios::binary);
    if (!input) throw std::runtime_error("cannot read key store");
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(input)), {});
    if (input.bad()) throw std::runtime_error("cannot read key store");
    return facebook::react::partyNightToBase64(bytes.data(), bytes.size());
  } else if (op == "write") {
    std::vector<uint8_t> bytes;
    if (!facebook::react::partyNightFromBase64(value, bytes)) throw std::runtime_error("invalid key-store bytes");
    if (isKeyName(name)) {
      writeSplit(root, name, bytes);
      return "";
    }
    const auto temporary = file.string() + ".tmp";
    int fd = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) throw std::system_error(errno, std::generic_category(), "open key store");
    size_t offset = 0;
    bool ok = true;
    while (offset < bytes.size()) {
      auto n = ::write(fd, bytes.data() + offset, bytes.size() - offset);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) { ok = false; break; }
      offset += static_cast<size_t>(n);
    }
    if (::fsync(fd) != 0) ok = false;
    ::close(fd);
    if (!ok) { fs::remove(temporary); throw std::runtime_error("cannot write key store"); }
    fs::rename(temporary, file);
    syncPath(root);
    return "";
  } else if (op == "import") {
    return importFiles(root, name, value);
  } else if (op == "files") {
    return storedFiles(root, name, value);
  } else throw std::runtime_error("unknown key-store operation");
}

int partyNightKeyStoreTryLock(const std::string& cacheDir) {
  if (cacheDir.empty()) throw std::runtime_error("cacheDir is required");
  const auto root = std::filesystem::path(cacheDir) / "pnp-managed-keys";
  std::filesystem::create_directories(root);
  int fd = ::open((root / ".lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (fd < 0) throw std::system_error(errno, std::generic_category(), "open key-store lock");
  if (::flock(fd, LOCK_EX | LOCK_NB) != 0) {
    int code = errno; ::close(fd);
    if (code == EWOULDBLOCK || code == EAGAIN) return -1;
    throw std::system_error(code, std::generic_category(), "lock key store");
  }
  return fd;
}

void partyNightKeyStoreUnlock(int fd) { ::close(fd); }
