#include "PartyNightPublicKeys.h"
#include "PartyNightCodec.h"
#include <fstream>
#include <vector>
#include <cassert>
#include <filesystem>
#include <iostream>
#include <stdexcept>

int main(int argc, char** argv) {
  assert(argc == 2);
  const std::string root = argv[1];
  int first = partyNightKeyStoreTryLock(root);
  assert(first >= 0);
  assert(partyNightKeyStoreTryLock(root) == -1);
  assert(partyNightKeyStore(root, "read", "catalogue.json", "").empty());
  partyNightKeyStore(root, "write", "catalogue.json", "AQIDBA==");
  assert(partyNightKeyStore(root, "read", "catalogue.json", "") == "AQIDBA==");
  partyNightKeyStoreUnlock(first);
  int second = partyNightKeyStoreTryLock(root);
  assert(second >= 0);
  assert(partyNightKeyStore(root, "read", "catalogue.json", "") == "AQIDBA==");
  partyNightKeyStore(root, "write", "catalogue.json", "BQ==");
  assert(partyNightKeyStore(root, "read", "catalogue.json", "") == "BQ==");
  bool refused = false;
  try { partyNightKeyStore(root, "read", "../outside", ""); } catch (const std::exception&) { refused = true; }
  assert(refused);
  refused = false;
  try { partyNightKeyStore(root, "artifactRemove", "../../outside", ""); } catch (const std::exception&) { refused = true; }
  assert(refused);
  refused = false;
  try { partyNightKeyStore(root, "write", "catalogue.json", "??"); } catch (const std::exception&) { refused = true; }
  assert(refused);
  assert(partyNightKeyStore(root, "read", "catalogue.json", "") == "BQ==");
  assert(!std::filesystem::exists(std::filesystem::path(root) / "pnp-managed-keys/catalogue.json.tmp"));
  partyNightKeyStore(root, "remove", "catalogue.json", "");
  assert(partyNightKeyStore(root, "read", "catalogue.json", "").empty());
  assert(partyNightKeyStore(root, "artifactSize", "dust/9/spend.prover", "") == "-1");
  partyNightKeyStoreUnlock(second);

  // A key given as files: streamed into the store's directory form, hashed
  // as the KeyManager hashes the packed bytes (each part behind its u32 LE
  // length), listed by its stored file's name, answered by path.
  namespace fs = std::filesystem;
  const fs::path src = fs::path(root) / "src";
  fs::create_directories(src);
  std::string pk(3 * 1048576 + 5, '\0');
  for (size_t i = 0; i < pk.size(); i++) pk[i] = static_cast<char>((i * 7 + 3) & 0xff);
  auto put = [](const fs::path& p, const std::string& bytes) { std::ofstream(p, std::ios::binary) << bytes; };
  put(src / "c.prover", pk);
  put(src / "c.verifier", "abc");
  put(src / "c.bzkir", "ir-bytes");
  const std::string prefix = "key-" + std::string(64, '0');
  const std::string digest = "a19017e781567845ef00146a9d795526e26cfd0e70f93de4f00ba6bb2f14bd2c";
  const std::string name = prefix + "-" + digest + ".bin";
  const std::string paths = (src / "c.prover").string() + "\n" + (src / "c.verifier").string() + "\n" + (src / "c.bzkir").string();
  const std::string record = partyNightKeyStore(root, "import", prefix, paths);
  assert(record == "{\"file\":\"" + name + "\",\"digest\":\"" + digest + "\",\"bytes\":[3145733,3,8],\"sha256\":{\"proverKey\":\"8e412f5c2133ab91c007c92ac99185bd7aeb01a1b4fc67f38cb9d9052f614a3f\",\"verifierKey\":\"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\",\"irSource\":\"2a1fc47e370ce2783d8ca5725b38d07498166e1968cc5c86cb30847c923d9c3c\"}}");
  const fs::path dir = fs::path(root) / "pnp-managed-keys" / (prefix + "-" + digest + ".d");
  assert(fs::file_size(dir / "key.prover") == pk.size());
  assert(partyNightKeyStore(root, "list", "", "").find(name + "\n") != std::string::npos);
  // Importing the same bytes again keeps the one stored, without a copy: it
  // is answered from the hash alone, so even a store that cannot be written
  // to answers it.
  const fs::path store = fs::path(root) / "pnp-managed-keys";
  fs::permissions(store, fs::perms::owner_read | fs::perms::owner_exec | fs::perms::group_read | fs::perms::group_exec);
  assert(partyNightKeyStore(root, "import", prefix, paths) == record);
  fs::permissions(store, fs::perms::owner_all | fs::perms::group_read | fs::perms::group_exec);
  const std::string want = "3145744\nba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n2a1fc47e370ce2783d8ca5725b38d07498166e1968cc5c86cb30847c923d9c3c";
  assert(partyNightKeyStore(root, "files", name, want) == (dir / "key.bzkir").string() + "\n" + (dir / "key.prover").string() + "\n" + (dir / "key.verifier").string());
  // The packed bytes read back from the directory form are what `write` takes.
  const std::string packed = partyNightKeyStore(root, "read", name, "");
  // A record that does not match is refused (a wrong length, a wrong digest).
  refused = false;
  try { partyNightKeyStore(root, "files", name, "1\nba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n2a1fc47e370ce2783d8ca5725b38d07498166e1968cc5c86cb30847c923d9c3c"); } catch (const std::exception&) { refused = true; }
  assert(refused);
  refused = false;
  try { partyNightKeyStore(root, "import", prefix, (src / "nowhere").string() + "\n" + (src / "c.verifier").string() + "\n" + (src / "c.bzkir").string()); } catch (const std::exception&) { refused = true; }
  assert(refused);
  partyNightKeyStore(root, "remove", name, "");
  assert(!fs::exists(dir));
  assert(partyNightKeyStore(root, "list", "", "").find(name) == std::string::npos);
  // `write` of packed bytes stores the directory form; `read` gives the same bytes back.
  partyNightKeyStore(root, "write", name, packed);
  assert(fs::is_directory(dir) && !fs::exists(fs::path(root) / "pnp-managed-keys" / name));
  assert(partyNightKeyStore(root, "read", name, "") == packed);
  // A key an earlier version stored packed is split the first time a proof asks for its files.
  partyNightKeyStore(root, "remove", name, "");
  std::vector<uint8_t> raw;
  assert(facebook::react::partyNightFromBase64(packed, raw));
  std::ofstream(fs::path(root) / "pnp-managed-keys" / name, std::ios::binary).write(reinterpret_cast<const char*>(raw.data()), static_cast<std::streamsize>(raw.size()));
  assert(partyNightKeyStore(root, "files", name, want).find((dir / "key.prover").string()) != std::string::npos);
  assert(fs::is_directory(dir) && !fs::exists(fs::path(root) / "pnp-managed-keys" / name));
  assert(fs::file_size(dir / "key.prover") == pk.size());
  partyNightKeyStore(root, "remove", name, "");
  assert(!fs::exists(dir));
  std::cout << "ok: native key storage persists atomic replacements, removes files, validates paths, excludes concurrent owners, imports keys given as files (streamed, hashed as packed) and answers stored keys by path\n";
}
