#pragma once
#include <string>

// Public artefacts only. Callers hold the namespace lock through operations.
std::string partyNightKeyStore(const std::string& cacheDir, const std::string& op, const std::string& name, const std::string& value);
// Returns an owned descriptor, or -1 while another owner holds the lock.
int partyNightKeyStoreTryLock(const std::string& cacheDir);
void partyNightKeyStoreUnlock(int fd);
