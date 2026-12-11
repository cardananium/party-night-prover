/*
 * The keystore seam (PartyNightKeystore.h) where no platform glue exists
 * yet: every call answers PARTY_NIGHT_KEYSTORE_UNSUPPORTED, and the
 * TypeScript side asks the app for a SessionKeyStore instead. iOS links
 * ios/PartyNightKeystore.mm in its place (the podspec excludes this file).
 */
#include "PartyNightKeystore.h"

#if !defined(__APPLE__)
int partyNightKeystoreGet(const char*, const char*, std::vector<uint8_t>&) {
  return PARTY_NIGHT_KEYSTORE_UNSUPPORTED;
}
int partyNightKeystoreSet(const char*, const char*, const uint8_t*, size_t) {
  return PARTY_NIGHT_KEYSTORE_UNSUPPORTED;
}
int partyNightKeystoreDelete(const char*, const char*) {
  return PARTY_NIGHT_KEYSTORE_UNSUPPORTED;
}
#endif
