/*
 * The platform keystore a resumable proof's session key lives in between
 * processes.
 *
 * The C ABI (pnp.h) is keystore-agnostic: pnp_context_session_key hands the
 * 32 bytes out, pnp_context_set_session_key takes them back, and where they
 * live in between is the host's. These three functions are that seam:
 * ios/PartyNightKeystore.mm implements them on the iOS Keychain (one item
 * per service/account, kSecAttrAccessibleWhenUnlockedThisDeviceOnly: never
 * synced, never backed up, this device only, readable only while unlocked);
 * PartyNightKeystore.cpp is the stub every other platform links, which
 * answers PARTY_NIGHT_KEYSTORE_UNSUPPORTED (-100) so the TypeScript side
 * falls back to the app's own SessionKeyStore (Android: a Keystore-wrapped
 * blob the app keeps, or react-native-keychain).
 *
 * Return 0 on success, 1 from get when there is no item, a negative code on
 * a failure. Values are raw bytes; the caller wipes its copy.
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#define PARTY_NIGHT_KEYSTORE_UNSUPPORTED (-100)

int partyNightKeystoreGet(const char* service, const char* account, std::vector<uint8_t>& out);
int partyNightKeystoreSet(const char* service, const char* account, const uint8_t* value, size_t len);
int partyNightKeystoreDelete(const char* service, const char* account);
