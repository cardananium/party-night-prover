/*
 * What crosses the bridge as text, and the zeroing of what must not linger:
 * the module's helpers that need nothing of React Native, in their own
 * translation unit so they compile and test on any host
 * (packages/scripts/cpp-codec-test.sh).
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace facebook::react {

/** `pnp:CODE:PNP_ERR_NAME` (the number, then the name), what a rejected promise says. */
std::string partyNightErrorMessage(int32_t code);
/** Standard padded base64 of `len` bytes. */
std::string partyNightToBase64(const uint8_t* bytes, size_t len);
/** Standard base64 (padded or not) to bytes; false on a character outside the alphabet. */
bool partyNightFromBase64(const std::string& text, std::vector<uint8_t>& out);
/** Zero a buffer in a way the optimiser may not elide (a volatile store loop). */
void partyNightSecureZero(void* p, size_t n);

} // namespace facebook::react
