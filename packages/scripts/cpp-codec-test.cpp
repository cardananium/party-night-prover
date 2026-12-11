// See cpp-codec-test.sh.
#include "PartyNightCodec.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

static const char* A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static std::string reference(const std::vector<uint8_t>& b) {
  std::string o;
  size_t i = 0;
  for (; i + 3 <= b.size(); i += 3) {
    uint32_t n = (uint32_t(b[i]) << 16) | (uint32_t(b[i + 1]) << 8) | uint32_t(b[i + 2]);
    o += A[n >> 18]; o += A[(n >> 12) & 63]; o += A[(n >> 6) & 63]; o += A[n & 63];
  }
  size_t rem = b.size() - i;
  if (rem == 1) { uint32_t n = uint32_t(b[i]) << 16; o += A[n >> 18]; o += A[(n >> 12) & 63]; o += "=="; }
  if (rem == 2) { uint32_t n = (uint32_t(b[i]) << 16) | (uint32_t(b[i + 1]) << 8); o += A[n >> 18]; o += A[(n >> 12) & 63]; o += A[(n >> 6) & 63]; o += '='; }
  return o;
}

int main() {
  using namespace facebook::react;
  int checked = 0;
  for (size_t len = 0; len < 300; len++) {
    std::vector<uint8_t> b(len);
    for (size_t i = 0; i < len; i++) b[i] = (uint8_t)((i * 31 + len) & 0xff);
    std::string enc = partyNightToBase64(b.data(), b.size());
    if (enc != reference(b)) { std::printf("FAIL encode len %zu\n", len); return 1; }
    std::vector<uint8_t> dec;
    if (!partyNightFromBase64(enc, dec) || dec != b) { std::printf("FAIL decode len %zu\n", len); return 1; }
    std::string unpadded = enc;
    while (!unpadded.empty() && unpadded.back() == '=') unpadded.pop_back();
    if (!partyNightFromBase64(unpadded, dec) || dec != b) { std::printf("FAIL unpadded decode len %zu\n", len); return 1; }
    checked++;
  }
  std::vector<uint8_t> dec;
  if (partyNightFromBase64("ab$c", dec)) { std::printf("FAIL accepted a bad character\n"); return 1; }
  if (partyNightErrorMessage(-10) != "pnp:-10:PNP_ERR_BUDGET" || partyNightErrorMessage(0) != "pnp:0:PNP_OK" ||
      partyNightErrorMessage(-16) != "pnp:-16:PNP_ERR_VERIFY" || partyNightErrorMessage(-18) != "pnp:-18:PNP_ERR_SCRATCH_LIMIT" ||
      partyNightErrorMessage(-99) != "pnp:-99:PNP_ERR_UNKNOWN") {
    std::printf("FAIL error message\n"); return 1;
  }
  std::vector<uint8_t> secret(4096, 0xAB);
  partyNightSecureZero(secret.data(), secret.size());
  for (uint8_t x : secret) { if (x != 0) { std::printf("FAIL zeroing\n"); return 1; } }
  std::printf("ok: base64 round trip for %d lengths (padded and unpadded) against the reference, bad character rejected, 5 error messages, 4096 bytes zeroed\n", checked);
  return 0;
}
