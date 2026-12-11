#include "PartyNightCodec.h"

#include <pnp.h>

#include <array>
#include <cstring>

namespace facebook::react {

namespace {

const char* errorName(int32_t code) {
  switch (code) {
    case PNP_OK: return "PNP_OK";
    case PNP_ERR_UNSUPPORTED_SIZE: return "PNP_ERR_UNSUPPORTED_SIZE";
    case PNP_ERR_NULL_ARG: return "PNP_ERR_NULL_ARG";
    case PNP_ERR_PANIC: return "PNP_ERR_PANIC";
    case PNP_ERR_IO: return "PNP_ERR_IO";
    case PNP_ERR_ARTEFACTS: return "PNP_ERR_ARTEFACTS";
    case PNP_ERR_BACKEND_TAKEN: return "PNP_ERR_BACKEND_TAKEN";
    case PNP_ERR_CANCELLED: return "PNP_ERR_CANCELLED";
    case PNP_ERR_BUSY: return "PNP_ERR_BUSY";
    case PNP_ERR_HANDLE: return "PNP_ERR_HANDLE";
    case PNP_ERR_BUDGET: return "PNP_ERR_BUDGET";
    case PNP_ERR_UNSUPPORTED_BACKEND: return "PNP_ERR_UNSUPPORTED_BACKEND";
    case PNP_ERR_FORMAT: return "PNP_ERR_FORMAT";
    case PNP_ERR_WITNESS: return "PNP_ERR_WITNESS";
    case PNP_ERR_RANDOM: return "PNP_ERR_RANDOM";
    case PNP_ERR_BUFFER: return "PNP_ERR_BUFFER";
    case PNP_ERR_VERIFY: return "PNP_ERR_VERIFY";
    case PNP_ERR_SCRATCH_LIMIT: return "PNP_ERR_SCRATCH_LIMIT";
    default: return "PNP_ERR_UNKNOWN";
  }
}

constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

} // namespace

/** Zero a buffer in a way the optimiser may not elide (a volatile store loop). */
void partyNightSecureZero(void* p, size_t n) {
  volatile uint8_t* v = static_cast<volatile uint8_t*>(p);
  while (n--) {
    *v++ = 0;
  }
}

std::string partyNightErrorMessage(int32_t code) {
  return "pnp:" + std::to_string(code) + ":" + errorName(code);
}

std::string partyNightToBase64(const uint8_t* bytes, size_t len) {
  std::string out;
  out.reserve(((len + 2) / 3) * 4);
  size_t i = 0;
  for (; i + 2 < len; i += 3) {
    uint32_t n = (uint32_t(bytes[i]) << 16) | (uint32_t(bytes[i + 1]) << 8) | uint32_t(bytes[i + 2]);
    out.push_back(kAlphabet[(n >> 18) & 63]);
    out.push_back(kAlphabet[(n >> 12) & 63]);
    out.push_back(kAlphabet[(n >> 6) & 63]);
    out.push_back(kAlphabet[n & 63]);
  }
  if (i < len) {
    uint32_t a = bytes[i];
    uint32_t b = i + 1 < len ? bytes[i + 1] : 0;
    uint32_t n = (a << 16) | (b << 8);
    out.push_back(kAlphabet[(n >> 18) & 63]);
    out.push_back(kAlphabet[(n >> 12) & 63]);
    out.push_back(i + 1 < len ? kAlphabet[(n >> 6) & 63] : '=');
    out.push_back('=');
  }
  return out;
}

bool partyNightFromBase64(const std::string& text, std::vector<uint8_t>& out) {
  // A magic static: built once, thread-safe by the language.
  static const std::array<int8_t, 256> lookup = [] {
    std::array<int8_t, 256> t;
    t.fill(-1);
    for (int i = 0; i < 64; i++) {
      t[static_cast<uint8_t>(kAlphabet[i])] = static_cast<int8_t>(i);
    }
    return t;
  }();
  size_t end = text.size();
  while (end > 0 && text[end - 1] == '=') {
    end--;
  }
  out.clear();
  out.reserve((end * 3) / 4);
  uint32_t acc = 0;
  int bits = 0;
  for (size_t i = 0; i < end; i++) {
    int8_t v = lookup[static_cast<uint8_t>(text[i])];
    if (v < 0) {
      return false;
    }
    acc = (acc << 6) | uint32_t(v);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<uint8_t>((acc >> bits) & 0xff));
    }
  }
  return true;
}

} // namespace facebook::react
