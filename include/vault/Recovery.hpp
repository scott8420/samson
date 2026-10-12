#pragma once
// The paper recovery key: a P-256 private scalar written out by hand.
//
//   payload = 0x01 (version) || d (32 bytes) || SHA-256(0x01 || d)[0..1]
//   text    = base32 (RFC 4648, A-Z 2-7, no padding) of the 35 bytes
//             = 56 characters, printed as 14 groups of 4.
//
// Reading back forgives what a hand copies badly: case, spaces, dashes,
// and 0/1/8 for O/I/B (not in the alphabet). The checksum catches a
// mistyped group 65535 times in 65536.

#include "vault/Keys.hpp"

#include <memory>
#include <string>
#include <string_view>

namespace samson::vault::recovery {

std::string encode(const SoftwareKey& k);                          // "ABCD EFGH ..." (14 groups)
std::unique_ptr<SoftwareKey> decode(std::string_view text);        // throws Errc::Recovery

}  // namespace samson::vault::recovery
