#pragma once
// The sealed-file header (docs/FORMAT.md v1): magic, one JSON line, MAC.
// This file is the spec's mirror -- change both in one commit.

#include "vault/Bytes.hpp"

#include <string>
#include <vector>

namespace samson::vault::format {

inline constexpr char        kMagic[]      = "SAMSON/1\n";   // 9 bytes incl. \n
inline constexpr std::size_t kMagicLen     = 9;
inline constexpr int         kVersion      = 1;
inline constexpr std::size_t kMaxHeader    = 64 * 1024;      // header line cap
inline constexpr std::size_t kMacLen       = 32;
inline constexpr std::size_t kPayloadNonce = 16;
inline constexpr std::size_t kChunk        = 64 * 1024;      // plaintext bytes per chunk
inline constexpr std::size_t kFileKey      = 32;

inline constexpr char kInfoWrap[]    = "samson/1 p256 wrap";
inline constexpr char kInfoHeader[]  = "samson/1 header";
inline constexpr char kInfoPayload[] = "samson/1 payload";

struct Stanza {
    std::string type;   // "piv-p256", "recovery-p256", or unknown (skipped)
    Bytes fp;           // 8
    Bytes epk;          // 33, SEC1 compressed
    Bytes wk;           // 48 = 32 wrapped key + 16 tag
};

// Serialises to one line (no trailing \n). Field order fixed: v, stanzas.
std::string header_json(const std::vector<Stanza>& stanzas);
// Strict parse. Unknown stanza types are kept (type preserved) so the opener
// can skip them; known types are length-checked.
std::vector<Stanza> parse_header(const std::string& line);

// The P-256 stanza types this build reads (all the same math, FORMAT.md).
inline bool known_stanza(const std::string& t) {
    return t == "piv-p256" || t == "recovery-p256" || t == "catalog-p256";
}

}  // namespace samson::vault::format
