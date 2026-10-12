#pragma once
// One exception type for the vault, with a code callers can branch on.
// Messages never carry key material, PINs or plaintext (RULES: crypto rules).

#include <stdexcept>
#include <string>

namespace samson::vault {

enum class Errc {
    Io,             // read / write / rename failed
    NotSamson,      // wrong magic
    BadVersion,     // a format version this build does not read
    BadHeader,      // header JSON malformed, too long, or missing fields
    HeaderMac,      // header MAC mismatch (tampered, or wrong key)
    NoKey,          // no identity matches any stanza, or every unwrap failed
    Corrupt,        // a payload chunk failed authentication
    Truncated,      // payload ended before the final chunk
    TrailingData,   // bytes after the final chunk
    Policy,         // seal refused: recipient set does not meet policy
    Crypto,         // an OpenSSL call failed
    Token,          // PKCS#11: module, token or key not found / unusable
    Pin,            // PIN wrong, locked, or not given
    Recovery,       // recovery code malformed or its checksum fails
    Keyring,        // keyring file unreadable / malformed
    Cancelled,      // stopped by the user (a progress callback asked to stop)
};

class Error : public std::runtime_error {
public:
    Error(Errc c, const std::string& what) : std::runtime_error(what), m_code(c) {}
    Errc code() const { return m_code; }
private:
    Errc m_code;
};

const char* errc_name(Errc c);

}  // namespace samson::vault
