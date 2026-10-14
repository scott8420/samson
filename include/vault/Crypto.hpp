#pragma once
// Thin wrappers over OpenSSL 3 EVP. Samson composes primitives; it never
// implements one (RULES: crypto rules). Every function throws vault::Error
// (Errc::Crypto) on an OpenSSL failure.

#include "vault/Bytes.hpp"

#include <string_view>

namespace samson::vault::crypto {

void   random(std::uint8_t* out, std::size_t n);
Bytes  random_bytes(std::size_t n);

// HKDF-SHA256 (RFC 5869), extract-and-expand.
Secret hkdf_sha256(const std::uint8_t* ikm, std::size_t ikm_len,
                   const Bytes& salt, std::string_view info, std::size_t out_len);

// HMAC-SHA256.
Bytes  hmac_sha256(const Secret& key, const std::uint8_t* msg, std::size_t len);

Bytes  sha256(const std::uint8_t* p, std::size_t n);

// Streaming SHA-256 (s012: the catalog's plaintext hash, taken while sealing).
class Sha256 {
public:
    Sha256();
    ~Sha256();
    Sha256(const Sha256&) = delete;
    Sha256& operator=(const Sha256&) = delete;
    void  update(const std::uint8_t* p, std::size_t n);
    Bytes final();                  // 32 bytes; the object is spent after
private:
    void* m_ctx;                    // EVP_MD_CTX
};

// Constant-time equality (CRYPTO_memcmp); false on length mismatch.
bool   ct_equal(const Bytes& a, const Bytes& b);

// AES-256-GCM, 12-byte nonce, 16-byte tag appended, no AAD.
constexpr std::size_t kGcmNonce = 12;
constexpr std::size_t kGcmTag   = 16;
Bytes  gcm_seal(const Secret& key, const std::uint8_t nonce[kGcmNonce],
                const std::uint8_t* pt, std::size_t len);
// Returns false on tag failure (out is left empty), throws only on API failure.
bool   gcm_open(const Secret& key, const std::uint8_t nonce[kGcmNonce],
                const std::uint8_t* ct, std::size_t len, Secret& out);
// Same, writing into a caller buffer of len - kGcmTag bytes (hot path: chunks).
bool   gcm_open_into(const Secret& key, const std::uint8_t nonce[kGcmNonce],
                     const std::uint8_t* ct, std::size_t len, std::uint8_t* out);

}  // namespace samson::vault::crypto
