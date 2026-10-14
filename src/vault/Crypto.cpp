#include "vault/Crypto.hpp"
#include "vault/Error.hpp"

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <memory>

namespace samson::vault::crypto {

namespace {
[[noreturn]] void fail(const char* what) { throw Error(Errc::Crypto, std::string("openssl: ") + what); }

struct CtxFree   { void operator()(EVP_CIPHER_CTX* c) const { EVP_CIPHER_CTX_free(c); } };
struct KdfFree   { void operator()(EVP_KDF* k) const { EVP_KDF_free(k); } };
struct KctxFree  { void operator()(EVP_KDF_CTX* k) const { EVP_KDF_CTX_free(k); } };
struct MacFree   { void operator()(EVP_MAC* m) const { EVP_MAC_free(m); } };
struct MctxFree  { void operator()(EVP_MAC_CTX* m) const { EVP_MAC_CTX_free(m); } };
}  // namespace

void random(std::uint8_t* out, std::size_t n) {
    if (n && RAND_bytes(out, static_cast<int>(n)) != 1) fail("RAND_bytes");
}
Bytes random_bytes(std::size_t n) { Bytes b(n); random(b.data(), n); return b; }

Secret hkdf_sha256(const std::uint8_t* ikm, std::size_t ikm_len,
                   const Bytes& salt, std::string_view info, std::size_t out_len) {
    std::unique_ptr<EVP_KDF, KdfFree> kdf(EVP_KDF_fetch(nullptr, "HKDF", nullptr));
    if (!kdf) fail("EVP_KDF_fetch HKDF");
    std::unique_ptr<EVP_KDF_CTX, KctxFree> ctx(EVP_KDF_CTX_new(kdf.get()));
    if (!ctx) fail("EVP_KDF_CTX_new");
    char digest[] = "SHA256";
    OSSL_PARAM ps[5];
    int n = 0;
    ps[n++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0);
    ps[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
                  const_cast<std::uint8_t*>(ikm), ikm_len);
    // An empty salt is legal HKDF (RFC 5869 uses HashLen zeros); OpenSSL wants it omitted.
    if (!salt.empty())
        ps[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
                      const_cast<std::uint8_t*>(salt.data()), salt.size());
    ps[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
                  const_cast<char*>(info.data()), info.size());
    ps[n] = OSSL_PARAM_construct_end();
    Secret out(out_len);
    if (EVP_KDF_derive(ctx.get(), out.data(), out_len, ps) != 1) fail("HKDF derive");
    return out;
}

Bytes hmac_sha256(const Secret& key, const std::uint8_t* msg, std::size_t len) {
    std::unique_ptr<EVP_MAC, MacFree> mac(EVP_MAC_fetch(nullptr, "HMAC", nullptr));
    if (!mac) fail("EVP_MAC_fetch HMAC");
    std::unique_ptr<EVP_MAC_CTX, MctxFree> ctx(EVP_MAC_CTX_new(mac.get()));
    if (!ctx) fail("EVP_MAC_CTX_new");
    char digest[] = "SHA256";
    OSSL_PARAM ps[] = {OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0),
                       OSSL_PARAM_construct_end()};
    if (EVP_MAC_init(ctx.get(), key.data(), key.size(), ps) != 1) fail("EVP_MAC_init");
    if (EVP_MAC_update(ctx.get(), msg, len) != 1) fail("EVP_MAC_update");
    Bytes out(32);
    std::size_t outl = 0;
    if (EVP_MAC_final(ctx.get(), out.data(), &outl, out.size()) != 1 || outl != 32) fail("EVP_MAC_final");
    return out;
}

Bytes sha256(const std::uint8_t* p, std::size_t n) {
    Bytes out(32);
    unsigned int l = 0;
    if (EVP_Digest(p, n, out.data(), &l, EVP_sha256(), nullptr) != 1 || l != 32) fail("EVP_Digest");
    return out;
}

Sha256::Sha256() : m_ctx(EVP_MD_CTX_new()) {
    if (!m_ctx || EVP_DigestInit_ex(static_cast<EVP_MD_CTX*>(m_ctx), EVP_sha256(), nullptr) != 1) {
        EVP_MD_CTX_free(static_cast<EVP_MD_CTX*>(m_ctx));
        fail("EVP_DigestInit_ex");
    }
}
Sha256::~Sha256() { EVP_MD_CTX_free(static_cast<EVP_MD_CTX*>(m_ctx)); }
void Sha256::update(const std::uint8_t* p, std::size_t n) {
    if (n && EVP_DigestUpdate(static_cast<EVP_MD_CTX*>(m_ctx), p, n) != 1) fail("EVP_DigestUpdate");
}
Bytes Sha256::final() {
    Bytes out(32);
    unsigned int l = 0;
    if (EVP_DigestFinal_ex(static_cast<EVP_MD_CTX*>(m_ctx), out.data(), &l) != 1 || l != 32) fail("EVP_DigestFinal_ex");
    return out;
}

bool ct_equal(const Bytes& a, const Bytes& b) {
    return a.size() == b.size() && CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

namespace {
// One GCM op. enc: out gets len + tag. dec: in has tag on the end; returns tag ok.
bool gcm(bool enc, const Secret& key, const std::uint8_t nonce[kGcmNonce],
         const std::uint8_t* in, std::size_t len, std::uint8_t* out) {
    if (key.size() != 32) fail("gcm key length");
    std::unique_ptr<EVP_CIPHER_CTX, CtxFree> c(EVP_CIPHER_CTX_new());
    if (!c) fail("EVP_CIPHER_CTX_new");
    const std::size_t body = enc ? len : len - kGcmTag;
    if (EVP_CipherInit_ex(c.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr, enc ? 1 : 0) != 1)
        fail("CipherInit");
    if (EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_SET_IVLEN, kGcmNonce, nullptr) != 1) fail("SET_IVLEN");
    if (EVP_CipherInit_ex(c.get(), nullptr, nullptr, key.data(), nonce, -1) != 1) fail("CipherInit key");
    int l = 0;
    // EVP takes int lengths; chunks are 64 KiB, headers tiny -- never near INT_MAX.
    if (body && EVP_CipherUpdate(c.get(), out, &l, in, static_cast<int>(body)) != 1) fail("CipherUpdate");
    if (!enc &&
        EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_SET_TAG, kGcmTag,
                            const_cast<std::uint8_t*>(in + body)) != 1)
        fail("SET_TAG");
    int f = 0;
    const int ok = EVP_CipherFinal_ex(c.get(), out + body, &f);
    if (enc) {
        if (ok != 1) fail("CipherFinal");
        if (EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_GET_TAG, kGcmTag, out + body) != 1) fail("GET_TAG");
        return true;
    }
    return ok == 1;
}
}  // namespace

Bytes gcm_seal(const Secret& key, const std::uint8_t nonce[kGcmNonce],
               const std::uint8_t* pt, std::size_t len) {
    Bytes out(len + kGcmTag);
    gcm(true, key, nonce, pt, len, out.data());
    return out;
}

bool gcm_open_into(const Secret& key, const std::uint8_t nonce[kGcmNonce],
                   const std::uint8_t* ct, std::size_t len, std::uint8_t* out) {
    if (len < kGcmTag) return false;
    return gcm(false, key, nonce, ct, len, out);
}

bool gcm_open(const Secret& key, const std::uint8_t nonce[kGcmNonce],
              const std::uint8_t* ct, std::size_t len, Secret& out) {
    if (len < kGcmTag) { out.wipe(); return false; }
    Secret tmp(len - kGcmTag);
    if (!gcm_open_into(key, nonce, ct, len, tmp.data())) { out.wipe(); return false; }
    out = std::move(tmp);
    return true;
}

}  // namespace samson::vault::crypto
