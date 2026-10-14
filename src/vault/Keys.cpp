#include "vault/Keys.hpp"
#include "vault/Crypto.hpp"
#include "vault/Error.hpp"

#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>

namespace samson::vault {

namespace {
[[noreturn]] void fail(const char* what) { throw Error(Errc::Crypto, std::string("openssl: ") + what); }
struct PkeyFree { void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); } };
struct PctxFree { void operator()(EVP_PKEY_CTX* p) const { EVP_PKEY_CTX_free(p); } };
struct BioFree  { void operator()(BIO* b) const { BIO_free(b); } };
using Pkey = std::unique_ptr<EVP_PKEY, PkeyFree>;
using Pctx = std::unique_ptr<EVP_PKEY_CTX, PctxFree>;

constexpr char kGroup[] = "prime256v1";

// Build an EVP_PKEY holding only a public point (any SEC1 encoding).
Pkey pkey_from_sec1(const Bytes& sec1) {
    Pctx ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    if (!ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1) fail("fromdata_init");
    char group[sizeof kGroup];
    std::copy(std::begin(kGroup), std::end(kGroup), group);
    OSSL_PARAM ps[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                          const_cast<std::uint8_t*>(sec1.data()), sec1.size()),
        OSSL_PARAM_construct_end()};
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_fromdata(ctx.get(), &raw, EVP_PKEY_PUBLIC_KEY, ps) != 1 || !raw)
        throw Error(Errc::BadHeader, "not a valid P-256 public key");
    Pkey k(raw);
    // fromdata does not always check the point is on the curve; make it.
    Pctx chk(EVP_PKEY_CTX_new_from_pkey(nullptr, k.get(), nullptr));
    if (!chk || EVP_PKEY_public_check(chk.get()) != 1)
        throw Error(Errc::BadHeader, "P-256 public key fails validation");
    return k;
}

Bytes compressed_pub(EVP_PKEY* k) {
    // Read the encoded point in whatever form the key holds (OpenSSL 3.0
    // gives uncompressed, 65 bytes), then compress it: 0x02|0x03 by Y's
    // parity, then X. That is SEC1 2.3.3 -- an encoding, not a primitive.
    std::size_t l = 0;
    if (EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, nullptr, 0, &l) != 1)
        fail("get encoded public key size");
    Bytes pt(l);
    if (EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                        pt.data(), pt.size(), &l) != 1)
        fail("get encoded public key");
    pt.resize(l);
    if (pt.size() == 33 && (pt[0] == 2 || pt[0] == 3)) return pt;
    if (pt.size() != 65 || pt[0] != 4) fail("unexpected P-256 point encoding");
    Bytes out(33);
    out[0] = static_cast<std::uint8_t>(2 | (pt[64] & 1));
    std::copy(pt.begin() + 1, pt.begin() + 33, out.begin() + 1);
    return out;
}

Secret derive(EVP_PKEY* priv, const PublicKey& peer) {
    Pkey p = pkey_from_sec1(peer.sec1());
    Pctx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, priv, nullptr));
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) != 1) fail("derive_init");
    if (EVP_PKEY_derive_set_peer(ctx.get(), p.get()) != 1) fail("derive_set_peer");
    std::size_t l = 0;
    if (EVP_PKEY_derive(ctx.get(), nullptr, &l) != 1 || l != 32) fail("derive size");
    Secret s(32);
    if (EVP_PKEY_derive(ctx.get(), s.data(), &l) != 1 || l != 32) fail("derive");
    return s;
}
}  // namespace

const char* stanza_type(KeyKind k) {
    switch (k) {
    case KeyKind::Piv: return "piv-p256";
    case KeyKind::Recovery: return "recovery-p256";
    case KeyKind::Catalog: return "catalog-p256";
    }
    return "recovery-p256";
}

PublicKey PublicKey::from_sec1(const Bytes& sec1) {
    Pkey k = pkey_from_sec1(sec1);
    PublicKey p;
    p.m_sec1 = compressed_pub(k.get());
    return p;
}

Bytes PublicKey::uncompressed() const {
    Pkey k = pkey_from_sec1(m_sec1);
    if (EVP_PKEY_set_utf8_string_param(k.get(), OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT,
                                       "uncompressed") != 1)
        fail("set point format");
    std::size_t l = 0;
    Bytes out(65);
    if (EVP_PKEY_get_octet_string_param(k.get(), OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                        out.data(), out.size(), &l) != 1 || l != 65 || out[0] != 4)
        fail("get uncompressed point");
    return out;
}

Bytes PublicKey::fingerprint() const {
    Bytes h = crypto::sha256(m_sec1.data(), m_sec1.size());
    h.resize(8);
    return h;
}

struct SoftwareKey::Impl { Pkey key; };

SoftwareKey::~SoftwareKey() = default;

std::unique_ptr<SoftwareKey> SoftwareKey::generate() {
    EVP_PKEY* raw = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", kGroup);
    if (!raw) fail("keygen P-256");
    std::unique_ptr<SoftwareKey> k(new SoftwareKey());
    k->m = std::make_unique<Impl>();
    k->m->key.reset(raw);
    k->m_pub = PublicKey::from_sec1(compressed_pub(raw));
    return k;
}

std::unique_ptr<SoftwareKey> SoftwareKey::from_pem(const std::string& pem) {
    std::unique_ptr<BIO, BioFree> bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    if (!bio) fail("BIO_new_mem_buf");
    EVP_PKEY* raw = PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr);
    if (!raw) throw Error(Errc::NoKey, "not a PEM private key");
    Pkey key(raw);
    char name[64] = {};
    std::size_t nl = 0;
    if (EVP_PKEY_get_base_id(raw) != EVP_PKEY_EC ||
        EVP_PKEY_get_utf8_string_param(raw, OSSL_PKEY_PARAM_GROUP_NAME, name, sizeof name, &nl) != 1 ||
        std::string(name) != kGroup)
        throw Error(Errc::NoKey, "PEM key is not P-256");
    std::unique_ptr<SoftwareKey> k(new SoftwareKey());
    k->m = std::make_unique<Impl>();
    k->m->key = std::move(key);
    k->m_pub = PublicKey::from_sec1(compressed_pub(raw));
    return k;
}

namespace {
struct BnFree    { void operator()(BIGNUM* b) const { BN_clear_free(b); } };
struct GroupFree { void operator()(EC_GROUP* g) const { EC_GROUP_free(g); } };
struct PointFree { void operator()(EC_POINT* p) const { EC_POINT_free(p); } };
struct BldFree   { void operator()(OSSL_PARAM_BLD* b) const { OSSL_PARAM_BLD_free(b); } };
struct ParFree   { void operator()(OSSL_PARAM* p) const { OSSL_PARAM_free(p); } };
}  // namespace

std::unique_ptr<SoftwareKey> SoftwareKey::from_scalar(const Secret& d) {
    if (d.size() != 32) throw Error(Errc::Recovery, "private scalar must be 32 bytes");
    std::unique_ptr<EC_GROUP, GroupFree> g(EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1));
    std::unique_ptr<BIGNUM, BnFree> bn(BN_secure_new());
    if (!g || !bn || !BN_bin2bn(d.data(), 32, bn.get())) fail("scalar setup");
    // 0 < d < n, or it is not a key.
    if (BN_is_zero(bn.get()) || BN_cmp(bn.get(), EC_GROUP_get0_order(g.get())) >= 0)
        throw Error(Errc::Recovery, "recovery code is not a valid P-256 key");
    // OpenSSL 3.0 will not derive the public half on import: pub = d * G.
    std::unique_ptr<EC_POINT, PointFree> pub(EC_POINT_new(g.get()));
    if (!pub || EC_POINT_mul(g.get(), pub.get(), bn.get(), nullptr, nullptr, nullptr) != 1) fail("d*G");
    Bytes pt(65);
    if (EC_POINT_point2oct(g.get(), pub.get(), POINT_CONVERSION_UNCOMPRESSED, pt.data(), pt.size(), nullptr) != 65)
        fail("point2oct");
    std::unique_ptr<OSSL_PARAM_BLD, BldFree> b(OSSL_PARAM_BLD_new());
    if (!b || OSSL_PARAM_BLD_push_utf8_string(b.get(), OSSL_PKEY_PARAM_GROUP_NAME, kGroup, 0) != 1 ||
        OSSL_PARAM_BLD_push_BN(b.get(), OSSL_PKEY_PARAM_PRIV_KEY, bn.get()) != 1 ||
        OSSL_PARAM_BLD_push_octet_string(b.get(), OSSL_PKEY_PARAM_PUB_KEY, pt.data(), pt.size()) != 1)
        fail("param build");
    std::unique_ptr<OSSL_PARAM, ParFree> ps(OSSL_PARAM_BLD_to_param(b.get()));
    Pctx ctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    EVP_PKEY* raw = nullptr;
    if (!ps || !ctx || EVP_PKEY_fromdata_init(ctx.get()) != 1 ||
        EVP_PKEY_fromdata(ctx.get(), &raw, EVP_PKEY_KEYPAIR, ps.get()) != 1 || !raw)
        fail("fromdata keypair");
    std::unique_ptr<SoftwareKey> k(new SoftwareKey());
    k->m = std::make_unique<Impl>();
    k->m->key.reset(raw);
    k->m_pub = PublicKey::from_sec1(pt);
    return k;
}

Secret SoftwareKey::to_scalar() const {
    BIGNUM* raw = nullptr;
    if (EVP_PKEY_get_bn_param(m->key.get(), OSSL_PKEY_PARAM_PRIV_KEY, &raw) != 1 || !raw) fail("get priv");
    std::unique_ptr<BIGNUM, BnFree> bn(raw);
    Secret d(32);
    if (BN_bn2binpad(bn.get(), d.data(), 32) != 32) fail("bn2binpad");
    return d;
}

std::string SoftwareKey::to_pem() const {
    std::unique_ptr<BIO, BioFree> bio(BIO_new(BIO_s_mem()));
    if (!bio || PEM_write_bio_PrivateKey(bio.get(), m->key.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1)
        fail("PEM_write");
    char* p = nullptr;
    const long n = BIO_get_mem_data(bio.get(), &p);
    return std::string(p, static_cast<std::size_t>(n));
}

Secret SoftwareKey::ecdh(const PublicKey& peer) const { return derive(m->key.get(), peer); }

}  // namespace samson::vault
