#include "vault/Piv.hpp"
#include "vault/Error.hpp"

#include <ykpiv_min.h>   // vendored slice of ykpiv.h (third_party/), BSD-2-Clause

#include <dlfcn.h>

#include "vault/Crypto.hpp"

#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/core_names.h>
#include <openssl/bn.h>

#include <openssl/crypto.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>

namespace samson::vault::piv {

const char* tri_name(Tri t) {
    switch (t) {
        case Tri::Yes: return "yes";
        case Tri::No:  return "no";
        default:       return "unknown";
    }
}

std::string default_library() {
    if (const char* e = std::getenv("SAMSON_YKPIV"); e && *e) return e;
    for (const char* p : {"/usr/lib64/libykpiv.so.2", "/usr/lib/aarch64-linux-gnu/libykpiv.so.2",
                          "/usr/lib/x86_64-linux-gnu/libykpiv.so.2", "/usr/local/lib/libykpiv.so.2",
                          "/usr/local/lib64/libykpiv.so.2"}) {
        std::error_code ec;
        if (std::filesystem::exists(p, ec)) return p;
    }
    return "libykpiv.so.2";
}

Metadata parse_metadata(const std::uint8_t* p, std::size_t n) {
    Metadata md;
    std::size_t i = 0;
    auto bad = [] { throw Error(Errc::Token, "piv: malformed metadata from the YubiKey"); };
    while (i < n) {
        if (n - i < 2) bad();
        const std::uint8_t tag = p[i++];
        std::size_t len = p[i++];
        if (len == 0x81) { if (i >= n) bad(); len = p[i++]; }
        else if (len == 0x82) { if (n - i < 2) bad(); len = (std::size_t(p[i]) << 8) | p[i + 1]; i += 2; }
        else if (len > 0x7f) bad();
        if (n - i < len) bad();
        const std::uint8_t* v = p + i;
        switch (tag) {
            case 0x01: if (len >= 1) md.algorithm = v[0]; break;
            case 0x02: if (len >= 2) { md.pin_policy = v[0]; md.touch_policy = v[1]; } break;
            case 0x03: if (len >= 1) md.origin = v[0]; break;
            case 0x04:
                // EC: the point, sometimes inside its own 0x86 TLV (as GENERATE returns it).
                if (len >= 2 && v[0] == 0x86 && std::size_t(v[1]) + 2 <= len) md.pubkey.assign(v + 2, v + 2 + v[1]);
                else md.pubkey.assign(v, v + len);
                break;
            case 0x05: if (len >= 1) md.is_default = v[0] ? Tri::Yes : Tri::No; break;
            case 0x06: if (len >= 2) { md.retries.total = v[0]; md.retries.left = v[1]; } break;
            default: break;
        }
        i += len;
    }
    return md;
}

struct Library::Impl {
    void* dl = nullptr;
    ykpiv_init_fn                 init = nullptr;
    ykpiv_done_fn                 done = nullptr;
    ykpiv_list_readers_fn         list_readers = nullptr;
    ykpiv_connect_fn              connect = nullptr;
    ykpiv_disconnect_fn           disconnect = nullptr;
    ykpiv_get_serial_fn           get_serial = nullptr;
    ykpiv_get_version_fn          get_version = nullptr;
    ykpiv_get_metadata_fn         get_metadata = nullptr;
    ykpiv_util_get_config_fn      get_config = nullptr;
    ykpiv_strerror_fn             strerror_ = nullptr;
    // The setup steps (Session). Looked up at load but only required when a
    // Session opens, so an old libykpiv can still report status.
    ykpiv_verify_select_fn           verify_select = nullptr;
    ykpiv_change_pin_fn              change_pin = nullptr;
    ykpiv_change_puk_fn              change_puk = nullptr;
    ykpiv_authenticate_fn            authenticate = nullptr;
    ykpiv_authenticate2_fn           authenticate2 = nullptr;   // 2.3+
    bool                             mgm_v23 = false;           // the 2.3+ struct shapes (ykpiv_min.h)
    ykpiv_util_get_protected_mgm_fn  get_protected_mgm = nullptr;
    ykpiv_util_set_protected_mgm_fn  set_protected_mgm = nullptr;
    ykpiv_util_generate_key_fn       generate_key = nullptr;
    ykpiv_util_write_cert_fn         write_cert = nullptr;
    ykpiv_util_free_fn               util_free = nullptr;
    ykpiv_sign_data_fn               sign_data = nullptr;
    ykpiv_decipher_data_fn           decipher_data = nullptr;

    std::string err(int rc) const {
        const char* s = strerror_ ? strerror_(rc) : nullptr;
        char buf[24];
        std::snprintf(buf, sizeof buf, "error %d", rc);
        return s && *s ? s : buf;
    }
    [[noreturn]] void fail(const std::string& what, int rc) const {
        std::string msg = "piv: " + what + ": " + err(rc);
        if (rc == YKPIV_PCSC_ERROR)
            msg += " -- is pcscd running? (sudo systemctl enable --now pcscd.socket)";
        throw Error(rc == YKPIV_WRONG_PIN || rc == YKPIV_PIN_LOCKED ? Errc::Pin : Errc::Token, msg);
    }

    // One connection to one reader; disconnected and freed on scope exit.
    struct Conn {
        const Impl* lib;
        ykpiv_state* st = nullptr;
        Conn(const Impl* l, const std::string& reader) : lib(l) {
            if (int rc = lib->init(&st, 0); rc != YKPIV_OK) lib->fail("init", rc);
            if (int rc = lib->connect(st, reader.c_str()); rc != YKPIV_OK) {
                lib->done(st);
                st = nullptr;
                lib->fail("connecting to " + reader, rc);
            }
        }
        ~Conn() { if (st) { lib->disconnect(st); lib->done(st); } }
        Conn(const Conn&) = delete;
        Conn& operator=(const Conn&) = delete;
        // GET METADATA, or nullopt where the firmware has none (before 5.3).
        std::optional<Metadata> metadata(std::uint8_t slot) const {
            std::uint8_t buf[1024];
            std::size_t n = sizeof buf;
            if (lib->get_metadata(st, slot, buf, &n) != YKPIV_OK) return std::nullopt;
            return parse_metadata(buf, n);
        }
    };
};

std::shared_ptr<Library> Library::load(const std::string& path) {
    std::shared_ptr<Library> lib(new Library());
    lib->m = std::make_unique<Impl>();
    lib->m_path = path;
    Impl& L = *lib->m;
    L.dl = ::dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!L.dl) throw Error(Errc::Token, "cannot load " + path + " (Fedora: sudo dnf install yubico-piv-tool)");
    auto sym = [&](const char* name) {
        void* s = ::dlsym(L.dl, name);
        if (!s) throw Error(Errc::Token, std::string("libykpiv has no ") + name + " -- too old? (" + path + ")");
        return s;
    };
    L.init         = reinterpret_cast<ykpiv_init_fn>(sym("ykpiv_init"));
    L.done         = reinterpret_cast<ykpiv_done_fn>(sym("ykpiv_done"));
    L.list_readers = reinterpret_cast<ykpiv_list_readers_fn>(sym("ykpiv_list_readers"));
    L.connect      = reinterpret_cast<ykpiv_connect_fn>(sym("ykpiv_connect"));
    L.disconnect   = reinterpret_cast<ykpiv_disconnect_fn>(sym("ykpiv_disconnect"));
    L.get_serial   = reinterpret_cast<ykpiv_get_serial_fn>(sym("ykpiv_get_serial"));
    L.get_version  = reinterpret_cast<ykpiv_get_version_fn>(sym("ykpiv_get_version"));
    L.get_metadata = reinterpret_cast<ykpiv_get_metadata_fn>(sym("ykpiv_get_metadata"));
    L.get_config   = reinterpret_cast<ykpiv_util_get_config_fn>(sym("ykpiv_util_get_config"));
    L.strerror_    = reinterpret_cast<ykpiv_strerror_fn>(::dlsym(L.dl, "ykpiv_strerror"));
    auto opt = [&](const char* name) { return ::dlsym(L.dl, name); };
    if (auto cv = reinterpret_cast<ykpiv_check_version_fn>(opt("ykpiv_check_version")))
        L.mgm_v23 = cv("2.3.0") != nullptr;
    L.authenticate2 = reinterpret_cast<ykpiv_authenticate2_fn>(opt("ykpiv_authenticate2"));
    L.verify_select     = reinterpret_cast<ykpiv_verify_select_fn>(opt("ykpiv_verify_select"));
    L.change_pin        = reinterpret_cast<ykpiv_change_pin_fn>(opt("ykpiv_change_pin"));
    L.change_puk        = reinterpret_cast<ykpiv_change_puk_fn>(opt("ykpiv_change_puk"));
    L.authenticate      = reinterpret_cast<ykpiv_authenticate_fn>(opt("ykpiv_authenticate"));
    L.get_protected_mgm = reinterpret_cast<ykpiv_util_get_protected_mgm_fn>(opt("ykpiv_util_get_protected_mgm"));
    L.set_protected_mgm = reinterpret_cast<ykpiv_util_set_protected_mgm_fn>(opt("ykpiv_util_set_protected_mgm"));
    L.generate_key      = reinterpret_cast<ykpiv_util_generate_key_fn>(opt("ykpiv_util_generate_key"));
    L.write_cert        = reinterpret_cast<ykpiv_util_write_cert_fn>(opt("ykpiv_util_write_cert"));
    L.util_free         = reinterpret_cast<ykpiv_util_free_fn>(opt("ykpiv_util_free"));
    L.sign_data         = reinterpret_cast<ykpiv_sign_data_fn>(opt("ykpiv_sign_data"));
    L.decipher_data     = reinterpret_cast<ykpiv_decipher_data_fn>(opt("ykpiv_decipher_data"));
    return lib;
}

Library::~Library() {
    if (m && m->dl) ::dlclose(m->dl);
}

std::vector<Status> Library::scan() const {
    const Impl& L = *m;
    std::vector<std::string> readers;
    {
        ykpiv_state* st = nullptr;
        if (int rc = L.init(&st, 0); rc != YKPIV_OK) L.fail("init", rc);
        char buf[4096];
        std::size_t n = sizeof buf;
        const int rc = L.list_readers(st, buf, &n);
        L.done(st);
        if (rc != YKPIV_OK) L.fail("listing smart-card readers", rc);
        // A NUL-separated list, ending with an empty name.
        for (std::size_t i = 0; i < n && buf[i];) {
            const std::string r(buf + i);
            readers.push_back(r);
            i += r.size() + 1;
        }
    }
    std::vector<Status> out;
    for (const auto& r : readers) {
        if (r.find("Yubico") == std::string::npos && r.find("YubiKey") == std::string::npos) continue;
        Impl::Conn c(&L, r);
        Status s;
        s.reader = r;
        if (L.get_serial(c.st, &s.serial) != YKPIV_OK) s.serial = 0;
        char ver[32] = {};
        if (L.get_version(c.st, ver, sizeof ver) == YKPIV_OK) s.firmware = ver;
        if (auto md = c.metadata(YKPIV_KEY_PIN)) { s.pin_default = md->is_default; s.pin_tries = md->retries; }
        if (auto md = c.metadata(YKPIV_KEY_PUK)) { s.puk_default = md->is_default; s.puk_tries = md->retries; }
        if (auto md = c.metadata(YKPIV_KEY_CARDMGM)) { s.mgm_default = md->is_default; s.mgm_algorithm = md->algorithm; }
        // Slot 9d: GET METADATA answers "no key here" with an error; on 5.3+
        // firmware that IS the answer (the PIN metadata above proved support).
        if (auto md = c.metadata(YKPIV_KEY_KEYMGM)) {
            s.slot9d_used = Tri::Yes;
            if (md->algorithm == YKPIV_ALGO_ECCP256 && !md->pubkey.empty()) {
                try { s.slot9d_key = PublicKey::from_sec1(Bytes(md->pubkey.begin(), md->pubkey.end())); }
                catch (const Error&) {}
            }
        } else if (s.pin_default != Tri::Unknown) {
            s.slot9d_used = Tri::No;
        }
        // Without the PIN, libykpiv may not be able to read this (s008, Scott's
        // keys printed nothing): then it stays "unknown" -- the Session finds
        // out for sure once the PIN is in.
        alignas(8) std::uint8_t cfg[YKPIV_CONFIG_BUF] = {};
        if (L.get_config(c.st, cfg) == YKPIV_OK) {
            int type = 0;
            std::memcpy(&type, cfg + YKPIV_CONFIG_MGM_TYPE_OFFSET, sizeof type);
            // Only a "yes" is trusted: without the PIN, libykpiv 2.7 reported
            // "manual" for Scott's 5Ci whose key IS behind the PIN (s008).
            if (type == YKPIV_CONFIG_MGM_PROTECTED) s.mgm_protected = Tri::Yes;
        }
        OPENSSL_cleanse(cfg, sizeof cfg);
        out.push_back(std::move(s));
    }
    return out;
}

// ── setup steps ──────────────────────────────────────────────────────────────
namespace {

const std::uint8_t kFactoryMgm[24] = {1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8};

struct X509Free { void operator()(X509* x) const { X509_free(x); } };
struct PkeyFree { void operator()(EVP_PKEY* k) const { EVP_PKEY_free(k); } };
using X509Ptr = std::unique_ptr<X509, X509Free>;
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyFree>;

[[noreturn]] void ossl(const char* what) { throw Error(Errc::Crypto, std::string("certificate: ") + what); }

PkeyPtr pkey_from_point(const Bytes& uncompressed) {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    if (!ctx || EVP_PKEY_fromdata_init(ctx) != 1) { EVP_PKEY_CTX_free(ctx); ossl("fromdata_init"); }
    char group[] = "prime256v1";
    OSSL_PARAM ps[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, const_cast<std::uint8_t*>(uncompressed.data()),
                                          uncompressed.size()),
        OSSL_PARAM_construct_end()};
    EVP_PKEY* raw = nullptr;
    const int ok = EVP_PKEY_fromdata(ctx, &raw, EVP_PKEY_PUBLIC_KEY, ps);
    EVP_PKEY_CTX_free(ctx);
    if (ok != 1 || !raw) ossl("public key");
    return PkeyPtr(raw);
}

}  // namespace

Bytes self_signed_cert(const PublicKey& pub, const std::string& subject,
                       const std::function<Bytes(const Bytes&)>& sign) {
    X509Ptr x(X509_new());
    if (!x) ossl("X509_new");
    PkeyPtr key = pkey_from_point(pub.uncompressed());
    X509_set_version(x.get(), 2);
    {
        Bytes sn = crypto::random_bytes(16);
        sn[0] &= 0x7f;                                       // positive
        BIGNUM* bn = BN_bin2bn(sn.data(), static_cast<int>(sn.size()), nullptr);
        if (!bn || !BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(x.get()))) { BN_free(bn); ossl("serial"); }
        BN_free(bn);
    }
    if (!X509_gmtime_adj(X509_getm_notBefore(x.get()), 0) ||
        !X509_time_adj_ex(X509_getm_notAfter(x.get()), 36500, 0, nullptr))
        ossl("validity");
    X509_NAME* name = X509_get_subject_name(x.get());
    if (!X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8,
                                    reinterpret_cast<const unsigned char*>(subject.c_str()), -1, -1, 0) ||
        !X509_set_issuer_name(x.get(), name) || !X509_set_pubkey(x.get(), key.get()))
        ossl("subject");
    // Let OpenSSL lay out the algorithm fields with a throwaway key, then
    // replace the signature with the YubiKey's over the same TBS bytes.
    {
        PkeyPtr tmp(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"));
        if (!tmp || X509_sign(x.get(), tmp.get(), EVP_sha256()) <= 0) ossl("layout");
    }
    unsigned char* tbs = nullptr;
    const int tl = i2d_re_X509_tbs(x.get(), &tbs);
    if (tl <= 0) ossl("tbs");
    const Bytes digest = crypto::sha256(tbs, static_cast<std::size_t>(tl));
    OPENSSL_free(tbs);
    const Bytes sig = sign(digest);
    const ASN1_BIT_STRING* psig = nullptr;
    const X509_ALGOR* palg = nullptr;
    X509_get0_signature(&psig, &palg, x.get());
    auto* bits = const_cast<ASN1_BIT_STRING*>(psig);
    if (!ASN1_BIT_STRING_set(bits, const_cast<std::uint8_t*>(sig.data()), static_cast<int>(sig.size()))) ossl("signature");
    bits->flags &= ~(ASN1_STRING_FLAG_BITS_LEFT | 0x07);
    bits->flags |= ASN1_STRING_FLAG_BITS_LEFT;               // 0 unused bits
    unsigned char* der = nullptr;
    const int dl = i2d_X509(x.get(), &der);
    if (dl <= 0) ossl("encode");
    Bytes out(der, der + dl);
    OPENSSL_free(der);
    // Read it back from the bytes and check the signature: what goes on the
    // key must be a certificate any tool accepts.
    const unsigned char* q = out.data();
    X509Ptr back(d2i_X509(nullptr, &q, static_cast<long>(out.size())));
    if (!back || X509_verify(back.get(), key.get()) != 1)
        throw Error(Errc::Token, "the certificate signature from the YubiKey does not verify");
    return out;
}

std::unique_ptr<Session> Session::open(const std::shared_ptr<const Library>& lib, std::uint32_t serial) {
    const Library::Impl& L = *lib->m;
    if (!L.verify_select || !L.change_pin || !L.change_puk || !L.authenticate || !L.get_protected_mgm ||
        !L.set_protected_mgm || !L.generate_key || !L.write_cert || !L.util_free || !L.sign_data ||
        !L.decipher_data)
        throw Error(Errc::Token, "libykpiv is too old for key setup (" + lib->path() + ")");
    std::unique_ptr<Session> s(new Session());
    s->m_lib = lib;
    s->m_serial = serial;
    for (const auto& st : lib->scan()) {
        if (st.serial != serial) continue;
        ykpiv_state* raw = nullptr;
        if (int rc = L.init(&raw, 0); rc != YKPIV_OK) L.fail("init", rc);
        if (int rc = L.connect(raw, st.reader.c_str()); rc != YKPIV_OK) { L.done(raw); L.fail("connecting", rc); }
        s->m_st = raw;
        return s;
    }
    throw Error(Errc::Token, "YubiKey " + std::to_string(serial) + " is not plugged in");
}

Session::~Session() {
    if (m_st) {
        auto* st = static_cast<ykpiv_state*>(m_st);
        m_lib->m->disconnect(st);
        m_lib->m->done(st);
    }
}

namespace {
std::string tries_text(int n) { return n == 1 ? "1 try left" : std::to_string(n) + " tries left"; }
void check_new(const Secret& s, const char* what) {
    if (s.size() < 6 || s.size() > 8)
        throw Error(Errc::Pin, std::string("a ") + what + " must be 6 to 8 characters");
}
}  // namespace

void Session::verify_pin(const Secret& pin) {
    const auto& L = *m_lib->m;
    int tries = -1;
    const int rc = L.verify_select(static_cast<ykpiv_state*>(m_st), reinterpret_cast<const char*>(pin.data()),
                                   pin.size(), &tries, false);
    if (rc == YKPIV_WRONG_PIN) throw Error(Errc::Pin, "wrong PIN -- " + tries_text(tries));
    if (rc == YKPIV_PIN_LOCKED) throw Error(Errc::Pin, "the PIN is locked (too many wrong tries) -- the PUK unlocks it");
    if (rc != YKPIV_OK) L.fail("checking the PIN", rc);
    m_pin_ok = true;
}

int Session::pin_tries_left() {
    std::uint8_t buf[256];
    std::size_t n = sizeof buf;
    if (m_lib->m->get_metadata(static_cast<ykpiv_state*>(m_st), YKPIV_KEY_PIN, buf, &n) != YKPIV_OK) return -1;
    return parse_metadata(buf, n).retries.left;
}

void Session::change_pin(const Secret& cur, const Secret& next) {
    check_new(next, "PIN");
    const auto& L = *m_lib->m;
    int tries = -1;
    const int rc = L.change_pin(static_cast<ykpiv_state*>(m_st), reinterpret_cast<const char*>(cur.data()), cur.size(),
                                reinterpret_cast<const char*>(next.data()), next.size(), &tries);
    if (rc == YKPIV_WRONG_PIN) throw Error(Errc::Pin, "wrong current PIN -- " + tries_text(tries));
    if (rc == YKPIV_PIN_LOCKED) throw Error(Errc::Pin, "the PIN is locked -- the PUK unlocks it");
    if (rc != YKPIV_OK) L.fail("changing the PIN", rc);
    m_pin_ok = false;                       // verify again with the new one
}

void Session::change_puk(const Secret& cur, const Secret& next) {
    check_new(next, "PUK");
    const auto& L = *m_lib->m;
    int tries = -1;
    const int rc = L.change_puk(static_cast<ykpiv_state*>(m_st), reinterpret_cast<const char*>(cur.data()), cur.size(),
                                reinterpret_cast<const char*>(next.data()), next.size(), &tries);
    if (rc == YKPIV_WRONG_PIN) throw Error(Errc::Pin, "wrong current PUK -- " + tries_text(tries));
    if (rc == YKPIV_PIN_LOCKED) throw Error(Errc::Pin, "the PUK is blocked (too many wrong tries)");
    if (rc != YKPIV_OK) L.fail("changing the PUK", rc);
}

namespace {
// The management key through either struct shape (ykpiv_min.h).
std::optional<Secret> read_protected_mgm(const Library::Impl& L, ykpiv_state* st) {
    alignas(8) std::uint8_t buf[YKPIV_MGM_BUF] = {};
    std::optional<Secret> out;
    if (L.get_protected_mgm(st, buf) == YKPIV_OK) {
        if (L.mgm_v23) {
            std::size_t len = 0;
            std::memcpy(&len, buf, sizeof len);
            if (len >= 16 && len <= 32) out.emplace(buf + sizeof(std::size_t), len);
        } else {
            out.emplace(buf, 24);
        }
    }
    OPENSSL_cleanse(buf, sizeof buf);
    return out;
}
int write_protected_mgm(const Library::Impl& L, ykpiv_state* st, const Secret& key) {
    alignas(8) std::uint8_t buf[YKPIV_MGM_BUF] = {};
    if (L.mgm_v23) {
        const std::size_t len = key.size();
        std::memcpy(buf, &len, sizeof len);
        std::memcpy(buf + sizeof len, key.data(), key.size());
    } else {
        std::memcpy(buf, key.data(), std::min<std::size_t>(key.size(), 24));
    }
    const int rc = L.set_protected_mgm(st, buf);
    OPENSSL_cleanse(buf, sizeof buf);
    return rc;
}
bool auth_with(const Library::Impl& L, ykpiv_state* st, const std::uint8_t* key, std::size_t len) {
    if (L.authenticate2) return L.authenticate2(st, key, len) == YKPIV_OK;
    return len == 24 && L.authenticate(st, key) == YKPIV_OK;
}
}  // namespace

Session::Mgm Session::authenticate(const Secret* manual) {
    const auto& L = *m_lib->m;
    auto* st = static_cast<ykpiv_state*>(m_st);
    m_auth_ok = true;
    if (m_pin_ok)
        if (auto k = read_protected_mgm(L, st); k && auth_with(L, st, k->data(), k->size())) return Mgm::Protected;
    if (auth_with(L, st, kFactoryMgm, sizeof kFactoryMgm)) return Mgm::Factory;
    if (manual && auth_with(L, st, manual->data(), manual->size())) return Mgm::Manual;
    m_auth_ok = false;
    return Mgm::None;
}

void Session::protect_new_management_key() {
    if (!m_pin_ok || !m_auth_ok) throw Error(Errc::Token, "piv: PIN and management key first");
    const auto& L = *m_lib->m;
    auto* st = static_cast<ykpiv_state*>(m_st);
    // 24 bytes: a 3DES key on firmware before 5.7, AES-192 from 5.7 on --
    // the same length either way.
    Bytes r = crypto::random_bytes(24);
    const Secret mgm(r.data(), r.size());
    OPENSSL_cleanse(r.data(), r.size());
    const int rc = write_protected_mgm(L, st, mgm);
    bool same = false;
    if (rc == YKPIV_OK) {
        auto back = read_protected_mgm(L, st);
        same = back && back->size() == mgm.size() && std::memcmp(back->data(), mgm.data(), mgm.size()) == 0 &&
               auth_with(L, st, back->data(), back->size());
    }
    if (rc != YKPIV_OK) L.fail("setting the new management key", rc);
    if (!same) throw Error(Errc::Token, "piv: the new management key did not read back from the YubiKey");
}

PublicKey Session::generate(std::uint8_t slot, const std::string& cert_subject,
                            const std::function<void()>& before_touch) {
    if (!m_pin_ok || !m_auth_ok) throw Error(Errc::Token, "piv: PIN and management key first");
    const auto& L = *m_lib->m;
    auto* st = static_cast<ykpiv_state*>(m_st);
    if (slot == kSlotSamson) {
        // Refuse to overwrite: GET METADATA succeeds only if a key is there.
        std::uint8_t buf[512];
        std::size_t n = sizeof buf;
        if (L.get_metadata(st, slot, buf, &n) == YKPIV_OK)
            throw Error(Errc::Token, "slot 9d on YubiKey " + std::to_string(m_serial) +
                                         " already holds a key -- Samson never overwrites it");
    }
    std::uint8_t *mod = nullptr, *exp = nullptr, *point = nullptr;
    std::size_t ml = 0, el = 0, pl = 0;
    const int rc = L.generate_key(st, slot, YKPIV_ALGO_ECCP256, YKPIV_PINPOLICY_ONCE, YKPIV_TOUCHPOLICY_CACHED,
                                  &mod, &ml, &exp, &el, &point, &pl);
    if (rc != YKPIV_OK) L.fail("generating the key", rc);
    const Bytes pt(point, point + pl);
    if (mod) L.util_free(st, mod);
    if (exp) L.util_free(st, exp);
    if (point) L.util_free(st, point);
    const PublicKey pub = PublicKey::from_sec1(pt);
    bool told = false;
    Bytes cert = self_signed_cert(pub, cert_subject, [&](const Bytes& digest) {
        if (before_touch && !told) { before_touch(); told = true; }
        std::uint8_t sig[256];
        std::size_t sl = sizeof sig;
        if (int r = L.sign_data(st, digest.data(), digest.size(), sig, &sl, YKPIV_ALGO_ECCP256, slot); r != YKPIV_OK)
            L.fail("signing the certificate (touch the key when it blinks)", r);
        return Bytes(sig, sig + sl);
    });
    if (int r = L.write_cert(st, slot, cert.data(), cert.size(), YKPIV_CERTINFO_UNCOMPRESSED); r != YKPIV_OK)
        L.fail("storing the certificate", r);
    return pub;
}

Secret Session::ecdh(std::uint8_t slot, const PublicKey& peer, const std::function<void()>& before_touch) {
    if (!m_pin_ok) throw Error(Errc::Token, "piv: PIN first");
    const auto& L = *m_lib->m;
    const Bytes in = peer.uncompressed();
    std::uint8_t out[64];
    std::size_t ol = sizeof out;
    if (before_touch) before_touch();
    if (int r = L.decipher_data(static_cast<ykpiv_state*>(m_st), in.data(), in.size(), out, &ol, YKPIV_ALGO_ECCP256,
                                slot);
        r != YKPIV_OK)
        L.fail("ECDH on the YubiKey", r);
    Secret s(out, ol);
    OPENSSL_cleanse(out, sizeof out);
    return s;
}

std::optional<Status> Library::find(std::uint32_t serial) const {
    for (auto& s : scan())
        if (s.serial == serial) return s;
    return std::nullopt;
}

}  // namespace samson::vault::piv
