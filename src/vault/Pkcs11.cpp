#include "vault/Pkcs11.hpp"
#include "vault/Error.hpp"

#include <pkcs11.h>   // vendored from p11-kit (third_party/), permissive licence

#include <dlfcn.h>

#include <cstdlib>
#include <cstring>
#include <filesystem>

namespace samson::vault::pkcs11 {

namespace {
const char* rv_name(CK_RV rv) {
    switch (rv) {
        case CKR_PIN_INCORRECT:          return "PIN incorrect";
        case CKR_PIN_LOCKED:             return "PIN locked (use the PUK)";
        case CKR_PIN_LEN_RANGE:          return "PIN length out of range";
        case CKR_USER_ALREADY_LOGGED_IN: return "already logged in";
        case CKR_TOKEN_NOT_PRESENT:      return "token not present";
        case CKR_DEVICE_REMOVED:         return "token removed";
        case CKR_FUNCTION_CANCELED:      return "cancelled (no touch?)";
        case CKR_MECHANISM_INVALID:      return "mechanism not supported";
        case CKR_KEY_HANDLE_INVALID:     return "key handle invalid";
        case CKR_DEVICE_ERROR:           return "device error -- is pcscd running? "
                                                "(sudo systemctl enable --now pcscd.socket)";
        default:                         return nullptr;
    }
}
[[noreturn]] void fail(const char* what, CK_RV rv) {
    const char* n = rv_name(rv);
    char buf[32];
    std::snprintf(buf, sizeof buf, "0x%lx", static_cast<unsigned long>(rv));
    const Errc c = (rv == CKR_PIN_INCORRECT || rv == CKR_PIN_LOCKED || rv == CKR_PIN_LEN_RANGE) ? Errc::Pin
                                                                                              : Errc::Token;
    throw Error(c, std::string("pkcs11: ") + what + ": " + (n ? n : buf));
}
std::string trim(const unsigned char* p, std::size_t n) {
    std::string s(reinterpret_cast<const char*>(p), n);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\0')) s.pop_back();
    return s;
}
// CKA_EC_POINT is a DER OCTET STRING around the point (04 41 04 ...) on most
// tokens; a few hand back the raw point. Accept both.
Bytes unwrap_point(const Bytes& v) {
    if (v.size() == 67 && v[0] == 0x04 && v[1] == 0x41 && v[2] == 0x04) return Bytes(v.begin() + 2, v.end());
    if (v.size() == 65 && v[0] == 0x04) return v;
    return {};
}
}  // namespace

struct Module::Impl {
    void* dl = nullptr;
    CK_FUNCTION_LIST_PTR f = nullptr;
};

std::string default_module() {
    // SAMSON_PKCS11_MODULE picks another module (SoftHSM in the tests).
    if (const char* e = std::getenv("SAMSON_PKCS11_MODULE"); e && *e) return e;
    for (const char* p : {"/usr/lib64/libykcs11.so.2", "/usr/lib64/libykcs11.so",
                          "/usr/lib/aarch64-linux-gnu/libykcs11.so.2",
                          "/usr/lib/x86_64-linux-gnu/libykcs11.so.2", "/usr/local/lib/libykcs11.so.2",
                          "/usr/local/lib64/libykcs11.so.2"}) {
        std::error_code ec;
        if (std::filesystem::exists(p, ec)) return p;
    }
    return "libykcs11.so.2";   // let dlopen search
}

std::shared_ptr<Module> Module::load(const std::string& path) {
    std::shared_ptr<Module> mod(new Module());
    mod->m = std::make_unique<Impl>();
    mod->m_path = path;
    mod->m->dl = ::dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!mod->m->dl) throw Error(Errc::Token, "cannot load PKCS#11 module " + path +
                                                  " (Fedora: sudo dnf install yubico-piv-tool)");
    auto get = reinterpret_cast<CK_C_GetFunctionList>(::dlsym(mod->m->dl, "C_GetFunctionList"));
    if (!get) throw Error(Errc::Token, "not a PKCS#11 module: " + path);
    if (CK_RV rv = get(&mod->m->f); rv != CKR_OK) fail("C_GetFunctionList", rv);
    CK_C_INITIALIZE_ARGS args{};
    args.flags = CKF_OS_LOCKING_OK;
    if (CK_RV rv = mod->m->f->C_Initialize(&args); rv != CKR_OK && rv != CKR_CRYPTOKI_ALREADY_INITIALIZED)
        fail("C_Initialize", rv);
    return mod;
}

Module::~Module() {
    if (m && m->f) m->f->C_Finalize(nullptr);
    if (m && m->dl) ::dlclose(m->dl);
}

std::vector<Token> Module::tokens() const {
    CK_ULONG n = 0;
    if (CK_RV rv = m->f->C_GetSlotList(CK_TRUE, nullptr, &n); rv != CKR_OK) fail("C_GetSlotList", rv);
    std::vector<CK_SLOT_ID> slots(n);
    if (n && m->f->C_GetSlotList(CK_TRUE, slots.data(), &n) != CKR_OK) return {};
    std::vector<Token> out;
    for (CK_ULONG i = 0; i < n; ++i) {
        CK_TOKEN_INFO ti{};
        if (m->f->C_GetTokenInfo(slots[i], &ti) != CKR_OK) continue;
        out.push_back({slots[i], trim(ti.serialNumber, sizeof ti.serialNumber),
                       trim(ti.label, sizeof ti.label), trim(ti.model, sizeof ti.model)});
    }
    return out;
}

namespace {
struct Session {
    CK_FUNCTION_LIST_PTR f;
    CK_SESSION_HANDLE h = 0;
    Session(CK_FUNCTION_LIST_PTR fl, CK_SLOT_ID slot) : f(fl) {
        if (CK_RV rv = f->C_OpenSession(slot, CKF_SERIAL_SESSION, nullptr, nullptr, &h); rv != CKR_OK)
            fail("C_OpenSession", rv);
    }
    ~Session() { if (h) f->C_CloseSession(h); }
    CK_SESSION_HANDLE release() { auto x = h; h = 0; return x; }

    std::vector<CK_OBJECT_HANDLE> find(CK_ATTRIBUTE* tmpl, CK_ULONG n) {
        std::vector<CK_OBJECT_HANDLE> out;
        if (CK_RV rv = f->C_FindObjectsInit(h, tmpl, n); rv != CKR_OK) fail("C_FindObjectsInit", rv);
        CK_OBJECT_HANDLE buf[16];
        CK_ULONG got = 0;
        while (f->C_FindObjects(h, buf, 16, &got) == CKR_OK && got) out.insert(out.end(), buf, buf + got);
        f->C_FindObjectsFinal(h);
        return out;
    }
    Bytes attr(CK_OBJECT_HANDLE o, CK_ATTRIBUTE_TYPE t) {
        CK_ATTRIBUTE a{t, nullptr, 0};
        if (f->C_GetAttributeValue(h, o, &a, 1) != CKR_OK || a.ulValueLen == CK_UNAVAILABLE_INFORMATION) return {};
        Bytes v(a.ulValueLen);
        a.pValue = v.data();
        if (f->C_GetAttributeValue(h, o, &a, 1) != CKR_OK) return {};
        return v;
    }
};

// Public EC keys on the token: (point, CKA_ID).
std::vector<std::pair<PublicKey, Bytes>> ec_publics(Session& s) {
    CK_OBJECT_CLASS cls = CKO_PUBLIC_KEY;
    CK_KEY_TYPE kt = CKK_EC;
    CK_ATTRIBUTE t[] = {{CKA_CLASS, &cls, sizeof cls}, {CKA_KEY_TYPE, &kt, sizeof kt}};
    std::vector<std::pair<PublicKey, Bytes>> out;
    for (auto o : s.find(t, 2)) {
        const Bytes pt = unwrap_point(s.attr(o, CKA_EC_POINT));
        if (pt.empty()) continue;   // not P-256
        try { out.emplace_back(PublicKey::from_sec1(pt), s.attr(o, CKA_ID)); } catch (const Error&) {}
    }
    return out;
}
}  // namespace

std::vector<TokenKey> token_ec_keys(const std::shared_ptr<Module>& mod, const Token& t) {
    Session s(mod->impl()->f, t.slot);
    std::vector<TokenKey> out;
    for (auto& [k, id] : ec_publics(s)) out.push_back({k, id});
    return out;
}

std::unique_ptr<TokenIdentity> TokenIdentity::open(const std::shared_ptr<Module>& mod, const Token& t,
                                                   const PublicKey& expected, const Secret& pin) {
    CK_FUNCTION_LIST_PTR f = mod->impl()->f;
    Session s(f, t.slot);

    Bytes id;
    bool found = false;
    for (auto& [k, kid] : ec_publics(s))
        if (k == expected) { id = kid; found = true; break; }
    if (!found) throw Error(Errc::Token, "token " + t.serial + " does not hold key " + expected.fingerprint_hex());

    if (pin.empty()) throw Error(Errc::Pin, "no PIN given");
    CK_RV rv = f->C_Login(s.h, CKU_USER, const_cast<CK_UTF8CHAR_PTR>(pin.data()), pin.size());
    if (rv != CKR_OK && rv != CKR_USER_ALREADY_LOGGED_IN) fail("C_Login", rv);

    CK_OBJECT_CLASS cls = CKO_PRIVATE_KEY;
    CK_ATTRIBUTE tmpl[] = {{CKA_CLASS, &cls, sizeof cls}, {CKA_ID, id.data(), id.size()}};
    auto keys = s.find(tmpl, 2);
    if (keys.empty()) throw Error(Errc::Token, "private key not found on token " + t.serial);

    std::unique_ptr<TokenIdentity> ti(new TokenIdentity());
    ti->m_mod = mod;
    ti->m_key = keys.front();
    ti->m_pub = expected;
    ti->m_session = s.release();
    return ti;
}

TokenIdentity::~TokenIdentity() {
    if (m_session) {
        auto f = m_mod->impl()->f;
        f->C_Logout(m_session);
        f->C_CloseSession(m_session);
    }
}

Secret TokenIdentity::ecdh(const PublicKey& peer) const {
    if (before_use) before_use();
    auto f = m_mod->impl()->f;
    Bytes pt = peer.uncompressed();
    CK_ECDH1_DERIVE_PARAMS p{};
    p.kdf = CKD_NULL;
    p.pPublicData = pt.data();
    p.ulPublicDataLen = pt.size();
    CK_MECHANISM mech{CKM_ECDH1_DERIVE, &p, sizeof p};
    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_KEY_TYPE kt = CKK_GENERIC_SECRET;
    CK_BBOOL no = CK_FALSE, yes = CK_TRUE;
    CK_ULONG len = 32;
    CK_ATTRIBUTE t[] = {{CKA_CLASS, &cls, sizeof cls},        {CKA_KEY_TYPE, &kt, sizeof kt},
                        {CKA_TOKEN, &no, sizeof no},          {CKA_SENSITIVE, &no, sizeof no},
                        {CKA_EXTRACTABLE, &yes, sizeof yes},  {CKA_VALUE_LEN, &len, sizeof len}};
    CK_OBJECT_HANDLE out = 0;
    if (CK_RV rv = f->C_DeriveKey(m_session, &mech, m_key, t, 6, &out); rv != CKR_OK) fail("ECDH derive", rv);

    Secret s(32);
    CK_ATTRIBUTE a{CKA_VALUE, s.data(), s.size()};
    const CK_RV rv = f->C_GetAttributeValue(m_session, out, &a, 1);
    f->C_DestroyObject(m_session, out);
    if (rv != CKR_OK || a.ulValueLen != 32) fail("read shared secret", rv);
    return s;
}

}  // namespace samson::vault::pkcs11
