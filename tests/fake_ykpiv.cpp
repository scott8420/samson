// fake_ykpiv.cpp -- a pretend libykpiv for the tests (s008). Samson loads it
// instead of the real one with SAMSON_YKPIV=.../libfake_ykpiv.so. Every
// YubiKey it pretends to have lives in a JSON file (SAMSON_FAKE_YK), re-read
// at each ykpiv_init and written after each change, so state survives from
// one samson-cli run to the next -- like a real key.
//
//   {"keys": [{"serial": 10000001, "firmware": "5.4.3",
//              "pin": "123456", "puk": "12345678", "pin_tries": 3, "puk_tries": 3,
//              "mgm": "010203...", "mgm_protected": false,
//              "slots": {"9d": {"pem": "...", "cert": "hex"}}}]}
//
// It answers the calls Samson's vault/Piv.cpp makes, with the rules a real
// key keeps: writes need the management key, the protected management key
// and signing need the PIN, three wrong PINs lock it. Crypto is real OpenSSL.
// SAMSON_FAKE_YK_NOPCSC=1: behave as if pcscd were not running.
// SAMSON_FAKE_YK_LAYOUT=23: report version 2.7.3 and use the 2.3+ shapes of
// ykpiv_mgm / ykpiv_config (size_t len + 32 bytes) -- what Fedora ships, and
// what crashed s008's first real run. Default: 2.2.0 shapes (24 bytes).

#include <json.hpp>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

using json = nlohmann::json;

namespace {

bool v23() { const char* e = std::getenv("SAMSON_FAKE_YK_LAYOUT"); return e && std::string(e) == "23"; }

const char* kFactoryMgm = "010203040506070801020304050607080102030405060708";

std::string state_path() {
    const char* p = std::getenv("SAMSON_FAKE_YK");
    return p ? p : "";
}
json load() {
    std::ifstream f(state_path());
    if (!f) return json{{"keys", json::array()}};
    return json::parse(f);
}
void save(const json& j) {
    const std::string p = state_path();
    std::ofstream(p + ".tmp") << j.dump(2);
    std::rename((p + ".tmp").c_str(), p.c_str());
}
std::string hex(const unsigned char* p, std::size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (std::size_t i = 0; i < n; ++i) { s += d[p[i] >> 4]; s += d[p[i] & 15]; }
    return s;
}
std::string slot_name(unsigned char s) { return hex(&s, 1); }
std::string reader_name(std::size_t i) { return "Yubico YubiKey OTP+FIDO+CCID 0" + std::to_string(i) + " 00"; }

EVP_PKEY* key_of(const json& k, unsigned char slot) {
    if (!k["slots"].contains(slot_name(slot))) return nullptr;
    const std::string pem = k["slots"][slot_name(slot)]["pem"];
    BIO* b = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    EVP_PKEY* p = PEM_read_bio_PrivateKey(b, nullptr, nullptr, nullptr);
    BIO_free(b);
    return p;
}
std::vector<unsigned char> point_of(EVP_PKEY* k) {
    std::size_t n = 0;
    EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, nullptr, 0, &n);
    std::vector<unsigned char> v(n);
    EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, v.data(), n, &n);
    if (!v.empty() && v[0] != 0x04) {   // make it uncompressed
        EVP_PKEY_set_utf8_string_param(k, OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, "uncompressed");
        EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, nullptr, 0, &n);
        v.resize(n);
        EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, v.data(), n, &n);
    }
    return v;
}

struct State {
    json all;
    int key = -1;          // index into all["keys"]
    bool pin_ok = false;
    bool auth = false;
    json& k() { return all["keys"][key]; }
};

}  // namespace

extern "C" {

struct ykpiv_state;   // opaque to callers; ours is State

__attribute__((visibility("default"))) int ykpiv_init(ykpiv_state** s, int) {
    auto* st = new State();
    st->all = load();
    *s = reinterpret_cast<ykpiv_state*>(st);
    return 0;
}
__attribute__((visibility("default"))) int ykpiv_done(ykpiv_state* s) {
    delete reinterpret_cast<State*>(s);
    return 0;
}
__attribute__((visibility("default"))) const char* ykpiv_strerror(int e) {
    switch (e) {
        case -2: return "Error in PCSC call";
        case -5: return "Authentication error";
        case -7: return "Generic error";
        case -10: return "Wrong PIN code";
        case -13: return "PIN code blocked";
        default: return "Error";
    }
}
__attribute__((visibility("default"))) int ykpiv_list_readers(ykpiv_state* s, char* out, size_t* len) {
    if (std::getenv("SAMSON_FAKE_YK_NOPCSC")) return -2;
    auto* st = reinterpret_cast<State*>(s);
    std::string r;
    for (std::size_t i = 0; i < st->all["keys"].size(); ++i) { r += reader_name(i); r += '\0'; }
    r += '\0';
    if (r.size() > *len) return -3;
    std::memcpy(out, r.data(), r.size());
    *len = r.size();
    return 0;
}
__attribute__((visibility("default"))) int ykpiv_connect(ykpiv_state* s, const char* wanted) {
    auto* st = reinterpret_cast<State*>(s);
    for (std::size_t i = 0; i < st->all["keys"].size(); ++i)
        if (reader_name(i) == wanted) { st->key = static_cast<int>(i); return 0; }
    return -2;
}
__attribute__((visibility("default"))) int ykpiv_disconnect(ykpiv_state* s) {
    reinterpret_cast<State*>(s)->key = -1;
    return 0;
}
__attribute__((visibility("default"))) int ykpiv_get_serial(ykpiv_state* s, uint32_t* serial) {
    *serial = reinterpret_cast<State*>(s)->k()["serial"].get<uint32_t>();
    return 0;
}
__attribute__((visibility("default"))) int ykpiv_get_version(ykpiv_state* s, char* v, size_t n) {
    std::snprintf(v, n, "%s", reinterpret_cast<State*>(s)->k()["firmware"].get<std::string>().c_str());
    return 0;
}
__attribute__((visibility("default"))) int ykpiv_get_metadata(ykpiv_state* s, unsigned char slot, unsigned char* out,
                                                              size_t* len) {
    auto& k = reinterpret_cast<State*>(s)->k();
    std::vector<unsigned char> d;
    auto tlv = [&](unsigned char tag, std::vector<unsigned char> v) {
        d.push_back(tag);
        if (v.size() > 0x7f) d.push_back(0x81);
        d.push_back(static_cast<unsigned char>(v.size()));
        d.insert(d.end(), v.begin(), v.end());
    };
    if (slot == 0x80 || slot == 0x81) {
        const bool pin = slot == 0x80;
        const bool def = pin ? k["pin"] == "123456" : k["puk"] == "12345678";
        tlv(0x01, {0xff});
        tlv(0x05, {static_cast<unsigned char>(def)});
        tlv(0x06, {3, static_cast<unsigned char>(k[pin ? "pin_tries" : "puk_tries"].get<int>())});
    } else if (slot == 0x9b) {
        tlv(0x01, {0x03});
        tlv(0x02, {0x00, 0x01});
        tlv(0x05, {static_cast<unsigned char>(k["mgm"] == kFactoryMgm)});
    } else {
        EVP_PKEY* p = key_of(k, slot);
        if (!p) return -7;
        auto pt = point_of(p);
        EVP_PKEY_free(p);
        std::vector<unsigned char> inner = {0x86, static_cast<unsigned char>(pt.size())};
        inner.insert(inner.end(), pt.begin(), pt.end());
        tlv(0x01, {0x11});
        tlv(0x02, {0x02, 0x03});
        tlv(0x03, {0x01});
        tlv(0x04, inner);
    }
    if (d.size() > *len) return -3;
    std::memcpy(out, d.data(), d.size());
    *len = d.size();
    return 0;
}
__attribute__((visibility("default"))) const char* ykpiv_check_version(const char* req) {
    const char* have = v23() ? "2.7.3" : "2.2.0";
    if (!req) return have;
    return std::strcmp(req, have) <= 0 ? have : nullptr;   // fine for these x.y.z strings
}
__attribute__((visibility("default"))) int ykpiv_util_get_config(ykpiv_state* s, void* cfg) {
    // Packed: puk_blocked, noblock, pin_last_changed(4), mgm_type(int), then
    // mgm_key[24] (<= 2.2) or size_t len + mgm_key[32] (2.3+).
    auto& k = reinterpret_cast<State*>(s)->k();
    unsigned char* c = static_cast<unsigned char*>(cfg);
    std::memset(c, 0, v23() ? 1 + 1 + 4 + 4 + 8 + 32 : 1 + 1 + 4 + 4 + 24);
    const int t = k["mgm_protected"].get<bool>() ? 2 : 0;
    std::memcpy(c + 6, &t, 4);
    return 0;
}
__attribute__((visibility("default"))) int ykpiv_verify_select(ykpiv_state* s, const char* pin, size_t n, int* tries,
                                                               bool) {
    auto* st = reinterpret_cast<State*>(s);
    auto& k = st->k();
    int t = k["pin_tries"];
    if (t == 0) { *tries = 0; return -13; }
    if (std::string(pin, n) != k["pin"].get<std::string>()) {
        k["pin_tries"] = t - 1;
        save(st->all);
        *tries = t - 1;
        st->pin_ok = false;
        return t - 1 == 0 ? -13 : -10;
    }
    k["pin_tries"] = 3;
    save(st->all);
    st->pin_ok = true;
    *tries = 3;
    return 0;
}
static int change(State* st, const char* field, const char* tries_field, const char* cur, size_t cl, const char* nw,
                  size_t nl, int* tries) {
    auto& k = st->k();
    int t = k[tries_field];
    if (t == 0) { *tries = 0; return -13; }
    if (std::string(cur, cl) != k[field].get<std::string>()) {
        k[tries_field] = t - 1;
        save(st->all);
        *tries = t - 1;
        return t - 1 == 0 ? -13 : -10;
    }
    k[field] = std::string(nw, nl);
    k[tries_field] = 3;
    save(st->all);
    *tries = 3;
    return 0;
}
__attribute__((visibility("default"))) int ykpiv_change_pin(ykpiv_state* s, const char* c, size_t cl, const char* n,
                                                            size_t nl, int* tries) {
    return change(reinterpret_cast<State*>(s), "pin", "pin_tries", c, cl, n, nl, tries);
}
__attribute__((visibility("default"))) int ykpiv_change_puk(ykpiv_state* s, const char* c, size_t cl, const char* n,
                                                            size_t nl, int* tries) {
    return change(reinterpret_cast<State*>(s), "puk", "puk_tries", c, cl, n, nl, tries);
}
__attribute__((visibility("default"))) int ykpiv_authenticate(ykpiv_state* s, const unsigned char* key) {
    auto* st = reinterpret_cast<State*>(s);
    st->auth = hex(key, 24) == st->k()["mgm"].get<std::string>();
    return st->auth ? 0 : -5;
}
__attribute__((visibility("default"))) int ykpiv_authenticate2(ykpiv_state* s, const unsigned char* key, size_t len) {
    auto* st = reinterpret_cast<State*>(s);
    st->auth = hex(key, len) == st->k()["mgm"].get<std::string>();
    return st->auth ? 0 : -5;
}
__attribute__((visibility("default"))) int ykpiv_util_get_protected_mgm(ykpiv_state* s, unsigned char* mgm) {
    auto* st = reinterpret_cast<State*>(s);
    if (!st->pin_ok || !st->k()["mgm_protected"].get<bool>()) return -7;
    const std::string h = st->k()["mgm"];
    const std::size_t n = h.size() / 2;
    unsigned char* d = mgm;
    if (v23()) { std::memset(mgm, 0, 8 + 32); std::memcpy(mgm, &n, 8); d = mgm + 8; }
    for (std::size_t i = 0; i < n; ++i) d[i] = static_cast<unsigned char>(std::stoi(h.substr(i * 2, 2), nullptr, 16));
    return 0;
}
__attribute__((visibility("default"))) int ykpiv_util_set_protected_mgm(ykpiv_state* s, unsigned char* mgm) {
    auto* st = reinterpret_cast<State*>(s);
    if (!st->pin_ok || !st->auth) return -5;
    std::size_t n = 24;
    const unsigned char* d = mgm;
    if (v23()) { std::memcpy(&n, mgm, 8); d = mgm + 8; if (n < 16 || n > 32) return -14; }
    st->k()["mgm"] = hex(d, n);
    st->k()["mgm_protected"] = true;
    save(st->all);
    return 0;
}
__attribute__((visibility("default"))) int ykpiv_util_generate_key(ykpiv_state* s, uint8_t slot, uint8_t alg, uint8_t,
                                                                   uint8_t, uint8_t**, size_t*, uint8_t**, size_t*,
                                                                   uint8_t** point, size_t* pl) {
    auto* st = reinterpret_cast<State*>(s);
    if (!st->auth) return -5;
    if (alg != 0x11) return -12;
    EVP_PKEY* p = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
    BIO* b = BIO_new(BIO_s_mem());
    PEM_write_bio_PrivateKey(b, p, nullptr, nullptr, 0, nullptr, nullptr);
    char* data = nullptr;
    const long n = BIO_get_mem_data(b, &data);
    st->k()["slots"][slot_name(slot)] = {{"pem", std::string(data, static_cast<std::size_t>(n))}};
    BIO_free(b);
    save(st->all);
    auto pt = point_of(p);
    EVP_PKEY_free(p);
    *point = static_cast<uint8_t*>(std::malloc(pt.size()));
    std::memcpy(*point, pt.data(), pt.size());
    *pl = pt.size();
    return 0;
}
__attribute__((visibility("default"))) int ykpiv_util_write_cert(ykpiv_state* s, uint8_t slot, uint8_t* data,
                                                                 size_t len, uint8_t) {
    auto* st = reinterpret_cast<State*>(s);
    if (!st->auth) return -5;
    if (!st->k()["slots"].contains(slot_name(slot))) st->k()["slots"][slot_name(slot)] = json::object();
    st->k()["slots"][slot_name(slot)]["cert"] = hex(data, len);
    save(st->all);
    return 0;
}
__attribute__((visibility("default"))) int ykpiv_util_free(ykpiv_state*, void* p) {
    std::free(p);
    return 0;
}
__attribute__((visibility("default"))) int ykpiv_sign_data(ykpiv_state* s, const unsigned char* in, size_t il,
                                                           unsigned char* out, size_t* ol, unsigned char,
                                                           unsigned char slot) {
    auto* st = reinterpret_cast<State*>(s);
    if (!st->pin_ok) return -10;
    EVP_PKEY* p = key_of(st->k(), slot);
    if (!p) return -8;
    EVP_PKEY_CTX* c = EVP_PKEY_CTX_new(p, nullptr);
    int rc = (c && EVP_PKEY_sign_init(c) == 1 && EVP_PKEY_sign(c, out, ol, in, il) == 1) ? 0 : -7;
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(p);
    return rc;
}
__attribute__((visibility("default"))) int ykpiv_decipher_data(ykpiv_state* s, const unsigned char* in, size_t il,
                                                               unsigned char* out, size_t* ol, unsigned char,
                                                               unsigned char slot) {
    auto* st = reinterpret_cast<State*>(s);
    if (!st->pin_ok) return -10;
    EVP_PKEY* p = key_of(st->k(), slot);
    if (!p) return -8;
    EVP_PKEY_CTX* pc = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    char group[] = "prime256v1";
    OSSL_PARAM ps[] = {OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
                       OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, const_cast<unsigned char*>(in), il),
                       OSSL_PARAM_construct_end()};
    EVP_PKEY* peer = nullptr;
    EVP_PKEY_fromdata_init(pc);
    EVP_PKEY_fromdata(pc, &peer, EVP_PKEY_PUBLIC_KEY, ps);
    EVP_PKEY_CTX_free(pc);
    EVP_PKEY_CTX* c = EVP_PKEY_CTX_new(p, nullptr);
    int rc = (peer && c && EVP_PKEY_derive_init(c) == 1 && EVP_PKEY_derive_set_peer(c, peer) == 1 &&
              EVP_PKEY_derive(c, out, ol) == 1)
                 ? 0
                 : -7;
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(p);
    return rc;
}

}  // extern "C"
