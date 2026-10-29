// fake_fido2 -- a stand-in libfido2 for tests (s020, M15 CP4). The few
// entry points Samson's vault::fido uses, over a JSON file of pretend keys
// (FAKE_FIDO2_STATE), so a PIN set in one process is there in the next, and
// wrong PINs use up tries -- as on a YubiKey. Loaded with SAMSON_FIDO2=.
//
//   {"devices":[{"path":"/fake/hid0","product":"YubiKey OTP+FIDO+CCID",
//                "fw":[5,4,3],"pin":"","tries":8,"rk_total":25,
//                "rk_report":false,"rps":[["github.com","GitHub"]]}]}
//   rk_report: the firmware says how many passkey places are free without
//   the PIN (5.7+).
#include <json.hpp>

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

using nlohmann::json;

namespace {
json load() {
    const char* p = std::getenv("FAKE_FIDO2_STATE");
    if (!p) return json{{"devices", json::array()}};
    std::ifstream f(p);
    json j;
    try { f >> j; } catch (...) { j = json{{"devices", json::array()}}; }
    return j;
}
void save(const json& j) {
    if (const char* p = std::getenv("FAKE_FIDO2_STATE")) std::ofstream(p) << j.dump(2);
}
int find(const json& j, const std::string& path) {
    for (std::size_t i = 0; i < j["devices"].size(); ++i)
        if (j["devices"][i]["path"] == path) return static_cast<int>(i);
    return -1;
}
struct Info { std::string path, product; };
struct Dev { std::string path; bool open = false; };
struct Cbor { std::int64_t rk = -1; };
struct Meta { std::uint64_t used = 0, left = 0; };
struct Rp { std::vector<std::pair<std::string, std::string>> rps; };

// A PIN check, as the key does it: wrong -> one try less; 0 -> blocked.
int check_pin(const std::string& path, const char* pin) {
    json j = load();
    const int i = find(j, path);
    if (i < 0) return -2;
    auto& d = j["devices"][i];
    if (d["pin"].get<std::string>().empty()) return 0x35;          // not set
    if (d["tries"].get<int>() <= 0) return 0x32;                    // blocked
    if (!pin || d["pin"].get<std::string>() != pin) {
        d["tries"] = d["tries"].get<int>() - 1;
        save(j);
        return d["tries"].get<int>() <= 0 ? 0x32 : 0x31;
    }
    d["tries"] = 8;
    save(j);
    return 0;
}
}  // namespace

extern "C" {

void fido_init(int) {}

void* fido_dev_info_new(std::size_t n) { return new std::vector<Info>(n); }
void fido_dev_info_free(void** p, std::size_t) { delete static_cast<std::vector<Info>*>(*p); *p = nullptr; }
int fido_dev_info_manifest(void* list, std::size_t ilen, std::size_t* olen) {
    auto& v = *static_cast<std::vector<Info>*>(list);
    const json j = load();
    std::size_t n = 0;
    for (const auto& d : j["devices"]) {
        if (n >= ilen) break;
        v[n++] = {d["path"].get<std::string>(), d.value("product", "YubiKey OTP+FIDO+CCID")};
    }
    *olen = n;
    return 0;
}
const void* fido_dev_info_ptr(const void* list, std::size_t i) { return &(*static_cast<const std::vector<Info>*>(list))[i]; }
const char* fido_dev_info_path(const void* i) { return static_cast<const Info*>(i)->path.c_str(); }
const char* fido_dev_info_product_string(const void* i) { return static_cast<const Info*>(i)->product.c_str(); }

void* fido_dev_new() { return new Dev(); }
void fido_dev_free(void** d) { delete static_cast<Dev*>(*d); *d = nullptr; }
int fido_dev_open(void* d, const char* path) {
    const json j = load();
    if (find(j, path) < 0) return -2;
    static_cast<Dev*>(d)->path = path;
    static_cast<Dev*>(d)->open = true;
    return 0;
}
int fido_dev_close(void* d) { static_cast<Dev*>(d)->open = false; return 0; }

static const json& dev_of(const json& j, const void* d) {
    static const json none = json::object();
    const int i = find(j, static_cast<const Dev*>(d)->path);
    return i < 0 ? none : j["devices"][i];
}
bool fido_dev_is_fido2(const void* d) { const json j = load(); return dev_of(j, d).value("fido2", true); }
bool fido_dev_has_pin(const void* d) { const json j = load(); return !dev_of(j, d).value("pin", std::string()).empty(); }
std::uint8_t fido_dev_major(const void* d) { const json j = load(); return dev_of(j, d).value("fw", json::array({5, 4, 3}))[0].get<int>(); }
std::uint8_t fido_dev_minor(const void* d) { const json j = load(); return dev_of(j, d).value("fw", json::array({5, 4, 3}))[1].get<int>(); }
std::uint8_t fido_dev_build(const void* d) { const json j = load(); return dev_of(j, d).value("fw", json::array({5, 4, 3}))[2].get<int>(); }
int fido_dev_get_retry_count(void* d, int* n) { const json j = load(); *n = dev_of(j, d).value("tries", 8); return 0; }

void* fido_cbor_info_new() { return new Cbor(); }
void fido_cbor_info_free(void** c) { delete static_cast<Cbor*>(*c); *c = nullptr; }
int fido_dev_get_cbor_info(void* d, void* c) {
    const json j = load();
    const auto& x = dev_of(j, d);
    if (x.value("rk_report", false))
        static_cast<Cbor*>(c)->rk = x.value("rk_total", 25) - static_cast<std::int64_t>(x.value("rps", json::array()).size());
    return 0;
}
std::int64_t fido_cbor_info_rk_remaining(const void* c) { return static_cast<const Cbor*>(c)->rk; }

void* fido_credman_metadata_new() { return new Meta(); }
void fido_credman_metadata_free(void** m) { delete static_cast<Meta*>(*m); *m = nullptr; }
int fido_credman_get_dev_metadata(void* d, void* m, const char* pin) {
    const std::string path = static_cast<Dev*>(d)->path;
    if (const int r = check_pin(path, pin); r) return r;
    const json j = load();
    const auto& x = dev_of(j, d);
    const auto n = x.value("rps", json::array()).size();
    static_cast<Meta*>(m)->used = n;
    static_cast<Meta*>(m)->left = x.value("rk_total", 25) - n;
    return 0;
}
std::uint64_t fido_credman_rk_existing(const void* m) { return static_cast<const Meta*>(m)->used; }
std::uint64_t fido_credman_rk_remaining(const void* m) { return static_cast<const Meta*>(m)->left; }

void* fido_credman_rp_new() { return new Rp(); }
void fido_credman_rp_free(void** r) { delete static_cast<Rp*>(*r); *r = nullptr; }
int fido_credman_get_dev_rp(void* d, void* r, const char* pin) {
    const std::string path = static_cast<Dev*>(d)->path;
    if (const int e = check_pin(path, pin); e) return e;
    const json j = load();
    for (const auto& p : dev_of(j, d).value("rps", json::array()))
        static_cast<Rp*>(r)->rps.push_back({p[0].get<std::string>(), p[1].get<std::string>()});
    return 0;
}
std::size_t fido_credman_rp_count(const void* r) { return static_cast<const Rp*>(r)->rps.size(); }
const char* fido_credman_rp_id(const void* r, std::size_t i) { return static_cast<const Rp*>(r)->rps[i].first.c_str(); }
const char* fido_credman_rp_name(const void* r, std::size_t i) { return static_cast<const Rp*>(r)->rps[i].second.c_str(); }

int fido_dev_set_pin(void* d, const char* pin, const char* old) {
    json j = load();
    const int i = find(j, static_cast<Dev*>(d)->path);
    if (i < 0) return -2;
    auto& x = j["devices"][i];
    if (!x["pin"].get<std::string>().empty() && !old) return 0x36;
    if (std::strlen(pin) < 4) return 0x37;
    x["pin"] = pin;
    x["tries"] = 8;
    save(j);
    return 0;
}

}  // extern "C"
