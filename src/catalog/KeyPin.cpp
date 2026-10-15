// KeyPin (s018) -- see include/catalog/KeyPin.hpp. FORMAT.md "Keyring pin".
#include "catalog/KeyPin.hpp"

#include "vault/Error.hpp"

#include <json.hpp>
#include <gio/gio.h>
#include <libsecret/secret.h>

#include <fcntl.h>
#include <unistd.h>

#include <algorithm>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <chrono>
#include <map>
#include <mutex>
#include <sstream>

namespace samson::keypin {

namespace v = samson::vault;
using nlohmann::json;

namespace {

const SecretSchema* schema() {
    static const SecretSchema s = {
        "io.github.example.Samson.KeyringPin", SECRET_SCHEMA_NONE,
        {{"keyring", SECRET_SCHEMA_ATTRIBUTE_STRING}, {nullptr, SECRET_SCHEMA_ATTRIBUTE_STRING}},
        0, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr};
    return &s;
}

// GNOME Keyring is reachable only on a session bus; with none (a bare
// terminal, a test without one) it is skipped -- never waited for.
bool have_bus() {
    if (const char* e = std::getenv("SAMSON_KEYPIN_NO_SECRET"); e && *e == '1') return false;
    if (const char* a = std::getenv("DBUS_SESSION_BUS_ADDRESS"); a && *a) return true;
    if (const char* r = std::getenv("XDG_RUNTIME_DIR"); r && *r) {
        std::error_code ec;
        return fs::exists(fs::path(r) / "bus", ec);
    }
    return false;
}

// s018 (review): never START GNOME Keyring (D-Bus activation can hang a
// session that has none running) -- only use one that is already there.
bool secrets_running() {
    GError* e = nullptr;
    GDBusConnection* bus = g_bus_get_sync(G_BUS_TYPE_SESSION, nullptr, &e);
    if (!bus) { if (e) g_error_free(e); return false; }
    GVariant* r = g_dbus_connection_call_sync(bus, "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                                              "NameHasOwner", g_variant_new("(s)", "org.freedesktop.secrets"),
                                              G_VARIANT_TYPE("(b)"), G_DBUS_CALL_FLAGS_NONE, 1000, nullptr, &e);
    gboolean owned = FALSE;
    if (r) { g_variant_get(r, "(b)", &owned); g_variant_unref(r); }
    if (e) g_error_free(e);
    g_object_unref(bus);
    return owned;
}

// Never a prompt (a prompt would freeze samsond or a seal): GNOME Keyring is
// used only when it is running and its default collection exists and is
// already unlocked -- as it is in Scott's session after login.
SecretService* secret_service(std::string* problem) {
    if (!have_bus() || !secrets_running()) return nullptr;
    GError* e = nullptr;
    SecretService* svc = secret_service_get_sync(SECRET_SERVICE_NONE, nullptr, &e);
    if (!svc) {
        if (problem) *problem = std::string("GNOME Keyring did not answer (") + (e && e->message ? e->message : "?") + ")";
        if (e) g_error_free(e);
        return nullptr;
    }
    SecretCollection* c = secret_collection_for_alias_sync(svc, SECRET_COLLECTION_DEFAULT, SECRET_COLLECTION_NONE, nullptr, &e);
    bool ok = false;
    if (c) {
        ok = !secret_collection_get_locked(c);
        if (!ok && problem) *problem = "GNOME Keyring is locked -- the pin's copy there was not looked at";
        g_object_unref(c);
    } else if (problem) {
        *problem = "GNOME Keyring has no default keyring -- the pin is kept in a file only";
    }
    if (e) g_error_free(e);
    if (!ok) { g_object_unref(svc); return nullptr; }
    return svc;
}

std::string key_of(const fs::path& keyring) {
    std::error_code ec;
    const auto c = fs::weakly_canonical(keyring, ec);
    return (ec ? keyring : c).string();
}

std::string today() {
    std::time_t t = std::time(nullptr);
    std::tm tm{};
    localtime_r(&t, &tm);
    char b[16];
    std::strftime(b, sizeof b, "%Y-%m-%d", &tm);
    return b;
}

std::set<std::string> fps_of(const v::Keyring& ring) {
    std::set<std::string> s;
    for (const auto& e : ring.entries()) s.insert(e.key.fingerprint_hex());
    return s;
}

std::string encode(const std::set<std::string>& fps, const std::string& at) {
    json j;
    j["v"] = 1;
    j["what"] = "Samson keyring pin: the fingerprints of the keys Samson seals to";
    j["at"] = at;
    j["fps"] = json::array();
    for (const auto& f : fps) j["fps"].push_back(f);
    return j.dump();
}

// A pin's text -> Pin. Malformed: a pin of no keys (nothing passes it).
Pin decode(const std::string& text, const std::string& from) {
    Pin p;
    p.from = from;
    try {
        const auto j = json::parse(text);
        if (j.at("v").get<int>() != 1) return p;
        p.at = j.value("at", "");
        for (const auto& f : j.at("fps")) p.fps.insert(f.get<std::string>());
    } catch (...) {
        p.fps.clear();
        p.at = "unreadable";
    }
    return p;
}

// The GNOME copy, looked up at most every 10 s per keyring (a seal checks
// several times; samsond reads the keyring every round).
struct Cached { std::chrono::steady_clock::time_point at; bool reachable = false; std::optional<Pin> pin; std::string problem; };
std::mutex g_cache_mu;
std::map<std::string, Cached> g_cache;

std::optional<Pin> load_secret(const fs::path& keyring, std::string* problem, bool* reachable = nullptr) {
    const std::string k = key_of(keyring);
    {
        std::lock_guard<std::mutex> lk(g_cache_mu);
        auto it = g_cache.find(k);
        if (it != g_cache.end() && std::chrono::steady_clock::now() - it->second.at < std::chrono::seconds(10)) {
            if (problem && !it->second.problem.empty()) *problem = it->second.problem;
            if (reachable) *reachable = it->second.reachable;
            return it->second.pin;
        }
    }
    Cached c;
    c.at = std::chrono::steady_clock::now();
    if (SecretService* svc = secret_service(&c.problem)) {
        c.reachable = true;
        GHashTable* attrs = g_hash_table_new(g_str_hash, g_str_equal);
        g_hash_table_insert(attrs, const_cast<char*>("keyring"), const_cast<char*>(k.c_str()));
        GError* e = nullptr;
        // LOAD_SECRETS only -- never UNLOCK: a locked item is not looked at.
        GList* items = secret_service_search_sync(svc, schema(), attrs, SECRET_SEARCH_LOAD_SECRETS, nullptr, &e);
        g_hash_table_unref(attrs);
        if (e) { c.problem = std::string("GNOME Keyring did not answer (") + (e->message ? e->message : "?") + ")"; g_error_free(e); c.reachable = false; }
        for (GList* l = items; l; l = l->next) {
            auto* item = static_cast<SecretItem*>(l->data);
            if (c.pin || secret_item_get_locked(item)) continue;
            if (SecretValue* sv = secret_item_get_secret(item)) {
                if (const gchar* t = secret_value_get_text(sv)) c.pin = decode(t, "gnome-keyring");
                secret_value_unref(sv);
            }
        }
        g_list_free_full(items, g_object_unref);
        g_object_unref(svc);
    }
    {
        std::lock_guard<std::mutex> lk(g_cache_mu);
        g_cache[k] = c;
    }
    if (problem && !c.problem.empty()) *problem = c.problem;
    if (reachable) *reachable = c.reachable;
    return c.pin;
}

void forget_cache(const fs::path& keyring) {
    std::lock_guard<std::mutex> lk(g_cache_mu);
    g_cache.erase(key_of(keyring));
}

bool store_secret(const fs::path& keyring, const std::string& text, std::string* problem) {
    SecretService* svc = secret_service(problem);
    if (!svc) return false;
    g_object_unref(svc);
    GError* e = nullptr;
    const gboolean ok = secret_password_store_sync(schema(), SECRET_COLLECTION_DEFAULT, "Samson keyring pin", text.c_str(),
                                                   nullptr, &e, "keyring", key_of(keyring).c_str(), nullptr);
    forget_cache(keyring);
    if (!ok || e) {
        if (problem) *problem = std::string("GNOME Keyring did not take the pin (") + (e && e->message ? e->message : "?") + ")";
        if (e) g_error_free(e);
        return false;
    }
    return true;
}

std::optional<Pin> load_file(const fs::path& keyring) {
    const fs::path f = pin_file(keyring);
    std::error_code ec;
    if (!fs::exists(f, ec)) return std::nullopt;
    std::ifstream in(f);
    std::stringstream ss;
    ss << in.rdbuf();
    return decode(ss.str(), "file");
}

bool store_file(const fs::path& keyring, const std::string& text, std::string* problem) {
    const fs::path f = pin_file(keyring);
    std::error_code ec;
    fs::create_directories(f.parent_path(), ec);
    const fs::path tmp = f.string() + ".tmp." + std::to_string(::getpid());   // review: never another writer's
    fs::remove(tmp, ec);
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) { if (problem) *problem = "cannot write " + tmp.string(); return false; }
    const std::string s = text + "\n";
    const bool ok = ::write(fd, s.data(), s.size()) == static_cast<ssize_t>(s.size()) && ::fsync(fd) == 0;
    ::close(fd);
    if (!ok) { fs::remove(tmp, ec); if (problem) *problem = "cannot write " + tmp.string(); return false; }
    fs::rename(tmp, f, ec);
    if (ec) { fs::remove(tmp, ec); if (problem) *problem = "cannot write " + f.string(); return false; }
    return true;
}

Status compare(const std::set<std::string>& have, const std::vector<Pin>& pins) {
    Status s;
    if (have.empty() && pins.empty()) { s.state = State::Empty; return s; }
    if (pins.empty()) { s.state = State::NoPin; return s; }
    std::set<std::string> added, gone;
    for (const auto& p : pins) {
        s.stores.push_back(p.from);
        if (s.at.empty() || (!p.at.empty() && p.at < s.at)) s.at = p.at;
        for (const auto& f : have) if (!p.fps.count(f)) added.insert(f);
        for (const auto& f : p.fps) if (!have.count(f)) gone.insert(f);
    }
    s.added.assign(added.begin(), added.end());
    s.gone.assign(gone.begin(), gone.end());
    s.state = added.empty() && gone.empty() ? (have.empty() ? State::Empty : State::Pinned) : State::Changed;
    return s;
}

// The keyrings this process has loaded or saved: the guard's allowed keys
// come from their pins.
std::mutex g_mu;
std::set<std::string> g_known;
std::set<std::string> g_clean;   // read in agreement with its pin (or trusted) by this process

void know(const fs::path& keyring, std::optional<bool> is_clean = std::nullopt) {
    std::lock_guard<std::mutex> lk(g_mu);
    const auto k = key_of(keyring);
    g_known.insert(k);
    if (is_clean) { if (*is_clean) g_clean.insert(k); else g_clean.erase(k); }
}
bool clean(const fs::path& keyring) {
    std::lock_guard<std::mutex> lk(g_mu);
    return g_clean.count(key_of(keyring)) > 0;
}

}  // namespace

fs::path pin_file(const fs::path& keyring) {
    fs::path f = keyring;
    f.replace_extension(".pin");
    return f;
}

std::vector<Pin> load(const fs::path& keyring) {
    std::vector<Pin> out;
    if (auto f = load_file(keyring)) out.push_back(std::move(*f));
    if (auto s = load_secret(keyring, nullptr)) out.push_back(std::move(*s));
    return out;
}

namespace {
// The pins, and the review's rule: GNOME Keyring reachable, the file pin
// there, but no copy in GNOME Keyring -> the GNOME copy was removed (or the
// login keyring is new): a pin of NO keys -- Trust writes it again. (The
// file copy missing while GNOME Keyring has one: the file is written again
// from it -- that blesses nothing new.)
std::vector<Pin> pins_for(const fs::path& keyring, std::string* problem, bool repair_file) {
    bool reachable = false;
    auto f = load_file(keyring);
    auto s = load_secret(keyring, problem, &reachable);
    std::vector<Pin> pins;
    if (f) pins.push_back(*f);
    if (s) pins.push_back(*s);
    if (f && !s && reachable) pins.push_back(Pin{{}, "", "gnome-keyring (missing)"});
    if (!f && s && repair_file) store_file(keyring, encode(s->fps, s->at.empty() ? today() : s->at), nullptr);
    return pins;
}
}  // namespace

const char* state_name(State s) {
    switch (s) {
        case State::Empty:   return "empty";
        case State::Pinned:  return "pinned";
        case State::Changed: return "changed";
        case State::NoPin:   return "not pinned";
    }
    return "?";
}

Status status(const v::Keyring& ring, const fs::path& keyring) {
    std::string problem;
    Status st = compare(fps_of(ring), pins_for(keyring, &problem, false));
    st.problem = problem;
    return st;
}

Status on_load(const v::Keyring& ring, const fs::path& keyring) {
    // s018 (review): NO first pin from a read. A keyring with keys and no
    // pin anywhere is "not pinned yet" -- seals refused until Trust (the
    // YubiKeys checked against themselves, then the paper code). Only a
    // keyring Samson itself builds from empty is pinned by its saves.
    std::string problem;
    Status st = compare(fps_of(ring), pins_for(keyring, &problem, true));
    st.problem = problem;
    know(keyring, st.state == State::Pinned || st.state == State::Empty);
    return st;
}

void trust(const v::Keyring& ring, const fs::path& keyring) {
    std::size_t paper = 0;
    for (const auto& e : ring.entries()) paper += e.kind == v::KeyKind::Recovery;
    if (paper > 1)   // review: a second paper key is how a stranger hides behind the real code
        throw v::Error(v::Errc::Keyring, "the keyring has " + std::to_string(paper) +
                                             " paper keys -- Samson keeps one; one was put there outside Samson");
    const std::string text = encode(fps_of(ring), today());
    std::string p1, p2;
    const bool a = store_file(keyring, text, &p1);
    const bool b = store_secret(keyring, text, &p2);
    if (!a && !b) throw v::Error(v::Errc::Keyring, "the pin could not be written: " + (p1.empty() ? p2 : p1));
    know(keyring, true);
}

namespace {
std::set<std::string> g_distrusted;   // review: a key a YubiKey said is not its own -- never sealed to
}

void guard(const std::vector<v::Recipient>& rs) {
    std::set<std::string> known, bad;
    {
        std::lock_guard<std::mutex> lk(g_mu);
        known = g_known;
        bad = g_distrusted;
    }
    if (known.empty()) throw v::Error(v::Errc::Policy, "seal refused: no keyring was read to check the keys against");
    std::set<std::string> want;
    for (const auto& r : rs) {
        // The catalog's own key (its records are sealed to it as well as to
        // your three) is not a keyring key: not pinned here (ARCHITECTURE).
        if (r.kind == v::KeyKind::Catalog) continue;
        const std::string fp = r.key.fingerprint_hex();
        if (bad.count(fp))
            throw v::Error(v::Errc::Policy, "seal refused: the key for " + r.label + " is not the key on that YubiKey (Keys page)");
        want.insert(fp);
    }
    // The recipients must be EXACTLY the pinned keys of a keyring this
    // process read, by every pin of it (review: nothing added, nothing gone).
    bool any_pin = false;
    for (const auto& k : known) {
        const auto pins = pins_for(k, nullptr, false);
        if (pins.empty()) continue;
        any_pin = true;
        bool all = true;
        for (const auto& p : pins) all = all && p.fps == want;
        if (all) return;
    }
    if (!any_pin)
        throw v::Error(v::Errc::Policy, "seal refused: the keyring is not pinned yet -- Samson -> Keys -> Trust (once: "
                                        "each YubiKey plugged in, then the paper code)");
    for (const auto& r : rs) {
        if (r.kind == v::KeyKind::Catalog) continue;
        const std::string fp = r.key.fingerprint_hex();
        bool named = false;
        for (const auto& k : known)
            for (const auto& p : pins_for(k, nullptr, false)) named = named || p.fps.count(fp);
        if (!named)
            throw v::Error(v::Errc::Policy, "seal refused: the key " + fp.substr(0, 16) + "… (" + r.label +
                                                ") is not one of your pinned keys -- keyring.json changed outside Samson. "
                                                "Keys page: look, then Trust");
    }
    throw v::Error(v::Errc::Policy, "seal refused: the keyring is not what Samson pinned (a pinned key is gone) -- "
                                    "keyring.json changed outside Samson. Keys page: look, then Trust");
}

void install() {
    v::KeyringHooks h;
    h.loaded = [](const v::Keyring& r, const fs::path& p) { on_load(r, p); };
    h.saved = [](const v::Keyring& r, const fs::path& p) {
        // Samson's own change (Keys page, keys add / remove, undo): the new
        // pin -- but only if the keyring this process read agreed with its
        // pin (or was empty). A keyring changed behind Samson's back, or one
        // never pinned, is not blessed by the next Add or Remove: Trust.
        if (clean(p)) { try { trust(r, p); } catch (...) {} }
    };
    h.guard = [](const std::vector<v::Recipient>& rs) { guard(rs); };
    v::set_keyring_hooks(std::move(h));
}

// ── layer 2 ─────────────────────────────────────────────────────────────────
const char* words(Device::Result r) {
    switch (r) {
        case Device::Result::Matches:    return "matches the YubiKey";
        case Device::Result::Differs:    return "is NOT the key on the YubiKey";
        case Device::Result::NotPlugged: return "not plugged in -- not checked";
        case Device::Result::NoKey:      return "the YubiKey has no Samson key (slot 9d)";
        case Device::Result::Unreadable: return "could not be read";
    }
    return "?";
}

std::vector<Device> check_devices(const std::shared_ptr<v::pkcs11::Module>& mod, const v::Keyring& ring) {
    std::vector<Device> out;
    std::vector<v::pkcs11::Token> toks;
    std::string tok_err;
    if (mod) { try { toks = mod->tokens(); } catch (const std::exception& e) { tok_err = e.what(); } }
    for (const auto& e : ring.entries()) {
        if (e.kind != v::KeyKind::Piv) continue;
        Device d;
        d.label = e.label;
        d.serial = e.serial;
        d.fp = e.key.fingerprint_hex();
        const v::pkcs11::Token* t = nullptr;
        for (const auto& x : toks) if (!e.serial.empty() && x.serial == e.serial) t = &x;
        if (!t) {
            d.result = tok_err.empty() ? Device::Result::NotPlugged : Device::Result::Unreadable;
            d.why = tok_err;
            out.push_back(d);
            continue;
        }
        try {
            // s018 (Scott's 5C NFC, 22:39): the keyring's key may live in a slot
            // other than 9d (an early setup; `keys add-yubikey` takes a lone key
            // wherever it is, and opening finds it by key, not by slot). So:
            // the YubiKey holds the keyring's key in ANY slot -> it matches.
            std::optional<v::PublicKey> k9d, any;
            bool held = false;
            for (const auto& k : v::pkcs11::token_ec_keys(mod, *t)) {
                if (k.id.size() == 1 && k.id[0] == v::pkcs11::kPivKeyMgmtId) k9d = k.key;
                if (!any) any = k.key;
                held = held || k.key == e.key;
            }
            if (held) d.result = Device::Result::Matches;
            else if (!k9d && !any) d.result = Device::Result::NoKey;
            else { d.result = Device::Result::Differs; d.device_fp = (k9d ? *k9d : *any).fingerprint_hex(); }
            std::lock_guard<std::mutex> lk(g_mu);
            if (d.result == Device::Result::Differs) g_distrusted.insert(d.fp);
            else if (d.result == Device::Result::Matches) g_distrusted.erase(d.fp);
        } catch (const std::exception& x) {
            d.result = Device::Result::Unreadable;
            d.why = x.what();
        }
        out.push_back(d);
    }
    return out;
}

}  // namespace samson::keypin
