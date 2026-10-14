// The catalog lease (M8, s012): the opened catalog key, kept in GNOME
// Keyring through libsecret (Scott, s010: "Gnome all the way") until a time
// Scott picks -- a day, a week, a month. GNOME Keyring keeps it encrypted
// under his login and unlocks it at login, so a lease survives reboots.
//
// The secret is one line: "samson-lease-v1 <expires unix> <hex scalar>".
// The expiry rides inside the secret (not as an attribute) so it cannot be
// edited without the keyring being unlocked. Samson removes an expired one
// the first time it looks.
#include "catalog/Catalog.hpp"

#include "vault/Error.hpp"

#include <libsecret/secret.h>
#include <openssl/crypto.h>

#include <ctime>
#include <sstream>

namespace samson::catalog::lease {

namespace v = samson::vault;

namespace {

const SecretSchema* schema() {
    static const SecretSchema s = {
        "io.github.example.Samson.CatalogLease", SECRET_SCHEMA_NONE,
        {{"fp", SECRET_SCHEMA_ATTRIBUTE_STRING}, {nullptr, SECRET_SCHEMA_ATTRIBUTE_STRING}},
        0, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr};
    return &s;
}

std::string take_error(GError* e) {
    std::string m = e && e->message ? e->message : "unknown";
    if (e) g_error_free(e);
    return "GNOME Keyring did not answer (" + m + ")";
}

std::string day(std::int64_t t) {
    std::time_t tt = static_cast<std::time_t>(t);
    std::tm tm{};
    localtime_r(&tt, &tm);
    char b[40];
    std::strftime(b, sizeof b, "%Y-%m-%d %H:%M", &tm);
    return b;
}

void clear_fp(const std::string& fp) {
    GError* e = nullptr;
    secret_password_clear_sync(schema(), nullptr, &e, "fp", fp.c_str(), nullptr);
    if (e) g_error_free(e);
}

}  // namespace

std::int64_t seconds(Length l) {
    switch (l) {
    case Length::Day: return 24 * 3600;
    case Length::Week: return 7 * 24 * 3600;
    case Length::Month: return 30 * 24 * 3600;
    }
    return 24 * 3600;
}

Length parse_length(const std::string& s) {
    if (s == "day") return Length::Day;
    if (s == "week") return Length::Week;
    if (s == "month") return Length::Month;
    throw v::Error(v::Errc::Io, "a lease is a day, a week or a month (got \"" + s + "\")");
}

void grant(const KeyFile& k, const v::SoftwareKey& key, Length l) {
    if (!(key.public_key() == k.pub)) throw v::Error(v::Errc::Keyring, "that is not the catalog key");
    const std::int64_t until = static_cast<std::int64_t>(std::time(nullptr)) + seconds(l);
    v::Secret d = key.to_scalar();
    std::string line = "samson-lease-v1 " + std::to_string(until) + " " + v::hex_encode(d.data(), d.size());
    d.wipe();
    const std::string label = "Samson catalog (until " + day(until) + ")";
    GError* e = nullptr;
    const gboolean ok = secret_password_store_sync(schema(), SECRET_COLLECTION_DEFAULT, label.c_str(), line.c_str(),
                                                   nullptr, &e, "fp", k.pub.fingerprint_hex().c_str(), nullptr);
    OPENSSL_cleanse(line.data(), line.size());
    if (!ok || e) throw v::Error(v::Errc::Keyring, take_error(e));
}

std::unique_ptr<v::SoftwareKey> take(const KeyFile& k, Status* st) {
    Status local;
    Status& s = st ? *st : local;
    s = {};
    const std::string fp = k.pub.fingerprint_hex();
    GError* e = nullptr;
    gchar* pw = secret_password_lookup_sync(schema(), nullptr, &e, "fp", fp.c_str(), nullptr);
    if (e) { s.problem = take_error(e); if (pw) secret_password_free(pw); return nullptr; }
    if (!pw) return nullptr;
    std::string line(pw);
    secret_password_free(pw);                 // libsecret wipes it
    std::istringstream in(line);
    std::string tag, hex;
    std::int64_t until = 0;
    in >> tag >> until >> hex;
    OPENSSL_cleanse(line.data(), line.size());
    auto wipe_hex = [&] { OPENSSL_cleanse(hex.data(), hex.size()); };
    if (tag != "samson-lease-v1" || hex.size() != 64) {
        wipe_hex();
        clear_fp(fp);
        s.problem = "the lease in GNOME Keyring was not readable -- removed";
        return nullptr;
    }
    if (until <= static_cast<std::int64_t>(std::time(nullptr))) {
        wipe_hex();
        clear_fp(fp);
        s.expires = until;
        return nullptr;                       // expired: gone now
    }
    v::Secret d(32);
    for (std::size_t i = 0; i < 32; ++i) {
        auto nib = [](char c) { return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10; };
        d.data()[i] = static_cast<std::uint8_t>(nib(hex[2 * i]) << 4 | nib(hex[2 * i + 1]));
    }
    wipe_hex();
    std::unique_ptr<v::SoftwareKey> key;
    try { key = v::SoftwareKey::from_scalar(d); } catch (const v::Error&) {}
    d.wipe();
    if (!key || !(key->public_key() == k.pub)) {
        clear_fp(fp);
        s.problem = "the lease in GNOME Keyring did not match the catalog key -- removed";
        return nullptr;
    }
    s.held = true;
    s.expires = until;
    return key;
}

Status status(const KeyFile& k) {
    Status s;
    take(k, &s);          // the key is wiped as it goes out of scope
    return s;
}

bool end() {
    GError* e = nullptr;
    const gboolean any = secret_password_clear_sync(schema(), nullptr, &e, nullptr);
    if (e) { g_error_free(e); return false; }
    return any;
}

}  // namespace samson::catalog::lease
