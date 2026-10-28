// Passwords (M15, s020): making a password, KeePassXC's CSV, the lease.
#include "passwords/Passwords.hpp"

#include "vault/Crypto.hpp"
#include "vault/Error.hpp"

#include <libsecret/secret.h>
#include <openssl/crypto.h>

#include <ctime>
#include <fstream>
#include <map>
#include <sstream>

namespace samson::passwords {

namespace fs = std::filesystem;
namespace v = samson::vault;

// ── making a password ───────────────────────────────────────────────────────
namespace {

// A uniform pick in [0, n): rejection sampling on random bytes, never `% n`.
std::size_t pick(std::size_t n) {
    if (n == 0) return 0;
    const std::uint32_t limit = static_cast<std::uint32_t>((0x100000000ull / n) * n - 1);
    for (;;) {
        const v::Bytes b = v::crypto::random_bytes(4);
        const std::uint32_t x = (std::uint32_t(b[0]) << 24) | (std::uint32_t(b[1]) << 16) | (std::uint32_t(b[2]) << 8) | b[3];
        if (x <= limit) return x % n;
    }
}

std::string without(std::string s, const std::string& gone) {
    std::string out;
    for (char c : s) if (gone.find(c) == std::string::npos) out += c;
    return out;
}

}  // namespace

std::string generate(const GenOptions& o) {
    const std::string look = "0Oo1lI|`'\"";
    std::vector<std::string> sets;
    if (o.lower) sets.push_back("abcdefghijklmnopqrstuvwxyz");
    if (o.upper) sets.push_back("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    if (o.digits) sets.push_back("0123456789");
    if (o.symbols) sets.push_back("!#$%&*+-=?@^_~.,:;/()[]{}<>");
    if (sets.empty()) throw v::Error(v::Errc::BadHeader, "a password needs at least one kind of character");
    if (o.avoid_lookalikes) for (auto& s : sets) s = without(s, look);
    if (o.length < sets.size() || o.length > 256)
        throw v::Error(v::Errc::BadHeader, "a password is " + std::to_string(sets.size()) + " to 256 characters");
    std::string all;
    for (const auto& s : sets) all += s;
    std::string pw;
    for (const auto& s : sets) pw += s[pick(s.size())];          // one of each kind
    while (pw.size() < o.length) pw += all[pick(all.size())];
    for (std::size_t i = pw.size() - 1; i > 0; --i) std::swap(pw[i], pw[pick(i + 1)]);   // Fisher-Yates
    OPENSSL_cleanse(all.data(), all.size());
    return pw;
}

// ── KeePassXC's CSV export ──────────────────────────────────────────────────
namespace {

// RFC 4180: quoted fields, "" for a quote, newlines inside quotes.
std::vector<std::vector<std::string>> parse_csv(const std::string& text) {
    std::vector<std::vector<std::string>> rows;
    std::vector<std::string> row;
    std::string f;
    bool q = false, any = false;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (q) {
            if (c == '"') {
                if (i + 1 < text.size() && text[i + 1] == '"') { f += '"'; ++i; }
                else q = false;
            } else f += c;
            continue;
        }
        if (c == '"') { q = true; any = true; }
        else if (c == ',') { row.push_back(std::move(f)); f.clear(); any = true; }
        else if (c == '\r') {}
        else if (c == '\n') {
            if (any || !f.empty()) { row.push_back(std::move(f)); rows.push_back(std::move(row)); }
            row.clear(); f.clear(); any = false;
        } else { f += c; any = true; }
    }
    if (q) throw v::Error(v::Errc::BadHeader, "the CSV ends inside a quoted field");
    if (any || !f.empty()) { row.push_back(std::move(f)); rows.push_back(std::move(row)); }
    return rows;
}

}  // namespace

CsvRead read_keepassxc_csv(const fs::path& csv) {
    std::ifstream in(csv, std::ios::binary);
    if (!in) throw v::Error(v::Errc::Io, "cannot read " + csv.string());
    std::string text((std::istreambuf_iterator<char>(in)), {});
    if (text.size() >= 3 && static_cast<unsigned char>(text[0]) == 0xEF) text.erase(0, 3);   // a UTF-8 BOM
    auto rows = parse_csv(text);
    OPENSSL_cleanse(text.data(), text.size());
    if (rows.empty()) throw v::Error(v::Errc::BadHeader, "the CSV is empty");
    std::map<std::string, std::size_t> col;
    for (std::size_t i = 0; i < rows[0].size(); ++i) col[rows[0][i]] = i;
    for (const char* need : {"Title", "Username", "Password"})
        if (!col.count(need))
            throw v::Error(v::Errc::BadHeader, std::string("this is not KeePassXC's CSV (no \"") + need + "\" column)");
    CsvRead r;
    for (std::size_t i = 1; i < rows.size(); ++i) {
        auto& row = rows[i];
        auto at = [&](const char* name) -> std::string {
            const auto it = col.find(name);
            return it != col.end() && it->second < row.size() ? row[it->second] : std::string();
        };
        Login l;
        l.title = at("Title");
        l.username = at("Username");
        l.password = at("Password");
        l.url = at("URL");
        l.notes = at("Notes");
        l.group = at("Group");
        if (l.group == "Root") l.group.clear();
        else if (l.group.rfind("Root/", 0) == 0) l.group.erase(0, 5);
        if (!at("TOTP").empty()) {
            ++r.totp;
            l.notes += std::string(l.notes.empty() ? "" : "\n") + "(KeePassXC held a TOTP code here -- not imported)";
        }
        if (const auto c = at("Created"); !c.empty()) l.created = c;
        r.logins.push_back(std::move(l));
        for (auto& f : row) OPENSSL_cleanse(f.data(), f.size());
    }
    return r;
}

// ── the lease ───────────────────────────────────────────────────────────────
namespace lease {

namespace {

const SecretSchema* schema() {
    static const SecretSchema s = {
        "io.github.example.Samson.PasswordsLease", SECRET_SCHEMA_NONE,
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

void grant(const KeyFile& k, const v::SoftwareKey& key, std::int64_t seconds) {
    if (!(key.public_key() == k.pub)) throw v::Error(v::Errc::Keyring, "that is not the passwords key");
    if (seconds <= 0 || seconds > kSeconds) seconds = kSeconds;
    const std::int64_t until = static_cast<std::int64_t>(std::time(nullptr)) + seconds;
    v::Secret d = key.to_scalar();
    std::string line = "samson-pw-lease-v1 " + std::to_string(until) + " " + v::hex_encode(d.data(), d.size());
    d.wipe();
    const std::string label = "Samson passwords (until " + day(until) + " or logout)";
    GError* e = nullptr;
    // The SESSION collection: in memory only, gone at logout -- never the
    // login keyring, which would carry the lease across a reboot.
    const gboolean ok = secret_password_store_sync(schema(), SECRET_COLLECTION_SESSION, label.c_str(), line.c_str(),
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
    secret_password_free(pw);
    std::istringstream in(line);
    std::string tag, hex;
    std::int64_t until = 0;
    in >> tag >> until >> hex;
    OPENSSL_cleanse(line.data(), line.size());
    auto wipe_hex = [&] { OPENSSL_cleanse(hex.data(), hex.size()); };
    const auto now = static_cast<std::int64_t>(std::time(nullptr));
    if (tag != "samson-pw-lease-v1" || hex.size() != 64 || until > now + kSeconds) {
        wipe_hex();
        clear_fp(fp);
        s.problem = "the passwords lease in GNOME Keyring was not right -- removed";
        return nullptr;
    }
    if (until <= now) {
        wipe_hex();
        clear_fp(fp);
        s.expires = until;
        return nullptr;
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
        s.problem = "the passwords lease did not match the passwords key -- removed";
        return nullptr;
    }
    s.held = true;
    s.expires = until;
    return key;
}

Status status(const KeyFile& k) {
    Status s;
    take(k, &s);
    return s;
}

bool end() {
    GError* e = nullptr;
    const gboolean any = secret_password_clear_sync(schema(), nullptr, &e, nullptr);
    if (e) { g_error_free(e); return false; }
    return any;
}

}  // namespace lease

}  // namespace samson::passwords
