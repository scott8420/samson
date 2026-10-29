// samson-host -- Samson's passwords for Brave (M15 CP5, s020). A native
// messaging host: Brave starts it for Samson's extension and talks to it on
// stdin / stdout (each message: a 4-byte length, then JSON).
//
//   {"cmd":"status"}                     -> {"ok":true,"unlocked":true,"until":1793..}
//   {"cmd":"find","url":"https://…"}     -> {"ok":true,"logins":[{"id","title","username"}]}
//                                           the logins for THAT website only; never a password
//   {"cmd":"get","id":"…","url":"https://…"}
//                                        -> {"ok":true,"username","password"} -- only when the
//                                           login belongs to the url's website (checked here,
//                                           not trusted to the extension)
//   {"cmd":"open"}                       -> Samson's Passwords page (to unlock), via D-Bus
//
// Never a PIN: it reads under the lease Samson's Unlock… made (24 h or
// logout); locked -> {"ok":false,"locked":true}. Read-only. Only Samson's
// own extension may call it (Brave passes the caller; checked). Logs
// nothing. A page served over http (not https, not this computer) gets
// nothing: a password must not travel in the clear.
#include "passwords/Directory.hpp"
#include "passwords/Passwords.hpp"
#include "vault/Error.hpp"
#include "vault/Keyring.hpp"

#include <gio/gio.h>
#include <json.hpp>
#include <openssl/crypto.h>

#include <cstdint>
#include <cstdio>
#include <iostream>
#include <string>

namespace pw = samson::passwords;
namespace v = samson::vault;
using nlohmann::json;

namespace {

const char* kOrigin = "chrome-extension://fkkmjhgnmkkedakphpnahpkgcodhidph/";
constexpr std::uint32_t kMaxIn = 64 * 1024;

bool read_message(std::string& out) {
    std::uint32_t n = 0;
    if (std::fread(&n, 4, 1, stdin) != 1) return false;          // Brave closed the pipe
    if (n == 0 || n > kMaxIn) return false;
    out.resize(n);
    return std::fread(out.data(), 1, n, stdin) == n;
}

void write_message(const json& j) {
    std::string s = j.dump();
    const auto n = static_cast<std::uint32_t>(s.size());
    std::fwrite(&n, 4, 1, stdout);
    std::fwrite(s.data(), 1, s.size(), stdout);
    std::fflush(stdout);
    OPENSSL_cleanse(s.data(), s.size());
}

json fail(const std::string& why) { return {{"ok", false}, {"error", why}}; }

bool site_matches(const std::string& host, const std::string& site) {
    if (host.empty() || site.empty()) return false;
    if (host == site) return true;
    return host.size() > site.size() && host.compare(host.size() - site.size() - 1, site.size() + 1, "." + site) == 0;
}

// A login belongs to the page when both are on the same base domain: Google
// signs in at accounts.google.com for a login saved as mail.google.com.
bool belongs(const pw::Login& l, const std::string& page_host) {
    const std::string h = pw::host_of(l.url);
    if (h.empty()) return false;
    if (site_matches(page_host, h) || site_matches(h, page_host)) return true;
    return pw::base_domain(h) == pw::base_domain(page_host);
}

bool secure_page(const std::string& url, const std::string& host) {
    if (url.rfind("https://", 0) == 0) return true;
    return url.rfind("http://", 0) == 0 && (host == "localhost" || host == "127.0.0.1" || host == "[::1]");
}

struct Session {
    std::unique_ptr<v::SoftwareKey> key;
    std::unique_ptr<pw::Vault> vault;
    std::int64_t until = 0;
};

// The vault under the lease, read fresh for each message (a lock in Samson,
// or the tile's Lock All, must count at once).
bool open(Session& s) {
    s = {};
    const auto p = pw::default_paths();
    if (!pw::has_key(p)) return false;
    const auto k = pw::load_key(p);
    pw::lease::Status st;
    s.key = pw::lease::take(k, &st);
    if (!s.key) return false;
    s.until = st.expires;
    const auto ring = v::Keyring::load(v::Keyring::default_path());
    s.vault = std::make_unique<pw::Vault>(pw::Vault::open(p, *s.key, ring.recipients()));
    return true;
}

json locked() {
    return {{"ok", false}, {"locked", true},
            {"error", "Samson's passwords are locked -- unlock them in Samson (Passwords, Ctrl+0)."}};
}

json handle(const json& m) {
    const std::string cmd = m.value("cmd", "");
    if (cmd == "open") {
        // Samson's own action, as the tile does it: D-Bus activation starts it if needed.
        GError* e = nullptr;
        GDBusConnection* bus = g_bus_get_sync(G_BUS_TYPE_SESSION, nullptr, &e);
        if (!bus) { std::string w = e ? e->message : "no session bus"; g_clear_error(&e); return fail(w); }
        GVariant* r = g_dbus_connection_call_sync(bus, "io.github.example.Samson", "/io/github/example/Samson",
                                                  "org.freedesktop.Application", "ActivateAction",
                                                  g_variant_new("(sava{sv})", "passwords", nullptr, nullptr),
                                                  nullptr, G_DBUS_CALL_FLAGS_NONE, 5000, nullptr, &e);
        g_object_unref(bus);
        if (!r) { std::string w = e ? e->message : "?"; g_clear_error(&e); return fail("Samson did not open: " + w); }
        g_variant_unref(r);
        return {{"ok", true}};
    }
    Session s;
    if (!open(s)) return locked();
    if (cmd == "status") return {{"ok", true}, {"unlocked", true}, {"until", s.until}};

    const std::string url = m.value("url", "");
    const std::string host = pw::host_of(url);
    if (host.empty()) return fail("no website in that tab");
    if (!secure_page(url, host)) return fail("This page is not secure (http) -- Samson fills only https pages.");

    if (cmd == "find") {
        json out = json::array();
        for (auto& l : s.vault->list(false)) {
            if (belongs(l, host)) out.push_back({{"id", l.id}, {"title", l.title}, {"username", l.username}});
            l.wipe();
        }
        json r = {{"ok", true}, {"site", host}, {"logins", out}};
        if (const auto d = pw::Directory::builtin().find(url); d && d->takes_key) r["takes_key"] = true;
        return r;
    }
    if (cmd == "get") {
        auto l = s.vault->get(m.value("id", ""));
        if (!l || l->trashed) return fail("that login is not in Samson any more");
        if (!belongs(*l, host)) { l->wipe(); return fail("that login is not for this website -- not filled"); }
        json r = {{"ok", true}, {"username", l->username}, {"password", l->password}};
        l->wipe();
        return r;
    }
    return fail("unknown request");
}

}  // namespace

int main(int argc, char** argv) {
    // Brave starts us with the caller's origin as the first argument.
    if (argc < 2 || std::string(argv[1]) != kOrigin) {
        std::cerr << "samson-host: only Samson's own extension may use this\n";
        return 1;
    }
    std::string in;
    while (read_message(in)) {
        json reply;
        try {
            reply = handle(json::parse(in));
        } catch (const std::exception& e) {
            reply = fail(e.what());
        }
        OPENSSL_cleanse(in.data(), in.size());
        write_message(reply);
        if (reply.contains("password")) {
            std::string& p = reply["password"].get_ref<std::string&>();
            OPENSSL_cleanse(p.data(), p.size());
        }
    }
    return 0;
}
