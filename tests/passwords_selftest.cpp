// samson_passwords_selftest -- passwords (M15, s020), headless, software keys.
//   the generator; the paper-code guard; the passwords key; the vault (sealed
//   to four, opened by each, nothing in the clear); history, trash, purge;
//   find / search / counts; two writers; KeePassXC CSV import.
//   The GNOME Keyring session lease: tests/passwords_e2e.sh (real daemon).
//
//   ./build/samson_passwords_selftest

#include "passwords/Passwords.hpp"
#include "passwords/Logins.hpp"
#include "passwords/Directory.hpp"
#include "vault/Error.hpp"
#include "vault/Recovery.hpp"
#include "vault/Seal.hpp"

#include <algorithm>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <set>
#include <sstream>

namespace pw = samson::passwords;
namespace v = samson::vault;
namespace fs = std::filesystem;
using v::Errc;

namespace {
int g_pass = 0, g_fail = 0;
void check(const std::string& name, bool ok, const std::string& detail = "") {
    if (ok) { ++g_pass; std::cout << "  PASS  " << name; }
    else    { ++g_fail; std::cout << "  FAIL  " << name; }
    if (!detail.empty()) std::cout << "  (" << detail << ")";
    std::cout << "\n";
}
void expect_err(const std::string& name, Errc code, const std::function<void()>& fn) {
    try { fn(); check(name, false, "no error"); }
    catch (const v::Error& e) { check(name, e.code() == code, std::string(v::errc_name(e.code())) + ": " + e.what()); }
    catch (const std::exception& e) { check(name, false, std::string("other: ") + e.what()); }
}
std::string slurp(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(f), {});
}
void put(const fs::path& p, const std::string& s) {
    fs::create_directories(p.parent_path());
    std::ofstream(p, std::ios::binary) << s;
}
pw::Login login(const std::string& title, const std::string& user, const std::string& pass) {
    pw::Login l;
    l.title = title;
    l.username = user;
    l.password = pass;
    l.url = "https://" + title + ".example";
    return l;
}
}  // namespace

int main() {
    std::cout << "samson_passwords_selftest\n";
    const fs::path T = fs::temp_directory_path() / "samson_passwords_selftest";
    fs::remove_all(T);
    fs::create_directories(T);
    const pw::Paths P{T / "passwords"};

    auto ka = v::SoftwareKey::generate(), kb = v::SoftwareKey::generate(), kr = v::SoftwareKey::generate();
    const std::vector<v::Recipient> rs = {{v::KeyKind::Piv, ka->public_key(), "5C NFC"},
                                          {v::KeyKind::Piv, kb->public_key(), "5Ci"},
                                          {v::KeyKind::Recovery, kr->public_key(), "Paper"}};
    const std::string paper = v::recovery::encode(*kr);

    // ── the generator ───────────────────────────────────────────────────────
    std::cout << "generator\n";
    {
        const std::string a = pw::generate();
        check("default: 20 characters", a.size() == 20, std::to_string(a.size()));
        bool lo = false, up = false, di = false, sy = false, look = false;
        for (char c : a) {
            lo |= std::islower(static_cast<unsigned char>(c)) != 0;
            up |= std::isupper(static_cast<unsigned char>(c)) != 0;
            di |= std::isdigit(static_cast<unsigned char>(c)) != 0;
            sy |= std::ispunct(static_cast<unsigned char>(c)) != 0;
        }
        check("one of each kind", lo && up && di && sy);
        std::set<std::string> seen;
        for (int i = 0; i < 2000; ++i) {
            const std::string p = pw::generate();
            seen.insert(p);
            for (char c : std::string("0Oo1lI|`'\"")) look |= p.find(c) != std::string::npos;
        }
        check("2000 made, all different", seen.size() == 2000);
        check("no look-alikes (0 O o 1 l I ...)", !look);
        pw::GenOptions o;
        o.length = 32; o.symbols = false;
        const std::string b = pw::generate(o);
        bool any_sym = false;
        for (char c : b) any_sym |= std::ispunct(static_cast<unsigned char>(c)) != 0;
        check("32, no symbols", b.size() == 32 && !any_sym);
        o = {}; o.lower = o.upper = o.digits = o.symbols = false;
        expect_err("no kinds -> refused", Errc::BadHeader, [&] { pw::generate(o); });
        o = {}; o.length = 3;
        expect_err("shorter than the kinds -> refused", Errc::BadHeader, [&] { pw::generate(o); });
    }

    // ── protection ──────────────────────────────────────────────────────────
    std::cout << "protection\n";
    {
        bool ok = true;
        for (auto p : {pw::Protection::Password, pw::Protection::PasswordAndKey, pw::Protection::Passkey})
            ok = ok && pw::parse_protection(pw::to_string(p)) == p;
        check("round trip", ok);
        check("words", std::string(pw::describe(pw::Protection::PasswordAndKey)) == "Password + YubiKey");
        expect_err("unknown -> refused", Errc::BadHeader, [] { pw::parse_protection("totp"); });
    }

    // ── the paper-code guard ────────────────────────────────────────────────
    std::cout << "paper-code guard\n";
    {
        check("the code as printed", pw::holds_paper_code(paper, kr->public_key()));
        std::string messy;
        for (char c : paper) messy += c == ' ' ? '-' : static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        messy.insert(messy.size() / 2, "\n");
        check("lower case, dashes, split over lines", pw::holds_paper_code(messy, kr->public_key()));
        check("inside other words", pw::holds_paper_code("my backup: " + paper + " (in the safe)", kr->public_key()));
        check("another paper's code: no", !pw::holds_paper_code(paper, ka->public_key()));
        std::string typo = paper;
        typo[0] = typo[0] == 'A' ? 'B' : 'A';
        check("one character off: no", !pw::holds_paper_code(typo, kr->public_key()));
        check("ordinary text: no", !pw::holds_paper_code("correct horse battery staple ABCD EFGH", kr->public_key()));
        pw::Login l = login("bank", "scott", "x");
        l.recovery = "codes: 1111 2222\n" + paper;
        check("field named: recovery codes", pw::paper_code_field(l, {kr->public_key()}) == "recovery codes");
        l.recovery.clear();
        l.notes = paper;
        check("field named: notes", pw::paper_code_field(l, {kr->public_key()}) == "notes");
    }

    // ── the passwords key ───────────────────────────────────────────────────
    std::cout << "passwords key\n";
    {
        const pw::Paths Q{T / "short"};
        const std::vector<v::Recipient> two(rs.begin(), rs.begin() + 2);
        expect_err("two keys only -> refused, no key made", Errc::Policy, [&] { pw::load_or_create_key(Q, two); });
        check("  nothing written", !pw::has_key(Q));
        const auto k = pw::load_or_create_key(P, rs);
        check("made from public keys (no PIN)", pw::has_key(P));
        const auto k2 = pw::load_or_create_key(P, rs);
        check("made once", k2.pub == k.pub);
        bool all = true;
        for (const v::Identity* id : {static_cast<const v::Identity*>(ka.get()), static_cast<const v::Identity*>(kb.get()),
                                      static_cast<const v::Identity*>(kr.get())})
            all = all && pw::open_key(k, {id})->public_key() == k.pub;
        check("its private half opens with each YubiKey and the paper", all);
        check("recipient stanza is catalog-p256 (never counted)", pw::recipient(k).kind == v::KeyKind::Catalog);
        const std::string j = slurp(P.key());
        check("key file says what it is", j.find("passwords key") != std::string::npos);
    }

    const auto K = pw::load_key(P);
    auto pk = pw::open_key(K, {ka.get()});

    // ── the vault ───────────────────────────────────────────────────────────
    std::cout << "vault\n";
    std::string gmail;
    {
        auto vt = pw::Vault::open(P, *pk, rs);
        check("empty at first", vt.list().empty());
        pw::Login g = login("Gmail", "scott@example.com", "hunter2-SECRET-xyzzy");
        g.group = "Email";
        g.protection = pw::Protection::PasswordAndKey;
        g.keys = {"5C NFC"};
        g.notes = "the main one";
        gmail = vt.add(g);
        check("added, id 16 hex", gmail.size() == 16);
        const auto got = vt.get(gmail);
        check("read back", got && got->password == "hunter2-SECRET-xyzzy" && got->keys.size() == 1 &&
                               got->protection == pw::Protection::PasswordAndKey && !got->created.empty());
        const std::string disk = slurp(P.db());
        check("on disk: no password, no name", disk.find("hunter2") == std::string::npos &&
                                                   disk.find("Gmail") == std::string::npos && disk.size() > 100);
        std::istringstream h(disk, std::ios::binary);
        const auto st = v::inspect(h);
        check("sealed to four, the passwords key last", st.size() == 4 && st[3].type == "catalog-p256" &&
                                                            st[3].fp_hex == K.pub.fingerprint_hex());
    }
    {
        bool all = true;
        for (const v::Identity* id : {static_cast<const v::Identity*>(ka.get()), static_cast<const v::Identity*>(kb.get()),
                                      static_cast<const v::Identity*>(kr.get()), static_cast<const v::Identity*>(pk.get())}) {
            auto vt = pw::Vault::open(P, *id, rs);
            all = all && vt.list().size() == 1;
        }
        check("opens with each YubiKey, the paper, the passwords key", all);
        auto stranger = v::SoftwareKey::generate();
        expect_err("a stranger key -> no", Errc::NoKey, [&] { pw::Vault::open(P, *stranger, rs); });
    }

    std::cout << "never the paper code\n";
    {
        auto vt = pw::Vault::open(P, *pk, rs);
        const std::string before = slurp(P.db());
        pw::Login bad = login("Safe", "me", paper);
        expect_err("password = the paper code -> refused", Errc::Policy, [&] { vt.add(bad); });
        bad.password = "fine";
        bad.recovery = "backup codes\n" + paper;
        expect_err("recovery codes hold it -> refused", Errc::Policy, [&] { vt.add(bad); });
        check("nothing saved", slurp(P.db()) == before && vt.list().size() == 1);
        auto g = *vt.get(gmail);
        g.notes = "paper: " + paper;
        expect_err("an edit that adds it -> refused", Errc::Policy, [&] { vt.update(g); });
        check("  the login unchanged", vt.get(gmail)->notes == "the main one");
        pw::Login none;
        expect_err("no title and no URL -> refused", Errc::BadHeader, [&] { vt.add(none); });
    }

    std::cout << "history, trash\n";
    {
        auto vt = pw::Vault::open(P, *pk, rs);
        auto g = *vt.get(gmail);
        g.password = "new-pass-2026";
        g.keys = {"5C NFC", "5Ci"};
        vt.update(g);
        auto h = vt.history(gmail);
        bool old_pw = false, old_keys = false, created = false;
        for (const auto& c : h) {
            old_pw |= c.field == "password" && c.old_value == "hunter2-SECRET-xyzzy";
            old_keys |= c.field == "keys" && c.old_value == "[\"5C NFC\"]";
            created |= c.field == "created";
        }
        check("the old password kept in history", old_pw);
        check("the keys change kept", old_keys);
        check("created noted", created);
        const auto n = h.size();
        vt.update(g);
        check("an update that changes nothing adds nothing", vt.history(gmail).size() == n);
        check("password now the new one", vt.get(gmail)->password == "new-pass-2026");
        vt.trash(gmail);
        check("trashed: not listed", vt.list().empty() && vt.list(true).size() == 1);
        check("  not found by search", vt.search("gmail").empty());
        vt.restore(gmail);
        check("restored", vt.list().size() == 1 && !vt.get(gmail)->trashed);
    }

    std::cout << "find, search, counts\n";
    std::string bank;
    {
        auto vt = pw::Vault::open(P, *pk, rs);
        pw::Login b = login("Bank", "scott", "b-pass");
        b.group = "Money";
        bank = vt.add(b);
        pw::Login gh = login("GitHub", "scott8420", "g-pass");
        gh.protection = pw::Protection::Passkey;
        gh.keys = {"5C NFC", "5Ci"};
        gh.recovery = "aaaa-bbbb\ncccc-dddd";
        vt.add(gh);
        pw::Login b2 = login("Bank", "spouse", "c-pass");
        const std::string bank2 = vt.add(b2);
        check("find by title (case)", vt.find("github").title == "GitHub");
        check("find by id prefix", vt.find(bank.substr(0, 6)).id == bank);
        expect_err("two called Bank -> use the id", Errc::Io, [&] { vt.find("bank"); });
        expect_err("none called Nope", Errc::Io, [&] { vt.find("Nope"); });
        check("search: every word", vt.search("bank spouse").size() == 1 && vt.search("money").size() == 1);
        check("search: by URL", vt.search("github.example").size() == 1);
        const auto c = vt.counts();
        check("counts: 4 logins, 2 password only, 1 + key, 1 passkey",
              c.logins == 4 && c.password_only == 2 && c.with_key == 1 && c.passkey == 1,
              std::to_string(c.logins) + "/" + std::to_string(c.password_only) + "/" + std::to_string(c.with_key) +
                  "/" + std::to_string(c.passkey));
        check("counts: no YubiKey login with one key; Gmail has no recovery codes", c.one_key == 0 && c.no_recovery == 1);
        vt.purge(bank2);
        check("purged: gone, with its history", !vt.get(bank2) && vt.history(bank2).empty());
    }

    std::cout << "two writers\n";
    {
        auto a = pw::Vault::open(P, *pk, rs);
        auto b = pw::Vault::open(P, *ka, rs);     // opened before a's write
        a.add(login("Amazon", "scott", "a1"));
        b.add(login("Apple", "scott", "a2"));
        auto c = pw::Vault::open(P, *kr, rs);
        check("both writes kept", c.list().size() == 5, std::to_string(c.list().size()));
    }

    std::cout << "KeePassXC import\n";
    {
        const fs::path csv = T / "export.csv";
        put(csv, "\xEF\xBB\xBF\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\",\"TOTP\",\"Icon\",\"Last Modified\",\"Created\"\n"
                 "\"Root/Internet\",\"Forum\",\"scott\",\"p,a\"\"ss\",\"https://forum.example\",\"line one\nline two\",\"\",\"0\",\"2024-01-01T00:00:00Z\",\"2023-05-05T00:00:00Z\"\n"
                 "\"Root\",\"Gmail\",\"scott@example.com\",\"x\",\"https://Gmail.example\",\"\",\"\",\"0\",\"\",\"\"\n"
                 "\"Root/Money\",\"Broker\",\"s\",\"y\",\"\",\"\",\"otpauth://totp/x\",\"0\",\"\",\"\"\n"
                 "\"Root\",\"Danger\",\"s\",\"" + paper + "\",\"\",\"\",\"\",\"0\",\"\",\"\"\n");
        const auto r = pw::read_keepassxc_csv(csv);
        check("4 rows read", r.logins.size() == 4, std::to_string(r.logins.size()));
        check("quotes, comma, newline kept", r.logins.size() > 0 && r.logins[0].password == "p,a\"ss" &&
                                                 r.logins[0].notes == "line one\nline two");
        check("Root/ taken off the group", r.logins.size() > 1 && r.logins[0].group == "Internet" && r.logins[1].group.empty());
        check("created date kept", r.logins[0].created == "2023-05-05T00:00:00Z");
        check("TOTP counted, noted, not kept", r.totp == 1 && r.logins[2].notes.find("TOTP") != std::string::npos);
        auto vt = pw::Vault::open(P, *pk, rs);
        const auto before = vt.list().size();
        const auto ir = vt.import(r.logins);
        check("2 added, Gmail skipped (same place), Danger refused", ir.added == 2 && ir.skipped == 1 && ir.refused == 1,
              std::to_string(ir.added) + "/" + std::to_string(ir.skipped) + "/" + std::to_string(ir.refused));
        check("  the refusal says why", !ir.notes.empty() && ir.notes[0].find("paper code") != std::string::npos);
        check("  list grew by 2", vt.list().size() == before + 2);
        const auto again = vt.import(pw::read_keepassxc_csv(csv).logins);
        check("again: nothing new", again.added == 0 && again.skipped == 3 && again.refused == 1);
        put(T / "other.csv", "a,b,c\n1,2,3\n");
        expect_err("not KeePassXC's CSV -> refused", Errc::BadHeader, [&] { pw::read_keepassxc_csv(T / "other.csv"); });
        put(T / "open.csv", "\"Title\",\"Username\",\"Password\"\n\"x,y\n");
        expect_err("a quote never closed -> refused", Errc::BadHeader, [&] { pw::read_keepassxc_csv(T / "open.csv"); });
    }

    std::cout << "undo (CP2: the page's verbs)\n";
    {
        auto vt = pw::Vault::open(P, *pk, rs);
        pw::Logins store;
        store.set_vault(&vt);
        pw::LoginsJournal j(store);
        store.set_door([&j] { return j.open(); });
        auto snapshot = [&] {
            std::vector<std::pair<std::string, pw::Logins::Value>> all;
            for (bool t : {false, true})
                for (auto& l : vt.list(t)) all.push_back({l.id, pw::Logins::Value{l}});
            std::sort(all.begin(), all.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
            return all;
        };
        auto same = [](const auto& a, const auto& b) {
            if (a.size() != b.size()) return false;
            for (std::size_t i = 0; i < a.size(); ++i) if (a[i].first != b[i].first || !(a[i].second == b[i].second)) return false;
            return true;
        };
        const std::string first = vt.find("GitHub").id;
        for (const auto& v : pw::verbs::all()) {
            const auto before = snapshot();
            j.clear();
            const std::string err = v.run(j, store, first);
            const auto after = snapshot();
            const std::size_t n = j.size();
            check("verb " + v.name + ": done, " + std::to_string(n) + " step(s)", err.empty() && n > 0 && (v.name == "restore" || !same(before, after)), err);
            for (std::size_t i = 0; i < n; ++i) j.undo();
            check("  undo puts it all back exactly", same(snapshot(), before));
            if (v.name == "edit")
                check("  the undo kept the edited password in history", [&] {
                    for (const auto& h : vt.history(first))
                        if (h.field == "password" && h.old_value.find("-changed") != std::string::npos) return true;
                    return false; }());
            for (std::size_t i = 0; i < n; ++i) j.redo();
            const auto redone = snapshot();
            bool ids_same = redone.size() == after.size();
            for (std::size_t i = 0; ids_same && i < redone.size(); ++i) ids_same = redone[i].first == after[i].first;
            check("  redo does it again", ids_same && same(redone, after));
            for (std::size_t i = 0; i < n; ++i) j.undo();
        }
        check("every write went through the journal (no strays)", store.strays() == 0, std::to_string(store.strays()));
        pw::Login bad = login("Paper", "me", paper);
        const auto steps = j.size();
        const std::string why = pw::verbs::add(j, store, bad);
        check("a refused save is no step", !why.empty() && j.size() == steps, why);
        expect_err("put outside the journal still guards", Errc::Policy, [&] { bad.id = "0123456789abcdef"; vt.put(bad); });
    }

    std::cout << "the 2fa.directory snapshot (CP3)\n";
    {
        const auto& d = pw::Directory::builtin();
        check("built in: thousands of sites, ~200 take a key", d.size() > 2000 && d.takes_key() > 150,
              std::to_string(d.size()) + " / " + std::to_string(d.takes_key()));
        check("host_of", pw::host_of("https://www.Mail.Google.com:443/x?y") == "mail.google.com" &&
                             pw::host_of("github.com") == "github.com");
        auto g = d.find("https://mail.google.com/mail/u/0");
        check("Gmail: takes a key, with its instructions", g && g->takes_key && g->name == "Gmail" && !g->how.empty());
        auto a = d.find("https://accounts.google.com/signin");
        check("accounts.google.com -> a Google site that takes a key", a && a->takes_key);
        auto gh = d.find("github.com");
        check("GitHub (a bare host) takes a key", gh && gh->takes_key);
        auto am = d.find("https://www.amazon.com/ap/signin");
        check("Amazon: listed, no security key", am && !am->takes_key);
        auto uk = d.find("https://www.amazon.co.uk/");
        check("amazon.co.uk: the same entry (additional domains)", uk && uk->name == "Amazon");
        check("an unknown site: nothing", !d.find("https://no-such-site-samson.example/"));
        check("no URL: nothing", !d.find("") && !d.find("localhost"));
    }

    fs::remove_all(T);
    std::cout << "\n" << g_pass << " passed, " << g_fail << " failed\n";
    return g_fail ? 1 : 0;
}
