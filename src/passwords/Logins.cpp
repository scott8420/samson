// Logins (M15 CP2, s020): the vault as an undoable store. See Logins.hpp.
#include "passwords/Logins.hpp"

#include "vault/Crypto.hpp"
#include "vault/Error.hpp"

#include <ctime>

namespace samson::passwords {

bool Logins::Value::operator==(const Value& o) const {
    const Login& a = login;
    const Login& b = o.login;
    return a.id == b.id && a.title == b.title && a.username == b.username && a.password == b.password &&
           a.url == b.url && a.notes == b.notes && a.group == b.group && a.protection == b.protection &&
           a.keys == b.keys && a.recovery == b.recovery && a.created == b.created && a.trashed == b.trashed &&
           a.trashed_at == b.trashed_at;      // `modified` is when, not what
}

std::optional<Logins::Value> Logins::get(const Id& id) const {
    if (!m_vault) return std::nullopt;
    auto l = m_vault->get(id);
    if (!l) return std::nullopt;
    return Value{std::move(*l)};
}

void Logins::put(const Id& id, const std::optional<Value>& v) {
    if (m_door && !m_door()) ++m_strays;
    m_error.clear();
    if (!m_vault) { m_error = "the passwords are locked"; return; }
    try {
        if (v) m_vault->put(v->login);
        else m_vault->purge(id);
    } catch (const std::exception& e) {
        m_error = e.what();
    }
}

namespace verbs {

namespace {
std::string checked(Logins& s, const Login& l) {
    if (!s.vault()) return "the passwords are locked";
    try { s.vault()->check(l); } catch (const std::exception& e) { return e.what(); }
    return "";
}
std::string name(const Login& l) { return "“" + (l.title.empty() ? l.url : l.title) + "”"; }
std::string now() {
    std::time_t t = std::time(nullptr);
    std::tm tm{};
    gmtime_r(&t, &tm);
    char b[32];
    std::strftime(b, sizeof b, "%Y-%m-%dT%H:%M:%SZ", &tm);
    return b;
}
}  // namespace

std::string add(LoginsJournal& j, Logins& s, Login l, std::string* id) {
    if (auto why = checked(s, l); !why.empty()) return why;
    l.id = vault::hex_encode(vault::crypto::random_bytes(8));
    l.created = l.modified = now();
    l.trashed = false;
    l.trashed_at.clear();
    const std::string label = "Add " + name(l);
    j.run(label, {l.id}, [&] { s.put(l.id, Logins::Value{l}); });
    if (id) *id = l.id;
    l.wipe();
    return s.last_error();
}

std::string edit(LoginsJournal& j, Logins& s, const Login& l) {
    if (auto why = checked(s, l); !why.empty()) return why;
    auto cur = s.get(l.id);
    if (!cur) return "that login is gone";
    Login n = l;
    n.created = cur->login.created;
    n.trashed = cur->login.trashed;
    n.trashed_at = cur->login.trashed_at;
    n.modified = now();
    cur->login.wipe();
    j.run("Edit " + name(n), {n.id}, [&] { s.put(n.id, Logins::Value{n}); });
    n.wipe();
    return s.last_error();
}

std::string trash(LoginsJournal& j, Logins& s, const std::string& id) {
    auto cur = s.get(id);
    if (!cur) return "that login is gone";
    if (cur->login.trashed) return "";
    Login n = cur->login;
    n.trashed = true;
    n.trashed_at = now();
    j.run("Move " + name(n) + " to Trash", {id}, [&] { s.put(id, Logins::Value{n}); });
    n.wipe();
    cur->login.wipe();
    return s.last_error();
}

std::string restore(LoginsJournal& j, Logins& s, const std::string& id) {
    auto cur = s.get(id);
    if (!cur) return "that login is gone";
    if (!cur->login.trashed) return "";
    Login n = cur->login;
    n.trashed = false;
    n.trashed_at.clear();
    j.run("Put Back " + name(n), {id}, [&] { s.put(id, Logins::Value{n}); });
    n.wipe();
    cur->login.wipe();
    return s.last_error();
}

std::string purge(LoginsJournal& j, Logins& s, const std::string& id) {
    auto cur = s.get(id);
    if (!cur) return "that login is gone";
    if (!cur->login.trashed) return "only a login in the Trash can be deleted for good";
    j.run("Delete " + name(cur->login) + " for Good", {id}, [&] { s.put(id, std::nullopt); });
    cur->login.wipe();
    return s.last_error();
}

std::string import(LoginsJournal& j, Logins& s, std::vector<Login> ls, Vault::ImportResult* out) {
    if (!s.vault()) return "the passwords are locked";
    Vault::ImportResult r;
    std::string err;
    j.run("Import from KeePassXC", {}, [&]() -> std::vector<std::string> {
        try { r = s.vault()->import(std::move(ls)); } catch (const std::exception& e) { err = e.what(); }
        return r.ids;
    });
    if (out) *out = r;
    return err;
}

const std::vector<Verb>& all() {
    static const std::vector<Verb> k = {
        {"add", [](LoginsJournal& j, Logins& s, const std::string&) {
             Login l; l.title = "Verb Test"; l.password = "v"; return add(j, s, l); }},
        {"edit", [](LoginsJournal& j, Logins& s, const std::string& first) {
             auto cur = s.get(first);
             if (!cur) return std::string("no login");
             Login l = cur->login; l.password += "-changed"; l.keys.push_back("5Ci"); return edit(j, s, l); }},
        {"trash", [](LoginsJournal& j, Logins& s, const std::string& first) { return trash(j, s, first); }},
        {"restore", [](LoginsJournal& j, Logins& s, const std::string& first) {
             trash(j, s, first); return restore(j, s, first); }},
        {"purge", [](LoginsJournal& j, Logins& s, const std::string& first) {
             trash(j, s, first); return purge(j, s, first); }},
        {"import", [](LoginsJournal& j, Logins& s, const std::string&) {
             Login a; a.title = "Imported A"; a.password = "a";
             Login b; b.title = "Imported B"; b.password = "b";
             return import(j, s, {a, b}, nullptr); }},
    };
    return k;
}

}  // namespace verbs

}  // namespace samson::passwords
