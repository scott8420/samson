#pragma once
// Logins -- the passwords vault as an undoable store, for the Passwords page
// (M15 CP2, s020). GTK-free. Id = the login's id; Value = the whole login,
// trashed or not, so undoing a Move to Trash, an edit, an add, an import or
// even a Delete for Good puts it back exactly (a purged login comes back
// without its history -- that went with it).
//
// put() WRITES THROUGH (re-sealing the vault); a refusal or a disk error never
// throws through the journal -- last_error() says what was not written. The
// verbs check first (Vault::check), so a refused save is no step at all.
#include "core/Undo.hpp"
#include "passwords/Passwords.hpp"

#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace samson::passwords {

class Logins {
public:
    using Id = std::string;
    struct Value {
        Login login;
        bool operator==(const Value& o) const;
    };

    void set_vault(Vault* v) { m_vault = v; }
    Vault* vault() const { return m_vault; }

    std::optional<Value> get(const Id& id) const;
    void put(const Id& id, const std::optional<Value>& v);

    const std::string& last_error() const { return m_error; }
    void set_door(std::function<bool()> open) { m_door = std::move(open); }
    int  strays() const { return m_strays; }

private:
    Vault*                m_vault = nullptr;
    std::string           m_error;
    int                   m_strays = 0;
    std::function<bool()> m_door;
};

using LoginsJournal = core::Journal<Logins>;

namespace verbs {
// Each: "" = done (or nothing to do), else why not -- in plain words, nothing
// written. `id` gets the new login's id (add).
std::string add(LoginsJournal& j, Logins& s, Login l, std::string* id = nullptr);
std::string edit(LoginsJournal& j, Logins& s, const Login& l);
std::string trash(LoginsJournal& j, Logins& s, const std::string& id);
std::string restore(LoginsJournal& j, Logins& s, const std::string& id);
std::string purge(LoginsJournal& j, Logins& s, const std::string& id);
std::string import(LoginsJournal& j, Logins& s, std::vector<Login> ls, Vault::ImportResult* out);

struct Verb {
    std::string name;
    std::function<std::string(LoginsJournal&, Logins&, const std::string& first)> run;
};
const std::vector<Verb>& all();   // every verb the page offers -- the selftest walks them
}  // namespace verbs

}  // namespace samson::passwords
