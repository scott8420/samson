#pragma once
// Ring -- the keyring (vault::Keyring, ~/.config/samson/keyring.json) as an
// undoable store, for the Keys page (s008). GTK-free. Id = the key's
// fingerprint, Value = the whole entry + its place, so undoing a Remove puts
// the key back where it was, label and date and all.
//
// put() WRITES THROUGH to disk (like Boxes); a disk error never throws
// through the journal -- last_error() says what could not be written.
//
// Only the KEYRING is journaled. What a YubiKey holds (its PIN, the key made
// in slot 9d) is the YubiKey's, not Samson's: undoing an Add takes the key
// out of the keyring and leaves it on the YubiKey, where Add puts it back.

#include "core/Undo.hpp"
#include "vault/Keyring.hpp"

#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace samson::core {

class Ring {
public:
    using Id = std::string;
    struct Value {
        vault::KeyEntry entry;
        std::size_t     order = 0;
        bool operator==(const Value& o) const {
            return order == o.order && entry.kind == o.entry.kind && entry.label == o.entry.label &&
                   entry.serial == o.entry.serial && entry.key == o.entry.key && entry.added == o.entry.added;
        }
    };

    explicit Ring(std::filesystem::path file = vault::Keyring::default_path()) : m_file(std::move(file)) {}

    void load();                                        // not a step: what is on disk
    const std::string& load_error() const { return m_load_error; }
    const vault::Keyring& keyring() const { return m_ring; }

    std::optional<Value> get(const Id& id) const;
    void put(const Id& id, const std::optional<Value>& v);

    std::vector<Id> ids() const;                        // in keyring order
    const std::string& last_error() const { return m_error; }

    void set_door(std::function<bool()> open) { m_door = std::move(open); }
    int  strays() const { return m_strays; }

private:
    void save();
    std::filesystem::path   m_file;
    vault::Keyring          m_ring;
    std::string             m_load_error, m_error;
    int                     m_strays = 0;
    std::function<bool()>   m_door;
};

using RingJournal = Journal<Ring>;

namespace ring {
// Verbs -- the only writers. A no-change is no step and returns false.
// add: refuses a key already there, and a second paper key (one paper key;
// replacing it is Remove then Add).
bool add(RingJournal& j, Ring& r, const vault::KeyEntry& e);
bool remove(RingJournal& j, Ring& r, const std::string& fp_hex);
std::string describe(const vault::KeyEntry& e);        // "YubiKey 5Ci" / "the paper key"

struct Verb {
    std::string name;
    std::function<void(RingJournal&, Ring&, const std::string& first)> run;
};
const std::vector<Verb>& verbs();
}  // namespace ring

}  // namespace samson::core
