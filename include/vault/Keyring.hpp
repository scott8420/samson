#pragma once
// The keyring: the PUBLIC halves of Scott's three keys, plus where each
// private half lives. Sealing reads only this file; no key, no touch.
//
//   ~/.config/samson/keyring.json   (0600, written atomically)
//
// Nothing secret is in it. What matters is that nobody swaps a key in it:
// a replaced public key means future seals go to someone else. s018: the
// hooks below let the app pin it (catalog/KeyPin.hpp) -- vault itself stays
// free of GNOME Keyring.

#include "vault/Keys.hpp"

#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace samson::vault {

struct KeyEntry {
    KeyKind     kind;
    std::string label;      // "5C NFC", "5Ci", "Paper"
    std::string serial;     // YubiKey serial; empty for the paper key
    PublicKey   key;
    std::string added;      // YYYY-MM-DD
};

class Keyring {
public:
    static std::filesystem::path default_path();     // $XDG_CONFIG_HOME/samson/keyring.json
    static Keyring load(const std::filesystem::path& p);   // missing file -> empty keyring
    void save(const std::filesystem::path& p) const;

    const std::vector<KeyEntry>& entries() const { return m_e; }
    void add(KeyEntry e);                            // throws Errc::Keyring on a duplicate key
    bool remove(const std::string& fp_hex);
    void insert(std::size_t at, KeyEntry e);         // at > size: append (undo puts a key back in place)
    std::size_t index_of(const std::string& fp_hex) const;   // npos if absent
    const KeyEntry* find(const PublicKey& k) const;
    std::vector<Recipient> recipients() const;
private:
    std::vector<KeyEntry> m_e;
};

// s018 (keyring integrity): set once per process by keypin::install().
// `loaded` after every Keyring::load (a missing file too), `saved` after
// every Keyring::save, `guard` inside check_policy -- every seal's door --
// and throws Errc::Policy for a recipient that is not pinned. The first two
// never stop a load or a save (their problems are theirs to report).
struct KeyringHooks {
    std::function<void(const Keyring&, const std::filesystem::path&)> loaded, saved;
    std::function<void(const std::vector<Recipient>&)>                guard;
};
void set_keyring_hooks(KeyringHooks h);
const KeyringHooks& keyring_hooks();

}  // namespace samson::vault
