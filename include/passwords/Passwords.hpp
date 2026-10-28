#pragma once
// Passwords (M15, s020). Scott's logins, in Samson instead of KeePassXC,
// under the same keys as everything else -- and a record of how far each
// site has moved onto his YubiKeys. FORMAT.md "Passwords".
//
//   $XDG_DATA_HOME/samson/passwords/        (SAMSON_PASSWORDS_DIR overrides)
//     passwords-key.json    clear: the passwords key's public half + its
//                           private half SEALED to the YubiKeys + paper
//     passwords.db.smsn     the SQLite vault, sealed; only ever opened in RAM
//
// The db is sealed to the three keys AND the passwords key (stanza
// `catalog-p256`: a Samson-internal software key, never counted by the seal
// policy or the pin). The lease -- the passwords key in GNOME Keyring's
// in-memory SESSION collection, 24 hours at most -- reads and writes it; a
// YubiKey or the paper always does.
//
// Never in the vault: Samson's own paper code (Scott, s020). Every save
// checks every field for it and refuses.
#include "vault/Keys.hpp"

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

struct sqlite3;

namespace samson::passwords {

struct Paths {
    std::filesystem::path dir;
    std::filesystem::path key() const { return dir / "passwords-key.json"; }
    std::filesystem::path db() const  { return dir / "passwords.db.smsn"; }
};
Paths default_paths();       // SAMSON_PASSWORDS_DIR > $XDG_DATA_HOME/samson/passwords

// ── a login ─────────────────────────────────────────────────────────────────
// How the site is protected -- the YubiKey adoption ladder.
enum class Protection { Password, PasswordAndKey, Passkey };
const char* to_string(Protection p);            // "password" | "password+key" | "passkey"
Protection parse_protection(std::string_view s);   // throws Errc::BadHeader otherwise
const char* describe(Protection p);             // "Password only" | "Password + YubiKey" | "Passkey on a YubiKey"

struct Login {
    std::string id;              // 16 hex, random
    std::string title;           // "Gmail"
    std::string username;
    std::string password;
    std::string url;
    std::string notes;
    std::string group;           // "Email", "Bank" -- "" = none
    Protection protection = Protection::Password;
    std::vector<std::string> keys;   // YubiKeys registered at the site, by label ("5C NFC", "5Ci")
    std::string recovery;        // the site's recovery codes, as Scott pasted them
    std::string created, modified;   // ISO 8601 UTC
    bool trashed = false;
    std::string trashed_at;
    void wipe();                 // cleanses the secret fields
};

// One change of one field. Old passwords live here -- sealed like the rest.
struct Change {
    std::string at;              // ISO 8601 UTC
    std::string field;           // "password", "username", ... "created", "trashed", "restored"
    std::string old_value;       // "" for an event
};

struct Counts {
    std::size_t logins = 0, trashed = 0;
    std::size_t password_only = 0, with_key = 0, passkey = 0;
    std::size_t one_key = 0;           // a YubiKey protects it, but only ONE is registered
    std::size_t no_recovery = 0;       // a YubiKey protects it, no recovery codes saved
};

// ── the paper-code guard ────────────────────────────────────────────────────
// True if `text` holds the paper code of `paper` anywhere -- spaced, dashed,
// split over lines, lower case. Nothing is stored to check with: each run of
// 56 code characters is decoded and its key compared.
bool holds_paper_code(std::string_view text, const vault::PublicKey& paper);
// The field of `l` that holds a paper code of any of `papers`, or "".
std::string paper_code_field(const Login& l, const std::vector<vault::PublicKey>& papers);

// ── the passwords key ───────────────────────────────────────────────────────
struct KeyFile {
    vault::PublicKey pub;
    std::string created;
    vault::Bytes sealed_private;
};
bool has_key(const Paths& p);
KeyFile load_key(const Paths& p);
KeyFile load_or_create_key(const Paths& p, const std::vector<vault::Recipient>& rs);
vault::Recipient recipient(const KeyFile& k);
std::unique_ptr<vault::SoftwareKey> open_key(const KeyFile& k, const std::vector<const vault::Identity*>& ids);

// ── the vault ───────────────────────────────────────────────────────────────
class Vault {
public:
    // Opens passwords.db.smsn in RAM (or an empty one). `reader` is the
    // leased passwords key, a YubiKey or the paper; `rs` the keyring's three.
    static Vault open(const Paths& p, const vault::Identity& reader, const std::vector<vault::Recipient>& rs);
    Vault(Vault&&) noexcept;
    Vault& operator=(Vault&&) noexcept;
    ~Vault();

    // Every word (case-insensitive) in title / username / url / group /
    // notes. Title order. Trashed ones only with `trashed`.
    std::vector<Login> list(bool trashed = false) const;
    std::vector<Login> search(const std::string& q) const;
    std::optional<Login> get(const std::string& id) const;
    // An id, an id prefix (4+), or a title (case-insensitive) -- exactly one.
    // Throws Errc::Io naming why (none / several).
    Login find(const std::string& what, bool trashed_too = false) const;
    std::vector<Change> history(const std::string& id) const;   // newest first
    void refresh();      // re-read from disk (a terminal or another window may have written)
    Counts counts() const;

    // Writes: each re-reads the db under the folder lock, changes it, seals
    // it again. All refuse a login holding the paper code (Errc::Policy).
    std::string add(Login l);                       // returns the id
    void update(const Login& l);                    // every changed field -> history
    void trash(const std::string& id);              // Samson Trash first
    void restore(const std::string& id);
    void purge(const std::string& id);              // gone, with its history
    // s020 CP2 (undo): write `l` back EXACTLY as given -- created, modified,
    // trashed and all; a login not there is inserted under its id. Changed
    // fields still go to history (an undo never loses an old password).
    void put(const Login& l);
    // The checks every write makes (the paper code; a title or URL), without
    // writing -- the window asks before it starts a step. Throws as add().
    void check(const Login& l) const { guard(l); }
    // KeePassXC import: the same title + username + url is skipped.
    struct ImportResult { std::size_t added = 0, skipped = 0, refused = 0, totp = 0; std::vector<std::string> notes;
                          std::vector<std::string> ids; };   // the logins it made
    ImportResult import(std::vector<Login> ls);

private:
    Vault() = default;
    void load_db();
    void reload();
    void save();
    void guard(const Login& l) const;
    Paths m_p;
    const vault::Identity* m_reader = nullptr;
    std::vector<vault::Recipient> m_rs;    // three keys + the passwords key
    std::vector<vault::PublicKey> m_papers;
    sqlite3* m_db = nullptr;
};

// ── making a password ───────────────────────────────────────────────────────
struct GenOptions {
    std::size_t length = 20;
    bool lower = true, upper = true, digits = true, symbols = true;
    bool avoid_lookalikes = true;   // no 0 O o 1 l I | ` ' "
};
std::string generate(const GenOptions& o = {});   // at least one of each class asked for

// ── KeePassXC's CSV export ──────────────────────────────────────────────────
// Columns by header name: Group, Title, Username, Password, URL, Notes, TOTP.
// "Root/" is taken off the group. A TOTP field is counted, not kept (the
// row's `notes` say so -- Scott keeps none). Throws Errc::BadHeader.
struct CsvRead { std::vector<Login> logins; std::size_t totp = 0; };
CsvRead read_keepassxc_csv(const std::filesystem::path& csv);

// ── the lease: the passwords key in GNOME Keyring's SESSION collection ─────
// Gone at logout (the session collection lives in memory) and after 24 h
// (the expiry rides inside the secret), whichever comes first.
namespace lease {
constexpr std::int64_t kSeconds = 24 * 3600;
struct Status { bool held = false; std::int64_t expires = 0; std::string problem; };
void grant(const KeyFile& k, const vault::SoftwareKey& key, std::int64_t seconds = kSeconds);
std::unique_ptr<vault::SoftwareKey> take(const KeyFile& k, Status* st = nullptr);
Status status(const KeyFile& k);
bool end();
}  // namespace lease

}  // namespace samson::passwords
