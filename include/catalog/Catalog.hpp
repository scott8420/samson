#pragma once
// The catalog (M8, s012). What was sealed, where it went, and -- for a
// folder or an archive -- what is inside, so Scott can find and peek
// without the YubiKey each time. Never file contents (FORMAT.md "Catalog").
//
//   $XDG_DATA_HOME/samson/catalog/          (SAMSON_CATALOG_DIR overrides)
//     catalog-key.json      clear: the catalog key's public half + its
//                           private half SEALED to the YubiKeys + paper
//     inbox/*.entry.smsn    one per seal, written by whoever sealed -- no PIN
//     catalog.db.smsn       the SQLite catalog, sealed; only ever opened in RAM
//
// Entries and the db are sealed to the three keys AND the catalog key: the
// lease (catalog key in GNOME Keyring) reads them, a YubiKey or the paper
// still does if the lease key is ever lost.
#include "vault/Keys.hpp"

#include <cstdint>
#include <filesystem>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

struct sqlite3;

namespace samson::catalog {

struct Paths {
    std::filesystem::path dir;
    std::filesystem::path key() const   { return dir / "catalog-key.json"; }
    std::filesystem::path inbox() const { return dir / "inbox"; }
    std::filesystem::path db() const    { return dir / "catalog.db.smsn"; }
};
Paths default_paths();

// ── an entry ────────────────────────────────────────────────────────────────
struct Member { std::string path; char type = 'f'; std::uint64_t size = 0; std::int64_t mtime = 0; };

struct Entry {
    std::string id;              // 16 hex, random
    std::string kind;            // "file" | "folder" | "archive"
    std::string name;            // original name ("return.pdf", "Taxes", "yearly-2026-10-11")
    std::string source;          // where the original was (absolute), "" if unknown
    std::string kept;            // s013: where the original is KEPT now (seal-done/...), "" if not moved
    std::string sealed;          // the .smsn (or the archive folder), absolute
    std::uint64_t size = 0;      // plaintext bytes (folder / archive: file bytes inside)
    std::uint64_t sealed_size = 0;
    std::int64_t mtime = 0;      // the original's mtime (unix), 0 if unknown
    std::string sealed_at;       // ISO 8601 UTC
    std::string sha256;          // plaintext SHA-256 (files), hex; "" if not taken
    std::string by;              // "window" | "cli" | "hot" | "right-click" | "drop" | "archive" | "scan"
    std::uint64_t files = 0, dirs = 0, links = 0;
    std::vector<Member> members; // folder / archive listing, tar order
    bool scanned = false;        // made by "Add sealed files" from the outside of the file only
};
std::string to_json(const Entry& e);

// s013 (M9 Health): a check of a sealed item -- when, how deep, how it
// went. Recorded like an entry (sealed into the inbox, no PIN) so no file
// name ever sits in the clear; merged into the db's `checks` table.
struct Check {
    std::string sealed;          // the item's place (Entry::sealed)
    std::string at;              // ISO 8601 UTC
    std::string level;           // "quick" (no key) | "deep" (a YubiKey or the paper)
    bool ok = false;
    std::string note;            // plain words: what was found
    // s016 (in memory only, never written in a check record): what a passing
    // deep check learned that the entry lacked -- a file's SHA-256 and size,
    // or a sealed folder's listing. health::learn() records it in the entry.
    std::string learned_sha256;
    std::uint64_t learned_size = 0;
    std::optional<std::vector<Member>> learned_members;
    std::uint64_t learned_files = 0, learned_dirs = 0, learned_links = 0;
};
std::string to_json(const Check& c);
Entry from_json(const std::string& s);      // throws vault::Error(BadHeader) on a bad entry
std::string now_iso();
std::string new_id();

// ── the catalog key ─────────────────────────────────────────────────────────
struct KeyFile {
    vault::PublicKey pub;
    std::string created;
    vault::Bytes sealed_private;             // a v1 sealed stream of the 32-byte scalar
};
bool has_key(const Paths& p);
KeyFile load_key(const Paths& p);
// Makes the catalog key (no PIN: the private half is sealed to `rs`, the
// three keys). Refuses if one exists.
KeyFile create_key(const Paths& p, const std::vector<vault::Recipient>& rs);
KeyFile load_or_create_key(const Paths& p, const std::vector<vault::Recipient>& rs);
vault::Recipient recipient(const KeyFile& k);
// The private half, opened with a YubiKey or the paper (PIN + touch).
std::unique_ptr<vault::SoftwareKey> open_key(const KeyFile& k, const std::vector<const vault::Identity*>& ids);

// ── writing: no PIN ─────────────────────────────────────────────────────────
// Seals `e` into the inbox (to rs + the catalog key; the key is made on
// first use). Fills id / sealed_at if empty. Returns the inbox file.
std::filesystem::path record(const Paths& p, Entry e, const std::vector<vault::Recipient>& rs);
// The same, for callers whose seal must not fail because of the catalog:
// returns "" on success, else why (the caller logs it -- never the names).
std::string record_quietly(const Paths& p, const Entry& e, const std::vector<vault::Recipient>& rs) noexcept;
// A check result, the same way (s013). "" = written.
std::string record_check(const Paths& p, Check c, const std::vector<vault::Recipient>& rs) noexcept;

// s016 (M10 "scan and claim", review): a PATCH -- a few fields of one entry,
// changed in place at merge, and only if an entry with that id still has
// that sealed place (a re-seal since, or a record made from a stale copy,
// changes nothing). Claims set `kept`; a deep check that learned what the
// entry lacked sets the fingerprint / listing (and scanned = false).
// FORMAT.md "Patches".
struct Patch {
    std::string id, sealed;
    std::optional<std::string> kept, sha256;
    std::optional<std::uint64_t> size;
    std::optional<std::int64_t> mtime;
    std::optional<std::vector<Member>> members;    // with files / dirs / links
    std::uint64_t files = 0, dirs = 0, links = 0;
};
std::string to_json(const Patch& p);
std::string record_patch(const Paths& p, const Patch& x, const std::vector<vault::Recipient>& rs) noexcept;   // "" = written

// "Add sealed files" (s012): entries for the .smsn files and archive sets
// under `dir`, from the outside only (name, size, date, where -- no key).
// A scanned entry never replaces a richer one. Returns how many recorded.
struct ScanResult { std::size_t files = 0, folders = 0, archives = 0; std::vector<std::string> problems; };
ScanResult scan(const Paths& p, const std::filesystem::path& dir, const std::vector<vault::Recipient>& rs);

// ── reading: the lease (or a YubiKey) ───────────────────────────────────────
struct Hit {
    Entry item;                  // members NOT filled
    std::string member;          // the path inside, when the hit is a member; "" = the item itself
};

struct Counts { std::size_t items = 0, members = 0; std::uint64_t bytes = 0; };

class Catalog {
public:
    // Opens catalog.db.smsn in RAM (or a new one), merges the inbox, and if
    // anything merged re-seals the db and removes the merged entries.
    static Catalog open(const Paths& p, const vault::Identity& id, const std::vector<vault::Recipient>& rs);
    Catalog(Catalog&&) noexcept;
    Catalog& operator=(Catalog&&) noexcept;
    ~Catalog();

    std::size_t merged() const { return m_merged; }
    const std::vector<std::string>& problems() const { return m_problems; }
    Counts counts() const;

    // Every word must appear (case-insensitive) in the name / source / a
    // member's path. Items first match by name; newest first.
    std::vector<Hit> search(const std::string& q, std::size_t limit = 500) const;
    std::vector<Entry> items(std::size_t limit = 0) const;          // newest first, no members
    std::optional<Entry> item(const std::string& id) const;         // with members
    // s013: the latest check of each item, by its place; and the latest deep one.
    std::map<std::string, Check> last_checks(bool deep_only = false) const;

    // Re-read the db from disk (another reader may have merged since) and
    // merge the inbox again. The window calls this when it is looked at.
    std::size_t refresh();

    // s014 (Preferences -> Paths): the Samson folder moved -- every place
    // under `from` (sealed, kept, source, the checks) now under `to`.
    // Re-read first (under the lock), then re-sealed. Returns rows changed.
    std::size_t relocate(const std::filesystem::path& from, const std::filesystem::path& to);

private:
    Catalog() = default;
    void load_db();
    std::size_t merge_inbox();
    void save();
    Paths m_p;
    const vault::Identity* m_id = nullptr;
    std::vector<vault::Recipient> m_rs;   // three keys + catalog
    sqlite3* m_db = nullptr;
    std::size_t m_merged = 0;
    std::vector<std::string> m_problems;
};

// ── the lease: the catalog key in GNOME Keyring (libsecret) ─────────────────
namespace lease {
enum class Length { Day, Week, Month };
std::int64_t seconds(Length l);
Length parse_length(const std::string& s);      // "day" | "week" | "month"; throws otherwise
struct Status { bool held = false; std::int64_t expires = 0; std::string problem; };
// Stores the opened catalog key until now + length.
void grant(const KeyFile& k, const vault::SoftwareKey& key, Length l);
// The leased key, or nullptr (none, expired -- then removed -- or no Secret
// Service; `st` says which).
std::unique_ptr<vault::SoftwareKey> take(const KeyFile& k, Status* st = nullptr);
Status status(const KeyFile& k);
// Ends every Samson catalog lease. True if one was held.
bool end();
}  // namespace lease

}  // namespace samson::catalog
