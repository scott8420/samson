#pragma once
// Health (s013, M9) -- is every sealed thing still there, whole, and
// openable? Two depths:
//   quick  no key, fast: the file is there; its header reads; it names
//          every key in the keyring (both YubiKeys + the paper); its length
//          is a whole number of chunks with a final one (FORMAT.md). An
//          archive: every part present, right size, right SHA-256.
//   deep   a YubiKey (or the paper), reads everything: every chunk
//          authenticates (nothing is written anywhere); a file's plaintext
//          SHA-256 matches the one taken when it was sealed. An archive:
//          archive::verify_deep (the whole tar against the sealed index).
// Results are recorded in the catalog (catalog::record_check, sealed, no
// PIN); an item not checked for kStaleDays is "due".
#include "catalog/Catalog.hpp"

#include <atomic>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <vector>

namespace samson::catalog::health {

constexpr int kStaleDays = 30;   // Scott, s013: amber after 30 days (the monthly spot check)

Check quick(const Entry& e, const std::vector<vault::Recipient>& rs);

// progress(bytes so far); stop -> the check ends as "stopped" (not ok, not recorded by callers).
Check deep(const Entry& e, const vault::Identity& id, const std::function<void(std::uint64_t)>& progress = {},
           const std::atomic<bool>* stop = nullptr);

// s016 (M10, "scan and claim"): does this entry lack what the gate compares
// an original against -- a file's fingerprint, or a folder's content
// fingerprint (and maybe its listing)?
// (Entries from "Add Sealed Files" were made from the outside only.) A
// passing deep() of such an entry learns it from the sealed file itself.
bool needs_print(const Entry& e);
// Records what `c` learned into the entry (same id, so it replaces it; no
// PIN: the inbox). `e` is the entry as the catalog has it. Returns true when
// something was recorded; `why` gets the reason when it could not be.
bool learn(const Paths& p, const Entry& e, const Check& c, const std::vector<vault::Recipient>& rs, std::string* why = nullptr);

enum class State { Fine, Due, Problem };
State state(const std::optional<Check>& last, std::time_t now, int due_days = kStaleDays);   // s014: Preferences
std::time_t parse_iso(const std::string& iso);   // "YYYY-MM-DDTHH:MM:SSZ" -> unix; 0 if not that

// ── the monthly spot check (s016, M10 CP4) ──────────────────────────────────
// One PIN + touch; a few sealed things read through in memory (deep(), so
// nothing is written). The pick: half (rounded up) from those whose last
// Deep Check is oldest -- never deep-checked first -- so month by month
// every item is read; the rest at random from what is left. Archives count.
// `seed` makes the pick repeatable for tests; 0 = a fresh random seed.
std::vector<Entry> spot_pick(const std::vector<Entry>& items, const std::map<std::string, Check>& deep, std::size_t n,
                             std::uint64_t seed = 0);

// The last spot check, kept beside settings.json (spot-check.json) -- a date
// and counts, never a name. samsond reads it to remind; no catalog needed.
struct Spot {
    std::string at;               // ISO 8601 UTC, "" = never
    std::size_t items = 0, ok = 0, bad = 0;
    std::string reminded_at;      // samsond's last reminder
};
std::filesystem::path spot_file();
Spot last_spot();                 // never throws; a missing / broken file = never
void save_spot(const Spot& s);    // throws std::runtime_error, plain words
// Due: never done, or `every_days` since the last (0 = never due).
bool spot_due(const Spot& s, std::time_t now, int every_days);
// Remind (samsond): due, and not reminded in the last day.
bool spot_remind(const Spot& s, std::time_t now, int every_days);

}  // namespace samson::catalog::health
