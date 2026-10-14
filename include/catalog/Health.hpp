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
#include <ctime>
#include <functional>
#include <optional>

namespace samson::catalog::health {

constexpr int kStaleDays = 30;   // Scott, s013: amber after 30 days (the monthly spot check)

Check quick(const Entry& e, const std::vector<vault::Recipient>& rs);

// progress(bytes so far); stop -> the check ends as "stopped" (not ok, not recorded by callers).
Check deep(const Entry& e, const vault::Identity& id, const std::function<void(std::uint64_t)>& progress = {},
           const std::atomic<bool>* stop = nullptr);

enum class State { Fine, Due, Problem };
State state(const std::optional<Check>& last, std::time_t now, int due_days = kStaleDays);   // s014: Preferences
std::time_t parse_iso(const std::string& iso);   // "YYYY-MM-DDTHH:MM:SSZ" -> unix; 0 if not that

}  // namespace samson::catalog::health
