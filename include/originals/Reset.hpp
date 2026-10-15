#pragma once
// Start Over (s019, Scott 11:33-11:37: "a menu item with stern warnings that
// resets the app"; "the cli should have a reset but it should warn that this
// is destructive"). GTK-free; the window (☰ -> Start Over…) and
// `samson-cli reset` both call it.
//
// Clears what Samson made: the sealed files, the kept originals, Samson
// Trash, what waits for the originals container, the outbox (archives made
// here), the catalog (and its lease), the scan / spot-check / place records.
// Optionally the second home's copies.
// NEVER: the keys (keyring, its pin, the YubiKeys, the paper key),
// containers, Preferences, archive profiles. Nothing is deleted outright:
// everything goes to GNOME's Trash (Files -> Trash restores it); what
// cannot go there stays, and is named.

#include "hot/Hot.hpp"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace samson::originals::reset {

namespace fs = std::filesystem;

struct Item {
    fs::path    path;          // a top-level thing to move to the Trash (a file or a whole folder)
    std::string group;         // "sealed" / "kept" / "trash" / "waiting" / "outbox" / "catalog" / "records" / "second home"
    std::uint64_t bytes = 0;
    std::size_t   files = 0;   // regular files under it
};

struct Plan {
    std::vector<Item> items;
    std::size_t   sealed_files = 0, kept = 0, trash = 0, waiting = 0, archives = 0, home_files = 0;
    std::uint64_t sealed_bytes = 0, total_bytes = 0;
    bool          catalog = false, lease = false;
    // The stern part: sealed files with no byte-for-byte-sized copy in the
    // second home (or no second home / not plugged in) -- after Start Over
    // they exist nowhere Samson knows of.
    std::size_t   only_here = 0;
    std::string   home_note;   // "no second home picked" / "the second home is not plugged in" / ""
    // Kept originals inside a LOCKED originals container cannot be reached:
    // they stay (named here).
    std::string   locked_note;
    bool          include_home = false;
    bool empty() const { return items.empty() && !lease; }
};

// A look only: nothing changes.
Plan plan(bool include_home, const hot::Paths& hp);
// The accounting in words, for the dialog and the terminal (several lines).
std::string describe(const Plan& p);

struct Result {
    std::size_t moved = 0;             // items to the Trash
    std::uint64_t bytes = 0;
    bool lease_ended = false;
    std::vector<std::string> problems; // "PATH: why" -- each left where it was
    bool stopped = false;
};
// Ends the catalog lease, then moves each item to GNOME's Trash. Each
// folder emptied keeps its place (sealed/ stays, empty). Never a delete.
Result run(const Plan& p, const std::atomic<bool>* stop = nullptr);

// The hot-folder service paused while Start Over works (nothing sealed
// halfway through), then started again. No systemd (or SAMSON_NO_SYSTEMD):
// nothing. pause() says whether it was running.
bool pause_samsond();
void resume_samsond(bool was_running);

// The words that must be typed to confirm (window and terminal).
inline constexpr const char* kConfirm = "START OVER";

}  // namespace samson::originals::reset
