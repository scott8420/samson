#pragma once
// Originals (M10, s014) -- the last rung: removing the original once its
// seal is beyond doubt, and keeping a second copy of sealed/ in step.
//
// Scott's notes (s013 -> s014); the calls below were made in s014 on the
// safe side (Scott may overrule any of them):
//   which   only originals Samson itself kept in ~/Samson/seal-done/ (the
//           catalog's `kept` field) -- nothing anywhere else is touched
//   gate    ALL of: (1) the kept original still matches what was sealed
//           (a file: its SHA-256 against the one taken at the seal; a
//           folder: the same files, sizes and dates as the sealed listing,
//           nothing more, nothing less); (2) a Deep Check of the .smsn
//           passed, and after the seal; (3) the second home holds a copy of
//           the .smsn, byte for byte the same
//   how     to SAMSON TRASH (s014 CP3a, Scott: "a samson trash can and then
//           a way to delete permanently") -- Put Back, or Delete
//           Permanently / Empty, which ask first; never GNOME's Trash
//   home    one folder Scott picks (an external drive, a backup folder);
//           `mirror` copies sealed/ into it: new and changed files only,
//           written .part -> fsync -> rename, never a delete there
//   revised a file or folder at its From (or Kept) place that is no longer
//           what was sealed -- listed, so it can be sealed again
// Every check is re-run on each item just before it goes to the Trash.
// GTK-free (gio for the Trash only). Logs / output carry counts, not names,
// except where Scott asked for the list (the CLI's own output).
#include "catalog/Catalog.hpp"
#include "hot/Hot.hpp"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace samson::originals {

namespace fs = std::filesystem;

// ── the second home ─────────────────────────────────────────────────────────
// $XDG_CONFIG_HOME/samson/second-home.json  {"folder": "/run/media/user/Backup/Samson"}
fs::path config_file();
std::optional<fs::path> second_home();
// Refuses (std::runtime_error, plain words) a folder inside ~/Samson.
void set_second_home(const fs::path& dir, const hot::Paths& hp = hot::default_paths());
void clear_second_home();

// Where `sealed` (a file under hp.sealed) sits in the second home.
std::optional<fs::path> copy_of(const fs::path& sealed, const fs::path& home, const hot::Paths& hp = hot::default_paths());

struct MirrorResult {
    std::size_t copied = 0, same = 0, only_there = 0, repaired = 0;
    std::uint64_t bytes = 0;
    std::vector<std::string> problems;   // "NAME: why"
    bool stopped = false;
};
// sealed/ -> home: a file missing there, or of another size or date, is
// copied (.part, fsync, rename, the date kept). Hidden and .part files
// skipped. Nothing in `home` is ever deleted; `only_there` counts what is
// there and no longer in sealed/. `verify`: a copy of the same size and date
// is also read byte for byte, and copied again if it differs (bit rot).
MirrorResult mirror(const fs::path& home, bool verify = false, const hot::Paths& hp = hot::default_paths(),
                    const std::function<void(std::uint64_t)>& progress = {}, const std::atomic<bool>* stop = nullptr);

// What the gate and `revised` read: every file and folder item, newest
// first, a folder WITH its listing (Catalog::items() leaves listings out).
std::vector<catalog::Entry> items_for(const catalog::Catalog& db);

// ── the gate ────────────────────────────────────────────────────────────────
enum class Verdict {
    Ready,        // all three hold: may go to the Trash
    NotKept,      // nothing kept in seal-done for this item (left where it was, or an archive)
    Gone,         // the kept original is no longer there (already removed)
    Changed,      // the kept original is not what was sealed
    NoDeep,       // no Deep Check since the seal
    DeepFailed,   // the last Deep Check found a problem
    NoHome,       // no second home picked
    NoCopy,       // the second home has no copy of the .smsn
    CopyDiffers,  // ... or one that is not byte for byte the same
    SealGone,     // the .smsn itself is missing
};
const char* words(Verdict v);   // "ready", "changed since sealed", ...

struct Review {
    catalog::Entry item;
    Verdict verdict = Verdict::NotKept;
    std::string why;              // plain words, the detail
    std::uint64_t bytes = 0;      // the kept original's size on disk
};

// Every catalog item with a kept original under hp.done, judged. `deep` is
// Catalog::last_checks(true). Reads every kept file (SHA-256) and every
// copy in the home (byte compare) -- slow on big things; `stop` ends it.
std::vector<Review> review(const std::vector<catalog::Entry>& items, const std::map<std::string, catalog::Check>& deep,
                           const std::optional<fs::path>& home, const hot::Paths& hp = hot::default_paths(),
                           const std::function<void(std::uint64_t)>& progress = {},
                           const std::atomic<bool>* stop = nullptr);
Review judge(const catalog::Entry& e, const std::map<std::string, catalog::Check>& deep,
             const std::optional<fs::path>& home, const hot::Paths& hp = hot::default_paths(),
             const std::function<void(std::uint64_t)>& progress = {}, const std::atomic<bool>* stop = nullptr);

// ── Samson Trash (s014, M10 CP3a) ───────────────────────────────────────────
//   <Samson folder>/trash/<when>-<id>/   one folder per original:
//       <the original, its own name>     a file or a whole folder
//       item.json                        {name, from, moved_at, bytes, sealed, id}
// The move is one rename (the trash sits beside seal-done: the same drive).
fs::path trash_dir(const hot::Paths& hp = hot::default_paths());
struct TrashItem {
    fs::path slot;                // trash/<when>-<id>
    fs::path what;                // slot/<name>
    std::string name, from, moved_at, sealed, id;
    std::uint64_t bytes = 0;
};
std::vector<TrashItem> trash_list(const hot::Paths& hp = hot::default_paths());   // newest first
// "" = moved; else why (nothing moved).
std::string to_trash(const fs::path& original, const catalog::Entry& e, std::uint64_t bytes,
                     const hot::Paths& hp = hot::default_paths());
// Back where it came from (seal-done). Refused if something is there now.
std::string put_back(const TrashItem& t, const hot::Paths& hp = hot::default_paths());
// For good (asks first, in the window and the CLI). Only ever inside trash/.
std::string delete_forever(const TrashItem& t, const hot::Paths& hp = hot::default_paths());
struct EmptyResult { std::size_t removed = 0; std::uint64_t bytes = 0; std::vector<std::string> problems; };
// Everything (older_than_days = 0), or what has been there longer than that.
EmptyResult empty_trash(int older_than_days = 0, const hot::Paths& hp = hot::default_paths());

struct CleanResult {
    std::size_t trashed = 0, refused = 0;
    std::uint64_t bytes = 0;
    std::vector<std::string> problems;   // "NAME: why" -- refused at the last look, or the Trash said no
    bool stopped = false;
};
// For each item: judge it AGAIN (nothing goes on an old verdict); Ready ->
// the kept original to Samson Trash. Never deletes.
CleanResult clean(const std::vector<catalog::Entry>& items, const std::map<std::string, catalog::Check>& deep,
                  const std::optional<fs::path>& home, const hot::Paths& hp = hot::default_paths(),
                  const std::function<void(std::uint64_t)>& progress = {}, const std::atomic<bool>* stop = nullptr);

// ── revised files ───────────────────────────────────────────────────────────
struct Revised {
    catalog::Entry item;
    fs::path where;               // the file or folder that changed
    std::string what;             // "edited 2026-11-02 14:10 (now 1.2 MB)", "3 files added"
};
// Items whose From place (or Kept place) holds something other than what
// was sealed. Only the NEWEST item per From place counts (a re-seal
// replaces the older one). Archives are not looked at.
std::vector<Revised> revised(const std::vector<catalog::Entry>& items, const std::atomic<bool>* stop = nullptr);

// ── pieces (also for the selftest) ──────────────────────────────────────────
std::string sha256_file(const fs::path& f, const std::function<void(std::uint64_t)>& progress = {},
                        const std::atomic<bool>* stop = nullptr);   // hex; throws on a read error
bool same_bytes(const fs::path& a, const fs::path& b, const std::function<void(std::uint64_t)>& progress = {},
                const std::atomic<bool>* stop = nullptr);
// "" when the folder matches the sealed listing; else the first difference, in words.
std::string folder_differs(const fs::path& dir, const std::vector<catalog::Member>& members);

}  // namespace samson::originals
