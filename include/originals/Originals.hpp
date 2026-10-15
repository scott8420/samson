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

namespace samson::container { class Udisks; }

namespace samson::originals {

namespace fs = std::filesystem;

// ── where originals live now (s015, M10 CP3b) ───────────────────────────────
// Scott (s014 14:43): kept originals and Samson Trash live inside a container
// Samson opens (Preferences -> Originals -> "Keep originals in"). Then:
//   open    seal-done/ and trash/ at the container's mount
//   locked  a new original WAITS, hidden, in <Samson folder>/.waiting/ (with
//           its catalog entry beside it) until the container is next open;
//           seal-done/ and trash/ point where it was last mounted (so the
//           gate can say "locked" rather than "gone")
// No container named: <Samson folder>/seal-done and /trash, as before s015.
// `u`: an open udisks connection to reuse (samsond); null makes one when a
// container is named (no bus at all otherwise). Never throws.
hot::Paths paths_now(container::Udisks* u = nullptr);
// The same, from a given base (tests): `mount` = where the container is open,
// "" = locked.
hot::Paths paths_with(hot::Paths base, const std::string& box, const fs::path& mount);
// "Originals" -- the container's name for people (its file's stem).
std::string box_name(const hot::Paths& hp);

// Originals waiting for the container (top-level names in .waiting).
std::vector<fs::path> waiting(const hot::Paths& hp);
// Originals still in <Samson folder>/seal-done + items in <Samson folder>/trash
// from before a container was named (moved by file_older, which needs the catalog).
std::size_t older_count(const hot::Paths& hp);
// The catalog has something to be told: another mount seen, or a move not
// yet told (tell_catalog does it).
bool mount_moved(const hot::Paths& hp);

struct FileResult {
    std::size_t filed = 0;            // originals now in the container
    std::size_t trash = 0;            // Samson Trash items moved in (file_older)
    std::uint64_t bytes = 0;
    std::vector<std::string> problems;   // "NAME: why" -- those stay where they were
    std::string catalog;              // why the catalog was not told, "" = told
    std::vector<std::pair<fs::path, fs::path>> moved;   // file_older: (was, now) for tell_catalog
};
// Not locked: each waiting original moves into hp.done -- the container's
// seal-done, or the Samson folder's when no container is named any more
// (copied, compared, then removed from .waiting; a taken name gets " (2)"),
// and its catalog entry is recorded again with the new Kept place (no PIN:
// the inbox). A filing cut short (a crash) is finished first. Safe to call
// from samsond and the window at once (.waiting/.lock).
FileResult file_waiting(const hot::Paths& hp, const std::vector<vault::Recipient>& rs);
// From before the container: <Samson folder>/seal-done/* and /trash/* move
// in (no catalog here -- it may run on a worker). Also: the container
// mounted somewhere new since last time. `moved` lists every (was, now).
FileResult file_older(const hot::Paths& hp);
// Then, on the catalog's own thread: everything written down in
// originals-place.json -- each other mount the container has had, each
// (was, now) move not yet told -- relocated; what fails stays written down
// for next time. "" = all told. Safe to call whenever the catalog is open.
std::string tell_catalog(const hot::Paths& hp, catalog::Catalog& db);
// The mount seen last time (originals-place.json), "" if none.
fs::path last_mount();

// ── the second home ─────────────────────────────────────────────────────────
// $XDG_CONFIG_HOME/samson/second-home.json  {"folder": "/run/media/user/Backup/Samson"}
fs::path config_file();
std::optional<fs::path> second_home();
// Refuses (std::runtime_error, plain words) a folder inside ~/Samson.
void set_second_home(const fs::path& dir, const hot::Paths& hp = paths_now());
void clear_second_home();

// Where `sealed` (a file under hp.sealed) sits in the second home.
std::optional<fs::path> copy_of(const fs::path& sealed, const fs::path& home, const hot::Paths& hp = paths_now());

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
// `progress` (here and everywhere in originals): the bytes JUST read -- an
// increment, never a running total (s017: the page added running totals and
// said "133 GB read" for 0.5 GB).
MirrorResult mirror(const fs::path& home, bool verify = false, const hot::Paths& hp = paths_now(),
                    const std::function<void(std::uint64_t)>& progress = {}, const std::atomic<bool>* stop = nullptr);
// The bytes mirror(home, false) will copy -- a look only (sizes and dates).
std::uint64_t mirror_plan(const fs::path& home, const hot::Paths& hp = paths_now());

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
    Waiting,      // s015: waiting to be filed in the originals container
    Locked,       // s015: in the originals container, which is locked
    NoPrint,      // s016: the catalog has no fingerprint (or listing) to compare it with -- a Deep Check takes one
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
                           const std::optional<fs::path>& home, const hot::Paths& hp = paths_now(),
                           const std::function<void(std::uint64_t)>& progress = {},
                           const std::atomic<bool>* stop = nullptr);
Review judge(const catalog::Entry& e, const std::map<std::string, catalog::Check>& deep,
             const std::optional<fs::path>& home, const hot::Paths& hp = paths_now(),
             const std::function<void(std::uint64_t)>& progress = {}, const std::atomic<bool>* stop = nullptr);

// ── Samson Trash (s014, M10 CP3a) ───────────────────────────────────────────
//   <Samson folder>/trash/<when>-<id>/   one folder per original:
//       <the original, its own name>     a file or a whole folder
//       item.json                        {name, from, moved_at, bytes, sealed, id}
// The move is one rename (the trash sits beside seal-done: the same drive).
fs::path trash_dir(const hot::Paths& hp = paths_now());
struct TrashItem {
    fs::path slot;                // trash/<when>-<id>
    fs::path what;                // slot/<name>
    std::string name, from, moved_at, sealed, id;
    std::uint64_t bytes = 0;
};
std::vector<TrashItem> trash_list(const hot::Paths& hp = paths_now());   // newest first
// "" = moved; else why (nothing moved).
std::string to_trash(const fs::path& original, const catalog::Entry& e, std::uint64_t bytes,
                     const hot::Paths& hp = paths_now());
// Back where it came from (seal-done). Refused if something is there now.
std::string put_back(const TrashItem& t, const hot::Paths& hp = paths_now());
// For good (asks first, in the window and the CLI). Only ever inside trash/.
std::string delete_forever(const TrashItem& t, const hot::Paths& hp = paths_now());
struct EmptyResult { std::size_t removed = 0; std::uint64_t bytes = 0; std::vector<std::string> problems; };
// Everything (older_than_days = 0), or what has been there longer than that.
EmptyResult empty_trash(int older_than_days = 0, const hot::Paths& hp = paths_now());

struct CleanResult {
    std::size_t trashed = 0, refused = 0;
    std::uint64_t bytes = 0;
    std::vector<std::string> problems;   // "NAME: why" -- refused at the last look, or the Trash said no
    bool stopped = false;
};
// For each item: judge it AGAIN (nothing goes on an old verdict); Ready ->
// the kept original to Samson Trash. Never deletes.
CleanResult clean(const std::vector<catalog::Entry>& items, const std::map<std::string, catalog::Check>& deep,
                  const std::optional<fs::path>& home, const hot::Paths& hp = paths_now(),
                  const std::function<void(std::uint64_t)>& progress = {}, const std::atomic<bool>* stop = nullptr);

// ── scan and claim (s016, Scott: "a diagnostic ... scan and claim, as a background task") ──
// Originals in seal-done (the container's, when open) that no catalog entry
// claims as Kept -- sealed before s013 recorded Kept, or known only from
// "Add Sealed Files" -- are matched by name to their seal: X claims the
// entry whose sealed file is sealed/X.smsn (a folder: X.tar.zst.smsn; else
// the one entry anywhere with that file name). Claiming records the entry
// again with kept = X (same id; the inbox, no PIN). Nothing is moved,
// renamed or read; a wrong match is harmless -- the gate compares contents
// and says "changed". What matches no seal is listed, and left alone.
// samsond runs it hourly while the catalog lease is held; the Originals page
// on every look; `samson-cli originals scan`.
struct Claim {
    std::size_t kept = 0;              // originals there the catalog knows as kept (after this scan)
    std::size_t claimed = 0;           // ... of those, claimed by THIS scan
    std::size_t no_print = 0;          // kept, but no fingerprint / listing yet (a Deep Check takes one)
    std::vector<fs::path> unknown;     // there, but no seal found -- left alone
    std::vector<std::string> problems; // "NAME: why"
    bool locked = false;               // the originals container is locked: not looked at
};
Claim claim(const catalog::Catalog& db, const hot::Paths& hp, const std::vector<vault::Recipient>& rs,
            const catalog::Paths& cp = catalog::default_paths());
// The same on entries already read (items_for) -- for a worker thread: the
// catalog stays on its own thread. Claimed entries get `kept` set in `items`.
Claim claim(std::vector<catalog::Entry>& items, const hot::Paths& hp, const std::vector<vault::Recipient>& rs,
            const catalog::Paths& cp = catalog::default_paths());
// The last scan, beside settings.json (originals-scan.json): a date and
// counts, never a name.
struct ScanNote { std::string at; std::size_t kept = 0, claimed = 0, unknown = 0, no_print = 0; bool locked = false; };
ScanNote last_scan();
void save_scan(const Claim& c);       // never throws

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
