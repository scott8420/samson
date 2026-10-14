#pragma once
// The hot folder (M6, s009). GTK-free; samsond and samson-cli both use it.
//
//   ~/Samson/seal/       drop plaintext here (0700)
//   ~/Samson/sealed/     FILE.smsn -- or FOLDER.tar.zst.smsn: a folder is
//                        bundled into one tar first (Scott, s009)
//   ~/Samson/seal-done/  the original file or folder, moved here once the
//                        seal is PROVEN (Scott, s009: "1a" -- kept for now)
//
// Right-click -> Seal with Samson does the same for a file or folder
// anywhere (Scott, s009): the seal into sealed/, the original into
// seal-done/. A taken name gets " (2)", " (3)"... on BOTH sides -- nothing
// is ever overwritten.
//
// Sealing needs only the public keys, so it runs unattended. Opening never
// happens here (Scott, s009): it is right-click -> Open with Samson, and no
// opened file may be written inside seal/ -- it would be sealed again.
//
// $SAMSON_HOT_DIR moves the whole tree (tests); default $HOME/Samson.

#include "vault/Keys.hpp"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace samson::hot {

namespace fs = std::filesystem;

struct Paths {
    fs::path root, seal, sealed, done;
    // s014 CP3a: Samson Trash. s015 (M10 CP3b): when Preferences -> Originals
    // names a container, `done` and `trash` live INSIDE it (its mount), and
    // originals::paths_now() fills these in. Without one: root/seal-done and
    // root/trash, as before.
    fs::path trash;
    fs::path waiting;        // root/.waiting -- where an original waits while the container is locked
    std::string box;         // the originals container file ("" = none)
    bool locked = false;     // box set, and not open now: a new original goes to `waiting`
    // Where hot::process puts an original now.
    const fs::path& arrive() const { return locked ? waiting : done; }
};

Paths default_paths();
Paths paths_at(const fs::path& root);
void  ensure(const Paths& p);                      // makes the three folders; seal/ is 0700

// True when `p` is the seal folder or anything under it (after resolving
// symlinks / ".."): where an opened file must never be written.
bool inside_seal(const fs::path& p, const Paths& hp = default_paths());
// True for anything under ~/Samson (right-click Seal leaves those alone).
bool inside_root(const fs::path& p, const Paths& hp = default_paths());
// The plain-words refusal, for the CLI and the window.
std::string refuse_open_into_seal(const Paths& hp = default_paths());

// Names the hot folder leaves alone: hidden files, a browser's or a copy's
// unfinished file (.part .crdownload .tmp .download, ~), and .smsn files.
bool skip_name(const std::string& name);

struct Result {
    fs::path in;         // what was dropped
    fs::path out;        // the .smsn
    fs::path kept;       // where the original went
    bool ok = false;
    std::string why;     // when !ok, plain words (no secrets, no contents)
    std::string catalog; // s012: when the catalog entry was NOT written, why (the seal still stands)
    bool waits = false;  // s015: the original went to .waiting (the originals container is locked)
};

// Seal one file or folder (from seal/, or from anywhere for right-click):
// seal + prove into sealed/NAME.smsn (a folder: sealed/NAME.tar.zst.smsn),
// then move the original to seal-done/NAME (across disks: copy, then
// remove). On any failure nothing new is left in sealed/ or seal-done/ and
// the original stays where it was.
// s012: a sealed item is recorded in the catalog (catalog/Record.hpp) with
// `by` -- "hot", "right-click", "drop".
Result process(const fs::path& src, const Paths& p, const std::vector<vault::Recipient>& rs,
               const std::string& by = "hot");

// Decides WHEN something dropped in seal/ is finished: a file's size and
// mtime -- a folder's file count, total size and newest mtime, with no
// .part / .crdownload inside -- must not change between two looks `settle`
// apart. Only the top level of seal/ is looked at: a folder is one item.
// Something that failed is not tried again until it changes (no retry
// loop). .smsn files dropped in are reported once and left alone.
class Watcher {
public:
    explicit Watcher(Paths p) : m_p(std::move(p)) {}
    // Files ready now. `settle` 0 = everything there (samsond --once).
    std::vector<fs::path> ready(std::chrono::milliseconds settle);
    // Anything seen but not yet ready (a file still arriving)?
    bool pending() const { return !m_seen.empty(); }
    void failed(const fs::path& f);
    // .smsn files newly found in seal/ since the last call.
    std::vector<fs::path> take_already_sealed();
    std::size_t waiting() const;   // files + non-empty folders in seal/ (for status)
private:
    struct Sig {
        std::uintmax_t size = 0, count = 0;
        fs::file_time_type mtime{};
        bool operator==(const Sig&) const = default;
    };
    struct Look { Sig sig; std::chrono::steady_clock::time_point first; };
    static bool signature(const fs::path& item, Sig& out);   // false: not ready to look at (empty, still arriving)
    Paths m_p;
    std::map<fs::path, Look> m_seen;
    std::map<fs::path, Sig> m_failed;
    std::set<fs::path> m_smsn_told, m_smsn_new;
};

// Move a file or folder, never over anything already there: a name taken
// meanwhile gets " (2)", " (3)"... and `to` says where it went. Across
// drives: copied into a hidden ".samson-part-..." beside it (dates and modes
// kept, every file fsync'd), compared, given its name, THEN the source is
// removed. On failure nothing new is left and `from` is untouched. `why`
// gets a note when the copy stands but part of the source would not go (it
// is hidden as ".samson-leftover-..." so it is never sealed or filed twice;
// returns true then).
bool move_original(const fs::path& from, fs::path& to, std::string& why);
// "Taxes (2)", "a (2).pdf" (k <= 1: unchanged).
fs::path numbered(const fs::path& p, int k, bool folder);
// Samson's own names in .waiting / seal-done: never an original.
bool internal_name(const std::string& name);

// s015: beside a waiting original, its catalog entry (so filing it later can
// record where it went without the catalog key):
//   .waiting/.entries/NAME.json    catalog::to_json(entry)
fs::path entry_for(const Paths& p, const fs::path& waiting_item);

// A count for people: "3 files", "1 file".
std::string files_word(std::size_t n);
// "1 folder and 2 files", "3 files", "2 folders".
std::string items_word(std::size_t files, std::size_t folders);

}  // namespace samson::hot
