#pragma once
// The yearly archive (M3). One run:
//
//   walk sources (excludes applied) -> tar (pax) -> zstd -> SealWriter
//   -> PartSink (name.smsn.000, .001 ...)            all streamed, no temp plaintext
//   + name.index.smsn     sealed file listing (names are data)
//   + name.manifest.json  clear: parts, sizes, SHA-256, sealed-to fingerprints
//   -> re-read every part from disk, compare hashes
//   -> rename name.incomplete/ to name/              only now does it exist
//
// Anything fails: the .incomplete folder is deleted. Nothing half-made is
// ever left looking like an archive.

#include "archive/Parts.hpp"
#include "archive/Profile.hpp"
#include "vault/Keys.hpp"

#include <functional>

#include "vault/Crypto.hpp"
#include <string>
#include <vector>

namespace samson::archive {

struct Skipped { std::string path; std::string why; };
// One entry of a listing (the sealed index; s012 also the catalog).
struct IndexEntry { std::string path; char type; std::uint64_t size; std::int64_t mtime; };

struct CreateResult {
    std::filesystem::path dir;            // outbox/<name>/
    std::string name;                     // "yearly-2026-10-11"
    std::uint64_t files = 0, dirs = 0, links = 0;
    std::uint64_t bytes_in = 0;           // file contents read
    std::uint64_t bytes_out = 0;          // sealed bytes across all parts
    std::vector<PartInfo> parts;
    std::vector<Skipped> skipped;
    std::vector<IndexEntry> entries;      // s012: the listing, as sealed in the index (for the catalog)
};

// Progress. A named report ("read", "checked", "restored", "gathering ...")
// comes every 256 MiB; a TICK (what == "") comes far more often -- every
// 32 MiB and every 256 entries -- so a window can move its bar and stop the
// run: a callback that throws vault::Error(Errc::Cancelled) stops it, with
// the same cleanup as any other failure. The CLI ignores ticks.
using Progress = std::function<void(const std::string& what, std::uint64_t bytes_in)>;

// What a profile would gather, without reading a byte of any file: one walk
// with the excludes applied (so the window can show a real progress bar).
struct Scan { std::uint64_t files = 0, dirs = 0, links = 0, bytes = 0; };
Scan scan(const Profile& p, const Progress& progress = {});

CreateResult create(const Profile& p, const std::vector<vault::Recipient>& rs,
                    const std::string& date, const Progress& progress = {});

// Key-free check: every part present, right size, right SHA-256.
struct VerifyResult { bool ok = true; std::vector<std::string> problems; std::uint64_t bytes = 0; };
// Progress: ticks (what == "") with the bytes checked so far; may throw to stop.
VerifyResult verify_parts(const std::filesystem::path& dir, const Progress& progress = {});

// The sealed listing.
struct Index { std::string archive, created; std::vector<IndexEntry> entries; std::vector<Skipped> skipped; };
Index read_index(const std::filesystem::path& dir, const std::vector<const vault::Identity*>& ids);

// Deep check (needs a key): decrypt, decompress and walk the whole tar;
// every entry and byte count must match the index.
VerifyResult verify_deep(const std::filesystem::path& dir, const std::vector<const vault::Identity*>& ids,
                         const Progress& progress = {});

// Restore everything, or only paths matching any glob in `only`, into
// out/<archive name>/. Written to out/<name>.incomplete/ and renamed when
// the whole stream has authenticated; on failure the folder is renamed
// <name>.INCOMPLETE and kept (everything in it did authenticate -- for a
// disaster restore, partial beats nothing).
struct RestoreResult { std::filesystem::path dir; std::uint64_t files = 0, bytes = 0; bool complete = false; std::string error; };
RestoreResult restore(const std::filesystem::path& dir, const std::vector<const vault::Identity*>& ids,
                      const std::filesystem::path& out, const std::vector<std::string>& only,
                      const Progress& progress = {});

// Restore exactly these paths (as the index names them); a folder brings
// everything under it. Names are matched literally -- a file called
// "a[1].txt" is not a pattern. Otherwise as restore().
RestoreResult restore_paths(const std::filesystem::path& dir, const std::vector<const vault::Identity*>& ids,
                            const std::filesystem::path& out, const std::vector<std::string>& paths,
                            const Progress& progress = {});

// s012 (M8): the same, from ONE sealed folder (FOLDER.tar.zst.smsn, made
// by seal_folder) -- for opening a single file found in the catalog. Into
// out/<folder name>/..., staged and renamed like restore().
RestoreResult restore_bundle_paths(const std::filesystem::path& smsn, const std::vector<const vault::Identity*>& ids,
                                   const std::filesystem::path& out, const std::vector<std::string>& paths,
                                   const Progress& progress = {});

// s016 (M10, Scott: "scan and claim"): read a sealed folder (FOLDER.tar.zst.smsn)
// through with a key -- every chunk authenticates, to the last -- and hand
// back what is inside (tar order, "<folder>/..." paths), its counts and file
// bytes. Nothing is written. Throws vault::Error on any failure (fail closed:
// a listing is only returned when the whole file authenticated). For sealed
// folders the catalog knows only from the outside ("Add Sealed Files").
// `progress(bytes)` may throw to stop.
struct BundleResult;
BundleResult list_bundle(const std::filesystem::path& smsn, const std::vector<const vault::Identity*>& ids,
                         const std::function<void(std::uint64_t)>& progress = {});

// s009 (Scott: "bind the files of a folder first"): one folder -> ONE sealed
// tar.zst file (no parts, no index, no manifest) -- for the hot folder and
// right-click Seal. Written via <out>.part, fsync'd, renamed; then PROVEN:
// reopened with the file key kept from the seal, every tar entry walked and
// every file compared byte for byte with the folder on disk, the counts
// equal. Fail closed: an unreadable file, a file that changes, or any
// difference -> nothing is left at `out` and vault::Error is thrown.
// Entries are named "<folder name>/...", so it unpacks as the folder.
struct BundleResult {
    std::uint64_t files = 0, dirs = 0, links = 0, bytes = 0;
    std::vector<IndexEntry> entries;      // s012: what is inside, tar order (for the catalog)
    std::string digest;                   // s016: list_bundle only -- FolderDigest of what was read
};

// s016 (FORMAT.md "Entries": a folder's sha256): a folder's CONTENT
// fingerprint -- SHA-256 over, for each entry in tar order, its type
// letter, 0x00, its path, 0x00, its size in decimal, 0x00, then (a file)
// its bytes. Taken from the seal by list_bundle; the gate takes the same
// from a kept folder, so a file edited with its date and size kept is still
// caught.
class FolderDigest {
public:
    void entry(char type, const std::string& path, std::uint64_t size);
    void data(const void* p, std::size_t n);
    std::string hex();                    // once; the object is spent after
private:
    vault::crypto::Sha256 m_sha;
};
BundleResult seal_folder(const std::filesystem::path& dir, const std::filesystem::path& out,
                         const std::vector<vault::Recipient>& rs);

// The finished archives in an outbox (folders holding <name>.manifest.json;
// ".incomplete" folders are never listed), newest name first. Read from the
// clear manifests -- no key needed.
struct SetInfo {
    std::filesystem::path dir;
    std::string name, created;
    std::uint64_t total_size = 0;
    std::size_t parts = 0;
    std::string problem;          // manifest unreadable: listed, with why
};
std::vector<SetInfo> list_sets(const std::filesystem::path& outbox);

// The archive's base name from its folder ("…/yearly-2026-10-11").
std::string base_name(const std::filesystem::path& dir);

}  // namespace samson::archive
