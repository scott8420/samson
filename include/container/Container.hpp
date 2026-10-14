#pragma once
// Containers (M5, s007) -- a LUKS2 file that mounts as a disk.
//
// The kernel does the encryption (dm-crypt); Samson never writes a block
// layer (RULES: containers are LUKS2). What Samson adds is the KEY:
//
//   a random 32-byte container key fills LUKS keyslot 0. The key is sealed
//   (vault, the same seal as a file) to both YubiKeys AND the paper key, and
//   the seal is stored INSIDE the LUKS2 header as a token of type "samson".
//   No sidecar file to lose: the container carries its own way back in.
//
// Opening = read the token (no key) -> open the seal (PIN, touch, or the
// paper code) -> udisks: attach the file as a loop disk, unlock with the key,
// mount at /run/media/USER/LABEL. No root anywhere. docs/FORMAT.md
// "Containers" is the spec, with the by-hand recovery recipe.
//
// Two halves:
//   Luks.cpp    libcryptsetup on the FILE: create, read the token, grow,
//               check a key. Needs no root and no udisks (headless-tested).
//   Udisks.cpp  the system bus (GDBus, no GTK): attach / unlock / format /
//               mount / lock, and "is this file open, and where?".

#include "vault/Bytes.hpp"
#include "vault/Keys.hpp"

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <stdexcept>
#include <string>
#include <vector>

namespace samson::container {

class Error : public std::runtime_error {
public:
    enum class Kind { Exists, NotContainer, Luks, Udisks, Busy, NotAuthorized, NoBus, Size, Io };
    Error(Kind k, const std::string& what) : std::runtime_error(what), m_kind(k) {}
    Kind kind() const { return m_kind; }
private:
    Kind m_kind;
};

// (done, total) bytes. Called often; the caller throttles. A stop flag set
// to true makes the run throw vault::Error(Errc::Cancelled) and clean up.
using Progress = std::function<void(std::uint64_t, std::uint64_t)>;

constexpr std::uint64_t kMiB = 1024ull * 1024;
constexpr std::uint64_t kMinSize = 32 * kMiB;        // LUKS2 header is 16 MiB; ext4 wants room
constexpr std::size_t   kKeyBytes = 32;

// Parse "10G", "512M", "1.5G", "2048" (MiB when bare). 0 on nonsense.
std::uint64_t parse_size(const std::string& s);
std::string   human_size(std::uint64_t n);
// ext4 labels hold 16 bytes: the file's stem, trimmed to fit.
std::string   label_for(const std::filesystem::path& file);

// ── the file (Luks.cpp) ──────────────────────────────────────────────────────

struct Info {
    std::filesystem::path file;
    std::string   uuid;            // LUKS UUID
    std::uint64_t file_size = 0;
    std::uint64_t data_offset = 0; // bytes of header before the data
    std::string   created;         // from the token, YYYY-MM-DD
    vault::Bytes  seal;            // the sealed container key (opaque)
};

// Writes a NEW container at `file` (refuses if anything is there): fills
// `size` bytes with random data (so the locked file shows nothing of what
// is used), formats LUKS2 (aes-xts-plain64, 512-bit volume key, 4 KiB
// sectors), puts a fresh random key in keyslot 0, seals that key to `rs`
// (vault policy: 2 YubiKeys + recovery, or refused) into the "samson" token.
// Returns the key, still in memory, so the caller can make the filesystem
// without asking for a PIN. Fail closed: any error or Cancel removes the
// file. The file has no filesystem yet -- see Udisks::format.
vault::Secret create(const std::filesystem::path& file, std::uint64_t size,
                     const std::vector<vault::Recipient>& rs, const std::string& today,
                     const Progress& progress, const std::atomic<bool>* stop);

// Reads the header and the token. No key. Throws NotContainer if this is
// not LUKS2 or has no samson token.
Info inspect(const std::filesystem::path& file);
bool looks_like_container(const std::filesystem::path& file);   // no throw

// Opens the seal with any of `ids` (vault::Error NoKey if none fits) and
// checks the key against the LUKS keyslot (Luks error if it does not).
vault::Secret unseal(const Info& info, const std::vector<const vault::Identity*>& ids);
bool key_fits(const std::filesystem::path& file, const vault::Secret& key);

// Grows a LOCKED container to `new_size` (random-filled tail). The LUKS
// data segment is "dynamic", so the next unlock maps the whole file; the
// filesystem is grown at the next open (Udisks::grow_filesystem).
void grow(const std::filesystem::path& file, std::uint64_t new_size,
          const Progress& progress, const std::atomic<bool>* stop);

// ── udisks (Udisks.cpp) ──────────────────────────────────────────────────────

struct State {
    bool          attached = false;   // a loop disk backs this file
    bool          unlocked = false;   // ... and its cleartext disk exists
    std::string   loop;               // udisks object paths
    std::string   cleartext;
    std::string   device;             // /dev/dm-N, for messages
    std::string   mount;              // "" when not mounted
    int           mount_tries = 0;    // open(): quiet tries the mount took (diagnosis)
};

class Udisks {
public:
    Udisks();                          // connects to the system bus; NoBus if it cannot
    ~Udisks();
    Udisks(const Udisks&) = delete;
    Udisks& operator=(const Udisks&) = delete;

    State state(const std::filesystem::path& file);

    // Attach + unlock (+ mount when `mount` is true). Returns the state.
    // If the file is already open, mounts it if needed and returns.
    State open(const std::filesystem::path& file, const vault::Secret& key, bool mount = true);
    // ext4 on the unlocked container, owned by the caller (take-ownership).
    void format(const State& s, const std::string& label);
    // Grows the mounted ext4 to fill the disk when the file was grown.
    // Returns true if it grew something.
    bool grow_filesystem(const State& s);
    // Unmount (Busy if files in it are open), lock, detach. Quiet if the
    // file is not open. `quiet`: cleanup after a failure -- never asks for a
    // password (polkit); throws instead.
    void lock(const std::filesystem::path& file, bool quiet = false);

private:
    struct Impl;
    Impl* m;
};

// ── the list Samson shows (~/.config/samson/containers.json) ────────────────

class List {
public:
    static std::filesystem::path default_path();
    static List load(const std::filesystem::path& p);     // missing -> empty
    void save(const std::filesystem::path& p) const;
    const std::vector<std::filesystem::path>& files() const { return m_files; }
    bool add(const std::filesystem::path& f);                // false if already listed
    bool remove(const std::filesystem::path& f);
    void insert(std::size_t at, const std::filesystem::path& f);   // undo of remove
    std::size_t index_of(const std::filesystem::path& f) const;      // npos if absent
    // The default container (s011, Scott: "be able to set the container") --
    // the one the GNOME tile's switch opens. Empty = none. Removing it from
    // the list clears it; it is only ever one of the listed files.
    const std::filesystem::path& default_file() const { return m_default; }
    bool is_default(const std::filesystem::path& f) const;
    void set_default(const std::filesystem::path& f);                // empty clears; unlisted: ignored
private:
    std::vector<std::filesystem::path> m_files;
    std::filesystem::path m_default;
};

}  // namespace samson::container
