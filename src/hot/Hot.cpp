#include "catalog/Record.hpp"
#include "hot/Hot.hpp"
#include "prefs/Settings.hpp"
#include "vault/Error.hpp"
#include "vault/Seal.hpp"
#include "archive/Archive.hpp"

#include <fcntl.h>
#include <stdio.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <fstream>

namespace samson::hot {

Paths paths_at(const fs::path& root) {
    Paths p;
    p.root = root;
    p.seal = root / "seal";
    p.sealed = root / "sealed";
    p.done = root / "seal-done";
    p.trash = root / "trash";
    p.waiting = root / ".waiting";
    return p;
}

Paths default_paths() {
    // s014: SAMSON_HOT_DIR (tests) > Preferences -> Paths > ~/Samson.
    return paths_at(prefs::samson_dir());
}

void ensure(const Paths& p) {
    fs::create_directories(p.seal);
    fs::create_directories(p.sealed);
    // Plaintext waits in seal/ and lives on in seal-done/: private. (s015: a
    // seal-done inside a locked container is not made here -- it is not there.)
    fs::permissions(p.seal, fs::perms::owner_all, fs::perm_options::replace);
    if (!p.locked) {
        fs::create_directories(p.done);
        fs::permissions(p.done, fs::perms::owner_all, fs::perm_options::replace);
    }
}

namespace {
bool under(const fs::path& child, const fs::path& parent) {
    auto c = child.begin(), p = parent.begin();
    for (; p != parent.end(); ++p, ++c) {
        if (p->empty()) continue;                  // trailing "/"
        if (c == child.end() || *c != *p) return false;
    }
    return true;
}
}  // namespace

bool inside_root(const fs::path& p, const Paths& hp) {
    std::error_code ec;
    const fs::path a = fs::weakly_canonical(fs::absolute(p, ec), ec);
    const fs::path s = fs::weakly_canonical(hp.root, ec);
    return !s.empty() && under(a, s);
}

bool inside_seal(const fs::path& p, const Paths& hp) {
    std::error_code ec;
    const fs::path a = fs::weakly_canonical(fs::absolute(p, ec), ec);
    const fs::path s = fs::weakly_canonical(hp.seal, ec);
    return !s.empty() && under(a, s);
}

std::string refuse_open_into_seal(const Paths& hp) {
    return "opened files can't go into the hot folder (" + hp.seal.string() +
           ") -- it would seal them again. Pick another folder, or leave -o off (RAM).";
}

bool skip_name(const std::string& n) {
    if (n.empty() || n[0] == '.' || n.back() == '~') return true;
    auto ends = [&](const char* e) {
        const std::string s(e);
        return n.size() >= s.size() && n.compare(n.size() - s.size(), s.size(), s) == 0;
    };
    return ends(".part") || ends(".crdownload") || ends(".tmp") || ends(".download") || ends(".smsn");
}

std::string files_word(std::size_t n) {
    return std::to_string(n) + (n == 1 ? " file" : " files");
}

std::string items_word(std::size_t files, std::size_t folders) {
    std::string s;
    if (folders) s = std::to_string(folders) + (folders == 1 ? " folder" : " folders");
    if (files || !folders) s += (s.empty() ? "" : " and ") + files_word(files);
    return s;
}

namespace {
// .waiting/.lock -- the same lock originals::file_waiting takes. Blocking:
// a filer holds it for one copy at a time. An empty dir = no lock.
struct WaitLock {
    int fd = -1;
    explicit WaitLock(const fs::path& dir) {
        if (dir.empty()) return;
        std::error_code ec;
        fs::create_directories(dir, ec);
        ::chmod(dir.c_str(), 0700);
        fd = ::open((dir / ".lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        if (fd >= 0) while (::flock(fd, LOCK_EX) != 0 && errno == EINTR) {}
    }
    ~WaitLock() { if (fd >= 0) ::close(fd); }
};

void fsync_fd_path(const fs::path& p, int flags) {
    const int fd = ::open(p.c_str(), flags | O_CLOEXEC);
    if (fd >= 0) { (void)::fsync(fd); ::close(fd); }
}

// One file, its bytes fsync'd; mode and date kept.
bool copy_file_synced(const fs::path& from, const fs::path& to, std::string& why) {
    const int in = ::open(from.c_str(), O_RDONLY | O_CLOEXEC);
    if (in < 0) { why = std::string("read: ") + std::strerror(errno); return false; }
    struct stat st{};
    ::fstat(in, &st);
    const int out = ::open(to.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (out < 0) { why = std::string("write: ") + std::strerror(errno); ::close(in); return false; }
    std::vector<char> buf(1 << 20);
    bool ok = true;
    for (;;) {
        const ssize_t n = ::read(in, buf.data(), buf.size());
        if (n < 0) { if (errno == EINTR) continue; why = std::string("read: ") + std::strerror(errno); ok = false; break; }
        if (n == 0) break;
        for (ssize_t off = 0; off < n;) {
            const ssize_t w = ::write(out, buf.data() + off, static_cast<std::size_t>(n - off));
            if (w < 0) {
                if (errno == EINTR) continue;
                why = errno == ENOSPC ? std::string("the drive is full") : std::string("write: ") + std::strerror(errno);
                ok = false;
                break;
            }
            off += w;
        }
        if (!ok) break;
    }
    if (ok && ::fsync(out) != 0) { why = std::string("fsync: ") + std::strerror(errno); ok = false; }
    if (ok) {
        ::fchmod(out, st.st_mode & 07777);
        const struct timespec t[2] = {st.st_atim, st.st_mtim};
        ::futimens(out, t);
    }
    ::close(in);
    if (::close(out) != 0 && ok) { why = std::string("close: ") + std::strerror(errno); ok = false; }
    return ok;
}

// A file or folder tree: files fsync'd, links as links, every date kept
// (the folder gate compares them -- s015).
bool copy_tree(const fs::path& from, const fs::path& to, std::string& why) {
    struct stat st{};
    if (::lstat(from.c_str(), &st) != 0) { why = std::string("read: ") + std::strerror(errno); return false; }
    if (S_ISLNK(st.st_mode)) {
        std::error_code ec;
        fs::copy_symlink(from, to, ec);
        if (ec) { why = "link: " + ec.message(); return false; }
        return true;
    }
    if (S_ISREG(st.st_mode)) return copy_file_synced(from, to, why);
    if (!S_ISDIR(st.st_mode)) return true;   // a socket or a fifo: nothing to keep
    if (::mkdir(to.c_str(), 0700) != 0) { why = std::string("mkdir: ") + std::strerror(errno); return false; }
    std::error_code ec;
    for (const auto& d : fs::directory_iterator(from, ec))
        if (!copy_tree(d.path(), to / d.path().filename(), why)) return false;
    if (ec) { why = "list: " + ec.message(); return false; }
    ::chmod(to.c_str(), st.st_mode & 07777);
    fsync_fd_path(to, O_RDONLY | O_DIRECTORY);
    const struct timespec t[2] = {st.st_atim, st.st_mtim};
    ::utimensat(AT_FDCWD, to.c_str(), t, AT_SYMLINK_NOFOLLOW);
    return true;
}

bool same_file_bytes(const fs::path& a, const fs::path& b) {
    std::ifstream x(a, std::ios::binary), y(b, std::ios::binary);
    if (!x || !y) return false;
    std::vector<char> p(1 << 20), q(1 << 20);
    for (;;) {
        x.read(p.data(), static_cast<std::streamsize>(p.size()));
        y.read(q.data(), static_cast<std::streamsize>(q.size()));
        const auto n = x.gcount(), m = y.gcount();
        if (n != m) return false;
        if (n == 0) return true;
        if (std::memcmp(p.data(), q.data(), static_cast<std::size_t>(n)) != 0) return false;
    }
}

// What copy_tree keeps: plain files, folders, links (a socket or a fifo is not
// kept, so the compare must not count one either -- s015 review).
bool kept_kind(const fs::file_status& st) {
    return fs::is_regular_file(st) || fs::is_directory(st) || fs::is_symlink(st);
}

// The copy against its source: the same names, kinds, sizes and bytes.
bool same_tree(const fs::path& a, const fs::path& b) {
    std::error_code ec;
    const auto sa = fs::symlink_status(a, ec), sb = fs::symlink_status(b, ec);
    if (sa.type() != sb.type()) return false;
    if (fs::is_symlink(sa)) return fs::read_symlink(a, ec) == fs::read_symlink(b, ec);
    if (fs::is_regular_file(sa)) return fs::file_size(a, ec) == fs::file_size(b, ec) && same_file_bytes(a, b);
    if (!fs::is_directory(sa)) return true;
    std::size_t na = 0, nb = 0;
    for (const auto& d : fs::directory_iterator(a, ec)) {
        if (!kept_kind(d.symlink_status(ec))) continue;
        ++na;
        if (!same_tree(d.path(), b / d.path().filename())) return false;
    }
    if (ec) return false;
    for (const auto& d : fs::directory_iterator(b, ec)) if (kept_kind(d.symlink_status(ec))) ++nb;
    return na == nb;
}

void writable_tree(const fs::path& p) {   // a read-only folder inside would stop remove_all half way
    std::error_code ec;
    if (!fs::is_directory(fs::symlink_status(p, ec))) return;
    ::chmod(p.c_str(), 0700);
    for (fs::recursive_directory_iterator it(p, ec), end; !ec && it != end; it.increment(ec))
        if (it->is_directory(ec) && !it->is_symlink(ec)) ::chmod(it->path().c_str(), 0700);
}

// Never over something already there (s015 review: two filers, one name).
int rename_noreplace(const fs::path& a, const fs::path& b) {
    if (::renameat2(AT_FDCWD, a.c_str(), AT_FDCWD, b.c_str(), RENAME_NOREPLACE) == 0) return 0;
    if (errno != EINVAL && errno != ENOSYS) return -1;
    std::error_code ec;   // a filesystem without RENAME_NOREPLACE: look, then rename
    if (fs::exists(fs::symlink_status(b, ec))) { errno = EEXIST; return -1; }
    return ::rename(a.c_str(), b.c_str());
}
}  // namespace

fs::path numbered(const fs::path& p, int k, bool folder) {
    if (k <= 1) return p;
    const fs::path n = p.filename();
    const std::string tag = " (" + std::to_string(k) + ")";
    if (folder || n.extension().empty() || n.stem().empty()) return p.parent_path() / (n.string() + tag);
    return p.parent_path() / (n.stem().string() + tag + n.extension().string());
}

bool internal_name(const std::string& n) {
    return n == ".entries" || n == ".lock" || n.rfind(".samson-part-", 0) == 0 || n.rfind(".samson-leftover-", 0) == 0;
}

bool move_original(const fs::path& from, fs::path& to, std::string& why) {
    std::error_code ec;
    const bool folder = fs::is_directory(fs::symlink_status(from, ec));
    // The same drive: one rename; a name taken meanwhile -> the next " (k)".
    for (int k = 1; k < 10000; ++k) {
        const fs::path cand = numbered(to, k, folder);
        if (rename_noreplace(from, cand) == 0) { to = cand; return true; }
        if (errno == EEXIST || errno == ENOTEMPTY) continue;
        if (errno == EXDEV) break;
        why = std::strerror(errno);
        return false;
    }
    if (errno != EXDEV) { why = "no free name"; return false; }
    // Across drives: copy into a hidden name beside it (nothing half-copied
    // ever carries the real name), compare, place it, THEN remove the source.
    const fs::path tmp = to.parent_path() / (".samson-part-" + catalog::new_id().substr(0, 8) + "-" + to.filename().string());
    if (!copy_tree(from, tmp, why) || !same_tree(from, tmp)) {
        if (why.empty()) why = "the copy did not read back the same";
        writable_tree(tmp);
        std::error_code e2;
        fs::remove_all(tmp, e2);   // only ever our own hidden copy
        return false;
    }
    fsync_fd_path(tmp.parent_path(), O_RDONLY | O_DIRECTORY);
    bool placed = false;
    for (int k = 1; k < 10000 && !placed; ++k) {
        const fs::path cand = numbered(to, k, folder);
        if (rename_noreplace(tmp, cand) == 0) { to = cand; placed = true; break; }
        if (errno != EEXIST && errno != ENOTEMPTY) break;
    }
    if (!placed) {
        why = std::string("could not name the copy: ") + std::strerror(errno);
        writable_tree(tmp);
        std::error_code e2;
        fs::remove_all(tmp, e2);
        return false;
    }
    fsync_fd_path(to.parent_path(), O_RDONLY | O_DIRECTORY);
    writable_tree(from);
    fs::remove_all(from, ec);
    if (ec) {
        // Part of the source would not go: hide what is left, so the hot
        // folder never seals (or files) a half of it again.
        std::error_code e2;
        const fs::path left = from.parent_path() / (".samson-leftover-" + catalog::new_id().substr(0, 8) + "-" + from.filename().string());
        fs::rename(from, left, e2);
        why = "the copy is in place, but part of the original could not be removed (" + ec.message() + ") -- left as " +
              left.filename().string();
    }
    return true;
}

fs::path entry_for(const Paths& p, const fs::path& item) {
    return p.waiting / ".entries" / (item.filename().string() + ".json");
}

Result process(const fs::path& src, const Paths& p, const std::vector<vault::Recipient>& rs, const std::string& by) {
    Result r;
    r.in = src;
    std::error_code ec;
    const bool folder = fs::is_directory(fs::symlink_status(src, ec));
    const fs::path name = src.filename();
    const std::string tail = folder ? ".tar.zst.smsn" : ".smsn";

    // One name for both sides, so sealed/ and seal-done/ stay paired.
    fs::path pick;
    for (int k = 1; k < 10000; ++k) {
        fs::path cand = name;
        if (k > 1) {
            cand = folder ? fs::path(name.string() + " (" + std::to_string(k) + ")")
                          : fs::path(name.stem().string() + " (" + std::to_string(k) + ")" + name.extension().string());
        }
        const fs::path o = p.sealed / (cand.string() + tail);
        const fs::path part = p.sealed / (cand.string() + tail + ".part");
        if (!fs::exists(fs::symlink_status(o, ec)) && !fs::exists(fs::symlink_status(part, ec)) &&
            !fs::exists(fs::symlink_status(p.arrive() / cand, ec))) {
            pick = cand;
            break;
        }
    }
    if (pick.empty()) { r.why = "no free name in sealed/"; return r; }
    r.out = p.sealed / (pick.string() + tail);
    r.kept = p.arrive() / pick;

    catalog::Entry entry;
    try {
        fs::create_directories(p.sealed);
        if (folder) entry = catalog::folder_entry(src, r.out, archive::seal_folder(src, r.out, rs), by);
        else entry = catalog::file_entry(src, r.out, vault::seal_file_proved(src, r.out, rs), by);
    } catch (const std::exception& e) {
        r.why = e.what();
        return r;
    }
    fs::create_directories(p.arrive(), ec);
    ::chmod(p.arrive().c_str(), 0700);
    // s015: into .waiting only under its lock -- a filer never sees an
    // original there without its entry, nor records it before we do.
    WaitLock lock(p.locked ? p.waiting : fs::path());
    std::string why;
    if (!move_original(src, r.kept, why)) {
        // The original could not leave: take the seal back, so the two
        // never disagree about what is done.
        std::error_code ec2;
        fs::remove(r.out, ec2);
        r.why = std::string("sealed, but the original could not be moved to ") + (p.locked ? "wait" : "seal-done") +
                " (" + why + ")";
        return r;
    }
    r.ok = true;
    r.why = why;   // a note when the copy worked but the source stayed
    entry.kept = r.kept.string();
    // One id from the start: filing a waiting original records the same item again.
    if (entry.id.empty()) entry.id = catalog::new_id();
    if (entry.sealed_at.empty()) entry.sealed_at = catalog::now_iso();
    if (p.locked) {
        // It waits for the originals container; filing it needs its entry.
        const fs::path ef = entry_for(p, r.kept);
        fs::create_directories(ef.parent_path(), ec);
        ::chmod(ef.parent_path().c_str(), 0700);
        const fs::path tmp = ef.string() + ".part";
        bool wrote = false;
        {
            std::ofstream o(tmp, std::ios::trunc);
            o << catalog::to_json(entry) << "\n";
            o.flush();
            wrote = static_cast<bool>(o);
        }
        if (wrote) { fs::rename(tmp, ef, ec); wrote = !ec; }
        if (!wrote) {
            // No entry beside it = a filer could never tell the catalog: undo.
            std::error_code e2;
            fs::remove(tmp, e2);
            fs::rename(r.kept, src, e2);
            if (!e2) fs::remove(r.out, e2);
            r.ok = false;
            r.why = "sealed, but its catalog entry could not be written beside the waiting original (is the drive full?)";
            return r;
        }
        r.waits = true;
    }
    r.catalog = catalog::note(entry, rs);
    return r;
}

// ── Watcher ─────────────────────────────────────────────────────────────────
bool Watcher::signature(const fs::path& item, Sig& out) {
    std::error_code ec;
    const auto st = fs::symlink_status(item, ec);
    if (ec) return false;
    if (fs::is_regular_file(st)) {
        out.size = fs::file_size(item, ec);
        if (ec) return false;
        out.mtime = fs::last_write_time(item, ec);
        out.count = 1;
        return !ec;
    }
    if (!fs::is_directory(st)) return false;
    Sig s;
    for (auto it = fs::recursive_directory_iterator(item, fs::directory_options::none, ec);
         !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
        const std::string n = it->path().filename().string();
        if (it->is_symlink(ec)) continue;
        if (!it->is_regular_file(ec)) {
            if (it->is_directory(ec)) {
                const auto t = fs::last_write_time(it->path(), ec);
                if (!ec && t > s.mtime) s.mtime = t;
            }
            continue;
        }
        // Something still arriving inside: not yet.
        if (n.size() > 5 && (n.compare(n.size() - 5, 5, ".part") == 0)) return false;
        if (n.size() > 11 && n.compare(n.size() - 11, 11, ".crdownload") == 0) return false;
        if (n.rfind(".goutputstream-", 0) == 0) return false;
        ++s.count;
        s.size += it->file_size(ec);
        const auto t = it->last_write_time(ec);
        if (t > s.mtime) s.mtime = t;
    }
    if (ec) return false;                 // unreadable: leave it, say nothing
    if (s.count == 0) return false;       // an empty folder (or one just made): wait
    out = s;
    return true;
}

std::vector<fs::path> Watcher::ready(std::chrono::milliseconds settle) {
    const auto now = std::chrono::steady_clock::now();
    std::vector<fs::path> out;
    std::set<fs::path> present;
    std::error_code ec;
    for (fs::directory_iterator it(m_p.seal, ec), end; !ec && it != end; it.increment(ec)) {
        const fs::path f = it->path();
        const std::string n = f.filename().string();
        if (it->is_symlink(ec)) continue;
        const bool dir = it->is_directory(ec);
        if (!dir && n.size() > 5 && n.compare(n.size() - 5, 5, ".smsn") == 0 && n[0] != '.') {
            if (m_smsn_told.insert(f).second) m_smsn_new.insert(f);
            continue;
        }
        if (dir ? (n.empty() || n[0] == '.') : skip_name(n)) continue;
        if (!dir && !it->is_regular_file(ec)) continue;
        Sig sig;
        // Empty, or still arriving (.part inside): inotify wakes us when it changes.
        if (!signature(f, sig)) continue;
        if (auto fit = m_failed.find(f); fit != m_failed.end()) {
            if (fit->second == sig) continue;   // unchanged since it failed
            m_failed.erase(fit);
        }
        present.insert(f);
        if (settle.count() == 0) { out.push_back(f); continue; }
        auto sit = m_seen.find(f);
        if (sit == m_seen.end() || !(sit->second.sig == sig)) {
            m_seen[f] = {sig, now};
            continue;
        }
        if (now - sit->second.first >= settle) out.push_back(f);
    }
    for (auto it = m_seen.begin(); it != m_seen.end();)
        it = present.count(it->first) ? std::next(it) : m_seen.erase(it);
    for (const auto& f : out) m_seen.erase(f);
    std::sort(out.begin(), out.end());
    return out;
}

void Watcher::failed(const fs::path& f) {
    Sig sig;
    if (signature(f, sig)) m_failed[f] = sig;
}

std::vector<fs::path> Watcher::take_already_sealed() {
    std::vector<fs::path> v(m_smsn_new.begin(), m_smsn_new.end());
    m_smsn_new.clear();
    return v;
}

std::size_t Watcher::waiting() const {
    std::size_t n = 0;
    std::error_code ec;
    for (fs::directory_iterator it(m_p.seal, ec), end; !ec && it != end; it.increment(ec)) {
        const std::string name = it->path().filename().string();
        const bool dir = it->is_directory(ec);
        if (dir ? (name.empty() || name[0] == '.') : skip_name(name)) continue;
        Sig sig;
        if (dir && !signature(it->path(), sig)) continue;   // empty: nothing to seal yet
        ++n;
    }
    return n;
}

}  // namespace samson::hot
