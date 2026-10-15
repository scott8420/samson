#include "originals/Originals.hpp"
#include "prefs/Settings.hpp"
#include "catalog/Health.hpp"
#include "archive/Archive.hpp"
#include "vault/Bytes.hpp"
#include "vault/Crypto.hpp"

#include "json.hpp"


#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <set>
#include <sstream>
#include <stdexcept>

namespace samson::originals {

namespace {

using json = nlohmann::json;
constexpr std::size_t kBuf = 1 << 20;

bool stopped(const std::atomic<bool>* s) { return s && s->load(); }

fs::path canon(const fs::path& p) {
    std::error_code ec;
    auto c = fs::weakly_canonical(p, ec);
    return ec ? p.lexically_normal() : c;
}

bool under(const fs::path& p, const fs::path& root) {
    const auto a = canon(p), b = canon(root);
    auto ai = a.begin();
    for (auto bi = b.begin(); bi != b.end(); ++bi, ++ai) {
        if (bi->empty()) continue;   // a trailing separator
        if (ai == a.end() || *ai != *bi) return false;
    }
    return true;
}

std::string human(std::uint64_t n) {
    const char* u[] = {"bytes", "kB", "MB", "GB", "TB"};
    double v = static_cast<double>(n);
    int i = 0;
    while (v >= 1000.0 && i < 4) { v /= 1000.0; ++i; }
    char b[32];
    if (i == 0) std::snprintf(b, sizeof b, "%llu bytes", static_cast<unsigned long long>(n));
    else std::snprintf(b, sizeof b, "%.1f %s", v, u[i]);
    return b;
}

std::string local_time(std::int64_t t) {
    std::time_t tt = static_cast<std::time_t>(t);
    char b[32];
    std::strftime(b, sizeof b, "%Y-%m-%d %H:%M", std::localtime(&tt));
    return b;
}

std::int64_t mtime_of(const fs::path& p) {
    struct stat st{};
    return ::lstat(p.c_str(), &st) == 0 ? static_cast<std::int64_t>(st.st_mtime) : 0;
}

std::uint64_t bytes_on_disk(const fs::path& p) {
    std::error_code ec;
    if (fs::is_regular_file(fs::symlink_status(p, ec))) return fs::file_size(p, ec);
    std::uint64_t n = 0;
    for (fs::recursive_directory_iterator it(p, ec), end; !ec && it != end; it.increment(ec))
        if (it->is_regular_file(ec) && !it->is_symlink(ec)) n += it->file_size(ec);
    return n;
}

bool skip_mirror(const std::string& name) {
    if (name.empty() || name[0] == '.') return true;
    return name.size() > 5 && name.compare(name.size() - 5, 5, ".part") == 0;
}

// "Taxes/a/b.pdf" -> "a/b.pdf"; "Taxes" -> "".
std::string drop_top(const std::string& p) {
    const auto s = p.find('/');
    return s == std::string::npos ? std::string() : p.substr(s + 1);
}

void fsync_path(const fs::path& p, int flags) {
    const int fd = ::open(p.c_str(), flags | O_CLOEXEC);
    if (fd >= 0) { (void)::fsync(fd); ::close(fd); }
}

void copy_one(const fs::path& from, const fs::path& to, const std::function<void(std::uint64_t)>& progress,
              const std::atomic<bool>* stop, std::uint64_t& done) {
    std::error_code ec;
    fs::create_directories(to.parent_path(), ec);
    if (ec) throw std::runtime_error("cannot make " + to.parent_path().string() + ": " + ec.message());
    const fs::path part = to.string() + ".part";
    const int in = ::open(from.c_str(), O_RDONLY | O_CLOEXEC);
    if (in < 0) throw std::runtime_error(std::string("cannot read: ") + std::strerror(errno));
    const int out = ::open(part.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (out < 0) { const int e = errno; ::close(in); throw std::runtime_error(std::string("cannot write: ") + std::strerror(e)); }
    std::vector<char> buf(kBuf);
    bool ok = true;
    std::string why;
    for (;;) {
        if (stopped(stop)) { ok = false; why = "stopped"; break; }
        const ssize_t n = ::read(in, buf.data(), buf.size());
        if (n < 0) { if (errno == EINTR) continue; ok = false; why = std::string("read: ") + std::strerror(errno); break; }
        if (n == 0) break;
        for (ssize_t off = 0; off < n;) {
            const ssize_t w = ::write(out, buf.data() + off, static_cast<std::size_t>(n - off));
            if (w < 0) { if (errno == EINTR) continue; ok = false; why = std::string("write: ") + std::strerror(errno); break; }
            off += w;
        }
        if (!ok) break;
        done += static_cast<std::uint64_t>(n);
        if (progress) progress(static_cast<std::uint64_t>(n));   // s017: bytes just read (every progress here: increments)
    }
    if (ok && ::fsync(out) != 0) { ok = false; why = std::string("fsync: ") + std::strerror(errno); }
    ::close(in);
    if (::close(out) != 0 && ok) { ok = false; why = std::string("close: ") + std::strerror(errno); }
    if (!ok) { fs::remove(part, ec); throw std::runtime_error(why); }
    fs::last_write_time(part, fs::last_write_time(from, ec), ec);
    fs::rename(part, to, ec);
    if (ec) { std::error_code e2; fs::remove(part, e2); throw std::runtime_error("rename: " + ec.message()); }
    fsync_path(to.parent_path(), O_RDONLY | O_DIRECTORY);
}

// The kept original against what was sealed. "" = the same.
std::string kept_differs(const catalog::Entry& e, const fs::path& kept,
                         const std::function<void(std::uint64_t)>& progress, const std::atomic<bool>* stop) {
    std::error_code ec;
    const auto st = fs::symlink_status(kept, ec);
    if (e.kind == "file") {
        if (!fs::is_regular_file(st)) return "not a plain file any more";
        if (e.sha256.empty()) return "no fingerprint was taken when it was sealed";
        const auto sz = fs::file_size(kept, ec);
        if (sz != e.size) return "its size changed (" + human(e.size) + " sealed, " + human(sz) + " now)";
        const std::string h = sha256_file(kept, progress, stop);
        if (stopped(stop)) return "stopped";
        if (h != e.sha256) return "its contents changed since it was sealed";
        return "";
    }
    if (e.kind == "folder") {
        if (!fs::is_directory(st)) return "not a folder any more";
        if (e.members.empty()) return "the catalog has no listing of it";
        if (auto d = folder_differs(kept, e.members); !d.empty()) return d;
        // s016 (review): a folder whose listing was taken from its seal also has
        // a CONTENT fingerprint -- a file edited with its size and date kept
        // (rsync -t, a photo tool's "keep date") is caught here.
        if (!e.sha256.empty()) {
            archive::FolderDigest dg;
            std::vector<char> buf(1 << 16);
            for (const auto& m : e.members) {
                if (stopped(stop)) return "stopped";
                const std::string rel = drop_top(m.path);
                const fs::path abs = rel.empty() ? kept : kept / rel;
                if (m.type != 'f') { dg.entry(m.type, m.path, 0); continue; }
                const auto sz = fs::file_size(abs, ec);
                if (ec) return rel + " cannot be read";
                dg.entry('f', m.path, sz);
                std::ifstream in(abs, std::ios::binary);
                if (!in) return rel + " cannot be read";
                while (in) {
                    in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
                    const auto got = in.gcount();
                    if (got <= 0) break;
                    dg.data(buf.data(), static_cast<std::size_t>(got));
                    if (progress) progress(static_cast<std::uint64_t>(got));
                }
                if (in.bad()) return rel + " cannot be read";
            }
            if (dg.hex() != e.sha256) return "its contents changed since it was sealed";
        }
        return "";
    }
    return "an archive -- its originals are not Samson's to remove";
}

}  // namespace

// ── the second home ─────────────────────────────────────────────────────────
fs::path config_file() { return prefs::file(); }

namespace {
fs::path old_config_file() {   // s014 CP1's own file -- read if settings.json has no second home
    if (const char* x = std::getenv("XDG_CONFIG_HOME"); x && *x) return fs::path(x) / "samson" / "second-home.json";
    const char* h = std::getenv("HOME");
    return fs::path(h ? h : ".") / ".config" / "samson" / "second-home.json";
}

}  // namespace

std::optional<fs::path> second_home() {
    if (const auto s = prefs::load(); !s.second_home.empty()) return fs::path(s.second_home);
    std::ifstream in(old_config_file());
    if (!in) return std::nullopt;
    try {
        const auto j = json::parse(in);
        const std::string f = j.value("folder", "");
        if (f.empty()) return std::nullopt;
        return fs::path(f);
    } catch (...) {
        return std::nullopt;
    }
}

void set_second_home(const fs::path& dir, const hot::Paths& hp) {
    std::error_code ec;
    if (!dir.is_absolute()) throw std::runtime_error("the second home must be a full path (starting with /)");
    if (!fs::is_directory(dir, ec)) throw std::runtime_error(dir.string() + " is not a folder (is the drive plugged in?)");
    if (under(dir, hp.root) || under(hp.root, dir))
        throw std::runtime_error("the second home must be outside " + hp.root.string() +
                                 " -- somewhere that survives losing it (another drive, a backup folder)");
    auto st = prefs::load();
    st.second_home = canon(dir).string();
    prefs::save(st);
}

void clear_second_home() {
    auto st = prefs::load();
    st.second_home.clear();
    prefs::save(st);
    std::error_code ec;
    fs::remove(old_config_file(), ec);
}

std::optional<fs::path> copy_of(const fs::path& sealed, const fs::path& home, const hot::Paths& hp) {
    if (!under(sealed, hp.sealed)) return std::nullopt;
    const auto rel = canon(sealed).lexically_relative(canon(hp.sealed));
    if (rel.empty() || *rel.begin() == "..") return std::nullopt;
    return home / rel;
}

std::uint64_t mirror_plan(const fs::path& home, const hot::Paths& hp) {
    // s017: what Copy to Second Home will copy (size + date differ, or not
    // there) -- for "X of Y MB". A look only: names and sizes, nothing read.
    std::uint64_t total = 0;
    std::error_code ec;
    for (fs::recursive_directory_iterator it(hp.sealed, fs::directory_options::none, ec), end; !ec && it != end; it.increment(ec)) {
        const auto name = it->path().filename().string();
        if (skip_mirror(name)) { if (it->is_directory()) it.disable_recursion_pending(); continue; }
        std::error_code e2;
        if (!it->is_regular_file(e2) || it->is_symlink(e2)) continue;
        const fs::path to = home / it->path().lexically_relative(hp.sealed);
        const auto sz = it->file_size(e2);
        if (fs::is_regular_file(to, e2) && fs::file_size(to, e2) == sz && mtime_of(to) == mtime_of(it->path())) continue;
        total += sz;
    }
    return total;
}

MirrorResult mirror(const fs::path& home, bool verify, const hot::Paths& hp, const std::function<void(std::uint64_t)>& progress,
                    const std::atomic<bool>* stop) {
    MirrorResult r;
    std::error_code ec;
    if (!fs::is_directory(home, ec)) throw std::runtime_error("the second home " + home.string() + " is not there (is the drive plugged in?)");
    if (under(home, hp.root)) throw std::runtime_error("the second home must be outside " + hp.root.string());
    std::uint64_t done = 0;
    std::set<fs::path> here;
    for (fs::recursive_directory_iterator it(hp.sealed, fs::directory_options::none, ec), end; !ec && it != end; it.increment(ec)) {
        if (stopped(stop)) { r.stopped = true; break; }
        const auto name = it->path().filename().string();
        if (skip_mirror(name)) { if (it->is_directory()) it.disable_recursion_pending(); continue; }
        std::error_code e2;
        if (!it->is_regular_file(e2) || it->is_symlink(e2)) continue;
        const fs::path rel = it->path().lexically_relative(hp.sealed);
        here.insert(rel);
        const fs::path to = home / rel;
        const auto sz = it->file_size(e2);
        bool repair = false;
        if (fs::is_regular_file(to, e2) && fs::file_size(to, e2) == sz && mtime_of(to) == mtime_of(it->path())) {
            bool same = true;
            if (verify) {
                try { same = same_bytes(it->path(), to, {}, stop); } catch (...) { same = false; }
                if (stopped(stop)) { r.stopped = true; break; }
            }
            if (same) { ++r.same; continue; }
            repair = true;
        }
        try {
            copy_one(it->path(), to, progress, stop, done);
            ++(repair ? r.repaired : r.copied);
            r.bytes += sz;
        } catch (const std::exception& ex) {
            if (stopped(stop)) { r.stopped = true; break; }
            r.problems.push_back(rel.string() + ": " + ex.what());
        }
    }
    if (ec) r.problems.push_back(hp.sealed.string() + ": " + ec.message());
    std::error_code e3;
    for (fs::recursive_directory_iterator it(home, fs::directory_options::none, e3), end; !e3 && it != end; it.increment(e3)) {
        const auto name = it->path().filename().string();
        if (skip_mirror(name)) { if (it->is_directory()) it.disable_recursion_pending(); continue; }
        std::error_code e4;
        if (it->is_regular_file(e4) && !here.count(it->path().lexically_relative(home))) ++r.only_there;
    }
    return r;
}

std::vector<catalog::Entry> items_for(const catalog::Catalog& db) {
    std::vector<catalog::Entry> out;
    for (auto& e : db.items()) {
        if (e.kind == "folder") {
            if (auto full = db.item(e.id)) out.push_back(std::move(*full));
            continue;
        }
        if (e.kind == "file") out.push_back(std::move(e));
    }
    return out;
}

// ── the gate ────────────────────────────────────────────────────────────────
const char* words(Verdict v) {
    switch (v) {
        case Verdict::Ready:       return "ready to go to the Trash";
        case Verdict::NotKept:     return "not kept by Samson";
        case Verdict::Gone:        return "already removed";
        case Verdict::Changed:     return "changed since it was sealed";
        case Verdict::NoDeep:      return "no Deep Check since the seal";
        case Verdict::DeepFailed:  return "the last Deep Check found a problem";
        case Verdict::NoHome:      return "no second home picked";
        case Verdict::NoCopy:      return "no copy in the second home";
        case Verdict::CopyDiffers: return "the copy in the second home differs";
        case Verdict::SealGone:    return "the sealed file is missing";
        case Verdict::Waiting:     return "waiting to be filed";
        case Verdict::Locked:      return "in a locked container";
        case Verdict::NoPrint:     return "no fingerprint yet";
    }
    return "?";
}

Review judge(const catalog::Entry& e, const std::map<std::string, catalog::Check>& deep, const std::optional<fs::path>& home,
             const hot::Paths& hp, const std::function<void(std::uint64_t)>& progress, const std::atomic<bool>* stop) {
    Review r;
    r.item = e;
    std::error_code ec;
    if (e.kept.empty() || e.kind == "archive") { r.verdict = Verdict::NotKept; return r; }
    // s015: waiting for the originals container, or inside it while it is locked.
    if (!hp.box.empty() && under(e.kept, hp.waiting)) {
        r.verdict = Verdict::Waiting;
        r.why = "open " + box_name(hp) + " to file it";
        return r;
    }
    if (!under(e.kept, hp.done)) { r.verdict = Verdict::NotKept; return r; }
    if (hp.locked) { r.verdict = Verdict::Locked; r.why = "open " + box_name(hp); return r; }
    const fs::path kept = e.kept;
    if (!fs::exists(fs::symlink_status(kept, ec))) { r.verdict = Verdict::Gone; r.why = e.kept; return r; }
    r.bytes = bytes_on_disk(kept);
    // Cheap looks first, the reads last.
    if (!fs::is_regular_file(e.sealed, ec)) { r.verdict = Verdict::SealGone; r.why = e.sealed; return r; }
    // s016: an entry known only from the outside has nothing to compare the
    // original with until a Deep Check reads the seal and takes its fingerprint.
    if (catalog::health::needs_print(e)) { r.verdict = Verdict::NoPrint; r.why = "Health -> Deep Check takes one from the sealed file"; return r; }
    auto it = deep.find(e.sealed);
    if (it == deep.end() || it->second.at < e.sealed_at) { r.verdict = Verdict::NoDeep; r.why = "Health -> Deep Check"; return r; }
    if (!it->second.ok) { r.verdict = Verdict::DeepFailed; r.why = it->second.note; return r; }
    if (!home) { r.verdict = Verdict::NoHome; r.why = "pick one, then Copy to Second Home"; return r; }
    const auto copy = copy_of(e.sealed, *home, hp);
    if (!copy || !fs::is_regular_file(*copy, ec)) { r.verdict = Verdict::NoCopy; r.why = copy ? copy->string() : e.sealed; return r; }
    if (fs::file_size(*copy, ec) != fs::file_size(e.sealed, ec)) { r.verdict = Verdict::CopyDiffers; r.why = "a different size"; return r; }
    try {
        if (!same_bytes(e.sealed, *copy, progress, stop)) {
            if (stopped(stop)) { r.verdict = Verdict::Changed; r.why = "stopped"; return r; }
            r.verdict = Verdict::CopyDiffers; r.why = "different bytes"; return r;
        }
        if (auto d = kept_differs(e, kept, progress, stop); !d.empty()) { r.verdict = Verdict::Changed; r.why = d; return r; }
    } catch (const std::exception& ex) {
        r.verdict = Verdict::Changed;
        r.why = std::string("could not read it: ") + ex.what();
        return r;
    }
    r.verdict = Verdict::Ready;
    return r;
}

std::vector<Review> review(const std::vector<catalog::Entry>& items, const std::map<std::string, catalog::Check>& deep,
                           const std::optional<fs::path>& home, const hot::Paths& hp,
                           const std::function<void(std::uint64_t)>& progress, const std::atomic<bool>* stop) {
    std::vector<Review> out;
    std::set<std::string> seen;   // one verdict per kept place (the newest item; items come newest first)
    for (const auto& e : items) {
        if (stopped(stop)) break;
        if (e.kept.empty() || !seen.insert(canon(e.kept).string()).second) continue;
        auto r = judge(e, deep, home, hp, progress, stop);
        if (r.verdict != Verdict::NotKept) out.push_back(std::move(r));
    }
    return out;
}

CleanResult clean(const std::vector<catalog::Entry>& items, const std::map<std::string, catalog::Check>& deep,
                  const std::optional<fs::path>& home, const hot::Paths& hp,
                  const std::function<void(std::uint64_t)>& progress, const std::atomic<bool>* stop) {
    CleanResult c;
    std::set<std::string> seen;
    for (const auto& e : items) {
        if (stopped(stop)) { c.stopped = true; break; }
        if (e.kept.empty() || !seen.insert(canon(e.kept).string()).second) continue;
        const auto r = judge(e, deep, home, hp, progress, stop);   // again, now -- never an old verdict
        if (r.verdict == Verdict::NotKept || r.verdict == Verdict::Gone || r.verdict == Verdict::Waiting ||
            r.verdict == Verdict::Locked) continue;
        if (r.verdict != Verdict::Ready) {
            if (stopped(stop)) { c.stopped = true; break; }
            ++c.refused;
            c.problems.push_back(e.name + ": " + words(r.verdict) + (r.why.empty() ? "" : " (" + r.why + ")"));
            continue;
        }
        if (const auto why = to_trash(e.kept, e, r.bytes, hp); !why.empty()) {
            ++c.refused;
            c.problems.push_back(e.name + ": not moved to Samson Trash (" + why + ") -- nothing was deleted");
            continue;
        }
        ++c.trashed;
        c.bytes += r.bytes;
    }
    return c;
}

// ── Samson Trash ────────────────────────────────────────────────────────────
fs::path trash_dir(const hot::Paths& hp) { return hp.trash.empty() ? hp.root / "trash" : hp.trash; }

std::vector<TrashItem> trash_list(const hot::Paths& hp) {
    std::vector<TrashItem> out;
    std::error_code ec;
    if (hp.locked) return out;   // s015: inside the locked container -- nothing to list
    for (const auto& d : fs::directory_iterator(trash_dir(hp), ec)) {
        if (!d.is_directory()) continue;
        TrashItem t;
        t.slot = d.path();
        try {
            std::ifstream in(d.path() / "item.json");
            const auto j = json::parse(in);
            t.name = j.value("name", "");
            t.from = j.value("from", "");
            t.moved_at = j.value("moved_at", "");
            t.sealed = j.value("sealed", "");
            t.id = j.value("id", "");
            t.bytes = j.value("bytes", std::uint64_t{0});
        } catch (...) {}
        if (t.name.empty()) {   // no readable item.json: whatever is inside
            for (const auto& f : fs::directory_iterator(d.path(), ec))
                if (f.path().filename() != "item.json") { t.name = f.path().filename().string(); break; }
        }
        if (t.name.empty()) continue;
        t.what = t.slot / t.name;
        out.push_back(std::move(t));
    }
    std::sort(out.begin(), out.end(), [](const TrashItem& a, const TrashItem& b) {
        return a.slot.filename() > b.slot.filename();   // the name starts with when: newest first
    });
    return out;
}

std::string to_trash(const fs::path& original, const catalog::Entry& e, std::uint64_t bytes, const hot::Paths& hp) {
    std::error_code ec;
    if (hp.locked) return box_name(hp) + " is locked";
    if (!fs::exists(fs::symlink_status(original, ec))) return "it is not there";
    char stamp[48];
    struct timespec ts{};
    ::clock_gettime(CLOCK_REALTIME, &ts);
    const std::time_t now = ts.tv_sec;
    const auto n = std::strftime(stamp, sizeof stamp, "%Y%m%d-%H%M%S", std::gmtime(&now));
    std::snprintf(stamp + n, sizeof stamp - n, ".%09ld", static_cast<long>(ts.tv_nsec));   // two in one second keep their order
    const fs::path slot = trash_dir(hp) / (std::string(stamp) + "-" + catalog::new_id().substr(0, 8));
    fs::create_directories(slot, ec);
    if (ec) return "cannot make " + slot.string() + ": " + ec.message();
    ::chmod(trash_dir(hp).c_str(), 0700);
    const std::string name = original.filename().string();
    {
        std::ofstream o(slot / "item.json");
        o << json{{"name", name}, {"from", original.string()}, {"moved_at", catalog::now_iso()}, {"bytes", bytes},
                  {"sealed", e.sealed}, {"id", e.id}}.dump(2) << "\n";
        if (!o) { fs::remove_all(slot, ec); return "cannot write item.json"; }
    }
    if (::rename(original.c_str(), (slot / name).c_str()) != 0) {
        const int err = errno;
        fs::remove_all(slot, ec);
        return err == EXDEV ? std::string("the trash is on another drive") : std::string(std::strerror(err));
    }
    fsync_path(slot, O_RDONLY | O_DIRECTORY);
    return "";
}

std::string put_back(const TrashItem& t, const hot::Paths& hp) {
    std::error_code ec;
    if (hp.locked) return box_name(hp) + " is locked";
    if (!under(t.slot, trash_dir(hp))) return "not in Samson Trash";
    const fs::path to = t.from.empty() ? hp.done / t.name : fs::path(t.from);
    if (fs::exists(fs::symlink_status(to, ec))) return "something is already at " + to.string();
    fs::create_directories(to.parent_path(), ec);
    if (::rename(t.what.c_str(), to.c_str()) != 0) return std::strerror(errno);
    fs::remove_all(t.slot, ec);
    return "";
}

std::string delete_forever(const TrashItem& t, const hot::Paths& hp) {
    std::error_code ec;
    if (hp.locked) return box_name(hp) + " is locked";
    if (!under(t.slot, trash_dir(hp)) || canon(t.slot) == canon(trash_dir(hp))) return "not in Samson Trash";
    // Writable first: a read-only folder inside would stop remove_all half way.
    for (fs::recursive_directory_iterator it(t.slot, ec), end; !ec && it != end; it.increment(ec))
        if (it->is_directory(ec) && !it->is_symlink(ec)) ::chmod(it->path().c_str(), 0700);
    fs::remove_all(t.slot, ec);
    if (ec) return ec.message();
    return "";
}

EmptyResult empty_trash(int older_than_days, const hot::Paths& hp) {
    EmptyResult r;
    const std::time_t now = std::time(nullptr);
    for (const auto& t : trash_list(hp)) {
        if (older_than_days > 0) {
            const std::time_t at = catalog::health::parse_iso(t.moved_at);
            if (!at || now - at < static_cast<std::time_t>(older_than_days) * 86400) continue;
        }
        if (auto why = delete_forever(t, hp); !why.empty()) { r.problems.push_back(t.name + ": " + why); continue; }
        ++r.removed;
        r.bytes += t.bytes;
    }
    return r;
}

// ── revised ─────────────────────────────────────────────────────────────────
std::vector<Revised> revised(const std::vector<catalog::Entry>& items, const std::atomic<bool>* stop) {
    std::vector<Revised> out;
    std::set<std::string> seen;   // a From place: only its newest item
    for (const auto& e : items) {
        if (stopped(stop)) break;
        if (e.kind != "file" && e.kind != "folder") continue;
        // s016 (review): known only from the outside -- nothing to compare with yet.
        if (e.kind == "file" ? e.sha256.empty() : (e.scanned || e.members.empty())) continue;
        std::vector<fs::path> places;
        if (!e.source.empty() && seen.insert(canon(e.source).string()).second) places.push_back(e.source);
        if (!e.kept.empty()) places.push_back(e.kept);
        for (const auto& p : places) {
            std::error_code ec;
            const auto st = fs::symlink_status(p, ec);
            if (!fs::exists(st)) continue;
            std::string what;
            if (e.kind == "file") {
                if (!fs::is_regular_file(st)) continue;
                const auto sz = fs::file_size(p, ec);
                const auto mt = mtime_of(p);
                if (sz == e.size && mt == e.mtime) continue;
                if (sz == e.size && !e.sha256.empty()) {
                    try { if (sha256_file(p, {}, stop) == e.sha256) continue; } catch (...) {}
                }
                what = "edited " + local_time(mt) + " (now " + human(sz) + ")";
            } else {
                if (!fs::is_directory(st) || e.members.empty()) continue;
                what = folder_differs(p, e.members);
                if (what.empty()) continue;
            }
            out.push_back({e, p, what});
            break;
        }
    }
    return out;
}

// ── pieces ──────────────────────────────────────────────────────────────────
std::string sha256_file(const fs::path& f, const std::function<void(std::uint64_t)>& progress, const std::atomic<bool>* stop) {
    const int fd = ::open(f.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) throw std::runtime_error(std::strerror(errno));
    vault::crypto::Sha256 h;
    std::vector<std::uint8_t> buf(kBuf);
    for (;;) {
        if (stopped(stop)) break;
        const ssize_t n = ::read(fd, buf.data(), buf.size());
        if (n < 0) { if (errno == EINTR) continue; const int e = errno; ::close(fd); throw std::runtime_error(std::strerror(e)); }
        if (n == 0) break;
        h.update(buf.data(), static_cast<std::size_t>(n));
        if (progress) progress(static_cast<std::uint64_t>(n));
    }
    ::close(fd);
    return vault::hex_encode(h.final());
}

bool same_bytes(const fs::path& a, const fs::path& b, const std::function<void(std::uint64_t)>& progress,
                const std::atomic<bool>* stop) {
    std::ifstream x(a, std::ios::binary), y(b, std::ios::binary);
    if (!x || !y) throw std::runtime_error("cannot read " + (!x ? a : b).string());
    std::vector<char> p(kBuf), q(kBuf);
    for (;;) {
        if (stopped(stop)) return false;
        x.read(p.data(), static_cast<std::streamsize>(p.size()));
        y.read(q.data(), static_cast<std::streamsize>(q.size()));
        const auto n = x.gcount(), m = y.gcount();
        if (n != m) return false;
        if (n == 0) return true;
        if (std::memcmp(p.data(), q.data(), static_cast<std::size_t>(n)) != 0) return false;
        if (progress) progress(static_cast<std::uint64_t>(n));
    }
}

std::string folder_differs(const fs::path& dir, const std::vector<catalog::Member>& members) {
    std::map<std::string, const catalog::Member*> want;
    for (const auto& m : members) {
        const auto rel = drop_top(m.path);
        if (!rel.empty()) want[rel] = &m;
    }
    std::set<std::string> found;
    std::error_code ec;
    for (fs::recursive_directory_iterator it(dir, fs::directory_options::none, ec), end; !ec && it != end; it.increment(ec)) {
        const std::string rel = it->path().lexically_relative(dir).generic_string();
        struct stat st{};
        if (::lstat(it->path().c_str(), &st) != 0) return rel + " cannot be read";
        auto w = want.find(rel);
        if (w == want.end()) return rel + " was added since it was sealed";
        found.insert(rel);
        const auto& m = *w->second;
        const char t = S_ISREG(st.st_mode) ? 'f' : S_ISDIR(st.st_mode) ? 'd' : S_ISLNK(st.st_mode) ? 'l' : '?';
        if (t != m.type) return rel + " is a different kind of thing now";
        if (t == 'f') {
            if (static_cast<std::uint64_t>(st.st_size) != m.size) return rel + " changed size";
            if (static_cast<std::int64_t>(st.st_mtime) != m.mtime) return rel + " was edited (" + local_time(st.st_mtime) + ")";
        }
    }
    if (ec) return "cannot list it: " + ec.message();
    for (const auto& [rel, m] : want)
        if (!found.count(rel)) return rel + " is gone";
    return "";
}

// ── scan and claim (s016) ───────────────────────────────────────────────────

Claim claim(const catalog::Catalog& db, const hot::Paths& hp, const std::vector<vault::Recipient>& rs,
            const catalog::Paths& cp) {
    auto items = items_for(db);   // newest first, folders with their listings
    return claim(items, hp, rs, cp);
}

Claim claim(std::vector<catalog::Entry>& items, const hot::Paths& hp, const std::vector<vault::Recipient>& rs,
            const catalog::Paths& cp) {
    Claim c;
    if (hp.locked) { c.locked = true; return c; }
    std::error_code ec;
    if (!fs::is_directory(hp.done, ec)) return c;
    std::map<std::string, catalog::Entry*> by_kept, by_sealed;
    std::map<std::string, std::vector<catalog::Entry*>> by_file;   // sealed file name -> entries
    for (auto& e : items) {
        if (e.kind != "file" && e.kind != "folder") continue;
        if (!e.kept.empty()) by_kept.emplace(canon(e.kept).string(), &e);        // the newest wins
        by_sealed.emplace(canon(e.sealed).string(), &e);
        by_file[fs::path(e.sealed).filename().string()].push_back(&e);
    }
    std::vector<fs::path> there;
    for (fs::directory_iterator it(hp.done, ec), end; !ec && it != end; it.increment(ec)) {
        const std::string n = it->path().filename().string();
        if (n.empty() || n[0] == '.') continue;          // hidden: a filing in progress, .part
        there.push_back(it->path());
    }
    std::sort(there.begin(), there.end());
    for (const auto& x : there) {
        const std::string key = canon(x).string();
        if (auto k = by_kept.find(key); k != by_kept.end()) {
            ++c.kept;
            if (catalog::health::needs_print(*k->second)) ++c.no_print;
            continue;
        }
        const bool dir = fs::is_directory(fs::symlink_status(x, ec));
        const std::string name = x.filename().string();
        const std::string file = name + (dir ? ".tar.zst.smsn" : ".smsn");
        catalog::Entry* e = nullptr;
        if (auto s = by_sealed.find(canon(hp.sealed / file).string()); s != by_sealed.end()) e = s->second;
        else if (auto f = by_file.find(file); f != by_file.end()) {
            // Elsewhere: only when exactly one seal of that file name is known.
            std::set<std::string> places;
            for (const auto* p : f->second) places.insert(canon(p->sealed).string());
            if (places.size() == 1) e = f->second.front();
        }
        if (!e || e->kind != (dir ? "folder" : "file")) { c.unknown.push_back(x); continue; }
        if (!e->kept.empty() && canon(e->kept) != canon(x) && fs::exists(fs::symlink_status(e->kept, ec))) {
            // Its seal already names another kept original that is still there.
            c.unknown.push_back(x);
            continue;
        }
        // A patch: only `kept`, and only if this id still has this sealed place.
        catalog::Patch p;
        p.id = e->id;
        p.sealed = e->sealed;
        p.kept = x.string();
        if (const auto w = catalog::record_patch(cp, p, rs); !w.empty()) {
            c.problems.push_back(name + ": " + w);
            continue;
        }
        e->kept = x.string();   // the caller's copy follows (the look that claimed judges it at once)
        by_kept.emplace(key, e);
        ++c.kept;
        ++c.claimed;
        if (catalog::health::needs_print(*e)) ++c.no_print;
    }
    return c;
}

namespace {
fs::path scan_file() { return prefs::file().parent_path() / "originals-scan.json"; }
}  // namespace

ScanNote last_scan() {
    ScanNote s;
    try {
        std::ifstream in(scan_file());
        if (!in) return s;
        const auto j = json::parse(in);
        s.at = j.value("at", std::string());
        s.kept = j.value("kept", std::size_t{0});
        s.claimed = j.value("claimed", std::size_t{0});
        s.unknown = j.value("unknown", std::size_t{0});
        s.no_print = j.value("no_print", std::size_t{0});
        s.locked = j.value("locked", false);
    } catch (const std::exception&) {
        return ScanNote{};
    }
    return s;
}

void save_scan(const Claim& c) {
    try {
        json j{{"at", catalog::now_iso()}, {"kept", c.kept}, {"claimed", c.claimed}, {"unknown", c.unknown.size()},
               {"no_print", c.no_print}, {"locked", c.locked}};
        const fs::path f = scan_file();
        std::error_code ec;
        fs::create_directories(f.parent_path(), ec);
        // Its own .part (samsond and the window may both write): never a torn file.
        const fs::path part = f.string() + "." + std::to_string(::getpid()) + "-" +
                              std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".part";
        { std::ofstream out(part, std::ios::trunc); out << j.dump(2) << "\n"; if (!out) return; }
        fs::rename(part, f, ec);
    } catch (const std::exception&) {}
}

}  // namespace samson::originals
