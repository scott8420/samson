#include "archive/Archive.hpp"
#include "vault/Error.hpp"
#include "vault/Seal.hpp"

#include <json.hpp>

#include <archive.h>
#include <archive_entry.h>

#include <fcntl.h>
#include <fnmatch.h>
#include <set>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstring>
#include <exception>
#include <memory>
#include <sstream>

namespace samson::archive {

namespace fs = std::filesystem;
using vault::Errc;
using vault::Error;
using nlohmann::ordered_json;

namespace {

constexpr std::uint64_t kProgressEvery = 256ull << 20;   // a named report
constexpr std::uint64_t kTickEvery = 32ull << 20;        // a tick (what == "")
constexpr std::uint64_t kTickEntries = 256;

struct ArchiveFree      { void operator()(struct ::archive* a) const { archive_write_free(a); } };
struct ReadArchiveFree  { void operator()(struct ::archive* a) const { archive_read_free(a); } };
struct EntryFree        { void operator()(archive_entry* e) const { archive_entry_free(e); } };

[[noreturn]] void la_fail(struct ::archive* a, const std::string& what) {
    const char* s = a ? archive_error_string(a) : nullptr;
    throw Error(Errc::Io, what + (s ? std::string(": ") + s : std::string()));
}

void write_file_sync(const fs::path& p, const std::string& data) {
    const int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) throw Error(Errc::Io, "cannot create " + p.filename().string());
    std::size_t w = 0;
    while (w < data.size()) {
        const ssize_t r = ::write(fd, data.data() + w, data.size() - w);
        if (r <= 0) { ::close(fd); throw Error(Errc::Io, "write failed on " + p.filename().string()); }
        w += static_cast<std::size_t>(r);
    }
    const bool ok = ::fsync(fd) == 0;
    ::close(fd);
    if (!ok) throw Error(Errc::Io, "fsync failed on " + p.filename().string());
}

void fsync_dir(const fs::path& d) {
    if (int fd = ::open(d.c_str(), O_RDONLY | O_DIRECTORY); fd >= 0) { ::fsync(fd); ::close(fd); }
}

std::string slurp(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) throw Error(Errc::Io, "cannot read " + p.filename().string());
    return std::string(std::istreambuf_iterator<char>(f), {});
}

// ── create: the walk ────────────────────────────────────────────────────────
std::vector<IndexEntry> to_entries(const ordered_json& j) {
    std::vector<IndexEntry> out;
    out.reserve(j.size());
    for (const auto& e : j)
        out.push_back({e.at("p").get<std::string>(), e.at("t").get<std::string>()[0],
                       e.at("s").get<std::uint64_t>(), e.at("m").get<std::int64_t>()});
    return out;
}

struct Writer {
    struct ::archive* a = nullptr;
    vault::SealWriter* sw = nullptr;
    std::exception_ptr err;            // a C callback cannot throw; park it here
    const Profile* prof = nullptr;
    const Progress* progress = nullptr;
    CreateResult* res = nullptr;
    ordered_json entries = ordered_json::array();
    std::uint64_t next_report = kProgressEvery;
    std::uint64_t next_tick = kTickEvery, entries_seen = 0;

    // Between files only: a tick may throw (Cancelled) and that must never
    // cross libarchive.
    void tick() {
        if (!progress || !*progress) return;
        ++entries_seen;
        if (res->bytes_in >= next_tick || entries_seen % kTickEntries == 1) {
            (*progress)("", res->bytes_in);
            next_tick = res->bytes_in + kTickEvery;
        }
    }

    static la_ssize_t on_write(struct ::archive*, void* ctx, const void* buf, size_t n) {
        auto* w = static_cast<Writer*>(ctx);
        try { w->sw->write(static_cast<const std::uint8_t*>(buf), n); return static_cast<la_ssize_t>(n); }
        catch (...) { w->err = std::current_exception(); return -1; }
    }

    void check(int rc, const std::string& what) {
        if (err) std::rethrow_exception(err);
        if (rc < ARCHIVE_WARN) la_fail(a, what);
    }

    void skip(const std::string& tar_path, const std::string& why) { res->skipped.push_back({tar_path, why}); }

    void note(const std::string& tar_path, char type, const struct stat& st) {
        entries.push_back({{"p", tar_path}, {"t", std::string(1, type)},
                           {"s", type == 'f' ? static_cast<std::uint64_t>(st.st_size) : 0},
                           {"m", static_cast<std::int64_t>(st.st_mtime)}});
    }

    void header(const std::string& tar_path, const struct stat& st, const char* link = nullptr) {
        std::unique_ptr<archive_entry, EntryFree> e(archive_entry_new());
        archive_entry_copy_stat(e.get(), &st);
        archive_entry_set_pathname(e.get(), tar_path.c_str());
        if (link) archive_entry_set_symlink(e.get(), link);
        check(archive_write_header(a, e.get()), "tar header for " + tar_path);
    }

    void file(const fs::path& abs, const std::string& tar_path, struct stat st) {
        const int fd = ::open(abs.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) { skip(tar_path, std::string("cannot read: ") + std::strerror(errno)); return; }
        struct stat st2{};
        if (::fstat(fd, &st2) == 0) st = st2;   // describe what we actually opened
        header(tar_path, st);
        std::vector<char> buf(1 << 16);
        std::uint64_t left = static_cast<std::uint64_t>(st.st_size), got_total = 0;
        while (left) {
            const ssize_t r = ::read(fd, buf.data(), std::min<std::uint64_t>(buf.size(), left));
            // A bad sector or a file that shrank: keep what was read, let
            // libarchive zero-pad the rest, and say so in the index. One
            // unreadable file must not sink the whole yearly archive.
            if (r < 0) { skip(tar_path, std::string("read error after ") + std::to_string(got_total) + " bytes (" + std::strerror(errno) + "); rest zero-padded"); left = 0; break; }
            if (r == 0) break;
            const la_ssize_t w = archive_write_data(a, buf.data(), static_cast<size_t>(r));
            if (err) { ::close(fd); std::rethrow_exception(err); }
            if (w < 0) { ::close(fd); la_fail(a, "writing " + tar_path); }
            left -= static_cast<std::uint64_t>(r);
            got_total += static_cast<std::uint64_t>(r);
            // A tick inside a big file, so Cancel does not wait for 20 GB.
            if (progress && *progress && res->bytes_in + got_total >= next_tick) {
                next_tick = res->bytes_in + got_total + kTickEvery;
                try { (*progress)("", res->bytes_in + got_total); }
                catch (...) { ::close(fd); throw; }
            }
        }
        ::close(fd);
        if (left) skip(tar_path, "file shrank while being read; archived copy is zero-padded");
        res->bytes_in += got_total;
        ++res->files;
        note(tar_path, 'f', st);
        if (progress && *progress && res->bytes_in >= next_report) {
            (*progress)("read", res->bytes_in);
            next_report = res->bytes_in + kProgressEvery;
        }
    }

    void walk(const fs::path& abs, const std::string& tar_path, const fs::path& rel) {
        tick();
        struct stat st{};
        if (::lstat(abs.c_str(), &st) != 0) { skip(tar_path, std::string("cannot stat: ") + std::strerror(errno)); return; }
        if (S_ISREG(st.st_mode)) { file(abs, tar_path, st); return; }
        if (S_ISLNK(st.st_mode)) {
            std::vector<char> t(PATH_MAX + 1);
            const ssize_t n = ::readlink(abs.c_str(), t.data(), PATH_MAX);
            if (n < 0) { skip(tar_path, "cannot read link"); return; }
            t[static_cast<std::size_t>(n)] = '\0';
            header(tar_path, st, t.data());
            ++res->links;
            note(tar_path, 'l', st);
            return;
        }
        if (!S_ISDIR(st.st_mode)) { skip(tar_path, "special file (device, socket or pipe)"); return; }

        header(tar_path, st);
        ++res->dirs;
        note(tar_path, 'd', st);
        std::error_code ec;
        std::vector<fs::path> kids;
        for (fs::directory_iterator it(abs, ec), end; !ec && it != end; it.increment(ec)) kids.push_back(it->path());
        if (ec) { skip(tar_path + "/", "cannot list folder: " + ec.message()); }
        std::sort(kids.begin(), kids.end());
        for (const auto& k : kids) {
            const fs::path krel = rel / k.filename();
            if (prof->excluded(krel)) continue;
            walk(k, tar_path + "/" + k.filename().string(), krel);
        }
    }
};

// ── reading the parts back ──────────────────────────────────────────────────
ordered_json load_manifest(const fs::path& dir, const std::string& name) {
    const fs::path m = dir / (name + ".manifest.json");
    try { return ordered_json::parse(slurp(m)); }
    catch (const Error&) { throw; }
    catch (const std::exception& e) { throw Error(Errc::BadHeader, "manifest unreadable: " + std::string(e.what())); }
}

std::vector<fs::path> part_paths(const fs::path& dir, const ordered_json& m) {
    std::vector<fs::path> v;
    for (const auto& p : m.at("parts")) v.push_back(dir / p.at("file").get<std::string>());
    return v;
}

// tar.zst stream from the sealed parts: PartSource -> OpenReader -> libarchive.
struct Reader {
    PartSource src;
    std::istream in;
    vault::OpenReader open;
    std::vector<std::uint8_t> buf = std::vector<std::uint8_t>(1 << 16);
    std::exception_ptr err;
    struct ::archive* a = nullptr;

    Reader(const fs::path& dir, const std::vector<const vault::Identity*>& ids)
        : Reader(part_paths(dir, load_manifest(dir, base_name(dir))), ids) {}
    // s012: any sealed tar.zst stream -- an archive's parts, or ONE sealed folder.
    Reader(std::vector<fs::path> parts, const std::vector<const vault::Identity*>& ids)
        : src(std::move(parts)), in(&src), open(in, ids) {
        a = archive_read_new();
        archive_read_support_filter_zstd(a);
        archive_read_support_format_tar(a);
        if (archive_read_open(a, this, nullptr, &Reader::on_read, nullptr) != ARCHIVE_OK) {
            if (err) std::rethrow_exception(err);
            la_fail(a, "opening the archive stream");
        }
    }
    ~Reader() { if (a) archive_read_free(a); }

    static la_ssize_t on_read(struct ::archive*, void* ctx, const void** out) {
        auto* r = static_cast<Reader*>(ctx);
        try {
            const std::size_t n = r->open.read(r->buf.data(), r->buf.size());
            *out = r->buf.data();
            return static_cast<la_ssize_t>(n);
        } catch (...) { r->err = std::current_exception(); return -1; }
    }
    void check(int rc, const std::string& what) {
        if (err) std::rethrow_exception(err);
        if (rc < ARCHIVE_WARN) la_fail(a, what);
    }
    // libarchive may stop before the sealed stream's last chunk; read it to
    // the end so truncation and trailing data are still caught.
    void drain() {
        if (err) std::rethrow_exception(err);
        while (open.read(buf.data(), buf.size())) {}
    }
};

}  // namespace

std::string base_name(const fs::path& dir) {
    fs::path d = dir.lexically_normal();
    if (d.filename().empty()) d = d.parent_path();
    return d.filename().string();
}

namespace {
// `name` is explicit because create() verifies inside name.incomplete/.
VerifyResult verify_named(const fs::path& dir, const std::string& name, const Progress& progress = {});
}  // namespace

// ── create ──────────────────────────────────────────────────────────────────
CreateResult create(const Profile& p, const std::vector<vault::Recipient>& rs,
                    const std::string& date, const Progress& progress) {
    vault::check_policy(rs);
    if (p.sources.empty()) throw Error(Errc::Io, "the profile has no folders to archive");
    if (p.outbox.empty()) throw Error(Errc::Io, "the profile has no outbox");
    CreateResult res;
    res.name = p.name + "-" + date;
    const fs::path final_dir = p.outbox / res.name;
    const fs::path stage = p.outbox / (res.name + ".incomplete");
    if (fs::exists(final_dir)) throw Error(Errc::Io, "archive already exists: " + final_dir.string());

    // Top-level names inside the tar: each source's own folder name.
    std::vector<std::pair<fs::path, std::string>> tops;
    for (const auto& s : p.sources) {
        std::error_code ec;
        if (!fs::exists(s, ec)) throw Error(Errc::Io, "source does not exist: " + s.string());
        const std::string top = base_name(s);
        for (const auto& t : tops)
            if (t.second == top) throw Error(Errc::BadHeader, "two sources are both named \"" + top + "\"");
        tops.emplace_back(s, top);
    }

    fs::create_directories(p.outbox);
    if (fs::exists(stage)) {
        // Only ever sealed bytes from an interrupted run; never an archive.
        if (progress) progress("removing leftover " + stage.filename().string(), 0);
        fs::remove_all(stage);
    }
    fs::create_directory(stage);
    fs::permissions(stage, fs::perms::owner_all, fs::perm_options::replace);

    try {
        PartSink sink(stage, res.name, p.part_size);
        std::ostream os(&sink);
        vault::SealWriter sw(os, rs);

        Writer w;
        w.sw = &sw;
        w.prof = &p;
        w.progress = &progress;
        w.res = &res;
        std::unique_ptr<struct ::archive, ArchiveFree> a(archive_write_new());
        w.a = a.get();
        w.check(archive_write_set_format_pax_restricted(w.a), "tar format");
        w.check(archive_write_add_filter_zstd(w.a), "zstd filter");
        w.check(archive_write_set_filter_option(w.a, "zstd", "compression-level",
                                                std::to_string(p.zstd_level).c_str()), "zstd level");
        // Without this libarchive pads the COMPRESSED output to 10 KiB with
        // zeros, and zstd readers reject the zeros after the frame.
        w.check(archive_write_set_bytes_in_last_block(w.a, 1), "block padding");
        w.check(archive_write_open2(w.a, &w, nullptr, &Writer::on_write, nullptr, nullptr), "open archive");
        for (const auto& [src, top] : tops) {
            if (progress) progress("gathering " + src.string(), res.bytes_in);
            w.walk(src, top, fs::path());
        }
        w.check(archive_write_close(w.a), "closing archive");
        sw.finish();
        res.parts = sink.finish();
        res.bytes_out = sink.total();

        // The listing, sealed to the same keys.
        ordered_json idx;
        idx["v"] = 1;
        idx["archive"] = res.name;
        idx["created"] = date;
        idx["counts"] = {{"files", res.files}, {"dirs", res.dirs}, {"links", res.links}, {"bytes", res.bytes_in}};
        res.entries = to_entries(w.entries);
        idx["entries"] = std::move(w.entries);
        idx["skipped"] = ordered_json::array();
        for (const auto& s : res.skipped) idx["skipped"].push_back({{"p", s.path}, {"why", s.why}});
        std::istringstream iin(idx.dump());
        std::ostringstream iout;
        vault::seal_stream(iin, iout, rs);
        const std::string index_file = res.name + ".index.smsn";
        write_file_sync(stage / index_file, iout.str());

        // The manifest: clear, so the parts can be checked with no key.
        ordered_json m;
        m["v"] = 1;
        m["archive"] = res.name;
        m["created"] = date;
        m["format"] = "samson/1";
        m["contents"] = "one tar (pax) archive, zstd-compressed, sealed as a single Samson v1 "
                        "stream (FORMAT.md), split into parts";
        m["without_samson"] = "cat " + res.name + ".smsn.* > " + res.name + ".smsn; "
                              "python3 reference_open.py --paper " + res.name + ".smsn " + res.name + ".tar.zst; "
                              "tar --zstd -xf " + res.name + ".tar.zst";
        m["part_size"] = p.part_size;
        m["total_size"] = res.bytes_out;
        m["parts"] = ordered_json::array();
        for (const auto& pi : res.parts) m["parts"].push_back({{"file", pi.file}, {"size", pi.size}, {"sha256", pi.sha256}});
        std::uint64_t isz = 0;
        m["index"] = {{"file", index_file}, {"sha256", sha256_file(stage / index_file, &isz)}};
        m["index"]["size"] = isz;
        m["sealed_to"] = ordered_json::array();
        for (const auto& r : rs)
            m["sealed_to"].push_back({{"type", vault::stanza_type(r.kind)}, {"fp", r.key.fingerprint_hex()}, {"label", r.label}});
        write_file_sync(stage / (res.name + ".manifest.json"), m.dump(2) + "\n");
        fsync_dir(stage);

        // Re-read every byte from disk before calling it an archive.
        if (progress) progress("verifying parts", res.bytes_in);
        // Ticks while re-reading carry bytes_in (the bar stays full); they
        // are there so Cancel still works during the check.
        const VerifyResult v = verify_named(stage, res.name, [&](const std::string&, std::uint64_t) {
            if (progress) progress("", res.bytes_in);
        });
        if (!v.ok) throw Error(Errc::Corrupt, "verify after write failed: " + v.problems.front());

        fs::rename(stage, final_dir);
        fsync_dir(p.outbox);
        res.dir = final_dir;
        return res;
    } catch (...) {
        std::error_code ec;
        fs::remove_all(stage, ec);
        throw;
    }
}

// ── verify ──────────────────────────────────────────────────────────────────
VerifyResult verify_parts(const fs::path& dir, const Progress& progress) { return verify_named(dir, base_name(dir), progress); }

namespace {
VerifyResult verify_named(const fs::path& dir, const std::string& name, const Progress& progress) {
    VerifyResult r;
    ordered_json m;
    try { m = load_manifest(dir, name); }
    catch (const Error& e) { r.ok = false; r.problems.push_back(e.what()); return r; }
    auto check_one = [&](const std::string& file, std::uint64_t size, const std::string& sha) {
        const fs::path p = dir / file;
        std::error_code ec;
        if (!fs::exists(p, ec)) { r.ok = false; r.problems.push_back("missing " + file); return; }
        std::uint64_t got = 0;
        const std::uint64_t base = r.bytes;
        const std::string h = sha256_file(p, &got, [&](std::uint64_t n) { if (progress) progress("", base + n); });
        r.bytes += got;
        if (got != size) { r.ok = false; r.problems.push_back(file + ": size " + std::to_string(got) + ", expected " + std::to_string(size)); }
        else if (h != sha) { r.ok = false; r.problems.push_back(file + ": SHA-256 does not match"); }
    };
    try {
        for (const auto& p : m.at("parts"))
            check_one(p.at("file").get<std::string>(), p.at("size").get<std::uint64_t>(), p.at("sha256").get<std::string>());
        const auto& ix = m.at("index");
        check_one(ix.at("file").get<std::string>(), ix.at("size").get<std::uint64_t>(), ix.at("sha256").get<std::string>());
    } catch (const nlohmann::json::exception& e) {
        r.ok = false;
        r.problems.push_back(std::string("manifest malformed: ") + e.what());
    }
    return r;
}
}  // namespace

Index read_index(const fs::path& dir, const std::vector<const vault::Identity*>& ids) {
    const std::string name = base_name(dir);
    std::ifstream f(dir / (name + ".index.smsn"), std::ios::binary);
    if (!f) throw Error(Errc::Io, "index missing in " + dir.string());
    std::ostringstream out;
    vault::open_stream(f, out, ids);
    Index ix;
    auto j = ordered_json::parse(out.str());
    ix.archive = j.at("archive").get<std::string>();
    ix.created = j.at("created").get<std::string>();
    for (const auto& e : j.at("entries"))
        ix.entries.push_back({e.at("p").get<std::string>(), e.at("t").get<std::string>()[0],
                              e.at("s").get<std::uint64_t>(), e.at("m").get<std::int64_t>()});
    for (const auto& s : j.at("skipped")) ix.skipped.push_back({s.at("p").get<std::string>(), s.at("why").get<std::string>()});
    return ix;
}

namespace {
char entry_type(archive_entry* e) {
    switch (archive_entry_filetype(e)) {
        case AE_IFREG: return 'f';
        case AE_IFDIR: return 'd';
        case AE_IFLNK: return 'l';
        default:       return '?';
    }
}
std::string entry_path(archive_entry* e) {
    std::string p = archive_entry_pathname(e);
    if (!p.empty() && p.back() == '/') p.pop_back();   // libarchive adds '/' to dirs
    return p;
}
}  // namespace

VerifyResult verify_deep(const fs::path& dir, const std::vector<const vault::Identity*>& ids,
                         const Progress& progress) {
    VerifyResult r = verify_parts(dir);
    if (!r.ok) return r;
    const Index ix = read_index(dir, ids);
    Reader rd(dir, ids);
    std::size_t i = 0;
    std::uint64_t bytes = 0, next = kProgressEvery, next_tick = kTickEvery;
    archive_entry* e = nullptr;
    for (;;) {
        const int rc = archive_read_next_header(rd.a, &e);
        if (rc == ARCHIVE_EOF) break;
        rd.check(rc, "reading tar header");
        const std::string p = entry_path(e);
        const char t = entry_type(e);
        if (i >= ix.entries.size()) { r.ok = false; r.problems.push_back("entry not in the index: " + p); break; }
        const auto& want = ix.entries[i++];
        if (want.path != p || want.type != t) {
            r.ok = false;
            r.problems.push_back("entry " + std::to_string(i) + ": " + p + " where the index has " + want.path);
            break;
        }
        // Read (not skip) the data: decompress every byte; each sealed chunk
        // authenticates as it is pulled.
        std::uint64_t n = 0;
        const void* blk;
        size_t len;
        la_int64_t off;
        int drc;
        while ((drc = archive_read_data_block(rd.a, &blk, &len, &off)) == ARCHIVE_OK) {
            n += len;
            if (progress && bytes + n >= next_tick) { progress("", bytes + n); next_tick = bytes + n + kTickEvery; }
        }
        rd.check(drc, "reading " + p);
        if (t == 'f' && n != want.size) {
            r.ok = false;
            r.problems.push_back(p + ": " + std::to_string(n) + " bytes, index says " + std::to_string(want.size));
        }
        bytes += n;
        if (progress && bytes >= next) { progress("checked", bytes); next = bytes + kProgressEvery; }
        else if (progress && (bytes >= next_tick || i % kTickEntries == 1)) { progress("", bytes); next_tick = bytes + kTickEvery; }
    }
    rd.drain();
    if (r.ok && i != ix.entries.size()) {
        r.ok = false;
        r.problems.push_back("archive has " + std::to_string(i) + " entries, index has " + std::to_string(ix.entries.size()));
    }
    return r;
}

// ── restore ─────────────────────────────────────────────────────────────────
namespace {
RestoreResult restore_impl(const std::vector<fs::path>& parts, const std::string& name,
                           const std::vector<const vault::Identity*>& ids,
                           const fs::path& out, const std::function<bool(const std::string&)>& wanted,
                           const Progress& progress, bool strip_top = false) {
    // strip_top (s012, one sealed folder): its entries already start with
    // "<folder>/", which IS out/<name> -- not a folder inside it.
    RestoreResult res;
    const fs::path final_dir = out / name;
    const fs::path stage = out / (name + ".incomplete");
    if (fs::exists(final_dir)) throw Error(Errc::Io, "already restored: " + final_dir.string());
    if (fs::exists(stage)) throw Error(Errc::Io, "a previous restore left " + stage.string() + " -- move it away first");
    fs::create_directories(stage);
    fs::permissions(stage, fs::perms::owner_all, fs::perm_options::replace);

    std::unique_ptr<struct ::archive, ArchiveFree> disk(archive_write_disk_new());
    // NOABSOLUTEPATHS is not set because WE make every path absolute (the
    // restore folder + the entry); the entry itself is checked below.
    archive_write_disk_set_options(disk.get(), ARCHIVE_EXTRACT_TIME | ARCHIVE_EXTRACT_PERM |
                                                   ARCHIVE_EXTRACT_SECURE_NODOTDOT |
                                                   ARCHIVE_EXTRACT_SECURE_SYMLINKS);
    auto safe = [](const std::string& p) {
        if (p.empty() || p[0] == '/') return false;
        for (const auto& part : fs::path(p))
            if (part == "..") return false;
        return true;
    };
    try {
        Reader rd(parts, ids);
        archive_entry* e = nullptr;
        std::uint64_t next = kProgressEvery, next_tick = kTickEvery, seen = 0;
        for (;;) {
            if (progress && ++seen % kTickEntries == 1) progress("", res.bytes);
            const int rc = archive_read_next_header(rd.a, &e);
            if (rc == ARCHIVE_EOF) break;
            rd.check(rc, "reading tar header");
            const std::string p = entry_path(e);
            if (!safe(p)) throw Error(Errc::Corrupt, "unsafe path in archive: " + p);
            if (!wanted(p)) {
                rd.check(archive_read_data_skip(rd.a), "skipping " + p);
                continue;
            }
            std::string rel = p;
            if (strip_top) {
                const auto slash = rel.find('/');
                rel = slash == std::string::npos ? std::string() : rel.substr(slash + 1);
                if (rel.empty()) {                       // the folder itself: that is the stage
                    rd.check(archive_read_data_skip(rd.a), "skipping " + p);
                    continue;
                }
            }
            const std::string dest = (stage / rel).string();
            archive_entry_set_pathname(e, dest.c_str());
            if (archive_write_header(disk.get(), e) < ARCHIVE_WARN) la_fail(disk.get(), "restoring " + p);
            const void* blk;
            size_t len;
            la_int64_t off;
            int drc;
            while ((drc = archive_read_data_block(rd.a, &blk, &len, &off)) == ARCHIVE_OK) {
                if (archive_write_data_block(disk.get(), blk, len, off) < ARCHIVE_WARN) la_fail(disk.get(), "writing " + p);
                res.bytes += len;
                if (progress && res.bytes >= next_tick) { progress("", res.bytes); next_tick = res.bytes + kTickEvery; }
            }
            rd.check(drc, "reading " + p);
            if (archive_write_finish_entry(disk.get()) < ARCHIVE_WARN) la_fail(disk.get(), "finishing " + p);
            if (entry_type(e) == 'f') ++res.files;
            if (progress && res.bytes >= next) { progress("restored", res.bytes); next = res.bytes + kProgressEvery; }
        }
        rd.drain();
        archive_write_close(disk.get());
        fs::rename(stage, final_dir);
        res.dir = final_dir;
        res.complete = true;
    } catch (const std::exception& ex) {
        archive_write_close(disk.get());
        res.error = ex.what();
        fs::path kept = out / (name + ".INCOMPLETE");
        for (int k = 2; fs::exists(kept); ++k) kept = out / (name + ".INCOMPLETE-" + std::to_string(k));
        std::error_code ec;
        fs::rename(stage, kept, ec);
        res.dir = ec ? stage : kept;
        res.complete = false;
    }
    return res;
}

std::vector<fs::path> set_parts(const fs::path& dir) { return part_paths(dir, load_manifest(dir, base_name(dir))); }

std::function<bool(const std::string&)> chosen(const std::vector<std::string>& paths) {
    auto want = std::make_shared<std::set<std::string>>(paths.begin(), paths.end());
    return [want](const std::string& p) {
        // p itself, or any folder above it, was chosen.
        for (std::string q = p;;) {
            if (want->count(q)) return true;
            const auto slash = q.rfind('/');
            if (slash == std::string::npos) return false;
            q.resize(slash);
        }
    };
}
}  // namespace

RestoreResult restore(const fs::path& dir, const std::vector<const vault::Identity*>& ids,
                      const fs::path& out, const std::vector<std::string>& only, const Progress& progress) {
    return restore_impl(set_parts(dir), base_name(dir), ids, out, [&](const std::string& p) {
        if (only.empty()) return true;
        for (const auto& g : only)
            if (fnmatch(g.c_str(), p.c_str(), 0) == 0 || p.rfind(g + "/", 0) == 0 || p == g) return true;
        return false;
    }, progress);
}

RestoreResult restore_paths(const fs::path& dir, const std::vector<const vault::Identity*>& ids,
                            const fs::path& out, const std::vector<std::string>& paths, const Progress& progress) {
    if (paths.empty()) throw Error(Errc::Io, "nothing chosen to restore");
    return restore_impl(set_parts(dir), base_name(dir), ids, out, chosen(paths), progress);
}

RestoreResult restore_bundle_paths(const fs::path& smsn, const std::vector<const vault::Identity*>& ids,
                                   const fs::path& out, const std::vector<std::string>& paths,
                                   const Progress& progress) {
    if (paths.empty()) throw Error(Errc::Io, "nothing chosen to restore");
    std::string name = smsn.filename().string();
    for (const char* tail : {".smsn", ".zst", ".tar"})
        if (name.size() > std::strlen(tail) && name.compare(name.size() - std::strlen(tail), std::strlen(tail), tail) == 0)
            name.resize(name.size() - std::strlen(tail));
    return restore_impl({smsn}, name, ids, out, chosen(paths), progress, true);
}

// ── scan: what create() would gather, no file read ──────────────────────────
namespace {
void scan_walk(const Profile& p, const fs::path& abs, const fs::path& rel, Scan& s, const Progress& progress) {
    struct stat st{};
    if (::lstat(abs.c_str(), &st) != 0) return;            // create() will list it as not archived
    if (progress && (s.files + s.dirs + s.links) % kTickEntries == 0) progress("", s.bytes);
    if (S_ISREG(st.st_mode)) { ++s.files; s.bytes += static_cast<std::uint64_t>(st.st_size); return; }
    if (S_ISLNK(st.st_mode)) { ++s.links; return; }
    if (!S_ISDIR(st.st_mode)) return;
    ++s.dirs;
    std::error_code ec;
    std::vector<fs::path> kids;
    for (fs::directory_iterator it(abs, ec), end; !ec && it != end; it.increment(ec)) kids.push_back(it->path());
    for (const auto& k : kids) {
        const fs::path krel = rel / k.filename();
        if (!p.excluded(krel)) scan_walk(p, k, krel, s, progress);
    }
}
}  // namespace

Scan scan(const Profile& p, const Progress& progress) {
    Scan s;
    for (const auto& src : p.sources) scan_walk(p, src, fs::path(), s, progress);
    return s;
}

// ── the archives in an outbox ───────────────────────────────────────────────
std::vector<SetInfo> list_sets(const fs::path& outbox) {
    std::vector<SetInfo> v;
    std::error_code ec;
    for (fs::directory_iterator it(outbox, ec), end; !ec && it != end; it.increment(ec)) {
        if (!it->is_directory(ec)) continue;
        const std::string name = it->path().filename().string();
        if (name.size() > 11 && name.ends_with(".incomplete")) continue;
        const fs::path m = it->path() / (name + ".manifest.json");
        if (!fs::exists(m, ec)) continue;
        SetInfo si;
        si.dir = it->path();
        si.name = name;
        try {
            const auto j = load_manifest(it->path(), name);
            si.created = j.at("created").get<std::string>();
            si.total_size = j.at("total_size").get<std::uint64_t>();
            si.parts = j.at("parts").size();
        } catch (const std::exception& e) {
            si.problem = e.what();
        }
        v.push_back(std::move(si));
    }
    std::sort(v.begin(), v.end(), [](const SetInfo& a, const SetInfo& b) { return a.name > b.name; });
    return v;
}

// ── one folder -> one sealed tar.zst (s009) ─────────────────────────────────
namespace {
struct BundleReader {
    std::istream& in;
    vault::OpenReader open;
    std::vector<std::uint8_t> buf = std::vector<std::uint8_t>(1 << 16);
    std::exception_ptr err;
    struct ::archive* a = nullptr;
    BundleReader(std::istream& i, const vault::Secret& fk) : in(i), open(i, fk) {
        a = archive_read_new();
        archive_read_support_filter_zstd(a);
        archive_read_support_format_tar(a);
        if (archive_read_open(a, this, nullptr, &BundleReader::on_read, nullptr) != ARCHIVE_OK) {
            if (err) std::rethrow_exception(err);
            la_fail(a, "opening the sealed folder");
        }
    }
    ~BundleReader() { if (a) archive_read_free(a); }
    static la_ssize_t on_read(struct ::archive*, void* ctx, const void** out) {
        auto* r = static_cast<BundleReader*>(ctx);
        try {
            const std::size_t n = r->open.read(r->buf.data(), r->buf.size());
            *out = r->buf.data();
            return static_cast<la_ssize_t>(n);
        } catch (...) { r->err = std::current_exception(); return -1; }
    }
    void drain() {
        if (err) std::rethrow_exception(err);
        while (open.read(buf.data(), buf.size())) {}
    }
};

[[noreturn]] void proof_fail(const std::string& why) {
    throw Error(Errc::Corrupt, "proof: " + why);
}

void prove_bundle(const fs::path& out, const fs::path& dir, const vault::Secret& fk, const BundleResult& made) {
    std::ifstream f(out, std::ios::binary);
    if (!f) throw Error(Errc::Io, "proof: cannot re-read the sealed folder");
    BundleReader r(f, fk);
    const std::string top = dir.filename().string();
    BundleResult seen;
    archive_entry* e = nullptr;
    std::vector<char> disk(1 << 16), data(1 << 16);
    for (;;) {
        const int rc = archive_read_next_header(r.a, &e);
        if (r.err) std::rethrow_exception(r.err);
        if (rc == ARCHIVE_EOF) break;
        if (rc < ARCHIVE_WARN) la_fail(r.a, "proof: reading the sealed folder");
        const std::string path = archive_entry_pathname(e);
        if (path != top && path.rfind(top + "/", 0) != 0) proof_fail("an entry outside the folder");
        const fs::path abs = dir.parent_path() / path;
        const auto type = archive_entry_filetype(e);
        if (type == AE_IFDIR) {
            if (!fs::is_directory(fs::symlink_status(abs))) proof_fail("a folder is missing");
            ++seen.dirs;
        } else if (type == AE_IFLNK) {
            std::error_code ec;
            if (fs::read_symlink(abs, ec).string() != archive_entry_symlink(e)) proof_fail("a link differs");
            ++seen.links;
        } else if (type == AE_IFREG) {
            std::ifstream df(abs, std::ios::binary);
            if (!df) proof_fail("a file can no longer be read");
            std::uint64_t n = 0;
            for (;;) {
                const la_ssize_t got = archive_read_data(r.a, data.data(), data.size());
                if (r.err) std::rethrow_exception(r.err);
                if (got < 0) la_fail(r.a, "proof: reading file data");
                if (got == 0) break;
                df.read(disk.data(), got);
                if (df.gcount() != got || std::memcmp(disk.data(), data.data(), static_cast<std::size_t>(got)) != 0)
                    proof_fail("a file does not read back as the original");
                n += static_cast<std::uint64_t>(got);
            }
            if (df.peek() != std::char_traits<char>::eof()) proof_fail("a file is longer on disk than sealed");
            ++seen.files;
            seen.bytes += n;
        } else {
            proof_fail("an unexpected entry type");
        }
    }
    r.drain();
    if (seen.files != made.files || seen.dirs != made.dirs || seen.links != made.links || seen.bytes != made.bytes)
        proof_fail("the counts differ");
}
}  // namespace

void FolderDigest::entry(char type, const std::string& path, std::uint64_t size) {
    std::string h(1, type);
    h.push_back('\0');
    h += path;
    h.push_back('\0');
    h += std::to_string(size);
    h.push_back('\0');
    m_sha.update(reinterpret_cast<const std::uint8_t*>(h.data()), h.size());
}
void FolderDigest::data(const void* p, std::size_t n) { m_sha.update(static_cast<const std::uint8_t*>(p), n); }
std::string FolderDigest::hex() { return vault::hex_encode(m_sha.final()); }

BundleResult list_bundle(const fs::path& smsn, const std::vector<const vault::Identity*>& ids,
                         const std::function<void(std::uint64_t)>& progress) {
    std::ifstream f(smsn, std::ios::binary);
    if (!f) throw Error(Errc::Io, "cannot read the sealed folder");
    // The ids open the header; the reader then hands out only authenticated chunks.
    struct Reader {
        vault::OpenReader open;
        std::vector<std::uint8_t> buf = std::vector<std::uint8_t>(1 << 16);
        std::exception_ptr err;
        struct ::archive* a = nullptr;
        Reader(std::istream& i, const std::vector<const vault::Identity*>& ids) : open(i, ids) {}
        ~Reader() { if (a) archive_read_free(a); }
        static la_ssize_t on_read(struct ::archive*, void* ctx, const void** out) {
            auto* r = static_cast<Reader*>(ctx);
            try {
                const std::size_t n = r->open.read(r->buf.data(), r->buf.size());
                *out = r->buf.data();
                return static_cast<la_ssize_t>(n);
            } catch (...) { r->err = std::current_exception(); return -1; }
        }
    } r(f, ids);
    r.a = archive_read_new();
    archive_read_support_filter_zstd(r.a);
    archive_read_support_format_tar(r.a);
    if (archive_read_open(r.a, &r, nullptr, &Reader::on_read, nullptr) != ARCHIVE_OK) {
        if (r.err) std::rethrow_exception(r.err);
        la_fail(r.a, "opening the sealed folder");
    }
    BundleResult res;
    FolderDigest dg;
    archive_entry* e = nullptr;
    std::vector<char> data(1 << 16);
    std::uint64_t seen = 0;
    for (;;) {
        const int rc = archive_read_next_header(r.a, &e);
        if (r.err) std::rethrow_exception(r.err);
        if (rc == ARCHIVE_EOF) break;
        if (rc < ARCHIVE_WARN) la_fail(r.a, "reading the sealed folder");
        std::string path = archive_entry_pathname(e);
        while (path.size() > 1 && path.back() == '/') path.pop_back();
        const auto type = archive_entry_filetype(e);
        IndexEntry ie{path, '?', 0, static_cast<std::int64_t>(archive_entry_mtime(e))};
        if (type == AE_IFDIR) { ie.type = 'd'; ++res.dirs; dg.entry('d', path, 0); }
        else if (type == AE_IFLNK) { ie.type = 'l'; ++res.links; dg.entry('l', path, 0); }
        else if (type == AE_IFREG) {
            ie.type = 'f';
            // The size from the header; the bytes that follow must add up to it.
            const auto declared = static_cast<std::uint64_t>(archive_entry_size(e));
            dg.entry('f', path, declared);
            std::uint64_t n = 0;
            for (;;) {
                const la_ssize_t got = archive_read_data(r.a, data.data(), data.size());
                if (r.err) std::rethrow_exception(r.err);
                if (got < 0) la_fail(r.a, "reading file data");
                if (got == 0) break;
                dg.data(data.data(), static_cast<std::size_t>(got));
                n += static_cast<std::uint64_t>(got);
                seen += static_cast<std::uint64_t>(got);
                if (progress) progress(seen);
            }
            if (n != declared) throw Error(Errc::Corrupt, "a file in the sealed folder is not the size its header says");
            ie.size = n;
            ++res.files;
            res.bytes += n;
        } else {
            throw Error(Errc::Corrupt, "an unexpected entry type in the sealed folder");
        }
        res.entries.push_back(std::move(ie));
    }
    // To the last chunk: a file cut short after the tar's end still fails here.
    if (r.err) std::rethrow_exception(r.err);
    while (r.open.read(r.buf.data(), r.buf.size())) {}
    res.digest = dg.hex();   // only once the whole file authenticated
    return res;
}

BundleResult seal_folder(const fs::path& dir, const fs::path& out, const std::vector<vault::Recipient>& rs) {
    vault::check_policy(rs);
    std::error_code ec;
    if (!fs::is_directory(fs::symlink_status(dir, ec))) throw Error(Errc::Io, "not a folder: " + dir.filename().string());
    if (fs::exists(out, ec)) throw Error(Errc::Io, "output already exists: " + out.filename().string());
    fs::path part = out;
    part += ".part";
    const int fd = ::open(part.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) throw Error(Errc::Io, "cannot create " + part.filename().string());
    ::close(fd);

    BundleResult made;
    vault::Secret fk;
    try {
        {
            std::ofstream os(part, std::ios::binary | std::ios::trunc);
            if (!os) throw Error(Errc::Io, "cannot write " + part.filename().string());
            vault::SealWriter sw(os, rs, {}, &fk);
            Profile none;                     // no excludes: the folder as it is
            CreateResult res;
            Writer w;
            w.sw = &sw;
            w.prof = &none;
            w.res = &res;
            std::unique_ptr<struct ::archive, ArchiveFree> a(archive_write_new());
            w.a = a.get();
            w.check(archive_write_set_format_pax_restricted(w.a), "tar format");
            w.check(archive_write_add_filter_zstd(w.a), "zstd filter");
            w.check(archive_write_set_filter_option(w.a, "zstd", "compression-level", "3"), "zstd level");
            w.check(archive_write_set_bytes_in_last_block(w.a, 1), "block padding");
            w.check(archive_write_open2(w.a, &w, nullptr, &Writer::on_write, nullptr, nullptr), "open archive");
            w.walk(dir, dir.filename().string(), fs::path());
            // The archive keeps going past a bad file; one sealed folder must not.
            if (!res.skipped.empty())
                throw Error(Errc::Io, "could not read all of the folder (" + res.skipped.front().path + ": " +
                                      res.skipped.front().why + ")");
            w.check(archive_write_close(w.a), "closing archive");
            sw.finish();
            os.close();
            if (!os) throw Error(Errc::Io, "write failed");
            made = {res.files, res.dirs, res.links, res.bytes_in, to_entries(w.entries), {}};
        }
        if (const int sfd = ::open(part.c_str(), O_RDONLY); sfd >= 0) {
            const int rc = ::fsync(sfd);
            ::close(sfd);
            if (rc != 0) throw Error(Errc::Io, "write failed (fsync)");
        }
        fs::rename(part, out);
    } catch (...) {
        fs::remove(part, ec);
        throw;
    }
    try {
        prove_bundle(out, dir, fk, made);
    } catch (...) {
        fs::remove(out, ec);
        throw;
    }
    return made;
}

}  // namespace samson::archive
