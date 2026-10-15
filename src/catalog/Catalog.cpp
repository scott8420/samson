// The catalog (M8, s012). See include/catalog/Catalog.hpp and FORMAT.md
// "Catalog". Plaintext of the db exists only in this process's memory:
// sqlite3_deserialize in, sqlite3_serialize out, both buffers cleansed.
#include "catalog/Catalog.hpp"
#include "prefs/Settings.hpp"

#include "vault/Crypto.hpp"
#include "vault/Error.hpp"
#include "vault/Seal.hpp"

#include <json.hpp>
#include <openssl/crypto.h>
#include <sqlite3.h>

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <sstream>

namespace samson::catalog {

namespace fs = std::filesystem;
namespace v = samson::vault;
using nlohmann::json;

namespace {

[[noreturn]] void bad(const std::string& why) { throw v::Error(v::Errc::BadHeader, "catalog: " + why); }
[[noreturn]] void io(const std::string& why) { throw v::Error(v::Errc::Io, "catalog: " + why); }

std::string iso(std::time_t t) {
    std::tm tm{};
    gmtime_r(&t, &tm);
    char b[32];
    std::strftime(b, sizeof b, "%Y-%m-%dT%H:%M:%SZ", &tm);
    return b;
}

// Write `bytes` to `out` through `<out>.part` (0600), fsync, rename.
void write_atomic(const fs::path& out, const std::uint8_t* p, std::size_t n) {
    fs::path part = out;
    part += ".part";
    std::error_code ec;
    fs::remove(part, ec);    // a stale one from a crash (callers hold the lock or use unique names)
    const int fd = ::open(part.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) io("cannot create " + part.filename().string());
    std::size_t done = 0;
    bool ok = true;
    while (done < n) {
        const ssize_t w = ::write(fd, p + done, n - done);
        if (w <= 0) { ok = false; break; }
        done += static_cast<std::size_t>(w);
    }
    ok = ok && ::fsync(fd) == 0;
    ::close(fd);
    if (!ok) { fs::remove(part, ec); io("write failed: " + out.filename().string()); }
    fs::rename(part, out, ec);
    if (ec) { fs::remove(part, ec); io("cannot rename " + part.filename().string()); }
}

// Seal plaintext held in memory.
v::Bytes seal_bytes(const std::uint8_t* p, std::size_t n, const std::vector<v::Recipient>& rs) {
    std::ostringstream os(std::ios::binary);
    v::SealWriter w(os, rs);
    w.write(p, n);
    w.finish();
    const std::string s = std::move(os).str();
    return v::Bytes(s.begin(), s.end());
}

// Open into a cleansing buffer.
v::Secret open_bytes(std::istream& in, const std::vector<const v::Identity*>& ids) {
    v::OpenReader r(in, ids);
    std::vector<std::uint8_t> acc;
    v::Secret buf(65536);
    while (const std::size_t n = r.read(buf.data(), buf.size())) {
        if (acc.size() + n > acc.capacity()) {
            std::vector<std::uint8_t> bigger;
            bigger.reserve(std::max<std::size_t>(acc.capacity() * 2, acc.size() + n));
            bigger.assign(acc.begin(), acc.end());
            OPENSSL_cleanse(acc.data(), acc.size());
            acc.swap(bigger);
        }
        acc.insert(acc.end(), buf.data(), buf.data() + n);
    }
    v::Secret out(acc.data(), acc.size());
    OPENSSL_cleanse(acc.data(), acc.size());
    return out;
}

// The catalog folder, one writer at a time for the db (entries need no lock:
// unique names, written via .part).
class DirLock {
public:
    explicit DirLock(const fs::path& dir) {
        m_fd = ::open((dir / ".lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        if (m_fd < 0 || ::flock(m_fd, LOCK_EX) != 0) io("cannot lock the catalog folder");
    }
    ~DirLock() { if (m_fd >= 0) { ::flock(m_fd, LOCK_UN); ::close(m_fd); } }
    DirLock(const DirLock&) = delete;
    DirLock& operator=(const DirLock&) = delete;
private:
    int m_fd = -1;
};

void ensure_dir(const Paths& p) {
    std::error_code ec;
    fs::create_directories(p.inbox(), ec);
    if (ec) io("cannot make " + p.inbox().string());
    fs::permissions(p.dir, fs::perms::owner_all, fs::perm_options::replace, ec);
    fs::permissions(p.inbox(), fs::perms::owner_all, fs::perm_options::replace, ec);
}

std::vector<v::Recipient> with_catalog(const KeyFile& k, std::vector<v::Recipient> rs) {
    rs.erase(std::remove_if(rs.begin(), rs.end(), [](const v::Recipient& r) { return r.kind == v::KeyKind::Catalog; }),
             rs.end());
    rs.push_back(recipient(k));
    return rs;
}

}  // namespace

// ── paths, entry json ───────────────────────────────────────────────────────
Paths default_paths() {
    return {prefs::catalog_dir()};   // s014: SAMSON_CATALOG_DIR (tests) > Preferences -> Paths > the default
}

std::string now_iso() { return iso(std::time(nullptr)); }

std::string new_id() { return v::hex_encode(v::crypto::random_bytes(8)); }

std::string to_json(const Entry& e) {
    json j = {{"v", 1}, {"id", e.id}, {"kind", e.kind}, {"name", e.name}, {"source", e.source}, {"kept", e.kept},
              {"sealed", e.sealed}, {"size", e.size}, {"sealed_size", e.sealed_size}, {"mtime", e.mtime},
              {"sealed_at", e.sealed_at}, {"sha256", e.sha256}, {"by", e.by},
              {"files", e.files}, {"dirs", e.dirs}, {"links", e.links}, {"scanned", e.scanned}};
    json m = json::array();
    for (const auto& x : e.members) m.push_back({{"p", x.path}, {"t", std::string(1, x.type)}, {"s", x.size}, {"m", x.mtime}});
    j["members"] = std::move(m);
    return j.dump(-1, ' ', false, json::error_handler_t::replace);
}

Entry from_json(const std::string& s) {
    json j;
    try { j = json::parse(s); } catch (const std::exception&) { bad("entry is not JSON"); }
    if (!j.is_object() || j.value("v", 0) != 1) bad("entry of an unknown version");
    Entry e;
    try {
        e.id = j.at("id").get<std::string>();
        e.kind = j.at("kind").get<std::string>();
        e.name = j.value("name", "");
        e.source = j.value("source", "");
        e.kept = j.value("kept", "");
        e.sealed = j.at("sealed").get<std::string>();
        e.size = j.value("size", std::uint64_t{0});
        e.sealed_size = j.value("sealed_size", std::uint64_t{0});
        e.mtime = j.value("mtime", std::int64_t{0});
        e.sealed_at = j.value("sealed_at", "");
        e.sha256 = j.value("sha256", "");
        e.by = j.value("by", "");
        e.files = j.value("files", std::uint64_t{0});
        e.dirs = j.value("dirs", std::uint64_t{0});
        e.links = j.value("links", std::uint64_t{0});
        e.scanned = j.value("scanned", false);
        if (j.contains("members"))
            for (const auto& m : j.at("members")) {
                Member x;
                x.path = m.at("p").get<std::string>();
                const std::string t = m.value("t", "f");
                x.type = t.empty() ? 'f' : t[0];
                x.size = m.value("s", std::uint64_t{0});
                x.mtime = m.value("m", std::int64_t{0});
                e.members.push_back(std::move(x));
            }
    } catch (const v::Error&) { throw; }
    catch (const std::exception&) { bad("entry is missing a field"); }
    if (e.id.empty() || e.sealed.empty()) bad("entry without id or place");
    return e;
}

// ── the catalog key ─────────────────────────────────────────────────────────
bool has_key(const Paths& p) { std::error_code ec; return fs::exists(p.key(), ec); }

KeyFile load_key(const Paths& p) {
    std::ifstream f(p.key());
    if (!f) io("no catalog key yet");
    json j;
    try { f >> j; } catch (const std::exception&) { bad("catalog-key.json is not JSON"); }
    if (j.value("v", 0) != 1) bad("catalog-key.json of an unknown version");
    v::Bytes pub, sp;
    if (!v::b64_decode(j.value("public", ""), pub) || !v::b64_decode(j.value("sealed_private", ""), sp))
        bad("catalog-key.json: not base64");
    KeyFile k{v::PublicKey::from_sec1(pub), j.value("created", ""), std::move(sp)};
    if (j.value("fp", "") != k.pub.fingerprint_hex()) bad("catalog-key.json: fingerprint does not match");
    return k;
}

KeyFile create_key(const Paths& p, const std::vector<v::Recipient>& rs) {
    v::check_policy(rs);     // the private half goes to both YubiKeys + paper, or nowhere
    ensure_dir(p);
    DirLock lock(p.dir);
    if (has_key(p)) io("a catalog key exists already");
    auto key = v::SoftwareKey::generate();
    v::Secret d = key->to_scalar();
    KeyFile k{key->public_key(), now_iso().substr(0, 10), seal_bytes(d.data(), d.size(), rs)};
    d.wipe();
    json j = {{"v", 1}, {"fp", k.pub.fingerprint_hex()}, {"public", v::b64_encode(k.pub.sec1())},
              {"created", k.created}, {"sealed_private", v::b64_encode(k.sealed_private)},
              {"note", "Samson's catalog key (FORMAT.md, Catalog). The private half is sealed to the "
                       "YubiKeys and the paper key; it opens catalog entries, never sealed files."}};
    const std::string s = j.dump(2) + "\n";
    write_atomic(p.key(), reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
    return k;
}

KeyFile load_or_create_key(const Paths& p, const std::vector<v::Recipient>& rs) {
    if (has_key(p)) return load_key(p);
    try { return create_key(p, rs); }
    catch (const v::Error&) {
        if (has_key(p)) return load_key(p);    // another process made it first
        throw;
    }
}

v::Recipient recipient(const KeyFile& k) { return {v::KeyKind::Catalog, k.pub, "catalog"}; }

std::unique_ptr<v::SoftwareKey> open_key(const KeyFile& k, const std::vector<const v::Identity*>& ids) {
    std::istringstream in(std::string(k.sealed_private.begin(), k.sealed_private.end()), std::ios::binary);
    v::Secret d = open_bytes(in, ids);
    auto key = v::SoftwareKey::from_scalar(d);
    d.wipe();
    if (!(key->public_key() == k.pub)) bad("the catalog key's halves do not match");
    return key;
}

// ── writing ─────────────────────────────────────────────────────────────────
namespace {
fs::path write_record(const Paths& p, const std::string& s, const std::vector<v::Recipient>& rs);
}

fs::path record(const Paths& p, Entry e, const std::vector<v::Recipient>& rs) {
    if (e.id.empty()) e.id = new_id();
    if (e.sealed_at.empty()) e.sealed_at = now_iso();
    return write_record(p, to_json(e), rs);
}

std::string to_json(const Check& c) {
    json j = {{"v", 1}, {"type", "check"}, {"sealed", c.sealed}, {"at", c.at}, {"level", c.level}, {"ok", c.ok}, {"note", c.note}};
    return j.dump(-1, ' ', false, json::error_handler_t::replace);
}

std::string to_json(const Patch& x) {
    json j = {{"v", 1}, {"type", "patch"}, {"id", x.id}, {"sealed", x.sealed}};
    if (x.kept) j["kept"] = *x.kept;
    if (x.sha256) j["sha256"] = *x.sha256;
    if (x.size) j["size"] = *x.size;
    if (x.mtime) j["mtime"] = *x.mtime;
    if (x.members) {
        json ms = json::array();
        for (const auto& m : *x.members) ms.push_back({{"p", m.path}, {"t", std::string(1, m.type)}, {"s", m.size}, {"m", m.mtime}});
        j["members"] = std::move(ms);
        j["files"] = x.files;
        j["dirs"] = x.dirs;
        j["links"] = x.links;
    }
    return j.dump(-1, ' ', false, json::error_handler_t::replace);
}

std::string record_patch(const Paths& p, const Patch& x, const std::vector<v::Recipient>& rs) noexcept {
    try {
        if (x.id.empty() || x.sealed.empty()) return "a patch needs an id and a sealed place";
        write_record(p, to_json(x), rs);
        return "";
    } catch (const std::exception& e) {
        return e.what();
    } catch (...) {
        return "unknown error";
    }
}

std::string record_check(const Paths& p, Check c, const std::vector<v::Recipient>& rs) noexcept {
    try {
        if (c.at.empty()) c.at = now_iso();
        write_record(p, to_json(c), rs);
        return "";
    } catch (const std::exception& x) {
        return x.what();
    } catch (...) {
        return "unknown error";
    }
}

namespace {
fs::path write_record(const Paths& p, const std::string& s, const std::vector<v::Recipient>& rs) {
    const KeyFile k = load_or_create_key(p, rs);
    const auto all = with_catalog(k, rs);
    v::check_policy(all);
    ensure_dir(p);
    const v::Bytes sealed = seal_bytes(reinterpret_cast<const std::uint8_t*>(s.data()), s.size(), all);
    // Named by the moment of writing, in nanoseconds: the merge takes them in
    // name order, so a later record of the same item always wins.
    const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                        std::chrono::system_clock::now().time_since_epoch()).count();
    char stamp[32];
    std::snprintf(stamp, sizeof stamp, "%020lld", static_cast<long long>(ns));
    const fs::path out = p.inbox() / (std::string(stamp) + "-" + new_id().substr(0, 6) + ".entry.smsn");
    write_atomic(out, sealed.data(), sealed.size());
    return out;
}
}  // namespace

std::string record_quietly(const Paths& p, const Entry& e, const std::vector<v::Recipient>& rs) noexcept {
    try { record(p, e, rs); return ""; }
    catch (const std::exception& x) { return x.what(); }
    catch (...) { return "unknown error"; }
}

// ── scan: the outside of older sealed files ─────────────────────────────────
ScanResult scan(const Paths& p, const fs::path& dir0, const std::vector<v::Recipient>& rs) {
    ScanResult r;
    std::error_code ec;
    const fs::path dir = fs::weakly_canonical(fs::absolute(dir0), ec);
    if (!fs::is_directory(dir, ec)) io("not a folder: " + dir0.string());
    const fs::path mine = fs::weakly_canonical(p.dir, ec);

    auto add = [&](Entry e, std::size_t& n) {
        e.by = "scan";
        e.scanned = true;
        const std::string why = record_quietly(p, e, rs);
        if (why.empty()) ++n;
        else r.problems.push_back(e.sealed + ": " + why);
    };
    auto archive_set = [&](const fs::path& d) -> bool {
        for (const auto& f : fs::directory_iterator(d, ec)) {
            const std::string n = f.path().filename().string();
            if (n.size() > 14 && n.compare(n.size() - 14, 14, ".manifest.json") == 0) {
                Entry e;
                e.kind = "archive";
                e.sealed = d.string();
                try {
                    std::ifstream in(f.path());
                    json m;
                    in >> m;
                    e.name = m.value("archive", d.filename().string());
                    e.sealed_size = m.value("total_size", std::uint64_t{0});
                    const std::string c = m.value("created", "");
                    e.sealed_at = c.size() == 10 ? c + "T00:00:00Z" : now_iso();
                } catch (const std::exception&) {
                    r.problems.push_back(f.path().string() + ": manifest unreadable");
                    return true;
                }
                add(std::move(e), r.archives);
                return true;
            }
        }
        return false;
    };

    if (archive_set(dir)) return r;
    fs::recursive_directory_iterator it(dir, fs::directory_options::skip_permission_denied, ec), end;
    for (; it != end; it.increment(ec)) {
        if (ec) { ec.clear(); continue; }
        const fs::path& f = it->path();
        const std::string name = f.filename().string();
        if (it->is_directory(ec)) {
            if (!name.empty() && name[0] == '.') { it.disable_recursion_pending(); continue; }
            if (fs::weakly_canonical(f, ec) == mine) { it.disable_recursion_pending(); continue; }
            if (archive_set(f)) it.disable_recursion_pending();
            continue;
        }
        if (!it->is_regular_file(ec) || name.size() <= 5 || name.compare(name.size() - 5, 5, ".smsn") != 0) continue;
        {
            std::ifstream in(f, std::ios::binary);
            try { v::inspect(in); } catch (const std::exception&) { continue; }   // not a Samson file
        }
        Entry e;
        std::string stem = name.substr(0, name.size() - 5);
        const bool folder = stem.size() > 8 && stem.compare(stem.size() - 8, 8, ".tar.zst") == 0;
        e.kind = folder ? "folder" : "file";
        e.name = folder ? stem.substr(0, stem.size() - 8) : stem;
        e.sealed = f.string();
        e.sealed_size = it->file_size(ec);
        struct stat sb{};
        e.sealed_at = ::stat(f.c_str(), &sb) == 0 ? iso(sb.st_mtime) : now_iso();
        add(std::move(e), folder ? r.folders : r.files);
    }
    return r;
}

// ── the db ──────────────────────────────────────────────────────────────────
namespace {

const char* kSchema =
    "PRAGMA temp_store=MEMORY;"
    "CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);"
    "INSERT OR IGNORE INTO meta VALUES('v','1');"
    "CREATE TABLE IF NOT EXISTS items(id TEXT PRIMARY KEY, kind TEXT, name TEXT, source TEXT, sealed TEXT,"
    " size INTEGER, sealed_size INTEGER, mtime INTEGER, sealed_at TEXT, sha256 TEXT, by TEXT,"
    " files INTEGER, dirs INTEGER, links INTEGER, scanned INTEGER, kept TEXT);"
    "CREATE INDEX IF NOT EXISTS items_sealed ON items(sealed);"
    "CREATE TABLE IF NOT EXISTS members(item TEXT, seq INTEGER, path TEXT, type TEXT, size INTEGER, mtime INTEGER);"
    "CREATE INDEX IF NOT EXISTS members_item ON members(item, seq);"
    // s013 (Health): every check of an item, by its place.
    "CREATE TABLE IF NOT EXISTS checks(sealed TEXT, at TEXT, level TEXT, ok INTEGER, note TEXT);"
    "CREATE INDEX IF NOT EXISTS checks_sealed ON checks(sealed, at);";

const char* kItemCols =
    "i.id, i.kind, i.name, i.source, i.sealed, i.size, i.sealed_size, i.mtime, i.sealed_at, i.sha256, i.by,"
    " i.files, i.dirs, i.links, i.scanned, i.kept";

class Stmt {
public:
    Stmt(sqlite3* db, const std::string& sql) {
        if (sqlite3_prepare_v2(db, sql.c_str(), -1, &m_s, nullptr) != SQLITE_OK)
            io(std::string("sqlite: ") + sqlite3_errmsg(db));
    }
    ~Stmt() { sqlite3_finalize(m_s); }
    Stmt(const Stmt&) = delete;
    Stmt& operator=(const Stmt&) = delete;
    Stmt& text(int i, const std::string& s) { sqlite3_bind_text(m_s, i, s.c_str(), static_cast<int>(s.size()), SQLITE_TRANSIENT); return *this; }
    Stmt& num(int i, std::int64_t n) { sqlite3_bind_int64(m_s, i, n); return *this; }
    bool step() {
        const int rc = sqlite3_step(m_s);
        if (rc == SQLITE_ROW) return true;
        if (rc == SQLITE_DONE) return false;
        io(std::string("sqlite: ") + sqlite3_errmsg(sqlite3_db_handle(m_s)));
    }
    void run() { step(); sqlite3_reset(m_s); }
    std::string str(int c) const {
        const auto* t = sqlite3_column_text(m_s, c);
        return t ? reinterpret_cast<const char*>(t) : "";
    }
    std::int64_t i64(int c) const { return sqlite3_column_int64(m_s, c); }
private:
    sqlite3_stmt* m_s = nullptr;
};

void exec(sqlite3* db, const char* sql) {
    char* err = nullptr;
    if (sqlite3_exec(db, sql, nullptr, nullptr, &err) != SQLITE_OK) {
        std::string m = err ? err : "?";
        sqlite3_free(err);
        io("sqlite: " + m);
    }
}

Entry row_item(const Stmt& s) {
    Entry e;
    e.id = s.str(0); e.kind = s.str(1); e.name = s.str(2); e.source = s.str(3); e.sealed = s.str(4);
    e.size = static_cast<std::uint64_t>(s.i64(5)); e.sealed_size = static_cast<std::uint64_t>(s.i64(6));
    e.mtime = s.i64(7); e.sealed_at = s.str(8); e.sha256 = s.str(9); e.by = s.str(10);
    e.files = static_cast<std::uint64_t>(s.i64(11)); e.dirs = static_cast<std::uint64_t>(s.i64(12));
    e.links = static_cast<std::uint64_t>(s.i64(13)); e.scanned = s.i64(14) != 0;
    e.kept = s.str(15);
    return e;
}

void remove_item(sqlite3* db, const std::string& id) {
    Stmt(db, "DELETE FROM members WHERE item=?1").text(1, id).run();
    Stmt(db, "DELETE FROM items WHERE id=?1").text(1, id).run();
}

// Returns false when the entry was not taken (a scan never replaces a richer entry).
// s016: a patch changes only the fields it names, only if the id still has
// that sealed place; otherwise it is dropped (stale -- a re-seal since).
void apply_patch(sqlite3* db, const json& j) {
    if (j.value("v", 0) != 1) bad("patch of an unknown version");
    auto str = [&](const char* k) {
        if (!j.contains(k) || !j[k].is_string()) bad("patch field of the wrong type");
        return j[k].get<std::string>();
    };
    const std::string id = str("id"), sealed = str("sealed");
    {
        Stmt s(db, "SELECT sealed FROM items WHERE id=?1");
        s.text(1, id);
        if (!s.step() || s.str(0) != sealed) return;   // gone, or sealed again since: nothing to change
    }
    if (j.contains("kept")) Stmt(db, "UPDATE items SET kept=?2 WHERE id=?1").text(1, id).text(2, str("kept")).run();
    if (j.contains("sha256")) Stmt(db, "UPDATE items SET sha256=?2, scanned=0 WHERE id=?1").text(1, id).text(2, str("sha256")).run();
    if (j.contains("size")) {
        if (!j["size"].is_number_unsigned()) bad("patch field of the wrong type");
        Stmt(db, "UPDATE items SET size=?2 WHERE id=?1").text(1, id).num(2, static_cast<std::int64_t>(j["size"].get<std::uint64_t>())).run();
    }
    if (j.contains("mtime")) {
        if (!j["mtime"].is_number_integer()) bad("patch field of the wrong type");
        Stmt(db, "UPDATE items SET mtime=?2 WHERE id=?1").text(1, id).num(2, j["mtime"].get<std::int64_t>()).run();
    }
    if (j.contains("members")) {
        if (!j["members"].is_array()) bad("patch field of the wrong type");
        auto cnt = [&](const char* k) {
            if (!j.contains(k) || !j[k].is_number_unsigned()) bad("patch field of the wrong type");
            return static_cast<std::int64_t>(j[k].get<std::uint64_t>());
        };
        Stmt(db, "UPDATE items SET files=?2, dirs=?3, links=?4, scanned=0 WHERE id=?1")
            .text(1, id).num(2, cnt("files")).num(3, cnt("dirs")).num(4, cnt("links")).run();
        Stmt(db, "DELETE FROM members WHERE item=?1").text(1, id).run();
        Stmt m(db, "INSERT INTO members VALUES(?1,?2,?3,?4,?5,?6)");
        std::int64_t seq = 0;
        for (const auto& x : j["members"]) {
            if (!x.is_object() || !x.contains("p") || !x["p"].is_string() || !x.contains("t") || !x["t"].is_string() ||
                x["t"].get<std::string>().size() != 1)
                bad("patch member of the wrong shape");
            m.text(1, id).num(2, seq++).text(3, x["p"].get<std::string>()).text(4, x["t"].get<std::string>())
             .num(5, static_cast<std::int64_t>(x.value("s", std::uint64_t{0}))).num(6, x.value("m", std::int64_t{0})).run();
        }
    }
}

bool upsert(sqlite3* db, const Entry& e) {
    {
        Stmt s(db, std::string("SELECT ") + kItemCols + " FROM items i WHERE i.sealed=?1 OR i.id=?2");
        s.text(1, e.sealed).text(2, e.id);
        std::vector<std::string> old;
        while (s.step()) {
            const Entry o = row_item(s);
            if (e.scanned && !o.scanned && o.id != e.id) return false;
            old.push_back(o.id);
        }
        for (const auto& id : old) remove_item(db, id);
    }
    Stmt(db, "INSERT INTO items(id, kind, name, source, sealed, size, sealed_size, mtime, sealed_at, sha256, by,"
              " files, dirs, links, scanned, kept) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)")
        .text(1, e.id).text(2, e.kind).text(3, e.name).text(4, e.source).text(5, e.sealed)
        .num(6, static_cast<std::int64_t>(e.size)).num(7, static_cast<std::int64_t>(e.sealed_size)).num(8, e.mtime)
        .text(9, e.sealed_at).text(10, e.sha256).text(11, e.by)
        .num(12, static_cast<std::int64_t>(e.files)).num(13, static_cast<std::int64_t>(e.dirs))
        .num(14, static_cast<std::int64_t>(e.links)).num(15, e.scanned ? 1 : 0).text(16, e.kept).run();
    Stmt m(db, "INSERT INTO members VALUES(?1,?2,?3,?4,?5,?6)");
    std::int64_t seq = 0;
    for (const auto& x : e.members) {
        m.text(1, e.id).num(2, seq++).text(3, x.path).text(4, std::string(1, x.type))
         .num(5, static_cast<std::int64_t>(x.size)).num(6, x.mtime).run();
    }
    return true;
}

std::string like(const std::string& w) {
    std::string o = "%";
    for (char c : w) {
        if (c == '%' || c == '_' || c == '\\') o += '\\';
        o += c;
    }
    return o + "%";
}

std::vector<std::string> words(const std::string& q) {
    std::vector<std::string> w;
    std::istringstream in(q);
    for (std::string x; in >> x;) w.push_back(x);
    return w;
}

}  // namespace

Catalog Catalog::open(const Paths& p, const v::Identity& id, const std::vector<v::Recipient>& rs) {
    // `id` is the leased catalog key -- or a YubiKey / the paper: the db and
    // the entries are sealed to all four.
    const KeyFile k = load_key(p);
    Catalog c;
    c.m_p = p;
    c.m_id = &id;
    c.m_rs = with_catalog(k, rs);
    v::check_policy(c.m_rs);
    ensure_dir(p);
    DirLock lock(p.dir);
    c.load_db();
    c.m_merged = c.merge_inbox();
    return c;
}

Catalog::Catalog(Catalog&& o) noexcept
    : m_p(std::move(o.m_p)), m_id(o.m_id), m_rs(std::move(o.m_rs)), m_db(o.m_db),
      m_merged(o.m_merged), m_problems(std::move(o.m_problems)) { o.m_db = nullptr; }

Catalog& Catalog::operator=(Catalog&& o) noexcept {
    if (this != &o) {
        if (m_db) sqlite3_close(m_db);
        m_p = std::move(o.m_p); m_id = o.m_id; m_rs = std::move(o.m_rs); m_db = o.m_db;
        m_merged = o.m_merged; m_problems = std::move(o.m_problems);
        o.m_db = nullptr;
    }
    return *this;
}

Catalog::~Catalog() { if (m_db) sqlite3_close(m_db); }

void Catalog::load_db() {
    if (sqlite3_open_v2(":memory:", &m_db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) != SQLITE_OK)
        io("sqlite: cannot open memory db");
    std::error_code ec;
    if (fs::exists(m_p.db(), ec)) {
        std::ifstream in(m_p.db(), std::ios::binary);
        if (!in) io("cannot read catalog.db.smsn");
        v::Secret img = open_bytes(in, {m_id});
        const auto n = static_cast<sqlite3_int64>(img.size());     // before the wipe empties it
        auto* buf = static_cast<unsigned char*>(sqlite3_malloc64(static_cast<sqlite3_uint64>(n)));
        if (!buf) io("out of memory");
        std::memcpy(buf, img.data(), img.size());
        img.wipe();
        // FREEONCLOSE: sqlite owns buf now. It is freed, not cleansed, at
        // close -- this process's RAM only; nothing of it reaches the disk.
        if (sqlite3_deserialize(m_db, "main", buf, n, n, SQLITE_DESERIALIZE_FREEONCLOSE | SQLITE_DESERIALIZE_RESIZEABLE) != SQLITE_OK)
            io("sqlite: the catalog does not load");
    }
    exec(m_db, kSchema);
    // s013: a catalog made before "kept" gains the column (old rows: "").
    bool has_kept = false;
    {
        Stmt s(m_db, "PRAGMA table_info(items)");
        while (s.step()) if (s.str(1) == "kept") has_kept = true;
    }
    if (!has_kept) exec(m_db, "ALTER TABLE items ADD COLUMN kept TEXT");
}

std::size_t Catalog::merge_inbox() {
    std::vector<fs::path> files;
    std::error_code ec;
    for (const auto& f : fs::directory_iterator(m_p.inbox(), ec)) {
        const std::string n = f.path().filename().string();
        if (f.is_regular_file(ec) && n.size() > 11 && n.compare(n.size() - 11, 11, ".entry.smsn") == 0)
            files.push_back(f.path());
    }
    std::sort(files.begin(), files.end());
    if (files.empty()) return 0;

    std::vector<fs::path> done;
    std::size_t taken = 0, other = 0, damaged = 0, retry = 0;
    exec(m_db, "BEGIN");
    for (const auto& f : files) {
        // s013 (review): one record, one savepoint -- a write that fails half
        // way (a delete done, its insert not) is rolled back, never committed.
        exec(m_db, "SAVEPOINT rec");
        try {
            std::ifstream in(f, std::ios::binary);
            v::Secret pt = open_bytes(in, {m_id});
            std::string s(reinterpret_cast<const char*>(pt.data()), pt.size());
            pt.wipe();
            // s013: a check record, or an entry.
            json j;
            try { j = json::parse(s); } catch (const std::exception&) {}
            if (j.is_object() && j.value("type", "") == "check") {
                OPENSSL_cleanse(s.data(), s.size());
                if (j.value("v", 0) != 1 || !j.contains("sealed")) bad("check of an unknown version");
                auto str = [&](const char* k) {
                    if (!j.contains(k)) return std::string();
                    if (!j[k].is_string()) bad("check field of the wrong type");
                    return j[k].get<std::string>();
                };
                if (j.contains("ok") && !j["ok"].is_boolean()) bad("check field of the wrong type");
                Stmt(m_db, "INSERT INTO checks VALUES(?1,?2,?3,?4,?5)")
                    .text(1, str("sealed")).text(2, str("at")).text(3, str("level"))
                    .num(4, j.value("ok", false) ? 1 : 0).text(5, str("note")).run();
                exec(m_db, "RELEASE rec");
                ++taken;
                done.push_back(f);
                continue;
            }
            if (j.is_object() && j.value("type", "") == "patch") {
                OPENSSL_cleanse(s.data(), s.size());
                apply_patch(m_db, j);
                exec(m_db, "RELEASE rec");
                ++taken;
                done.push_back(f);
                continue;
            }
            if (!j.is_object()) bad("entry is not a JSON object");
            const Entry e = from_json(s);
            OPENSSL_cleanse(s.data(), s.size());
            if (upsert(m_db, e)) ++taken;
            exec(m_db, "RELEASE rec");
            done.push_back(f);
        } catch (const v::Error& x) {
            exec(m_db, "ROLLBACK TO rec");
            exec(m_db, "RELEASE rec");
            if (x.code() == v::Errc::Io) {
                // The db itself failed (not the record): left in the inbox, tried again next time.
                ++retry;
                continue;
            }
            // Not ours (another catalog key) or damaged: kept, set aside, not retried.
            (x.code() == v::Errc::NoKey ? other : damaged)++;
            const fs::path aside = m_p.inbox() / (x.code() == v::Errc::NoKey ? "unread" : "damaged");
            fs::create_directories(aside, ec);
            fs::rename(f, aside / f.filename(), ec);
        } catch (const std::exception&) {
            // A record of the wrong shape (a field of another type): damaged, set aside.
            exec(m_db, "ROLLBACK TO rec");
            exec(m_db, "RELEASE rec");
            ++damaged;
            const fs::path aside = m_p.inbox() / "damaged";
            fs::create_directories(aside, ec);
            fs::rename(f, aside / f.filename(), ec);
        }
    }
    exec(m_db, "COMMIT");
    if (other) m_problems.push_back(std::to_string(other) + " catalog entries are for another catalog key (kept in inbox/unread)");
    if (damaged) m_problems.push_back(std::to_string(damaged) + " catalog entries did not read (kept in inbox/damaged)");
    if (retry) m_problems.push_back(std::to_string(retry) + " catalog entries could not be taken in now (left in the inbox for next time)");
    if (!done.empty()) {
        save();
        for (const auto& f : done) fs::remove(f, ec);    // only after the db holding them is on disk
    }
    return taken;
}

void Catalog::save() {
    sqlite3_int64 n = 0;
    unsigned char* img = sqlite3_serialize(m_db, "main", &n, 0);
    if (!img) io("sqlite: serialize failed");
    v::Bytes sealed;
    try { sealed = seal_bytes(img, static_cast<std::size_t>(n), m_rs); }
    catch (...) { OPENSSL_cleanse(img, static_cast<std::size_t>(n)); sqlite3_free(img); throw; }
    OPENSSL_cleanse(img, static_cast<std::size_t>(n));
    sqlite3_free(img);
    write_atomic(m_p.db(), sealed.data(), sealed.size());
}

std::size_t Catalog::refresh() {
    DirLock lock(m_p.dir);
    // Another reader (the CLI, a second window) may have merged and removed
    // entries since we loaded: start from the db on disk, never our old copy.
    if (m_db) { sqlite3_close(m_db); m_db = nullptr; }
    load_db();
    const std::size_t n = merge_inbox();
    m_merged += n;
    return n;
}

std::size_t Catalog::relocate(const fs::path& from, const fs::path& to) {
    DirLock lock(m_p.dir);
    if (m_db) { sqlite3_close(m_db); m_db = nullptr; }
    load_db();
    m_merged += merge_inbox();
    const std::string a = from.lexically_normal().string(), b = to.lexically_normal().string();
    if (a.empty() || a == "/" || a == b) return 0;
    std::size_t n = 0;
    exec(m_db, "BEGIN");
    try {
        for (const char* q : {"UPDATE items SET sealed = ?2 || substr(sealed, length(?1) + 1) WHERE sealed = ?1 OR substr(sealed, 1, length(?1) + 1) = ?1 || '/'",
                              "UPDATE items SET kept   = ?2 || substr(kept,   length(?1) + 1) WHERE kept   = ?1 OR substr(kept,   1, length(?1) + 1) = ?1 || '/'",
                              "UPDATE items SET source = ?2 || substr(source, length(?1) + 1) WHERE source = ?1 OR substr(source, 1, length(?1) + 1) = ?1 || '/'",
                              "UPDATE checks SET sealed = ?2 || substr(sealed, length(?1) + 1) WHERE sealed = ?1 OR substr(sealed, 1, length(?1) + 1) = ?1 || '/'"}) {
            Stmt st(m_db, q);
            st.text(1, a).text(2, b);
            st.run();
            n += static_cast<std::size_t>(sqlite3_changes(m_db));
        }
        exec(m_db, "COMMIT");
    } catch (...) {
        exec(m_db, "ROLLBACK");
        throw;
    }
    if (n) save();
    return n;
}

std::map<std::string, Check> Catalog::last_checks(bool deep_only) const {
    std::map<std::string, Check> out;
    Stmt s(m_db, std::string("SELECT sealed, at, level, ok, note FROM checks") + (deep_only ? " WHERE level='deep'" : "") +
                     " ORDER BY at, rowid");     // same second: the later written wins
    while (s.step()) {
        Check c;
        c.sealed = s.str(0); c.at = s.str(1); c.level = s.str(2); c.ok = s.i64(3) != 0; c.note = s.str(4);
        out[c.sealed] = std::move(c);     // later rows win: the latest
    }
    return out;
}

Counts Catalog::counts() const {
    Counts c;
    {
        Stmt s(m_db, "SELECT count(*), coalesce(sum(size),0) FROM items");
        if (s.step()) { c.items = static_cast<std::size_t>(s.i64(0)); c.bytes = static_cast<std::uint64_t>(s.i64(1)); }
    }
    Stmt s(m_db, "SELECT count(*) FROM members");
    if (s.step()) c.members = static_cast<std::size_t>(s.i64(0));
    return c;
}

std::vector<Entry> Catalog::items(std::size_t limit) const {
    std::string sql = std::string("SELECT ") + kItemCols + " FROM items i ORDER BY i.sealed_at DESC, i.name";
    if (limit) sql += " LIMIT " + std::to_string(limit);
    Stmt s(m_db, sql);
    std::vector<Entry> out;
    while (s.step()) out.push_back(row_item(s));
    return out;
}

std::optional<Entry> Catalog::item(const std::string& id) const {
    Stmt s(m_db, std::string("SELECT ") + kItemCols + " FROM items i WHERE i.id=?1");
    s.text(1, id);
    if (!s.step()) return std::nullopt;
    Entry e = row_item(s);
    Stmt m(m_db, "SELECT path, type, size, mtime FROM members WHERE item=?1 ORDER BY seq");
    m.text(1, id);
    while (m.step()) {
        const std::string t = m.str(1);
        e.members.push_back({m.str(0), t.empty() ? 'f' : t[0], static_cast<std::uint64_t>(m.i64(2)), m.i64(3)});
    }
    return e;
}

std::vector<Hit> Catalog::search(const std::string& q, std::size_t limit) const {
    const auto w = words(q);
    std::vector<Hit> out;
    if (w.empty()) {
        for (auto& e : items(limit)) out.push_back({std::move(e), ""});
        return out;
    }
    std::string where_i, where_m;
    for (std::size_t k = 0; k < w.size(); ++k) {
        const std::string n = std::to_string(k + 1);
        where_i += (k ? " AND " : "") + std::string("(i.name || char(10) || i.source) LIKE ?") + n + " ESCAPE '\\'";
        where_m += (k ? " AND " : "") + std::string("m.path LIKE ?") + n + " ESCAPE '\\'";
    }
    {
        Stmt s(m_db, std::string("SELECT ") + kItemCols + " FROM items i WHERE " + where_i +
                         " ORDER BY i.sealed_at DESC, i.name LIMIT " + std::to_string(limit));
        for (std::size_t k = 0; k < w.size(); ++k) s.text(static_cast<int>(k + 1), like(w[k]));
        while (s.step()) out.push_back({row_item(s), ""});
    }
    if (out.size() >= limit) return out;
    Stmt s(m_db, std::string("SELECT ") + kItemCols + ", m.path FROM members m JOIN items i ON i.id=m.item WHERE " +
                     where_m + " ORDER BY i.sealed_at DESC, m.seq LIMIT " + std::to_string(limit - out.size()));
    for (std::size_t k = 0; k < w.size(); ++k) s.text(static_cast<int>(k + 1), like(w[k]));
    while (s.step()) out.push_back({row_item(s), s.str(16)});
    return out;
}

}  // namespace samson::catalog
