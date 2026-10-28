// Passwords (M15, s020). See include/passwords/Passwords.hpp and FORMAT.md
// "Passwords". The db's plaintext exists only in this process's memory:
// sqlite3_deserialize in, sqlite3_serialize out, our buffers cleansed.
#include "passwords/Passwords.hpp"

#include "vault/Crypto.hpp"
#include "vault/Error.hpp"
#include "vault/Recovery.hpp"
#include "vault/Seal.hpp"

#include <json.hpp>
#include <openssl/crypto.h>
#include <sqlite3.h>

#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <sstream>

namespace samson::passwords {

namespace fs = std::filesystem;
namespace v = samson::vault;
using nlohmann::json;

namespace {

[[noreturn]] void bad(const std::string& why) { throw v::Error(v::Errc::BadHeader, "passwords: " + why); }
[[noreturn]] void io(const std::string& why) { throw v::Error(v::Errc::Io, "passwords: " + why); }

std::string now_iso() {
    std::time_t t = std::time(nullptr);
    std::tm tm{};
    gmtime_r(&t, &tm);
    char b[32];
    std::strftime(b, sizeof b, "%Y-%m-%dT%H:%M:%SZ", &tm);
    return b;
}

void cleanse(std::string& s) {
    if (!s.empty()) OPENSSL_cleanse(s.data(), s.size());
    s.clear();
}

void write_atomic(const fs::path& out, const std::uint8_t* p, std::size_t n) {
    fs::path part = out;
    part += ".part";
    std::error_code ec;
    fs::remove(part, ec);
    const int fd = ::open(part.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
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

v::Bytes seal_bytes(const std::uint8_t* p, std::size_t n, const std::vector<v::Recipient>& rs) {
    std::ostringstream os(std::ios::binary);
    v::SealWriter w(os, rs);
    w.write(p, n);
    w.finish();
    std::string s = std::move(os).str();
    v::Bytes out(s.begin(), s.end());
    return out;
}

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

class DirLock {
public:
    explicit DirLock(const fs::path& dir) {
        m_fd = ::open((dir / ".lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        if (m_fd < 0 || ::flock(m_fd, LOCK_EX) != 0) io("cannot lock the passwords folder");
    }
    ~DirLock() { if (m_fd >= 0) { ::flock(m_fd, LOCK_UN); ::close(m_fd); } }
    DirLock(const DirLock&) = delete;
    DirLock& operator=(const DirLock&) = delete;
private:
    int m_fd = -1;
};

void ensure_dir(const Paths& p) {
    std::error_code ec;
    fs::create_directories(p.dir, ec);
    if (ec) io("cannot make " + p.dir.string());
    fs::permissions(p.dir, fs::perms::owner_all, fs::perm_options::replace, ec);
}

std::vector<v::Recipient> with_key(const KeyFile& k, std::vector<v::Recipient> rs) {
    rs.erase(std::remove_if(rs.begin(), rs.end(), [](const v::Recipient& r) { return r.kind == v::KeyKind::Catalog; }),
             rs.end());
    rs.push_back(recipient(k));
    return rs;
}

std::string lower(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

// ── sqlite ──────────────────────────────────────────────────────────────────
const char* kSchema =
    "PRAGMA temp_store=MEMORY;"
    "PRAGMA secure_delete=ON;"     // a changed or removed row is zeroed, not left in a free page
    "CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);"
    "INSERT OR IGNORE INTO meta VALUES('v','1');"
    "CREATE TABLE IF NOT EXISTS logins(id TEXT PRIMARY KEY, title TEXT, username TEXT, password TEXT, url TEXT,"
    " notes TEXT, grp TEXT, protection TEXT, keys TEXT, recovery TEXT, created TEXT, modified TEXT,"
    " trashed INTEGER, trashed_at TEXT);"
    "CREATE TABLE IF NOT EXISTS history(login TEXT, at TEXT, field TEXT, old TEXT);"
    "CREATE INDEX IF NOT EXISTS history_login ON history(login, at);";

const char* kCols =
    "id, title, username, password, url, notes, grp, protection, keys, recovery, created, modified, trashed, trashed_at";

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

std::string keys_json(const std::vector<std::string>& ks) { return json(ks).dump(); }
std::vector<std::string> keys_from(const std::string& s) {
    std::vector<std::string> out;
    try {
        const json j = json::parse(s.empty() ? "[]" : s);
        for (const auto& k : j) if (k.is_string()) out.push_back(k.get<std::string>());
    } catch (const std::exception&) {}
    return out;
}

Login row(const Stmt& s) {
    Login l;
    l.id = s.str(0); l.title = s.str(1); l.username = s.str(2); l.password = s.str(3); l.url = s.str(4);
    l.notes = s.str(5); l.group = s.str(6);
    try { l.protection = parse_protection(s.str(7)); } catch (const v::Error&) { l.protection = Protection::Password; }
    l.keys = keys_from(s.str(8));
    l.recovery = s.str(9); l.created = s.str(10); l.modified = s.str(11);
    l.trashed = s.i64(12) != 0; l.trashed_at = s.str(13);
    return l;
}

void bind_login(Stmt& s, const Login& l) {
    s.text(1, l.id).text(2, l.title).text(3, l.username).text(4, l.password).text(5, l.url).text(6, l.notes)
        .text(7, l.group).text(8, to_string(l.protection)).text(9, keys_json(l.keys)).text(10, l.recovery)
        .text(11, l.created).text(12, l.modified).num(13, l.trashed ? 1 : 0).text(14, l.trashed_at);
}

void note(sqlite3* db, const std::string& id, const std::string& at, const std::string& field, const std::string& old) {
    Stmt s(db, "INSERT INTO history(login, at, field, old) VALUES(?,?,?,?)");
    s.text(1, id).text(2, at).text(3, field).text(4, old).run();
}

bool same_place(const Login& a, const Login& b) {
    return lower(a.title) == lower(b.title) && a.username == b.username && lower(a.url) == lower(b.url);
}

}  // namespace

// ── a login ─────────────────────────────────────────────────────────────────
const char* to_string(Protection p) {
    switch (p) {
    case Protection::Password: return "password";
    case Protection::PasswordAndKey: return "password+key";
    case Protection::Passkey: return "passkey";
    }
    return "password";
}

Protection parse_protection(std::string_view s) {
    if (s == "password") return Protection::Password;
    if (s == "password+key" || s == "key") return Protection::PasswordAndKey;
    if (s == "passkey") return Protection::Passkey;
    throw v::Error(v::Errc::BadHeader, "protection is password, password+key or passkey (got \"" + std::string(s) + "\")");
}

const char* describe(Protection p) {
    switch (p) {
    case Protection::Password: return "Password only";
    case Protection::PasswordAndKey: return "Password + YubiKey";
    case Protection::Passkey: return "Passkey on a YubiKey";
    }
    return "Password only";
}

void Login::wipe() {
    cleanse(password);
    cleanse(recovery);
    cleanse(notes);
    cleanse(username);
}

Paths default_paths() {
    if (const char* e = std::getenv("SAMSON_PASSWORDS_DIR"); e && *e) return {fs::path(e)};
    if (const char* x = std::getenv("XDG_DATA_HOME"); x && *x) return {fs::path(x) / "samson" / "passwords"};
    const char* h = std::getenv("HOME");
    return {fs::path(h ? h : ".") / ".local" / "share" / "samson" / "passwords"};
}

// ── the paper-code guard ────────────────────────────────────────────────────
bool holds_paper_code(std::string_view text, const v::PublicKey& paper) {
    // Keep only what a paper code could be made of, the way recovery::decode
    // forgives it (case; 0 1 8 for O I B); everything else is a separator.
    static const char* kAlpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    std::string s;
    s.reserve(text.size());
    for (char c : text) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
        if (c == '0') c = 'O';
        if (c == '1') c = 'I';
        if (c == '8') c = 'B';
        if (std::strchr(kAlpha, c) && c) s += c;
    }
    constexpr std::size_t kChars = 56;
    bool found = false;
    for (std::size_t i = 0; !found && i + kChars <= s.size(); ++i) {
        try {
            auto k = v::recovery::decode(std::string_view(s).substr(i, kChars));
            found = k->public_key() == paper;
        } catch (const v::Error&) {
        }
    }
    OPENSSL_cleanse(s.data(), s.size());
    return found;
}

std::string paper_code_field(const Login& l, const std::vector<v::PublicKey>& papers) {
    const std::pair<const char*, const std::string*> fields[] = {
        {"password", &l.password}, {"recovery codes", &l.recovery}, {"notes", &l.notes},
        {"username", &l.username}, {"title", &l.title}, {"URL", &l.url}, {"group", &l.group}};
    for (const auto& pk : papers)
        for (const auto& [name, f] : fields)
            if (holds_paper_code(*f, pk)) return name;
    return "";
}

// ── the passwords key ───────────────────────────────────────────────────────
bool has_key(const Paths& p) { std::error_code ec; return fs::exists(p.key(), ec); }

KeyFile load_key(const Paths& p) {
    std::ifstream f(p.key());
    if (!f) io("no passwords key yet");
    json j;
    try { f >> j; } catch (const std::exception&) { bad("passwords-key.json is not JSON"); }
    if (j.value("v", 0) != 1) bad("passwords-key.json of an unknown version");
    v::Bytes pub, sp;
    if (!v::b64_decode(j.value("public", ""), pub) || !v::b64_decode(j.value("sealed_private", ""), sp))
        bad("passwords-key.json: not base64");
    KeyFile k{v::PublicKey::from_sec1(pub), j.value("created", ""), std::move(sp)};
    if (j.value("fp", "") != k.pub.fingerprint_hex()) bad("passwords-key.json: fingerprint does not match");
    return k;
}

KeyFile load_or_create_key(const Paths& p, const std::vector<v::Recipient>& rs) {
    if (has_key(p)) return load_key(p);
    v::check_policy(rs);     // both YubiKeys + paper (and pinned), or nothing
    ensure_dir(p);
    DirLock lock(p.dir);
    if (has_key(p)) return load_key(p);
    auto key = v::SoftwareKey::generate();
    v::Secret d = key->to_scalar();
    KeyFile k{key->public_key(), now_iso().substr(0, 10), seal_bytes(d.data(), d.size(), rs)};
    d.wipe();
    json j = {{"v", 1}, {"fp", k.pub.fingerprint_hex()}, {"public", v::b64_encode(k.pub.sec1())},
              {"created", k.created}, {"sealed_private", v::b64_encode(k.sealed_private)},
              {"note", "Samson's passwords key (FORMAT.md, Passwords). The private half is sealed to the "
                       "YubiKeys and the paper key; it opens the passwords vault, nothing else."}};
    const std::string s = j.dump(2) + "\n";
    write_atomic(p.key(), reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
    return k;
}

v::Recipient recipient(const KeyFile& k) { return {v::KeyKind::Catalog, k.pub, "passwords"}; }

std::unique_ptr<v::SoftwareKey> open_key(const KeyFile& k, const std::vector<const v::Identity*>& ids) {
    std::istringstream in(std::string(k.sealed_private.begin(), k.sealed_private.end()), std::ios::binary);
    v::Secret d = open_bytes(in, ids);
    auto key = v::SoftwareKey::from_scalar(d);
    d.wipe();
    if (!(key->public_key() == k.pub)) bad("the passwords key's halves do not match");
    return key;
}

// ── the vault ───────────────────────────────────────────────────────────────
Vault Vault::open(const Paths& p, const v::Identity& reader, const std::vector<v::Recipient>& rs) {
    const KeyFile k = load_or_create_key(p, rs);
    Vault vt;
    vt.m_p = p;
    vt.m_reader = &reader;
    vt.m_rs = with_key(k, rs);
    v::check_policy(vt.m_rs);
    for (const auto& r : rs)
        if (r.kind == v::KeyKind::Recovery) vt.m_papers.push_back(r.key);
    ensure_dir(p);
    DirLock lock(p.dir);
    vt.load_db();
    return vt;
}

Vault::Vault(Vault&& o) noexcept
    : m_p(std::move(o.m_p)), m_reader(o.m_reader), m_rs(std::move(o.m_rs)), m_papers(std::move(o.m_papers)),
      m_db(o.m_db) { o.m_db = nullptr; }

Vault& Vault::operator=(Vault&& o) noexcept {
    if (this != &o) {
        if (m_db) sqlite3_close(m_db);
        m_p = std::move(o.m_p); m_reader = o.m_reader; m_rs = std::move(o.m_rs); m_papers = std::move(o.m_papers);
        m_db = o.m_db;
        o.m_db = nullptr;
    }
    return *this;
}

Vault::~Vault() { if (m_db) sqlite3_close(m_db); }

void Vault::load_db() {
    if (sqlite3_open_v2(":memory:", &m_db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) != SQLITE_OK)
        io("sqlite: cannot open memory db");
    std::error_code ec;
    if (fs::exists(m_p.db(), ec)) {
        std::ifstream in(m_p.db(), std::ios::binary);
        if (!in) io("cannot read passwords.db.smsn");
        v::Secret img = open_bytes(in, {m_reader});
        const auto n = static_cast<sqlite3_int64>(img.size());
        auto* buf = static_cast<unsigned char*>(sqlite3_malloc64(static_cast<sqlite3_uint64>(n)));
        if (!buf) io("out of memory");
        std::memcpy(buf, img.data(), img.size());
        img.wipe();
        if (sqlite3_deserialize(m_db, "main", buf, n, n, SQLITE_DESERIALIZE_FREEONCLOSE | SQLITE_DESERIALIZE_RESIZEABLE) != SQLITE_OK)
            io("sqlite: the vault does not load");
    }
    exec(m_db, kSchema);
}

void Vault::reload() {
    if (m_db) { sqlite3_close(m_db); m_db = nullptr; }
    load_db();
}

void Vault::refresh() {
    DirLock lock(m_p.dir);
    reload();
}

void Vault::save() {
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

void Vault::guard(const Login& l) const {
    const std::string f = paper_code_field(l, m_papers);
    if (!f.empty())
        throw v::Error(v::Errc::Policy, "Samson's own paper code is in the " + f + " -- keep it on paper only, "
                                        "never in Samson. Nothing was saved.");
    if (l.title.empty() && l.url.empty()) throw v::Error(v::Errc::BadHeader, "a login needs a title or a URL");
}

std::vector<Login> Vault::list(bool trashed) const {
    std::vector<Login> out;
    Stmt s(m_db, std::string("SELECT ") + kCols + " FROM logins WHERE trashed = ? ORDER BY lower(title), lower(username)");
    s.num(1, trashed ? 1 : 0);
    while (s.step()) out.push_back(row(s));
    return out;
}

std::vector<Login> Vault::search(const std::string& q) const {
    std::vector<std::string> ws;
    {
        std::istringstream in(lower(q));
        for (std::string w; in >> w;) ws.push_back(w);
    }
    std::vector<Login> out;
    for (auto& l : list(false)) {
        const std::string hay = lower(l.title + "\n" + l.username + "\n" + l.url + "\n" + l.group + "\n" + l.notes);
        bool all = true;
        for (const auto& w : ws) if (hay.find(w) == std::string::npos) { all = false; break; }
        if (all) out.push_back(std::move(l));
        else l.wipe();
    }
    return out;
}

std::optional<Login> Vault::get(const std::string& id) const {
    Stmt s(m_db, std::string("SELECT ") + kCols + " FROM logins WHERE id = ?");
    s.text(1, id);
    if (s.step()) return row(s);
    return std::nullopt;
}

Login Vault::find(const std::string& what, bool trashed_too) const {
    if (auto l = get(what)) return *l;
    std::vector<Login> hits;
    const std::string w = lower(what);
    for (bool t : {false, true}) {
        if (t && !trashed_too) break;
        for (auto& l : list(t)) {
            const bool by_id = what.size() >= 4 && l.id.compare(0, what.size(), lower(what)) == 0;
            if (by_id || lower(l.title) == w) hits.push_back(std::move(l));
        }
    }
    if (hits.size() == 1) return hits[0];
    if (hits.empty()) io("no login called \"" + what + "\"");
    io(std::to_string(hits.size()) + " logins match \"" + what + "\" -- use the id");
}

std::vector<Change> Vault::history(const std::string& id) const {
    std::vector<Change> out;
    Stmt s(m_db, "SELECT at, field, old FROM history WHERE login = ? ORDER BY at DESC, rowid DESC");
    s.text(1, id);
    while (s.step()) out.push_back({s.str(0), s.str(1), s.str(2)});
    return out;
}

Counts Vault::counts() const {
    Counts c;
    for (const auto& l : list(true)) { (void)l; ++c.trashed; }
    for (auto& l : list(false)) {
        ++c.logins;
        switch (l.protection) {
        case Protection::Password: ++c.password_only; break;
        case Protection::PasswordAndKey: ++c.with_key; break;
        case Protection::Passkey: ++c.passkey; break;
        }
        if (l.protection != Protection::Password) {
            if (l.keys.size() < 2) ++c.one_key;
            if (l.recovery.empty()) ++c.no_recovery;
        }
        l.wipe();
    }
    return c;
}

std::string Vault::add(Login l) {
    guard(l);
    DirLock lock(m_p.dir);
    reload();
    if (l.id.empty()) l.id = v::hex_encode(v::crypto::random_bytes(8));
    const std::string at = now_iso();
    if (l.created.empty()) l.created = at;
    l.modified = at;
    l.trashed = false;
    l.trashed_at.clear();
    if (get(l.id)) io("a login with that id exists already");
    {
        Stmt s(m_db, std::string("INSERT INTO logins(") + kCols + ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
        bind_login(s, l);
        s.run();
    }
    note(m_db, l.id, at, "created", "");
    save();
    const std::string id = l.id;
    l.wipe();
    return id;
}

void Vault::update(const Login& l) {
    guard(l);
    DirLock lock(m_p.dir);
    reload();
    auto old = get(l.id);
    if (!old) io("that login is gone (removed elsewhere?)");
    const std::string at = now_iso();
    const std::pair<const char*, std::pair<std::string, std::string>> fields[] = {
        {"title", {old->title, l.title}},       {"username", {old->username, l.username}},
        {"password", {old->password, l.password}}, {"url", {old->url, l.url}},
        {"notes", {old->notes, l.notes}},       {"group", {old->group, l.group}},
        {"protection", {to_string(old->protection), to_string(l.protection)}},
        {"keys", {keys_json(old->keys), keys_json(l.keys)}},
        {"recovery", {old->recovery, l.recovery}}};
    bool any = false;
    for (const auto& [name, vals] : fields)
        if (vals.first != vals.second) { note(m_db, l.id, at, name, vals.first); any = true; }
    old->wipe();
    if (!any) return;
    Login n = l;
    n.created = old->created;
    n.modified = at;
    n.trashed = old->trashed;
    n.trashed_at = old->trashed_at;
    {
        Stmt s(m_db, "UPDATE logins SET title=?2, username=?3, password=?4, url=?5, notes=?6, grp=?7, protection=?8,"
                     " keys=?9, recovery=?10, created=?11, modified=?12, trashed=?13, trashed_at=?14 WHERE id=?1");
        bind_login(s, n);
        s.run();
    }
    n.wipe();
    save();
}

void Vault::trash(const std::string& id) {
    DirLock lock(m_p.dir);
    reload();
    auto l = get(id);
    if (!l) io("that login is gone");
    if (l->trashed) return;
    const std::string at = now_iso();
    Stmt s(m_db, "UPDATE logins SET trashed = 1, trashed_at = ? WHERE id = ?");
    s.text(1, at).text(2, id).run();
    note(m_db, id, at, "trashed", "");
    l->wipe();
    save();
}

void Vault::restore(const std::string& id) {
    DirLock lock(m_p.dir);
    reload();
    auto l = get(id);
    if (!l) io("that login is gone");
    if (!l->trashed) return;
    const std::string at = now_iso();
    Stmt s(m_db, "UPDATE logins SET trashed = 0, trashed_at = '' WHERE id = ?");
    s.text(1, id).run();
    note(m_db, id, at, "restored", "");
    l->wipe();
    save();
}

void Vault::purge(const std::string& id) {
    DirLock lock(m_p.dir);
    reload();
    { Stmt s(m_db, "DELETE FROM logins WHERE id = ?"); s.text(1, id).run(); }
    { Stmt s(m_db, "DELETE FROM history WHERE login = ?"); s.text(1, id).run(); }
    exec(m_db, "VACUUM");    // no freed page keeps the old rows in the image we seal
    save();
}

void Vault::put(const Login& l) {
    guard(l);
    if (l.id.empty()) io("a login to put back needs its id");
    DirLock lock(m_p.dir);
    reload();
    auto old = get(l.id);
    const std::string at = now_iso();
    if (!old) {
        Stmt s(m_db, std::string("INSERT INTO logins(") + kCols + ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
        bind_login(s, l);
        s.run();
        note(m_db, l.id, at, "put back", "");
        save();
        return;
    }
    const std::pair<const char*, std::pair<std::string, std::string>> fields[] = {
        {"title", {old->title, l.title}},       {"username", {old->username, l.username}},
        {"password", {old->password, l.password}}, {"url", {old->url, l.url}},
        {"notes", {old->notes, l.notes}},       {"group", {old->group, l.group}},
        {"protection", {to_string(old->protection), to_string(l.protection)}},
        {"keys", {keys_json(old->keys), keys_json(l.keys)}},
        {"recovery", {old->recovery, l.recovery}}};
    bool any = false;
    for (const auto& [name, vals] : fields)
        if (vals.first != vals.second) { note(m_db, l.id, at, name, vals.first); any = true; }
    if (old->trashed != l.trashed) { note(m_db, l.id, at, l.trashed ? "trashed" : "restored", ""); any = true; }
    any = any || old->created != l.created || old->modified != l.modified || old->trashed_at != l.trashed_at;
    old->wipe();
    if (!any) return;
    {
        Stmt s(m_db, "UPDATE logins SET title=?2, username=?3, password=?4, url=?5, notes=?6, grp=?7, protection=?8,"
                     " keys=?9, recovery=?10, created=?11, modified=?12, trashed=?13, trashed_at=?14 WHERE id=?1");
        bind_login(s, l);
        s.run();
    }
    save();
}

Vault::ImportResult Vault::import(std::vector<Login> ls) {
    ImportResult r;
    DirLock lock(m_p.dir);
    reload();
    std::vector<Login> have = list(false);
    const std::string at = now_iso();
    for (auto& l : ls) {
        const std::string f = paper_code_field(l, m_papers);
        if (!f.empty()) {
            ++r.refused;
            r.notes.push_back("\"" + l.title + "\": its " + f + " holds Samson's paper code -- not imported");
            l.wipe();
            continue;
        }
        if (l.title.empty() && l.url.empty()) { ++r.skipped; l.wipe(); continue; }
        bool dup = false;
        for (const auto& h : have) if (same_place(h, l)) { dup = true; break; }
        if (dup) { ++r.skipped; l.wipe(); continue; }
        l.id = v::hex_encode(v::crypto::random_bytes(8));
        if (l.created.empty()) l.created = at;
        l.modified = at;
        {
            Stmt s(m_db, std::string("INSERT INTO logins(") + kCols + ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
            bind_login(s, l);
            s.run();
        }
        note(m_db, l.id, at, "created", "imported from KeePassXC");
        ++r.added;
        r.ids.push_back(l.id);
        have.push_back(l);
        l.wipe();
    }
    for (auto& h : have) h.wipe();
    if (r.added) save();
    return r;
}

}  // namespace samson::passwords
