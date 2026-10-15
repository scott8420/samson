#include "catalog/Health.hpp"

#include "archive/Archive.hpp"
#include "vault/Bytes.hpp"
#include "vault/Crypto.hpp"
#include "vault/Error.hpp"
#include "vault/Seal.hpp"
#include "prefs/Settings.hpp"

#include "json.hpp"

#include <sys/stat.h>

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <random>
#include <set>
#include <streambuf>

namespace samson::catalog::health {

namespace fs = std::filesystem;
namespace v = samson::vault;

namespace {

constexpr std::uint64_t kChunk = 65536 + 16;     // FORMAT.md: 64 KiB + the GCM tag
constexpr std::uint64_t kTail = 32 + 16;         // header MAC + payload nonce

Check result(const Entry& e, const char* level, bool ok, std::string note) {
    Check c;
    c.sealed = e.sealed; c.at = now_iso(); c.level = level; c.ok = ok; c.note = std::move(note);
    return c;
}

// Takes the plaintext as it authenticates, hashes it, keeps none of it.
class HashSink : public std::streambuf {
public:
    HashSink(const std::function<void(std::uint64_t)>& progress, const std::atomic<bool>* stop)
        : m_progress(progress), m_stop(stop) {}
    std::uint64_t bytes() const { return m_n; }
    v::Bytes digest() { return m_sha.final(); }
protected:
    std::streamsize xsputn(const char* s, std::streamsize n) override {
        if (m_stop && *m_stop) throw v::Error(v::Errc::Io, "stopped");
        m_sha.update(reinterpret_cast<const std::uint8_t*>(s), static_cast<std::size_t>(n));
        m_n += static_cast<std::uint64_t>(n);
        if (m_progress && (m_n - m_told) >= (8u << 20)) { m_told = m_n; m_progress(m_n); }
        return n;
    }
    int_type overflow(int_type c) override {
        if (c != traits_type::eof()) { char ch = static_cast<char>(c); xsputn(&ch, 1); }
        return traits_type::not_eof(c);
    }
private:
    v::crypto::Sha256 m_sha;
    std::uint64_t m_n = 0, m_told = 0;
    const std::function<void(std::uint64_t)>& m_progress;
    const std::atomic<bool>* m_stop;
};

}  // namespace

Check quick(const Entry& e, const std::vector<v::Recipient>& rs) {
    std::error_code ec;
    if (!fs::exists(e.sealed, ec)) return result(e, "quick", false, "not there -- the sealed file is missing");
    if (e.kind == "archive") {
        try {
            const auto r = archive::verify_parts(e.sealed);
            if (r.ok) return result(e, "quick", true, "every part present, right size, checksum matches");
            std::string why = r.problems.empty() ? "a part does not match" : r.problems.front();
            if (r.problems.size() > 1) why += " (and " + std::to_string(r.problems.size() - 1) + " more)";
            return result(e, "quick", false, why);
        } catch (const std::exception& x) {
            return result(e, "quick", false, x.what());
        }
    }
    if (rs.empty()) return result(e, "quick", false, "the keyring is empty -- nothing to check the seal against");
    try {
        std::ifstream in(e.sealed, std::ios::binary);
        if (!in) return result(e, "quick", false, "cannot be read");
        const auto st = v::inspect(in);
        const auto pos = in.tellg();
        const std::uint64_t size = fs::file_size(e.sealed, ec);
        if (pos < 0 || ec) return result(e, "quick", false, "cannot be read");
        std::set<std::string> named;
        for (const auto& s : st) named.insert(s.fp_hex);
        // s018 (keyring integrity, layer 3): a key in the file that is not
        // in the keyring -- sealed while the keyring held a stranger, or a
        // key since removed. Either way: look at it.
        std::set<std::string> mine;
        for (const auto& r : rs) mine.insert(r.key.fingerprint_hex());
        std::size_t strangers = 0;
        for (const auto& s2 : st)
            if (s2.type != v::stanza_type(v::KeyKind::Catalog) && !mine.count(s2.fp_hex)) ++strangers;
        if (strangers)
            return result(e, "quick", false, "also sealed to " + std::to_string(strangers) +
                                                 (strangers == 1 ? " key" : " keys") +
                                                 " not in your keyring -- a key since removed, or not yours (Keys page)");
        std::size_t missing = 0;
        for (const auto& r : rs)
            if (!named.count(r.key.fingerprint_hex())) ++missing;
        if (missing)
            return result(e, "quick", false, "sealed without " + std::to_string(missing) +
                                                 (missing == 1 ? " of your keys" : " of your keys") +
                                                 " -- the keyring has changed since, or it was sealed elsewhere");
        const std::uint64_t head = static_cast<std::uint64_t>(pos) + kTail;
        if (size < head + 16) return result(e, "quick", false, "cut off -- shorter than its header and one chunk");
        const std::uint64_t pay = size - head;
        const std::uint64_t rest = pay % kChunk;
        if (rest != 0 && rest < 16) return result(e, "quick", false, "cut off -- a chunk is incomplete");
        return result(e, "quick", true, "whole, and sealed to all " + std::to_string(rs.size()) + " keys");
    } catch (const v::Error& x) {
        return result(e, "quick", false, x.what());
    } catch (const std::exception& x) {
        return result(e, "quick", false, x.what());
    }
}

Check deep(const Entry& e, const v::Identity& id, const std::function<void(std::uint64_t)>& progress,
           const std::atomic<bool>* stop) {
    std::error_code ec;
    if (!fs::exists(e.sealed, ec)) return result(e, "deep", false, "not there -- the sealed file is missing");
    if (e.kind == "archive") {
        try {
            archive::Progress p;
            if (progress || stop)
                p = [&](const std::string&, std::uint64_t n) {
                    if (stop && *stop) throw v::Error(v::Errc::Io, "stopped");
                    if (progress) progress(n);
                };
            const auto r = archive::verify_deep(e.sealed, {&id}, p);
            if (r.ok) return result(e, "deep", true, "opened; every file read back as listed");
            return result(e, "deep", false, r.problems.empty() ? "does not match its listing" : r.problems.front());
        } catch (const std::exception& x) {
            return result(e, "deep", false, x.what());
        }
    }
    // s016: a sealed folder the catalog knows only from the outside -- read it
    // through as a tar, and learn its listing (fail closed: all or nothing).
    if (e.kind == "folder" && needs_print(e)) {
        try {
            const auto b = archive::list_bundle(e.sealed, {&id}, [&](std::uint64_t n) {
                if (stop && *stop) throw v::Error(v::Errc::Io, "stopped");
                if (progress) progress(n);
            });
            Check c = result(e, "deep", true, "opened; every chunk authentic; its listing taken (" +
                                                  std::to_string(b.files) + " files)");
            std::vector<Member> ms;
            ms.reserve(b.entries.size());
            for (const auto& x : b.entries) ms.push_back({x.path, x.type, x.size, x.mtime});
            c.learned_members = std::move(ms);
            c.learned_files = b.files;
            c.learned_dirs = b.dirs;
            c.learned_links = b.links;
            c.learned_size = b.bytes;
            c.learned_sha256 = b.digest;   // the folder's content fingerprint, from the seal
            return c;
        } catch (const std::exception& x) {
            if (stop && *stop) return result(e, "deep", false, "stopped");
            return result(e, "deep", false, x.what());
        }
    }
    try {
        std::ifstream in(e.sealed, std::ios::binary);
        if (!in) return result(e, "deep", false, "cannot be read");
        HashSink sink(progress, stop);
        std::ostream out(&sink);
        v::open_stream(in, out, {&id});
        const std::string got = v::hex_encode(sink.digest());
        if (e.kind == "file" && !e.sha256.empty()) {
            if (got != e.sha256) return result(e, "deep", false, "opens, but its contents differ from when it was sealed (SHA-256)");
            return result(e, "deep", true, "opened; every chunk authentic; SHA-256 matches the seal's");
        }
        if (e.kind == "file") {   // s016: no fingerprint yet -- this read takes one
            Check c = result(e, "deep", true, "opened; every chunk authentic; its fingerprint taken");
            c.learned_sha256 = got;
            c.learned_size = sink.bytes();
            return c;
        }
        return result(e, "deep", true, "opened; every chunk authentic");
    } catch (const v::Error& x) {
        if (stop && *stop) return result(e, "deep", false, "stopped");   // the stream reports it as a write failure
        return result(e, "deep", false, x.what());
    } catch (const std::exception& x) {
        if (stop && *stop) return result(e, "deep", false, "stopped");
        return result(e, "deep", false, x.what());
    }
}

bool needs_print(const Entry& e) {
    // A file: its SHA-256. A folder (review): its CONTENT fingerprint -- a
    // listing alone (names, sizes, dates) cannot see a file edited with its
    // size and date kept. A Deep Check takes both from the seal.
    if (e.kind == "file" || e.kind == "folder") return e.sha256.empty();
    return false;
}

bool learn(const Paths& p, const Entry& e, const Check& c, const std::vector<vault::Recipient>& rs, std::string* why) {
    if (!c.ok || c.level != "deep" || c.sealed != e.sealed || e.id.empty()) return false;
    // s016 (review): a PATCH, not the whole entry again -- applied only if this
    // id still has this sealed place, so a stale copy can never bring back an
    // entry a re-seal replaced, nor undo a claim made meanwhile.
    Patch x;
    x.id = e.id;
    x.sealed = e.sealed;
    if (e.kind == "file" && !c.learned_sha256.empty() && e.sha256.empty()) {
        x.sha256 = c.learned_sha256;
        x.size = c.learned_size;
        // The original's date, as a hint for "revised" (the fingerprint decides).
        std::error_code ec;
        if (!e.kept.empty()) {
            struct stat st{};
            if (::stat(e.kept.c_str(), &st) == 0) x.mtime = static_cast<std::int64_t>(st.st_mtime);
        }
    } else if (e.kind == "folder" && c.learned_members) {
        x.members = *c.learned_members;
        x.files = c.learned_files;
        x.dirs = c.learned_dirs;
        x.links = c.learned_links;
        x.size = c.learned_size;
        if (!c.learned_sha256.empty()) x.sha256 = c.learned_sha256;
    } else {
        return false;
    }
    const std::string w = record_patch(p, x, rs);
    if (!w.empty()) { if (why) *why = w; return false; }
    return true;
}

std::time_t parse_iso(const std::string& iso) {
    std::tm tm{};
    if (iso.size() < 19 || std::sscanf(iso.c_str(), "%4d-%2d-%2dT%2d:%2d:%2d", &tm.tm_year, &tm.tm_mon, &tm.tm_mday,
                                       &tm.tm_hour, &tm.tm_min, &tm.tm_sec) != 6)
        return 0;
    tm.tm_year -= 1900;
    tm.tm_mon -= 1;
    return timegm(&tm);
}

State state(const std::optional<Check>& last, std::time_t now, int due_days) {
    if (!last) return State::Due;
    if (!last->ok) return State::Problem;
    const std::time_t at = parse_iso(last->at);
    // A check "from the future" (a wrong clock) is not trusted to last.
    if (!at || at > now + 86400 || now - at > static_cast<std::time_t>(due_days) * 86400) return State::Due;
    return State::Fine;
}

// ── the monthly spot check (s016, M10 CP4) ──────────────────────────────────

std::vector<Entry> spot_pick(const std::vector<Entry>& items, const std::map<std::string, Check>& deep, std::size_t n,
                             std::uint64_t seed) {
    std::vector<Entry> pool;
    std::set<std::string> seen;
    for (const auto& e : items)
        if (!e.sealed.empty() && seen.insert(e.sealed).second) pool.push_back(e);
    if (n >= pool.size()) return pool;
    std::mt19937_64 rng(seed ? seed : std::random_device{}());
    std::shuffle(pool.begin(), pool.end(), rng);   // ties among the oldest broken at random
    // The oldest Deep Check first; never deep-checked oldest of all ("" sorts first).
    auto last_deep = [&](const Entry& e) {
        auto it = deep.find(e.sealed);
        return it == deep.end() ? std::string() : it->second.at;
    };
    std::stable_sort(pool.begin(), pool.end(), [&](const Entry& a, const Entry& b) { return last_deep(a) < last_deep(b); });
    const std::size_t oldest = (n + 1) / 2;
    std::vector<Entry> out(pool.begin(), pool.begin() + static_cast<std::ptrdiff_t>(oldest));
    std::vector<Entry> rest(pool.begin() + static_cast<std::ptrdiff_t>(oldest), pool.end());
    std::shuffle(rest.begin(), rest.end(), rng);
    for (std::size_t i = 0; i < n - oldest; ++i) out.push_back(std::move(rest[i]));
    return out;
}

fs::path spot_file() { return prefs::file().parent_path() / "spot-check.json"; }

Spot last_spot() {
    Spot s;
    try {
        std::ifstream in(spot_file());
        if (!in) return s;
        const auto j = nlohmann::json::parse(in);
        s.at = j.value("at", std::string());
        s.items = j.value("items", std::size_t{0});
        s.ok = j.value("ok", std::size_t{0});
        s.bad = j.value("bad", std::size_t{0});
        s.reminded_at = j.value("reminded_at", std::string());
        if (!s.at.empty() && !parse_iso(s.at)) s.at.clear();
    } catch (const std::exception&) {
        return Spot{};
    }
    return s;
}

void save_spot(const Spot& s) {
    nlohmann::json j{{"at", s.at}, {"items", s.items}, {"ok", s.ok}, {"bad", s.bad}, {"reminded_at", s.reminded_at}};
    const fs::path f = spot_file();
    std::error_code ec;
    fs::create_directories(f.parent_path(), ec);
    const fs::path part = f.string() + ".part";
    {
        std::ofstream out(part, std::ios::trunc);
        out << j.dump(2) << "\n";
        if (!out) throw std::runtime_error("could not write " + part.string());
    }
    fs::rename(part, f, ec);
    if (ec) throw std::runtime_error("could not write " + f.string() + ": " + ec.message());
}

bool spot_due(const Spot& s, std::time_t now, int every_days) {
    if (every_days <= 0) return false;
    const std::time_t at = parse_iso(s.at);
    if (!at || at > now + 86400) return true;   // never -- or a date from a wrong clock
    return now - at >= static_cast<std::time_t>(every_days) * 86400;
}

bool spot_remind(const Spot& s, std::time_t now, int every_days) {
    if (!spot_due(s, now, every_days)) return false;
    const std::time_t r = parse_iso(s.reminded_at);
    return !r || r > now || now - r >= 86400;
}

}  // namespace samson::catalog::health
