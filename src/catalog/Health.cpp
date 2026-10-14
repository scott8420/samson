#include "catalog/Health.hpp"

#include "archive/Archive.hpp"
#include "vault/Bytes.hpp"
#include "vault/Crypto.hpp"
#include "vault/Error.hpp"
#include "vault/Seal.hpp"

#include <fstream>
#include <set>
#include <streambuf>

namespace samson::catalog::health {

namespace fs = std::filesystem;
namespace v = samson::vault;

namespace {

constexpr std::uint64_t kChunk = 65536 + 16;     // FORMAT.md: 64 KiB + the GCM tag
constexpr std::uint64_t kTail = 32 + 16;         // header MAC + payload nonce

Check result(const Entry& e, const char* level, bool ok, std::string note) {
    return {e.sealed, now_iso(), level, ok, std::move(note)};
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
        return result(e, "deep", true, "opened; every chunk authentic");
    } catch (const v::Error& x) {
        if (stop && *stop) return result(e, "deep", false, "stopped");   // the stream reports it as a write failure
        return result(e, "deep", false, x.what());
    } catch (const std::exception& x) {
        if (stop && *stop) return result(e, "deep", false, "stopped");
        return result(e, "deep", false, x.what());
    }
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

}  // namespace samson::catalog::health
