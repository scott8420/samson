// Containers, the file half: libcryptsetup on a regular file. No root, no
// udisks, no device-mapper -- every call here works on the header only, so
// the selftest runs it headless. (include/container/Container.hpp)

#include "container/Container.hpp"

#include "vault/Crypto.hpp"
#include "vault/Error.hpp"
#include "vault/Seal.hpp"

#include <json.hpp>

#include <libcryptsetup.h>
#include <openssl/evp.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cmath>
#include <cstring>
#include <memory>
#include <sstream>

namespace samson::container {

namespace fs = std::filesystem;
namespace v = samson::vault;
using json = nlohmann::json;

namespace {

constexpr const char* kTokenType = "samson";
constexpr int kTokenVersion = 1;

struct Cd {
    crypt_device* cd = nullptr;
    explicit Cd(const fs::path& f) {
        if (crypt_init(&cd, f.c_str()) < 0)
            throw Error(Error::Kind::Luks, "cannot open " + f.filename().string() + " for LUKS");
    }
    ~Cd() { if (cd) crypt_free(cd); }
    Cd(const Cd&) = delete;
    Cd& operator=(const Cd&) = delete;
};

std::string err_text(int r) { return std::strerror(r < 0 ? -r : r); }

void check_stop(const std::atomic<bool>* stop) {
    if (stop && stop->load()) throw v::Error(v::Errc::Cancelled, "stopped");
}

struct Fd {
    int fd = -1;
    ~Fd() { if (fd >= 0) ::close(fd); }
};

// Random bytes into [from, to) of an open file: AES-256-CTR over zeros with a
// throwaway key (OpenSSL composes it; RULES: no homemade primitives). The
// locked container then shows nothing of which blocks hold data.
void random_fill(int fd, std::uint64_t from, std::uint64_t to, const Progress& progress,
                 const std::atomic<bool>* stop) {
    v::Secret key(32), iv(16);
    v::crypto::random(key.data(), key.size());
    v::crypto::random(iv.data(), iv.size());
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!ctx || EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_ctr(), nullptr, key.data(), iv.data()) != 1)
        throw v::Error(v::Errc::Crypto, "random fill: cipher init");
    constexpr std::size_t kChunk = 4 * kMiB;
    std::vector<std::uint8_t> zero(kChunk, 0), out(kChunk + 32);
    const std::uint64_t total = to - from;
    std::uint64_t done = 0;
    if (::lseek(fd, static_cast<off_t>(from), SEEK_SET) < 0)
        throw Error(Error::Kind::Io, std::string("seek: ") + std::strerror(errno));
    while (done < total) {
        check_stop(stop);
        const std::size_t n = static_cast<std::size_t>(std::min<std::uint64_t>(kChunk, total - done));
        int len = 0;
        if (EVP_EncryptUpdate(ctx.get(), out.data(), &len, zero.data(), static_cast<int>(n)) != 1 ||
            static_cast<std::size_t>(len) != n)
            throw v::Error(v::Errc::Crypto, "random fill: cipher");
        std::size_t off = 0;
        while (off < n) {
            const ssize_t w = ::write(fd, out.data() + off, n - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                throw Error(Error::Kind::Io, std::string("write: ") + std::strerror(errno));
            }
            off += static_cast<std::size_t>(w);
        }
        done += n;
        if (progress) progress(done, total);
    }
    if (::fsync(fd) != 0) throw Error(Error::Kind::Io, std::string("fsync: ") + std::strerror(errno));
}

void reserve(int fd, std::uint64_t from, std::uint64_t len) {
    const int r = ::posix_fallocate(fd, static_cast<off_t>(from), static_cast<off_t>(len));
    if (r == ENOSPC) throw Error(Error::Kind::Size, "not enough free space on that drive for " + human_size(len));
    if (r != 0 && r != EOPNOTSUPP && r != EINVAL)
        throw Error(Error::Kind::Io, std::string("reserve space: ") + std::strerror(r));
}

std::uint64_t round_mib(std::uint64_t n) { return (n + kMiB - 1) / kMiB * kMiB; }

}  // namespace

// ── sizes and names ──────────────────────────────────────────────────────────

std::uint64_t parse_size(const std::string& in) {
    if (in.empty()) return 0;
    std::string s = in;
    double mult = static_cast<double>(kMiB);
    const char last = static_cast<char>(std::toupper(static_cast<unsigned char>(s.back())));
    if (last == 'B' && s.size() > 1) s.pop_back();
    const char u = static_cast<char>(std::toupper(static_cast<unsigned char>(s.back())));
    if (u == 'K') { mult = 1024.0; s.pop_back(); }
    else if (u == 'M') { mult = static_cast<double>(kMiB); s.pop_back(); }
    else if (u == 'G') { mult = static_cast<double>(kMiB) * 1024; s.pop_back(); }
    else if (u == 'T') { mult = static_cast<double>(kMiB) * 1024 * 1024; s.pop_back(); }
    if (s.empty()) return 0;
    for (char c : s) if (!(std::isdigit(static_cast<unsigned char>(c)) || c == '.')) return 0;
    double d = 0;
    try { d = std::stod(s); } catch (...) { return 0; }
    if (!(d > 0) || !std::isfinite(d)) return 0;
    return round_mib(static_cast<std::uint64_t>(d * mult));
}

std::string human_size(std::uint64_t n) {
    char b[32];
    const double g = static_cast<double>(n) / (1024.0 * 1024 * 1024);
    if (g >= 1.0) std::snprintf(b, sizeof b, g >= 10 ? "%.0f GB" : "%.1f GB", g);
    else std::snprintf(b, sizeof b, "%.0f MB", static_cast<double>(n) / kMiB);
    return b;
}

std::string label_for(const fs::path& file) {
    std::string s = file.stem().string();
    std::string out;
    for (char c : s) {
        if (out.size() >= 16) break;
        const unsigned char u = static_cast<unsigned char>(c);
        out += (u < 0x80 && (std::isalnum(u) || c == '-' || c == '_' || c == ' ')) ? c : '_';
    }
    return out.empty() ? "Samson" : out;
}

// ── create ───────────────────────────────────────────────────────────────────

v::Secret create(const fs::path& file, std::uint64_t size, const std::vector<v::Recipient>& rs,
                 const std::string& today, const Progress& progress, const std::atomic<bool>* stop) {
    v::check_policy(rs);                                   // before any byte is written
    size = round_mib(size);
    if (size < kMinSize) throw Error(Error::Kind::Size, "a container must be at least " + human_size(kMinSize));
    std::error_code ec;
    if (fs::exists(fs::symlink_status(file, ec)))
        throw Error(Error::Kind::Exists, file.filename().string() + " already exists");

    // From here on, any failure removes the file (fail closed).
    struct Guard {
        const fs::path& f; bool keep = false;
        ~Guard() { if (!keep) { std::error_code e; fs::remove(f, e); } }
    } guard{file};

    {
        Fd f;
        f.fd = ::open(file.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (f.fd < 0) {
            if (errno == EEXIST) { guard.keep = true; throw Error(Error::Kind::Exists, file.filename().string() + " already exists"); }
            throw Error(Error::Kind::Io, "create " + file.filename().string() + ": " + std::strerror(errno));
        }
        reserve(f.fd, 0, size);
        random_fill(f.fd, 0, size, progress, stop);
    }
    check_stop(stop);

    v::Secret key(kKeyBytes);
    v::crypto::random(key.data(), key.size());

    // The seal of the key, made before the header so a policy or keyring
    // problem stops us with nothing half-formatted.
    std::string sealed;
    {
        std::ostringstream out;
        v::SealWriter w(out, rs);
        w.write(key.data(), key.size());
        w.finish();
        sealed = out.str();
    }

    Cd c(file);
    crypt_pbkdf_type pbkdf{};
    // The key is 256 random bits: a slow KDF buys nothing, so PBKDF2 at the
    // LUKS minimum (1000) and no benchmark. Unlock stays instant.
    pbkdf.type = CRYPT_KDF_PBKDF2;
    pbkdf.hash = "sha256";
    pbkdf.iterations = 1000;
    pbkdf.flags = CRYPT_PBKDF_NO_BENCHMARK;
    int r = crypt_set_pbkdf_type(c.cd, &pbkdf);
    if (r < 0) throw Error(Error::Kind::Luks, "LUKS pbkdf: " + err_text(r));

    crypt_params_luks2 params{};
    params.sector_size = 4096;
    params.label = "samson";
    r = crypt_format(c.cd, CRYPT_LUKS2, "aes", "xts-plain64", nullptr, nullptr, 64, &params);
    if (r < 0) throw Error(Error::Kind::Luks, "LUKS format: " + err_text(r));
    // A label per container (s007): udisks names the unlocked disk after the
    // LUKS label (/dev/mapper/LABEL), so a shared "samson" made two open
    // containers collide. "samson-" + the UUID's first 8 -- unique, and the
    // prefix is what tools/61-samson.rules matches to stop GNOME automounting.
    {
        const char* u = crypt_get_uuid(c.cd);
        const std::string label = std::string("samson-") + (u ? std::string(u).substr(0, 8) : std::string("x"));
        r = crypt_set_label(c.cd, label.c_str(), nullptr);
        if (r < 0) throw Error(Error::Kind::Luks, "LUKS label: " + err_text(r));
    }

    r = crypt_keyslot_add_by_volume_key(c.cd, 0, nullptr, 0,
                                        reinterpret_cast<const char*>(key.data()), key.size());
    if (r < 0) throw Error(Error::Kind::Luks, "LUKS keyslot: " + err_text(r));

    json tok = {
        {"type", kTokenType},
        {"keyslots", json::array({"0"})},
        {"samson_version", kTokenVersion},
        {"created", today},
        {"seal", v::b64_encode(v::Bytes(sealed.begin(), sealed.end()))},
    };
    r = crypt_token_json_set(c.cd, CRYPT_ANY_TOKEN, tok.dump().c_str());
    if (r < 0) throw Error(Error::Kind::Luks, "LUKS token: " + err_text(r));

    check_stop(stop);
    guard.keep = true;
    return key;
}

// ── read ─────────────────────────────────────────────────────────────────────

Info inspect(const fs::path& file) {
    std::error_code ec;
    if (!fs::is_regular_file(file, ec))
        throw Error(Error::Kind::NotContainer, file.filename().string() + " is not a file");
    Cd c(file);
    if (crypt_load(c.cd, CRYPT_LUKS2, nullptr) < 0)
        throw Error(Error::Kind::NotContainer, file.filename().string() + " is not a LUKS2 container");
    Info info;
    info.file = file;
    if (const char* u = crypt_get_uuid(c.cd)) info.uuid = u;
    info.file_size = fs::file_size(file, ec);
    info.data_offset = crypt_get_data_offset(c.cd) * 512;
    for (int id = 0; id < 32; ++id) {
        const char* js = nullptr;
        if (crypt_token_json_get(c.cd, id, &js) < 0 || !js) continue;
        json t = json::parse(js, nullptr, false);
        if (t.is_discarded() || t.value("type", "") != kTokenType) continue;
        if (t.value("samson_version", 0) != kTokenVersion)
            throw Error(Error::Kind::NotContainer, "samson token version " +
                        std::to_string(t.value("samson_version", 0)) + " -- this build reads 1");
        info.created = t.value("created", "");
        if (!v::b64_decode(t.value("seal", ""), info.seal) || info.seal.empty())
            throw Error(Error::Kind::NotContainer, "samson token: the seal is damaged");
        return info;
    }
    throw Error(Error::Kind::NotContainer, file.filename().string() +
                " is LUKS2 but was not made by Samson (no samson token)");
}

bool looks_like_container(const fs::path& file) {
    try { inspect(file); return true; } catch (...) { return false; }
}

bool key_fits(const fs::path& file, const v::Secret& key) {
    Cd c(file);
    if (crypt_load(c.cd, CRYPT_LUKS2, nullptr) < 0) return false;
    // A NULL name checks the key against the keyslots without activating.
    return crypt_activate_by_passphrase(c.cd, nullptr, CRYPT_ANY_SLOT,
                                        reinterpret_cast<const char*>(key.data()), key.size(), 0) >= 0;
}

v::Secret unseal(const Info& info, const std::vector<const v::Identity*>& ids) {
    std::istringstream in(std::string(info.seal.begin(), info.seal.end()));
    v::OpenReader r(in, ids);
    v::Secret key(kKeyBytes + 1);                          // one spare byte catches a long key
    std::size_t got = 0;
    for (;;) {
        if (got == key.size()) {
            std::uint8_t extra = 0;
            if (r.read(&extra, 1) != 0) throw Error(Error::Kind::NotContainer, "samson token: the sealed key has the wrong length");
            break;
        }
        const std::size_t n = r.read(key.data() + got, key.size() - got);
        if (n == 0) break;
        got += n;
    }
    if (got != kKeyBytes) throw Error(Error::Kind::NotContainer, "samson token: the sealed key has the wrong length");
    v::Secret exact(key.data(), kKeyBytes);
    key = std::move(exact);
    if (!key_fits(info.file, key))
        throw Error(Error::Kind::Luks, "the sealed key does not open this container's keyslot");
    return key;
}

// ── grow ─────────────────────────────────────────────────────────────────────

void grow(const fs::path& file, std::uint64_t new_size, const Progress& progress, const std::atomic<bool>* stop) {
    (void)inspect(file);                                   // a samson container, or throw
    std::error_code ec;
    const std::uint64_t cur = fs::file_size(file, ec);
    if (ec) throw Error(Error::Kind::Io, "size of " + file.filename().string() + ": " + ec.message());
    new_size = round_mib(new_size);
    if (new_size <= cur)
        throw Error(Error::Kind::Size, "the new size must be bigger than " + human_size(cur) + " (shrinking is not offered)");
    Fd f;
    f.fd = ::open(file.c_str(), O_WRONLY | O_CLOEXEC);
    if (f.fd < 0) throw Error(Error::Kind::Io, "open " + file.filename().string() + ": " + std::strerror(errno));
    try {
        reserve(f.fd, cur, new_size - cur);
        random_fill(f.fd, cur, new_size, progress, stop);
    } catch (...) {
        // Put the file back as it was: the container stays exactly as before.
        if (::ftruncate(f.fd, static_cast<off_t>(cur)) != 0) { /* reported by the throw below */ }
        throw;
    }
}

}  // namespace samson::container
