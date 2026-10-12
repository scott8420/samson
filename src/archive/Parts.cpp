#include "archive/Parts.hpp"
#include "vault/Error.hpp"

#include <openssl/evp.h>

#include <fcntl.h>
#include <unistd.h>

#include <cstdio>

namespace samson::archive {

namespace fs = std::filesystem;
using vault::Errc;
using vault::Error;

struct PartSink::Hash {
    EVP_MD_CTX* c = EVP_MD_CTX_new();
    Hash() { if (!c || EVP_DigestInit_ex(c, EVP_sha256(), nullptr) != 1) throw Error(Errc::Crypto, "sha256 init"); }
    ~Hash() { EVP_MD_CTX_free(c); }
    void update(const void* p, std::size_t n) { EVP_DigestUpdate(c, p, n); }
    std::string hex() {
        unsigned char d[32];
        unsigned int l = 0;
        EVP_DigestFinal_ex(c, d, &l);
        return vault::hex_encode(d, l);
    }
};

namespace {
std::string part_name(const std::string& base, std::size_t i) {
    char b[16];
    std::snprintf(b, sizeof b, ".%03zu", i);
    return base + ".smsn" + b;
}
}  // namespace

PartSink::PartSink(fs::path dir, std::string base, std::uint64_t part_size)
    : m_dir(std::move(dir)), m_base(std::move(base)), m_part_size(part_size) {}

PartSink::~PartSink() {
    if (m_fd >= 0) ::close(m_fd);
    delete m_hash;
}

void PartSink::open_next() {
    const std::string name = part_name(m_base, m_parts.size());
    if (m_parts.size() >= 1000) throw Error(Errc::Io, "more than 1000 parts -- raise part_size");
    m_fd = ::open((m_dir / name).c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (m_fd < 0) throw Error(Errc::Io, "cannot create " + name);
    m_parts.push_back({name, 0, ""});
    m_hash = new Hash();
    m_in_part = 0;
}

void PartSink::close_current() {
    if (m_fd < 0) return;
    if (::fsync(m_fd) != 0) throw Error(Errc::Io, "fsync failed on " + m_parts.back().file);
    ::close(m_fd);
    m_fd = -1;
    m_parts.back().size = m_in_part;
    m_parts.back().sha256 = m_hash->hex();
    delete m_hash;
    m_hash = nullptr;
}

std::streamsize PartSink::xsputn(const char* s, std::streamsize n) {
    std::streamsize done = 0;
    while (done < n) {
        if (m_fd < 0 || m_in_part == m_part_size) { close_current(); open_next(); }
        const std::uint64_t room = m_part_size - m_in_part;
        const std::size_t take = static_cast<std::size_t>(std::min<std::uint64_t>(room, static_cast<std::uint64_t>(n - done)));
        std::size_t w = 0;
        while (w < take) {
            const ssize_t r = ::write(m_fd, s + done + w, take - w);
            if (r <= 0) throw Error(Errc::Io, "write failed on " + m_parts.back().file + " (disk full?)");
            w += static_cast<std::size_t>(r);
        }
        m_hash->update(s + done, take);
        m_in_part += take;
        m_total += take;
        done += static_cast<std::streamsize>(take);
    }
    return n;
}

PartSink::int_type PartSink::overflow(int_type c) {
    if (traits_type::eq_int_type(c, traits_type::eof())) return traits_type::not_eof(c);
    const char ch = traits_type::to_char_type(c);
    xsputn(&ch, 1);
    return c;
}

std::vector<PartInfo> PartSink::finish() {
    close_current();
    // fsync the directory so the part names themselves are durable.
    if (int d = ::open(m_dir.c_str(), O_RDONLY | O_DIRECTORY); d >= 0) { ::fsync(d); ::close(d); }
    return m_parts;
}

PartSource::PartSource(std::vector<fs::path> parts) : m_parts(std::move(parts)) { setg(m_buf, m_buf, m_buf); }

PartSource::int_type PartSource::underflow() {
    for (;;) {
        if (m_cur.is_open()) {
            m_cur.read(m_buf, sizeof m_buf);
            const auto n = m_cur.gcount();
            if (n > 0) { setg(m_buf, m_buf, m_buf + n); return traits_type::to_int_type(m_buf[0]); }
            if (m_cur.bad()) throw Error(Errc::Io, "read failed");
            m_cur.close();
        }
        if (m_next == m_parts.size()) return traits_type::eof();
        m_cur.open(m_parts[m_next], std::ios::binary);
        if (!m_cur) throw Error(Errc::Io, "missing part " + m_parts[m_next].filename().string());
        ++m_next;
    }
}

std::string sha256_file(const fs::path& p, std::uint64_t* size, const std::function<void(std::uint64_t)>& each) {
    std::ifstream f(p, std::ios::binary);
    if (!f) throw Error(Errc::Io, "cannot read " + p.filename().string());
    struct H { EVP_MD_CTX* c = EVP_MD_CTX_new(); ~H() { EVP_MD_CTX_free(c); } } hh;
    EVP_DigestInit_ex(hh.c, EVP_sha256(), nullptr);
    std::vector<char> buf(1 << 20);
    std::uint64_t n = 0;
    while (f) {
        f.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        const auto got = f.gcount();
        if (got > 0) { EVP_DigestUpdate(hh.c, buf.data(), static_cast<std::size_t>(got)); n += static_cast<std::uint64_t>(got); }
        if (each && n % (32ull << 20) == 0 && got > 0) each(n);
    }
    if (f.bad()) throw Error(Errc::Io, "read failed on " + p.filename().string());
    unsigned char d[32];
    unsigned int l = 0;
    EVP_DigestFinal_ex(hh.c, d, &l);
    if (size) *size = n;
    return vault::hex_encode(d, l);
}

}  // namespace samson::archive
