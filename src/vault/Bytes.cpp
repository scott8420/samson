#include "vault/Bytes.hpp"

#include <openssl/crypto.h>

namespace samson::vault {

Secret::Secret(std::size_t n) : m_b(n, 0) {}
Secret::Secret(const std::uint8_t* p, std::size_t n) : m_b(p, p + n) {}
Secret::~Secret() { wipe(); }
Secret::Secret(Secret&& o) noexcept : m_b(std::move(o.m_b)) { o.m_b.clear(); }
Secret& Secret::operator=(Secret&& o) noexcept {
    if (this != &o) { wipe(); m_b = std::move(o.m_b); o.m_b.clear(); }
    return *this;
}
void Secret::wipe() {
    if (!m_b.empty()) OPENSSL_cleanse(m_b.data(), m_b.size());
    m_b.clear();
}

Bytes to_bytes(std::string_view s) { return Bytes(s.begin(), s.end()); }

namespace {
constexpr char kB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
int b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}
}  // namespace

std::string b64_encode(const Bytes& b) {
    std::string out;
    out.reserve((b.size() + 2) / 3 * 4);
    std::size_t i = 0;
    for (; i + 3 <= b.size(); i += 3) {
        const unsigned v = (b[i] << 16) | (b[i + 1] << 8) | b[i + 2];
        out += kB64[(v >> 18) & 63]; out += kB64[(v >> 12) & 63];
        out += kB64[(v >> 6) & 63];  out += kB64[v & 63];
    }
    if (const std::size_t r = b.size() - i; r == 1) {
        const unsigned v = b[i] << 16;
        out += kB64[(v >> 18) & 63]; out += kB64[(v >> 12) & 63]; out += "==";
    } else if (r == 2) {
        const unsigned v = (b[i] << 16) | (b[i + 1] << 8);
        out += kB64[(v >> 18) & 63]; out += kB64[(v >> 12) & 63];
        out += kB64[(v >> 6) & 63];  out += '=';
    }
    return out;
}

bool b64_decode(std::string_view s, Bytes& out) {
    out.clear();
    if (s.size() % 4 != 0) return false;
    for (std::size_t i = 0; i < s.size(); i += 4) {
        const bool last = i + 4 == s.size();
        int v[4];
        int pad = 0;
        for (int k = 0; k < 4; ++k) {
            const char c = s[i + k];
            if (c == '=' && last && k >= 2) { v[k] = 0; ++pad; continue; }
            if (pad) return false;                 // data after '='
            v[k] = b64_val(c);
            if (v[k] < 0) return false;
        }
        const unsigned n = (v[0] << 18) | (v[1] << 12) | (v[2] << 6) | v[3];
        out.push_back(static_cast<std::uint8_t>(n >> 16));
        if (pad < 2) out.push_back(static_cast<std::uint8_t>(n >> 8));
        if (pad < 1) out.push_back(static_cast<std::uint8_t>(n));
        // Canonical: the bits a pad drops must be zero.
        if (pad == 1 && (v[2] & 3)) return false;
        if (pad == 2 && (v[1] & 15)) return false;
    }
    return true;
}

std::string hex_encode(const std::uint8_t* p, std::size_t n) {
    static constexpr char h[] = "0123456789abcdef";
    std::string out(n * 2, '0');
    for (std::size_t i = 0; i < n; ++i) { out[2 * i] = h[p[i] >> 4]; out[2 * i + 1] = h[p[i] & 15]; }
    return out;
}

}  // namespace samson::vault
