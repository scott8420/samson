#pragma once
// Bytes, Secret, and the encodings the format uses (base64, hex).
// Secret cleanses its memory on destruction (OPENSSL_cleanse) -- use it for
// every key, shared secret and wrapped-key plaintext. (RULES: crypto rules.)

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace samson::vault {

using Bytes = std::vector<std::uint8_t>;

// A byte buffer that wipes itself. Move-only: a copied key is a key you
// forgot to wipe.
class Secret {
public:
    Secret() = default;
    explicit Secret(std::size_t n);
    Secret(const std::uint8_t* p, std::size_t n);
    ~Secret();
    Secret(Secret&&) noexcept;
    Secret& operator=(Secret&&) noexcept;
    Secret(const Secret&) = delete;
    Secret& operator=(const Secret&) = delete;

    std::uint8_t*       data()       { return m_b.data(); }
    const std::uint8_t* data() const { return m_b.data(); }
    std::size_t         size() const { return m_b.size(); }
    bool                empty() const { return m_b.empty(); }
    void                wipe();
private:
    Bytes m_b;
};

Bytes       to_bytes(std::string_view s);
std::string b64_encode(const Bytes& b);
bool        b64_decode(std::string_view s, Bytes& out);   // strict: padded, no whitespace
std::string hex_encode(const std::uint8_t* p, std::size_t n);
inline std::string hex_encode(const Bytes& b) { return hex_encode(b.data(), b.size()); }

}  // namespace samson::vault
