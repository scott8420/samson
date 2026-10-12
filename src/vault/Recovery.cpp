#include "vault/Recovery.hpp"
#include "vault/Crypto.hpp"
#include "vault/Error.hpp"

namespace samson::vault::recovery {

namespace {
constexpr char kAlpha[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
constexpr std::uint8_t kVersion = 0x01;
constexpr std::size_t kLen = 35, kChars = 56;

Secret checksum_input(const Secret& d) {
    Secret in(33);
    in.data()[0] = kVersion;
    std::copy(d.data(), d.data() + 32, in.data() + 1);
    return in;
}
}  // namespace

std::string encode(const SoftwareKey& k) {
    Secret d = k.to_scalar();
    Secret in = checksum_input(d);
    const Bytes h = crypto::sha256(in.data(), in.size());
    Secret p(kLen);
    std::copy(in.data(), in.data() + 33, p.data());
    p.data()[33] = h[0];
    p.data()[34] = h[1];

    std::string out;
    unsigned acc = 0;
    int bits = 0;
    std::size_t chars = 0;
    for (std::size_t i = 0; i < kLen; ++i) {
        acc = (acc << 8) | p.data()[i];
        bits += 8;
        while (bits >= 5) {
            out += kAlpha[(acc >> (bits - 5)) & 31];
            bits -= 5;
            if (++chars % 4 == 0 && chars < kChars) out += ' ';
        }
    }
    acc = 0;   // 35 * 8 = 280 = 56 * 5: no remainder bits
    return out;
}

std::unique_ptr<SoftwareKey> decode(std::string_view text) {
    std::string s;
    for (char c : text) {
        if (c == ' ' || c == '-' || c == '\t' || c == '\n' || c == '\r') continue;
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
        if (c == '0') c = 'O';
        if (c == '1') c = 'I';
        if (c == '8') c = 'B';
        s += c;
    }
    if (s.size() != kChars)
        throw Error(Errc::Recovery, "recovery code has " + std::to_string(s.size()) + " characters, expected 56");
    Secret p(kLen);
    unsigned acc = 0;
    int bits = 0;
    std::size_t o = 0;
    for (char c : s) {
        const char* f = std::char_traits<char>::find(kAlpha, 32, c);
        if (!f) throw Error(Errc::Recovery, std::string("recovery code has a character that is not used: ") + c);
        acc = (acc << 5) | static_cast<unsigned>(f - kAlpha);
        bits += 5;
        if (bits >= 8) { p.data()[o++] = static_cast<std::uint8_t>(acc >> (bits - 8)); bits -= 8; }
    }
    acc = 0;
    // Checksum first, over the bytes as typed: a typo anywhere -- version
    // byte included -- reads as "mistyped", not as something stranger.
    const Bytes h = crypto::sha256(p.data(), 33);
    if (h[0] != p.data()[33] || h[1] != p.data()[34])
        throw Error(Errc::Recovery, "recovery code checksum fails -- a group is mistyped");
    if (p.data()[0] != kVersion) throw Error(Errc::Recovery, "recovery code version not recognised");
    Secret d(p.data() + 1, 32);
    return SoftwareKey::from_scalar(d);
}

}  // namespace samson::vault::recovery
