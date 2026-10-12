// samson_vectorgen -- writes the known-answer vectors in tests/vectors/.
// Run ONCE per format version; the files are committed and never regenerated
// (a regenerated vector proves nothing about old files). TEST KEYS ONLY.
//
//   ./build/samson_vectorgen tests/vectors

#include "vault/Crypto.hpp"
#include "vault/Seal.hpp"

#include <json.hpp>

#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>

namespace v = samson::vault;
namespace fs = std::filesystem;

// The plaintext rule (also in manifest.json, for the reference opener):
// byte i = (i * 31 + 7) mod 251.
static std::string plain(std::size_t n) {
    std::string s(n, '\0');
    for (std::size_t i = 0; i < n; ++i) s[i] = static_cast<char>((i * 31 + 7) % 251);
    return s;
}

int main(int argc, char** argv) {
    if (argc != 2) { std::cerr << "usage: samson_vectorgen DIR\n"; return 2; }
    const fs::path dir = argv[1];
    if (fs::exists(dir / "manifest.json")) {
        std::cerr << "refusing: " << (dir / "manifest.json") << " exists -- vectors are never regenerated\n";
        return 1;
    }
    fs::create_directories(dir);

    struct K { const char* name; v::KeyKind kind; std::unique_ptr<v::SoftwareKey> k; };
    std::vector<K> keys;
    keys.push_back({"test-piv-a", v::KeyKind::Piv, v::SoftwareKey::generate()});
    keys.push_back({"test-piv-b", v::KeyKind::Piv, v::SoftwareKey::generate()});
    keys.push_back({"test-recovery", v::KeyKind::Recovery, v::SoftwareKey::generate()});

    nlohmann::ordered_json m;
    m["format"] = 1;
    m["note"] = "TEST KEYS ONLY. Never regenerate: these prove old files still open.";
    m["plaintext_rule"] = "byte i = (i * 31 + 7) mod 251";
    m["keys"] = nlohmann::ordered_json::array();
    std::vector<v::Recipient> rs;
    for (auto& k : keys) {
        std::ofstream(dir / (std::string(k.name) + ".pem")) << k.k->to_pem();
        m["keys"].push_back({{"file", std::string(k.name) + ".pem"},
                             {"type", v::stanza_type(k.kind)},
                             {"fp", k.k->public_key().fingerprint_hex()}});
        rs.push_back({k.kind, k.k->public_key(), k.name});
    }

    m["vectors"] = nlohmann::ordered_json::array();
    for (std::size_t n : {std::size_t{0}, std::size_t{5}, std::size_t{65536},
                          std::size_t{65537}, std::size_t{196608}}) {
        const std::string pt = plain(n);
        std::istringstream in(pt);
        std::ostringstream out;
        v::seal_stream(in, out, rs);
        const std::string name = "v1_" + std::to_string(n) + ".smsn";
        std::ofstream(dir / name, std::ios::binary) << out.str();
        const auto h = v::crypto::sha256(reinterpret_cast<const std::uint8_t*>(pt.data()), pt.size());
        m["vectors"].push_back({{"file", name}, {"size", n}, {"sha256", v::hex_encode(h)}});
    }
    std::ofstream(dir / "manifest.json") << m.dump(2) << "\n";
    std::cout << "wrote " << m["vectors"].size() << " vectors to " << dir << "\n";
}
