#include "vault/Keyring.hpp"
#include "vault/Error.hpp"

#include <algorithm>

#include <json.hpp>

#include <fcntl.h>
#include <unistd.h>

#include <cstdlib>
#include <fstream>

namespace samson::vault {

namespace fs = std::filesystem;
using nlohmann::ordered_json;

namespace {
KeyringHooks& hooks_ref() { static KeyringHooks h; return h; }
}
void set_keyring_hooks(KeyringHooks h) { hooks_ref() = std::move(h); }
const KeyringHooks& keyring_hooks() { return hooks_ref(); }

fs::path Keyring::default_path() {
    if (const char* x = std::getenv("XDG_CONFIG_HOME"); x && *x) return fs::path(x) / "samson" / "keyring.json";
    if (const char* h = std::getenv("HOME"); h && *h) return fs::path(h) / ".config" / "samson" / "keyring.json";
    throw Error(Errc::Keyring, "no HOME to find the keyring");
}

Keyring Keyring::load(const fs::path& p) {
    Keyring k;
    std::error_code ec;
    auto told = [&](const Keyring& r) {
        if (const auto& h = keyring_hooks().loaded) { try { h(r, p); } catch (...) {} }
        return r;
    };
    if (!fs::exists(p, ec)) return told(k);
    std::ifstream f(p);
    if (!f) throw Error(Errc::Keyring, "cannot read " + p.string());
    try {
        auto j = ordered_json::parse(f);
        if (j.at("v").get<int>() != 1) throw Error(Errc::Keyring, "keyring version not recognised");
        for (const auto& e : j.at("keys")) {
            Bytes pub;
            if (!b64_decode(e.at("pub").get<std::string>(), pub)) throw Error(Errc::Keyring, "bad key encoding");
            const std::string kind = e.at("kind").get<std::string>();
            if (kind != "yubikey" && kind != "recovery") throw Error(Errc::Keyring, "unknown key kind " + kind);
            KeyEntry ke{kind == "yubikey" ? KeyKind::Piv : KeyKind::Recovery, e.value("label", ""),
                        e.value("serial", ""), PublicKey::from_sec1(pub), e.value("added", "")};
            if (e.contains("fp") && e["fp"].get<std::string>() != ke.key.fingerprint_hex())
                throw Error(Errc::Keyring, "fingerprint does not match key for " + ke.label);
            k.m_e.push_back(std::move(ke));
        }
    } catch (const Error&) {
        throw;
    } catch (const std::exception& e) {
        throw Error(Errc::Keyring, std::string("keyring malformed: ") + e.what());
    }
    return told(k);
}

void Keyring::save(const fs::path& p) const {
    ordered_json j;
    j["v"] = 1;
    j["note"] = "Public keys only. Fingerprints are also on the recovery paper.";
    j["keys"] = ordered_json::array();
    for (const auto& e : m_e)
        j["keys"].push_back({{"kind", e.kind == KeyKind::Piv ? "yubikey" : "recovery"},
                             {"label", e.label},
                             {"serial", e.serial},
                             {"fp", e.key.fingerprint_hex()},
                             {"pub", b64_encode(e.key.sec1())},
                             {"added", e.added}});
    fs::create_directories(p.parent_path());
    fs::path tmp = p;
    tmp += ".tmp";
    fs::remove(tmp);
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) throw Error(Errc::Keyring, "cannot write " + tmp.string());
    const std::string s = j.dump(2) + "\n";
    const bool ok = ::write(fd, s.data(), s.size()) == static_cast<ssize_t>(s.size()) && ::fsync(fd) == 0;
    ::close(fd);
    if (!ok) { fs::remove(tmp); throw Error(Errc::Keyring, "cannot write " + tmp.string()); }
    fs::rename(tmp, p);
    if (const auto& h = keyring_hooks().saved) { try { h(*this, p); } catch (...) {} }
}

void Keyring::add(KeyEntry e) {
    if (find(e.key)) throw Error(Errc::Keyring, "that key is already in the keyring");
    m_e.push_back(std::move(e));
}

bool Keyring::remove(const std::string& fp) {
    const auto n = m_e.size();
    std::erase_if(m_e, [&](const KeyEntry& e) { return e.key.fingerprint_hex() == fp; });
    return m_e.size() != n;
}

void Keyring::insert(std::size_t at, KeyEntry e) {
    if (find(e.key)) throw Error(Errc::Keyring, "that key is already in the keyring");
    m_e.insert(m_e.begin() + static_cast<std::ptrdiff_t>(std::min(at, m_e.size())), std::move(e));
}

std::size_t Keyring::index_of(const std::string& fp) const {
    for (std::size_t i = 0; i < m_e.size(); ++i)
        if (m_e[i].key.fingerprint_hex() == fp) return i;
    return static_cast<std::size_t>(-1);
}

const KeyEntry* Keyring::find(const PublicKey& k) const {
    for (const auto& e : m_e)
        if (e.key == k) return &e;
    return nullptr;
}

std::vector<Recipient> Keyring::recipients() const {
    std::vector<Recipient> rs;
    for (const auto& e : m_e) rs.push_back({e.kind, e.key, e.label});
    return rs;
}

}  // namespace samson::vault
