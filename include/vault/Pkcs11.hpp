#pragma once
// The YubiKey, reached through PKCS#11 (Yubico's libykcs11, loaded with
// dlopen). The private key never leaves the token: Samson hands it the
// stanza's ephemeral public key and gets back the ECDH shared secret
// (CKM_ECDH1_DERIVE). Same code drives SoftHSM2 in the sandbox tests.

#include "vault/Keys.hpp"

#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace samson::vault::pkcs11 {

// Default module search: Fedora (lib64), then Debian/Ubuntu multiarch.
std::string default_module();

struct Token {
    unsigned long slot = 0;
    std::string serial;        // libykcs11: the YubiKey serial, e.g. "10000001"
    std::string label;
    std::string model;
};

class Module : public std::enable_shared_from_this<Module> {
public:
    static std::shared_ptr<Module> load(const std::string& path);
    ~Module();
    std::vector<Token> tokens() const;               // tokens present right now
    const std::string& path() const { return m_path; }
    struct Impl;
    Impl* impl() const { return m.get(); }
private:
    Module() = default;
    std::unique_ptr<Impl> m;
    std::string m_path;
};

// P-256 public keys the token shows without logging in (public objects),
// with their CKA_ID. libykcs11 numbers PIV slots: 9a=1, 9c=2, 9d=3, 9e=4.
struct TokenKey { PublicKey key; Bytes id; };
inline constexpr std::uint8_t kPivKeyMgmtId = 0x03;   // slot 9d
std::vector<TokenKey> token_ec_keys(const std::shared_ptr<Module>& mod, const Token& t);

// A logged-in session holding the private half of `expected`. The PIN is
// used for C_Login and wiped by the caller. `before_use` runs before each
// ECDH -- the CLI prints "touch your YubiKey" from it.
class TokenIdentity final : public Identity {
public:
    static std::unique_ptr<TokenIdentity> open(const std::shared_ptr<Module>& mod, const Token& t,
                                               const PublicKey& expected, const Secret& pin);
    ~TokenIdentity() override;
    const PublicKey& public_key() const override { return m_pub; }
    Secret ecdh(const PublicKey& peer) const override;
    std::function<void()> before_use;
private:
    TokenIdentity() = default;
    std::shared_ptr<Module> m_mod;
    unsigned long m_session = 0;
    unsigned long m_key = 0;
    PublicKey m_pub;
};

}  // namespace samson::vault::pkcs11
