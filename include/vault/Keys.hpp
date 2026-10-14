#pragma once
// Keys. A RECIPIENT is a public key you seal to; an IDENTITY is something that
// can do ECDH with a private key to open. In M1 the only identity is a
// software P-256 key; M2 adds a PIV (YubiKey) identity behind the same
// interface, so the format code never learns where the private key lives.

#include "vault/Bytes.hpp"

#include <memory>
#include <string>

namespace samson::vault {

// Stanza types (FORMAT.md). Same math; the label says where the private half
// lives, and the seal policy counts them.
// Catalog (s012, M8): the catalog key -- a software key whose private half
// is itself sealed to the YubiKeys + paper and leased into GNOME Keyring. It
// reads catalog entries only; the seal policy never counts it.
enum class KeyKind { Piv, Recovery, Catalog };
const char* stanza_type(KeyKind k);          // "piv-p256" / "recovery-p256" / "catalog-p256"

// A P-256 public key, held as its 33-byte SEC1 compressed encoding.
class PublicKey {
public:
    static PublicKey from_sec1(const Bytes& sec1);   // compressed or uncompressed; validated
    const Bytes& sec1() const { return m_sec1; }     // always compressed, 33 bytes
    Bytes        uncompressed() const;               // 65 bytes, 0x04 || X || Y (PKCS#11 wants this)
    Bytes        fingerprint() const;                // first 8 bytes of SHA-256(sec1)
    std::string  fingerprint_hex() const { return hex_encode(fingerprint()); }
    bool operator==(const PublicKey& o) const { return m_sec1 == o.m_sec1; }
private:
    Bytes m_sec1;
};

struct Recipient {
    KeyKind   kind;
    PublicKey key;
    std::string label;   // human name, e.g. "5C NFC 10000001" -- never in the file
};

class Identity {
public:
    virtual ~Identity() = default;
    virtual const PublicKey& public_key() const = 0;
    // ECDH(this.private, peer) -> 32-byte shared x-coordinate.
    virtual Secret ecdh(const PublicKey& peer) const = 0;
};

// A P-256 key pair in process memory. M1's identity, the ephemeral key of
// every stanza, and (M2) how the paper recovery key is held while opening.
class SoftwareKey final : public Identity {
public:
    static std::unique_ptr<SoftwareKey> generate();
    static std::unique_ptr<SoftwareKey> from_pem(const std::string& pkcs8_pem);
    // The bare 32-byte private scalar -- the paper recovery key (Recovery.hpp).
    static std::unique_ptr<SoftwareKey> from_scalar(const Secret& d);
    Secret to_scalar() const;
    ~SoftwareKey() override;
    std::string to_pem() const;                       // unencrypted PKCS#8 -- test keys only
    const PublicKey& public_key() const override { return m_pub; }
    Secret ecdh(const PublicKey& peer) const override;
private:
    SoftwareKey() = default;
    struct Impl;
    std::unique_ptr<Impl> m;
    PublicKey m_pub;
};

}  // namespace samson::vault
