#pragma once
// The YubiKey's PIV applet, reached through Yubico's libykpiv (dlopen'd, like
// libykcs11 -- no build-time dependency). PKCS#11 (Pkcs11.hpp) USES a Samson
// key; this file SETS ONE UP: reads the key's state, changes its PIN / PUK /
// management key, and makes the P-256 key in slot 9d (s008, the Keys guide).
//
// Reading never spends a PIN try: YubiKey firmware 5.3+ reports whether the
// PIN, PUK and management key are still the factory ones (GET METADATA).
// Older firmware says "unknown" and the guide asks Scott instead.
//
// Secrets (PIN, PUK, management key) pass through as Secret and are never
// logged or kept (RULES: crypto rules).

#include "vault/Keys.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace samson::vault::piv {

// Library search: SAMSON_YKPIV (the tests' fake), then the usual names.
std::string default_library();

enum class Tri { Yes, No, Unknown };
const char* tri_name(Tri t);                // "yes" / "no" / "unknown"

struct Retries { int total = -1, left = -1; };   // -1: not reported

struct Status {
    std::string   reader;                   // PC/SC reader name
    std::uint32_t serial = 0;
    std::string   firmware;                 // "5.4.3"
    Tri           pin_default = Tri::Unknown;
    Tri           puk_default = Tri::Unknown;
    Tri           mgm_default = Tri::Unknown;
    Retries       pin_tries, puk_tries;
    int           mgm_algorithm = -1;       // 0x03 3DES, 0x0a AES-192, ... (-1 unknown)
    Tri           mgm_protected = Tri::Unknown;  // stored on the key behind the PIN (ykman --protect)
    Tri           slot9d_used = Tri::Unknown;
    std::optional<PublicKey> slot9d_key;    // its public key, when the firmware tells
    bool          ready() const {           // nothing left at a factory value
        return pin_default == Tri::No && puk_default == Tri::No && mgm_default == Tri::No;
    }
};

// GET METADATA's reply (a flat BER-TLV list); exposed for the selftest.
struct Metadata {
    int  algorithm = -1;
    int  pin_policy = -1, touch_policy = -1;
    int  origin = -1;                       // 1 generated on the key, 2 imported
    Tri  is_default = Tri::Unknown;
    Retries retries;
    std::vector<std::uint8_t> pubkey;       // EC: the uncompressed point's TLV value (04 || X || Y)
};
Metadata parse_metadata(const std::uint8_t* p, std::size_t n);   // throws Errc::Token if malformed

// Factory values every new YubiKey ships with (Yubico's documentation).
inline constexpr const char* kFactoryPin = "123456";
inline constexpr const char* kFactoryPuk = "12345678";

// Slots Samson writes: 9d is THE Samson key; retired slot 20 (0x95) is the
// test-mode slot -- the whole make-a-key path on a real key, 9d untouched.
inline constexpr std::uint8_t kSlotSamson = 0x9d;
inline constexpr std::uint8_t kSlotTest   = 0x95;

class Library;

// One open connection to one YubiKey, for the setup steps. Every step that
// writes needs the PIN verified first (verify_pin). Nothing here is undone
// by Samson: a changed PIN stays changed, a generated key stays generated.
class Session {
public:
    static std::unique_ptr<Session> open(const std::shared_ptr<const Library>& lib, std::uint32_t serial);
    ~Session();
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    std::uint32_t serial() const { return m_serial; }
    // Throws Errc::Pin with the tries left in the message ("2 tries left").
    void verify_pin(const Secret& pin);
    int  pin_tries_left();                       // -1 if unknown
    void change_pin(const Secret& cur, const Secret& next);   // 6-8 characters
    void change_puk(const Secret& cur, const Secret& next);   // 6-8 characters
    // Management key. Tries, in order: the copy stored behind the PIN, then
    // the factory key; `manual` (24 bytes) if Scott typed one. Says which one
    // worked, or None (a wrong management key locks nothing).
    enum class Mgm { None, Protected, Factory, Manual };
    Mgm authenticate(const Secret* manual = nullptr);
    // A fresh random management key, stored on the key behind the PIN (what
    // `ykman piv access change-management-key --generate --protect` does).
    // Needs verify_pin + authenticate.
    void protect_new_management_key();
    // P-256 key generated ON the key (PIN once per session, touch cached
    // 15 s) + a self-signed certificate signed by it (so PKCS#11 lists it).
    // Refuses if `slot` is 9d and already holds a key: overwriting it is the
    // one irreversible step. Needs verify_pin + authenticate. `before_touch`
    // runs before the signature that may need a touch.
    PublicKey generate(std::uint8_t slot, const std::string& cert_subject,
                       const std::function<void()>& before_touch = {});
    // ECDH with the key in `slot` (PIN verified): proves the private half.
    Secret ecdh(std::uint8_t slot, const PublicKey& peer, const std::function<void()>& before_touch = {});
private:
    Session() = default;
    std::shared_ptr<const Library> m_lib;
    void* m_st = nullptr;          // ykpiv_state*
    std::uint32_t m_serial = 0;
    bool m_pin_ok = false, m_auth_ok = false;
};

// The DER certificate generate() writes, built and checked without a key
// (selftest): subject, P-256 public key, ECDSA-SHA256 signature made by
// `sign` over the to-be-signed bytes' SHA-256. Throws if the result does not
// verify against `pub`.
Bytes self_signed_cert(const PublicKey& pub, const std::string& subject,
                       const std::function<Bytes(const Bytes& digest)>& sign);

class Library : public std::enable_shared_from_this<Library> {
public:
    static std::shared_ptr<Library> load(const std::string& path = default_library());
    ~Library();
    // Every YubiKey plugged in right now. Throws Errc::Token if PC/SC is down.
    std::vector<Status> scan() const;
    std::optional<Status> find(std::uint32_t serial) const;
    const std::string& path() const { return m_path; }
    struct Impl;
    Impl* impl() const { return m.get(); }
private:
    friend class Session;
    Library() = default;
    std::unique_ptr<Impl> m;
    std::string m_path;
};

}  // namespace samson::vault::piv
