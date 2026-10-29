#pragma once
// FIDO2 on the YubiKeys (M15 CP4, s020) -- what the Keys page shows about
// the YubiKeys as SECURITY KEYS on websites, apart from their PIV side.
// libfido2 is loaded at run time (dlopen, like libykpiv): Fedora has it
// already (systemd and ssh use it); no -devel package to build Samson.
//
//   no PIN:   each plugged-in key -- firmware, is a FIDO2 PIN set, PIN tries
//             left, passkey places free (when the firmware says: 5.7+)
//   FIDO2 PIN: the passkeys on it -- how many, room left, which websites
//   set_pin:  a FIRST FIDO2 PIN only (changing one is a later step)
//
// The FIDO2 PIN is not the PIV PIN Samson uses for sealing: a different PIN
// on a different part of the YubiKey, with its own 8 tries. Nothing here is
// ever written to a log or a file.
#include "vault/Bytes.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace samson::vault::fido {

std::string default_library();      // SAMSON_FIDO2 (tests: the fake), else libfido2.so.1

struct Device {
    std::string path;               // "/dev/hidraw3" -- how to reach it again this run
    std::string product;            // "YubiKey OTP+FIDO+CCID"
    std::string firmware;           // "5.4.3"
    bool fido2 = false;             // a FIDO2 (CTAP2) key -- a U2F-only key cannot hold passkeys
    bool pin_set = false;
    int retries = -1;               // FIDO2 PIN tries left; -1 not known
    long long passkeys_free = -1;   // places left for passkeys; -1 the firmware does not say without the PIN
};

struct Site { std::string id, name; };   // "github.com", "GitHub"
struct Passkeys {
    std::uint64_t used = 0, free = 0;
    std::vector<Site> sites;        // one per website (a site may hold several passkeys)
};

class Library {
public:
    // Throws Errc::Token, in plain words, when libfido2 cannot be loaded.
    static std::shared_ptr<Library> load(const std::string& path = default_library());
    ~Library();

    std::vector<Device> devices();                               // plugged in now; asks nothing
    // Throws Errc::Pin ("wrong FIDO2 PIN -- N tries left" / "blocked") or Errc::Token.
    Passkeys passkeys(const std::string& path, const Secret& pin);
    // A first PIN (4-63 characters). Throws if one is set already, or on refusal.
    void set_pin(const std::string& path, const Secret& pin);

    struct Impl;
private:
    Library() = default;
    std::unique_ptr<Impl> m;
};

std::string words(int fido_err);    // libfido2's error, in Samson's words

}  // namespace samson::vault::fido
