#pragma once
// KeyPin (s018, keyring integrity -- the landing plan's step 2). A public
// key swapped in keyring.json would quietly send every future seal to
// someone else. Three layers (Scott, s017 21:28, gtg):
//
//  1. THE PIN. The keyring's fingerprints, written down twice when Samson
//     itself saves the keyring: in GNOME Keyring (under the login) and in
//     `keyring.pin` beside keyring.json. Every seal checks its recipients
//     against them (vault's policy guard): a key that is not pinned -> no
//     seal. Not pinned anywhere yet (first run of s018): "not pinned" --
//     seals refused until Trust, once (review: a first pin taken from the
//     file would let a deleted pin re-bless a swapped keyring).
//  2. THE DEVICE. A plugged-in YubiKey shows its public keys without
//     a PIN (PKCS#11 public object). The keyring's key for that serial must
//     BE that key. Checked on every Keys page look and by `keys check`.
//  3. STRANGERS (catalog::health::quick): a sealed file naming a key that
//     is not in the keyring is flagged.
//
// What it catches: keyring.json replaced or edited behind Samson's back (a
// restored backup, a sync tool, a hand edit, something malicious that only
// touched that file). What it cannot: something running as Scott that
// rewrites the file, the pin file AND GNOME Keyring -- the device check and
// the stranger check are the answer there.
//
// The pin is fingerprints only -- public, nothing secret (RULES: logs never
// hold secrets; a fingerprint may be logged).

#include "vault/Keyring.hpp"
#include "vault/Pkcs11.hpp"

#include <filesystem>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace samson::keypin {

namespace fs = std::filesystem;

// Where the file copy lives: keyring.json -> keyring.pin (same folder).
fs::path pin_file(const fs::path& keyring);

struct Pin {
    std::set<std::string> fps;      // fingerprint hex
    std::string           at;       // YYYY-MM-DD it was written
    std::string           from;     // "file" / "gnome-keyring"
};
// Every pin found for this keyring (0, 1 or 2). A malformed pin counts as
// a pin of NO keys (fails closed: nothing passes it).
std::vector<Pin> load(const fs::path& keyring);

enum class State {
    Empty,      // no keys in the keyring
    Pinned,     // every pin found holds exactly the keyring's keys
    Changed,    // the keyring and a pin differ: seals refused until Trust
    NoPin,      // keys, but no pin anywhere (first run of s018): seals refused until Trust
};
struct Status {
    State                    state = State::Empty;
    std::vector<std::string> added;     // in keyring.json, not pinned (THE danger)
    std::vector<std::string> gone;      // pinned, not in keyring.json any more
    std::vector<std::string> stores;    // where pins were found ("file", "gnome-keyring")
    std::string              at;        // the oldest pin's date
    std::string              problem;   // GNOME Keyring did not answer, a write failed...
};
const char* state_name(State s);   // "empty" / "pinned" / "changed" / "not pinned" (logs)
// Compare, writing nothing.
Status status(const vault::Keyring& ring, const fs::path& keyring);
// Compare, noting for this process whether the keyring was read clean
// (Samson's own saves re-pin only then). Writes the file copy again from
// GNOME Keyring's when only the file is missing.
Status on_load(const vault::Keyring& ring, const fs::path& keyring);
// Write both copies: the keyring as it is now is Scott's. Throws if both
// writes fail, or if the keyring holds more than one paper key.
void trust(const vault::Keyring& ring, const fs::path& keyring);

// Install vault's keyring hooks for this process: every Keyring::load runs
// on_load, every Keyring::save re-pins (Samson's own changes), and every
// seal's recipients must be pinned for a keyring this process loaded.
// Called once by samson, samson-cli and samsond; selftests never call it.
void install();
// For the selftest: the guard itself (throws vault::Error Policy).
void guard(const std::vector<vault::Recipient>& rs);

// ── layer 2: the YubiKeys themselves ────────────────────────────────────────
struct Device {
    std::string label, serial;
    std::string fp;                 // the keyring's fingerprint for it
    enum class Result { Matches, Differs, NotPlugged, NoKey, Unreadable } result = Result::NotPlugged;
    std::string device_fp;          // what it holds instead (slot 9d, else the first) (Differs)
    std::string why;                // Unreadable
};
// Each YubiKey entry against the token with its serial, if plugged in. No PIN.
// A key a YubiKey says is not its own is refused by the guard from then on
// in this process (until a later check finds it matching).
std::vector<Device> check_devices(const std::shared_ptr<vault::pkcs11::Module>& mod, const vault::Keyring& ring);
const char* words(Device::Result r);

}  // namespace samson::keypin
