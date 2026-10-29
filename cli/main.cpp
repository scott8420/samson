// samson-cli -- Samson from a terminal. Thin over samson_vault: every
// feature works without the GUI, and this is the recovery path of last
// resort. M2 scope: keys, seal, open, inspect. (M3 adds archive.)
//
//   samson-cli keys list
//   samson-cli keys add-recovery [--label Paper]
//   samson-cli keys add-yubikey --serial N [--label NAME]
//   samson-cli keys remove FINGERPRINT
//   samson-cli keys test [--recovery]
//   samson-cli keys setup --serial N --label NAME [--test-slot]   (s008: the guided setup, in a terminal)
//   samson-cli keys yubikeys          (s008: each plugged-in key's PIV state; asks nothing, changes nothing)
//   samson-cli keys check             (s018: keyring.json against its pin, each plugged YubiKey against itself)
//   samson-cli keys trust             (s018: after a change outside Samson -- every YubiKey plugged in, the paper code)
//   samson-cli seal FILE...             (s009: each seal is re-read and checked before "sealed")
//   samson-cli open FILE.smsn... [--recovery] [-o DIR]
//   samson-cli inspect FILE.smsn...
//   samson-cli archive init NAME --outbox DIR [--part-size 2G] SOURCE...
//   samson-cli archive show NAME
//   samson-cli archive create NAME
//   samson-cli archive verify DIR [--deep] [--recovery]
//   samson-cli archive list DIR [GLOB...] [--recovery]
//   samson-cli archive restore DIR -o OUT [GLOB...] [--recovery]
//   samson-cli container create FILE --size 10G [--keep]   (M5: a LUKS2 container; --keep: leave a failed one)
//   samson-cli container open FILE [--recovery]     (mounts at /run/media/USER/NAME)
//   samson-cli container close FILE | --all
//   samson-cli container list | info FILE | add FILE | remove FILE
//   samson-cli container grow FILE --size 20G       (locked; the filesystem grows at the next open)
//   samson-cli catalog status            (s012, M8: the catalog -- lease, entries waiting; asks nothing)
//   samson-cli catalog unlock [--for day|week|month] [--recovery]   (PIN + touch once -> the lease)
//   samson-cli catalog lock              (ends the lease)
//   samson-cli catalog search WORD... | list | peek ID|NAME   (under the lease; --yubikey / --recovery
//                                         reads once without leasing)
//   samson-cli originals [review] | home [DIR|--clear] | mirror [--verify] | clean [--yes] | revised | file
//                                        (s014, M10: removing originals; the second home)
//   samson-cli catalog scan DIR...       (older sealed files: name, size, date, where -- no key)
//   samson-cli pw status | unlock | lock | list | search | show | add | edit | rm | restore | purge |
//                 history | gen | import FILE.csv   (s020, M15: passwords; the lease is 24 h or logout)
//   samson-cli fido list | passkeys | set-pin [--device N]   (s020, M15 CP4: FIDO2 -- PIN, passkeys)
//   samson-cli hot status                (M6: the hot folder -- folders, files waiting, samsond running?)
//   samson-cli hot seal PATH...          (M6: right-click Seal -- like the hot folder: the seal into
//                                         ~/Samson/sealed, the original into ~/Samson/seal-done; a folder
//                                         becomes one FOLDER.tar.zst.smsn)
//
// Global: --keyring PATH, --module PATH (PKCS#11 module, default libykcs11).

#include "catalog/KeyPin.hpp"
#include "passwords/Passwords.hpp"
#include "passwords/Directory.hpp"
#include "originals/Reset.hpp"
#include "archive/Archive.hpp"
#include "catalog/Catalog.hpp"
#include "catalog/Health.hpp"
#include "catalog/Record.hpp"
#include "originals/Originals.hpp"
#include "prefs/Settings.hpp"
#include "container/Container.hpp"
#include "hot/Hot.hpp"
#include "vault/Crypto.hpp"
#include "vault/Error.hpp"
#include "vault/Keyring.hpp"
#include "vault/Pkcs11.hpp"
#include "vault/Piv.hpp"
#include "vault/Fido.hpp"
#include "vault/Recovery.hpp"
#include "vault/Seal.hpp"

#include <fnmatch.h>
#include <openssl/crypto.h>
#include <sys/vfs.h>
#include <termios.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iostream>
#include <map>
#include <set>
#include <sstream>

namespace keypin = samson::keypin;
namespace v = samson::vault;
namespace p11 = samson::vault::pkcs11;
namespace fs = std::filesystem;
namespace cat = samson::catalog;

namespace {

struct Args {
    std::vector<std::string> pos;
    std::map<std::string, std::string> opt;
    bool flag(const std::string& k) const { return opt.count(k) != 0; }
    std::string get(const std::string& k, const std::string& d = "") const {
        auto it = opt.find(k);
        return it == opt.end() ? d : it->second;
    }
};

Args parse(int argc, char** argv) {
    static const std::set<std::string> with_value = {"--keyring", "--module", "--serial", "--label", "-o",
                                                     "--outbox", "--part-size", "--size", "--for", "--older", "--count",
                                                     "--title", "--user", "--url", "--group", "--notes", "--protection",
                                                     "--keys", "--length", "--device"};
    Args a;
    for (int i = 1; i < argc; ++i) {
        std::string s = argv[i];
        if (with_value.count(s)) {
            if (i + 1 >= argc) throw std::runtime_error(s + " needs a value");
            a.opt[s] = argv[++i];
        } else if (s.rfind("--", 0) == 0) {
            a.opt[s] = "";
        } else {
            a.pos.push_back(s);
        }
    }
    return a;
}

// ── terminal input ──────────────────────────────────────────────────────────
// Secrets come from the terminal with echo off. With no terminal (tests,
// pipes) they are read from stdin, one line each.
std::string read_line(const std::string& prompt, bool secret) {
    FILE* tty = std::fopen("/dev/tty", "r+");
    std::string line;
    if (tty) {
        std::fprintf(tty, "%s", prompt.c_str());
        std::fflush(tty);
        termios old{}, quiet{};
        const bool hide = secret && tcgetattr(fileno(tty), &old) == 0;
        if (hide) { quiet = old; quiet.c_lflag &= ~static_cast<tcflag_t>(ECHO); tcsetattr(fileno(tty), TCSAFLUSH, &quiet); }
        int c;
        while ((c = std::fgetc(tty)) != EOF && c != '\n') line += static_cast<char>(c);
        if (hide) { tcsetattr(fileno(tty), TCSAFLUSH, &old); std::fprintf(tty, "\n"); }
        std::fclose(tty);
    } else {
        std::cerr << prompt;
        std::getline(std::cin, line);
        if (secret) std::cerr << "\n";
    }
    return line;
}

v::Secret read_secret(const std::string& prompt) {
    std::string s = read_line(prompt, true);
    v::Secret out(reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
    std::fill(s.begin(), s.end(), '\0');
    return out;
}

std::string today() {
    std::time_t t = std::time(nullptr);
    char b[16];
    std::strftime(b, sizeof b, "%Y-%m-%d", std::localtime(&t));
    return b;
}

// ── context ─────────────────────────────────────────────────────────────────
struct Ctx {
    fs::path keyring_path;
    std::string module_path;
    v::Keyring ring;
    std::shared_ptr<p11::Module> mod;
    std::vector<std::unique_ptr<v::Identity>> held;   // identities opened this run

    p11::Module& module() {
        if (!mod) mod = p11::Module::load(module_path);
        return *mod;
    }
};

// When a serial does not match, say what IS there -- libykcs11 may format
// the serial differently than ykman prints it.
std::string seen(const std::vector<p11::Token>& toks) {
    std::string s;
    for (const auto& t : toks)
        if (!t.serial.empty() || !t.label.empty())
            s += " serial \"" + t.serial + "\" label \"" + t.label + "\";";
    return s.empty() ? " (the PKCS#11 module sees no tokens)" : " (visible:" + s + ")";
}

std::string kind_name(v::KeyKind k) { return k == v::KeyKind::Piv ? "YubiKey " : "recovery"; }

void print_status(const v::Keyring& r) {
    int piv = 0, rec = 0;
    for (const auto& e : r.entries()) (e.kind == v::KeyKind::Piv ? piv : rec)++;
    if (piv >= 2 && rec >= 1) std::cout << "ready to seal: " << piv << " YubiKeys + " << rec << " recovery\n";
    else std::cout << "NOT ready to seal: need 2 YubiKeys + 1 recovery, have " << piv << " + " << rec << "\n";
}

// Log in to a plugged-in YubiKey from the keyring (one PIN prompt).
v::Identity* yubikey_identity(Ctx& c, const v::KeyEntry& e, const p11::Token& t) {
    v::Secret pin = read_secret("PIN for YubiKey " + e.label + " (" + e.serial + "): ");
    auto id = p11::TokenIdentity::open(c.mod, t, e.key, pin);
    pin.wipe();
    auto* raw = id.get();
    raw->before_use = [shown = false, label = e.label]() mutable {
        if (!shown) { std::cerr << "touch the YubiKey " << label << " if it blinks...\n"; shown = true; }
    };
    c.held.push_back(std::move(id));
    return raw;
}

v::Identity* recovery_identity(Ctx& c) {
    std::string code = read_line("Recovery code (from the paper): ", true);
    auto k = v::recovery::decode(code);
    std::fill(code.begin(), code.end(), '\0');
    const v::KeyEntry* e = c.ring.find(k->public_key());
    std::cerr << (e ? "recovery code matches keyring entry \"" + e->label + "\"\n"
                    : "recovery code is valid but not in this keyring (fingerprint " +
                          k->public_key().fingerprint_hex() + ")\n");
    auto* raw = k.get();
    c.held.push_back(std::move(k));
    return raw;
}

// Identities for opening: the first plugged-in YubiKey, or the paper.
std::vector<const v::Identity*> opening_identities(Ctx& c, bool use_recovery) {
    if (use_recovery) return {recovery_identity(c)};
    std::vector<p11::Token> toks;
    try { toks = c.module().tokens(); }
    catch (const v::Error& e) { std::cerr << e.what() << "\n"; }
    for (const auto& e : c.ring.entries()) {
        if (e.kind != v::KeyKind::Piv) continue;
        for (const auto& t : toks)
            if (t.serial == e.serial) return {yubikey_identity(c, e, t)};
    }
    throw v::Error(v::Errc::Token, "no keyring YubiKey is plugged in (or use --recovery)" + seen(toks));
}

// s018 (keyring integrity).
const char* pin_words(keypin::State s) {
    switch (s) {
        case keypin::State::Empty:    return "empty keyring";
        case keypin::State::Pinned:   return "pinned -- keyring.json is what Samson last saved";
        case keypin::State::Changed:  return "CHANGED OUTSIDE SAMSON -- seals refused";
        case keypin::State::NoPin:    return "NOT PINNED YET -- seals refused until: samson-cli keys trust (once)";
    }
    return "?";
}

std::shared_ptr<p11::Module> try_module(Ctx& c) {
    try { c.module(); } catch (const std::exception& e) { std::cerr << "note    YubiKeys not checked: " << e.what() << "\n"; }
    return c.mod;
}

int keys_check(Ctx& c) {
    const auto st = keypin::status(c.ring, c.keyring_path);
    std::cout << "pin     " << pin_words(st.state);
    if (!st.at.empty()) std::cout << " (since " << st.at << ")";
    std::cout << "\n";
    for (const auto& s : st.stores) std::cout << "        kept in: " << (s == "file" ? keypin::pin_file(c.keyring_path).string() : "GNOME Keyring") << "\n";
    for (const auto& f : st.added) std::cout << "        NOT PINNED  " << f << "\n";
    for (const auto& f : st.gone) std::cout << "        pinned, gone  " << f << "\n";
    if (!st.problem.empty()) std::cout << "        " << st.problem << "\n";
    bool bad = st.state == keypin::State::Changed || st.state == keypin::State::NoPin;
    for (const auto& d : keypin::check_devices(try_module(c), c.ring)) {
        std::cout << "yubikey " << d.label << " (" << d.serial << "): " << keypin::words(d.result);
        if (d.result == keypin::Device::Result::Differs) { std::cout << " -- the YubiKey holds " << d.device_fp; bad = true; }
        if (!d.why.empty()) std::cout << " -- " << d.why;
        std::cout << "\n";
    }
    return bad ? 1 : 0;
}

int keys_trust(Ctx& c) {
    const auto st = keypin::status(c.ring, c.keyring_path);
    if (st.state != keypin::State::Changed && st.state != keypin::State::NoPin) {
        std::cout << "pin     " << pin_words(st.state) << " -- nothing to trust\n";
        return 0;
    }
    for (const auto& d : keypin::check_devices(try_module(c), c.ring))
        if (d.result != keypin::Device::Result::Matches)
            throw v::Error(v::Errc::Keyring, "YubiKey " + d.label + " (" + d.serial + ") " + keypin::words(d.result) +
                                                 " -- every YubiKey in the keyring must be plugged in and match");
    for (const auto& e : c.ring.entries()) {
        if (e.kind != v::KeyKind::Recovery) continue;
        std::string code = read_line("Paper code (56 characters): ", true);
        auto k = v::recovery::decode(code);
        std::fill(code.begin(), code.end(), '\0');
        if (!(k->public_key() == e.key))
            throw v::Error(v::Errc::Keyring, "that paper key is not the keyring's paper key -- the keyring's paper key was changed");
    }
    keypin::trust(c.ring, c.keyring_path);
    std::cout << "trusted: every YubiKey matched itself, the paper code matched -- keyring.json pinned as it is\n";
    return 0;
}

// ── keys ────────────────────────────────────────────────────────────────────
int keys_list(Ctx& c) {
    if (c.ring.entries().empty()) std::cout << "keyring is empty: " << c.keyring_path << "\n";
    for (const auto& e : c.ring.entries())
        std::cout << kind_name(e.kind) << "  " << e.key.fingerprint_hex() << "  " << e.label
                  << (e.serial.empty() ? "" : "  serial " + e.serial) << "  added " << e.added << "\n";
    print_status(c.ring);
    const auto st = keypin::status(c.ring, c.keyring_path);
    if (st.state == keypin::State::Changed || st.state == keypin::State::NoPin)
        std::cout << "pin     " << pin_words(st.state) << " -- samson-cli keys check\n";
    return 0;
}

int keys_add_recovery(Ctx& c, const Args& a) {
    for (const auto& e : c.ring.entries())
        if (e.kind == v::KeyKind::Recovery)
            throw v::Error(v::Errc::Keyring, "the keyring already has a recovery key (" + e.label +
                                                 "); remove it first if you mean to replace it");
    auto k = v::SoftwareKey::generate();
    std::string code = v::recovery::encode(*k);
    std::cout << "\n"
                 "  SAMSON RECOVERY KEY  --  write this on paper, keep it in the safe.\n"
                 "  Anyone with it can open every Samson file. It is shown once.\n\n"
                 "    " << code.substr(0, 34) << "\n"
                 "    " << code.substr(35) << "\n\n"
                 "  Fingerprint " << k->public_key().fingerprint_hex() << "   Created " << today() << "\n\n";
    std::fill(code.begin(), code.end(), '\0');
    // Prove the paper copy, not the screen: type it back from what you wrote.
    std::string back = read_line("Type the code back from your paper copy: ", true);
    std::unique_ptr<v::SoftwareKey> k2;
    try { k2 = v::recovery::decode(back); }
    catch (const v::Error& e) {
        std::fill(back.begin(), back.end(), '\0');
        std::cerr << e.what() << "\nNothing saved -- run add-recovery again for a fresh code.\n";
        return 1;
    }
    std::fill(back.begin(), back.end(), '\0');
    if (!(k2->public_key() == k->public_key())) {
        std::cerr << "That is a valid code, but not this one. Nothing saved.\n";
        return 1;
    }
    c.ring.add({v::KeyKind::Recovery, a.get("--label", "Paper"), "", k->public_key(), today()});
    c.ring.save(c.keyring_path);
    std::cout << "recovery key added: " << k->public_key().fingerprint_hex() << "\n";
    print_status(c.ring);
    return 0;
}

int keys_add_yubikey(Ctx& c, const Args& a) {
    const std::string serial = a.get("--serial");
    if (serial.empty()) throw std::runtime_error("--serial is required (ykman list --serials)");
    auto toks = c.module().tokens();
    const p11::Token* tok = nullptr;
    for (const auto& t : toks) if (t.serial == serial) tok = &t;
    if (!tok) throw v::Error(v::Errc::Token, "YubiKey " + serial + " is not plugged in" + seen(toks));
    auto keys = p11::token_ec_keys(c.mod, *tok);
    const p11::TokenKey* pick = nullptr;
    for (const auto& k : keys)
        if (k.id.size() == 1 && k.id[0] == p11::kPivKeyMgmtId) pick = &k;
    if (!pick && keys.size() == 1) pick = &keys[0];
    if (!pick)
        throw v::Error(v::Errc::Token, keys.empty()
            ? "no P-256 key on YubiKey " + serial + " -- run tools/yubikey-setup.sh " + serial + " first"
            : "several keys on YubiKey " + serial + " and none in slot 9d");
    v::KeyEntry e{v::KeyKind::Piv, a.get("--label", "YubiKey " + serial), serial, pick->key, today()};

    // Prove the private half is there and the PIN works before trusting it.
    v::Identity* id = yubikey_identity(c, e, *tok);
    auto eph = v::SoftwareKey::generate();
    if (v::hex_encode(id->ecdh(eph->public_key()).data(), 32) !=
        v::hex_encode(eph->ecdh(e.key).data(), 32))
        throw v::Error(v::Errc::Token, "ECDH check failed on YubiKey " + serial);
    c.ring.add(std::move(e));
    c.ring.save(c.keyring_path);
    std::cout << "YubiKey " << serial << " added: " << pick->key.fingerprint_hex() << " (ECDH verified)\n";
    print_status(c.ring);
    return 0;
}

int keys_remove(Ctx& c, const Args& a) {
    if (a.pos.size() < 3) throw std::runtime_error("keys remove FINGERPRINT");
    if (!c.ring.remove(a.pos[2])) throw v::Error(v::Errc::Keyring, "no key with fingerprint " + a.pos[2]);
    c.ring.save(c.keyring_path);
    std::cout << "removed " << a.pos[2] << "\n";
    print_status(c.ring);
    return 0;
}

// The guided setup in a terminal (s008) -- the same steps the Keys guide
// takes in the window. --test-slot runs the make-a-key path in retired slot
// 20 instead of 9d and leaves the keyring alone: a real-key test that cannot
// hurt the Samson key.
int keys_setup(Ctx& c, const Args& a) {
    namespace piv = v::piv;
    const std::string serial_s = a.get("--serial");
    if (serial_s.empty()) throw std::runtime_error("--serial is required (samson-cli keys yubikeys lists them)");
    const std::uint32_t serial = static_cast<std::uint32_t>(std::stoul(serial_s));
    const bool test = a.flag("--test-slot");
    const std::string label = a.get("--label", "YubiKey " + serial_s);
    const std::uint8_t slot = test ? piv::kSlotTest : piv::kSlotSamson;
    auto lib = piv::Library::load();
    auto st = lib->find(serial);
    if (!st) throw v::Error(v::Errc::Token, "YubiKey " + serial_s + " is not plugged in");
    const bool ring_has = st->slot9d_key && c.ring.find(*st->slot9d_key);
    if (!test && st->slot9d_used == piv::Tri::Yes) {
        if (ring_has) { std::cout << "YubiKey " << serial_s << " is already set up for Samson.\n"; return 0; }
        std::cerr << "Slot 9d on YubiKey " << serial_s << " already holds a key, and Samson never overwrites it.\n"
                  << (st->slot9d_key ? "If it is a Samson key, add it:  samson-cli keys add-yubikey --serial " + serial_s + "\n"
                                     : "");
        return 1;
    }
    auto ask_new = [&](const std::string& what) {
        for (;;) {
            v::Secret a1 = read_secret("New " + what + " (6 to 8 characters): ");
            v::Secret a2 = read_secret("The new " + what + " again: ");
            const bool same = a1.size() == a2.size() && std::equal(a1.data(), a1.data() + a1.size(), a2.data());
            if (!same) { std::cerr << "They differ -- again.\n"; continue; }
            if (a1.size() < 6 || a1.size() > 8) { std::cerr << "6 to 8 characters -- again.\n"; continue; }
            return a1;
        }
    };
    auto lit = [](const char* s) { return v::Secret(reinterpret_cast<const std::uint8_t*>(s), std::strlen(s)); };

    auto ses = piv::Session::open(lib, serial);
    std::cout << "YubiKey " << serial_s << (test ? "  -- TEST MODE: retired slot 20, slot 9d and the keyring untouched" : "")
              << "\n";
    // 1. PIN
    v::Secret pin;
    if (st->pin_default == piv::Tri::Yes) {
        std::cout << "1. The PIN is still the factory one. Choose your own -- you type it every time you open.\n";
        pin = ask_new("PIN");
        ses->change_pin(lit(piv::kFactoryPin), pin);
        std::cout << "   PIN changed.\n";
    } else {
        std::cout << "1. PIN: already yours.\n";
        pin = read_secret("   PIN for YubiKey " + serial_s + ": ");
    }
    ses->verify_pin(pin);
    // 2. PUK
    if (st->puk_default == piv::Tri::Yes) {
        std::cout << "2. The PUK (unlocks a PIN typed wrong 3 times) is still the factory one. Choose your own\n"
                     "   and keep it with the paper key.\n";
        v::Secret puk = ask_new("PUK");
        ses->change_puk(lit(piv::kFactoryPuk), puk);
        std::cout << "   PUK changed.\n";
    } else {
        std::cout << "2. PUK: " << (st->puk_default == piv::Tri::No ? "already yours.\n" : "not reported by this key; left as it is.\n");
    }
    // 3. Management key
    auto how = ses->authenticate();
    if (how == piv::Session::Mgm::None) {
        std::string hex = read_line("3. Management key (48 hex digits -- the one you set with ykman): ", true);
        v::Bytes b;
        {
            std::string h;
            for (char ch : hex) if (std::isxdigit(static_cast<unsigned char>(ch))) h += ch;
            for (std::size_t i = 0; i + 1 < h.size(); i += 2) b.push_back(static_cast<std::uint8_t>(std::stoi(h.substr(i, 2), nullptr, 16)));
            std::fill(h.begin(), h.end(), '\0');
        }
        std::fill(hex.begin(), hex.end(), '\0');
        v::Secret m(b.data(), b.size());
        std::fill(b.begin(), b.end(), 0);
        how = ses->authenticate(&m);
        if (how == piv::Session::Mgm::None) throw v::Error(v::Errc::Token, "that management key is not this YubiKey's");
    }
    if (how == piv::Session::Mgm::Protected) {
        std::cout << "3. Management key: already random and kept on the key behind your PIN.\n";
    } else {
        std::cout << "3. Management key: " << (how == piv::Session::Mgm::Factory ? "still the factory one" : "typed by hand")
                  << " -- replacing it with a random one, kept on the key behind your PIN...\n";
        ses->protect_new_management_key();
        std::cout << "   done.\n";
    }
    // 4. The key
    std::cout << "4. Making the Samson key ON the YubiKey (P-256, PIN once, touch cached)...\n";
    const v::PublicKey pub = ses->generate(slot, "Samson " + label + " " + serial_s,
                                           [] { std::cerr << "   touch the YubiKey when it blinks...\n"; });
    std::cout << "   key " << pub.fingerprint_hex() << ", certificate stored.\n";
    // 5. Prove it: ECDH on the key against a fresh software key.
    auto eph = v::SoftwareKey::generate();
    const bool ok = v::hex_encode(ses->ecdh(slot, eph->public_key()).data(), 32) ==
                    v::hex_encode(eph->ecdh(pub).data(), 32);
    if (!ok) throw v::Error(v::Errc::Token, "ECDH check failed on YubiKey " + serial_s);
    std::cout << "5. Checked: the YubiKey opens what is sealed to it (ECDH verified).\n";
    ses.reset();
    if (test) {
        std::cout << "Test passed. Slot 9d and the keyring were not touched.\n";
        return 0;
    }
    // 6. Through PKCS#11 too (what Seal / Open use), then the keyring.
    auto toks = c.module().tokens();
    const p11::Token* tok = nullptr;
    for (const auto& t : toks) if (t.serial == serial_s) tok = &t;
    if (!tok) throw v::Error(v::Errc::Token, "the key was made, but PKCS#11 does not see YubiKey " + serial_s + seen(toks));
    auto id = p11::TokenIdentity::open(c.mod, *tok, pub, pin);
    pin.wipe();
    id->before_use = [] { std::cerr << "   touch the YubiKey if it blinks...\n"; };
    auto eph2 = v::SoftwareKey::generate();
    if (v::hex_encode(id->ecdh(eph2->public_key()).data(), 32) != v::hex_encode(eph2->ecdh(pub).data(), 32))
        throw v::Error(v::Errc::Token, "ECDH check through PKCS#11 failed on YubiKey " + serial_s);
    c.ring.add({v::KeyKind::Piv, label, serial_s, pub, today()});
    c.ring.save(c.keyring_path);
    std::cout << "6. Added to the keyring as \"" << label << "\".\n";
    print_status(c.ring);
    return 0;
}

// Read-only: what each plugged-in YubiKey's PIV applet says about itself.
// No PIN is asked and no try is spent (GET METADATA, firmware 5.3+).
int keys_yubikeys(Ctx& c) {
    namespace piv = v::piv;
    auto lib = piv::Library::load();
    auto keys = lib->scan();
    if (keys.empty()) { std::cout << "no YubiKey plugged in\n"; return 1; }
    auto changed = [](piv::Tri t) {
        return t == piv::Tri::No ? "changed" : t == piv::Tri::Yes ? "FACTORY DEFAULT" : "unknown (firmware before 5.3)";
    };
    auto tries = [](const piv::Retries& r) {
        return r.left < 0 ? std::string() : "  (" + std::to_string(r.left) + " of " + std::to_string(r.total) + " tries left)";
    };
    for (const auto& k : keys) {
        std::cout << "YubiKey " << k.serial << "  firmware " << (k.firmware.empty() ? "?" : k.firmware) << "\n"
                  << "  reader          " << k.reader << "\n"
                  << "  PIN             " << changed(k.pin_default) << tries(k.pin_tries) << "\n"
                  << "  PUK             " << changed(k.puk_default) << tries(k.puk_tries) << "\n"
                  << "  management key  " << changed(k.mgm_default);
        if (k.mgm_algorithm >= 0) {
            const char* alg = k.mgm_algorithm == 0x03 ? "3DES" : k.mgm_algorithm == 0x08 ? "AES-128"
                            : k.mgm_algorithm == 0x0a ? "AES-192" : k.mgm_algorithm == 0x0c ? "AES-256" : "?";
            std::cout << ", " << alg;
        }
        std::cout << (k.mgm_protected == piv::Tri::Yes  ? ", stored on the key behind the PIN"
                    : "") << "\n"
                  << "  slot 9d         ";
        if (k.slot9d_used == piv::Tri::No) std::cout << "empty\n";
        else if (k.slot9d_used == piv::Tri::Unknown) std::cout << "unknown (firmware before 5.3)\n";
        else if (!k.slot9d_key) std::cout << "holds a key (not P-256)\n";
        else {
            const auto* e = c.ring.find(*k.slot9d_key);
            std::cout << "P-256 key " << k.slot9d_key->fingerprint_hex()
                      << (e ? "  -- in the keyring as \"" + e->label + "\"" : "  -- NOT in the keyring") << "\n";
        }
        std::cout << "  ready for Samson: " << (k.ready() && k.slot9d_key ? "yes" : "no") << "\n";
    }
    return 0;
}

// Seal a test message to the whole keyring, open it with each key you can
// reach right now: each plugged-in YubiKey, and the paper with --recovery.
int keys_test(Ctx& c, const Args& a) {
    const std::string msg = v::hex_encode(v::crypto::random_bytes(512));
    std::istringstream in(msg);
    std::ostringstream sealed;
    v::seal_stream(in, sealed, c.ring.recipients());
    int ok = 0, tried = 0;
    auto attempt = [&](const std::string& what, v::Identity* id) {
        ++tried;
        std::istringstream si(sealed.str());
        std::ostringstream out;
        try {
            v::open_stream(si, out, {id});
            const bool good = out.str() == msg;
            ok += good;
            std::cout << (good ? "ok    " : "FAIL  ") << what << "\n";
        } catch (const v::Error& e) { std::cout << "FAIL  " << what << ": " << e.what() << "\n"; }
    };
    std::vector<p11::Token> toks;
    try { toks = c.module().tokens(); } catch (const v::Error& e) { std::cerr << e.what() << "\n"; }
    for (const auto& e : c.ring.entries()) {
        if (e.kind != v::KeyKind::Piv) continue;
        const p11::Token* t = nullptr;
        for (const auto& x : toks) if (x.serial == e.serial) t = &x;
        if (!t) { std::cout << "--    YubiKey " << e.label << " (" << e.serial << "): not plugged in\n"; continue; }
        try { attempt("YubiKey " + e.label + " (" + e.serial + ")", yubikey_identity(c, e, *t)); }
        catch (const v::Error& er) { ++tried; std::cout << "FAIL  YubiKey " << e.label << ": " << er.what() << "\n"; }
    }
    if (a.flag("--recovery")) attempt("recovery (paper)", recovery_identity(c));
    else std::cout << "--    recovery: not tested (add --recovery)\n";
    std::cout << ok << " of " << tried << " opened the test seal\n";
    return ok == tried && tried > 0 ? 0 : 1;
}

// ── files ───────────────────────────────────────────────────────────────────
int seal(Ctx& c, const Args& a) {
    if (a.pos.size() < 2) throw std::runtime_error("seal FILE...");
    const auto rs = c.ring.recipients();
    v::check_policy(rs);
    int bad = 0;
    for (std::size_t i = 1; i < a.pos.size(); ++i) {
        const fs::path in = a.pos[i];
        fs::path out = in;
        out += ".smsn";
        try {
            const auto info = v::seal_file_proved(in, out, rs);
            std::cout << "sealed  " << out.string() << "  (checked)\n";
            if (const auto why = cat::note(cat::file_entry(in, out, info, "cli"), rs); !why.empty())
                std::cerr << "note    not in the catalog: " << why << "\n";
        }
        catch (const v::Error& e) { ++bad; std::cerr << "FAILED  " << in.string() << ": " << e.what() << "\n"; }
    }
    return bad ? 1 : 0;
}

// RULES: plaintext never lands on the SSD by accident. Without -o, opened
// files go to tmpfs (/run/user/UID/samson/open), gone at logout/reboot.
fs::path open_dir(const Args& a) {
    if (a.flag("-o")) {
        // Scott, s009: an opened file never goes into the hot folder.
        if (samson::hot::inside_seal(a.get("-o"))) throw std::runtime_error(samson::hot::refuse_open_into_seal());
        return a.get("-o");
    }
    const char* rt = std::getenv("XDG_RUNTIME_DIR");
    if (!rt || !*rt) throw std::runtime_error("no XDG_RUNTIME_DIR (tmpfs) -- give -o DIR");
    fs::path d = fs::path(rt) / "samson" / "open";
    fs::create_directories(d);
    fs::permissions(d, fs::perms::owner_all, fs::perm_options::replace);
    return d;
}

int open(Ctx& c, const Args& a) {
    if (a.pos.size() < 2) throw std::runtime_error("open FILE.smsn...");
    const fs::path dir = open_dir(a);
    auto ids = opening_identities(c, a.flag("--recovery"));
    int bad = 0;
    for (std::size_t i = 1; i < a.pos.size(); ++i) {
        const fs::path in = a.pos[i];
        fs::path name = in.filename();
        if (name.extension() == ".smsn") name.replace_extension();
        else name += ".opened";
        const fs::path out = dir / name;
        try { v::open_file(in, out, ids); std::cout << "opened  " << out.string() << "\n"; }
        catch (const v::Error& e) { ++bad; std::cerr << "FAILED  " << in.string() << ": " << e.what() << "\n"; }
    }
    return bad ? 1 : 0;
}

int inspect(Ctx& c, const Args& a) {
    for (std::size_t i = 1; i < a.pos.size(); ++i) {
        std::ifstream f(a.pos[i], std::ios::binary);
        std::cout << a.pos[i] << "\n";
        for (const auto& s : v::inspect(f)) {
            std::string who = "(not in keyring)";
            for (const auto& e : c.ring.entries())
                if (e.key.fingerprint_hex() == s.fp_hex) who = e.label;
            std::cout << "  " << s.type << "  " << s.fp_hex << "  " << who << "\n";
        }
    }
    return 0;
}

// ── archive (M3) ────────────────────────────────────────────────────────────
namespace ar = samson::archive;

std::string human(std::uint64_t n) {
    const char* u[] = {"B", "KiB", "MiB", "GiB", "TiB"};
    double d = static_cast<double>(n);
    int i = 0;
    while (d >= 1024 && i < 4) { d /= 1024; ++i; }
    char b[32];
    std::snprintf(b, sizeof b, i ? "%.1f %s" : "%.0f %s", d, u[i]);
    return b;
}

ar::Progress progress_line() {
    return [](const std::string& what, std::uint64_t n) {
        if (what.empty()) return;   // a tick: for the window's bar, not the terminal
        std::cerr << "  " << what << (n ? "  (" + human(n) + ")" : std::string()) << "\n";
    };
}

fs::path profile_path(const std::string& name) { return ar::Profile::dir() / (name + ".json"); }

int archive_init(const Args& a) {
    if (a.pos.size() < 4 || !a.flag("--outbox"))
        throw std::runtime_error("archive init NAME --outbox DIR [--part-size 2G] SOURCE...");
    ar::Profile p;
    p.name = a.pos[2];
    for (std::size_t i = 3; i < a.pos.size(); ++i) p.sources.push_back(fs::absolute(a.pos[i]).lexically_normal());
    p.outbox = fs::absolute(a.get("--outbox")).lexically_normal();
    p.excludes = ar::Profile::default_excludes();
    if (a.flag("--part-size")) p.part_size = ar::parse_size(a.get("--part-size"));
    const fs::path pp = profile_path(p.name);
    if (fs::exists(pp)) throw v::Error(v::Errc::Io, "profile exists: " + pp.string() + " (edit it, or remove it)");
    p.save(pp);
    std::cout << "profile written: " << pp.string() << "\n(edit it to change sources or excludes)\n";
    return 0;
}

int archive_show(const Args& a) {
    if (a.pos.size() < 3) throw std::runtime_error("archive show NAME");
    const fs::path pp = profile_path(a.pos[2]);
    const auto p = ar::Profile::load(pp);
    std::cout << pp.string() << "\n  sources:\n";
    for (const auto& s : p.sources) std::cout << "    " << s.string() << "\n";
    std::cout << "  excludes: ";
    for (const auto& e : p.excludes) std::cout << e << "  ";
    std::cout << "\n  outbox:   " << p.outbox.string() << "\n  parts:    " << ar::format_size(p.part_size)
              << "\n  zstd:     level " << p.zstd_level << "\n";
    return 0;
}

int archive_create(Ctx& c, const Args& a) {
    if (a.pos.size() < 3) throw std::runtime_error("archive create NAME");
    const auto p = ar::Profile::load(profile_path(a.pos[2]));
    const auto r = ar::create(p, c.ring.recipients(), today(), progress_line());
    std::cout << "archive  " << r.dir.string() << "\n"
              << "  " << r.files << " files, " << r.dirs << " folders, " << r.links << " links, "
              << human(r.bytes_in) << " read\n"
              << "  " << r.parts.size() << " part(s), " << human(r.bytes_out) << " sealed"
              << " -- every part re-read and its SHA-256 checked\n";
    if (!r.skipped.empty()) {
        std::cout << "  " << r.skipped.size() << " not archived (also listed in the sealed index):\n";
        for (const auto& s : r.skipped) std::cout << "    " << s.path << ": " << s.why << "\n";
    }
    if (const auto why = cat::note(cat::archive_entry(r, p.sources, "archive"), c.ring.recipients()); !why.empty())
        std::cerr << "note    not in the catalog: " << why << "\n";
    std::cout << "upload the whole folder; keep a second copy off Degoo.\n";
    return 0;
}

int archive_verify(Ctx& c, const Args& a) {
    if (a.pos.size() < 3) throw std::runtime_error("archive verify DIR [--deep]");
    const fs::path dir = a.pos[2];
    ar::VerifyResult r;
    if (a.flag("--deep")) r = ar::verify_deep(dir, opening_identities(c, a.flag("--recovery")), progress_line());
    else r = ar::verify_parts(dir);
    for (const auto& pr : r.problems) std::cout << "PROBLEM  " << pr << "\n";
    std::cout << (r.ok ? "ok  " : "BAD ") << dir.string() << "  (" << human(r.bytes) << " of parts"
              << (a.flag("--deep") ? ", decrypted, decompressed and walked" : ", hashes only; --deep to decrypt")
              << ")\n";
    return r.ok ? 0 : 1;
}

int archive_list(Ctx& c, const Args& a) {
    if (a.pos.size() < 3) throw std::runtime_error("archive list DIR [GLOB...]");
    const auto ix = ar::read_index(a.pos[2], opening_identities(c, a.flag("--recovery")));
    std::uint64_t shown = 0;
    for (const auto& e : ix.entries) {
        bool hit = a.pos.size() == 3;
        for (std::size_t i = 3; i < a.pos.size() && !hit; ++i)
            hit = fnmatch(a.pos[i].c_str(), e.path.c_str(), 0) == 0;
        if (!hit) continue;
        ++shown;
        std::cout << e.type << "  " << (e.type == 'f' ? human(e.size) : std::string("")) << "\t" << e.path << "\n";
    }
    std::cout << shown << " of " << ix.entries.size() << " entries  (" << ix.archive << ", " << ix.created << ")\n";
    for (const auto& s : ix.skipped) std::cout << "not archived: " << s.path << ": " << s.why << "\n";
    return 0;
}

int archive_restore(Ctx& c, const Args& a) {
    // Restoring is always to a place Scott names (RULES: plaintext lands
    // where he picks) -- an archive may not fit in RAM.
    if (a.pos.size() < 3 || !a.flag("-o")) throw std::runtime_error("archive restore DIR -o OUT [GLOB...]");
    if (samson::hot::inside_seal(a.get("-o"))) throw std::runtime_error(samson::hot::refuse_open_into_seal());
    std::vector<std::string> only(a.pos.begin() + 3, a.pos.end());
    fs::create_directories(a.get("-o"));
    const auto r = ar::restore(a.pos[2], opening_identities(c, a.flag("--recovery")), a.get("-o"), only,
                               progress_line());
    if (r.complete) {
        std::cout << "restored " << r.files << " files, " << human(r.bytes) << " -> " << r.dir.string() << "\n";
        return 0;
    }
    std::cout << "RESTORE STOPPED: " << r.error << "\n"
              << "  what came before it (all authenticated) is in " << r.dir.string() << "\n";
    return 1;
}


// ── container (M5) ──────────────────────────────────────────────────────────
namespace box = samson::container;

// A one-line bar on the terminal: "  filling  37%  3.7 GB of 10 GB".
box::Progress percent_line(const std::string& what) {
    auto last = std::make_shared<int>(-1);
    return [what, last](std::uint64_t done, std::uint64_t total) {
        const int pct = total ? static_cast<int>(done * 100 / total) : 100;
        if (pct == *last) return;
        *last = pct;
        std::cerr << "\r  " << what << "  " << pct << "%  " << box::human_size(done) << " of "
                  << box::human_size(total) << "   " << std::flush;
        if (pct == 100) std::cerr << "\n";
    };
}

void remember(const fs::path& f) {
    try {
        auto l = box::List::load(box::List::default_path());
        if (l.add(f)) l.save(box::List::default_path());
    } catch (const std::exception& e) { std::cerr << "(not added to the list: " << e.what() << ")\n"; }
}

int container_create(Ctx& c, const Args& a) {
    if (a.pos.size() < 3 || !a.flag("--size")) throw std::runtime_error("container create FILE --size 10G");
    const fs::path f = fs::absolute(a.pos[2]);
    const std::uint64_t size = box::parse_size(a.get("--size"));
    if (!size) throw std::runtime_error("--size: say it like 10G or 512M");
    box::Udisks u;                                       // fail before 10 GB of writing if there is no udisks
    v::Secret key = box::create(f, size, c.ring.recipients(), today(), percent_line("filling"), nullptr);
    std::cout << "created  " << f.string() << "  (" << box::human_size(size) << ", sealed to every key in the keyring)\n";
    try {
        box::State st = u.open(f, key, false);
        std::cerr << "  making the filesystem (ext4)...\n";
        u.format(st, box::label_for(f));
        st = u.open(f, key, true);
        std::cout << "open at  " << st.mount << "\n";
    } catch (...) {
        // Fail closed: a container with no filesystem is no use -- take it away.
        // --keep (diagnosis, s007): leave the file to look at with udisksctl.
        try { u.lock(f, true); } catch (...) {}
        if (a.flag("--keep")) {
            std::cerr << "kept " << f.string() << " (--keep: not finished -- for diagnosis only)\n";
            throw;
        }
        std::error_code ec;
        fs::remove(f, ec);
        std::cerr << "removed " << f.filename().string() << " (it was not finished)\n";
        throw;
    }
    remember(f);
    return 0;
}

int container_open(Ctx& c, const Args& a) {
    if (a.pos.size() < 3) throw std::runtime_error("container open FILE [--recovery]");
    const fs::path f = fs::absolute(a.pos[2]);
    const box::Info info = box::inspect(f);
    box::Udisks u;
    box::State st = u.state(f);
    if (!st.unlocked) {
        v::Secret key = box::unseal(info, opening_identities(c, a.flag("--recovery")));
        st = u.open(f, key, true);
        if (st.mount_tries > 1) std::cerr << "  (the mount needed " << st.mount_tries << " tries)\n";
    } else if (st.mount.empty()) {
        throw std::runtime_error(f.filename().string() + " is unlocked but not mounted -- close it and open again");
    }
    try { if (u.grow_filesystem(st)) std::cout << "grown    the filesystem now fills the container\n"; }
    catch (const box::Error& e) { std::cerr << "(the filesystem was not grown: " << e.what() << ")\n"; }
    std::cout << "open at  " << st.mount << "\n";
    remember(f);
    return 0;
}

int container_close(const Args& a) {
    box::Udisks u;
    std::vector<fs::path> which;
    if (a.flag("--all")) which = box::List::load(box::List::default_path()).files();
    else if (a.pos.size() >= 3) which.push_back(fs::absolute(a.pos[2]));
    else throw std::runtime_error("container close FILE | --all");
    int bad = 0;
    for (const auto& f : which) {
        try {
            const bool was = u.state(f).attached;
            u.lock(f);
            if (was || !a.flag("--all")) std::cout << "locked   " << f.string() << "\n";
        } catch (const std::exception& e) { ++bad; std::cerr << "FAILED   " << f.string() << ": " << e.what() << "\n"; }
    }
    return bad ? 1 : 0;
}

int container_list() {
    const auto l = box::List::load(box::List::default_path());
    if (l.files().empty()) { std::cout << "no containers yet (container create FILE --size 10G)\n"; return 0; }
    std::unique_ptr<box::Udisks> u;
    try { u = std::make_unique<box::Udisks>(); } catch (const std::exception& e) { std::cerr << "(" << e.what() << ")\n"; }
    for (const auto& f : l.files()) {
        std::error_code ec;
        std::string state = "locked";
        if (!fs::exists(f, ec)) state = "MISSING";
        else if (u) {
            try {
                const auto st = u->state(f);
                if (!st.mount.empty()) state = "open at " + st.mount;
                else if (st.unlocked) state = "unlocked, not mounted";
                else if (st.attached) state = "attached, locked";
            } catch (const std::exception& e) { state = std::string("? ") + e.what(); }
        }
        const std::string size = fs::exists(f, ec) ? box::human_size(fs::file_size(f, ec)) : "";
        std::cout << f.string() << "  " << size << "  " << state << "\n";
    }
    return 0;
}

int container_info(Ctx& c, const Args& a) {
    if (a.pos.size() < 3) throw std::runtime_error("container info FILE");
    const box::Info info = box::inspect(a.pos[2]);
    std::cout << info.file.string() << "\n"
              << "  size     " << box::human_size(info.file_size) << "\n"
              << "  created  " << info.created << "\n"
              << "  uuid     " << info.uuid << "\n"
              << "  opens with:\n";
    std::istringstream in(std::string(info.seal.begin(), info.seal.end()));
    for (const auto& s : v::inspect(in)) {
        std::string who = "(not in keyring)";
        for (const auto& e : c.ring.entries())
            if (e.key.fingerprint_hex() == s.fp_hex) who = e.label;
        std::cout << "    " << s.type << "  " << s.fp_hex << "  " << who << "\n";
    }
    return 0;
}

int container_grow(const Args& a) {
    if (a.pos.size() < 3 || !a.flag("--size")) throw std::runtime_error("container grow FILE --size 20G");
    const fs::path f = fs::absolute(a.pos[2]);
    const std::uint64_t size = box::parse_size(a.get("--size"));
    if (!size) throw std::runtime_error("--size: say it like 20G");
    try {
        box::Udisks u;
        if (u.state(f).attached) throw std::runtime_error(f.filename().string() + " is open -- lock it first");
    } catch (const box::Error& e) {
        if (e.kind() != box::Error::Kind::NoBus) throw;
    }
    box::grow(f, size, percent_line("growing"), nullptr);
    std::cout << "grown    " << f.string() << " is " << box::human_size(fs::file_size(f))
              << " -- the filesystem fills it the next time it opens\n";
    return 0;
}

int container_add(const Args& a, bool add) {
    if (a.pos.size() < 3) throw std::runtime_error(std::string("container ") + (add ? "add" : "remove") + " FILE");
    const fs::path f = fs::absolute(a.pos[2]);
    auto l = box::List::load(box::List::default_path());
    if (add) {
        (void)box::inspect(f);
        std::cout << (l.add(f) ? "added    " : "listed   ") << f.string() << "\n";
    } else {
        std::cout << (l.remove(f) ? "removed  " : "not listed ") << f.string() << "  (the file is untouched)\n";
    }
    l.save(box::List::default_path());
    return 0;
}

// ── hot folder (M6) ─────────────────────────────────────────────────────────
int hot_status() {
    const auto p = samson::originals::paths_now();
    std::cout << "drop files in   " << p.seal.string() << "\n"
              << "sealed into     " << p.sealed.string() << "\n"
              << "originals kept  " << p.done.string()
              << (p.box.empty() ? "" : p.locked ? "   (in " + samson::originals::box_name(p) + " -- LOCKED)"
                                                : "   (in " + samson::originals::box_name(p) + ", open)") << "\n";
    if (const auto w = samson::originals::waiting(p); !w.empty())
        std::cout << "originals wait  " << w.size() << "  -- open " << samson::originals::box_name(p)
                  << " to file them (samsond does it; or samson-cli originals file)\n";
    if (!fs::exists(p.seal)) { std::cout << "(not made yet -- samsond makes them when it starts)\n"; }
    else { const auto n = samson::hot::Watcher(p).waiting(); std::cout << "waiting         " << n << (n == 1 ? " item" : " items") << "\n"; }
    std::string state = "unknown";
    if (FILE* f = popen("systemctl --user is-active samsond 2>/dev/null", "r")) {
        char b[64] = {};
        if (std::fgets(b, sizeof b, f)) { state = b; while (!state.empty() && state.back() == '\n') state.pop_back(); }
        pclose(f);
    }
    std::cout << "samsond         " << state << (state == "active" ? "" : "  (tools/install-desktop.sh sets it up)") << "\n";
    return 0;
}

int hot_seal(Ctx& c, const Args& a) {
    if (a.pos.size() < 3) throw std::runtime_error("hot seal PATH...");
    const auto p = samson::originals::paths_now();   // s015: the originals container, open or locked
    const auto rs = c.ring.recipients();
    v::check_policy(rs);
    samson::hot::ensure(p);
    int bad = 0;
    for (std::size_t i = 2; i < a.pos.size(); ++i) {
        const fs::path in = fs::absolute(a.pos[i]);
        std::error_code ec;
        if (samson::hot::inside_root(in, p)) {
            ++bad; std::cerr << "FAILED  " << in.string() << ": already in " << p.root.string() << " (the hot folder seals what is in seal/)\n";
            continue;
        }
        if (!p.box.empty() && !p.locked && (samson::hot::inside_root(in, samson::hot::paths_at(p.done)) ||
                                            samson::hot::inside_root(in, samson::hot::paths_at(p.trash)))) {
            ++bad; std::cerr << "FAILED  " << in.string() << ": a kept original -- already sealed by Samson\n";
            continue;
        }
        const auto st = fs::symlink_status(in, ec);
        if (ec || !(fs::is_regular_file(st) || fs::is_directory(st))) {
            ++bad; std::cerr << "FAILED  " << in.string() << ": not a file or folder\n";
            continue;
        }
        if (fs::is_regular_file(st) && in.extension() == ".smsn") {
            ++bad; std::cerr << "FAILED  " << in.string() << ": already sealed\n";
            continue;
        }
        const auto r = samson::hot::process(in, p, rs, "right-click");
        if (r.ok) {
            std::cout << "sealed  " << r.out.string() << "  (checked)\n" << "kept    " << r.kept.string() << "\n";
            if (r.waits) std::cout << "note    the original waits until " << samson::originals::box_name(p) << " is open\n";
            if (!r.why.empty()) std::cout << "note    " << r.why << "\n";
            if (!r.catalog.empty()) std::cout << "note    not in the catalog: " << r.catalog << "\n";
        } else {
            ++bad; std::cerr << "FAILED  " << in.string() << ": " << r.why << "\n";
        }
    }
    return bad ? 1 : 0;
}

// ── catalog (M8, s012) ──────────────────────────────────────────────────────
std::string when(const std::string& iso) {          // "2026-10-14T01:35:02Z" (UTC) -> local "2026-10-13 20:35"
    std::tm tm{};
    if (!strptime(iso.c_str(), "%Y-%m-%dT%H:%M:%SZ", &tm)) return iso;
    const std::time_t t = timegm(&tm);
    char b[32];
    std::strftime(b, sizeof b, "%Y-%m-%d %H:%M", std::localtime(&t));
    return b;
}
std::string until(std::int64_t t) {
    std::time_t tt = static_cast<std::time_t>(t);
    char b[32];
    std::strftime(b, sizeof b, "%Y-%m-%d %H:%M", std::localtime(&tt));
    return b;
}
std::size_t inbox_waiting(const cat::Paths& p) {
    std::size_t n = 0;
    std::error_code ec;
    for (const auto& f : fs::directory_iterator(p.inbox(), ec)) {
        const std::string s = f.path().filename().string();
        if (s.size() > 11 && s.compare(s.size() - 11, 11, ".entry.smsn") == 0) ++n;
    }
    return n;
}

// The reader: the lease, or (--yubikey / --recovery) a key, once.
const v::Identity* catalog_reader(Ctx& c, const Args& a, const cat::KeyFile& k) {
    if (a.flag("--recovery") || a.flag("--yubikey")) return opening_identities(c, a.flag("--recovery"))[0];
    cat::lease::Status st;
    auto key = cat::lease::take(k, &st);
    if (!key) {
        std::string why = st.problem.empty() ? (st.expires ? "the lease ran out " + until(st.expires) : "no lease")
                                             : st.problem;
        throw std::runtime_error("the catalog is locked (" + why + ") -- samson-cli catalog unlock --for week");
    }
    auto* raw = key.get();
    c.held.push_back(std::move(key));
    return raw;
}

int catalog_status(Ctx& c) {
    const auto p = cat::default_paths();
    std::cout << "folder          " << p.dir.string() << "\n";
    if (!cat::has_key(p)) {
        std::cout << "catalog key     none yet (made at the first seal)\n";
        return 0;
    }
    const auto k = cat::load_key(p);
    std::cout << "catalog key     " << k.pub.fingerprint_hex() << " (made " << k.created << ")\n";
    const auto st = cat::lease::status(k);
    if (st.held) std::cout << "lease           held until " << until(st.expires) << "\n";
    else if (!st.problem.empty()) std::cout << "lease           none -- " << st.problem << "\n";
    else if (st.expires) std::cout << "lease           ran out " << until(st.expires) << " (removed)\n";
    else std::cout << "lease           none (samson-cli catalog unlock --for week)\n";
    std::error_code ec;
    const auto sz = fs::file_size(p.db(), ec);
    std::cout << "catalog         " << (ec ? std::string("not written yet") : human(sz) + " sealed") << "\n";
    std::cout << "waiting         " << inbox_waiting(p) << " new entr" << (inbox_waiting(p) == 1 ? "y" : "ies") << "\n";
    (void)c;
    return 0;
}

int catalog_unlock(Ctx& c, const Args& a) {
    const auto p = cat::default_paths();
    const auto len = cat::lease::parse_length(a.get("--for", "week"));
    const auto rs = c.ring.recipients();
    v::check_policy(rs);
    const auto k = cat::load_or_create_key(p, rs);
    auto ids = opening_identities(c, a.flag("--recovery"));
    auto key = cat::open_key(k, ids);
    cat::lease::grant(k, *key, len);
    const auto st = cat::lease::status(k);
    std::cout << "catalog unlocked until " << until(st.expires) << " (GNOME Keyring)\n";
    auto db = cat::Catalog::open(p, *key, rs);
    const auto n = db.counts();
    std::cout << n.items << " items, " << n.members << " names inside";
    if (db.merged()) std::cout << " (" << db.merged() << " new)";
    std::cout << "\n";
    for (const auto& w : db.problems()) std::cout << "note    " << w << "\n";
    return 0;
}

int catalog_lock() {
    std::cout << (cat::lease::end() ? "catalog locked (lease ended)\n" : "no lease was held\n");
    return 0;
}

void print_item(const cat::Entry& e) {
    std::cout << e.name << "  [" << e.kind << (e.scanned ? ", from outside" : "") << "]  "
              << (e.size ? human(e.size) : (e.sealed_size ? human(e.sealed_size) + " sealed" : std::string("?")))
              << "  " << when(e.sealed_at) << "  " << e.id.substr(0, 8) << "\n"
              << "    " << e.sealed << "\n";
}

int catalog_search(Ctx& c, const Args& a, bool list) {
    const auto p = cat::default_paths();
    const auto k = cat::load_key(p);
    const v::Identity* id = catalog_reader(c, a, k);
    auto db = cat::Catalog::open(p, *id, c.ring.recipients());
    std::string q;
    if (!list) for (std::size_t i = 2; i < a.pos.size(); ++i) q += (q.empty() ? "" : " ") + a.pos[i];
    const auto hits = list ? [&] { std::vector<cat::Hit> h; for (auto& e : db.items()) h.push_back({std::move(e), ""}); return h; }()
                           : db.search(q);
    std::string last;
    for (const auto& h : hits) {
        if (h.member.empty()) { print_item(h.item); last.clear(); continue; }
        if (last != h.item.id) { std::cout << "inside " << h.item.name << "  (" << h.item.sealed << ")\n"; last = h.item.id; }
        std::cout << "    " << h.member << "\n";
    }
    std::cout << hits.size() << (hits.size() == 1 ? " hit" : " hits") << "\n";
    return 0;
}

// s013 (M9 Health): check what the catalog knows of -- all, or the items a
// search finds. --deep: a YubiKey (or --recovery) reads each through. Each
// result is recorded in the catalog (sealed, no PIN). Exit 1 on a problem.
void auto_trash_after_deep(Ctx& c, const Args& a, const std::set<std::string>& checked);   // below, with the originals

int catalog_check(Ctx& c, const Args& a) {
    const auto p = cat::default_paths();
    const auto k = cat::load_key(p);
    const v::Identity* reader = catalog_reader(c, a, k);
    std::vector<cat::Entry> items;
    {
        auto db = cat::Catalog::open(p, *reader, c.ring.recipients());
        std::string q;
        for (std::size_t i = 2; i < a.pos.size(); ++i) q += (q.empty() ? "" : " ") + a.pos[i];
        if (q.empty()) items = db.items();
        else {
            std::set<std::string> seen;
            for (auto& h : db.search(q, 1000000))
                if (seen.insert(h.item.id).second) items.push_back(h.item);
        }
    }
    const bool deep = a.flag("--deep");
    const v::Identity* id = nullptr;
    if (deep) {
        // The lease opens the catalog, never a file: a deep check needs a real key.
        id = (a.flag("--recovery") || a.flag("--yubikey")) ? reader : opening_identities(c, false)[0];
    }
    std::size_t ok = 0, bad = 0;
    for (const auto& e : items) {
        const auto r = deep ? cat::health::deep(e, *id) : cat::health::quick(e, c.ring.recipients());
        (r.ok ? ok : bad)++;
        std::cout << (r.ok ? "ok      " : "PROBLEM ") << e.name << "  -- " << r.note << "\n";
        if (const auto why = cat::record_check(p, r, c.ring.recipients()); !why.empty())
            std::cout << "note    not recorded in the catalog: " << why << "\n";
        std::string lw;
        if (deep && !cat::health::learn(p, e, r, c.ring.recipients(), &lw) && !lw.empty())
            std::cout << "note    its fingerprint was not recorded: " << lw << "\n";
    }
    if (deep && ok) {   // s014 CP3a: passed -> the gate -> Samson Trash
        std::set<std::string> checked;
        for (const auto& e : items) checked.insert(e.sealed);
        auto_trash_after_deep(c, a, checked);
    }
    std::cout << (deep ? "deep" : "quick") << " check: " << ok << " ok, " << bad << (bad == 1 ? " problem" : " problems") << "\n";
    return bad ? 1 : 0;
}

// s016 (M10 CP4): the monthly spot check -- a few sealed things, picked
// (the longest unread first, the rest at random), read through with ONE
// key: every chunk authentic, a file's fingerprint as sealed. Recorded as
// deep checks in the catalog; the date and counts in spot-check.json.
int catalog_spot(Ctx& c, const Args& a) {
    const auto p = cat::default_paths();
    const auto k = cat::load_key(p);
    const v::Identity* reader = catalog_reader(c, a, k);
    const int count = a.flag("--count") ? std::atoi(a.get("--count").c_str()) : samson::prefs::load().spot_count;
    std::vector<cat::Entry> items;
    {
        auto db = cat::Catalog::open(p, *reader, c.ring.recipients());
        items = cat::health::spot_pick(db.items(), db.last_checks(true), static_cast<std::size_t>(std::max(1, count)));
    }
    if (items.empty()) { std::cout << "nothing in the catalog to spot check\n"; return 0; }
    const v::Identity* id = (a.flag("--recovery") || a.flag("--yubikey")) ? reader : opening_identities(c, false)[0];
    std::size_t ok = 0, bad = 0;
    for (const auto& e : items) {
        const auto r = cat::health::deep(e, *id);
        (r.ok ? ok : bad)++;
        std::cout << (r.ok ? "ok      " : "PROBLEM ") << e.name << "  -- " << r.note << "\n";
        if (const auto why = cat::record_check(p, r, c.ring.recipients()); !why.empty())
            std::cout << "note    not recorded in the catalog: " << why << "\n";
        std::string lw;
        if (!cat::health::learn(p, e, r, c.ring.recipients(), &lw) && !lw.empty())
            std::cout << "note    its fingerprint was not recorded: " << lw << "\n";
    }
    cat::health::Spot sp = cat::health::last_spot();
    sp.at = cat::now_iso();
    sp.items = items.size();
    sp.ok = ok;
    sp.bad = bad;
    try { cat::health::save_spot(sp); } catch (const std::exception& e) { std::cout << "note    " << e.what() << "\n"; }
    if (ok) {   // as a Deep Check: passed -> the gate -> Samson Trash
        std::set<std::string> checked;
        for (const auto& e : items) checked.insert(e.sealed);
        auto_trash_after_deep(c, a, checked);
    }
    std::cout << "spot check: " << items.size() << " read through, " << ok << " ok, " << bad << (bad == 1 ? " problem" : " problems") << "\n";
    return bad ? 1 : 0;
}

int catalog_peek(Ctx& c, const Args& a) {
    if (a.pos.size() < 3) throw std::runtime_error("catalog peek ID|NAME");
    const auto p = cat::default_paths();
    const auto k = cat::load_key(p);
    const v::Identity* id = catalog_reader(c, a, k);
    auto db = cat::Catalog::open(p, *id, c.ring.recipients());
    const std::string want = a.pos[2];
    std::vector<cat::Entry> found;
    for (auto& e : db.items())
        if (e.id.rfind(want, 0) == 0 || e.name == want) found.push_back(std::move(e));
    if (found.empty()) throw std::runtime_error("nothing in the catalog called " + want);
    if (found.size() > 1) {
        std::cout << found.size() << " match -- give the id:\n";
        for (const auto& e : found) print_item(e);
        return 1;
    }
    const auto e = *db.item(found[0].id);
    print_item(e);
    if (!e.source.empty()) std::cout << "    from    " << e.source << "\n";
    if (!e.kept.empty()) std::cout << "    kept    " << e.kept << "\n";
    std::cout << "    sealed  " << when(e.sealed_at) << " by " << e.by << "\n";
    if (!e.sha256.empty()) std::cout << "    sha256  " << e.sha256 << "\n";
    if (e.kind != "file")
        std::cout << "    holds   " << e.files << " files, " << e.dirs << " folders" << (e.links ? ", " + std::to_string(e.links) + " links" : "") << "\n";
    for (const auto& m : e.members)
        std::cout << "      " << (m.type == 'd' ? "d " : m.type == 'l' ? "l " : "  ") << m.path
                  << (m.type == 'f' ? "  " + human(m.size) : "") << "\n";
    return 0;
}

int catalog_scan(Ctx& c, const Args& a) {
    if (a.pos.size() < 3) throw std::runtime_error("catalog scan DIR...");
    const auto p = cat::default_paths();
    const auto rs = c.ring.recipients();
    v::check_policy(rs);
    int bad = 0;
    for (std::size_t i = 2; i < a.pos.size(); ++i) {
        const auto r = cat::scan(p, a.pos[i], rs);
        std::cout << a.pos[i] << ": " << r.files << " files, " << r.folders << " folders, " << r.archives << " archives added\n";
        for (const auto& w : r.problems) { ++bad; std::cerr << "FAILED  " << w << "\n"; }
    }
    std::cout << "(names, sizes and dates only -- the catalog reads them at the next unlock or search)\n";
    return bad ? 1 : 0;
}

// ── originals (M10, s014) ───────────────────────────────────────────────────
namespace org = samson::originals;

std::vector<cat::Entry> originals_items(Ctx& c, const Args& a, std::map<std::string, cat::Check>& deep) {
    const auto p = cat::default_paths();
    const auto k = cat::load_key(p);
    const v::Identity* reader = catalog_reader(c, a, k);
    auto db = cat::Catalog::open(p, *reader, c.ring.recipients());
    // s016: claim originals the catalog does not yet know as kept (by name).
    const auto cl = org::claim(db, org::paths_now(), c.ring.recipients(), p);
    org::save_scan(cl);
    if (cl.claimed) {
        std::cout << "note    " << cl.claimed << " original" << (cl.claimed == 1 ? "" : "s") << " in seal-done claimed by name\n";
        db.refresh();
    }
    deep = db.last_checks(true);
    return org::items_for(db);
}

// s016 (Scott: "a diagnostic ... scan and claim"): what is in seal-done, and
// which seal each belongs to. Names are printed here (Scott's own terminal).
int originals_scan(Ctx& c, const Args& a) {
    const auto p = cat::default_paths();
    const auto k = cat::load_key(p);
    const v::Identity* reader = catalog_reader(c, a, k);
    auto db = cat::Catalog::open(p, *reader, c.ring.recipients());
    const auto hp = org::paths_now();
    const auto cl = org::claim(db, hp, c.ring.recipients(), p);
    org::save_scan(cl);
    if (cl.locked) { std::cout << "the originals container " << org::box_name(hp) << " is locked -- open it, then scan again\n"; return 0; }
    for (const auto& u : cl.unknown) std::cout << "unknown " << u.filename().string() << "  -- no seal found for it (left alone)\n";
    for (const auto& w : cl.problems) std::cerr << "FAILED  " << w << "\n";
    std::cout << "scan    " << cl.kept << " kept (" << cl.claimed << " claimed now), " << cl.unknown.size() << " unknown";
    if (cl.no_print) std::cout << ", " << cl.no_print << " with no fingerprint yet (samson-cli catalog check --deep takes one)";
    std::cout << "\n";
    return cl.problems.empty() ? 0 : 1;
}

int originals_home(const Args& a) {
    if (a.flag("--clear")) { org::clear_second_home(); std::cout << "second home cleared\n"; return 0; }
    if (a.pos.size() > 2) {
        org::set_second_home(fs::absolute(a.pos[2]));
        std::cout << "second home     " << org::second_home()->string() << "\n"
                  << "next            samson-cli originals mirror\n";
        return 0;
    }
    const auto h = org::second_home();
    if (!h) { std::cout << "second home     none -- samson-cli originals home DIR (another drive, a backup folder)\n"; return 0; }
    std::error_code ec;
    std::cout << "second home     " << h->string() << (fs::is_directory(*h, ec) ? "" : "   (NOT THERE -- drive unplugged?)") << "\n";
    return 0;
}

int originals_mirror(const Args& a) {
    const auto h = org::second_home();
    if (!h) throw std::runtime_error("no second home yet -- samson-cli originals home DIR");
    const auto r = org::mirror(*h, a.flag("--verify"));
    for (const auto& p : r.problems) std::cout << "PROBLEM " << p << "\n";
    std::cout << "copied " << r.copied << " (" << human(r.bytes) << "), " << r.same << " already there"
              << (a.flag("--verify") ? " (read through)" : "");
    if (r.repaired) std::cout << ", " << r.repaired << " copied again (the copy differed)";
    std::cout << "\n";
    if (r.only_there) std::cout << "note    " << r.only_there << " file(s) only in the second home (kept; nothing is deleted there)\n";
    return r.problems.empty() ? 0 : 1;
}

int originals_review(Ctx& c, const Args& a) {
    std::map<std::string, cat::Check> deep;
    const auto items = originals_items(c, a, deep);
    const auto home = org::second_home();
    const auto hp = org::paths_now();
    if (!hp.box.empty())
        std::cout << "kept in " << org::box_name(hp) << (hp.locked ? " -- LOCKED (open it to look at its originals)" : " (open)") << "\n";
    const auto rs = org::review(items, deep, home, hp);
    std::size_t ready = 0, waiting = 0;
    std::uint64_t bytes = 0;
    for (const auto& r : rs) {
        if (r.verdict == org::Verdict::Gone) continue;
        const bool ok = r.verdict == org::Verdict::Ready;
        (ok ? ready : waiting)++;
        if (ok) bytes += r.bytes;
        std::cout << (ok ? "ready   " : "wait    ") << r.item.name << "  -- " << org::words(r.verdict)
                  << (r.why.empty() ? "" : " (" + r.why + ")") << "\n";
    }
    std::cout << ready << " ready (" << human(bytes) << "), " << waiting << " waiting"
              << (home ? "" : "   -- no second home: samson-cli originals home DIR") << "\n";
    if (ready) std::cout << "next    samson-cli originals clean --yes   (to Samson Trash -- put-back brings one back)\n";
    return 0;
}

int originals_clean(Ctx& c, const Args& a) {
    if (!a.flag("--yes")) {
        std::cout << "(a look only -- add --yes to move the ready ones to Samson Trash)\n";
        return originals_review(c, a);
    }
    std::map<std::string, cat::Check> deep;
    const auto items = originals_items(c, a, deep);
    const auto r = org::clean(items, deep, org::second_home());
    for (const auto& p : r.problems) std::cout << "kept    " << p << "\n";
    std::cout << r.trashed << " original(s) to Samson Trash (" << human(r.bytes) << "), " << r.refused << " kept\n";
    return 0;
}

// s014 CP3a: Samson Trash.
std::vector<org::TrashItem> trash_pick(const Args& a, std::size_t from) {
    const auto all = org::trash_list();
    std::vector<org::TrashItem> out;
    for (std::size_t i = from; i < a.pos.size(); ++i) {
        bool hit = false;
        for (const auto& t : all)
            if (t.name == a.pos[i] || t.slot.filename().string() == a.pos[i]) { out.push_back(t); hit = true; }
        if (!hit) throw std::runtime_error("nothing in Samson Trash called " + a.pos[i]);
    }
    return out;
}

int originals_trash() {
    if (const auto hp = org::paths_now(); hp.locked) {
        std::cout << "Samson Trash is inside " << org::box_name(hp) << ", which is locked -- open it to look\n";
        return 0;
    }
    const auto all = org::trash_list();
    std::uint64_t bytes = 0;
    for (const auto& t : all) {
        bytes += t.bytes;
        std::cout << t.name << "  " << human(t.bytes) << "  moved " << when(t.moved_at) << "\n    from " << t.from << "\n";
    }
    std::cout << all.size() << " in Samson Trash (" << human(bytes) << ")  -- " << org::trash_dir().string() << "\n";
    return 0;
}

int originals_put_back(const Args& a) {
    if (a.pos.size() < 3) throw std::runtime_error("originals put-back NAME...");
    int bad = 0;
    for (const auto& t : trash_pick(a, 2)) {
        const auto why = org::put_back(t);
        std::cout << (why.empty() ? "back    " : "kept    ") << t.name << (why.empty() ? "  -> " + t.from : "  -- " + why) << "\n";
        bad += !why.empty();
    }
    return bad ? 1 : 0;
}

int originals_delete(const Args& a) {
    if (a.pos.size() < 3) throw std::runtime_error("originals delete NAME... --yes");
    const auto ts = trash_pick(a, 2);
    if (!a.flag("--yes")) {
        for (const auto& t : ts) std::cout << "would delete for good  " << t.name << "  (" << human(t.bytes) << ")\n";
        std::cout << "(a look only -- add --yes to delete for good; it cannot be undone)\n";
        return 0;
    }
    int bad = 0;
    for (const auto& t : ts) {
        const auto why = org::delete_forever(t);
        std::cout << (why.empty() ? "deleted " : "kept    ") << t.name << (why.empty() ? "" : "  -- " + why) << "\n";
        bad += !why.empty();
    }
    return bad ? 1 : 0;
}

int originals_empty(const Args& a) {
    const int days = a.flag("--older") ? std::atoi(a.get("--older").c_str()) : 0;
    if (!a.flag("--yes")) {
        std::cout << "(a look only -- add --yes to empty Samson Trash" << (days ? " of what is older than " + std::to_string(days) + " days" : "")
                  << "; it cannot be undone)\n";
        return originals_trash();
    }
    const auto r = org::empty_trash(days);
    for (const auto& p : r.problems) std::cout << "kept    " << p << "\n";
    std::cout << r.removed << " deleted for good (" << human(r.bytes) << ")\n";
    return r.problems.empty() ? 0 : 1;
}

// After a passing deep check (Preferences: originals go by themselves):
// the gate again, then Samson Trash. Prints what it did.
void auto_trash_after_deep(Ctx& c, const Args& a, const std::set<std::string>& checked) {
    if (!samson::prefs::load().auto_trash) return;
    std::map<std::string, cat::Check> deep;
    std::vector<cat::Entry> items;
    for (auto& e : originals_items(c, a, deep))
        if (checked.count(e.sealed)) items.push_back(std::move(e));
    const auto r = org::clean(items, deep, org::second_home());
    if (r.trashed) std::cout << "note    " << r.trashed << " original(s) passed every check -> Samson Trash (" << human(r.bytes)
                             << ")  -- samson-cli originals trash\n";
}

// s015 (M10 CP3b): file what waits, and what is still in <Samson>/seal-done
// from before the container (that part needs the catalog -- it is told).
int originals_file(Ctx& c, const Args& a) {
    const auto hp = org::paths_now();
    if (hp.box.empty() && org::waiting(hp).empty()) {
        std::cout << "no originals container -- Preferences -> Originals -> Keep originals in\n";
        return 0;
    }
    if (hp.locked) {
        std::cout << org::box_name(hp) << " is locked -- open it first (samson-cli container open " << hp.box << ")\n";
        return 1;
    }
    const auto rs = c.ring.recipients();
    v::check_policy(rs);
    int bad = 0;
    const auto w = org::file_waiting(hp, rs);
    for (const auto& p : w.problems) { std::cout << "PROBLEM " << p << "\n"; ++bad; }
    if (!w.catalog.empty()) std::cout << "note    the catalog: " << w.catalog << "\n";
    std::size_t filed = w.filed, trash = 0;
    std::uint64_t bytes = w.bytes;
    if (org::older_count(hp) || org::mount_moved(hp)) {
        const auto p = cat::default_paths();
        const auto k = cat::load_key(p);
        const v::Identity* reader = catalog_reader(c, a, k);
        auto db = cat::Catalog::open(p, *reader, rs);
        const auto o = org::file_older(hp);
        for (const auto& x : o.problems) { std::cout << "PROBLEM " << x << "\n"; ++bad; }
        if (const auto told = org::tell_catalog(hp, db); !told.empty()) { std::cout << "PROBLEM the catalog: " << told << "\n"; ++bad; }
        filed += o.filed;
        trash = o.trash;
        bytes += o.bytes;
    }
    std::cout << filed << " original(s)" << (trash ? " and " + std::to_string(trash) + " Samson Trash item(s)" : "")
              << " filed in " << org::box_name(hp) << " (" << human(bytes) << ")  -- " << hp.done.string() << "\n";
    return bad ? 1 : 0;
}

int originals_revised(Ctx& c, const Args& a) {
    std::map<std::string, cat::Check> deep;
    const auto items = originals_items(c, a, deep);
    const auto rv = org::revised(items);
    for (const auto& r : rv)
        std::cout << "changed " << r.where.string() << "\n        " << r.what << "   (sealed " << when(r.item.sealed_at)
                  << " as " << fs::path(r.item.sealed).filename().string() << ")\n";
    std::cout << rv.size() << " changed since sealed";
    if (!rv.empty()) std::cout << " -- seal again: samson-cli hot seal PATH (the new seal beside the old one)";
    std::cout << "\n";
    return 0;
}

// ── settings (s014, M10 CP2) ────────────────────────────────────────────────
// `settings` prints every one; `settings get KEY` one value (the right-click
// scripts ask this way); `settings path` the file.
int settings_cmd(const Args& a) {
    namespace pf = samson::prefs;
    const auto s = pf::load();
    const std::map<std::string, std::string> v = {
        {"samson_dir", pf::samson_dir().string()},   {"catalog_dir", pf::catalog_dir().string()},
        {"containers_dir", pf::containers_dir().string()}, {"outbox_dir", pf::outbox_dir().string()},
        {"second_home", s.second_home},
        {"prove_window_seals", s.prove_window_seals ? "true" : "false"},
        {"settle_seconds", std::to_string(s.settle_seconds)},
        {"notify", s.notify ? "true" : "false"},       {"notify_names", s.notify_names ? "true" : "false"},
        {"lock_on_quit", s.lock_on_quit ? "true" : "false"},
        {"lock_on_screen_lock", s.lock_on_screen_lock ? "true" : "false"},
        {"lease", s.lease},                            {"due_days", std::to_string(s.due_days)},
        {"spot_days", std::to_string(s.spot_days)},     {"spot_count", std::to_string(s.spot_count)},
        {"auto_trash", s.auto_trash ? "true" : "false"}, {"empty_trash_days", std::to_string(s.empty_trash_days)},
        {"mirror_after_seal", s.mirror_after_seal ? "true" : "false"},
        {"originals_container", s.originals_container},
        {"style", s.style}, {"accent", s.accent}, {"cards", s.cards}};
    const std::string sub = a.pos.size() > 1 ? a.pos[1] : "";
    if (sub == "path") { std::cout << pf::file().string() << "\n"; return 0; }
    if (sub == "get") {
        if (a.pos.size() < 3) throw std::runtime_error("settings get KEY");
        auto it = v.find(a.pos[2]);
        if (it == v.end()) throw std::runtime_error("no setting called " + a.pos[2]);
        std::cout << it->second << "\n";
        return 0;
    }
    if (!sub.empty()) return 2;
    for (const auto& [k, val] : v) std::cout << k << std::string(k.size() < 20 ? 20 - k.size() : 1, ' ') << val << "\n";
    return 0;
}

// s019 (Scott: "the cli should have a reset but it should warn that this is
// destructive"): Start Over, as the window's. A look unless --yes; then the
// words typed, then a key (PIN + touch, or the paper code).
int reset_cmd(Ctx& c, const Args& a) {
    namespace rs = samson::originals::reset;
    const auto p = rs::plan(a.flag("--second-home"), org::paths_now());
    std::cout << "!! START OVER -- THIS IS DESTRUCTIVE !!\n"
                 "Everything Samson made is cleared. Your keys, containers, Preferences and archive profiles stay.\n\n"
              << rs::describe(p);
    if (p.empty()) return 0;
    if (!a.flag("--yes")) {
        std::cout << "\nA look only -- nothing changed. To go ahead: samson-cli reset --yes"
                     " [--second-home] [--recovery]\n";
        return 0;
    }
    std::string typed = read_line(std::string("\nType ") + rs::kConfirm + " to go ahead: ", false);
    while (!typed.empty() && (typed.back() == '\r' || typed.back() == ' ')) typed.pop_back();
    if (typed != rs::kConfirm) { std::cout << "not confirmed -- nothing changed\n"; return 1; }
    // The key: proves it is you (a stray command cannot do this).
    const auto ids = opening_identities(c, a.flag("--recovery"));
    auto eph = v::SoftwareKey::generate();
    (void)ids.front()->ecdh(eph->public_key());   // the touch
    const bool was = rs::pause_samsond();
    const auto r = rs::run(p);
    rs::resume_samsond(was);
    std::cout << "started over: " << r.moved << (r.moved == 1 ? " item" : " items") << " to GNOME's Trash"
              << (r.lease_ended ? "; the catalog is locked" : "") << "\n";
    for (const auto& x : r.problems) std::cout << "stayed   " << x << "\n";
    return r.problems.empty() ? 0 : 1;
}

// ── s020 (M15): passwords ───────────────────────────────────────────────────
namespace pwd = samson::passwords;

const v::Identity* pw_reader(Ctx& c, const Args& a, const pwd::KeyFile& k) {
    if (a.flag("--recovery") || a.flag("--yubikey")) return opening_identities(c, a.flag("--recovery"))[0];
    pwd::lease::Status st;
    auto key = pwd::lease::take(k, &st);
    if (!key) {
        std::string why = st.problem.empty() ? (st.expires ? "the lease ran out " + until(st.expires) : "no lease")
                                             : st.problem;
        throw std::runtime_error("passwords are locked (" + why + ") -- samson-cli pw unlock");
    }
    auto* raw = key.get();
    c.held.push_back(std::move(key));
    return raw;
}

pwd::Vault pw_vault(Ctx& c, const Args& a) {
    const auto p = pwd::default_paths();
    if (!pwd::has_key(p)) throw std::runtime_error("no passwords yet -- samson-cli pw unlock (PIN + touch) starts them");
    const auto k = pwd::load_key(p);
    const v::Identity* id = pw_reader(c, a, k);
    return pwd::Vault::open(p, *id, c.ring.recipients());
}

std::string pw_words(const Args& a, std::size_t from) {
    std::string q;
    for (std::size_t i = from; i < a.pos.size(); ++i) q += (q.empty() ? "" : " ") + a.pos[i];
    return q;
}

void pw_line(const pwd::Login& l) {
    std::cout << l.title;
    if (!l.username.empty()) std::cout << "  " << l.username;
    if (!l.url.empty()) std::cout << "  " << l.url;
    std::cout << "  [" << pwd::describe(l.protection);
    if (l.protection != pwd::Protection::Password)
        std::cout << (l.keys.size() >= 2 ? ", both keys" : l.keys.size() == 1 ? ", ONE key" : ", no key named");
    std::cout << "]  " << l.id.substr(0, 8) << "\n";
}

void pw_counts(const pwd::Counts& n) {
    std::cout << n.logins << " logins: " << n.password_only << " password only, " << n.with_key << " password + YubiKey, "
              << n.passkey << " passkey";
    if (n.trashed) std::cout << " (" << n.trashed << " in Samson Trash)";
    std::cout << "\n";
    if (n.one_key) std::cout << "note    " << n.one_key << " with a YubiKey registered on only one of them\n";
    if (n.no_recovery) std::cout << "note    " << n.no_recovery << " with a YubiKey but no recovery codes saved\n";
}

int pw_status(Ctx& c) {
    const auto p = pwd::default_paths();
    std::cout << "folder          " << p.dir.string() << "\n";
    if (!pwd::has_key(p)) { std::cout << "passwords       none yet (samson-cli pw unlock starts them)\n"; return 0; }
    const auto k = pwd::load_key(p);
    std::cout << "passwords key   " << k.pub.fingerprint_hex() << " (made " << k.created << ")\n";
    pwd::lease::Status st;
    auto key = pwd::lease::take(k, &st);
    if (st.held) std::cout << "lease           held until " << until(st.expires) << " or logout\n";
    else if (!st.problem.empty()) std::cout << "lease           none -- " << st.problem << "\n";
    else if (st.expires) std::cout << "lease           ran out " << until(st.expires) << " (removed)\n";
    else std::cout << "lease           none (samson-cli pw unlock)\n";
    std::error_code ec;
    const auto sz = fs::file_size(p.db(), ec);
    std::cout << "vault           " << (ec ? std::string("not written yet") : human(sz) + " sealed") << "\n";
    if (key) pw_counts(pwd::Vault::open(p, *key, c.ring.recipients()).counts());
    return 0;
}

int pw_unlock(Ctx& c, const Args& a) {
    const auto p = pwd::default_paths();
    const auto rs = c.ring.recipients();
    v::check_policy(rs);
    const auto k = pwd::load_or_create_key(p, rs);
    auto ids = opening_identities(c, a.flag("--recovery"));
    auto key = pwd::open_key(k, ids);
    pwd::lease::grant(k, *key);
    const auto st = pwd::lease::status(k);
    std::cout << "passwords unlocked until " << until(st.expires) << " or logout (GNOME Keyring, session only)\n";
    pw_counts(pwd::Vault::open(p, *key, rs).counts());
    return 0;
}

int pw_lock() {
    std::cout << (pwd::lease::end() ? "passwords locked (lease ended)\n" : "no lease was held\n");
    return 0;
}

int pw_list(Ctx& c, const Args& a, bool search) {
    auto vt = pw_vault(c, a);
    auto ls = search ? vt.search(pw_words(a, 2)) : vt.list(a.flag("--trash"));
    std::string grp = "\x01";
    for (auto& l : ls) {
        if (!search && l.group != grp) { grp = l.group; std::cout << (grp.empty() ? "(no group)" : grp) << "\n"; }
        std::cout << "  ";
        pw_line(l);
        l.wipe();
    }
    std::cout << ls.size() << (ls.size() == 1 ? " login" : " logins") << "\n";
    return 0;
}

int pw_show(Ctx& c, const Args& a) {
    auto vt = pw_vault(c, a);
    auto l = vt.find(pw_words(a, 2), true);
    const bool reveal = a.flag("--reveal");
    std::cout << "title       " << l.title << (l.trashed ? "   (in Samson Trash)" : "") << "\n"
              << "username    " << l.username << "\n"
              << "password    " << (reveal ? l.password : l.password.empty() ? "(none)" : "******** (--reveal shows it)") << "\n"
              << "url         " << l.url << "\n"
              << "group       " << l.group << "\n"
              << "protection  " << pwd::describe(l.protection) << "\n";
    std::cout << "yubikeys    ";
    for (std::size_t i = 0; i < l.keys.size(); ++i) std::cout << (i ? ", " : "") << l.keys[i];
    std::cout << (l.keys.empty() ? "(none registered)" : "") << "\n";
    if (l.recovery.empty()) std::cout << "recovery    (none saved)\n";
    else if (reveal) std::cout << "recovery    \n" << l.recovery << "\n";
    else std::cout << "recovery    saved (--reveal shows them)\n";
    if (!l.notes.empty()) std::cout << "notes       " << l.notes << "\n";
    std::cout << "created     " << when(l.created) << "\nchanged     " << when(l.modified) << "\nid          " << l.id << "\n";
    l.wipe();
    return 0;
}

// Fields from the options; the password asked for (twice) or made.
void pw_fields(pwd::Login& l, const Args& a, bool adding) {
    if (a.flag("--title")) l.title = a.get("--title");
    if (a.flag("--user")) l.username = a.get("--user");
    if (a.flag("--url")) l.url = a.get("--url");
    if (a.flag("--group")) l.group = a.get("--group");
    if (a.flag("--notes")) l.notes = a.get("--notes");
    if (a.flag("--protection")) l.protection = pwd::parse_protection(a.get("--protection"));
    if (a.flag("--keys")) {
        l.keys.clear();
        std::istringstream in(a.get("--keys"));
        for (std::string k; std::getline(in, k, ',');) {
            while (!k.empty() && k.front() == ' ') k.erase(0, 1);
            while (!k.empty() && k.back() == ' ') k.pop_back();
            if (!k.empty()) l.keys.push_back(k);
        }
    }
    if (a.flag("--generate")) {
        pwd::GenOptions o;
        if (a.flag("--length")) o.length = static_cast<std::size_t>(std::stoul(a.get("--length")));
        o.symbols = !a.flag("--no-symbols");
        l.password = pwd::generate(o);
        std::cerr << "a new password was made (" << l.password.size() << " characters)\n";
    } else if (adding || a.flag("--password")) {
        std::string p1 = read_line("Password for " + l.title + ": ", true);
        std::string p2 = read_line("Again: ", true);
        const bool same = p1 == p2;
        OPENSSL_cleanse(p2.data(), p2.size());
        if (!same) { OPENSSL_cleanse(p1.data(), p1.size()); throw std::runtime_error("the two did not match -- nothing saved"); }
        l.password = std::move(p1);
    }
    if (a.flag("--codes-stdin")) {
        std::cerr << "recovery codes (end with Ctrl+D):\n";
        std::string all((std::istreambuf_iterator<char>(std::cin)), {});
        while (!all.empty() && (all.back() == '\n' || all.back() == ' ')) all.pop_back();
        l.recovery = std::move(all);
    }
}

int pw_add(Ctx& c, const Args& a) {
    auto vt = pw_vault(c, a);
    pwd::Login l;
    if (!a.flag("--title") && a.pos.size() > 2) l.title = pw_words(a, 2);
    pw_fields(l, a, true);
    const std::string id = vt.add(l);
    std::cout << "added \"" << l.title << "\" (" << id.substr(0, 8) << ")\n";
    if (l.protection == pwd::Protection::Password)
        std::cout << "tip     does this site take a YubiKey? Then add both of yours there, and save its recovery codes.\n";
    l.wipe();
    return 0;
}

int pw_edit(Ctx& c, const Args& a) {
    auto vt = pw_vault(c, a);
    auto l = vt.find(pw_words(a, 2));
    pw_fields(l, a, false);
    vt.update(l);
    std::cout << "saved \"" << l.title << "\"\n";
    if (l.protection != pwd::Protection::Password && l.keys.size() < 2)
        std::cout << "note    only " << l.keys.size() << " YubiKey named here -- register the other one too, or a lost key locks you out\n";
    l.wipe();
    return 0;
}

int pw_trash(Ctx& c, const Args& a, const std::string& what) {
    auto vt = pw_vault(c, a);
    auto l = vt.find(pw_words(a, 2), true);
    if (what == "rm") { vt.trash(l.id); std::cout << "\"" << l.title << "\" moved to Samson Trash (samson-cli pw restore puts it back)\n"; }
    else if (what == "restore") { vt.restore(l.id); std::cout << "\"" << l.title << "\" is back\n"; }
    else {
        if (!l.trashed) throw std::runtime_error("only a login in Samson Trash can be deleted -- samson-cli pw rm first");
        if (!a.flag("--yes")) {
            std::cout << "would delete \"" << l.title << "\" and its history for good -- add --yes\n";
            l.wipe();
            return 1;
        }
        vt.purge(l.id);
        std::cout << "\"" << l.title << "\" deleted for good\n";
    }
    l.wipe();
    return 0;
}

int pw_history(Ctx& c, const Args& a) {
    auto vt = pw_vault(c, a);
    auto l = vt.find(pw_words(a, 2), true);
    const bool reveal = a.flag("--reveal");
    for (auto& h : vt.history(l.id)) {
        std::cout << when(h.at) << "  " << h.field;
        const bool secret = h.field == "password" || h.field == "recovery";
        if (!h.old_value.empty()) std::cout << "  was: " << (secret && !reveal ? std::string("********") : h.old_value);
        std::cout << "\n";
        OPENSSL_cleanse(h.old_value.data(), h.old_value.size());
    }
    l.wipe();
    return 0;
}

// s020 CP3: the password-only logins at sites that take a YubiKey -- where to start.
int pw_next(Ctx& c, const Args& a) {
    auto vt = pw_vault(c, a);
    const auto& dir = pwd::Directory::builtin();
    std::size_t n = 0, half = 0;
    for (auto& l : vt.list(false)) {
        const auto site = dir.find(l.url);
        if (l.protection == pwd::Protection::Password && site && site->takes_key) {
            std::cout << l.title << "  (" << pwd::host_of(l.url) << ")\n";
            if (!site->how.empty()) std::cout << "    how: " << site->how << "\n";
            ++n;
        } else if (l.protection != pwd::Protection::Password && (l.keys.size() < 2 || l.recovery.empty())) {
            std::cout << l.title << "  -- " << (l.keys.size() < 2 ? "register the other YubiKey" : "save its recovery codes") << "\n";
            ++half;
        }
        l.wipe();
    }
    std::cout << n << " password-only login" << (n == 1 ? "" : "s") << " at sites that take a YubiKey; "
              << half << " half done.  (2fa.directory, " << dir.as_of() << ")\n";
    return 0;
}

int pw_gen(const Args& a) {
    pwd::GenOptions o;
    if (a.flag("--length")) o.length = static_cast<std::size_t>(std::stoul(a.get("--length")));
    o.symbols = !a.flag("--no-symbols");
    std::string p = pwd::generate(o);
    std::cout << p << "\n";
    OPENSSL_cleanse(p.data(), p.size());
    return 0;
}

int pw_import(Ctx& c, const Args& a) {
    if (a.pos.size() < 3) throw std::runtime_error("samson-cli pw import FILE.csv (KeePassXC: Database -> Export -> CSV)");
    const fs::path csv = a.pos[2];
    struct statfs sf{};
    const bool tmpfs = ::statfs(csv.c_str(), &sf) == 0 && sf.f_type == 0x01021994;
    auto vt = pw_vault(c, a);
    auto r = pwd::read_keepassxc_csv(csv);
    const auto ir = vt.import(std::move(r.logins));
    std::cout << "imported " << ir.added << ", skipped " << ir.skipped << " (already here)";
    if (ir.refused) std::cout << ", refused " << ir.refused;
    std::cout << "\n";
    for (const auto& n : ir.notes) std::cout << "note    " << n << "\n";
    if (r.totp) std::cout << "note    " << r.totp << " had a TOTP code -- not imported (noted in each login)\n";
    std::cout << "NOW     delete the CSV: every password in it is in the clear -- " << csv.string() << "\n";
    if (!tmpfs) std::cout << "        (it is on a disk, not in memory: next time export to /dev/shm)\n";
    return 0;
}

// ── s020 (M15 CP4): the YubiKeys as security keys (FIDO2) ───────────────────
namespace fid = samson::vault::fido;

fid::Device fido_pick(const std::vector<fid::Device>& ds, const Args& a) {
    std::vector<fid::Device> keys;
    for (const auto& d : ds) if (d.fido2) keys.push_back(d);
    if (keys.empty()) throw std::runtime_error("no FIDO2 YubiKey is plugged in");
    if (a.flag("--device")) {
        const auto i = std::stoul(a.get("--device"));
        if (i < 1 || i > keys.size()) throw std::runtime_error("--device is 1 to " + std::to_string(keys.size()));
        return keys[i - 1];
    }
    if (keys.size() > 1) throw std::runtime_error(std::to_string(keys.size()) + " FIDO2 keys are plugged in -- add --device N (samson-cli fido list)");
    return keys[0];
}

int fido_list() {
    auto lib = fid::Library::load();
    const auto ds = lib->devices();
    std::size_t n = 0;
    for (const auto& d : ds) {
        if (!d.fido2) { std::cout << "-  " << d.product << "  (U2F only -- no passkeys)\n"; continue; }
        std::cout << ++n << ". " << d.product << (d.firmware.empty() ? "" : "  firmware " + d.firmware) << "\n";
        std::cout << "   FIDO2 PIN   " << (d.pin_set ? "set" + (d.retries >= 0 ? " (" + std::to_string(d.retries) + " tries left)" : std::string()) :
                                                      std::string("NOT SET -- passkeys need one (samson-cli fido set-pin)")) << "\n";
        if (d.passkeys_free >= 0) std::cout << "   passkeys    " << d.passkeys_free << " places free\n";
        else std::cout << "   passkeys    (the FIDO2 PIN shows how many: samson-cli fido passkeys)\n";
    }
    if (ds.empty()) std::cout << "no FIDO2 key is plugged in\n";
    return 0;
}

int fido_passkeys(Ctx& c, const Args& a) {
    auto lib = fid::Library::load();
    const auto d = fido_pick(lib->devices(), a);
    v::Secret pin = read_secret("FIDO2 PIN (not the PIV PIN Samson seals with): ");
    const auto pk = lib->passkeys(d.path, pin);
    pin.wipe();
    std::cout << pk.used << " passkey" << (pk.used == 1 ? "" : "s") << " on it, room for " << pk.free << " more\n";
    // Beside each site: the login in Passwords, if they are unlocked.
    std::unique_ptr<pwd::Vault> vt;
    std::vector<pwd::Login> logins;
    const auto pp = pwd::default_paths();
    if (pwd::has_key(pp)) {
        if (auto key = pwd::lease::take(pwd::load_key(pp))) {
            vt = std::make_unique<pwd::Vault>(pwd::Vault::open(pp, *key, c.ring.recipients()));
            logins = vt->list(false);
            c.held.push_back(std::move(key));
        }
    }
    for (const auto& s : pk.sites) {
        std::cout << "  " << s.id << (s.name.empty() || s.name == s.id ? "" : "  (" + s.name + ")");
        for (const auto& l : logins) {
            const std::string h = pwd::host_of(l.url);
            if (!h.empty() && (h == s.id || (h.size() > s.id.size() && h.compare(h.size() - s.id.size() - 1, s.id.size() + 1, "." + s.id) == 0))) {
                std::cout << "  -- in Passwords: " << l.title << " [" << pwd::describe(l.protection) << "]";
                break;
            }
        }
        std::cout << "\n";
    }
    for (auto& l : logins) l.wipe();
    return 0;
}

int fido_set_pin(const Args& a) {
    auto lib = fid::Library::load();
    const auto d = fido_pick(lib->devices(), a);
    if (d.pin_set) throw std::runtime_error("this YubiKey has a FIDO2 PIN already -- Samson only sets a first one");
    std::cerr << "A FIDO2 PIN (4 to 63 characters) -- websites ask for it with passkeys. It is NOT the PIV PIN\n"
                 "Samson seals with; you may make it the same. Eight wrong tries block it.\n";
    v::Secret p1 = read_secret("New FIDO2 PIN: ");
    v::Secret p2 = read_secret("Again: ");
    const bool same = p1.size() == p2.size() && std::memcmp(p1.data(), p2.data(), p1.size()) == 0;
    p2.wipe();
    if (!same) { p1.wipe(); throw std::runtime_error("the two did not match -- nothing changed"); }
    lib->set_pin(d.path, p1);
    p1.wipe();
    std::cout << "FIDO2 PIN set\n";
    return 0;
}

int usage() {
    std::cerr <<
        "samson-cli keys list | add-recovery | add-yubikey --serial N [--label L] | remove FP | test [--recovery] | yubikeys | setup --serial N --label L [--test-slot] | check | trust\n"
        "samson-cli seal FILE...\n"
        "samson-cli open FILE.smsn... [--recovery] [-o DIR]\n"
        "samson-cli inspect FILE.smsn...\n"
        "samson-cli archive init NAME --outbox DIR [--part-size 2G] SOURCE... | show NAME | create NAME\n"
        "samson-cli archive verify DIR [--deep] | list DIR [GLOB...] | restore DIR -o OUT [GLOB...]\n"
        "samson-cli container create FILE --size 10G | open FILE [--recovery] | close FILE|--all\n"
        "samson-cli container list | info FILE | add FILE | remove FILE | grow FILE --size 20G\n"
        "samson-cli hot status | seal PATH...\n"
        "samson-cli reset [--yes] [--second-home] [--recovery]   (s019: Start Over -- DESTRUCTIVE; a look without --yes)\n"
        "samson-cli catalog status | unlock [--for day|week|month] | lock | search WORD... | list | peek ID|NAME | scan DIR...\n"
        "samson-cli catalog check [--deep] [WORD...]   (s013: Health -- no key; --deep reads through with a YubiKey)\n"
        "samson-cli catalog spot [--count N]          (s016: the monthly spot check -- a few things read through, one PIN)\n"
        "samson-cli settings [get KEY | path]   (s014: Preferences, as the window saved them)\n"
        "samson-cli originals [review] | home [DIR|--clear] | mirror [--verify] | clean [--yes] | revised   (s014, M10)\n"
        "samson-cli originals trash | put-back NAME... | delete NAME... [--yes] | empty [--older DAYS] [--yes]   (Samson Trash)\n"
        "samson-cli originals file                 (s015) the originals container open: file what waits, and older ones\n"
        "samson-cli originals scan                 (s016) claim originals in seal-done by name; list what matches no seal\n"
        "samson-cli pw status | unlock [--recovery] | lock          (s020, M15: passwords -- 24 h or logout)\n"
        "samson-cli pw list [--trash] | search WORD... | show NAME|ID [--reveal] | history NAME|ID [--reveal]\n"
        "samson-cli pw add NAME [--user U] [--url U] [--group G] [--notes N] [--generate [--length N] [--no-symbols]]\n"
        "            [--protection password|password+key|passkey] [--keys \"5C NFC,5Ci\"] [--codes-stdin]\n"
        "samson-cli pw edit NAME|ID [the same, --password asks for a new one] | rm | restore | purge --yes\n"
        "samson-cli pw gen [--length N] [--no-symbols] | import FILE.csv   (KeePassXC's CSV export)\n"
        "samson-cli pw next      (s020: password-only logins at sites that take a YubiKey -- where to start)\n"
        "samson-cli fido list | passkeys [--device N] | set-pin [--device N]   (s020: the YubiKeys as security keys)\n"
        "global: --keyring PATH  --module PATH\n";
    return 2;
}

}  // namespace

int main(int argc, char** argv) {
    samson::keypin::install();   // s018: keyring integrity
    try {
        const Args a = parse(argc, argv);
        if (a.pos.empty()) return usage();
        Ctx c;
        c.keyring_path = a.flag("--keyring") ? fs::path(a.get("--keyring")) : v::Keyring::default_path();
        c.module_path = a.get("--module", p11::default_module());
        c.ring = v::Keyring::load(c.keyring_path);

        const std::string& cmd = a.pos[0];
        if (cmd == "keys") {
            const std::string sub = a.pos.size() > 1 ? a.pos[1] : "list";
            if (sub == "list") return keys_list(c);
            if (sub == "add-recovery") return keys_add_recovery(c, a);
            if (sub == "add-yubikey") return keys_add_yubikey(c, a);
            if (sub == "remove") return keys_remove(c, a);
            if (sub == "test") return keys_test(c, a);
            if (sub == "yubikeys") return keys_yubikeys(c);
            if (sub == "setup") return keys_setup(c, a);
            if (sub == "check") return keys_check(c);
            if (sub == "trust") return keys_trust(c);
            return usage();
        }
        if (cmd == "seal") return seal(c, a);
        if (cmd == "open") return open(c, a);
        if (cmd == "inspect") return inspect(c, a);
        if (cmd == "archive") {
            const std::string sub = a.pos.size() > 1 ? a.pos[1] : "";
            if (sub == "init") return archive_init(a);
            if (sub == "show") return archive_show(a);
            if (sub == "create") return archive_create(c, a);
            if (sub == "verify") return archive_verify(c, a);
            if (sub == "list") return archive_list(c, a);
            if (sub == "restore") return archive_restore(c, a);
            return usage();
        }
        if (cmd == "hot") {
            const std::string sub = a.pos.size() > 1 ? a.pos[1] : "status";
            if (sub == "status") return hot_status();
            if (sub == "seal") return hot_seal(c, a);
            return usage();
        }
        if (cmd == "catalog") {
            const std::string sub = a.pos.size() > 1 ? a.pos[1] : "status";
            if (sub == "status") return catalog_status(c);
            if (sub == "unlock") return catalog_unlock(c, a);
            if (sub == "lock") return catalog_lock();
            if (sub == "search") return catalog_search(c, a, false);
            if (sub == "list") return catalog_search(c, a, true);
            if (sub == "peek") return catalog_peek(c, a);
            if (sub == "check") return catalog_check(c, a);
            if (sub == "spot") return catalog_spot(c, a);
            if (sub == "scan") return catalog_scan(c, a);
            return usage();
        }
        if (cmd == "settings") { const int r = settings_cmd(a); return r == 2 ? usage() : r; }
        if (cmd == "reset") return reset_cmd(c, a);
        if (cmd == "fido") {
            const std::string sub = a.pos.size() > 1 ? a.pos[1] : "list";
            if (sub == "list") return fido_list();
            if (sub == "passkeys") return fido_passkeys(c, a);
            if (sub == "set-pin") return fido_set_pin(a);
            return usage();
        }
        if (cmd == "pw" || cmd == "passwords") {
            const std::string sub = a.pos.size() > 1 ? a.pos[1] : "status";
            if (sub == "status") return pw_status(c);
            if (sub == "unlock") return pw_unlock(c, a);
            if (sub == "lock") return pw_lock();
            if (sub == "list") return pw_list(c, a, false);
            if (sub == "search") return pw_list(c, a, true);
            if (sub == "show") return pw_show(c, a);
            if (sub == "add") return pw_add(c, a);
            if (sub == "edit") return pw_edit(c, a);
            if (sub == "rm" || sub == "restore" || sub == "purge") return pw_trash(c, a, sub);
            if (sub == "history") return pw_history(c, a);
            if (sub == "gen") return pw_gen(a);
            if (sub == "next") return pw_next(c, a);
            if (sub == "import") return pw_import(c, a);
            return usage();
        }
        if (cmd == "originals") {
            const std::string sub = a.pos.size() > 1 ? a.pos[1] : "review";
            if (sub == "review") return originals_review(c, a);
            if (sub == "home") return originals_home(a);
            if (sub == "mirror") return originals_mirror(a);
            if (sub == "clean") return originals_clean(c, a);
            if (sub == "revised") return originals_revised(c, a);
            if (sub == "scan") return originals_scan(c, a);
            if (sub == "file") return originals_file(c, a);
            if (sub == "trash") return originals_trash();
            if (sub == "put-back") return originals_put_back(a);
            if (sub == "delete") return originals_delete(a);
            if (sub == "empty") return originals_empty(a);
            return usage();
        }
        if (cmd == "container") {
            const std::string sub = a.pos.size() > 1 ? a.pos[1] : "list";
            if (sub == "create") return container_create(c, a);
            if (sub == "open") return container_open(c, a);
            if (sub == "close") return container_close(a);
            if (sub == "list") return container_list();
            if (sub == "info") return container_info(c, a);
            if (sub == "grow") return container_grow(a);
            if (sub == "add") return container_add(a, true);
            if (sub == "remove") return container_add(a, false);
            return usage();
        }
        return usage();
    } catch (const v::Error& e) {
        std::cerr << "samson: " << e.what() << " [" << v::errc_name(e.code()) << "]\n";
        return 1;
    } catch (const std::exception& e) {
        std::cerr << "samson: " << e.what() << "\n";
        return 2;
    }
}
