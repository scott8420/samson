// samson_vault_selftest -- the vault, exercised headless.
//
//   KATs      HKDF (RFC 5869), HMAC (RFC 4231), AES-256-GCM (NIST) -- our
//             wrappers call OpenSSL correctly.
//   keys      ECDH agrees both ways; PEM / SEC1 round trips; bad points refused.
//   policy    two YubiKeys + recovery, or no seal.
//   seal/open every chunk-boundary size, every one of the three keys.
//   tamper    each failure mode lands on its own error code.
//   files     fail closed: no output, no .part, 0600 on success.
//   vectors   the committed files in tests/vectors/ still open.
//
//   ./build/samson_vault_selftest

#include "vault/Crypto.hpp"
#include "vault/Error.hpp"
#include "vault/Format.hpp"
#include "vault/Seal.hpp"
#include "vault/Keyring.hpp"
#include "vault/Recovery.hpp"
#include "vault/Piv.hpp"

#include <json.hpp>

#include <sys/stat.h>

#include <filesystem>
#include <fstream>
#include <cctype>
#include <functional>
#include <iostream>
#include <sstream>

namespace v = samson::vault;
namespace fs = std::filesystem;
using v::Bytes;
using v::Errc;

namespace {
int g_pass = 0, g_fail = 0;
void check(const std::string& name, bool ok, const std::string& detail = "") {
    if (ok) { ++g_pass; std::cout << "  PASS  " << name; }
    else    { ++g_fail; std::cout << "  FAIL  " << name; }
    if (!detail.empty()) std::cout << "  (" << detail << ")";
    std::cout << "\n";
}

Bytes unhex(const std::string& h) {
    Bytes b;
    for (std::size_t i = 0; i + 1 < h.size(); i += 2) b.push_back(static_cast<std::uint8_t>(std::stoi(h.substr(i, 2), nullptr, 16)));
    return b;
}
std::string hex(const Bytes& b) { return v::hex_encode(b); }
std::string hex(const v::Secret& s) { return v::hex_encode(s.data(), s.size()); }

// Expect fn to throw vault::Error with code c.
void expect_err(const std::string& name, Errc c, const std::function<void()>& fn) {
    try { fn(); check(name, false, "no error"); }
    catch (const v::Error& e) {
        check(name, e.code() == c, std::string("got ") + v::errc_name(e.code()) + ": " + e.what());
    } catch (const std::exception& e) { check(name, false, std::string("other exception: ") + e.what()); }
}

std::string plain(std::size_t n) {
    std::string s(n, '\0');
    for (std::size_t i = 0; i < n; ++i) s[i] = static_cast<char>((i * 31 + 7) % 251);
    return s;
}

std::string seal(const std::string& pt, const std::vector<v::Recipient>& rs) {
    std::istringstream in(pt);
    std::ostringstream out;
    v::seal_stream(in, out, rs);
    return out.str();
}
std::string open(const std::string& ct, const std::vector<const v::Identity*>& ids) {
    std::istringstream in(ct);
    std::ostringstream out;
    v::open_stream(in, out, ids);
    return out.str();
}
std::string slurp(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(f), {});
}
// Offset where the payload starts (after magic, header line, MAC, nonce).
std::size_t payload_at(const std::string& ct) {
    return ct.find('\n', v::format::kMagicLen) + 1 + v::format::kMacLen + v::format::kPayloadNonce;
}
}  // namespace

int main() {
    std::cout << "samson_vault_selftest\n";

    // ── encodings ───────────────────────────────────────────────────────────
    std::cout << "\n-- encodings --\n";
    {
        bool rt = true;
        for (std::size_t n = 0; n < 70; ++n) {
            Bytes b = v::crypto::random_bytes(n), d;
            rt = rt && v::b64_decode(v::b64_encode(b), d) && d == b;
        }
        check("b64: round trip 0..69 bytes", rt);
        check("b64: RFC 4648 'foobar'", v::b64_encode(v::to_bytes("foobar")) == "Zm9vYmFy" &&
                                         v::b64_encode(v::to_bytes("fo")) == "Zm8=");
        Bytes d;
        check("b64: rejects missing padding", !v::b64_decode("Zm8", d));
        check("b64: rejects whitespace", !v::b64_decode("Zm9v YmFy", d));
        check("b64: rejects non-canonical pad bits", !v::b64_decode("Zm9=", d));
        check("b64: rejects data after '='", !v::b64_decode("Zg==Zg==", d));
    }

    // ── KATs ────────────────────────────────────────────────────────────────
    std::cout << "\n-- known answers --\n";
    {
        const Bytes ikm(22, 0x0b);
        const Bytes salt = unhex("000102030405060708090a0b0c");
        const Bytes info = unhex("f0f1f2f3f4f5f6f7f8f9");
        auto okm = v::crypto::hkdf_sha256(ikm.data(), ikm.size(), salt,
                                          std::string(info.begin(), info.end()), 42);
        check("HKDF-SHA256: RFC 5869 case 1",
              hex(okm) == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");

        v::Secret key(reinterpret_cast<const std::uint8_t*>("Jefe"), 4);
        const std::string msg = "what do ya want for nothing?";
        check("HMAC-SHA256: RFC 4231 case 2",
              hex(v::crypto::hmac_sha256(key, reinterpret_cast<const std::uint8_t*>(msg.data()), msg.size())) ==
              "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

        v::Secret k0(32);
        const std::uint8_t iv[12] = {};
        check("AES-256-GCM: NIST empty tag",
              hex(v::crypto::gcm_seal(k0, iv, nullptr, 0)) == "530f8afbc74536b9a963b4f1c4cb738b");
        const Bytes z16(16, 0);
        const Bytes ct = v::crypto::gcm_seal(k0, iv, z16.data(), z16.size());
        check("AES-256-GCM: NIST 16 zero bytes",
              hex(ct) == "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919");
        v::Secret back;
        check("AES-256-GCM: opens", v::crypto::gcm_open(k0, iv, ct.data(), ct.size(), back) && back.size() == 16);
        Bytes bad = ct; bad[3] ^= 1;
        check("AES-256-GCM: tampered fails", !v::crypto::gcm_open(k0, iv, bad.data(), bad.size(), back));
    }

    // ── keys ────────────────────────────────────────────────────────────────
    std::cout << "\n-- keys --\n";
    auto a = v::SoftwareKey::generate();
    auto b = v::SoftwareKey::generate();
    auto r = v::SoftwareKey::generate();
    auto stranger = v::SoftwareKey::generate();
    {
        check("ECDH agrees both ways", hex(a->ecdh(b->public_key())) == hex(b->ecdh(a->public_key())));
        check("public key is 33-byte compressed", a->public_key().sec1().size() == 33);
        auto a2 = v::SoftwareKey::from_pem(a->to_pem());
        check("PEM round trip keeps the key", a2->public_key() == a->public_key() &&
              hex(a2->ecdh(b->public_key())) == hex(a->ecdh(b->public_key())));
        check("fingerprint is 8 bytes, stable", a->public_key().fingerprint().size() == 8 &&
              a->public_key().fingerprint() == a2->public_key().fingerprint());
        // x = 1 has no point on P-256 (x = 0 does -- checked with Python, s002).
        Bytes junk(33, 0); junk[0] = 0x02; junk[32] = 0x01;
        expect_err("rejects a point not on the curve", Errc::BadHeader,
                   [&] { (void)v::PublicKey::from_sec1(junk); });
        expect_err("rejects wrong length", Errc::BadHeader,
                   [&] { (void)v::PublicKey::from_sec1(Bytes(20, 2)); });
        expect_err("rejects a non-PEM private key", Errc::NoKey, [&] { (void)v::SoftwareKey::from_pem("nope"); });
    }

    const std::vector<v::Recipient> rs = {
        {v::KeyKind::Piv, a->public_key(), "a"},
        {v::KeyKind::Piv, b->public_key(), "b"},
        {v::KeyKind::Recovery, r->public_key(), "r"}};

    // ── policy ──────────────────────────────────────────────────────────────
    std::cout << "\n-- policy --\n";
    {
        bool ok = true;
        try { v::check_policy(rs); } catch (...) { ok = false; }
        check("two YubiKeys + recovery passes", ok);
        expect_err("no recovery key: refused", Errc::Policy,
                   [&] { v::check_policy({rs[0], rs[1]}); });
        expect_err("one YubiKey + recovery: refused", Errc::Policy,
                   [&] { v::check_policy({rs[0], rs[2]}); });
        expect_err("same key twice: refused", Errc::Policy,
                   [&] { v::check_policy({rs[0], rs[0], rs[2]}); });
        expect_err("seal_stream enforces it too", Errc::Policy, [&] { (void)seal("x", {rs[0]}); });
    }

    // ── seal / open ─────────────────────────────────────────────────────────
    std::cout << "\n-- seal / open --\n";
    for (std::size_t n : {std::size_t{0}, std::size_t{1}, std::size_t{65535}, std::size_t{65536},
                          std::size_t{65537}, std::size_t{131072}, std::size_t{200000}}) {
        const std::string pt = plain(n);
        const std::string ct = seal(pt, rs);
        bool each = true;
        for (const v::Identity* id : {static_cast<v::Identity*>(a.get()), static_cast<v::Identity*>(b.get()),
                                      static_cast<v::Identity*>(r.get())})
            each = each && open(ct, {id}) == pt;
        const std::size_t chunks = n == 0 ? 1 : (n + 65535) / 65536;
        check("size " + std::to_string(n) + ": opens with each of the 3 keys", each);
        check("size " + std::to_string(n) + ": " + std::to_string(chunks) + " chunk(s) on disk",
              ct.size() - payload_at(ct) == n + 16 * chunks);
    }
    {
        const std::string pt = plain(100);
        check("two seals of the same file differ", seal(pt, rs) != seal(pt, rs));
        expect_err("a stranger's key: no-key", Errc::NoKey, [&] { (void)open(seal(pt, rs), {stranger.get()}); });
        check("stranger listed first, right key second: opens", open(seal(pt, rs), {stranger.get(), b.get()}) == pt);
        std::istringstream in(seal(pt, rs));
        auto info = v::inspect(in);
        check("inspect: 3 stanzas, types and fingerprints",
              info.size() == 3 && info[0].type == "piv-p256" && info[2].type == "recovery-p256" &&
              info[1].fp_hex == b->public_key().fingerprint_hex());
    }

    // ── push-model sealer (s004) ────────────────────────────────────────────
    std::cout << "\n-- SealWriter / OpenReader --\n";
    {
        auto run = [&](const std::string& pt, const std::vector<std::size_t>& pieces) {
            std::ostringstream out;
            v::SealWriter w(out, rs);
            std::size_t at = 0, k = 0;
            while (at < pt.size()) {
                const std::size_t n = std::min(pieces[k++ % pieces.size()], pt.size() - at);
                w.write(reinterpret_cast<const std::uint8_t*>(pt.data() + at), n);
                at += n;
            }
            w.write(nullptr, 0);
            w.finish();
            return out.str();
        };
        const std::string p1 = plain(200000);
        check("1-byte writes", open(run(plain(70000), {1}), {a.get()}) == plain(70000));
        check("exact 64 KiB writes, full last chunk", open(run(plain(131072), {65536}), {b.get()}) == plain(131072));
        check("odd-size writes", open(run(p1, {7, 65537, 3, 100000}), {r.get()}) == p1);
        check("same chunk layout as seal_stream", run(p1, {12345}).size() == seal(p1, rs).size());
        std::istringstream in(seal(p1, rs));
        v::OpenReader rd(in, {a.get()});
        std::string got;
        std::uint8_t buf[1000];
        while (std::size_t n = rd.read(buf, sizeof buf)) got.append(reinterpret_cast<char*>(buf), n);
        check("OpenReader in 1000-byte reads", got == p1);
        check("OpenReader: read after the end is 0", rd.read(buf, sizeof buf) == 0);
        std::ostringstream o2;
        { v::SealWriter w(o2, rs); w.write(reinterpret_cast<const std::uint8_t*>("x"), 1); }   // no finish()
        expect_err("SealWriter without finish(): unopenable (truncated)", Errc::Truncated, [&] { (void)open(o2.str(), {a.get()}); });
    }

    // ── tamper ──────────────────────────────────────────────────────────────
    std::cout << "\n-- tamper --\n";
    {
        const std::string pt = plain(131072);       // two full chunks
        const std::string ct = seal(pt, rs);
        const std::size_t p0 = payload_at(ct);
        auto opens = [&](const std::string& c) { return open(c, {b.get()}); };

        std::string t = ct; t[p0 + 100] ^= 1;
        expect_err("flip a payload byte (chunk 0): corrupt", Errc::Corrupt, [&] { opens(t); });
        t = ct; t[p0 + 65552 + 9] ^= 1;
        expect_err("flip a payload byte (chunk 1): corrupt", Errc::Corrupt, [&] { opens(t); });
        expect_err("cut at a chunk boundary: truncated", Errc::Truncated,
                   [&] { opens(ct.substr(0, p0 + 65552)); });
        expect_err("cut mid-chunk: corrupt", Errc::Corrupt, [&] { opens(ct.substr(0, ct.size() - 7)); });
        expect_err("cut inside the last tag: corrupt", Errc::Corrupt, [&] { opens(ct.substr(0, ct.size() - 1)); });
        expect_err("no payload at all: truncated", Errc::Truncated, [&] { opens(ct.substr(0, p0)); });
        expect_err("bytes appended: trailing-data", Errc::TrailingData, [&] { opens(ct + "extra"); });
        t = ct.substr(0, p0) + ct.substr(p0 + 65552) + ct.substr(p0, 65552);
        expect_err("chunks swapped: corrupt", Errc::Corrupt, [&] { opens(t); });

        // Header: change stanza 0's wk; opening with key b (stanza 1) must
        // still catch it -- the MAC covers every stanza.
        t = ct;
        const std::size_t w = t.find("\"wk\":\"") + 6;
        t[w] = t[w] == 'A' ? 'B' : 'A';
        expect_err("edit another key's stanza: header-mac", Errc::HeaderMac, [&] { opens(t); });
        t = ct; t[ct.find('\n', 9) + 5] ^= 1;
        expect_err("flip a MAC byte: header-mac", Errc::HeaderMac, [&] { opens(t); });
        t = ct; t[ct.find('\n', 9) + 1 + 32 + 3] ^= 1;
        expect_err("flip the payload nonce: corrupt", Errc::Corrupt, [&] { opens(t); });
        t = ct; t[7] = '2';
        expect_err("SAMSON/2: bad-version", Errc::BadVersion, [&] { opens(t); });
        expect_err("not a Samson file", Errc::NotSamson, [&] { opens("%PDF-1.7 hello"); });
        expect_err("header without its newline: truncated", Errc::Truncated,
                   [&] { opens(ct.substr(0, 40)); });
        t = ct; t.replace(t.find("\"v\":1"), 5, "\"v\":7");
        expect_err("v:7 inside the header: bad-version", Errc::BadVersion, [&] { opens(t); });
        expect_err("garbage header JSON: bad-header", Errc::BadHeader,
                   [&] { opens(std::string("SAMSON/1\n{nope\n") + std::string(48, 'x')); });

        auto st = v::format::parse_header(R"({"v":1,"stanzas":[{"t":"future-x"},)"
                                          R"({"t":"piv-p256","fp":"0011223344556677","epk":")" +
                                          v::b64_encode(a->public_key().sec1()) + R"(","wk":")" +
                                          v::b64_encode(Bytes(48, 1)) + R"("}]})");
        check("unknown stanza type is kept for skipping", st.size() == 2 && st[0].type == "future-x");
    }

    // ── files: fail closed ──────────────────────────────────────────────────
    std::cout << "\n-- files --\n";
    {
        const fs::path dir = fs::temp_directory_path() / "samson_vault_selftest";
        fs::remove_all(dir);
        fs::create_directories(dir);
        const std::string pt = plain(70000);
        std::ofstream(dir / "taxes.pdf", std::ios::binary) << pt;

        v::seal_file(dir / "taxes.pdf", dir / "taxes.pdf.smsn", rs);
        check("seal_file writes the sealed file", fs::exists(dir / "taxes.pdf.smsn"));
        v::open_file(dir / "taxes.pdf.smsn", dir / "out.pdf", {a.get()});
        check("open_file round trips", slurp(dir / "out.pdf") == pt);
        struct stat sb{};
        ::stat((dir / "out.pdf").c_str(), &sb);
        check("opened file is 0600", (sb.st_mode & 0777) == 0600);
        expect_err("refuses to overwrite", Errc::Io,
                   [&] { v::open_file(dir / "taxes.pdf.smsn", dir / "out.pdf", {a.get()}); });

        expect_err("wrong key: no-key", Errc::NoKey,
                   [&] { v::open_file(dir / "taxes.pdf.smsn", dir / "nope.pdf", {stranger.get()}); });
        check("wrong key: no output, no .part",
              !fs::exists(dir / "nope.pdf") && !fs::exists(dir / "nope.pdf.part"));

        const std::string ct = slurp(dir / "taxes.pdf.smsn");
        std::ofstream(dir / "cut.smsn", std::ios::binary) << ct.substr(0, payload_at(ct) + 65552);
        expect_err("truncated file: truncated", Errc::Truncated,
                   [&] { v::open_file(dir / "cut.smsn", dir / "cut.pdf", {a.get()}); });
        check("truncated file: chunk 0 was good, still no output",
              !fs::exists(dir / "cut.pdf") && !fs::exists(dir / "cut.pdf.part"));

        expect_err("policy refused before any file is made", Errc::Policy,
                   [&] { v::seal_file(dir / "taxes.pdf", dir / "weak.smsn", {rs[0]}); });
        check("policy refusal: no output", !fs::exists(dir / "weak.smsn") && !fs::exists(dir / "weak.smsn.part"));
        expect_err("same file in and out: refused", Errc::Io,
                   [&] { v::seal_file(dir / "taxes.pdf", dir / "taxes.pdf", rs); });

        // s009: seal + prove (the hot folder's path; rung 1 of the ladder).
        v::seal_file_proved(dir / "taxes.pdf", dir / "proved.smsn", rs);
        check("proved seal: written, no .part", fs::exists(dir / "proved.smsn") && !fs::exists(dir / "proved.smsn.part"));
        v::open_file(dir / "proved.smsn", dir / "proved.pdf", {r.get()});
        check("proved seal: the paper key opens it to the original", slurp(dir / "proved.pdf") == pt);
        std::ofstream(dir / "empty.txt", std::ios::binary).close();
        v::seal_file_proved(dir / "empty.txt", dir / "empty.smsn", rs);
        v::open_file(dir / "empty.smsn", dir / "empty.out", {a.get()});
        check("proved seal: an empty file", fs::exists(dir / "empty.out") && fs::file_size(dir / "empty.out") == 0);
        {
            v::Secret fk;
            std::ostringstream os;
            { v::SealWriter w(os, rs, {}, &fk); w.write(reinterpret_cast<const std::uint8_t*>(pt.data()), pt.size()); w.finish(); }
            check("kept file key is 32 bytes", fk.size() == 32);
            std::istringstream is(os.str());
            v::OpenReader rd(is, fk);
            std::string back(pt.size() + 10, '\0');
            const std::size_t n = rd.read(reinterpret_cast<std::uint8_t*>(back.data()), back.size());
            check("open with the kept file key: same bytes", n == pt.size() && back.substr(0, n) == pt);
            v::Secret other(32);
            expect_err("open with a different file key: header MAC fails", Errc::HeaderMac,
                       [&] { std::istringstream i2(os.str()); v::OpenReader r2(i2, other); });
        }
        expect_err("proved seal: policy still refused", Errc::Policy,
                   [&] { v::seal_file_proved(dir / "taxes.pdf", dir / "weak2.smsn", {rs[0], rs[2]}); });
        fs::remove_all(dir);
    }

    // ── recovery code (s003) ────────────────────────────────────────────────
    std::cout << "\n-- recovery code --\n";
    {
        auto k = v::SoftwareKey::generate();
        const std::string code = v::recovery::encode(*k);
        check("56 chars in 14 groups of 4", code.size() == 56 + 13 && code[4] == ' ' && code[64] == ' ');
        auto back = v::recovery::decode(code);
        check("decodes to the same key", back->public_key() == k->public_key());
        std::string sloppy;
        for (char c : code) sloppy += c == ' ' ? '-' : static_cast<char>(std::tolower(c));
        for (auto& c : sloppy) if (c == 'o') c = '0'; else if (c == 'i') c = '1'; else if (c == 'b') c = '8';
        check("forgives case, dashes, 0/1/8 for O/I/B",
              v::recovery::decode(sloppy)->public_key() == k->public_key());
        // Every single-character substitution, at every position, is caught.
        int caught = 0, total = 0;
        static const std::string alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        for (std::size_t i = 0; i < code.size(); ++i) {
            if (code[i] == ' ') continue;
            const char sub = alpha[(alpha.find(code[i]) + 7) % 32];
            std::string t = code; t[i] = sub; ++total;
            try { (void)v::recovery::decode(t); } catch (const v::Error& e) { caught += e.code() == Errc::Recovery; }
        }
        check("every 1-char typo caught (" + std::to_string(caught) + "/" + std::to_string(total) + ")",
              caught == total && total == 56);
        expect_err("short code: recovery", Errc::Recovery, [&] { (void)v::recovery::decode(code.substr(0, 60)); });
        expect_err("letter not in the alphabet: recovery", Errc::Recovery,
                   [&] { std::string t = code; t[0] = '9'; (void)v::recovery::decode(t); });

        auto s = k->to_scalar();
        check("scalar round trip", v::SoftwareKey::from_scalar(s)->public_key() == k->public_key());
        expect_err("scalar 0 refused", Errc::Recovery, [&] { (void)v::SoftwareKey::from_scalar(v::Secret(32)); });
        const Bytes n = unhex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
        expect_err("scalar = n refused", Errc::Recovery,
                   [&] { (void)v::SoftwareKey::from_scalar(v::Secret(n.data(), 32)); });
        const Bytes u = k->public_key().uncompressed();
        check("uncompressed point: 65 bytes, same key", u.size() == 65 && u[0] == 4 &&
              v::PublicKey::from_sec1(u) == k->public_key());
        // A sealed file opens with the paper key the same as with the original.
        std::vector<v::Recipient> rr = {rs[0], rs[1], {v::KeyKind::Recovery, k->public_key(), "paper"}};
        check("seal -> open with the decoded paper key", open(seal("paper", rr), {back.get()}) == "paper");
    }

    // ── keyring (s003) ──────────────────────────────────────────────────────
    std::cout << "\n-- keyring --\n";
    {
        const fs::path dir = fs::temp_directory_path() / "samson_keyring_selftest";
        fs::remove_all(dir);
        const fs::path p = dir / "sub" / "keyring.json";
        check("missing keyring loads empty", v::Keyring::load(p).entries().empty());
        v::Keyring kr;
        kr.add({v::KeyKind::Piv, "5C NFC", "10000001", a->public_key(), "2026-10-11"});
        kr.add({v::KeyKind::Piv, "5Ci", "10000002", b->public_key(), "2026-10-11"});
        kr.add({v::KeyKind::Recovery, "Paper", "", r->public_key(), "2026-10-11"});
        expect_err("duplicate key refused", Errc::Keyring,
                   [&] { kr.add({v::KeyKind::Piv, "again", "1", a->public_key(), ""}); });
        kr.save(p);
        struct stat sb{};
        ::stat(p.c_str(), &sb);
        check("saved 0600, parent dirs made", (sb.st_mode & 0777) == 0600);
        auto k2 = v::Keyring::load(p);
        check("round trip: 3 entries, same keys, labels, serials",
              k2.entries().size() == 3 && k2.entries()[1].serial == "10000002" &&
              k2.entries()[2].kind == v::KeyKind::Recovery && k2.find(b->public_key()) &&
              k2.find(b->public_key())->label == "5Ci");
        bool okp = true;
        try { v::check_policy(k2.recipients()); } catch (...) { okp = false; }
        check("its recipients meet the policy", okp);
        std::string txt = slurp(p);
        const auto at = txt.find(a->public_key().fingerprint_hex());
        txt[at] = txt[at] == '0' ? '1' : '0';
        std::ofstream(p) << txt;
        expect_err("edited fingerprint is caught", Errc::Keyring, [&] { (void)v::Keyring::load(p); });
        std::ofstream(p) << "{oops";
        expect_err("malformed keyring: keyring", Errc::Keyring, [&] { (void)v::Keyring::load(p); });
        check("remove by fingerprint", kr.remove(b->public_key().fingerprint_hex()) && kr.entries().size() == 2);
        fs::remove_all(dir);
    }

    // ── committed vectors ───────────────────────────────────────────────────
    std::cout << "\n-- vectors (" SAMSON_VECTORS_DIR ") --\n";
    {
        const fs::path dir = SAMSON_VECTORS_DIR;
        if (!fs::exists(dir / "manifest.json")) {
            check("vectors present", false, "run samson_vectorgen once");
        } else {
            auto m = nlohmann::json::parse(slurp(dir / "manifest.json"));
            std::vector<std::unique_ptr<v::SoftwareKey>> keys;
            for (const auto& k : m["keys"]) {
                keys.push_back(v::SoftwareKey::from_pem(slurp(dir / k["file"].get<std::string>())));
                check("key " + k["file"].get<std::string>() + " fingerprint matches",
                      keys.back()->public_key().fingerprint_hex() == k["fp"].get<std::string>());
            }
            for (const auto& vec : m["vectors"]) {
                const std::string ct = slurp(dir / vec["file"].get<std::string>());
                bool all = true;
                std::string why;
                for (const auto& k : keys) {
                    std::string pt;
                    try { pt = open(ct, {k.get()}); }
                    catch (const v::Error& e) { all = false; why = e.what(); continue; }
                    const Bytes h = v::crypto::sha256(reinterpret_cast<const std::uint8_t*>(pt.data()), pt.size());
                    all = all && pt.size() == vec["size"].get<std::size_t>() &&
                          hex(h) == vec["sha256"].get<std::string>() && pt == plain(pt.size());
                }
                check(vec["file"].get<std::string>() + " opens with all 3 keys, sha256 matches", all, why);
            }
        }
    }

    // ── PIV metadata (s008): what GET METADATA's TLV says, parsed ─────────
    {
        namespace piv = samson::vault::piv;
        // PIN, factory default, 3 of 3 tries left.
        const std::uint8_t pin[] = {0x01, 0x01, 0xff, 0x05, 0x01, 0x01, 0x06, 0x02, 0x03, 0x03};
        auto m = piv::parse_metadata(pin, sizeof pin);
        check("piv: PIN metadata default=yes, 3/3", m.is_default == piv::Tri::Yes && m.retries.total == 3 &&
                                                         m.retries.left == 3);
        // Management key, AES-192, changed.
        const std::uint8_t mgm[] = {0x01, 0x01, 0x0a, 0x02, 0x02, 0x00, 0x01, 0x05, 0x01, 0x00};
        m = piv::parse_metadata(mgm, sizeof mgm);
        check("piv: mgm metadata AES-192, default=no", m.algorithm == 0x0a && m.is_default == piv::Tri::No &&
                                                            m.touch_policy == 1);
        // A slot-9d key: P-256, PIN once, touch cached, generated; point inside 0x86.
        auto k = v::SoftwareKey::generate();
        const Bytes pt = k->public_key().uncompressed();
        std::vector<std::uint8_t> d = {0x01, 0x01, 0x11, 0x02, 0x02, 0x02, 0x03, 0x03, 0x01, 0x01,
                                       0x04, static_cast<std::uint8_t>(pt.size() + 2), 0x86,
                                       static_cast<std::uint8_t>(pt.size())};
        d.insert(d.end(), pt.begin(), pt.end());
        m = piv::parse_metadata(d.data(), d.size());
        check("piv: 9d metadata P-256, ONCE/CACHED, generated, point unwrapped",
              m.algorithm == 0x11 && m.pin_policy == 2 && m.touch_policy == 3 && m.origin == 1 &&
              v::PublicKey::from_sec1(Bytes(m.pubkey.begin(), m.pubkey.end())) == k->public_key());
        const std::uint8_t cut[] = {0x06, 0x02, 0x03};
        expect_err("piv: truncated metadata refused", Errc::Token, [&] { piv::parse_metadata(cut, sizeof cut); });
        expect_err("piv: a missing libykpiv is a plain error", Errc::Token,
                   [] { piv::Library::load("/nonexistent/libykpiv.so.2"); });
    }

    std::cout << "-----------------------------------------------\n"
              << g_pass << " pass / " << g_fail << " fail\n";
    return g_fail == 0 ? 0 : 1;
}
