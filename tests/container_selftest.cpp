// Container selftest (M5, s007) -- the file half, headless: libcryptsetup on
// a regular file, software keys standing in for the YubiKeys and the paper.
// The udisks half needs a running udisks and a seat; it is proven on Scott's
// machine (HANDOFF W-steps), not here.
//
// Also checks the by-hand recovery path with the real cryptsetup tool when it
// is installed: the key unsealed from the token opens the keyslot.

#include "container/Container.hpp"

#include "vault/Crypto.hpp"
#include "vault/Error.hpp"
#include "vault/Seal.hpp"

#include <libcryptsetup.h>

#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>

namespace c = samson::container;
namespace v = samson::vault;
namespace fs = std::filesystem;

namespace {

int g_pass = 0, g_fail = 0;

void check(const std::string& name, bool ok, const std::string& detail = "") {
    if (ok) ++g_pass; else ++g_fail;
    std::cout << (ok ? "  ok    " : "  FAIL  ") << name;
    if (!ok && !detail.empty()) std::cout << "  -- " << detail;
    std::cout << "\n";
}

template <class F>
void throws_vault(const std::string& name, v::Errc code, F fn) {
    try { fn(); check(name, false, "no error"); }
    catch (const v::Error& e) { check(name, e.code() == code, std::string(v::errc_name(e.code())) + ": " + e.what()); }
    catch (const std::exception& e) { check(name, false, std::string("other: ") + e.what()); }
}

template <class F>
void throws_box(const std::string& name, c::Error::Kind k, F fn) {
    try { fn(); check(name, false, "no error"); }
    catch (const c::Error& e) { check(name, e.kind() == k, std::string("kind ") + std::to_string(int(e.kind())) + ": " + e.what()); }
    catch (const std::exception& e) { check(name, false, std::string("other: ") + e.what()); }
}

std::string token_json(const fs::path& f) {
    crypt_device* cd = nullptr;
    if (crypt_init(&cd, f.c_str()) < 0) return "";
    std::string out;
    if (crypt_load(cd, CRYPT_LUKS2, nullptr) >= 0)
        for (int id = 0; id < 32; ++id) {
            const char* js = nullptr;
            if (crypt_token_json_get(cd, id, &js) >= 0 && js && std::string(js).find("\"samson\"") != std::string::npos) { out = js; break; }
        }
    crypt_free(cd);
    return out;
}

bool same_bytes(const v::Secret& a, const v::Secret& b) {
    return a.size() == b.size() && std::equal(a.data(), a.data() + a.size(), b.data());
}

}  // namespace

int main() {
    // Quiet libcryptsetup's own logging (it writes to stderr by default).
    crypt_set_log_callback(nullptr, [](int, const char*, void*) {}, nullptr);

    char tmpl[] = "/tmp/samson_ctest_XXXXXX";
    const char* d = mkdtemp(tmpl);
    if (!d) { std::cerr << "mkdtemp failed\n"; return 1; }
    const fs::path dir = d;

    auto yk_a = v::SoftwareKey::generate();
    auto yk_b = v::SoftwareKey::generate();
    auto paper = v::SoftwareKey::generate();
    auto stranger = v::SoftwareKey::generate();
    const std::vector<v::Recipient> rs = {
        {v::KeyKind::Piv, yk_a->public_key(), "A"},
        {v::KeyKind::Piv, yk_b->public_key(), "B"},
        {v::KeyKind::Recovery, paper->public_key(), "Paper"},
    };

    std::cout << "sizes and names\n";
    check("parse 10G", c::parse_size("10G") == 10ull * 1024 * c::kMiB);
    check("parse 512M", c::parse_size("512M") == 512 * c::kMiB);
    check("parse 1.5G", c::parse_size("1.5G") == 1536 * c::kMiB);
    check("parse 2048 (MiB)", c::parse_size("2048") == 2048 * c::kMiB);
    check("parse 10GB", c::parse_size("10GB") == 10ull * 1024 * c::kMiB);
    check("parse nonsense -> 0", c::parse_size("ten") == 0 && c::parse_size("") == 0 && c::parse_size("-5G") == 0);
    check("label from stem", c::label_for("/x/Taxes 2025.samson") == "Taxes 2025");
    check("label trimmed to 16", c::label_for("/x/abcdefghijklmnopqrstuvwxyz.samson").size() == 16);
    check("label odd chars", c::label_for("/x/a:b.samson") == "a_b");

    std::cout << "create\n";
    const fs::path box = dir / "Taxes.samson";
    std::uint64_t last_done = 0, last_total = 0;
    v::Secret key;
    try {
        key = c::create(box, 40 * c::kMiB, rs, "2026-10-12",
                        [&](std::uint64_t dn, std::uint64_t t) { last_done = dn; last_total = t; }, nullptr);
        check("create returns a 32-byte key", key.size() == 32);
    } catch (const std::exception& e) { check("create", false, e.what()); }
    check("progress reached the end", last_total == 40 * c::kMiB && last_done == last_total);
    std::error_code ec;
    check("file is the asked size", fs::file_size(box, ec) == 40 * c::kMiB);
    check("file is private (0600)", (fs::status(box).permissions() & (fs::perms::group_all | fs::perms::others_all)) == fs::perms::none);
    check("looks like a container", c::looks_like_container(box));

    const std::string tj = token_json(box);
    check("token is in the header", !tj.empty());
    check("token names keyslot 0", tj.find("\"keyslots\":[\"0\"]") != std::string::npos);
    check("token has no plain key", tj.find("\"key\"") == std::string::npos);

    std::cout << "inspect + unseal\n";
    c::Info info;
    try { info = c::inspect(box); check("inspect", true); }
    catch (const std::exception& e) { check("inspect", false, e.what()); }
    check("created date carried", info.created == "2026-10-12");
    check("uuid present", info.uuid.size() == 36);
    check("data offset is 16 MiB", info.data_offset == 16 * c::kMiB);
    {
        crypt_device* cd = nullptr;
        std::string label;
        if (crypt_init(&cd, box.c_str()) >= 0 && crypt_load(cd, CRYPT_LUKS2, nullptr) >= 0 && crypt_get_label(cd))
            label = crypt_get_label(cd);
        if (cd) crypt_free(cd);
        check("LUKS label is samson-<uuid8> (unique /dev/mapper name)",
              label == "samson-" + info.uuid.substr(0, 8), label);
    }
    {
        std::istringstream in(std::string(info.seal.begin(), info.seal.end()));
        const auto st = v::inspect(in);
        int piv = 0, rec = 0;
        for (const auto& s : st) (s.type == "piv-p256" ? piv : rec)++;
        check("seal names 2 YubiKeys + 1 recovery", piv == 2 && rec == 1);
    }
    check("key fits keyslot", c::key_fits(box, key));
    for (auto [who, id] : {std::pair<const char*, const v::Identity*>{"YubiKey A", yk_a.get()},
                           {"YubiKey B", yk_b.get()}, {"paper", paper.get()}}) {
        try {
            v::Secret k = c::unseal(info, {id});
            check(std::string("unseal with ") + who, same_bytes(k, key));
        } catch (const std::exception& e) { check(std::string("unseal with ") + who, false, e.what()); }
    }
    throws_vault("a stranger's key cannot unseal", v::Errc::NoKey, [&] { c::unseal(info, {stranger.get()}); });
    {
        v::Secret wrong(32);
        v::crypto::random(wrong.data(), wrong.size());
        check("a wrong key does not fit", !c::key_fits(box, wrong));
    }

    std::cout << "refusals\n";
    throws_box("create over an existing file", c::Error::Kind::Exists,
               [&] { c::create(box, 40 * c::kMiB, rs, "x", nullptr, nullptr); });
    check("...and the existing file is untouched", c::looks_like_container(box));
    throws_box("create too small", c::Error::Kind::Size,
               [&] { c::create(dir / "tiny.samson", 8 * c::kMiB, rs, "x", nullptr, nullptr); });
    check("...leaves no file", !fs::exists(dir / "tiny.samson"));
    throws_vault("create to one YubiKey is refused (policy)", v::Errc::Policy,
                 [&] { c::create(dir / "weak.samson", 40 * c::kMiB, {rs[0], rs[2]}, "x", nullptr, nullptr); });
    check("...before any byte is written", !fs::exists(dir / "weak.samson"));
    {
        std::ofstream(dir / "plain.txt") << "hello";
        throws_box("inspect a plain file", c::Error::Kind::NotContainer, [&] { c::inspect(dir / "plain.txt"); });
        check("plain file is not a container", !c::looks_like_container(dir / "plain.txt"));
    }
    {
        // A LUKS2 file without a samson token (made by cryptsetup elsewhere).
        const fs::path other = dir / "other.img";
        crypt_device* cd = nullptr;
        { std::ofstream o(other, std::ios::binary); o.seekp(32 * c::kMiB - 1); o.put('\0'); }
        bool made = crypt_init(&cd, other.c_str()) >= 0;
        crypt_pbkdf_type pb{}; pb.type = CRYPT_KDF_PBKDF2; pb.hash = "sha256"; pb.iterations = 1000; pb.flags = CRYPT_PBKDF_NO_BENCHMARK;
        made = made && crypt_set_pbkdf_type(cd, &pb) >= 0 &&
               crypt_format(cd, CRYPT_LUKS2, "aes", "xts-plain64", nullptr, nullptr, 64, nullptr) >= 0 &&
               crypt_keyslot_add_by_volume_key(cd, 0, nullptr, 0, "pw", 2) >= 0;
        if (cd) crypt_free(cd);
        check("made a foreign LUKS2 file", made);
        throws_box("foreign LUKS2 is not a Samson container", c::Error::Kind::NotContainer, [&] { c::inspect(other); });
    }

    std::cout << "cancel\n";
    {
        std::atomic<bool> stop{false};
        const fs::path big = dir / "cancel.samson";
        throws_vault("cancel during the fill", v::Errc::Cancelled, [&] {
            c::create(big, 64 * c::kMiB, rs, "x",
                      [&](std::uint64_t dn, std::uint64_t) { if (dn >= 8 * c::kMiB) stop = true; }, &stop);
        });
        check("...leaves no file", !fs::exists(big));
    }

    std::cout << "grow\n";
    try {
        c::grow(box, 64 * c::kMiB, nullptr, nullptr);
        check("grow to 64 MiB", fs::file_size(box) == 64 * c::kMiB);
    } catch (const std::exception& e) { check("grow", false, e.what()); }
    check("after grow: key still fits", c::key_fits(box, key));
    try {
        v::Secret k = c::unseal(c::inspect(box), {paper.get()});
        check("after grow: paper still unseals", same_bytes(k, key));
    } catch (const std::exception& e) { check("after grow: paper still unseals", false, e.what()); }
    throws_box("shrink is refused", c::Error::Kind::Size, [&] { c::grow(box, 40 * c::kMiB, nullptr, nullptr); });
    {
        std::atomic<bool> stop{false};
        throws_vault("cancel a grow", v::Errc::Cancelled, [&] {
            c::grow(box, 128 * c::kMiB, [&](std::uint64_t dn, std::uint64_t) { if (dn >= 8 * c::kMiB) stop = true; }, &stop);
        });
        check("...puts the size back", fs::file_size(box) == 64 * c::kMiB);
        check("...and the key still fits", c::key_fits(box, key));
    }

    std::cout << "the list\n";
    {
        const fs::path lp = dir / "cfg" / "containers.json";
        c::List l = c::List::load(lp);
        check("missing list is empty", l.files().empty());
        check("add", l.add(box));
        check("add twice is refused", !l.add(dir / "." / "Taxes.samson"));
        l.add(dir / "b.samson");
        l.save(lp);
        c::List l2 = c::List::load(lp);
        check("save + load keeps order", l2.files().size() == 2 && l2.index_of(box) == 0);
        check("remove", l2.remove(box) && l2.files().size() == 1);
        l2.insert(0, box);
        check("insert (undo) restores the place", l2.index_of(box) == 0);
    }

    std::cout << "by-hand recovery (cryptsetup tool)\n";
    if (std::system("command -v cryptsetup >/dev/null 2>&1") == 0) {
        v::Secret k = c::unseal(c::inspect(box), {paper.get()});
        const fs::path kf = dir / "key.bin";
        { std::ofstream o(kf, std::ios::binary); o.write(reinterpret_cast<const char*>(k.data()), static_cast<std::streamsize>(k.size())); }
        const std::string cmd = "cryptsetup open --test-passphrase --key-file '" + kf.string() + "' '" + box.string() + "' 2>/dev/null";
        check("cryptsetup accepts the unsealed key", std::system(cmd.c_str()) == 0);
        fs::remove(kf);
    } else {
        std::cout << "  (skipped: no cryptsetup tool)\n";
    }

    fs::remove_all(dir, ec);
    std::cout << "\n" << g_pass << " pass / " << g_fail << " fail\n";
    return g_fail ? 1 : 0;
}
