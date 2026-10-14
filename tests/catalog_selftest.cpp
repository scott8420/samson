// samson_catalog_selftest -- the catalog (M8, s012), headless, software keys.
//   the catalog-p256 stanza and the policy around it; the catalog key (made
//   with public keys only, private half sealed); entries into the inbox;
//   merge into the in-RAM SQLite and the sealed db; search; scanned vs rich
//   entries; foreign / damaged entries set aside; scan of older files.
//   The GNOME Keyring lease is tested in tests/catalog_e2e.sh (real daemon).
//
//   ./build/samson_catalog_selftest

#include "catalog/Catalog.hpp"
#include "vault/Crypto.hpp"
#include "vault/Error.hpp"
#include "vault/Seal.hpp"

#include <fstream>
#include <functional>
#include <iostream>
#include <sstream>

namespace c = samson::catalog;
namespace v = samson::vault;
namespace fs = std::filesystem;
using v::Errc;

namespace {
int g_pass = 0, g_fail = 0;
void check(const std::string& name, bool ok, const std::string& detail = "") {
    if (ok) { ++g_pass; std::cout << "  PASS  " << name; }
    else    { ++g_fail; std::cout << "  FAIL  " << name; }
    if (!detail.empty()) std::cout << "  (" << detail << ")";
    std::cout << "\n";
}
void expect_err(const std::string& name, Errc code, const std::function<void()>& fn) {
    try { fn(); check(name, false, "no error"); }
    catch (const v::Error& e) { check(name, e.code() == code, std::string(v::errc_name(e.code())) + ": " + e.what()); }
    catch (const std::exception& e) { check(name, false, std::string("other: ") + e.what()); }
}
std::string slurp(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(f), {});
}
void put(const fs::path& p, const std::string& s) {
    fs::create_directories(p.parent_path());
    std::ofstream(p, std::ios::binary) << s;
}
std::size_t count_files(const fs::path& d, const std::string& suffix) {
    std::size_t n = 0;
    std::error_code ec;
    for (const auto& f : fs::directory_iterator(d, ec)) {
        const std::string s = f.path().filename().string();
        if (f.is_regular_file() && s.size() >= suffix.size() && s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0) ++n;
    }
    return n;
}
c::Entry file_entry(const std::string& name, const std::string& sealed) {
    c::Entry e;
    e.kind = "file";
    e.name = name;
    e.source = "/home/user/Documents/" + name;
    e.sealed = sealed;
    e.size = 1234;
    e.by = "cli";
    return e;
}
}  // namespace

int main() {
    std::cout << "samson_catalog_selftest\n";
    const fs::path T = fs::temp_directory_path() / "samson_catalog_selftest";
    fs::remove_all(T);
    fs::create_directories(T);
    const c::Paths P{T / "catalog"};

    auto ka = v::SoftwareKey::generate(), kb = v::SoftwareKey::generate(), kr = v::SoftwareKey::generate();
    const std::vector<v::Recipient> rs = {{v::KeyKind::Piv, ka->public_key(), "5C NFC"},
                                          {v::KeyKind::Piv, kb->public_key(), "5Ci"},
                                          {v::KeyKind::Recovery, kr->public_key(), "Paper"}};

    // ── the stanza and the policy ───────────────────────────────────────────
    std::cout << "stanza\n";
    {
        auto kc = v::SoftwareKey::generate();
        const v::Recipient cat{v::KeyKind::Catalog, kc->public_key(), "catalog"};
        check("stanza type name", std::string(v::stanza_type(v::KeyKind::Catalog)) == "catalog-p256");
        auto four = rs;
        four.push_back(cat);
        std::ostringstream os(std::ios::binary);
        std::istringstream in("catalog entry", std::ios::binary);
        v::seal_stream(in, os, four);
        const std::string sealed = os.str();
        std::istringstream h(sealed, std::ios::binary);
        const auto info = v::inspect(h);
        check("four stanzas, catalog last", info.size() == 4 && info[3].type == "catalog-p256" &&
                                                info[3].fp_hex == kc->public_key().fingerprint_hex());
        for (const auto& [label, id] : std::vector<std::pair<std::string, const v::Identity*>>{
                 {"catalog key", kc.get()}, {"a YubiKey", ka.get()}, {"the paper", kr.get()}}) {
            std::istringstream i2(sealed, std::ios::binary);
            std::ostringstream o2(std::ios::binary);
            v::open_stream(i2, o2, {id});
            check("opens with " + label, o2.str() == "catalog entry");
        }
        expect_err("2 YubiKeys + catalog (no paper) refused", Errc::Policy, [&] {
            std::ostringstream o;
            std::istringstream i("x");
            v::seal_stream(i, o, {rs[0], rs[1], cat});
        });
        expect_err("catalog alone refused", Errc::Policy, [&] {
            std::ostringstream o;
            std::istringstream i("x");
            v::seal_stream(i, o, {cat});
        });
    }

    // ── SealInfo: the plaintext hash taken while sealing ────────────────────
    std::cout << "seal info\n";
    {
        std::string body(200000, 'q');
        body += "end";
        put(T / "h" / "f.txt", body);
        const auto si = v::seal_file(T / "h" / "f.txt", T / "h" / "f.txt.smsn", rs);
        const auto want = v::crypto::sha256(reinterpret_cast<const std::uint8_t*>(body.data()), body.size());
        check("seal_file: bytes + sha256", si.bytes == body.size() && si.sha256 == want);
        const auto sp = v::seal_file_proved(T / "h" / "f.txt", T / "h" / "g.smsn", rs);
        check("seal_file_proved: bytes + sha256", sp.bytes == body.size() && sp.sha256 == want);
        put(T / "h" / "empty", "");
        const auto se = v::seal_file(T / "h" / "empty", T / "h" / "empty.smsn", rs);
        check("empty file: sha256 of nothing", se.bytes == 0 &&
                                                   v::hex_encode(se.sha256) ==
                                                       "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    // ── the catalog key ─────────────────────────────────────────────────────
    std::cout << "key\n";
    check("no key at first", !c::has_key(P));
    const fs::path e1 = c::record(P, file_entry("return.pdf", "/home/user/Samson/sealed/return.pdf.smsn"), rs);
    check("first record makes the key (no PIN)", c::has_key(P) && fs::exists(e1));
    const c::KeyFile K = c::load_key(P);
    auto kcat = c::open_key(K, {kr.get()});
    check("the paper opens the catalog key", kcat && kcat->public_key() == K.pub);
    {
        auto viayk = c::open_key(K, {kb.get()});
        check("a YubiKey opens it too", viayk->public_key() == K.pub);
        v::Secret d = kcat->to_scalar();
        const std::string keyfile = slurp(P.key());
        check("catalog-key.json holds no private scalar", keyfile.find(v::hex_encode(d.data(), d.size())) == std::string::npos &&
                                                             keyfile.find("sealed_private") != std::string::npos);
        check("catalog-key.json is 0600",
              (fs::status(P.key()).permissions() & (fs::perms::group_all | fs::perms::others_all)) == fs::perms::none);
    }
    expect_err("a second key refused", Errc::Io, [&] { c::create_key(P, rs); });
    expect_err("key without paper refused", Errc::Policy, [&] { c::create_key(c::Paths{T / "other"}, {rs[0], rs[1]}); });
    {
        std::ifstream in(e1, std::ios::binary);
        const auto st = v::inspect(in);
        check("entry sealed to the 3 keys + catalog", st.size() == 4 && st[3].type == "catalog-p256");
        check("entry file shows no name", slurp(e1).find("return.pdf") == std::string::npos);
    }

    // ── merge ───────────────────────────────────────────────────────────────
    std::cout << "merge\n";
    {
        c::Entry folder;
        folder.kind = "folder";
        folder.name = "Taxes";
        folder.source = "/home/user/Documents/Taxes";
        folder.sealed = "/home/user/Samson/sealed/Taxes.tar.zst.smsn";
        folder.size = 9000;
        folder.files = 2;
        folder.dirs = 2;
        folder.by = "hot";
        folder.members = {{"Taxes", 'd', 0, 1}, {"Taxes/2025", 'd', 0, 2},
                          {"Taxes/2025/Return_Final.PDF", 'f', 8000, 3}, {"Taxes/2025/receipts 100%_done.txt", 'f', 1000, 4}};
        c::record(P, folder, rs);
        c::Entry ar = file_entry("yearly-2026-10-11", "/home/user/Samson/outbox/yearly-2026-10-11");
        ar.kind = "archive";
        ar.by = "archive";
        ar.sealed_at = "2026-10-11T10:00:00Z";
        ar.members = {{"Documents/letters/aunt_may.odt", 'f', 77, 0}};
        c::record(P, ar, rs);
    }
    check("three entries waiting", count_files(P.inbox(), ".entry.smsn") == 3);
    {
        auto cat = c::Catalog::open(P, *kcat, rs);
        check("open merges 3", cat.merged() == 3 && cat.problems().empty());
        check("inbox emptied", count_files(P.inbox(), ".entry.smsn") == 0);
        check("db written", fs::exists(P.db()));
        const auto n = cat.counts();
        check("counts: 3 items, 5 members", n.items == 3 && n.members == 5, std::to_string(n.items) + "/" + std::to_string(n.members));
        const std::string dbbytes = slurp(P.db());
        check("db on disk is sealed (no names, no SQLite magic)",
              dbbytes.rfind("SAMSON/1\n", 0) == 0 && dbbytes.find("SQLite format") == std::string::npos &&
                  dbbytes.find("Taxes") == std::string::npos && dbbytes.find("aunt_may") == std::string::npos);
        check("db file 0600",
              (fs::status(P.db()).permissions() & (fs::perms::group_all | fs::perms::others_all)) == fs::perms::none);
        check("no .part left", !fs::exists(fs::path(P.db().string() + ".part")));

        // search
        auto names = [](const std::vector<c::Hit>& hs) {
            std::string s;
            for (const auto& h : hs) s += h.item.name + (h.member.empty() ? "" : ":" + h.member) + ";";
            return s;
        };
        auto h = cat.search("return");
        check("search by name + member", h.size() == 2, names(h));
        h = cat.search("RETURN final");
        check("case-insensitive, all words", h.size() == 1 && h[0].member == "Taxes/2025/Return_Final.PDF", names(h));
        h = cat.search("100%");
        check("% is literal", h.size() == 1 && h[0].member.find("100%_done") != std::string::npos, names(h));
        h = cat.search("_");
        check("_ is literal", h.size() == 3, names(h));
        h = cat.search("aunt");
        check("archive member found", h.size() == 1 && h[0].item.kind == "archive", names(h));
        h = cat.search("Documents/Taxes");
        check("source path searched", h.size() == 1 && h[0].item.name == "Taxes", names(h));
        check("nothing for nonsense", cat.search("zzqqx").empty());
        check("empty query = everything, newest first", cat.search("").size() == 3 &&
                                                              cat.search("").back().item.kind == "archive");
        const auto it = cat.item(cat.search("Taxes")[0].item.id);
        check("item() brings the listing in order", it && it->members.size() == 4 && it->members[2].size == 8000 &&
                                                         it->members[0].type == 'd' && it->files == 2);
        // refresh
        c::record(P, file_entry("later.txt", "/x/later.txt.smsn"), rs);
        check("refresh merges a new seal", cat.refresh() == 1 && cat.counts().items == 4);
    }
    {
        auto again = c::Catalog::open(P, *kcat, rs);
        check("reopen: kept on disk, nothing new", again.merged() == 0 && again.counts().items == 4,
              std::to_string(again.merged()) + " merged, " + std::to_string(again.counts().items) + " items");
    }
    {
        auto bypaper = c::Catalog::open(P, *kr, rs);
        check("the paper reads the db too (lease lost)", bypaper.counts().items == 4);
    }

    // ── two readers at once (the window holds it for days; the CLI comes and goes)
    std::cout << "two readers\n";
    {
        auto window = c::Catalog::open(P, *kcat, rs);
        const auto before = window.counts().items;
        c::record(P, file_entry("cli-merged.txt", "/two/cli-merged.txt.smsn"), rs);
        {
            auto cli = c::Catalog::open(P, *kcat, rs);       // merges it, removes it from the inbox
            check("the CLI merged its entry", cli.merged() == 1);
        }
        c::record(P, file_entry("window-merged.txt", "/two/window-merged.txt.smsn"), rs);
        window.refresh();                                    // must NOT save over the CLI's merge
        check("the window sees both after a refresh", window.counts().items == before + 2 &&
                                                         window.search("cli-merged").size() == 1);
        auto third = c::Catalog::open(P, *kcat, rs);
        check("on disk: both kept", third.search("merged").size() == 2);
    }

    // ── replacing ───────────────────────────────────────────────────────────
    std::cout << "replace\n";
    {
        c::Entry rich = file_entry("photo.jpg", "/s/photo.jpg.smsn");
        rich.sha256 = "ab";
        c::record(P, rich, rs);
        c::Entry scanned = file_entry("photo.jpg", "/s/photo.jpg.smsn");
        scanned.scanned = true;
        scanned.by = "scan";
        c::record(P, scanned, rs);
        auto cat = c::Catalog::open(P, *kcat, rs);
        const auto h = cat.search("photo");
        check("scan never replaces a richer entry", h.size() == 1 && h[0].item.sha256 == "ab" && !h[0].item.scanned);

        c::Entry s2 = file_entry("old.doc", "/s/old.doc.smsn");
        s2.scanned = true;
        c::record(P, s2, rs);
        cat.refresh();
        c::Entry r2 = file_entry("old.doc", "/s/old.doc.smsn");
        r2.sha256 = "cd";
        c::record(P, r2, rs);
        cat.refresh();
        const auto h2 = cat.search("old.doc");
        check("a real seal replaces a scanned entry", h2.size() == 1 && h2[0].item.sha256 == "cd");

        c::Entry same = file_entry("x.txt", "/s/x.txt.smsn");
        same.id = "00112233aabbccdd";
        c::record(P, same, rs);
        same.size = 99;
        c::record(P, same, rs);
        cat.refresh();
        const auto h3 = cat.search("x.txt");
        check("same id: one item, the later one", h3.size() == 1 && h3[0].item.size == 99);
    }

    // ── foreign / damaged entries ───────────────────────────────────────────
    std::cout << "set aside\n";
    {
        const c::Paths Q{T / "catalog2"};
        c::record(Q, file_entry("theirs.txt", "/t/theirs.txt.smsn"), rs);   // another catalog key
        for (const auto& f : fs::directory_iterator(Q.inbox()))
            if (f.is_regular_file()) fs::copy_file(f.path(), P.inbox() / f.path().filename());
        put(P.inbox() / "20990101T000000Z-bad.entry.smsn", "SAMSON/1\n{not json\n");
        put(P.inbox() / "x.entry.smsn.part", "half-written");
        auto cat = c::Catalog::open(P, *kcat, rs);
        check("foreign + damaged: nothing merged", cat.merged() == 0);
        check("two problems in plain words", cat.problems().size() == 2,
              cat.problems().empty() ? "" : cat.problems()[0]);
        check("foreign kept in inbox/unread", count_files(P.inbox() / "unread", ".entry.smsn") == 1);
        check("damaged kept in inbox/damaged", count_files(P.inbox() / "damaged", ".entry.smsn") == 1);
        check(".part left alone", fs::exists(P.inbox() / "x.entry.smsn.part"));
        auto cat2 = c::Catalog::open(P, *kcat, rs);
        check("not retried", cat2.problems().empty());
    }

    // ── entry json ──────────────────────────────────────────────────────────
    std::cout << "json\n";
    {
        c::Entry e = file_entry("caf\xc3\xa9.txt", "/s/c.smsn");
        e.id = "1";
        e.members = {{"a\nb", 'l', 1, 2}};
        const auto back = c::from_json(c::to_json(e));
        check("round trip", back.name == e.name && back.members.size() == 1 && back.members[0].path == "a\nb" &&
                                back.members[0].type == 'l');
        c::Entry badutf = file_entry(std::string("bad\xff") + "name", "/s/b.smsn");
        badutf.id = "2";
        bool ok = true;
        try { c::from_json(c::to_json(badutf)); } catch (...) { ok = false; }
        check("a name that is not UTF-8 does not stop the record", ok);
        expect_err("garbage refused", Errc::BadHeader, [] { c::from_json("{}"); });
        expect_err("unknown version refused", Errc::BadHeader, [] { c::from_json(R"({"v":2,"id":"a","kind":"file","sealed":"x"})"); });
    }

    // ── scan ────────────────────────────────────────────────────────────────
    std::cout << "scan\n";
    {
        const fs::path S = T / "older";
        put(S / "a.txt", "a");
        v::seal_file(S / "a.txt", S / "a.txt.smsn", rs);
        put(S / "sub" / "pics.tar.zst.smsn", "");
        fs::remove(S / "sub" / "pics.tar.zst.smsn");
        v::seal_file(S / "a.txt", S / "sub" / "pics.tar.zst.smsn", rs);
        put(S / "fake.smsn", "not samson at all");
        put(S / ".hidden" / "h.txt.smsn", "");
        put(S / "outbox" / "yearly-2025-10-01" / "yearly-2025-10-01.manifest.json",
            R"({"v":1,"archive":"yearly-2025-10-01","created":"2025-10-01","total_size":4096})");
        v::seal_file(S / "a.txt", S / "outbox" / "yearly-2025-10-01" / "yearly-2025-10-01.index.smsn", rs);
        const c::Paths R{T / "catalog3"};
        const auto r = c::scan(R, S, rs);
        check("scan: 1 file, 1 folder, 1 archive", r.files == 1 && r.folders == 1 && r.archives == 1 && r.problems.empty(),
              std::to_string(r.files) + "/" + std::to_string(r.folders) + "/" + std::to_string(r.archives));
        const auto k3 = c::load_key(R);
        auto key3 = c::open_key(k3, {ka.get()});
        auto cat = c::Catalog::open(R, *key3, rs);
        const auto all = cat.items();
        bool shape = all.size() == 3;
        for (const auto& e : all) {
            shape = shape && e.scanned && e.by == "scan";
            if (e.kind == "folder") shape = shape && e.name == "pics";
            if (e.kind == "file") shape = shape && e.name == "a.txt" && e.sealed_size > 0;
            if (e.kind == "archive") shape = shape && e.sealed_at == "2025-10-01T00:00:00Z" && e.sealed_size == 4096;
        }
        check("scanned entries: names, sizes, dates", shape);
        expect_err("scan of a missing folder", Errc::Io, [&] { c::scan(R, S / "nope", rs); });
    }

    fs::remove_all(T);
    std::cout << g_pass << " pass / " << g_fail << " fail\n";
    return g_fail ? 1 : 0;
}
