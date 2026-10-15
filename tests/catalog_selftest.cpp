// samson_catalog_selftest -- the catalog (M8, s012), headless, software keys.
//   the catalog-p256 stanza and the policy around it; the catalog key (made
//   with public keys only, private half sealed); entries into the inbox;
//   merge into the in-RAM SQLite and the sealed db; search; scanned vs rich
//   entries; foreign / damaged entries set aside; scan of older files.
//   The GNOME Keyring lease is tested in tests/catalog_e2e.sh (real daemon).
//
//   ./build/samson_catalog_selftest

#include "catalog/Catalog.hpp"
#include "catalog/Health.hpp"
#include "catalog/KeyPin.hpp"
#include "vault/Keyring.hpp"
#include "vault/Crypto.hpp"
#include "vault/Error.hpp"
#include "vault/Seal.hpp"

#include <sqlite3.h>

#include <atomic>
#include <fstream>
#include <functional>
#include <iostream>
#include <sstream>
#include <set>
#include <map>
#include <ctime>
#include <cstdlib>
#include <iterator>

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

    // ── s013: "kept" -- where the original went; an s012 db gains the column
    std::cout << "kept\n";
    {
        c::Entry e = file_entry("kept.txt", "/s/kept.txt.smsn");
        e.id = c::new_id();
        e.kept = "/home/user/Samson/seal-done/kept.txt";
        check("kept: JSON round trip", c::from_json(c::to_json(e)).kept == e.kept);
        check("kept: an s012 entry (no field) reads as \"\"",
              c::from_json(R"({"v":1,"id":"0011223344556677","kind":"file","sealed":"/s/x.smsn"})").kept.empty());

        // An s012 catalog: the old schema, one row, sealed as catalog.db.smsn.
        const c::Paths O{T / "catalog-s012"};
        const c::KeyFile ok = c::create_key(O, rs);
        auto okey = c::open_key(ok, {kr.get()});
        const fs::path img = T / "old.sqlite";
        sqlite3* db = nullptr;
        sqlite3_open(img.c_str(), &db);
        const char* old =
            "CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT); INSERT INTO meta VALUES('v','1');"
            "CREATE TABLE items(id TEXT PRIMARY KEY, kind TEXT, name TEXT, source TEXT, sealed TEXT,"
            " size INTEGER, sealed_size INTEGER, mtime INTEGER, sealed_at TEXT, sha256 TEXT, by TEXT,"
            " files INTEGER, dirs INTEGER, links INTEGER, scanned INTEGER);"
            "CREATE TABLE members(item TEXT, seq INTEGER, path TEXT, type TEXT, size INTEGER, mtime INTEGER);"
            "INSERT INTO items VALUES('aaaaaaaaaaaaaaaa','file','older.pdf','/home/user/older.pdf',"
            " '/s/older.pdf.smsn',10,20,0,'2026-10-12T00:00:00Z','','hot',0,0,0,0);";
        const bool made = sqlite3_exec(db, old, nullptr, nullptr, nullptr) == SQLITE_OK;
        sqlite3_close(db);
        std::vector<v::Recipient> four = rs;
        four.push_back(c::recipient(ok));
        v::seal_file(img, O.db(), four);
        check("an s012 db made", made && fs::exists(O.db()));

        c::record(O, e, rs);
        {
            auto cat = c::Catalog::open(O, *okey, rs);
            const auto a = cat.search("older");
            const auto b = cat.search("kept.txt");
            check("s012 db opens: the old row, kept \"\"", a.size() == 1 && a[0].item.kept.empty() && a[0].item.name == "older.pdf");
            check("a new entry carries kept", b.size() == 1 && b[0].item.kept == e.kept);
        }
        {
            auto again = c::Catalog::open(O, *okey, rs);     // the re-sealed db, now with the column
            const auto b = again.search("kept.txt");
            check("kept survives the re-seal", b.size() == 1 && b[0].item.kept == e.kept && again.counts().items == 2);
        }
    }



    // ── s013 (M9): Health -- quick (no key), deep (a key), checks recorded ─
    std::cout << "health\n";
    {
        namespace h = c::health;
        const fs::path H = T / "health";
        fs::create_directories(H);
        std::string big(200000, 'x');
        for (std::size_t i = 0; i < big.size(); ++i) big[i] = static_cast<char>('a' + (i * 7) % 26);
        put(H / "big.txt", big);
        const auto info = v::seal_file(H / "big.txt", H / "big.txt.smsn", rs);
        c::Entry e;
        e.id = c::new_id(); e.kind = "file"; e.name = "big.txt"; e.sealed = (H / "big.txt.smsn").string();
        e.sha256 = v::hex_encode(info.sha256);

        const auto q = h::quick(e, rs);
        check("quick: a good file is fine (no key)", q.ok && q.level == "quick", q.note);
        auto k4 = v::SoftwareKey::generate();
        std::vector<v::Recipient> four = rs;
        four.push_back({v::KeyKind::Piv, k4->public_key(), "new key"});
        check("quick: a key the file was not sealed to is named", !h::quick(e, four).ok, h::quick(e, four).note);

        const auto d = h::deep(e, *kb);
        check("deep: every chunk + SHA-256 match (the 5Ci)", d.ok && d.level == "deep", d.note);
        c::Entry wrong = e; wrong.sha256 = std::string(64, '0');
        check("deep: a different SHA-256 is a problem", !h::deep(wrong, *kb).ok);
        check("deep: the wrong key cannot open it", !h::deep(e, *k4).ok);

        // Cut off: a few bytes of the last chunk gone.
        fs::copy_file(H / "big.txt.smsn", H / "cut.smsn");
        const auto sz = fs::file_size(H / "cut.smsn");
        std::uint64_t head = 0;
        {
            std::ifstream hin(H / "big.txt.smsn", std::ios::binary);
            v::inspect(hin);
            head = static_cast<std::uint64_t>(hin.tellg()) + 48;     // + header MAC + payload nonce
        }
        const std::uint64_t full = (sz - head) / 65552;               // 200000 bytes: 3 full chunks + a part
        fs::resize_file(H / "cut.smsn", head + full * 65552 + 10);   // 10 bytes of the last chunk left
        c::Entry cut = e; cut.sealed = (H / "cut.smsn").string();
        check("quick: a cut-off file is caught without a key", !h::quick(cut, rs).ok, h::quick(cut, rs).note);
        check("deep: ... and with one", !h::deep(cut, *kb).ok);
        // Cut exactly at a chunk boundary: only the key can tell.
        fs::copy_file(H / "big.txt.smsn", H / "cut2.smsn");
        fs::resize_file(H / "cut2.smsn", head + full * 65552);         // the whole last chunk gone
        c::Entry cut2 = e; cut2.sealed = (H / "cut2.smsn").string();
        check("deep: a cut exactly between chunks is caught by the key", !h::deep(cut2, *kb).ok, h::deep(cut2, *kb).note);
        c::Entry gone = e; gone.sealed = (H / "nope.smsn").string();
        check("quick: missing is a problem", !h::quick(gone, rs).ok);

        // Recorded (no PIN), merged, the latest wins; deep kept apart.
        const c::Paths Q{T / "catalog-health"};
        c::record(Q, e, rs);
        check("check recorded with no PIN", c::record_check(Q, q, rs).empty());
        auto bad = d; bad.ok = false; bad.note = "pretend"; bad.at = "2026-01-01T00:00:00Z";
        c::record_check(Q, bad, rs);     // older: must not win
        c::record_check(Q, d, rs);
        const auto kq = c::load_key(Q);
        auto keyq = c::open_key(kq, {kr.get()});
        auto cat = c::Catalog::open(Q, *keyq, rs);
        const auto last = cat.last_checks();
        const auto deepest = cat.last_checks(true);
        check("checks merged: the latest is the deep one, ok", last.count(e.sealed) && last.at(e.sealed).level == "deep" && last.at(e.sealed).ok);
        check("the latest DEEP check is kept apart", deepest.count(e.sealed) && deepest.at(e.sealed).ok);
        check("the inbox emptied (checks are merged like entries)", count_files(Q.inbox(), ".entry.smsn") == 0);
        check("no name in the clear in the catalog folder", slurp(Q.db()).find("big.txt") == std::string::npos);

        // s013 review: a record of the wrong shape never stops the catalog.
        {
            std::vector<v::Recipient> all = rs;
            all.push_back(c::recipient(kq));
            put(H / "odd.json", R"({"v":1,"type":"check","sealed":"/x","ok":"yes"})");
            v::seal_file(H / "odd.json", Q.inbox() / "99999999999999999999-aaaaaa.entry.smsn", all);
            put(H / "arr.json", R"([1,2,3])");
            v::seal_file(H / "arr.json", Q.inbox() / "99999999999999999999-bbbbbb.entry.smsn", all);
            c::record(Q, file_entry("after.txt", "/s/after.txt.smsn"), rs);
            bool opened = false;
            std::size_t items = 0;
            try { auto again = c::Catalog::open(Q, *keyq, rs); opened = true; items = again.counts().items; }
            catch (const std::exception& x) { std::cout << "    " << x.what() << "\n"; }
            check("wrong-shaped records: the catalog still opens, the good entry merged", opened && items == 2);
            check("...and the two set aside in inbox/damaged", count_files(Q.inbox() / "damaged", ".entry.smsn") == 2);
        }

        const std::time_t now = h::parse_iso(d.at);
        check("state: checked now and fine", h::state(last.at(e.sealed), now) == h::State::Fine);
        check("state: 31 days later it is due", h::state(last.at(e.sealed), now + 31 * 86400) == h::State::Due);
        check("state: never checked is due", h::state(std::nullopt, now) == h::State::Due);
        check("state: a failed check is a problem", h::state(bad, now) == h::State::Problem);
        auto future = d; future.at = "2030-01-01T00:00:00Z";
        check("state: a check from a wrong clock (the future) is not trusted", h::state(future, now) == h::State::Due);
        check("quick: an empty keyring cannot pass a file", !h::quick(e, {}).ok);
        std::atomic<bool> stop{true};
        check("deep: stopped says so", h::deep(e, *kb, {}, &stop).note == "stopped");
    }

    // ── patches (s016, M10 "scan and claim" + review) ──────────────────────
    std::cout << "patches\n";
    {
        namespace h = c::health;
        auto a = file_entry("patched.txt", "/p/patched.txt.smsn");
        a.id = "aaaaaaaaaaaaaaaa";
        a.scanned = true;
        a.sha256.clear();
        c::record(P, a, rs);
        c::Patch k;
        k.id = a.id; k.sealed = a.sealed; k.kept = "/home/user/Samson/seal-done/patched.txt";
        check("patch: recorded (no PIN)", c::record_patch(P, k, rs).empty());
        {
            auto cat = c::Catalog::open(P, *kcat, rs);
            const auto e = cat.item(a.id);
            check("patch: kept set, the rest as it was", e && e->kept == *k.kept && e->name == "patched.txt" && e->scanned && e->sha256.empty());
            check("patch: no fingerprint -> needs one", e && h::needs_print(*e));
        }
        // learn: a passing deep check that took a fingerprint -> a patch (scanned off)
        c::Check d;
        d.sealed = a.sealed; d.at = c::now_iso(); d.level = "deep"; d.ok = true; d.note = "ok";
        d.learned_sha256 = std::string(64, 'b'); d.learned_size = 77;
        check("learn: recorded as a patch", h::learn(P, a, d, rs));
        {
            auto cat = c::Catalog::open(P, *kcat, rs);
            const auto e = cat.item(a.id);
            check("learn: sha256 + size in, scanned off, kept KEPT (a patch, not the stale copy)",
                  e && e->sha256 == std::string(64, 'b') && e->size == 77 && !e->scanned && e->kept == *k.kept);
            check("learn: no longer needs a fingerprint", e && !h::needs_print(*e));
        }
        auto fail = d; fail.ok = false;
        check("learn: a failed check learns nothing", !h::learn(P, a, fail, rs));
        auto quick = d; quick.level = "quick";
        check("learn: a quick check learns nothing", !h::learn(P, a, quick, rs));
        // The review's case: a stale patch after a RE-SEAL (a new id now owns the place).
        auto b = file_entry("patched.txt", "/p/patched.txt.smsn");
        b.id = "bbbbbbbbbbbbbbbb";
        b.sha256 = std::string(64, 'c');
        c::record(P, b, rs);
        c::Patch stale;
        stale.id = a.id; stale.sealed = a.sealed; stale.sha256 = std::string(64, 'd'); stale.kept = "/stale/place";
        c::record_patch(P, stale, rs);
        {
            auto cat = c::Catalog::open(P, *kcat, rs);
            check("re-seal: the old id is gone", !cat.item(a.id));
            const auto e = cat.item(b.id);
            check("re-seal: a stale patch of the old id changes NOTHING (no resurrection, no field)",
                  e && e->sha256 == std::string(64, 'c') && e->kept.empty());
        }
        // A patch whose sealed place no longer matches its id: dropped.
        c::Patch moved;
        moved.id = b.id; moved.sealed = "/elsewhere/patched.txt.smsn"; moved.kept = "/x";
        c::record_patch(P, moved, rs);
        {
            auto cat = c::Catalog::open(P, *kcat, rs);
            check("patch for another sealed place: dropped", cat.item(b.id)->kept.empty());
        }
        // A folder: the listing in, members replaced, counts set.
        c::Entry f;
        f.id = "ffffffffffffffff"; f.kind = "folder"; f.name = "Larkspur"; f.sealed = "/p/Larkspur.tar.zst.smsn"; f.scanned = true;
        c::record(P, f, rs);
        c::Check fd;
        fd.sealed = f.sealed; fd.at = c::now_iso(); fd.level = "deep"; fd.ok = true;
        fd.learned_members = std::vector<c::Member>{{"Larkspur", 'd', 0, 1}, {"Larkspur/a.txt", 'f', 3, 2}};
        fd.learned_files = 1; fd.learned_dirs = 1; fd.learned_size = 3; fd.learned_sha256 = std::string(64, 'e');
        check("learn a folder: recorded", h::needs_print(f) && h::learn(P, f, fd, rs));
        {
            auto cat = c::Catalog::open(P, *kcat, rs);
            const auto e = cat.item(f.id);
            check("learn a folder: listing, counts, content fingerprint, scanned off",
                  e && e->members.size() == 2 && e->members[1].path == "Larkspur/a.txt" && e->files == 1 && e->dirs == 1 &&
                      e->sha256 == std::string(64, 'e') && !e->scanned && !h::needs_print(*e));
        }
        // A patch of the wrong shape: set aside, the merge goes on.
        check("patch without an id: refused at the source", !c::record_patch(P, c::Patch{}, rs).empty());
    }

    // ── the monthly spot check (s016, M10 CP4) ─────────────────────────────
    std::cout << "spot check\n";
    {
        namespace h = c::health;
        ::setenv("XDG_CONFIG_HOME", (T / "config").c_str(), 1);   // never the real ~/.config
        std::vector<c::Entry> items;
        for (int i = 0; i < 20; ++i) {
            c::Entry e;
            e.id = "id" + std::to_string(i);
            e.name = "item" + std::to_string(i);
            e.sealed = "/x/item" + std::to_string(i) + ".smsn";
            items.push_back(e);
        }
        std::map<std::string, c::Check> deep;
        // 16 of the 20 deep-checked (dates spread); item0..3 never.
        for (int i = 4; i < 20; ++i)
            deep[items[i].sealed] = {items[i].sealed, "2026-0" + std::to_string(1 + (i % 9)) + "-01T00:00:00Z", "deep", true, "ok"};
        const auto p1 = h::spot_pick(items, deep, 5, 42);
        check("spot: picks 5 of 20", p1.size() == 5);
        std::set<std::string> names;
        for (const auto& e : p1) names.insert(e.sealed);
        check("spot: no item twice", names.size() == 5);
        int never = 0;
        for (const auto& e : p1) if (!deep.count(e.sealed)) ++never;
        check("spot: the never-deep-checked come first (at least 3 of the 5)", never >= 3);
        check("spot: the same seed picks the same", h::spot_pick(items, deep, 5, 42).front().sealed == p1.front().sealed);
        bool varies = false;
        for (std::uint64_t sd = 1; sd < 40 && !varies; ++sd) {
            std::set<std::string> other;
            for (const auto& e : h::spot_pick(items, deep, 5, sd)) other.insert(e.sealed);
            varies = other != names;
        }
        check("spot: another seed can pick others (random)", varies);
        check("spot: asked for more than there are -> all, once", h::spot_pick(items, deep, 50, 1).size() == 20);
        auto twice = items; twice.push_back(items[0]);
        check("spot: one sealed place counted once", h::spot_pick(twice, deep, 100, 1).size() == 20);
        check("spot: nothing to pick from", h::spot_pick({}, deep, 5, 1).empty());

        const std::time_t now = std::time(nullptr);
        check("spot: never done -> due", h::spot_due(h::last_spot(), now, 30));
        check("spot: never done, 0 days -> never due", !h::spot_due(h::last_spot(), now, 0));
        h::Spot sp;
        sp.at = c::now_iso();
        sp.items = 5; sp.ok = 5;
        h::save_spot(sp);
        const auto back = h::last_spot();
        check("spot: saved and read back", back.at == sp.at && back.items == 5 && back.ok == 5 && back.bad == 0);
        check("spot: done today -> not due", !h::spot_due(back, now, 30));
        check("spot: 30 days later -> due", h::spot_due(back, now + 30 * 86400, 30));
        check("spot: due -> remind", h::spot_remind(back, now + 31 * 86400, 30));
        auto rem = back; rem.reminded_at = c::now_iso();
        check("spot: reminded today -> not again today", !h::spot_remind(rem, now + 3600, 0) && !h::spot_remind(rem, now + 3600, 1) );
        auto rem2 = back; rem2.at = "2000-01-01T00:00:00Z"; rem2.reminded_at = c::now_iso();
        check("spot: reminded an hour ago -> quiet", !h::spot_remind(rem2, now + 3600, 30));
        check("spot: reminded yesterday -> again", h::spot_remind(rem2, now + 86400 + 60, 30));
        auto fut = back; fut.at = "2099-01-01T00:00:00Z";
        check("spot: a date from a wrong clock -> due", h::spot_due(fut, now, 30));
        { std::ofstream(h::spot_file()) << "{ not json"; }
        check("spot: a broken file reads as never", h::last_spot().at.empty());
        std::ifstream raw;
        h::save_spot(sp);
        raw.open(h::spot_file());
        const std::string txt((std::istreambuf_iterator<char>(raw)), std::istreambuf_iterator<char>());
        check("spot: the file holds counts and dates, no name", txt.find("/x/") == std::string::npos && txt.find(".smsn") == std::string::npos && txt.find("\"ok\"") != std::string::npos);
        ::unsetenv("XDG_CONFIG_HOME");
    }

    // ── s018: keyring integrity (the pin; GNOME Keyring left out here: file only) ──
    {
        std::cout << "\n-- keyring pin --\n";
        namespace kp = samson::keypin;
        setenv("SAMSON_KEYPIN_NO_SECRET", "1", 1);
        const fs::path K = T / "pin" / "keyring.json";
        fs::create_directories(K.parent_path());
        kp::install();
        auto entry = [](v::KeyKind kind, const v::PublicKey& k, const std::string& label, const std::string& serial) {
            return v::KeyEntry{kind, label, serial, k, "2026-10-14"};
        };
        v::Keyring ring;
        ring.add(entry(v::KeyKind::Piv, ka->public_key(), "5C NFC", "111"));
        ring.add(entry(v::KeyKind::Piv, kb->public_key(), "5Ci", "222"));
        ring.add(entry(v::KeyKind::Recovery, kr->public_key(), "Paper", ""));
        check("no keyring yet: Empty", kp::on_load(v::Keyring::load(K), K).state == kp::State::Empty);
        ring.save(K);
        check("a save pins the keyring (Samson's own change, from empty)", fs::exists(kp::pin_file(K)));
        auto loaded = v::Keyring::load(K);
        check("read back: pinned", kp::status(loaded, K).state == kp::State::Pinned);
        bool sealed = true;
        try { v::check_policy(loaded.recipients()); } catch (const std::exception&) { sealed = false; }
        check("the guard lets the pinned keys seal", sealed);
        // The catalog's own key rides along -- not a keyring key, not pinned.
        auto kc = v::SoftwareKey::generate();
        auto with_cat = loaded.recipients();
        with_cat.push_back({v::KeyKind::Catalog, kc->public_key(), "catalog"});
        sealed = true;
        try { v::check_policy(with_cat); } catch (const std::exception&) { sealed = false; }
        check("... the catalog's own key alongside them is fine", sealed);

        // Someone swaps the 5Ci's public key in keyring.json by hand.
        auto evil = v::SoftwareKey::generate();
        {
            std::string j = slurp(K);
            const std::string old_pub = v::b64_encode(kb->public_key().sec1()), new_pub = v::b64_encode(evil->public_key().sec1());
            const std::string old_fp = kb->public_key().fingerprint_hex(), new_fp = evil->public_key().fingerprint_hex();
            j.replace(j.find(old_pub), old_pub.size(), new_pub);
            j.replace(j.find(old_fp), old_fp.size(), new_fp);
            std::ofstream(K, std::ios::trunc) << j;
        }
        auto swapped = v::Keyring::load(K);
        const auto st = kp::status(swapped, K);
        check("a swapped key: Changed", st.state == kp::State::Changed);
        check("... names the stranger and the missing one",
              st.added == std::vector<std::string>{evil->public_key().fingerprint_hex()} &&
                  st.gone == std::vector<std::string>{kb->public_key().fingerprint_hex()});
        expect_err("... the guard refuses the seal", Errc::Policy, [&] { v::check_policy(swapped.recipients()); });
        std::string why;
        try { std::istringstream in("x"); std::ostringstream out; v::seal_stream(in, out, swapped.recipients()); } catch (const std::exception& e) { why = e.what(); }
        check("... and so does sealing itself (SealWriter's door)", why.find("not one of your pinned keys") != std::string::npos, why);
        // Samson's next Add / Remove must not bless the swap.
        swapped.remove(ka->public_key().fingerprint_hex());
        swapped.add(entry(v::KeyKind::Piv, ka->public_key(), "5C NFC", "111"));
        swapped.save(K);
        check("a save after the swap does NOT re-pin it",
              kp::status(v::Keyring::load(K), K).state == kp::State::Changed);
        // Trust (the Keys page, after the device check and the paper).
        kp::trust(v::Keyring::load(K), K);
        check("Trust: pinned as it is", kp::status(v::Keyring::load(K), K).state == kp::State::Pinned);
        // Put the real key back the honest way: Trust again.
        ring.save(K);
        check("... (a save in a clean process re-pins)", kp::status(v::Keyring::load(K), K).state == kp::State::Pinned);

        // A broken pin file: a pin of no keys -- nothing passes.
        std::ofstream(kp::pin_file(K), std::ios::trunc) << "{not json";
        auto again = v::Keyring::load(K);
        check("a broken pin: Changed (fails closed)", kp::status(again, K).state == kp::State::Changed);
        expect_err("... and no seal", Errc::Policy, [&] { v::check_policy(again.recipients()); });

        // No pin anywhere (s017's keyring, first run of s018 -- or a pin
        // deleted): NOT pinned -- never a first pin from the file (review).
        fs::remove(kp::pin_file(K));
        auto nopin = v::Keyring::load(K);
        check("no pin at all: NoPin -- nothing pinned from the file", kp::status(nopin, K).state == kp::State::NoPin &&
                                                                         !fs::exists(kp::pin_file(K)));
        expect_err("... and no seal until Trust", Errc::Policy, [&] { v::check_policy(nopin.recipients()); });
        nopin.save(K);   // a Samson save of an unpinned keyring blesses nothing
        check("... a Samson save does not pin it either", !fs::exists(kp::pin_file(K)));
        kp::trust(nopin, K);
        check("Trust: pinned", kp::status(v::Keyring::load(K), K).state == kp::State::Pinned);
        check("the pin file names no label, only fingerprints", slurp(kp::pin_file(K)).find("5Ci") == std::string::npos);
        // A pinned key taken out by hand: refused too (nothing added, nothing gone).
        {
            auto fewer = v::Keyring::load(K);
            fewer.remove(kb->public_key().fingerprint_hex());
            // written by hand: the hooks are not told (as an outside edit)
            auto h = v::keyring_hooks();
            v::set_keyring_hooks({});
            fewer.save(K);
            v::set_keyring_hooks(h);
            auto read = v::Keyring::load(K);
            v::Policy loose;
            loose.min_piv = 1;
            expect_err("a pinned key gone by hand: the seal refused", Errc::Policy, [&] { v::check_policy(read.recipients(), loose); });
            ring.save(K);   // (process not clean now: put back by hand again)
            v::set_keyring_hooks({});
            ring.save(K);
            v::set_keyring_hooks(h);
        }
        // Two paper keys (a stranger hiding behind the real code): Trust refuses.
        {
            auto two = v::Keyring::load(K);
            auto extra = v::SoftwareKey::generate();
            two.add(entry(v::KeyKind::Recovery, extra->public_key(), "Paper 2", ""));
            expect_err("two paper keys: Trust refused", Errc::Keyring, [&] { kp::trust(two, K); });
        }
        v::set_keyring_hooks({});
        unsetenv("SAMSON_KEYPIN_NO_SECRET");
    }

    // ── s018: strangers -- a sealed file naming a key not in the keyring ─────
    {
        auto evil = v::SoftwareKey::generate();
        auto with_evil = rs;
        with_evil.push_back({v::KeyKind::Piv, evil->public_key(), "stranger"});
        const fs::path f = T / "stranger.smsn";
        {
            std::istringstream in("hello");
            std::ofstream out(f, std::ios::binary);
            v::seal_stream(in, out, with_evil);
        }
        c::Entry e;
        e.id = "x";
        e.kind = "file";
        e.sealed = f.string();
        const auto r = c::health::quick(e, rs);
        check("quick check: a stranger among the keys is a problem", !r.ok && r.note.find("not in your keyring") != std::string::npos, r.note);
    }

    fs::remove_all(T);
    std::cout << g_pass << " pass / " << g_fail << " fail\n";
    return g_fail ? 1 : 0;
}
