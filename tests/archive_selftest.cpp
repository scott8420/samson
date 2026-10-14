// samson_archive_selftest -- the yearly archive, headless.
//   create (walk, excludes, tar+zstd, seal, split, index, manifest, re-read),
//   verify (hashes; deep = decrypt + decompress + walk vs index),
//   restore (all / selected; bytes, links, times), and every way it must
//   refuse or fail closed.
//
//   ./build/samson_archive_selftest

#include "archive/Archive.hpp"
#include "vault/Crypto.hpp"
#include "vault/Error.hpp"
#include "vault/Seal.hpp"

#include <archive.h>
#include <archive_entry.h>

#include <json.hpp>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <fstream>
#include <functional>
#include <iostream>

namespace ar = samson::archive;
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
void expect_err(const std::string& name, Errc c, const std::function<void()>& fn) {
    try { fn(); check(name, false, "no error"); }
    catch (const v::Error& e) { check(name, e.code() == c, std::string(v::errc_name(e.code())) + ": " + e.what()); }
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
std::string rnd(std::size_t n) {
    auto b = v::crypto::random_bytes(n);
    return std::string(b.begin(), b.end());
}
bool has(const ar::Index& ix, const std::string& p) {
    for (const auto& e : ix.entries) if (e.path == p) return true;
    return false;
}
}  // namespace

int main() {
    std::cout << "samson_archive_selftest\n";
    const fs::path T = fs::temp_directory_path() / "samson_archive_selftest";
    fs::remove_all(T);
    const fs::path docs = T / "src" / "Documents", pics = T / "src2" / "Pictures";
    const std::string big = rnd(3 * 1024 * 1024 + 123);        // incompressible: spans parts
    const std::string longname(120, 'n');
    put(docs / "a.txt", "alpha\n");
    put(docs / "empty.txt", "");
    put(docs / "big.bin", big);
    put(docs / "sub" / "deep" / "x.txt", std::string(200000, 'x'));   // compresses well
    put(docs / "caf\xc3\xa9 \xc3\xb1.txt", "unicode name\n");
    put(docs / "sub" / (longname + ".txt"), "long path\n");
    put(docs / ".cache" / "junk", "excluded");
    put(docs / "node_modules" / "m.js", "excluded");
    put(docs / "keep.o", "excluded");
    put(docs / "Projects" / "old" / "x", "excluded by path");
    fs::create_symlink("a.txt", docs / "link-to-a");
    ::mkfifo((docs / "a-pipe").c_str(), 0600);
    put(pics / "p.jpg", rnd(5000));
    struct timespec ts[2] = {{1000000000, 0}, {1000000000, 0}};
    ::utimensat(AT_FDCWD, (docs / "a.txt").c_str(), ts, 0);

    auto ka = v::SoftwareKey::generate(), kb = v::SoftwareKey::generate(), kr = v::SoftwareKey::generate();
    const std::vector<v::Recipient> rs = {{v::KeyKind::Piv, ka->public_key(), "5C NFC"},
                                          {v::KeyKind::Piv, kb->public_key(), "5Ci"},
                                          {v::KeyKind::Recovery, kr->public_key(), "Paper"}};

    ar::Profile p;
    p.name = "yearly";
    p.sources = {docs, pics};
    p.excludes = ar::Profile::default_excludes();
    p.excludes.push_back("Projects/old");
    p.outbox = T / "outbox";
    p.part_size = 1 << 20;

    // ── profile ─────────────────────────────────────────────────────────────
    std::cout << "\n-- profile --\n";
    {
        check("size parse/format", ar::parse_size("2G") == (2ull << 30) && ar::format_size(2ull << 30) == "2G" &&
                                   ar::parse_size("512M") == (512ull << 20) && ar::parse_size("100") == 100);
        expect_err("bad size unit", Errc::BadHeader, [] { (void)ar::parse_size("2T"); });
        check("exclude by name at any depth", p.excluded("sub/node_modules") && p.excluded(".cache") && p.excluded("x/y.o"));
        check("exclude by path", p.excluded("Projects/old") && !p.excluded("Projects/new"));
        check("ordinary names kept", !p.excluded("a.txt") && !p.excluded("sub/deep"));
        p.save(T / "yearly.json");
        auto q = ar::Profile::load(T / "yearly.json");
        check("profile round trip", q.name == "yearly" && q.sources.size() == 2 && q.part_size == (1u << 20) &&
                                    q.excludes == p.excludes);
        put(T / "tiny.json", R"({"v":1,"name":"t","sources":["/x"],"outbox":"/y","part_size":"4K"})");
        expect_err("part_size under 1M refused", Errc::BadHeader, [&] { (void)ar::Profile::load(T / "tiny.json"); });
    }

    // ── create ──────────────────────────────────────────────────────────────
    std::cout << "\n-- create --\n";
    ar::CreateResult res;
    {
        expect_err("policy: one YubiKey + paper refused", Errc::Policy, [&] { (void)ar::create(p, {rs[0], rs[2]}, "2026-10-11"); });
        check("policy refusal leaves nothing", !fs::exists(p.outbox / "yearly-2026-10-11.incomplete") &&
                                               !fs::exists(p.outbox / "yearly-2026-10-11"));
        fs::create_directories(p.outbox / "yearly-2026-10-11.incomplete");
        put(p.outbox / "yearly-2026-10-11.incomplete" / "stale", "x");
        res = ar::create(p, rs, "2026-10-11");
        check("archive folder made", fs::is_directory(res.dir) && res.dir.filename() == "yearly-2026-10-11");
        check("no .incomplete left (stale one cleared)", !fs::exists(p.outbox / "yearly-2026-10-11.incomplete"));
        check("several 1M parts", res.parts.size() >= 4, std::to_string(res.parts.size()) + " parts");
        bool sizes = true;
        for (std::size_t i = 0; i + 1 < res.parts.size(); ++i) sizes = sizes && res.parts[i].size == (1u << 20);
        check("every part but the last is exactly part_size", sizes);
        check("counts: 7 files, 1 link", res.files == 7 && res.links == 1, std::to_string(res.files) + " files");
        check("bytes read = file contents", res.bytes_in == 6 + big.size() + 200000 + 13 + 10 + 5000);
        bool pipe = false;
        for (const auto& s : res.skipped) pipe = pipe || s.path == "Documents/a-pipe";
        check("named pipe skipped and reported", pipe && res.skipped.size() == 1);
        check("manifest + index present", fs::exists(res.dir / "yearly-2026-10-11.manifest.json") &&
                                          fs::exists(res.dir / "yearly-2026-10-11.index.smsn"));
        const std::string man = slurp(res.dir / "yearly-2026-10-11.manifest.json");
        check("manifest holds no file names", man.find("big.bin") == std::string::npos &&
                                               man.find("Documents") == std::string::npos);
        struct stat sb{};
        ::stat(res.dir.c_str(), &sb);
        check("archive folder is 0700", (sb.st_mode & 0777) == 0700);
        expect_err("same name twice refused", Errc::Io, [&] { (void)ar::create(p, rs, "2026-10-11"); });
        ar::Profile bad = p;
        bad.sources.push_back(T / "nope");
        expect_err("missing source refused", Errc::Io, [&] { (void)ar::create(bad, rs, "2026-10-12"); });
        bad = p;
        bad.sources.push_back(T / "src3" / "Documents");
        fs::create_directories(T / "src3" / "Documents");
        expect_err("two sources with one name refused", Errc::BadHeader, [&] { (void)ar::create(bad, rs, "2026-10-12"); });
        check("refusals leave nothing", !fs::exists(p.outbox / "yearly-2026-10-12") &&
                                         !fs::exists(p.outbox / "yearly-2026-10-12.incomplete"));
    }

    // ── verify + index ──────────────────────────────────────────────────────
    std::cout << "\n-- verify --\n";
    {
        auto v1 = ar::verify_parts(res.dir);
        check("parts verify (no key)", v1.ok && v1.bytes == res.bytes_out + fs::file_size(res.dir / "yearly-2026-10-11.index.smsn"));
        auto d1 = ar::verify_deep(res.dir, {ka.get()});
        check("deep verify with YubiKey A", d1.ok, d1.problems.empty() ? "" : d1.problems.front());
        auto d2 = ar::verify_deep(res.dir, {kr.get()});
        check("deep verify with the paper key", d2.ok);
        auto ix = ar::read_index(res.dir, {kb.get()});
        check("index: archive name and date", ix.archive == "yearly-2026-10-11" && ix.created == "2026-10-11");
        check("index lists nested, long, unicode, link",
              has(ix, "Documents/sub/deep/x.txt") && has(ix, "Documents/sub/" + longname + ".txt") &&
              has(ix, "Documents/caf\xc3\xa9 \xc3\xb1.txt") && has(ix, "Documents/link-to-a") && has(ix, "Pictures/p.jpg"));
        check("index omits excluded", !has(ix, "Documents/.cache") && !has(ix, "Documents/node_modules/m.js") &&
                                      !has(ix, "Documents/keep.o") && !has(ix, "Documents/Projects/old"));
        check("index keeps the skipped list", ix.skipped.size() == 1);
        auto stranger = v::SoftwareKey::generate();
        expect_err("index needs a key", Errc::NoKey, [&] { (void)ar::read_index(res.dir, {stranger.get()}); });
    }

    // ── restore ─────────────────────────────────────────────────────────────
    std::cout << "\n-- restore --\n";
    {
        const fs::path out = T / "restore";
        auto r = ar::restore(res.dir, {ka.get()}, out, {});
        const fs::path R = out / "yearly-2026-10-11";
        check("full restore completes", r.complete && r.dir == R && r.files == 7, r.error);
        check("big.bin byte-identical", slurp(R / "Documents" / "big.bin") == big);
        check("nested + long + unicode identical",
              slurp(R / "Documents" / "sub" / "deep" / "x.txt") == std::string(200000, 'x') &&
              slurp(R / "Documents" / "sub" / (longname + ".txt")) == "long path\n" &&
              slurp(R / "Documents" / "caf\xc3\xa9 \xc3\xb1.txt") == "unicode name\n");
        check("empty file restored empty", fs::exists(R / "Documents" / "empty.txt") && fs::file_size(R / "Documents" / "empty.txt") == 0);
        check("symlink restored as a symlink", fs::is_symlink(R / "Documents" / "link-to-a") &&
                                                fs::read_symlink(R / "Documents" / "link-to-a") == "a.txt");
        struct stat sb{};
        ::stat((R / "Documents" / "a.txt").c_str(), &sb);
        check("mtime kept", sb.st_mtime == 1000000000);
        check("excluded never came back", !fs::exists(R / "Documents" / ".cache") && !fs::exists(R / "Documents" / "keep.o"));
        expect_err("restore twice to the same place refused", Errc::Io, [&] { (void)ar::restore(res.dir, {ka.get()}, out, {}); });

        const fs::path out2 = T / "restore-some";
        auto r2 = ar::restore(res.dir, {kr.get()}, out2, {"Pictures", "Documents/sub/deep/*"});
        const fs::path R2 = out2 / "yearly-2026-10-11";
        check("selected restore (paper key): just those",
              r2.complete && fs::exists(R2 / "Pictures" / "p.jpg") && fs::exists(R2 / "Documents" / "sub" / "deep" / "x.txt") &&
              !fs::exists(R2 / "Documents" / "big.bin") && r2.files == 2, std::to_string(r2.files) + " files");
    }

    // ── damage ──────────────────────────────────────────────────────────────
    std::cout << "\n-- damage --\n";
    {
        const fs::path D = T / "damaged" / "yearly-2026-10-11";
        fs::create_directories(D.parent_path());
        fs::copy(res.dir, D);
        const fs::path p2 = D / res.parts[2].file;
        std::string bytes = slurp(p2);
        bytes[bytes.size() / 2] ^= 1;
        put(p2, bytes);
        auto v1 = ar::verify_parts(D);
        check("flipped byte: hash check names the part", !v1.ok && v1.problems.front().find(".002") != std::string::npos,
              v1.problems.empty() ? "" : v1.problems.front());
        // Fix the manifest hash so only the seal can catch it.
        std::string man = slurp(D / "yearly-2026-10-11.manifest.json");
        const std::string old_h = res.parts[2].sha256, new_h = ar::sha256_file(p2);
        man.replace(man.find(old_h), old_h.size(), new_h);
        put(D / "yearly-2026-10-11.manifest.json", man);
        check("...manifest doctored: hashes now pass", ar::verify_parts(D).ok);
        bool deep_caught = false;
        std::string why;
        try { deep_caught = !ar::verify_deep(D, {ka.get()}).ok; }
        catch (const v::Error& e) { deep_caught = e.code() == Errc::Corrupt; why = e.what(); }
        check("deep verify still catches it (the seal)", deep_caught, why);
        auto r = ar::restore(D, {ka.get()}, T / "restore-damaged", {});
        check("restore stops, says why", !r.complete && r.error.find("authentication") != std::string::npos, r.error);
        check("partial kept as .INCOMPLETE, never as the archive name",
              r.dir.filename() == "yearly-2026-10-11.INCOMPLETE" && !fs::exists(T / "restore-damaged" / "yearly-2026-10-11"));

        const fs::path E = T / "short" / "yearly-2026-10-11";
        fs::create_directories(E.parent_path());
        fs::copy(res.dir, E);
        fs::remove(E / res.parts.back().file);
        auto v2 = ar::verify_parts(E);
        check("missing last part: named", !v2.ok && v2.problems.front().find("missing") != std::string::npos);
        // Drop the last part from the manifest too: only the seal can know.
        man = slurp(E / "yearly-2026-10-11.manifest.json");
        auto j = nlohmann::json::parse(man);
        j["parts"].erase(j["parts"].size() - 1);
        put(E / "yearly-2026-10-11.manifest.json", j.dump());
        bool trunc = false;
        try { trunc = !ar::verify_deep(E, {ka.get()}).ok; }
        catch (const v::Error& e) { trunc = e.code() == Errc::Truncated || e.code() == Errc::Corrupt; why = std::string(v::errc_name(e.code())) + ": " + e.what(); }
        check("last part gone + manifest edited: deep verify catches truncation", trunc, why);
    }

    // ── hostile + appended ──────────────────────────────────────────────────
    std::cout << "\n-- hostile archive, appended data --\n";
    {
        // A tar.zst with "../escape.txt" in it, sealed properly to our keys.
        std::string tarzst;
        struct ::archive* a = archive_write_new();
        archive_write_set_format_pax_restricted(a);
        archive_write_add_filter_zstd(a);
        archive_write_set_bytes_in_last_block(a, 1);   // else zero padding follows the zstd frame
        archive_write_open2(a, &tarzst, nullptr,
            [](struct ::archive*, void* ctx, const void* b, size_t n) -> la_ssize_t {
                static_cast<std::string*>(ctx)->append(static_cast<const char*>(b), n);
                return static_cast<la_ssize_t>(n); }, nullptr, nullptr);
        for (const char* path : {"ok.txt", "../escape.txt"}) {
            archive_entry* e = archive_entry_new();
            archive_entry_set_pathname(e, path);
            archive_entry_set_filetype(e, AE_IFREG);
            archive_entry_set_perm(e, 0644);
            archive_entry_set_size(e, 4);
            archive_write_header(a, e);
            archive_write_data(a, "evil", 4);
            archive_entry_free(e);
        }
        archive_write_close(a);
        archive_write_free(a);

        const fs::path H = T / "hostile" / "evil-2026-01-01";
        fs::create_directories(H);
        std::vector<ar::PartInfo> parts;
        {
            ar::PartSink sink(H, "evil-2026-01-01", 1 << 20);
            std::ostream os(&sink);
            v::SealWriter sw(os, rs);
            sw.write(reinterpret_cast<const std::uint8_t*>(tarzst.data()), tarzst.size());
            sw.finish();
            parts = sink.finish();
        }
        nlohmann::json m;
        m["parts"] = nlohmann::json::array();
        for (const auto& pi : parts) m["parts"].push_back({{"file", pi.file}, {"size", pi.size}, {"sha256", pi.sha256}});
        put(H / "evil-2026-01-01.manifest.json", m.dump());
        const fs::path out = T / "hostile-out";
        auto r = ar::restore(H, {ka.get()}, out, {});
        check("'../' in an archive: restore refuses", !r.complete && r.error.find("unsafe path") != std::string::npos, r.error);
        check("nothing written outside the restore folder", !fs::exists(T / "hostile-out" / "escape.txt") &&
                                                             !fs::exists(T / "escape.txt"));

        // Bytes appended after the final chunk, manifest doctored to match:
        // libarchive is satisfied before reaching them; the drain is not.
        const fs::path A = T / "appended" / "yearly-2026-10-11";
        fs::create_directories(A.parent_path());
        fs::copy(res.dir, A);
        const fs::path last = A / res.parts.back().file;
        std::string tail = slurp(last) + "appended junk";
        put(last, tail);
        auto j = nlohmann::json::parse(slurp(A / "yearly-2026-10-11.manifest.json"));
        j["parts"].back()["size"] = tail.size();
        j["parts"].back()["sha256"] = ar::sha256_file(last);
        put(A / "yearly-2026-10-11.manifest.json", j.dump());
        check("...hashes pass after doctoring", ar::verify_parts(A).ok);
        bool caught = false;
        std::string why;
        try { caught = !ar::verify_deep(A, {ka.get()}).ok; }
        catch (const v::Error& e) { caught = true; why = std::string(v::errc_name(e.code())) + ": " + e.what(); }
        check("appended data: deep verify catches it", caught, why);
        auto r2 = ar::restore(A, {ka.get()}, T / "appended-out", {});
        check("appended data: restore does not call it complete", !r2.complete, r2.error);
    }

    // ── s006: what the window needs ─────────────────────────────────────────
    std::cout << "\n-- scan, sets, exact restore, cancel (s006) --\n";
    {
        const fs::path out0 = T / "outbox";
        const auto sc = ar::scan(p);
        check("scan counts what create read", sc.files == 7 && sc.links == 1 && sc.bytes == 6 + big.size() + 200000 + 13 + 10 + 5000,
              std::to_string(sc.files) + " files, " + std::to_string(sc.bytes) + " bytes");
        int ticks = 0;
        (void)ar::scan(p, [&](const std::string& w, std::uint64_t) { if (w.empty()) ++ticks; });
        check("scan ticks", ticks >= 1);

        // A leftover .incomplete with a manifest, and a folder with a broken one.
        put(out0 / "junk.incomplete" / "junk.incomplete.manifest.json", "{}");
        put(out0 / "broken" / "broken.manifest.json", "not json");
        put(out0 / "not-an-archive" / "readme.txt", "x");
        const auto sets = ar::list_sets(out0);
        bool found = false, broken = false, inc = false, stray = false;
        for (const auto& si : sets) {
            if (si.name == "yearly-2026-10-11") found = si.problem.empty() && si.parts == res.parts.size() &&
                                                    si.total_size == res.bytes_out && si.created == "2026-10-11";
            if (si.name == "broken") broken = !si.problem.empty();
            if (si.name == "junk.incomplete") inc = true;
            if (si.name == "not-an-archive") stray = true;
        }
        check("list_sets: the archive, from its manifest", found);
        check("list_sets: a broken manifest is listed with why", broken);
        check("list_sets: never an .incomplete, never a plain folder", !inc && !stray);
        fs::remove_all(out0 / "junk.incomplete");
        fs::remove_all(out0 / "broken");
        fs::remove_all(out0 / "not-an-archive");

        // Literal names: "a[1].txt" is a name, not a pattern.
        const fs::path lit = T / "src3" / "Lit";
        put(lit / "a[1].txt", "bracket");
        put(lit / "a1.txt", "plain");
        put(lit / "dir" / "x", "in dir");
        put(lit / "dirx" / "y", "in dirx");
        ar::Profile lp;
        lp.name = "lit";
        lp.sources = {lit};
        lp.outbox = T / "outbox-lit";
        const auto lr = ar::create(lp, rs, "2026-10-12");
        const auto rp = ar::restore_paths(lr.dir, {ka.get()}, T / "lit-out", {"Lit/a[1].txt", "Lit/dir"});
        const fs::path L = T / "lit-out" / "lit-2026-10-12" / "Lit";
        check("restore_paths: literal name and a whole folder", rp.complete && slurp(L / "a[1].txt") == "bracket" &&
              slurp(L / "dir" / "x") == "in dir", rp.error);
        check("restore_paths: no pattern match, no prefix match", !fs::exists(L / "a1.txt") && !fs::exists(L / "dirx"));
        expect_err("restore_paths: nothing chosen refused", Errc::Io,
                   [&] { (void)ar::restore_paths(lr.dir, {ka.get()}, T / "lit-out2", {}); });

        // Cancel: a callback that throws Cancelled stops the run, cleanup as any failure.
        auto stop = [](const std::string& w, std::uint64_t) {
            if (w.empty()) throw v::Error(Errc::Cancelled, "cancelled");
        };
        lp.outbox = T / "outbox-cancel";
        {
            ar::Profile e = lp;
            e.sources.clear();
            expect_err("create: no folders refused", Errc::Io, [&] { (void)ar::create(e, rs, "2026-10-13"); });
        }
        expect_err("create: cancel stops it", Errc::Cancelled, [&] { (void)ar::create(lp, rs, "2026-10-13", stop); });
        check("create: cancel leaves nothing", !fs::exists(lp.outbox / "lit-2026-10-13") &&
              !fs::exists(lp.outbox / "lit-2026-10-13.incomplete"));
        expect_err("deep verify: cancel stops it", Errc::Cancelled, [&] { (void)ar::verify_deep(res.dir, {ka.get()}, stop); });
        // Restore checks between entries every 256 and every 32 MiB: a big
        // file makes it tick inside the data.
        const fs::path huge = T / "src4" / "Huge";
        put(huge / "h.bin", rnd(40u << 20));
        ar::Profile hp;
        hp.name = "huge";
        hp.sources = {huge};
        hp.outbox = T / "outbox-huge";
        hp.zstd_level = 1;
        const auto hr = ar::create(hp, rs, "2026-10-12");
        const auto rc = ar::restore(hr.dir, {ka.get()}, T / "huge-out", {}, stop);
        check("restore: cancel stops it, partial kept as .INCOMPLETE", !rc.complete && rc.error == "cancelled" &&
              rc.dir.filename() == "huge-2026-10-12.INCOMPLETE" && !fs::exists(T / "huge-out" / "huge-2026-10-12"), rc.error);
        {
            std::uint64_t ticks = 0, last = 0;
            const auto vp = ar::verify_parts(hr.dir, [&](const std::string&, std::uint64_t n) { ++ticks; last = n; });
            check("verify_parts: ticks as it hashes", vp.ok && ticks >= 1 && last <= vp.bytes,
                  std::to_string(ticks) + " ticks, last " + std::to_string(last));
            expect_err("verify_parts: cancel stops it", Errc::Cancelled, [&] { (void)ar::verify_parts(hr.dir, stop); });
        }
    }

    // ── one folder -> one sealed tar.zst (s009, the hot folder) ─────────────
    std::cout << "\n-- seal_folder (s009) --\n";
    {
        const fs::path fo = T / "bundle" / "Taxes 2025";
        put(fo / "w2.pdf", rnd(300000));
        put(fo / "empty.txt", "");
        put(fo / "receipts" / "r1.txt", std::string(50000, 'r'));
        put(fo / ".hidden", "kept too");
        fs::create_symlink("w2.pdf", fo / "latest");
        const fs::path out = T / "bundle" / "Taxes 2025.tar.zst.smsn";
        const auto b = ar::seal_folder(fo, out, rs);
        check("sealed: one file, no .part", fs::exists(out) && !fs::exists(T / "bundle" / "Taxes 2025.tar.zst.smsn.part"));
        check("counts: 4 files, 2 folders, 1 link", b.files == 4 && b.dirs == 2 && b.links == 1,
              std::to_string(b.files) + "/" + std::to_string(b.dirs) + "/" + std::to_string(b.links));
        v::open_file(out, T / "bundle" / "t.tar.zst", {kr.get()});
        fs::create_directories(T / "bundle" / "x");
        const std::string cmd = "tar --zstd -xf '" + (T / "bundle" / "t.tar.zst").string() + "' -C '" +
                                (T / "bundle" / "x").string() + "' && diff -r --no-dereference '" + fo.string() +
                                "' '" + (T / "bundle" / "x" / "Taxes 2025").string() + "' >/dev/null";
        check("the paper key opens it; plain tar --zstd unpacks the same folder", std::system(cmd.c_str()) == 0);
        expect_err("refuses to overwrite", Errc::Io, [&] { (void)ar::seal_folder(fo, out, rs); });
        expect_err("policy: one YubiKey refused", Errc::Policy,
                   [&] { (void)ar::seal_folder(fo, T / "bundle" / "weak.smsn", {rs[0], rs[2]}); });
        check("policy refusal: nothing written", !fs::exists(T / "bundle" / "weak.smsn") &&
                                                 !fs::exists(T / "bundle" / "weak.smsn.part"));
        // docs holds a pipe: the yearly archive skips it, a sealed folder refuses.
        expect_err("a folder with a pipe in it: refused (fail closed)", Errc::Io,
                   [&] { (void)ar::seal_folder(docs, T / "bundle" / "docs.smsn", rs); });
        check("refusal: nothing left", !fs::exists(T / "bundle" / "docs.smsn") && !fs::exists(T / "bundle" / "docs.smsn.part"));
        expect_err("not a folder: refused", Errc::Io,
                   [&] { (void)ar::seal_folder(fo / "w2.pdf", T / "bundle" / "f.smsn", rs); });

        // s012 (M8): the listing comes back, and ONE file comes out (catalog -> Open).
        bool listed = false;
        for (const auto& e : b.entries) listed = listed || (e.path == "Taxes 2025/receipts/r1.txt" && e.size == 50000);
        check("s012: BundleResult carries the listing", b.entries.size() == 7 && listed, std::to_string(b.entries.size()));
        const fs::path ro = T / "bundle" / "one";
        fs::create_directories(ro);
        const auto r1 = ar::restore_bundle_paths(out, {ka.get()}, ro, {"Taxes 2025/receipts/r1.txt"});
        check("s012: one file out of a sealed folder", r1.complete && r1.files == 1 &&
                  r1.dir == ro / "Taxes 2025" &&
                  slurp(ro / "Taxes 2025" / "receipts" / "r1.txt") == std::string(50000, 'r') &&
                  !fs::exists(ro / "Taxes 2025" / "w2.pdf"), r1.error);
        expect_err("s012: again into the same place: refused", Errc::Io,
                   [&] { (void)ar::restore_bundle_paths(out, {ka.get()}, ro, {"Taxes 2025/empty.txt"}); });
        const fs::path ro2 = T / "bundle" / "two";
        fs::create_directories(ro2);
        auto stranger = v::SoftwareKey::generate();
        const auto r2 = ar::restore_bundle_paths(out, {stranger.get()}, ro2, {"Taxes 2025/empty.txt"});
        check("s012: a key that is not a recipient: fails, nothing complete", !r2.complete && !r2.error.empty() &&
                  !fs::exists(ro2 / "Taxes 2025"), r2.error);
    }

    fs::remove_all(T);
    std::cout << "-----------------------------------------------\n"
              << g_pass << " pass / " << g_fail << " fail\n";
    return g_fail == 0 ? 0 : 1;
}
