// samson_originals_selftest -- M10 (s014), headless, software keys.
//   The gate (kept original unchanged + a Deep Check after the seal + a
//   byte-identical copy in the second home), the second home (refused
//   inside ~/Samson), mirror (new / same / bit rot repaired / nothing
//   deleted there), clean (to Samson Trash -- never a delete; refused items
//   stay), revised files (a file edited at its From place; a folder grown).
//
//   ./build/samson_originals_selftest

#include "catalog/Catalog.hpp"
#include "catalog/Health.hpp"
#include "hot/Hot.hpp"
#include "originals/Originals.hpp"
#include "prefs/Settings.hpp"
#include "vault/Seal.hpp"

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <set>
#include <sys/stat.h>
#include <unistd.h>

namespace c = samson::catalog;
namespace o = samson::originals;
namespace h = samson::hot;
namespace v = samson::vault;
namespace fs = std::filesystem;

namespace {
int g_pass = 0, g_fail = 0;
void check(const std::string& name, bool ok, const std::string& detail = "") {
    if (ok) { ++g_pass; std::cout << "  PASS  " << name; }
    else    { ++g_fail; std::cout << "  FAIL  " << name; }
    if (!detail.empty()) std::cout << "  (" << detail << ")";
    std::cout << "\n";
}
void put(const fs::path& p, const std::string& s) {
    fs::create_directories(p.parent_path());
    std::ofstream(p, std::ios::binary) << s;
}
std::string slurp(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(f), {});
}
std::size_t count_in(const fs::path& d) {
    std::size_t n = 0;
    std::error_code ec;
    for (auto it = fs::directory_iterator(d, ec); !ec && it != fs::directory_iterator(); it.increment(ec)) ++n;
    return n;
}
}  // namespace

int main() {
    std::cout << "samson_originals_selftest\n";
    const fs::path T = fs::temp_directory_path() / "samson_originals_selftest";
    fs::remove_all(T);
    fs::create_directories(T / "home");
    // Everything inside T: the catalog, the config, the Trash, ~/Samson.
    ::setenv("HOME", (T / "home").c_str(), 1);
    ::setenv("XDG_CONFIG_HOME", (T / "config").c_str(), 1);
    ::setenv("XDG_DATA_HOME", (T / "home/.local/share").c_str(), 1);
    ::setenv("SAMSON_CATALOG_DIR", (T / "catalog").c_str(), 1);
    const h::Paths HP = h::paths_at(T / "home/Samson");
    h::ensure(HP);
    const c::Paths CP = c::default_paths();
    auto in_trash = [&](const std::string& name) {
        for (const auto& t : o::trash_list(HP)) if (t.name == name && fs::exists(t.what)) return t;
        return o::TrashItem{};
    };

    auto ka = v::SoftwareKey::generate(), kb = v::SoftwareKey::generate(), kr = v::SoftwareKey::generate();
    const std::vector<v::Recipient> rs = {{v::KeyKind::Piv, ka->public_key(), "5C NFC"},
                                          {v::KeyKind::Piv, kb->public_key(), "5Ci"},
                                          {v::KeyKind::Recovery, kr->public_key(), "Paper"}};

    // Two things sealed the hot-folder way: a file, a folder.
    const fs::path docs = T / "home/Documents";
    put(docs / "return.pdf", std::string(200000, 'r') + "end");
    put(docs / "Taxes/2025/w2.pdf", "w2 contents");
    put(docs / "Taxes/notes.txt", "notes");
    const auto rf = h::process(docs / "return.pdf", HP, rs, "right-click");
    const auto rd = h::process(docs / "Taxes", HP, rs, "right-click");
    check("sealed a file and a folder; originals kept in seal-done", rf.ok && rd.ok && fs::exists(rf.kept) && fs::exists(rd.kept),
          rf.why + rd.why);

    auto load = [&](std::map<std::string, c::Check>& deep) {
        auto cat = c::Catalog::open(CP, *ka, rs);
        deep = cat.last_checks(true);
        return o::items_for(cat);
    };
    std::map<std::string, c::Check> deep;
    auto items = load(deep);
    check("the catalog has both, with Kept", items.size() == 2 && !items[0].kept.empty() && !items[1].kept.empty());

    auto verdicts = [&](const std::optional<fs::path>& home) {
        std::set<o::Verdict> vs;
        for (const auto& r : o::review(items, deep, home, HP)) vs.insert(r.verdict);
        return vs;
    };
    auto only = [&](const std::optional<fs::path>& home, o::Verdict v) {
        const auto vs = verdicts(home);
        return vs.size() == 1 && *vs.begin() == v;
    };

    std::cout << "the gate\n";
    // s016 (review): a folder needs its CONTENT fingerprint (from the seal) first.
    check("no Deep Check yet -> not ready (the file: no deep; the folder: no fingerprint)",
          verdicts(std::nullopt) == std::set<o::Verdict>{o::Verdict::NoDeep, o::Verdict::NoPrint});
    // A quick check is not enough.
    for (const auto& e : items) c::record_check(CP, c::health::quick(e, rs), rs);
    items = load(deep);
    check("a quick check does not count",
          verdicts(std::nullopt) == std::set<o::Verdict>{o::Verdict::NoDeep, o::Verdict::NoPrint});
    for (const auto& e : items) {
        const auto r = c::health::deep(e, *kb);
        check("deep check passes: " + e.name, r.ok, r.note);
        c::record_check(CP, r, rs);
        if (e.kind == "folder")
            check("deep check of the folder takes its content fingerprint", c::health::learn(CP, e, r, rs) && !r.learned_sha256.empty());
    }
    items = load(deep);
    check("deep checked, no second home -> not ready", only(std::nullopt, o::Verdict::NoHome));

    std::cout << "the second home\n";
    bool refused = false;
    try { o::set_second_home(HP.root / "backup", HP); } catch (const std::exception&) { refused = true; }
    check("a second home inside ~/Samson is refused", refused);
    refused = false;
    try { o::set_second_home(T / "nope", HP); } catch (const std::exception&) { refused = true; }
    check("a folder that is not there is refused", refused);
    const fs::path B = T / "drive/Samson";
    fs::create_directories(B);
    o::set_second_home(B, HP);
    check("set and read back", o::second_home() && fs::equivalent(*o::second_home(), B));
    const auto home = o::second_home();
    check("no copy there yet -> not ready", only(home, o::Verdict::NoCopy));
    check("copy_of: a file outside sealed/ has none", !o::copy_of(docs / "x.smsn", B, HP));

    std::cout << "mirror\n";
    put(HP.sealed / ".hidden", "x");
    put(HP.sealed / "half.smsn.part", "x");
    auto m = o::mirror(B, false, HP);
    check("copied both, skipped hidden + .part", m.copied == 2 && m.problems.empty() && !fs::exists(B / ".hidden") &&
                                                     !fs::exists(B / "half.smsn.part"),
          std::to_string(m.copied));
    m = o::mirror(B, false, HP);
    check("again: nothing copied, 2 the same", m.copied == 0 && m.same == 2);
    check("all three hold -> ready", only(home, o::Verdict::Ready));

    // Bit rot in the copy: same size, same date, one byte off.
    const auto copy = *o::copy_of(rf.out, B, HP);
    const auto when = fs::last_write_time(copy);
    {
        std::string s = slurp(copy);
        s[s.size() / 2] ^= 1;
        put(copy, s);
        fs::last_write_time(copy, when);
    }
    bool differs = false;
    for (const auto& r : o::review(items, deep, home, HP)) differs = differs || r.verdict == o::Verdict::CopyDiffers;
    check("one flipped byte in the copy -> not ready", differs);
    m = o::mirror(B, false, HP);
    check("a quick mirror does not see it (same size + date)", m.repaired == 0 && m.same == 2);
    m = o::mirror(B, true, HP);
    check("mirror --verify copies it again", m.repaired == 1 && o::same_bytes(rf.out, copy));
    check("ready again", only(home, o::Verdict::Ready));

    std::cout << "the kept original\n";
    {
        const std::string was = slurp(rf.kept);
        put(rf.kept, was + "more");
        bool ch = false;
        for (const auto& r : o::review(items, deep, home, HP)) ch = ch || (r.verdict == o::Verdict::Changed && r.item.kind == "file");
        check("the kept file edited -> changed", ch);
        put(rf.kept, was);   // the same bytes, a new date: the SHA-256 decides
        check("the same bytes again (new date) -> ready", only(home, o::Verdict::Ready));
    }
    put(rd.kept / "added.txt", "new");
    {
        std::string why;
        for (const auto& r : o::review(items, deep, home, HP)) if (r.item.kind == "folder") why = r.why;
        check("a file added to the kept folder -> changed", why.find("added") != std::string::npos, why);
    }
    fs::remove(rd.kept / "added.txt");
    check("folder_differs: same", o::folder_differs(rd.kept, items[0].kind == "folder" ? items[0].members : items[1].members).empty());

    std::cout << "a failed Deep Check\n";
    {
        c::Check bad;
        bad.sealed = rf.out.string();
        bad.at = "2999-01-01T00:00:00Z";   // later than any other: the latest
        bad.level = "deep";
        bad.ok = false;
        bad.note = "chunk 3 does not authenticate";
        c::record_check(CP, bad, rs);
        items = load(deep);
        bool failed = false;
        for (const auto& r : o::review(items, deep, home, HP)) failed = failed || r.verdict == o::Verdict::DeepFailed;
        check("the latest deep check failed -> not ready", failed);
    }

    std::cout << "clean\n";
    {
        const auto res = o::clean(items, deep, home, HP);
        check("the failed one refused, the folder to Samson Trash", res.trashed == 1 && res.refused == 1,
              std::to_string(res.trashed) + " / " + std::to_string(res.refused));
        check("the folder is in Samson Trash, whole", fs::exists(in_trash(rd.kept.filename()).what / "2025/w2.pdf"));
        check("Samson Trash is private (0700)", (fs::status(o::trash_dir(HP)).permissions() & fs::perms::others_all) == fs::perms::none);
        check("the refused file is still kept", fs::exists(rf.kept));
        check("the .smsn files are untouched", fs::exists(rf.out) && fs::exists(rd.out));
        check("the second home is untouched", count_in(B) == 2);
        // A good deep check again (later still): the file goes too.
        auto r = c::health::deep(items[0].kind == "file" ? items[0] : items[1], *kr);
        r.at = "2999-01-02T00:00:00Z";
        c::record_check(CP, r, rs);
        items = load(deep);
        const auto res2 = o::clean(items, deep, home, HP);
        check("then the file goes to Samson Trash", res2.trashed == 1 && res2.refused == 0 && !fs::exists(rf.kept) &&
                                                       !in_trash(rf.kept.filename()).name.empty());
        const auto res3 = o::clean(items, deep, home, HP);
        check("nothing left: nothing done", res3.trashed == 0 && res3.refused == 0);
        bool gone = false;
        for (const auto& rv : o::review(items, deep, home, HP)) gone = gone || rv.verdict == o::Verdict::Gone;
        check("review says already removed", gone);
    }

    std::cout << "Samson Trash: put back, delete for good, empty\n";
    {
        auto list = o::trash_list(HP);
        check("two in Samson Trash, newest first, with where they came from",
              list.size() == 2 && list[0].name == rf.kept.filename() && list[0].from == rf.kept.string() &&
                  list[1].from == rd.kept.string() && list[0].bytes > 0 && !list[0].moved_at.empty(),
              std::to_string(list.size()));
        check("put back: the file is in seal-done again", o::put_back(list[0], HP).empty() && fs::exists(rf.kept) &&
                                                             o::trash_list(HP).size() == 1);
        bool ready = false;
        for (const auto& rv : o::review(items, deep, home, HP)) ready = ready || (rv.verdict == o::Verdict::Ready && rv.item.kind == "file");
        check("put back, unchanged: the gate passes again", ready);
        // Back into the trash, then a put back onto a taken place is refused.
        o::clean(items, deep, home, HP);
        put(rf.kept, "something else now");
        const auto t = in_trash(rf.kept.filename());
        check("put back refused when something is there now", !o::put_back(t, HP).empty() && fs::exists(t.what));
        fs::remove(rf.kept);
        check("delete for good: gone, the slot too", o::delete_forever(t, HP).empty() && !fs::exists(t.slot));
        o::TrashItem outside;
        outside.slot = rf.out.parent_path();
        outside.name = "x";
        check("delete for good refuses anything outside Samson Trash", !o::delete_forever(outside, HP).empty() && fs::exists(rf.out));
        auto er = o::empty_trash(30, HP);
        check("empty older than 30 days: nothing that young", er.removed == 0 && o::trash_list(HP).size() == 1);
        // Age one by hand: moved 40 days ago.
        {
            auto l = o::trash_list(HP);
            std::ofstream(l[0].slot / "item.json") << R"({"name": ")" + l[0].name + R"(", "moved_at": "2000-01-01T00:00:00Z", "bytes": 5})";
        }
        er = o::empty_trash(30, HP);
        check("empty older than 30 days: the old one goes", er.removed == 1 && o::trash_list(HP).empty());
        check(".smsn files untouched by all of it", fs::exists(rf.out) && fs::exists(rd.out));
    }

    std::cout << "a drive that is not plugged in\n";
    {
        bool threw = false;
        try { o::mirror(T / "unplugged", false, HP); } catch (const std::exception&) { threw = true; }
        check("mirror to a missing home says so", threw);
        const auto vs = verdicts(T / "unplugged");
        check("no copy there -> nothing is ready", !vs.count(o::Verdict::Ready));
    }

    std::cout << "revised\n";
    {
        check("nothing at the From places -> nothing revised", o::revised(items).empty());
        put(docs / "return.pdf", "a new version");
        const auto rv = o::revised(items);
        check("a new return.pdf at its From place is listed", rv.size() == 1 && rv[0].where == docs / "return.pdf" &&
                                                                  rv[0].what.find("edited") != std::string::npos,
              rv.empty() ? "" : rv[0].what);
        put(docs / "Taxes/2025/w2.pdf", "w2 contents");
        put(docs / "Taxes/notes.txt", "notes");
        put(docs / "Taxes/1099.pdf", "new");
        bool folder = false;
        for (const auto& r : o::revised(items)) folder = folder || r.item.kind == "folder";
        check("the Taxes folder back with a new file is listed", folder);
        // Seal the new file again: the newest item for that place matches -> not listed.
        const auto again = h::process(docs / "return.pdf", HP, rs, "right-click");
        items = load(deep);
        bool still = false;
        for (const auto& r : o::revised(items)) still = still || r.item.kind == "file";
        check("re-sealed: no longer listed", again.ok && !still);
    }

    o::clear_second_home();
    check("clear the second home", !o::second_home());

    std::cout << "settings (s014 CP2)\n";
    namespace pf = samson::prefs;
    {
        fs::remove(pf::file());
        const auto d = pf::load();
        check("no file: all defaults", d.settle_seconds == 3 && d.due_days == 30 && d.lease == "week" && d.prove_window_seals &&
                                           d.lock_on_quit && d.style == "system" && d.accent.empty());
        auto s = d;
        s.settle_seconds = 9; s.due_days = 14; s.lease = "month"; s.style = "dark"; s.accent = "#aa0011";
        s.tiles["container"] = "#00ff00"; s.cards = "compact"; s.notify_names = false;
        pf::save(s);
        const auto r = pf::load();
        check("round trip", r.settle_seconds == 9 && r.due_days == 14 && r.lease == "month" && r.style == "dark" &&
                                r.accent == "#aa0011" && r.tiles.at("container") == "#00ff00" && r.cards == "compact" && !r.notify_names);
        put(pf::file(), R"({"settle_seconds": 99999, "due_days": "x", "lease": "year", "style": "pink", "accent": "red",
                          "tiles": {"container": "#12345", "bogus": "#000000", "key": "#abcdef"}, "samson_dir": "relative/path",
                          "future_key": {"kept": true}})");
        const auto b = pf::load();
        check("bad values: clamped or defaults", b.settle_seconds == 600 && b.due_days == 30 && b.lease == "week" &&
                                                     b.style == "system" && b.accent.empty() && b.tiles.size() == 1 &&
                                                     b.tiles.count("key") && b.samson_dir.empty());
        pf::save(b);
        check("an unknown key survives a save", slurp(pf::file()).find("future_key") != std::string::npos);
        put(pf::file(), "{ not json");
        check("a broken file: defaults, no throw", pf::load().settle_seconds == 3);
        ::unsetenv("SAMSON_CATALOG_DIR");
        auto c = pf::defaults();
        c.catalog_dir = (T / "elsewhere").string();
        pf::save(c);
        check("the catalog dir from the settings", pf::catalog_dir() == T / "elsewhere");
        ::setenv("SAMSON_CATALOG_DIR", (T / "catalog").c_str(), 1);
        check("the env var still wins (tests)", pf::catalog_dir() == T / "catalog" && c::default_paths().dir == T / "catalog");
        pf::save(pf::defaults());
        ::unsetenv("SAMSON_HOT_DIR");
        check("samson dir: ~/Samson by default", pf::samson_dir() == T / "home/Samson" && h::default_paths().root == T / "home/Samson");
        auto m = pf::defaults();
        m.samson_dir = (T / "moved/Samson").string();
        pf::save(m);
        check("samson dir from the settings -> the hot folder follows", h::default_paths().sealed == T / "moved/Samson/sealed");
        pf::save(pf::defaults());
    }

    std::cout << "the Samson folder moves: the catalog follows (relocate)\n";
    {
        const fs::path to = T / "moved/Samson";
        fs::create_directories(to.parent_path());
        fs::rename(HP.root, to);
        std::size_t rows = 0;
        {
            auto cat = c::Catalog::open(CP, *ka, rs);
            rows = cat.relocate(HP.root, to);
        }
        std::map<std::string, c::Check> dp;
        const auto moved = load(dp);
        bool all = !moved.empty();
        for (const auto& e : moved) all = all && e.sealed.rfind(to.string(), 0) == 0 && fs::exists(e.sealed);
        check("every sealed place now under the new folder, and there", all, std::to_string(rows) + " rows");
        bool checks_moved = !dp.empty();
        for (const auto& [k, v] : dp) checks_moved = checks_moved && k.rfind(to.string(), 0) == 0;
        check("the checks moved with them", checks_moved);
        auto cat = c::Catalog::open(CP, *ka, rs);
        check("relocate again: nothing to change", cat.relocate(HP.root, to) == 0);
        check("a prefix that only looks alike is left alone", cat.relocate(T / "moved/Sam", T / "x") == 0);
    }

    // ── s015 (M10 CP3b): kept originals inside a container ──────────────────
    // The "container" is a folder on /dev/shm (another filesystem, as a
    // mounted LUKS2 container is), so every move here is a real copy across
    // drives: dates kept, compared, then the source removed.
    std::cout << "s015: kept originals in a container\n";
    {
        const fs::path R = T / "c015/Samson";
        const fs::path SHM = fs::path("/dev/shm") / ("samson_selftest_" + std::to_string(::getpid()));
        fs::remove_all(SHM);
        const fs::path M1 = SHM / "Originals", M2 = SHM / "Originals1";
        fs::create_directories(M1);
        const std::string box = (T / "Originals.samson").string();
        const h::Paths base = h::paths_at(R);
        h::ensure(base);
        auto entry_of = [&](const fs::path& sealed) {
            auto cat = c::Catalog::open(CP, *ka, rs);
            for (const auto& e : o::items_for(cat)) if (e.sealed == sealed.string()) return e;
            return c::Entry{};
        };

        check("no container named: as before", o::paths_with(base, "", {}).done == R / "seal-done" &&
                                                    o::paths_with(base, "", {}).trash == R / "trash" &&
                                                    !o::paths_with(base, "", {}).locked);
        const auto L = o::paths_with(base, box, {});
        check("named, locked: originals wait in .waiting", L.locked && L.arrive() == R / ".waiting" &&
                                                               o::box_name(L) == "Originals");

        // Sealed while it is locked: the original waits, its entry beside it.
        put(T / "c015/in/letter.txt", "dear Scott");
        put(T / "c015/in/Receipts/a.pdf", "receipt a");
        put(T / "c015/in/Receipts/sub/b.pdf", "receipt b");
        fs::last_write_time(T / "c015/in/Receipts/a.pdf", fs::file_time_type::clock::now() - std::chrono::hours(500));
        const auto w1 = h::process(T / "c015/in/letter.txt", L, rs, "right-click");
        const auto w2 = h::process(T / "c015/in/Receipts", L, rs, "right-click");
        check("sealed while locked: the original waits", w1.ok && w2.ok && w1.waits && w2.waits &&
                                                            w1.kept == R / ".waiting/letter.txt" && fs::exists(w2.kept),
              w1.why + w2.why);
        check("... with its catalog entry beside it", fs::exists(h::entry_for(L, w1.kept)) && fs::exists(h::entry_for(L, w2.kept)));
        check(".waiting is private (0700)",
              (fs::status(R / ".waiting").permissions() & fs::perms::all) == fs::perms::owner_all);
        check("o::waiting lists the two", o::waiting(L).size() == 2);
        {
            const auto e = entry_of(w1.out);
            std::map<std::string, c::Check> none;
            const auto r = o::judge(e, none, std::nullopt, L);
            check("the catalog says Kept = .waiting; the gate: waiting", e.kept == w1.kept.string() && r.verdict == o::Verdict::Waiting,
                  e.kept + " / " + o::words(r.verdict));
        }
        check("locked: Samson Trash lists nothing, refuses a move",
              o::trash_list(L).empty() && !o::to_trash(w1.kept, c::Entry{}, 1, L).empty());
        check("locked: nothing filed", o::file_waiting(L, rs).filed == 0 && fs::exists(w1.kept));

        // Opened: file them.
        put(M1 / "seal-done/letter.txt", "an older letter");   // a name already taken there
        const auto O = o::paths_with(base, box, M1);
        check("open: seal-done and trash inside the container", !O.locked && O.done == M1 / "seal-done" &&
                                                                    O.trash == M1 / "trash" && O.arrive() == O.done);
        const auto fr = o::file_waiting(O, rs);
        check("filed 2 across drives, no problems", fr.filed == 2 && fr.problems.empty() && fr.catalog.empty(),
              fr.problems.empty() ? fr.catalog : fr.problems.front());
        check("... .waiting is empty, the entries gone", o::waiting(O).empty() && !fs::exists(h::entry_for(L, w1.kept)));
        check("a taken name: \"letter (2).txt\", the old one untouched",
              slurp(M1 / "seal-done/letter (2).txt") == "dear Scott" && slurp(M1 / "seal-done/letter.txt") == "an older letter");
        {
            const auto e1 = entry_of(w1.out), e2 = entry_of(w2.out);
            check("the catalog: Kept = inside the container", e1.kept == (M1 / "seal-done/letter (2).txt").string() &&
                                                                 e2.kept == (M1 / "seal-done/Receipts").string(),
                  e1.kept + " / " + e2.kept);
            check("the folder came across whole, dates kept (the gate's listing matches)",
                  o::folder_differs(M1 / "seal-done/Receipts", e2.members).empty(),
                  o::folder_differs(M1 / "seal-done/Receipts", e2.members));
            check("the file's bytes: the SHA-256 taken at the seal", o::sha256_file(M1 / "seal-done/letter (2).txt") == e1.sha256);
            check("the same id as before (one item, recorded again)", e1.id == entry_of(w1.out).id && !e1.id.empty());
            // The gate inside the container: Deep Check + the second home, then Samson Trash -- one rename inside it.
            const auto dr = c::health::deep(e1, *kb);
            c::record_check(CP, dr, rs);
            const fs::path H2 = T / "c015/home2";
            fs::create_directories(H2);
            std::map<std::string, c::Check> dp;
            { auto cat = c::Catalog::open(CP, *ka, rs); dp = cat.last_checks(true); }
            o::mirror(H2, false, O);
            const auto cr = o::clean({entry_of(w1.out)}, dp, H2, O);
            check("open: the gate passes, to Samson Trash inside the container",
                  dr.ok && cr.trashed == 1 && o::trash_list(O).size() == 1 &&
                      o::trash_list(O)[0].slot.parent_path() == M1 / "trash" && !fs::exists(M1 / "seal-done/letter (2).txt"),
                  cr.problems.empty() ? "" : cr.problems.front());
            check("put back: into the container's seal-done", o::put_back(o::trash_list(O)[0], O).empty() &&
                                                               slurp(M1 / "seal-done/letter (2).txt") == "dear Scott");
            // Locked again: the gate says locked, not gone.
            const auto L2 = o::paths_with(base, box, {});
            check("locked again: seal-done points where it was mounted", L2.done == M1 / "seal-done");
            fs::rename(M1, SHM / "away");   // what a locked container looks like: not there
            const auto r2 = o::judge(e2, dp, H2, L2);
            check("locked: the gate says \"in a locked container\", not gone", r2.verdict == o::Verdict::Locked, o::words(r2.verdict));
            fs::rename(SHM / "away", M1);
        }

        // Open, sealing now: the original goes straight in.
        put(T / "c015/in/now.txt", "sealed while open");
        const auto n1 = h::process(T / "c015/in/now.txt", O, rs, "right-click");
        check("open: a new original goes straight into the container", n1.ok && !n1.waits &&
                                                                          n1.kept == M1 / "seal-done/now.txt" &&
                                                                          !fs::exists(T / "c015/in/now.txt"), n1.why);

        // From before the container: <Samson>/seal-done and /trash move in, the catalog told.
        put(T / "c015/in/old.txt", "kept before s015");
        put(T / "c015/in/older.txt", "trashed before s015");
        const auto b1 = h::process(T / "c015/in/old.txt", base, rs, "right-click");
        const auto b2 = h::process(T / "c015/in/older.txt", base, rs, "right-click");
        check("before: two kept in <Samson>/seal-done", b1.ok && b2.ok && b1.kept == R / "seal-done/old.txt");
        check("... one moved to the old Samson Trash", o::to_trash(b2.kept, entry_of(b2.out), 19, base).empty());
        check("older_count: 1 kept + 1 trash item", o::older_count(O) == 2, std::to_string(o::older_count(O)));
        {
            auto cat = c::Catalog::open(CP, *ka, rs);
            const auto fo = o::file_older(O);
            const auto told = o::tell_catalog(O, cat);
            check("file_older: 1 original + 1 trash item in, no problems", fo.filed == 1 && fo.trash == 1 && fo.problems.empty() &&
                                                                              told.empty(),
                  fo.problems.empty() ? told : fo.problems.front());
        }
        check("... the old folders are gone (they were empty)", !fs::exists(R / "seal-done") && !fs::exists(R / "trash"));
        check("... the catalog says the new Kept", entry_of(b1.out).kept == (M1 / "seal-done/old.txt").string(),
              entry_of(b1.out).kept);
        {
            const auto tl = o::trash_list(O);
            const bool ok = tl.size() == 1 && tl[0].from == (M1 / "seal-done/older.txt").string();
            check("... the trash item's From now inside the container", ok, tl.empty() ? "" : tl[0].from);
            check("... and it puts back there", ok && o::put_back(tl[0], O).empty() && fs::exists(M1 / "seal-done/older.txt"));
        }
        check("older_count: 0 now", o::older_count(O) == 0);

        // Mounted somewhere else next time: the catalog follows.
        fs::rename(M1, M2);
        const auto O2 = o::paths_with(base, box, M2);
        check("mounted elsewhere: seen", o::mount_moved(O2) && O2.done == M2 / "seal-done");
        {
            auto cat = c::Catalog::open(CP, *ka, rs);
            const auto fo = o::file_older(O2);
            check("... still seen as moved until the catalog is told", o::mount_moved(O2) && fo.moved.empty());
            const auto told = o::tell_catalog(O2, cat);
            check("file_older + tell_catalog relocate the Kept places", told.empty() && fo.problems.empty(), told);
        }
        check("... every Kept now under the new mount", entry_of(b1.out).kept == (M2 / "seal-done/old.txt").string() &&
                                                           entry_of(w2.out).kept == (M2 / "seal-done/Receipts").string());
        check("... and it is not seen as moved again", !o::mount_moved(O2));

        std::cout << "s015 review fixes\n";
        {
            // #1: a name taken meanwhile is never written over -- nor deleted.
            const fs::path D = SHM / "collide";
            fs::create_directories(D);
            put(D / "x.txt", "someone else's");
            put(T / "c015/col/x.txt", "mine");
            fs::path to = D / "x.txt";
            std::string why;
            const bool moved = h::move_original(T / "c015/col/x.txt", to, why);
            check("across drives onto a taken name: \"x (2).txt\", the other untouched",
                  moved && to == D / "x (2).txt" && slurp(D / "x.txt") == "someone else's" && slurp(to) == "mine", why);
            put(T / "c015/col/y.txt", "mine too");
            put(T / "c015/col/dst/y.txt", "already here");
            fs::path to2 = T / "c015/col/dst/y.txt";
            const bool moved2 = h::move_original(T / "c015/col/y.txt", to2, why);
            check("same drive onto a taken name: \"y (2).txt\", never over it",
                  moved2 && to2 == T / "c015/col/dst/y (2).txt" && slurp(T / "c015/col/dst/y.txt") == "already here");
            bool hidden_left = false;
            for (const auto& d : fs::directory_iterator(D)) hidden_left |= d.path().filename().string().rfind(".samson-", 0) == 0;
            check("no hidden copy left behind", !hidden_left);
            // #2: a folder holding a fifo moves (the fifo is not kept, not counted).
            fs::create_directories(T / "c015/col/Pipes");
            put(T / "c015/col/Pipes/a.txt", "a");
            ::mkfifo((T / "c015/col/Pipes/fifo").c_str(), 0600);
            fs::path to3 = D / "Pipes";
            check("a folder with a fifo moves across drives", h::move_original(T / "c015/col/Pipes", to3, why) &&
                                                                  slurp(to3 / "a.txt") == "a" && !fs::exists(T / "c015/col/Pipes"), why);
        }
        {
            // #8 + #9: a dotfile waits and is filed; with no container named any
            // more, what waits goes to the Samson folder's seal-done.
            put(T / "c015/in/.env", "SECRET=1");
            const auto L3 = o::paths_with(base, box, {});
            const auto d1 = h::process(T / "c015/in/.env", L3, rs, "right-click");
            check("a dotfile waits", d1.ok && d1.waits && o::waiting(L3).size() == 1, d1.why);
            const auto none = o::paths_with(base, "", {});
            const auto fr = o::file_waiting(none, rs);
            check("no container any more: filed into <Samson>/seal-done", fr.filed == 1 && slurp(R / "seal-done/.env") == "SECRET=1");
            check("... and the catalog says so", entry_of(d1.out).kept == (R / "seal-done/.env").string(), entry_of(d1.out).kept);
            fs::remove_all(R / "seal-done");
        }
        {
            // #7: filing cut short after the move -- the ".to" finishes it.
            put(T / "c015/in/cut.txt", "cut short");
            const auto L4 = o::paths_with(base, box, {});
            const auto c1 = h::process(T / "c015/in/cut.txt", L4, rs, "right-click");
            const fs::path ef = h::entry_for(L4, c1.kept);
            fs::path now = M2 / "seal-done/cut.txt";
            std::string why;
            h::move_original(c1.kept, now, why);                 // the move happened...
            put(fs::path(ef.string() + ".to"), now.string());    // ...the catalog was never told
            const auto fr = o::file_waiting(o::paths_with(base, box, M2), rs);
            check("a filing cut short is finished: the catalog told, the entry gone",
                  entry_of(c1.out).kept == now.string() && !fs::exists(ef) && !fs::exists(ef.string() + ".to"),
                  entry_of(c1.out).kept);
            // #6: the Samson folder moved while it waited -- the entry's places follow.
            put(T / "c015/in/moved.txt", "moved root");
            const auto m1 = h::process(T / "c015/in/moved.txt", L4, rs, "right-click");
            const fs::path ef2 = h::entry_for(L4, m1.kept);
            std::string j = slurp(ef2);
            for (std::size_t at; (at = j.find(R.string())) != std::string::npos;) j.replace(at, R.string().size(), "/old/Samson");
            put(ef2, j);
            o::file_waiting(o::paths_with(base, box, M2), rs);
            check("a stale entry (the Samson folder moved): sealed place rebased", entry_of(m1.out).sealed == m1.out.string() &&
                                                                                       entry_of(m1.out).kept == (M2 / "seal-done/moved.txt").string(),
                  entry_of(m1.out).sealed);
        }
        {
            // #5: open at Originals1, items filed there; next time at Originals again.
            put(T / "c015/in/second.txt", "filed at the second mount");
            const auto at2 = o::paths_with(base, box, M2);
            const auto s1 = h::process(T / "c015/in/second.txt", at2, rs, "right-click");
            check("open at the second mount: straight in there", s1.ok && entry_of(s1.out).kept == (M2 / "seal-done/second.txt").string());
            fs::rename(M2, M1);
            const auto at1 = o::paths_with(base, box, M1);
            check("back at the first mount: the catalog has something to be told", o::mount_moved(at1));
            {
                auto cat = c::Catalog::open(CP, *ka, rs);
                check("told", o::tell_catalog(at1, cat).empty());
            }
            check("... the item filed at the second mount now under the first",
                  entry_of(s1.out).kept == (M1 / "seal-done/second.txt").string() && fs::exists(entry_of(s1.out).kept),
                  entry_of(s1.out).kept);
            check("... and nothing left to tell", !o::mount_moved(at1));
            fs::rename(M1, M2);
            { auto cat = c::Catalog::open(CP, *ka, rs); o::paths_with(base, box, M2); o::tell_catalog(o::paths_with(base, box, M2), cat); }
        }

        // hot::ensure with the container locked makes no seal-done anywhere.
        fs::remove_all(T / "c015/fresh");
        auto F = o::paths_with(h::paths_at(T / "c015/fresh"), box, {});
        h::ensure(F);
        check("ensure, locked: seal/ sealed/ made, no seal-done", fs::exists(F.seal) && !fs::exists(T / "c015/fresh/seal-done"));
        fs::remove_all(SHM);
    }

    std::cout << g_pass << " pass / " << g_fail << " fail\n";
    fs::remove_all(T);
    return g_fail ? 1 : 0;
}
