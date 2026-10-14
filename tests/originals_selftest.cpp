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
    check("no Deep Check yet -> not ready", only(std::nullopt, o::Verdict::NoDeep));
    // A quick check is not enough.
    for (const auto& e : items) c::record_check(CP, c::health::quick(e, rs), rs);
    items = load(deep);
    check("a quick check does not count", only(std::nullopt, o::Verdict::NoDeep));
    for (const auto& e : items) {
        const auto r = c::health::deep(e, *kb);
        check("deep check passes: " + e.name, r.ok, r.note);
        c::record_check(CP, r, rs);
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

    std::cout << g_pass << " pass / " << g_fail << " fail\n";
    fs::remove_all(T);
    return g_fail ? 1 : 0;
}
