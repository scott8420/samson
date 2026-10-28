// samson_selftest -- the headless core harness.
//
// A seed is only trustworthy if its paradigms are EXERCISED, not just described
// (CANON: "a claim in the doc isn't a fact until a consumer exercises it"). This
// runs the GTK-free core with no display, so a future you can trust the pump and
// the mapping before wiring any widget on top:
//   * Recents  -- move-to-front + trim + the JSON round-trip with stale-prune;
//   * TextMap  -- forward(selection) -> inverse(map_range) round-trips byte-exact
//                 across single-line / multi-line / cross-paragraph / UTF-8, and
//                 chrome lines are never landed on.
//
//   cmake --build build --target samson_selftest && ./build/samson_selftest

#include "core/Recents.hpp"
#include "core/Shortcuts.hpp"
#include "core/Stones.hpp"
#include "core/Files.hpp"
#include "core/Profiles.hpp"
#include "core/Boxes.hpp"
#include "core/Ring.hpp"
#include "vault/Keys.hpp"
#include "core/Runner.hpp"
#include "vault/Seal.hpp"
#include "core/Undo.hpp"
#include "core/TextMap.hpp"
#include "core/Recipes.hpp"
#include <map>
#include <map>
#include <regex>
#include <set>
#include <set>

#include <algorithm>
#include <atomic>
#include <functional>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace core = samson::core;

namespace {
int g_pass = 0, g_fail = 0;
void check(const std::string& name, bool ok, const std::string& detail = "") {
    if (ok) { ++g_pass; std::cout << "  PASS  " << name; }
    else    { ++g_fail; std::cout << "  FAIL  " << name; }
    if (!detail.empty()) std::cout << "  (" << detail << ")";
    std::cout << "\n";
}

// The FORWARD mapping, mirroring what a viewer's selection() would do: a
// (al,ac)-(cl,cc) mark -> V byte endpoints -> codepoint range + quote. Returns
// the byte endpoints too, so the round-trip through map_range can be exact.
struct Fwd { int cp_start, cp_end, bstart, bend; std::string quote, V; };
Fwd forward(const std::vector<core::FlatLine>& flat, int al, int ac, int cl, int cc) {
    std::vector<int> off;
    std::string V = core::visible_text(flat, off);
    int bstart = off[static_cast<std::size_t>(al)] +
                 std::min(ac, static_cast<int>(flat[static_cast<std::size_t>(al)].text.size()));
    int bend   = off[static_cast<std::size_t>(cl)] +
                 std::min(cc, static_cast<int>(flat[static_cast<std::size_t>(cl)].text.size()));
    std::string quote = V.substr(static_cast<std::size_t>(bstart),
                                 static_cast<std::size_t>(bend - bstart));
    int cps = core::utf8_length(V.substr(0, static_cast<std::size_t>(bstart)));
    int cpe = cps + core::utf8_length(quote);
    return {cps, cpe, bstart, bend, quote, V};
}

// Assert map_range inverts forward(): endpoints mapped back through byte_off
// reproduce the forward byte endpoints and reconstruct the same quote.
void roundtrip(const std::vector<core::FlatLine>& flat,
               int al, int ac, int cl, int cc, const std::string& what) {
    Fwd f = forward(flat, al, ac, cl, cc);
    std::vector<int> off;
    (void)core::visible_text(flat, off);
    core::LineCol s, e;
    const bool ok = core::map_range(flat, f.cp_start, f.cp_end, s, e);
    check("textmap: " + what + " maps", ok);
    if (!ok) return;
    const int rb0 = off[static_cast<std::size_t>(s.line)] + s.col;
    const int rb1 = off[static_cast<std::size_t>(e.line)] + e.col;
    check("textmap: " + what + " round-trips byte-exact",
          rb0 == f.bstart && rb1 == f.bend,
          std::to_string(rb0) + "," + std::to_string(rb1) +
          " vs " + std::to_string(f.bstart) + "," + std::to_string(f.bend));
    check("textmap: " + what + " reconstructs quote",
          f.V.substr(static_cast<std::size_t>(rb0),
                     static_cast<std::size_t>(rb1 - rb0)) == f.quote);
}
}  // namespace

int main() {
    // s012: the Runner records seals in the catalog -- never the real one.
    const auto catdir = std::filesystem::temp_directory_path() / "samson_selftest_catalog";
    std::filesystem::remove_all(catdir);
    ::setenv("SAMSON_CATALOG_DIR", catdir.c_str(), 1);
    std::cout << "samson_selftest -- recents pump + textmap mapping\n";

    // ── Undo -- the one door, two pictures, gestures, merging (s046) ──────────
    {
        std::cout << "\n-- undo --\n";
        using core::Stones;
        using core::Stone;
        using Clock = core::StoneJournal::Clock;
        using SnapMap = std::vector<std::pair<std::string, Stone>>;
        const auto snap = [](const Stones& s) {
            SnapMap out;
            for (const auto& id : s.ids()) out.emplace_back(id, *s.get(id));
            return out;
        };
        const auto names = [](const Stones& s) {
            std::string out;
            for (const auto& id : s.ids()) out += s.get(id)->name + ",";
            return out;
        };
        // A fixture: three stones, LOADED (not a user choice -- not undoable).
        struct Fix {
            Stones s;
            core::StoneJournal j{s};
            std::vector<std::string> sel;
            Fix() {
                s.set_door([this] { return j.open(); });
                j.set_selection_source([this] { return sel; });
                Stones::Loading load(s);
                for (const char* n : {"Ruby", "Jade", "Onyx"}) {
                    const auto id = s.fresh_id();
                    s.put(id, Stone{n, 3, s.pos_after({})});
                }
            }
        };

        // THE GATE. Every verb the page offers, from a fresh fixture: nothing
        // written with the door shut; at least one step; undoing them all puts
        // the model back exactly; redoing them all reproduces the result.
        for (const auto& v : core::stones::verbs()) {
            Fix f;
            const auto first = f.s.ids().front();
            const auto before = snap(f.s);
            v.run(f.j, f.s, first);
            const auto after = snap(f.s);
            const auto steps = f.j.size();
            check("gate/" + v.name + ": through the one door", f.s.strays() == 0,
                  std::to_string(f.s.strays()) + " stray write(s)");
            check("gate/" + v.name + ": is a step", steps > 0 && !(after == before));
            for (std::size_t i = 0; i < steps; ++i) f.j.undo();
            check("gate/" + v.name + ": undo puts it back exactly", snap(f.s) == before);
            for (std::size_t i = 0; i < steps; ++i) f.j.redo();
            check("gate/" + v.name + ": redo reproduces it", snap(f.s) == after);
        }
        {   // ...and the gate bites: a write around the door is counted.
            Fix f;
            const auto id = f.s.ids().front();
            f.s.put(id, Stone{"sneaky", 3, 0.5});
            check("gate: a write around the door is a stray", f.s.strays() == 1);
        }

        {   // Delete comes back whole, in its place, under its id, selected.
            Fix f;
            const auto ids = f.s.ids();
            f.sel = {ids[1]};
            core::stones::remove(f.j, f.s, ids[1]);
            f.sel = {ids[2]};      // the UI selects the neighbour...
            f.j.reselect(f.sel);   // ...and tells the step
            check("delete: gone", names(f.s) == "Ruby,Onyx,", names(f.s));
            check("delete: the label names it", f.j.undo_label() == "Delete “Jade”", f.j.undo_label());
            const auto r = f.j.undo();
            check("delete: undo -- back in its place", names(f.s) == "Ruby,Jade,Onyx,", names(f.s));
            check("delete: undo -- the same id", f.s.ids()[1] == ids[1]);
            check("delete: undo hands back its selection", r.selection == std::vector<std::string>{ids[1]});
            const auto r2 = f.j.redo();
            check("delete: redo -- gone again, the neighbour selected",
                  names(f.s) == "Ruby,Onyx," && r2.selection == std::vector<std::string>{ids[2]});
        }

        {   // Created records: undo removes, redo brings back the same id.
            Fix f;
            const auto first = f.s.ids()[0];
            const auto made = core::stones::add(f.j, f.s, "Opal", first);
            check("add: just after the one given", names(f.s) == "Ruby,Opal,Jade,Onyx,", names(f.s));
            f.j.undo();
            check("add: undone", !f.s.get(made));
            f.j.redo();
            check("add: redone, same id, same place", f.s.get(made) && names(f.s) == "Ruby,Opal,Jade,Onyx,");
        }

        {   // A no-op is not a step.
            Fix f;
            const auto id = f.s.ids()[0];
            core::stones::rename(f.j, f.s, id, "Ruby");
            core::stones::remove(f.j, f.s, "nope");
            core::stones::move_up(f.j, f.s, id);   // already first
            check("no-op: nothing kept", f.j.size() == 0 && !f.j.can_undo());
        }

        {   // Merging: arrows on the slider fold into one step inside the window.
            Fix f;
            const auto id = f.s.ids()[0];
            const auto t0 = Clock::now();
            core::stones::resize(f.j, f.s, id, 4);
            f.j.run("Size", {id}, [&] { auto v = *f.s.get(id); v.size = 5; f.s.put(id, v); }, "size:" + id,
                    t0 + std::chrono::milliseconds(400));
            f.j.run("Size", {id}, [&] { auto v = *f.s.get(id); v.size = 6; f.s.put(id, v); }, "size:" + id,
                    t0 + std::chrono::milliseconds(800));
            check("merge: three presses, one step", f.j.size() == 1, std::to_string(f.j.size()));
            f.j.run("Size", {id}, [&] { auto v = *f.s.get(id); v.size = 7; f.s.put(id, v); }, "size:" + id,
                    t0 + std::chrono::seconds(10));
            check("merge: after the window, a new step", f.j.size() == 2);
            f.j.undo();
            f.j.undo();
            check("merge: two undos, back to the start", f.s.get(id)->size == 3);
            // Another stone's key never merges into this one's step.
            Fix g;
            const auto a = g.s.ids()[0], b = g.s.ids()[1];
            core::stones::resize(g.j, g.s, a, 5);
            core::stones::resize(g.j, g.s, b, 5);
            check("merge: a different key is a different step", g.j.size() == 2);
            // Nor into a step that was undone.
            core::stones::resize(g.j, g.s, b, 6);
            g.j.undo();
            core::stones::resize(g.j, g.s, b, 7);
            check("merge: never into an undone step", g.j.size() == 2 && g.j.can_undo() && !g.j.can_redo());
            // Back to where it started inside the window: the step goes away.
            Fix h;
            const auto c = h.s.ids()[0];
            core::stones::resize(h.j, h.s, c, 4);
            core::stones::resize(h.j, h.s, c, 3);
            check("merge: there and back again is no step", h.j.size() == 0);
        }

        {   // A gesture is one step, however many writes the drag made.
            Fix f;
            const auto id = f.s.ids()[0];
            core::stones::drag_begin(f.j, f.s, id);
            for (int n = 4; n <= 9; ++n) core::stones::drag_to(f.j, f.s, id, n);
            check("gesture: open while dragging", f.j.in_gesture() && f.j.size() == 0);
            core::stones::drag_end(f.j);
            check("gesture: a six-write drag is one step", f.j.size() == 1 && f.s.get(id)->size == 9);
            f.j.undo();
            check("gesture: one undo, back to the start", f.s.get(id)->size == 3);
            // Escape mid-drag: back, and nothing kept.
            core::stones::drag_begin(f.j, f.s, id);
            core::stones::drag_to(f.j, f.s, id, 7);
            f.j.cancel();
            check("gesture: cancel puts it back and keeps nothing",
                  f.s.get(id)->size == 3 && !f.j.in_gesture() && f.j.can_redo());
            // Ctrl+Z mid-drag: the drag becomes a step, then is undone.
            core::stones::drag_begin(f.j, f.s, id);
            core::stones::drag_to(f.j, f.s, id, 2);
            f.j.undo();
            check("gesture: undo mid-drag closes the drag, then undoes it",
                  !f.j.in_gesture() && f.s.get(id)->size == 3 && f.j.can_redo());
            check("gesture: no stray writes", f.s.strays() == 0);
        }

        {   // A new step forgets the redo branch; Move keeps both stones in one step.
            Fix f;
            const auto ids = f.s.ids();
            core::stones::move_down(f.j, f.s, ids[0]);
            check("move: one step for both stones", f.j.size() == 1 && names(f.s) == "Jade,Ruby,Onyx,", names(f.s));
            f.j.undo();
            check("move: undone", names(f.s) == "Ruby,Jade,Onyx,");
            core::stones::rename(f.j, f.s, ids[2], "Coal");
            check("redo branch: a new step forgets it", !f.j.can_redo() && f.j.size() == 1);
        }

        {   // The cap: the oldest step falls off; the newest still undoes.
            Fix f;
            const auto id = f.s.ids()[0];
            for (std::size_t i = 0; i < core::StoneJournal::kMax + 20; ++i)
                core::stones::rename(f.j, f.s, id, "n" + std::to_string(i));
            check("cap: kMax steps kept", f.j.size() == core::StoneJournal::kMax);
            f.j.undo();
            check("cap: the newest still undoes", f.s.get(id)->name == "n" + std::to_string(core::StoneJournal::kMax + 18));
        }

        {   // on_change: the UI hears every journal change (labels, greying).
            Fix f;
            int heard = 0;
            f.j.set_on_change([&] { ++heard; });
            core::stones::rename(f.j, f.s, f.s.ids()[0], "X");
            f.j.undo();
            f.j.redo();
            f.j.clear();
            check("on_change: step, undo, redo, clear -- four", heard == 4, std::to_string(heard));
        }
    }

    // ── Runner: seal / open on a worker thread (s005) ──────────────────────
    {
        std::cout << "\n-- runner --\n";
        namespace fs = std::filesystem;
        namespace v = samson::vault;
        const fs::path d = fs::temp_directory_path() / "samson_runner";
        fs::remove_all(d);
        fs::create_directories(d / "open");
        auto ka = v::SoftwareKey::generate(), kb = v::SoftwareKey::generate(), kr = v::SoftwareKey::generate();
        const std::vector<v::Recipient> rs = {{v::KeyKind::Piv, ka->public_key(), "a"},
                                              {v::KeyKind::Piv, kb->public_key(), "b"},
                                              {v::KeyKind::Recovery, kr->public_key(), "r"}};
        std::ofstream(d / "a.txt") << "alpha";
        std::ofstream(d / "b.txt") << "bravo";
        std::ofstream(d / "c.txt") << "charlie";
        v::seal_file(d / "c.txt", d / "c.txt.smsn", rs);
        fs::remove(d / "c.txt");
        using K = core::files::Kind;
        using T = core::RunEvent::Type;
        auto run = [&](std::vector<core::Job> jobs, const v::Identity* id,
                       std::function<void(core::Runner&)> on_wake = {}) {
            core::Runner r;
            std::atomic<int> wakes{0};
            r.start(std::move(jobs), rs, id, d / "open", [&] { ++wakes; if (on_wake) on_wake(r); });
            r.join();
            return std::pair{r.drain(), wakes.load()};
        };
        auto [ev, wakes] = run({{"f1", (d / "a.txt").string(), K::Seal},
                                {"f2", (d / "c.txt.smsn").string(), K::Open},
                                {"f3", (d / "missing.txt").string(), K::Seal},
                                {"f4", (d / "b.txt").string(), K::Seal}}, ka.get());
        auto count = [&](T t) { int n = 0; for (auto& e : ev) n += e.type == t; return n; };
        check("events: 4 started, 3 done, 1 failed, 1 finished",
              count(T::Started) == 4 && count(T::Done) == 3 && count(T::Failed) == 1 && count(T::Finished) == 1);
        check("finished is last, with a summary",
              ev.back().type == T::Finished && ev.back().msg == "2 sealed, 1 opened, 1 failed", ev.back().msg);
        check("the woken UI was told every time", wakes == static_cast<int>(ev.size()));
        check("seal wrote FILE.smsn beside it, original kept",
              fs::exists(d / "a.txt.smsn") && fs::exists(d / "a.txt") && fs::exists(d / "b.txt.smsn"));
        check("open wrote to the open dir", fs::exists(d / "open" / "c.txt"));
        std::string got;
        { std::ifstream f(d / "open" / "c.txt"); std::getline(f, got); }
        check("opened bytes right", got == "charlie");
        bool failed_named = false;
        for (auto& e : ev) if (e.type == T::Failed && e.id == "f3") failed_named = e.msg.find("missing.txt") != std::string::npos;
        check("a failure names its row and the file", failed_named);

        auto [ev2, w2] = run({{"f1", (d / "a.txt").string(), K::Seal},
                              {"f2", (d / "c.txt.smsn").string(), K::Open}}, kr.get());
        bool refused = false;
        for (auto& e : ev2) if (e.type == T::Failed && e.id == "f1") refused = e.msg.find("already sealed") != std::string::npos;
        check("sealing again refuses (FILE.smsn exists)", refused);
        check("opening again picks \"c (2).txt\"", fs::exists(d / "open" / "c (2).txt"));

        auto [ev3, w3] = run({{"f2", (d / "c.txt.smsn").string(), K::Open}}, nullptr);
        check("open with no key unlocked: fails, says so",
              ev3.size() == 3 && ev3[1].type == T::Failed && ev3[1].msg.find("no key") != std::string::npos);

        std::ofstream(d / "x1") << "1";
        std::ofstream(d / "x2") << "2";
        std::ofstream(d / "x3") << "3";
        auto [ev4, w4] = run({{"x1", (d / "x1").string(), K::Seal}, {"x2", (d / "x2").string(), K::Seal},
                              {"x3", (d / "x3").string(), K::Seal}}, nullptr,
                             [](core::Runner& r) { r.cancel(); });
        check("cancel stops between files", ev4.back().msg.find("not started (cancelled)") != std::string::npos &&
                                            !fs::exists(d / "x3.smsn"), ev4.back().msg);
        check("free_name: taken -> (2), (3)", core::free_name(d / "open", "c.txt").filename() == "c (3).txt" &&
                                              core::free_name(d / "open", "new.txt").filename() == "new.txt");
        fs::remove_all(d);
    }

    // ── Files: the Seal / Open list (s005) -- same gate as the stones ────────
    {
        std::cout << "\n-- files list --\n";
        using core::Files;
        using core::FilesJournal;
        struct Fix {
            Files f;
            FilesJournal j{f};
            Fix() {
                f.set_door([this] { return j.open(); });
                core::files::add(j, f, {"/home/s/taxes.pdf", "/home/s/old.pdf.smsn", "/home/s/notes.txt"});
                j.clear();   // the fixture is not a step
            }
        };
        auto snap = [](const Files& f) {
            std::vector<std::pair<std::string, core::FileItem>> out;
            for (const auto& id : f.ids()) out.emplace_back(id, *f.get(id));
            return out;
        };
        for (const auto& v : core::files::verbs()) {
            Fix x;
            const auto before = snap(x.f);
            v.run(x.j, x.f, x.f.ids().front());
            const auto after = snap(x.f);
            check("files gate/" + v.name + ": through the one door", x.f.strays() == 0);
            check("files gate/" + v.name + ": is a step", x.j.size() == 1 && !(after == before));
            x.j.undo();
            check("files gate/" + v.name + ": undo puts it back exactly", snap(x.f) == before);
            x.j.redo();
            check("files gate/" + v.name + ": redo reproduces it", snap(x.f) == after);
        }
        {
            Fix x;
            x.f.put("stray", core::FileItem{"/x", 9});
            check("files gate: a write around the door is a stray", x.f.strays() == 1);
        }
        {
            Fix x;
            const auto made = core::files::add(x.j, x.f, {"/home/s/taxes.pdf", "/home/s/new.doc", "/home/s/new.doc"});
            check("add skips paths already listed (and repeats)", made.size() == 1 && x.f.count() == 4);
            check("add of 1: label names it", x.j.undo_label() == "Add “new.doc”");
            core::files::add(x.j, x.f, {"/a", "/b"});
            check("add of 2: label counts", x.j.undo_label() == "Add 2 files");
            check("order kept: appended at the end", x.f.get(x.f.ids().back())->path == "/b");
            core::files::clear(x.j, x.f);
            check("clear empties", x.f.count() == 0 && x.j.undo_label() == "Clear the list");
            x.j.undo();
            check("undo clear: all 6 back, in order", x.f.count() == 6 && x.f.get(x.f.ids().front())->path == "/home/s/taxes.pdf");
            check("nothing listed twice: add-only-new is a no-step", core::files::add(x.j, x.f, {"/a"}).empty());
        }
        check("kind: .smsn opens, others seal",
              core::files::kind_of("/x/a.pdf.smsn") == core::files::Kind::Open &&
              core::files::kind_of("/x/a.pdf") == core::files::Kind::Seal &&
              core::files::kind_of("/x/smsn") == core::files::Kind::Seal);
        {
            namespace fs = std::filesystem;
            const fs::path d = fs::temp_directory_path() / "samson_files_expand";
            fs::remove_all(d);
            fs::create_directories(d / "sub");
            std::ofstream(d / "b.txt") << "b";
            std::ofstream(d / "sub" / "a.txt") << "a";
            std::ofstream(d / "sub" / "x.smsn.part") << "p";
            fs::create_symlink("b.txt", d / "link");
            std::ofstream(fs::temp_directory_path() / "samson_one.txt") << "1";
            auto e = core::files::expand({(fs::temp_directory_path() / "samson_one.txt").string(), d.string(), "/nope"});
            check("expand: file kept, folder -> its files sorted, links/.part/missing dropped",
                  e.size() == 3 && e[0].ends_with("samson_one.txt") && e[1].ends_with("b.txt") && e[2].ends_with("sub/a.txt"),
                  std::to_string(e.size()));
            fs::remove_all(d);
        }
    }

    std::cout << "-----------------------------------------------\n";

    // -- Recents: list ops + JSON round-trip with prune -----------------------
    {
        std::vector<std::string> l;
        core::recents_add(l, "/a");
        core::recents_add(l, "/b");
        core::recents_add(l, "/c");
        check("recents: newest first", l.size() == 3 && l.front() == "/c");
        core::recents_add(l, "/a");
        check("recents: re-add moves to front (no dup)",
              l.size() == 3 && l.front() == "/a");
        core::recents_add(l, "/x/");
        check("recents: trailing slash normalised",
              std::find(l.begin(), l.end(), "/x") != l.end() &&
              std::find(l.begin(), l.end(), "/x/") == l.end());
        std::vector<std::string> cap;
        for (int i = 0; i < 20; ++i)
            core::recents_add(cap, "/p" + std::to_string(i), 8);
        check("recents: trim to max (8)", cap.size() == 8 && cap.front() == "/p19");

        const std::string base =
            (std::filesystem::temp_directory_path() / "samson_selftest_recents").string();
        std::error_code ec;
        std::filesystem::remove_all(base, ec);
        const std::string live = base + "/live";
        std::filesystem::create_directories(live, ec);
        const std::string file = base + "/recent.json";

        std::vector<std::string> to_save = {live, base + "/GONE"};
        check("recents: save ok", core::save_recents(file, to_save));
        auto loaded = core::load_recents(file);
        check("recents: load prunes the missing path",
              loaded.size() == 1 && loaded.front() == live);
        check("recents: missing file -> empty",
              core::load_recents(base + "/nope.json").empty());
    }

    // -- TextMap: forward/inverse round-trip ----------------------------------
    {
        // A scene as a viewer flattens it:
        //   0 "The Cellar"     title  (non-prose)
        //   1 ""               gap    (non-prose)
        //   2 "She opened the" prose, para_start   <- para 1, wrap 1
        //   3 "old iron door." prose               <- para 1, wrap 2
        //   4 "Caf\u00e9 dust." prose, para_start  <- para 2 (UTF-8: é)
        std::vector<core::FlatLine> flat = {
            {"The Cellar",     false, false},
            {"",               false, false},
            {"She opened the", true,  true },
            {"old iron door.", true,  false},
            {"Caf\xC3\xA9 dust.", true, true },
        };
        roundtrip(flat, 2, 0, 2, 14, "single line");
        roundtrip(flat, 2, 4, 3, 8,  "multi-line (soft wrap)");
        roundtrip(flat, 2, 0, 4, 10, "cross-paragraph");
        roundtrip(flat, 4, 0, 4, 6,  "UTF-8 span (accented)");

        // Chrome is never landed on: a range covering all prose starts on line 2.
        std::vector<int> off;
        (void)core::visible_text(flat, off);
        core::LineCol s, e;
        core::map_range(flat, 0, 3, s, e);
        check("textmap: start snaps to prose, never chrome", s.line == 2);

        // Degenerate / empty inputs fail cleanly.
        check("textmap: empty range rejected", !core::map_range(flat, 5, 5, s, e));
        std::vector<core::FlatLine> no_prose = {{"Title", false, false}};
        check("textmap: no prose -> false", !core::map_range(no_prose, 0, 3, s, e));
    }
    // -- Shortcuts: the registry paradigm, exercised ---------------------------
    // A seed's claim isn't a fact until a consumer exercises it. The registry's
    // whole promise is that a key and its advertised row can't drift, because
    // both read one list -- so the guard that matters is pure and lives here:
    // no two chords may collide. (App wires from this same list; ShortcutsDialog
    // renders from it.)
    {
        namespace sc = samson::core;

        check("shortcuts: format_accel renders modifiers + key",
              sc::format_accel("<Ctrl><Shift>n") == "Ctrl+Shift+N",
              sc::format_accel("<Ctrl><Shift>n"));
        check("shortcuts: format_accel maps a named key to its glyph",
              sc::format_accel("<Ctrl>question") == "Ctrl+?",
              sc::format_accel("<Ctrl>question"));

        {
            sc::ShortcutSpec derived; derived.accels = {"<Ctrl>question", "<Ctrl>slash"};
            check("shortcuts: display_keys derives + joins accels",
                  derived.display_keys() == "Ctrl+?  /  Ctrl+/",
                  derived.display_keys());
            sc::ShortcutSpec doc; doc.keys = "Click a recent";
            check("shortcuts: display_keys prefers an explicit key string",
                  doc.display_keys() == "Click a recent");
        }

        check("shortcuts: registry is populated",
              !sc::shortcut_registry().empty(),
              std::to_string(sc::shortcut_registry().size()) + " specs");
        check("shortcuts: registry is accel-collision-free",
              sc::find_accel_collisions().empty(),
              sc::find_accel_collisions().empty()
                  ? "clean" : sc::find_accel_collisions().front());

        // Sections authored A-Z + contiguous: the dialog walks linearly and
        // starts a heading on change, so a stray out-of-order row would split a
        // section into two headings.
        {
            std::vector<std::string> secs;
            for (const auto& r : sc::shortcut_registry())
                if (secs.empty() || secs.back() != r.section) secs.push_back(r.section);
            std::vector<std::string> sorted = secs;
            std::sort(sorted.begin(), sorted.end());
            check("shortcuts: sections are contiguous and A-Z ordered", secs == sorted);
        }

        // The doc-only half of the paradigm: a gesture row documents without
        // binding (no accels), but must still show keys.
        {
            bool ok = true, saw_doc_only = false;
            for (const auto& r : sc::shortcut_registry())
                if (r.action.empty()) {
                    saw_doc_only = true;
                    if (!r.accels.empty() || r.keys.empty()) ok = false;
                }
            check("shortcuts: a doc-only row binds nothing but still displays keys",
                  ok && saw_doc_only);
        }
    }



    // ── s006: archive profiles (journaled, written through to disk) ─────────
    std::cout << "\n-- profiles --\n";
    {
        namespace fs = std::filesystem;
        using core::Profiles;
        using core::ProfilesJournal;
        const fs::path dir = fs::temp_directory_path() / "samson_profiles_selftest";
        fs::remove_all(dir);
        struct Fix {
            fs::path d;
            Profiles p;
            ProfilesJournal j{p};
            explicit Fix(const fs::path& d_) : d(d_), p(d_) {
                fs::remove_all(d);
                p.set_door([this] { return j.open(); });
                core::profiles::create(j, p, "yearly", "/home/s/Samson/outbox");
                core::profiles::add_sources(j, p, "yearly", {"/home/s/Documents", "/home/s/Pictures"});
                j.clear();   // the fixture is not a step
            }
        };
        using Snap = std::vector<std::pair<std::string, samson::archive::Profile>>;
        auto snap = [](const Profiles& p) {
            Snap out;
            for (const auto& id : p.ids()) out.emplace_back(id, *p.get(id));
            return out;
        };
        // What is on disk, read back fresh: the files must say what the store says.
        auto disk = [](const fs::path& d) {
            Profiles q(d);
            q.load();
            Snap out;
            for (const auto& id : q.ids()) out.emplace_back(id, *q.get(id));
            return out;
        };
        for (const auto& v : core::profiles::verbs()) {
            Fix x(dir);
            const auto before = snap(x.p);
            v.run(x.j, x.p, "yearly");
            const auto after = snap(x.p);
            check("profiles gate/" + v.name + ": through the one door", x.p.strays() == 0);
            check("profiles gate/" + v.name + ": is a step", x.j.size() == 1 && !(after == before));
            check("profiles gate/" + v.name + ": disk says the same", disk(dir) == after);
            x.j.undo();
            check("profiles gate/" + v.name + ": undo puts it back exactly, on disk too",
                  snap(x.p) == before && disk(dir) == before);
            x.j.redo();
            check("profiles gate/" + v.name + ": redo reproduces it", snap(x.p) == after && disk(dir) == after);
        }
        {
            Fix x(dir);
            x.p.put("stray", samson::archive::Profile{});
            check("profiles gate: a write around the door is a stray", x.p.strays() == 1);
        }
        {
            Fix x(dir);
            namespace pv = core::profiles;
            check("names: bad ones refused", !pv::name_problem("").empty() && !pv::name_problem(".x").empty() &&
                  !pv::name_problem("a/b").empty() && !pv::name_problem("a b").empty() && pv::name_problem("yearly-2.x_1").empty());
            check("create refuses a bad name and a taken one, no step",
                  !pv::create(x.j, x.p, "a/b", "/o") && !pv::create(x.j, x.p, "yearly", "/o") && x.j.size() == 0);
            check("new profile gets the default excludes", !x.p.get("yearly")->excludes.empty());
            check("add_sources: only new ones, label names it",
                  pv::add_sources(x.j, x.p, "yearly", {"/home/s/Documents", "/home/s/Music/"}) &&
                  x.p.get("yearly")->sources.size() == 3 && x.j.undo_label() == "Add “Music”",
                  x.j.undo_label());
            check("add_sources: nothing new is no step", !pv::add_sources(x.j, x.p, "yearly", {"/home/s/Pictures"}) && x.j.size() == 1);
            check("add_exclude trims; repeat is no step",
                  pv::add_exclude(x.j, x.p, "yearly", "  *.iso ") && x.p.get("yearly")->excludes.back() == "*.iso" &&
                  !pv::add_exclude(x.j, x.p, "yearly", "*.iso") && !pv::add_exclude(x.j, x.p, "yearly", "   "));
            check("set_part_size to itself is no step", !pv::set_part_size(x.j, x.p, "yearly", x.p.get("yearly")->part_size));
            check("verbs on a missing profile do nothing", !pv::add_exclude(x.j, x.p, "nope", "x") && !pv::remove(x.j, x.p, "nope"));
            pv::remove(x.j, x.p, "yearly");
            check("delete removes the file", !fs::exists(dir / "yearly.json") && x.p.ids().empty());
            x.j.undo();
            check("undo delete brings the file back", fs::exists(dir / "yearly.json") && x.p.get("yearly")->sources.size() == 3);
            check("undo label", x.j.redo_label() == "Delete profile “yearly”");
        }
        {
            // A profile file that does not parse is reported, not fatal.
            Fix x(dir);
            std::ofstream(dir / "broken.json") << "{nope";
            std::ofstream(dir / "notes.txt") << "not a profile";
            Profiles q(dir);
            q.load();
            check("load: broken file reported, good one read",
                  q.load_errors().size() == 1 && q.ids() == std::vector<std::string>{"yearly"});
        }
        {
            // A disk error does not throw through the journal.
            Fix x(dir);
            fs::remove_all(dir);
            std::ofstream(dir) << "a file where the folder should be";
            const bool kept = core::profiles::add_exclude(x.j, x.p, "yearly", "*.tmp");
            check("write failure: step kept, error said, journal not stuck",
                  kept && !x.p.last_error().empty() && !x.j.open(), x.p.last_error());
            fs::remove(dir);
        }
        fs::remove_all(dir);
    }

    // ── s007: the containers list (journaled, written through to disk) ──────
    std::cout << "\n-- containers list --\n";
    {
        namespace fs = std::filesystem;
        using core::Boxes;
        using core::BoxesJournal;
        namespace bx = core::boxes;
        const fs::path dir = fs::temp_directory_path() / "samson_boxes_selftest";
        const fs::path file = dir / "containers.json";
        fs::remove_all(dir);
        fs::create_directories(dir);
        struct Fix {
            Boxes b; BoxesJournal j{b};
            explicit Fix(const fs::path& f) : b(f) {
                b.load();
                b.set_door([this] { return j.open(); });
            }
        };
        const std::string A = (dir / "Taxes.samson").string(), B = (dir / "Photos.samson").string();
        auto disk = [&] { return Boxes(file); };
        {
            Fix x(file);
            check("boxes: empty to start", x.b.ids().empty());
            check("boxes: add is a step", bx::add(x.j, x.b, A) && bx::add(x.j, x.b, B) && x.j.size() == 2);
            check("boxes: add twice is no step", !bx::add(x.j, x.b, A) && x.j.size() == 2);
            check("boxes: label names the file", x.j.undo_label() == "Add “Photos.samson”", x.j.undo_label());
            Boxes d = disk(); d.load();
            check("boxes: disk says the same", d.ids() == x.b.ids());
            check("boxes: remove first", bx::remove(x.j, x.b, A) && x.b.ids() == std::vector<std::string>{B});
            x.j.undo();
            check("boxes: undo remove puts it back IN PLACE", x.b.ids() == (std::vector<std::string>{A, B}));
            Boxes d2 = disk(); d2.load();
            check("boxes: ...on disk too", d2.ids() == x.b.ids());
            x.j.redo();
            check("boxes: redo removes again", x.b.ids() == std::vector<std::string>{B});
            check("boxes: remove of an unlisted one is no step", !bx::remove(x.j, x.b, "/nope.samson"));
            check("boxes: nothing went around the door", x.b.strays() == 0);
            // s011: the default container (the tile's switch opens it)
            x.j.undo();                                    // A back: [A, B]
            check("default: none to start", x.b.default_id().empty());
            check("default: set is a step", bx::toggle_default(x.j, x.b, B) && x.b.default_id() == B);
            check("default: label", x.j.undo_label() == "Make “Photos.samson” the default", x.j.undo_label());
            Boxes d3 = disk(); d3.load();
            check("default: on disk", d3.default_id() == B);
            check("default: moving it is ONE step", bx::toggle_default(x.j, x.b, A) && x.b.snapshot() == (std::vector<std::string>{"*" + A, B}));
            x.j.undo();
            check("default: undo moves it back", x.b.snapshot() == (std::vector<std::string>{A, "*" + B}));
            check("default: toggling the default clears it", bx::toggle_default(x.j, x.b, B) && x.b.default_id().empty());
            x.j.undo();
            check("default: remove the default clears it", bx::remove(x.j, x.b, B) && x.b.default_id().empty());
            Boxes d4 = disk(); d4.load();
            check("default: ...on disk too", d4.default_id().empty());
            x.j.undo();
            check("default: undo remove brings the star back", x.b.snapshot() == (std::vector<std::string>{A, "*" + B}));
            Boxes d5 = disk(); d5.load();
            check("default: ...on disk too", d5.snapshot() == x.b.snapshot());
            check("default: unlisted is no step", !bx::toggle_default(x.j, x.b, "/nope.samson"));
            check("default: still nothing around the door", x.b.strays() == 0);
        }
        for (const auto& v : bx::verbs()) {
            fs::remove(file);
            Fix x(file);
            bx::add(x.j, x.b, A);
            x.j.clear();
            const auto before = x.b.snapshot();
            v.run(x.j, x.b, A);
            const auto after = x.b.snapshot();
            check("boxes gate/" + v.name + ": through the one door", x.b.strays() == 0);
            check("boxes gate/" + v.name + ": is a step", x.j.size() == 1 && after != before);
            x.j.undo();
            Boxes d = disk(); d.load();
            check("boxes gate/" + v.name + ": undo puts it back, on disk too", x.b.snapshot() == before && d.snapshot() == before);
            x.j.redo();
            check("boxes gate/" + v.name + ": redo reproduces it", x.b.snapshot() == after);
        }
        {
            Fix x(file);
            x.b.put("/stray.samson", Boxes::Value{0});
            check("boxes gate: a write around the door is a stray", x.b.strays() == 1);
        }
        fs::remove_all(dir);
    }

    // ── Ring: the keyring as an undoable store (s008, the Keys page) ──────
    {
        namespace fs = std::filesystem;
        namespace v = samson::vault;
        using core::Ring;
        using core::RingJournal;
        namespace rg = core::ring;
        const fs::path dir = fs::temp_directory_path() / "samson_ring_selftest";
        const fs::path file = dir / "keyring.json";
        fs::remove_all(dir);
        fs::create_directories(dir);
        struct Fix {
            Ring r; RingJournal j{r};
            explicit Fix(const fs::path& f) : r(f) {
                r.load();
                r.set_door([this] { return j.open(); });
            }
        };
        auto ka = v::SoftwareKey::generate(), kb = v::SoftwareKey::generate(), kp = v::SoftwareKey::generate(),
             kp2 = v::SoftwareKey::generate();
        const v::KeyEntry A{v::KeyKind::Piv, "5C NFC", "10000001", ka->public_key(), "2026-10-11"};
        const v::KeyEntry B{v::KeyKind::Piv, "5Ci", "10000002", kb->public_key(), "2026-10-11"};
        const v::KeyEntry P{v::KeyKind::Recovery, "Paper", "", kp->public_key(), "2026-10-11"};
        const v::KeyEntry P2{v::KeyKind::Recovery, "Paper 2", "", kp2->public_key(), "2026-10-12"};
        auto disk = [&] { Ring d(file); d.load(); return d; };
        {
            Fix x(file);
            check("ring: empty to start", x.r.ids().empty());
            check("ring: three adds, three steps", rg::add(x.j, x.r, A) && rg::add(x.j, x.r, B) && rg::add(x.j, x.r, P) &&
                                                       x.j.size() == 3);
            check("ring: the same key twice is no step", !rg::add(x.j, x.r, A) && x.j.size() == 3);
            check("ring: a second paper key is refused", !rg::add(x.j, x.r, P2) && x.j.size() == 3);
            check("ring: label names the key", x.j.undo_label() == "Add the paper key", x.j.undo_label());
            check("ring: disk says the same", disk().ids() == x.r.ids());
            const auto order = x.r.ids();
            check("ring: remove the 5C NFC", rg::remove(x.j, x.r, A.key.fingerprint_hex()) && x.r.ids().size() == 2);
            check("ring: label", x.j.undo_label() == "Remove YubiKey 5C NFC", x.j.undo_label());
            x.j.undo();
            const Ring d = disk();
            const auto* back = d.keyring().find(A.key);
            check("ring: undo puts it back IN PLACE, label + serial + date, on disk",
                  x.r.ids() == order && d.ids() == order && back && back->label == "5C NFC" &&
                      back->serial == "10000001" && back->added == "2026-10-11");
            x.j.redo();
            check("ring: redo removes again", x.r.ids().size() == 2 && !disk().keyring().find(A.key));
            check("ring: remove of a key not there is no step", !rg::remove(x.j, x.r, "0011223344556677"));
            check("ring: nothing went around the door", x.r.strays() == 0);
        }
        for (const auto& vb : rg::verbs()) {
            fs::remove(file);
            Fix x(file);
            rg::add(x.j, x.r, A);
            x.j.clear();
            const auto before = x.r.ids();
            vb.run(x.j, x.r, A.key.fingerprint_hex());
            const auto after = x.r.ids();
            check("ring gate/" + vb.name + ": through the one door", x.r.strays() == 0);
            check("ring gate/" + vb.name + ": is a step", x.j.size() == 1 && after != before);
            x.j.undo();
            check("ring gate/" + vb.name + ": undo puts it back, on disk too", x.r.ids() == before && disk().ids() == before);
            x.j.redo();
            check("ring gate/" + vb.name + ": redo reproduces it", x.r.ids() == after);
        }
        {
            Fix x(file);
            x.r.put("stray", std::nullopt);
            check("ring gate: a write around the door is a stray", x.r.strays() == 1);
        }
        fs::remove_all(dir);
    }

    // ── s017: the Cheat Sheet's recipes ──────────────────────────────────────
    {
        namespace sc2 = samson::core;
        const auto& rs = sc2::recipes();
        check("recipes: Scott's eleven + five for passwords (s020)", rs.size() == 16, std::to_string(rs.size()));
        std::set<std::string> pages(sc2::recipe_pages().begin(), sc2::recipe_pages().end());
        // Every key a recipe names is a real shortcut (as the Keyboard Shortcuts window shows it).
        std::set<std::string> keys;
        std::map<std::string, std::string> page_key;   // page -> "Ctrl+9"
        for (const auto& spec : sc2::shortcut_registry()) {
            for (const auto& a : spec.accels) {
                keys.insert(sc2::format_accel(a));
                if (spec.action.rfind("win.page-", 0) == 0) page_key[spec.action.substr(9)] = sc2::format_accel(a);
            }
            if (spec.accels.empty() && !spec.keys.empty()) keys.insert(spec.keys);
        }
        const std::regex key_re(R"((Ctrl\+(Shift\+)?[A-Za-z0-9,]+)|\bF[0-9]{1,2}\b)");
        const std::regex link_key_re(R"(\[[^\]|]*\|([a-z]+)\] \((Ctrl\+[0-9])\))");
        std::set<std::string> ids, shown;
        bool markup_ok = true, links_ok = true, keys_ok = true, pair_ok = true, whole = true;
        std::string why;
        for (const auto& r : rs) {
            whole = whole && !r.title.empty() && !r.steps.empty() && !r.why.empty() && !r.pages.empty() && ids.insert(r.id).second;
            for (const auto& p : r.pages) { if (!pages.count(p)) { links_ok = false; why = r.id + " shown on " + p; } shown.insert(p); }
            for (const auto& st : r.steps) {
                std::string bad;
                sc2::recipe_markup(st, &bad);
                if (!bad.empty()) { markup_ok = false; why = r.id + ": " + bad; }
                for (const auto& l : sc2::recipe_links(st))
                    if (!pages.count(l)) { links_ok = false; why = r.id + " links to " + l; }
                for (std::sregex_iterator it(st.begin(), st.end(), key_re), e; it != e; ++it)
                    if (!keys.count(it->str())) { keys_ok = false; why = r.id + " names " + it->str(); }
                for (std::sregex_iterator it(st.begin(), st.end(), link_key_re), e; it != e; ++it)
                    if (page_key[(*it)[1].str()] != (*it)[2].str()) { pair_ok = false; why = r.id + ": " + it->str(); }
            }
        }
        check("recipes: each has an id, a title, steps, a why and a page", whole);
        check("recipes: the markup closes", markup_ok, why);
        check("recipes: every link names a real page", links_ok, why);
        check("recipes: every key named is a real shortcut", keys_ok, why);
        check("recipes: a page link's (Ctrl+N) is that page's", pair_ok, why);
        check("recipes: every page has its own", shown == pages);
        {
            const auto o = sc2::recipes_for("originals");
            check("recipes: Originals shows 'let originals go' first (its own first, then the shared ones)",
                  !o.empty() && o[0]->id == "let-go", o.empty() ? "" : o[0]->id);
            check("recipes: Health shows the spot check first", !sc2::recipes_for("health").empty() && sc2::recipes_for("health")[0]->id == "spot");
        }
        check("recipes: markup escapes and links",
              sc2::recipe_markup("a <b> & [Trash|trash] *Empty* `~/x`") ==
                  "a &lt;b&gt; &amp; <a href=\"page:trash\">Trash</a> <b>Empty</b> <tt>~/x</tt>");
        std::string bad;
        sc2::recipe_markup("*open", &bad);
        check("recipes: an unclosed marker is caught", !bad.empty());
        check("recipes: F2 is the Cheat Sheet's key", keys.count("F2") == 1);
    }

    std::cout << "-----------------------------------------------\n";
    std::cout << g_pass << " pass / " << g_fail << " fail\n";
    return g_fail == 0 ? 0 : 1;
}
