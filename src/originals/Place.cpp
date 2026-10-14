// s015 (M10 CP3b) -- kept originals inside a container.
//
// Scott (s014 14:43): seal-done and Samson Trash live in a container Samson
// opens; while it is locked a sealed original waits (hidden) and Samson says
// "N originals waiting -- open Originals to file them".
//
// The container is an ordinary Samson container (LUKS2, the three keys), the
// one Preferences -> Originals names. Inside it, at its mount:
//   seal-done/   the kept originals
//   trash/       Samson Trash
// Beside the Samson folder, only while it is locked:
//   .waiting/NAME                    an original sealed meanwhile
//   .waiting/.entries/NAME.json      its catalog entry (filing records it again)
//   .waiting/.entries/NAME.json.to   while it is being filed: where it goes
//   .waiting/.lock                   one at a time (samsond, the window, the CLI,
//                                    and hot::process putting one in)
//
// $XDG_CONFIG_HOME/samson/originals-place.json, per container file:
//   mount    where it was open last (the gate's words while it is locked)
//   seen     every mount it has had since the catalog was last told
//   pending  [was, now] moves the catalog has not been told of yet
// Read-modify-write under originals-place.lock; a unique temp file, renamed.
// The catalog is told (tell_catalog) whenever the window or the CLI holds it
// open -- so a move made by samsond, or one whose telling failed, is never
// lost (s015 review).
#include "originals/Originals.hpp"
#include "container/Container.hpp"
#include "prefs/Settings.hpp"

#include "json.hpp"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <thread>

namespace samson::originals {

namespace {

using json = nlohmann::json;

fs::path place_file() { return prefs::file().parent_path() / "originals-place.json"; }

std::string str(const json& j, const char* k) {
    return j.is_object() && j.contains(k) && j[k].is_string() ? j[k].get<std::string>() : std::string();
}

json read_place() {
    std::ifstream in(place_file());
    if (!in) return json::object();
    try {
        auto j = json::parse(in);
        return j.is_object() ? j : json::object();
    } catch (...) {
        return json::object();
    }
}

void write_place(const json& j) {
    std::error_code ec;
    const fs::path f = place_file();
    fs::create_directories(f.parent_path(), ec);
    const fs::path tmp = f.string() + "." + std::to_string(::getpid()) + "-" + catalog::new_id().substr(0, 6) + ".part";
    {
        std::ofstream o(tmp, std::ios::trunc);
        o << j.dump(2) << "\n";
        o.flush();
        if (!o) { fs::remove(tmp, ec); return; }
    }
    fs::rename(tmp, f, ec);
    if (ec) fs::remove(tmp, ec);
}

// flock on a file; `wait`: up to ~5 s, else at once.
struct FileLock {
    int fd = -1;
    FileLock(const fs::path& file, bool wait) {
        std::error_code ec;
        fs::create_directories(file.parent_path(), ec);
        fd = ::open(file.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        if (fd < 0) return;
        for (int i = 0;; ++i) {
            if (::flock(fd, LOCK_EX | LOCK_NB) == 0) return;
            if (!wait || i >= 100) { ::close(fd); fd = -1; return; }
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
    }
    ~FileLock() { if (fd >= 0) ::close(fd); }
    FileLock(const FileLock&) = delete;
    FileLock& operator=(const FileLock&) = delete;
    bool held() const { return fd >= 0; }
};

// One container's record, changed under the place lock.
template <typename F>
void change_place(const std::string& box, F&& f) {
    FileLock lock(place_file().parent_path() / "originals-place.lock", true);
    json all = read_place();
    if (!all.contains("boxes") || !all["boxes"].is_object()) all["boxes"] = json::object();
    json& rec = all["boxes"][box];
    if (!rec.is_object()) rec = json::object();
    if (!rec.contains("seen") || !rec["seen"].is_array()) rec["seen"] = json::array();
    if (!rec.contains("pending") || !rec["pending"].is_array()) rec["pending"] = json::array();
    if (f(rec)) write_place(all);
}

json record_of(const std::string& box) {
    const json all = read_place();
    if (all.contains("boxes") && all["boxes"].is_object() && all["boxes"].contains(box) && all["boxes"][box].is_object())
        return all["boxes"][box];
    return json::object();
}

void add_pending(const std::string& box, const fs::path& was, const fs::path& now) {
    change_place(box, [&](json& rec) {
        rec["pending"].push_back(json::array({was.string(), now.string()}));
        return true;
    });
}

bool skip(const fs::path& p) { return hot::internal_name(p.filename().string()); }

bool under_path(const fs::path& p, const fs::path& root) {
    const auto a = p.lexically_normal(), b = root.lexically_normal();
    auto ai = a.begin();
    for (auto bi = b.begin(); bi != b.end(); ++bi, ++ai) {
        if (bi->empty()) continue;
        if (ai == a.end() || *ai != *bi) return false;
    }
    return true;
}

fs::path rebase(const fs::path& p, const fs::path& from, const fs::path& to) {
    return to / p.lexically_normal().lexically_relative(from.lexically_normal());
}

// A free name in `dir` for `name`: "Taxes", "Taxes (2)", "a (2).pdf".
fs::path free_name(const fs::path& dir, const fs::path& name, bool folder) {
    std::error_code ec;
    for (int k = 1; k < 10000; ++k) {
        const fs::path cand = hot::numbered(dir / name, k, folder);
        if (!fs::exists(fs::symlink_status(cand, ec))) return cand;
    }
    return {};
}

std::uint64_t size_of(const fs::path& p) {
    std::error_code ec;
    if (fs::is_regular_file(fs::symlink_status(p, ec))) return fs::file_size(p, ec);
    std::uint64_t n = 0;
    for (fs::recursive_directory_iterator it(p, ec), end; !ec && it != end; it.increment(ec))
        if (it->is_regular_file(ec) && !it->is_symlink(ec)) n += it->file_size(ec);
    return n;
}

void private_dir(const fs::path& d) {
    std::error_code ec;
    fs::create_directories(d, ec);
    ::chmod(d.c_str(), 0700);
}

std::string slurp(const fs::path& f) {
    std::ifstream in(f);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

void write_small(const fs::path& f, const std::string& s) {
    std::ofstream o(f, std::ios::trunc);
    o << s;
}

// The entry beside a waiting original, with `kept` = where it is now. Its
// other places were right when it was sealed; if the Samson folder moved
// since (Preferences -> Paths), they move with it (s015 review).
std::string record_filed(const hot::Paths& hp, const fs::path& ef, const fs::path& now,
                         const std::vector<vault::Recipient>& rs) {
    try {
        auto e = catalog::from_json(slurp(ef));
        const fs::path old_root = fs::path(e.kept).parent_path().parent_path();   // <root>/.waiting/NAME
        if (!e.kept.empty() && !old_root.empty() && old_root.lexically_normal() != hp.root.lexically_normal()) {
            if (under_path(e.sealed, old_root)) e.sealed = rebase(e.sealed, old_root, hp.root).string();
            if (under_path(e.source, old_root)) e.source = rebase(e.source, old_root, hp.root).string();
        }
        e.kept = now.string();
        return catalog::record_quietly(catalog::default_paths(), e, rs);
    } catch (const std::exception& x) {
        return std::string("an entry did not read (") + x.what() + ")";
    }
}

// item.json's "from" under `old_root` -> under `new_root`; returns the old
// and new "from" (empty when unchanged).
std::pair<fs::path, fs::path> rewrite_from(const fs::path& slot, const fs::path& old_root, const fs::path& new_root) {
    std::ifstream in(slot / "item.json");
    if (!in) return {};
    json j;
    try { j = json::parse(in); } catch (...) { return {}; }
    const std::string from = str(j, "from");
    if (from.empty() || !under_path(from, old_root)) return {};
    const fs::path now = rebase(from, old_root, new_root);
    j["from"] = now.string();
    write_small(slot / "item.json", j.dump(2) + "\n");
    return {fs::path(from), now};
}

}  // namespace

fs::path last_mount() {
    const auto box = prefs::load().originals_container;
    return box.empty() ? fs::path() : fs::path(str(record_of(box), "mount"));
}

std::string box_name(const hot::Paths& hp) {
    if (hp.box.empty()) return "the Samson folder";
    const auto stem = fs::path(hp.box).stem().string();
    return stem.empty() ? std::string("the originals container") : stem;
}

hot::Paths paths_with(hot::Paths hp, const std::string& box, const fs::path& mount) {
    hp.box = box;
    if (box.empty()) return hp;
    if (!mount.empty()) {
        hp.locked = false;
        hp.done = mount / "seal-done";
        hp.trash = mount / "trash";
        const json rec = record_of(box);
        bool seen = false;
        if (rec.contains("seen") && rec["seen"].is_array())
            for (const auto& m : rec["seen"]) if (m.is_string() && m.get<std::string>() == mount.string()) seen = true;
        if (!seen || str(rec, "mount") != mount.string()) {
            change_place(box, [&](json& r) {
                r["mount"] = mount.string();
                bool have = false;
                for (const auto& m : r["seen"]) if (m.is_string() && m.get<std::string>() == mount.string()) have = true;
                if (!have) r["seen"].push_back(mount.string());
                return true;
            });
        }
        return hp;
    }
    hp.locked = true;
    fs::path last = str(record_of(box), "mount");
    if (last.empty()) {
        // Never seen open: where udisks would put it (only for the words).
        const char* u = std::getenv("USER");
        last = fs::path("/run/media") / (u ? u : "") / container::label_for(box);
    }
    hp.done = last / "seal-done";
    hp.trash = last / "trash";
    return hp;
}

hot::Paths paths_now(container::Udisks* u) {
    const hot::Paths base = hot::default_paths();
    const auto st = prefs::load();
    if (st.originals_container.empty()) return base;
    fs::path mount;
    try {
        std::unique_ptr<container::Udisks> own;
        if (!u) { own = std::make_unique<container::Udisks>(); u = own.get(); }
        const auto s = u->state(st.originals_container);
        std::error_code ec;
        if (!s.mount.empty() && fs::is_directory(s.mount, ec)) mount = s.mount;
    } catch (...) {
        // No system bus, or udisks said no: treat it as locked (originals wait).
    }
    return paths_with(base, st.originals_container, mount);
}

std::vector<fs::path> waiting(const hot::Paths& hp) {
    std::vector<fs::path> out;
    std::error_code ec;
    for (const auto& d : fs::directory_iterator(hp.waiting, ec))
        if (!skip(d.path())) out.push_back(d.path());
    std::sort(out.begin(), out.end());
    return out;
}

bool mount_moved(const hot::Paths& hp) {
    if (hp.box.empty() || hp.locked) return false;
    const json rec = record_of(hp.box);
    if (rec.contains("pending") && rec["pending"].is_array() && !rec["pending"].empty()) return true;
    const fs::path mount = hp.done.parent_path();
    if (rec.contains("seen") && rec["seen"].is_array())
        for (const auto& m : rec["seen"]) if (m.is_string() && m.get<std::string>() != mount.string()) return true;
    return false;
}

std::size_t older_count(const hot::Paths& hp) {
    if (hp.box.empty()) return 0;
    std::size_t n = 0;
    std::error_code ec;
    for (const auto& d : fs::directory_iterator(hp.root / "seal-done", ec)) if (!skip(d.path())) ++n;
    for (const auto& d : fs::directory_iterator(hp.root / "trash", ec)) if (d.is_directory()) ++n;
    return n;
}

FileResult file_waiting(const hot::Paths& hp, const std::vector<vault::Recipient>& rs) {
    FileResult r;
    // Locked: they wait. No container named (any more): they go to the Samson
    // folder's seal-done -- never left behind (s015 review).
    if (hp.locked) return r;
    std::error_code ec;
    if (!fs::is_directory(hp.waiting, ec)) return r;
    FileLock lock(hp.waiting / ".lock", true);
    if (!lock.held()) return r;   // another filer is at it now
    const fs::path entries = hp.waiting / ".entries";

    // A filing cut short last time (a crash between the move and the catalog):
    // the ".to" names where it went -- tell the catalog now.
    std::vector<fs::path> marks;
    for (const auto& d : fs::directory_iterator(entries, ec))
        if (d.path().extension() == ".to") marks.push_back(d.path());
    for (const auto& f : marks) {
        const fs::path ef = f.parent_path() / f.stem();                        // NAME.json
        const fs::path item = hp.waiting / fs::path(ef.filename()).stem();     // NAME
        if (fs::exists(fs::symlink_status(item, ec))) { fs::remove(f, ec); continue; }   // not moved: filed below
        const fs::path now = slurp(f);
        if (!now.empty() && fs::exists(fs::symlink_status(now, ec)) && fs::exists(ef, ec)) {
            if (const auto w = record_filed(hp, ef, now, rs); !w.empty() && r.catalog.empty()) r.catalog = w;
            fs::remove(ef, ec);
        }
        fs::remove(f, ec);
    }

    const auto items = waiting(hp);
    if (items.empty()) return r;
    private_dir(hp.done);
    if (!hp.box.empty()) private_dir(hp.trash);
    for (const auto& item : items) {
        const std::string name = item.filename().string();
        if (!fs::exists(fs::symlink_status(item, ec))) continue;
        fs::path to = free_name(hp.done, item.filename(), fs::is_directory(fs::symlink_status(item, ec)));
        if (to.empty()) { r.problems.push_back(name + ": no free name in seal-done"); continue; }
        const fs::path ef = hot::entry_for(hp, item);
        const bool has_entry = fs::exists(ef, ec);
        const fs::path mark = ef.string() + ".to";
        if (has_entry) write_small(mark, to.string());
        const auto bytes = size_of(item);
        std::string why;
        if (!hot::move_original(item, to, why)) {
            fs::remove(mark, ec);
            r.problems.push_back(name + ": " + why + " -- it still waits");
            continue;
        }
        if (has_entry) write_small(mark, to.string());   // a taken name may have bumped it
        ++r.filed;
        r.bytes += bytes;
        if (!why.empty()) r.problems.push_back(name + ": " + why);
        // Tell the catalog where it is now (the same entry, the new Kept).
        if (has_entry) {
            if (const auto w = record_filed(hp, ef, to, rs); !w.empty() && r.catalog.empty()) r.catalog = w;
            fs::remove(ef, ec);
        } else if (r.catalog.empty()) {
            r.catalog = "no catalog entry waited with it";
        }
        fs::remove(mark, ec);
    }
    return r;
}

FileResult file_older(const hot::Paths& hp) {
    FileResult r;
    if (hp.box.empty() || hp.locked) return r;
    FileLock lock(hp.waiting / ".lock", true);
    if (!lock.held()) { r.problems.push_back("another part of Samson is filing originals now -- try again in a moment"); return r; }
    private_dir(hp.done);
    private_dir(hp.trash);
    std::error_code ec;

    // 1. Kept originals from before the container. Each move is written down
    //    (pending) the moment it is made, for the catalog.
    const fs::path old_done = hp.root / "seal-done";
    std::vector<fs::path> items;
    for (const auto& d : fs::directory_iterator(old_done, ec)) if (!skip(d.path())) items.push_back(d.path());
    std::sort(items.begin(), items.end());
    for (const auto& item : items) {
        const std::string name = item.filename().string();
        fs::path to = free_name(hp.done, item.filename(), fs::is_directory(fs::symlink_status(item, ec)));
        if (to.empty()) { r.problems.push_back(name + ": no free name in seal-done"); continue; }
        const auto bytes = size_of(item);
        std::string why;
        if (!hot::move_original(item, to, why)) { r.problems.push_back(name + ": " + why + " -- left where it was"); continue; }
        add_pending(hp.box, item, to);
        ++r.filed;
        r.bytes += bytes;
        if (!why.empty()) r.problems.push_back(name + ": " + why);
        r.moved.emplace_back(item, to);
    }

    // 2. Samson Trash from before the container: each slot moves in whole; its
    //    item's catalog Kept (= the old "from") moves to where Put Back now puts it.
    const fs::path old_trash = hp.root / "trash";
    std::vector<fs::path> slots;
    for (const auto& d : fs::directory_iterator(old_trash, ec)) if (d.is_directory()) slots.push_back(d.path());
    std::sort(slots.begin(), slots.end());
    for (const auto& slot : slots) {
        fs::path to = hp.trash / slot.filename();
        if (fs::exists(fs::symlink_status(to, ec))) { r.problems.push_back(slot.filename().string() + ": already in the trash there"); continue; }
        const auto bytes = size_of(slot);
        std::string why;
        if (!hot::move_original(slot, to, why)) { r.problems.push_back("a Samson Trash item: " + why + " -- left where it was"); continue; }
        if (const auto [was, now] = rewrite_from(to, old_done, hp.done); !was.empty()) {
            add_pending(hp.box, was, now);
            r.moved.emplace_back(was, now);
        }
        ++r.trash;
        r.bytes += bytes;
    }
    // Empty old folders go (only if empty -- never a delete of anything in them).
    fs::remove(old_done, ec);
    fs::remove(old_trash, ec);
    return r;
}

std::string tell_catalog(const hot::Paths& hp, catalog::Catalog& db) {
    if (hp.box.empty() || hp.locked) return "";
    const fs::path mount = hp.done.parent_path();
    std::string why;
    change_place(hp.box, [&](json& rec) {
        // Every other mount it has had -> this one; then each move written down.
        json still_seen = json::array({mount.string()});
        for (const auto& m : rec["seen"]) {
            if (!m.is_string() || m.get<std::string>() == mount.string()) continue;
            try { db.relocate(fs::path(m.get<std::string>()), mount); }
            catch (const std::exception& x) {
                still_seen.push_back(m);
                if (why.empty()) why = std::string("the catalog could not be told the new place (") + x.what() + ")";
            }
        }
        json still_pending = json::array();
        for (const auto& p : rec["pending"]) {
            if (!p.is_array() || p.size() != 2 || !p[0].is_string() || !p[1].is_string()) continue;
            try { db.relocate(fs::path(p[0].get<std::string>()), fs::path(p[1].get<std::string>())); }
            catch (const std::exception& x) {
                still_pending.push_back(p);
                if (why.empty()) why = std::string("moved, but the catalog still says the old place (") + x.what() + ")";
            }
        }
        rec["seen"] = still_seen;
        rec["pending"] = still_pending;
        rec["mount"] = mount.string();
        return true;
    });
    return why;
}

}  // namespace samson::originals
