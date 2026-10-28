// Start Over (s019) -- see include/originals/Reset.hpp.
#include "originals/Reset.hpp"

#include "catalog/Catalog.hpp"
#include "originals/Originals.hpp"
#include "prefs/Settings.hpp"

#include <gio/gio.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <set>
#include <sstream>

namespace samson::originals::reset {

namespace cat = samson::catalog;

namespace {

bool stopped(const std::atomic<bool>* s) { return s && s->load(); }

std::string canon(const fs::path& p) {
    std::error_code ec;
    auto c = fs::weakly_canonical(p, ec);
    return (ec ? p : c).string();
}

void measure(const fs::path& p, Item& it) {
    std::error_code ec;
    const auto st = fs::symlink_status(p, ec);
    if (fs::is_regular_file(st)) { it.bytes += fs::file_size(p, ec); ++it.files; return; }
    if (!fs::is_directory(st)) return;
    for (fs::recursive_directory_iterator d(p, fs::directory_options::none, ec), end; !ec && d != end; d.increment(ec)) {
        std::error_code e2;
        if (d->is_symlink(e2)) continue;
        if (d->is_regular_file(e2)) { it.bytes += d->file_size(e2); ++it.files; }
    }
}

// Every child of `dir` as an item (the folder itself stays).
void children(const fs::path& dir, const std::string& group, std::vector<Item>& out, std::set<std::string>& seen) {
    std::error_code ec;
    if (!fs::is_directory(dir, ec)) return;
    for (fs::directory_iterator d(dir, ec), end; !ec && d != end; d.increment(ec)) {
        const std::string key = canon(d->path());
        if (!seen.insert(key).second) continue;
        Item it{d->path(), group};
        measure(d->path(), it);
        out.push_back(std::move(it));
    }
}

// The second home: only what Copy to Second Home made -- .smsn files, and
// folders holding nothing but those (a sealed folder's own folder). Anything
// else there is not Samson's and stays.
bool only_seals(const fs::path& p) {
    std::error_code ec;
    const auto st = fs::symlink_status(p, ec);
    if (fs::is_regular_file(st)) return p.extension() == ".smsn" || p.filename().string().ends_with(".smsn");
    if (!fs::is_directory(st)) return false;
    bool any = false;
    for (fs::directory_iterator d(p, ec), end; !ec && d != end; d.increment(ec)) {
        if (!only_seals(d->path())) return false;
        any = true;
    }
    return any;
}

}  // namespace

Plan plan(bool include_home, const hot::Paths& hp) {
    Plan p;
    p.include_home = include_home;
    std::set<std::string> seen;
    // Samson's own places, never the folders themselves.
    for (const auto& r : {hp.root, hp.seal}) seen.insert(canon(r));
    std::vector<Item> sealed, kept, trash, waiting, outbox, catalog, records, home;
    children(hp.sealed, "sealed", sealed, seen);
    if (hp.box.empty() || !hp.locked) {
        children(hp.done, "kept", kept, seen);
        children(hp.trash, "trash", trash, seen);
    } else {
        p.locked_note = "The kept originals and Samson Trash inside " + box_name(hp) +
                        " stay -- it is locked. Open it first to clear them too.";
    }
    children(hp.root / "seal-done", "kept", kept, seen);      // older ones, from before the container (s015)
    children(hp.root / "trash", "trash", trash, seen);
    children(hp.waiting, "waiting", waiting, seen);
    children(prefs::outbox_dir(), "outbox", outbox, seen);
    const cat::Paths cp = cat::default_paths();
    children(cp.dir, "catalog", catalog, seen);
    for (const char* f : {"spot-check.json", "originals-scan.json", "originals-place.json"}) {
        const fs::path rec = prefs::file().parent_path() / f;
        std::error_code ec;
        if (fs::exists(rec, ec) && seen.insert(canon(rec)).second) {
            Item it{rec, "records"};
            measure(rec, it);
            records.push_back(std::move(it));
        }
    }
    // The stern part: which sealed files have a copy in the second home?
    const auto h = second_home();
    std::error_code ec;
    const bool home_there = h && fs::is_directory(*h, ec);
    if (!h) p.home_note = "no second home was picked";
    else if (!home_there) p.home_note = "the second home (" + h->string() + ") is not plugged in";
    for (fs::recursive_directory_iterator d(hp.sealed, fs::directory_options::none, ec), end; !ec && d != end; d.increment(ec)) {
        std::error_code e2;
        if (!d->is_regular_file(e2) || d->is_symlink(e2)) continue;
        ++p.sealed_files;
        p.sealed_bytes += d->file_size(e2);
        bool copy = false;
        if (home_there)
            if (auto c = copy_of(d->path(), *h, hp); c && fs::is_regular_file(*c, e2) && fs::file_size(*c, e2) == d->file_size(e2))
                copy = true;
        if (!copy) ++p.only_here;
    }
    if (include_home && home_there)
        for (fs::directory_iterator d(*h, ec), end; !ec && d != end; d.increment(ec))
            if (only_seals(d->path()) && seen.insert(canon(d->path())).second) {
                Item it{d->path(), "second home"};
                measure(d->path(), it);
                p.home_files += it.files;
                home.push_back(std::move(it));
            }
    p.kept = kept.size();
    p.trash = trash.size();
    p.waiting = 0;
    for (const auto& w : waiting) if (w.path.filename() != ".entries") ++p.waiting;
    p.archives = outbox.size();
    p.catalog = !catalog.empty();
    try {
        if (cat::has_key(cp)) p.lease = cat::lease::status(cat::load_key(cp)).held;
    } catch (...) {}
    for (auto* v : {&sealed, &kept, &trash, &waiting, &outbox, &catalog, &records, &home})
        for (auto& it : *v) {
            p.total_bytes += it.bytes;
            p.items.push_back(std::move(it));
        }
    return p;
}

namespace {
std::string human(std::uint64_t n) {
    const char* u[] = {"bytes", "kB", "MB", "GB", "TB"};
    double v = static_cast<double>(n);
    int i = 0;
    while (v >= 1000.0 && i < 4) { v /= 1000.0; ++i; }
    char b[32];
    if (i == 0) std::snprintf(b, sizeof b, "%llu bytes", static_cast<unsigned long long>(n));
    else std::snprintf(b, sizeof b, "%.1f %s", v, u[i]);
    return b;
}
std::string n_of(std::size_t n, const char* one, const char* many) { return std::to_string(n) + " " + (n == 1 ? one : many); }
}  // namespace

std::string describe(const Plan& p) {
    std::ostringstream o;
    if (p.empty()) { o << "Nothing to clear -- Samson's folders are already empty.\n"; return o.str(); }
    o << "Goes to GNOME's Trash (" << human(p.total_bytes) << " in all):\n";
    if (p.sealed_files) o << "  " << n_of(p.sealed_files, "sealed file", "sealed files") << " (" << human(p.sealed_bytes) << ")\n";
    if (p.kept) o << "  " << n_of(p.kept, "kept original", "kept originals") << "\n";
    if (p.trash) o << "  " << n_of(p.trash, "item", "items") << " in Samson Trash\n";
    if (p.waiting) o << "  " << n_of(p.waiting, "original", "originals") << " waiting for the originals container\n";
    if (p.archives) o << "  " << n_of(p.archives, "archive", "archives") << " in the outbox\n";
    if (p.catalog) o << "  the catalog (everything it knows)" << (p.lease ? ", and its unlock ends" : "") << "\n";
    else if (p.lease) o << "  the catalog's unlock ends\n";
    if (p.include_home) o << "  " << n_of(p.home_files, "copy", "copies") << " in the second home\n";
    o << "Stays: your keys (YubiKeys, paper key, keyring), your passwords, containers, Preferences, archive profiles, the hot folder's waiting files.\n";
    if (p.only_here)
        o << "WARNING: " << n_of(p.only_here, "sealed file has", "sealed files have")
          << " no copy in the second home" << (p.home_note.empty() ? "" : " (" + p.home_note + ")")
          << ". After this they are only in the Trash.\n";
    if (!p.locked_note.empty()) o << p.locked_note << "\n";
    return o.str();
}

Result run(const Plan& p, const std::atomic<bool>* stop) {
    Result r;
    try { r.lease_ended = cat::lease::end(); } catch (...) {}
    for (const auto& it : p.items) {
        if (stopped(stop)) { r.stopped = true; break; }
        GFile* f = g_file_new_for_path(it.path.c_str());
        GError* e = nullptr;
        // GNOME's Trash -- never a delete. No Trash on that drive: it stays.
        if (g_file_trash(f, nullptr, &e)) {
            ++r.moved;
            r.bytes += it.bytes;
        } else {
            r.problems.push_back(it.path.string() + ": " + (e && e->message ? e->message : "could not go to the Trash"));
        }
        if (e) g_error_free(e);
        g_object_unref(f);
    }
    return r;
}

namespace {
int systemctl(const char* verb) {
    if (const char* e = std::getenv("SAMSON_NO_SYSTEMD"); e && *e) return -1;
    gchar* argv[] = {const_cast<gchar*>("systemctl"), const_cast<gchar*>("--user"), const_cast<gchar*>(verb),
                     const_cast<gchar*>("--quiet"), const_cast<gchar*>("samsond.service"), nullptr};
    gint status = 0;
    GError* e = nullptr;
    if (!g_spawn_sync(nullptr, argv, nullptr, G_SPAWN_SEARCH_PATH, nullptr, nullptr, nullptr, nullptr, &status, &e)) {
        if (e) g_error_free(e);
        return -1;
    }
    return g_spawn_check_wait_status(status, nullptr) ? 0 : 1;
}
}  // namespace

bool pause_samsond() {
    if (systemctl("is-active") != 0) return false;
    return systemctl("stop") == 0;
}

void resume_samsond(bool was_running) {
    if (was_running) systemctl("start");
}

}  // namespace samson::originals::reset
