// samsond -- the hot folder (M6, s009). A systemd --user service.
//
// Watches ~/Samson/seal/ (inotify, sub-folders too). A dropped file, once it
// has stopped changing, is sealed to both YubiKeys + the paper key into
// ~/Samson/sealed/, PROVEN (re-read and compared), and only then is the
// original moved to ~/Samson/seal-done/. A folder dropped in is ONE item:
// bundled into a tar.zst first, sealed as FOLDER.tar.zst.smsn (s009). Sealing needs only the public keys:
// no PIN, no touch -- it runs unattended. It never opens anything.
//
//   samsond                 run (systemd starts it at login)
//   samsond --once          seal what is in seal/ now, then exit (no D-Bus)
//
// s011 (M7): it also answers the GNOME tile on the session bus -- status
// (keys, the hot folder, containers) and Lock / Lock All. See Bus.hpp.
//   --settle MS             how long a file must stay unchanged (default: Preferences, 3 s)
//   --keyring PATH          default ~/.config/samson/keyring.json
//
// Logs (stderr -> the journal) carry counts only -- no file names, no
// contents (RULES: logs never hold secrets; names are data too). The desktop
// notification shows names: it is on Scott's screen, not on disk.
// $SAMSON_NOTIFY_LOG=FILE appends each notification there instead (tests).

#include "catalog/KeyPin.hpp"
#include "Bus.hpp"
#include "hot/Hot.hpp"
#include "prefs/Settings.hpp"
#include "originals/Originals.hpp"
#include "catalog/Health.hpp"
#include "container/Container.hpp"
#include "vault/Error.hpp"
#include "vault/Keyring.hpp"
#include "vault/Seal.hpp"

#include <gio/gio.h>
#include <poll.h>
#include <signal.h>
#include <sys/inotify.h>
#include <unistd.h>

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace fs = std::filesystem;
namespace v = samson::vault;
namespace hot = samson::hot;
namespace prefs = samson::prefs;
namespace originals = samson::originals;

namespace {

volatile sig_atomic_t g_stop = 0;
void on_signal(int) { g_stop = 1; }

void log(const std::string& s) { std::cerr << "samsond: " << s << std::endl; }

// s010: GNOME's app route first -- org.gtk.Notifications.AddNotification
// with Samson's app id, the call GApplication makes (and Jot uses). GNOME
// ACCEPTED the generic org.freedesktop Notify from this service ("delivered")
// and showed nothing: it could not tie a systemd service to an app. Scott's
// gdbus test of the app route (16:44) popped up at once. The freedesktop call
// stays as the fallback for a desktop without org.gtk.Notifications.
// Best effort: no session bus or no notification server is not an error.
constexpr const char* kAppId = "io.github.example.Samson";

bool missing_service(const GError* e) {
    return e && e->domain == G_DBUS_ERROR &&
           (e->code == G_DBUS_ERROR_SERVICE_UNKNOWN || e->code == G_DBUS_ERROR_NAME_HAS_NO_OWNER);
}

void notify(const std::string& summary, const std::string& body) {
    if (const char* f = std::getenv("SAMSON_NOTIFY_LOG"); f && *f) {
        std::ofstream(f, std::ios::app) << summary << " | " << body << "\n";
        return;
    }
    GError* err = nullptr;
    GDBusConnection* bus = g_bus_get_sync(G_BUS_TYPE_SESSION, nullptr, &err);
    if (!bus) {
        log(std::string("notification FAILED: no session bus") + (err ? std::string(" (") + err->message + ")" : ""));
        if (err) g_error_free(err);
        return;
    }
    static unsigned serial = 0;
    const std::string id = "samsond-" + std::to_string(++serial);

    GVariantBuilder n;
    g_variant_builder_init(&n, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&n, "{sv}", "title", g_variant_new_string(summary.c_str()));
    if (!body.empty()) g_variant_builder_add(&n, "{sv}", "body", g_variant_new_string(body.c_str()));
    GVariant* r = g_dbus_connection_call_sync(
        bus, "org.gtk.Notifications", "/org/gtk/Notifications", "org.gtk.Notifications",
        "AddNotification", g_variant_new("(ssa{sv})", kAppId, id.c_str(), &n),
        nullptr, G_DBUS_CALL_FLAGS_NONE, 3000, nullptr, &err);
    if (r) {
        log("notification delivered (GNOME app route)");
        g_variant_unref(r);
        g_object_unref(bus);
        return;
    }
    const bool fall_back = missing_service(err);
    log(std::string(fall_back ? "notification: no GNOME app route, trying freedesktop -- "
                              : "notification FAILED (GNOME app route): ") + (err ? err->message : "?"));
    g_clear_error(&err);
    if (!fall_back) { g_object_unref(bus); return; }

    GVariantBuilder actions, hints;
    g_variant_builder_init(&actions, G_VARIANT_TYPE("as"));
    g_variant_builder_init(&hints, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&hints, "{sv}", "desktop-entry", g_variant_new_string(kAppId));
    r = g_dbus_connection_call_sync(
        bus, "org.freedesktop.Notifications", "/org/freedesktop/Notifications",
        "org.freedesktop.Notifications", "Notify",
        g_variant_new("(susssasa{sv}i)", "Samson", 0u, kAppId,
                      summary.c_str(), body.c_str(), &actions, &hints, -1),
        G_VARIANT_TYPE("(u)"), G_DBUS_CALL_FLAGS_NONE, 3000, nullptr, &err);
    if (r) { log("notification delivered (freedesktop)"); g_variant_unref(r); }
    if (err) { log(std::string("notification FAILED: ") + err->message); g_error_free(err); }
    g_object_unref(bus);
}

std::string names(const std::vector<fs::path>& v, const fs::path& base) {
    std::string s;
    std::size_t i = 0;
    for (const auto& p : v) {
        if (i == 5) { s += "\n...and " + std::to_string(v.size() - 5) + " more"; break; }
        if (i++) s += "\n";
        s += p.lexically_relative(base).string();
    }
    return s;
}

struct Daemon {
    hot::Paths paths;
    fs::path keyring;
    std::chrono::milliseconds settle{3000};
    bool settle_fixed = false;   // --settle given: Preferences do not change it
    hot::Watcher watcher;
    bool blocked = false;     // keys not ready: told once, files wait
    int failures = 0;
    samsond::Bus* bus = nullptr;        // the tile's view (null with --once)
    std::string last_seal;

    Daemon(hot::Paths p, fs::path k) : paths(p), keyring(std::move(k)), watcher(std::move(p)) {}

    // s015 (M10 CP3b): where originals go NOW -- inside the originals
    // container when Preferences names one (open), or .waiting (locked).
    std::unique_ptr<samson::container::Udisks> udisks;
    hot::Paths place() {
        if (prefs::load().originals_container.empty()) return paths;
        if (!udisks) { try { udisks = std::make_unique<samson::container::Udisks>(); } catch (...) {} }
        hot::Paths p = originals::paths_now(udisks.get());
        if (p.root != paths.root) return paths;   // the Samson folder moved: the window restarts us
        return p;
    }

    // The originals container is open (or none is named any more) and
    // originals wait: file them (no PIN). A filing that failed (the container
    // full) is not tried again for 10 minutes unless what waits changes --
    // no copy storm, one notification (s015 review).
    std::time_t fail_at = 0;
    std::string fail_sig;
    void file_round() {
        std::error_code ec;
        if (!fs::is_directory(paths.root / ".waiting", ec)) return;
        const hot::Paths p = place();
        const auto w = originals::waiting(p);
        if (w.empty() || p.locked) return;
        std::string sig = p.done.string();
        for (const auto& x : w) sig += "|" + x.filename().string();
        const std::time_t now = std::time(nullptr);
        if (sig == fail_sig && now - fail_at < 600) return;
        std::vector<v::Recipient> rs;
        try { rs = v::Keyring::load(keyring).recipients(); v::check_policy(rs); }
        catch (const std::exception&) { return; }   // the batch says so when it matters
        const auto r = originals::file_waiting(p, rs);
        if (!r.filed && r.problems.empty()) return;   // another filer has them
        const auto st = prefs::load();
        if (r.filed) {
            log("filed " + std::to_string(r.filed) + " original(s)" + (p.box.empty() ? "" : " in the originals container") +
                (r.catalog.empty() ? "" : " -- catalog: " + r.catalog));
            if (st.notify)
                notify("Filed " + std::to_string(r.filed) + (r.filed == 1 ? " original" : " originals") + " in " +
                           originals::box_name(p),
                       p.box.empty() ? std::string("They waited for a container; they are in Samson/seal-done now.")
                                     : std::string("They waited while it was locked; they are in its seal-done now."));
        }
        if (!r.problems.empty()) {
            log(std::to_string(r.problems.size()) + " original(s) could not be filed");
            const bool again = sig == fail_sig;
            fail_sig = sig;
            fail_at = now;
            if (!again)
                notify("Could not file " + std::to_string(r.problems.size()) + " original(s) in " + originals::box_name(p),
                       (st.notify_names ? r.problems.front() + "\n" : std::string()) +
                           "They still wait. Is it full? Grow it on the Containers page.");
        } else {
            fail_sig.clear();
        }
    }

    bool pin_alarm = false;   // s018: the "keyring changed" notification went out
    // What the tile shows. Cheap: the keyring is a small JSON file.
    void publish(bool sealing = false) {
        if (!bus) return;
        samsond::HotStatus s;
        try {
            v::check_policy(v::Keyring::load(keyring).recipients());
            s.keys_ready = true;
            pin_alarm = false;
        } catch (const std::exception& e) {
            s.keys_note = e.what();
            // s018: the keyring changed outside Samson -- once, not every round.
            if (s.keys_note.find("pinned") != std::string::npos && !pin_alarm) {
                pin_alarm = true;
                if (s.keys_note.find("not pinned yet") != std::string::npos) {
                    log("keyring: not pinned yet -- seals wait for Trust (Keys page)");
                    notify("Samson is not sealing yet: trust your keyring once",
                           "New: Samson pins your keys. Samson -> Keys: plug in each YubiKey, then Trust and the paper code.");
                } else {
                    log("keyring: changed outside Samson -- seals refused until Trust (Keys page)");
                    notify("Samson stopped sealing: the keyring changed",
                           "keyring.json is not what Samson last saved. Nothing is sealed until you look: Samson -> Keys.");
                }
            }
        }
        s.waiting = static_cast<unsigned>(watcher.waiting());
        s.sealing = sealing;
        s.last_seal = last_seal;
        bus->set_hot(s);
    }

    // s014 (M10 CP3a), Preferences -> Originals. Counts only in the journal.
    std::time_t last_housekeeping = 0;
    void housekeeping() {
        const std::time_t now = std::time(nullptr);
        if (now - last_housekeeping < 3600) return;
        last_housekeeping = now;
        const auto st = prefs::load();
        spot_reminder(st, now);
        scan_and_claim();
        if (st.empty_trash_days <= 0) return;
        const auto r = originals::empty_trash(st.empty_trash_days, place());
        if (r.removed || !r.problems.empty())
            log("Samson Trash: " + std::to_string(r.removed) + " older than " + std::to_string(st.empty_trash_days) +
                " days deleted for good" + (r.problems.empty() ? "" : ", " + std::to_string(r.problems.size()) + " could not be"));
    }
    // s016 (M10 CP4): the monthly spot check needs a PIN, so samsond only
    // reminds -- once a day at most, once it is due, while there is a
    // catalog to check from. Counts and dates only (spot-check.json).
    // s016 (Scott: "a diagnostic ... scan and claim, as a background task"):
    // hourly, while the catalog lease is held, originals in seal-done that no
    // entry claims are claimed by name (records only -- nothing moves). The
    // journal gets counts, never names. No lease: nothing (no PIN from here).
    void scan_and_claim() {
        namespace cat = samson::catalog;
        try {
            const auto cp = cat::default_paths();
            if (!cat::has_key(cp)) return;
            const auto k = cat::load_key(cp);
            auto key = cat::lease::take(k);
            if (!key) return;
            std::vector<v::Recipient> rs = v::Keyring::load(keyring).recipients();
            v::check_policy(rs);
            auto db = cat::Catalog::open(cp, *key, rs);
            const auto c = originals::claim(db, place(), rs, cp);
            originals::save_scan(c);
            if (c.claimed || !c.unknown.empty() || !c.problems.empty())
                log("originals scan: " + std::to_string(c.kept) + " kept (" + std::to_string(c.claimed) + " claimed now), " +
                    std::to_string(c.unknown.size()) + " with no seal known, " + std::to_string(c.no_print) + " with no fingerprint" +
                    (c.problems.empty() ? "" : ", " + std::to_string(c.problems.size()) + " not recorded"));
        } catch (const std::exception&) {
            log("originals scan: could not read the catalog");   // no names, no paths
        }
    }
    std::time_t last_spot_reminder = 0;
    void spot_reminder(const prefs::Settings& st, std::time_t now) {
        namespace hl = samson::catalog::health;
        std::error_code ec;
        if (!fs::exists(samson::catalog::default_paths().db(), ec)) return;
        if (last_spot_reminder && now - last_spot_reminder < 86400) return;   // even if the file could not be written
        if (!hl::spot_remind(hl::last_spot(), now, st.spot_days)) return;
        notify("Time for the monthly spot check",
               "Samson -> Health -> Spot Check: one PIN and a touch, and a few sealed things are read through.");
        last_spot_reminder = now;
        auto sp = hl::last_spot();   // read again: the window may have just written a spot check
        sp.reminded_at = samson::catalog::now_iso();
        try { hl::save_spot(sp); } catch (const std::exception&) { log("spot check: could not note the reminder"); }
        log("spot check: reminded");
    }
    void mirror_after(const prefs::Settings& st) {
        if (!st.mirror_after_seal) return;
        const auto home = originals::second_home();
        std::error_code ec;
        if (!home || !fs::is_directory(*home, ec)) { log("second home: not there -- not copied"); return; }
        try {
            const auto m = originals::mirror(*home, false, paths);
            log("second home: " + std::to_string(m.copied) + " copied" +
                (m.problems.empty() ? "" : ", " + std::to_string(m.problems.size()) + " could not be"));
        } catch (const std::exception&) {
            log("second home: could not copy");   // no paths in the journal
        }
    }

    void batch() {
        // s014: Preferences, read each round -- a change needs no restart
        // (the Samson folder itself does: the window restarts samsond).
        const auto st = prefs::load();
        if (!settle_fixed) settle = std::chrono::seconds(st.settle_seconds);
        const auto ready = watcher.ready(settle);
        if (auto already = watcher.take_already_sealed(); !already.empty()) {
            notify("Already sealed -- left in the hot folder",
                   names(already, paths.seal) + "\n(.smsn files are not sealed twice)");
            log(hot::files_word(already.size()) + " already sealed, left alone");
        }
        if (ready.empty()) return;

        std::vector<v::Recipient> rs;
        try {
            rs = v::Keyring::load(keyring).recipients();
            v::check_policy(rs);
        } catch (const std::exception& e) {
            const bool pin = std::string(e.what()).find("pinned") != std::string::npos;   // s018
            if (!blocked && pin) {
                const bool fresh = std::string(e.what()).find("not pinned yet") != std::string::npos;
                notify(fresh ? "Hot folder is waiting -- trust your keyring once" : "Hot folder is waiting -- the keyring changed",
                       fresh ? "New: Samson pins your keys. The files stay in Samson/seal until Samson -> Keys -> Trust."
                             : "keyring.json is not what Samson last saved, so nothing is sealed. The files stay in "
                               "Samson/seal; Samson -> Keys to look.");
                log(std::string(fresh ? "waiting: the keyring is not pinned yet (" : "waiting: the keyring changed outside Samson (") +
                    hot::files_word(ready.size()) + " held)");
                pin_alarm = true;
            } else if (!blocked) {
                notify("Hot folder is waiting",
                       "Your keys are not set up for sealing yet (" + std::string(e.what()) +
                       "). The files stay in Samson/seal until they are.");
                log("waiting: keys not ready (" + hot::files_word(ready.size()) + " held)");
            }
            blocked = true;
            return;
        }
        if (blocked) log("keys ready again");
        blocked = false;

        std::vector<fs::path> done, bad;
        std::size_t nfiles = 0, nfolders = 0, uncataloged = 0, waits = 0;
        const hot::Paths here = place();   // s015: the originals container open, or originals wait
        std::string why, catalog_why;
        publish(true);
        for (const auto& f : ready) {
            if (g_stop) break;
            std::error_code ec;
            const bool folder = fs::is_directory(fs::symlink_status(f, ec));
            const auto r = hot::process(f, here, rs);
            if (r.ok) {
                done.push_back(r.out);
                if (r.waits) ++waits;
                (folder ? nfolders : nfiles)++;
                if (!r.catalog.empty()) { ++uncataloged; if (catalog_why.empty()) catalog_why = r.catalog; }
            }
            else {
                bad.push_back(f);
                watcher.failed(f);
                if (why.empty()) why = r.why;
            }
        }
        if (!done.empty()) {
            // s015: where the originals went, in words.
            const std::string kept =
                waits ? std::string(waits == done.size() ? "The originals wait" : std::to_string(waits) + " of the originals wait") +
                            " until " + originals::box_name(here) + " is open -- open it to file them."
                      : here.box.empty() ? std::string("Originals moved to Samson/seal-done.")
                                         : "Originals moved into " + originals::box_name(here) + ".";
            if (st.notify)   // Preferences -> Sealing (failures and waits always say so)
                notify("Sealed " + hot::items_word(nfiles, nfolders),
                       st.notify_names ? "In Samson/sealed:\n" + names(done, paths.sealed) + "\n" + kept
                                       : "In Samson/sealed. " + kept);
            if (waits) log(std::to_string(waits) + " original(s) wait for the originals container (locked)");
            log("sealed and proved " + hot::items_word(nfiles, nfolders));
            // The catalog's own messages name no sealed file (only its inbox).
            if (uncataloged) log("catalog: " + std::to_string(uncataloged) + " entr" + (uncataloged == 1 ? "y" : "ies") +
                                 " not written -- " + catalog_why);
            char hm[8] = "";
            const std::time_t now = std::time(nullptr);
            std::strftime(hm, sizeof hm, "%H:%M", std::localtime(&now));
            last_seal = hot::items_word(nfiles, nfolders) + " at " + hm;
            mirror_after(st);   // Preferences -> Originals: copy each new seal to the second home
        }
        if (!bad.empty()) {
            failures += static_cast<int>(bad.size());
            notify("Could not seal " + hot::files_word(bad.size()),
                   names(bad, paths.seal) + "\n" + why + "\nThey stay in Samson/seal.");
            log("FAILED " + hot::files_word(bad.size()) + ": " + why);
        }
    }
};

void add_watches(int fd, const fs::path& root) {
    const uint32_t mask = IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_MODIFY | IN_ATTRIB | IN_DELETE;
    inotify_add_watch(fd, root.c_str(), mask);
    std::error_code ec;
    for (auto it = fs::recursive_directory_iterator(root, fs::directory_options::skip_permission_denied, ec);
         !ec && it != fs::recursive_directory_iterator(); it.increment(ec))
        if (it->is_directory(ec) && !it->is_symlink(ec)) inotify_add_watch(fd, it->path().c_str(), mask);
}

}  // namespace

int main(int argc, char** argv) {
    samson::keypin::install();   // s018: keyring integrity
    bool once = false;
    fs::path keyring;
    long settle_ms = 3000;
    bool settle_given = false;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--once") once = true;
        else if (a == "--settle" && i + 1 < argc) { settle_ms = std::atol(argv[++i]); settle_given = true; }
        else if (a == "--keyring" && i + 1 < argc) keyring = argv[++i];
        else {
            std::cerr << "usage: samsond [--once] [--settle MS] [--keyring PATH]\n";
            return 2;
        }
    }
    if (keyring.empty()) keyring = v::Keyring::default_path();

    Daemon d(hot::default_paths(), keyring);
    try { hot::ensure(d.place()); }   // s015: no seal-done outside a named originals container
    catch (const std::exception& e) { log(std::string("cannot make the hot folders: ") + e.what()); return 1; }

    if (once) {
        d.settle = std::chrono::milliseconds(0);
        d.settle_fixed = true;
        d.housekeeping();
        d.batch();
        d.file_round();
        if (d.blocked) return 3;
        return d.failures ? 1 : 0;
    }
    d.settle = std::chrono::milliseconds(settle_ms);
    d.settle_fixed = settle_given;

    samsond::Bus bus(notify);
    d.bus = &bus;
    bus.start();
    d.publish();

    struct sigaction sa{};
    sa.sa_handler = on_signal;            // no SA_RESTART: poll() wakes
    sigaction(SIGTERM, &sa, nullptr);
    sigaction(SIGINT, &sa, nullptr);

    const int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (fd < 0) { log("inotify unavailable"); return 1; }
    add_watches(fd, d.paths.seal);
    log("watching the hot folder");

    bool dirty = true;    // the first look seals whatever waited while we were off
    alignas(inotify_event) char buf[16384];
    while (!g_stop) {
        int timeout = -1;
        if (dirty || d.watcher.pending()) timeout = 500;
        else if (d.blocked) timeout = 10000;
        else timeout = 5000;          // s011: the tile's keys / waiting numbers stay fresh
        pollfd p{fd, POLLIN, 0};
        const int n = poll(&p, 1, timeout);
        if (g_stop) break;
        if (n > 0 && (p.revents & POLLIN)) {
            bool any = false, new_dir = false;
            for (;;) {
                const ssize_t len = read(fd, buf, sizeof buf);
                if (len <= 0) break;
                for (char* q = buf; q < buf + len;) {
                    auto* e = reinterpret_cast<inotify_event*>(q);
                    any = true;
                    if (e->mask & IN_ISDIR) new_dir = true;
                    if (e->mask & IN_Q_OVERFLOW) new_dir = true;
                    q += sizeof(inotify_event) + e->len;
                }
            }
            if (new_dir) add_watches(fd, d.paths.seal);
            if (any) dirty = true;
        }
        d.housekeeping();   // s014 CP3a: Samson Trash's age limit (at most hourly)
        d.file_round();     // s015: originals waiting + the container open -> filed
        if (!dirty && !d.watcher.pending() && !d.blocked) { d.publish(); continue; }
        dirty = false;
        d.batch();
        d.publish();
    }
    close(fd);
    log("stopped");
    return 0;
}
