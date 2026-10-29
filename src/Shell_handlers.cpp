#include "OriginalsPage.hpp"
#include "Shell.hpp"
#include "PreferencesWindow.hpp"
#include "prefs/Settings.hpp"
#include "HealthPage.hpp"
#include "PaperKeyDialog.hpp"
#include "SecretDialog.hpp"
#include "vault/Recovery.hpp"
#include "originals/Reset.hpp"
#include "TrashPage.hpp"
#include "HealthPage.hpp"
#include "CatalogPage.hpp"
#include "PasswordsPage.hpp"
#include "FidoPanel.hpp"
#include "OriginalsPage.hpp"
#include "originals/Originals.hpp"
#include "KeysHelp.hpp"
#include "KeyGuide.hpp"
#include <glibmm/markup.h>
#include "ContainersPage.hpp"
#include "AboutWindow.hpp"
#include "ArchivePage.hpp"
#include "RestorePage.hpp"
#include "CatalogPage.hpp"
#include "Log.hpp"
#include "Registry.hpp"
#include "ShortcutsDialog.hpp"
#include "vault/Crypto.hpp"
#include "vault/Error.hpp"
#include "vault/Seal.hpp"

#include <giomm/file.h>
#include <gtkmm/alertdialog.h>
#include <gtkmm/filedialog.h>
#include <gtkmm/filelauncher.h>

#include <sstream>

// Shell_handlers.cpp -- HANDLERS. What a click does. Small, single-concern;
// the shared orchestration (unlock, runs, repaints) is in helpers.

namespace samson {

namespace v = samson::vault;

void Shell::add_paths(const std::vector<std::string>& paths) {  // handler: drop / command line / chooser
    if (m_runner.running()) { banner("Busy -- add files when this run finishes.", "warning"); return; }
    const auto expanded = core::files::expand(paths);
    const auto made = core::files::add(m_journal, m_files, expanded);
    if (made.empty()) {
        banner(expanded.empty() ? "Nothing to add (folders are added by the files inside them)."
                                : "Already in the list.", "dim-label");
        return;
    }
    for (const auto& id : made) m_rows[id] = {};
    // New rows are not selected: a whole list turning blue on every drop
    // reads as "something is about to happen to all of these". Ctrl+Z is
    // the way to take back what was just added.
    if (auto lg = log::get(log::Area::Shell)) lg->info("added {} file(s)", made.size());
    m_banner.set_visible(false);
    queue_repaint();
}

void Shell::open_from_outside(const std::vector<std::string>& paths) {  // handler: Nautilus / Open With
    if (m_runner.running()) { add_paths(paths); return; }
    add_paths(paths);
    bool opens = false, seals = false;
    for (const auto& id : m_files.ids()) {
        if (m_rows[id].st == RowState::St::Done) continue;
        (core::files::kind_of(m_files.get(id)->path) == core::files::Kind::Seal ? seals : opens) = true;
    }
    if (!opens || seals) return;
    m_stack.set_visible_child("files");
    on_go();
}

void Shell::open_container(const std::string& file) {  // handler: the GNOME tile (s011)
    m_stack.set_visible_child("containers");
    if (m_containers) m_containers->open_file(file);
}

void Shell::show_page(const std::string& name) {  // handler: the GNOME tile (s011)
    if (m_stack.get_child_by_name(name)) m_stack.set_visible_child(name);
}

void Shell::on_add_files() {  // handler: file chooser (several)
    auto dialog = Gtk::FileDialog::create();
    dialog->set_title("Add Files to Seal or Open");
    dialog->open_multiple(*this, [this, dialog](const Glib::RefPtr<Gio::AsyncResult>& r) {
        try {
            std::vector<std::string> paths;
            for (const auto& f : dialog->open_multiple_finish(r))
                if (f) paths.push_back(f->get_path());
            add_paths(paths);
        } catch (const Glib::Error&) {}   // dismissed
    });
}

void Shell::on_remove() {  // handler
    if (m_runner.running() || m_sel.empty()) return;
    core::files::remove(m_journal, m_files, m_sel);
    m_sel.clear();
    m_journal.reselect({});
    queue_repaint();
}

void Shell::on_clear() {  // handler
    if (m_runner.running()) return;
    core::files::clear(m_journal, m_files);
    m_sel.clear();
    m_journal.reselect({});
    queue_repaint();
}

void Shell::on_go() {  // handler: Seal / Open what is listed
    if (m_runner.running()) return;
    bool seals = false, opens = false;
    for (const auto& id : m_files.ids()) {
        if (m_rows[id].st == RowState::St::Done) continue;
        (core::files::kind_of(m_files.get(id)->path) == core::files::Kind::Seal ? seals : opens) = true;
    }
    if (!seals && !opens) return;
    if (seals) {
        try { v::check_policy(m_ring.recipients()); }
        catch (const v::Error& e) {
            alert("Your keys are not set up for sealing yet",
                  std::string(e.what()) + "\n\nSet up each YubiKey with tools/yubikey-setup.sh and the "
                  "paper key with samson-cli keys add-recovery, then Refresh on the Keys page.");
            return;
        }
    }
    if (opens && !m_identity) { unlock([this] { start_run(); }); return; }
    start_run();
}

void Shell::on_cancel() {  // handler
    if (!m_runner.running()) return;
    m_runner.cancel();
    banner("Stopping after the current file…", "warning");
}

void Shell::on_show_opened() {  // handler: the open folder in GNOME Files
    if (m_open_dir.empty()) return;
    auto launcher = Gtk::FileLauncher::create(Gio::File::create_for_path(m_open_dir.string()));
    launcher->launch(*this, [launcher](const Glib::RefPtr<Gio::AsyncResult>& r) {
        try { launcher->launch_finish(r); } catch (const Glib::Error&) {}
    });
}

void Shell::on_lock() {  // handler: forget the unlocked key
    if (m_runner.running() || m_reset_running || !m_identity) return;
    m_identity.reset();   // TokenIdentity's destructor logs out of the YubiKey
    m_identity_label.clear();
    banner("Locked. The next open will ask again.", "dim-label");
    if (auto lg = log::get(log::Area::Keys)) lg->info("locked");
    repaint_keys();
    update_actions();
}

void Shell::on_refresh_keys() {  // handler
    load_keys();
    repaint_keys();
    if (m_fido) m_fido->refresh();   // s020 (CP4): the FIDO2 side too
    update_actions();
}

// s019 (Scott: "a menu item with stern warnings that resets the app"): the
// window counts what goes and asks for the words; here a FRESH PIN + touch
// (the key held is forgotten first), then the work on its own thread.
void Shell::on_start_over() {  // handler
    if (m_runner.running() || m_reset_running) { banner("Busy -- Start Over waits for the run to finish.", "warning"); return; }
    if (!m_start_over) {
        m_start_over = std::make_unique<StartOverWindow>();
        m_start_over->go = [this](bool home) { start_over_go(home); };
    }
    m_start_over->open(*this);
}

void Shell::start_over_go(bool include_home) {  // helper
    if (m_runner.running() || m_reset_running) return;
    if (m_identity) on_lock();   // never a key unlocked earlier: this one is asked for now
    unlock([this, include_home] {
        if (!m_identity || m_reset_running) return;
        if (m_catalog) m_catalog->close_for_reset();   // the catalog is about to go: let go of it first
        banner("Touch your YubiKey if it blinks -- then Samson starts over.", "warning");
        if (auto lg = log::get(log::Area::App)) lg->info("start over: going (second home {})", include_home ? "too" : "no");
        m_reset_running = true;
        update_actions();
        const v::Identity* id = m_identity.get();
        if (m_reset_thread.joinable()) m_reset_thread.join();
        m_reset_thread = std::thread([this, id, include_home] {
            std::string msg;
            bool ok = false;
            try {
                auto eph = v::SoftwareKey::generate();
                (void)id->ecdh(eph->public_key());   // the touch: proves it is you
                namespace rs = originals::reset;
                const auto plan = rs::plan(include_home, originals::paths_now());
                const bool was = rs::pause_samsond();
                const auto r = rs::run(plan);
                rs::resume_samsond(was);
                msg = "Samson started over: " + std::to_string(r.moved) + (r.moved == 1 ? " item" : " items") +
                      " went to GNOME's Trash" + (r.lease_ended ? ", the catalog is locked" : "") + ".";
                if (!r.problems.empty()) msg += " " + std::to_string(r.problems.size()) + " stayed where they were: " + r.problems.front();
                ok = r.problems.empty();
            } catch (const std::exception& e) {
                msg = std::string("Start Over did not run: ") + e.what() + " -- nothing was moved.";
            }
            {
                std::lock_guard<std::mutex> lk(m_reset_mu);
                m_reset_msg = msg;
                m_reset_ok = ok;
            }
            m_reset_done.emit();
        });
    });
}

void Shell::start_over_done() {  // helper
    if (m_reset_thread.joinable()) m_reset_thread.join();
    m_reset_running = false;
    std::string msg;
    bool ok = false;
    {
        std::lock_guard<std::mutex> lk(m_reset_mu);
        msg = m_reset_msg;
        ok = m_reset_ok;
    }
    if (auto lg = log::get(log::Area::App)) lg->info("start over: done ({})", ok ? "clean" : "with problems");
    banner(msg, ok ? "success" : "warning");
    if (m_catalog) m_catalog->say(msg);
    alert(ok ? "Samson started over" : "Start Over -- not everything moved", msg +
          (ok ? " Keys, containers, Preferences and archive profiles are as they were. Files -> Trash restores anything."
              : ""));
    if (m_originals) m_originals->expire();
    if (m_health) m_health->shown();
    if (m_trash) m_trash->shown();
    if (m_catalog) m_catalog->shown();
    queue_sidebar();
    update_actions();
}

// s018 (keyring integrity): keyring.json differs from its pin. Trusting it
// takes the truth from the keys themselves: every YubiKey in it plugged in
// (this session, one at a time is fine) and its key read off the YubiKey
// -- then the paper code, whose key must be the keyring's paper key.
void Shell::on_trust_keyring() {  // handler
    if (m_runner.running()) return;
    load_keys();
    repaint_keys();
    if (m_pin.state != keypin::State::Changed && m_pin.state != keypin::State::NoPin) return;
    std::size_t papers = 0;
    for (const auto& e : m_ring.entries()) papers += e.kind == v::KeyKind::Recovery;
    if (papers > 1) {   // review: a stranger hiding behind the real code
        if (auto lg = log::get(log::Area::Keys)) lg->info("keyring trust refused: {} paper keys", papers);
        alert("This keyring cannot be trusted", "It holds " + std::to_string(papers) +
                                                    " paper keys; Samson keeps one. One was put there outside Samson -- "
                                                    "remove the one whose fingerprint is not on your paper.");
        return;
    }
    std::vector<std::string> waiting;
    for (const auto& e : m_ring.entries())
        if (e.kind == v::KeyKind::Piv && !m_keys_confirmed.count(e.key.fingerprint_hex()))
            waiting.push_back("YubiKey " + e.label + (e.serial.empty() ? "" : " (serial " + e.serial + ")"));
    for (const auto& d : m_devices)
        if (d.result == keypin::Device::Result::Differs) {
            if (auto lg = log::get(log::Area::Keys)) lg->info("keyring trust refused: YubiKey {} differs", d.label);
            alert("This keyring cannot be trusted",
                  "The keyring's key for YubiKey " + d.label + " is not the key on that YubiKey. Put back a good keyring.json, "
                  "or remove that entry and set the YubiKey up again.");
            return;
        }
    if (!waiting.empty()) {
        std::string list;
        for (const auto& w : waiting) list += "\n  " + w;
        alert("Plug in each YubiKey first",
              "Samson reads each YubiKey's own key and compares it with the keyring -- no PIN needed. Still to check:" + list +
              "\n\nPlug it in and press Refresh (one at a time is fine), then Trust again.");
        return;
    }
    const v::KeyEntry* paper = nullptr;
    for (const auto& e : m_ring.entries()) if (e.kind == v::KeyKind::Recovery) paper = &e;
    const v::Keyring ring = m_ring;
    auto finish = [this, ring] {
        try {
            keypin::trust(ring, v::Keyring::default_path());
            if (auto lg = log::get(log::Area::Keys)) lg->info("keyring trusted ({} keys)", ring.entries().size());
            m_keys_result.set_markup(widgets::ok_mark() + "Keyring trusted: every YubiKey checked against itself, the paper key by its code.");
            m_keys_result.set_visible(true);
        } catch (const std::exception& x) {
            alert("The pin could not be written", x.what());
        }
        repaint_keys();
        update_actions();
    };
    if (!paper) { finish(); return; }
    if (!m_secret) m_secret = std::make_unique<SecretDialog>();
    const v::PublicKey want = paper->key;
    m_secret->ask(*this, "Trust the keyring -- the paper code",
                  "Type the 56-character code from the paper key. Its key must be the keyring's paper key.", "Trust", true,
                  [this, want, finish](std::string code) {
                      try {
                          auto k = v::recovery::decode(code);
                          std::fill(code.begin(), code.end(), '\0');
                          if (!(k->public_key() == want)) {
                              m_secret->fail("That is a paper key, but not the keyring's -- the keyring's paper key was changed.");
                              return;
                          }
                          m_secret->done();
                          finish();
                      } catch (const v::Error& er) {
                          std::fill(code.begin(), code.end(), '\0');
                          m_secret->fail(er.what());
                      }
                  },
                  [] {});
}

void Shell::on_test_keys() {  // handler: seal + open a test message with the unlocked key
    if (m_runner.running()) return;
    try { v::check_policy(m_ring.recipients()); }
    catch (const v::Error& e) { alert("Samson will not seal to this keyring", e.what()); return; }
    unlock([this] {
        m_task_is_test = true;
        m_keys_result.set_text("Testing… touch the YubiKey if it blinks.");
        for (const char* c : {"success", "error"}) m_keys_result.remove_css_class(c);
        m_keys_result.add_css_class("warning");
        m_keys_result.set_visible(true);
        const auto rs = m_ring.recipients();
        const v::Identity* id = m_identity.get();
        const std::string who = m_identity_label;
        m_runner.run_task([rs, id, who] {
            const auto msg = v::crypto::random_bytes(1024);
            std::istringstream in(std::string(msg.begin(), msg.end()));
            std::ostringstream sealed, back;
            v::seal_stream(in, sealed, rs);
            std::istringstream si(sealed.str());
            v::open_stream(si, back, {id});
            if (back.str() != std::string(msg.begin(), msg.end())) throw v::Error(v::Errc::Corrupt, "test message came back different");
            return "Key test passed: sealed to all three keys, opened with " + who + ".";
        }, [this] { m_dispatch.emit(); });
        update_actions();
    });
}

void Shell::on_undo() {  // handler
    if (m_runner.running()) return;
    if (on_archive_page()) { m_archive->undo(); return; }
    if (on_containers_page()) { m_containers->undo(); return; }
    if (on_passwords_page()) { m_passwords->undo(); update_undo_ui(); update_actions(); return; }
    if (on_keys_page()) {
        const auto k = m_keys_journal.undo();
        if (k.done) { sync_ring(); m_keys_result.set_text("Undid: " + k.label); m_keys_result.set_visible(true); }
        return;
    }
    const auto r = m_journal.undo();
    if (!r.done) return;
    m_sel = r.selection;
    banner("Undid: " + r.label, "dim-label");
    queue_repaint();
}

void Shell::on_redo() {  // handler
    if (m_runner.running()) return;
    if (on_archive_page()) { m_archive->redo(); return; }
    if (on_containers_page()) { m_containers->redo(); return; }
    if (on_passwords_page()) { m_passwords->redo(); update_undo_ui(); update_actions(); return; }
    if (on_keys_page()) {
        const auto k = m_keys_journal.redo();
        if (k.done) { sync_ring(); m_keys_result.set_text("Redid: " + k.label); m_keys_result.set_visible(true); }
        return;
    }
    const auto r = m_journal.redo();
    if (!r.done) return;
    m_sel = r.selection;
    banner("Redid: " + r.label, "dim-label");
    queue_repaint();
}

void Shell::on_add_paper() {  // handler
    if (!m_paper) m_paper = std::make_unique<PaperKeyDialog>();
    m_paper->start(*this, [this](v::KeyEntry e) {
        load_keys();   // what is on disk now (a terminal may have changed it)
        if (core::ring::add(m_keys_journal, m_keys_store, e)) {
            if (auto lg = log::get(log::Area::Keys)) lg->info("paper key added {}", e.key.fingerprint_hex());
            m_keys_result.set_markup(widgets::ok_mark() + "Paper key added. Keep the paper in the safe.");
        } else {
            m_keys_result.set_text("The keyring already has a paper key -- nothing changed.");
        }
        m_keys_result.set_visible(true);
        sync_ring();
    });
}

void Shell::on_keys_help() {  // handler
    if (!m_keys_help) m_keys_help = std::make_unique<KeysHelp>(*this);
    m_keys_help->present();
}

void Shell::on_setup_yubikey() {  // handler
    load_keys();
    if (!m_guide) m_guide = std::make_unique<KeyGuide>(*this, m_mod);
    m_guide->start(m_ring, [this](v::KeyEntry e) {
        load_keys();
        if (core::ring::add(m_keys_journal, m_keys_store, e)) {
            if (auto lg = log::get(log::Area::Keys)) lg->info("yubikey added {} {}", e.serial, e.key.fingerprint_hex());
            m_keys_result.set_markup(widgets::ok_mark() + Glib::Markup::escape_text("YubiKey " + e.label + " added."));
        } else {
            m_keys_result.set_text("That key was already in the keyring -- nothing changed.");
        }
        m_keys_result.set_visible(true);
        sync_ring();
    });
}

void Shell::on_remove_key(const std::string& fp) {  // handler
    auto cur = m_keys_store.get(fp);
    if (!cur) return;
    const std::string what = core::ring::describe(cur->entry);
    auto dlg = Gtk::AlertDialog::create("Remove " + what + " from the keyring?");
    dlg->set_detail("Files sealed before still open with the other keys, and with this one. Until a replacement is "
                    "added, Samson will not seal anything new -- it wants both YubiKeys and the paper key.\n\n"
                    "Nothing on the YubiKey or the paper changes. Ctrl+Z puts it back.");
    dlg->set_buttons({"Cancel", "Remove"});
    dlg->set_cancel_button(0);
    dlg->set_default_button(0);
    dlg->choose(*this, [this, dlg, fp, what](const Glib::RefPtr<Gio::AsyncResult>& r) {
        int pick = 0;
        try { pick = dlg->choose_finish(r); } catch (const Glib::Error&) { pick = 0; }
        if (pick != 1) return;
        if (core::ring::remove(m_keys_journal, m_keys_store, fp)) {
            if (auto lg = log::get(log::Area::Keys)) lg->info("removed {}", fp);
            m_keys_result.set_text("Removed " + what + ". Ctrl+Z puts it back.");
            m_keys_result.set_visible(true);
        }
        sync_ring();
    });
}

void Shell::on_preferences() {  // handler (s014, M10 CP2)
    if (!m_prefs_window) {
        PreferencesWindow::Host h;
        h.catalog = [this] { return m_catalog ? m_catalog->catalog() : nullptr; };
        h.changed = [this] {
            if (m_health) m_health->shown();   // due days
            queue_sidebar();
            refresh_info();
        };
        m_prefs_window = std::make_unique<PreferencesWindow>(*this, std::move(h));
    } else {
        m_prefs_window->reload();
    }
    m_prefs_window->present();
}

void Shell::on_about() {  // handler
    if (!m_about) m_about = std::make_unique<AboutWindow>(*this);
    m_about->present();
}

void Shell::on_shortcuts() {  // handler
    if (!m_shortcuts) m_shortcuts = std::make_unique<ShortcutsDialog>();
    m_shortcuts->show(*this);
}

void Shell::on_dump_registry() { registry::dump(); }  // handler

// X or Quit. Nothing needs saving (profiles are written as they change; the
// Files list is a scratch list). A run in progress is the one thing to ask
// about: stopping it cleans up as Cancel does, and Samson closes once the
// worker has let go of the key.
bool Shell::on_close_request_shell() {  // handler
    if (m_reset_running) { banner("Samson is starting over -- it closes when that is done.", "warning"); return true; }   // s019
    if (!m_runner.running()) {
        // Open containers lock on the way out (M5). One that will not -- a
        // file in it still open -- is Scott's call: keep working, or leave it.
        if (m_containers && !m_leave_open && prefs::load().lock_on_quit) {   // s014: Preferences -> Containers
            const auto stuck = m_containers->lock_all("quit");
            if (!stuck.empty()) {
                auto dlg = Gtk::AlertDialog::create("A container could not be locked");
                std::string d;
                for (const auto& s : stuck) d += s + "\n";
                dlg->set_detail(d + "\nClose what is using it and quit again -- or quit and leave it open "
                                    "(it stays readable until you lock it or log out).");
                dlg->set_buttons({"Keep Working", "Quit and Leave It Open"});
                dlg->set_cancel_button(0);
                dlg->set_default_button(0);
                dlg->choose(*this, [this, dlg](const Glib::RefPtr<Gio::AsyncResult>& r) {
                    int pick = 0;
                    try { pick = dlg->choose_finish(r); } catch (const Glib::Error&) { pick = 0; }
                    if (pick != 1) return;
                    m_leave_open = true;
                    if (auto lg = log::get(log::Area::App)) lg->info("quit with a container left open");
                    close();
                });
                return true;
            }
        }
        if (auto lg = log::get(log::Area::App)) lg->info("closing{}", m_identity ? ": key forgotten" : "");
        save_prefs();   // s013: the window's shape and panels, for next time
        return false;   // close: App deletes the window, the process ends
    }
    if (m_quitting) return true;   // already stopping
    std::string what = "A seal or open is running. Stopping lets the current file finish; the rest are not started.";
    if (m_archive && m_archive->busy()) what = "An archive is being made. Stopping deletes the half-made folder.";
    if (m_restore && m_restore->busy()) what = "A check or restore is running. A restore stopped now keeps what it had as .INCOMPLETE.";
    if (m_catalog && m_catalog->busy()) what = "The catalog is unlocking or opening a file. Stopping leaves nothing half-made.";
    if (m_health && m_health->busy()) what = "Health is checking. Stopping keeps the results so far.";
    if (m_containers && m_containers->busy()) what = "A container is being made, opened, locked or grown. Stopping removes a half-made one; the others finish their step first.";
    if (m_originals && m_originals->busy()) what = "Originals is reading, copying, sealing or moving. Stopping finishes the one in hand; nothing is left half-moved.";
    auto dlg = Gtk::AlertDialog::create("Something is still running");
    dlg->set_detail(what);
    dlg->set_buttons({"Keep Working", "Stop and Quit"});
    dlg->set_cancel_button(0);
    dlg->set_default_button(0);
    dlg->choose(*this, [this, dlg](const Glib::RefPtr<Gio::AsyncResult>& r) {
        int pick = 0;
        try { pick = dlg->choose_finish(r); } catch (const Glib::Error&) { pick = 0; }
        if (pick != 1) return;
        m_quitting = true;
        if (m_archive) m_archive->stop_run();
        if (m_restore) m_restore->stop_run();
        if (m_catalog) m_catalog->stop_run();
        if (m_health) m_health->stop_run();
        if (m_containers) m_containers->stop_run();
        if (m_originals) m_originals->stop_run();
        m_runner.cancel();
        banner("Stopping… Samson closes when the current step ends.", "warning");
        if (auto lg = log::get(log::Area::App)) lg->info("stop and quit");
        if (!m_runner.running()) close();
    });
    return true;
}

}  // namespace samson
