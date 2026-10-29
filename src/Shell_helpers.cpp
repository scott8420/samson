#include "Shell.hpp"
#include "HealthPage.hpp"
#include "ContainersPage.hpp"
#include "ArchivePage.hpp"
#include "RestorePage.hpp"
#include "CatalogPage.hpp"
#include "PasswordsPage.hpp"
#include "FidoPanel.hpp"
#include "Log.hpp"
#include "SecretDialog.hpp"
#include "vault/Error.hpp"
#include "vault/Recovery.hpp"
#include "vault/Seal.hpp"

#include <gtkmm/alertdialog.h>
#include <gtkmm/editable.h>
#include <gtkmm/image.h>
#include <gtkmm/textview.h>
#include <glibmm/main.h>
#include <glibmm/markup.h>

#include <filesystem>

// Shell_helpers.cpp -- HELPERS. Unlocking (PIN / paper), runs and their
// events, and the repaints. Nothing here logs a PIN, a code or a key.

namespace samson {

namespace fs = std::filesystem;
namespace v = samson::vault;
namespace p11 = samson::vault::pkcs11;

// ── keys ────────────────────────────────────────────────────────────────────
void Shell::load_keys() {  // helper
    m_keys_store.set_door([this] { return m_keys_journal.open(); });
    m_keys_store.load();
    m_ring = m_keys_store.keyring();
    m_keys_error = m_keys_store.load_error();
    if (!m_mod) {
        m_module_error.clear();
        try { m_mod = p11::Module::load(p11::default_module()); }
        catch (const std::exception& e) { m_module_error = e.what(); }
    }
    if (auto lg = log::get(log::Area::Keys))
        lg->info("keyring: {} key(s){}{}", m_ring.entries().size(),
                 m_keys_error.empty() ? "" : " -- " + m_keys_error,
                 m_module_error.empty() ? "" : " -- module: " + m_module_error);
}

// The first plugged-in keyring YubiKey asks for its PIN; with none, the
// choice is "plug one in" or the paper code. `then` runs once a key is held.
void Shell::unlock(std::function<void()> then) {  // helper
    if (m_identity) { then(); return; }
    load_keys();
    std::vector<p11::Token> toks;
    if (m_mod) {
        try { toks = m_mod->tokens(); }
        catch (const std::exception& e) {
            if (auto lg = log::get(log::Area::Keys)) lg->warn("tokens: {}", e.what());
        }
    }
    for (const auto& e : m_ring.entries()) {
        if (e.kind != v::KeyKind::Piv) continue;
        for (const auto& t : toks)
            if (t.serial == e.serial) { ask_pin(e, t, std::move(then)); return; }
    }
    no_yubikey(std::move(then));
}

void Shell::ask_pin(const v::KeyEntry& e, const p11::Token& t, std::function<void()> then) {  // helper
    if (!m_secret) m_secret = std::make_unique<SecretDialog>();
    m_secret->ask(*this, "Unlock YubiKey " + e.label,
                  "Enter the PIN for YubiKey " + e.label + " (serial " + e.serial + ").",
                  "Unlock", false,
                  [this, e, t, then](std::string pin) {
                      try {
                          v::Secret s(reinterpret_cast<const std::uint8_t*>(pin.data()), pin.size());
                          std::fill(pin.begin(), pin.end(), '\0');
                          auto id = p11::TokenIdentity::open(m_mod, t, e.key, s);
                          id->before_use = [this] { m_runner.post({core::RunEvent::Type::Touch, "", "", ""}); };
                          m_identity = std::move(id);
                          m_identity_label = "YubiKey " + e.label;
                          m_secret->done();
                          if (auto lg = log::get(log::Area::Keys)) lg->info("unlocked {} ({})", e.label, e.key.fingerprint_hex());
                          repaint_keys();
                          update_actions();
                          then();
                      } catch (const v::Error& er) {
                          std::fill(pin.begin(), pin.end(), '\0');
                          if (auto lg = log::get(log::Area::Keys)) lg->warn("unlock {}: {}", e.label, v::errc_name(er.code()));
                          if (er.code() == v::Errc::Pin && std::string(er.what()).find("locked") == std::string::npos) {
                              m_secret->fail("That PIN was not accepted. The YubiKey allows 3 tries before it locks.");
                          } else {
                              m_secret->done();
                              alert("Could not unlock YubiKey " + e.label, er.what());
                          }
                      }
                  },
                  [] {});
}

void Shell::no_yubikey(std::function<void()> then) {  // helper
    auto dlg = Gtk::AlertDialog::create("No Samson YubiKey is plugged in");
    dlg->set_detail("Plug in the 5C NFC or the 5Ci and choose Try Again -- or open with the paper recovery code.");
    dlg->set_buttons({"Cancel", "Use Paper Code", "Try Again"});
    dlg->set_cancel_button(0);
    dlg->set_default_button(2);
    dlg->choose(*this, [this, dlg, then](const Glib::RefPtr<Gio::AsyncResult>& r) {
        int pick = 0;
        try { pick = dlg->choose_finish(r); } catch (const Glib::Error&) { pick = 0; }
        if (pick == 2) unlock(then);
        else if (pick == 1) ask_paper(then);
    });
}

void Shell::ask_paper(std::function<void()> then) {  // helper
    if (!m_secret) m_secret = std::make_unique<SecretDialog>();
    m_secret->ask(*this, "Open with the paper recovery code",
                  "Type the 56-character code from the paper. Spaces, dashes and capitals do not matter.",
                  "Open", true,
                  [this, then](std::string code) {
                      try {
                          auto k = v::recovery::decode(code);
                          std::fill(code.begin(), code.end(), '\0');
                          const v::KeyEntry* e = m_ring.find(k->public_key());
                          m_identity_label = e ? "the paper key (" + e->label + ")" : "a paper key not in the keyring";
                          if (auto lg = log::get(log::Area::Keys)) lg->info("unlocked paper key {}", k->public_key().fingerprint_hex());
                          m_identity = std::move(k);
                          m_secret->done();
                          repaint_keys();
                          update_actions();
                          then();
                      } catch (const v::Error& er) {
                          std::fill(code.begin(), code.end(), '\0');
                          m_secret->fail(er.what());
                      }
                  },
                  [] {});
}

// ── runs ────────────────────────────────────────────────────────────────────
void Shell::start_run() {  // helper
    std::vector<core::Job> jobs;
    for (const auto& id : m_files.ids()) {
        auto& rs = m_rows[id];
        if (rs.st == RowState::St::Done) continue;
        const auto path = m_files.get(id)->path;
        jobs.push_back({id, path, core::files::kind_of(path)});
        rs = {};
    }
    if (jobs.empty()) return;
    if (auto lg = log::get(log::Area::Jobs)) lg->info("run: {} job(s)", jobs.size());
    m_task_is_test = false;
    m_runner.start(std::move(jobs), m_ring.recipients(), m_identity.get(), m_open_dir,
                   [this] { m_dispatch.emit(); });
    banner("Working…", "dim-label");
    queue_repaint();
}

void Shell::on_run_events() {  // helper: the Dispatcher's slot (UI thread)
    using T = core::RunEvent::Type;
    for (auto& e : m_runner.drain()) {
        // A page's task: its events are its own (its task_ended clears the
        // sink on Finished / Failed -- so call a copy).
        if (m_sink) { auto sink = m_sink; sink(e); continue; }
        switch (e.type) {
            case T::Started:
                m_rows[e.id].st = RowState::St::Running;
                break;
            case T::Done: {
                auto& r = m_rows[e.id];
                r.st = RowState::St::Done;
                r.out = e.out;
                const bool opened = fs::path(e.out).extension() != ".smsn";
                r.note = opened ? "opened" : "sealed";
                m_opened_any = m_opened_any || opened;
                if (m_banner_text.get_text().find("Touch") == 0) banner("Working…", "dim-label");
                break;
            }
            case T::Failed:
                if (e.id.empty()) {   // the key test
                    m_keys_result.set_text("Key test FAILED: " + e.msg);
                    for (const char* c : {"success", "warning"}) m_keys_result.remove_css_class(c);
                    m_keys_result.add_css_class("error");
                    m_keys_result.set_visible(true);
                    m_task_is_test = false;
                    break;
                }
                m_rows[e.id].st = RowState::St::Failed;
                m_rows[e.id].note = e.msg;
                if (auto lg = log::get(log::Area::Jobs)) lg->warn("{}: {}", e.id, e.msg);
                break;
            case T::Touch:
                if (m_task_is_test) {
                    m_keys_result.set_text("Touch the YubiKey if it is blinking.");
                    for (const char* c : {"success", "error"}) m_keys_result.remove_css_class(c);
                    m_keys_result.add_css_class("warning");
                    m_keys_result.set_visible(true);
                } else {
                    banner("Touch the YubiKey if it is blinking.", "warning");
                }
                break;
            case T::Progress:
                break;   // the Files page's runs report per file, not by bytes
            case T::Finished:
                if (m_task_is_test) {
                    widgets::show_status(m_keys_result, e.msg, "success");
                    m_task_is_test = false;
                }
                else banner("Done: " + e.msg + ".", e.msg.find("failed") != std::string::npos ? "error" : "success");
                if (auto lg = log::get(log::Area::Jobs)) lg->info("finished: {}", e.msg);
                break;
        }
    }
    queue_repaint();
    // Stop and Quit: close once the worker has stopped (after this batch).
    if (m_quitting && !m_runner.running())
        Glib::signal_idle().connect_once([this] { close(); });
}

// ── paint ───────────────────────────────────────────────────────────────────
void Shell::banner(const std::string& text, const char* css) {  // helper
    widgets::show_status(m_banner_text, text, css);
    m_banner.set_visible(!text.empty());
}

void Shell::alert(const std::string& msg, const std::string& detail) {  // helper
    auto dlg = Gtk::AlertDialog::create(msg);
    dlg->set_detail(detail);
    dlg->show(*this);
}

void Shell::queue_repaint() {  // helper: one repaint per idle, after the writes
    if (m_repaint_queued) return;
    m_repaint_queued = true;
    Glib::signal_idle().connect_once([this] { m_repaint_queued = false; repaint_files(); });
}

std::vector<std::string> Shell::selected_ids() const {  // helper
    std::vector<std::string> out;
    for (const auto* row : const_cast<widgets::ListBox&>(m_files_list).get_selected_rows())
        out.emplace_back(row->get_name());
    return out;
}

void Shell::repaint_files() {  // helper: the list from the model + row states
    m_painting = true;
    while (auto* c = m_files_list.get_first_child()) m_files_list.remove(*c);
    using K = core::files::Kind;
    for (const auto& id : m_files.ids()) {
        const auto path = fs::path(m_files.get(id)->path);
        const auto kind = core::files::kind_of(path.string());
        const auto& st = m_rows[id];

        auto row = Gtk::make_managed<Gtk::ListBoxRow>();
        row->set_name(id);
        auto box = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 10);
        box->set_margin(6);
        auto icon = Gtk::make_managed<Gtk::Image>();
        icon->set_from_icon_name(kind == K::Seal ? "channel-secure-symbolic" : "channel-insecure-symbolic");
        auto text = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 2);
        text->set_hexpand(true);
        auto name = Gtk::make_managed<Gtk::Label>();
        name->set_xalign(0.0f);
        name->set_ellipsize(Pango::EllipsizeMode::MIDDLE);
        name->set_markup("<b>" + Glib::Markup::escape_text(path.filename().string()) + "</b>");
        auto dir = Gtk::make_managed<Gtk::Label>(path.parent_path().string());
        dir->set_xalign(0.0f);
        dir->set_ellipsize(Pango::EllipsizeMode::START);
        dir->add_css_class("dim-label");
        text->append(*name);
        text->append(*dir);
        auto status = Gtk::make_managed<Gtk::Label>();
        status->set_xalign(1.0f);
        status->set_ellipsize(Pango::EllipsizeMode::END);
        status->set_max_width_chars(48);
        using St = RowState::St;
        switch (st.st) {
            case St::Queued:  status->set_text(kind == K::Seal ? "will seal" : "will open"); status->add_css_class("dim-label"); break;
            case St::Running: status->set_text(kind == K::Seal ? "sealing…" : "opening…"); break;
            case St::Done:
                status->set_markup(widgets::ok_mark() + Glib::Markup::escape_text(
                    kind == K::Seal ? "sealed → " + fs::path(st.out).filename().string()
                                    : "opened → " + fs::path(st.out).filename().string()));
                status->set_tooltip_text(st.out);
                break;
            case St::Failed:
                status->set_text(st.note);
                status->set_tooltip_text(st.note);
                status->add_css_class("error");
                break;
        }
        box->append(*icon);
        box->append(*text);
        box->append(*status);
        row->set_child(*box);
        m_files_list.append(*row);
        if (std::find(m_sel.begin(), m_sel.end(), id) != m_sel.end()) m_files_list.select_row(*row);
    }
    const bool empty = m_files.count() == 0;
    m_drop_hint.set_visible(empty);
    m_files_scroll.set_visible(!empty);
    m_painting = false;
    update_actions();
    refresh_info();
}

void Shell::repaint_keys() {  // helper: the Keys page
    while (auto* c = m_keys_list.get_first_child()) m_keys_list.remove(*c);
    std::vector<p11::Token> toks;
    std::string tok_err = m_module_error;
    if (m_mod) {
        try { toks = m_mod->tokens(); } catch (const std::exception& e) { tok_err = e.what(); }
    }
    int piv = 0, rec = 0;
    m_plugged.clear();
    for (const auto& t : toks) m_plugged.insert(t.serial);
    // s018 (keyring integrity): keyring.json against its pin, and each
    // plugged-in YubiKey against the keyring's key for it (no PIN needed).
    m_pin = keypin::status(m_ring, v::Keyring::default_path());
    m_devices = keypin::check_devices(m_mod, m_ring);
    for (const auto& d : m_devices) {
        if (d.result == keypin::Device::Result::Matches) m_keys_confirmed.insert(d.fp);
        else if (d.result == keypin::Device::Result::Differs || d.result == keypin::Device::Result::NoKey) m_keys_confirmed.erase(d.fp);
    }
    if (auto lg = log::get(log::Area::Keys)) {
        int bad = 0;
        for (const auto& d : m_devices) bad += d.result == keypin::Device::Result::Differs;
        lg->info("keyring pin: {}, {} not pinned, {} gone; {} YubiKey(s) differ", keypin::state_name(m_pin.state),
                 m_pin.added.size(), m_pin.gone.size(), bad);
    }
    std::set<std::string> unpinned(m_pin.added.begin(), m_pin.added.end());
    for (const auto& e : m_ring.entries()) {
        (e.kind == v::KeyKind::Piv ? piv : rec)++;
        bool plugged = false;
        for (const auto& t : toks) plugged = plugged || t.serial == e.serial;
        const bool piv_key = e.kind == v::KeyKind::Piv;
        // s013 CP3 / s014 grid: the tile lit while the YubiKey is plugged in (the paper key: always).
        auto* icon = widgets::make_tile(piv_key ? "auth-smartcard-symbolic" : "document-edit-symbolic", !piv_key || plugged, 46, "key");
        auto card = widgets::make_card("keys.card." + e.key.fingerprint_hex(), icon,
                                       "<b>" + Glib::Markup::escape_text(piv_key ? "YubiKey " + e.label : e.label + " (recovery)") + "</b>",
                                       piv_key && !e.serial.empty() ? "serial " + e.serial : "paper -- keep it in the safe");
        auto fp = Gtk::make_managed<Gtk::Label>(e.key.fingerprint_hex());
        fp->set_xalign(0.0f);
        fp->add_css_class("dim-label");
        fp->add_css_class("monospace");
        fp->set_tooltip_text("Fingerprint");
        card.body->append(*fp);
        const keypin::Device* dev = nullptr;
        for (const auto& d : m_devices) if (d.fp == e.key.fingerprint_hex()) dev = &d;
        if (unpinned.count(e.key.fingerprint_hex()))
            widgets::card_status(card, widgets::Dot::Bad, "Not pinned -- put in the keyring outside Samson")
                ->set_tooltip_text("Samson will not seal to it. If you did not add it, remove it (the trash can).");
        if (!piv_key) widgets::card_status(card, widgets::Dot::On, "Ready -- opens anything, by hand");
        else if (dev && dev->result == keypin::Device::Result::Differs)
            widgets::card_status(card, widgets::Dot::Bad, "NOT the key on this YubiKey")
                ->set_tooltip_text("The keyring's key for serial " + e.serial + " is " + e.key.fingerprint_hex().substr(0, 16) +
                                   "…; the YubiKey holds " + dev->device_fp.substr(0, 16) + "…. The keyring was changed.");
        else if (dev && dev->result == keypin::Device::Result::NoKey)
            widgets::card_status(card, widgets::Dot::Warn, "Plugged in -- no Samson key on it (slot 9d)");
        else if (plugged && dev && dev->result == keypin::Device::Result::Matches)
            widgets::card_status(card, widgets::Dot::On, "Plugged in · its key matches")
                ->set_tooltip_text("The key on the YubiKey is the keyring's key for it -- checked just now, no PIN needed");
        else if (plugged) widgets::card_status(card, widgets::Dot::On, "Plugged in");
        else if (!tok_err.empty()) widgets::card_status(card, widgets::Dot::Warn, "Can't check", "dim-label")->set_tooltip_text(tok_err);
        else widgets::card_status(card, widgets::Dot::Off, "Not plugged in", "dim-label");
        auto rm = Gtk::make_managed<Gtk::Button>();
        rm->set_icon_name("user-trash-symbolic");
        rm->add_css_class("flat");
        rm->add_css_class("circular");
        rm->set_tooltip_text("Remove from the keyring… (Ctrl+Z puts it back)");
        rm->set_name("keys.remove." + e.key.fingerprint_hex());
        rm->signal_clicked().connect([this, fp = e.key.fingerprint_hex()] { on_remove_key(fp); });
        card.corner->append(*rm);
        card.child->set_focusable(false);
        m_keys_list.append(*card.child);
    }
    std::string status;
    if (!m_keys_error.empty()) status = "<b>The keyring could not be read.</b>\n" + Glib::Markup::escape_text(m_keys_error);
    else if (piv >= 2 && rec >= 1) status = "<b>Ready to seal</b> -- every file goes to both YubiKeys and the paper key.";
    else status = "<b>Not ready to seal yet</b> -- 2 YubiKeys and the paper key are needed; the keyring has " +
                  std::to_string(piv) + " YubiKey" + (piv == 1 ? "" : "s") + " and " + std::to_string(rec) + " paper key.";
    // s018: the keyring's integrity, above everything else when it is wrong.
    bool differs = false;
    for (const auto& d : m_devices) differs = differs || d.result == keypin::Device::Result::Differs;
    if (m_pin.state == keypin::State::NoPin) {
        status = "<span weight='bold'>⚠ The keyring is not pinned yet.</span> New in this version: Samson writes down your keys' "
                 "fingerprints so a key swapped in keyring.json cannot take your seals. Until you <b>Trust</b> it once, Samson "
                 "seals nothing: plug in each YubiKey (one at a time is fine, Refresh each time), then Trust and type the paper code.";
    } else if (m_pin.state == keypin::State::Changed) {
        status = "<span foreground='#e01b24' weight='bold'>⚠ The keyring changed outside Samson.</span> Samson will not seal "
                 "until you look: " + std::to_string(m_pin.added.size()) + " key(s) here were never pinned, " +
                 std::to_string(m_pin.gone.size()) + " pinned key(s) are gone. If you did not change it, do not trust it -- "
                 "remove the stranger (its card is red) or put back a good keyring.json. If you did: <b>Trust</b>.";
    } else if (differs) {
        status = "<span foreground='#e01b24' weight='bold'>⚠ A YubiKey does not match the keyring.</span> The keyring's key for it "
                 "is not the one on the YubiKey -- the keyring was changed. Do not seal anything until this is put right.";
    }
    if (m_pin.state == keypin::State::Pinned && !m_pin.at.empty()) {
        std::size_t yk = 0, ok = 0;
        for (const auto& e : m_ring.entries()) if (e.kind == v::KeyKind::Piv) { ++yk; ok += m_keys_confirmed.count(e.key.fingerprint_hex()); }
        status += "\n<span size='small'>" + widgets::ok_mark() + "Pinned since " + m_pin.at + " (" +
                  (m_pin.stores.size() > 1 ? std::string("GNOME Keyring and a file") : m_pin.stores.front() == "file" ? "a file" : "GNOME Keyring") +
                  ") · " + std::to_string(ok) + " of " + std::to_string(yk) + " YubiKeys checked against themselves" +
                  (ok < yk ? " -- plug the other in once" : "") + "</span>";
    }
    if (!m_pin.problem.empty()) status += "\n<span size='small'>" + Glib::Markup::escape_text(m_pin.problem) + "</span>";
    m_keys_trust.set_visible(m_pin.state == keypin::State::Changed || m_pin.state == keypin::State::NoPin);
    if (!m_module_error.empty()) status += "\n<span size='small'>" + Glib::Markup::escape_text(m_module_error) + "</span>";
    m_keys_status.set_markup(status);
    m_keys_list.set_visible(!m_ring.entries().empty());
    bool has_paper = false;
    for (const auto& e : m_ring.entries()) has_paper = has_paper || e.kind == v::KeyKind::Recovery;
    m_keys_paper.set_sensitive(!has_paper);
    m_keys_paper.set_tooltip_text(has_paper ? "The keyring has its paper key. To replace it, remove the old one first."
                                            : "Make the paper recovery key: written by hand, kept in the safe");
    queue_sidebar();
    m_keys_unlocked.set_text(m_identity ? "Unlocked: " + m_identity_label + " -- until Lock or Quit."
                                        : "Locked. Opening a file will ask for a YubiKey PIN or the paper code.");
}

void Shell::update_actions() {  // helper: what can be pressed now
    const bool running = m_runner.running();
    int seals = 0, opens = 0;
    for (const auto& id : m_files.ids()) {
        auto it = m_rows.find(id);
        if (it != m_rows.end() && it->second.st == RowState::St::Done) continue;
        (core::files::kind_of(m_files.get(id)->path) == core::files::Kind::Seal ? seals : opens)++;
    }
    std::string go;
    if (running && !m_sink) go = "Working…";
    else if (seals && opens) go = "Seal " + std::to_string(seals) + " · Open " + std::to_string(opens);
    else if (seals) go = "Seal " + std::to_string(seals);
    else if (opens) go = "Open " + std::to_string(opens);
    else go = "Seal";
    m_go_button.set_label(go);
    m_go_button.set_icon_name(opens && !seals ? "changes-allow-symbolic" : "changes-prevent-symbolic");
    if (m_act_go)     m_act_go->set_enabled(!running && (seals + opens) > 0);
    if (m_act_remove) m_act_remove->set_enabled(!running && !m_sel.empty());
    if (m_act_clear)  m_act_clear->set_enabled(!running && m_files.count() > 0);
    if (m_act_cancel) m_act_cancel->set_enabled(running && !m_task_is_test);
    if (m_act_show)   m_act_show->set_enabled(m_opened_any && !m_open_dir.empty());
    if (m_act_lock)   m_act_lock->set_enabled(m_identity && !running);
    const bool arch = on_archive_page(), boxes = on_containers_page(), keys = on_keys_page();
    const bool pws = on_passwords_page();
    if (m_act_undo)   m_act_undo->set_enabled(!running && (pws ? m_passwords->journal().can_undo() : arch ? m_archive->journal().can_undo() : boxes ? m_containers->journal().can_undo() : keys ? m_keys_journal.can_undo() : m_journal.can_undo()));
    if (m_act_redo)   m_act_redo->set_enabled(!running && (pws ? m_passwords->journal().can_redo() : arch ? m_archive->journal().can_redo() : boxes ? m_containers->journal().can_redo() : keys ? m_keys_journal.can_redo() : m_journal.can_redo()));
    if (m_archive) m_archive->refresh();
    if (m_containers) m_containers->refresh();
    if (m_restore) m_restore->refresh();
    if (m_catalog) m_catalog->refresh();
    if (m_health) m_health->refresh();
    m_cancel_button.set_visible(running && !m_task_is_test);
    m_show_button.set_visible(m_opened_any);
    m_add_button.set_sensitive(!running);
    m_lock_button.set_icon_name(m_identity ? "changes-allow-symbolic" : "changes-prevent-symbolic");
    m_lock_button.set_tooltip_text(m_identity ? "Unlocked with " + m_identity_label + " -- click to lock (Ctrl+L)"
                                              : "Locked -- nothing unlocked");
    sync_header();
}

bool Shell::on_archive_page() const {  // helper
    return m_archive && const_cast<widgets::Stack&>(m_stack).get_visible_child() == m_archive.get();
}

bool Shell::on_keys_page() const {  // helper
    return const_cast<widgets::Stack&>(m_stack).get_visible_child() == &m_keys_page;
}

void Shell::sync_ring() {  // helper
    m_ring = m_keys_store.keyring();
    if (!m_keys_store.last_error().empty())
        alert("The keyring could not be saved", m_keys_store.last_error());
    repaint_keys();
    update_undo_ui();
    update_actions();
}

bool Shell::on_passwords_page() const {  // helper (s020)
    return m_passwords && const_cast<widgets::Stack&>(m_stack).get_visible_child() == m_passwords.get();
}

bool Shell::on_containers_page() const {  // helper
    return m_containers && const_cast<widgets::Stack&>(m_stack).get_visible_child() == m_containers.get();
}

void Shell::update_undo_ui() {  // helper
    const bool arch = on_archive_page(), boxes = on_containers_page(), keys = on_keys_page();
    const bool pws = on_passwords_page();
    const std::string u = pws ? m_passwords->journal().undo_label() : arch ? m_archive->journal().undo_label() : boxes ? m_containers->journal().undo_label() : keys ? m_keys_journal.undo_label() : m_journal.undo_label();
    const std::string r = pws ? m_passwords->journal().redo_label() : arch ? m_archive->journal().redo_label() : boxes ? m_containers->journal().redo_label() : keys ? m_keys_journal.redo_label() : m_journal.redo_label();
    if (m_edit_menu) {
        m_edit_menu->remove_all();
        m_edit_menu->append(u.empty() ? "Undo" : "Undo " + u, "win.undo");
        m_edit_menu->append(r.empty() ? "Redo" : "Redo " + r, "win.redo");
    }
}

bool Shell::focus_is_text() const {  // helper
    for (const Gtk::Widget* w = get_focus(); w; w = w->get_parent())
        if (dynamic_cast<const Gtk::TextView*>(w) || dynamic_cast<const Gtk::Editable*>(w)) return true;
    return false;
}

}  // namespace samson
