#include "Shell.hpp"
#include "TrashPage.hpp"
#include "OriginalsPage.hpp"
#include "ArchivePage.hpp"
#include "CatalogPage.hpp"
#include "PasswordsPage.hpp"
#include "FidoPanel.hpp"
#include "HealthPage.hpp"
#include "ContainersPage.hpp"
#include "RestorePage.hpp"
#include "Log.hpp"

#include <glibmm/main.h>

#include <filesystem>
#include <sstream>

// Shell_frame.cpp -- the FRAME (s013, M9): the sidebar's groups, the title
// and its one line, the page's title-bar tools, the side panels, and the
// window's remembered shape. Helpers and handlers for the frame only; the
// pages' own work stays in their files.

namespace samson {

namespace v = vault;
namespace fs = std::filesystem;

namespace {
std::string tilde(const std::string& p) {
    const char* h = std::getenv("HOME");
    if (h && *h && p.rfind(h, 0) == 0) return "~" + p.substr(std::string(h).size());
    return p;
}
}  // namespace

std::string Shell::page_name() const {  // helper
    return const_cast<widgets::Stack&>(m_stack).get_visible_child_name();
}

std::string Shell::page_key() const {  // helper
    const std::string p = page_name();
    if (p == "containers" && m_containers) return m_containers->selected_id();
    if (p == "keys") return m_keys_pick;
    if (p == "archive" && m_archive) return m_archive->current_name();
    return {};
}

void Shell::queue_sidebar() {  // helper
    if (m_side_queued) return;
    m_side_queued = true;
    Glib::signal_idle().connect_once([this] {
        m_side_queued = false;
        repaint_sidebar();
        sync_header();
        refresh_info();
    });
}

void Shell::repaint_sidebar() {  // helper: the groups, from what the pages hold now
    std::vector<SideGroup> g;
    g.push_back({"top", "", "", {{"files", "", "Seal & Open", "document-send-symbolic", "Drop files to seal or open them (Ctrl+1)"}}, ""});

    if (m_passwords) {   // s020 (M15 CP2): daily use -- near the top
        const bool pw_open = m_passwords->unlocked();
        g.push_back(SideGroup{"passwords", "Passwords", "", {{"passwords", "", "Passwords", "dialog-password-symbolic",
                              m_passwords->summary() + " (Ctrl+0)", pw_open ? widgets::Dot::On : widgets::Dot::Off}}, ""});
    }

    SideGroup c{"containers", "Containers", "containers", {}, "None yet"};
    if (m_containers)
        for (const auto& b : m_containers->brief())
            c.items.push_back({"containers", b.id, b.name, b.def ? "starred-symbolic" : "drive-harddisk-symbolic",
                               tilde(b.id) + (b.open ? " -- open" : " -- locked") + (b.def ? " (the default)" : ""),
                               !b.exists ? widgets::Dot::Warn : b.open ? widgets::Dot::On : widgets::Dot::Off});
    g.push_back(std::move(c));

    SideGroup a{"archives", "Archives", "archive", {}, ""};
    if (m_archive)
        for (const auto& n : m_archive->profile_names())
            a.items.push_back({"archive", n, n, "package-x-generic-symbolic", "The archive profile " + n});
    a.items.push_back({"restore", "", "Check & Restore", "emblem-ok-symbolic", "Verify finished archives; restore from them (Ctrl+4)"});
    g.push_back(std::move(a));

    SideGroup k{"keys", "Keys", "keys", {}, "None yet"};
    for (const auto& e : m_ring.entries()) {
        const bool piv = e.kind == v::KeyKind::Piv;
        const bool here = piv && m_plugged.count(e.serial);
        k.items.push_back({"keys", e.key.fingerprint_hex(), piv ? e.label : "Paper key",
                           piv ? "auth-smartcard-symbolic" : "document-edit-symbolic",
                           piv ? "YubiKey " + e.label + (here ? " -- plugged in" : " -- not plugged in") : "The paper recovery key",
                           piv ? (here ? widgets::Dot::On : widgets::Dot::Off) : widgets::Dot::None});
    }
    g.push_back(std::move(k));

    const bool open = m_catalog && m_catalog->unlocked();
    SideGroup lib{"library", "Library", "", {{"catalog", "", "Catalog", "system-search-symbolic",
                                              open ? "Unlocked -- search needs no PIN (Ctrl+6)" : "Locked (Ctrl+6)",
                                              open ? widgets::Dot::On : widgets::Dot::Off}}, ""};
    if (m_health)
        lib.items.push_back({"health", "", "Health", "emblem-favorite-symbolic", m_health->summary() + " (Ctrl+7)", m_health->dot()});
    if (m_originals)   // s016 (M10 CP4): kept originals and their verdicts
        lib.items.push_back({"originals", "", "Originals", "document-open-recent-symbolic",
                             "Kept originals: " + m_originals->summary() + " (Ctrl+9)", m_originals->dot()});
    if (m_trash)   // s014: Samson Trash -- a grey dot while it holds something
        lib.items.push_back({"trash", "", "Trash", m_trash->count() ? "user-trash-full-symbolic" : "user-trash-symbolic",
                             "Samson Trash: " + m_trash->summary() + " (Ctrl+8)", m_trash->count() ? widgets::Dot::Off : widgets::Dot::None});
    g.push_back(std::move(lib));

    // Same as shown? Leave the list alone (no flicker, no lost scroll).
    std::ostringstream sig;
    for (const auto& gr : g) {
        sig << gr.id << '|' << gr.title << '|' << gr.page << '|' << gr.empty << '\n';
        for (const auto& it : gr.items)
            sig << ' ' << it.page << '|' << it.key << '|' << it.label << '|' << it.icon << '|' << it.tip << '|'
                << static_cast<int>(it.dot) << '\n';
    }
    if (sig.str() != m_side_sig) {
        m_side_sig = sig.str();
        m_side.set_groups(std::move(g));
    }
    m_side.show(page_name(), page_key());
}

void Shell::refresh_info() {  // helper
    if (!m_rhandle || !m_rhandle->open()) return;   // nothing to look at
    const std::string p = page_name();
    auto t = m_page_titles.find(p);
    if (m_info.cheat()) {   // s017: recipes, the page's own first
        m_info.set_title("Cheat Sheet");
        m_info.show_cheat(p, t != m_page_titles.end() ? t->second : p);
        return;
    }
    InfoView v;
    if (p == "files") v = files_info();
    else if (p == "containers" && m_containers) v = m_containers->info();
    else if (p == "archive" && m_archive) v = m_archive->info();
    else if (p == "restore" && m_restore) v = m_restore->info();
    else if (p == "keys") v = keys_info();
    else if (p == "catalog" && m_catalog) v = m_catalog->info();
    else if (p == "passwords" && m_passwords) v = m_passwords->info();
    else if (p == "health" && m_health) v = m_health->info();
    else if (p == "trash" && m_trash) v = m_trash->info();
    else if (p == "originals" && m_originals) v = m_originals->info();
    m_info.set_title(t != m_page_titles.end() ? t->second : "Info");
    m_info.show(v);
}

InfoView Shell::files_info() const {  // helper
    InfoView v;
    v.empty = m_files.count() ? "Pick a file in the list." : "Drop files or folders on the window: .smsn files open, everything else is sealed.";
    if (m_sel.empty()) return v;
    if (m_sel.size() > 1) {
        int seals = 0, opens = 0;
        for (const auto& id : m_sel)
            if (auto f = m_files.get(id)) (core::files::kind_of(f->path) == core::files::Kind::Seal ? seals : opens)++;
        v.icon = "edit-select-all-symbolic";
        v.title = std::to_string(m_sel.size()) + " files picked";
        v.rows.push_back({"To seal", std::to_string(seals)});
        v.rows.push_back({"To open", std::to_string(opens)});
        v.note = "Remove (Delete) takes them off the list; the files themselves are not touched.";
        return v;
    }
    auto f = m_files.get(m_sel.front());
    if (!f) return v;
    const fs::path path(f->path);
    const bool open = core::files::kind_of(f->path) == core::files::Kind::Open;
    v.icon = open ? "changes-allow-symbolic" : "changes-prevent-symbolic";
    v.title = path.filename().string();
    auto rs = m_rows.find(m_sel.front());
    const bool done = rs != m_rows.end() && rs->second.st == RowState::St::Done;
    v.subtitle = done ? (open ? "Opened" : "Sealed") : open ? "Sealed -- will be opened" : "Will be sealed";
    v.rows.push_back({"Folder", tilde(path.parent_path().string())});
    std::error_code ec;
    const auto size = fs::file_size(path, ec);
    v.rows.push_back({"Size", ec ? "not there now" : std::to_string(size) + " bytes"});
    auto it = m_rows.find(m_sel.front());
    if (it != m_rows.end()) {
        const auto& r = it->second;
        const char* st = r.st == RowState::St::Queued ? "waiting" : r.st == RowState::St::Running ? "working…"
                       : r.st == RowState::St::Done ? "done" : "failed";
        v.rows.push_back({"State", r.note.empty() ? st : r.note});
        if (!r.out.empty()) v.rows.push_back({"Wrote", tilde(r.out)});
    }
    v.note = open ? "Opened files go to the RAM folder -- gone at logout, never on the disk."
                  : "Sealed to both YubiKeys and the paper key, beside the original. The original is not changed.";
    return v;
}

InfoView Shell::keys_info() const {  // helper
    InfoView v;
    const auto& es = m_ring.entries();
    int piv = 0, rec = 0;
    for (const auto& e : es) (e.kind == vault::KeyKind::Piv ? piv : rec)++;
    for (const auto& e : es) {
        if (e.key.fingerprint_hex() != m_keys_pick) continue;
        const bool yk = e.kind == vault::KeyKind::Piv;
        v.icon = yk ? "auth-smartcard-symbolic" : "document-edit-symbolic";
        v.title = yk ? "YubiKey " + e.label : "Paper key";
        v.subtitle = yk ? "Hardware key -- PIN and a touch" : "The recovery key, on paper";
        if (yk) v.rows.push_back({"Serial", e.serial});
        v.rows.push_back({"Fingerprint", e.key.fingerprint_hex()});
        if (!e.added.empty()) v.rows.push_back({"Added", e.added});
        if (yk) v.rows.push_back({"Now", m_plugged.count(e.serial) ? "plugged in" : "not plugged in"});
        v.rows.push_back({"Key", yk ? "P-256 in slot 9d, made on the key (never leaves it)" : "P-256, from the code written on the paper"});
        v.note = yk ? "Every file, archive and container is sealed to this key, the other YubiKey AND the paper key."
                    : "Keep it in the safe. It opens everything, with Samson or without (tools/).";
        return v;
    }
    v.icon = "dialog-password-symbolic";
    v.title = "Your keyring";
    v.subtitle = m_pin.state == keypin::State::Changed ? "Changed outside Samson -- not sealing"
                 : m_pin.state == keypin::State::NoPin ? "Not pinned yet -- Trust it once"
                 : piv >= 2 && rec >= 1                ? "Ready to seal" : "Not ready to seal yet";
    v.rows.push_back({"YubiKeys", std::to_string(piv)});
    if (m_pin.state == keypin::State::Pinned) v.rows.push_back({"Pinned", m_pin.at});
    v.rows.push_back({"Paper key", rec ? "yes" : "not yet"});
    v.rows.push_back({"Unlocked", m_identity ? m_identity_label : "no"});
    v.note = "Pick a key in the sidebar to see it. Every seal needs 2 YubiKeys and the paper key.";
    return v;
}

void Shell::sync_header() {  // helper: the title, one line, the page's tools
    const std::string p = page_name();
    if (p.empty()) return;
    m_tools_start.set_visible_child(p);
    m_tools_end.set_visible_child(p);
    auto t = m_page_titles.find(p);
    m_title.set_text(t != m_page_titles.end() ? t->second : "Samson");

    std::string sub;
    if (p == "files") {
        const auto n = m_files.count();
        sub = n ? std::to_string(n) + (n == 1 ? " item listed" : " items listed") : "Drop files to seal or open";
    } else if (p == "containers" && m_containers) {
        sub = m_containers->summary();
    } else if (p == "archive" && m_archive) {
        sub = m_archive->summary();
    } else if (p == "restore" && m_restore) {
        sub = m_restore->summary();
    } else if (p == "keys") {
        int piv = 0, rec = 0;
        for (const auto& e : m_ring.entries()) (e.kind == v::KeyKind::Piv ? piv : rec)++;
        sub = m_pin.state == keypin::State::Changed ? "Keyring changed outside Samson -- not sealing"
              : m_pin.state == keypin::State::NoPin ? "Not pinned yet -- Trust it once"
              : piv >= 2 && rec >= 1                ? "Ready to seal" : "Not ready to seal yet";
        if (m_identity) sub += " · unlocked: " + m_identity_label;
    } else if (p == "catalog" && m_catalog) {
        sub = m_catalog->summary();
    } else if (p == "passwords" && m_passwords) {
        sub = m_passwords->summary();
    } else if (p == "health" && m_health) {
        sub = m_health->summary();
    } else if (p == "trash" && m_trash) {
        sub = m_trash->summary();
    } else if (p == "originals" && m_originals) {
        sub = m_originals->summary();
    }
    m_subtitle.set_text(sub);
    m_subtitle.set_visible(!sub.empty());
}

void Shell::on_side_pick(const std::string& page, const std::string& key) {  // handler
    if (auto lg = log::get(log::Area::Shell)) lg->debug("sidebar: {}", page);
    if (!key.empty()) {
        if (page == "containers" && m_containers) m_containers->select(key);
        else if (page == "archive" && m_archive) m_archive->select_profile(key);
    }
    if (page == "keys") m_keys_pick = key;
    if (m_stack.get_child_by_name(page) && page_name() != page) m_stack.set_visible_child(page);
    sync_header();
    refresh_info();
}

void Shell::set_panel(bool sidebar, bool open) {  // handler
    PanelHandle* h = sidebar ? m_lhandle.get() : m_rhandle.get();
    if (h && h->open() != open) h->set_open(open);
    sync_panel_toggles();
}

void Shell::sync_panel_toggles() {  // helper
    m_syncing = true;
    if (m_lhandle) m_side_toggle.set_active(m_lhandle->open());
    if (m_rhandle) m_info_toggle.set_active(m_rhandle->open());
    if (m_rhandle) {   // s014: the pull tab points the way it will move the panel
        const bool open = m_rhandle->open();
        m_info_tab_glyph.set_text(open ? "\u203A" : "\u2039");   // › push back  /  ‹ pull out
        m_info_tab.set_tooltip_text(open ? "Drag to size the info panel; click to push it back (Ctrl+Shift+I)"
                                         : "Click or drag to pull out the info panel (Ctrl+Shift+I)");
        if (open) m_info_tab.add_css_class("open"); else m_info_tab.remove_css_class("open");
    }
    m_syncing = false;
}

void Shell::save_prefs() {  // helper
    if (!m_lhandle || !m_rhandle) return;
    int w = 0, h = 0;
    get_default_size(w, h);
    if (w > 0) m_prefs.width = w;
    if (h > 0) m_prefs.height = h;
    m_prefs.maximized = is_maximized();
    m_prefs.sidebar = m_lhandle->open();
    m_prefs.info = m_rhandle->open();
    m_prefs.cheat = m_info.cheat();
    m_prefs.sidebar_w = m_lhandle->width();
    m_prefs.info_w = m_rhandle->width();
    m_prefs.folded = m_side.folded();
    save_window_prefs(m_prefs);
}

}  // namespace samson
