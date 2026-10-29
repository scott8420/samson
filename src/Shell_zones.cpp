#include "Shell.hpp"
#include "TrashPage.hpp"
#include "OriginalsPage.hpp"
#include "ArchivePage.hpp"
#include "RestorePage.hpp"
#include "CatalogPage.hpp"
#include "PasswordsPage.hpp"
#include "FidoPanel.hpp"
#include "HealthPage.hpp"
#include "ContainersPage.hpp"
#include "Log.hpp"

#include <gtkmm/overlay.h>
#include <glibmm/main.h>
#include <gdkmm/cursor.h>
#include <gdkmm/display.h>
#include <gdkmm/monitor.h>
#include <giomm/listmodel.h>
#include <algorithm>
#include <gtkmm/eventcontrollermotion.h>
#include <gtkmm/headerbar.h>
#include <gtkmm/label.h>

// Shell_zones.cpp -- ZONES. Construction of the named regions.

namespace samson {

void Shell::build_shell() {  // zone: window, header, panels, sidebar + stack
    set_title("Samson");
    m_prefs = load_window_prefs();
    // s017 (Scott's screen: the Originals page's status line sat below the
    // window's bottom edge): a remembered size never larger than the biggest
    // screen there is -- the window's foot (status lines, progress) stays in
    // view. The title bar and GNOME's top bar take some of it.
    {
        int mw = 0, mh = 0;
        if (auto d = Gdk::Display::get_default()) {
            auto ms = d->get_monitors();
            for (guint i = 0; ms && i < ms->get_n_items(); ++i)
                if (auto m = std::dynamic_pointer_cast<Gdk::Monitor>(ms->get_object(i))) {
                    Gdk::Rectangle g;
                    m->get_geometry(g);
                    mw = std::max(mw, g.get_width());
                    mh = std::max(mh, g.get_height());
                }
        }
        if (mh > 0 && m_prefs.height > mh - 64) m_prefs.height = std::max(480, mh - 64);
        if (mw > 0 && m_prefs.width > mw) m_prefs.width = std::max(640, mw - 32);
        if (auto lg = log::get(log::Area::App)) lg->info("window: {}x{} (largest screen {}x{})", m_prefs.width, m_prefs.height, mw, mh);
    }
    set_default_size(m_prefs.width, m_prefs.height);
    if (m_prefs.maximized) maximize();

    // The title bar (s013, Finder): About, the sidebar toggle, the page's
    // tools; in the middle the page's name and one line; at the end its
    // other tools, Lock (while unlocked), the info toggle, the menu.
    auto header = Gtk::make_managed<Gtk::HeaderBar>();
    m_logo_button.set_icon_name("samson-logo-symbolic");
    m_logo_button.set_has_frame(false);
    m_logo_button.set_tooltip_text("About Samson");
    m_logo_button.set_action_name("win.about");
    header->pack_start(m_logo_button);
    m_side_toggle.set_icon_name("sidebar-show-symbolic");
    m_side_toggle.set_tooltip_text("Show / hide the sidebar (Ctrl+Shift+B)");
    m_side_toggle.add_css_class("flat");
    m_side_toggle.set_name("shell.sidebar_toggle");
    m_side_toggle.signal_toggled().connect([this] { if (!m_syncing) set_panel(true, m_side_toggle.get_active()); });
    header->pack_start(m_side_toggle);
    m_tools_start.set_transition_type(Gtk::StackTransitionType::CROSSFADE);
    m_tools_start.set_transition_duration(160);
    m_tools_start.set_hhomogeneous(false);     // as wide as THIS page's tools, not the widest page's
    header->pack_start(m_tools_start);

    auto title = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 0);
    title->set_valign(Gtk::Align::CENTER);
    m_title.add_css_class("title-main");
    m_subtitle.add_css_class("title-sub");
    m_subtitle.set_ellipsize(Pango::EllipsizeMode::END);
    m_subtitle.set_max_width_chars(36);
    title->append(m_title);
    title->append(m_subtitle);
    header->set_title_widget(*title);

    m_menu_button.set_icon_name("open-menu-symbolic");
    m_menu_button.set_menu_model(build_menu());
    header->pack_end(m_menu_button);
    m_info_toggle.set_icon_name("dialog-information-symbolic");
    m_info_toggle.set_tooltip_text("Show / hide the info panel (Ctrl+Shift+I)");
    m_info_toggle.add_css_class("flat");
    m_info_toggle.set_name("shell.info_toggle");
    m_info_toggle.signal_toggled().connect([this] { if (!m_syncing) set_panel(false, m_info_toggle.get_active()); });
    header->pack_end(m_info_toggle);
    // Always there (s013: so the tools beside it never shift); live only
    // while a key is unlocked -- one click forgets it.
    m_lock_button.set_icon_name("changes-prevent-symbolic");
    m_lock_button.set_action_name("win.lock");
    m_lock_button.add_css_class("flat");
    header->pack_end(m_lock_button);
    m_tools_end.set_transition_type(Gtk::StackTransitionType::CROSSFADE);
    m_tools_end.set_transition_duration(160);
    m_tools_end.set_hhomogeneous(false);
    header->pack_end(m_tools_end);
    set_titlebar(*header);

    // The body: [sidebar][handle][pages][handle][info]. Each panel slides;
    // its handle sizes it, drags it shut, and -- with the panel hidden --
    // stays at the window's edge to pull it out again (after Folio).
    m_side_rev.set_transition_type(Gtk::RevealerTransitionType::SLIDE_RIGHT);
    m_side_rev.set_transition_duration(200);
    m_side_rev.set_child(m_side);
    m_info_rev.set_transition_type(Gtk::RevealerTransitionType::SLIDE_LEFT);
    m_info_rev.set_transition_duration(200);
    m_info_rev.set_child(m_info);
    m_lhandle = std::make_unique<PanelHandle>("shell.sidebar.handle", PanelHandle::Side::Left, m_side_rev, 170, 420);
    m_rhandle = std::make_unique<PanelHandle>("shell.info.handle", PanelHandle::Side::Right, m_info_rev, 240, 560);
    m_lhandle->set_width(m_prefs.sidebar_w);
    m_rhandle->set_width(m_prefs.info_w);
    m_lhandle->set_open(m_prefs.sidebar);
    m_rhandle->set_open(m_prefs.info);
    m_lhandle->changed = [this] { sync_panel_toggles(); };
    m_rhandle->changed = [this] { sync_panel_toggles(); refresh_info(); };
    sync_panel_toggles();
    m_info.close = [this] { set_panel(false, false); };
    // s017: the Cheat Sheet -- the toggle at the panel's top, or F2.
    m_info.set_cheat(m_prefs.cheat);
    m_info.cheat_toggled = [this] {
        if (auto lg = log::get(log::Area::App)) lg->info("cheat sheet: {}", m_info.cheat() ? "on" : "off");
        refresh_info();
        save_prefs();
    };
    m_info.go_page = [this](const std::string& page) {
        if (auto lg = log::get(log::Area::App)) lg->info("cheat sheet: link to {}", page);
        on_side_pick(page, "");
    };
    m_info.set_title("Info");
    m_info.clear("Pick something to see what Samson knows of it.");

    m_side.set_folded(m_prefs.folded);
    m_side.on_pick = [this](const std::string& page, const std::string& key) { on_side_pick(page, key); };

    m_stack.set_transition_type(Gtk::StackTransitionType::CROSSFADE);
    m_stack.set_transition_duration(160);
    m_stack.set_hhomogeneous(false);   // each page as wide as IT needs, not the widest page
    m_stack.set_hexpand(true);
    m_stack.set_vexpand(true);
    // The panels never take the page's spare width (a label inside asks to
    // expand; that must not reach the Box).
    m_side_rev.set_hexpand(false);
    m_info_rev.set_hexpand(false);
    m_body.append(m_side_rev);
    m_body.append(*m_lhandle);
    // A page narrower than its own minimum (both panels out on a small
    // window) scrolls sideways; the window never grows past the screen.
    m_pages.set_child(m_stack);
    m_pages.set_policy(Gtk::PolicyType::AUTOMATIC, Gtk::PolicyType::NEVER);
    m_pages.set_propagate_natural_width(true);
    m_pages.set_hexpand(true);
    m_pages.set_vexpand(true);
    // s014 (Scott: "make the info panel look like a pull tab", after his
    // Sudoku's drawer tabs): a rounded tab on the page's right edge, halfway
    // down, quiet until the pointer finds it (CSS only -- .pull-tab); a click
    // pulls the info panel out or pushes it back. It floats over the page
    // (an overlay), so it takes no room, and it rides the panel's edge. The
    // handle beside it still sizes the panel by dragging.
    auto* over = Gtk::make_managed<Gtk::Overlay>();
    over->set_child(m_pages);
    over->set_hexpand(true);
    over->set_vexpand(true);
    m_info_tab.add_css_class("pull-tab");
    m_info_tab.set_halign(Gtk::Align::END);
    m_info_tab.set_valign(Gtk::Align::CENTER);
    m_info_tab_glyph.set_hexpand(true);
    m_info_tab_glyph.set_vexpand(true);
    m_info_tab.append(m_info_tab_glyph);
    m_info_tab.set_cursor(Gdk::Cursor::create("col-resize"));
    // Scott (15:57): the tab IS the handle -- drag it to size the panel, a
    // click toggles it. The edge strip beside it no longer lights on its own:
    // pointing at the edge lights the TAB. One "lit" for both, ended a moment
    // after the pointer leaves either (no flicker crossing from one to the other).
    m_rhandle->add_drag(m_info_tab, true);
    for (Gtk::Widget* w : {static_cast<Gtk::Widget*>(&m_info_tab), static_cast<Gtk::Widget*>(m_rhandle.get())}) {
        auto motion = Gtk::EventControllerMotion::create();
        motion->signal_enter().connect([this](double, double) { tab_hover(true); });
        motion->signal_leave().connect([this] { tab_hover(false); });
        w->add_controller(motion);
    }
    over->add_overlay(m_info_tab);
    m_body.append(*over);
    m_body.append(*m_rhandle);
    m_body.append(m_info_rev);
    set_child(m_body);
}

void Shell::tab_hover(bool in) {  // helper (s014): the pull tab's shared hover
    m_tab_fade.disconnect();
    if (in) { m_info_tab.add_css_class("lit"); return; }
    m_tab_fade = Glib::signal_timeout().connect([this] { m_info_tab.remove_css_class("lit"); return false; }, 250);
}

void Shell::add_page(Gtk::Widget& page, const std::string& name, const std::string& title,
                     Gtk::Widget& tools_start, Gtk::Widget& tools_end) {  // zone
    m_stack.add(page, name, title);
    tools_start.set_halign(Gtk::Align::START);
    tools_end.set_halign(Gtk::Align::END);
    m_tools_start.add(tools_start, name);
    m_tools_end.add(tools_end, name);
    m_page_titles[name] = title;
}

void Shell::build_files_page() {  // zone: the Files page
    m_files_page.set_margin(12);

    // The banner: touch prompts, run summaries, refusals. One line, coloured
    // by what it is; hidden when there is nothing to say.
    m_banner.add_css_class("card");
    m_banner_text.set_xalign(0.0f);
    m_banner_text.set_wrap(true);
    m_banner_text.set_hexpand(true);
    m_banner_text.set_margin(8);
    m_banner.append(m_banner_text);
    m_banner.set_visible(false);
    m_files_page.append(m_banner);

    m_drop_hint.set_markup(
        "<big>Drop files or folders here</big>\n\n"
        "Files ending in <tt>.smsn</tt> are opened; everything else is sealed\n"
        "to both YubiKeys and the paper key. Originals are never changed.");
    m_drop_hint.set_justify(Gtk::Justification::CENTER);
    m_drop_hint.add_css_class("dim-label");
    m_drop_hint.set_vexpand(true);

    m_files_list.set_selection_mode(Gtk::SelectionMode::MULTIPLE);
    m_files_list.add_css_class("boxed-list");
    m_files_list.signal_selected_rows_changed().connect([this] {
        if (m_painting) return;
        m_sel = selected_ids();
        update_actions();
        refresh_info();
    });
    m_files_scroll.set_child(m_files_list);
    m_files_scroll.set_policy(Gtk::PolicyType::NEVER, Gtk::PolicyType::AUTOMATIC);
    m_files_scroll.set_vexpand(true);

    m_files_page.append(m_drop_hint);
    m_files_page.append(m_files_scroll);

    // The tools live in the title bar (s013).
    m_add_button.set_tool("list-add-symbolic", "Add", "Add Files… (Ctrl+O)");
    m_add_button.set_action_name("win.add-files");
    m_remove_button.set_tool("list-remove-symbolic", "Remove", "Remove the picked files from the list (Delete)");
    m_remove_button.set_action_name("win.remove");
    m_clear_button.set_tool("edit-clear-all-symbolic", "Clear", "Empty the list");
    m_clear_button.set_action_name("win.clear");
    m_show_button.set_tool("folder-open-symbolic", "Show", "Show Opened Files -- the RAM folder in Files (Ctrl+Shift+O)");
    m_show_button.set_action_name("win.show-opened");
    m_cancel_button.set_tool("process-stop-symbolic", "Cancel", "Stop after the file being worked on");
    m_cancel_button.set_action_name("win.cancel");
    m_go_button.set_tool("changes-prevent-symbolic", "Seal", "Seal / Open everything listed (Ctrl+Enter)");
    m_go_button.add_css_class("suggested-action");
    m_go_button.set_action_name("win.go");
    m_files_tools_s.append(m_add_button);
    m_files_tools_s.append(m_remove_button);
    m_files_tools_s.append(m_clear_button);
    m_files_tools_e.append(m_show_button);
    m_files_tools_e.append(m_cancel_button);
    m_files_tools_e.append(m_go_button);

    add_page(m_files_page, "files", "Seal & Open", m_files_tools_s, m_files_tools_e);
}

void Shell::build_containers_page() {  // zone: Containers (M5)
    ContainersPage::Host h;
    h.runner = &m_runner;
    h.wake = [this] { m_dispatch.emit(); };
    h.recipients = [this] { load_keys(); return m_ring.recipients(); };
    // s013 (review): ANY run holds the one Runner -- another page's too (it
    // used to be only a Files run, and a second task joined the first on
    // the UI thread and took over its events).
    h.other_busy = [this] { return busy_now(); };
    h.task_started = [this] { m_sink = [this](const core::RunEvent& e) { m_containers->on_event(e); }; update_actions(); };
    h.task_ended = [this] { m_sink = nullptr; update_actions(); };
    h.unlock = [this](std::function<void()> then) { unlock(std::move(then)); };
    h.identity = [this] { return static_cast<const vault::Identity*>(m_identity.get()); };
    h.alert = [this](const std::string& m, const std::string& d) { alert(m, d); };
    h.journal_changed = [this] { update_undo_ui(); update_actions(); };
    h.changed = [this] { queue_sidebar(); };
    m_containers = std::make_unique<ContainersPage>(std::move(h));
    m_containers->build();
    add_page(*m_containers, "containers", "Containers", m_containers->tools_start(), m_containers->tools_end());
}

void Shell::build_archive_page() {  // zone: the Archive page
    ArchivePage::Host h;
    h.runner = &m_runner;
    h.wake = [this] { m_dispatch.emit(); };
    h.recipients = [this] { load_keys(); return m_ring.recipients(); };
    // s013 (review): ANY run holds the one Runner -- another page's too (it
    // used to be only a Files run, and a second task joined the first on
    // the UI thread and took over its events).
    h.other_busy = [this] { return busy_now(); };
    h.task_started = [this] { m_sink = [this](const core::RunEvent& e) { m_archive->on_event(e); }; update_actions(); };
    h.task_ended = [this] { m_sink = nullptr; update_actions(); };
    h.alert = [this](const std::string& m, const std::string& d) { alert(m, d); };
    h.journal_changed = [this] { update_undo_ui(); update_actions(); };
    h.archive_made = [this] { if (m_restore) m_restore->reload(); };
    h.changed = [this] { queue_sidebar(); };
    m_archive = std::make_unique<ArchivePage>(std::move(h));
    m_archive->build();
    add_page(*m_archive, "archive", "Archive", m_archive->tools_start(), m_archive->tools_end());
}

void Shell::build_restore_page() {  // zone: Check & Restore
    RestorePage::Host h;
    h.runner = &m_runner;
    h.wake = [this] { m_dispatch.emit(); };
    // s013 (review): ANY run holds the one Runner -- another page's too (it
    // used to be only a Files run, and a second task joined the first on
    // the UI thread and took over its events).
    h.other_busy = [this] { return busy_now(); };
    h.task_started = [this] { m_sink = [this](const core::RunEvent& e) { m_restore->on_event(e); }; update_actions(); };
    h.task_ended = [this] { m_sink = nullptr; update_actions(); };
    h.unlock = [this](std::function<void()> then) { unlock(std::move(then)); };
    h.identity = [this] { return static_cast<const vault::Identity*>(m_identity.get()); };
    h.outboxes = [this] { return m_archive ? m_archive->outboxes() : std::vector<std::filesystem::path>{}; };
    h.alert = [this](const std::string& m, const std::string& d) { alert(m, d); };
    h.changed = [this] { queue_sidebar(); };
    m_restore = std::make_unique<RestorePage>(std::move(h));
    m_restore->build();
    add_page(*m_restore, "restore", "Check & Restore", m_restore->tools_start(), m_restore->tools_end());
}

void Shell::build_passwords_page() {  // zone: Passwords (M15 CP2, s020)
    PasswordsPage::Host h;
    h.runner = &m_runner;
    h.wake = [this] { m_dispatch.emit(); };
    h.other_busy = [this] { return busy_now(); };
    h.task_started = [this] { m_sink = [this](const core::RunEvent& e) { m_passwords->on_event(e); }; update_actions(); };
    h.task_ended = [this] { m_sink = nullptr; update_actions(); };
    h.unlock = [this](std::function<void()> then) { unlock(std::move(then)); };
    h.identity = [this] { return static_cast<const vault::Identity*>(m_identity.get()); };
    h.recipients = [this] { return m_ring.recipients(); };
    h.yubikeys = [this] {
        std::vector<std::string> out;
        for (const auto& e : m_ring.entries()) if (e.kind == vault::KeyKind::Piv) out.push_back(e.label);
        return out;
    };
    h.alert = [this](const std::string& m, const std::string& d) { alert(m, d); };
    h.changed = [this] { queue_sidebar(); refresh_info(); update_undo_ui(); update_actions(); };
    m_passwords = std::make_unique<PasswordsPage>(std::move(h));
    m_passwords->build();
    add_page(*m_passwords, "passwords", "Passwords", m_passwords->tools_start(), m_passwords->tools_end());
}

void Shell::build_catalog_page() {  // zone: Catalog (M8, s012)
    CatalogPage::Host h;
    h.runner = &m_runner;
    h.wake = [this] { m_dispatch.emit(); };
    // s013 (review): ANY run holds the one Runner -- another page's too (it
    // used to be only a Files run, and a second task joined the first on
    // the UI thread and took over its events).
    h.other_busy = [this] { return busy_now(); };
    h.task_started = [this] { m_sink = [this](const core::RunEvent& e) { m_catalog->on_event(e); }; update_actions(); };
    h.task_ended = [this] { m_sink = nullptr; update_actions(); };
    h.unlock = [this](std::function<void()> then) { unlock(std::move(then)); };
    h.identity = [this] { return static_cast<const vault::Identity*>(m_identity.get()); };
    h.recipients = [this] { return m_ring.recipients(); };
    h.open_dir = [this] { return m_open_dir; };
    h.alert = [this](const std::string& m, const std::string& d) { alert(m, d); };
    h.changed = [this] { queue_sidebar(); };
    m_catalog = std::make_unique<CatalogPage>(std::move(h));
    m_catalog->build();
    add_page(*m_catalog, "catalog", "Catalog", m_catalog->tools_start(), m_catalog->tools_end());
}

void Shell::build_originals_page() {  // zone: Originals (s016, M10 CP4)
    OriginalsPage::Host h;
    h.runner = &m_runner;
    h.wake = [this] { m_dispatch.emit(); };
    h.other_busy = [this] { return busy_now(); };
    h.task_started = [this] { m_sink = [this](const core::RunEvent& e) { m_originals->on_event(e); }; update_actions(); };
    h.task_ended = [this] { m_sink = nullptr; update_actions(); };
    h.recipients = [this] { return m_ring.recipients(); };
    h.catalog = [this] { return m_catalog ? m_catalog->catalog() : nullptr; };
    h.show_catalog = [this] { on_side_pick("catalog", ""); };
    h.spot_check = [this] { on_side_pick("health", ""); if (m_health) m_health->spot(); };
    h.spot_line = [this] { return m_health ? m_health->spot_line() : std::string(); };
    h.open_container = [this](const std::string& f) { open_container(f); };
    h.changed = [this] { if (m_trash) m_trash->shown(); queue_sidebar(); refresh_info(); };
    m_originals = std::make_unique<OriginalsPage>(std::move(h));
    m_originals->build();
    add_page(*m_originals, "originals", "Originals", m_originals->tools_start(), m_originals->tools_end());
}

void Shell::build_trash_page() {  // zone: Samson Trash (s014, M10 CP3a)
    TrashPage::Host h;
    h.changed = [this] { if (m_originals) m_originals->expire(); queue_sidebar(); refresh_info(); };
    // s015 (M10 CP3b): File Them runs on the one Runner (copies can be big).
    h.runner = &m_runner;
    h.wake = [this] { m_dispatch.emit(); };
    h.other_busy = [this] { return busy_now(); };
    h.task_started = [this] { m_sink = [this](const core::RunEvent& e) { m_trash->on_event(e); }; update_actions(); };
    h.task_ended = [this] { m_sink = nullptr; update_actions(); };
    h.recipients = [this] { return m_ring.recipients(); };
    h.catalog = [this] { return m_catalog ? m_catalog->catalog() : nullptr; };
    h.show_catalog = [this] { on_side_pick("catalog", ""); };
    h.open_container = [this](const std::string& f) { open_container(f); };
    m_trash = std::make_unique<TrashPage>(std::move(h));
    m_trash->build();
    add_page(*m_trash, "trash", "Trash", m_trash->tools_start(), m_trash->tools_end());
}

void Shell::build_health_page() {  // zone: Health (s013, M9 CP4)
    HealthPage::Host h;
    h.runner = &m_runner;
    h.wake = [this] { m_dispatch.emit(); };
    // s013 (review): ANY run holds the one Runner -- another page's too (it
    // used to be only a Files run, and a second task joined the first on
    // the UI thread and took over its events).
    h.other_busy = [this] { return busy_now(); };
    h.task_started = [this] { m_sink = [this](const core::RunEvent& e) { m_health->on_event(e); }; update_actions(); };
    h.task_ended = [this] { m_sink = nullptr; update_actions(); };
    h.unlock = [this](std::function<void()> then) { unlock(std::move(then)); };
    h.identity = [this] { return static_cast<const vault::Identity*>(m_identity.get()); };
    h.recipients = [this] { return m_ring.recipients(); };
    h.catalog = [this] { return m_catalog ? m_catalog->catalog() : nullptr; };
    h.show_catalog = [this] { on_side_pick("catalog", ""); };
    h.changed = [this] {   // s014: a deep check may fill Samson Trash; s016: and change the Originals verdicts
        if (m_trash) m_trash->shown();
        if (m_originals) m_originals->expire();
        queue_sidebar();
    };
    m_health = std::make_unique<HealthPage>(std::move(h));
    m_health->build();
    add_page(*m_health, "health", "Health", m_health->tools_start(), m_health->tools_end());
}

void Shell::build_keys_page() {  // zone: the Keys page
    m_keys_page.set_margin(12);
    m_keys_status.set_xalign(0.0f);
    m_keys_status.set_wrap(true);
    m_keys_page.append(m_keys_status);

    widgets::setup_grid(m_keys_list, Gtk::SelectionMode::NONE);
    m_keys_page.append(m_keys_list);

    m_keys_unlocked.set_xalign(0.0f);
    m_keys_unlocked.add_css_class("dim-label");
    m_keys_page.append(m_keys_unlocked);

    m_keys_refresh.set_tool("view-refresh-symbolic", "Refresh", "Look again: the keyring, which YubiKeys are plugged in");
    m_keys_refresh.set_action_name("win.refresh-keys");
    m_keys_test.set_tool("emblem-ok-symbolic", "Test", "Test Keys… -- seal a test message to all three keys and open it with the one you unlock");
    m_keys_test.set_action_name("win.test-keys");
    m_keys_test.add_css_class("suggested-action");
    m_keys_lock.set_tool("changes-prevent-symbolic", "Lock", "Lock -- forget the unlocked key (Ctrl+L)");
    m_keys_lock.set_action_name("win.lock");
    m_keys_result.set_xalign(0.0f);
    m_keys_result.set_wrap(true);
    m_keys_result.set_visible(false);
    m_keys_page.append(m_keys_result);

    // s020 (M15 CP4): the same YubiKeys as security keys on websites.
    {
        FidoPanel::Host h;
        h.plugged = [this] {
            std::vector<std::string> out;
            for (const auto& e : m_ring.entries())
                if (e.kind == vault::KeyKind::Piv && m_plugged.count(e.serial)) out.push_back(e.label);
            return out;
        };
        h.login_for = [this](const std::string& site) { return m_passwords ? m_passwords->login_for_site(site) : std::string(); };
        h.mark = [this](const std::string& site, const std::string& key) {
            return m_passwords ? m_passwords->mark_passkey(site, key) : std::string("Passwords are not here");
        };
        h.alert = [this](const std::string& m, const std::string& d) { alert(m, d); };
        m_fido = std::make_unique<FidoPanel>(std::move(h));
        m_fido->build();
        m_keys_page.append(*m_fido);
    }

    // Setting keys up, in the window (s008 -- was two terminal commands).
    m_keys_setup.set_tool("list-add-symbolic", "Set Up", "Set Up a YubiKey… -- Samson walks you through it: PIN, PUK, the key made on the YubiKey, a check");
    m_keys_setup.set_action_name("win.setup-yubikey");
    m_keys_paper.set_tool("document-edit-symbolic", "Paper Key", "Add Paper Key…");
    m_keys_paper.set_action_name("win.add-paper");
    m_keys_howto.set_tool("help-about-symbolic", "How Keys Work", "How Samson's keys work");
    m_keys_howto.set_action_name("win.keys-help");
    m_keys_tools_s.append(m_keys_setup);
    m_keys_tools_s.append(m_keys_paper);
    m_keys_tools_s.append(m_keys_refresh);
    // s018: Trust the Keyring… -- only while keyring.json differs from its pin.
    m_keys_trust.set_tool("security-high-symbolic", "Trust", "Trust the Keyring… -- after a change outside Samson: "
                                                             "each YubiKey checked against itself, then the paper code");
    m_keys_trust.signal_clicked().connect([this] { on_trust_keyring(); });
    m_keys_trust.set_visible(false);
    m_keys_tools_e.append(m_keys_trust);
    m_keys_tools_e.append(m_keys_howto);
    m_keys_tools_e.append(m_keys_lock);
    m_keys_tools_e.append(m_keys_test);

    add_page(m_keys_page, "keys", "Keys", m_keys_tools_s, m_keys_tools_e);
}

Glib::RefPtr<Gio::Menu> Shell::build_menu() {  // zone: hamburger model
    auto menu = Gio::Menu::create();
    auto files = Gio::Menu::create();
    files->append("Add Files…", "win.add-files");
    files->append("Show Opened Files", "win.show-opened");
    menu->append_section(files);

    m_edit_menu = Gio::Menu::create();
    m_edit_menu->append("Undo", "win.undo");
    m_edit_menu->append("Redo", "win.redo");
    menu->append_section(m_edit_menu);

    auto keys = Gio::Menu::create();
    keys->append("Lock", "win.lock");
    menu->append_section(keys);

    auto danger = Gio::Menu::create();   // s019: its own section, away from the everyday items
    danger->append("Start Over…", "win.start-over");
    menu->append_section(danger);

    auto app = Gio::Menu::create();
    app->append("Preferences", "win.preferences");
    app->append("Keyboard Shortcuts", "win.shortcuts");
    app->append("Dump Widget Registry", "win.dump-registry");
    app->append("About Samson", "win.about");
    app->append("Quit", "win.quit");
    menu->append_section(app);
    return menu;
}

}  // namespace samson
