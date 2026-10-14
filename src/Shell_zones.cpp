#include "Shell.hpp"
#include "ArchivePage.hpp"
#include "RestorePage.hpp"
#include "CatalogPage.hpp"
#include "ContainersPage.hpp"
#include "Log.hpp"

#include <gtkmm/headerbar.h>
#include <gtkmm/label.h>

// Shell_zones.cpp -- ZONES. Construction of the named regions.

namespace samson {

void Shell::build_shell() {  // zone: window, header, sidebar + stack
    set_title("Samson");
    set_default_size(860, 680);

    auto header = Gtk::make_managed<Gtk::HeaderBar>();
    m_logo_button.set_icon_name("samson-logo-symbolic");
    m_logo_button.set_has_frame(false);
    m_logo_button.set_tooltip_text("About Samson");
    m_logo_button.set_action_name("win.about");
    header->pack_start(m_logo_button);

    m_menu_button.set_icon_name("open-menu-symbolic");
    m_menu_button.set_menu_model(build_menu());
    header->pack_end(m_menu_button);

    // Visible only while a key is unlocked: one click forgets it.
    m_lock_button.set_icon_name("changes-prevent-symbolic");
    m_lock_button.set_action_name("win.lock");
    m_lock_button.set_visible(false);
    header->pack_end(m_lock_button);
    set_titlebar(*header);

    m_sidebar.set_stack(m_stack);
    m_sidebar.set_size_request(140, -1);
    m_stack.set_hexpand(true);
    m_stack.set_vexpand(true);
    m_body.append(m_sidebar);
    m_body.append(m_stack);
    set_child(m_body);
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
    });
    m_files_scroll.set_child(m_files_list);
    m_files_scroll.set_policy(Gtk::PolicyType::NEVER, Gtk::PolicyType::AUTOMATIC);
    m_files_scroll.set_vexpand(true);

    m_files_page.append(m_drop_hint);
    m_files_page.append(m_files_scroll);

    auto bar = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
    m_add_button.set_label("Add Files…");
    m_add_button.set_action_name("win.add-files");
    m_remove_button.set_label("Remove");
    m_remove_button.set_action_name("win.remove");
    m_clear_button.set_label("Clear");
    m_clear_button.set_action_name("win.clear");
    auto spacer = Gtk::make_managed<Gtk::Box>();
    spacer->set_hexpand(true);
    m_show_button.set_label("Show Opened Files");
    m_show_button.set_action_name("win.show-opened");
    m_cancel_button.set_label("Cancel");
    m_cancel_button.set_action_name("win.cancel");
    m_go_button.add_css_class("suggested-action");
    m_go_button.set_action_name("win.go");
    for (Gtk::Widget* w : std::initializer_list<Gtk::Widget*>{&m_add_button, &m_remove_button, &m_clear_button, spacer,
                                                              &m_show_button, &m_cancel_button, &m_go_button})
        bar->append(*w);
    m_files_page.append(*bar);

    m_stack.add(m_files_page, "files", "Files");
}

void Shell::build_containers_page() {  // zone: Containers (M5)
    ContainersPage::Host h;
    h.runner = &m_runner;
    h.wake = [this] { m_dispatch.emit(); };
    h.recipients = [this] { load_keys(); return m_ring.recipients(); };
    h.other_busy = [this] { return m_runner.running() && !m_sink; };
    h.task_started = [this] { m_sink = [this](const core::RunEvent& e) { m_containers->on_event(e); }; update_actions(); };
    h.task_ended = [this] { m_sink = nullptr; update_actions(); };
    h.unlock = [this](std::function<void()> then) { unlock(std::move(then)); };
    h.identity = [this] { return static_cast<const vault::Identity*>(m_identity.get()); };
    h.alert = [this](const std::string& m, const std::string& d) { alert(m, d); };
    h.journal_changed = [this] { update_undo_ui(); update_actions(); };
    m_containers = std::make_unique<ContainersPage>(std::move(h));
    m_containers->build();
    m_stack.add(*m_containers, "containers", "Containers");
}

void Shell::build_archive_page() {  // zone: the Archive page
    ArchivePage::Host h;
    h.runner = &m_runner;
    h.wake = [this] { m_dispatch.emit(); };
    h.recipients = [this] { load_keys(); return m_ring.recipients(); };
    h.other_busy = [this] { return m_runner.running() && !m_sink; };
    h.task_started = [this] { m_sink = [this](const core::RunEvent& e) { m_archive->on_event(e); }; update_actions(); };
    h.task_ended = [this] { m_sink = nullptr; update_actions(); };
    h.alert = [this](const std::string& m, const std::string& d) { alert(m, d); };
    h.journal_changed = [this] { update_undo_ui(); update_actions(); };
    h.archive_made = [this] { if (m_restore) m_restore->reload(); };
    m_archive = std::make_unique<ArchivePage>(std::move(h));
    m_archive->build();
    m_stack.add(*m_archive, "archive", "Archive");
}

void Shell::build_restore_page() {  // zone: Check & Restore
    RestorePage::Host h;
    h.runner = &m_runner;
    h.wake = [this] { m_dispatch.emit(); };
    h.other_busy = [this] { return m_runner.running() && !m_sink; };
    h.task_started = [this] { m_sink = [this](const core::RunEvent& e) { m_restore->on_event(e); }; update_actions(); };
    h.task_ended = [this] { m_sink = nullptr; update_actions(); };
    h.unlock = [this](std::function<void()> then) { unlock(std::move(then)); };
    h.identity = [this] { return static_cast<const vault::Identity*>(m_identity.get()); };
    h.outboxes = [this] { return m_archive ? m_archive->outboxes() : std::vector<std::filesystem::path>{}; };
    h.alert = [this](const std::string& m, const std::string& d) { alert(m, d); };
    m_restore = std::make_unique<RestorePage>(std::move(h));
    m_restore->build();
    m_stack.add(*m_restore, "restore", "Check & Restore");
}

void Shell::build_catalog_page() {  // zone: Catalog (M8, s012)
    CatalogPage::Host h;
    h.runner = &m_runner;
    h.wake = [this] { m_dispatch.emit(); };
    h.other_busy = [this] { return m_runner.running() && !m_sink; };
    h.task_started = [this] { m_sink = [this](const core::RunEvent& e) { m_catalog->on_event(e); }; update_actions(); };
    h.task_ended = [this] { m_sink = nullptr; update_actions(); };
    h.unlock = [this](std::function<void()> then) { unlock(std::move(then)); };
    h.identity = [this] { return static_cast<const vault::Identity*>(m_identity.get()); };
    h.recipients = [this] { return m_ring.recipients(); };
    h.open_dir = [this] { return m_open_dir; };
    h.alert = [this](const std::string& m, const std::string& d) { alert(m, d); };
    m_catalog = std::make_unique<CatalogPage>(std::move(h));
    m_catalog->build();
    m_stack.add(*m_catalog, "catalog", "Catalog");
}

void Shell::build_keys_page() {  // zone: the Keys page
    m_keys_page.set_margin(12);
    m_keys_status.set_xalign(0.0f);
    m_keys_status.set_wrap(true);
    m_keys_page.append(m_keys_status);

    m_keys_list.set_selection_mode(Gtk::SelectionMode::NONE);
    m_keys_list.add_css_class("boxed-list");
    m_keys_page.append(m_keys_list);

    m_keys_unlocked.set_xalign(0.0f);
    m_keys_unlocked.add_css_class("dim-label");
    m_keys_page.append(m_keys_unlocked);

    auto bar = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
    m_keys_refresh.set_label("Refresh");
    m_keys_refresh.set_action_name("win.refresh-keys");
    m_keys_test.set_label("Test Keys…");
    m_keys_test.set_action_name("win.test-keys");
    m_keys_test.set_tooltip_text("Seal a test message to all three keys and open it with the one you unlock");
    m_keys_lock.set_label("Lock");
    m_keys_lock.set_action_name("win.lock");
    bar->append(m_keys_refresh);
    bar->append(m_keys_test);
    bar->append(m_keys_lock);
    m_keys_page.append(*bar);
    m_keys_result.set_xalign(0.0f);
    m_keys_result.set_wrap(true);
    m_keys_result.set_visible(false);
    m_keys_page.append(m_keys_result);

    // Setting keys up, in the window (s008 -- was two terminal commands).
    auto setup = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
    setup->set_margin_top(12);
    m_keys_setup.set_label("Set Up a YubiKey…");
    m_keys_setup.set_action_name("win.setup-yubikey");
    m_keys_setup.set_tooltip_text("Samson walks you through it: PIN, PUK, the key made on the YubiKey, a check");
    m_keys_paper.set_label("Add Paper Key…");
    m_keys_paper.set_action_name("win.add-paper");
    m_keys_howto.set_label("How Keys Work");
    m_keys_howto.set_action_name("win.keys-help");
    setup->append(m_keys_setup);
    setup->append(m_keys_paper);
    setup->append(m_keys_howto);
    m_keys_page.append(*setup);

    m_stack.add(m_keys_page, "keys", "Keys");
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

    auto app = Gio::Menu::create();
    app->append("Keyboard Shortcuts", "win.shortcuts");
    app->append("Dump Widget Registry", "win.dump-registry");
    app->append("About Samson", "win.about");
    app->append("Quit", "win.quit");
    menu->append_section(app);
    return menu;
}

}  // namespace samson
