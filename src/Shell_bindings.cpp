#include "Shell.hpp"
#include "TrashPage.hpp"
#include "OriginalsPage.hpp"
#include "prefs/Settings.hpp"
#include "CatalogPage.hpp"
#include "PasswordsPage.hpp"
#include "FidoPanel.hpp"
#include "HealthPage.hpp"
#include "ContainersPage.hpp"
#include "Log.hpp"

#include <gtkmm/droptarget.h>
#include <gtkmm/eventcontrollerkey.h>
#include <gdk/gdk.h>
#include <gio/gio.h>

// Shell_bindings.cpp -- BINDINGS. Actions, the window's keys, the drop target.

namespace samson {

void Shell::bind_actions() {  // bindings
    add_action("add-files", sigc::mem_fun(*this, &Shell::on_add_files));
    m_act_remove = add_action("remove", sigc::mem_fun(*this, &Shell::on_remove));
    m_act_clear  = add_action("clear", sigc::mem_fun(*this, &Shell::on_clear));
    m_act_go     = add_action("go", sigc::mem_fun(*this, &Shell::on_go));
    m_act_cancel = add_action("cancel", sigc::mem_fun(*this, &Shell::on_cancel));
    m_act_show   = add_action("show-opened", sigc::mem_fun(*this, &Shell::on_show_opened));
    m_act_lock   = add_action("lock", sigc::mem_fun(*this, &Shell::on_lock));
    add_action("refresh-keys", sigc::mem_fun(*this, &Shell::on_refresh_keys));
    add_action("test-keys", sigc::mem_fun(*this, &Shell::on_test_keys));
    add_action("add-paper", sigc::mem_fun(*this, &Shell::on_add_paper));
    add_action("keys-help", sigc::mem_fun(*this, &Shell::on_keys_help));
    add_action("setup-yubikey", sigc::mem_fun(*this, &Shell::on_setup_yubikey));
    m_act_undo = add_action("undo", sigc::mem_fun(*this, &Shell::on_undo));
    m_act_redo = add_action("redo", sigc::mem_fun(*this, &Shell::on_redo));
    add_action("about", sigc::mem_fun(*this, &Shell::on_about));
    add_action("preferences", sigc::mem_fun(*this, &Shell::on_preferences));
    add_action("start-over", sigc::mem_fun(*this, &Shell::on_start_over));   // s019
    m_reset_done.connect(sigc::mem_fun(*this, &Shell::start_over_done));
    add_action("shortcuts", sigc::mem_fun(*this, &Shell::on_shortcuts));
    add_action("dump-registry", sigc::mem_fun(*this, &Shell::on_dump_registry));
    add_action("quit", [this] { close(); });
    // s013 (M9): the panels (Ctrl+Shift+B / I, as Folio) and the pages (Ctrl+1..6).
    add_action("toggle-sidebar", [this] { set_panel(true, !m_lhandle->open()); });
    add_action("toggle-info", [this] { set_panel(false, !m_rhandle->open()); });
    // s017: F2 -- the Cheat Sheet. Shut panel: out, on the sheet. Out on the
    // sheet: back to what is picked. Out on the info: the sheet.
    add_action("cheat-sheet", [this] {
        if (!m_rhandle->open()) { m_info.set_cheat(true); set_panel(false, true); return; }
        m_info.set_cheat(!m_info.cheat());
    });
    for (const char* p : {"files", "containers", "archive", "restore", "keys", "catalog", "health", "trash", "originals", "passwords"})
        add_action(std::string("page-") + p, [this, p] { on_side_pick(p, ""); });

    // X and Quit both come here. Closing ENDS Samson (App deletes the window
    // on hide): the unlocked key is forgotten and the YubiKey logged out.
    signal_close_request().connect(sigc::mem_fun(*this, &Shell::on_close_request_shell), false);

    // The model <-> journal <-> UI wiring (as Cairn's stones).
    m_files.set_door([this] { return m_journal.open(); });
    m_files.set_on_change([this] { queue_repaint(); });
    m_journal.set_selection_source([this] { return m_sel; });
    m_journal.set_on_change([this] { update_undo_ui(); update_actions(); });

    // The Runner's events arrive on the worker; the Dispatcher brings them
    // to this thread.
    m_dispatch.connect(sigc::mem_fun(*this, &Shell::on_run_events));

    // Undo / Redo name the visible page's last step.
    m_stack.property_visible_child().signal_changed().connect([this] {
        sync_header();
        m_side.show(page_name(), page_key());
        if (auto lg = log::get(log::Area::Shell)) lg->info("page: {}", page_name());
        refresh_info();
        update_undo_ui();
        update_actions();
        // The Keys page says what is true NOW (a key set up in a terminal, a
        // YubiKey plugged in), not what was true when the window opened.
        if (m_stack.get_visible_child() == &m_keys_page && !m_runner.running()) on_refresh_keys();
        // Containers too: one locked or opened from a terminal shows as it is.
        if (on_containers_page() && !m_runner.running()) m_containers->reload();
        // s012: the catalog -- a lease held, new seals taken in.
        if (m_catalog && m_stack.get_visible_child() == m_catalog.get() && !m_runner.running()) m_catalog->shown();
        // s016: Health and Originals read the catalog -- a lease already held
        // (the CLI, an earlier run) opens it here too, with no PIN.
        if (m_catalog && !m_catalog->unlocked() && !busy_now() &&
            ((m_health && m_stack.get_visible_child() == m_health.get()) ||
             (m_originals && m_stack.get_visible_child() == m_originals.get())))
            m_catalog->shown();
        if (m_health && m_stack.get_visible_child() == m_health.get() && !m_runner.running()) m_health->shown();
        if (on_passwords_page() && !busy_now()) m_passwords->shown();   // s020: a lease held elsewhere
        if (m_trash && m_stack.get_visible_child() == m_trash.get()) m_trash->shown();
        if (m_originals && m_stack.get_visible_child() == m_originals.get() && !busy_now()) m_originals->shown();
    });
    // Back to the window from elsewhere (a terminal, GNOME bringing the
    // running copy forward): the same.
    property_is_active().signal_changed().connect([this] {
        if (is_active() && m_stack.get_visible_child() == &m_keys_page && !m_runner.running()) on_refresh_keys();
        if (is_active() && on_containers_page() && !m_runner.running()) m_containers->reload();
        if (is_active() && m_catalog && m_stack.get_visible_child() == m_catalog.get() && !m_runner.running()) m_catalog->shown();
        if (is_active() && on_passwords_page() && !busy_now()) m_passwords->shown();
    });

    // Ctrl+Z / Ctrl+Shift+Z / Ctrl+Y from anywhere but a text box, and
    // Delete in the list. Bubble phase: only keys nothing else took
    // (Cairn's lesson -- an accelerator would steal Ctrl+Z from entries).
    auto keys = Gtk::EventControllerKey::create();
    keys->signal_key_pressed().connect(
        [this](guint keyval, guint, Gdk::ModifierType state) {
            const auto mods = state & (Gdk::ModifierType::CONTROL_MASK | Gdk::ModifierType::SHIFT_MASK |
                                       Gdk::ModifierType::ALT_MASK);
            const auto CTRL = Gdk::ModifierType::CONTROL_MASK, SHIFT = Gdk::ModifierType::SHIFT_MASK;
            const char* act = nullptr;
            if ((keyval == GDK_KEY_z || keyval == GDK_KEY_Z) && mods == CTRL) act = "win.undo";
            else if ((keyval == GDK_KEY_z || keyval == GDK_KEY_Z) && mods == (CTRL | SHIFT)) act = "win.redo";
            else if ((keyval == GDK_KEY_y || keyval == GDK_KEY_Y) && mods == CTRL) act = "win.redo";
            else if (keyval == GDK_KEY_Delete && mods == Gdk::ModifierType{} && !m_sel.empty()) act = "win.remove";
            if (!act || focus_is_text()) return false;
            activate_action(act);
            return true;
        }, false);
    add_controller(keys);

    // Drag and drop: files and folders from GNOME Files onto the page.
    // gtkmm 4.10 has no Gdk::FileList wrapper, so the GdkFileList is read
    // through the C API.
    auto drop = Gtk::DropTarget::create(GDK_TYPE_FILE_LIST, Gdk::DragAction::COPY);
    drop->signal_drop().connect(
        [this](const Glib::ValueBase& value, double, double) {
            if (!G_VALUE_HOLDS(value.gobj(), GDK_TYPE_FILE_LIST)) return false;
            auto* list = static_cast<GdkFileList*>(g_value_get_boxed(value.gobj()));
            std::vector<std::string> paths;
            GSList* files = gdk_file_list_get_files(list);
            for (GSList* l = files; l; l = l->next)
                if (char* p = g_file_get_path(G_FILE(l->data))) { paths.emplace_back(p); g_free(p); }
            g_slist_free(files);
            if (auto lg = log::get(log::Area::Shell)) lg->info("drop: {} item(s)", paths.size());
            add_paths(paths);
            return true;
        }, false);
    m_files_page.add_controller(drop);

    update_undo_ui();
}


// Lock the containers when the screen locks (M5). GNOME Shell says so on the
// session bus: org.gnome.ScreenSaver ActiveChanged(true). Watched with the C
// API -- a plain callback, no slot-signature drift between giomm versions.
// No GNOME (no such sender) simply means no signal; quitting still locks.
void Shell::watch_screen_lock() {  // bindings
    GError* e = nullptr;
    GDBusConnection* bus = g_bus_get_sync(G_BUS_TYPE_SESSION, nullptr, &e);
    if (!bus) {
        if (auto lg = log::get(log::Area::App)) lg->warn("screen-lock watch: no session bus ({})", e ? e->message : "?");
        if (e) g_error_free(e);
        return;
    }
    m_screen_sub = g_dbus_connection_signal_subscribe(
        bus, nullptr, "org.gnome.ScreenSaver", "ActiveChanged", "/org/gnome/ScreenSaver", nullptr,
        G_DBUS_SIGNAL_FLAGS_NONE,
        [](GDBusConnection*, const gchar*, const gchar*, const gchar*, const gchar*, GVariant* params, gpointer self) {
            gboolean active = FALSE;
            if (g_variant_is_of_type(params, G_VARIANT_TYPE("(b)"))) g_variant_get(params, "(b)", &active);
            auto* shell = static_cast<Shell*>(self);
            if (active && shell->m_containers && prefs::load().lock_on_screen_lock) {   // s014: Preferences
                if (auto lg = log::get(log::Area::App)) lg->info("screen locked");
                shell->m_containers->lock_all("screen locked");
            }
        },
        this, nullptr);
    g_object_unref(bus);   // the subscription keeps the shared connection alive
}

}  // namespace samson
