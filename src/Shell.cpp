#include "Shell.hpp"
#include "TrashPage.hpp"
#include "OriginalsPage.hpp"
#include "PaperKeyDialog.hpp"
#include "KeysHelp.hpp"
#include "KeyGuide.hpp"
#include "ContainersPage.hpp"
#include <gio/gio.h>
#include "AboutWindow.hpp"
#include "PreferencesWindow.hpp"
#include "ArchivePage.hpp"
#include "RestorePage.hpp"
#include "CatalogPage.hpp"
#include "PasswordsPage.hpp"
#include "FidoPanel.hpp"
#include "HealthPage.hpp"
#include "SecretDialog.hpp"
#include "ShortcutsDialog.hpp"
#include "Log.hpp"

// Shell.cpp -- GLUE. The ctor and the ordered build_ui() pass; every other
// body lives in a category file (the index is Shell.hpp).

namespace samson {

Shell::Shell()
    : m_logo_button("shell.logo_button"),
      m_lock_button("shell.lock_button"),
      m_menu_button("shell.menu_button"),
      m_title("shell.title"),
      m_subtitle("shell.subtitle"),
      m_body("shell.body", Gtk::Orientation::HORIZONTAL),
      m_stack("shell.stack"),
      m_pages("shell.pages"),
      m_files_page("files.page", Gtk::Orientation::VERTICAL, 8),
      m_banner("files.banner", Gtk::Orientation::HORIZONTAL, 8),
      m_banner_text("files.banner.text"),
      m_drop_hint("files.drop_hint"),
      m_files_scroll("files.scroll"),
      m_files_list("files.list"),
      m_add_button("files.add"),
      m_remove_button("files.remove"),
      m_clear_button("files.clear"),
      m_show_button("files.show_opened"),
      m_cancel_button("files.cancel"),
      m_go_button("files.go"),
      m_keys_page("keys.page", Gtk::Orientation::VERTICAL, 10),
      m_keys_status("keys.status"),
      m_keys_list("keys.list"),
      m_keys_unlocked("keys.unlocked"),
      m_keys_refresh("keys.refresh"),
      m_keys_test("keys.test"),
      m_keys_lock("keys.lock"),
      m_keys_result("keys.result"),
      m_keys_setup("keys.setup"),
      m_keys_paper("keys.paper"),
      m_keys_howto("keys.howto"),
      m_keys_trust("keys.trust") {
    set_name("shell.window");
}

Shell::~Shell() {
    if (m_reset_thread.joinable()) m_reset_thread.join();   // s019: a Start Over in flight finishes first
    if (m_screen_sub) {
        if (GDBusConnection* bus = g_bus_get_sync(G_BUS_TYPE_SESSION, nullptr, nullptr)) {
            g_dbus_connection_signal_unsubscribe(bus, m_screen_sub);
            g_object_unref(bus);
        }
    }
    if (m_archive) m_archive->stop_run();   // a create in progress stops and deletes its half-made folder
    if (m_restore) m_restore->stop_run();   // a restore keeps what it had as .INCOMPLETE
    if (m_catalog) m_catalog->stop_run();
    if (m_health) m_health->stop_run();
    if (m_containers) m_containers->stop_run();   // a container being made is removed
    if (m_originals) m_originals->stop_run();     // s016: between items; nothing half-moved
    m_runner.cancel();
    m_runner.join();   // the worker may hold m_identity: stop it first
}

void Shell::build_ui() {
    build_shell();       // zone
    build_files_page();  // zone
    build_passwords_page(); // zone (s020, M15 CP2: its own sidebar group, Ctrl+0)
    build_containers_page(); // zone
    build_archive_page(); // zone
    build_restore_page(); // zone
    build_keys_page();   // zone
    build_catalog_page(); // zone (M8; s013: under Library in the sidebar)
    build_health_page();  // zone (s013, M9 CP4: under Library, after Catalog)
    build_originals_page();   // zone (s016, M10 CP4: under Library, before Trash)
    build_trash_page();   // zone (s014, M10 CP3a: under Library, after Health)
    bind_actions();      // bindings
    watch_screen_lock(); // bindings
    load_keys();         // helper
    m_open_dir = core::default_open_dir();
    repaint_files();
    repaint_keys();
    update_actions();
    repaint_sidebar();
    sync_header();
    if (auto lg = log::get(log::Area::Shell)) lg->info("ready");
}

}  // namespace samson
