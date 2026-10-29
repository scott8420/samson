#pragma once
#include "widgets/Widgets.hpp"
#include "Panels.hpp"
#include "Sidebar.hpp"
#include "core/Files.hpp"
#include "core/Runner.hpp"
#include "core/Ring.hpp"
#include "vault/Keyring.hpp"
#include "vault/Pkcs11.hpp"
#include "catalog/KeyPin.hpp"
#include "StartOverWindow.hpp"

#include <gtkmm/applicationwindow.h>
#include <giomm/menu.h>
#include <giomm/simpleaction.h>
#include <glibmm/dispatcher.h>
#include <gtkmm/revealer.h>
#include <gtkmm/togglebutton.h>

#include <functional>
#include <map>
#include <set>
#include <memory>
#include <mutex>
#include <thread>
#include <string>
#include <vector>

// ─────────────────────────────────────────────────────────────────────────────
// Shell -- Samson's window. Split by CATEGORY across TUs (Cairn's split
// class; the header is the index -- each method's tag names its file).
//
//   Zones    -- the window, the Files page, the Keys page, the menu.
//               src/Shell_zones.cpp
//   Bindings -- actions, keys (Ctrl+Z, Delete), drag-and-drop.
//               src/Shell_bindings.cpp
//   Handlers -- what a click does (on_*).  src/Shell_handlers.cpp
//   Helpers  -- unlock (PIN / paper), runs, repaints.  src/Shell_helpers.cpp
//
// Pages: Files   (drop files; *.smsn open, everything else seals; one button)
//        Archive (the yearly archive: profiles, Create -- ArchivePage, s006)
//        Check & Restore (the finished archives: verify, browse, restore --
//                RestorePage + BrowseWindow, s006)
//        Keys    (the keyring, which YubiKeys are plugged in, test, lock)
//
// Undo follows the page: Ctrl+Z on Files undoes the list, on Archive the
// profile edits (each page has its own journal).
//
// Finding things
//   "What happens when I press Seal?"   -> on_go -> start_run (helpers)
//   "Where is the PIN asked?"           -> unlock -> ask_pin (helpers)
//   "Where do run results arrive?"      -> on_run_events (helpers)
//   "Where does Ctrl+Z go?"             -> bind_actions (window keys) -> on_undo
// ─────────────────────────────────────────────────────────────────────────────
namespace samson {

class AboutWindow;
class PreferencesWindow;
class ShortcutsDialog;
class SecretDialog;
class ArchivePage;
class RestorePage;
class CatalogPage;
class PasswordsPage;
class FidoPanel;
class HealthPage;
class TrashPage;
class OriginalsPage;
class ContainersPage;
class PaperKeyDialog;
class KeysHelp;
class KeyGuide;

class Shell : public Gtk::ApplicationWindow {
public:
    Shell();
    ~Shell() override;

    void build_ui();                                       // category: glue
    void add_paths(const std::vector<std::string>& paths); // category: handler: files from the command line / Nautilus
    // s009: right-click -> Open with Samson (and Open With). Adds the files;
    // when everything waiting in the list is a .smsn, goes straight to the
    // PIN (Scott, s009: "a context menu to decrypt"). Anything to SEAL in the
    // list -> only added, nothing runs by surprise.
    void open_from_outside(const std::vector<std::string>& paths); // category: handler
    // s011 (M7): from the GNOME tile -- the Containers page, Open (PIN), or
    // Show in Files if it is open already. Unlisted files are added first.
    void open_container(const std::string& file);                  // category: handler
    void show_page(const std::string& name);                       // category: handler

private:
    // ── zones ──────────────────────────────────────────────────────────────
    void build_shell();                          // category: zone: window, header, panels, sidebar + stack
    void add_page(Gtk::Widget& page, const std::string& name, const std::string& title,
                  Gtk::Widget& tools_start, Gtk::Widget& tools_end);   // category: zone: stack + its title-bar tools
    void build_files_page();                     // category: zone: the Files page
    void build_keys_page();                      // category: zone: the Keys page
    void build_archive_page();                   // category: zone: the Archive page (ArchivePage)
    void build_restore_page();                   // category: zone: Check & Restore (RestorePage)
    void build_containers_page();                // category: zone: Containers (ContainersPage, M5)
    void build_catalog_page();                   // category: zone: Catalog (CatalogPage, M8)
    void build_passwords_page();                 // category: zone: Passwords (PasswordsPage, M15 CP2)
    void build_originals_page();                 // category: zone: Originals (s016, M10 CP4)
    void build_trash_page();                     // category: zone: Samson Trash (s014, M10 CP3a)
    void build_health_page();                    // category: zone: Health (HealthPage, M9 CP4)
    void watch_screen_lock();                    // category: bindings: lock containers when the screen locks
    Glib::RefPtr<Gio::Menu> build_menu();        // category: zone: hamburger model

    // ── bindings ───────────────────────────────────────────────────────────
    void bind_actions();                         // category: bindings: actions, keys, drop target

    // ── handlers ───────────────────────────────────────────────────────────
    void on_add_files();                         // category: handler: file chooser (several)
    void on_remove();                            // category: handler: remove the selected rows
    void on_clear();                             // category: handler: empty the list
    void on_go();                                // category: handler: Seal / Open what is listed
    void on_cancel();                            // category: handler: stop after the current file
    void on_show_opened();                       // category: handler: the open folder in Files
    void on_lock();                              // category: handler: forget the unlocked key
    void on_refresh_keys();                      // category: handler: re-read keyring + tokens
    void on_test_keys();                         // category: handler: seal + open a test with the key
    void on_add_paper();                         // category: handler: the paper key, in a dialog (s008)
    void on_keys_help();                         // category: handler: How Samson's Keys Work (s008)
    void on_setup_yubikey();                     // category: handler: the Set Up a YubiKey guide (s008)
    void on_remove_key(const std::string& fp);   // category: handler: Remove from the keyring, asks first (s008)
    void on_undo();                              // category: handler
    void on_redo();                              // category: handler
    void on_about();                             // category: handler
    void on_preferences();                       // category: handler (s014: ☰ -> Preferences, Ctrl+,)
    void on_shortcuts();                         // category: handler
    void on_dump_registry();                     // category: handler

    // ── helpers ────────────────────────────────────────────────────────────
    void load_keys();                            // category: helper: keyring + module, errors to the Keys page
    void unlock(std::function<void()> then);     // category: helper: a YubiKey (PIN) or the paper code
    void ask_pin(const vault::KeyEntry& e, const vault::pkcs11::Token& t, std::function<void()> then);  // category: helper
    void ask_paper(std::function<void()> then);  // category: helper
    void on_trust_keyring();
    void on_start_over();                        // category: handler: s019 -- ☰ -> Start Over…
    void start_over_go(bool include_home);       // category: helper: PIN + touch, then the work off the window's thread
    void start_over_done();                      // category: helper: back on the window's thread                     // category: handler: s018 -- after a change outside Samson
    void no_yubikey(std::function<void()> then); // category: helper: plug one in, or use paper
    void start_run();                            // category: helper: hand the list to the Runner
    void on_run_events();                        // category: helper: the Dispatcher's slot
    void banner(const std::string& text, const char* css);   // category: helper: the line above the list
    void alert(const std::string& msg, const std::string& detail);   // category: helper: a modal refusal
    void queue_repaint();                        // category: helper: one repaint per idle
    void repaint_files();                        // category: helper: the list from the model + row states
    void repaint_keys();                         // category: helper: the Keys page from the keyring
    void update_actions();                       // category: helper: what can be pressed now
    void update_undo_ui();                       // category: helper: Undo / Redo labels + grey
    bool focus_is_text() const;                  // category: helper
    bool on_archive_page() const;                // category: helper: Undo goes to its journal
    bool on_containers_page() const;             // category: helper: ... and this one to its own
    bool on_keys_page() const;                   // category: helper: ... and the Keys page to the keyring's (s008)
    bool on_passwords_page() const;              // category: helper: ... and Passwords to its own (s020)
    void sync_ring();                            // category: helper: m_ring := the store's, after a step
    bool on_close_request_shell();               // category: handler: X / Quit -- ask if a run is going
    std::vector<std::string> selected_ids() const;   // category: helper

    // s013 (M9): the sidebar, the title, the panels.
    void queue_sidebar();                        // category: helper: one sidebar repaint per idle
    void repaint_sidebar();                      // category: helper: groups from the pages; skipped if unchanged
    void sync_header();                          // category: helper: title, one line, the page's tools
    std::string page_name() const;               // category: helper: the visible page
    std::string page_key() const;                // category: helper: what is picked on it (sidebar)
    void on_side_pick(const std::string& page, const std::string& key);   // category: handler
    void set_panel(bool sidebar, bool open);     // category: handler: toggles, keys, the info ✕
    void sync_panel_toggles();                   // category: helper
    void save_prefs();                           // category: helper: ~/.config/samson/window.ini
    void refresh_info();                         // category: helper: the info panel, from the visible page (CP2)
    InfoView files_info() const;                 // category: helper: the picked file(s)
    InfoView keys_info() const;                  // category: helper: the key picked in the sidebar, or the keyring

    // Titlebar.
    widgets::Button     m_logo_button;
    widgets::Button     m_lock_button;     // shown while a key is unlocked
    widgets::MenuButton m_menu_button;

    // Title (s013): the page's name and one line about it; its tools.
    widgets::Label        m_title;
    widgets::Label        m_subtitle;
    Gtk::Stack            m_tools_start;
    Gtk::Stack            m_tools_end;
    Gtk::ToggleButton     m_side_toggle;
    Gtk::ToggleButton     m_info_toggle;
    std::map<std::string, std::string> m_page_titles;

    // Body: [sidebar][handle][pages][handle][info] (s013, after Folio).
    widgets::Box          m_body;
    Sidebar               m_side;
    Gtk::Revealer         m_side_rev;
    widgets::Stack        m_stack;
    widgets::Box            m_info_tab{"shell.info.tab"};   // s014: the pull tab (as Scott's Sudoku) -- IS the info panel's handle
    Gtk::Label              m_info_tab_glyph;
    sigc::connection        m_tab_fade;                     // the tab's "lit" ends a moment after the pointer leaves
    void tab_hover(bool in);
    widgets::ScrolledWindow m_pages;            // the stack; scrolls sideways rather than grow the window
    InfoPanel             m_info;
    Gtk::Revealer         m_info_rev;
    std::unique_ptr<PanelHandle> m_lhandle;
    std::unique_ptr<PanelHandle> m_rhandle;
    WindowPrefs           m_prefs;
    std::string           m_side_sig;           // what the sidebar shows now (skip a same repaint)
    bool                  m_side_queued = false;
    bool                  m_syncing = false;
    std::set<std::string> m_plugged;            // YubiKey serials plugged in at the last look
    std::string           m_keys_pick;          // a key picked in the sidebar (fingerprint)

    // Files page.
    widgets::Box            m_files_page;
    widgets::Box            m_banner;
    widgets::Label          m_banner_text;
    widgets::Label          m_drop_hint;
    widgets::ScrolledWindow m_files_scroll;
    widgets::ListBox        m_files_list;
    widgets::Tool           m_add_button;
    widgets::Tool           m_remove_button;
    widgets::Tool           m_clear_button;
    widgets::Tool           m_show_button;
    widgets::Tool           m_cancel_button;
    widgets::Tool           m_go_button;

    // Keys page.
    widgets::Box     m_keys_page;
    widgets::Label   m_keys_status;
    widgets::FlowBox m_keys_list;   // s014: the card grid
    widgets::Label   m_keys_unlocked;
    widgets::Tool    m_keys_refresh;
    widgets::Tool    m_keys_test;
    widgets::Tool    m_keys_lock;
    widgets::Label   m_keys_result;    // the key test says how it went HERE, where it was pressed
    widgets::Tool    m_keys_setup;     // Set Up a YubiKey... (s008)
    widgets::Tool    m_keys_paper;     // Add Paper Key... (s008)
    widgets::Tool    m_keys_howto;     // How Keys Work (s008)
    widgets::Tool    m_keys_trust;     // s018: Trust the Keyring… (shown only when it changed outside Samson)
    keypin::Status                 m_pin;              // s018: keyring.json against its pin
    std::vector<keypin::Device>    m_devices;          // s018: each YubiKey entry against the plugged-in key
    std::set<std::string>          m_keys_confirmed;   // s018: fingerprints a plugged YubiKey proved this session
    Gtk::Box         m_files_tools_s{Gtk::Orientation::HORIZONTAL, 2}, m_files_tools_e{Gtk::Orientation::HORIZONTAL, 2};
    Gtk::Box         m_keys_tools_s{Gtk::Orientation::HORIZONTAL, 2}, m_keys_tools_e{Gtk::Orientation::HORIZONTAL, 2};

    // The list (journaled) and each row's run state (not journaled: a run
    // writes new files on disk, not the list).
    core::Files        m_files;
    core::FilesJournal m_journal{m_files};
    struct RowState {
        enum class St { Queued, Running, Done, Failed } st = St::Queued;
        std::string note;     // "sealed", "failed: ..."
        std::string out;      // what the run wrote
    };
    std::map<std::string, RowState> m_rows;
    std::vector<std::string>        m_sel;          // selected ids (survive repaints)
    bool                            m_repaint_queued = false;
    bool                            m_painting = false;

    // Runs.
    core::Runner     m_runner;
    Glib::Dispatcher m_dispatch;
    bool             m_task_is_test = false;
    bool             m_quitting = false;     // Stop and Quit chosen: close when the run has stopped
    // While a page's task runs, its events go to that page (Archive, Restore).
    std::function<void(const core::RunEvent&)> m_sink;
    // s016 (review): a run is over only when its Finished has been drained --
    // the worker clears running() first, and a page starting in that gap
    // would take the other page's events.
    bool busy_now() const { return m_runner.running() || static_cast<bool>(m_sink); }
    bool             m_opened_any = false;
    std::filesystem::path m_open_dir;

    // Keys. The identity is held for the session (one PIN) until Lock.
    // The keyring is a journaled store (s008): Add / Remove go through
    // m_keys_journal; m_ring is its copy for the readers (unlock, seal).
    core::Ring                             m_keys_store;
    core::RingJournal                      m_keys_journal{m_keys_store};
    vault::Keyring                         m_ring;
    std::string                            m_keys_error;     // keyring unreadable
    std::string                            m_module_error;   // libykcs11 not loadable
    std::shared_ptr<vault::pkcs11::Module> m_mod;
    std::unique_ptr<vault::Identity>       m_identity;
    std::string                            m_identity_label;

    // Menu / actions held to grey them.
    Glib::RefPtr<Gio::Menu>         m_edit_menu;
    Glib::RefPtr<Gio::SimpleAction> m_act_undo, m_act_redo, m_act_go, m_act_remove, m_act_clear,
                                    m_act_lock, m_act_cancel, m_act_show;

    std::unique_ptr<AboutWindow>     m_about;
    std::unique_ptr<PreferencesWindow> m_prefs_window;
    std::unique_ptr<ShortcutsDialog> m_shortcuts;
    std::unique_ptr<SecretDialog>    m_secret;
    std::unique_ptr<StartOverWindow> m_start_over;   // s019: ☰ -> Start Over…
    std::thread                      m_reset_thread;
    Glib::Dispatcher                 m_reset_done;
    bool                             m_reset_running = false;
    std::mutex                       m_reset_mu;
    std::string                      m_reset_msg;       // filled on the worker
    bool                             m_reset_ok = false;
    std::unique_ptr<PaperKeyDialog>  m_paper;
    std::unique_ptr<KeysHelp>        m_keys_help;
    std::unique_ptr<KeyGuide>        m_guide;
    std::unique_ptr<ArchivePage>     m_archive;
    std::unique_ptr<RestorePage>     m_restore;
    std::unique_ptr<ContainersPage>  m_containers;
    std::unique_ptr<CatalogPage>     m_catalog;
    std::unique_ptr<FidoPanel>       m_fido;       // s020 (M15 CP4): the Keys page's FIDO2 section
    std::unique_ptr<PasswordsPage>   m_passwords;  // s020 (M15 CP2): logins, under the YubiKeys
    std::unique_ptr<HealthPage>      m_health;
    std::unique_ptr<OriginalsPage>   m_originals; // s016 (M10 CP4): kept originals and their verdicts
    std::unique_ptr<TrashPage>       m_trash;     // s014 (M10 CP3a): Samson Trash
    unsigned                         m_screen_sub = 0;     // org.gnome.ScreenSaver ActiveChanged
    bool                             m_leave_open = false; // quit chosen with a container that would not lock
};

}  // namespace samson
