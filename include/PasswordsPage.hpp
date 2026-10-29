#pragma once
#include "widgets/Widgets.hpp"
#include "InfoView.hpp"
#include "core/Runner.hpp"
#include "passwords/Logins.hpp"
#include "passwords/Directory.hpp"
#include "vault/Keys.hpp"

#include <gtkmm/revealer.h>
#include <gtkmm/popovermenu.h>
#include <giomm/simpleactiongroup.h>

#include <atomic>
#include <functional>
#include <memory>
#include <string>
#include <vector>

// ─────────────────────────────────────────────────────────────────────────────
// PasswordsPage -- "Passwords" (M15 CP2, s020): Scott's logins, sealed under
// his YubiKeys, and how far each site has moved onto them.
//
//   Unlock…     the YubiKey (PIN, touch) once -> the lease: 24 hours or
//               logout, whichever first (GNOME Keyring's session collection).
//   Lock        ends it (so does logging out).
//   the ladder  how many logins are password only / + YubiKey / passkey, and
//               what to fix (one key only, no recovery codes).
//   the list    search; double-click copies the password.
//   the editor  title, user, password (show, copy, make one), website, group,
//               protection, the YubiKeys registered there, the site's
//               recovery codes (hidden until Show), notes, history.
//               Save -- or just pick another login: changes are saved then.
//   Copy        to the clipboard; cleared after 30 seconds.
//   Trash       Move to Trash; in the Trash: Put Back, Delete for Good.
//   Import…     KeePassXC's CSV export; then offers to delete the CSV.
//
// Every change is a step on this page's journal (Ctrl+Z / Ctrl+Shift+Z).
// Samson's own paper code is never saved here (the vault refuses it).
// Logs counts only -- never a title, a user name or a search.
// ─────────────────────────────────────────────────────────────────────────────
namespace samson {

class PasswordsPage : public widgets::Box {
public:
    struct Host {
        core::Runner* runner = nullptr;
        std::function<void()> wake;
        std::function<bool()> other_busy;
        std::function<void()> task_started;
        std::function<void()> task_ended;
        std::function<void(std::function<void()>)> unlock;          // PIN or paper, then this
        std::function<const vault::Identity*()> identity;
        std::function<std::vector<vault::Recipient>()> recipients;  // the keyring's three
        std::function<std::vector<std::string>()> yubikeys;         // the keyring's YubiKey labels
        std::function<void(const std::string&, const std::string&)> alert;
        std::function<void()> changed;                              // locked / unlocked / a step -- sidebar, info, undo
    };

    explicit PasswordsPage(Host host);
    ~PasswordsPage() override;
    void build();                                // category: zone

    void shown();                                // category: helper: in view -- a lease held? new from a terminal?
    void on_event(const core::RunEvent& e);      // category: helper: the unlock run, forwarded by the Shell
    bool busy() const { return m_running; }
    bool unlocked() const { return static_cast<bool>(m_vault); }
    void stop_run() {}

    passwords::LoginsJournal& journal() { return m_journal; }
    void undo();
    void redo();

    Gtk::Box& tools_start() { return m_tools_start; }
    Gtk::Box& tools_end() { return m_tools_end; }
    std::string summary() const;
    InfoView info() const;

    // s020 CP4 (the Keys page's passkey list): the login for a website ("" =
    // none, or locked), and marking it "Passkey on a YubiKey" with that key
    // ticked -- a step on this page's journal. Returns "" or why not.
    std::string login_for_site(const std::string& site) const;
    std::string mark_passkey(const std::string& site, const std::string& key_label);

private:
    void on_unlock();
    void on_lock();
    void on_search();
    void on_pick(const std::string& id);
    void on_new();
    bool on_save();                              // false: refused (said why) -- stay put
    void save_checked();                         // after the "is this a YubiKey PIN?" question
    void on_revert();
    void on_copy(bool password);
    void on_open_url();
    void on_generate();
    void on_trash();
    void on_purge();
    void on_import();
    void on_show_codes();
    void on_context(double x, double y);         // s021: right-click a login -> its menu
    bool on_link(const Glib::ustring& uri);      // CP3: "samson:ready" / "samson:all" in the ladder; a site's instructions

    bool check_lease();
    void drop(const std::string& why);
    void reload_list();                          // the vault -> m_rows (search, trash view)
    void repaint_state();
    void repaint_list();
    void repaint_form();                         // m_loaded -> the fields
    void repaint_keys();                         // the YubiKey checks, from the keyring + the login
    void keys_note();                            // the line under them, from the checks as ticked now
    void repaint_history();
    void after_step(const std::string& err, const std::string& said);
    passwords::Login read_form() const;          // the fields -> a login (m_loaded's id, dates)
    bool dirty() const;
    void status(const std::string& text, const char* css);
    void update_buttons();
    Gtk::Window* window();

    Host m_host;
    passwords::Paths m_paths;

    widgets::Label          m_state;
    widgets::Button         m_unlock;
    widgets::Button         m_lock;
    widgets::Label          m_ladder;
    widgets::SearchEntry    m_search;
    widgets::CheckButton    m_show_trash;
    widgets::ScrolledWindow m_scroll;
    widgets::ListBox        m_list;
    widgets::Label          m_empty;
    widgets::ScrolledWindow m_form_scroll;
    widgets::Box            m_form;
    widgets::Label          m_form_head;
    widgets::Entry          m_title;
    widgets::Entry          m_user;
    widgets::PasswordEntry  m_pass;
    widgets::Entry          m_url;
    widgets::Entry          m_group;
    widgets::Label          m_site;              // CP3: what 2fa.directory says of the website
    widgets::DropDown       m_prot;
    widgets::Box            m_keys;
    widgets::Label          m_keys_note;
    widgets::Button         m_codes_toggle;
    Gtk::Revealer           m_codes_rev;
    widgets::TextView       m_codes;
    widgets::TextView       m_notes;
    widgets::Expander       m_history;
    widgets::Label          m_history_text;
    widgets::Button         m_copy_user;
    widgets::Button         m_copy_pass;
    widgets::MenuButton     m_gen;
    widgets::SpinButton     m_gen_len;
    widgets::CheckButton    m_gen_sym;
    widgets::Button         m_gen_go;
    widgets::Button         m_open_url;
    widgets::Button         m_save;
    widgets::Button         m_revert;
    widgets::Label          m_status;
    widgets::ProgressBar    m_progress;
    widgets::Tool           m_new;
    widgets::Tool           m_import;
    widgets::Tool           m_copy;
    widgets::Tool           m_trash;
    widgets::Tool           m_purge;
    Gtk::Box                m_tools_start{Gtk::Orientation::HORIZONTAL, 2};
    Gtk::Box                m_tools_end{Gtk::Orientation::HORIZONTAL, 2};
    std::vector<Gtk::CheckButton*> m_key_checks;     // managed, in m_keys
    Gtk::PopoverMenu        m_menu;                    // s021: the right-click menu (parent: m_list)
    Glib::RefPtr<Gio::SimpleActionGroup> m_actions;    // "pw.*" -- what the menu runs

    // The vault while unlocked. m_key must outlive m_vault (it reads with it).
    std::unique_ptr<vault::SoftwareKey> m_key;
    std::unique_ptr<passwords::Vault>   m_vault;
    passwords::Logins                   m_store;
    passwords::LoginsJournal            m_journal{m_store};
    std::int64_t                        m_until = 0;

    struct Row { std::string id, title, sub; passwords::Protection prot; bool warn = false; };
    std::vector<Row>        m_rows;
    std::string             m_sel;               // the picked login's id; "" = none, or a new one
    bool                    m_new_mode = false;
    bool                    m_trash_view = false;   // what the list shows now (the toggle may be ahead of it)
    bool                    m_ready_only = false;   // CP3: only password-only logins at sites that take a YubiKey
    std::size_t             m_ready = 0;            // how many there are
    passwords::Login        m_loaded;            // what the form was filled from
    bool                    m_painting = false;
    bool                    m_was_open = false;
    sigc::connection        m_timer;
    sigc::connection        m_clip_timer;

    bool                    m_running = false;
    struct UnlockResult {
        std::unique_ptr<vault::SoftwareKey> key;
        std::unique_ptr<passwords::Vault>   vault;
        std::int64_t                        until = 0;
    };
    std::shared_ptr<UnlockResult> m_unlock_res;
};

}  // namespace samson
