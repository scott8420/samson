#pragma once
#include "widgets/Widgets.hpp"
#include "InfoView.hpp"
#include "archive/Archive.hpp"
#include "core/Profiles.hpp"
#include "core/Runner.hpp"
#include "vault/Keys.hpp"

#include <gtkmm/stringlist.h>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <vector>

// ─────────────────────────────────────────────────────────────────────────────
// ArchivePage -- the yearly archive in the window (M4 part 2, s006).
//
//   Profile   which one (yearly, ...), New / Delete
//   Folders   what is gathered: Add Folder..., Remove, or drop folders here
//   Leave out the excludes: a name anywhere, or a path with '/'
//   Outbox    where the finished archive folder goes; part size
//   Create    scan (for a real progress bar), then tar > zstd > seal > parts
//             > re-read every part; Cancel deletes the half-made folder.
//             Afterwards: what was NOT archived, and why.
//
// Profile edits are steps in this page's own journal (Ctrl+Z on this page
// undoes them; on the Files page, the list). The store writes through to
// ~/.config/samson/archives/, so the CLI sees what the window sees.
//
// The run uses the Shell's one Runner (one worker for the whole app: a
// YubiKey is never asked two things at once). While it runs, the Shell
// forwards the Runner's events to on_event().
// ─────────────────────────────────────────────────────────────────────────────
namespace samson {

class ArchivePage : public widgets::Box {
public:
    struct Host {
        core::Runner* runner = nullptr;
        std::function<void()> wake;                                      // the Shell's Dispatcher
        std::function<std::vector<vault::Recipient>()> recipients;       // from the keyring
        std::function<bool()> other_busy;                                // a Files run or key test
        std::function<void()> task_started;                              // route events here, grey Lock
        std::function<void()> task_ended;
        std::function<void(const std::string&, const std::string&)> alert;
        std::function<void()> journal_changed;                           // Undo / Redo labels
        std::function<void()> archive_made;                              // the Archives page lists it
        std::function<void()> changed;                                   // s013: repainted -- the sidebar follows
    };

    explicit ArchivePage(Host host);
    void build();                                // category: zone

    void on_event(const core::RunEvent& e);      // category: helper: forwarded by the Shell
    bool busy() const { return m_busy; }
    void refresh() { update_buttons(); }
    void stop_run() { if (m_stop) *m_stop = true; }   // category: helper: the window is closing         // category: helper: the Shell's state changed

    core::ProfilesJournal& journal() { return m_journal; }
    void undo();                                 // category: handler
    void redo();                                 // category: handler

    // s013 (M9): title-bar tools, the profiles for the sidebar, a pick.
    Gtk::Box& tools_start() { return m_tools_start; }
    Gtk::Box& tools_end() { return m_tools_end; }
    std::vector<std::string> profile_names() const { return m_profiles.ids(); }
    const std::string& current_name() const { return m_current; }
    void select_profile(const std::string& name);
    std::string summary() const;
    InfoView info() const;                       // s013 CP2: the current profile

    // The current profile's outbox (the Archives page looks there).
    std::filesystem::path outbox() const;
    // Every profile's outbox, current first, no repeats.
    std::vector<std::filesystem::path> outboxes() const;

private:
    // handlers
    void on_new_profile();
    void on_delete_profile();
    void on_add_folders();
    void on_remove_folders();
    void on_add_exclude();
    void on_remove_excludes();
    void on_change_outbox();
    void on_part_size();
    void on_create();
    void on_cancel();
    void add_folders(const std::vector<std::filesystem::path>& dirs);

    // helpers
    void repaint();
    void status(const std::string& text, const char* css);
    void update_buttons();
    Gtk::Window* window();
    std::optional<archive::Profile> current() const;

    Host m_host;

    // Profile row.
    widgets::DropDown   m_profile_drop;
    Glib::RefPtr<Gtk::StringList> m_profile_names;
    widgets::MenuButton m_new_button;
    widgets::Popover    m_new_pop;
    widgets::Entry      m_new_name;
    widgets::Label      m_new_problem;
    widgets::Button     m_new_create;
    widgets::Button     m_delete_button;
    widgets::Label      m_empty_hint;

    // The editor (hidden with no profile).
    widgets::ScrolledWindow m_scroll;
    widgets::Box        m_editor;
    widgets::ListBox    m_sources;
    widgets::Label      m_sources_hint;
    widgets::Button     m_add_folder;
    widgets::Button     m_remove_folder;
    widgets::ListBox    m_excludes;
    widgets::Entry      m_exclude_entry;
    widgets::Button     m_add_exclude;
    widgets::Button     m_remove_exclude;
    widgets::Label      m_outbox_label;
    widgets::Button     m_outbox_change;
    widgets::DropDown   m_part_drop;
    Glib::RefPtr<Gtk::StringList> m_part_names;
    std::vector<std::uint64_t>    m_part_values;

    // The run.
    widgets::Label       m_status;
    widgets::ProgressBar m_progress;
    widgets::Expander    m_skipped;
    widgets::ListBox     m_skipped_list;
    widgets::Tool        m_cancel;
    widgets::Tool        m_create;
    Gtk::Box             m_tools_start{Gtk::Orientation::HORIZONTAL, 2};
    Gtk::Box             m_tools_end{Gtk::Orientation::HORIZONTAL, 2};

    core::Profiles        m_profiles;
    core::ProfilesJournal m_journal{m_profiles};
    std::string           m_current;          // the selected profile's name
    bool                  m_painting = false;

    bool                               m_busy = false;
    std::shared_ptr<std::atomic<bool>> m_stop;
    std::shared_ptr<archive::CreateResult> m_result;
    std::uint64_t                      m_total = 0;     // from the scan
    bool                               m_verifying = false;   // the re-read after writing
    std::chrono::steady_clock::time_point m_started{};
};

}  // namespace samson
