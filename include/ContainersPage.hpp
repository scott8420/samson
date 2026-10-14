#pragma once
#include "widgets/Widgets.hpp"
#include "InfoView.hpp"
#include "container/Container.hpp"
#include "core/Boxes.hpp"
#include "core/Runner.hpp"
#include "vault/Keys.hpp"

#include <atomic>
#include <chrono>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

// ─────────────────────────────────────────────────────────────────────────────
// ContainersPage -- encrypted disks in a file (M5, s007).
//
//   New Container…   name + folder (the save dialog), then a size. Fills the
//                    file with random bytes (bar + Cancel), formats LUKS2,
//                    seals the key to both YubiKeys + paper INTO the header,
//                    makes ext4, mounts it. No PIN: the key is still in hand.
//   Open             PIN (touch) or paper code -> mounted at /run/media/USER/NAME
//   Show in Files    the open disk in GNOME Files
//   Lock             unmount + lock. Refused in plain words if a file in it is
//                    still open.
//   Grow…            locked only; the filesystem fills it at the next Open
//   Add Existing… / Remove from List   the list only (undoable, Ctrl+Z);
//                    the file is never touched
//   ☆ (per row)      the default container -- the GNOME tile's switch opens
//                    it (s011). One at most; undoable.
//
// Auto-lock: the Shell calls lock_all() when the screen locks and when Samson
// quits. Runs borrow the Shell's Runner, like the Archive pages.
// ─────────────────────────────────────────────────────────────────────────────
namespace samson {

class ContainersPage : public widgets::Box {
public:
    struct Host {
        core::Runner* runner = nullptr;
        std::function<void()> wake;
        std::function<bool()> other_busy;
        std::function<void()> task_started;
        std::function<void()> task_ended;
        std::function<void(std::function<void()>)> unlock;          // PIN or paper, then this
        std::function<const vault::Identity*()> identity;
        std::function<std::vector<vault::Recipient>()> recipients;  // the keyring
        std::function<void(const std::string&, const std::string&)> alert;
        std::function<void()> journal_changed;                      // Undo / Redo labels
        std::function<void()> changed;                              // s013: repainted -- the sidebar follows
    };

    explicit ContainersPage(Host host);
    ~ContainersPage() override;
    void build();                                // category: zone

    void reload();                               // category: helper: list + what udisks says now
    void on_event(const core::RunEvent& e);      // category: helper: forwarded by the Shell
    bool busy() const { return m_kind != Kind::None; }
    void refresh() { update_buttons(); }
    void stop_run() { if (m_stop) *m_stop = true; }

    core::BoxesJournal& journal() { return m_journal; }
    void undo();                                 // category: handler
    void redo();                                 // category: handler

    // Lock every open container in the list, on this thread. Returns the
    // ones that would not lock (a file in use), with why. `why` goes to the
    // log ("screen locked", "quit").
    // s013 (M9): the title-bar tools (the Shell shows them while this page
    // is up), the sidebar's view of the list, and a pick from the sidebar.
    Gtk::Box& tools_start() { return m_tools_start; }
    Gtk::Box& tools_end() { return m_tools_end; }
    struct Brief { std::string id, name; bool open = false, def = false, exists = true; };
    std::vector<Brief> brief() const;
    std::string selected_id() const { return m_sel; }
    void select(const std::string& id);
    std::string summary() const;                 // "Test open · Private locked"
    InfoView info() const;                       // s013 CP2: the picked container, for the info panel

    std::vector<std::string> lock_all(const std::string& why);
    bool any_open();
    // s011: the GNOME tile's Open -- select the file (adding it to the list
    // if it is not there) and press Open for it.
    void open_file(const std::filesystem::path& file);

private:
    enum class Kind { None, Create, Open, Lock, Grow };

    void on_new();
    void on_add_existing();
    void on_open();
    void on_show();
    void on_lock();
    void on_grow();
    void on_remove();
    void on_star(const std::string& id);
    void on_cancel();
    void add_files(const std::vector<std::filesystem::path>& files);
    void create(std::filesystem::path file, std::uint64_t size);
    void start(Kind k, std::function<std::string()> work);

    struct Row {
        std::string id;
        bool exists = false;
        bool container = false;         // has a samson token
        std::uint64_t size = 0;
        container::State st;
        std::string problem;
    };
    const Row* selected() const;
    void repaint();
    void status(const std::string& text, const char* css);
    void update_buttons();
    Gtk::Window* window();
    container::Udisks* udisks();                 // the page's connection; null (and why) if none
    container::Progress reporter();

    Host m_host;
    core::Boxes        m_boxes;
    core::BoxesJournal m_journal{m_boxes};
    std::unique_ptr<container::Udisks> m_udisks;
    std::string        m_bus_error;

    widgets::Label          m_intro;
    widgets::Tool           m_new;
    widgets::Tool           m_add;
    widgets::Tool           m_reload;
    widgets::ScrolledWindow m_scroll;
    widgets::FlowBox        m_list;   // s014: the card grid
    widgets::Label          m_empty;
    widgets::Label          m_status;
    widgets::Button         m_show;
    widgets::ProgressBar    m_progress;
    widgets::Tool           m_remove;
    widgets::Tool           m_grow;
    widgets::Tool           m_cancel;
    widgets::Tool           m_lock;
    widgets::Tool           m_open;

    Gtk::Box          m_tools_start{Gtk::Orientation::HORIZONTAL, 2};
    Gtk::Box          m_tools_end{Gtk::Orientation::HORIZONTAL, 2};

    std::vector<Row>  m_rows;
    std::string       m_sel;
    bool              m_painting = false;

    Kind                                  m_kind = Kind::None;
    std::string                           m_run_id;
    std::string                           m_run_text;
    std::shared_ptr<std::atomic<bool>>    m_stop;
    std::chrono::steady_clock::time_point m_started{};
    std::shared_ptr<std::string>          m_mount;     // what a run mounted
    std::filesystem::path                 m_created;   // a Create's file, added to the list when done
};

}  // namespace samson
