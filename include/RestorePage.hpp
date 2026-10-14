#pragma once
#include "widgets/Widgets.hpp"
#include "InfoView.hpp"
#include "archive/Archive.hpp"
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
// RestorePage -- "Check & Restore": the finished archives (M4 part 2, s006).
//
//   the list   every archive in every profile's outbox, plus folders Scott
//              adds (a download from Degoo, the external drive) -- read
//              from the clear manifests, no key
//   Verify     every part present, right size, right SHA-256 -- no key
//   Deep Verify  opens the seal and reads every file against the sealed
//              listing -- the unlocked key (PIN, touch)
//   Browse & Restore...  the sealed listing in a window (BrowseWindow);
//              tick files or folders, or Restore All, into a folder Scott
//              picks. A restore that stops part-way keeps what it had as
//              <name>.INCOMPLETE (everything in it authenticated).
//
// Nothing here writes into an archive. Runs borrow the Shell's Runner, as
// the Archive page does; Cancel works on every run.
// ─────────────────────────────────────────────────────────────────────────────
namespace samson {

class BrowseWindow;

class RestorePage : public widgets::Box {
public:
    struct Host {
        core::Runner* runner = nullptr;
        std::function<void()> wake;
        std::function<bool()> other_busy;
        std::function<void()> task_started;
        std::function<void()> task_ended;
        std::function<void(std::function<void()>)> unlock;               // PIN or paper, then this
        std::function<const vault::Identity*()> identity;
        std::function<std::vector<std::filesystem::path>()> outboxes;    // from the profiles
        std::function<void(const std::string&, const std::string&)> alert;
        std::function<void()> changed;                                   // s013: a pick or a result -- the info panel
    };

    explicit RestorePage(Host host);
    ~RestorePage() override;
    void build();                                // category: zone

    void reload();                               // category: helper: re-read the outboxes
    void on_event(const core::RunEvent& e);      // category: helper: forwarded by the Shell
    bool busy() const { return m_kind != Kind::None; }
    void refresh() { update_buttons(); }
    void stop_run() { if (m_stop) *m_stop = true; }

    // s013 (M9): the title-bar tools; the header's one line.
    Gtk::Box& tools_start() { return m_tools_start; }
    Gtk::Box& tools_end() { return m_tools_end; }
    std::string summary() const;
    InfoView info() const;                       // s013 CP2: the picked archive

private:
    enum class Kind { None, Verify, Deep, Index, Restore };

    void on_add_folder();
    void on_verify();
    void on_deep();
    void on_browse();
    void on_cancel();
    void on_show_restored();
    void start(Kind k, std::function<std::string()> work);
    void restore(std::vector<std::string> paths, std::uint64_t bytes, std::uint64_t files, std::filesystem::path out);

    const archive::SetInfo* selected() const;
    void repaint();
    void status(const std::string& text, const char* css);
    void update_buttons();
    Gtk::Window* window();
    std::function<void(const std::string&, std::uint64_t)> reporter();   // worker-side: cancel + throttled posts

    Host m_host;

    widgets::Label          m_intro;
    widgets::ScrolledWindow m_scroll;
    widgets::FlowBox        m_list;   // s014: the card grid
    widgets::Label          m_empty;
    widgets::Tool           m_add;
    widgets::Tool           m_reload;
    widgets::Label          m_status;
    widgets::ProgressBar    m_progress;
    widgets::Button         m_show;
    widgets::Tool           m_verify;
    widgets::Tool           m_deep;
    widgets::Tool           m_browse;
    widgets::Tool           m_cancel;

    Gtk::Box                        m_tools_start{Gtk::Orientation::HORIZONTAL, 2};
    Gtk::Box                        m_tools_end{Gtk::Orientation::HORIZONTAL, 2};
    std::vector<archive::SetInfo>   m_sets;
    std::vector<std::filesystem::path> m_extra;     // folders Scott added this session
    std::string                     m_sel;          // the selected archive's dir
    std::map<std::string, std::pair<std::string, std::string>> m_result;   // dir -> (text, css)
    bool                            m_painting = false;

    // The run.
    Kind                                   m_kind = Kind::None;
    std::string                            m_run_dir;
    std::string                            m_run_text;     // the status line a touch prompt replaces
    std::shared_ptr<std::atomic<bool>>     m_stop;
    std::uint64_t                          m_total = 0;
    std::chrono::steady_clock::time_point  m_started{};
    std::shared_ptr<archive::VerifyResult> m_verify_res;
    std::shared_ptr<archive::Index>        m_index;
    std::shared_ptr<archive::RestoreResult> m_restore_res;
    std::filesystem::path                  m_restored;     // for Show in Files
    std::unique_ptr<BrowseWindow>          m_browser;
};

}  // namespace samson
