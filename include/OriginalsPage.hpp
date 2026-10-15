#pragma once
// OriginalsPage (s016, M10 CP4) -- the originals Samson kept, each with the
// gate's verdict (originals::judge): ready to let go, or what it still waits
// for -- a Deep Check, a copy in the second home, the container opened. The
// last piece of M10 (Scott, s010: "if we remove original files I want to be
// able to feel confident that we have the files still and can peek in").
//
//   Kept      a card per kept original: name, where, size, the verdict
//   Revised   a file or folder changed since it was sealed (at its From
//             place): Seal Again (as right-click Seal) or Show in Files
//   Copy to Second Home    originals::mirror (pick the folder the first time)
//   Move to Trash          originals::clean -- the picked, or every ready
//                          one; each judged AGAIN just before it goes
//   Spot Check…            Health's monthly spot check (one PIN + touch)
// Library -> Originals (Ctrl+9). Needs the catalog open (the lease) -- the
// verdicts come from what it knows. The looking runs on the Runner (it
// reads every kept file through), never on this thread.
#include "widgets/Widgets.hpp"
#include "InfoView.hpp"
#include "core/Runner.hpp"
#include "originals/Originals.hpp"

#include <gtkmm/togglebutton.h>

#include <atomic>
#include <functional>
#include <memory>
#include <set>
#include <string>
#include <vector>

namespace samson {

class OriginalsPage : public widgets::Box {
public:
    struct Host {
        core::Runner* runner = nullptr;
        std::function<void()> wake;
        std::function<bool()> other_busy;
        std::function<void()> task_started;
        std::function<void()> task_ended;
        std::function<std::vector<vault::Recipient>()> recipients;   // the keyring (Seal Again)
        std::function<catalog::Catalog*()> catalog;                  // null = locked
        std::function<void()> show_catalog;                          // "Unlock it there"
        std::function<void()> spot_check;                            // Health -> Spot Check
        std::function<std::string()> spot_line;                      // "Last spot check ..."
        std::function<void(const std::string&)> open_container;     // the Containers page, Open (PIN)
        std::function<void()> changed;                               // the sidebar, the info panel, Trash
    };
    explicit OriginalsPage(Host host);
    ~OriginalsPage() override;
    void build();
    void shown();                        // look again, unless it looked a moment ago
    void look();                         // look again now (Refresh)
    void on_event(const core::RunEvent& e);
    bool busy() const { return m_running; }
    void stop_run() { if (m_stop) *m_stop = true; }
    void refresh() { update_buttons(); }
    void expire() { m_looked_at = 0; }   // something changed elsewhere (a deep check, Put Back): look again on the next visit

    Gtk::Box& tools_start() { return m_tools_start; }
    Gtk::Box& tools_end() { return m_tools_end; }
    std::string summary() const;
    InfoView info() const;
    widgets::Dot dot() const;            // green: all ready / none kept; amber: some wait; red: a real problem

private:
    enum class Job { None, Look, Mirror, Clean, Seal };
    struct Found {                       // what a run hands back (filled on the worker)
        std::vector<originals::Review> kept;
        std::vector<originals::Revised> revised;
        originals::MirrorResult mirror;
        originals::CleanResult clean;
        std::size_t sealed = 0;
        std::vector<std::string> problems;
        std::uint64_t read = 0;
        bool looked = false;
        originals::Claim claim;           // s016: this look's scan (claimed on the worker)
    };
    void repaint();
    void update_buttons();
    void status(const std::string& text, const char* css);
    void paint_top();
    void start(Job job, std::function<void(Found&, const std::atomic<bool>&)> work, const std::string& says);
    void on_mirror();
    void pick_home(bool then_mirror);
    void on_clean();
    void on_seal_again();
    void on_show();
    void set_view(bool revised);
    Gtk::Window* window();
    bool sealable(const std::filesystem::path& p) const;   // Seal Again can take it (not inside Samson's own places)
    std::vector<catalog::Entry> picked_entries() const;   // Kept view: the picked items, or every ready one

    Host m_host;
    widgets::Label          m_summary;
    widgets::Button         m_go_catalog;
    Gtk::Box                m_home_row{Gtk::Orientation::HORIZONTAL, 8};
    widgets::Label          m_home_text;
    widgets::Button         m_home_pick;
    Gtk::Box                m_box_row{Gtk::Orientation::HORIZONTAL, 8};   // the originals container, locked
    widgets::Label          m_box_text;
    widgets::Button         m_box_open;
    widgets::Label          m_scan_text;         // s016: the scan-and-claim diagnostic line
    Gtk::Box                m_spot_row{Gtk::Orientation::HORIZONTAL, 8};
    widgets::Label          m_spot_text;
    widgets::Button         m_spot_go;
    Gtk::Box                m_switch{Gtk::Orientation::HORIZONTAL, 0};
    Gtk::ToggleButton       m_view_kept;
    Gtk::ToggleButton       m_view_revised;
    widgets::ScrolledWindow m_scroll;
    widgets::FlowBox        m_list;
    widgets::Label          m_empty;
    widgets::Label          m_status;
    widgets::ProgressBar    m_progress;
    widgets::Tool           m_reload;
    widgets::Tool           m_cancel;
    widgets::Tool           m_show;
    widgets::Tool           m_mirror;
    widgets::Tool           m_seal;
    widgets::Tool           m_clean;
    Gtk::Box                m_tools_start{Gtk::Orientation::HORIZONTAL, 2};
    Gtk::Box                m_tools_end{Gtk::Orientation::HORIZONTAL, 2};

    std::vector<originals::Review>  m_kept;
    std::vector<originals::Revised> m_revised;
    std::size_t             m_let_go = 0;        // kept once, gone now (Samson Trash, or removed by hand)
    originals::Claim        m_claim;             // s016: this look's scan -- claimed by name, unknown, no fingerprint
    bool                    m_scanned = false;
    hot::Paths              m_hp;
    std::optional<std::filesystem::path> m_home;
    bool                    m_view_rev = false;
    bool                    m_looked = false;    // a look has finished (verdicts are real)
    std::int64_t            m_looked_at = 0;     // when (monotonic seconds)
    bool                    m_keep_status = false;   // s017: the next look keeps the last run's status line
    std::uint64_t           m_total = 0;         // s017: the run's whole, when known (Copy to Second Home) -- for "X of Y"
    std::set<std::string>   m_sel;
    bool                    m_painting = false;
    bool                    m_running = false;
    Job                     m_job = Job::None;
    std::shared_ptr<std::atomic<bool>> m_stop;
    std::shared_ptr<Found>  m_found;
};

}  // namespace samson
