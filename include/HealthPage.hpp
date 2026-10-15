#pragma once
// HealthPage (s013, M9 CP4) -- everything the catalog knows of, with how
// it is: fine (checked in the last 30 days), due, or a problem.
//   Check     no key: quick (catalog/Health.hpp) -- the picked items, or
//             all of them when nothing is picked
//   Deep      a YubiKey (PIN, touch once): reads everything through -- the
//             picked items (Select All picks them all; Scott, s013)
// Every result is recorded in the sealed catalog (no file name in the
// clear). Needs the catalog open (the lease) -- the Catalog page's.
#include "widgets/Widgets.hpp"
#include "InfoView.hpp"
#include "catalog/Health.hpp"
#include "core/Runner.hpp"

#include <atomic>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

namespace samson {

class HealthPage : public widgets::Box {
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
        std::function<catalog::Catalog*()> catalog;                 // the Catalog page's, or null (locked)
        std::function<void()> show_catalog;                         // "Unlock it there"
        std::function<void()> changed;                              // the sidebar's dot, the info panel
    };

    explicit HealthPage(Host host);
    ~HealthPage() override;
    void build();                                // category: zone

    void shown();                                // category: helper: re-read the catalog's items + checks
    void on_event(const core::RunEvent& e);      // category: helper: forwarded by the Shell
    bool busy() const { return m_running; }
    void refresh() { update_buttons(); }
    void stop_run() { if (m_stop) *m_stop = true; }
    // s016 (M10 CP4): the monthly spot check -- a few things picked
    // (catalog::health::spot_pick), read through with one PIN + touch.
    void spot();
    std::string spot_line() const;               // "Last spot check 12 days ago: 5 of 5 fine" / "never"

    Gtk::Box& tools_start() { return m_tools_start; }
    Gtk::Box& tools_end() { return m_tools_end; }
    std::string summary() const;
    InfoView info() const;
    widgets::Dot dot() const;                    // the sidebar's: green all fine, amber due / a problem, grey locked

private:
    struct Row {
        catalog::Entry item;
        std::optional<catalog::Check> last, deep;
        catalog::health::State st = catalog::health::State::Due;
    };
    void on_check(bool deep);
    void on_select_all();
    void on_cancel();
    void run(std::vector<catalog::Entry> items, bool deep, bool spot);
    void repaint();
    void update_buttons();
    void status(const std::string& text, const char* css);
    std::vector<std::string> picked() const;     // sealed places, in list order

    Host m_host;
    widgets::Label          m_summary;
    widgets::Button         m_go_catalog;
    widgets::ScrolledWindow m_scroll;
    widgets::FlowBox        m_list;   // s014: the card grid
    widgets::Label          m_empty;
    widgets::Label          m_status;
    widgets::ProgressBar    m_progress;
    widgets::Tool           m_select_all;
    widgets::Tool           m_reload;
    widgets::Tool           m_cancel;
    widgets::Tool           m_check;
    widgets::Tool           m_deep;
    widgets::Tool           m_spot;              // s016
    Gtk::Box                m_tools_start{Gtk::Orientation::HORIZONTAL, 2};
    Gtk::Box                m_tools_end{Gtk::Orientation::HORIZONTAL, 2};

    std::vector<Row>        m_rows;
    std::set<std::string>   m_sel;               // sealed places picked (survive repaints)
    bool                    m_painting = false;
    bool                    m_running = false;
    bool                    m_run_deep = false;
    bool                    m_run_spot = false;  // s016: this run is the spot check
    std::shared_ptr<std::atomic<bool>> m_stop;
    struct Tally { std::size_t done = 0, ok = 0, bad = 0, total = 0, unrecorded = 0, trashed = 0, learned = 0; std::uint64_t trashed_bytes = 0; std::string last_bad; };
    std::shared_ptr<Tally>  m_tally;
};

}  // namespace samson
