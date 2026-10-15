#pragma once
#include "widgets/Widgets.hpp"
#include "InfoView.hpp"
#include "catalog/Catalog.hpp"
#include "core/Runner.hpp"
#include "vault/Keys.hpp"

#include <atomic>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

// ─────────────────────────────────────────────────────────────────────────────
// CatalogPage -- "Catalog" (M8, s012): find what was sealed, and peek inside,
// without the YubiKey each time.
//
//   Unlock…     the YubiKey (PIN, touch) once opens the catalog key; it is
//               kept in GNOME Keyring for a day / a week / a month (the
//               lease). While it holds, this page needs no PIN.
//   Lock        ends the lease (so does the tile's Lock All).
//   search      names, where they came from, and names INSIDE sealed folders
//               and archives -- every word, any case.
//   the right   what the catalog knows of the selected item; for a folder or
//               archive, what is inside.
//   Open        the selected file (or a file inside) -- that IS the YubiKey,
//               always: the lease never opens a sealed file. Into the RAM
//               folder, like the Files page.
//   Show Sealed File   the .smsn (or archive folder) in Files.
//   Add Sealed Files…  older seals, from the outside (no PIN).
//
// The catalog is held in RAM while unlocked; every look at the page re-reads
// it from disk and takes in new seals. Runs borrow the Shell's Runner.
// ─────────────────────────────────────────────────────────────────────────────
namespace samson {

class CatalogPage : public widgets::Box {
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
        std::function<std::filesystem::path()> open_dir;            // the RAM folder
        std::function<void(const std::string&, const std::string&)> alert;
        std::function<void()> changed;                              // s013: locked / unlocked -- the sidebar's dot
    };

    explicit CatalogPage(Host host);
    ~CatalogPage() override;
    void build();                                // category: zone

    void shown();                                // category: helper: the page came into view -- lease? new seals?
    void on_event(const core::RunEvent& e);      // category: helper: forwarded by the Shell
    bool busy() const { return m_kind != Kind::None; }
    bool unlocked() const { return static_cast<bool>(m_cat); }
    void close_for_reset() { drop("Samson is starting over -- the catalog is closed."); }   // s019
    void say(const std::string& text) { status(text, "dim-label"); }                      // s019: Start Over's result
    catalog::Catalog* catalog() { return m_cat.get(); }   // s013: Health reads the same open catalog (UI thread)
    void refresh() { update_buttons(); }
    void stop_run() { if (m_stop) *m_stop = true; }

    // s013 (M9): title-bar tools; the header's one line.
    Gtk::Box& tools_start() { return m_tools_start; }
    Gtk::Box& tools_end() { return m_tools_end; }
    std::string summary() const;
    InfoView info() const;                       // s013 CP2: the picked item

private:
    enum class Kind { None, Unlock, Open };

    void on_unlock();
    void on_lock();
    void on_search();
    void on_open();
    void on_reveal();
    void on_add_sealed();
    void on_show_opened();
    void on_cancel();

    bool check_lease();                          // false: the lease ended -- dropped, says so
    void drop(const std::string& why);
    void repaint_state();
    void repaint_results();
    void repaint_detail();
    void status(const std::string& text, const char* css);
    void update_buttons();
    Gtk::Window* window();
    // What Open would open: the item, and the path inside ("" = the item itself).
    bool target(catalog::Entry& item, std::string& member) const;

    Host m_host;
    catalog::Paths m_paths;

    widgets::Label          m_state;
    widgets::DropDown       m_length;
    widgets::Button         m_unlock;
    widgets::Button         m_lock;
    widgets::SearchEntry    m_search;
    widgets::Tool           m_add;
    widgets::Label          m_count;
    widgets::ScrolledWindow m_scroll;
    widgets::ListBox        m_results;
    widgets::Label          m_empty;
    widgets::Box            m_detail_box;
    widgets::Label          m_detail;
    widgets::ScrolledWindow m_members_scroll;
    widgets::ListBox        m_members;
    widgets::Label          m_status;
    widgets::Button         m_show;
    widgets::ProgressBar    m_progress;
    widgets::Tool           m_reveal;
    widgets::Tool           m_cancel;
    widgets::Tool           m_open;
    Gtk::Box                m_tools_start{Gtk::Orientation::HORIZONTAL, 2};
    Gtk::Box                m_tools_end{Gtk::Orientation::HORIZONTAL, 2};
    bool                    m_was_open = false;

    // The catalog while unlocked. m_key must outlive m_cat (it reads with it).
    std::unique_ptr<vault::SoftwareKey> m_key;
    std::unique_ptr<catalog::Catalog>   m_cat;
    std::int64_t                        m_until = 0;

    std::vector<catalog::Hit>       m_hits;
    int                             m_sel = -1;          // index into m_hits
    std::optional<catalog::Entry>   m_item;              // the selected hit's item, with members
    int                             m_member = -1;       // a row picked in the listing
    static constexpr int kMaxMembers = 2000;
    bool                            m_painting = false;
    sigc::connection                m_timer;

    // The run.
    Kind                                     m_kind = Kind::None;
    std::shared_ptr<std::atomic<bool>>       m_stop;
    std::string                              m_run_text;
    struct UnlockResult {
        std::unique_ptr<vault::SoftwareKey> key;
        std::unique_ptr<catalog::Catalog>   cat;
        std::int64_t                        until = 0;
    };
    std::shared_ptr<UnlockResult>            m_unlock_res;
    std::shared_ptr<std::filesystem::path>   m_open_res;
    std::filesystem::path                    m_opened;     // for Show in Files
};

}  // namespace samson
