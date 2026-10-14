#pragma once
// TrashPage (s014, M10 CP3a) -- Samson Trash: originals that passed every
// check (unchanged since sealed, a Deep Check passed, a copy in the second
// home) wait here before they are gone for good.
//   Put Back            to seal-done, where it came from
//   Delete Permanently  asks first; cannot be undone
//   Empty Trash         asks first; everything here
// Library -> Trash in the sidebar (Ctrl+8). A click picks one, Ctrl+click
// adds; a double-click puts it back. No key, no catalog needed.
#include "widgets/Widgets.hpp"
#include "InfoView.hpp"
#include "originals/Originals.hpp"

#include <functional>
#include <set>
#include <string>
#include <vector>

namespace samson {

class TrashPage : public widgets::Box {
public:
    struct Host {
        std::function<void()> changed;   // the sidebar's count, the info panel
    };
    explicit TrashPage(Host host);
    void build();
    void shown();                        // read trash/ again

    Gtk::Box& tools_start() { return m_tools_start; }
    Gtk::Box& tools_end() { return m_tools_end; }
    std::string summary() const;
    InfoView info() const;
    std::size_t count() const { return m_items.size(); }

private:
    void repaint();
    void update_buttons();
    void status(const std::string& text, const char* css);
    std::vector<originals::TrashItem> picked() const;
    void on_put_back();
    void on_delete();
    void on_empty();
    Gtk::Window* window();

    Host m_host;
    widgets::Label          m_summary;
    widgets::ScrolledWindow m_scroll;
    widgets::FlowBox        m_list;
    widgets::Label          m_empty;
    widgets::Label          m_status;
    widgets::Tool           m_reload;
    widgets::Tool           m_put_back;
    widgets::Tool           m_delete;
    widgets::Tool           m_empty_all;
    Gtk::Box                m_tools_start{Gtk::Orientation::HORIZONTAL, 2};
    Gtk::Box                m_tools_end{Gtk::Orientation::HORIZONTAL, 2};

    std::vector<originals::TrashItem> m_items;
    std::set<std::string>   m_sel;       // slots picked
    bool                    m_painting = false;
};

}  // namespace samson
