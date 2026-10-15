#pragma once
// Panels (s013, M9) -- the side panels' frame, after Folio: each panel has a
// toggle (title bar), a key (Ctrl+Shift+B sidebar, Ctrl+Shift+I info -- as
// Folio), and a HANDLE on its inner edge. Drag the handle to size the panel;
// drag it nearly shut and it closes. A closed panel leaves its handle at the
// window's edge -- invisible until the pointer finds it -- so the panel can
// be pulled out again, or clicked out. Panels slide (Gtk::Revealer).
// Sizes and what is open are kept in ~/.config/samson/window.ini.
#include "widgets/Widgets.hpp"
#include "InfoView.hpp"

#include <gtkmm/revealer.h>
#include <gtkmm/togglebutton.h>

#include <functional>
#include <set>
#include <string>

namespace samson {

class PanelHandle : public widgets::Box {
public:
    enum class Side { Left, Right };   // Left: the sidebar's handle (dragging right widens)
    PanelHandle(std::string_view name, Side side, Gtk::Revealer& panel, int min_w, int max_w);

    int  width() const { return m_width; }
    void set_width(int w);                 // clamped
    bool open() const { return m_panel.get_reveal_child(); }
    void set_open(bool on);
    std::function<void()> changed;         // opened, closed or resized (save the prefs)
    // s014: the same drag on another widget (the info panel's pull tab):
    // drag sizes, drag nearly shut closes; a CLICK toggles (open or shut).
    void add_drag(Gtk::Widget& w, bool click_toggles);

private:
    Side           m_side;
    Gtk::Revealer& m_panel;
    int            m_min, m_max;
    int            m_width = 0;
    int            m_w0 = 0;
    bool           m_open0 = false;
    double         m_x0 = 0;
    bool           m_moved = false;   // this drag has moved (a click if not)          // the drag's start, in the window's coordinates
};

// The info panel: what the page says about what is picked (InfoView) --
// a big icon tile, the name, one line, label / value rows, a note.
class InfoPanel : public widgets::Box {
public:
    InfoPanel();
    void set_title(const std::string& t) { m_title.set_text(t); }
    Gtk::Box& body() { return m_body; }
    void clear(const std::string& placeholder);
    void show(const InfoView& v);
    std::function<void()> close;
    // s017 (Scott: "a show cheat sheet" in this panel): recipes instead of the
    // picked item -- the page's own first, then every recipe, folded.
    bool cheat() const { return m_cheat_btn.get_active(); }
    void set_cheat(bool on) { m_cheat_btn.set_active(on); }
    void show_cheat(const std::string& page, const std::string& page_title);
    std::function<void()>                   cheat_toggled;   // the toggle (or F2) flipped
    std::function<void(const std::string&)> go_page;         // a link in a step: "originals"

private:
    widgets::Label          m_title;
    Gtk::ToggleButton       m_cheat_btn;
    widgets::Button         m_close;
    widgets::ScrolledWindow m_scroll;
    widgets::Box            m_body;
    std::string             m_shown;      // what is on screen (skip a same repaint)
};

struct WindowPrefs {
    int  width = 1000, height = 700;
    bool maximized = false;
    bool sidebar = true, info = false;
    bool cheat = false;   // s017: the info panel shows the Cheat Sheet
    int  sidebar_w = 210, info_w = 300;
    std::set<std::string> folded;
};
WindowPrefs load_window_prefs();
void save_window_prefs(const WindowPrefs& p);

}  // namespace samson
