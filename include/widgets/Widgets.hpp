#pragma once
#include "widgets/Named.hpp"

#include <gtkmm/box.h>
#include <gtkmm/button.h>
#include <gtkmm/checkbutton.h>
#include <gtkmm/dropdown.h>
#include <gtkmm/entry.h>
#include <gtkmm/expander.h>
#include <gtkmm/flowbox.h>
#include <gtkmm/flowboxchild.h>
#include <gtkmm/image.h>
#include <gtkmm/label.h>
#include <gtkmm/listbox.h>
#include <gtkmm/listview.h>
#include <gtkmm/menubutton.h>
#include <gtkmm/passwordentry.h>
#include <gtkmm/popover.h>
#include <gtkmm/progressbar.h>
#include <gtkmm/scale.h>
#include <gtkmm/scrolledwindow.h>
#include <gtkmm/searchentry.h>
#include <gtkmm/stack.h>
#include <gtkmm/stacksidebar.h>
#include <gtkmm/spinbutton.h>
#include <gtkmm/textview.h>

#include <string>

// The wrapper aliases. Widen on demand, not for symmetry (CANON). Each line is
// the whole cost of making a GTK widget name-mandatory in Samson's app code.
namespace samson::widgets {

using Box            = Named<Gtk::Box>;
using Button         = Named<Gtk::Button>;
using DropDown       = Named<Gtk::DropDown>;      // s006
using Entry          = Named<Gtk::Entry>;
using Expander       = Named<Gtk::Expander>;      // s006
using FlowBox        = Named<Gtk::FlowBox>;       // s014: the card grid
using Image          = Named<Gtk::Image>;
using Label          = Named<Gtk::Label>;
using ListBox        = Named<Gtk::ListBox>;
using ListView       = Named<Gtk::ListView>;      // s006
using MenuButton     = Named<Gtk::MenuButton>;
using PasswordEntry  = Named<Gtk::PasswordEntry>;
using Popover        = Named<Gtk::Popover>;       // s006
using ProgressBar    = Named<Gtk::ProgressBar>;   // s006
using Scale          = Named<Gtk::Scale>;
using ScrolledWindow = Named<Gtk::ScrolledWindow>;
using SearchEntry    = Named<Gtk::SearchEntry>;   // s006
using Stack          = Named<Gtk::Stack>;
using StackSidebar   = Named<Gtk::StackSidebar>;
using CheckButton    = Named<Gtk::CheckButton>;   // s020: the Passwords page
using SpinButton     = Named<Gtk::SpinButton>;    // s020
using TextView       = Named<Gtk::TextView>;      // s020

// s013 (M9): a title-bar tool -- icon over a short label, Finder style. Its
// set_label / set_icon_name change only their own part, so a page that
// relabels its button ("Open" -> "Show in Files") keeps the icon.
class ToolButton : public Gtk::Button {
public:
    ToolButton();
    void set_tool(const std::string& icon, const std::string& label, const std::string& tip = "");
    void set_label(const Glib::ustring& label);      // hides Gtk::Button's (which would drop the icon)
    void set_icon_name(const Glib::ustring& icon);
    Glib::ustring get_label() const { return m_text.get_text(); }
private:
    Gtk::Box   m_box{Gtk::Orientation::VERTICAL, 1};
    Gtk::Image m_image;
    Gtk::Label m_text;
};
using Tool = Named<ToolButton>;

// A status dot (green on, grey off, amber warn) -- the sidebar and cards.
enum class Dot { None, On, Off, Warn, Bad };   // s014: Bad (red) for a real problem
Gtk::Widget* make_dot(Dot d);   // managed; nullptr for None
// s013 CP3: a card's icon tile -- accent when `on`, grey when not.
// s014: `kind` (container key file folder archive) -> its colour from
// Preferences -> Appearance -> Icon colours (the accent when not set).
Gtk::Widget* make_tile(const std::string& icon, bool on, int size = 40, const std::string& kind = "");

// A status line. "success" is the label's ordinary colour with a green
// check in front (Scott, s006: green text was too dark to read); the other
// classes ("error", "warning", "dim-label") colour the line.
inline std::string ok_mark() { return "<span foreground='#2ec27e' weight='bold'>✓</span> "; }
void show_status(Gtk::Label& l, const std::string& text, const char* css);

// s014 (Scott's note on the M9 mockup): cards in a GRID, two across -- the
// big tile on the left, the name, a dim line, the status line with its dot,
// a usage bar under it; the card a shade off the page, the pick ringed in
// the accent. A click picks, a double-click activates (never a single one).
void setup_grid(Gtk::FlowBox& grid, Gtk::SelectionMode mode);
struct Card {
    Gtk::FlowBoxChild* child = nullptr;   // the card; its name = the item's id
    Gtk::Box* body = nullptr;             // the text column -- append more lines
    Gtk::Box* corner = nullptr;           // top right -- a star, a trash can
};
Card make_card(const std::string& name, Gtk::Widget* tile, const std::string& title_markup, const std::string& sub);
// The status line: a dot, then the words -- regular text unless `css` is
// "warning" / "error" / "dim-label" (Scott's dark-theme rule).
Gtk::Label* card_status(Card& c, Dot d, const std::string& text, const char* css = "");
// A usage bar the width of the text, with its line under it.
void card_usage(Card& c, double fraction, const std::string& line);

}  // namespace samson::widgets
