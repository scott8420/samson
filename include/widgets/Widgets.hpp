#pragma once
#include "widgets/Named.hpp"

#include <gtkmm/box.h>
#include <gtkmm/button.h>
#include <gtkmm/dropdown.h>
#include <gtkmm/entry.h>
#include <gtkmm/expander.h>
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

// The wrapper aliases. Widen on demand, not for symmetry (CANON). Each line is
// the whole cost of making a GTK widget name-mandatory in Samson's app code.
namespace samson::widgets {

using Box            = Named<Gtk::Box>;
using Button         = Named<Gtk::Button>;
using DropDown       = Named<Gtk::DropDown>;      // s006
using Entry          = Named<Gtk::Entry>;
using Expander       = Named<Gtk::Expander>;      // s006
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

}  // namespace samson::widgets
