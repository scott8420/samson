#pragma once
#include "widgets/Widgets.hpp"

#include <gtkmm/window.h>

// KeysHelp -- "How Samson's Keys Work", the help page Scott asked for (s006:
// the console key setup was convoluted; s008: the guide plus this page).
// One window, reused, hide-on-close. Plain words; no command lines needed.
namespace samson {

class KeysHelp : public Gtk::Window {
public:
    explicit KeysHelp(Gtk::Window& parent);
    ~KeysHelp() override;
private:
    widgets::ScrolledWindow m_scroll;
    widgets::Label          m_text;
};

}  // namespace samson
