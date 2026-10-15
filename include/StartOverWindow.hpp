#pragma once
// Start Over… (s019, Scott: "a menu item with stern warnings that resets the
// app"). One modal window, reused (hide on close). It shows the accounting
// (originals::reset::describe), the warnings in red, an "also the second
// home" switch, and an entry where START OVER must be typed before the red
// button wakes. Cancel is the default. The Shell does the rest: a fresh
// PIN + touch, then the work off the window's thread.
#include "originals/Reset.hpp"
#include "widgets/Widgets.hpp"

#include <gtkmm/checkbutton.h>
#include <gtkmm/window.h>

#include <functional>

namespace samson {

class StartOverWindow : public Gtk::Window {
public:
    StartOverWindow();
    ~StartOverWindow() override;
    void open(Gtk::Window& parent);          // looks again, then shows
    std::function<void(bool include_home)> go;   // the red button, after the words

private:
    void look();
    void update();
    widgets::Label  m_head, m_body, m_warn;
    Gtk::CheckButton m_home;
    widgets::Entry  m_words;
    widgets::Button m_cancel, m_go;
    originals::reset::Plan m_plan;
};

}  // namespace samson
