#pragma once
// DropWindow -- "Drop Files to Seal…" from the GNOME tile (M7, s011).
//
// GNOME Shell's own menus cannot take a file dragged from Files, and the
// tile's menu closes the moment Files is clicked (s011). So the tile opens
// this small window instead. A file or folder dropped here is sealed exactly
// like right-click -> Seal with Samson (hot::process): the seal + proof into
// ~/Samson/sealed/, the original into ~/Samson/seal-done/, a folder as one
// tar first, " (2)" on a taken name, never an overwrite. Anything already
// under ~/Samson, or already a .smsn, is left alone and said so.
//
// Sealing needs only the public keys: no PIN. The work runs on one worker
// thread; each finished item lands in the list (a green check + plain text,
// Scott's s010 rule for the dark theme). The window stays until closed.
// Wayland lets no app keep itself on top -- GNOME's title-bar right-click
// "Always on Top" does it.

#include <glibmm/dispatcher.h>
#include <gtkmm.h>

#include <deque>
#include <filesystem>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace samson {

class DropWindow : public Gtk::Window {
public:
    DropWindow();
    ~DropWindow() override;

    // The same as a drop (tests, and files handed over from outside).
    void seal_paths(const std::vector<std::filesystem::path>& paths);

private:
    struct Line { bool ok; std::string text; };
    void worker(std::vector<std::filesystem::path> paths);
    void on_lines();
    void add_line(const Line& l);

    Gtk::Box       m_box{Gtk::Orientation::VERTICAL, 10};
    Gtk::Box       m_area{Gtk::Orientation::VERTICAL, 8};
    Gtk::Image     m_icon;
    Gtk::Label     m_title;
    Gtk::Label     m_hint;
    Gtk::Label     m_busy;
    Gtk::ScrolledWindow m_scroll;
    Gtk::ListBox   m_list;
    Gtk::Box       m_bar{Gtk::Orientation::HORIZONTAL, 8};
    Gtk::Button    m_show;

    Glib::Dispatcher   m_dispatch;
    std::mutex         m_mx;
    std::deque<Line>   m_lines;           // worker -> UI
    std::deque<std::vector<std::filesystem::path>> m_queue;   // drops waiting for the worker
    bool               m_running = false;
    bool               m_closing = false;
    std::thread        m_thread;
    int                m_done = 0, m_bad = 0;
    bool               m_told = true;       // the summary for this batch is shown
};

}  // namespace samson
