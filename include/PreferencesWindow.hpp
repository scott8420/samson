#pragma once
// Preferences (s014, M10 CP2) -- ☰ -> Preferences, Ctrl+,.
//
// One window, a page per subject (Paths, Sealing, Containers, Catalog &
// Health, Appearance). Every change is saved at once to settings.json
// (prefs/Settings.hpp) and applied live: colours re-style the window, the
// hot-folder service picks up its own settings each round. Nothing here is
// a step in a journal -- each control shows its value and is changed back
// the same way; "Default" / "Reset" buttons return a setting to Samson's.
//
// Moving a path that holds files asks first (Move / Just Use the New Place /
// Cancel). The Samson folder moves with one rename (same drive only) and the
// catalog is told where everything went (Catalog::relocate) -- so it must be
// unlocked; the catalog folder itself moves only while the catalog is
// locked. The hot-folder service is restarted afterwards.
//
// Lifetime: the hide-on-close singleton (as AboutWindow).
#include "catalog/Catalog.hpp"
#include "prefs/Settings.hpp"

#include <gtkmm/box.h>
#include <gtkmm/label.h>
#include <gtkmm/stack.h>
#include <gtkmm/window.h>

#include <functional>
#include <string>

namespace samson {

class PreferencesWindow : public Gtk::Window {
public:
    struct Host {
        std::function<catalog::Catalog*()> catalog;   // the open catalog, or nullptr (locked)
        std::function<void()> changed;                // repaint the pages (cards, Health)
    };
    PreferencesWindow(Gtk::Window& parent, Host host);
    ~PreferencesWindow() override;

    void reload();   // re-read settings.json into the controls

private:
    using Path = std::string prefs::Settings::*;
    Gtk::Box* page(const std::string& name, const std::string& title, const std::string& icon);
    Gtk::Box* group(Gtk::Box& page, const std::string& title, const std::string& note = "");
    void row(Gtk::Box& group, const std::string& title, const std::string& sub, Gtk::Widget& control,
             Gtk::Widget* extra = nullptr);
    void path_row(Gtk::Box& group, const std::string& title, const std::string& sub, Path field,
                  const std::function<std::string()>& resolved);
    void pick_folder(Path field, const std::string& title);
    void set_path(Path field, const std::string& to);
    void second_home_row(Gtk::Box& group);
    void save(const std::function<void(prefs::Settings&)>& change, bool restyle = false);
    void restart_service();
    void status(const std::string& text, const char* css = "");

    Host m_host;
    prefs::Settings m_s;
    Gtk::Stack m_stack;
    Gtk::Label m_status;
    std::vector<std::function<void()>> m_refresh;   // each control's "show the saved value"
    bool m_loading = false;
};

}  // namespace samson
