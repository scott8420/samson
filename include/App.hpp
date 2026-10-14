#pragma once
#include <gtkmm/application.h>
#include <memory>

// App -- the Gtk::Application. Thin: stands up logging in create(), builds the
// Shell on activate. (CANON: thin bootstrap -- main -> App::create() -> Shell.)
namespace samson {

class Shell;
class DropWindow;

class App : public Gtk::Application {
public:
    static Glib::RefPtr<App> create();

protected:
    App();
    void on_activate() override;
    void on_startup() override;   // accelerators, driven from core::shortcut_registry()
    // `samson FILE...` and Nautilus "Open With Samson": the files join the
    // list of the running window (one instance -- GApplication forwards).
    void on_open(const type_vec_files& files, const Glib::ustring& hint) override;

private:
    void   ensure_setup();      // icons, CSS, light/dark -- once, before any window
    Shell* ensure_shell();
    void   show_drop();
    Shell* m_shell = nullptr;   // owned by the application via add_window
    DropWindow* m_drop = nullptr;
    bool   m_setup = false;

    // s011 (M7): the GNOME tile reaches the app through GApplication's own
    // D-Bus interface, org.freedesktop.Application.ActivateAction -- D-Bus
    // activation starts Samson if it is not running (tools/install-desktop.sh
    // puts in the .service file).
    //   app.open-container(s FILE)  Containers page, Open (PIN) -- or Show in Files
    //   app.drop                    the Drop to Seal window
    //   app.containers              the window on the Containers page
};

}  // namespace samson
