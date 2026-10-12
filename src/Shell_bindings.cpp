#include "Shell.hpp"
#include "Log.hpp"

#include <gtkmm/droptarget.h>
#include <gtkmm/eventcontrollerkey.h>
#include <gdk/gdk.h>

// Shell_bindings.cpp -- BINDINGS. Actions, the window's keys, the drop target.

namespace samson {

void Shell::bind_actions() {  // bindings
    add_action("add-files", sigc::mem_fun(*this, &Shell::on_add_files));
    m_act_remove = add_action("remove", sigc::mem_fun(*this, &Shell::on_remove));
    m_act_clear  = add_action("clear", sigc::mem_fun(*this, &Shell::on_clear));
    m_act_go     = add_action("go", sigc::mem_fun(*this, &Shell::on_go));
    m_act_cancel = add_action("cancel", sigc::mem_fun(*this, &Shell::on_cancel));
    m_act_show   = add_action("show-opened", sigc::mem_fun(*this, &Shell::on_show_opened));
    m_act_lock   = add_action("lock", sigc::mem_fun(*this, &Shell::on_lock));
    add_action("refresh-keys", sigc::mem_fun(*this, &Shell::on_refresh_keys));
    add_action("test-keys", sigc::mem_fun(*this, &Shell::on_test_keys));
    m_act_undo = add_action("undo", sigc::mem_fun(*this, &Shell::on_undo));
    m_act_redo = add_action("redo", sigc::mem_fun(*this, &Shell::on_redo));
    add_action("about", sigc::mem_fun(*this, &Shell::on_about));
    add_action("shortcuts", sigc::mem_fun(*this, &Shell::on_shortcuts));
    add_action("dump-registry", sigc::mem_fun(*this, &Shell::on_dump_registry));
    add_action("quit", [this] { close(); });

    // X and Quit both come here. Closing ENDS Samson (App deletes the window
    // on hide): the unlocked key is forgotten and the YubiKey logged out.
    signal_close_request().connect(sigc::mem_fun(*this, &Shell::on_close_request_shell), false);

    // The model <-> journal <-> UI wiring (as Cairn's stones).
    m_files.set_door([this] { return m_journal.open(); });
    m_files.set_on_change([this] { queue_repaint(); });
    m_journal.set_selection_source([this] { return m_sel; });
    m_journal.set_on_change([this] { update_undo_ui(); update_actions(); });

    // The Runner's events arrive on the worker; the Dispatcher brings them
    // to this thread.
    m_dispatch.connect(sigc::mem_fun(*this, &Shell::on_run_events));

    // Undo / Redo name the visible page's last step.
    m_stack.property_visible_child().signal_changed().connect([this] {
        update_undo_ui();
        update_actions();
        // The Keys page says what is true NOW (a key set up in a terminal, a
        // YubiKey plugged in), not what was true when the window opened.
        if (m_stack.get_visible_child() == &m_keys_page && !m_runner.running()) on_refresh_keys();
    });
    // Back to the window from elsewhere (a terminal, GNOME bringing the
    // running copy forward): the same.
    property_is_active().signal_changed().connect([this] {
        if (is_active() && m_stack.get_visible_child() == &m_keys_page && !m_runner.running()) on_refresh_keys();
    });

    // Ctrl+Z / Ctrl+Shift+Z / Ctrl+Y from anywhere but a text box, and
    // Delete in the list. Bubble phase: only keys nothing else took
    // (Cairn's lesson -- an accelerator would steal Ctrl+Z from entries).
    auto keys = Gtk::EventControllerKey::create();
    keys->signal_key_pressed().connect(
        [this](guint keyval, guint, Gdk::ModifierType state) {
            const auto mods = state & (Gdk::ModifierType::CONTROL_MASK | Gdk::ModifierType::SHIFT_MASK |
                                       Gdk::ModifierType::ALT_MASK);
            const auto CTRL = Gdk::ModifierType::CONTROL_MASK, SHIFT = Gdk::ModifierType::SHIFT_MASK;
            const char* act = nullptr;
            if ((keyval == GDK_KEY_z || keyval == GDK_KEY_Z) && mods == CTRL) act = "win.undo";
            else if ((keyval == GDK_KEY_z || keyval == GDK_KEY_Z) && mods == (CTRL | SHIFT)) act = "win.redo";
            else if ((keyval == GDK_KEY_y || keyval == GDK_KEY_Y) && mods == CTRL) act = "win.redo";
            else if (keyval == GDK_KEY_Delete && mods == Gdk::ModifierType{} && !m_sel.empty()) act = "win.remove";
            if (!act || focus_is_text()) return false;
            activate_action(act);
            return true;
        }, false);
    add_controller(keys);

    // Drag and drop: files and folders from GNOME Files onto the page.
    // gtkmm 4.10 has no Gdk::FileList wrapper, so the GdkFileList is read
    // through the C API.
    auto drop = Gtk::DropTarget::create(GDK_TYPE_FILE_LIST, Gdk::DragAction::COPY);
    drop->signal_drop().connect(
        [this](const Glib::ValueBase& value, double, double) {
            if (!G_VALUE_HOLDS(value.gobj(), GDK_TYPE_FILE_LIST)) return false;
            auto* list = static_cast<GdkFileList*>(g_value_get_boxed(value.gobj()));
            std::vector<std::string> paths;
            GSList* files = gdk_file_list_get_files(list);
            for (GSList* l = files; l; l = l->next)
                if (char* p = g_file_get_path(G_FILE(l->data))) { paths.emplace_back(p); g_free(p); }
            g_slist_free(files);
            if (auto lg = log::get(log::Area::Shell)) lg->info("drop: {} item(s)", paths.size());
            add_paths(paths);
            return true;
        }, false);
    m_files_page.add_controller(drop);

    update_undo_ui();
}

}  // namespace samson
