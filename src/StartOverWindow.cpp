// StartOverWindow (s019) -- see include/StartOverWindow.hpp.
#include "StartOverWindow.hpp"
#include "Log.hpp"
#include "originals/Originals.hpp"
#include "Registry.hpp"

#include <glibmm/markup.h>
#include <gtkmm/box.h>
#include <gtkmm/headerbar.h>

#include <sstream>

namespace samson {

namespace rs = originals::reset;

StartOverWindow::StartOverWindow()
    : m_head("startover.head"), m_body("startover.body"), m_warn("startover.warn"), m_words("startover.words"),
      m_cancel("startover.cancel"), m_go("startover.go") {
    set_name("startover.window");
    registry::add("startover.window", this);
    set_title("Start Over");
    set_modal(true);
    set_hide_on_close(true);
    set_resizable(false);
    set_default_size(520, -1);
    auto hb = Gtk::make_managed<Gtk::HeaderBar>();
    hb->set_show_title_buttons(false);
    set_titlebar(*hb);

    auto box = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 10);
    box->set_margin(18);
    m_head.set_markup("<span foreground='#e01b24' weight='bold' size='large'>⚠ Start Over -- this is destructive</span>\n"
                      "Everything Samson made is cleared: sealed files, kept originals, Samson Trash, archives in the "
                      "outbox, the catalog. It all goes to GNOME's Trash -- emptying that is for good.");
    m_head.set_wrap(true);
    m_head.set_xalign(0.0f);
    m_body.set_wrap(true);
    m_body.set_xalign(0.0f);
    m_warn.set_wrap(true);
    m_warn.set_xalign(0.0f);
    m_home.set_label("Also clear the copies in the second home (the USB drive)");
    m_home.set_name("startover.home");
    m_home.signal_toggled().connect([this] { look(); });
    m_words.set_placeholder_text(std::string("Type ") + rs::kConfirm + " to go ahead");
    m_words.signal_changed().connect([this] { update(); });

    auto buttons = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 8);
    buttons->set_halign(Gtk::Align::END);
    buttons->set_margin_top(6);
    m_cancel.set_label("Cancel");
    m_cancel.signal_clicked().connect([this] { set_visible(false); });
    m_go.set_label("Start Over…");
    m_go.add_css_class("destructive-action");
    m_go.signal_clicked().connect([this] {
        if (m_words.get_text() != rs::kConfirm || m_plan.empty()) return;
        const bool home = m_home.get_active();
        set_visible(false);
        if (go) go(home);
    });
    buttons->append(m_cancel);
    buttons->append(m_go);

    box->append(m_head);
    box->append(m_body);
    box->append(m_warn);
    box->append(m_home);
    box->append(m_words);
    box->append(*buttons);
    set_child(*box);
    set_default_widget(m_cancel);   // Enter never starts over
}

StartOverWindow::~StartOverWindow() { registry::remove(this); }

void StartOverWindow::open(Gtk::Window& parent) {
    set_transient_for(parent);
    m_home.set_active(false);
    m_words.set_text("");
    look();
    present();
    m_cancel.grab_focus();
}

void StartOverWindow::look() {
    m_plan = rs::plan(m_home.get_active(), originals::paths_now());
    // describe() writes its WARNING / locked lines too; the red ones go below.
    std::string body, warn;
    std::istringstream in(rs::describe(m_plan));
    for (std::string line; std::getline(in, line);) {
        if (line.rfind("WARNING", 0) == 0 || line.find("stay -- it is locked") != std::string::npos) warn += line + "\n";
        else body += line + "\n";
    }
    m_body.set_text(body);
    m_warn.set_markup(warn.empty() ? "" : "<span foreground='#e01b24' weight='bold'>" + Glib::Markup::escape_text(warn) + "</span>");
    m_warn.set_visible(!warn.empty());
    m_home.set_visible(originals::second_home().has_value());
    if (auto lg = log::get(log::Area::App))
        lg->info("start over: looked -- {} items, {} only here", m_plan.items.size(), m_plan.only_here);
    update();
}

void StartOverWindow::update() {
    const bool ok = m_words.get_text() == rs::kConfirm && !m_plan.empty();
    m_go.set_sensitive(ok);
    m_words.set_sensitive(!m_plan.empty());
}

}  // namespace samson
