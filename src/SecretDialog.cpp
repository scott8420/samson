#include "SecretDialog.hpp"
#include "Registry.hpp"

#include <gtkmm/box.h>
#include <gtkmm/headerbar.h>
#include <glibmm/markup.h>

namespace samson {

SecretDialog::SecretDialog()
    : m_title("secret.title"),
      m_prompt("secret.prompt"),
      m_entry("secret.entry"),
      m_error("secret.error"),
      m_ok("secret.ok"),
      m_cancel("secret.cancel") {
    set_name("secret.window");
    registry::add("secret.window", this);
    set_modal(true);
    set_hide_on_close(true);
    set_resizable(false);
    set_default_size(420, -1);
    auto hb = Gtk::make_managed<Gtk::HeaderBar>();
    hb->set_show_title_buttons(false);
    set_titlebar(*hb);

    auto box = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 10);
    box->set_margin(18);
    m_title.set_xalign(0.0f);
    m_prompt.set_xalign(0.0f);
    m_prompt.set_wrap(true);
    m_prompt.add_css_class("dim-label");
    m_entry.set_show_peek_icon(true);
    m_entry.set_hexpand(true);
    // gtkmm 4.10 does not wrap PasswordEntry's "activate"; Enter presses the
    // window's default button instead (set below).
    m_entry.property_activates_default() = true;
    m_error.set_xalign(0.0f);
    m_error.set_wrap(true);
    m_error.add_css_class("error");
    m_error.set_visible(false);

    auto buttons = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 8);
    buttons->set_halign(Gtk::Align::END);
    buttons->set_margin_top(6);
    m_cancel.set_label("Cancel");
    m_cancel.signal_clicked().connect(sigc::mem_fun(*this, &SecretDialog::cancel));
    m_ok.add_css_class("suggested-action");
    m_ok.signal_clicked().connect(sigc::mem_fun(*this, &SecretDialog::submit));
    buttons->append(m_cancel);
    buttons->append(m_ok);

    box->append(m_title);
    box->append(m_prompt);
    box->append(m_entry);
    box->append(m_error);
    box->append(*buttons);
    set_child(*box);
    set_default_widget(m_ok);
    signal_close_request().connect([this] { cancel(); return true; }, false);
}

SecretDialog::~SecretDialog() { registry::remove(this); }

void SecretDialog::ask(Gtk::Window& parent, const std::string& title, const std::string& prompt,
                       const std::string& ok_label, bool monospace,
                       std::function<void(std::string)> on_ok, std::function<void()> on_cancel) {
    m_on_ok = std::move(on_ok);
    m_on_cancel = std::move(on_cancel);
    m_busy = false;
    set_transient_for(parent);
    set_title(title);
    m_title.set_markup("<b>" + Glib::Markup::escape_text(title) + "</b>");
    m_prompt.set_text(prompt);
    m_ok.set_label(ok_label);
    m_entry.set_text("");
    if (monospace) m_entry.add_css_class("monospace");
    else           m_entry.remove_css_class("monospace");
    m_error.set_visible(false);
    m_ok.set_sensitive(true);
    present();
    m_entry.grab_focus();
}

void SecretDialog::submit() {
    if (m_busy || !m_on_ok) return;
    std::string text = m_entry.get_text();
    m_entry.set_text("");   // never keep it in the widget
    if (text.empty()) return;
    m_busy = true;
    m_ok.set_sensitive(false);
    // Call a COPY: the callback ends in done(), which clears m_on_ok -- and
    // clearing the std::function we are running inside would destroy its
    // captures mid-call (s005: the unlock's `then` vanished, a logged
    // fingerprint read freed memory). The copy lives to the end of the call.
    auto cb = m_on_ok;
    cb(std::move(text));   // the caller calls fail() or done()
}

void SecretDialog::fail(const std::string& why) {
    m_busy = false;
    m_ok.set_sensitive(true);
    m_error.set_text(why);
    m_error.set_visible(true);
    m_entry.grab_focus();
}

void SecretDialog::done() {
    m_busy = false;
    m_on_ok = nullptr;
    m_on_cancel = nullptr;
    set_visible(false);
}

void SecretDialog::cancel() {
    if (m_busy) return;
    auto cb = std::move(m_on_cancel);
    m_on_ok = nullptr;
    m_on_cancel = nullptr;
    set_visible(false);
    if (cb) cb();
}

}  // namespace samson
