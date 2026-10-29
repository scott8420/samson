#include "FidoPanel.hpp"
#include "Log.hpp"
#include "SecretDialog.hpp"
#include "vault/Error.hpp"

#include <glibmm/main.h>
#include <glibmm/markup.h>
#include <gtkmm/listbox.h>
#include <gtkmm/listboxrow.h>
#include <gtkmm/scrolledwindow.h>
#include <gtkmm/separator.h>

#include <cstring>

// FidoPanel.cpp -- see FidoPanel.hpp (M15 CP4, s020).

namespace samson {

namespace v = samson::vault;
namespace fd = samson::vault::fido;

namespace {
std::string esc(const std::string& s) { return Glib::Markup::escape_text(s); }
const char* kWarn = "<span foreground='#e5a50a'>●</span> ";
}  // namespace

FidoPanel::FidoPanel(Host host)
    : widgets::Box("keys.fido", Gtk::Orientation::VERTICAL, 6),
      m_host(std::move(host)),
      m_head("keys.fido.head"),
      m_note("keys.fido.note"),
      m_cards("keys.fido.cards", Gtk::Orientation::VERTICAL, 8) {}

FidoPanel::~FidoPanel() = default;

void FidoPanel::build() {
    set_margin_top(12);
    append(*Gtk::make_managed<Gtk::Separator>());
    m_head.set_xalign(0.0f);
    m_head.set_markup("<b>Security keys on websites (FIDO2)</b>");
    append(m_head);
    m_note.set_xalign(0.0f);
    m_note.set_wrap(true);
    m_note.add_css_class("dim-label");
    m_note.set_markup("<small>The same YubiKeys, as security keys and passkeys on websites. Their <b>FIDO2 PIN</b> is not "
                      "the PIV PIN Samson seals with -- a separate PIN on a separate part of the YubiKey (you may make "
                      "them the same).</small>");
    append(m_note);
    append(m_cards);
}

Gtk::Window* FidoPanel::window() { return dynamic_cast<Gtk::Window*>(get_root()); }

void FidoPanel::refresh() {
    while (auto* c = m_cards.get_first_child()) m_cards.remove(*c);
    if (!m_lib && m_lib_error.empty()) {
        try { m_lib = fd::Library::load(); }
        catch (const std::exception& e) { m_lib_error = e.what(); }
    }
    if (!m_lib) {
        auto l = Gtk::make_managed<Gtk::Label>();
        l->set_xalign(0.0f);
        l->set_wrap(true);
        l->set_markup(kWarn + esc(m_lib_error));
        m_cards.append(*l);
        return;
    }
    try { m_devices = m_lib->devices(); }
    catch (const std::exception& e) { m_devices.clear(); }
    std::vector<fd::Device> keys;
    for (const auto& d : m_devices) if (d.fido2) keys.push_back(d);
    if (auto lg = log::get(log::Area::Keys)) lg->info("fido2: {} key(s) plugged in", keys.size());
    if (keys.empty()) {
        auto l = Gtk::make_managed<Gtk::Label>("No YubiKey is plugged in -- plug one in, then Refresh.");
        l->set_xalign(0.0f);
        l->add_css_class("dim-label");
        m_cards.append(*l);
        return;
    }
    // Which keyring YubiKey is it? libfido2 does not see the PIV serial: with
    // one plugged in on each side, it is that one; else "YubiKey 1, 2".
    const auto plugged = m_host.plugged ? m_host.plugged() : std::vector<std::string>{};
    for (std::size_t i = 0; i < keys.size(); ++i) {
        const auto& d = keys[i];
        const std::string name = keys.size() == 1 && plugged.size() == 1 ? plugged[0]
                                 : keys.size() == 1                       ? std::string("YubiKey")
                                                                           : "YubiKey " + std::to_string(i + 1);
        auto card = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 4);
        card->add_css_class("card");
        card->set_margin(2);
        auto inner = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 4);
        inner->set_margin(10);
        auto title = Gtk::make_managed<Gtk::Label>();
        title->set_xalign(0.0f);
        title->set_markup("<b>" + esc(name) + "</b>  <span alpha='60%'>security key" +
                          (d.firmware.empty() ? std::string() : " · firmware " + esc(d.firmware)) + "</span>");
        inner->append(*title);
        auto pin = Gtk::make_managed<Gtk::Label>();
        pin->set_xalign(0.0f);
        pin->set_wrap(true);
        if (d.pin_set)
            pin->set_markup(widgets::ok_mark() + "FIDO2 PIN set" +
                            (d.retries >= 0 ? " (" + std::to_string(d.retries) + (d.retries == 1 ? " try" : " tries") + " left)" : std::string()));
        else
            pin->set_markup(std::string(kWarn) + "No FIDO2 PIN yet -- passkeys need one.");
        inner->append(*pin);
        auto pk = Gtk::make_managed<Gtk::Label>();
        pk->set_xalign(0.0f);
        pk->set_markup(!d.pin_set              ? std::string("<span alpha='60%'>Passkeys: none until it has a FIDO2 PIN</span>")
                       : d.passkeys_free >= 0 ? esc("Passkeys: room for " + std::to_string(d.passkeys_free) + " more")
                                              : std::string("<span alpha='60%'>Passkeys: Passkeys… counts them (FIDO2 PIN)</span>"));
        inner->append(*pk);
        auto row = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
        if (d.pin_set) {
            auto b = Gtk::make_managed<Gtk::Button>("Passkeys…");
            b->set_tooltip_text("The FIDO2 PIN, then: how many passkeys, and which websites -- matched to Passwords");
            b->signal_clicked().connect([this, d, name] { on_passkeys(d, name); });
            row->append(*b);
        } else {
            auto b = Gtk::make_managed<Gtk::Button>("Set FIDO2 PIN…");
            b->add_css_class("suggested-action");
            b->set_tooltip_text("A first FIDO2 PIN -- websites ask for it with passkeys");
            b->signal_clicked().connect([this, d, name] { on_set_pin(d, name); });
            row->append(*b);
        }
        inner->append(*row);
        card->append(*inner);
        m_cards.append(*card);
    }
}

void FidoPanel::on_passkeys(const fd::Device& d, const std::string& name) {
    auto* win = window();
    if (!win || !m_lib) return;
    if (!m_secret) m_secret = std::make_unique<SecretDialog>();
    m_secret->ask(*win, "FIDO2 PIN for " + name,
                  "The YubiKey's FIDO2 PIN -- not the PIV PIN Samson seals with.", "Show Passkeys", false,
                  [this, d, name](std::string pin) {
                      v::Secret s(reinterpret_cast<const std::uint8_t*>(pin.data()), pin.size());
                      std::memset(pin.data(), 0, pin.size());
                      try {
                          const auto pk = m_lib->passkeys(d.path, s);
                          m_secret->done();
                          if (auto lg = log::get(log::Area::Keys)) lg->info("fido2: {} passkey(s), {} site(s)", pk.used, pk.sites.size());
                          Glib::signal_idle().connect_once([this, name, pk] { show_passkeys(name, pk); refresh(); });
                      } catch (const v::Error& e) {
                          if (e.code() == v::Errc::Pin && std::string(e.what()).find("not accepted") != std::string::npos)
                              m_secret->fail(std::string(e.what()) + ".");
                          else { m_secret->done(); if (m_host.alert) m_host.alert("Passkeys could not be read", e.what()); refresh(); }
                      }
                  },
                  [] {});
}

void FidoPanel::on_set_pin(const fd::Device& d, const std::string& name) {
    auto* win = window();
    if (!win || !m_lib) return;
    if (!m_secret) m_secret = std::make_unique<SecretDialog>();
    m_secret->ask(*win, "A FIDO2 PIN for " + name,
                  "4 to 63 characters. Websites ask for it with passkeys; 8 wrong tries block it. It is not the PIV "
                  "PIN Samson seals with (you may make them the same).", "Next", false,
                  [this, d, name, win](std::string first) {
                      if (first.size() < 4 || first.size() > 63) {
                          std::memset(first.data(), 0, first.size());
                          m_secret->fail("4 to 63 characters, please.");
                          return;
                      }
                      auto p1 = std::make_shared<v::Secret>(reinterpret_cast<const std::uint8_t*>(first.data()), first.size());
                      std::memset(first.data(), 0, first.size());
                      m_secret->done();
                      Glib::signal_idle().connect_once([this, d, name, win, p1] {
                          m_secret->ask(*win, "The same FIDO2 PIN again", "Type it once more.", "Set PIN", false,
                                        [this, d, p1](std::string again) {
                                            const bool same = again.size() == p1->size() &&
                                                              std::memcmp(again.data(), p1->data(), again.size()) == 0;
                                            std::memset(again.data(), 0, again.size());
                                            if (!same) { m_secret->fail("The two did not match -- nothing was changed. Cancel and start again."); return; }
                                            try {
                                                m_lib->set_pin(d.path, *p1);
                                                p1->wipe();
                                                m_secret->done();
                                                if (auto lg = log::get(log::Area::Keys)) lg->info("fido2: a first PIN set");
                                                Glib::signal_idle().connect_once([this] { refresh(); });
                                            } catch (const std::exception& e) {
                                                p1->wipe();
                                                m_secret->done();
                                                if (m_host.alert) m_host.alert("The FIDO2 PIN was not set", e.what());
                                            }
                                        },
                                        [p1] { p1->wipe(); });
                      });
                  },
                  [] {});
}

void FidoPanel::show_passkeys(const std::string& name, const fd::Passkeys& pk) {
    auto* parent = window();
    m_list_win = std::make_unique<Gtk::Window>();
    auto& w = *m_list_win;
    w.set_name("keys.fido.passkeys");
    w.set_title("Passkeys on " + name);
    w.set_default_size(520, 420);
    w.set_modal(true);
    if (parent) w.set_transient_for(*parent);
    auto box = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 8);
    box->set_margin(14);
    auto head = Gtk::make_managed<Gtk::Label>();
    head->set_xalign(0.0f);
    head->set_wrap(true);
    head->set_markup("<big><b>" + esc(std::to_string(pk.used) + (pk.used == 1 ? " passkey" : " passkeys")) + "</b></big>  " +
                     esc("on " + name + " -- room for " + std::to_string(pk.free) + " more"));
    box->append(*head);
    auto list = Gtk::make_managed<Gtk::ListBox>();
    list->set_selection_mode(Gtk::SelectionMode::NONE);
    list->add_css_class("boxed-list");
    for (const auto& s : pk.sites) {
        auto row = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 8);
        row->set_margin(8);
        auto text = Gtk::make_managed<Gtk::Label>();
        text->set_xalign(0.0f);
        text->set_hexpand(true);
        text->set_wrap(true);
        const std::string login = m_host.login_for ? m_host.login_for(s.id) : "";
        std::string t = "<b>" + esc(s.id) + "</b>" + (s.name.empty() || s.name == s.id ? "" : "  <span alpha='60%'>" + esc(s.name) + "</span>");
        t += login.empty() ? "\n<small><span alpha='60%'>No login for it in Passwords (or Passwords are locked)</span></small>"
                           : "\n<small>In Passwords: " + esc(login) + "</small>";
        text->set_markup(t);
        row->append(*text);
        const bool known = name.rfind("YubiKey", 0) != 0;   // a keyring label, not "YubiKey" / "YubiKey 2"
        if (!login.empty() && m_host.mark && !known) {
            auto b = Gtk::make_managed<Gtk::Button>("Mark as Passkey");
            b->set_sensitive(false);
            b->set_tooltip_text("Plug in ONE YubiKey at a time (then Refresh) so Samson knows which one this is");
            b->set_valign(Gtk::Align::CENTER);
            row->append(*b);
        }
        if (!login.empty() && m_host.mark && known) {
            auto b = Gtk::make_managed<Gtk::Button>("Mark as Passkey");
            b->set_tooltip_text("In Passwords: \"" + login + "\" -> Passkey on a YubiKey, " + name + " ticked (Ctrl+Z there undoes it)");
            b->set_valign(Gtk::Align::CENTER);
            const std::string site = s.id;
            b->signal_clicked().connect([this, b, site, name] {
                const std::string why = m_host.mark(site, name);
                if (why.empty()) { b->set_label("Marked ✓"); b->set_sensitive(false); }
                else if (m_host.alert) m_host.alert("Not marked", why);
            });
            row->append(*b);
        }
        list->append(*row);
    }
    if (pk.sites.empty()) {
        auto l = Gtk::make_managed<Gtk::Label>("No passkeys on this YubiKey yet.");
        l->add_css_class("dim-label");
        l->set_margin(12);
        list->append(*l);
    }
    auto scroll = Gtk::make_managed<Gtk::ScrolledWindow>();
    scroll->set_child(*list);
    scroll->set_vexpand(true);
    box->append(*scroll);
    auto close = Gtk::make_managed<Gtk::Button>("Close");
    close->set_halign(Gtk::Align::END);
    close->signal_clicked().connect([this] { if (m_list_win) m_list_win->set_visible(false); });
    box->append(*close);
    w.set_child(*box);
    w.present();
}

}  // namespace samson
