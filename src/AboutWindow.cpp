#include "AboutWindow.hpp"
#include "widgets/Widgets.hpp"
#include "Registry.hpp"

#include <gtkmm/box.h>
#include <gtkmm/grid.h>
#include <gtkmm/headerbar.h>
#include <gtkmm/enums.h>
#include <gtkmm/scrolledwindow.h>
#include <gtkmm/separator.h>
#include <gtkmm/stack.h>
#include <gtkmm/stackswitcher.h>

#include <archive.h>
#include <glib.h>
#include <glibmm/markup.h>
#include <gtk/gtk.h>
#include <openssl/crypto.h>
#include <spdlog/version.h>
#include <sqlite3.h>

#include <string>
#include <vector>

namespace samson {

AboutWindow::AboutWindow(Gtk::Window& parent) {
    set_name("shell.about");
    registry::add("shell.about", this);

    set_title("About Samson");
    set_modal(true);
    set_resizable(false);
    set_default_size(500, 560);
    set_transient_for(parent);
    set_hide_on_close(true);   // singleton: X hides, never destructs mid-session

    // Raw Gtk::HeaderBar, matching Shell's headerbar (Samson doesn't wrap it --
    // widen on demand, and nothing addresses it).
    auto* hb = Gtk::make_managed<Gtk::HeaderBar>();
    hb->set_show_title_buttons(true);
    set_titlebar(*hb);

    // s015 (Scott, 17:37): credits and what Samson is built on, on a tab of
    // its own. About | Credits in the title bar.
    auto* stack = Gtk::make_managed<Gtk::Stack>();
    stack->set_name("shell.about.stack");
    stack->set_transition_type(Gtk::StackTransitionType::CROSSFADE);
    auto* tabs = Gtk::make_managed<Gtk::StackSwitcher>();
    tabs->set_name("shell.about.tabs");
    tabs->set_stack(*stack);
    hb->set_title_widget(*tabs);

    auto* page = Gtk::make_managed<widgets::Box>(
        widgets::unregistered, "shell.about.page", Gtk::Orientation::VERTICAL);
    page->set_spacing(10);
    page->set_margin(24);
    page->set_halign(Gtk::Align::CENTER);
    page->set_valign(Gtk::Align::CENTER);

    // Hero logo: Scott's art in full (s007), from the gresource bundle. The
    // header button keeps the symbolic version (theme-coloured).
    auto* logo = Gtk::make_managed<widgets::Image>(widgets::unregistered, "shell.about.logo");
    logo->set_from_icon_name("samson-logo");
    logo->set_pixel_size(128);
    page->append(*logo);

    auto* name = Gtk::make_managed<widgets::Label>(widgets::unregistered, "shell.about.name");
    name->set_markup("<span size='xx-large' weight='bold'>Samson</span>");
    page->append(*name);

    auto* tagline = Gtk::make_managed<widgets::Label>(
        widgets::unregistered, "shell.about.tagline", "Files, archives and containers -- sealed by YubiKey.");
    tagline->add_css_class("dim-label");
    page->append(*tagline);

    // The window labels itself with the paradigms it embodies -- honest for a
    // seed (self-documenting), where a product About box would carry chrome.
    auto* note = Gtk::make_managed<widgets::Label>(widgets::unregistered, "shell.about.note");
    note->set_wrap(true);
    note->set_justify(Gtk::Justification::CENTER);
    note->set_max_width_chars(42);
    note->set_margin_top(6);
    note->add_css_class("dim-label");
    note->set_markup(
        "Personal build, not for distribution. "
        "Grown from the Cairn starter.");
    page->append(*note);

    auto* close_btn = Gtk::make_managed<widgets::Button>(
        widgets::unregistered, "shell.about.close", "Close");
    close_btn->add_css_class("suggested-action");
    close_btn->set_halign(Gtk::Align::CENTER);
    close_btn->set_margin_top(8);
    close_btn->signal_clicked().connect([this]() { close(); });
    page->append(*close_btn);

    stack->add(*page, "about", "About");
    stack->add(credits_page(), "credits", "Credits");
    set_child(*stack);
}

namespace {

std::string esc(const std::string& s) { return Glib::Markup::escape_text(s); }

std::string ver(int a, int b, int c) {
    return std::to_string(a) + "." + std::to_string(b) + "." + std::to_string(c);
}

struct Credit {
    std::string name, what, licence, version;
};

}  // namespace

Gtk::Widget& AboutWindow::credits_page() {
    auto* box = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 4);
    box->set_margin(20);

    auto heading = [box](const std::string& t, bool first = false) {
        auto* l = Gtk::make_managed<Gtk::Label>();
        l->set_markup("<b>" + esc(t) + "</b>");
        l->set_xalign(0.0f);
        l->set_margin_top(first ? 0 : 14);
        l->set_margin_bottom(4);
        box->append(*l);
    };
    // One row: the name (and version) on the left, the licence dim on the
    // right; what it does for Samson on a dim line under it.
    auto rows = [box](const std::vector<Credit>& cs) {
        auto* g = Gtk::make_managed<Gtk::Grid>();
        g->set_column_spacing(12);
        g->set_row_spacing(1);
        int r = 0;
        for (const auto& c : cs) {
            auto* n = Gtk::make_managed<Gtk::Label>();
            n->set_markup(esc(c.name) + (c.version.empty() ? "" : "  <span alpha='55%'>" + esc(c.version) + "</span>"));
            n->set_xalign(0.0f);
            n->set_hexpand(true);
            n->set_margin_top(r ? 6 : 0);
            auto* lic = Gtk::make_managed<Gtk::Label>(c.licence);
            lic->set_xalign(1.0f);
            lic->add_css_class("dim-label");
            lic->set_margin_top(r ? 6 : 0);
            g->attach(*n, 0, r);
            g->attach(*lic, 1, r);
            ++r;
            if (!c.what.empty()) {
                auto* w = Gtk::make_managed<Gtk::Label>(c.what);
                w->set_xalign(0.0f);
                w->set_wrap(true);
                w->set_max_width_chars(52);
                w->add_css_class("dim-label");
                w->add_css_class("caption");
                g->attach(*w, 0, r, 2, 1);
                ++r;
            }
        }
        box->append(*g);
    };

    heading("Made by", true);
    rows({{"Scott", "the idea, the design, and the logo art", "", ""},
          {"Claude (Anthropic)", "wrote the code with Scott, session by session", "", ""},
          {"The Cairn starter", "the gtkmm app Samson grew from", "", ""}});

    heading("Built on");
    rows({{"GTK 4 + gtkmm", "the window", "LGPL-2.1+",
           ver(static_cast<int>(gtk_get_major_version()), static_cast<int>(gtk_get_minor_version()),
               static_cast<int>(gtk_get_micro_version()))},
          {"GLib / GIO", "D-Bus (udisks, notifications, the tile), files, settings", "LGPL-2.1+",
           ver(static_cast<int>(glib_major_version), static_cast<int>(glib_minor_version), static_cast<int>(glib_micro_version))},
          {"OpenSSL", "every cipher, key exchange and hash (AES-GCM, P-256 ECDH, HKDF, SHA-256)", "Apache-2.0",
           OpenSSL_version_num() ? std::string(OpenSSL_version(OPENSSL_VERSION_STRING)) : std::string()},
          {"libcryptsetup", "LUKS2 containers", "LGPL-2.1+", ""},
          {"libarchive", "folders and archives bundled as tar.zst", "BSD-2-Clause", ver(archive_version_number() / 1000000, archive_version_number() / 1000 % 1000, archive_version_number() % 1000)},
          {"Zstandard", "compression, through libarchive", "BSD-3-Clause", ""},
          {"SQLite", "the catalog and your passwords (only ever opened in memory)", "Public domain", sqlite3_libversion()},
          {"libsecret", "the catalog and passwords leases kept in GNOME Keyring", "LGPL-2.1+", ""},
          {"2fa.directory", "which websites take a security key (a snapshot, in the source)", "MIT", "2026-10-28"},
          {"spdlog", "the logs (counts, never secrets)", "MIT", ver(SPDLOG_VER_MAJOR, SPDLOG_VER_MINOR, SPDLOG_VER_PATCH)},
          {"nlohmann/json", "settings, lists, catalog entries (in the source)", "MIT", "3.11.3"},
          {"pkcs11.h from p11-kit", "the PKCS#11 interface (in the source)", "Permissive", ""}});

    heading("Works with");
    rows({{"YubiKey PIV: libykpiv + ykcs11", "your keys -- loaded when a key is used", "BSD-2-Clause", ""},
          {"pcsc-lite (pcscd)", "talks to the YubiKey", "BSD-3-Clause", ""},
          {"udisks2", "attaches, unlocks and mounts containers without root", "GPL-2.0+", ""},
          {"systemd", "runs samsond, the hot folder", "LGPL-2.1+", ""},
          {"GNOME Shell", "the quick-settings tile", "GPL-2.0+", ""},
          {"Adwaita icons", "the icons", "LGPL-3 / CC-BY-SA-3.0", ""}});

    auto* note = Gtk::make_managed<Gtk::Label>(
        "Versions shown are the ones running now. Each project's own licence governs it; "
        "Samson is a personal build, not distributed.");
    note->set_wrap(true);
    note->set_max_width_chars(56);
    note->set_xalign(0.0f);
    note->set_margin_top(16);
    note->add_css_class("dim-label");
    note->add_css_class("caption");
    box->append(*note);

    auto* scroll = Gtk::make_managed<Gtk::ScrolledWindow>();
    scroll->set_name("shell.about.credits");
    scroll->set_policy(Gtk::PolicyType::NEVER, Gtk::PolicyType::AUTOMATIC);
    scroll->set_child(*box);
    scroll->set_vexpand(true);
    return *scroll;
}

AboutWindow::~AboutWindow() {
    registry::remove(this);
}

}  // namespace samson
