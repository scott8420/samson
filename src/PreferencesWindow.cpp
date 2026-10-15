#include "PreferencesWindow.hpp"
#include "Appearance.hpp"
#include "Log.hpp"
#include "Theme.hpp"
#include "Registry.hpp"
#include "originals/Originals.hpp"
#include "container/Container.hpp"
#include "widgets/Widgets.hpp"

#include <giomm/file.h>
#include <glibmm/markup.h>
#include <glibmm/spawn.h>
#include <gtkmm/adjustment.h>
#include <gtkmm/alertdialog.h>
#include <gtkmm/button.h>
#include <gtkmm/colordialog.h>
#include <gtkmm/colordialogbutton.h>
#include <gtkmm/dropdown.h>
#include <gtkmm/filedialog.h>
#include <gtkmm/headerbar.h>
#include <gtkmm/scrolledwindow.h>
#include <gtkmm/separator.h>
#include <gtkmm/spinbutton.h>
#include <gtkmm/stacksidebar.h>
#include <gtkmm/stringlist.h>
#include <gtkmm/switch.h>

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>

namespace samson {

namespace fs = std::filesystem;
using prefs::Settings;

namespace {

std::string tilde(const fs::path& p) {
    const std::string h = prefs::home_dir().string(), s = p.string();
    if (!h.empty() && h != "/" && s.rfind(h + "/", 0) == 0) return "~" + s.substr(h.size());
    return s.empty() ? std::string("--") : s;
}

std::string hex(const Gdk::RGBA& c) {
    auto b = [](double v) { return static_cast<int>(v < 0 ? 0 : v > 1 ? 255 : v * 255.0 + 0.5); };
    char buf[8];
    std::snprintf(buf, sizeof buf, "#%02x%02x%02x", b(c.get_red()), b(c.get_green()), b(c.get_blue()));
    return buf;
}

bool has_files(const fs::path& d) {
    std::error_code ec;
    return fs::is_directory(d, ec) && fs::directory_iterator(d, ec) != fs::directory_iterator();
}

bool inside(const fs::path& a, const fs::path& b) {   // a is b or under it
    std::error_code ec;
    const auto x = fs::weakly_canonical(a, ec).string(), y = fs::weakly_canonical(b, ec).string();
    return x == y || x.rfind(y + "/", 0) == 0;
}

// One rename, same drive only -- nothing copied, nothing half-moved.
std::string move_dir(const fs::path& from, const fs::path& to) {
    std::error_code ec;
    if (inside(to, from) || inside(from, to)) return "the new place cannot be inside the old one (or the other way round)";
    if (fs::exists(to, ec)) {
        if (has_files(to)) return tilde(to) + " already has files in it -- pick an empty or new folder";
        fs::remove(to, ec);
    }
    fs::create_directories(to.parent_path(), ec);
    if (::rename(from.c_str(), to.c_str()) != 0) {
        if (errno == EXDEV)
            return "that is on another drive -- Samson moves only within one drive. Move the folder yourself "
                   "(Files), then pick it here with Just Use the New Place.";
        return std::string("could not move it: ") + std::strerror(errno);
    }
    return "";
}

}  // namespace

PreferencesWindow::PreferencesWindow(Gtk::Window& parent, Host host) : m_host(std::move(host)) {
    set_name("shell.prefs");
    registry::add("shell.prefs", this);
    set_title("Preferences");
    set_modal(false);
    set_default_size(840, 600);
    set_transient_for(parent);
    set_hide_on_close(true);
    auto* hb = Gtk::make_managed<Gtk::HeaderBar>();
    hb->set_show_title_buttons(true);
    set_titlebar(*hb);
    m_s = prefs::load();

    auto* side = Gtk::make_managed<Gtk::StackSidebar>();
    side->set_stack(m_stack);
    side->set_size_request(170, -1);
    side->add_css_class("prefs-sidebar");
    m_stack.set_transition_type(Gtk::StackTransitionType::CROSSFADE);
    m_stack.set_hexpand(true);
    m_stack.set_vexpand(true);
    auto* body = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL);
    body->append(*side);
    body->append(*Gtk::make_managed<Gtk::Separator>(Gtk::Orientation::VERTICAL));
    auto* right = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL);
    right->append(m_stack);
    m_status.set_xalign(0.0f);
    m_status.set_wrap(true);
    m_status.set_margin_start(24);
    m_status.set_margin_end(24);
    m_status.set_margin_bottom(12);
    m_status.set_visible(false);
    right->append(m_status);
    body->append(*right);
    set_child(*body);

    // ── Paths ────────────────────────────────────────────────────────────────
    {
        auto* p = page("paths", "Paths", "folder-symbolic");
        auto* g = group(*p, "Where Samson keeps things",
                        "A folder that holds files asks first: move them along (same drive), or start fresh there.");
        path_row(*g, "Samson folder", "seal, sealed, seal-done -- the hot folder lives here", &Settings::samson_dir,
                 [] { return tilde(prefs::samson_dir()); });
        path_row(*g, "Catalog", "the sealed list of everything sealed", &Settings::catalog_dir,
                 [] { return tilde(prefs::catalog_dir()); });
        path_row(*g, "New containers", "where New Container… starts", &Settings::containers_dir,
                 [] { return tilde(prefs::containers_dir()); });
        path_row(*g, "Archive outbox", "a new archive profile's outbox", &Settings::outbox_dir,
                 [] { return tilde(prefs::outbox_dir()); });
        auto* g2 = group(*p, "The second home",
                         "A copy of everything sealed -- another drive or a backup folder. An original is removed "
                         "only once its sealed file is there too.");
        second_home_row(*g2);
        auto* g3 = group(*p, "Fixed");
        auto ram = Gtk::make_managed<Gtk::Label>();
        const char* rt = std::getenv("XDG_RUNTIME_DIR");
        ram->set_text(rt && *rt ? std::string(rt) + "/samson/open" : std::string("(no RAM folder)"));
        ram->add_css_class("prefs-path");
        ram->set_xalign(0.0f);
        ram->set_ellipsize(Pango::EllipsizeMode::MIDDLE);
        auto* none1 = Gtk::make_managed<Gtk::Box>();
        row(*g3, "Opened files", "in RAM -- gone at logout, never on the disk (not a setting, on purpose)", *none1, ram);
        auto sf = Gtk::make_managed<Gtk::Label>(tilde(prefs::file()));
        sf->add_css_class("prefs-path");
        sf->set_xalign(0.0f);
        sf->set_selectable(true);
        auto* none2 = Gtk::make_managed<Gtk::Box>();
        row(*g3, "These settings", "one file, read by the window, the hot folder and samson-cli", *none2, sf);
    }

    // ── Sealing ──────────────────────────────────────────────────────────────
    {
        auto* p = page("sealing", "Sealing", "changes-prevent-symbolic");
        auto* g = group(*p, "Every seal");
        auto* prove = Gtk::make_managed<Gtk::Switch>();
        prove->set_valign(Gtk::Align::CENTER);
        prove->set_name("prefs.prove");
        prove->property_active().signal_changed().connect(
            [this, prove] { if (!m_loading) save([&](Settings& s) { s.prove_window_seals = prove->get_active(); }); });
        m_refresh.push_back([this, prove] { prove->set_active(m_s.prove_window_seals); });
        row(*g, "Check each seal on Seal & Open", "read it back and compare -- as the hot folder always does (slower)", *prove);
        auto* g2 = group(*p, "The hot folder");
        auto* settle = Gtk::make_managed<Gtk::SpinButton>(Gtk::Adjustment::create(3, 1, 600, 1, 10));
        settle->set_valign(Gtk::Align::CENTER);
        settle->signal_value_changed().connect(
            [this, settle] { if (!m_loading) save([&](Settings& s) { s.settle_seconds = settle->get_value_as_int(); }); });
        m_refresh.push_back([this, settle] { settle->set_value(m_s.settle_seconds); });
        row(*g2, "Wait before sealing (seconds)", "a dropped file must stop changing this long -- longer for slow downloads", *settle);
        auto* note = Gtk::make_managed<Gtk::Switch>();
        note->set_valign(Gtk::Align::CENTER);
        auto* names = Gtk::make_managed<Gtk::Switch>();
        names->set_valign(Gtk::Align::CENTER);
        note->property_active().signal_changed().connect([this, note, names] {
            names->set_sensitive(note->get_active());
            if (!m_loading) save([&](Settings& s) { s.notify = note->get_active(); });
        });
        names->property_active().signal_changed().connect(
            [this, names] { if (!m_loading) save([&](Settings& s) { s.notify_names = names->get_active(); }); });
        m_refresh.push_back([this, note, names] {
            note->set_active(m_s.notify);
            names->set_active(m_s.notify_names);
            names->set_sensitive(m_s.notify);
        });
        row(*g2, "Notify after a seal", "hot folder and right-click Seal (a failure always says so)", *note);
        row(*g2, "Name the files in it", "off: only how many", *names);
    }

    // ── Containers ───────────────────────────────────────────────────────────
    {
        auto* p = page("containers", "Containers", "drive-harddisk-symbolic");
        auto* g = group(*p, "Locking", "An open container is readable by anything running as you.");
        auto* quit = Gtk::make_managed<Gtk::Switch>();
        quit->set_valign(Gtk::Align::CENTER);
        quit->property_active().signal_changed().connect(
            [this, quit] { if (!m_loading) save([&](Settings& s) { s.lock_on_quit = quit->get_active(); }); });
        m_refresh.push_back([this, quit] { quit->set_active(m_s.lock_on_quit); });
        row(*g, "Lock when Samson quits", "off: they stay open after the window closes (as VeraCrypt does)", *quit);
        auto* scr = Gtk::make_managed<Gtk::Switch>();
        scr->set_valign(Gtk::Align::CENTER);
        scr->property_active().signal_changed().connect(
            [this, scr] { if (!m_loading) save([&](Settings& s) { s.lock_on_screen_lock = scr->get_active(); }); });
        m_refresh.push_back([this, scr] { scr->set_active(m_s.lock_on_screen_lock); });
        row(*g, "Lock when the screen locks", "", *scr);
    }

    // ── Catalog & Health ─────────────────────────────────────────────────────
    {
        auto* p = page("catalog", "Catalog & Health", "system-search-symbolic");
        auto* g = group(*p, "Catalog");
        auto* len = Gtk::make_managed<Gtk::DropDown>(Gtk::StringList::create({"a day", "a week", "a month"}));
        len->set_valign(Gtk::Align::CENTER);
        len->property_selected().signal_changed().connect([this, len] {
            if (m_loading) return;
            const auto i = len->get_selected();
            save([&](Settings& s) { s.lease = i == 0 ? "day" : i == 2 ? "month" : "week"; });
        });
        m_refresh.push_back([this, len] { len->set_selected(m_s.lease == "day" ? 0 : m_s.lease == "month" ? 2 : 1); });
        row(*g, "Unlock for", "the choice the Catalog page starts with", *len);
        auto* g2 = group(*p, "Health");
        auto* due = Gtk::make_managed<Gtk::SpinButton>(Gtk::Adjustment::create(30, 1, 3650, 1, 7));
        due->set_valign(Gtk::Align::CENTER);
        due->signal_value_changed().connect([this, due] {
            if (!m_loading) save([&](Settings& s) { s.due_days = due->get_value_as_int(); }, true);
        });
        m_refresh.push_back([this, due] { due->set_value(m_s.due_days); });
        row(*g2, "Due for a check after (days)", "not checked this long -> amber", *due);
        // s016 (M10 CP4): the monthly spot check.
        auto* every = Gtk::make_managed<Gtk::SpinButton>(Gtk::Adjustment::create(30, 0, 3650, 1, 7));
        every->set_name("prefs.spot_days");
        every->set_valign(Gtk::Align::CENTER);
        every->signal_value_changed().connect([this, every] {
            if (!m_loading) save([&](Settings& s) { s.spot_days = every->get_value_as_int(); }, true);
        });
        m_refresh.push_back([this, every] { every->set_value(m_s.spot_days); });
        row(*g2, "Spot check every (days)", "a reminder once it is due; 0 = never remind", *every);
        auto* many = Gtk::make_managed<Gtk::SpinButton>(Gtk::Adjustment::create(5, 1, 50, 1, 5));
        many->set_name("prefs.spot_count");
        many->set_valign(Gtk::Align::CENTER);
        many->signal_value_changed().connect([this, many] {
            if (!m_loading) save([&](Settings& s) { s.spot_count = many->get_value_as_int(); }, true);
        });
        m_refresh.push_back([this, many] { many->set_value(m_s.spot_count); });
        row(*g2, "Things in a spot check", "read through with one PIN and a touch", *many);
    }

    // ── Originals (s014, M10 CP3a) ───────────────────────────────────────────
    {
        auto* p = page("originals", "Originals", "user-trash-symbolic");
        // s015 (M10 CP3b, Scott: "originals in a container").
        auto* g0 = group(*p, "Where kept originals live",
                         "In a container, seal-done and Samson Trash are locked away with it. While it is locked, a "
                         "newly sealed original waits (hidden) and is filed the next time it is open.");
        auto names = Gtk::StringList::create({});
        auto files = std::make_shared<std::vector<std::string>>();
        auto* in = Gtk::make_managed<Gtk::DropDown>(names);
        in->set_valign(Gtk::Align::CENTER);
        in->set_name("prefs.originals_container");
        in->property_selected().signal_changed().connect([this, in, files] {
            if (m_loading) return;
            const auto i = in->get_selected();
            const std::string f = i > 0 && i <= files->size() ? (*files)[i - 1] : std::string();
            save([&](Settings& s) { s.originals_container = f; });
            if (f.empty()) { status("Kept originals stay in the Samson folder (seal-done)."); return; }
            const auto hp = originals::paths_now();
            const auto older = originals::older_count(hp);
            status("Kept originals now live in " + originals::box_name(hp) +
                   (hp.locked ? " -- it is locked: new originals wait until it is open." : ".") +
                   (older ? " " + std::to_string(older) + " older item(s) in " + tilde(hp.root) +
                                " move in with File Them on the Trash page."
                          : std::string()));
        });
        m_refresh.push_back([this, in, names, files] {
            files->clear();
            std::vector<Glib::ustring> rows{"The Samson folder (no container)"};
            guint pick = 0;
            try {
                const auto list = container::List::load(container::List::default_path());   // a local: files() is a member
                for (const auto& f : list.files()) {
                    files->push_back(f.string());
                    rows.push_back(f.stem().string() + "  (" + tilde(f) + ")");
                    if (f.string() == m_s.originals_container) pick = static_cast<guint>(files->size());
                }
            } catch (...) {}
            if (!m_s.originals_container.empty() && !pick) {   // named, but no longer on the Containers page
                files->push_back(m_s.originals_container);
                rows.push_back(fs::path(m_s.originals_container).stem().string() + "  (not listed)");
                pick = static_cast<guint>(files->size());
            }
            names->splice(0, names->get_n_items(), rows);
            in->set_selected(pick);
        });
        row(*g0, "Keep originals in", "a container from the Containers page (New Container… makes one)", *in);
        auto* g = group(*p, "After every check passes",
                        "An original goes only when it is unchanged since it was sealed, a Deep Check passed, and the "
                        "second home holds a copy of the sealed file.");
        auto* au = Gtk::make_managed<Gtk::Switch>();
        au->set_valign(Gtk::Align::CENTER);
        au->set_name("prefs.auto_trash");
        au->property_active().signal_changed().connect(
            [this, au] { if (!m_loading) save([&](Settings& s) { s.auto_trash = au->get_active(); }); });
        m_refresh.push_back([this, au] { au->set_active(m_s.auto_trash); });
        row(*g, "Move it to Samson Trash by itself", "right after a Deep Check passes (off: samson-cli originals clean)", *au);
        auto* days = Gtk::make_managed<Gtk::SpinButton>(Gtk::Adjustment::create(0, 0, 3650, 1, 30));
        days->set_valign(Gtk::Align::CENTER);
        days->signal_value_changed().connect(
            [this, days] { if (!m_loading) save([&](Settings& s) { s.empty_trash_days = days->get_value_as_int(); }, true); });
        m_refresh.push_back([this, days] { days->set_value(m_s.empty_trash_days); });
        row(*g, "Empty Samson Trash after (days)", "0 = never -- only when you say so", *days);
        auto* g2 = group(*p, "The second home");
        auto* mir = Gtk::make_managed<Gtk::Switch>();
        mir->set_valign(Gtk::Align::CENTER);
        mir->property_active().signal_changed().connect(
            [this, mir] { if (!m_loading) save([&](Settings& s) { s.mirror_after_seal = mir->get_active(); }); });
        m_refresh.push_back([this, mir] { mir->set_active(m_s.mirror_after_seal); });
        row(*g2, "Copy each new seal there", "after a hot-folder or right-click seal, when the second home is plugged in", *mir);
    }

    // ── Appearance ───────────────────────────────────────────────────────────
    {
        auto* p = page("appearance", "Appearance", "applications-graphics-symbolic");
        auto* g = group(*p, "Style");
        auto* style = Gtk::make_managed<Gtk::DropDown>(Gtk::StringList::create({"Follow GNOME", "Light", "Dark"}));
        style->set_valign(Gtk::Align::CENTER);
        style->set_name("prefs.style");
        style->property_selected().signal_changed().connect([this, style] {
            if (m_loading) return;
            const auto i = style->get_selected();
            save([&](Settings& s) { s.style = i == 1 ? "light" : i == 2 ? "dark" : "system"; }, true);
        });
        m_refresh.push_back([this, style] { style->set_selected(m_s.style == "light" ? 1 : m_s.style == "dark" ? 2 : 0); });
        row(*g, "Light or dark", "", *style);
        auto* cards = Gtk::make_managed<Gtk::DropDown>(Gtk::StringList::create({"Roomy", "Compact"}));
        cards->set_valign(Gtk::Align::CENTER);
        cards->property_selected().signal_changed().connect([this, cards] {
            if (!m_loading) save([&](Settings& s) { s.cards = cards->get_selected() == 1 ? "compact" : "roomy"; }, true);
        });
        m_refresh.push_back([this, cards] { cards->set_selected(m_s.cards == "compact" ? 1 : 0); });
        row(*g, "Cards", "", *cards);

        // A colour button + its "back to the default" button.
        auto colour = [this](Gtk::Box& grp, const std::string& title, const std::string& sub,
                             std::function<std::string(const Settings&)> get, std::function<void(Settings&, const std::string&)> set,
                             const std::string& reset_label, std::function<std::string()> fallback) {
            auto* box = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
            auto dlg = Gtk::ColorDialog::create();
            dlg->set_with_alpha(false);
            auto* btn = Gtk::make_managed<Gtk::ColorDialogButton>(dlg);
            btn->set_valign(Gtk::Align::CENTER);
            auto* rst = Gtk::make_managed<Gtk::Button>(reset_label);
            rst->set_valign(Gtk::Align::CENTER);
            rst->add_css_class("flat");
            btn->property_rgba().signal_changed().connect([this, btn, set] {
                if (!m_loading) save([&](Settings& s) { set(s, hex(btn->get_rgba())); }, true);
            });
            rst->signal_clicked().connect([this, set] { save([&](Settings& s) { set(s, ""); }, true); reload(); });
            m_refresh.push_back([this, btn, rst, get, fallback] {
                const std::string v = get(m_s);
                btn->set_rgba(Gdk::RGBA(v.empty() ? fallback() : v));
                rst->set_sensitive(!v.empty());
            });
            box->append(*btn);
            box->append(*rst);
            row(grp, title, sub, *box);
        };
        auto accent_now = [] { return theme::desktop_accent(); };
        auto* g2 = group(*p, "Colours", "Changes show at once.");
        colour(*g2, "Accent", "selections, buttons, the picked card -- Follow GNOME uses GNOME's own",
               [](const Settings& s) { return s.accent; }, [](Settings& s, const std::string& v) { s.accent = v; },
               "Follow GNOME", accent_now);
        auto* g3 = group(*p, "Icon colours", "The tiles on the cards and the sidebar icons. Reset follows the accent.");
        for (const auto& [kind, label] : prefs::tile_kinds()) {
            const std::string k = kind;
            colour(*g3, label, "",
                   [k](const Settings& s) { auto it = s.tiles.find(k); return it == s.tiles.end() ? std::string() : it->second; },
                   [k](Settings& s, const std::string& v) { if (v.empty()) s.tiles.erase(k); else s.tiles[k] = v; },
                   "Reset", [this] { return m_s.accent.empty() ? theme::desktop_accent() : m_s.accent; });
        }
        auto* g4 = group(*p, "Status dots");
        const Settings d = prefs::defaults();
        colour(*g4, "Fine", "open, plugged in, checked", [](const Settings& s) { return s.dot_on == prefs::defaults().dot_on ? std::string() : s.dot_on; },
               [d](Settings& s, const std::string& v) { s.dot_on = v.empty() ? d.dot_on : v; }, "Reset", [d] { return d.dot_on; });
        colour(*g4, "Needs a look", "due, not plugged in", [](const Settings& s) { return s.dot_warn == prefs::defaults().dot_warn ? std::string() : s.dot_warn; },
               [d](Settings& s, const std::string& v) { s.dot_warn = v.empty() ? d.dot_warn : v; }, "Reset", [d] { return d.dot_warn; });
        colour(*g4, "A problem", "and error lines", [](const Settings& s) { return s.dot_bad == prefs::defaults().dot_bad ? std::string() : s.dot_bad; },
               [d](Settings& s, const std::string& v) { s.dot_bad = v.empty() ? d.dot_bad : v; }, "Reset", [d] { return d.dot_bad; });
    }

    reload();
}

PreferencesWindow::~PreferencesWindow() { registry::remove(this); }

void PreferencesWindow::reload() {
    m_loading = true;
    m_s = prefs::load();
    for (auto& f : m_refresh) f();
    m_loading = false;
}

Gtk::Box* PreferencesWindow::page(const std::string& name, const std::string& title, const std::string& icon) {
    auto* sc = Gtk::make_managed<Gtk::ScrolledWindow>();
    sc->set_policy(Gtk::PolicyType::NEVER, Gtk::PolicyType::AUTOMATIC);
    auto* p = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 18);
    p->set_margin(24);
    p->set_name("prefs.page." + name);
    sc->set_child(*p);
    auto pg = m_stack.add(*sc, name, title);
    pg->set_icon_name(icon);
    return p;
}

Gtk::Box* PreferencesWindow::group(Gtk::Box& page, const std::string& title, const std::string& note) {
    auto* g = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 0);
    auto* h = Gtk::make_managed<Gtk::Label>();
    h->set_markup("<b>" + Glib::Markup::escape_text(title) + "</b>");
    h->set_xalign(0.0f);
    h->set_margin_bottom(note.empty() ? 6 : 2);
    page.append(*h);
    if (!note.empty()) {
        auto* n = Gtk::make_managed<Gtk::Label>(note);
        n->set_xalign(0.0f);
        n->set_wrap(true);
        n->add_css_class("dim-label");
        n->set_margin_bottom(6);
        page.append(*n);
    }
    g->add_css_class("card");
    g->add_css_class("prefs-group");
    page.append(*g);
    return g;
}

void PreferencesWindow::row(Gtk::Box& g, const std::string& title, const std::string& sub, Gtk::Widget& control,
                            Gtk::Widget* extra) {
    if (g.get_first_child()) g.append(*Gtk::make_managed<Gtk::Separator>());
    auto* r = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 12);
    r->set_margin_start(14);
    r->set_margin_end(14);
    r->set_margin_top(10);
    r->set_margin_bottom(10);
    auto* text = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 2);
    text->set_hexpand(true);
    text->set_valign(Gtk::Align::CENTER);
    auto* t = Gtk::make_managed<Gtk::Label>(title);
    t->set_xalign(0.0f);
    text->append(*t);
    if (extra) text->append(*extra);
    if (!sub.empty()) {
        auto* s = Gtk::make_managed<Gtk::Label>(sub);
        s->set_xalign(0.0f);
        s->set_wrap(true);
        s->add_css_class("dim-label");
        s->add_css_class("caption");
        text->append(*s);
    }
    r->append(*text);
    r->append(control);
    g.append(*r);
}

void PreferencesWindow::path_row(Gtk::Box& g, const std::string& title, const std::string& sub, Path field,
                                 const std::function<std::string()>& resolved) {
    auto* box = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
    box->set_valign(Gtk::Align::CENTER);
    auto* where = Gtk::make_managed<Gtk::Label>();
    where->set_ellipsize(Pango::EllipsizeMode::MIDDLE);
    where->set_xalign(0.0f);
    where->add_css_class("prefs-path");
    auto* change = Gtk::make_managed<Gtk::Button>("Change…");
    auto* dflt = Gtk::make_managed<Gtk::Button>("Default");
    dflt->add_css_class("flat");
    change->signal_clicked().connect([this, field, title] { pick_folder(field, title); });
    dflt->signal_clicked().connect([this, field] { set_path(field, ""); });
    m_refresh.push_back([this, where, dflt, field, resolved] {
        const std::string r = resolved();
        where->set_text(r);
        where->set_tooltip_text(r);
        dflt->set_sensitive(!(m_s.*field).empty());
    });
    box->append(*change);
    box->append(*dflt);
    row(g, title, sub, *box, where);
}

void PreferencesWindow::pick_folder(Path field, const std::string& title) {
    auto dialog = Gtk::FileDialog::create();
    dialog->set_title(title + " -- Pick a Folder");
    dialog->select_folder(*this, [this, dialog, field](const Glib::RefPtr<Gio::AsyncResult>& r) {
        Glib::RefPtr<Gio::File> f;
        try { f = dialog->select_folder_finish(r); } catch (const Glib::Error&) { return; }
        if (f) set_path(field, f->get_path());
    });
}

void PreferencesWindow::set_path(Path field, const std::string& to) {
    const bool is_samson = field == &Settings::samson_dir, is_catalog = field == &Settings::catalog_dir;
    if (!is_samson && !is_catalog) {   // just a starting place: no files move
        save([&](Settings& s) { s.*field = to; });
        reload();
        return;
    }
    if (is_samson && std::getenv("SAMSON_HOT_DIR")) { status("SAMSON_HOT_DIR is set (a test) -- it decides the Samson folder.", "warning"); return; }
    if (is_catalog && std::getenv("SAMSON_CATALOG_DIR")) { status("SAMSON_CATALOG_DIR is set (a test) -- it decides the catalog.", "warning"); return; }
    const fs::path from = is_samson ? prefs::samson_dir() : prefs::catalog_dir();
    const fs::path dest = !to.empty() ? fs::path(to) : is_samson ? prefs::default_samson_dir() : prefs::default_catalog_dir();
    if (inside(dest, from) && inside(from, dest)) { save([&](Settings& s) { s.*field = to; }); reload(); return; }   // the same place

    auto apply = [this, field, to, is_samson] {
        save([&](Settings& s) { s.*field = to; });
        reload();
        if (is_samson) restart_service();
        if (m_host.changed) m_host.changed();
    };
    if (!has_files(from)) { apply(); status("From now on: " + tilde(dest)); return; }

    if (is_catalog && m_host.catalog && m_host.catalog()) {
        status("Lock the catalog first (Catalog page -> Lock): it is open, and it is what would move.", "warning");
        return;
    }
    const bool cat_exists = catalog::has_key(catalog::default_paths());
    std::vector<Glib::ustring> buttons = {"Move It", "Cancel"};
    std::string detail = tilde(from) + " has files in it. Move It renames the folder to " + tilde(dest) +
                         " (same drive only; nothing is copied or left half-moved).";
    if (is_samson) {
        buttons = {"Move It", "Just Use the New Place", "Cancel"};
        detail += cat_exists ? " The catalog is told where everything went -- it must be unlocked."
                             : "";
        detail += " Just Use the New Place leaves the old folder as it is (moved by hand, or a fresh start).";
    }
    auto ask = Gtk::AlertDialog::create("Move what is in " + tilde(from) + "?");
    ask->set_detail(detail);
    ask->set_buttons(buttons);
    ask->set_cancel_button(static_cast<int>(buttons.size()) - 1);
    ask->set_default_button(static_cast<int>(buttons.size()) - 1);
    ask->choose(*this, [this, ask, from, dest, is_samson, cat_exists, apply](const Glib::RefPtr<Gio::AsyncResult>& r) {
        int pick = -1;
        try { pick = ask->choose_finish(r); } catch (const Glib::Error&) { return; }
        if (pick == 1 && is_samson) { apply(); status("From now on: " + tilde(dest) + " (the old folder was left as it was)"); return; }
        if (pick != 0) return;
        catalog::Catalog* cat = m_host.catalog ? m_host.catalog() : nullptr;
        if (is_samson && cat_exists && !cat) {
            status("Unlock the catalog first (Catalog page): it remembers where every sealed file is, and those places change.", "warning");
            return;
        }
        if (const auto why = move_dir(from, dest); !why.empty()) { status("Not moved: " + why, "error"); return; }
        std::size_t rows = 0;
        if (is_samson && cat) {
            try { rows = cat->relocate(from, dest); }
            catch (const std::exception& e) {
                const auto back = move_dir(dest, from);   // put it back: the catalog must match the disk
                status(std::string("Not moved: the catalog could not be updated (") + e.what() + ")" +
                       (back.empty() ? " -- the folder is back where it was." : " -- AND moving it back failed: " + back), "error");
                return;
            }
        }
        apply();
        status("Moved to " + tilde(dest) + (is_samson && cat ? " -- the catalog updated (" + std::to_string(rows) + " places)." : "."));
        if (auto lg = log::get(log::Area::App)) lg->info("prefs: {} moved ({} catalog rows)", is_samson ? "Samson folder" : "catalog", rows);
    });
}

void PreferencesWindow::second_home_row(Gtk::Box& g) {
    auto* box = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
    box->set_valign(Gtk::Align::CENTER);
    auto* where = Gtk::make_managed<Gtk::Label>();
    where->set_ellipsize(Pango::EllipsizeMode::MIDDLE);
    where->set_xalign(0.0f);
    where->add_css_class("prefs-path");
    auto* change = Gtk::make_managed<Gtk::Button>("Change…");
    auto* clear = Gtk::make_managed<Gtk::Button>("None");
    clear->add_css_class("flat");
    change->signal_clicked().connect([this] {
        auto dialog = Gtk::FileDialog::create();
        dialog->set_title("The Second Home -- Pick a Folder (another drive, a backup folder)");
        dialog->select_folder(*this, [this, dialog](const Glib::RefPtr<Gio::AsyncResult>& r) {
            Glib::RefPtr<Gio::File> f;
            try { f = dialog->select_folder_finish(r); } catch (const Glib::Error&) { return; }
            if (!f) return;
            try { originals::set_second_home(f->get_path()); status("The second home: " + tilde(f->get_path())); }
            catch (const std::exception& e) { status(e.what(), "error"); }
            reload();
        });
    });
    clear->signal_clicked().connect([this] { originals::clear_second_home(); reload(); });
    m_refresh.push_back([this, where, clear] {
        const auto h = originals::second_home();
        std::error_code ec;
        if (!h) where->set_text("none yet");
        else where->set_text(tilde(*h) + (fs::is_directory(*h, ec) ? "" : "  (not there now)"));
        where->set_tooltip_text(h ? h->string() : "");
        clear->set_sensitive(static_cast<bool>(h));
    });
    box->append(*change);
    box->append(*clear);
    row(g, "Second home", "copies are made with samson-cli originals mirror (a button comes next)", *box, where);
}

void PreferencesWindow::save(const std::function<void(Settings&)>& change, bool restyle) {
    Settings s = prefs::load();   // another part may have written since
    change(s);
    try {
        prefs::save(s);
        m_s = s;
    } catch (const std::exception& e) {
        status(e.what(), "error");
        return;
    }
    if (restyle) appearance::reapply();
    if (restyle && m_host.changed) m_host.changed();
}

void PreferencesWindow::restart_service() {
    try {
        Glib::spawn_async("", std::vector<std::string>{"systemctl", "--user", "try-restart", "samsond.service"},
                          Glib::SpawnFlags::SEARCH_PATH);
    } catch (const Glib::Error&) {
        // No systemd user session (a test): nothing to restart.
    }
}

void PreferencesWindow::status(const std::string& text, const char* css) { widgets::show_status(m_status, text, css); }

}  // namespace samson
