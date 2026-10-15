#include "Panels.hpp"
#include "Log.hpp"
#include "core/Recipes.hpp"

#include <glibmm/fileutils.h>
#include <glibmm/markup.h>
#include <glibmm/keyfile.h>
#include <glibmm/miscutils.h>
#include <gdkmm/cursor.h>
#include <gtkmm/gesturedrag.h>
#include <gtkmm/grid.h>
#include <gtkmm/image.h>
#include <gtkmm/expander.h>

#include <algorithm>
#include <filesystem>
#include <sstream>

namespace samson {

PanelHandle::PanelHandle(std::string_view name, Side side, Gtk::Revealer& panel, int min_w, int max_w)
    : widgets::Box(name, Gtk::Orientation::VERTICAL), m_side(side), m_panel(panel), m_min(min_w), m_max(max_w) {
    add_css_class("panel-handle");
    add_css_class(side == Side::Left ? "left" : "right");
    set_cursor(Gdk::Cursor::create("col-resize"));
    set_tooltip_text(side == Side::Left ? "Drag to size the sidebar (Ctrl+Shift+B)"
                                        : "Drag to size the info panel (Ctrl+Shift+I)");
    add_drag(*this, false);
}

void PanelHandle::add_drag(Gtk::Widget& w, bool click_toggles) {
    // The handle (and the tab) move as the panel grows, so GTK's offsets (in
    // the widget's own coordinates) would undercount; measure in the body's.
    auto drag = Gtk::GestureDrag::create();
    auto in_window = [this, &w](Gtk::GestureDrag& g) {
        double sx = 0, sy = 0, ox = 0, oy = 0, wx = 0, wy = 0;
        g.get_start_point(sx, sy);
        g.get_offset(ox, oy);
        if (auto* body = get_parent()) w.translate_coordinates(*body, sx + ox, sy + oy, wx, wy);   // the body does not move
        return wx;
    };
    drag->signal_drag_begin().connect([this, d = drag.get(), in_window](double, double) {
        m_w0 = m_width;
        m_open0 = open();
        m_moved = false;
        m_x0 = in_window(*d);
    });
    drag->signal_drag_update().connect([this, dg = drag.get(), in_window](double, double) {
        const double dx = in_window(*dg) - m_x0;
        const int d = static_cast<int>(m_side == Side::Left ? dx : -dx);
        if (std::abs(d) < 4 && !m_moved) return;                         // a click, not a drag (yet)
        m_moved = true;
        if (m_open0) {
            const int nw = m_w0 + d;
            if (nw < m_min - 60) { if (open()) set_open(false); }       // dragged shut
            else { if (!open()) set_open(true); set_width(nw); }
        } else if (d > 24 && !open()) {                                  // pulled out
            set_open(true);
        }
    });
    drag->signal_drag_end().connect([this, click_toggles](double, double) {
        // Judged in the body's coordinates (m_moved): the tab rides the panel's
        // edge, so in its OWN coordinates a real drag looks like no move at all.
        const bool click = !m_moved;
        if (click && (click_toggles || !m_open0)) set_open(!m_open0);   // the tab toggles; a hidden edge opens
        else if (changed) changed();
    });
    w.add_controller(drag);
}

void PanelHandle::set_width(int w) {
    m_width = std::clamp(w, m_min, m_max);
    if (auto* c = m_panel.get_child()) c->set_size_request(m_width, -1);
}

void PanelHandle::set_open(bool on) {
    m_panel.set_reveal_child(on);
    if (on) add_css_class("open"), remove_css_class("shut");
    else add_css_class("shut"), remove_css_class("open");
    if (changed) changed();
}

InfoPanel::InfoPanel()
    : widgets::Box("shell.info", Gtk::Orientation::VERTICAL, 8),
      m_title("shell.info.title"),
      m_close("shell.info.close"),
      m_scroll("shell.info.scroll"),
      m_body("shell.info.body", Gtk::Orientation::VERTICAL, 8) {
    add_css_class("info-panel");
    set_margin_start(0);
    auto top = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
    top->set_margin_start(16);
    top->set_margin_end(8);
    top->set_margin_top(10);
    m_title.add_css_class("info-title");
    m_title.set_xalign(0.0f);
    m_title.set_hexpand(true);
    m_title.set_ellipsize(Pango::EllipsizeMode::END);
    m_close.set_icon_name("window-close-symbolic");
    m_close.add_css_class("flat");
    m_close.set_tooltip_text("Hide the info panel (Ctrl+Shift+I)");
    m_close.signal_clicked().connect([this] { if (close) close(); });
    top->append(m_title);
    // s017: the Cheat Sheet toggle (F2).
    m_cheat_btn.set_name("shell.info.cheat");
    m_cheat_btn.set_label("Cheat Sheet");
    m_cheat_btn.add_css_class("flat");
    m_cheat_btn.add_css_class("cheat-toggle");
    m_cheat_btn.set_valign(Gtk::Align::CENTER);
    m_cheat_btn.set_tooltip_text("How to do things in Samson -- step by step (F2)");
    m_cheat_btn.signal_toggled().connect([this] { if (cheat_toggled) cheat_toggled(); });
    top->append(m_cheat_btn);
    m_close.set_visible(false);   // s014 (Scott): no X -- the pull tab, Ctrl+Shift+I or the title-bar toggle close it
    append(*top);
    m_body.set_margin_start(16);
    m_body.set_margin_end(16);
    m_body.set_margin_bottom(16);
    m_scroll.set_child(m_body);
    m_scroll.set_policy(Gtk::PolicyType::NEVER, Gtk::PolicyType::AUTOMATIC);
    m_scroll.set_vexpand(true);
    append(m_scroll);
}

void InfoPanel::clear(const std::string& placeholder) {
    m_shown = "\x01" + placeholder;
    while (auto* c = m_body.get_first_child()) m_body.remove(*c);
    auto l = Gtk::make_managed<Gtk::Label>(placeholder);
    l->set_wrap(true);
    l->set_xalign(0.0f);
    l->add_css_class("dim-label");
    m_body.append(*l);
}

void InfoPanel::show_cheat(const std::string& page, const std::string& page_title) {
    const std::string sig = "\x02" + page;
    if (sig == m_shown) return;
    m_shown = sig;
    while (auto* c = m_body.get_first_child()) m_body.remove(*c);
    auto add_recipe = [this](const core::Recipe& r, bool open) {
        auto ex = Gtk::make_managed<Gtk::Expander>();
        ex->set_name("cheat." + r.id);
        auto head = Gtk::make_managed<Gtk::Label>();
        head->set_markup("<b>" + Glib::Markup::escape_text(r.title) + "</b>");
        head->set_xalign(0.0f);
        head->set_wrap(true);
        ex->set_label_widget(*head);
        ex->set_expanded(open);
        auto box = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 6);
        box->set_margin_top(6);
        box->set_margin_start(4);
        box->set_margin_bottom(4);
        int n = 0;
        for (const auto& st : r.steps) {
            auto row = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
            auto num = Gtk::make_managed<Gtk::Label>(std::to_string(++n) + ".");
            num->add_css_class("cheat-num");
            num->set_valign(Gtk::Align::START);
            num->set_xalign(1.0f);
            num->set_size_request(18, -1);
            auto text = Gtk::make_managed<Gtk::Label>();
            text->set_markup(core::recipe_markup(st));
            text->set_xalign(0.0f);
            text->set_wrap(true);
            text->set_wrap_mode(Pango::WrapMode::WORD_CHAR);
            text->set_hexpand(true);
            text->set_max_width_chars(30);
            text->signal_activate_link().connect([this](const Glib::ustring& uri) {
                const std::string u = uri;
                if (u.rfind("page:", 0) == 0) { if (go_page) go_page(u.substr(5)); return true; }
                return true;   // nothing else is ever followed (no web links from here)
            }, false);
            row->append(*num);
            row->append(*text);
            box->append(*row);
        }
        auto why = Gtk::make_managed<Gtk::Label>();
        why->set_markup("<i>Why:</i> " + Glib::Markup::escape_text(r.why));
        why->add_css_class("dim-label");
        why->set_xalign(0.0f);
        why->set_wrap(true);
        why->set_max_width_chars(30);
        why->set_margin_top(2);
        box->append(*why);
        ex->set_child(*box);
        m_body.append(*ex);
    };
    const auto mine = core::recipes_for(page);
    auto here = Gtk::make_managed<Gtk::Label>();
    here->set_markup("<small>" + Glib::Markup::escape_text(mine.empty() ? "Every recipe" : "For " + page_title) + "</small>");
    here->add_css_class("cheat-section");
    here->set_xalign(0.0f);
    m_body.append(*here);
    for (std::size_t i = 0; i < mine.size(); ++i) add_recipe(*mine[i], i == 0);   // the first one open
    if (!mine.empty()) {
        auto all = Gtk::make_managed<Gtk::Label>();
        all->set_markup("<small>More recipes</small>");
        all->add_css_class("cheat-section");
        all->set_xalign(0.0f);
        all->set_margin_top(10);
        m_body.append(*all);
    }
    for (const auto& r : core::recipes())
        if (std::find(mine.begin(), mine.end(), &r) == mine.end()) add_recipe(r, false);
}

void InfoPanel::show(const InfoView& v) {
    if (v.title.empty()) { if (m_shown != "\x01" + v.empty) clear(v.empty); return; }
    std::string sig = v.icon + '\n' + v.title + '\n' + v.subtitle + '\n' + v.note;
    for (const auto& [k, val] : v.rows) sig += '\n' + k + '\t' + val;
    if (sig == m_shown) return;
    m_shown = sig;
    while (auto* c = m_body.get_first_child()) m_body.remove(*c);

    auto tile = Gtk::make_managed<Gtk::Box>();
    tile->add_css_class("info-icon");
    tile->set_halign(Gtk::Align::START);
    tile->set_valign(Gtk::Align::START);
    auto img = Gtk::make_managed<Gtk::Image>();
    img->set_from_icon_name(v.icon.empty() ? "dialog-information-symbolic" : v.icon);
    img->set_pixel_size(28);
    img->set_size_request(52, 52);
    tile->append(*img);
    m_body.append(*tile);

    auto name = Gtk::make_managed<Gtk::Label>(v.title);
    name->add_css_class("info-name");
    name->set_xalign(0.0f);
    name->set_wrap(true);
    name->set_wrap_mode(Pango::WrapMode::WORD_CHAR);
    name->set_selectable(true);
    // The name and its line sit close: their own box (a negative margin
    // here made GTK warn -- "adjusted size ... must not decrease").
    auto head = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 1);
    head->append(*name);
    if (!v.subtitle.empty()) {
        auto sub = Gtk::make_managed<Gtk::Label>(v.subtitle);
        sub->add_css_class("dim-label");
        sub->set_xalign(0.0f);
        sub->set_wrap(true);
        head->append(*sub);
    }
    m_body.append(*head);

    auto grid = Gtk::make_managed<Gtk::Grid>();
    grid->set_column_spacing(10);
    grid->set_row_spacing(6);
    grid->set_margin_top(8);
    int r = 0;
    for (const auto& [k, val] : v.rows) {
        auto kl = Gtk::make_managed<Gtk::Label>(k);
        kl->add_css_class("info-key");
        kl->set_xalign(0.0f);
        kl->set_yalign(0.0f);
        auto vl = Gtk::make_managed<Gtk::Label>(val);
        vl->set_xalign(0.0f);
        vl->set_wrap(true);
        vl->set_wrap_mode(Pango::WrapMode::WORD_CHAR);
        vl->set_hexpand(true);
        vl->set_selectable(true);
        vl->set_max_width_chars(28);
        grid->attach(*kl, 0, r);
        grid->attach(*vl, 1, r);
        ++r;
    }
    m_body.append(*grid);
    if (!v.note.empty()) {
        auto note = Gtk::make_managed<Gtk::Label>(v.note);
        note->add_css_class("dim-label");
        note->add_css_class("info-note");
        note->set_xalign(0.0f);
        note->set_wrap(true);
        note->set_margin_top(10);
        m_body.append(*note);
    }
}

// ── ~/.config/samson/window.ini ─────────────────────────────────────────────
namespace {
std::string prefs_path() { return Glib::build_filename(Glib::get_user_config_dir(), "samson", "window.ini"); }
}

WindowPrefs load_window_prefs() {
    WindowPrefs p;
    auto kf = Glib::KeyFile::create();
    try {
        if (!kf->load_from_file(prefs_path())) return p;
    } catch (const Glib::Error&) {
        return p;   // first run, or unreadable: the defaults
    }
    auto i = [&](const char* k, int d) { try { return kf->get_integer("window", k); } catch (const Glib::Error&) { return d; } };
    auto b = [&](const char* k, bool d) { try { return kf->get_boolean("window", k); } catch (const Glib::Error&) { return d; } };
    p.width = std::max(640, i("width", p.width));
    p.height = std::max(480, i("height", p.height));
    p.maximized = b("maximized", p.maximized);
    p.sidebar = b("sidebar", p.sidebar);
    p.info = b("info", p.info);
    p.cheat = b("cheat-sheet", p.cheat);
    p.sidebar_w = i("sidebar-width", p.sidebar_w);
    p.info_w = i("info-width", p.info_w);
    try {
        std::istringstream in(kf->get_string("window", "folded"));
        for (std::string id; std::getline(in, id, ';');)
            if (!id.empty()) p.folded.insert(id);
    } catch (const Glib::Error&) {}
    return p;
}

void save_window_prefs(const WindowPrefs& p) {
    auto kf = Glib::KeyFile::create();
    kf->set_integer("window", "width", p.width);
    kf->set_integer("window", "height", p.height);
    kf->set_boolean("window", "maximized", p.maximized);
    kf->set_boolean("window", "sidebar", p.sidebar);
    kf->set_boolean("window", "info", p.info);
    kf->set_boolean("window", "cheat-sheet", p.cheat);
    kf->set_integer("window", "sidebar-width", p.sidebar_w);
    kf->set_integer("window", "info-width", p.info_w);
    std::string f;
    for (const auto& id : p.folded) f += id + ";";
    kf->set_string("window", "folded", f);
    try {
        std::error_code ec;
        std::filesystem::create_directories(std::filesystem::path(prefs_path()).parent_path(), ec);
        kf->save_to_file(prefs_path());
        if (auto lg = log::get(log::Area::App)) lg->info("window.ini saved");
    } catch (const Glib::Error& e) {
        if (auto lg = log::get(log::Area::App)) lg->warn("window.ini not saved: {}", e.what());
    } catch (const std::exception& e) {
        if (auto lg = log::get(log::Area::App)) lg->warn("window.ini not saved: {}", e.what());
    }
}

}  // namespace samson
