#include "widgets/Widgets.hpp"

#include <glibmm/markup.h>
#include <gtkmm/levelbar.h>

namespace samson::widgets {

void show_status(Gtk::Label& l, const std::string& text, const char* css) {
    for (const char* c : {"error", "warning", "success", "dim-label"}) l.remove_css_class(c);
    if (std::string(css) == "success") {
        l.set_markup(text.empty() ? std::string() : ok_mark() + std::string(Glib::Markup::escape_text(text)));
    } else {
        if (*css) l.add_css_class(css);
        l.set_text(text);
    }
    l.set_visible(!text.empty());
}

ToolButton::ToolButton() {
    add_css_class("tool");
    add_css_class("flat");
    m_image.set_icon_size(Gtk::IconSize::NORMAL);
    m_text.add_css_class("tool-label");
    m_box.append(m_image);
    m_box.append(m_text);
    set_child(m_box);
}

void ToolButton::set_tool(const std::string& icon, const std::string& label, const std::string& tip) {
    m_image.set_from_icon_name(icon);
    m_text.set_text(label);
    if (!tip.empty()) set_tooltip_text(tip);
}

void ToolButton::set_label(const Glib::ustring& label) { m_text.set_text(label); }
void ToolButton::set_icon_name(const Glib::ustring& icon) { m_image.set_from_icon_name(icon); }

Gtk::Widget* make_tile(const std::string& icon, bool on, int size, const std::string& kind) {
    auto* t = Gtk::make_managed<Gtk::Box>();
    t->add_css_class("tile");
    if (!on) t->add_css_class("off");
    if (!kind.empty()) t->add_css_class("kind-" + kind);
    t->set_valign(Gtk::Align::CENTER);
    auto* img = Gtk::make_managed<Gtk::Image>();
    img->set_from_icon_name(icon);
    img->set_pixel_size(size / 2);
    img->set_size_request(size, size);
    t->append(*img);
    return t;
}

Gtk::Widget* make_dot(Dot d) {
    if (d == Dot::None) return nullptr;
    auto* w = Gtk::make_managed<Gtk::Box>();
    w->add_css_class("dot");
    w->add_css_class(d == Dot::On ? "on" : d == Dot::Warn ? "warn" : d == Dot::Bad ? "bad" : "off");
    w->set_valign(Gtk::Align::CENTER);
    w->set_halign(Gtk::Align::CENTER);
    w->set_size_request(8, 8);
    return w;
}

void setup_grid(Gtk::FlowBox& g, Gtk::SelectionMode mode) {
    g.add_css_class("cards");
    g.set_selection_mode(mode);
    g.set_activate_on_single_click(false);
    g.set_homogeneous(true);
    g.set_min_children_per_line(1);
    g.set_max_children_per_line(2);
    g.set_column_spacing(14);
    g.set_row_spacing(14);
    g.set_valign(Gtk::Align::START);
    g.set_margin(2);   // room for the pick's ring
}

Card make_card(const std::string& name, Gtk::Widget* tile, const std::string& title_markup, const std::string& sub) {
    Card c;
    c.child = Gtk::make_managed<Gtk::FlowBoxChild>();
    c.child->set_name(name);
    c.child->set_size_request(250, -1);   // narrower than two of these: one across
    auto* hb = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 14);
    hb->add_css_class("card-body");   // its margin: roomy / compact (Theme)
    if (tile) {
        tile->set_valign(Gtk::Align::START);
        hb->append(*tile);
    }
    c.body = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 3);
    c.body->set_hexpand(true);
    auto* nm = Gtk::make_managed<Gtk::Label>();
    nm->set_xalign(0.0f);
    nm->set_ellipsize(Pango::EllipsizeMode::END);
    nm->set_max_width_chars(18);   // the natural width stays small: two cards fit across; the text still fills the card
    nm->add_css_class("card-title");
    nm->set_markup(title_markup);
    c.body->append(*nm);
    if (!sub.empty()) {
        auto* sl = Gtk::make_managed<Gtk::Label>(sub);
        sl->set_xalign(0.0f);
        sl->set_ellipsize(Pango::EllipsizeMode::START);
        sl->set_max_width_chars(18);
        sl->add_css_class("dim-label");
        sl->set_tooltip_text(sub);
        c.body->append(*sl);
    }
    hb->append(*c.body);
    c.corner = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 0);
    c.corner->set_valign(Gtk::Align::START);
    hb->append(*c.corner);
    c.child->set_child(*hb);
    return c;
}

Gtk::Label* card_status(Card& c, Dot d, const std::string& text, const char* css) {
    auto* line = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 7);
    line->add_css_class("card-status");
    if (auto* w = make_dot(d)) { w->set_valign(Gtk::Align::START); w->set_margin_top(5); line->append(*w); }
    auto* l = Gtk::make_managed<Gtk::Label>(text);
    l->set_xalign(0.0f);
    // s017 (Scott's screen: "No Deep Check since the s…"): the words wrap --
    // up to three lines, then "…" -- and the whole line is the tooltip until
    // the caller sets a better one.
    l->set_wrap(true);
    l->set_wrap_mode(Pango::WrapMode::WORD_CHAR);
    l->set_lines(3);
    l->set_ellipsize(Pango::EllipsizeMode::END);
    l->set_max_width_chars(18);
    l->set_tooltip_text(text);
    l->set_hexpand(true);
    if (css && *css) l->add_css_class(css);
    line->append(*l);
    c.body->append(*line);
    return l;
}

void card_usage(Card& c, double fraction, const std::string& line) {
    auto* bar = Gtk::make_managed<Gtk::LevelBar>();
    bar->add_css_class("usage");
    bar->set_min_value(0.0);
    bar->set_max_value(1.0);
    bar->set_value(fraction < 0 ? 0.0 : fraction > 1 ? 1.0 : fraction);
    bar->remove_offset_value(GTK_LEVEL_BAR_OFFSET_LOW);
    bar->remove_offset_value(GTK_LEVEL_BAR_OFFSET_HIGH);
    bar->remove_offset_value(GTK_LEVEL_BAR_OFFSET_FULL);
    bar->set_margin_top(8);
    bar->set_hexpand(true);
    auto* use = Gtk::make_managed<Gtk::Label>(line);
    use->set_xalign(0.0f);
    use->add_css_class("dim-label");
    c.body->append(*bar);
    c.body->append(*use);
}

}  // namespace samson::widgets
