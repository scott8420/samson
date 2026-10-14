#include "widgets/Widgets.hpp"

#include <glibmm/markup.h>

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

Gtk::Widget* make_tile(const std::string& icon, bool on, int size) {
    auto* t = Gtk::make_managed<Gtk::Box>();
    t->add_css_class("tile");
    if (!on) t->add_css_class("off");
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
    w->add_css_class(d == Dot::On ? "on" : d == Dot::Warn ? "warn" : "off");
    w->set_valign(Gtk::Align::CENTER);
    w->set_halign(Gtk::Align::CENTER);
    w->set_size_request(8, 8);
    return w;
}

}  // namespace samson::widgets
