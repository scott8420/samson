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

}  // namespace samson::widgets
