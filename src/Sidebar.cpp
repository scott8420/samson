#include "Sidebar.hpp"

#include <glibmm/main.h>
#include <gtkmm/listboxrow.h>

namespace samson {

Sidebar::Sidebar()
    : widgets::Box("shell.sidebar", Gtk::Orientation::VERTICAL),
      m_scroll("shell.sidebar.scroll"),
      m_list("shell.sidebar.list") {
    add_css_class("source-list");
    m_list.set_selection_mode(Gtk::SelectionMode::SINGLE);
    m_list.set_margin_top(8);
    m_list.set_margin_bottom(8);
    m_list.signal_row_selected().connect([this](Gtk::ListBoxRow* row) {
        if (m_painting || !row) return;
        auto it = m_refs.find(row);
        if (it == m_refs.end()) return;
        m_page = it->second.page;
        m_key = it->second.key;
        if (on_pick) on_pick(m_page, m_key);
    });
    m_scroll.set_child(m_list);
    m_scroll.set_policy(Gtk::PolicyType::NEVER, Gtk::PolicyType::AUTOMATIC);
    m_scroll.set_vexpand(true);
    append(m_scroll);
}

void Sidebar::set_groups(std::vector<SideGroup> groups) {
    m_groups = std::move(groups);
    rebuild();
}

void Sidebar::show(const std::string& page, const std::string& key) {
    m_page = page;
    m_key = key;
    highlight();
}

void Sidebar::rebuild() {
    m_painting = true;
    while (auto* c = m_list.get_first_child()) m_list.remove(*c);
    m_refs.clear();
    for (const auto& g : m_groups) {
        const bool titled = !g.title.empty();
        const bool shut = titled && m_folded.count(g.id);
        if (titled) {
            auto row = Gtk::make_managed<Gtk::ListBoxRow>();
            row->add_css_class("group");
            row->set_name("side.group." + g.id);
            auto hb = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 4);
            hb->set_margin_start(8);
            hb->set_margin_end(2);
            auto t = Gtk::make_managed<Gtk::Label>(g.title);
            t->add_css_class("group-title");
            t->set_xalign(0.0f);
            t->set_hexpand(true);
            hb->append(*t);
            auto fold = Gtk::make_managed<Gtk::Button>();
            fold->add_css_class("flat");
            fold->add_css_class("fold");
            fold->set_icon_name(shut ? "pan-end-symbolic" : "pan-down-symbolic");
            fold->set_tooltip_text(shut ? "Show what is in " + g.title : "Fold " + g.title);
            fold->set_name("side.fold." + g.id);
            fold->set_valign(Gtk::Align::CENTER);
            fold->signal_clicked().connect([this, id = g.id] {
                if (m_folded.count(id)) m_folded.erase(id); else m_folded.insert(id);
                Glib::signal_idle().connect_once([this] { rebuild(); });
            });
            hb->append(*fold);
            row->set_child(*hb);
            row->set_selectable(!g.page.empty());
            row->set_activatable(!g.page.empty());
            if (!g.page.empty()) m_refs[row] = {g.page, "", true};
            m_list.append(*row);
        }
        if (shut) continue;
        if (g.items.empty() && !g.empty.empty()) {
            auto row = Gtk::make_managed<Gtk::ListBoxRow>();
            auto l = Gtk::make_managed<Gtk::Label>(g.empty);
            l->add_css_class("side-empty");
            l->set_xalign(0.0f);
            l->set_margin_start(titled ? 34 : 8);
            l->set_margin_top(3);
            l->set_margin_bottom(3);
            row->set_child(*l);
            row->set_selectable(false);
            row->set_activatable(false);
            m_list.append(*row);
        }
        for (const auto& it : g.items) {
            auto row = Gtk::make_managed<Gtk::ListBoxRow>();
            row->set_name("side." + it.page + (it.key.empty() ? "" : "." + it.key));
            auto hb = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 8);
            hb->set_margin_start(titled ? 14 : 8);
            hb->set_margin_end(10);
            hb->set_margin_top(4);
            hb->set_margin_bottom(4);
            auto ic = Gtk::make_managed<Gtk::Image>();
            ic->set_from_icon_name(it.icon);
            ic->add_css_class("side-icon");
            hb->append(*ic);
            auto l = Gtk::make_managed<Gtk::Label>(it.label);
            l->set_xalign(0.0f);
            l->set_hexpand(true);
            l->set_ellipsize(Pango::EllipsizeMode::END);
            hb->append(*l);
            if (auto* d = widgets::make_dot(it.dot)) hb->append(*d);
            row->set_child(*hb);
            if (!it.tip.empty()) row->set_tooltip_text(it.tip);
            m_refs[row] = {it.page, it.key, false};
            m_list.append(*row);
        }
    }
    m_painting = false;
    highlight();
}

// The row for (page, key); else the page's own row (a title or a top-level
// item); else the first row of that page (folded away: its group's title).
void Sidebar::highlight() {
    const Gtk::ListBoxRow* exact = nullptr;
    const Gtk::ListBoxRow* page_row = nullptr;
    const Gtk::ListBoxRow* any = nullptr;
    for (const auto& [row, ref] : m_refs) {
        if (ref.page != m_page) continue;
        if (!m_key.empty() && ref.key == m_key) exact = row;
        if (ref.key.empty()) page_row = row;
        if (!any) any = row;
    }
    const Gtk::ListBoxRow* pick = exact ? exact : page_row ? page_row : any;
    m_painting = true;
    if (pick) m_list.select_row(*const_cast<Gtk::ListBoxRow*>(pick));
    else m_list.unselect_all();
    m_painting = false;
}

}  // namespace samson
