#pragma once
// Sidebar (s013, M9) -- the source list down the left, Finder style:
// folding groups (Containers, Archives, Keys, Library), each holding the
// real things -- your containers, profiles, keys -- with a status dot.
// A group title with a page of its own is pickable; its chevron folds it.
// The Shell feeds it (set_groups) whenever a page repaints and follows the
// stack (show); a pick comes back through on_pick(page, key).
#include "widgets/Widgets.hpp"

#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace samson {

struct SideItem {
    std::string page;            // the stack page it opens
    std::string key;             // what to pick there ("" = just the page)
    std::string label;
    std::string icon;
    std::string tip;
    widgets::Dot dot = widgets::Dot::None;
};

struct SideGroup {
    std::string id;              // fold memory ("containers")
    std::string title;           // "" = items at the top level, no title row
    std::string page;            // the title row opens this page; "" = it only folds
    std::vector<SideItem> items;
    std::string empty;           // shown dimmed when items is empty ("" = nothing)
};

class Sidebar : public widgets::Box {
public:
    Sidebar();

    void set_groups(std::vector<SideGroup> groups);
    void show(const std::string& page, const std::string& key);   // follow the window; no on_pick
    std::set<std::string> folded() const { return m_folded; }
    void set_folded(std::set<std::string> f) { m_folded = std::move(f); rebuild(); }

    std::function<void(const std::string& page, const std::string& key)> on_pick;

private:
    void rebuild();
    void highlight();

    widgets::ScrolledWindow m_scroll;
    widgets::ListBox        m_list;
    std::vector<SideGroup>  m_groups;
    std::set<std::string>   m_folded;
    std::string             m_page, m_key;
    bool                    m_painting = false;
    struct Ref { std::string page, key; bool group = false; };
    std::map<const Gtk::ListBoxRow*, Ref> m_refs;
};

}  // namespace samson
