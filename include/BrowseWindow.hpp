#pragma once
#include "widgets/Widgets.hpp"
#include "archive/Archive.hpp"

#include <gtkmm/stringlist.h>
#include <gtkmm/window.h>

#include <filesystem>
#include <functional>
#include <memory>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

// ─────────────────────────────────────────────────────────────────────────────
// BrowseWindow -- the sealed listing of one archive (s006): every file and
// folder it holds, a search box, and a tick per row. Ticking a folder takes
// everything under it. Restore Chosen... / Restore All... ask for the folder
// to restore into, hand that back to the page (which runs it), and close.
//
// The listing is decrypted already (the page read it with the unlocked key);
// this window holds names in memory only while it is open and logs none.
// One at a time: the page replaces it if Browse is pressed again.
// ─────────────────────────────────────────────────────────────────────────────
namespace samson {

class BrowseWindow : public Gtk::Window {
public:
    // paths empty = everything. bytes / files: what the choice covers.
    using RestoreFn = std::function<void(std::vector<std::string> paths, std::uint64_t bytes, std::uint64_t files,
                                         std::filesystem::path out)>;

    BrowseWindow(Gtk::Window& parent, std::shared_ptr<const archive::Index> ix, RestoreFn on_restore);

private:
    void refill();                     // the visible rows from the search text
    void recount();                    // "N files chosen (size)"
    bool covered(const std::string& p) const;   // p or a folder above it is ticked
    void choose_folder(bool all);

    std::shared_ptr<const archive::Index> m_ix;
    RestoreFn                             m_on_restore;
    std::unordered_map<std::string, const archive::IndexEntry*> m_by_path;
    std::set<std::string>                 m_chosen;
    bool                                  m_binding = false;

    widgets::Box          m_box;
    widgets::Label        m_title;
    widgets::SearchEntry  m_search;
    widgets::ScrolledWindow m_scroll;
    Glib::RefPtr<Gtk::StringList> m_model;
    widgets::ListView     m_list;
    widgets::Label        m_shown;
    widgets::Expander     m_skipped;
    widgets::Label        m_count;
    widgets::Button       m_clear;
    widgets::Button       m_restore_all;
    widgets::Button       m_restore_chosen;
};

}  // namespace samson
