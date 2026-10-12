#include "BrowseWindow.hpp"

#include <giomm/file.h>
#include <glibmm/markup.h>
#include <gtkmm/checkbutton.h>
#include <gtkmm/filedialog.h>
#include <gtkmm/noselection.h>
#include <gtkmm/signallistitemfactory.h>
#include <gtkmm/stringobject.h>

#include <algorithm>
#include <cctype>

namespace samson {

namespace fs = std::filesystem;
namespace ar = samson::archive;

namespace {
std::string human(std::uint64_t n) {
    char* s = g_format_size(n);
    std::string out(s);
    g_free(s);
    return out;
}
std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}
constexpr std::size_t kMaxShown = 20000;   // a search narrows a huge listing
}  // namespace

BrowseWindow::BrowseWindow(Gtk::Window& parent, std::shared_ptr<const ar::Index> ix, RestoreFn on_restore)
    : m_ix(std::move(ix)),
      m_on_restore(std::move(on_restore)),
      m_box("browse.box", Gtk::Orientation::VERTICAL, 8),
      m_title("browse.title"),
      m_search("browse.search"),
      m_scroll("browse.scroll"),
      m_list("browse.list"),
      m_shown("browse.shown"),
      m_skipped("browse.skipped"),
      m_count("browse.count"),
      m_clear("browse.clear"),
      m_restore_all("browse.restore_all"),
      m_restore_chosen("browse.restore_chosen") {
    set_name("browse.window");
    set_title("Restore from " + m_ix->archive);
    set_transient_for(parent);
    set_default_size(760, 600);
    set_hide_on_close(false);

    for (const auto& e : m_ix->entries) m_by_path[e.path] = &e;

    std::uint64_t files = 0, bytes = 0;
    for (const auto& e : m_ix->entries)
        if (e.type == 'f') { ++files; bytes += e.size; }
    m_title.set_markup("<b>" + Glib::Markup::escape_text(m_ix->archive) + "</b>   made " +
                       Glib::Markup::escape_text(m_ix->created) + " -- " + std::to_string(files) + " files, " + human(bytes));
    m_title.set_xalign(0.0f);

    m_search.set_placeholder_text("Search names");
    m_search.signal_search_changed().connect([this] { refill(); });

    // One row: tick, name (folder dim, file name bold), size.
    m_model = Gtk::StringList::create({});
    auto factory = Gtk::SignalListItemFactory::create();
    factory->signal_setup().connect([this](const Glib::RefPtr<Gtk::ListItem>& li) {
        auto row = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 8);
        row->set_margin_start(6);
        row->set_margin_end(6);
        auto tick = Gtk::make_managed<Gtk::CheckButton>();
        auto name = Gtk::make_managed<Gtk::Label>();
        name->set_xalign(0.0f);
        name->set_hexpand(true);
        name->set_ellipsize(Pango::EllipsizeMode::START);
        auto size = Gtk::make_managed<Gtk::Label>();
        size->add_css_class("dim-label");
        row->append(*tick);
        row->append(*name);
        row->append(*size);
        li->set_child(*row);
        Gtk::ListItem* raw = li.get();
        tick->signal_toggled().connect([this, raw, tick] {
            if (m_binding) return;
            auto so = std::dynamic_pointer_cast<Gtk::StringObject>(raw->get_item());
            if (!so) return;
            const std::string p = so->get_string();
            if (tick->get_active()) m_chosen.insert(p); else m_chosen.erase(p);
            auto it = m_by_path.find(p);
            if (it != m_by_path.end() && it->second->type == 'd') {
                // What the folder covers changed: drop ticks now inside it,
                // and redraw the rows under it.
                if (tick->get_active())
                    for (auto c = m_chosen.begin(); c != m_chosen.end();)
                        c = (c->size() > p.size() && c->rfind(p + "/", 0) == 0) ? m_chosen.erase(c) : std::next(c);
                refill();
            }
            recount();
        });
    });
    factory->signal_bind().connect([this](const Glib::RefPtr<Gtk::ListItem>& li) {
        auto so = std::dynamic_pointer_cast<Gtk::StringObject>(li->get_item());
        auto* row = dynamic_cast<Gtk::Box*>(li->get_child());
        if (!so || !row) return;
        auto* tick = dynamic_cast<Gtk::CheckButton*>(row->get_first_child());
        auto* name = dynamic_cast<Gtk::Label*>(tick->get_next_sibling());
        auto* size = dynamic_cast<Gtk::Label*>(name->get_next_sibling());
        const std::string p = so->get_string();
        const auto* e = m_by_path.count(p) ? m_by_path.at(p) : nullptr;
        m_binding = true;
        const bool above = covered(p) && !m_chosen.count(p);
        tick->set_active(m_chosen.count(p) || above);
        tick->set_sensitive(!above);   // a ticked folder above already takes it
        m_binding = false;
        const auto slash = p.rfind('/');
        const std::string dir = slash == std::string::npos ? "" : p.substr(0, slash + 1);
        const std::string leaf = slash == std::string::npos ? p : p.substr(slash + 1);
        const bool is_dir = e && e->type == 'd';
        name->set_markup("<span alpha='60%'>" + Glib::Markup::escape_text(dir) + "</span>" +
                         (is_dir ? Glib::Markup::escape_text(leaf) + "/" : "<b>" + Glib::Markup::escape_text(leaf) + "</b>") +
                         (e && e->type == 'l' ? "  <span alpha='60%'>(link)</span>" : ""));
        size->set_text(e && e->type == 'f' ? human(e->size) : "");
    });
    m_list.set_model(Gtk::NoSelection::create(m_model));
    m_list.set_factory(factory);
    m_list.add_css_class("rich-list");
    m_scroll.set_child(m_list);
    m_scroll.set_vexpand(true);
    m_scroll.set_policy(Gtk::PolicyType::NEVER, Gtk::PolicyType::AUTOMATIC);

    m_shown.set_xalign(0.0f);
    m_shown.add_css_class("dim-label");

    // What was not archived when the archive was made.
    if (!m_ix->skipped.empty()) {
        auto lst = Gtk::make_managed<Gtk::Label>();
        std::string t;
        for (const auto& s : m_ix->skipped)
            t += "<tt>" + Glib::Markup::escape_text(s.path) + "</tt>  <small>" + Glib::Markup::escape_text(s.why) + "</small>\n";
        lst->set_markup(t);
        lst->set_xalign(0.0f);
        lst->set_selectable(true);
        m_skipped.set_child(*lst);
        m_skipped.set_label(std::to_string(m_ix->skipped.size()) + " not archived when this archive was made");
    }
    m_skipped.set_visible(!m_ix->skipped.empty());

    auto bar = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
    m_count.set_xalign(0.0f);
    m_count.set_hexpand(true);
    m_clear.set_label("Untick All");
    m_clear.signal_clicked().connect([this] { m_chosen.clear(); refill(); recount(); });
    m_restore_all.set_label("Restore All…");
    m_restore_all.signal_clicked().connect([this] { choose_folder(true); });
    m_restore_chosen.set_label("Restore Chosen…");
    m_restore_chosen.add_css_class("suggested-action");
    m_restore_chosen.signal_clicked().connect([this] { choose_folder(false); });
    bar->append(m_count);
    bar->append(m_clear);
    bar->append(m_restore_all);
    bar->append(m_restore_chosen);

    m_box.set_margin(12);
    m_box.append(m_title);
    m_box.append(m_search);
    m_box.append(m_scroll);
    m_box.append(m_shown);
    m_box.append(m_skipped);
    m_box.append(*bar);
    set_child(m_box);

    refill();
    recount();
}

bool BrowseWindow::covered(const std::string& p) const {
    for (std::string q = p;;) {
        if (m_chosen.count(q)) return true;
        const auto slash = q.rfind('/');
        if (slash == std::string::npos) return false;
        q.resize(slash);
    }
}

void BrowseWindow::refill() {
    const std::string want = lower(m_search.get_text());
    std::vector<Glib::ustring> rows;
    std::size_t matched = 0;
    for (const auto& e : m_ix->entries) {
        if (!want.empty() && lower(e.path).find(want) == std::string::npos) continue;
        ++matched;
        if (rows.size() < kMaxShown) rows.emplace_back(e.path);
    }
    m_model->splice(0, m_model->get_n_items(), rows);
    if (matched > rows.size())
        m_shown.set_text("Showing the first " + std::to_string(rows.size()) + " of " + std::to_string(matched) + " -- search to narrow it.");
    else
        m_shown.set_text(want.empty() ? std::to_string(matched) + " entries" : std::to_string(matched) + " match");
}

void BrowseWindow::recount() {
    std::uint64_t files = 0, bytes = 0;
    if (!m_chosen.empty())
        for (const auto& e : m_ix->entries)
            if (e.type == 'f' && covered(e.path)) { ++files; bytes += e.size; }
    m_count.set_text(m_chosen.empty() ? "Tick files or folders to restore just those."
                                      : std::to_string(files) + (files == 1 ? " file" : " files") + " chosen (" + human(bytes) + ")");
    m_restore_chosen.set_sensitive(!m_chosen.empty());
    m_clear.set_sensitive(!m_chosen.empty());
}

void BrowseWindow::choose_folder(bool all) {
    auto dialog = Gtk::FileDialog::create();
    dialog->set_title("Restore into which folder?");
    dialog->set_accept_label("Restore Here");
    dialog->select_folder(*this, [this, dialog, all](const Glib::RefPtr<Gio::AsyncResult>& r) {
        Glib::RefPtr<Gio::File> f;
        try { f = dialog->select_folder_finish(r); } catch (const Glib::Error&) { return; }
        if (!f) return;
        std::vector<std::string> paths;
        std::uint64_t files = 0, bytes = 0;
        for (const auto& e : m_ix->entries)
            if (e.type == 'f' && (all || covered(e.path))) { ++files; bytes += e.size; }
        if (!all) paths.assign(m_chosen.begin(), m_chosen.end());
        auto cb = m_on_restore;   // this window closes inside the call
        cb(std::move(paths), bytes, files, fs::path(f->get_path()));
    });
}

}  // namespace samson
