#include "TrashPage.hpp"
#include "Log.hpp"
#include "catalog/Health.hpp"
#include "prefs/Settings.hpp"

#include <glibmm/markup.h>
#include <gtkmm/alertdialog.h>
#include <gtkmm/gestureclick.h>
#include <gtkmm/image.h>
#include <gtkmm/separator.h>
#include <gtkmm/window.h>

#include <cstdio>
#include <ctime>

namespace samson {

namespace fs = std::filesystem;
namespace org = samson::originals;

namespace {
std::string tilde(const std::string& s) {
    const std::string h = prefs::home_dir().string();
    if (!h.empty() && h != "/" && s.rfind(h + "/", 0) == 0) return "~" + s.substr(h.size());
    return s;
}
std::string human(std::uint64_t n) {
    const char* u[] = {"bytes", "kB", "MB", "GB", "TB"};
    double v = static_cast<double>(n);
    int i = 0;
    while (v >= 1000.0 && i < 4) { v /= 1000.0; ++i; }
    char b[32];
    if (i == 0) std::snprintf(b, sizeof b, "%llu bytes", static_cast<unsigned long long>(n));
    else std::snprintf(b, sizeof b, "%.1f %s", v, u[i]);
    return b;
}
std::string ago(const std::string& iso) {
    const std::time_t t = catalog::health::parse_iso(iso);
    if (!t) return "some time ago";
    const long d = static_cast<long>((std::time(nullptr) - t) / 86400);
    if (d <= 0) return "today";
    if (d == 1) return "yesterday";
    return std::to_string(d) + " days ago";
}
std::string local(const std::string& iso) {
    const std::time_t t = catalog::health::parse_iso(iso);
    if (!t) return iso;
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M", std::localtime(&t));
    return buf;
}
bool is_folder(const org::TrashItem& t) {
    std::error_code ec;
    return fs::is_directory(fs::symlink_status(t.what, ec));
}
}  // namespace

TrashPage::TrashPage(Host host)
    : widgets::Box("trash.page", Gtk::Orientation::VERTICAL, 8),
      m_host(std::move(host)),
      m_summary("trash.summary"),
      m_scroll("trash.scroll"),
      m_list("trash.list"),
      m_empty("trash.empty"),
      m_status("trash.status"),
      m_where_text("trash.where"),
      m_where_open("trash.where_open"),
      m_where_file("trash.file"),
      m_reload("trash.reload"),
      m_put_back("trash.put_back"),
      m_delete("trash.delete"),
      m_empty_all("trash.empty_all") {}

void TrashPage::build() {
    set_margin(12);
    m_summary.set_xalign(0.0f);
    append(m_summary);

    // s015 (M10 CP3b): where kept originals live, and what waits.
    m_where.set_margin_top(2);
    m_where.set_margin_bottom(4);
    m_where_text.set_xalign(0.0f);
    m_where_text.set_wrap(true);
    m_where_text.set_hexpand(true);
    m_where_open.set_label("Open…");
    m_where_open.set_valign(Gtk::Align::CENTER);
    m_where_open.signal_clicked().connect([this] { if (m_host.open_container && !m_hp.box.empty()) m_host.open_container(m_hp.box); });
    m_where_file.set_label("File Them");
    m_where_file.set_valign(Gtk::Align::CENTER);
    m_where_file.add_css_class("suggested-action");
    m_where_file.signal_clicked().connect([this] { on_file(); });
    m_where.append(m_where_text);
    m_where.append(m_where_open);
    m_where.append(m_where_file);
    m_where.set_visible(false);
    append(m_where);

    widgets::setup_grid(m_list, Gtk::SelectionMode::MULTIPLE);
    m_list.signal_selected_children_changed().connect([this] {
        if (m_painting) return;
        m_sel.clear();
        for (auto* c : m_list.get_selected_children()) m_sel.insert(c->get_name());
        update_buttons();
        if (m_host.changed) m_host.changed();
    });
    m_list.signal_child_activated().connect([this](Gtk::FlowBoxChild*) { on_put_back(); });
    // A plain click picks ONE (Finder); Ctrl / Shift as GTK does (as Health).
    auto click = Gtk::GestureClick::create();
    click->set_propagation_phase(Gtk::PropagationPhase::CAPTURE);
    click->signal_pressed().connect([this, c = click.get()](int n, double x, double y) {
        const auto mods = c->get_current_event_state() & (Gdk::ModifierType::CONTROL_MASK | Gdk::ModifierType::SHIFT_MASK);
        if (mods != Gdk::ModifierType{}) return;
        auto* card = m_list.get_child_at_pos(static_cast<int>(x), static_cast<int>(y));
        if (!card) return;
        if (n == 2) {   // the first press was claimed here, so GTK never sees a double-click: Put Back
            c->set_state(Gtk::EventSequenceState::CLAIMED);
            on_put_back();
            return;
        }
        if (n > 2) return;
        m_list.unselect_all();
        m_list.select_child(*card);
        card->grab_focus();
        c->set_state(Gtk::EventSequenceState::CLAIMED);
    });
    m_list.add_controller(click);
    m_scroll.set_child(m_list);
    m_scroll.set_policy(Gtk::PolicyType::NEVER, Gtk::PolicyType::AUTOMATIC);
    m_scroll.set_vexpand(true);
    append(m_scroll);

    m_empty.set_justify(Gtk::Justification::CENTER);
    m_empty.add_css_class("dim-label");
    m_empty.set_vexpand(true);
    m_empty.set_markup("<big>Samson Trash is empty</big>\n\n"
                       "An original comes here once it passes every check:\n"
                       "unchanged since it was sealed, a Deep Check passed,\n"
                       "and a copy of the sealed file in the second home.");
    append(m_empty);

    auto help = Gtk::make_managed<Gtk::Label>();
    help->set_markup("<small><b>Put Back</b> returns an original to seal-done (or double-click it). "
                     "<b>Delete Permanently</b> and <b>Empty Trash</b> ask first and cannot be undone -- "
                     "the sealed file stays, and opens with either YubiKey or the paper code.</small>");
    help->set_wrap(true);
    help->set_xalign(0.0f);
    help->add_css_class("dim-label");
    append(*help);
    append(*Gtk::make_managed<Gtk::Separator>());
    m_status.set_xalign(0.0f);
    m_status.set_wrap(true);
    m_status.set_visible(false);
    append(m_status);

    m_reload.set_tool("view-refresh-symbolic", "Refresh", "Look again");
    m_reload.signal_clicked().connect([this] { shown(); });
    m_tools_start.append(m_reload);
    m_put_back.set_tool("edit-undo-symbolic", "Put Back", "Back to seal-done, where it came from");
    m_put_back.signal_clicked().connect([this] { on_put_back(); });
    m_delete.set_tool("edit-delete-symbolic", "Delete", "Delete Permanently -- asks first");
    m_delete.signal_clicked().connect([this] { on_delete(); });
    m_empty_all.set_tool("user-trash-full-symbolic", "Empty", "Empty Samson Trash -- asks first");
    m_empty_all.add_css_class("destructive-action");
    m_empty_all.signal_clicked().connect([this] { on_empty(); });
    m_tools_end.append(m_put_back);
    m_tools_end.append(m_delete);
    m_tools_end.append(m_empty_all);
    shown();
}

void TrashPage::shown() {
    m_hp = org::paths_now();   // s015: inside the originals container, open or locked
    m_waiting = org::waiting(m_hp).size();
    m_older = org::older_count(m_hp);
    m_moved = org::mount_moved(m_hp);
    m_items = org::trash_list(m_hp);
    std::set<std::string> keep;
    for (const auto& t : m_items)
        if (m_sel.count(t.slot.string())) keep.insert(t.slot.string());
    m_sel = std::move(keep);
    repaint();
}

void TrashPage::repaint() {
    m_painting = true;
    while (auto* c = m_list.get_first_child()) m_list.remove(*c);
    std::uint64_t bytes = 0;
    for (const auto& t : m_items) {
        bytes += t.bytes;
        const bool folder = is_folder(t);
        auto card = widgets::make_card(t.slot.string(),
                                       widgets::make_tile(folder ? "folder-symbolic" : "text-x-generic-symbolic", true, 46,
                                                          folder ? "folder" : "file"),
                                       "<b>" + Glib::Markup::escape_text(t.name) + "</b>",
                                       tilde(t.from) + (t.bytes ? " · " + human(t.bytes) : ""));
        widgets::card_status(card, widgets::Dot::Off, "Moved here " + ago(t.moved_at));
        m_list.append(*card.child);
        if (m_sel.count(t.slot.string())) m_list.select_child(*card.child);
    }
    m_scroll.set_visible(!m_items.empty());
    m_empty.set_visible(m_items.empty() && !m_hp.locked);
    paint_where();
    const int days = prefs::load().empty_trash_days;
    if (m_hp.locked) m_summary.set_markup("<b>Locked</b>");
    else m_summary.set_markup(m_items.empty() ? std::string("<b>Empty</b>")
                                         : "<b>" + std::to_string(m_items.size()) + (m_items.size() == 1 ? " original" : " originals") +
                                               "</b>  ·  " + human(bytes) +
                                               (days > 0 ? "  ·  emptied after " + std::to_string(days) + " days" : ""));
    m_painting = false;
    update_buttons();
    if (m_host.changed) m_host.changed();
}

void TrashPage::update_buttons() {
    const std::size_t n = m_filing ? 0 : m_sel.size();
    m_put_back.set_sensitive(n > 0);
    m_delete.set_sensitive(n > 0);
    m_empty_all.set_sensitive(!m_items.empty() && !m_filing);
    m_put_back.set_label(n > 1 ? "Put Back " + std::to_string(n) : "Put Back");
    m_delete.set_label(n > 1 ? "Delete " + std::to_string(n) : "Delete");
}

std::vector<org::TrashItem> TrashPage::picked() const {
    std::vector<org::TrashItem> out;
    for (const auto& t : m_items)
        if (m_sel.count(t.slot.string())) out.push_back(t);
    return out;
}

Gtk::Window* TrashPage::window() { return dynamic_cast<Gtk::Window*>(get_root()); }

void TrashPage::status(const std::string& text, const char* css) { widgets::show_status(m_status, text, css); }

void TrashPage::on_put_back() {
    const auto ts = picked();
    if (ts.empty()) return;
    std::size_t back = 0;
    std::string why;
    for (const auto& t : ts) {
        if (auto w = org::put_back(t, m_hp); w.empty()) ++back;
        else if (why.empty()) why = t.name + ": " + w;
    }
    if (auto lg = log::get(log::Area::App)) lg->info("trash: {} put back", back);
    m_sel.clear();
    shown();
    if (why.empty()) status(std::to_string(back) + (back == 1 ? " original" : " originals") + " back in seal-done.", "success");
    else status(std::to_string(back) + " back; " + why, "warning");
}

void TrashPage::on_delete() {
    const auto ts = picked();
    if (ts.empty() || !window()) return;
    std::uint64_t bytes = 0;
    for (const auto& t : ts) bytes += t.bytes;
    auto ask = Gtk::AlertDialog::create(ts.size() == 1 ? "Delete “" + ts[0].name + "” for good?"
                                                       : "Delete " + std::to_string(ts.size()) + " originals for good?");
    ask->set_detail(human(bytes) + ". This cannot be undone. The sealed " + (ts.size() == 1 ? "file stays" : "files stay") +
                    " -- either YubiKey or the paper code opens " + (ts.size() == 1 ? "it." : "them."));
    ask->set_buttons({"Delete Permanently", "Cancel"});
    ask->set_cancel_button(1);
    ask->set_default_button(1);
    ask->choose(*window(), [this, ask, ts](const Glib::RefPtr<Gio::AsyncResult>& r) {
        int pick = -1;
        try { pick = ask->choose_finish(r); } catch (const Glib::Error&) { return; }
        if (pick != 0) return;
        std::size_t gone = 0;
        std::string why;
        for (const auto& t : ts) {
            if (auto w = org::delete_forever(t, m_hp); w.empty()) ++gone;
            else if (why.empty()) why = t.name + ": " + w;
        }
        if (auto lg = log::get(log::Area::App)) lg->info("trash: {} deleted for good", gone);
        m_sel.clear();
        shown();
        if (why.empty()) status(std::to_string(gone) + " deleted for good.", "success");
        else status(std::to_string(gone) + " deleted; " + why, "warning");
    });
}

void TrashPage::on_empty() {
    if (m_items.empty() || !window()) return;
    std::uint64_t bytes = 0;
    for (const auto& t : m_items) bytes += t.bytes;
    auto ask = Gtk::AlertDialog::create("Empty Samson Trash?");
    ask->set_detail(std::to_string(m_items.size()) + (m_items.size() == 1 ? " original, " : " originals, ") + human(bytes) +
                    ", deleted for good. This cannot be undone. The sealed files stay.");
    ask->set_buttons({"Empty Trash", "Cancel"});
    ask->set_cancel_button(1);
    ask->set_default_button(1);
    ask->choose(*window(), [this, ask](const Glib::RefPtr<Gio::AsyncResult>& r) {
        int pick = -1;
        try { pick = ask->choose_finish(r); } catch (const Glib::Error&) { return; }
        if (pick != 0) return;
        const auto er = org::empty_trash(0, m_hp);
        if (auto lg = log::get(log::Area::App)) lg->info("trash: emptied, {} deleted for good", er.removed);
        m_sel.clear();
        shown();
        if (er.problems.empty()) status("Emptied: " + std::to_string(er.removed) + " deleted for good.", "success");
        else status(std::to_string(er.removed) + " deleted; " + er.problems.front(), "warning");
    });
}

std::string TrashPage::summary() const {
    std::string s = m_hp.locked ? std::string("Locked")
                  : m_items.empty() ? std::string("Empty")
                                    : std::to_string(m_items.size()) + (m_items.size() == 1 ? " original" : " originals");
    if (m_waiting) s += " · " + std::to_string(m_waiting) + " waiting";
    return s;
}

std::string TrashPage::waiting_note() const {
    if (!m_waiting || m_hp.box.empty()) return "";
    return std::to_string(m_waiting) + (m_waiting == 1 ? " original" : " originals") + " waiting -- open " +
           org::box_name(m_hp) + " to file them";
}

void TrashPage::paint_where() {
    if (m_hp.box.empty()) {
        // No container named any more, but some still wait from when one was.
        m_where.set_visible(m_waiting > 0);
        if (!m_waiting) return;
        m_where_text.set_markup("<b>" + std::to_string(m_waiting) + (m_waiting == 1 ? " original" : " originals") +
                                " waiting</b> -- File Them puts them in " +
                                Glib::Markup::escape_text(tilde(m_hp.done.string())) + (m_filing ? "\nFiling…" : ""));
        m_where_open.set_visible(false);
        m_where_file.set_visible(true);
        m_where_file.set_sensitive(!m_filing);
        return;
    }
    m_where.set_visible(true);
    const std::string name = "<b>" + Glib::Markup::escape_text(org::box_name(m_hp)) + "</b>";
    std::string t;
    if (m_hp.locked) {
        t = "Kept originals and Samson Trash are inside " + name + ", which is locked.";
        if (m_waiting)
            t += "\n<b>" + std::to_string(m_waiting) + (m_waiting == 1 ? " original" : " originals") + " waiting</b> -- open " +
                 name + " to file them.";
    } else {
        t = "Kept originals and Samson Trash are inside " + name + "  <span alpha='60%'>" +
            Glib::Markup::escape_text(tilde(m_hp.done.parent_path().string())) + "</span>";
        if (m_waiting)
            t += "\n<b>" + std::to_string(m_waiting) + (m_waiting == 1 ? " original" : " originals") +
                 " waiting</b> -- Samson files them in a moment, or File Them now.";
        if (m_older)
            t += "\n" + std::to_string(m_older) + (m_older == 1 ? " item from before is" : " items from before are") + " still in " +
                 Glib::Markup::escape_text(tilde(m_hp.root.string())) + " -- File Them moves them in (the catalog unlocked).";
        if (m_moved) t += "\nIt opened at a new place -- File Them tells the catalog.";
    }
    if (m_filing) t += "\nFiling…";
    m_where_text.set_markup(t);
    m_where_open.set_label("Open " + org::box_name(m_hp) + "…");
    m_where_open.set_visible(m_hp.locked);
    m_where_file.set_visible(!m_hp.locked && (m_waiting || m_older || m_moved));
    m_where_file.set_sensitive(!m_filing);
}

void TrashPage::on_file() {
    if (m_filing || m_hp.locked || !m_host.runner) return;
    if (m_host.other_busy && m_host.other_busy()) { status("Busy -- wait for the other run to finish.", "warning"); return; }
    // The catalog is told where each older one goes -- so those wait for it to be open.
    const bool cat_open = m_host.catalog && m_host.catalog();
    const bool older = (m_older || m_moved) && cat_open;
    m_older_left = (m_older || m_moved) && !cat_open;
    if (!m_waiting && m_older_left) {
        status("Unlock the catalog first (Library -> Catalog): it is told where each older one goes. Then File Them again.",
               "warning");
        if (m_host.show_catalog) m_host.show_catalog();
        return;
    }
    std::vector<vault::Recipient> rs = m_host.recipients ? m_host.recipients() : std::vector<vault::Recipient>{};
    m_filing = true;
    m_filed = std::make_shared<org::FileResult>();
    if (m_host.task_started) m_host.task_started();
    paint_where();
    update_buttons();
    status("Filing originals in " + org::box_name(m_hp) + "…", "dim-label");
    if (auto lg = log::get(log::Area::Jobs)) lg->info("originals: filing {} waiting, {} older", m_waiting, m_older);
    auto res = m_filed;
    const hot::Paths hp = m_hp;
    m_filing_hp = m_hp;   // the catalog is told about THIS place, whatever shown() reads meanwhile
    m_host.runner->run_task([hp, rs, older, res] {
        if (!rs.empty()) {
            auto w = org::file_waiting(hp, rs);
            res->filed += w.filed;
            res->bytes += w.bytes;
            res->problems = std::move(w.problems);
            res->catalog = w.catalog;
        }
        if (older) {
            auto o = org::file_older(hp);
            res->filed += o.filed;
            res->trash += o.trash;
            res->bytes += o.bytes;
            res->problems.insert(res->problems.end(), o.problems.begin(), o.problems.end());
            res->moved = std::move(o.moved);
        }
        return std::string();
    }, m_host.wake);
}

void TrashPage::on_event(const core::RunEvent& e) {
    using T = core::RunEvent::Type;
    if (e.type != T::Finished && e.type != T::Failed) return;
    m_filing = false;
    std::string told;
    // Everything written down for the catalog (this run's moves, other mounts, an
    // earlier run's that could not be told) -- told now if it is open.
    if (org::mount_moved(m_filing_hp)) {
        if (catalog::Catalog* c = m_host.catalog ? m_host.catalog() : nullptr) told = org::tell_catalog(m_filing_hp, *c);
        else told = "the catalog was locked meanwhile -- unlock it and File Them again";
    }
    if (m_host.task_ended) m_host.task_ended();
    const auto r = m_filed ? *m_filed : org::FileResult{};
    m_filed.reset();
    if (auto lg = log::get(log::Area::Jobs)) lg->info("originals: filed {}, {} trash item(s), {} problem(s)", r.filed, r.trash, r.problems.size());
    shown();
    std::string msg = std::to_string(r.filed) + (r.filed == 1 ? " original" : " originals") +
                      (r.trash ? " and " + std::to_string(r.trash) + " Samson Trash " + (r.trash == 1 ? "item" : "items") : "") +
                      " filed in " + org::box_name(m_hp) + " (" + human(r.bytes) + ").";
    if (e.type == T::Failed) status("Filing stopped: " + e.msg, "error");
    else if (!r.problems.empty()) status(msg + " " + std::to_string(r.problems.size()) + " stayed: " + r.problems.front(), "warning");
    else if (!told.empty()) status(msg + " But " + told + ".", "warning");
    else if (!r.catalog.empty()) status(msg + " The catalog: " + r.catalog + ".", "warning");
    else if (m_older_left) status(msg + " The older ones wait for the catalog: unlock it (Library -> Catalog), then File Them again.", "warning");
    else status(msg, "success");
    m_older_left = false;
}

InfoView TrashPage::info() const {
    InfoView v;
    v.empty = m_sel.size() > 1 ? std::to_string(m_sel.size()) + " originals picked." : "Pick an original.";
    if (m_sel.size() != 1) return v;
    for (const auto& t : m_items) {
        if (!m_sel.count(t.slot.string())) continue;
        v.icon = is_folder(t) ? "folder-symbolic" : "text-x-generic-symbolic";
        v.title = t.name;
        v.subtitle = "In Samson Trash";
        v.rows.push_back({"From", tilde(t.from)});
        v.rows.push_back({"Moved", local(t.moved_at)});
        if (t.bytes) v.rows.push_back({"Size", human(t.bytes)});
        if (!t.sealed.empty()) v.rows.push_back({"Sealed as", tilde(t.sealed)});
        v.note = "It passed every check before it came here. Put Back returns it; Delete Permanently cannot be undone.";
        return v;
    }
    return v;
}

}  // namespace samson
