#include "ArchivePage.hpp"
#include "prefs/Settings.hpp"
#include "catalog/Record.hpp"
#include "Log.hpp"
#include "vault/Error.hpp"
#include "vault/Seal.hpp"

#include <giomm/file.h>
#include <glibmm/main.h>
#include <glibmm/markup.h>
#include <gtkmm/droptarget.h>
#include <gtkmm/filedialog.h>
#include <gtkmm/frame.h>
#include <gtkmm/listboxrow.h>
#include <gtkmm/separator.h>
#include <gtkmm/window.h>
#include <gdk/gdk.h>

#include <ctime>

// ArchivePage.cpp -- the Archive page: zones, handlers and helpers in one
// file while it is this size (Shell's category split is the model if it
// grows). Nothing here logs a path from inside an archive.

namespace samson {

namespace fs = std::filesystem;
namespace v = samson::vault;
namespace ar = samson::archive;
namespace pv = samson::core::profiles;

namespace {
std::string human(std::uint64_t n) {
    char* s = g_format_size(n);
    std::string out(s);
    g_free(s);
    return out;
}
std::string today() {
    std::time_t t = std::time(nullptr);
    char b[16];
    std::strftime(b, sizeof b, "%Y-%m-%d", std::localtime(&t));
    return b;
}
std::string mmss(std::chrono::steady_clock::duration d) {
    const auto s = std::chrono::duration_cast<std::chrono::seconds>(d).count();
    char b[32];
    if (s >= 3600) std::snprintf(b, sizeof b, "%lld:%02lld:%02lld", (long long)s / 3600, (long long)(s / 60) % 60, (long long)s % 60);
    else std::snprintf(b, sizeof b, "%lld:%02lld", (long long)s / 60, (long long)s % 60);
    return b;
}
fs::path home() {
    const char* h = std::getenv("HOME");
    return h ? fs::path(h) : fs::path("/");
}
// A path under $HOME shown as ~/...
std::string tilde(const fs::path& p) {
    const std::string h = home().string(), s = p.string();
    if (!h.empty() && s.rfind(h + "/", 0) == 0) return "~" + s.substr(h.size());
    return s;
}
Gtk::Label* section(const std::string& title) {
    auto l = Gtk::make_managed<Gtk::Label>();
    l->set_markup("<b>" + Glib::Markup::escape_text(title) + "</b>");
    l->set_xalign(0.0f);
    l->set_margin_top(10);
    return l;
}
}  // namespace

ArchivePage::ArchivePage(Host host)
    : widgets::Box("archive.page", Gtk::Orientation::VERTICAL, 8),
      m_host(std::move(host)),
      m_profile_drop("archive.profile"),
      m_new_button("archive.new"),
      m_new_pop("archive.new.popover"),
      m_new_name("archive.new.name"),
      m_new_problem("archive.new.problem"),
      m_new_create("archive.new.create"),
      m_delete_button("archive.delete"),
      m_empty_hint("archive.empty_hint"),
      m_scroll("archive.scroll"),
      m_editor("archive.editor", Gtk::Orientation::VERTICAL, 6),
      m_sources("archive.sources"),
      m_sources_hint("archive.sources.hint"),
      m_add_folder("archive.sources.add"),
      m_remove_folder("archive.sources.remove"),
      m_excludes("archive.excludes"),
      m_exclude_entry("archive.excludes.entry"),
      m_add_exclude("archive.excludes.add"),
      m_remove_exclude("archive.excludes.remove"),
      m_outbox_label("archive.outbox"),
      m_outbox_change("archive.outbox.change"),
      m_part_drop("archive.part_size"),
      m_status("archive.status"),
      m_progress("archive.progress"),
      m_skipped("archive.skipped"),
      m_skipped_list("archive.skipped.list"),
      m_cancel("archive.cancel"),
      m_create("archive.create") {}

// ── zone ────────────────────────────────────────────────────────────────────
void ArchivePage::build() {
    set_margin(12);

    // Profile row.
    auto row = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
    auto lbl = Gtk::make_managed<Gtk::Label>("Profile");
    m_profile_names = Gtk::StringList::create({});
    m_profile_drop.set_model(m_profile_names);
    m_profile_drop.set_hexpand(true);
    m_profile_drop.property_selected().signal_changed().connect([this] {
        if (m_painting) return;
        const auto i = m_profile_drop.get_selected();
        if (i == GTK_INVALID_LIST_POSITION || i >= m_profile_names->get_n_items()) return;
        const std::string pick = m_profile_names->get_string(i);
        if (pick != m_current && !m_busy) {   // the last run's results belong to the last profile
            m_progress.set_visible(false);
            m_skipped.set_visible(false);
            status("", "dim-label");
        }
        m_current = pick;
        repaint();
    });

    // New: a popover with the name, checked as it is typed.
    auto pop_box = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 6);
    pop_box->set_margin(6);
    auto pop_lbl = Gtk::make_managed<Gtk::Label>("Name for the new profile");
    pop_lbl->set_xalign(0.0f);
    m_new_name.set_placeholder_text("yearly");
    m_new_problem.add_css_class("dim-label");
    m_new_problem.set_xalign(0.0f);
    m_new_create.set_label("Create Profile");
    m_new_create.add_css_class("suggested-action");
    m_new_name.signal_changed().connect([this] {
        const std::string n = m_new_name.get_text();
        std::string why = pv::name_problem(n);
        if (why.empty() && m_profiles.get(n)) why = "that name is taken";
        m_new_problem.set_text(n.empty() ? "letters, digits, '-', '_' and '.'" : why);
        m_new_create.set_sensitive(why.empty());
    });
    m_new_name.signal_activate().connect([this] { if (m_new_create.get_sensitive()) on_new_profile(); });
    m_new_create.signal_clicked().connect([this] { on_new_profile(); });
    pop_box->append(*pop_lbl);
    pop_box->append(m_new_name);
    pop_box->append(m_new_problem);
    pop_box->append(m_new_create);
    m_new_pop.set_child(*pop_box);
    m_new_button.set_label("New…");
    m_new_button.set_popover(m_new_pop);
    m_new_pop.signal_show().connect([this] {
        m_new_name.set_text("");
        m_new_problem.set_text("letters, digits, '-', '_' and '.'");
        m_new_create.set_sensitive(false);
        m_new_name.grab_focus();
    });

    m_delete_button.set_label("Delete");
    m_delete_button.set_tooltip_text("Delete this profile (Ctrl+Z brings it back). Archives already made are not touched.");
    m_delete_button.signal_clicked().connect([this] { on_delete_profile(); });
    row->append(*lbl);
    row->append(m_profile_drop);
    row->append(m_new_button);
    row->append(m_delete_button);
    append(*row);

    m_empty_hint.set_markup("<big>No archive profile yet</big>\n\n"
                            "A profile says which folders the yearly archive gathers,\n"
                            "what it leaves out, and where the finished archive goes.\n"
                            "<b>New…</b> makes one.");
    m_empty_hint.set_justify(Gtk::Justification::CENTER);
    m_empty_hint.add_css_class("dim-label");
    m_empty_hint.set_vexpand(true);
    append(m_empty_hint);

    // Folders.
    m_editor.append(*section("Folders to archive"));
    m_sources.set_selection_mode(Gtk::SelectionMode::MULTIPLE);
    m_sources.add_css_class("boxed-list");
    m_sources.signal_selected_rows_changed().connect([this] { if (!m_painting) update_buttons(); });
    m_editor.append(m_sources);
    m_sources_hint.set_text("No folders yet -- Add Folder…, or drop folders from Files onto this page.");
    m_sources_hint.add_css_class("dim-label");
    m_sources_hint.set_xalign(0.0f);
    m_editor.append(m_sources_hint);
    auto sbar = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
    m_add_folder.set_label("Add Folder…");
    m_add_folder.signal_clicked().connect([this] { on_add_folders(); });
    m_remove_folder.set_label("Remove");
    m_remove_folder.signal_clicked().connect([this] { on_remove_folders(); });
    sbar->append(m_add_folder);
    sbar->append(m_remove_folder);
    m_editor.append(*sbar);

    // Leave out.
    m_editor.append(*section("Leave out"));
    auto ex_help = Gtk::make_managed<Gtk::Label>();
    ex_help->set_markup("<small>A name is left out wherever it appears (<tt>node_modules</tt>, <tt>*.iso</tt>); "
                        "a pattern with <tt>/</tt> is a path inside its folder (<tt>Projects/old</tt>).</small>");
    ex_help->set_wrap(true);
    ex_help->set_xalign(0.0f);
    ex_help->add_css_class("dim-label");
    m_editor.append(*ex_help);
    m_excludes.set_selection_mode(Gtk::SelectionMode::MULTIPLE);
    m_excludes.add_css_class("boxed-list");
    m_excludes.signal_selected_rows_changed().connect([this] { if (!m_painting) update_buttons(); });
    m_editor.append(m_excludes);
    auto ebar = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
    m_exclude_entry.set_placeholder_text("*.iso");
    m_exclude_entry.set_hexpand(true);
    m_exclude_entry.signal_activate().connect([this] { on_add_exclude(); });
    m_exclude_entry.signal_changed().connect([this] { update_buttons(); });
    m_add_exclude.set_label("Leave Out");
    m_add_exclude.signal_clicked().connect([this] { on_add_exclude(); });
    m_remove_exclude.set_label("Remove");
    m_remove_exclude.signal_clicked().connect([this] { on_remove_excludes(); });
    ebar->append(m_exclude_entry);
    ebar->append(m_add_exclude);
    ebar->append(m_remove_exclude);
    m_editor.append(*ebar);

    // Outbox + part size.
    m_editor.append(*section("Outbox"));
    auto obar = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
    m_outbox_label.set_xalign(0.0f);
    m_outbox_label.set_hexpand(true);
    m_outbox_label.set_ellipsize(Pango::EllipsizeMode::START);
    m_outbox_change.set_label("Change…");
    m_outbox_change.signal_clicked().connect([this] { on_change_outbox(); });
    auto plbl = Gtk::make_managed<Gtk::Label>("Parts of");
    plbl->set_margin_start(12);
    m_part_names = Gtk::StringList::create({});
    m_part_drop.set_model(m_part_names);
    m_part_drop.set_tooltip_text("The archive is cut into parts of this size for uploading");
    m_part_drop.property_selected().signal_changed().connect([this] { if (!m_painting) on_part_size(); });
    obar->append(m_outbox_label);
    obar->append(m_outbox_change);
    obar->append(*plbl);
    obar->append(m_part_drop);
    m_editor.append(*obar);

    m_scroll.set_child(m_editor);
    m_scroll.set_policy(Gtk::PolicyType::NEVER, Gtk::PolicyType::AUTOMATIC);
    m_scroll.set_vexpand(true);
    append(m_scroll);

    // The run.
    append(*Gtk::make_managed<Gtk::Separator>());
    m_status.set_xalign(0.0f);
    m_status.set_wrap(true);
    m_status.set_visible(false);
    append(m_status);
    m_progress.set_show_text(true);
    m_progress.set_visible(false);
    append(m_progress);
    m_skipped_list.set_selection_mode(Gtk::SelectionMode::NONE);
    m_skipped_list.add_css_class("boxed-list");
    auto sk_scroll = Gtk::make_managed<Gtk::ScrolledWindow>();
    sk_scroll->set_child(m_skipped_list);
    sk_scroll->set_policy(Gtk::PolicyType::NEVER, Gtk::PolicyType::AUTOMATIC);
    sk_scroll->set_max_content_height(160);
    sk_scroll->set_propagate_natural_height(true);
    m_skipped.set_child(*sk_scroll);
    m_skipped.set_visible(false);
    append(m_skipped);

    m_cancel.set_tool("process-stop-symbolic", "Cancel");
    m_cancel.signal_clicked().connect([this] { on_cancel(); });
    m_create.set_tool("package-x-generic-symbolic", "Create", "Create Archive -- tar, seal and split this profile's folders");
    m_create.add_css_class("suggested-action");
    m_create.signal_clicked().connect([this] { on_create(); });
    m_tools_end.append(m_cancel);
    m_tools_end.append(m_create);

    // Folders dropped from GNOME Files join the current profile.
    auto drop = Gtk::DropTarget::create(GDK_TYPE_FILE_LIST, Gdk::DragAction::COPY);
    drop->signal_drop().connect(
        [this](const Glib::ValueBase& value, double, double) {
            if (!G_VALUE_HOLDS(value.gobj(), GDK_TYPE_FILE_LIST)) return false;
            auto* list = static_cast<GdkFileList*>(g_value_get_boxed(value.gobj()));
            std::vector<fs::path> dirs;
            std::size_t not_dirs = 0;
            GSList* files = gdk_file_list_get_files(list);
            for (GSList* l = files; l; l = l->next)
                if (char* p = g_file_get_path(G_FILE(l->data))) {
                    std::error_code ec;
                    if (fs::is_directory(p, ec)) dirs.emplace_back(p); else ++not_dirs;
                    g_free(p);
                }
            g_slist_free(files);
            if (not_dirs) status("Only folders can be archived -- " + std::to_string(not_dirs) + " file(s) ignored. "
                                 "To seal single files, use the Files page.", "warning");
            add_folders(dirs);
            return true;
        }, false);
    add_controller(drop);

    // The store <-> journal <-> page wiring.
    m_profiles.set_door([this] { return m_journal.open(); });
    m_journal.set_selection_source([this] { return m_current.empty() ? std::vector<std::string>{} : std::vector<std::string>{m_current}; });
    m_journal.set_on_change([this] { if (m_host.journal_changed) m_host.journal_changed(); });
    m_profiles.load();
    if (!m_profiles.ids().empty()) m_current = m_profiles.ids().front();
    if (!m_profiles.load_errors().empty())
        status("Some profiles could not be read: " + m_profiles.load_errors().front(), "warning");
    if (auto lg = log::get(log::Area::Jobs)) lg->info("archive: {} profile(s)", m_profiles.ids().size());
    repaint();
}

// ── handlers ────────────────────────────────────────────────────────────────
void ArchivePage::on_new_profile() {
    const std::string n = m_new_name.get_text();
    if (!pv::create(m_journal, m_profiles, n, prefs::outbox_dir())) return;   // s014: Preferences -> Paths
    m_new_pop.popdown();
    m_current = n;
    status("Profile “" + n + "” made. Add the folders it should gather.", "dim-label");
    repaint();
}

void ArchivePage::on_delete_profile() {
    if (m_busy || m_current.empty()) return;
    const std::string gone = m_current;
    if (!pv::remove(m_journal, m_profiles, gone)) return;
    const auto ids = m_profiles.ids();
    m_current = ids.empty() ? std::string() : ids.front();
    m_journal.reselect(m_current.empty() ? std::vector<std::string>{} : std::vector<std::string>{m_current});
    status("Deleted profile “" + gone + "” (Ctrl+Z brings it back). Archives it made are untouched.", "dim-label");
    repaint();
}

void ArchivePage::on_add_folders() {
    auto dialog = Gtk::FileDialog::create();
    dialog->set_title("Folders to Archive");
    auto* win = window();
    if (!win) return;
    dialog->select_multiple_folders(*win, [this, dialog](const Glib::RefPtr<Gio::AsyncResult>& r) {
        try {
            std::vector<fs::path> dirs;
            for (const auto& f : dialog->select_multiple_folders_finish(r))
                if (f) dirs.emplace_back(f->get_path());
            add_folders(dirs);
        } catch (const Glib::Error&) {}   // dismissed
    });
}

void ArchivePage::add_folders(const std::vector<fs::path>& dirs) {
    if (m_busy || m_current.empty() || dirs.empty()) {
        if (m_current.empty() && !dirs.empty()) status("Make a profile first (New…).", "warning");
        return;
    }
    // Two sources with the same folder name would collide inside the tar;
    // create() refuses that, so say so now, by name.
    auto pr = *current();
    for (const auto& d : dirs) {
        const auto leaf = ar::base_name(d);
        for (const auto& s : pr.sources)
            if (ar::base_name(s) == leaf && s != d.lexically_normal()) {
                m_host.alert("Two folders named “" + leaf + "”",
                             "The archive keeps each folder under its own name, so it cannot hold both\n" +
                             s.string() + "\n" + d.string() + "\nRemove one first.");
                return;
            }
    }
    if (!pv::add_sources(m_journal, m_profiles, m_current, dirs)) { status("Already in the profile.", "dim-label"); return; }
    if (!m_profiles.last_error().empty()) status("Could not save the profile: " + m_profiles.last_error(), "error");
    repaint();
}

void ArchivePage::on_remove_folders() {
    if (m_busy) return;
    auto pr = current();
    if (!pr) return;
    std::vector<fs::path> pick;
    for (auto* row : m_sources.get_selected_rows()) {
        const int i = row->get_index();
        if (i >= 0 && static_cast<std::size_t>(i) < pr->sources.size()) pick.push_back(pr->sources[static_cast<std::size_t>(i)]);
    }
    if (pv::remove_sources(m_journal, m_profiles, m_current, pick)) repaint();
}

void ArchivePage::on_add_exclude() {
    if (m_busy || m_current.empty()) return;
    if (pv::add_exclude(m_journal, m_profiles, m_current, m_exclude_entry.get_text())) {
        m_exclude_entry.set_text("");
        repaint();
    }
}

void ArchivePage::on_remove_excludes() {
    if (m_busy) return;
    auto pr = current();
    if (!pr) return;
    std::vector<std::string> pick;
    for (auto* row : m_excludes.get_selected_rows()) {
        const int i = row->get_index();
        if (i >= 0 && static_cast<std::size_t>(i) < pr->excludes.size()) pick.push_back(pr->excludes[static_cast<std::size_t>(i)]);
    }
    if (pv::remove_excludes(m_journal, m_profiles, m_current, pick)) repaint();
}

void ArchivePage::on_change_outbox() {
    if (m_busy || m_current.empty()) return;
    auto dialog = Gtk::FileDialog::create();
    dialog->set_title("Outbox -- where finished archives go");
    std::error_code ec;
    if (auto pr = current(); pr && fs::is_directory(pr->outbox, ec)) dialog->set_initial_folder(Gio::File::create_for_path(pr->outbox.string()));
    auto* win = window();
    if (!win) return;
    dialog->select_folder(*win, [this, dialog](const Glib::RefPtr<Gio::AsyncResult>& r) {
        try {
            auto f = dialog->select_folder_finish(r);
            if (f && pv::set_outbox(m_journal, m_profiles, m_current, f->get_path())) {
                repaint();
                if (m_host.archive_made) m_host.archive_made();   // the Archives page looks in a new place
            }
        } catch (const Glib::Error&) {}
    });
}

void ArchivePage::on_part_size() {
    if (m_busy || m_current.empty()) return;
    const auto i = m_part_drop.get_selected();
    if (i == GTK_INVALID_LIST_POSITION || i >= m_part_values.size()) return;
    pv::set_part_size(m_journal, m_profiles, m_current, m_part_values[i]);
}

void ArchivePage::on_create() {
    if (m_busy || (m_host.other_busy && m_host.other_busy())) return;
    auto pr = current();
    if (!pr) return;
    if (pr->sources.empty()) { m_host.alert("Nothing to archive yet", "Add the folders this profile should gather."); return; }
    const auto rs = m_host.recipients();
    try { v::check_policy(rs); }
    catch (const v::Error& e) {
        m_host.alert("Your keys are not set up for sealing yet",
                     std::string(e.what()) + "\n\nSet up each YubiKey with tools/yubikey-setup.sh and the "
                     "paper key with samson-cli keys add-recovery, then Refresh on the Keys page.");
        return;
    }
    const std::string date = today();
    {
        std::error_code ec;
        if (fs::exists(pr->outbox / (pr->name + "-" + date), ec)) {
            m_host.alert("Today's archive already exists",
                         (pr->outbox / (pr->name + "-" + date)).string() +
                         "\n\nOne archive per profile per day. Move or rename that folder to make another.");
            return;
        }
    }

    m_busy = true;
    m_total = 0;
    m_verifying = false;
    m_started = std::chrono::steady_clock::now();
    m_stop = std::make_shared<std::atomic<bool>>(false);
    m_result = std::make_shared<ar::CreateResult>();
    m_skipped.set_visible(false);
    m_progress.set_fraction(0.0);
    m_progress.set_text("Counting…");
    m_progress.set_visible(true);
    status("Counting what “" + pr->name + "” will gather…", "dim-label");
    if (m_host.task_started) m_host.task_started();
    if (auto lg = log::get(log::Area::Jobs)) lg->info("archive create: {} ({} source(s))", pr->name, pr->sources.size());

    core::Runner* runner = m_host.runner;
    auto stop = m_stop;
    auto result = m_result;
    const ar::Profile prof = *pr;
    runner->run_task([runner, stop, result, prof, rs, date] {
        using Clock = std::chrono::steady_clock;
        auto last = Clock::time_point{};
        // Every tick checks Cancel; at most ten window updates a second.
        auto reporter = [&](const char* phase) {
            return [&, phase](const std::string& what, std::uint64_t n) {
                if (*stop) throw v::Error(v::Errc::Cancelled, "cancelled");
                const auto now = Clock::now();
                if (!what.empty() || now - last >= std::chrono::milliseconds(100)) {
                    last = now;
                    runner->post({core::RunEvent::Type::Progress, "", phase, what, n});
                }
            };
        };
        const auto sc = ar::scan(prof, reporter("scan"));
        runner->post({core::RunEvent::Type::Progress, "", "total", std::to_string(sc.files) + " files", sc.bytes});
        *result = ar::create(prof, rs, date, reporter("create"));
        // s012 (M8): into the catalog with its listing. Quiet: the archive stands either way.
        catalog::note(catalog::archive_entry(*result, prof.sources, "archive"), rs);
        return std::string("made");
    }, m_host.wake);
    update_buttons();
}

void ArchivePage::on_cancel() {
    if (!m_busy || !m_stop) return;
    *m_stop = true;
    m_cancel.set_sensitive(false);
    status("Stopping… the half-made archive will be deleted.", "warning");
}

void ArchivePage::undo() {
    if (m_busy) return;
    const auto r = m_journal.undo();
    if (!r.done) return;
    if (!r.selection.empty()) m_current = r.selection.front();
    if (!m_profiles.get(m_current)) { const auto ids = m_profiles.ids(); m_current = ids.empty() ? "" : ids.front(); }
    status("Undid: " + r.label, "dim-label");
    repaint();
}

void ArchivePage::redo() {
    if (m_busy) return;
    const auto r = m_journal.redo();
    if (!r.done) return;
    if (!r.selection.empty()) m_current = r.selection.front();
    if (!m_profiles.get(m_current)) { const auto ids = m_profiles.ids(); m_current = ids.empty() ? "" : ids.front(); }
    status("Redid: " + r.label, "dim-label");
    repaint();
}

// ── the run's events (UI thread) ────────────────────────────────────────────
void ArchivePage::on_event(const core::RunEvent& e) {
    using T = core::RunEvent::Type;
    switch (e.type) {
        case T::Progress:
            if (e.out == "scan") {
                m_progress.pulse();
                m_progress.set_text("Counting… " + human(e.n));
            } else if (e.out == "total") {
                m_total = e.n;
                status("Archiving " + e.msg + ", " + human(e.n) + " -- reading, compressing and sealing…", "dim-label");
            } else {
                const double f = m_total ? std::min(1.0, static_cast<double>(e.n) / static_cast<double>(m_total)) : 0.0;
                m_progress.set_fraction(f);
                std::string t = human(e.n) + " of " + human(m_total);
                const auto el = std::chrono::steady_clock::now() - m_started;
                t += "   " + mmss(el);
                if (f > 0.02 && f < 1.0) t += "  (about " + mmss(std::chrono::duration_cast<std::chrono::steady_clock::duration>(el * ((1.0 - f) / f))) + " left)";
                if (e.msg == "verifying parts") m_verifying = true;
                if (m_verifying) {
                    m_progress.set_fraction(1.0);
                    t = "Re-reading every part from disk and checking it…";
                }
                m_progress.set_text(t);
            }
            break;
        case T::Touch:
            break;   // sealing needs no key
        case T::Finished: {
            m_busy = false;
            const auto& r = *m_result;
            m_progress.set_fraction(1.0);
            m_progress.set_text("Done in " + mmss(std::chrono::steady_clock::now() - m_started));
            status("Made " + r.name + " in " + tilde(r.dir.parent_path()) + "\n" + std::to_string(r.files) + " files, " +
                       std::to_string(r.dirs) + " folders" + (r.links ? ", " + std::to_string(r.links) + " links" : std::string()) +
                       " -- " + human(r.bytes_in) + " read, " + human(r.bytes_out) + " sealed in " +
                       std::to_string(r.parts.size()) + (r.parts.size() == 1 ? " part" : " parts") +
                       ". Every part was re-read and its checksum matched.",
                   "success");
            while (auto* c = m_skipped_list.get_first_child()) m_skipped_list.remove(*c);
            for (const auto& s : r.skipped) {
                auto l = Gtk::make_managed<Gtk::Label>();
                l->set_xalign(0.0f);
                l->set_wrap(true);
                l->set_margin(4);
                l->set_markup("<tt>" + Glib::Markup::escape_text(s.path) + "</tt>\n<small>" + Glib::Markup::escape_text(s.why) + "</small>");
                m_skipped_list.append(*l);
            }
            m_skipped.set_label(std::to_string(r.skipped.size()) + " not archived -- also listed in the sealed index");
            m_skipped.set_expanded(true);
            m_skipped.set_visible(!r.skipped.empty());
            if (auto lg = log::get(log::Area::Jobs))
                lg->info("archive made: {} files, {} parts, {} not archived", r.files, r.parts.size(), r.skipped.size());
            if (m_host.task_ended) m_host.task_ended();
            if (m_host.archive_made) m_host.archive_made();
            break;
        }
        case T::Failed: {
            m_busy = false;
            const bool cancelled = *m_stop;
            m_progress.set_visible(false);
            status(cancelled ? "Cancelled. Nothing was left behind in the outbox."
                             : "The archive was not made: " + e.msg + "\nNothing half-made was left in the outbox.",
                   cancelled ? "dim-label" : "error");
            if (auto lg = log::get(log::Area::Jobs)) lg->warn("archive create: {}", cancelled ? "cancelled" : e.msg);
            if (m_host.task_ended) m_host.task_ended();
            break;
        }
        default:
            break;
    }
    update_buttons();
}

// ── helpers ─────────────────────────────────────────────────────────────────
std::optional<ar::Profile> ArchivePage::current() const {
    if (m_current.empty()) return std::nullopt;
    return m_profiles.get(m_current);
}

fs::path ArchivePage::outbox() const {
    auto pr = current();
    return pr ? pr->outbox : fs::path();
}

std::vector<fs::path> ArchivePage::outboxes() const {
    std::vector<fs::path> v;
    if (auto pr = current()) v.push_back(pr->outbox);
    for (const auto& id : m_profiles.ids()) {
        const auto o = m_profiles.get(id)->outbox;
        if (std::find(v.begin(), v.end(), o) == v.end()) v.push_back(o);
    }
    return v;
}

Gtk::Window* ArchivePage::window() {
    return dynamic_cast<Gtk::Window*>(get_root());
}

void ArchivePage::status(const std::string& text, const char* css) {
    widgets::show_status(m_status, text, css);
}

void ArchivePage::repaint() {
    m_painting = true;
    const auto ids = m_profiles.ids();
    if (!m_current.empty() && !m_profiles.get(m_current)) m_current = ids.empty() ? "" : ids.front();
    std::vector<Glib::ustring> names(ids.begin(), ids.end());
    m_profile_names->splice(0, m_profile_names->get_n_items(), names);
    for (std::size_t i = 0; i < ids.size(); ++i)
        if (ids[i] == m_current) m_profile_drop.set_selected(static_cast<guint>(i));

    const auto pr = current();
    m_empty_hint.set_visible(!pr);
    m_scroll.set_visible(static_cast<bool>(pr));
    m_profile_drop.set_sensitive(!ids.empty());

    while (auto* c = m_sources.get_first_child()) m_sources.remove(*c);
    while (auto* c = m_excludes.get_first_child()) m_excludes.remove(*c);
    if (pr) {
        for (const auto& s : pr->sources) {
            auto box = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 10);
            box->set_margin(6);
            auto icon = Gtk::make_managed<Gtk::Image>();
            icon->set_from_icon_name("folder-symbolic");
            auto name = Gtk::make_managed<Gtk::Label>();
            name->set_markup("<b>" + Glib::Markup::escape_text(ar::base_name(s)) + "</b>");
            auto where = Gtk::make_managed<Gtk::Label>(tilde(s));
            where->set_hexpand(true);
            where->set_xalign(0.0f);
            where->set_ellipsize(Pango::EllipsizeMode::START);
            where->add_css_class("dim-label");
            box->append(*icon);
            box->append(*name);
            box->append(*where);
            std::error_code ec;
            if (!fs::is_directory(s, ec)) {
                auto miss = Gtk::make_managed<Gtk::Label>("missing");
                miss->add_css_class("error");
                box->append(*miss);
            }
            m_sources.append(*box);
        }
        for (const auto& e : pr->excludes) {
            auto l = Gtk::make_managed<Gtk::Label>();
            l->set_markup("<tt>" + Glib::Markup::escape_text(e) + "</tt>");
            l->set_xalign(0.0f);
            l->set_margin(4);
            m_excludes.append(*l);
        }
        m_sources.set_visible(!pr->sources.empty());
        m_sources_hint.set_visible(pr->sources.empty());
        m_excludes.set_visible(!pr->excludes.empty());
        m_outbox_label.set_text(tilde(pr->outbox));
        m_outbox_label.set_tooltip_text(pr->outbox.string());

        m_part_values = pv::part_sizes();
        if (std::find(m_part_values.begin(), m_part_values.end(), pr->part_size) == m_part_values.end())
            m_part_values.push_back(pr->part_size);   // a hand-edited size stays choosable
        std::vector<Glib::ustring> parts;
        for (auto n : m_part_values) parts.push_back(ar::format_size(n));
        m_part_names->splice(0, m_part_names->get_n_items(), parts);
        for (std::size_t i = 0; i < m_part_values.size(); ++i)
            if (m_part_values[i] == pr->part_size) m_part_drop.set_selected(static_cast<guint>(i));
    }
    m_painting = false;
    update_buttons();
    if (m_host.changed) m_host.changed();
}

void ArchivePage::select_profile(const std::string& name) {
    if (m_busy || name == m_current || !m_profiles.get(name)) return;
    m_progress.set_visible(false);
    m_skipped.set_visible(false);
    status("", "dim-label");
    m_current = name;
    repaint();
}

std::string ArchivePage::summary() const {
    const auto ids = m_profiles.ids();
    if (ids.empty()) return "No profile yet";
    return m_current.empty() ? std::to_string(ids.size()) + " profiles" : "Profile: " + m_current;
}

void ArchivePage::update_buttons() {
    const bool other = m_host.other_busy && m_host.other_busy();
    const bool edit = !m_busy && !m_current.empty();
    m_profile_drop.set_sensitive(!m_busy && m_profile_names && m_profile_names->get_n_items() > 0);
    m_new_button.set_sensitive(!m_busy);
    m_delete_button.set_sensitive(edit);
    m_add_folder.set_sensitive(edit);
    m_remove_folder.set_sensitive(edit && !m_sources.get_selected_rows().empty());
    m_exclude_entry.set_sensitive(edit);
    m_add_exclude.set_sensitive(edit && !m_exclude_entry.get_text().empty());
    m_remove_exclude.set_sensitive(edit && !m_excludes.get_selected_rows().empty());
    m_outbox_change.set_sensitive(edit);
    m_part_drop.set_sensitive(edit);
    auto pr = current();
    m_create.set_sensitive(!m_busy && !other && pr && !pr->sources.empty());
    m_create.set_label(m_busy ? "Working…" : "Create");
    m_cancel.set_visible(m_busy);
    if (!m_busy) m_cancel.set_sensitive(true);
}


InfoView ArchivePage::info() const {
    InfoView v;
    v.empty = m_profiles.ids().empty() ? "No archive profile yet -- New… makes one." : "Pick a profile.";
    const auto pr = current();
    if (!pr) return v;
    v.icon = "package-x-generic-symbolic";
    v.title = pr->name;
    v.subtitle = "Archive profile";
    std::string folders;
    for (const auto& s : pr->sources) folders += (folders.empty() ? "" : "\n") + tilde(s);
    v.rows.push_back({"Folders", folders.empty() ? "none yet" : folders});
    v.rows.push_back({"Leave out", std::to_string(pr->excludes.size()) + (pr->excludes.size() == 1 ? " pattern" : " patterns")});
    v.rows.push_back({"Outbox", tilde(pr->outbox)});
    v.rows.push_back({"Parts of", human(pr->part_size)});
    std::size_t made = 0;
    std::string last;
    for (const auto& s : ar::list_sets(pr->outbox))
        if (s.name.rfind(pr->name + "-", 0) == 0) { ++made; if (s.name > last) last = s.name; }
    v.rows.push_back({"Made", made ? std::to_string(made) + " in the outbox, newest " + last : "none in the outbox yet"});
    v.note = "Create tars these folders, seals the tar to both YubiKeys and the paper key, and splits it into parts for Degoo.";
    return v;
}
}  // namespace samson
