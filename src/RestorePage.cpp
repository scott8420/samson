#include "RestorePage.hpp"
#include "BrowseWindow.hpp"
#include "Log.hpp"
#include "vault/Error.hpp"

#include <giomm/file.h>
#include <glibmm/main.h>
#include <glibmm/markup.h>
#include <gtkmm/filedialog.h>
#include <gtkmm/filelauncher.h>
#include <gtkmm/listboxrow.h>
#include <gtkmm/separator.h>
#include <gtkmm/window.h>

// RestorePage.cpp -- "Check & Restore". Zones, handlers and helpers in one
// file while it is this size. Logs counts and archive names, never a path
// from inside an archive.

namespace samson {

namespace fs = std::filesystem;
namespace v = samson::vault;
namespace ar = samson::archive;

namespace {
std::string human(std::uint64_t n) {
    char* s = g_format_size(n);
    std::string out(s);
    g_free(s);
    return out;
}
std::string mmss(std::chrono::steady_clock::duration d) {
    const auto s = std::chrono::duration_cast<std::chrono::seconds>(d).count();
    char b[32];
    if (s >= 3600) std::snprintf(b, sizeof b, "%lld:%02lld:%02lld", (long long)s / 3600, (long long)(s / 60) % 60, (long long)s % 60);
    else std::snprintf(b, sizeof b, "%lld:%02lld", (long long)s / 60, (long long)s % 60);
    return b;
}
std::string tilde(const fs::path& p) {
    const char* h = std::getenv("HOME");
    const std::string s = p.string();
    if (h && *h && s.rfind(std::string(h) + "/", 0) == 0) return "~" + s.substr(std::strlen(h));
    return s;
}
}  // namespace

RestorePage::RestorePage(Host host)
    : widgets::Box("restore.page", Gtk::Orientation::VERTICAL, 8),
      m_host(std::move(host)),
      m_intro("restore.intro"),
      m_scroll("restore.scroll"),
      m_list("restore.list"),
      m_empty("restore.empty"),
      m_add("restore.add"),
      m_reload("restore.reload"),
      m_status("restore.status"),
      m_progress("restore.progress"),
      m_show("restore.show"),
      m_verify("restore.verify"),
      m_deep("restore.deep"),
      m_browse("restore.browse"),
      m_cancel("restore.cancel") {}

RestorePage::~RestorePage() = default;

// ── zone ────────────────────────────────────────────────────────────────────
void RestorePage::build() {
    set_margin(12);

    auto top = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
    m_intro.set_markup("<b>Archives</b>  <span alpha='60%'>in your profiles' outboxes, and folders you add</span>");
    m_intro.set_xalign(0.0f);
    m_intro.set_hexpand(true);
    m_add.set_tool("folder-new-symbolic", "Add", "Add Archive Folder… -- an archive folder somewhere else -- downloaded from Degoo, or on the external drive -- or a folder holding several");
    m_add.signal_clicked().connect([this] { on_add_folder(); });
    m_reload.set_tool("view-refresh-symbolic", "Refresh", "Look again");
    m_reload.signal_clicked().connect([this] { reload(); });
    top->append(m_intro);
    append(*top);
    m_tools_start.append(m_add);
    m_tools_start.append(m_reload);

    m_list.set_selection_mode(Gtk::SelectionMode::SINGLE);
    m_list.add_css_class("cards");
    m_list.signal_selected_rows_changed().connect([this] {
        if (m_painting) return;
        auto* row = m_list.get_selected_row();
        m_sel = row ? std::string(row->get_name()) : std::string();
        update_buttons();
        if (m_host.changed) m_host.changed();
    });
    m_list.signal_row_activated().connect([this](Gtk::ListBoxRow*) { on_browse(); });
    m_scroll.set_child(m_list);
    m_scroll.set_policy(Gtk::PolicyType::NEVER, Gtk::PolicyType::AUTOMATIC);
    m_scroll.set_vexpand(true);
    append(m_scroll);

    m_empty.set_markup("<big>No archives found</big>\n\n"
                       "Archives made on the Archive page appear here.\n"
                       "<b>Add Archive Folder…</b> finds one somewhere else.");
    m_empty.set_justify(Gtk::Justification::CENTER);
    m_empty.add_css_class("dim-label");
    m_empty.set_vexpand(true);
    append(m_empty);

    auto help = Gtk::make_managed<Gtk::Label>();
    help->set_markup("<small><b>Verify</b> checks every part's size and checksum -- no key needed, fast enough to run "
                     "after every upload or download. <b>Deep Verify</b> opens the seal and reads every file against "
                     "the sealed listing -- needs a YubiKey or the paper code.</small>");
    help->set_wrap(true);
    help->set_xalign(0.0f);
    help->add_css_class("dim-label");
    append(*help);

    append(*Gtk::make_managed<Gtk::Separator>());
    auto sbar = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
    m_status.set_xalign(0.0f);
    m_status.set_wrap(true);
    m_status.set_hexpand(true);
    m_status.set_visible(false);
    m_show.set_label("Show in Files");
    m_show.set_visible(false);
    m_show.signal_clicked().connect([this] { on_show_restored(); });
    sbar->append(m_status);
    sbar->append(m_show);
    append(*sbar);
    m_progress.set_show_text(true);
    m_progress.set_visible(false);
    append(m_progress);

    m_verify.set_tool("emblem-ok-symbolic", "Verify", "Verify -- every part's size and checksum; no key needed");
    m_verify.signal_clicked().connect([this] { on_verify(); });
    m_deep.set_tool("security-high-symbolic", "Deep Verify", "Deep Verify -- open the seal and read every file (YubiKey or paper)");
    m_deep.signal_clicked().connect([this] { on_deep(); });
    m_cancel.set_tool("process-stop-symbolic", "Cancel");
    m_cancel.signal_clicked().connect([this] { on_cancel(); });
    m_browse.set_tool("document-open-symbolic", "Restore", "Browse & Restore… -- the listing; restore all or some");
    m_browse.add_css_class("suggested-action");
    m_browse.signal_clicked().connect([this] { on_browse(); });
    m_tools_end.append(m_verify);
    m_tools_end.append(m_deep);
    m_tools_end.append(m_cancel);
    m_tools_end.append(m_browse);

    reload();
}

// ── handlers ────────────────────────────────────────────────────────────────
void RestorePage::on_add_folder() {
    auto dialog = Gtk::FileDialog::create();
    dialog->set_title("An Archive Folder, or a Folder Holding Archives");
    auto* win = window();
    if (!win) return;
    dialog->select_folder(*win, [this, dialog](const Glib::RefPtr<Gio::AsyncResult>& r) {
        Glib::RefPtr<Gio::File> f;
        try { f = dialog->select_folder_finish(r); } catch (const Glib::Error&) { return; }
        if (!f) return;
        const fs::path p = fs::path(f->get_path()).lexically_normal();
        if (std::find(m_extra.begin(), m_extra.end(), p) == m_extra.end()) m_extra.push_back(p);
        const std::size_t before = m_sets.size();
        reload();
        if (m_sets.size() == before) status("No archive in " + tilde(p) + " (an archive folder holds <name>.manifest.json).", "warning");
    });
}

void RestorePage::on_verify() {
    const auto* s = selected();
    if (!s || busy()) return;
    const fs::path dir = s->dir;
    m_total = s->total_size;
    auto res = m_verify_res = std::make_shared<ar::VerifyResult>();
    auto rep = reporter();
    status("Checking every part of " + s->name + "…", "dim-label");
    start(Kind::Verify, [dir, res, rep] {
        *res = ar::verify_parts(dir, rep);
        return std::string();
    });
}

void RestorePage::on_deep() {
    const auto* s = selected();
    if (!s || busy()) return;
    const fs::path dir = s->dir;
    const std::string name = s->name;
    m_host.unlock([this, dir, name] {
        if (busy()) return;
        const v::Identity* id = m_host.identity();
        if (!id) return;
        auto res = m_verify_res = std::make_shared<ar::VerifyResult>();
        auto rep = reporter();
        core::Runner* runner = m_host.runner;
        m_total = 0;
        status("Opening the seal of " + name + " and reading every file…", "dim-label");
        start(Kind::Deep, [dir, res, rep, id, runner] {
            // The listing first: its byte count makes the bar real.
            const auto ix = ar::read_index(dir, {id});
            std::uint64_t total = 0;
            for (const auto& e : ix.entries) total += e.size;
            runner->post({core::RunEvent::Type::Progress, "", "total", "", total});
            *res = ar::verify_deep(dir, {id}, rep);
            return std::string();
        });
    });
}

void RestorePage::on_browse() {
    const auto* s = selected();
    if (!s || busy()) return;
    if (!s->problem.empty()) { m_host.alert("This archive's manifest cannot be read", s->problem); return; }
    const fs::path dir = s->dir;
    const std::string name = s->name;
    m_host.unlock([this, dir, name] {
        if (busy()) return;
        const v::Identity* id = m_host.identity();
        if (!id) return;
        auto ix = m_index = std::make_shared<ar::Index>();
        m_total = 0;
        status("Opening the listing of " + name + "…", "dim-label");
        start(Kind::Index, [dir, ix, id] {
            *ix = ar::read_index(dir, {id});
            return std::string();
        });
    });
}

void RestorePage::restore(std::vector<std::string> paths, std::uint64_t bytes, std::uint64_t files, fs::path out) {
    // The browse window asked; close it once its callback has returned.
    Glib::signal_idle().connect_once([this] { m_browser.reset(); });
    if (busy() || m_run_dir.empty()) return;
    const fs::path dir = m_run_dir;
    const std::string name = ar::base_name(dir);
    std::error_code ec;
    if (fs::exists(out / name, ec)) {
        m_host.alert("Already restored there", (out / name).string() + "\n\nPick another folder, or move that one away first.");
        return;
    }
    if (fs::exists(out / (name + ".incomplete"), ec)) {
        m_host.alert("A restore was interrupted there", (out / (name + ".incomplete")).string() +
                                                           "\n\nMove it away first, or pick another folder.");
        return;
    }
    const v::Identity* id = m_host.identity();
    if (!id) { m_host.alert("Locked", "The key was locked while the listing was open. Browse again."); return; }
    m_total = bytes;
    auto res = m_restore_res = std::make_shared<ar::RestoreResult>();
    auto rep = reporter();
    const bool all = paths.empty();
    status("Restoring " + (all ? std::string("everything") : std::to_string(files) + (files == 1 ? " file" : " files")) +
               " (" + human(bytes) + ") into " + tilde(out) + "…", "dim-label");
    if (auto lg = log::get(log::Area::Jobs)) lg->info("restore: {} -- {} file(s), {} chosen path(s)", name, files, paths.size());
    start(Kind::Restore, [dir, id, out, paths = std::move(paths), res, rep] {
        *res = paths.empty() ? ar::restore(dir, {id}, out, {}, rep) : ar::restore_paths(dir, {id}, out, paths, rep);
        return std::string();
    });
}

void RestorePage::on_cancel() {
    if (!busy() || !m_stop) return;
    *m_stop = true;
    m_cancel.set_sensitive(false);
    status(m_kind == Kind::Restore ? "Stopping… what was restored so far is kept as .INCOMPLETE." : "Stopping…", "warning");
}

void RestorePage::on_show_restored() {
    if (m_restored.empty()) return;
    auto* win = window();
    if (!win) return;
    auto launcher = Gtk::FileLauncher::create(Gio::File::create_for_path(m_restored.string()));
    launcher->launch(*win, [launcher](const Glib::RefPtr<Gio::AsyncResult>& r) {
        try { launcher->launch_finish(r); } catch (const Glib::Error&) {}
    });
}

// ── the run ─────────────────────────────────────────────────────────────────
std::function<void(const std::string&, std::uint64_t)> RestorePage::reporter() {
    m_stop = std::make_shared<std::atomic<bool>>(false);
    auto stop = m_stop;
    core::Runner* runner = m_host.runner;
    auto last = std::make_shared<std::chrono::steady_clock::time_point>();
    return [stop, runner, last](const std::string& what, std::uint64_t n) {
        if (*stop) throw v::Error(v::Errc::Cancelled, "cancelled");
        const auto now = std::chrono::steady_clock::now();
        if (now - *last >= std::chrono::milliseconds(100)) {
            *last = now;
            runner->post({core::RunEvent::Type::Progress, "", "", what, n});
        }
    };
}

void RestorePage::start(Kind k, std::function<std::string()> work) {
    if (m_host.other_busy && m_host.other_busy()) { status("Busy -- wait for the other run to finish.", "warning"); return; }
    m_kind = k;
    m_run_dir = m_sel;
    m_run_text = m_status.get_text();
    m_started = std::chrono::steady_clock::now();
    m_show.set_visible(false);
    m_progress.set_fraction(0.0);
    m_progress.set_text(k == Kind::Index ? "Opening…" : "Starting…");
    m_progress.set_visible(true);
    if (m_host.task_started) m_host.task_started();
    m_host.runner->run_task(std::move(work), m_host.wake);
    update_buttons();
}

void RestorePage::on_event(const core::RunEvent& e) {
    using T = core::RunEvent::Type;
    const std::string name = ar::base_name(m_run_dir);
    switch (e.type) {
        case T::Progress: {
            if (e.out == "total") { m_total = e.n; break; }
            if (m_status.get_text().rfind("Touch", 0) == 0) status(m_run_text, "dim-label");
            if (!m_total) { m_progress.pulse(); m_progress.set_text(human(e.n)); break; }
            const double f = std::min(1.0, static_cast<double>(e.n) / static_cast<double>(m_total));
            m_progress.set_fraction(f);
            const auto el = std::chrono::steady_clock::now() - m_started;
            std::string t = human(e.n) + " of " + human(m_total) + "   " + mmss(el);
            if (f > 0.02 && f < 1.0) t += "  (about " + mmss(std::chrono::duration_cast<std::chrono::steady_clock::duration>(el * ((1.0 - f) / f))) + " left)";
            m_progress.set_text(t);
            break;
        }
        case T::Touch:
            status("Touch the YubiKey if it is blinking.", "warning");
            break;
        case T::Finished:
        case T::Failed: {
            const Kind k = m_kind;
            m_kind = Kind::None;
            const bool cancelled = m_stop && *m_stop;
            const bool failed = e.type == T::Failed;
            m_progress.set_visible(false);
            const std::string took = " (" + mmss(std::chrono::steady_clock::now() - m_started) + ")";
            if (k == Kind::Verify || k == Kind::Deep) {
                const char* what = k == Kind::Verify ? "Verify" : "Deep verify";
                if (cancelled) status(std::string(what) + " cancelled.", "dim-label");
                else if (failed) {
                    status(std::string(what) + " of " + name + " FAILED: " + e.msg, "error");
                    m_result[m_run_dir] = {"✗ " + std::string(what) + " failed", "error"};
                } else if (m_verify_res->ok) {
                    status(k == Kind::Verify
                               ? name + ": every part present, right size, checksum matches" + took + "."
                               : name + ": the seal opened and every file read back as listed" + took + ".",
                           "success");
                    m_result[m_run_dir] = {k == Kind::Verify ? "parts verified" : "deep verified", "success"};
                } else {
                    std::string t = name + " has a problem:";
                    for (std::size_t i = 0; i < m_verify_res->problems.size() && i < 5; ++i) t += "\n  " + m_verify_res->problems[i];
                    if (m_verify_res->problems.size() > 5) t += "\n  … and " + std::to_string(m_verify_res->problems.size() - 5) + " more";
                    status(t, "error");
                    m_result[m_run_dir] = {"✗ PROBLEM", "error"};
                }
                if (auto lg = log::get(log::Area::Jobs))
                    lg->info("{}: {} -- {}", what, name, cancelled ? "cancelled" : failed ? e.msg : m_verify_res->ok ? "ok" : "problems");
            } else if (k == Kind::Index) {
                if (failed) status(cancelled ? "Cancelled." : "Could not open the listing: " + e.msg, cancelled ? "dim-label" : "error");
                else {
                    status("", "dim-label");
                    auto* win = window();
                    if (win) {
                        std::shared_ptr<const ar::Index> ix = m_index;
                        m_browser.reset();
                        m_browser = std::make_unique<BrowseWindow>(*win, ix,
                            [this](std::vector<std::string> p, std::uint64_t b, std::uint64_t f, fs::path out) {
                                restore(std::move(p), b, f, std::move(out));
                            });
                        m_browser->signal_close_request().connect([this] {
                            Glib::signal_idle().connect_once([this] { m_browser.reset(); });
                            return false;
                        }, false);
                        m_browser->present();
                    }
                }
            } else if (k == Kind::Restore) {
                const auto& r = *m_restore_res;
                if (failed) {
                    status("The restore did not start: " + e.msg, "error");
                } else if (r.complete) {
                    m_restored = r.dir;
                    status("Restored " + std::to_string(r.files) + (r.files == 1 ? " file" : " files") + " (" + human(r.bytes) +
                               ") into " + tilde(r.dir) + took + ". Every byte was authenticated as it was read.",
                           "success");
                    m_show.set_visible(true);
                } else {
                    m_restored = r.dir;
                    status((cancelled ? "Cancelled. " : "The restore stopped: " + r.error + "\n") + std::to_string(r.files) +
                               " file(s) restored before that are kept in " + tilde(r.dir) +
                               " -- everything in it authenticated; nothing after the stop was written.",
                           cancelled ? "warning" : "error");
                    m_show.set_visible(true);
                }
                if (auto lg = log::get(log::Area::Jobs))
                    lg->info("restore: {} -- {} file(s), {}", name, r.files, r.complete ? "complete" : failed ? e.msg : "incomplete");
            }
            if (m_host.task_ended) m_host.task_ended();
            repaint();
            break;
        }
        default:
            break;
    }
    update_buttons();
}

// ── helpers ─────────────────────────────────────────────────────────────────
void RestorePage::reload() {
    m_sets.clear();
    std::vector<fs::path> boxes = m_host.outboxes ? m_host.outboxes() : std::vector<fs::path>{};
    std::vector<fs::path> singles;
    for (const auto& x : m_extra) {
        std::error_code ec;
        const std::string n = ar::base_name(x);
        if (fs::exists(x / (n + ".manifest.json"), ec)) singles.push_back(x);
        else if (std::find(boxes.begin(), boxes.end(), x) == boxes.end()) boxes.push_back(x);
    }
    auto add = [&](ar::SetInfo&& si) {
        for (const auto& s : m_sets) if (s.dir == si.dir) return;
        m_sets.push_back(std::move(si));
    };
    for (const auto& b : boxes)
        for (auto& si : ar::list_sets(b)) add(std::move(si));
    for (const auto& s : singles)
        for (auto& si : ar::list_sets(s.parent_path()))
            if (si.dir == s) add(std::move(si));
    std::stable_sort(m_sets.begin(), m_sets.end(), [](const ar::SetInfo& a, const ar::SetInfo& b) { return a.created > b.created; });
    if (std::none_of(m_sets.begin(), m_sets.end(), [&](const ar::SetInfo& s) { return s.dir.string() == m_sel; }))
        m_sel = m_sets.empty() ? std::string() : m_sets.front().dir.string();
    repaint();
}

const ar::SetInfo* RestorePage::selected() const {
    for (const auto& s : m_sets)
        if (s.dir.string() == m_sel) return &s;
    return nullptr;
}

Gtk::Window* RestorePage::window() { return dynamic_cast<Gtk::Window*>(get_root()); }

void RestorePage::status(const std::string& text, const char* css) {
    widgets::show_status(m_status, text, css);
}

void RestorePage::repaint() {
    m_painting = true;
    while (auto* c = m_list.get_first_child()) m_list.remove(*c);
    for (const auto& s : m_sets) {
        auto row = Gtk::make_managed<Gtk::ListBoxRow>();
        row->set_name(s.dir.string());
        auto box = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 12);
        box->set_margin(10);
        auto it0 = m_result.find(s.dir.string());
        const bool ok = it0 != m_result.end() && it0->second.second == "success";
        auto* icon = widgets::make_tile("package-x-generic-symbolic", s.problem.empty());
        auto text = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 2);
        text->set_hexpand(true);
        auto name = Gtk::make_managed<Gtk::Label>();
        name->set_xalign(0.0f);
        name->set_markup("<b>" + Glib::Markup::escape_text(s.name) + "</b>");
        auto sub = Gtk::make_managed<Gtk::Label>();
        sub->set_xalign(0.0f);
        sub->set_ellipsize(Pango::EllipsizeMode::START);
        sub->add_css_class("dim-label");
        sub->set_text(s.problem.empty()
                          ? human(s.total_size) + " in " + std::to_string(s.parts) + (s.parts == 1 ? " part" : " parts") + "   " +
                                tilde(s.dir.parent_path())
                          : "manifest unreadable: " + s.problem);
        text->append(*name);
        text->append(*sub);
        box->append(*icon);
        box->append(*text);
        auto it = m_result.find(s.dir.string());
        if (it != m_result.end()) {
            auto r = Gtk::make_managed<Gtk::Label>();
            if (it->second.second == "success") r->set_text(it->second.first);
            else { r->set_text(it->second.first); r->add_css_class(it->second.second.c_str()); }
            if (auto* d = widgets::make_dot(ok ? widgets::Dot::On : widgets::Dot::Warn)) box->append(*d);
            box->append(*r);
        }
        row->set_child(*box);
        m_list.append(*row);
        if (s.dir.string() == m_sel) m_list.select_row(*row);
    }
    m_scroll.set_visible(!m_sets.empty());
    m_empty.set_visible(m_sets.empty());
    m_painting = false;
    update_buttons();
    if (m_host.changed) m_host.changed();
}

void RestorePage::update_buttons() {
    const bool other = m_host.other_busy && m_host.other_busy();
    const auto* s = selected();
    const bool can = !busy() && !other && s;
    m_verify.set_sensitive(can);
    m_deep.set_sensitive(can && s->problem.empty());
    m_browse.set_sensitive(can && s->problem.empty());
    m_add.set_sensitive(!busy());
    m_reload.set_sensitive(!busy());
    m_list.set_sensitive(!busy());
    m_cancel.set_visible(busy());
    if (!busy()) m_cancel.set_sensitive(true);
}

std::string RestorePage::summary() const {
    if (m_sets.empty()) return "No archives found";
    return std::to_string(m_sets.size()) + (m_sets.size() == 1 ? " archive" : " archives");
}


InfoView RestorePage::info() const {
    InfoView v;
    v.empty = m_sets.empty() ? "No archives found." : "Pick an archive.";
    const archive::SetInfo* s = nullptr;
    for (const auto& x : m_sets)
        if (x.dir.string() == m_sel) s = &x;
    if (!s) return v;
    v.icon = "package-x-generic-symbolic";
    v.title = s->name;
    v.subtitle = "Sealed archive";
    v.rows.push_back({"Where", tilde(s->dir)});
    if (!s->created.empty()) v.rows.push_back({"Made", s->created});
    v.rows.push_back({"Size", human(s->total_size)});
    v.rows.push_back({"Parts", std::to_string(s->parts)});
    auto it = m_result.find(s->dir.string());
    v.rows.push_back({"Checked", it != m_result.end() ? it->second.first : "not this session"});
    if (!s->problem.empty()) v.rows.push_back({"Problem", s->problem});
    v.note = "Verify needs no key. Deep Verify and Restore need a YubiKey or the paper code.";
    return v;
}
}  // namespace samson
