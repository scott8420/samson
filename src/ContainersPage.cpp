#include "ContainersPage.hpp"
#include "Log.hpp"
#include "vault/Error.hpp"
#include "vault/Seal.hpp"

#include <giomm/file.h>
#include <glibmm/main.h>
#include <glibmm/markup.h>
#include <gtkmm/alertdialog.h>
#include <gtkmm/droptarget.h>
#include <gtkmm/filedialog.h>
#include <gtkmm/filefilter.h>
#include <gtkmm/filelauncher.h>
#include <gtkmm/listboxrow.h>
#include <gtkmm/separator.h>
#include <gtkmm/window.h>
#include <giomm/liststore.h>

#include <sys/statvfs.h>
#include <gtkmm/levelbar.h>

#include <ctime>

// ContainersPage.cpp -- "Containers". Zones, handlers and helpers in one
// file while it is this size. Logs container file names and sizes, never a
// key, a PIN or anything inside a container.

namespace samson {

namespace fs = std::filesystem;
namespace v = samson::vault;
namespace box = samson::container;
namespace bx = samson::core::boxes;

namespace {
std::string mmss(std::chrono::steady_clock::duration d) {
    const auto s = std::chrono::duration_cast<std::chrono::seconds>(d).count();
    char b[32];
    std::snprintf(b, sizeof b, "%lld:%02lld", (long long)s / 60, (long long)s % 60);
    return b;
}
std::string tilde(const fs::path& p) {
    const char* h = std::getenv("HOME");
    const std::string s = p.string();
    if (h && *h && s.rfind(std::string(h) + "/", 0) == 0) return "~" + s.substr(std::strlen(h));
    return s;
}
std::string today() {
    std::time_t t = std::time(nullptr);
    char b[16];
    std::strftime(b, sizeof b, "%Y-%m-%d", std::localtime(&t));
    return b;
}
std::uint64_t free_space(const fs::path& dir) {
    struct statvfs s{};
    if (::statvfs(dir.c_str(), &s) != 0) return 0;
    return static_cast<std::uint64_t>(s.f_bavail) * s.f_frsize;
}
// udisks errors arrive as "locking Vault.samson: why" -- the page already
// names the container, so keep only the why.
std::string just_why(const std::string& msg, const std::string& name) {
    const auto p = msg.find(name + ": ");
    return p != std::string::npos && p < 24 ? msg.substr(p + name.size() + 2) : msg;
}
fs::path home() {
    const char* h = std::getenv("HOME");
    return h && *h ? fs::path(h) : fs::path("/");
}
constexpr std::uint64_t GiB = 1024ull * 1024 * 1024;
}  // namespace

ContainersPage::ContainersPage(Host host)
    : widgets::Box("containers.page", Gtk::Orientation::VERTICAL, 8),
      m_host(std::move(host)),
      m_intro("containers.intro"),
      m_new("containers.new"),
      m_add("containers.add"),
      m_reload("containers.reload"),
      m_scroll("containers.scroll"),
      m_list("containers.list"),
      m_empty("containers.empty"),
      m_status("containers.status"),
      m_show("containers.show"),
      m_progress("containers.progress"),
      m_remove("containers.remove"),
      m_grow("containers.grow"),
      m_cancel("containers.cancel"),
      m_lock("containers.lock"),
      m_open("containers.open") {}

ContainersPage::~ContainersPage() = default;

// ── zone ────────────────────────────────────────────────────────────────────
void ContainersPage::build() {
    set_margin(12);

    m_boxes.load();
    m_boxes.set_door([this] { return m_journal.open(); });
    m_journal.set_selection_source([this] { return m_sel.empty() ? std::vector<std::string>{} : std::vector<std::string>{m_sel}; });
    m_journal.set_on_change([this] { if (m_host.journal_changed) m_host.journal_changed(); });

    auto top = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
    m_intro.set_markup("<b>Containers</b>  <span alpha='60%'>encrypted disks kept in a single file</span>");
    m_intro.set_xalign(0.0f);
    m_intro.set_hexpand(true);
    m_new.set_tool("list-add-symbolic", "New", "Make a new container -- an encrypted disk in a file");
    m_new.signal_clicked().connect([this] { on_new(); });
    m_add.set_tool("document-open-symbolic", "Add", "Add Existing… -- a container made earlier, or copied here from elsewhere (only the list changes)");
    m_add.signal_clicked().connect([this] { on_add_existing(); });
    m_reload.set_tool("view-refresh-symbolic", "Refresh", "Look again");
    m_reload.signal_clicked().connect([this] { reload(); });
    top->append(m_intro);
    append(*top);
    m_tools_start.append(m_new);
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
    // Double-click: open it, or show it when it is already open.
    m_list.signal_row_activated().connect([this](Gtk::ListBoxRow*) {
        const Row* r = selected();
        if (!r) return;
        if (!r->st.mount.empty()) on_show(); else on_open();
    });
    m_scroll.set_child(m_list);
    m_scroll.set_policy(Gtk::PolicyType::NEVER, Gtk::PolicyType::AUTOMATIC);
    m_scroll.set_vexpand(true);
    append(m_scroll);

    m_empty.set_markup("<big>No containers yet</big>\n\n"
                       "<b>New Container…</b> makes an encrypted disk in a file.\n"
                       "Open it with your YubiKey and it appears in Files like a USB stick;\n"
                       "lock it and it is one sealed file again.");
    m_empty.set_justify(Gtk::Justification::CENTER);
    m_empty.add_css_class("dim-label");
    m_empty.set_vexpand(true);
    append(m_empty);

    auto help = Gtk::make_managed<Gtk::Label>();
    help->set_markup("<small>Everything you put in an open container is encrypted as it is written. Containers lock "
                     "themselves when the screen locks and when Samson quits. Either YubiKey or the paper code opens "
                     "them -- and the paper code works without Samson too (tools/container-recover.sh).</small>");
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
    m_show.signal_clicked().connect([this] { on_show(); });
    sbar->append(m_status);
    sbar->append(m_show);
    append(*sbar);
    m_progress.set_show_text(true);
    m_progress.set_visible(false);
    append(m_progress);

    m_remove.set_tool("list-remove-symbolic", "Remove", "Remove from List -- only the list changes; the file stays where it is (Ctrl+Z puts it back)");
    m_remove.signal_clicked().connect([this] { on_remove(); });
    m_grow.set_tool("zoom-fit-best-symbolic", "Grow", "Grow… -- make a locked container bigger");
    m_grow.signal_clicked().connect([this] { on_grow(); });
    m_cancel.set_tool("process-stop-symbolic", "Cancel");
    m_cancel.signal_clicked().connect([this] { on_cancel(); });
    m_lock.set_tool("changes-prevent-symbolic", "Lock", "Lock the picked container");
    m_lock.signal_clicked().connect([this] { on_lock(); });
    m_open.set_tool("changes-allow-symbolic", "Open", "Open with your YubiKey (PIN, touch)");
    m_open.add_css_class("suggested-action");
    m_open.signal_clicked().connect([this] { on_open(); });
    m_tools_end.append(m_remove);
    m_tools_end.append(m_grow);
    m_tools_end.append(m_cancel);
    m_tools_end.append(m_lock);
    m_tools_end.append(m_open);

    // Containers dropped from GNOME Files join the list.
    auto drop = Gtk::DropTarget::create(GDK_TYPE_FILE_LIST, Gdk::DragAction::COPY);
    drop->signal_drop().connect([this](const Glib::ValueBase& value, double, double) {
        if (!G_VALUE_HOLDS(value.gobj(), GDK_TYPE_FILE_LIST) || busy()) return false;
        auto* list = static_cast<GdkFileList*>(g_value_get_boxed(value.gobj()));
        std::vector<fs::path> paths;
        GSList* files = gdk_file_list_get_files(list);
        for (GSList* l = files; l; l = l->next)
            if (char* p = g_file_get_path(G_FILE(l->data))) { paths.emplace_back(p); g_free(p); }
        g_slist_free(files);
        add_files(paths);
        return true;
    }, false);
    add_controller(drop);

    if (!m_boxes.load_error().empty()) status("The containers list could not be read: " + m_boxes.load_error(), "error");
    reload();
}

// ── handlers ────────────────────────────────────────────────────────────────
void ContainersPage::on_new() {
    if (busy()) return;
    auto* win = window();
    if (!win) return;
    auto dialog = Gtk::FileDialog::create();
    dialog->set_title("New Container -- Name It and Pick Where It Lives");
    dialog->set_initial_folder(Gio::File::create_for_path(home().string()));
    dialog->set_initial_name("Private.samson");
    dialog->save(*win, [this, dialog](const Glib::RefPtr<Gio::AsyncResult>& r) {
        Glib::RefPtr<Gio::File> f;
        try { f = dialog->save_finish(r); } catch (const Glib::Error&) { return; }
        if (!f) return;
        fs::path file = f->get_path();
        if (file.extension() != ".samson") file += ".samson";
        std::error_code ec;
        if (fs::exists(file, ec)) {
            m_host.alert("That file already exists", file.string() +
                         "\n\nSamson never writes over a file. Pick another name, or use Add Existing… if it is a container.");
            return;
        }
        // The size. Only sizes that fit (with 1 GB to spare) are offered.
        const std::uint64_t room = free_space(file.parent_path());
        std::vector<std::uint64_t> sizes;
        std::vector<Glib::ustring> labels;
        for (std::uint64_t g : {1ull, 5ull, 10ull, 25ull, 50ull, 100ull})
            if (g * GiB + GiB <= room) { sizes.push_back(g * GiB); labels.push_back(box::human_size(g * GiB)); }
        if (sizes.empty()) {
            m_host.alert("Not enough free space", tilde(file.parent_path()) + " has " + box::human_size(room) +
                                                      " free. A container needs at least 1 GB plus room to spare.");
            return;
        }
        labels.push_back("Cancel");
        auto ask = Gtk::AlertDialog::create("How big should " + file.filename().string() + " be?");
        ask->set_detail("The whole size is taken on the drive now (" + box::human_size(room) + " free in " +
                        tilde(file.parent_path()) + "). You can grow it later, but not shrink it.");
        ask->set_buttons(labels);
        ask->set_cancel_button(static_cast<int>(labels.size()) - 1);
        ask->set_default_button(std::min<int>(2, static_cast<int>(sizes.size()) - 1));
        auto* w = window();
        if (!w) return;
        ask->choose(*w, [this, ask, file, sizes](const Glib::RefPtr<Gio::AsyncResult>& rr) {
            int pick = -1;
            try { pick = ask->choose_finish(rr); } catch (const Glib::Error&) { return; }
            if (pick < 0 || pick >= static_cast<int>(sizes.size())) return;
            create(file, sizes[static_cast<std::size_t>(pick)]);
        });
    });
}

void ContainersPage::create(fs::path file, std::uint64_t size) {
    if (busy()) return;
    std::vector<v::Recipient> rs = m_host.recipients ? m_host.recipients() : std::vector<v::Recipient>{};
    try { v::check_policy(rs); }
    catch (const v::Error&) {
        m_host.alert("Your keys are not set up for sealing yet",
                     "A container's key is sealed to both YubiKeys and the paper code, so all three must be in the "
                     "keyring first (Keys page).");
        return;
    }
    if (!udisks()) { m_host.alert("Containers need udisks", m_bus_error); return; }
    m_created = file;
    auto mount = m_mount = std::make_shared<std::string>();
    auto rep = reporter();
    auto stop = m_stop;
    core::Runner* runner = m_host.runner;
    status("Making " + file.filename().string() + " (" + box::human_size(size) + "): filling it with random bytes…", "dim-label");
    if (auto lg = log::get(log::Area::Jobs)) lg->info("container create: {} ({} bytes)", file.filename().string(), size);
    start(Kind::Create, [file, size, rs, rep, stop, mount, runner] {
        box::Udisks u;
        v::Secret key = box::create(file, size, rs, today(), rep, stop.get());
        try {
            runner->post({core::RunEvent::Type::Progress, "", "phase", "Making the filesystem…", 0});
            box::State st = u.open(file, key, false);
            u.format(st, box::label_for(file));
            st = u.open(file, key, true);
            *mount = st.mount;
        } catch (...) {
            // Fail closed: a container that never got a filesystem is no use.
            try { u.lock(file, true); } catch (...) {}
            std::error_code ec;
            fs::remove(file, ec);
            throw;
        }
        return std::string();
    });
}

void ContainersPage::on_add_existing() {
    if (busy()) return;
    auto* win = window();
    if (!win) return;
    auto dialog = Gtk::FileDialog::create();
    dialog->set_title("Add an Existing Container");
    auto filters = Gio::ListStore<Gtk::FileFilter>::create();
    auto ff = Gtk::FileFilter::create();
    ff->set_name("Samson containers (*.samson)");
    ff->add_pattern("*.samson");
    filters->append(ff);
    auto all = Gtk::FileFilter::create();
    all->set_name("All files");
    all->add_pattern("*");
    filters->append(all);
    dialog->set_filters(filters);
    dialog->open_multiple(*win, [this, dialog](const Glib::RefPtr<Gio::AsyncResult>& r) {
        std::vector<Glib::RefPtr<Gio::File>> fl;
        try { fl = dialog->open_multiple_finish(r); } catch (const Glib::Error&) { return; }
        std::vector<fs::path> paths;
        for (auto& f : fl) if (f) paths.emplace_back(f->get_path());
        add_files(paths);
    });
}

void ContainersPage::add_files(const std::vector<fs::path>& files) {
    int added = 0;
    std::string refused;
    for (const auto& f : files) {
        try {
            (void)box::inspect(f);
            if (bx::add(m_journal, m_boxes, f)) { ++added; m_sel = fs::absolute(f).lexically_normal().string(); }
        } catch (const std::exception& e) {
            refused += (refused.empty() ? "" : "\n") + f.filename().string() + ": " + e.what();
        }
    }
    if (!m_boxes.last_error().empty()) status("The list could not be saved: " + m_boxes.last_error(), "error");
    else if (!refused.empty()) status("Not added -- " + refused, "warning");
    else if (added) status(std::to_string(added) + (added == 1 ? " container added." : " containers added."), "success");
    else status("Already in the list.", "dim-label");
    reload();
}

void ContainersPage::on_open() {
    const Row* r = selected();
    if (!r || busy()) return;
    if (!r->exists) { m_host.alert("The file is missing", r->id + "\n\nMoved or on a drive that is not plugged in?"); return; }
    if (!r->container) { m_host.alert("Not a Samson container", r->problem); return; }
    if (!r->st.mount.empty()) { on_show(); return; }
    if (!udisks()) { m_host.alert("Containers need udisks", m_bus_error); return; }
    const fs::path file = r->id;
    const bool already = r->st.unlocked;      // unlocked but not mounted: no key needed
    auto go = [this, file] {
        if (busy()) return;
        const v::Identity* id = m_host.identity();
        auto mount = m_mount = std::make_shared<std::string>();
        auto grown = std::make_shared<bool>(false);
        status("Opening " + file.filename().string() + "…", "dim-label");
        start(Kind::Open, [file, id, mount] {
            box::Udisks u;
            box::State st = u.state(file);
            if (!st.unlocked) {
                if (!id) throw std::runtime_error("no key is unlocked");
                v::Secret key = box::unseal(box::inspect(file), {id});
                st = u.open(file, key, true);
            } else {
                v::Secret none;
                st = u.open(file, none, true);
            }
            *mount = st.mount;
            std::string note;
            try { if (u.grow_filesystem(st)) note = "grown"; } catch (const std::exception&) { note = "not-grown"; }
            return note;
        });
    };
    if (already) go();
    else m_host.unlock(go);
}

void ContainersPage::on_show() {
    const Row* r = selected();
    std::string where = r && !r->st.mount.empty() ? r->st.mount : (m_mount ? *m_mount : std::string());
    if (where.empty()) return;
    auto* win = window();
    if (!win) return;
    auto launcher = Gtk::FileLauncher::create(Gio::File::create_for_path(where));
    launcher->launch(*win, [launcher](const Glib::RefPtr<Gio::AsyncResult>& res) {
        try { launcher->launch_finish(res); } catch (const Glib::Error&) {}
    });
}

void ContainersPage::on_lock() {
    const Row* r = selected();
    if (!r || busy() || !r->st.attached) return;
    const fs::path file = r->id;
    status("Locking " + file.filename().string() + "…", "dim-label");
    start(Kind::Lock, [file] {
        box::Udisks u;
        u.lock(file);
        return std::string();
    });
}

void ContainersPage::on_grow() {
    const Row* r = selected();
    if (!r || busy() || !r->container) return;
    if (r->st.attached) { m_host.alert("Lock it first", "A container grows only while it is locked."); return; }
    const fs::path file = r->id;
    const std::uint64_t cur = r->size;
    const std::uint64_t room = free_space(file.parent_path());
    std::vector<std::uint64_t> sizes;
    std::vector<Glib::ustring> labels;
    for (std::uint64_t add : {1ull, 5ull, 10ull, 25ull, 50ull})
        if (add * GiB + GiB <= room) { sizes.push_back(cur + add * GiB); labels.push_back("+" + box::human_size(add * GiB)); }
    if (sizes.empty()) { m_host.alert("Not enough free space", tilde(file.parent_path()) + " has " + box::human_size(room) + " free."); return; }
    labels.push_back("Cancel");
    auto ask = Gtk::AlertDialog::create("Grow " + file.filename().string() + " (" + box::human_size(cur) + ") by how much?");
    ask->set_detail(box::human_size(room) + " free on that drive. The new space is ready the next time you open it. "
                    "Containers cannot shrink.");
    ask->set_buttons(labels);
    ask->set_cancel_button(static_cast<int>(labels.size()) - 1);
    ask->set_default_button(static_cast<int>(labels.size()) - 1);
    auto* win = window();
    if (!win) return;
    ask->choose(*win, [this, ask, file, sizes, cur](const Glib::RefPtr<Gio::AsyncResult>& rr) {
        int pick = -1;
        try { pick = ask->choose_finish(rr); } catch (const Glib::Error&) { return; }
        if (pick < 0 || pick >= static_cast<int>(sizes.size()) || busy()) return;
        const std::uint64_t to = sizes[static_cast<std::size_t>(pick)];
        auto rep = reporter();
        auto stop = m_stop;
        status("Growing " + file.filename().string() + " to " + box::human_size(to) + "…", "dim-label");
        if (auto lg = log::get(log::Area::Jobs)) lg->info("container grow: {} {} -> {}", file.filename().string(), cur, to);
        start(Kind::Grow, [file, to, rep, stop] {
            box::grow(file, to, rep, stop.get());
            return std::string();
        });
    });
}

void ContainersPage::on_remove() {
    const Row* r = selected();
    if (!r || busy()) return;
    if (r->st.attached) { m_host.alert("Lock it first", "An open container stays in the list until it is locked."); return; }
    const std::string id = r->id;
    if (bx::remove(m_journal, m_boxes, id)) {
        status(fs::path(id).filename().string() + " removed from the list (the file is untouched -- Ctrl+Z puts it back).", "dim-label");
        m_sel.clear();
    }
    reload();
}

void ContainersPage::open_file(const fs::path& file) {
    if (busy()) { status("Busy -- try again when this finishes.", "warning"); return; }
    std::error_code ec;
    const std::string id = fs::absolute(file, ec).lexically_normal().string();
    if (!m_boxes.get(id)) bx::add(m_journal, m_boxes, id);
    m_sel = id;
    reload();
    for (const auto& r : m_rows)
        if (r.id == id) { on_open(); return; }
}

void ContainersPage::on_star(const std::string& id) {
    if (busy()) return;
    const bool was = m_boxes.default_id() == id;
    if (bx::toggle_default(m_journal, m_boxes, id)) {
        const std::string nm = fs::path(id).stem().string();
        status(was ? "No default container now (Ctrl+Z puts the star back)."
                   : nm + " is the default -- the GNOME tile's switch opens it (Ctrl+Z undoes).", "dim-label");
        if (!m_boxes.last_error().empty()) m_host.alert("Could not save the list", m_boxes.last_error());
    }
    m_sel = id;
    reload();
}

void ContainersPage::on_cancel() {
    if (!busy() || !m_stop) return;
    *m_stop = true;
    m_cancel.set_sensitive(false);
    status(m_kind == Kind::Create ? "Stopping… the half-made file is removed." : "Stopping… the container stays as it was.", "warning");
}

void ContainersPage::undo() {
    if (busy()) return;
    const auto r = m_journal.undo();
    if (r.done) { m_sel = r.selection.empty() ? std::string() : r.selection.front(); status("Undid: " + r.label, "dim-label"); }
    reload();
}

void ContainersPage::redo() {
    if (busy()) return;
    const auto r = m_journal.redo();
    if (r.done) { m_sel = r.selection.empty() ? std::string() : r.selection.front(); status("Redid: " + r.label, "dim-label"); }
    reload();
}

// ── auto-lock ───────────────────────────────────────────────────────────────
bool ContainersPage::any_open() {
    auto* u = udisks();
    if (!u) return false;
    for (const auto& id : m_boxes.ids()) {
        try { if (u->state(id).attached) return true; } catch (...) {}
    }
    return false;
}

std::vector<std::string> ContainersPage::lock_all(const std::string& why) {
    std::vector<std::string> stuck;
    auto* u = udisks();
    if (!u) return stuck;
    int locked = 0;
    for (const auto& id : m_boxes.ids()) {
        if (busy() && id == m_run_id) continue;          // a run owns it; it ends itself
        try {
            if (!u->state(id).attached) continue;
            u->lock(id);
            ++locked;
        } catch (const std::exception& e) {
            const std::string n = fs::path(id).filename().string();
            stuck.push_back(n + ": " + just_why(e.what(), n));
        }
    }
    if (auto lg = log::get(log::Area::Jobs))
        if (locked || !stuck.empty()) lg->info("auto-lock ({}): {} locked, {} would not", why, locked, stuck.size());
    if (locked && !busy()) status(std::to_string(locked) + (locked == 1 ? " container locked (" : " containers locked (") + why + ").", "dim-label");
    if (!stuck.empty() && !busy()) status("Could not lock: " + stuck.front(), "error");
    if (!busy()) reload();
    return stuck;
}

// ── the run ─────────────────────────────────────────────────────────────────
box::Progress ContainersPage::reporter() {
    m_stop = std::make_shared<std::atomic<bool>>(false);
    core::Runner* runner = m_host.runner;
    auto last = std::make_shared<std::chrono::steady_clock::time_point>();
    return [runner, last](std::uint64_t done, std::uint64_t total) {
        const auto now = std::chrono::steady_clock::now();
        if (done == total || now - *last >= std::chrono::milliseconds(100)) {
            *last = now;
            runner->post({core::RunEvent::Type::Progress, "", std::to_string(total), "", done});
        }
    };
}

void ContainersPage::start(Kind k, std::function<std::string()> work) {
    if (m_host.other_busy && m_host.other_busy()) { status("Busy -- wait for the other run to finish.", "warning"); return; }
    if (!m_stop || k == Kind::Open || k == Kind::Lock) m_stop = std::make_shared<std::atomic<bool>>(false);
    m_kind = k;
    m_run_id = k == Kind::Create ? m_created.string() : m_sel;
    m_run_text = m_status.get_text();
    m_started = std::chrono::steady_clock::now();
    m_show.set_visible(false);
    m_progress.set_fraction(0.0);
    m_progress.set_text(k == Kind::Open ? "Opening…" : k == Kind::Lock ? "Locking…" : "Starting…");
    m_progress.set_visible(k == Kind::Create || k == Kind::Grow);
    if (m_host.task_started) m_host.task_started();
    m_host.runner->run_task(std::move(work), m_host.wake);
    update_buttons();
}

void ContainersPage::on_event(const core::RunEvent& e) {
    using T = core::RunEvent::Type;
    const std::string name = fs::path(m_run_id).filename().string();
    switch (e.type) {
        case T::Progress: {
            if (e.out == "phase") {
                m_progress.set_fraction(1.0);
                m_progress.set_text(e.msg);
                m_cancel.set_sensitive(false);           // mkfs cannot be stopped half-way
                break;
            }
            if (m_status.get_text().rfind("Touch", 0) == 0) status(m_run_text, "dim-label");
            const std::uint64_t total = std::strtoull(e.out.c_str(), nullptr, 10);
            if (!total) break;
            const double f = std::min(1.0, static_cast<double>(e.n) / static_cast<double>(total));
            m_progress.set_fraction(f);
            const auto el = std::chrono::steady_clock::now() - m_started;
            std::string t = box::human_size(e.n) + " of " + box::human_size(total) + "   " + mmss(el);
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
            std::string where = m_mount ? *m_mount : std::string();
            if (k == Kind::Create) {
                if (cancelled && failed) status("Cancelled. Nothing was left behind.", "dim-label");
                else if (failed) status("Could not make " + name + ": " + just_why(e.msg, name) + "\nNothing was left behind.", "error");
                else {
                    bx::add(m_journal, m_boxes, m_created);
                    m_sel = fs::absolute(m_created).lexically_normal().string();
                    status(name + " is ready and open at " + where + took + ". Put files in it; Lock when done.", "success");
                }
            } else if (k == Kind::Open) {
                if (failed) status("Could not open " + name + ": " + just_why(e.msg, name), "error");
                else {
                    std::string t = name + " is open at " + where + ".";
                    if (e.msg == "grown") t += " Its filesystem now fills the bigger file.";
                    if (e.msg == "not-grown") t += " (Its filesystem could not be grown to the new size this time.)";
                    status(t, "success");
                }
            } else if (k == Kind::Lock) {
                if (failed) status("Could not lock " + name + ": " + just_why(e.msg, name), "error");
                else status(name + " is locked.", "success");
            } else if (k == Kind::Grow) {
                if (cancelled && failed) status("Cancelled. " + name + " is as it was.", "dim-label");
                else if (failed) status("Could not grow " + name + ": " + just_why(e.msg, name), "error");
                else status(name + " grew" + took + ". The new space is there the next time you open it.", "success");
            }
            if (auto lg = log::get(log::Area::Jobs))
                lg->info("container {}: {} -- {}", k == Kind::Create ? "create" : k == Kind::Open ? "open" : k == Kind::Lock ? "lock" : "grow",
                         name, cancelled ? "cancelled" : failed ? e.msg : "ok");
            if (m_host.task_ended) m_host.task_ended();
            reload();
            break;
        }
        default:
            break;
    }
    update_buttons();
}

// ── helpers ─────────────────────────────────────────────────────────────────
box::Udisks* ContainersPage::udisks() {
    if (m_udisks) return m_udisks.get();
    try { m_udisks = std::make_unique<box::Udisks>(); m_bus_error.clear(); }
    catch (const std::exception& e) { m_bus_error = e.what(); }
    return m_udisks.get();
}

void ContainersPage::reload() {
    m_rows.clear();
    auto* u = udisks();
    for (const auto& id : m_boxes.ids()) {
        Row r;
        r.id = id;
        std::error_code ec;
        r.exists = fs::is_regular_file(id, ec);
        if (r.exists) {
            r.size = fs::file_size(id, ec);
            try { (void)box::inspect(id); r.container = true; }
            catch (const std::exception& e) { r.problem = e.what(); }
            if (u) {
                try { r.st = u->state(id); }
                catch (const std::exception& e) { if (r.problem.empty()) r.problem = e.what(); }
            }
        }
        m_rows.push_back(std::move(r));
    }
    if (std::none_of(m_rows.begin(), m_rows.end(), [&](const Row& r) { return r.id == m_sel; }))
        m_sel = m_rows.empty() ? std::string() : m_rows.front().id;
    repaint();
}

const ContainersPage::Row* ContainersPage::selected() const {
    for (const auto& r : m_rows)
        if (r.id == m_sel) return &r;
    return nullptr;
}

Gtk::Window* ContainersPage::window() { return dynamic_cast<Gtk::Window*>(get_root()); }

void ContainersPage::status(const std::string& text, const char* css) { widgets::show_status(m_status, text, css); }

void ContainersPage::repaint() {
    m_painting = true;
    while (auto* c = m_list.get_first_child()) m_list.remove(*c);
    for (const auto& r : m_rows) {
        auto row = Gtk::make_managed<Gtk::ListBoxRow>();
        row->set_name(r.id);
        auto hb = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 12);
        hb->set_margin(10);
        const bool open = !r.st.mount.empty();
        // s013 CP3: a card -- the tile lit while open, grey while locked.
        auto* icon = widgets::make_tile(open ? "drive-harddisk-symbolic" : "changes-prevent-symbolic", open && r.exists);
        auto text = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 2);
        text->set_hexpand(true);
        auto nm = Gtk::make_managed<Gtk::Label>();
        nm->set_xalign(0.0f);
        nm->set_markup("<b>" + Glib::Markup::escape_text(fs::path(r.id).stem().string()) + "</b>");
        auto sub = Gtk::make_managed<Gtk::Label>();
        sub->set_xalign(0.0f);
        sub->set_ellipsize(Pango::EllipsizeMode::START);
        sub->add_css_class("dim-label");
        sub->set_text(r.exists ? box::human_size(r.size) + "   " + tilde(r.id) : "missing: " + tilde(r.id));
        text->append(*nm);
        text->append(*sub);
        // Open: how full it is (the mounted filesystem's own count).
        struct statvfs fsv{};
        if (open && ::statvfs(r.st.mount.c_str(), &fsv) == 0 && fsv.f_blocks > 0) {
            const std::uint64_t total = static_cast<std::uint64_t>(fsv.f_blocks) * fsv.f_frsize;
            const std::uint64_t avail = static_cast<std::uint64_t>(fsv.f_bavail) * fsv.f_frsize;
            const std::uint64_t used = total > avail ? total - avail : 0;
            auto bar = Gtk::make_managed<Gtk::LevelBar>();
            bar->add_css_class("usage");
            bar->set_min_value(0.0);
            bar->set_max_value(1.0);
            bar->set_value(total ? static_cast<double>(used) / static_cast<double>(total) : 0.0);
            bar->remove_offset_value(GTK_LEVEL_BAR_OFFSET_LOW);
            bar->remove_offset_value(GTK_LEVEL_BAR_OFFSET_HIGH);
            bar->remove_offset_value(GTK_LEVEL_BAR_OFFSET_FULL);
            bar->set_margin_top(4);
            bar->set_size_request(180, -1);
            bar->set_halign(Gtk::Align::START);
            auto use = Gtk::make_managed<Gtk::Label>(box::human_size(used) + " used of " + box::human_size(total));
            use->set_xalign(0.0f);
            use->add_css_class("dim-label");
            text->append(*bar);
            text->append(*use);
        }
        hb->append(*icon);
        hb->append(*text);
        auto st = Gtk::make_managed<Gtk::Label>();
        if (!r.exists) { st->set_text("✗ missing"); st->add_css_class("warning"); }
        else if (!r.problem.empty()) { st->set_text("✗ problem"); st->add_css_class("error"); st->set_tooltip_text(r.problem); }
        else if (open) { st->set_text("open at " + tilde(r.st.mount)); }
        else if (r.st.unlocked) { st->set_text("unlocked, not mounted"); st->add_css_class("warning"); }
        else if (r.st.attached) { st->set_text("attached, locked"); st->add_css_class("warning"); }
        else { st->set_text("locked"); st->add_css_class("dim-label"); }
        st->set_ellipsize(Pango::EllipsizeMode::START);
        st->set_max_width_chars(40);
        if (auto* d = widgets::make_dot(!r.exists || !r.problem.empty() ? widgets::Dot::Warn
                                        : open ? widgets::Dot::On : widgets::Dot::Off)) {
            hb->append(*d);
        }
        hb->append(*st);
        // s011: the star -- the default container, the one the GNOME tile's
        // switch opens. One at most; a step (Ctrl+Z), like Remove.
        const bool def = m_boxes.default_id() == r.id;
        auto star = Gtk::make_managed<Gtk::Button>();
        star->set_name("containers.default." + fs::path(r.id).stem().string());
        star->set_icon_name(def ? "starred-symbolic" : "non-starred-symbolic");
        star->add_css_class("flat");
        star->set_valign(Gtk::Align::CENTER);
        star->set_tooltip_text(def ? "The default -- the GNOME tile's switch opens this one (click to clear)"
                                   : "Make this the default -- the GNOME tile's switch opens it");
        star->set_sensitive(!busy());
        const std::string id = r.id;
        star->signal_clicked().connect([this, id] { on_star(id); });
        hb->append(*star);
        row->set_child(*hb);
        m_list.append(*row);
        if (r.id == m_sel) m_list.select_row(*row);
    }
    m_scroll.set_visible(!m_rows.empty());
    m_empty.set_visible(m_rows.empty());
    m_painting = false;
    update_buttons();
    if (m_host.changed) m_host.changed();
}

std::vector<ContainersPage::Brief> ContainersPage::brief() const {
    std::vector<Brief> out;
    for (const auto& r : m_rows)
        out.push_back({r.id, fs::path(r.id).stem().string(), !r.st.mount.empty(), m_boxes.default_id() == r.id, r.exists});
    return out;
}

void ContainersPage::select(const std::string& id) {
    for (const auto& r : m_rows)
        if (r.id == id && !busy()) { m_sel = id; repaint(); return; }
}

std::string ContainersPage::summary() const {
    if (m_rows.empty()) return "No containers yet";
    std::string s;
    std::size_t shown = 0;
    for (const auto& r : m_rows) {
        if (shown == 3) { s += " · …"; break; }
        s += (s.empty() ? "" : " · ") + fs::path(r.id).stem().string() + (!r.st.mount.empty() ? " open" : " locked");
        ++shown;
    }
    return s;
}

void ContainersPage::update_buttons() {
    const bool other = m_host.other_busy && m_host.other_busy();
    const Row* r = selected();
    const bool idle = !busy() && !other;
    const bool open = r && !r->st.mount.empty();
    const bool attached = r && r->st.attached;
    m_new.set_sensitive(idle);
    m_add.set_sensitive(!busy());
    m_reload.set_sensitive(!busy());
    m_list.set_sensitive(!busy());
    m_open.set_label(open ? "Show" : "Open");
    m_open.set_icon_name(open ? "folder-open-symbolic" : "changes-allow-symbolic");
    m_open.set_tooltip_text(open ? "Show in Files" : "Open with your YubiKey (PIN, touch)");
    m_open.set_sensitive(idle && r && r->exists && r->container);
    m_lock.set_sensitive(idle && attached);
    m_grow.set_sensitive(idle && r && r->container && !attached);
    m_remove.set_sensitive(!busy() && r && !attached);
    m_cancel.set_visible(busy() && (m_kind == Kind::Create || m_kind == Kind::Grow));
    if (!busy()) m_cancel.set_sensitive(true);
}


InfoView ContainersPage::info() const {
    InfoView v;
    v.empty = m_rows.empty() ? "No containers yet -- New makes one." : "Pick a container.";
    const Row* r = nullptr;
    for (const auto& x : m_rows)
        if (x.id == m_sel) r = &x;
    if (!r) return v;
    const bool open = !r->st.mount.empty();
    const bool def = m_boxes.default_id() == r->id;
    v.icon = open ? "drive-harddisk-symbolic" : "changes-prevent-symbolic";
    v.title = fs::path(r->id).stem().string();
    v.subtitle = std::string("Encrypted container") + (def ? " · the default" : "");
    v.rows.push_back({"File", tilde(r->id)});
    if (r->exists) v.rows.push_back({"Size", box::human_size(r->size)});
    std::string state = !r->exists ? "missing -- the file is not there"
                      : !r->problem.empty() ? "problem: " + r->problem
                      : open ? "open at " + tilde(r->st.mount)
                      : r->st.unlocked ? "unlocked, not mounted"
                      : r->st.attached ? "attached, locked" : "locked";
    v.rows.push_back({"State", state});
    if (r->exists) {
        std::error_code ec;
        const auto t = fs::last_write_time(r->id, ec);
        if (!ec) {
            const auto sys = std::chrono::clock_cast<std::chrono::system_clock>(t);
            const std::time_t tt = std::chrono::system_clock::to_time_t(sys);
            char buf[32];
            std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M", std::localtime(&tt));
            v.rows.push_back({"Changed", buf});
        }
    }
    v.rows.push_back({"Format", "LUKS2, AES-256 (aes-xts, 512-bit key), ext4"});
    v.rows.push_back({"Opens with", "either YubiKey, or the paper code (also without Samson)"});
    if (def) v.rows.push_back({"GNOME tile", "its switch opens this one"});
    v.note = open ? "Everything written into it is encrypted as it is written. Lock when done -- it locks itself when the screen locks or Samson quits."
                  : "Open asks for the YubiKey's PIN and a touch.";
    return v;
}
}  // namespace samson
