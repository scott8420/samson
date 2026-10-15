#include "CatalogPage.hpp"
#include "prefs/Settings.hpp"
#include "Log.hpp"
#include "archive/Archive.hpp"
#include "vault/Error.hpp"
#include "vault/Seal.hpp"

#include <giomm/file.h>
#include <glibmm/main.h>
#include <glibmm/markup.h>
#include <gtkmm/filedialog.h>
#include <gtkmm/filelauncher.h>
#include <gtkmm/listboxrow.h>
#include <gtkmm/separator.h>
#include <gtkmm/stringlist.h>
#include <gtkmm/window.h>

#include <cstring>
#include <ctime>

// CatalogPage.cpp -- the Catalog page (M8, s012). Logs counts only: never a
// name from the catalog, never a search.

namespace samson {

namespace fs = std::filesystem;
namespace v = samson::vault;
namespace cat = samson::catalog;

namespace {
std::string human(std::uint64_t n) {
    char* s = g_format_size(n);
    std::string out(s);
    g_free(s);
    return out;
}
std::string tilde(const std::string& s) {
    const char* h = std::getenv("HOME");
    if (h && *h && s.rfind(std::string(h) + "/", 0) == 0) return "~" + s.substr(std::strlen(h));
    return s;
}
std::string esc(const std::string& s) { return Glib::Markup::escape_text(s); }
std::string local_time(std::int64_t t, const char* fmt) {
    std::time_t tt = static_cast<std::time_t>(t);
    std::tm tm{};
    localtime_r(&tt, &tm);
    char b[64];
    std::strftime(b, sizeof b, fmt, &tm);
    return b;
}
std::string when(const std::string& iso) {       // ISO UTC -> local "2026-10-13 20:01"
    std::tm tm{};
    if (!strptime(iso.c_str(), "%Y-%m-%dT%H:%M:%SZ", &tm)) return iso;
    return local_time(timegm(&tm), "%Y-%m-%d %H:%M");
}
std::string kind_word(const cat::Entry& e) {
    if (e.kind == "folder") return "sealed folder";
    if (e.kind == "archive") return "archive";
    return "sealed file";
}
const char* kind_icon(const std::string& k) {
    if (k == "folder") return "folder-symbolic";
    if (k == "archive") return "package-x-generic-symbolic";
    return "text-x-generic-symbolic";
}
std::string base(const std::string& p) {
    const auto s = p.rfind('/');
    return s == std::string::npos ? p : p.substr(s + 1);
}
const cat::lease::Length kLengths[] = {cat::lease::Length::Day, cat::lease::Length::Week, cat::lease::Length::Month};
}  // namespace

CatalogPage::CatalogPage(Host host)
    : widgets::Box("catalog.page", Gtk::Orientation::VERTICAL, 8),
      m_host(std::move(host)),
      m_paths(cat::default_paths()),
      m_state("catalog.state"),
      m_length("catalog.length"),
      m_unlock("catalog.unlock"),
      m_lock("catalog.lock"),
      m_search("catalog.search"),
      m_add("catalog.add"),
      m_count("catalog.count"),
      m_scroll("catalog.scroll"),
      m_results("catalog.results"),
      m_empty("catalog.empty"),
      m_detail_box("catalog.detail_box", Gtk::Orientation::VERTICAL, 6),
      m_detail("catalog.detail"),
      m_members_scroll("catalog.members_scroll"),
      m_members("catalog.members"),
      m_status("catalog.status"),
      m_show("catalog.show"),
      m_progress("catalog.progress"),
      m_reveal("catalog.reveal"),
      m_cancel("catalog.cancel"),
      m_open("catalog.open") {}

CatalogPage::~CatalogPage() { m_timer.disconnect(); }

// ── zone ────────────────────────────────────────────────────────────────────
void CatalogPage::build() {
    set_margin(12);

    // The lease: the state in words, then how long, Unlock / Lock.
    auto top = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
    m_state.set_xalign(0.0f);
    m_state.set_wrap(true);
    m_state.set_hexpand(true);
    m_length.set_model(Gtk::StringList::create({"for a day", "for a week", "for a month"}));
    {   // s014: the default length from Preferences -> Catalog & Health
        const std::string l = prefs::load().lease;
        m_length.set_selected(l == "day" ? 0 : l == "month" ? 2 : 1);
    }
    m_length.set_tooltip_text("How long the catalog stays open without the YubiKey (kept in GNOME Keyring, across restarts)");
    m_unlock.set_label("Unlock…");
    m_unlock.add_css_class("suggested-action");
    m_unlock.set_tooltip_text("YubiKey (PIN, touch) once -- then searching needs nothing until the time is up");
    m_unlock.signal_clicked().connect([this] { on_unlock(); });
    m_lock.set_label("Lock");
    m_lock.set_tooltip_text("End the lease now: the catalog needs the YubiKey again");
    m_lock.signal_clicked().connect([this] { on_lock(); });
    top->append(m_state);
    top->append(m_length);
    top->append(m_unlock);
    top->append(m_lock);
    append(*top);

    auto row = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
    m_search.set_placeholder_text("Search names -- also inside sealed folders and archives");
    m_search.set_hexpand(true);
    m_search.signal_search_changed().connect([this] { on_search(); });
    m_add.set_tool("list-add-symbolic", "Add Sealed", "Add Sealed Files… -- files sealed before the catalog existed: a folder of them is looked at from the outside "
                           "(name, size, date, where) -- no PIN");
    m_add.signal_clicked().connect([this] { on_add_sealed(); });
    row->append(m_search);
    append(*row);
    m_tools_start.append(m_add);

    // Results on the left, what is known of the selected one on the right.
    auto panes = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 12);
    panes->set_vexpand(true);
    auto left = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 4);
    left->set_hexpand(true);
    left->set_size_request(320, -1);
    m_count.set_xalign(0.0f);
    m_count.add_css_class("dim-label");
    left->append(m_count);
    m_results.set_selection_mode(Gtk::SelectionMode::SINGLE);
    m_results.add_css_class("boxed-list");
    m_results.signal_selected_rows_changed().connect([this] {
        if (m_painting) return;
        auto* r = m_results.get_selected_row();
        m_sel = r ? std::stoi(std::string(r->get_name())) : -1;
        m_member = -1;
        m_item.reset();
        if (m_sel >= 0 && m_cat) m_item = m_cat->item(m_hits[static_cast<std::size_t>(m_sel)].item.id);
        repaint_detail();
        update_buttons();
        if (m_host.changed) m_host.changed();
    });
    m_results.set_activate_on_single_click(false);      // a click picks; a double-click opens
    m_results.signal_row_activated().connect([this](Gtk::ListBoxRow*) { on_open(); });
    m_scroll.set_child(m_results);
    m_scroll.set_policy(Gtk::PolicyType::NEVER, Gtk::PolicyType::AUTOMATIC);
    m_scroll.set_vexpand(true);
    left->append(m_scroll);
    m_empty.set_justify(Gtk::Justification::CENTER);
    m_empty.set_wrap(true);
    m_empty.add_css_class("dim-label");
    m_empty.set_vexpand(true);
    left->append(m_empty);
    panes->append(*left);

    m_detail_box.set_hexpand(true);
    m_detail_box.set_size_request(320, -1);
    m_detail.set_xalign(0.0f);
    m_detail.set_yalign(0.0f);
    m_detail.set_wrap(true);
    m_detail.set_wrap_mode(Pango::WrapMode::WORD_CHAR);   // a SHA-256 is one long word: it must not widen the window
    m_detail.set_max_width_chars(44);
    m_detail.set_selectable(true);
    m_detail_box.append(m_detail);
    m_members.set_selection_mode(Gtk::SelectionMode::SINGLE);
    m_members.signal_selected_rows_changed().connect([this] {
        if (m_painting) return;
        auto* r = m_members.get_selected_row();
        m_member = r ? std::stoi(std::string(r->get_name())) : -1;
        update_buttons();
    });
    m_members.set_activate_on_single_click(false);
    m_members.signal_row_activated().connect([this](Gtk::ListBoxRow*) { on_open(); });
    m_members_scroll.set_child(m_members);
    m_members_scroll.set_policy(Gtk::PolicyType::AUTOMATIC, Gtk::PolicyType::AUTOMATIC);
    m_members_scroll.set_vexpand(true);
    m_members_scroll.set_visible(false);
    m_detail_box.append(m_members_scroll);
    panes->append(m_detail_box);
    append(*panes);

    auto help = Gtk::make_managed<Gtk::Label>();
    help->set_markup("<small>The catalog holds names, sizes, dates and where things are -- never what is in a file. "
                     "<b>Open</b> always needs the YubiKey or the paper code.</small>");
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
    m_show.signal_clicked().connect([this] { on_show_opened(); });
    sbar->append(m_status);
    sbar->append(m_show);
    append(*sbar);
    m_progress.set_show_text(true);
    m_progress.set_visible(false);
    append(m_progress);

    m_reveal.set_tool("folder-open-symbolic", "Show Sealed", "Show Sealed File -- the sealed file (or archive folder) in Files");
    m_reveal.signal_clicked().connect([this] { on_reveal(); });
    m_cancel.set_tool("process-stop-symbolic", "Cancel");
    m_cancel.signal_clicked().connect([this] { on_cancel(); });
    m_open.set_tool("changes-allow-symbolic", "Open");
    m_open.add_css_class("suggested-action");
    m_open.set_tooltip_text("Open it into the RAM folder -- YubiKey (PIN, touch) or the paper code");
    m_open.signal_clicked().connect([this] { on_open(); });
    m_tools_end.append(m_reveal);
    m_tools_end.append(m_cancel);
    m_tools_end.append(m_open);

    // While the page is up, notice a lease that ended elsewhere (the tile's
    // Lock All, a terminal, the time running out).
    m_timer = Glib::signal_timeout().connect_seconds([this] {
        if (m_cat && get_mapped() && !busy()) check_lease();
        return true;
    }, 10);

    repaint_state();
    repaint_results();
    repaint_detail();
    update_buttons();
}

// ── the lease ───────────────────────────────────────────────────────────────
void CatalogPage::shown() {
    if (busy()) return;
    if (m_cat) {
        if (!check_lease()) return;
        try {
            const auto n = m_cat->refresh();
            if (n) {
                if (auto lg = log::get(log::Area::Jobs)) lg->info("catalog: {} new entr{} taken in", n, n == 1 ? "y" : "ies");
                on_search();
            }
        } catch (const std::exception& e) {
            status("The catalog could not take in new seals: " + std::string(e.what()), "error");
        }
        return;
    }
    // Not open here, but a lease may be held (from the CLI, an earlier run):
    // open it without asking anything.
    if (!cat::has_key(m_paths)) { repaint_state(); update_buttons(); return; }
    try {
        const auto k = cat::load_key(m_paths);
        cat::lease::Status st;
        auto key = cat::lease::take(k, &st);
        if (key) {
            auto c = std::make_unique<cat::Catalog>(cat::Catalog::open(m_paths, *key, m_host.recipients()));
            m_key = std::move(key);
            m_cat = std::move(c);
            m_until = st.expires;
            if (auto lg = log::get(log::Area::Jobs))
                lg->info("catalog: opened under the lease (no PIN) -- {} items", m_cat->counts().items);
            status("", "dim-label");          // an old "was locked" line is not true any more
            for (const auto& p : m_cat->problems()) status(p, "warning");
            on_search();
        } else if (!st.problem.empty()) {
            status(st.problem, "warning");
        }
    } catch (const std::exception& e) {
        status("The catalog could not be opened: " + std::string(e.what()), "error");
    }
    repaint_state();
    update_buttons();
}

bool CatalogPage::check_lease() {
    if (!m_cat) return false;
    try {
        const auto st = cat::lease::status(cat::load_key(m_paths));
        if (st.held) { m_until = st.expires; return true; }
        if (auto lg = log::get(log::Area::Jobs)) lg->info("catalog: the lease ended elsewhere -- closed here");
        drop(st.expires ? "The lease ran out -- the catalog is locked." : "The catalog was locked (Lock All, or a terminal).");
    } catch (const std::exception& e) {
        drop(std::string("The catalog was locked: ") + e.what());
    }
    return false;
}

void CatalogPage::drop(const std::string& why) {
    m_cat.reset();
    m_key.reset();
    m_until = 0;
    m_hits.clear();
    m_sel = -1;
    m_item.reset();
    m_member = -1;
    m_opened.clear();
    m_show.set_visible(false);
    repaint_state();
    repaint_results();
    repaint_detail();
    if (!why.empty()) status(why, "dim-label");
    update_buttons();
}

void CatalogPage::on_unlock() {
    if (busy() || m_cat) return;
    const auto len = kLengths[std::min<guint>(m_length.get_selected(), 2)];
    m_host.unlock([this, len] {
        if (busy() || m_cat) return;
        const v::Identity* id = m_host.identity();
        if (!id) return;
        const auto rs = m_host.recipients();
        const cat::Paths p = m_paths;
        auto res = m_unlock_res = std::make_shared<UnlockResult>();
        m_kind = Kind::Unlock;
        m_stop = std::make_shared<std::atomic<bool>>(false);
        status("Opening the catalog key…", "dim-label");
        m_run_text = m_status.get_text();
        if (m_host.other_busy && m_host.other_busy()) { m_kind = Kind::None; status("Busy -- wait for the other run to finish.", "warning"); return; }
        if (m_host.task_started) m_host.task_started();
        m_progress.set_visible(true);
        m_progress.set_text("Unlocking…");
        m_progress.pulse();
        m_host.runner->run_task([id, rs, p, len, res] {
            const auto k = cat::load_or_create_key(p, rs);
            auto key = cat::open_key(k, {id});            // the touch
            cat::lease::grant(k, *key, len);
            const auto st = cat::lease::status(k);
            res->cat = std::make_unique<cat::Catalog>(cat::Catalog::open(p, *key, rs));
            res->key = std::move(key);
            res->until = st.expires;
            return std::string();
        }, m_host.wake);
        update_buttons();
    });
}

void CatalogPage::on_lock() {
    if (busy()) return;
    cat::lease::end();
    if (auto lg = log::get(log::Area::Jobs)) lg->info("catalog: locked (lease ended)");
    drop("Locked. The catalog needs the YubiKey again.");
}

// ── search + detail ─────────────────────────────────────────────────────────
void CatalogPage::on_search() {
    if (!m_cat) return;
    try { m_hits = m_cat->search(m_search.get_text(), 500); }
    catch (const std::exception& e) { m_hits.clear(); status("Search failed: " + std::string(e.what()), "error"); }
    m_sel = -1;
    m_item.reset();
    m_member = -1;
    repaint_results();
    repaint_detail();
    update_buttons();
}

void CatalogPage::repaint_state() {
    if (m_cat) {
        const auto n = m_cat->counts();
        m_state.set_markup(widgets::ok_mark() + esc("Unlocked until " + local_time(m_until, "%a %b %-d, %H:%M") + " -- " +
                                                    std::to_string(n.items) + (n.items == 1 ? " item, " : " items, ") +
                                                    std::to_string(n.members) + " names inside"));
        return;
    }
    if (!cat::has_key(m_paths))
        m_state.set_text("Nothing in the catalog yet -- every seal from now on is recorded. Add Sealed Files… brings in older ones.");
    else
        m_state.set_text("Locked. Unlock once with the YubiKey to search without it for a while.");
}

void CatalogPage::repaint_results() {
    m_painting = true;
    while (auto* c = m_results.get_first_child()) m_results.remove(*c);
    for (std::size_t i = 0; i < m_hits.size(); ++i) {
        const auto& h = m_hits[i];
        auto row = Gtk::make_managed<Gtk::ListBoxRow>();
        row->set_name(std::to_string(i));
        auto box = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 10);
        box->set_margin(6);
        auto icon = Gtk::make_managed<Gtk::Image>();
        icon->set_from_icon_name(h.member.empty() ? kind_icon(h.item.kind) : "text-x-generic-symbolic");
        auto text = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 2);
        auto title = Gtk::make_managed<Gtk::Label>();
        title->set_xalign(0.0f);
        title->set_ellipsize(Pango::EllipsizeMode::MIDDLE);
        title->set_markup("<b>" + esc(h.member.empty() ? h.item.name : base(h.member)) + "</b>");
        auto sub = Gtk::make_managed<Gtk::Label>();
        sub->set_xalign(0.0f);
        sub->set_ellipsize(Pango::EllipsizeMode::MIDDLE);
        sub->add_css_class("dim-label");
        if (h.member.empty()) {
            std::string s = kind_word(h.item);
            if (h.item.size) s += " · " + human(h.item.size);
            s += " · " + when(h.item.sealed_at);
            if (h.item.scanned) s += " · from outside";
            sub->set_text(s);
        } else {
            sub->set_text("inside " + h.item.name + " · " + h.member);
        }
        text->append(*title);
        text->append(*sub);
        box->append(*icon);
        box->append(*text);
        row->set_child(*box);
        m_results.append(*row);
    }
    m_painting = false;
    const bool any = !m_hits.empty();
    m_scroll.set_visible(any);
    m_empty.set_visible(!any);
    if (!m_cat) {
        m_count.set_text("");
        m_empty.set_markup("<big>The catalog is locked</big>\n\nUnlock… opens it with the YubiKey for a day, a week or a month.");
    } else if (!any) {
        m_count.set_text("");
        m_empty.set_markup(m_search.get_text().empty() ? "<big>Nothing sealed yet</big>\n\nEvery seal from now on shows up here."
                                                       : "<big>Nothing found</big>\n\nEvery word must appear; any case.");
    } else {
        m_count.set_text(std::to_string(m_hits.size()) + (m_hits.size() == 500 ? "+ found (type more to narrow)" : " found"));
    }
}

void CatalogPage::repaint_detail() {
    m_painting = true;
    while (auto* c = m_members.get_first_child()) m_members.remove(*c);
    m_painting = false;
    m_members_scroll.set_visible(false);
    m_detail_box.set_visible(static_cast<bool>(m_cat));   // locked: the message takes the whole width
    if (!m_item) {
        m_detail.set_markup(m_cat ? "<span alpha='60%'>Pick something on the left to see what the catalog knows of it.</span>"
                                  : std::string());
        return;
    }
    const auto& e = *m_item;
    std::error_code ec;
    const bool there = fs::exists(e.sealed, ec);
    std::string t = "<big><b>" + esc(e.name) + "</b></big>\n" + esc(kind_word(e));
    if (e.scanned) t += " <span alpha='60%'>(looked at from the outside -- no listing)</span>";
    t += "\n\n";
    if (e.size) t += "<b>Size</b>  " + esc(human(e.size)) + (e.sealed_size ? "  (" + esc(human(e.sealed_size)) + " sealed)" : "") + "\n";
    else if (e.sealed_size) t += "<b>Sealed size</b>  " + esc(human(e.sealed_size)) + "\n";
    t += "<b>Sealed</b>  " + esc(when(e.sealed_at)) + (e.by.empty() || e.by == "scan" ? "" : "  by " + esc(e.by)) + "\n";
    if (!e.source.empty()) t += "<b>From</b>  " + esc(tilde(e.source)) + "\n";
    if (!e.kept.empty())
        t += "<b>Kept</b>  " + esc(tilde(e.kept)) +
             (fs::exists(fs::symlink_status(e.kept, ec)) ? "" : "  <span alpha='60%'>(not there now)</span>") + "\n";
    t += "<b>Where</b>  " + esc(tilde(e.sealed)) +
         (there ? "" : "  <span foreground='#e01b24' weight='bold'>✗ not there now</span>") + "\n";
    if (!e.sha256.empty()) t += "<b>SHA-256</b>  <tt><small>" + esc(e.sha256) + "</small></tt>\n";
    if (e.kind != "file" && !e.scanned)
        t += "<b>Holds</b>  " + std::to_string(e.files) + (e.files == 1 ? " file, " : " files, ") + std::to_string(e.dirs) +
             (e.dirs == 1 ? " folder" : " folders") + (e.links ? ", " + std::to_string(e.links) + " links" : "") + "\n";
    m_detail.set_markup(t);

    if (e.members.empty()) return;
    // The listing; the hit's own path selected when the hit was inside.
    const std::string want = m_sel >= 0 ? m_hits[static_cast<std::size_t>(m_sel)].member : std::string();
    m_painting = true;
    Gtk::ListBoxRow* pick = nullptr;
    const int n = static_cast<int>(e.members.size());
    int shown = 0;
    for (int i = 0; i < n && shown < kMaxMembers; ++i) {
        const auto& m = e.members[static_cast<std::size_t>(i)];
        if (!want.empty() && shown >= kMaxMembers - 1 && m.path != want) continue;
        auto row = Gtk::make_managed<Gtk::ListBoxRow>();
        row->set_name(std::to_string(i));
        auto l = Gtk::make_managed<Gtk::Label>();
        l->set_xalign(0.0f);
        l->set_ellipsize(Pango::EllipsizeMode::START);
        l->set_margin_start(6);
        l->set_margin_end(6);
        l->set_text((m.type == 'd' ? "▸ " : m.type == 'l' ? "↪ " : "   ") + m.path +
                    (m.type == 'f' ? "   " + human(m.size) : std::string()));
        row->set_child(*l);
        m_members.append(*row);
        if (m.path == want) pick = row;
        ++shown;
    }
    if (n > shown) {
        auto more = Gtk::make_managed<Gtk::Label>("… and " + std::to_string(n - shown) + " more -- search to narrow");
        more->add_css_class("dim-label");
        auto row = Gtk::make_managed<Gtk::ListBoxRow>();
        row->set_name("-1");
        row->set_selectable(false);
        row->set_activatable(false);
        row->set_child(*more);
        m_members.append(*row);
    }
    if (pick) {
        m_members.select_row(*pick);
        m_member = std::stoi(std::string(pick->get_name()));
    }
    m_painting = false;
    m_members_scroll.set_visible(true);
}

// ── open, reveal, add ───────────────────────────────────────────────────────
bool CatalogPage::target(cat::Entry& item, std::string& member) const {
    if (!m_item) return false;
    item = *m_item;
    if (m_member >= 0 && static_cast<std::size_t>(m_member) < m_item->members.size()) {
        const auto& m = m_item->members[static_cast<std::size_t>(m_member)];
        if (m.type != 'f') return false;
        member = m.path;
        return true;
    }
    member.clear();
    return m_item->kind == "file";
}

void CatalogPage::on_open() {
    cat::Entry item;
    std::string member;
    if (busy() || !target(item, member)) return;
    std::error_code ec;
    if (!fs::exists(item.sealed, ec)) {
        m_host.alert("The sealed file is not there", tilde(item.sealed) + "\n\nIt was moved or deleted after it was sealed.");
        return;
    }
    m_host.unlock([this, item, member] {
        if (busy()) return;
        const v::Identity* id = m_host.identity();
        if (!id) return;
        const fs::path dir = m_host.open_dir();
        if (dir.empty()) { m_host.alert("Nowhere to open to", "There is no RAM folder (XDG_RUNTIME_DIR)."); return; }
        if (m_host.other_busy && m_host.other_busy()) { status("Busy -- wait for the other run to finish.", "warning"); return; }
        auto res = m_open_res = std::make_shared<fs::path>();
        m_kind = Kind::Open;
        m_stop = std::make_shared<std::atomic<bool>>(false);
        auto stop = m_stop;
        status("Opening " + (member.empty() ? item.name : base(member)) + "…", "dim-label");
        m_run_text = m_status.get_text();
        m_show.set_visible(false);
        m_progress.set_visible(true);
        m_progress.set_text("Opening…");
        m_progress.pulse();
        if (m_host.task_started) m_host.task_started();
        core::Runner* runner = m_host.runner;
        m_host.runner->run_task([item, member, dir, id, res, stop, runner] {
            auto rep = [stop, runner](const std::string&, std::uint64_t n) {
                if (*stop) throw v::Error(v::Errc::Cancelled, "cancelled");
                runner->post({core::RunEvent::Type::Progress, "", "", "", n});
            };
            if (member.empty()) {
                const fs::path out = core::free_name(dir, item.name);
                v::open_file(item.sealed, out, {id});
                *res = out;
                return std::string();
            }
            // One file from inside: as <RAM folder>/<folder or archive name>/<path>;
            // if that name is taken, inside a fresh "<name> (2)".
            fs::path into = dir;
            std::error_code ec;
            if (fs::exists(dir / item.name, ec) || fs::exists(dir / (item.name + ".incomplete"), ec)) {
                into = core::free_name(dir, item.name);
                fs::create_directories(into);
                fs::permissions(into, fs::perms::owner_all, fs::perm_options::replace);
            }
            const auto r = item.kind == "archive"
                               ? archive::restore_paths(item.sealed, {id}, into, {member}, rep)
                               : archive::restore_bundle_paths(item.sealed, {id}, into, {member}, rep);
            if (!r.complete) throw v::Error(v::Errc::Corrupt, r.error.empty() ? "the file did not come out whole" : r.error);
            // The archive's own folder holds the paths as listed; a sealed
            // folder IS its top folder.
            const auto slash = member.find('/');
            *res = item.kind == "archive" ? r.dir / member
                                          : r.dir / (slash == std::string::npos ? member : member.substr(slash + 1));
            return std::string();
        }, m_host.wake);
        update_buttons();
    });
}

void CatalogPage::on_reveal() {
    if (!m_item) return;
    auto* win = window();
    if (!win) return;
    std::error_code ec;
    if (!fs::exists(m_item->sealed, ec)) { m_host.alert("The sealed file is not there", tilde(m_item->sealed)); return; }
    auto launcher = Gtk::FileLauncher::create(Gio::File::create_for_path(m_item->sealed));
    launcher->open_containing_folder(*win, [launcher](const Glib::RefPtr<Gio::AsyncResult>& r) {
        try { launcher->open_containing_folder_finish(r); } catch (const Glib::Error&) {}
    });
}

void CatalogPage::on_show_opened() {
    if (m_opened.empty()) return;
    auto* win = window();
    if (!win) return;
    auto launcher = Gtk::FileLauncher::create(Gio::File::create_for_path(m_opened.string()));
    launcher->open_containing_folder(*win, [launcher](const Glib::RefPtr<Gio::AsyncResult>& r) {
        try { launcher->open_containing_folder_finish(r); } catch (const Glib::Error&) {}
    });
}

void CatalogPage::on_add_sealed() {
    if (busy()) return;
    auto* win = window();
    if (!win) return;
    auto dialog = Gtk::FileDialog::create();
    dialog->set_title("A Folder Holding Sealed Files");
    dialog->select_folder(*win, [this, dialog](const Glib::RefPtr<Gio::AsyncResult>& r) {
        Glib::RefPtr<Gio::File> f;
        try { f = dialog->select_folder_finish(r); } catch (const Glib::Error&) { return; }
        if (!f) return;
        const fs::path dir = fs::path(f->get_path()).lexically_normal();
        try {
            const auto res = cat::scan(m_paths, dir, m_host.recipients());
            const std::size_t n = res.files + res.folders + res.archives;
            if (auto lg = log::get(log::Area::Jobs)) lg->info("catalog: scan added {} ({} problems)", n, res.problems.size());
            if (!n && res.problems.empty()) status("No sealed files in " + tilde(dir.string()) + ".", "warning");
            else if (res.problems.empty())
                status("Added " + std::to_string(n) + " from " + tilde(dir.string()) + " -- names, sizes and dates only.", "success");
            else status("Added " + std::to_string(n) + "; " + std::to_string(res.problems.size()) + " could not be: " + res.problems.front(), "warning");
        } catch (const std::exception& e) {
            status("Could not look in " + tilde(dir.string()) + ": " + e.what(), "error");
            return;
        }
        shown();     // takes them in, if unlocked
        repaint_state();
        update_buttons();
    });
}

void CatalogPage::on_cancel() {
    if (!busy() || !m_stop) return;
    *m_stop = true;
    m_cancel.set_sensitive(false);
    status("Stopping…", "warning");
}

// ── the run's events ────────────────────────────────────────────────────────
void CatalogPage::on_event(const core::RunEvent& e) {
    using T = core::RunEvent::Type;
    switch (e.type) {
        case T::Progress:
            if (m_status.get_text().rfind("Touch", 0) == 0) status(m_run_text, "dim-label");
            m_progress.pulse();
            if (e.n) m_progress.set_text(human(e.n));
            break;
        case T::Touch:
            status("Touch the YubiKey if it is blinking.", "warning");
            break;
        case T::Finished:
        case T::Failed: {
            const Kind k = m_kind;
            m_kind = Kind::None;
            m_progress.set_visible(false);
            const bool failed = e.type == T::Failed;
            const bool cancelled = m_stop && *m_stop;
            if (k == Kind::Unlock) {
                if (failed) {
                    // s019 (Scott's screen, s018 22:31): the catalog saves itself sealed, so
                    // the keyring's pin stops it too -- say so in this page's words.
                    if (e.msg.find("not pinned yet") != std::string::npos)
                        status("The catalog was not unlocked: your keyring needs Trust first -- Keys page (Ctrl+5) -> Trust, once.", "error");
                    else if (e.msg.find("pinned") != std::string::npos)
                        status("The catalog was not unlocked: the keyring changed outside Samson -- look on the Keys page (Ctrl+5).", "error");
                    else
                        status("The catalog was not unlocked: " + e.msg, "error");
                }
                else {
                    m_key = std::move(m_unlock_res->key);
                    m_cat = std::move(m_unlock_res->cat);
                    m_until = m_unlock_res->until;
                    status("Unlocked. Searching needs no PIN until " + local_time(m_until, "%a %b %-d, %H:%M") + ".", "success");
                    for (const auto& p : m_cat->problems()) status(p, "warning");
                    if (auto lg = log::get(log::Area::Jobs))
                        lg->info("catalog: unlocked -- {} items, {} new", m_cat->counts().items, m_cat->merged());
                    on_search();
                }
                m_unlock_res.reset();
                repaint_state();
            } else if (k == Kind::Open) {
                if (failed) status(cancelled ? "Cancelled." : "Could not open it: " + e.msg, cancelled ? "dim-label" : "error");
                else {
                    m_opened = *m_open_res;
                    status("Opened " + m_opened.filename().string() + " into the RAM folder (gone at logout).", "success");
                    m_show.set_visible(true);
                    if (auto lg = log::get(log::Area::Jobs)) lg->info("catalog: opened one file");
                }
            }
            if (m_host.task_ended) m_host.task_ended();
            break;
        }
        default:
            break;
    }
    update_buttons();
}

// ── helpers ─────────────────────────────────────────────────────────────────
void CatalogPage::status(const std::string& text, const char* css) { widgets::show_status(m_status, text, css); }

void CatalogPage::update_buttons() {
    const bool run = busy();
    const bool open = static_cast<bool>(m_cat);
    m_unlock.set_visible(!open);
    m_length.set_visible(!open);
    m_lock.set_visible(open);
    m_unlock.set_sensitive(!run);
    m_lock.set_sensitive(!run);
    m_search.set_sensitive(open);
    m_add.set_sensitive(!run);
    cat::Entry item;
    std::string member;
    const bool can = target(item, member);
    m_open.set_sensitive(!run && open && can);
    m_open.set_tooltip_text(can ? "Open it into the RAM folder -- YubiKey (PIN, touch) or the paper code"
                                : m_item && m_item->kind != "file" ? "Pick a file in the listing on the right"
                                                                   : "Pick a file");
    m_reveal.set_sensitive(static_cast<bool>(m_item));
    m_cancel.set_visible(run);
    m_cancel.set_sensitive(run && m_kind == Kind::Open);
    if (open != m_was_open) {
        m_was_open = open;
        if (m_host.changed) m_host.changed();
    }
}

std::string CatalogPage::summary() const { return m_cat ? "Unlocked -- search needs no PIN" : "Locked"; }

Gtk::Window* CatalogPage::window() { return dynamic_cast<Gtk::Window*>(get_root()); }


InfoView CatalogPage::info() const {
    InfoView v;
    v.empty = m_cat ? "Search, then pick something." : "The catalog is locked -- Unlock… to search it.";
    if (!m_item) return v;
    const auto& e = *m_item;
    v.icon = e.kind == "file" ? "text-x-generic-symbolic" : e.kind == "folder" ? "folder-symbolic" : "package-x-generic-symbolic";
    v.title = e.name;
    v.subtitle = kind_word(e);
    if (e.size) v.rows.push_back({"Size", human(e.size) + (e.sealed_size ? " (" + human(e.sealed_size) + " sealed)" : "")});
    v.rows.push_back({"Sealed", when(e.sealed_at) + (e.by.empty() || e.by == "scan" ? "" : " by " + e.by)});
    if (!e.source.empty()) v.rows.push_back({"From", tilde(e.source)});
    if (!e.kept.empty()) v.rows.push_back({"Kept", tilde(e.kept)});
    std::error_code ec;
    v.rows.push_back({"Where", tilde(e.sealed) + (fs::exists(e.sealed, ec) ? "" : "  (not there now)")});
    if (e.kind != "file" && !e.scanned)
        v.rows.push_back({"Holds", std::to_string(e.files) + " files, " + std::to_string(e.dirs) + " folders"});
    if (!e.sha256.empty()) v.rows.push_back({"SHA-256", e.sha256});
    v.note = "The catalog knows names, sizes, dates and places -- never what is in a file.";
    return v;
}
}  // namespace samson
