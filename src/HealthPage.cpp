#include "HealthPage.hpp"
#include "prefs/Settings.hpp"
#include "originals/Originals.hpp"
#include "Log.hpp"
#include "vault/Error.hpp"

#include <glibmm/markup.h>
#include <gtkmm/gestureclick.h>
#include <gtkmm/listboxrow.h>
#include <gtkmm/separator.h>

#include <algorithm>
#include <ctime>
#include <filesystem>

// HealthPage.cpp -- the Health page (s013, M9 CP4). The checks themselves
// are catalog/Health.cpp (GTK-free, selftested); this is the list, the two
// buttons, the run on the Runner, and the results recorded in the catalog.

namespace samson {

namespace fs = std::filesystem;
namespace cat = samson::catalog;
namespace hl = samson::catalog::health;

namespace {
std::string tilde(const std::string& s) {
    const char* h = std::getenv("HOME");
    if (h && *h && s.rfind(h, 0) == 0) return "~" + s.substr(std::string(h).size());
    return s;
}
std::string ago(const std::string& iso) {
    const std::time_t t = hl::parse_iso(iso);
    if (!t) return iso;
    const long d = static_cast<long>((std::time(nullptr) - t) / 86400);
    if (d <= 0) return "today";
    if (d == 1) return "yesterday";
    return std::to_string(d) + " days ago";
}
std::string local(const std::string& iso) {
    const std::time_t t = hl::parse_iso(iso);
    if (!t) return iso;
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M", std::localtime(&t));
    return buf;
}
const char* icon_for(const cat::Entry& e) {
    return e.kind == "folder" ? "folder-symbolic" : e.kind == "archive" ? "package-x-generic-symbolic" : "text-x-generic-symbolic";
}
}  // namespace

HealthPage::HealthPage(Host host)
    : widgets::Box("health.page", Gtk::Orientation::VERTICAL, 8),
      m_host(std::move(host)),
      m_summary("health.summary"),
      m_go_catalog("health.go_catalog"),
      m_scroll("health.scroll"),
      m_list("health.list"),
      m_empty("health.empty"),
      m_status("health.status"),
      m_progress("health.progress"),
      m_select_all("health.select_all"),
      m_reload("health.reload"),
      m_cancel("health.cancel"),
      m_check("health.check"),
      m_deep("health.deep"),
      m_spot("health.spot") {}

HealthPage::~HealthPage() = default;

void HealthPage::build() {  // zone
    set_margin(12);
    auto top = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
    m_summary.set_xalign(0.0f);
    m_summary.set_wrap(true);
    m_summary.set_hexpand(true);
    m_go_catalog.set_label("Go to Catalog");
    m_go_catalog.set_tooltip_text("Health reads the catalog: unlock it there (a day, a week or a month)");
    m_go_catalog.signal_clicked().connect([this] { if (m_host.show_catalog) m_host.show_catalog(); });
    top->append(m_summary);
    top->append(m_go_catalog);
    append(*top);

    widgets::setup_grid(m_list, Gtk::SelectionMode::MULTIPLE);
    m_list.signal_selected_children_changed().connect([this] {
        if (m_painting) return;
        m_sel.clear();
        for (auto* r : m_list.get_selected_children()) m_sel.insert(r->get_name());
        update_buttons();
        if (m_host.changed) m_host.changed();
    });
    // A plain click picks ONE (Finder); Ctrl+click adds or drops, Shift+click
    // a range. Caught here first (capture phase) so a plain click never adds;
    // with a modifier GTK's own handling runs.
    auto click = Gtk::GestureClick::create();
    click->set_propagation_phase(Gtk::PropagationPhase::CAPTURE);
    click->signal_pressed().connect([this, c = click.get()](int n, double x, double y) {
        const auto mods = c->get_current_event_state() & (Gdk::ModifierType::CONTROL_MASK | Gdk::ModifierType::SHIFT_MASK);
        if (mods != Gdk::ModifierType{} || m_running || n > 1) return;
        auto* card = m_list.get_child_at_pos(static_cast<int>(x), static_cast<int>(y));
        if (!card) return;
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
    append(m_empty);

    auto help = Gtk::make_managed<Gtk::Label>();
    help->set_markup("<small><b>Check</b> needs no key: the file is there, whole, and sealed to both YubiKeys and the "
                     "paper key (an archive: every part, size and checksum). <b>Deep Check</b> asks for the YubiKey once "
                     "and reads everything through -- every chunk must be authentic, and a file must match the "
                     "fingerprint taken when it was sealed. Nothing is written anywhere. <b>Spot Check</b> is the monthly one: "
                     "a few things picked for you (the longest unread first, the rest at random), read through the same way. "
                     "A quick check cannot see a file cut exactly between two chunks -- a deep or spot check can. Not checked for "
                     + std::to_string(prefs::load().due_days) + " days = due.</small>");
    help->set_wrap(true);
    help->set_xalign(0.0f);
    help->add_css_class("dim-label");
    append(*help);
    append(*Gtk::make_managed<Gtk::Separator>());
    m_status.set_xalign(0.0f);
    m_status.set_wrap(true);
    m_status.set_visible(false);
    append(m_status);
    m_progress.set_show_text(true);
    m_progress.set_visible(false);
    append(m_progress);

    m_select_all.set_tool("edit-select-all-symbolic", "Select All", "Pick every item (Ctrl+A in the list)");
    m_select_all.signal_clicked().connect([this] { on_select_all(); });
    m_reload.set_tool("view-refresh-symbolic", "Refresh", "Read the catalog again");
    m_reload.signal_clicked().connect([this] { shown(); });
    m_tools_start.append(m_select_all);
    m_tools_start.append(m_reload);
    m_cancel.set_tool("process-stop-symbolic", "Cancel", "Stop after the item being checked");
    m_cancel.signal_clicked().connect([this] { on_cancel(); });
    m_check.set_tool("emblem-ok-symbolic", "Check All", "No key needed -- whole, and sealed to all your keys");
    m_check.signal_clicked().connect([this] { on_check(false); });
    m_deep.set_tool("security-high-symbolic", "Deep Check", "The YubiKey once (PIN, touch) -- reads the picked items through");
    m_deep.add_css_class("suggested-action");
    m_deep.signal_clicked().connect([this] { on_check(true); });
    m_spot.set_tool("media-playlist-shuffle-symbolic", "Spot Check",
                    "The monthly spot check: a few things picked at random, read through -- one PIN, one touch");
    m_spot.signal_clicked().connect([this] { spot(); });
    m_tools_end.append(m_cancel);
    m_tools_end.append(m_check);
    m_tools_end.append(m_spot);
    m_tools_end.append(m_deep);
    shown();
}

void HealthPage::shown() {  // helper
    if (m_running) return;
    m_rows.clear();
    cat::Catalog* c = m_host.catalog ? m_host.catalog() : nullptr;
    if (c) {
        try {
            c->refresh();     // new seals and checks, from any reader
            const auto last = c->last_checks();
            const auto deep = c->last_checks(true);
            const std::time_t now = std::time(nullptr);
            const int due_days = prefs::load().due_days;   // Preferences -> Catalog & Health
            for (auto& e : c->items()) {
                Row r;
                r.item = std::move(e);
                if (auto it = last.find(r.item.sealed); it != last.end()) r.last = it->second;
                if (auto it = deep.find(r.item.sealed); it != deep.end()) r.deep = it->second;
                r.st = hl::state(r.last, now, due_days);
                m_rows.push_back(std::move(r));
            }
        } catch (const std::exception& e) {
            status("The catalog did not read: " + std::string(e.what()), "error");
        }
    }
    // Problems first, then due, then fine; newest first within each.
    std::stable_sort(m_rows.begin(), m_rows.end(), [](const Row& a, const Row& b) {
        auto rank = [](hl::State s) { return s == hl::State::Problem ? 0 : s == hl::State::Due ? 1 : 2; };
        return rank(a.st) < rank(b.st);
    });
    std::set<std::string> keep;
    for (const auto& r : m_rows)
        if (m_sel.count(r.item.sealed)) keep.insert(r.item.sealed);
    m_sel = std::move(keep);
    repaint();
}

void HealthPage::repaint() {  // helper
    m_painting = true;
    while (auto* c = m_list.get_first_child()) m_list.remove(*c);
    for (const auto& r : m_rows) {
        auto card = widgets::make_card(r.item.sealed, widgets::make_tile(icon_for(r.item), r.st == hl::State::Fine, 46, r.item.kind),
                                       "<b>" + Glib::Markup::escape_text(r.item.name) + "</b>", tilde(r.item.sealed));
        const widgets::Dot d = r.st == hl::State::Fine ? widgets::Dot::On
                             : r.st == hl::State::Problem ? widgets::Dot::Bad : widgets::Dot::Warn;
        if (!r.last) widgets::card_status(card, d, "Never checked", "dim-label");
        else if (!r.last->ok) widgets::card_status(card, d, r.last->note, "warning")->set_tooltip_text(r.last->note);
        else if (r.st == hl::State::Due) widgets::card_status(card, d, "Due -- last checked " + ago(r.last->at));
        else widgets::card_status(card, d, "Checked " + ago(r.last->at) + (r.last->level == "deep" ? " (deep)" : ""));
        m_list.append(*card.child);
        if (m_sel.count(r.item.sealed)) m_list.select_child(*card.child);
    }
    const bool open = m_host.catalog && m_host.catalog();
    m_scroll.set_visible(!m_rows.empty());
    m_empty.set_visible(m_rows.empty());
    m_empty.set_markup(open ? "<big>Nothing in the catalog yet</big>\n\nEvery seal from now on is listed here."
                            : "<big>The catalog is locked</big>\n\nHealth lists what the catalog knows.\n"
                              "Unlock it on the Catalog page -- for a day, a week or a month.");
    m_go_catalog.set_visible(!open);
    std::size_t fine = 0, due = 0, bad = 0;
    for (const auto& r : m_rows) (r.st == hl::State::Fine ? fine : r.st == hl::State::Due ? due : bad)++;
    m_summary.set_markup(!open ? "<b>Locked</b> -- the catalog is closed"
                               : "<b>" + std::to_string(m_rows.size()) + " items</b>  ·  " + std::to_string(fine) + " fine  ·  " +
                                     std::to_string(due) + " due  ·  " + std::to_string(bad) +
                                     (bad == 1 ? " problem" : " problems") + "\n<small>" +
                                     Glib::Markup::escape_text(spot_line()) + "</small>");
    m_painting = false;
    update_buttons();
    if (m_host.changed) m_host.changed();
}

std::vector<std::string> HealthPage::picked() const {
    std::vector<std::string> out;
    for (const auto& r : m_rows)
        if (m_sel.count(r.item.sealed)) out.push_back(r.item.sealed);
    return out;
}

void HealthPage::update_buttons() {  // helper
    const bool other = m_host.other_busy && m_host.other_busy();
    const bool idle = !m_running && !other;
    const std::size_t n = m_sel.size();
    m_check.set_label(n ? "Check " + std::to_string(n) : "Check All");
    m_check.set_tooltip_text(n ? "No key needed -- check the picked items" : "No key needed -- check everything listed");
    m_check.set_sensitive(idle && !m_rows.empty());
    m_deep.set_label(n ? "Deep Check " + std::to_string(n) : "Deep Check");
    m_deep.set_tooltip_text(n ? "The YubiKey once (PIN, touch) -- read the picked items through"
                              : "Pick items first (Select All picks every one)");
    m_deep.set_sensitive(idle && n > 0);
    m_spot.set_sensitive(idle && !m_rows.empty());
    m_select_all.set_sensitive(!m_running && !m_rows.empty());
    m_reload.set_sensitive(!m_running);
    m_list.set_sensitive(!m_running);
    m_cancel.set_visible(m_running);
}

void HealthPage::status(const std::string& text, const char* css) { widgets::show_status(m_status, text, css); }

void HealthPage::on_select_all() {  // handler
    if (m_running) return;
    m_sel.clear();
    for (const auto& r : m_rows) m_sel.insert(r.item.sealed);
    repaint();
}

void HealthPage::on_cancel() {  // handler
    if (m_stop) *m_stop = true;
    m_cancel.set_sensitive(false);
}

void HealthPage::on_check(bool deep) {  // handler
    if (m_running) return;
    std::vector<cat::Entry> items;
    const bool all = m_sel.empty() && !deep;
    for (const auto& r : m_rows)
        if (all || m_sel.count(r.item.sealed)) items.push_back(r.item);
    if (items.empty()) return;
    if (!deep) { run(std::move(items), false, false); return; }
    m_host.unlock([this, items = std::move(items)]() mutable { run(std::move(items), true, false); });
}

void HealthPage::spot() {  // handler: the monthly spot check (s016, M10 CP4)
    if (m_running) return;
    if (!(m_host.catalog && m_host.catalog())) { status("Unlock the catalog first -- the spot check picks from it.", "warning"); return; }
    if (m_rows.empty()) { status("Nothing in the catalog to spot check yet.", "dim-label"); return; }
    std::vector<cat::Entry> all;
    std::map<std::string, cat::Check> deep;
    for (const auto& r : m_rows) {
        all.push_back(r.item);
        if (r.deep) deep[r.item.sealed] = *r.deep;
    }
    auto items = hl::spot_pick(all, deep, static_cast<std::size_t>(prefs::load().spot_count));
    m_host.unlock([this, items = std::move(items)]() mutable {
        if (m_running) return;
        // Show which were picked: they are the selection while it runs (only
        // once the PIN was given -- a cancelled PIN leaves Scott's own picks).
        m_sel.clear();
        for (const auto& e : items) m_sel.insert(e.sealed);
        repaint();
        run(std::move(items), true, true);
    });
}

std::string HealthPage::spot_line() const {
    const auto sp = hl::last_spot();
    const int every = prefs::load().spot_days;
    if (sp.at.empty()) return every > 0 ? "Spot check: never yet -- due" : "Spot check: never yet";
    std::string t = "Last spot check " + ago(sp.at) + ": " + std::to_string(sp.ok) + " of " + std::to_string(sp.items) + " fine";
    if (sp.bad) t += ", " + std::to_string(sp.bad) + (sp.bad == 1 ? " problem" : " problems");
    if (hl::spot_due(sp, std::time(nullptr), every)) t += " -- due again";
    return t;
}

void HealthPage::run(std::vector<cat::Entry> items, bool deep, bool spot) {  // helper: on the Runner
    if (m_host.other_busy && m_host.other_busy()) { status("Busy -- wait for the other run to finish.", "warning"); return; }
    const vault::Identity* id = deep && m_host.identity ? m_host.identity() : nullptr;
    if (deep && !id) return;
    m_run_spot = spot;   // s016 (review): set only once the run really starts
    // Items in a container or an archive the catalog lists by a place:
    // a full item list goes to the worker; the catalog stays on this thread.
    std::vector<vault::Recipient> rs = m_host.recipients ? m_host.recipients() : std::vector<vault::Recipient>{};
    const cat::Paths paths = cat::default_paths();
    // s014 (M10 CP3a): after a passing deep check, originals that pass every
    // check go to Samson Trash by themselves (Preferences, on by default).
    // The gate needs folders WITH their listings and the deep checks so far;
    // both read here, on this thread, from the open catalog.
    struct Auto { bool on = false; std::vector<cat::Entry> full; std::map<std::string, cat::Check> deep;
                  std::optional<std::filesystem::path> home; hot::Paths hp; };
    auto au = std::make_shared<Auto>();
    if (deep && prefs::load().auto_trash) {
        if (cat::Catalog* c = m_host.catalog ? m_host.catalog() : nullptr) {
            std::set<std::string> want;
            for (const auto& e : items) if (!e.kept.empty()) want.insert(e.sealed);
            if (!want.empty()) {
                au->on = true;
                for (auto& e : originals::items_for(*c)) if (want.count(e.sealed)) au->full.push_back(std::move(e));
                au->deep = c->last_checks(true);
                au->home = originals::second_home();
                au->hp = originals::paths_now();   // s015: inside the originals container
            }
        }
    }
    m_running = true;
    m_run_deep = deep;
    m_stop = std::make_shared<std::atomic<bool>>(false);
    m_tally = std::make_shared<Tally>();
    m_tally->total = items.size();
    if (m_host.task_started) m_host.task_started();
    m_progress.set_visible(true);
    m_progress.set_fraction(0.0);
    m_progress.set_text("0 of " + std::to_string(items.size()));
    status(m_run_spot ? "Spot check: reading " + std::to_string(items.size()) + " picked items through…"
                      : deep ? "Deep check: reading each item through…" : "Checking…", "dim-label");
    update_buttons();
    if (auto lg = log::get(log::Area::Jobs)) lg->info("health: {} check of {} item(s)", deep ? "deep" : "quick", items.size());
    core::Runner* runner = m_host.runner;
    auto stop = m_stop;
    auto tally = m_tally;
    runner->run_task([items = std::move(items), rs, paths, id, deep, stop, tally, runner, au] {
        for (const auto& e : items) {
            if (*stop) break;
            cat::Check c = deep ? hl::deep(e, *id, [runner, &tally](std::uint64_t) {
                                      runner->post({core::RunEvent::Type::Progress, "", "", "", tally->done});
                                  }, stop.get())
                                : hl::quick(e, rs);
            if (*stop && !c.ok) break;            // stopped mid-item: not a result
            (c.ok ? tally->ok : tally->bad)++;
            if (!c.ok) tally->last_bad = e.name + ": " + c.note;
            // Recorded in the sealed catalog -- no PIN, no name in the clear.
            if (!cat::record_check(paths, c, rs).empty()) ++tally->unrecorded;
            // s016: a passing deep check of an entry with no fingerprint / listing took one.
            if (deep && c.ok) {
                std::string lw;
                if (hl::learn(paths, e, c, rs, &lw)) {
                    ++tally->learned;
                    if (au->on) {   // the gate below must see what was just learned
                        for (auto& f : au->full)
                            if (f.sealed == e.sealed) {
                                if (!c.learned_sha256.empty()) { f.sha256 = c.learned_sha256; f.size = c.learned_size; }
                                if (c.learned_members) { f.members = *c.learned_members; f.files = c.learned_files;
                                                         f.dirs = c.learned_dirs; f.links = c.learned_links; f.scanned = false; }
                            }
                    }
                } else if (!lw.empty()) ++tally->unrecorded;
            }
            if (au->on && c.ok) au->deep[c.sealed] = c;   // this pass counts at once
            ++tally->done;
            runner->post({core::RunEvent::Type::Progress, "", "", "", tally->done});
        }
        if (au->on && !*stop) {
            const auto cr = originals::clean(au->full, au->deep, au->home, au->hp, {}, stop.get());
            tally->trashed = cr.trashed;
            tally->trashed_bytes = cr.bytes;
        }
        return std::string();
    }, m_host.wake);
}

void HealthPage::on_event(const core::RunEvent& e) {  // helper
    using T = core::RunEvent::Type;
    switch (e.type) {
        case T::Progress:
            if (m_tally && m_tally->total) {
                m_progress.set_fraction(static_cast<double>(e.n) / static_cast<double>(m_tally->total));
                m_progress.set_text(std::to_string(e.n) + " of " + std::to_string(m_tally->total));
            }
            if (m_status.get_text().rfind("Touch", 0) == 0) status(m_run_deep ? "Deep check: reading each item through…" : "Checking…", "dim-label");
            break;
        case T::Touch:
            status("Touch the YubiKey if it is blinking.", "warning");
            break;
        case T::Finished:
        case T::Failed: {
            m_running = false;
            m_progress.set_visible(false);
            const bool stopped = m_stop && *m_stop;
            // s016: the spot check's date and counts (no names) -- only a run that finished.
            if (m_run_spot && e.type == T::Finished && !stopped && m_tally && m_tally->done) {
                hl::Spot sp = hl::last_spot();
                sp.at = cat::now_iso();
                sp.items = m_tally->done;
                sp.ok = m_tally->ok;
                sp.bad = m_tally->bad;
                try { hl::save_spot(sp); } catch (const std::exception&) { ++m_tally->unrecorded; }
            }
            const auto t = m_tally ? *m_tally : Tally{};
            const std::string learned = t.learned ? "  " + std::to_string(t.learned) + (t.learned == 1 ? " fingerprint" : " fingerprints") +
                                                        " taken from the sealed files." : "";
            const std::string moved = t.trashed ? "  " + std::to_string(t.trashed) + " original" + (t.trashed == 1 ? "" : "s") +
                                                      " passed every check and went to Samson Trash." : "";
            const std::string moved_l = learned + moved;
            const char* what = m_run_spot ? " spot-checked: all authentic." : m_run_deep ? " read through: all authentic." : " checked: all whole.";
            if (e.type == T::Failed) status("The check stopped: " + e.msg, "error");
            else if (t.bad) status(std::to_string(t.ok) + " fine, " + std::to_string(t.bad) + " with a problem -- " + t.last_bad + moved_l, "warning");
            else status((stopped ? "Stopped. " : "") + std::to_string(t.ok) + (t.ok == 1 ? " item" : " items") + what + moved_l, "success");
            if (t.trashed && m_host.changed) m_host.changed();   // the Trash page's count
            if (t.unrecorded) status(std::to_string(t.unrecorded) + " result(s) could not be written to the catalog.", "warning");
            if (auto lg = log::get(log::Area::Jobs)) lg->info("health: {} done -- {} ok, {} problem(s)", m_run_spot ? "spot" : m_run_deep ? "deep" : "quick", t.ok, t.bad);
            m_run_spot = false;
            if (m_host.task_ended) m_host.task_ended();
            shown();
            break;
        }
        default:
            break;
    }
}

std::string HealthPage::summary() const {
    if (!(m_host.catalog && m_host.catalog())) return "Locked -- the catalog is closed";
    std::size_t due = 0, bad = 0;
    for (const auto& r : m_rows) {
        if (r.st == hl::State::Due) ++due;
        else if (r.st == hl::State::Problem) ++bad;
    }
    if (bad) return std::to_string(bad) + (bad == 1 ? " problem" : " problems");
    if (due) return std::to_string(due) + " due for a check";
    if (!m_rows.empty() && hl::spot_due(hl::last_spot(), std::time(nullptr), prefs::load().spot_days)) return "Spot check due";
    return m_rows.empty() ? "Nothing yet" : "All fine";
}

widgets::Dot HealthPage::dot() const {
    if (!(m_host.catalog && m_host.catalog()) || m_rows.empty()) return widgets::Dot::Off;
    for (const auto& r : m_rows)
        if (r.st != hl::State::Fine) return widgets::Dot::Warn;
    if (hl::spot_due(hl::last_spot(), std::time(nullptr), prefs::load().spot_days)) return widgets::Dot::Warn;
    return widgets::Dot::On;
}

InfoView HealthPage::info() const {
    InfoView v;
    v.empty = m_sel.size() > 1 ? std::to_string(m_sel.size()) + " items picked." : "Pick an item.";
    if (m_sel.size() != 1) return v;
    for (const auto& r : m_rows) {
        if (!m_sel.count(r.item.sealed)) continue;
        v.icon = icon_for(r.item);
        v.title = r.item.name;
        v.subtitle = r.st == hl::State::Fine ? "Fine" : r.st == hl::State::Due ? "Due for a check" : "A problem";
        v.rows.push_back({"Where", tilde(r.item.sealed)});
        if (r.last) {
            v.rows.push_back({"Last check", local(r.last->at) + " (" + r.last->level + ")"});
            v.rows.push_back({"Found", r.last->note});
        } else {
            v.rows.push_back({"Last check", "never"});
        }
        v.rows.push_back({"Last deep", r.deep ? local(r.deep->at) + (r.deep->ok ? " -- fine" : " -- " + r.deep->note) : "never"});
        v.note = "Deep Check reads it through with the YubiKey -- the surest sign it is still there and still yours.";
        return v;
    }
    return v;
}

}  // namespace samson
