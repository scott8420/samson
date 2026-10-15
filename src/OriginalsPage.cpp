#include "OriginalsPage.hpp"
#include "Log.hpp"
#include "catalog/Health.hpp"
#include "prefs/Settings.hpp"
#include "vault/Seal.hpp"

#include <glibmm/markup.h>
#include <gtkmm/alertdialog.h>
#include <gtkmm/filedialog.h>
#include <gtkmm/filelauncher.h>
#include <gtkmm/gestureclick.h>
#include <gtkmm/separator.h>
#include <gtkmm/window.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <ctime>

// OriginalsPage.cpp -- the Originals page (s016, M10 CP4). The judging,
// mirroring and cleaning are originals/ (GTK-free, selftested); this is the
// cards, the buttons, and the runs on the Runner.

namespace samson {

namespace fs = std::filesystem;
namespace org = samson::originals;
namespace cat = samson::catalog;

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
std::string local(const std::string& iso) {
    const std::time_t t = cat::health::parse_iso(iso);
    if (!t) return iso;
    char buf[32];
    std::strftime(buf, sizeof buf, "%Y-%m-%d %H:%M", std::localtime(&t));
    return buf;
}
std::string cap(std::string s) {
    if (!s.empty() && s[0] >= 'a' && s[0] <= 'z') s[0] = static_cast<char>(s[0] - 'a' + 'A');
    return s;
}
std::int64_t mono() {
    return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}
const char* icon_for(const cat::Entry& e) { return e.kind == "folder" ? "folder-symbolic" : "text-x-generic-symbolic"; }
widgets::Dot dot_for(org::Verdict v) {
    using V = org::Verdict;
    switch (v) {
        case V::Ready: return widgets::Dot::On;
        case V::Waiting: case V::Locked: case V::Gone: case V::NotKept: return widgets::Dot::Off;
        case V::NoDeep: case V::NoHome: case V::NoCopy: case V::Changed: case V::NoPrint: return widgets::Dot::Warn;
        case V::DeepFailed: case V::CopyDiffers: case V::SealGone: return widgets::Dot::Bad;
    }
    return widgets::Dot::Off;
}
// What to do about it, in a few words (the card's tooltip, the info panel).
std::string next_step(org::Verdict v) {
    using V = org::Verdict;
    switch (v) {
        case V::Ready: return "Move to Trash lets it go (Put Back on the Trash page returns it).";
        case V::NoDeep: return "Health -> pick it -> Deep Check (or wait for the spot check to pick it).";
        case V::NoPrint: return "Known only from the outside: Health -> pick it -> Deep Check reads the sealed file and takes its fingerprint.";
        case V::NoHome: return "Copy to Second Home: pick a folder on your backup drive.";
        case V::NoCopy: return "Copy to Second Home (is the drive plugged in?).";
        case V::CopyDiffers: return "Copy to Second Home copies it again; then look again.";
        case V::Changed: return "Edited since it was sealed: seal it again (Revised), or put the sealed version back.";
        case V::DeepFailed: return "Health -> Deep Check it again; if it still fails, keep this original.";
        case V::SealGone: return "The sealed file is gone: keep this original, and seal it again.";
        case V::Waiting: case V::Locked: return "Open the originals container; Samson files and judges it then.";
        case V::Gone: return "Nothing to do: the original is already removed.";
        case V::NotKept: return "";
    }
    return "";
}
}  // namespace

OriginalsPage::OriginalsPage(Host host)
    : widgets::Box("originals.page", Gtk::Orientation::VERTICAL, 8),
      m_host(std::move(host)),
      m_summary("originals.summary"),
      m_go_catalog("originals.go_catalog"),
      m_home_text("originals.home"),
      m_home_pick("originals.home_pick"),
      m_box_text("originals.box"),
      m_box_open("originals.box_open"),
      m_scan_text("originals.scan"),
      m_spot_text("originals.spot"),
      m_spot_go("originals.spot_go"),
      m_scroll("originals.scroll"),
      m_list("originals.list"),
      m_empty("originals.empty"),
      m_status("originals.status"),
      m_progress("originals.progress"),
      m_reload("originals.reload"),
      m_cancel("originals.cancel"),
      m_show("originals.show"),
      m_mirror("originals.mirror"),
      m_seal("originals.seal_again"),
      m_clean("originals.clean") {}

OriginalsPage::~OriginalsPage() = default;

void OriginalsPage::build() {
    set_margin(12);
    auto top = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
    m_summary.set_xalign(0.0f);
    m_summary.set_wrap(true);
    m_summary.set_hexpand(true);
    m_go_catalog.set_label("Go to Catalog");
    m_go_catalog.set_tooltip_text("The verdicts come from what the catalog knows: unlock it there");
    m_go_catalog.set_valign(Gtk::Align::CENTER);
    m_go_catalog.signal_clicked().connect([this] { if (m_host.show_catalog) m_host.show_catalog(); });
    // Kept | Revised
    m_switch.add_css_class("linked");
    m_switch.set_valign(Gtk::Align::CENTER);
    m_view_kept.set_name("originals.view_kept");
    m_view_revised.set_name("originals.view_revised");
    m_view_kept.set_label("Kept");
    m_view_revised.set_label("Revised");
    m_view_kept.set_tooltip_text("The originals Samson kept, each with what the checks say");
    m_view_revised.set_tooltip_text("Files and folders changed since they were sealed -- seal them again");
    m_view_revised.set_group(m_view_kept);
    m_view_kept.set_active(true);
    m_view_kept.signal_toggled().connect([this] { if (m_view_kept.get_active()) set_view(false); });
    m_view_revised.signal_toggled().connect([this] { if (m_view_revised.get_active()) set_view(true); });
    m_switch.append(m_view_kept);
    m_switch.append(m_view_revised);
    top->append(m_summary);
    top->append(m_go_catalog);
    top->append(m_switch);
    append(*top);

    auto line = [](Gtk::Box& row, widgets::Label& text, widgets::Button& b, const std::string& label) {
        text.set_xalign(0.0f);
        text.set_wrap(true);
        text.set_hexpand(true);
        b.set_label(label);
        b.set_valign(Gtk::Align::CENTER);
        row.append(text);
        row.append(b);
    };
    line(m_box_row, m_box_text, m_box_open, "Open…");
    m_box_open.add_css_class("suggested-action");
    m_box_open.signal_clicked().connect([this] { if (m_host.open_container && !m_hp.box.empty()) m_host.open_container(m_hp.box); });
    m_box_row.set_visible(false);
    append(m_box_row);
    line(m_home_row, m_home_text, m_home_pick, "Pick…");
    m_home_pick.signal_clicked().connect([this] { pick_home(false); });
    append(m_home_row);
    m_scan_text.set_xalign(0.0f);
    m_scan_text.set_wrap(true);
    m_scan_text.set_visible(false);
    append(m_scan_text);
    line(m_spot_row, m_spot_text, m_spot_go, "Spot Check…");
    m_spot_go.set_tooltip_text("Health's monthly spot check: a few sealed things read through -- one PIN, one touch");
    m_spot_go.signal_clicked().connect([this] { if (m_host.spot_check) m_host.spot_check(); });
    append(m_spot_row);
    // s017 (Scott's screen: the status line sat below the window's bottom
    // edge): the run's line and its bar sit up here, under the top lines,
    // where a tall card grid can never push them out of view.
    m_status.set_xalign(0.0f);
    m_status.set_wrap(true);
    m_status.set_visible(false);
    append(m_status);
    m_progress.set_show_text(true);
    m_progress.set_visible(false);
    append(m_progress);

    widgets::setup_grid(m_list, Gtk::SelectionMode::MULTIPLE);
    m_list.signal_selected_children_changed().connect([this] {
        if (m_painting) return;
        m_sel.clear();
        for (auto* c : m_list.get_selected_children()) m_sel.insert(c->get_name());
        update_buttons();
        if (m_host.changed) m_host.changed();
    });
    m_list.signal_child_activated().connect([this](Gtk::FlowBoxChild*) { on_show(); });
    // A plain click picks ONE (Finder); Ctrl / Shift as GTK does (as Health and Trash).
    auto click = Gtk::GestureClick::create();
    click->set_propagation_phase(Gtk::PropagationPhase::CAPTURE);
    click->signal_pressed().connect([this, c = click.get()](int n, double x, double y) {
        const auto mods = c->get_current_event_state() & (Gdk::ModifierType::CONTROL_MASK | Gdk::ModifierType::SHIFT_MASK);
        if (mods != Gdk::ModifierType{} || m_running) return;
        auto* card = m_list.get_child_at_pos(static_cast<int>(x), static_cast<int>(y));
        if (!card) return;
        if (n == 2) {   // the first press was claimed, so GTK never sees the double-click: Show in Files
            c->set_state(Gtk::EventSequenceState::CLAIMED);
            on_show();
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
    append(m_empty);

    auto help = Gtk::make_managed<Gtk::Label>();
    help->set_markup("<small>An original is <b>ready</b> once all three hold: it is still what was sealed, a "
                     "<b>Deep Check</b> passed since the seal, and the <b>second home</b> holds a byte-for-byte copy of "
                     "the sealed file. <b>Move to Trash</b> judges each again just before it goes, and only to Samson "
                     "Trash (Put Back returns it). Nothing here deletes.</small>");
    help->set_wrap(true);
    help->set_xalign(0.0f);
    help->add_css_class("dim-label");
    append(*help);

    m_reload.set_tool("view-refresh-symbolic", "Refresh", "Look again: every kept original read through");
    m_reload.signal_clicked().connect([this] { m_keep_status = false; look(); });
    m_show.set_tool("folder-open-symbolic", "Show", "Show in Files (or double-click it)");
    m_show.signal_clicked().connect([this] { on_show(); });
    m_tools_start.append(m_reload);
    m_tools_start.append(m_show);
    m_cancel.set_tool("process-stop-symbolic", "Cancel", "Stop after the one being read");
    m_cancel.signal_clicked().connect([this] { stop_run(); m_cancel.set_sensitive(false); });
    m_mirror.set_tool("document-save-symbolic", "Copy to Second Home",
                      "Copy new and changed sealed files to the second home -- never deletes anything there");
    m_mirror.signal_clicked().connect([this] { on_mirror(); });
    m_seal.set_tool("view-refresh-symbolic", "Seal Again", "Seal the picked revised files again -- as right-click Seal");
    m_seal.signal_clicked().connect([this] { on_seal_again(); });
    m_clean.set_tool("user-trash-symbolic", "Move to Trash", "The ready ones to Samson Trash -- each judged again first");
    m_clean.add_css_class("suggested-action");
    m_clean.signal_clicked().connect([this] { on_clean(); });
    m_tools_end.append(m_cancel);
    m_tools_end.append(m_mirror);
    m_tools_end.append(m_seal);
    m_tools_end.append(m_clean);
    repaint();
}

// ── looking ─────────────────────────────────────────────────────────────────

void OriginalsPage::shown() {
    if (m_running) return;
    // A look reads every kept original through: not again on every visit.
    if (!m_looked || mono() - m_looked_at > 60) { m_keep_status = false; look(); }
    else repaint();
}

void OriginalsPage::look() {
    if (m_running) return;
    m_hp = org::paths_now();
    m_home = org::second_home();
    cat::Catalog* c = m_host.catalog ? m_host.catalog() : nullptr;
    if (!c) {
        m_kept.clear();
        m_revised.clear();
        m_looked = false;
        repaint();
        return;
    }
    if (m_host.other_busy && m_host.other_busy()) { repaint(); status("Busy -- Refresh when the other run finishes.", "warning"); return; }
    std::vector<cat::Entry> items;
    std::map<std::string, cat::Check> deep;
    try {
        c->refresh();                    // new seals and checks, from any reader
        items = org::items_for(*c);      // folders WITH their listings
        deep = c->last_checks(true);
    } catch (const std::exception& e) {
        repaint();
        status("The catalog did not read: " + std::string(e.what()), "error");
        return;
    }
    const auto home = m_home;
    const hot::Paths hp = m_hp;
    std::vector<vault::Recipient> rs = m_host.recipients ? m_host.recipients() : std::vector<vault::Recipient>{};
    start(Job::Look, [items = std::move(items), deep = std::move(deep), home, hp, rs, this](Found& f, const std::atomic<bool>& stop) mutable {
        core::Runner* runner = m_host.runner;
        // s016 (Scott: "scan and claim"): originals the catalog does not know as
        // kept yet are claimed by name -- patches only, nothing moves. Here, on
        // the worker (review: never on the window's thread); `items` follow.
        f.claim = org::claim(items, hp, rs);
        org::save_scan(f.claim);
        auto progress = [runner, &f](std::uint64_t n) {
            f.read += n;
            runner->post({core::RunEvent::Type::Progress, "", "", "", f.read});
        };
        f.kept = org::review(items, deep, home, hp, progress, &stop);
        if (!stop) f.revised = org::revised(items, &stop);
        f.looked = !stop;
    }, "Looking at each kept original…");
}

void OriginalsPage::start(Job job, std::function<void(Found&, const std::atomic<bool>&)> work, const std::string& says) {
    if (!m_host.runner) return;
    m_running = true;
    m_job = job;
    m_stop = std::make_shared<std::atomic<bool>>(false);
    m_found = std::make_shared<Found>();
    if (m_host.task_started) m_host.task_started();
    m_total = 0;
    m_progress.set_visible(true);
    m_progress.set_fraction(0.0);
    m_progress.set_text(says);
    m_progress.pulse();
    status(says, "dim-label");
    update_buttons();
    if (auto lg = log::get(log::Area::Jobs)) lg->info("originals page: job {}", static_cast<int>(job));
    auto found = m_found;
    auto stop = m_stop;
    m_host.runner->run_task([work = std::move(work), found, stop] {
        work(*found, *stop);
        return std::string();
    }, m_host.wake);
}

void OriginalsPage::on_event(const core::RunEvent& e) {
    using T = core::RunEvent::Type;
    if (e.type == T::Progress) {
        if (e.id == "total") { m_total = e.n; return; }
        if (m_total) {   // s017: a real fraction -- "312 MB of 525 MB"
            const double fr = std::min(1.0, static_cast<double>(e.n) / static_cast<double>(m_total));
            m_progress.set_fraction(fr);
            m_progress.set_text(human(std::min(e.n, m_total)) + " of " + human(m_total));
        } else {
            m_progress.pulse();
            if (e.n) m_progress.set_text(human(e.n) + " read");
        }
        return;
    }
    if (e.type != T::Finished && e.type != T::Failed) return;
    m_running = false;
    m_progress.set_visible(false);
    update_buttons();
    const Job job = m_job;
    m_job = Job::None;
    const auto f = m_found ? std::move(*m_found) : Found{};
    m_found.reset();
    const bool stopped = m_stop && *m_stop;
    if (m_host.task_ended) m_host.task_ended();

    if (e.type == T::Failed) {
        status("Stopped: " + e.msg, "error");
        repaint();
        return;
    }
    std::string msg;
    const char* css = "success";
    auto say = [&](const std::string& t, const char* c) { msg = t; css = c; };
    switch (job) {
        case Job::Look: {
            m_claim = f.claim;
            m_scanned = true;
            if (auto lg = log::get(log::Area::Jobs))
                lg->info("originals page: scan -- {} kept, {} claimed, {} unknown, {} no fingerprint", m_claim.kept, m_claim.claimed,
                         m_claim.unknown.size(), m_claim.no_print);
            if (m_claim.claimed)   // take the claims in now (the inbox), here on the catalog's thread
                if (cat::Catalog* c = m_host.catalog ? m_host.catalog() : nullptr) { try { c->refresh(); } catch (const std::exception&) {} }
            if (f.looked) {
                // An original already let go (in Samson Trash, or removed by hand) is
                // not kept any more: counted in the summary, not shown as a card.
                m_kept.clear();
                m_let_go = 0;
                for (const auto& r : f.kept) {
                    if (r.verdict == org::Verdict::Gone) ++m_let_go;
                    else m_kept.push_back(r);
                }
                m_revised = f.revised;
                m_looked = true;
                m_looked_at = mono();
                std::set<std::string> keep;   // picks that still exist
                for (const auto& r : m_kept) if (m_sel.count(r.item.kept)) keep.insert(r.item.kept);
                for (const auto& r : m_revised) if (m_sel.count("r:" + r.where.string())) keep.insert("r:" + r.where.string());
                for (const auto& u : m_claim.unknown) if (m_sel.count("u:" + u.string())) keep.insert("u:" + u.string());
                m_sel = std::move(keep);
                // s017: a look that follows a run (Copy, Move, Seal Again) keeps
                // that run's words; a plain look clears an old line.
                if (!m_keep_status) m_status.set_visible(false);
            } else if (stopped) {
                status("Stopped -- Refresh looks again.", "dim-label");
            }
            if (auto lg = log::get(log::Area::Jobs)) lg->info("originals page: looked -- {} kept, {} revised", m_kept.size(), m_revised.size());
            repaint();
            if (m_host.changed) m_host.changed();
            return;   // the next run's status stays
        }
        case Job::Mirror: {
            const auto& m = f.mirror;
            std::string t = std::to_string(m.copied) + (m.copied == 1 ? " sealed file" : " sealed files") + " copied to the second home (" +
                            human(m.bytes) + "); " + std::to_string(m.same) + " already there.";
            if (m.only_there) t += " " + std::to_string(m.only_there) + " there are no longer in sealed/ (left alone).";
            if (!f.problems.empty()) say(f.problems.front(), "error");
            else if (!m.problems.empty()) say(t + " " + std::to_string(m.problems.size()) + " could not be: " + m.problems.front(), "warning");
            else say(stopped ? "Stopped. " + t : t, "success");
            break;
        }
        case Job::Clean: {
            const auto& c = f.clean;
            std::string t = std::to_string(c.trashed) + (c.trashed == 1 ? " original" : " originals") + " moved to Samson Trash (" +
                            human(c.bytes) + ").";
            if (!f.problems.empty()) say(f.problems.front(), "error");
            else if (!c.problems.empty()) say(t + " " + std::to_string(c.problems.size()) + " stayed: " + c.problems.front(), "warning");
            else say(stopped ? "Stopped. " + t : t, "success");
            break;
        }
        case Job::Seal: {
            std::string t = std::to_string(f.sealed) + (f.sealed == 1 ? " sealed again" : " sealed again") +
                            " -- checked, and the original kept as right-click Seal keeps it.";
            if (!f.problems.empty()) say(t + " " + std::to_string(f.problems.size()) + " not: " + f.problems.front(), "warning");
            else say(t, "success");
            break;
        }
        case Job::None:
            break;
    }
    if (m_host.changed) m_host.changed();
    // What changed shows at once: look again, with this run's words kept --
    // not after a stop (Stop and Quit must not wait for a whole new look).
    if (stopped) { m_looked_at = 0; repaint(); if (!msg.empty()) status(msg, css); return; }
    if (!msg.empty()) status(msg, css);
    m_keep_status = !msg.empty();
    look();
    if (m_running && !msg.empty()) status(msg, css);
}

// ── painting ────────────────────────────────────────────────────────────────

void OriginalsPage::repaint() {
    m_painting = true;
    while (auto* c = m_list.get_first_child()) m_list.remove(*c);
    const bool open = m_host.catalog && m_host.catalog();
    if (open && m_looked && !m_view_rev) {
        // s016: in seal-done, but no seal found for it -- shown, left alone.
        for (const auto& u : m_claim.unknown) {
            std::error_code ec;
            const bool folder = fs::is_directory(u, ec);
            auto card = widgets::make_card("u:" + u.string(),
                                           widgets::make_tile(folder ? "folder-symbolic" : "text-x-generic-symbolic", false, 46,
                                                              folder ? "folder" : "file"),
                                           "<b>" + Glib::Markup::escape_text(u.filename().string()) + "</b>", tilde(u.string()));
            widgets::card_status(card, widgets::Dot::Warn, "No seal known -- left alone")
                ->set_tooltip_text("Its sealed file was not found under its name (moved, or renamed?). Samson never removes it.");
            m_list.append(*card.child);
            if (m_sel.count("u:" + u.string())) m_list.select_child(*card.child);
        }
        for (const auto& r : m_kept) {
            auto card = widgets::make_card(r.item.kept,
                                           widgets::make_tile(icon_for(r.item), r.verdict == org::Verdict::Ready, 46, r.item.kind),
                                           "<b>" + Glib::Markup::escape_text(r.item.name) + "</b>",
                                           tilde(r.item.kept) + (r.bytes ? " · " + human(r.bytes) : ""));
            const auto v = r.verdict;
            const char* css = v == org::Verdict::Waiting || v == org::Verdict::Locked || v == org::Verdict::Gone ? "dim-label" : "";
            auto* l = widgets::card_status(card, dot_for(v), cap(org::words(v)), css);
            const std::string step = next_step(v);
            l->set_tooltip_text(r.why.empty() ? step : r.why + (step.empty() ? "" : "\n" + step));
            m_list.append(*card.child);
            if (m_sel.count(r.item.kept)) m_list.select_child(*card.child);
        }
    } else if (open && m_looked) {
        for (const auto& r : m_revised) {
            const std::string id = "r:" + r.where.string();
            std::error_code ec;
            const bool folder = fs::is_directory(r.where, ec);
            auto card = widgets::make_card(id, widgets::make_tile(folder ? "folder-symbolic" : "text-x-generic-symbolic", false, 46,
                                                                  folder ? "folder" : "file"),
                                           "<b>" + Glib::Markup::escape_text(r.item.name) + "</b>", tilde(r.where.string()));
            widgets::card_status(card, widgets::Dot::Warn, cap(r.what));
            if (!sealable(r.where))
                widgets::card_status(card, widgets::Dot::None, "Edited where Samson keeps it -- copy it out to seal it", "dim-label");
            m_list.append(*card.child);
            if (m_sel.count(id)) m_list.select_child(*card.child);
        }
    }
    const std::size_t shown_n = m_view_rev ? m_revised.size() : m_kept.size() + m_claim.unknown.size();
    m_scroll.set_visible(open && m_looked && shown_n > 0);
    m_empty.set_visible(!(open && m_looked && shown_n > 0));
    if (!open)
        m_empty.set_markup("<big>The catalog is locked</big>\n\nThe Originals page judges what the catalog knows.\n"
                           "Unlock it on the Catalog page -- for a day, a week or a month.");
    else if (!m_looked)
        m_empty.set_markup(m_running ? "<big>Looking…</big>\n\nEach kept original is read through and compared\nwith what was sealed."
                                     : "<big>Not looked at yet</big>\n\nRefresh reads each kept original through.");
    else if (m_view_rev)
        m_empty.set_markup("<big>Nothing revised</big>\n\nEvery file and folder Samson sealed is still\nwhat was sealed (or gone from where it was).");
    else
        m_empty.set_markup(m_let_go ? "<big>No kept originals left</big>\n\nEvery one has been let go -- Samson Trash holds\n"
                                      "those not emptied yet. The sealed files stay."
                                    : "<big>No kept originals</big>\n\nA file or folder sealed through the hot folder,\n"
                                      "right-click Seal or the drop window is kept\nhere until it is safe to let it go.");
    m_go_catalog.set_visible(!open);
    m_view_revised.set_label(m_looked && !m_revised.empty() ? "Revised (" + std::to_string(m_revised.size()) + ")" : "Revised");
    paint_top();
    m_painting = false;
    update_buttons();
}

void OriginalsPage::paint_top() {
    const bool open = m_host.catalog && m_host.catalog();
    if (!open) m_summary.set_markup("<b>Locked</b> -- the catalog is closed");
    else if (!m_looked) m_summary.set_markup(m_running ? "<b>Looking…</b>" : "<b>Not looked at yet</b>");
    else {
        std::size_t ready = 0, bad = 0;
        std::uint64_t bytes = 0, ready_bytes = 0;
        for (const auto& r : m_kept) {
            bytes += r.bytes;
            if (r.verdict == org::Verdict::Ready) { ++ready; ready_bytes += r.bytes; }
            if (dot_for(r.verdict) == widgets::Dot::Bad) ++bad;
        }
        std::string t = "<b>" + std::to_string(m_kept.size()) + (m_kept.size() == 1 ? " kept original" : " kept originals") + "</b>";
        if (bytes) t += "  ·  " + human(bytes);
        t += "  ·  " + std::to_string(ready) + " ready" + (ready_bytes ? " (" + human(ready_bytes) + ")" : "");
        if (m_kept.size() > ready) t += "  ·  " + std::to_string(m_kept.size() - ready) + " waiting for something";
        if (bad) t += "  ·  " + std::to_string(bad) + (bad == 1 ? " problem" : " problems");
        if (m_let_go) t += "  ·  <span alpha='70%'>" + std::to_string(m_let_go) + " let go</span>";
        m_summary.set_markup(t);
    }
    // The originals container, when it is locked.
    m_box_row.set_visible(!m_hp.box.empty() && m_hp.locked);
    if (m_box_row.get_visible()) {
        const std::string name = Glib::Markup::escape_text(org::box_name(m_hp));
        m_box_text.set_markup("Kept originals are inside <b>" + name + "</b>, which is locked -- open it to judge them.");
        m_box_open.set_label("Open " + org::box_name(m_hp) + "…");
    }
    // The second home.
    std::error_code ec;
    if (!m_home) {
        m_home_text.set_markup("<b>No second home yet</b> -- pick a folder on your backup drive; sealed files are copied there.");
        m_home_pick.set_label("Pick…");
    } else {
        const bool there = fs::is_directory(*m_home, ec);
        m_home_text.set_markup("Second home  <span alpha='70%'>" + Glib::Markup::escape_text(tilde(m_home->string())) + "</span>" +
                               (there ? "" : "  -- <b>not there now</b> (is the drive plugged in?)"));
        m_home_pick.set_label("Change…");
    }
    // s016: the scan-and-claim line.
    m_scan_text.set_visible(open && m_scanned && !m_claim.locked);
    if (m_scan_text.get_visible()) {
        std::string t = "Scan: " + std::to_string(m_claim.kept) + " kept";
        if (m_claim.claimed) t += " (" + std::to_string(m_claim.claimed) + " just claimed by name)";
        t += " · " + std::to_string(m_claim.unknown.size()) + " with no seal known";
        if (m_claim.no_print) t += " · " + std::to_string(m_claim.no_print) + " need a Deep Check for a fingerprint";
        if (!m_claim.problems.empty()) t += " · " + std::to_string(m_claim.problems.size()) + " could not be recorded";
        m_scan_text.set_text(t);
    }
    // The spot check.
    const std::string sl = m_host.spot_line ? m_host.spot_line() : "";
    m_spot_row.set_visible(!sl.empty());
    m_spot_text.set_text(sl);
}

void OriginalsPage::update_buttons() {
    const bool other = m_host.other_busy && m_host.other_busy() && !m_running;
    const bool idle = !m_running && !other;
    const bool open = m_host.catalog && m_host.catalog();
    std::size_t ready = 0, ready_picked = 0, rev_picked = 0;
    for (const auto& r : m_kept)
        if (r.verdict == org::Verdict::Ready) { ++ready; if (m_sel.count(r.item.kept)) ++ready_picked; }
    for (const auto& r : m_revised) if (m_sel.count("r:" + r.where.string()) && sealable(r.where)) ++rev_picked;
    const std::size_t n = m_view_rev ? 0 : (m_sel.empty() ? ready : ready_picked);
    m_clean.set_visible(!m_view_rev);
    m_clean.set_label(n ? "Move " + std::to_string(n) + " to Trash" : "Move to Trash");
    m_clean.set_tooltip_text(m_sel.empty() ? "Every ready original to Samson Trash -- each judged again first"
                                           : "The picked ready originals to Samson Trash -- each judged again first");
    m_clean.set_sensitive(idle && open && m_looked && n > 0);
    m_seal.set_visible(m_view_rev);
    m_seal.set_label(rev_picked > 1 ? "Seal " + std::to_string(rev_picked) + " Again" : "Seal Again");
    m_seal.set_sensitive(idle && rev_picked > 0);
    m_mirror.set_sensitive(idle);
    m_show.set_sensitive(!m_running && m_sel.size() == 1);
    m_reload.set_sensitive(idle && open);
    m_home_pick.set_sensitive(idle);
    m_spot_go.set_sensitive(idle && open);
    m_box_open.set_sensitive(idle);
    m_list.set_sensitive(!m_running);
    m_view_kept.set_sensitive(!m_running);
    m_view_revised.set_sensitive(!m_running);
    m_cancel.set_visible(m_running);
    m_cancel.set_sensitive(m_running);
}

void OriginalsPage::status(const std::string& text, const char* css) { widgets::show_status(m_status, text, css); }

void OriginalsPage::set_view(bool revised) {
    if (m_view_rev == revised) return;
    m_view_rev = revised;
    m_sel.clear();
    repaint();
    if (m_host.changed) m_host.changed();
}

Gtk::Window* OriginalsPage::window() { return dynamic_cast<Gtk::Window*>(get_root()); }

bool OriginalsPage::sealable(const fs::path& p) const {
    // As samson-cli hot seal: never inside the Samson folder, never a kept original.
    if (hot::inside_root(p, m_hp)) return false;
    if (!m_hp.box.empty() && !m_hp.locked &&
        (hot::inside_root(p, hot::paths_at(m_hp.done)) || hot::inside_root(p, hot::paths_at(m_hp.trash))))
        return false;
    return true;
}

// ── the buttons ─────────────────────────────────────────────────────────────

void OriginalsPage::pick_home(bool then_mirror) {
    auto* win = window();
    if (!win || m_running) return;
    auto dialog = Gtk::FileDialog::create();
    dialog->set_title("The Second Home -- Pick a Folder");
    if (m_home) dialog->set_initial_folder(Gio::File::create_for_path(m_home->string()));
    dialog->select_folder(*win, [this, dialog, then_mirror](const Glib::RefPtr<Gio::AsyncResult>& r) {
        Glib::RefPtr<Gio::File> f;
        try { f = dialog->select_folder_finish(r); } catch (const Glib::Error&) { return; }
        if (!f) return;
        try {
            org::set_second_home(f->get_path(), org::paths_now());
        } catch (const std::exception& e) {
            status(e.what(), "error");
            return;
        }
        m_home = org::second_home();
        if (auto lg = log::get(log::Area::App)) lg->info("originals page: second home picked");
        paint_top();
        if (then_mirror) on_mirror();
        else status("Second home picked. Copy to Second Home copies the sealed files there.", "success");
    });
}

void OriginalsPage::on_mirror() {
    if (m_running) return;
    if (m_host.other_busy && m_host.other_busy()) { status("Busy -- wait for the other run to finish.", "warning"); return; }
    m_home = org::second_home();
    if (!m_home) { pick_home(true); return; }
    std::error_code ec;
    if (!fs::is_directory(*m_home, ec)) {
        status("The second home " + tilde(m_home->string()) + " is not there -- is the drive plugged in?", "warning");
        paint_top();
        return;
    }
    const fs::path home = *m_home;
    const hot::Paths hp = org::paths_now();
    start(Job::Mirror, [home, hp, this](Found& f, const std::atomic<bool>& stop) {
        core::Runner* runner = m_host.runner;
        try {
            // s017: the whole first ("X of Y MB"), then the copy.
            runner->post({core::RunEvent::Type::Progress, "total", "", "", org::mirror_plan(home, hp)});
            f.mirror = org::mirror(home, false, hp, [runner, &f](std::uint64_t n) {
                f.read += n;
                runner->post({core::RunEvent::Type::Progress, "", "", "", f.read});
            }, &stop);
        } catch (const std::exception& e) {
            f.problems.push_back(e.what());
        }
    }, "Copying sealed files to the second home…");
}

std::vector<cat::Entry> OriginalsPage::picked_entries() const {
    std::vector<cat::Entry> out;
    for (const auto& r : m_kept)
        if (r.verdict == org::Verdict::Ready && (m_sel.empty() || m_sel.count(r.item.kept))) out.push_back(r.item);
    return out;
}

void OriginalsPage::on_clean() {
    if (m_running || m_view_rev) return;
    if (m_host.other_busy && m_host.other_busy()) { status("Busy -- wait for the other run to finish.", "warning"); return; }
    cat::Catalog* c = m_host.catalog ? m_host.catalog() : nullptr;
    if (!c) { status("Unlock the catalog first.", "warning"); return; }
    // Review: each one as the catalog has it NOW (a claim this look made may
    // have been dropped at the merge -- a re-seal meanwhile); anything that
    // differs from what was judged is left alone.
    std::vector<cat::Entry> items;
    std::size_t skipped = 0;
    try { c->refresh(); } catch (const std::exception&) {}
    for (const auto& e : picked_entries()) {
        auto now = c->item(e.id);
        if (now && now->sealed == e.sealed && now->kept == e.kept) items.push_back(std::move(*now));
        else ++skipped;
    }
    if (skipped) status(std::to_string(skipped) + " changed in the catalog since the look -- left alone; Refresh.", "warning");
    if (items.empty()) return;
    std::map<std::string, cat::Check> deep;
    try { deep = c->last_checks(true); } catch (const std::exception& e) { status(e.what(), "error"); return; }
    const auto home = org::second_home();
    const hot::Paths hp = org::paths_now();
    if (auto lg = log::get(log::Area::App)) lg->info("originals page: move {} to Samson Trash", items.size());
    start(Job::Clean, [items = std::move(items), deep = std::move(deep), home, hp, this](Found& f, const std::atomic<bool>& stop) {
        core::Runner* runner = m_host.runner;
        f.clean = org::clean(items, deep, home, hp, [runner, &f](std::uint64_t n) {
            f.read += n;
            runner->post({core::RunEvent::Type::Progress, "", "", "", f.read});
        }, &stop);
    }, "Judging each again, then moving it to Samson Trash…");
}

void OriginalsPage::on_seal_again() {
    if (m_running || !m_view_rev) return;
    if (m_host.other_busy && m_host.other_busy()) { status("Busy -- wait for the other run to finish.", "warning"); return; }
    std::vector<fs::path> paths;
    for (const auto& r : m_revised) if (m_sel.count("r:" + r.where.string()) && sealable(r.where)) paths.push_back(r.where);
    if (paths.empty() || !window()) return;
    std::vector<vault::Recipient> rs = m_host.recipients ? m_host.recipients() : std::vector<vault::Recipient>{};
    try { vault::check_policy(rs); } catch (const std::exception& e) { status(e.what(), "error"); return; }
    const hot::Paths hp = org::paths_now();
    auto ask = Gtk::AlertDialog::create(paths.size() == 1 ? "Seal “" + paths[0].filename().string() + "” again?"
                                                          : "Seal " + std::to_string(paths.size()) + " revised items again?");
    ask->set_detail("As right-click Seal: sealed to both YubiKeys and the paper key, read back to check, and the original "
                    "moved to " + (hp.box.empty() ? tilde(hp.done.string()) : org::box_name(hp)) +
                    " as a kept original. The older sealed version stays where it is.");
    ask->set_buttons({"Seal Again", "Cancel"});
    ask->set_cancel_button(1);
    ask->set_default_button(0);
    ask->choose(*window(), [this, ask, paths, rs](const Glib::RefPtr<Gio::AsyncResult>& r) {
        int pick = -1;
        try { pick = ask->choose_finish(r); } catch (const Glib::Error&) { return; }
        if (pick != 0 || m_running) return;
        start(Job::Seal, [paths, rs](Found& f, const std::atomic<bool>& stop) {
            for (const auto& p : paths) {
                if (stop) break;
                // s016 (review): where originals go is read NOW, for each one -- the
                // originals container may have locked while the question was open
                // (screen lock, Lock All); a stale "open" would put the original in
                // the bare mount point, outside the container.
                const hot::Paths hp = org::paths_now();
                hot::ensure(hp);
                // As samson-cli hot seal: never something inside the Samson folder or a kept original.
                if (hot::inside_root(p, hp) || (!hp.box.empty() && !hp.locked &&
                                                (hot::inside_root(p, hot::paths_at(hp.done)) || hot::inside_root(p, hot::paths_at(hp.trash))))) {
                    f.problems.push_back(p.filename().string() + ": edited where Samson keeps it -- Show in Files, copy it out, seal the copy");
                    continue;
                }
                const auto res = hot::process(p, hp, rs, "window");
                if (res.ok) ++f.sealed;
                else f.problems.push_back(p.filename().string() + ": " + res.why);
            }
        }, "Sealing again…");
    });
}

void OriginalsPage::on_show() {
    if (m_sel.size() != 1 || !window()) return;
    const std::string id = *m_sel.begin();
    const fs::path p = id.rfind("r:", 0) == 0 || id.rfind("u:", 0) == 0 ? fs::path(id.substr(2)) : fs::path(id);
    std::error_code ec;
    if (!fs::exists(fs::symlink_status(p, ec))) { status("It is not there now: " + tilde(p.string()), "warning"); return; }
    auto launcher = Gtk::FileLauncher::create(Gio::File::create_for_path(p.string()));
    launcher->open_containing_folder(*window(), [launcher](const Glib::RefPtr<Gio::AsyncResult>& r) {
        try { launcher->open_containing_folder_finish(r); } catch (const Glib::Error&) {}
    });
}

// ── for the frame ───────────────────────────────────────────────────────────

std::string OriginalsPage::summary() const {
    if (!(m_host.catalog && m_host.catalog())) return "Locked -- the catalog is closed";
    if (!m_looked) return m_running ? "Looking…" : "Not looked at yet";
    std::size_t ready = 0;
    for (const auto& r : m_kept) if (r.verdict == org::Verdict::Ready) ++ready;
    std::string s = m_kept.empty() ? std::string("None kept")
                                   : std::to_string(m_kept.size()) + " kept · " + std::to_string(ready) + " ready";
    if (!m_revised.empty()) s += " · " + std::to_string(m_revised.size()) + " revised";
    return s;
}

widgets::Dot OriginalsPage::dot() const {
    if (!(m_host.catalog && m_host.catalog()) || !m_looked) return widgets::Dot::None;
    widgets::Dot d = widgets::Dot::On;
    for (const auto& r : m_kept) {
        const auto x = dot_for(r.verdict);
        if (x == widgets::Dot::Bad) return widgets::Dot::Bad;
        if (x == widgets::Dot::Warn) d = widgets::Dot::Warn;
    }
    if ((!m_revised.empty() || !m_claim.unknown.empty()) && d == widgets::Dot::On) d = widgets::Dot::Warn;
    return d;
}

InfoView OriginalsPage::info() const {
    InfoView v;
    v.empty = m_sel.size() > 1 ? std::to_string(m_sel.size()) + " picked." : m_view_rev ? "Pick a revised item." : "Pick an original.";
    if (m_sel.size() != 1) return v;
    const std::string id = *m_sel.begin();
    for (const auto& r : m_kept) {
        if (r.item.kept != id) continue;
        v.icon = icon_for(r.item);
        v.title = r.item.name;
        v.subtitle = cap(org::words(r.verdict));
        if (!r.item.source.empty()) v.rows.push_back({"From", tilde(r.item.source)});
        v.rows.push_back({"Kept", tilde(r.item.kept)});
        if (r.bytes) v.rows.push_back({"Size", human(r.bytes)});
        v.rows.push_back({"Sealed as", tilde(r.item.sealed)});
        v.rows.push_back({"Sealed", local(r.item.sealed_at)});
        if (!r.why.empty()) v.rows.push_back({"Detail", r.why});
        v.note = next_step(r.verdict);
        return v;
    }
    for (const auto& u : m_claim.unknown) {
        if ("u:" + u.string() != id) continue;
        std::error_code ec;
        v.icon = fs::is_directory(u, ec) ? "folder-symbolic" : "text-x-generic-symbolic";
        v.title = u.filename().string();
        v.subtitle = "No seal known";
        v.rows.push_back({"Where", tilde(u.string())});
        v.note = "In seal-done, but no sealed file of that name is in the catalog -- it may have been renamed or moved. "
                 "Samson leaves it alone; seal it again (right-click Seal) if it matters.";
        return v;
    }
    for (const auto& r : m_revised) {
        if ("r:" + r.where.string() != id) continue;
        std::error_code ec;
        v.icon = fs::is_directory(r.where, ec) ? "folder-symbolic" : "text-x-generic-symbolic";
        v.title = r.item.name;
        v.subtitle = "Revised since it was sealed";
        v.rows.push_back({"Where", tilde(r.where.string())});
        v.rows.push_back({"What", r.what});
        v.rows.push_back({"Sealed as", tilde(r.item.sealed)});
        v.rows.push_back({"Sealed", local(r.item.sealed_at)});
        v.note = sealable(r.where) ? "Seal Again seals it as it is now (the older sealed version stays)."
                                   : "Edited where Samson keeps it: Show in Files, copy it out, and seal the copy.";
        return v;
    }
    return v;
}

}  // namespace samson
