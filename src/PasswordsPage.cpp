#include "PasswordsPage.hpp"
#include "Log.hpp"
#include "vault/Error.hpp"

#include <giomm/file.h>
#include <glibmm/main.h>
#include <glibmm/markup.h>
#include <gtkmm/alertdialog.h>
#include <gtkmm/filedialog.h>
#include <gtkmm/filefilter.h>
#include <gtkmm/grid.h>
#include <gtkmm/listboxrow.h>
#include <gtkmm/separator.h>
#include <gtkmm/stringlist.h>
#include <gtkmm/urilauncher.h>
#include <gtkmm/gestureclick.h>
#include <giomm/menu.h>
#include <gtkmm/window.h>
#include <openssl/crypto.h>

#include <algorithm>
#include <cstring>
#include <ctime>
#include <fstream>

// PasswordsPage.cpp -- the Passwords page (M15 CP2, s020). Logs counts only:
// never a title, a user name, a site or a search.

namespace samson {

namespace fs = std::filesystem;
namespace v = samson::vault;
namespace pw = samson::passwords;

namespace {
std::string esc(const std::string& s) { return Glib::Markup::escape_text(s); }
std::string local_time(std::int64_t t, const char* fmt) {
    std::time_t tt = static_cast<std::time_t>(t);
    std::tm tm{};
    localtime_r(&tt, &tm);
    char b[64];
    std::strftime(b, sizeof b, fmt, &tm);
    return b;
}
std::string when(const std::string& iso) {
    std::tm tm{};
    if (!strptime(iso.c_str(), "%Y-%m-%dT%H:%M:%SZ", &tm)) return iso;
    return local_time(timegm(&tm), "%Y-%m-%d %H:%M");
}
std::string host_of(const std::string& url) {
    std::string h = url;
    if (const auto p = h.find("://"); p != std::string::npos) h = h.substr(p + 3);
    if (const auto p = h.find('/'); p != std::string::npos) h = h.substr(0, p);
    if (h.rfind("www.", 0) == 0) h = h.substr(4);
    return h;
}
const char* prot_icon(pw::Protection p) {
    switch (p) {
    case pw::Protection::Password: return "dialog-password-symbolic";
    case pw::Protection::PasswordAndKey: return "auth-smartcard-symbolic";
    case pw::Protection::Passkey: return "security-high-symbolic";
    }
    return "dialog-password-symbolic";
}
const pw::Protection kProts[] = {pw::Protection::Password, pw::Protection::PasswordAndKey, pw::Protection::Passkey};
std::string plural(std::size_t n, const char* one, const char* many) { return std::to_string(n) + " " + (n == 1 ? one : many); }
// What to do next with a login on the YubiKey ladder ("" = nothing).
std::string advice(const pw::Login& l) {
    if (l.protection == pw::Protection::Password) {
        const auto site = pw::Directory::builtin().find(l.url);
        if (site && site->takes_key) return "Password only -- and this site takes a YubiKey. Put both of yours on it (Cheat Sheet, F2).";
        return "Password only. If this site takes a security key, put both YubiKeys on it (Cheat Sheet, F2).";
    }
    if (l.keys.size() < 2) return "Only one YubiKey is registered here -- add the other one too, or losing it locks you out.";
    if (l.recovery.empty()) return "No recovery codes saved -- the site gives them when you add a key; paste them here.";
    return "";
}
constexpr int kClearSeconds = 30;
}  // namespace

PasswordsPage::PasswordsPage(Host host)
    : widgets::Box("passwords.page", Gtk::Orientation::VERTICAL, 8),
      m_host(std::move(host)),
      m_paths(pw::default_paths()),
      m_state("passwords.state"),
      m_unlock("passwords.unlock"),
      m_lock("passwords.lock"),
      m_ladder("passwords.ladder"),
      m_search("passwords.search"),
      m_show_trash("passwords.show_trash"),
      m_scroll("passwords.scroll"),
      m_list("passwords.list"),
      m_empty("passwords.empty"),
      m_form_scroll("passwords.form_scroll"),
      m_form("passwords.form", Gtk::Orientation::VERTICAL, 8),
      m_form_head("passwords.form_head"),
      m_title("passwords.title"),
      m_user("passwords.user"),
      m_pass("passwords.pass"),
      m_url("passwords.url"),
      m_group("passwords.group"),
      m_site("passwords.site"),
      m_prot("passwords.protection"),
      m_keys("passwords.keys", Gtk::Orientation::HORIZONTAL, 12),
      m_keys_note("passwords.keys_note"),
      m_codes_toggle("passwords.codes_toggle"),
      m_codes("passwords.codes"),
      m_notes("passwords.notes"),
      m_history("passwords.history"),
      m_history_text("passwords.history_text"),
      m_copy_user("passwords.copy_user"),
      m_copy_pass("passwords.copy_pass"),
      m_gen("passwords.generate"),
      m_gen_len("passwords.gen_length"),
      m_gen_sym("passwords.gen_symbols"),
      m_gen_go("passwords.gen_go"),
      m_open_url("passwords.open_url"),
      m_save("passwords.save"),
      m_revert("passwords.revert"),
      m_status("passwords.status"),
      m_progress("passwords.progress"),
      m_new("passwords.new"),
      m_import("passwords.import"),
      m_copy("passwords.copy"),
      m_trash("passwords.trash"),
      m_purge("passwords.purge") {
    m_store.set_door([this] { return m_journal.open(); });
    m_journal.set_selection_source([this] { return m_sel.empty() ? std::vector<std::string>{} : std::vector<std::string>{m_sel}; });
    m_journal.set_on_change([this] { if (m_host.changed) m_host.changed(); });
}

PasswordsPage::~PasswordsPage() {
    m_timer.disconnect();
    m_clip_timer.disconnect();
    if (m_menu.get_parent()) m_menu.unparent();
    m_loaded.wipe();
}

// ── zone ────────────────────────────────────────────────────────────────────
void PasswordsPage::build() {
    set_margin(12);

    auto top = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
    m_state.set_xalign(0.0f);
    m_state.set_wrap(true);
    m_state.set_hexpand(true);
    m_unlock.set_label("Unlock…");
    m_unlock.add_css_class("suggested-action");
    m_unlock.set_tooltip_text("YubiKey (PIN, touch) once -- then your passwords need nothing for 24 hours, or until you log out");
    m_unlock.signal_clicked().connect([this] { on_unlock(); });
    m_lock.set_label("Lock");
    m_lock.set_tooltip_text("Lock your passwords now: they need the YubiKey again");
    m_lock.signal_clicked().connect([this] { on_lock(); });
    top->append(m_state);
    top->append(m_unlock);
    top->append(m_lock);
    append(*top);

    m_ladder.set_xalign(0.0f);
    m_ladder.set_wrap(true);
    m_ladder.signal_activate_link().connect(sigc::mem_fun(*this, &PasswordsPage::on_link), false);
    append(m_ladder);

    auto row = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
    m_search.set_placeholder_text("Search titles, user names, websites, groups, notes");
    m_search.set_hexpand(true);
    m_search.signal_search_changed().connect([this] { on_search(); });
    m_show_trash.set_label("Show Trash");   // s021 (Scott): "Trash" alone read like the toolbar's Trash button
    m_show_trash.set_tooltip_text("Show the logins in Samson Trash (Put Back, or Delete for Good)");
    m_show_trash.signal_toggled().connect([this] { on_search(); });
    row->append(m_search);
    row->append(m_show_trash);
    append(*row);

    // The list on the left, the login on the right.
    auto panes = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 12);
    panes->set_vexpand(true);
    auto left = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 4);
    left->set_size_request(280, -1);
    m_list.set_selection_mode(Gtk::SelectionMode::SINGLE);
    m_list.add_css_class("boxed-list");
    m_list.signal_selected_rows_changed().connect([this] {
        if (m_painting) return;
        auto* r = m_list.get_selected_row();
        on_pick(r ? std::string(r->get_name()) : std::string());
    });
    m_list.set_activate_on_single_click(false);           // a click picks; a double-click copies the password
    m_list.signal_row_activated().connect([this](Gtk::ListBoxRow*) { on_copy(true); });
    // s021 (Scott): a right-click menu on a login.
    m_actions = Gio::SimpleActionGroup::create();
    m_actions->add_action("copy-password", [this] { on_copy(true); });
    m_actions->add_action("copy-user", [this] { on_copy(false); });
    m_actions->add_action("open-url", [this] { on_open_url(); });
    m_actions->add_action("trash", [this] { if (!m_loaded.trashed) on_trash(); });
    m_actions->add_action("restore", [this] { if (m_loaded.trashed) on_trash(); });
    m_actions->add_action("purge", [this] { on_purge(); });
    insert_action_group("pw", m_actions);
    m_menu.set_parent(m_list);
    m_menu.set_has_arrow(false);
    auto right = Gtk::GestureClick::create();
    right->set_button(GDK_BUTTON_SECONDARY);
    right->signal_pressed().connect([this](int, double x, double y) { on_context(x, y); });
    m_list.add_controller(right);
    m_scroll.set_child(m_list);
    m_scroll.set_policy(Gtk::PolicyType::NEVER, Gtk::PolicyType::AUTOMATIC);
    m_scroll.set_vexpand(true);
    left->append(m_scroll);
    m_empty.set_justify(Gtk::Justification::CENTER);
    m_empty.set_wrap(true);
    m_empty.add_css_class("dim-label");
    m_empty.set_vexpand(true);
    left->append(m_empty);
    panes->append(*left);

    // The editor.
    m_form.set_hexpand(true);
    auto head = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
    m_form_head.set_xalign(0.0f);
    m_form_head.set_wrap(true);
    m_form_head.set_hexpand(true);
    m_form_head.signal_activate_link().connect(sigc::mem_fun(*this, &PasswordsPage::on_link), false);
    head->append(m_form_head);
    m_revert.set_valign(Gtk::Align::START);
    m_save.set_valign(Gtk::Align::START);
    head->append(m_revert);
    head->append(m_save);
    m_form.append(*head);
    auto grid = Gtk::make_managed<Gtk::Grid>();
    grid->set_row_spacing(6);
    grid->set_column_spacing(8);
    int r = 0;
    auto label = [&](const char* text) {
        auto l = Gtk::make_managed<Gtk::Label>(text);
        l->set_xalign(1.0f);
        l->add_css_class("dim-label");
        grid->attach(*l, 0, r);
        return l;
    };
    auto icon_button = [](Gtk::Button& b, const char* icon, const char* tip) {
        b.set_icon_name(icon);
        b.set_tooltip_text(tip);
        b.add_css_class("flat");
    };
    label("Title");
    m_title.set_hexpand(true);
    m_title.set_placeholder_text("Gmail");
    grid->attach(m_title, 1, r++, 3, 1);
    label("User name");
    m_user.set_hexpand(true);
    grid->attach(m_user, 1, r, 2, 1);
    icon_button(m_copy_user, "edit-copy-symbolic", "Copy the user name");
    m_copy_user.signal_clicked().connect([this] { on_copy(false); });
    grid->attach(m_copy_user, 3, r++);
    label("Password");
    m_pass.set_show_peek_icon(true);
    m_pass.set_hexpand(true);
    grid->attach(m_pass, 1, r);
    icon_button(m_copy_pass, "edit-copy-symbolic", "Copy the password (cleared from the clipboard after 30 seconds)");
    m_copy_pass.signal_clicked().connect([this] { on_copy(true); });
    grid->attach(m_copy_pass, 2, r);
    {   // Make one: a length and symbols, in a popover.
        m_gen.set_icon_name("view-refresh-symbolic");
        m_gen.set_tooltip_text("Make a new password");
        m_gen.add_css_class("flat");
        auto pop = Gtk::make_managed<Gtk::Popover>();
        auto box = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 6);
        box->set_margin(8);
        auto lrow = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 6);
        lrow->append(*Gtk::make_managed<Gtk::Label>("Length"));
        m_gen_len.set_range(8, 64);
        m_gen_len.set_increments(1, 4);
        m_gen_len.set_value(20);
        lrow->append(m_gen_len);
        box->append(*lrow);
        m_gen_sym.set_label("Symbols (! # $ …)");
        m_gen_sym.set_active(true);
        box->append(m_gen_sym);
        m_gen_go.set_label("Make Password");
        m_gen_go.add_css_class("suggested-action");
        m_gen_go.signal_clicked().connect([this, pop] { pop->popdown(); on_generate(); });
        box->append(m_gen_go);
        pop->set_child(*box);
        m_gen.set_popover(*pop);
    }
    grid->attach(m_gen, 3, r++);
    label("Website");
    m_url.set_hexpand(true);
    m_url.set_placeholder_text("https://…");
    grid->attach(m_url, 1, r, 2, 1);
    icon_button(m_open_url, "web-browser-symbolic", "Open the website");
    m_open_url.signal_clicked().connect([this] { on_open_url(); });
    grid->attach(m_open_url, 3, r++);
    m_site.set_xalign(0.0f);
    m_site.set_wrap(true);
    m_site.signal_activate_link().connect(sigc::mem_fun(*this, &PasswordsPage::on_link), false);
    grid->attach(m_site, 1, r++, 3, 1);
    label("Group");
    m_group.set_placeholder_text("Email, Bank, Shopping…");
    grid->attach(m_group, 1, r++, 3, 1);
    label("Protected by");
    m_prot.set_model(Gtk::StringList::create({pw::describe(kProts[0]), pw::describe(kProts[1]), pw::describe(kProts[2])}));
    m_prot.set_tooltip_text("How you sign in to this site -- the YubiKey ladder");
    m_prot.property_selected().signal_changed().connect([this] { if (!m_painting) { keys_note(); update_buttons(); } });
    grid->attach(m_prot, 1, r++, 3, 1);
    label("YubiKeys");
    grid->attach(m_keys, 1, r++, 3, 1);
    m_keys_note.set_xalign(0.0f);
    m_keys_note.set_wrap(true);
    grid->attach(m_keys_note, 1, r++, 3, 1);
    label("Recovery codes");
    m_codes_toggle.set_label("Show");
    m_codes_toggle.set_halign(Gtk::Align::START);
    m_codes_toggle.set_tooltip_text("The site's own recovery codes -- your way back in there if both YubiKeys are lost");
    m_codes_toggle.signal_clicked().connect([this] { on_show_codes(); });
    grid->attach(m_codes_toggle, 1, r++, 3, 1);
    m_codes.set_monospace(true);
    m_codes.set_wrap_mode(Gtk::WrapMode::WORD_CHAR);
    m_codes.set_size_request(-1, 90);
    m_codes.get_buffer()->signal_changed().connect([this] { if (!m_painting) update_buttons(); });
    auto codes_scroll = Gtk::make_managed<Gtk::ScrolledWindow>();
    codes_scroll->set_child(m_codes);
    codes_scroll->set_min_content_height(90);
    codes_scroll->add_css_class("frame");
    m_codes_rev.set_child(*codes_scroll);
    m_codes_rev.set_reveal_child(false);
    grid->attach(m_codes_rev, 1, r++, 3, 1);
    // Notes takes the height the window has left, and scrolls inside itself.
    label("Notes")->set_valign(Gtk::Align::START);
    m_notes.set_wrap_mode(Gtk::WrapMode::WORD_CHAR);
    m_notes.get_buffer()->signal_changed().connect([this] { if (!m_painting) update_buttons(); });
    auto notes_scroll = Gtk::make_managed<Gtk::ScrolledWindow>();
    notes_scroll->set_child(m_notes);
    notes_scroll->set_min_content_height(160);     // a short window: the form scrolls instead
    notes_scroll->set_vexpand(true);
    notes_scroll->add_css_class("frame");
    grid->attach(*notes_scroll, 1, r++, 3, 1);
    m_form.append(*grid);
    for (Gtk::Editable* e : {static_cast<Gtk::Editable*>(&m_title), static_cast<Gtk::Editable*>(&m_user),
                             static_cast<Gtk::Editable*>(&m_pass), static_cast<Gtk::Editable*>(&m_url),
                             static_cast<Gtk::Editable*>(&m_group)})
        e->signal_changed().connect([this] { if (!m_painting) update_buttons(); });
    m_title.signal_activate().connect([this] { on_save(); });

    m_revert.set_label("Revert");
    m_revert.set_tooltip_text("Put the fields back as they were");
    m_revert.signal_clicked().connect([this] { on_revert(); });
    m_save.set_label("Save");
    m_save.add_css_class("suggested-action");
    m_save.set_tooltip_text("Save this login (picking another one saves it too)");
    m_save.signal_clicked().connect([this] { on_save(); });

    m_history.set_label("History");
    m_history_text.set_xalign(0.0f);
    m_history_text.set_wrap(true);
    m_history_text.set_selectable(true);
    m_history.set_child(m_history_text);
    m_form.append(m_history);

    m_form_scroll.set_child(m_form);
    m_form_scroll.set_policy(Gtk::PolicyType::NEVER, Gtk::PolicyType::AUTOMATIC);
    m_form_scroll.set_hexpand(true);
    m_form_scroll.set_size_request(340, -1);
    panes->append(m_form_scroll);
    append(*panes);

    auto help = Gtk::make_managed<Gtk::Label>();
    help->set_markup("<small>Sealed to both YubiKeys and the paper key. Samson's own paper code is never kept here -- "
                     "a site's recovery codes are.</small>");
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

    m_new.set_tool("list-add-symbolic", "New", "New Login");
    m_new.signal_clicked().connect([this] { on_new(); });
    m_import.set_tool("document-open-symbolic", "Import", "Import from KeePassXC… -- its CSV export (Database -> Export -> CSV)");
    m_import.signal_clicked().connect([this] { on_import(); });
    m_tools_start.append(m_new);
    m_tools_start.append(m_import);
    m_copy.set_tool("edit-copy-symbolic", "Copy", "Copy the password -- cleared from the clipboard after 30 seconds (or double-click the login)");
    m_copy.add_css_class("suggested-action");
    m_copy.signal_clicked().connect([this] { on_copy(true); });
    m_trash.set_tool("user-trash-symbolic", "Trash", "Move to Trash");
    m_trash.signal_clicked().connect([this] { on_trash(); });
    m_purge.set_tool("edit-delete-symbolic", "Delete", "Delete for Good -- the login and its history (Ctrl+Z still puts it back while Samson is open)");
    m_purge.signal_clicked().connect([this] { on_purge(); });
    m_tools_end.append(m_purge);
    m_tools_end.append(m_trash);
    m_tools_end.append(m_copy);

    m_timer = Glib::signal_timeout().connect_seconds([this] {
        if (m_vault && !m_running) check_lease();
        return true;
    }, 10);

    repaint_state();
    repaint_list();
    repaint_form();
    update_buttons();
}

// ── the lease ───────────────────────────────────────────────────────────────
void PasswordsPage::shown() {
    if (m_running) return;
    if (m_vault) {
        if (!check_lease()) return;
        if (dirty()) return;       // never under the user's typing
        try { m_vault->refresh(); } catch (const std::exception& e) { status("Could not re-read: " + std::string(e.what()), "error"); }
        reload_list();
        return;
    }
    if (!pw::has_key(m_paths)) { repaint_state(); update_buttons(); return; }
    try {
        const auto k = pw::load_key(m_paths);
        pw::lease::Status st;
        auto key = pw::lease::take(k, &st);
        if (key) {
            m_vault = std::make_unique<pw::Vault>(pw::Vault::open(m_paths, *key, m_host.recipients()));
            m_key = std::move(key);
            m_store.set_vault(m_vault.get());
            m_until = st.expires;
            if (auto lg = log::get(log::Area::Jobs)) lg->info("passwords: opened under the lease (no PIN)");
            status("", "dim-label");
            reload_list();
        } else if (!st.problem.empty()) {
            status(st.problem, "warning");
        }
    } catch (const std::exception& e) {
        status("Your passwords could not be opened: " + std::string(e.what()), "error");
    }
    repaint_state();
    update_buttons();
}

bool PasswordsPage::check_lease() {
    if (!m_vault) return false;
    try {
        const auto st = pw::lease::status(pw::load_key(m_paths));
        if (st.held) { m_until = st.expires; return true; }
        if (auto lg = log::get(log::Area::Jobs)) lg->info("passwords: the lease ended elsewhere -- closed here");
        drop(st.expires ? "The 24 hours ran out -- your passwords are locked." : "Your passwords were locked (a terminal, or Lock All).");
    } catch (const std::exception& e) {
        drop(std::string("Your passwords were locked: ") + e.what());
    }
    return false;
}

void PasswordsPage::drop(const std::string& why) {
    m_store.set_vault(nullptr);
    m_journal.clear();
    m_vault.reset();
    m_key.reset();
    m_until = 0;
    for (auto& rw : m_rows) { rw.title.clear(); rw.sub.clear(); }
    m_rows.clear();
    m_sel.clear();
    m_new_mode = false;
    m_loaded.wipe();
    m_loaded = {};
    m_codes_rev.set_reveal_child(false);
    repaint_state();
    repaint_list();
    repaint_form();
    if (!why.empty()) status(why, "dim-label");
    update_buttons();
    if (m_host.changed) m_host.changed();
}

void PasswordsPage::on_unlock() {
    if (m_running || m_vault) return;
    m_host.unlock([this] {
        if (m_running || m_vault) return;
        const v::Identity* id = m_host.identity();
        if (!id) return;
        if (m_host.other_busy && m_host.other_busy()) { status("Busy -- wait for the other run to finish.", "warning"); return; }
        const auto rs = m_host.recipients();
        const pw::Paths p = m_paths;
        auto res = m_unlock_res = std::make_shared<UnlockResult>();
        m_running = true;
        status("Opening your passwords…", "dim-label");
        if (m_host.task_started) m_host.task_started();
        m_progress.set_visible(true);
        m_progress.set_text("Unlocking…");
        m_progress.pulse();
        m_host.runner->run_task([id, rs, p, res] {
            const auto k = pw::load_or_create_key(p, rs);
            auto key = pw::open_key(k, {id});            // the touch
            pw::lease::grant(k, *key);
            const auto st = pw::lease::status(k);
            res->vault = std::make_unique<pw::Vault>(pw::Vault::open(p, *key, rs));
            res->key = std::move(key);
            res->until = st.expires;
            return std::string();
        }, m_host.wake);
        update_buttons();
    });
}

void PasswordsPage::on_lock() {
    if (m_running) return;
    pw::lease::end();
    if (auto lg = log::get(log::Area::Jobs)) lg->info("passwords: locked (lease ended)");
    drop("Locked. Your passwords need the YubiKey again.");
}

void PasswordsPage::on_event(const core::RunEvent& e) {
    using T = core::RunEvent::Type;
    switch (e.type) {
        case T::Progress: m_progress.pulse(); break;
        case T::Touch: status("Touch the YubiKey if it is blinking.", "warning"); break;
        case T::Finished:
        case T::Failed: {
            m_running = false;
            m_progress.set_visible(false);
            if (e.type == T::Failed) {
                if (e.msg.find("not pinned yet") != std::string::npos)
                    status("Not unlocked: your keyring needs Trust first -- Keys page (Ctrl+5) -> Trust, once.", "error");
                else if (e.msg.find("pinned") != std::string::npos)
                    status("Not unlocked: the keyring changed outside Samson -- look on the Keys page (Ctrl+5).", "error");
                else
                    status("Not unlocked: " + e.msg, "error");
            } else {
                m_key = std::move(m_unlock_res->key);
                m_vault = std::move(m_unlock_res->vault);
                m_store.set_vault(m_vault.get());
                m_until = m_unlock_res->until;
                status("Unlocked until " + local_time(m_until, "%a %b %-d, %H:%M") + ", or until you log out.", "success");
                if (auto lg = log::get(log::Area::Jobs)) lg->info("passwords: unlocked");
                reload_list();
            }
            m_unlock_res.reset();
            repaint_state();
            if (m_host.task_ended) m_host.task_ended();
            if (m_host.changed) m_host.changed();
            break;
        }
        default: break;
    }
    update_buttons();
}

// ── the list ────────────────────────────────────────────────────────────────
void PasswordsPage::on_search() {
    if (!m_vault || m_painting) return;
    if (dirty() && !on_save()) {
        // Not saved (the reason is showing): the Trash toggle goes back to what
        // the list shows; typed words stay and apply once the login is saved.
        if (m_show_trash.get_active() != m_trash_view) {
            m_painting = true;
            m_show_trash.set_active(m_trash_view);
            m_painting = false;
        }
        return;
    }
    reload_list();
}

void PasswordsPage::reload_list() {
    m_rows.clear();
    if (m_vault) {
        try {
            const bool trash = m_show_trash.get_active();
            m_trash_view = trash;
            const std::string q = m_search.get_text();
            auto ls = trash ? m_vault->list(true) : q.empty() ? m_vault->list(false) : m_vault->search(q);
            if (trash && !q.empty()) {
                const auto hit = [&](const pw::Login& l) {
                    std::string h = l.title + " " + l.username + " " + l.url + " " + l.group;
                    std::transform(h.begin(), h.end(), h.begin(), ::tolower);
                    std::string w = q;
                    std::transform(w.begin(), w.end(), w.begin(), ::tolower);
                    return h.find(w) != std::string::npos;
                };
                ls.erase(std::remove_if(ls.begin(), ls.end(), [&](const pw::Login& l) { return !hit(l); }), ls.end());
            }
            m_ready = 0;
            const auto& dir = pw::Directory::builtin();
            auto ready = [&](const pw::Login& l) {
                if (l.trashed || l.protection != pw::Protection::Password) return false;
                const auto s = dir.find(l.url);
                return s && s->takes_key;
            };
            if (!trash) for (const auto& l : m_vault->list(false)) { m_ready += ready(l) ? 1 : 0; }
            if (m_ready_only && !trash)
                ls.erase(std::remove_if(ls.begin(), ls.end(), [&](const pw::Login& l) { return !ready(l); }), ls.end());
            for (auto& l : ls) {
                std::string sub = l.username;
                const std::string h = host_of(l.url);
                if (!h.empty()) sub += (sub.empty() ? "" : " · ") + h;
                if (!l.group.empty()) sub += (sub.empty() ? "" : " · ") + l.group;
                m_rows.push_back({l.id, l.title.empty() ? h : l.title, sub, l.protection, !advice(l).empty() && l.protection != pw::Protection::Password});
                l.wipe();
            }
        } catch (const std::exception& e) {
            status("Could not read your passwords: " + std::string(e.what()), "error");
        }
    }
    // The picked one stays picked if it is still listed.
    if (!m_new_mode && !m_sel.empty() &&
        std::none_of(m_rows.begin(), m_rows.end(), [&](const Row& rw) { return rw.id == m_sel; }))
        m_sel.clear();
    if (!m_new_mode) {
        m_loaded.wipe();
        m_loaded = {};
        if (!m_sel.empty() && m_vault)
            if (auto l = m_vault->get(m_sel)) m_loaded = std::move(*l);
    }
    repaint_state();
    repaint_list();
    repaint_form();
    update_buttons();
    if (m_host.changed) m_host.changed();      // s021: the info panel follows (a pick may have gone)
}

void PasswordsPage::repaint_state() {
    if (m_vault) {
        m_state.set_markup(widgets::ok_mark() + esc("Unlocked until " + local_time(m_until, "%a %b %-d, %H:%M") + " or logout"));
        const auto n = m_vault->counts();
        std::string t = "<b>" + esc(plural(n.logins, "login", "logins")) + "</b>   " +
                        esc(std::to_string(n.password_only) + " password only · " + std::to_string(n.with_key) +
                            " password + YubiKey · " + plural(n.passkey, "passkey", "passkeys"));
        if (n.one_key) t += "\n<span foreground='#e5a50a'>●</span> " + esc(plural(n.one_key, "login has", "logins have") + " only one YubiKey registered");
        if (n.no_recovery) t += "\n<span foreground='#e5a50a'>●</span> " + esc(plural(n.no_recovery, "login with", "logins with") + " a YubiKey but no recovery codes saved");
        if (m_ready_only)
            t += "\n<span foreground='#3584e4'>●</span> Showing the password-only logins at sites that take a YubiKey -- <a href='samson:all'>Show All</a>";
        else if (m_ready)
            t += "\n<span foreground='#3584e4'>●</span> " + esc(plural(m_ready, "password-only login is", "password-only logins are")) +
                 " at sites that take a YubiKey -- the place to start. <a href='samson:ready'>Show them</a>";
        m_ladder.set_markup(t);
        m_ladder.set_visible(true);
        return;
    }
    m_ladder.set_visible(false);
    if (!pw::has_key(m_paths))
        m_state.set_text("No passwords yet. Unlock… once with the YubiKey to start -- then New, or Import from KeePassXC.");
    else
        m_state.set_text("Locked. Unlock… once with the YubiKey: 24 hours, or until you log out.");
}

void PasswordsPage::repaint_list() {
    m_painting = true;
    while (auto* r = m_list.get_row_at_index(0)) m_list.remove(*r);   // rows only: the right-click menu is a child too
    Gtk::ListBoxRow* pick = nullptr;
    for (const auto& rw : m_rows) {
        auto row = Gtk::make_managed<Gtk::ListBoxRow>();
        row->set_name(rw.id);
        auto box = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 10);
        box->set_margin(6);
        auto icon = Gtk::make_managed<Gtk::Image>();
        icon->set_from_icon_name(prot_icon(rw.prot));
        icon->set_tooltip_text(pw::describe(rw.prot));
        auto text = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 2);
        text->set_hexpand(true);
        auto title = Gtk::make_managed<Gtk::Label>();
        title->set_xalign(0.0f);
        title->set_ellipsize(Pango::EllipsizeMode::END);
        title->set_markup("<b>" + esc(rw.title) + "</b>");
        auto sub = Gtk::make_managed<Gtk::Label>(rw.sub);
        sub->set_xalign(0.0f);
        sub->set_ellipsize(Pango::EllipsizeMode::END);
        sub->add_css_class("dim-label");
        text->append(*title);
        text->append(*sub);
        box->append(*icon);
        box->append(*text);
        if (rw.warn)
            if (auto* d = widgets::make_dot(widgets::Dot::Warn)) box->append(*d);
        row->set_child(*box);
        m_list.append(*row);
        if (rw.id == m_sel) pick = row;
    }
    if (pick) m_list.select_row(*pick);
    m_painting = false;
    const bool any = !m_rows.empty();
    m_scroll.set_visible(any);
    m_empty.set_visible(!any);
    if (!m_vault)
        m_empty.set_markup("<big>Locked</big>\n\nUnlock… opens your passwords with the YubiKey for 24 hours, or until you log out.");
    else if (m_show_trash.get_active())
        m_empty.set_markup("<big>The Trash is empty</big>");
    else if (!m_search.get_text().empty())
        m_empty.set_markup("<big>Nothing found</big>\n\nEvery word must appear; any case.");
    else
        m_empty.set_markup("<big>No logins yet</big>\n\n<b>New</b> adds one; <b>Import</b> brings them from KeePassXC.");
}

// ── the editor ──────────────────────────────────────────────────────────────
void PasswordsPage::on_pick(const std::string& id) {
    if (id == m_sel && !m_new_mode) return;
    if (dirty() && !on_save()) {              // refused: stay on it, the reason is showing
        m_painting = true;
        for (auto* c = m_list.get_first_child(); c; c = c->get_next_sibling())
            if (auto* row = dynamic_cast<Gtk::ListBoxRow*>(c); row && std::string(row->get_name()) == m_sel) m_list.select_row(*row);
        if (m_sel.empty()) m_list.unselect_all();
        m_painting = false;
        return;
    }
    m_new_mode = false;
    m_sel = id;
    m_loaded.wipe();
    m_loaded = {};
    if (!id.empty() && m_vault)
        if (auto l = m_vault->get(id)) m_loaded = std::move(*l);
    m_codes_rev.set_reveal_child(false);
    repaint_form();
    update_buttons();
    if (m_host.changed) m_host.changed();
}

void PasswordsPage::on_new() {
    if (!m_vault || m_running) return;
    if (dirty() && !on_save()) return;
    if (m_show_trash.get_active()) m_show_trash.set_active(false);
    m_new_mode = true;
    m_sel.clear();
    m_loaded.wipe();
    m_loaded = {};
    m_painting = true;
    m_list.unselect_all();
    m_painting = false;
    m_codes_rev.set_reveal_child(false);
    repaint_form();
    update_buttons();
    m_title.grab_focus();
    if (m_host.changed) m_host.changed();      // s021: the info panel -- not the last login
}

void PasswordsPage::repaint_form() {
    m_painting = true;
    const bool have = m_vault && (m_new_mode || !m_sel.empty());
    m_form.set_visible(static_cast<bool>(m_vault));
    m_form.set_sensitive(have);
    const pw::Login& l = m_loaded;
    if (m_new_mode) m_form_head.set_markup("<big><b>New Login</b></big>");
    else if (!m_sel.empty()) {
        std::string h = "<big><b>" + esc(l.title.empty() ? host_of(l.url) : l.title) + "</b></big>";
        if (l.trashed) h += "  <span alpha='60%'>(in the Trash)</span>";
        const std::string a = advice(l);
        if (!a.empty()) h += "\n<span foreground='#e5a50a'>●</span> <small>" + esc(a) + "</small>";
        m_form_head.set_markup(h);
    } else m_form_head.set_markup("<span alpha='60%'>Pick a login on the left -- or New.</span>");
    {   // CP3: the website, as 2fa.directory knows it
        std::string t;
        if (const auto site = pw::Directory::builtin().find(l.url)) {
            t = "<small><span alpha='70%'>2fa.directory: " + esc(site->name) +
                (site->takes_key ? " takes a security key." : " is listed without security keys (codes from an app or a text).") + "</span>";
            if (!site->how.empty()) t += " <a href='" + esc(site->how) + "'>The site's instructions</a>";
            t += "</small>";
        }
        m_site.set_markup(t);
        m_site.set_visible(!t.empty());
    }
    m_title.set_text(l.title);
    m_user.set_text(l.username);
    m_pass.set_text(l.password);
    m_url.set_text(l.url);
    m_group.set_text(l.group);
    m_prot.set_selected(static_cast<guint>(std::find(std::begin(kProts), std::end(kProts), l.protection) - std::begin(kProts)));
    m_codes.get_buffer()->set_text(l.recovery);
    m_notes.get_buffer()->set_text(l.notes);
    m_codes_toggle.set_label(m_codes_rev.get_reveal_child() ? "Hide" : l.recovery.empty() ? "Add…" : "Show");
    m_painting = false;
    repaint_keys();
    repaint_history();
}

void PasswordsPage::repaint_keys() {
    const bool was = m_painting;
    m_painting = true;
    while (auto* c = m_keys.get_first_child()) m_keys.remove(*c);
    m_key_checks.clear();
    std::vector<std::string> labels = m_host.yubikeys ? m_host.yubikeys() : std::vector<std::string>{};
    for (const auto& k : m_loaded.keys)       // a key named here but no longer in the keyring
        if (std::find(labels.begin(), labels.end(), k) == labels.end()) labels.push_back(k);
    for (const auto& k : labels) {
        auto c = Gtk::make_managed<Gtk::CheckButton>(k);
        c->set_active(std::find(m_loaded.keys.begin(), m_loaded.keys.end(), k) != m_loaded.keys.end());
        c->set_tooltip_text("Tick it once this YubiKey is registered as a security key (or passkey) on the site");
        c->signal_toggled().connect([this] { if (!m_painting) { keys_note(); update_buttons(); } });
        m_keys.append(*c);
        m_key_checks.push_back(c);
    }
    m_painting = was;
    keys_note();
}

void PasswordsPage::keys_note() {
    const bool on_key = m_prot.get_selected() != 0;
    m_keys.set_sensitive(on_key);
    std::size_t n = 0;
    for (auto* c : m_key_checks) n += c->get_active() ? 1 : 0;
    if (!on_key) m_keys_note.set_markup("<small><span alpha='60%'>When the site takes a YubiKey, set \"Protected by\" and tick the keys you registered.</span></small>");
    else if (n < 2) m_keys_note.set_markup("<small><span foreground='#e5a50a'>●</span> Register BOTH YubiKeys at the site -- with one, losing it locks you out.</small>");
    else m_keys_note.set_markup("<small>" + widgets::ok_mark() + "Both YubiKeys registered.</small>");
}

void PasswordsPage::repaint_history() {
    if (m_sel.empty() || !m_vault) { m_history.set_visible(false); return; }
    std::string t;
    try {
        for (auto& h : m_vault->history(m_sel)) {
            t += when(h.at) + "  " + h.field;
            const bool secret = h.field == "password" || h.field == "recovery";
            if (!h.old_value.empty() && h.field != "created")
                t += secret ? "  (was: ••••••••)" : "  (was: " + h.old_value + ")";
            t += "\n";
            OPENSSL_cleanse(h.old_value.data(), h.old_value.size());
        }
    } catch (const std::exception&) {}
    if (!t.empty()) t.pop_back();
    m_history_text.set_text(t);
    m_history.set_visible(!t.empty());
}

pw::Login PasswordsPage::read_form() const {
    pw::Login l = m_loaded;
    l.title = m_title.get_text();
    l.username = m_user.get_text();
    l.password = m_pass.get_text();
    l.url = m_url.get_text();
    l.group = m_group.get_text();
    l.protection = kProts[std::min<guint>(m_prot.get_selected(), 2)];
    l.keys.clear();
    for (auto* c : m_key_checks) if (c->get_active()) l.keys.push_back(c->get_label());
    l.recovery = const_cast<widgets::TextView&>(m_codes).get_buffer()->get_text();
    l.notes = const_cast<widgets::TextView&>(m_notes).get_buffer()->get_text();
    return l;
}

bool PasswordsPage::dirty() const {
    if (!m_vault || (!m_new_mode && m_sel.empty())) return false;
    pw::Login f = read_form();
    if (m_new_mode) {
        const bool any = !f.title.empty() || !f.username.empty() || !f.password.empty() || !f.url.empty() ||
                         !f.notes.empty() || !f.recovery.empty();
        f.wipe();
        return any;
    }
    const bool same = pw::Logins::Value{f} == pw::Logins::Value{m_loaded};
    f.wipe();
    return !same;
}

bool PasswordsPage::on_save() {
    if (!m_vault || !dirty()) return true;
    pw::Login f = read_form();
    // A YubiKey PIN is 6-8 digits; a site password that is ONLY that is rare.
    const bool pin_like = f.password.size() >= 6 && f.password.size() <= 8 &&
                          std::all_of(f.password.begin(), f.password.end(), ::isdigit);
    if (pin_like) {
        f.wipe();
        auto dlg = Gtk::AlertDialog::create("Is this a YubiKey PIN?");
        dlg->set_detail("Samson keeps no YubiKey PIN, PUK or management key -- those stay in your head or the safe.\n\n"
                        "If this is the website's own password (a bank PIN, say), save it.");
        dlg->set_buttons({"Cancel", "It Is the Site's -- Save"});
        dlg->set_cancel_button(0);
        dlg->set_default_button(0);
        if (auto* win = window())
            dlg->choose(*win, [this, dlg](const Glib::RefPtr<Gio::AsyncResult>& r) {
                int b = 0;
                try { b = dlg->choose_finish(r); } catch (const Glib::Error&) { return; }
                if (b == 1) save_checked();
            });
        return false;
    }
    f.wipe();
    save_checked();
    return !dirty();
}

void PasswordsPage::save_checked() {
    if (!m_vault) return;
    pw::Login f = read_form();
    std::string err;
    if (m_new_mode) {
        std::string id;
        err = pw::verbs::add(m_journal, m_store, f, &id);
        if (err.empty()) { m_new_mode = false; m_sel = id; }
        after_step(err, "Saved \"" + f.title + "\".");
    } else {
        err = pw::verbs::edit(m_journal, m_store, f);
        after_step(err, "Saved \"" + f.title + "\".");
    }
    f.wipe();
}

void PasswordsPage::after_step(const std::string& err, const std::string& said) {
    if (!err.empty()) {
        status(err.find("paper code") != std::string::npos ? err : "Not saved: " + err, "error");
        return;
    }
    if (auto lg = log::get(log::Area::Jobs)) lg->info("passwords: a step ({} steps)", m_journal.size());
    status(said, "success");
    reload_list();
    if (m_host.changed) m_host.changed();
}

void PasswordsPage::on_revert() {
    if (m_new_mode) { m_new_mode = false; m_sel.clear(); }
    repaint_form();
    update_buttons();
    status("", "dim-label");
}

void PasswordsPage::on_show_codes() {
    const bool show = !m_codes_rev.get_reveal_child();
    m_codes_rev.set_reveal_child(show);
    const bool empty = const_cast<widgets::TextView&>(m_codes).get_buffer()->get_text().empty();
    m_codes_toggle.set_label(show ? "Hide" : empty ? "Add…" : "Show");
    if (show) m_codes.grab_focus();
}

void PasswordsPage::on_generate() {
    pw::GenOptions o;
    o.length = static_cast<std::size_t>(m_gen_len.get_value_as_int());
    o.symbols = m_gen_sym.get_active();
    try {
        std::string p = pw::generate(o);
        m_pass.set_text(p);
        OPENSSL_cleanse(p.data(), p.size());
        const bool had = !m_new_mode && !m_loaded.password.empty();
        status("A new " + std::to_string(o.length) + "-character password is in the field -- Save keeps it" +
               std::string(had ? " (the old one stays in History)." : "."), "dim-label");
    } catch (const std::exception& e) {
        status(e.what(), "error");
    }
    update_buttons();
}

void PasswordsPage::on_copy(bool password) {
    if (!m_vault || (m_sel.empty() && !m_new_mode)) return;
    const std::string text = password ? std::string(m_pass.get_text()) : std::string(m_user.get_text());
    if (text.empty()) { status(password ? "No password to copy." : "No user name to copy.", "warning"); return; }
    auto clip = get_clipboard();
    clip->set_text(text);
    if (auto lg = log::get(log::Area::Jobs)) lg->info("passwords: {} copied", password ? "a password" : "a user name");
    if (!password) { status("User name copied.", "dim-label"); return; }
    status("Password copied -- cleared from the clipboard in " + std::to_string(kClearSeconds) + " seconds.", "dim-label");
    m_clip_timer.disconnect();
    m_clip_timer = Glib::signal_timeout().connect_seconds([this] {
        auto c = get_clipboard();
        if (c->is_local()) {            // still ours -- nothing copied since
            c->set_text("");
            c->unset_content();
            status("The clipboard was cleared.", "dim-label");
        }
        return false;
    }, kClearSeconds);
}

void PasswordsPage::on_open_url() {
    std::string u = m_url.get_text();
    if (u.empty()) return;
    if (u.find("://") == std::string::npos) u = "https://" + u;
    auto* win = window();
    if (!win) return;
    auto l = Gtk::UriLauncher::create(u);
    l->launch(*win, [l](const Glib::RefPtr<Gio::AsyncResult>& r) { try { l->launch_finish(r); } catch (const Glib::Error&) {} });
}

void PasswordsPage::on_trash() {
    if (!m_vault || m_sel.empty()) return;
    const std::string id = m_sel;
    const bool back = m_loaded.trashed;
    const std::string name = m_loaded.title;
    if (dirty() && !back && !on_save()) return;
    const std::string err = back ? pw::verbs::restore(m_journal, m_store, id) : pw::verbs::trash(m_journal, m_store, id);
    if (err.empty()) m_sel.clear();
    after_step(err, back ? "Put back \"" + name + "\"." : "Moved \"" + name + "\" to the Trash (Ctrl+Z puts it back).");
}

void PasswordsPage::on_purge() {
    if (!m_vault || m_sel.empty() || !m_loaded.trashed) return;
    auto dlg = Gtk::AlertDialog::create("Delete \"" + m_loaded.title + "\" for good?");
    dlg->set_detail("The login and its history (old passwords) go. Ctrl+Z still puts the login back while Samson is open.");
    dlg->set_buttons({"Cancel", "Delete for Good"});
    dlg->set_cancel_button(0);
    dlg->set_default_button(0);
    auto* win = window();
    if (!win) return;
    const std::string id = m_sel, name = m_loaded.title;
    dlg->choose(*win, [this, dlg, id, name](const Glib::RefPtr<Gio::AsyncResult>& r) {
        int b = 0;
        try { b = dlg->choose_finish(r); } catch (const Glib::Error&) { return; }
        if (b != 1 || !m_vault) return;
        const std::string err = pw::verbs::purge(m_journal, m_store, id);
        if (err.empty()) m_sel.clear();
        after_step(err, "Deleted \"" + name + "\" for good.");
    });
}

void PasswordsPage::on_import() {
    if (!m_vault || m_running) return;
    if (dirty() && !on_save()) return;
    auto* win = window();
    if (!win) return;
    auto dialog = Gtk::FileDialog::create();
    dialog->set_title("KeePassXC's CSV Export");
    auto f = Gtk::FileFilter::create();
    f->set_name("CSV files");
    f->add_pattern("*.csv");
    auto filters = Gio::ListStore<Gtk::FileFilter>::create();
    filters->append(f);
    dialog->set_filters(filters);
    dialog->open(*win, [this, dialog](const Glib::RefPtr<Gio::AsyncResult>& r) {
        Glib::RefPtr<Gio::File> file;
        try { file = dialog->open_finish(r); } catch (const Glib::Error&) { return; }
        if (!file || !m_vault) return;
        const fs::path csv = file->get_path();
        pw::Vault::ImportResult res;
        std::size_t totp = 0;
        std::string err;
        try {
            auto read = pw::read_keepassxc_csv(csv);
            totp = read.totp;
            err = pw::verbs::import(m_journal, m_store, std::move(read.logins), &res);
        } catch (const std::exception& e) {
            err = e.what();
        }
        if (!err.empty()) { status("Not imported: " + err, "error"); return; }
        if (auto lg = log::get(log::Area::Jobs)) lg->info("passwords: imported {} ({} skipped, {} refused)", res.added, res.skipped, res.refused);
        std::string said = "Imported " + plural(res.added, "login", "logins");
        if (res.skipped) said += ", " + std::to_string(res.skipped) + " already here";
        if (res.refused) said += ", " + std::to_string(res.refused) + " refused (they held Samson's paper code)";
        if (totp) said += " -- " + std::to_string(totp) + " TOTP codes were not brought over";
        after_step("", said + ". Ctrl+Z undoes the import.");
        // The CSV holds every password in the clear.
        auto dlg = Gtk::AlertDialog::create("Delete the CSV now?");
        dlg->set_detail(csv.filename().string() + " holds every password in the clear. Samson has them now, sealed.\n\n"
                        "Delete overwrites it with zeros, then removes it (not to the Trash).");
        dlg->set_buttons({"Keep It", "Delete It"});
        dlg->set_cancel_button(0);
        dlg->set_default_button(1);
        auto* w = window();
        if (!w) return;
        dlg->choose(*w, [this, dlg, csv](const Glib::RefPtr<Gio::AsyncResult>& rr) {
            int b = 0;
            try { b = dlg->choose_finish(rr); } catch (const Glib::Error&) { return; }
            if (b != 1) { status("The CSV was kept -- delete it soon: " + csv.string(), "warning"); return; }
            std::error_code ec;
            const auto n = fs::file_size(csv, ec);
            if (!ec) {
                std::ofstream z(csv, std::ios::binary | std::ios::in | std::ios::out);
                const std::string zeros(4096, '\0');
                for (std::uintmax_t done = 0; z && done < n; done += zeros.size())
                    z.write(zeros.data(), static_cast<std::streamsize>(std::min<std::uintmax_t>(zeros.size(), n - done)));
                z.flush();
            }
            fs::remove(csv, ec);
            status(ec ? "Could not delete the CSV: " + ec.message() : "The CSV was overwritten and deleted.", ec ? "error" : "success");
        });
    });
}

void PasswordsPage::on_context(double x, double y) {
    if (!m_vault || m_running) return;
    auto* row = m_list.get_row_at_y(static_cast<int>(y));
    if (!row) return;
    const std::string id = row->get_name();
    if (id != m_sel || m_new_mode) {
        m_list.select_row(*row);               // picks it (an unsaved change is saved first)
        if (m_sel != id) return;               // refused: the reason is showing
    }
    auto menu = Gio::Menu::create();
    auto copy = Gio::Menu::create();
    if (!m_loaded.password.empty()) copy->append("Copy Password", "pw.copy-password");
    if (!m_loaded.username.empty()) copy->append("Copy User Name", "pw.copy-user");
    if (!m_loaded.url.empty()) copy->append("Open Website", "pw.open-url");
    if (copy->get_n_items()) menu->append_section(copy);
    auto bin = Gio::Menu::create();
    if (m_loaded.trashed) {
        bin->append("Put Back", "pw.restore");
        bin->append("Delete for Good…", "pw.purge");
    } else {
        bin->append("Move to Trash", "pw.trash");
    }
    menu->append_section(bin);
    m_menu.set_menu_model(menu);
    Gdk::Rectangle at(static_cast<int>(x), static_cast<int>(y), 1, 1);
    m_menu.set_pointing_to(at);
    m_menu.popup();
}

bool PasswordsPage::on_link(const Glib::ustring& uri) {
    const std::string u = uri;
    if (u == "samson:ready" || u == "samson:all") {
        // Not here: the label whose link this is is still handling the click,
        // and reload_list() rewrites that label's markup (GTK would use the
        // freed link -- seen as a crash under Xvfb). After the click, then.
        const bool ready = u == "samson:ready";
        Glib::signal_idle().connect_once([this, ready] {
            if (!m_vault) return;
            if (dirty() && !on_save()) return;
            m_ready_only = ready;
            if (m_ready_only && m_show_trash.get_active()) { m_painting = true; m_show_trash.set_active(false); m_painting = false; }
            if (auto lg = log::get(log::Area::Jobs)) lg->info("passwords: {}", m_ready_only ? "showing the ready ones" : "showing all");
            reload_list();
        });
        return true;
    }
    // A site's instructions: the browser.
    auto* win = window();
    if (!win) return true;
    auto l = Gtk::UriLauncher::create(u);
    l->launch(*win, [l](const Glib::RefPtr<Gio::AsyncResult>& r) { try { l->launch_finish(r); } catch (const Glib::Error&) {} });
    return true;
}

// ── s020 CP4: the Keys page's passkey list ──────────────────────────────────
namespace {
bool site_matches(const std::string& host, const std::string& site) {
    if (host.empty() || site.empty()) return false;
    if (host == site) return true;
    return host.size() > site.size() && host.compare(host.size() - site.size() - 1, site.size() + 1, "." + site) == 0;
}
}  // namespace

std::string PasswordsPage::login_for_site(const std::string& site) const {
    if (!m_vault) return "";
    for (auto& l : m_vault->list(false)) {
        const bool hit = site_matches(pw::host_of(l.url), site);
        const std::string t = l.title;
        l.wipe();
        if (hit) return t;
    }
    return "";
}

std::string PasswordsPage::mark_passkey(const std::string& site, const std::string& key_label) {
    if (!m_vault) return "Unlock your passwords first (Ctrl+0).";
    if (dirty() && !on_save()) return "The login being edited could not be saved -- see the Passwords page.";
    for (auto& l : m_vault->list(false)) {
        if (!site_matches(pw::host_of(l.url), site)) { l.wipe(); continue; }
        pw::Login n = l;
        l.wipe();
        n.protection = pw::Protection::Passkey;
        if (std::find(n.keys.begin(), n.keys.end(), key_label) == n.keys.end()) n.keys.push_back(key_label);
        const std::string err = pw::verbs::edit(m_journal, m_store, n);
        const std::string title = n.title;
        n.wipe();
        if (err.empty()) {
            if (auto lg = log::get(log::Area::Jobs)) lg->info("passwords: a login marked passkey (Keys page)");
            reload_list();
        }
        return err.empty() ? "" : err;
    }
    return "No login for " + site + " in Passwords.";
}

// ── undo ────────────────────────────────────────────────────────────────────
void PasswordsPage::undo() {
    if (!m_vault || m_running) return;
    const auto r = m_journal.undo();
    if (!r.done) return;
    m_new_mode = false;
    m_sel = r.selection.empty() ? std::string() : r.selection.front();
    if (!m_store.last_error().empty()) status("Undo could not be written: " + m_store.last_error(), "error");
    else status("Undid: " + r.label, "dim-label");
    if (!m_sel.empty())
        if (auto l = m_vault->get(m_sel); l && l->trashed != m_show_trash.get_active()) m_show_trash.set_active(l->trashed);
    reload_list();
}

void PasswordsPage::redo() {
    if (!m_vault || m_running) return;
    const auto r = m_journal.redo();
    if (!r.done) return;
    m_new_mode = false;
    m_sel = r.selection.empty() ? std::string() : r.selection.front();
    if (!m_store.last_error().empty()) status("Redo could not be written: " + m_store.last_error(), "error");
    else status("Redid: " + r.label, "dim-label");
    reload_list();
}

// ── helpers ─────────────────────────────────────────────────────────────────
void PasswordsPage::status(const std::string& text, const char* css) { widgets::show_status(m_status, text, css); }

void PasswordsPage::update_buttons() {
    const bool open = static_cast<bool>(m_vault);
    m_unlock.set_visible(!open);
    m_lock.set_visible(open);
    m_unlock.set_sensitive(!m_running);
    m_lock.set_sensitive(!m_running);
    m_search.set_sensitive(open);
    m_show_trash.set_sensitive(open);
    m_new.set_sensitive(open && !m_running);
    m_import.set_sensitive(open && !m_running);
    const bool picked = open && !m_sel.empty();
    const bool in_trash = picked && m_loaded.trashed;
    m_copy.set_sensitive(picked && !m_loaded.password.empty());
    m_trash.set_sensitive(picked);
    m_trash.set_tool(in_trash ? "edit-undo-symbolic" : "user-trash-symbolic", in_trash ? "Put Back" : "Trash",
                     in_trash ? "Put Back -- out of the Trash" : "Move to Trash (Ctrl+Z puts it back)");
    m_purge.set_visible(in_trash);
    const bool d = dirty();
    m_save.set_sensitive(d);
    m_revert.set_sensitive(d || m_new_mode);
    const bool editing = open && (m_new_mode || !m_sel.empty());   // s021: nothing picked -> no Save / Revert
    m_save.set_visible(editing);
    m_revert.set_visible(editing);
    m_open_url.set_sensitive(!std::string(m_url.get_text()).empty());
    if (open != m_was_open) {
        m_was_open = open;
        if (m_host.changed) m_host.changed();
    }
}

std::string PasswordsPage::summary() const {
    if (!m_vault) return "Locked";
    const auto n = m_vault->counts();
    return "Unlocked -- " + plural(n.logins, "login", "logins") + ", " + std::to_string(n.with_key + n.passkey) + " on YubiKeys";
}

Gtk::Window* PasswordsPage::window() { return dynamic_cast<Gtk::Window*>(get_root()); }

InfoView PasswordsPage::info() const {
    InfoView v;
    v.empty = !m_vault ? "Your passwords are locked -- Unlock… with the YubiKey."
              : m_new_mode ? "A new login -- Save keeps it."
                           : "Pick a login.";
    if (m_new_mode) return v;
    if (!m_vault || m_sel.empty()) return v;
    const auto& l = m_loaded;
    v.icon = prot_icon(l.protection);
    v.title = l.title.empty() ? host_of(l.url) : l.title;
    v.subtitle = pw::describe(l.protection);
    if (!l.username.empty()) v.rows.push_back({"User name", l.username});
    if (!l.url.empty()) v.rows.push_back({"Website", host_of(l.url)});
    if (!l.group.empty()) v.rows.push_back({"Group", l.group});
    std::string keys;
    for (const auto& k : l.keys) keys += (keys.empty() ? "" : ", ") + k;
    v.rows.push_back({"YubiKeys", keys.empty() ? "none registered" : keys});
    v.rows.push_back({"Recovery codes", l.recovery.empty() ? "none saved" : "saved (sealed)"});
    if (const auto site = pw::Directory::builtin().find(l.url))
        v.rows.push_back({"Security key", std::string(site->takes_key ? "the site takes one" : "not listed for this site") + " (2fa.directory)"});
    v.rows.push_back({"Changed", when(l.modified)});
    v.rows.push_back({"Created", when(l.created)});
    if (l.trashed) v.rows.push_back({"In the Trash", "since " + when(l.trashed_at)});
    const std::string a = advice(l);
    v.note = a.empty() ? "Well guarded: both YubiKeys, and the site's recovery codes kept here." : a;
    return v;
}

}  // namespace samson
