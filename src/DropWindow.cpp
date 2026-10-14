#include "DropWindow.hpp"

#include "hot/Hot.hpp"
#include "originals/Originals.hpp"
#include "Log.hpp"
#include "vault/Keyring.hpp"
#include "vault/Seal.hpp"
#include "widgets/Widgets.hpp"

#include <cstring>

namespace samson {

namespace fs = std::filesystem;
namespace v = samson::vault;

namespace {
std::string tilde(const fs::path& p) {
    const char* h = std::getenv("HOME");
    const std::string s = p.string();
    if (h && *h && s.rfind(h, 0) == 0) return "~" + s.substr(std::strlen(h));
    return s;
}
}  // namespace

DropWindow::DropWindow() {
    set_name("drop.window");
    set_title("Drop to Seal");
    set_icon_name("samson-logo");
    set_default_size(400, 500);

    m_box.set_margin(14);
    set_child(m_box);

    // The drop area: a dashed card, the logo, two lines of words.
    m_area.set_name("drop.area");
    m_area.add_css_class("samson-drop");
    m_area.set_size_request(-1, 180);
    m_area.set_valign(Gtk::Align::FILL);
    m_icon.set_from_icon_name("samson-logo");
    m_icon.set_pixel_size(64);
    m_icon.set_margin_top(18);
    m_title.set_markup("<big><b>Drop files or folders here</b></big>");
    m_hint.set_text("Sealed to both YubiKeys + paper into ~/Samson/sealed.\n"
                    "The originals move to ~/Samson/seal-done.");
    m_hint.set_justify(Gtk::Justification::CENTER);
    m_hint.add_css_class("dim-label");
    m_hint.set_margin_bottom(18);
    m_hint.set_margin_start(12);
    m_hint.set_margin_end(12);
    m_hint.set_wrap(true);
    m_area.append(m_icon);
    m_area.append(m_title);
    m_area.append(m_hint);
    m_box.append(m_area);

    m_busy.set_name("drop.status");
    m_busy.set_xalign(0.0f);
    m_busy.set_wrap(true);
    m_busy.set_text("No PIN needed -- sealing uses only the public keys.");
    m_busy.add_css_class("dim-label");
    m_box.append(m_busy);

    m_list.set_name("drop.list");
    m_list.set_selection_mode(Gtk::SelectionMode::NONE);
    m_list.add_css_class("boxed-list");
    m_scroll.set_child(m_list);
    m_scroll.set_vexpand(true);
    m_scroll.set_min_content_height(140);
    m_scroll.set_policy(Gtk::PolicyType::NEVER, Gtk::PolicyType::AUTOMATIC);
    m_scroll.set_visible(false);
    m_box.append(m_scroll);

    m_show.set_name("drop.show");
    m_show.set_label("Show Sealed Folder");
    m_show.signal_clicked().connect([this] {
        const auto p = hot::default_paths();
        auto launcher = Gtk::FileLauncher::create(Gio::File::create_for_path(p.sealed.string()));
        launcher->launch(*this, [launcher](const Glib::RefPtr<Gio::AsyncResult>& r) {
            try { launcher->launch_finish(r); } catch (const Glib::Error&) {}
        });
    });
    auto spacer = Gtk::make_managed<Gtk::Box>();
    spacer->set_hexpand(true);
    m_bar.append(*spacer);
    m_bar.append(m_show);
    m_box.append(m_bar);

    auto css = Gtk::CssProvider::create();
    css->load_from_data(
        ".samson-drop { border: 2px dashed alpha(currentColor, 0.35); border-radius: 14px; }"
        ".samson-drop.hover { border-color: #3584e4; background: alpha(#3584e4, 0.12); }");
    Gtk::StyleContext::add_provider_for_display(get_display(), css, GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);

    // The whole window takes the drop (the card lights up), so a near miss
    // still counts.
    auto target = Gtk::DropTarget::create(GDK_TYPE_FILE_LIST, Gdk::DragAction::COPY | Gdk::DragAction::MOVE);
    target->signal_enter().connect([this](double, double) {
        m_area.add_css_class("hover");
        return Gdk::DragAction::COPY;
    }, false);
    target->signal_leave().connect([this] { m_area.remove_css_class("hover"); });
    target->signal_drop().connect([this](const Glib::ValueBase& value, double, double) {
        m_area.remove_css_class("hover");
        if (G_VALUE_HOLDS(value.gobj(), GDK_TYPE_FILE_LIST)) {
            std::vector<fs::path> paths;
            auto* list = static_cast<GSList*>(g_value_get_boxed(value.gobj()));
            for (GSList* l = list; l; l = l->next)
                if (char* p = g_file_get_path(G_FILE(l->data))) { paths.emplace_back(p); g_free(p); }
            seal_paths(paths);
            return true;
        }
        return false;
    }, false);
    add_controller(target);

    // Ctrl+W closes it, as in GNOME's own windows.
    auto keys = Gtk::EventControllerKey::create();
    keys->signal_key_pressed().connect([this](guint key, guint, Gdk::ModifierType mods) {
        if ((key == GDK_KEY_w || key == GDK_KEY_W) && (mods & Gdk::ModifierType::CONTROL_MASK) == Gdk::ModifierType::CONTROL_MASK) {
            close();
            return true;
        }
        return false;
    }, false);
    add_controller(keys);

    m_dispatch.connect(sigc::mem_fun(*this, &DropWindow::on_lines));
}

DropWindow::~DropWindow() {
    {
        std::lock_guard<std::mutex> g(m_mx);
        m_closing = true;
        m_queue.clear();
    }
    if (m_thread.joinable()) m_thread.join();   // waits for the item in hand: never half a seal
}

void DropWindow::seal_paths(const std::vector<fs::path>& paths) {
    if (paths.empty()) return;
    std::lock_guard<std::mutex> g(m_mx);
    if (m_closing) return;
    m_queue.push_back(paths);
    if (m_running) return;
    m_running = true;
    if (m_thread.joinable()) m_thread.join();      // the last one finished; reap it
    auto first = m_queue.front();
    m_queue.pop_front();
    m_busy.set_text("Sealing…");
    m_told = false;
    m_thread = std::thread(&DropWindow::worker, this, std::move(first));
}

void DropWindow::worker(std::vector<fs::path> paths) {
    auto push = [this](bool ok, std::string text) {
        { std::lock_guard<std::mutex> g(m_mx); m_lines.push_back({ok, std::move(text)}); }
        m_dispatch.emit();
    };
    for (;;) {
        const auto hp = originals::paths_now();   // s015: the originals container, open or locked
        std::vector<v::Recipient> rs;
        try {
            rs = v::Keyring::load(v::Keyring::default_path()).recipients();
            v::check_policy(rs);
            hot::ensure(hp);
        } catch (const std::exception& e) {
            push(false, std::string("Your keys are not set up for sealing yet: ") + e.what());
            rs.clear();
        }
        for (const auto& in0 : paths) {
            if (rs.empty()) break;
            { std::lock_guard<std::mutex> g(m_mx); if (m_closing) return; }
            std::error_code ec;
            const fs::path in = fs::absolute(in0, ec).lexically_normal();
            const std::string name = in.filename().string();
            if (hot::inside_root(in, hp)) { push(false, name + " -- already in ~/Samson, left alone"); continue; }
            if (!hp.box.empty() && !hp.locked &&
                (hot::inside_root(in, hot::paths_at(hp.done)) || hot::inside_root(in, hot::paths_at(hp.trash)))) {
                push(false, name + " -- a kept original, already sealed");
                continue;
            }
            const auto st = fs::symlink_status(in, ec);
            if (ec || !(fs::is_regular_file(st) || fs::is_directory(st))) { push(false, name + " -- not a file or folder"); continue; }
            if (fs::is_regular_file(st) && in.extension() == ".smsn") { push(false, name + " -- already sealed"); continue; }
            const auto r = hot::process(in, hp, rs, "drop");
            if (r.ok) push(true, r.out.filename().string() + (r.waits ? "  (checked; the original waits until " + originals::box_name(hp) + " is open)"
                                                              : hp.box.empty() ? std::string("  (checked; original in seal-done)")
                                                                               : "  (checked; original in " + originals::box_name(hp) + ")"));
            else push(false, name + " -- " + r.why);
        }
        std::lock_guard<std::mutex> g(m_mx);
        if (m_closing || m_queue.empty()) { m_running = false; break; }
        paths = std::move(m_queue.front());
        m_queue.pop_front();
    }
    m_dispatch.emit();
}

void DropWindow::on_lines() {
    std::deque<Line> lines;
    bool running;
    {
        std::lock_guard<std::mutex> g(m_mx);
        lines.swap(m_lines);
        running = m_running;
    }
    for (const auto& l : lines) add_line(l);
    if (!running && !m_told) {
        m_told = true;
        std::string s = m_done ? "Sealed " + std::to_string(m_done) + (m_done == 1 ? " item" : " items") + " into " + tilde(hot::default_paths().sealed) : std::string();
        if (m_bad) s += std::string(s.empty() ? "" : "; ") + std::to_string(m_bad) + " not sealed (see the list)";
        if (s.empty()) s = "Nothing sealed.";
        m_busy.set_text(s + ".");
        if (auto lg = log::get(log::Area::App))
            lg->info("drop window: {} sealed, {} not", m_done, m_bad);   // counts only, no names
    }
}

void DropWindow::add_line(const Line& l) {
    (l.ok ? m_done : m_bad)++;
    auto lab = Gtk::make_managed<Gtk::Label>();
    lab->set_xalign(0.0f);
    lab->set_wrap(true);
    lab->set_margin(6);
    if (l.ok) lab->set_markup(widgets::ok_mark() + Glib::Markup::escape_text(l.text));
    else lab->set_markup("<span foreground='#e01b24' weight='bold'>✗</span> " + Glib::Markup::escape_text(l.text));
    m_list.append(*lab);
    m_scroll.set_visible(true);
}

}  // namespace samson
