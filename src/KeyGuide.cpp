#include "KeyGuide.hpp"
#include "Log.hpp"
#include "Registry.hpp"
#include "vault/Error.hpp"
#include "vault/Keys.hpp"

#include <gtkmm/box.h>
#include <gtkmm/headerbar.h>
#include <gtkmm/image.h>
#include <glibmm/markup.h>

#include <cctype>
#include <cstring>
#include <ctime>

namespace samson {

namespace v = samson::vault;
namespace piv = samson::vault::piv;
namespace p11 = samson::vault::pkcs11;

namespace {
std::string today() {
    std::time_t t = std::time(nullptr);
    char b[16];
    std::strftime(b, sizeof b, "%Y-%m-%d", std::localtime(&t));
    return b;
}
std::string esc(const std::string& s) { return Glib::Markup::escape_text(s); }
Gtk::Label* para(const std::string& markup, bool dim = false) {
    auto l = Gtk::make_managed<Gtk::Label>();
    l->set_markup(markup);
    l->set_xalign(0.0f);
    l->set_wrap(true);
    l->set_max_width_chars(64);
    if (dim) l->add_css_class("dim-label");
    return l;
}
Gtk::Box* page() {
    auto b = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 10);
    b->set_margin(18);
    return b;
}
Gtk::Box* button_row() {
    auto b = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 8);
    b->set_halign(Gtk::Align::END);
    b->set_margin_top(8);
    b->set_vexpand(true);
    b->set_valign(Gtk::Align::END);
    return b;
}
// Take an entry's text as a Secret and clear the entry.
v::Secret take(widgets::PasswordEntry& e) {
    std::string s = e.get_text();
    e.set_text("");
    v::Secret out(reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
    std::fill(s.begin(), s.end(), '\0');
    return out;
}
bool same(const v::Secret& a, const v::Secret& b) {
    return a.size() == b.size() && std::memcmp(a.data(), b.data(), a.size()) == 0;
}
v::Secret lit(const char* s) { return v::Secret(reinterpret_cast<const std::uint8_t*>(s), std::strlen(s)); }

// What a key needs, in plain words, and whether the guide can set it up.
struct Verdict { std::string line; bool usable; bool add_existing; bool set_up; };
Verdict judge(const piv::Status& s, const v::Keyring& ring) {
    if (s.slot9d_used == piv::Tri::Unknown)
        return {"Its firmware is too old for Samson to read -- set it up from a terminal.", false, false, false};
    if (s.slot9d_used == piv::Tri::Yes) {
        if (!s.slot9d_key) return {"Slot 9d holds a key Samson cannot use (not P-256). Samson never overwrites it.",
                                   false, false, false};
        if (const auto* e = ring.find(*s.slot9d_key))
            return {"Set up -- in the keyring as “" + e->label + "”.", false, false, true};
        return {"Has a Samson key that is not in the keyring -- Samson can check it and add it.", true, true, false};
    }
    std::vector<std::string> todo;
    if (s.pin_default == piv::Tri::Yes) todo.push_back("PIN");
    if (s.puk_default == piv::Tri::Yes) todo.push_back("PUK");
    if (s.mgm_default == piv::Tri::Yes) todo.push_back("management key");
    std::string l = "Ready to set up.";
    if (!todo.empty()) {
        l += " Still factory: ";
        for (std::size_t i = 0; i < todo.size(); ++i) l += (i ? (i + 1 == todo.size() ? " and " : ", ") : "") + todo[i];
        l += " -- the guide replaces them.";
    }
    return {l, true, false, false};
}
}  // namespace

KeyGuide::KeyGuide(Gtk::Window& parent, std::shared_ptr<p11::Module> mod)
    : m_mod(std::move(mod)),
      m_pages("guide.pages"),
      m_pick_note("guide.pick.note"),
      m_keys("guide.keys"),
      m_name("guide.name"),
      m_refresh("guide.refresh"),
      m_pick_next("guide.pick.next"),
      m_pin_text("guide.pin.text"),
      m_pin1("guide.pin1"),
      m_pin2("guide.pin2"),
      m_pin_error("guide.pin.error"),
      m_pin_next("guide.pin.next"),
      m_puk1("guide.puk1"),
      m_puk2("guide.puk2"),
      m_puk_error("guide.puk.error"),
      m_puk_next("guide.puk.next"),
      m_mgm_entry("guide.mgm"),
      m_mgm_error("guide.mgm.error"),
      m_mgm_next("guide.mgm.next"),
      m_make_text("guide.make.text"),
      m_steps("guide.steps"),
      m_touch("guide.touch"),
      m_make("guide.make"),
      m_make_back("guide.make.back"),
      m_done_text("guide.done.text"),
      m_close("guide.close") {
    set_name("guide.window");
    registry::add("guide.window", this);
    set_title("Set Up a YubiKey");
    set_transient_for(parent);
    set_modal(true);
    set_hide_on_close(true);
    set_default_size(560, 520);
    auto hb = Gtk::make_managed<Gtk::HeaderBar>();
    set_titlebar(*hb);
    build_pages();
    set_child(m_pages);
    m_dispatch.connect(sigc::mem_fun(*this, &KeyGuide::on_events));
    signal_close_request().connect([this] {
        if (m_busy) return true;          // the YubiKey is mid-step: wait for it
        close_guide();
        return true;
    }, false);
}

KeyGuide::~KeyGuide() {
    if (m_worker.joinable()) m_worker.join();
    registry::remove(this);
}

void KeyGuide::build_pages() {
    // ── pick ──
    auto p = page();
    p->append(*para("<b>Which YubiKey?</b>"));
    p->append(*para("Plug in the YubiKey to set up. Samson reads what it needs -- nothing is changed until you "
                    "press Make the Key.", true));
    m_keys.set_selection_mode(Gtk::SelectionMode::SINGLE);
    m_keys.add_css_class("boxed-list");
    m_keys.signal_row_selected().connect([this](Gtk::ListBoxRow* r) {
        m_pick = r ? r->get_index() : -1;
        const auto* s = chosen();
        if (s && (m_name.get_text().empty() || m_name.get_text().raw().rfind("YubiKey ", 0) == 0))
            m_name.set_text("YubiKey " + std::to_string(s->serial));
        on_pick_continue();   // just re-evaluates the button (does not advance) -- see below
    });
    p->append(m_keys);
    m_pick_note.set_xalign(0.0f);
    m_pick_note.set_wrap(true);
    p->append(m_pick_note);
    auto nm = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 8);
    nm->append(*para("Name"));
    m_name.set_hexpand(true);
    m_name.set_placeholder_text("5C NFC, 5Ci, ...");
    nm->append(m_name);
    p->append(*nm);
    m_practice.set_label("Practice run -- a spare slot; slot 9d and the keyring are left alone");
    m_practice.set_name("guide.practice");
    m_practice.signal_toggled().connect([this] { on_pick_continue(); });
    p->append(m_practice);
    auto b = button_row();
    m_refresh.set_label("Refresh");
    m_refresh.signal_clicked().connect(sigc::mem_fun(*this, &KeyGuide::rescan));
    m_pick_next.set_label("Continue");
    m_pick_next.add_css_class("suggested-action");
    m_pick_next.signal_clicked().connect([this] {
        const auto* s = chosen();
        if (!s || !m_pick_next.get_sensitive()) return;
        // PIN page: a new PIN for a factory key, else the PIN.
        const bool fresh = s->pin_default == piv::Tri::Yes;
        m_pin_text.set_markup(fresh ? "<b>Choose a PIN</b>\nThis YubiKey still has the factory PIN (123456). Pick "
                                      "your own, 6 to 8 characters. You type it each time you unlock Samson; 3 wrong "
                                      "in a row lock the YubiKey's smart card."
                                    : "<b>PIN</b>\nThe PIN for YubiKey " + std::to_string(s->serial) + ".");
        m_pin2.set_visible(fresh);
        m_pin1.property_placeholder_text() = Glib::ustring(fresh ? "new PIN" : "PIN");
        m_pin_error.set_visible(false);
        m_pages.set_visible_child("pin");
        set_default_widget(m_pin_next);
        m_pin1.grab_focus();
    });
    b->append(m_refresh);
    b->append(m_pick_next);
    p->append(*b);
    m_pages.add(*p, "pick");

    // ── pin ──
    p = page();
    m_pin_text.set_xalign(0.0f);
    m_pin_text.set_wrap(true);
    m_pin_text.set_max_width_chars(64);
    p->append(m_pin_text);
    for (auto* e : {&m_pin1, &m_pin2}) {
        e->set_show_peek_icon(true);
        e->property_activates_default() = true;
        p->append(*e);
    }
    m_pin2.property_placeholder_text() = Glib::ustring("the new PIN again");
    m_pin_error.set_xalign(0.0f);
    m_pin_error.set_wrap(true);
    m_pin_error.add_css_class("error");
    p->append(m_pin_error);
    b = button_row();
    auto back = Gtk::make_managed<Gtk::Button>("Back");
    back->signal_clicked().connect([this] { m_pin1.set_text(""); m_pin2.set_text(""); m_pages.set_visible_child("pick"); });
    m_pin_next.set_label("Continue");
    m_pin_next.add_css_class("suggested-action");
    m_pin_next.signal_clicked().connect(sigc::mem_fun(*this, &KeyGuide::on_pin_continue));
    b->append(*back);
    b->append(m_pin_next);
    p->append(*b);
    m_pages.add(*p, "pin");

    // ── puk ──
    p = page();
    p->append(*para("<b>Choose a PUK</b>\nThe PUK unlocks the PIN after 3 wrong tries. This YubiKey still has the "
                    "factory one (12345678). Pick your own, 6 to 8 characters, and keep it with the paper key."));
    for (auto* e : {&m_puk1, &m_puk2}) {
        e->set_show_peek_icon(true);
        e->property_activates_default() = true;
        p->append(*e);
    }
    m_puk1.property_placeholder_text() = Glib::ustring("new PUK");
    m_puk2.property_placeholder_text() = Glib::ustring("the new PUK again");
    m_puk_error.set_xalign(0.0f);
    m_puk_error.add_css_class("error");
    p->append(m_puk_error);
    b = button_row();
    back = Gtk::make_managed<Gtk::Button>("Back");
    back->signal_clicked().connect([this] { m_puk1.set_text(""); m_puk2.set_text(""); m_pages.set_visible_child("pin"); });
    m_puk_next.set_label("Continue");
    m_puk_next.add_css_class("suggested-action");
    m_puk_next.signal_clicked().connect(sigc::mem_fun(*this, &KeyGuide::on_puk_continue));
    b->append(*back);
    b->append(m_puk_next);
    p->append(*b);
    m_pages.add(*p, "puk");

    // ── mgm ──
    p = page();
    p->append(*para("<b>Management key</b>\nThis YubiKey's management key was set by hand, and Samson cannot find it "
                    "on the key. Type it (48 hex digits) and Samson replaces it with a random one kept on the "
                    "YubiKey behind your PIN -- you will not need it again."));
    m_mgm_entry.set_show_peek_icon(true);
    m_mgm_entry.add_css_class("monospace");
    m_mgm_entry.property_activates_default() = true;
    p->append(m_mgm_entry);
    m_mgm_error.set_xalign(0.0f);
    m_mgm_error.add_css_class("error");
    p->append(m_mgm_error);
    b = button_row();
    back = Gtk::make_managed<Gtk::Button>("Cancel");
    back->signal_clicked().connect(sigc::mem_fun(*this, &KeyGuide::close_guide));
    m_mgm_next.set_label("Continue");
    m_mgm_next.add_css_class("suggested-action");
    m_mgm_next.signal_clicked().connect(sigc::mem_fun(*this, &KeyGuide::on_mgm_continue));
    b->append(*back);
    b->append(m_mgm_next);
    p->append(*b);
    m_pages.add(*p, "mgm");

    // ── make ──
    p = page();
    m_make_text.set_xalign(0.0f);
    m_make_text.set_wrap(true);
    m_make_text.set_max_width_chars(64);
    p->append(m_make_text);
    m_steps.set_orientation(Gtk::Orientation::VERTICAL);
    m_steps.set_spacing(4);
    m_steps.set_margin_top(6);
    p->append(m_steps);
    m_touch.set_markup("<b>Touch the YubiKey now -- it is blinking.</b>");
    m_touch.set_xalign(0.0f);
    m_touch.set_visible(false);
    p->append(m_touch);
    b = button_row();
    m_make_back.set_label("Back");
    m_make_back.signal_clicked().connect([this] { m_pages.set_visible_child("pick"); rescan(); });
    m_make.add_css_class("suggested-action");
    m_make.signal_clicked().connect(sigc::mem_fun(*this, &KeyGuide::run));
    b->append(m_make_back);
    b->append(m_make);
    p->append(*b);
    m_pages.add(*p, "make");

    // ── done ──
    p = page();
    m_done_text.set_xalign(0.0f);
    m_done_text.set_wrap(true);
    m_done_text.set_max_width_chars(64);
    p->append(m_done_text);
    b = button_row();
    m_close.set_label("Close");
    m_close.add_css_class("suggested-action");
    m_close.signal_clicked().connect(sigc::mem_fun(*this, &KeyGuide::close_guide));
    b->append(m_close);
    p->append(*b);
    m_pages.add(*p, "done");
}

void KeyGuide::start(const v::Keyring& ring, std::function<void(v::KeyEntry)> on_done) {
    m_ring = ring;
    m_on_done = std::move(on_done);
    m_practice.set_active(false);
    m_name.set_text("");
    m_pages.set_visible_child("pick");
    present();
    rescan();
}

const piv::Status* KeyGuide::chosen() const {
    return m_pick >= 0 && m_pick < static_cast<int>(m_found.size()) ? &m_found[m_pick] : nullptr;
}

void KeyGuide::rescan() {
    while (auto* c = m_keys.get_first_child()) m_keys.remove(*c);
    m_found.clear();
    m_pick = -1;
    std::string err;
    try {
        if (!m_lib) m_lib = piv::Library::load();
        m_found = m_lib->scan();
    } catch (const std::exception& e) { err = e.what(); }
    for (const auto& s : m_found) {
        const Verdict vd = judge(s, m_ring);
        auto row = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 10);
        row->set_margin(8);
        auto icon = Gtk::make_managed<Gtk::Image>();
        icon->set_from_icon_name("auth-smartcard-symbolic");
        auto text = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 2);
        auto name = Gtk::make_managed<Gtk::Label>();
        name->set_xalign(0.0f);
        name->set_markup("<b>YubiKey " + std::to_string(s.serial) + "</b>   <span size='small'>firmware " +
                         esc(s.firmware) + "</span>");
        auto line = Gtk::make_managed<Gtk::Label>();
        line->set_xalign(0.0f);
        line->set_wrap(true);
        if (vd.set_up) line->set_markup(widgets::ok_mark() + esc(vd.line));
        else line->set_text(vd.line);
        if (!vd.usable && !vd.set_up) line->add_css_class("dim-label");
        text->append(*name);
        text->append(*line);
        row->append(*icon);
        row->append(*text);
        m_keys.append(*row);
    }
    m_keys.set_visible(!m_found.empty());
    if (!err.empty()) m_pick_note.set_text(err);
    else if (m_found.empty()) m_pick_note.set_text("No YubiKey is plugged in. Plug one in and press Refresh.");
    else m_pick_note.set_text("");
    if (m_found.size() == 1) m_keys.select_row(*m_keys.get_row_at_index(0));
    on_pick_continue();
}

// Called on selection / Practice changes: decides whether Continue is open
// and what the note under the list says. (The button's own handler moves on.)
void KeyGuide::on_pick_continue() {
    const auto* s = chosen();
    bool ok = false;
    if (s) {
        const Verdict vd = judge(*s, m_ring);
        const bool practice = m_practice.get_active();
        // Practice works on any key whose firmware Samson can read.
        ok = practice ? s->slot9d_used != piv::Tri::Unknown : vd.usable;
        m_mode = !practice && vd.add_existing ? Mode::AddExisting : Mode::Make;
        if (!ok && vd.set_up)
            m_pick_note.set_text("This one is already set up. Tick Practice run to try the steps on it safely.");
        else if (ok) m_pick_note.set_text("");
    }
    m_pick_next.set_sensitive(ok);
}

void KeyGuide::on_pin_continue() {
    const auto* s = chosen();
    if (!s) return;
    if (s->pin_default == piv::Tri::Yes) {
        v::Secret a = take(m_pin1), b = take(m_pin2);
        if (!same(a, b)) { m_pin_error.set_text("The two PINs differ. Type them again."); m_pin_error.set_visible(true); m_pin1.grab_focus(); return; }
        if (a.size() < 6 || a.size() > 8) { m_pin_error.set_text("A PIN is 6 to 8 characters."); m_pin_error.set_visible(true); m_pin1.grab_focus(); return; }
        if (same(a, lit(piv::kFactoryPin))) { m_pin_error.set_text("That is the factory PIN -- pick your own."); m_pin_error.set_visible(true); m_pin1.grab_focus(); return; }
        m_new_pin = std::move(a);
        m_pin = v::Secret();
    } else {
        v::Secret a = take(m_pin1);
        if (a.size() == 0) return;
        m_pin = std::move(a);
        m_new_pin = v::Secret();
    }
    m_pin_error.set_visible(false);
    if (s->puk_default == piv::Tri::Yes) {
        m_puk_error.set_visible(false);
        m_pages.set_visible_child("puk");
        set_default_widget(m_puk_next);
        m_puk1.grab_focus();
    } else {
        m_new_puk = v::Secret();
        show_make();
    }
}

void KeyGuide::on_puk_continue() {
    v::Secret a = take(m_puk1), b = take(m_puk2);
    if (!same(a, b)) { m_puk_error.set_text("The two PUKs differ. Type them again."); m_puk_error.set_visible(true); m_puk1.grab_focus(); return; }
    if (a.size() < 6 || a.size() > 8) { m_puk_error.set_text("A PUK is 6 to 8 characters."); m_puk_error.set_visible(true); m_puk1.grab_focus(); return; }
    if (same(a, lit(piv::kFactoryPuk))) { m_puk_error.set_text("That is the factory PUK -- pick your own."); m_puk_error.set_visible(true); m_puk1.grab_focus(); return; }
    m_new_puk = std::move(a);
    show_make();
}

void KeyGuide::on_mgm_continue() {
    v::Secret raw = take(m_mgm_entry);
    std::string h;
    for (std::size_t i = 0; i < raw.size(); ++i)
        if (std::isxdigit(raw.data()[i])) h += static_cast<char>(raw.data()[i]);
    if (h.size() != 48 && h.size() != 32 && h.size() != 64) {
        std::fill(h.begin(), h.end(), '\0');
        m_mgm_error.set_text("That is not 48 hex digits.");
        return;
    }
    v::Secret k(h.size() / 2);
    for (std::size_t i = 0; i < k.size(); ++i) k.data()[i] = static_cast<std::uint8_t>(std::stoi(h.substr(i * 2, 2), nullptr, 16));
    std::fill(h.begin(), h.end(), '\0');
    m_mgm = std::move(k);
    m_mgm_error.set_text("");
    show_make();
    run();   // they have pressed Make already; carry on
}

void KeyGuide::show_make() {
    const auto* s = chosen();
    if (!s) return;
    const bool practice = m_practice.get_active();
    std::string t;
    if (practice) {
        t = "<b>Practice run</b>\nSamson does every step in a spare slot (retired slot 20) of YubiKey " +
            std::to_string(s->serial) + ". Slot 9d and the keyring are not touched. A test key stays in that "
            "spare slot; it is harmless.";
    } else if (m_mode == Mode::AddExisting) {
        t = "<b>Check and add</b>\nSamson checks that YubiKey " + std::to_string(s->serial) +
            " can open what is sealed to its key, then adds it to the keyring.";
    } else {
        t = "<b>Make the key</b>\nSamson will make the Samson key ON YubiKey " + std::to_string(s->serial) +
            ". It never leaves the YubiKey. Touch the YubiKey when it blinks.";
    }
    std::string plan = "\n";
    if (m_new_pin.size()) plan += "\n•  replace the factory PIN with yours";
    if (m_new_puk.size()) plan += "\n•  replace the factory PUK with yours";
    plan += "\n•  the management key: kept on the YubiKey behind your PIN";
    if (m_mode == Mode::Make) plan += practice ? "\n•  make a test key in the spare slot" : "\n•  make the key in slot 9d";
    plan += "\n•  check the YubiKey opens what is sealed to it";
    if (!practice) plan += "\n•  add it to the keyring (Ctrl+Z on the Keys page takes it out)";
    if (m_new_pin.size() || m_new_puk.size())
        plan += "\n\n<span size='small'>A new PIN or PUK cannot be undone by Samson -- remember them.</span>";
    m_make_text.set_markup(t + plan);
    while (auto* c = m_steps.get_first_child()) m_steps.remove(*c);
    m_touch.set_visible(false);
    m_make.set_label(practice ? "Run Practice" : m_mode == Mode::AddExisting ? "Check and Add" : "Make the Key");
    m_make.set_sensitive(true);
    m_make_back.set_sensitive(true);
    m_pages.set_visible_child("make");
    set_default_widget(m_make);
}

void KeyGuide::step_line(const std::string& text, bool ok) {
    auto l = Gtk::make_managed<Gtk::Label>();
    l->set_xalign(0.0f);
    l->set_wrap(true);
    if (ok) l->set_markup(widgets::ok_mark() + esc(text));
    else { l->set_text("✗ " + text); l->add_css_class("error"); }
    m_steps.append(*l);
}

void KeyGuide::run() {
    const auto* s = chosen();
    if (!s || m_busy) return;
    if (m_worker.joinable()) m_worker.join();
    std::string label = m_name.get_text();
    while (!label.empty() && label.back() == ' ') label.pop_back();
    if (label.empty()) label = "YubiKey " + std::to_string(s->serial);
    m_busy = true;
    m_make.set_sensitive(false);
    m_make_back.set_sensitive(false);
    while (auto* c = m_steps.get_first_child()) m_steps.remove(*c);
    if (auto lg = log::get(log::Area::Keys))
        lg->info("guide: {} {}{}", m_mode == Mode::Make ? "make" : "add", s->serial, m_practice.get_active() ? " (practice)" : "");
    m_worker = std::thread(&KeyGuide::work, this, s->serial, label, m_practice.get_active(), m_mode,
                           std::move(m_pin), std::move(m_new_pin), std::move(m_new_puk), std::move(m_mgm));
    m_pin = v::Secret(); m_new_pin = v::Secret(); m_new_puk = v::Secret(); m_mgm = v::Secret();
}

void KeyGuide::post(Event e) {
    { std::lock_guard<std::mutex> g(m_mx); m_events.push_back(std::move(e)); }
    m_dispatch.emit();
}

// The worker. Same order as `samson-cli keys setup`. Reads the key's state
// afresh, so a retry after a failure never repeats a step already done (a
// PIN changed on the first try is just checked on the second).
void KeyGuide::work(std::uint32_t serial, std::string label, bool practice, Mode mode, v::Secret pin,
                    v::Secret new_pin, v::Secret new_puk, v::Secret mgm) {
    using T = Event::T;
    const std::uint8_t slot = practice ? piv::kSlotTest : piv::kSlotSamson;
    try {
        auto st = m_lib->find(serial);
        if (!st) throw v::Error(v::Errc::Token, "YubiKey " + std::to_string(serial) + " is no longer plugged in");
        // A retry after the key was made (a later step failed): check and add
        // THAT key -- slot 9d is never made twice.
        if (!practice && mode == Mode::Make && st->slot9d_used == piv::Tri::Yes) {
            if (!st->slot9d_key) throw v::Error(v::Errc::Token, "slot 9d holds a key Samson cannot use");
            mode = Mode::AddExisting;
        }
        auto ses = piv::Session::open(m_lib, serial);
        if (st->pin_default == piv::Tri::Yes) {
            if (!new_pin.size()) throw v::Error(v::Errc::Pin, "the PIN is still the factory one -- go back and choose one");
            ses->change_pin(lit(piv::kFactoryPin), new_pin);
            pin = std::move(new_pin);
            post({T::Step, "PIN changed to yours", {}});
        } else if (new_pin.size() && !pin.size()) {
            pin = std::move(new_pin);   // a retry: the first try already changed it
        }
        // Never send an empty PIN: it would cost one of the 3 tries.
        if (!pin.size()) throw v::Error(v::Errc::Pin, "Type the PIN to try again.");
        ses->verify_pin(pin);
        post({T::Step, "PIN accepted", {}});
        if (st->puk_default == piv::Tri::Yes && new_puk.size()) {
            ses->change_puk(lit(piv::kFactoryPuk), new_puk);
            post({T::Step, "PUK changed to yours", {}});
        }
        auto how = ses->authenticate(mgm.size() ? &mgm : nullptr);
        if (how == piv::Session::Mgm::None) {
            Event e{T::NeedMgm, mgm.size() ? "That management key is not this YubiKey's." : "", {}, {}};
            e.secret = std::move(pin);    // the window keeps it for the retry; not asked twice
            post(std::move(e));
            return;
        }
        if (how != piv::Session::Mgm::Protected) {
            ses->protect_new_management_key();
            post({T::Step, "management key replaced -- now kept on the YubiKey behind your PIN", {}});
        } else {
            post({T::Step, "management key: already kept on the YubiKey behind your PIN", {}});
        }
        v::PublicKey pub = st->slot9d_key.value_or(v::PublicKey());
        if (mode == Mode::Make) {
            pub = ses->generate(slot, "Samson " + label + " " + std::to_string(serial), [this] { post({T::Touch, "", {}}); });
            post({T::Step, std::string(practice ? "test key made in the spare slot (" : "key made in slot 9d (") +
                               pub.fingerprint_hex() + ")", {}});
        }
        auto eph = v::SoftwareKey::generate();
        if (v::hex_encode(ses->ecdh(slot, eph->public_key(), [this] { post({T::Touch, "", {}}); }).data(), 32) !=
            v::hex_encode(eph->ecdh(pub).data(), 32))
            throw v::Error(v::Errc::Token, "the YubiKey's answer did not match -- the key is not usable");
        post({T::Step, "checked: the YubiKey opens what is sealed to it", {}});
        ses.reset();
        if (practice) { post({T::Done, "", std::nullopt}); return; }
        // What Seal and Open use: the same key through PKCS#11.
        if (!m_mod) throw v::Error(v::Errc::Token, "the YubiKey's PKCS#11 module is not loaded (Keys page says why)");
        const p11::Token* tok = nullptr;
        auto toks = m_mod->tokens();
        for (const auto& t : toks) if (t.serial == std::to_string(serial)) tok = &t;
        if (!tok) throw v::Error(v::Errc::Token, "the key was made, but PKCS#11 does not see YubiKey " + std::to_string(serial));
        auto id = p11::TokenIdentity::open(m_mod, *tok, pub, pin);
        pin.wipe();
        id->before_use = [this] { post({T::Touch, "", {}}); };
        auto eph2 = v::SoftwareKey::generate();
        if (v::hex_encode(id->ecdh(eph2->public_key()).data(), 32) != v::hex_encode(eph2->ecdh(pub).data(), 32))
            throw v::Error(v::Errc::Token, "the check through PKCS#11 failed");
        post({T::Step, "checked again the way Seal and Open use it", {}});
        post({T::Done, "", v::KeyEntry{v::KeyKind::Piv, label, std::to_string(serial), pub, today()}});
    } catch (const v::Error& e) {
        post({e.code() == v::Errc::Pin ? T::PinFail : T::Fail, e.what(), {}});
    } catch (const std::exception& e) {
        post({T::Fail, e.what(), {}});
    }
}

void KeyGuide::finish_worker() {
    m_busy = false;
    m_touch.set_visible(false);
    if (m_worker.joinable()) m_worker.join();
}

void KeyGuide::on_events() {
    std::deque<Event> evs;
    { std::lock_guard<std::mutex> g(m_mx); evs.swap(m_events); }
    for (auto& e : evs) {
        using T = Event::T;
        switch (e.t) {
            case T::Step:
                m_touch.set_visible(false);
                step_line(e.text, true);
                if (auto lg = log::get(log::Area::Keys)) lg->info("guide: {}", e.text);
                break;
            case T::Touch:
                m_touch.set_visible(true);
                break;
            case T::NeedMgm:
                finish_worker();
                m_pin = std::move(e.secret);
                m_mgm_error.set_text(e.text);
                m_pages.set_visible_child("mgm");
                set_default_widget(m_mgm_next);
                m_mgm_entry.grab_focus();
                break;
            case T::PinFail: {
                finish_worker();
                if (auto lg = log::get(log::Area::Keys)) lg->warn("guide: pin: {}", e.text);
                // Read the key again: a PIN changed on this try is no longer factory.
                const auto serial = chosen() ? chosen()->serial : 0;
                try { if (auto s = m_lib->find(serial)) m_found[m_pick] = *s; } catch (...) {}
                const auto* s = chosen();
                const bool fresh = s && s->pin_default == piv::Tri::Yes;
                m_pin_text.set_markup(fresh ? "<b>Choose a PIN</b>" : "<b>PIN</b>\nThe PIN for YubiKey " + std::to_string(serial) + ".");
                m_pin2.set_visible(fresh);
                m_pin1.property_placeholder_text() = Glib::ustring(fresh ? "new PIN" : "PIN");
                std::string why = e.text;
                if (!why.empty()) why[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(why[0])));
                m_pin_error.set_text(why);
                m_pin_error.set_visible(true);
                m_pages.set_visible_child("pin");
                set_default_widget(m_pin_next);
                m_pin1.grab_focus();
                break;
            }
            case T::Fail:
                finish_worker();
                if (auto lg = log::get(log::Area::Keys)) lg->warn("guide: failed: {}", e.text);
                step_line(e.text, false);
                m_make.set_label("Try Again");
                m_make.set_sensitive(true);
                m_make_back.set_sensitive(true);
                break;
            case T::Done: {
                finish_worker();
                const bool practice = !e.entry;
                std::string done_steps;
                for (auto* c = m_steps.get_first_child(); c; c = c->get_next_sibling())
                    if (auto* l = dynamic_cast<Gtk::Label*>(c)) done_steps += "\n" + l->get_label();
                if (practice) {
                    m_done_text.set_markup(widgets::ok_mark() + "<b>Practice run passed.</b>\n\nEvery step worked on this "
                                           "YubiKey. Slot 9d and the keyring were not touched.\n" + done_steps);
                } else {
                    m_done_text.set_markup(widgets::ok_mark() + "<b>YubiKey " + esc(e.entry->label) +
                                           " is set up.</b>\n\nIts key " + e.entry->key.fingerprint_hex() +
                                           " is in the keyring. Ctrl+Z on the Keys page takes it out again (the "
                                           "key stays on the YubiKey).\n" + done_steps);
                    if (m_on_done) m_on_done(*e.entry);
                }
                m_pages.set_visible_child("done");
                set_default_widget(m_close);
                break;
            }
        }
    }
}

void KeyGuide::close_guide() {
    if (m_busy) return;
    if (m_worker.joinable()) m_worker.join();
    m_pin = v::Secret(); m_new_pin = v::Secret(); m_new_puk = v::Secret(); m_mgm = v::Secret();
    for (auto* e : {&m_pin1, &m_pin2, &m_puk1, &m_puk2, &m_mgm_entry}) e->set_text("");
    set_visible(false);
}

}  // namespace samson
