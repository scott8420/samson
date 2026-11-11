#include "PaperKeyDialog.hpp"
#include "Registry.hpp"
#include "vault/Error.hpp"
#include "vault/Keys.hpp"
#include "vault/Recovery.hpp"

#include <gtkmm/box.h>
#include <gtkmm/headerbar.h>
#include <glibmm/markup.h>

#include <cctype>
#include <ctime>

namespace samson {

namespace v = samson::vault;

namespace {
std::string today() {
    std::time_t t = std::time(nullptr);
    char b[16];
    std::strftime(b, sizeof b, "%Y-%m-%d", std::localtime(&t));
    return b;
}
Gtk::Label* para(const std::string& markup, bool dim = false) {
    auto l = Gtk::make_managed<Gtk::Label>();
    l->set_markup(markup);
    l->set_xalign(0.0f);
    l->set_wrap(true);
    l->set_max_width_chars(60);
    if (dim) l->add_css_class("dim-label");
    return l;
}
}  // namespace

PaperKeyDialog::PaperKeyDialog()
    : m_pages("paper.pages"),
      m_code("paper.code"),
      m_fp("paper.fingerprint"),
      m_written("paper.written"),
      m_cancel1("paper.cancel"),
      m_typed("paper.typed"),
      m_error("paper.error"),
      m_back("paper.back"),
      m_add("paper.add") {
    set_name("paper.window");
    registry::add("paper.window", this);
    set_modal(true);
    set_hide_on_close(true);
    set_resizable(false);
    set_title("Paper Recovery Key");
    auto hb = Gtk::make_managed<Gtk::HeaderBar>();
    hb->set_show_title_buttons(false);
    set_titlebar(*hb);

    // Page 1: the code, once.
    auto p1 = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 10);
    p1->set_margin(18);
    p1->append(*para("<b>Write this code on paper</b>"));
    p1->append(*para("This is the third key: it opens every Samson file and container if both YubiKeys are "
                     "lost. Copy it by hand, both lines, and the fingerprint. Keep the paper in the safe -- "
                     "anyone holding it can open everything.", true));
    m_code.add_css_class("monospace");
    m_code.add_css_class("title-3");
    m_code.set_selectable(false);   // by hand: a clipboard copy is a copy on the computer
    m_code.set_margin_top(8);
    m_code.set_margin_bottom(8);
    p1->append(m_code);
    // The alphabet is A-Z and 2-7: no 0, 1, 8 or 9 ever appears, so every
    // round letter is O and every stick is I. Say so where it is copied.
    p1->append(*para("<b>No zeros or ones in this code.</b> Every round letter is the letter O; "
                     "every straight stroke is the letter I. Write them as letters."));
    m_fp.set_xalign(0.0f);
    m_fp.add_css_class("monospace");
    p1->append(m_fp);
    p1->append(*para("It is shown once. The next step asks you to type it back from the paper.", true));
    auto b1 = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 8);
    b1->set_halign(Gtk::Align::END);
    b1->set_margin_top(6);
    m_cancel1.set_label("Cancel");
    m_cancel1.signal_clicked().connect(sigc::mem_fun(*this, &PaperKeyDialog::discard));
    m_written.set_label("I Have Written It Down");
    m_written.add_css_class("suggested-action");
    m_written.signal_clicked().connect(sigc::mem_fun(*this, &PaperKeyDialog::to_check));
    b1->append(m_cancel1);
    b1->append(m_written);
    p1->append(*b1);

    // Page 2: typed back from the paper.
    auto p2 = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::VERTICAL, 10);
    p2->set_margin(18);
    p2->append(*para("<b>Type it back from the paper</b>"));
    p2->append(*para("This proves the paper copy is right. Spaces, dashes and capitals do not matter.", true));
    m_typed.add_css_class("monospace");
    m_typed.set_show_peek_icon(true);
    m_typed.property_activates_default() = true;
    p2->append(m_typed);
    m_error.set_xalign(0.0f);
    m_error.set_wrap(true);
    m_error.add_css_class("error");
    m_error.set_visible(false);
    p2->append(m_error);
    auto b2 = Gtk::make_managed<Gtk::Box>(Gtk::Orientation::HORIZONTAL, 8);
    b2->set_halign(Gtk::Align::END);
    b2->set_margin_top(6);
    m_back.set_label("Back");
    m_back.signal_clicked().connect(sigc::mem_fun(*this, &PaperKeyDialog::show_code));
    m_add.set_label("Add Paper Key");
    m_add.add_css_class("suggested-action");
    m_add.signal_clicked().connect(sigc::mem_fun(*this, &PaperKeyDialog::check));
    b2->append(m_back);
    b2->append(m_add);
    p2->append(*b2);

    m_pages.add(*p1, "show");
    m_pages.add(*p2, "check");
    m_pages.set_transition_type(Gtk::StackTransitionType::SLIDE_LEFT_RIGHT);
    set_child(m_pages);
    signal_close_request().connect([this] { discard(); return true; }, false);
}

PaperKeyDialog::~PaperKeyDialog() { registry::remove(this); }

void PaperKeyDialog::start(Gtk::Window& parent, std::function<void(v::KeyEntry)> on_added) {
    m_on_added = std::move(on_added);
    m_key = v::SoftwareKey::generate();
    set_transient_for(parent);
    show_code();
    present();
}

void PaperKeyDialog::show_code() {
    if (!m_key) return;
    std::string code = v::recovery::encode(*m_key);
    m_code.set_text(code.substr(0, 34) + "\n" + code.substr(35));
    std::fill(code.begin(), code.end(), '\0');
    m_fp.set_text("Fingerprint " + m_key->public_key().fingerprint_hex() + "     Created " + today());
    m_pages.set_visible_child("show");
    set_default_widget(m_written);
}

void PaperKeyDialog::to_check() {
    m_code.set_text("");            // gone from the screen before it is typed back
    m_typed.set_text("");
    m_error.set_visible(false);
    m_pages.set_visible_child("check");
    set_default_widget(m_add);
    m_typed.grab_focus();
}

void PaperKeyDialog::check() {
    std::string typed = m_typed.get_text();
    m_typed.set_text("");
    if (typed.empty() || !m_key) return;
    std::unique_ptr<v::SoftwareKey> back;
    try { back = v::recovery::decode(typed); }
    catch (const v::Error& e) {
        std::fill(typed.begin(), typed.end(), '\0');
        std::string why = e.what();
        if (!why.empty()) why[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(why[0])));
        m_error.set_text(why + " -- check the paper against Back.");
        m_error.set_visible(true);
        return;
    }
    std::fill(typed.begin(), typed.end(), '\0');
    if (!(back->public_key() == m_key->public_key())) {
        m_error.set_text("That is a valid code, but not this one. Press Back to see it again.");
        m_error.set_visible(true);
        return;
    }
    v::KeyEntry e{v::KeyKind::Recovery, "Paper", "", m_key->public_key(), today()};
    auto cb = std::move(m_on_added);
    m_key.reset();
    set_visible(false);
    if (cb) cb(e);
}

void PaperKeyDialog::discard() {
    m_key.reset();
    m_code.set_text("");
    m_typed.set_text("");
    m_on_added = nullptr;
    set_visible(false);
}

}  // namespace samson
