#include "KeysHelp.hpp"
#include "Registry.hpp"

#include <gtkmm/headerbar.h>

namespace samson {

namespace {
// Markup. Headings in <b>, the rest short paragraphs. Keep it true to the code:
// if a step changes in KeyGuide / PaperKeyDialog, change it here too.
const char* kText = R"(<span size="x-large"><b>How Samson's keys work</b></span>

<b>Three keys, any one opens</b>
Every file, archive and container Samson seals can be opened by any ONE of three keys: your two YubiKeys and a paper recovery key. Samson refuses to seal to fewer -- so losing one key never locks you out, and you can always get back in.

<b>What a YubiKey holds</b>
Each YubiKey keeps a Samson key in its "slot 9d" (the PIV smart-card slot meant for encryption). The key was made ON the YubiKey and its private half never leaves it: Samson hands the YubiKey a puzzle and gets back the answer. That is why opening needs the key plugged in, its PIN, and a touch.

<b>The PIN</b>
Six to eight characters, asked once each time you unlock. Three wrong PINs in a row lock the YubiKey's smart card (your Gmail sign-in, which uses a different part of the key, is not affected).

<b>The PUK</b>
A second, longer code that unlocks a PIN locked by wrong tries. Keep it with the paper key. Three wrong PUKs block it for good -- then only a reset (which erases the Samson key on that YubiKey) brings the slot back, and the other two keys still open everything.

<b>The management key</b>
A third secret the YubiKey needs before anything is written to it (making a key, storing a certificate). You never type it: Samson replaces the factory one with a random one and stores it on the YubiKey itself, behind your PIN. You never need to write it down.

<b>The touch</b>
When the YubiKey blinks, touch it. It proves a person is there, not a program. One touch covers about 15 seconds of work.

<b>Setting up a YubiKey</b>
Keys page -> Set Up a YubiKey... Samson walks you through it:
  1. Pick the YubiKey and give it a name ("5C NFC", "5Ci").
  2. PIN -- your own, if it is still the factory one (123456).
  3. PUK -- your own, if it is still the factory one (12345678).
  4. Management key -- done for you.
  5. Make the key -- touch when it blinks.
  6. Samson checks the YubiKey can open what is sealed to it, then adds it to the keyring.
Samson never overwrites a key already in slot 9d. A YubiKey that already has its Samson key is just added.

<b>Practice run</b>
Ticking "Practice run" in the guide does every step in a spare slot instead of slot 9d, and leaves the keyring alone. It is a safe way to see the whole thing work on a real key. (It leaves a harmless test key in that spare slot.)

<b>The paper key</b>
Keys page -> Add Paper Key... shows a 56-character code once. Write it down by hand -- both lines and the fingerprint -- then type it back from the paper to prove the copy. Keep it in the safe. Anyone holding it can open everything, so it never goes on the computer.

<b>Losing or replacing a key</b>
Remove it from the keyring (the bin button on its row; Ctrl+Z puts it back). Until a replacement is added, Samson will not seal anything new -- it wants all three. Files sealed before still open with the two keys you have. Then set up the new YubiKey, or add a new paper key.
A lost YubiKey is still protected by its PIN: three wrong guesses and it locks.

<b>Testing</b>
Test Keys seals a short message to all three keys and opens it with the one you unlock -- a quick way to be sure a key still works.)";
}  // namespace

KeysHelp::KeysHelp(Gtk::Window& parent) : m_scroll("keyshelp.scroll"), m_text("keyshelp.text") {
    set_name("keyshelp.window");
    registry::add("keyshelp.window", this);
    set_title("How Samson's Keys Work");
    set_transient_for(parent);
    set_hide_on_close(true);
    set_default_size(620, 640);
    auto hb = Gtk::make_managed<Gtk::HeaderBar>();
    set_titlebar(*hb);
    m_text.set_markup(kText);
    m_text.set_wrap(true);
    m_text.set_xalign(0.0f);
    m_text.set_yalign(0.0f);
    m_text.set_margin(20);
    m_text.set_selectable(false);   // selectable labels open with all their text highlighted
    m_scroll.set_child(m_text);
    m_scroll.set_policy(Gtk::PolicyType::NEVER, Gtk::PolicyType::AUTOMATIC);
    set_child(m_scroll);
}

KeysHelp::~KeysHelp() { registry::remove(this); }

}  // namespace samson
