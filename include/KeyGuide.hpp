#pragma once
#include "widgets/Widgets.hpp"
#include "vault/Keyring.hpp"
#include "vault/Piv.hpp"
#include "vault/Pkcs11.hpp"

#include <gtkmm/checkbutton.h>
#include <gtkmm/window.h>
#include <glibmm/dispatcher.h>

#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

// KeyGuide -- "Set Up a YubiKey", the guided key setup in the window (s008;
// Scott: "Samson should walk the user through the process", PIN / PUK /
// management key IN the guide). The same steps as `samson-cli keys setup`:
//
//   pick   the plugged-in YubiKeys, what each needs; a name; Practice run
//   pin    a new PIN if it is the factory one, else the PIN
//   puk    a new PUK if it is the factory one (skipped otherwise)
//   mgm    only if the management key is neither factory nor behind the PIN
//   make   what will happen; Make the Key -> each step ticks off; touch prompt
//   done   the result
//
// The YubiKey work runs on a worker thread (a touch can take seconds) and
// reports through a Dispatcher. Secrets go to the worker by move and are
// wiped there; nothing is logged but steps and fingerprints. The keyring is
// NOT written here: on success the caller's on_done adds the entry through
// the keyring journal (Ctrl+Z on the Keys page takes it out again).
namespace samson {

class KeyGuide : public Gtk::Window {
public:
    KeyGuide(Gtk::Window& parent, std::shared_ptr<vault::pkcs11::Module> mod);
    ~KeyGuide() override;
    // ring: what is in the keyring now (to say which keys are set up).
    void start(const vault::Keyring& ring, std::function<void(vault::KeyEntry)> on_done);

private:
    enum class Mode { Make, AddExisting };
    struct Event {
        enum class T { Step, Touch, NeedMgm, Fail, PinFail, Done } t;
        std::string text;
        std::optional<vault::KeyEntry> entry;
        vault::Secret secret;               // NeedMgm hands the PIN back for the retry
    };

    void build_pages();
    void rescan();                           // pick page: what is plugged in
    void on_pick_continue();
    void on_pin_continue();
    void on_puk_continue();
    void on_mgm_continue();
    void show_make();
    void run();                              // starts the worker
    void work(std::uint32_t serial, std::string label, bool practice, Mode mode, vault::Secret pin,
              vault::Secret new_pin, vault::Secret new_puk, vault::Secret mgm);
    void post(Event e);
    void on_events();
    void step_line(const std::string& text, bool ok);
    void finish_worker();
    void close_guide();
    const vault::piv::Status* chosen() const;

    std::shared_ptr<vault::pkcs11::Module>      m_mod;
    std::shared_ptr<vault::piv::Library>        m_lib;
    std::vector<vault::piv::Status>             m_found;
    vault::Keyring                              m_ring;
    std::function<void(vault::KeyEntry)>        m_on_done;
    int                                         m_pick = -1;
    Mode                                        m_mode = Mode::Make;

    // Collected on the pages, handed to the worker by move.
    vault::Secret m_pin, m_new_pin, m_new_puk, m_mgm;

    widgets::Stack          m_pages;
    // pick
    widgets::Label          m_pick_note;
    widgets::ListBox        m_keys;
    widgets::Entry          m_name;
    Gtk::CheckButton        m_practice;
    widgets::Button         m_refresh;
    widgets::Button         m_pick_next;
    // pin
    widgets::Label          m_pin_text;
    widgets::PasswordEntry  m_pin1;
    widgets::PasswordEntry  m_pin2;
    widgets::Label          m_pin_error;
    widgets::Button         m_pin_next;
    // puk
    widgets::PasswordEntry  m_puk1;
    widgets::PasswordEntry  m_puk2;
    widgets::Label          m_puk_error;
    widgets::Button         m_puk_next;
    // mgm
    widgets::PasswordEntry  m_mgm_entry;
    widgets::Label          m_mgm_error;
    widgets::Button         m_mgm_next;
    // make
    widgets::Label          m_make_text;
    widgets::Box            m_steps;
    widgets::Label          m_touch;
    widgets::Button         m_make;
    widgets::Button         m_make_back;
    // done
    widgets::Label          m_done_text;
    widgets::Button         m_close;

    std::thread              m_worker;
    std::mutex               m_mx;
    std::deque<Event>        m_events;
    Glib::Dispatcher         m_dispatch;
    bool                     m_busy = false;
};

}  // namespace samson
