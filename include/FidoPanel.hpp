#pragma once
#include "widgets/Widgets.hpp"
#include "vault/Fido.hpp"

#include <gtkmm/window.h>

#include <functional>
#include <memory>
#include <set>
#include <string>
#include <vector>

// ─────────────────────────────────────────────────────────────────────────────
// FidoPanel -- the Keys page's "Security keys on websites (FIDO2)" section
// (M15 CP4, s020). Each plugged-in YubiKey as a security key: firmware, is
// its FIDO2 PIN set (and tries left), passkey places free when the firmware
// says. Buttons: Passkeys… (the FIDO2 PIN -> which websites, each matched to
// its login in Passwords, "Mark as Passkey" there) and Set FIDO2 PIN… (a
// first PIN only). Looked at again with the Keys page (Refresh).
// Logs counts only -- never a site, never a PIN.
// ─────────────────────────────────────────────────────────────────────────────
namespace samson {

class SecretDialog;

class FidoPanel : public widgets::Box {
public:
    struct Host {
        std::function<std::vector<std::string>()> plugged;           // the keyring YubiKeys plugged in now (labels)
        std::function<std::string(const std::string&)> login_for;    // a site -> its login's title in Passwords ("" none / locked)
        std::function<std::string(const std::string&, const std::string&)> mark;   // site, key label -> "" or why not
        std::function<void(const std::string&, const std::string&)> alert;
    };
    explicit FidoPanel(Host host);
    ~FidoPanel() override;
    void build();                                  // category: zone
    void refresh();                                // category: helper: look at the plugged-in keys again

private:
    void on_passkeys(const vault::fido::Device& d, const std::string& name);
    void on_set_pin(const vault::fido::Device& d, const std::string& name);
    void show_passkeys(const std::string& name, const vault::fido::Passkeys& pk);
    Gtk::Window* window();

    Host m_host;
    widgets::Label m_head;
    widgets::Label m_note;
    widgets::Box   m_cards;
    std::shared_ptr<vault::fido::Library> m_lib;
    std::string m_lib_error;
    std::unique_ptr<SecretDialog> m_secret;
    std::unique_ptr<Gtk::Window> m_list_win;
    std::vector<vault::fido::Device> m_devices;
};

}  // namespace samson
