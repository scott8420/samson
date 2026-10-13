#pragma once
#include "widgets/Widgets.hpp"
#include "vault/Keyring.hpp"

#include <gtkmm/window.h>

#include <functional>
#include <memory>

// PaperKeyDialog -- makes the paper recovery key in the window (s008; was
// `samson-cli keys add-recovery`). Page 1 shows the code once; page 2 has it
// typed back FROM THE PAPER (the screen copy is gone by then), which proves
// the paper, not the screen. Only the public half reaches the keyring; the
// private key lives in this dialog until it closes and is never written
// anywhere (RULES: crypto rules). Hide-on-close, reused, like SecretDialog.
namespace samson {

namespace vault { class SoftwareKey; }

class PaperKeyDialog : public Gtk::Window {
public:
    PaperKeyDialog();
    ~PaperKeyDialog() override;
    // on_added gets the new keyring entry; the caller adds it (undoably).
    void start(Gtk::Window& parent, std::function<void(vault::KeyEntry)> on_added);

private:
    void show_code();
    void to_check();
    void check();
    void discard();

    widgets::Stack         m_pages;
    widgets::Label         m_code;
    widgets::Label         m_fp;
    widgets::Button        m_written;
    widgets::Button        m_cancel1;
    widgets::PasswordEntry m_typed;
    widgets::Label         m_error;
    widgets::Button        m_back;
    widgets::Button        m_add;
    std::unique_ptr<vault::SoftwareKey>   m_key;
    std::function<void(vault::KeyEntry)> m_on_added;
};

}  // namespace samson
