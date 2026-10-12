#pragma once
#include "widgets/Widgets.hpp"

#include <gtkmm/window.h>

#include <functional>
#include <string>

// SecretDialog -- asks for a PIN or the paper recovery code. One modal
// window, reused (CANON: lifetime shape is design -- hide-on-close, like
// About). The caller checks what was typed and either calls fail("why"),
// which keeps the dialog up with the message (a wrong PIN is not the end),
// or done(). The text is handed over once and the entry cleared: Samson
// never keeps a PIN or a code (RULES: crypto rules).
namespace samson {

class SecretDialog : public Gtk::Window {
public:
    SecretDialog();
    ~SecretDialog() override;

    void ask(Gtk::Window& parent, const std::string& title, const std::string& prompt,
             const std::string& ok_label, bool monospace,
             std::function<void(std::string)> on_ok, std::function<void()> on_cancel);
    void fail(const std::string& why);
    void done();

private:
    void submit();
    void cancel();

    widgets::Label         m_title;
    widgets::Label         m_prompt;
    widgets::PasswordEntry m_entry;
    widgets::Label         m_error;
    widgets::Button        m_ok;
    widgets::Button        m_cancel;
    std::function<void(std::string)> m_on_ok;
    std::function<void()>            m_on_cancel;
    bool m_busy = false;
};

}  // namespace samson
