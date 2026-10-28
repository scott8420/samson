#include "core/Shortcuts.hpp"

#include <algorithm>
#include <cctype>
#include <map>

namespace samson::core {

// ─────────────────────────────────────────────────────────────────────────────
// Accel formatting
// ─────────────────────────────────────────────────────────────────────────────
namespace {

std::string lower(const std::string& s) {
    std::string o;
    o.reserve(s.size());
    for (char c : s) o += char(std::tolower((unsigned char)c));
    return o;
}

// GTK key name -> display glyph. Single alpha keys uppercase; named keys map to a
// glyph where one reads better, otherwise the name is prettified.
std::string map_key(const std::string& key) {
    if (key.empty()) return "";
    static const std::map<std::string, std::string> named = {
        {"comma", ","},     {"period", "."},     {"question", "?"},
        {"slash", "/"},     {"minus", "\u2212"}, {"plus", "+"},
        {"equal", "="},     {"space", "Space"},
        {"Return", "Enter"},{"Escape", "Esc"},
        {"Left", "\u2190"}, {"Right", "\u2192"}, {"Up", "\u2191"}, {"Down", "\u2193"},
        {"Delete", "Del"},  {"BackSpace", "Backspace"},
        {"Page_Up", "Page Up"}, {"Page_Down", "Page Down"},
        {"KP_Add", "Keypad +"}, {"KP_Subtract", "Keypad \u2212"}, {"KP_0", "Keypad 0"},
    };
    auto it = named.find(key);
    if (it != named.end()) return it->second;
    if (key.size() == 1) {
        std::string s = key;
        s[0] = char(std::toupper((unsigned char)s[0]));
        return s;
    }
    std::string s = key;
    for (char& c : s)
        if (c == '_') c = ' ';
    return s;
}

// Split an accel into its modifier flags + bare key name. Shared by
// format_accel and any future consumer so they can't disagree.
struct Parsed { bool ctrl = false, alt = false, shift = false, super = false; std::string key; };

Parsed parse_accel(const std::string& accel) {
    Parsed p;
    std::size_t i = 0;
    while (i < accel.size()) {
        if (accel[i] == '<') {
            std::size_t j = accel.find('>', i);
            if (j == std::string::npos) break;
            const std::string ml = lower(accel.substr(i + 1, j - i - 1));
            if (ml == "ctrl" || ml == "control" || ml == "primary") p.ctrl = true;
            else if (ml == "alt" || ml == "mod1")                   p.alt = true;
            else if (ml == "shift")                                 p.shift = true;
            else if (ml == "super" || ml == "meta" || ml == "mod4") p.super = true;
            i = j + 1;
        } else {
            p.key = accel.substr(i);
            break;
        }
    }
    return p;
}

}  // namespace

std::string format_accel(const std::string& accel) {
    const Parsed p = parse_accel(accel);
    const std::string k = map_key(p.key);
    std::string out;
    auto add = [&](const std::string& s) {
        if (!out.empty()) out += "+";
        out += s;
    };
    if (p.ctrl)  add("Ctrl");
    if (p.alt)   add("Alt");
    if (p.shift) add("Shift");
    if (p.super) add("Super");
    if (!k.empty()) add(k);
    return out;
}

std::string ShortcutSpec::display_keys() const {
    if (!keys.empty()) return keys;
    std::string out;
    for (const auto& a : accels) {
        if (!out.empty()) out += "  /  ";
        out += format_accel(a);
    }
    return out;
}

// ─────────────────────────────────────────────────────────────────────────────
// The registry  (authored section [A-Z] -> row)
// ─────────────────────────────────────────────────────────────────────────────
const std::vector<ShortcutSpec>& shortcut_registry() {
    // Fields: {section, action, accels, keys, description}
    // action non-empty => wired via set_accels_for_action. keys empty => derived.
    // Deliberately small -- a seed proves the SHAPE, not a product's key set. It
    // carries one doc-only row so that half of the paradigm is exercised too.
    static const std::vector<ShortcutSpec> kReg = {
        // ── Diagnostics ───────────────────────────────────────────────────────
        {"Diagnostics", "win.dump-registry", {"<Ctrl><Shift>d"}, "", "Dump the widget registry to the log"},

        // ── Edit ──────────────────────────────────────────────────────────────
        // Doc-only ON PURPOSE: an accelerator would take Ctrl+Z from every text
        // box. The window hears these instead (Shell_bindings.cpp).
        {"Edit", "", {}, "Ctrl+Z", "Undo a change to the list -- anywhere but a text box"},
        {"Edit", "", {}, "Ctrl+Shift+Z  /  Ctrl+Y", "Redo"},
        {"Edit", "", {}, "Delete", "Remove the selected files from the list"},

        // ── Files ─────────────────────────────────────────────────────────────
        {"Files", "win.add-files", {"<Ctrl>o"}, "", "Add files to seal or open"},
        {"Files", "win.go", {"<Ctrl>Return"}, "", "Seal / Open everything listed"},
        {"Files", "win.show-opened", {"<Ctrl><Shift>o"}, "", "Show opened files in GNOME Files"},

        // ── General ───────────────────────────────────────────────────────────
        {"General", "win.lock", {"<Ctrl>l"}, "", "Lock -- forget the unlocked key"},
        {"General", "win.shortcuts", {"<Ctrl>question", "<Ctrl>slash"}, "", "Keyboard shortcuts (this window)"},
        {"General", "win.preferences", {"<Ctrl>comma"}, "", "Preferences"},
        {"General", "win.about", {"F1"}, "", "About Samson"},
        {"General", "win.quit", {"<Ctrl>q"}, "", "Quit"},

        // ── Mouse ─────────────────────────────────────────────────────────────
        {"Mouse", "", {}, "Drop files or folders", "Add them to the list (.smsn opens, others seal)"},

        // ── View (s013, M9: as Folio -- Ctrl+Shift+B / I) ─────────────────────
        {"View", "win.toggle-sidebar", {"<Ctrl><Shift>b"}, "", "Show / hide the sidebar"},
        {"View", "win.toggle-info", {"<Ctrl><Shift>i"}, "", "Show / hide the info panel"},
        {"View", "win.cheat-sheet", {"F2"}, "", "Cheat Sheet -- how to do things, in the info panel"},
        {"View", "win.page-files", {"<Ctrl>1"}, "", "Seal & Open"},
        {"View", "win.page-containers", {"<Ctrl>2"}, "", "Containers"},
        {"View", "win.page-archive", {"<Ctrl>3"}, "", "Archive"},
        {"View", "win.page-restore", {"<Ctrl>4"}, "", "Check & Restore"},
        {"View", "win.page-keys", {"<Ctrl>5"}, "", "Keys"},
        {"View", "win.page-catalog", {"<Ctrl>6"}, "", "Catalog"},
        {"View", "win.page-health", {"<Ctrl>7"}, "", "Health"},
        {"View", "win.page-trash", {"<Ctrl>8"}, "", "Samson Trash"},
        {"View", "win.page-originals", {"<Ctrl>9"}, "", "Originals (kept, and what the checks say)"},
        {"View", "win.page-passwords", {"<Ctrl>0"}, "", "Passwords"},
        {"View", "", {}, "Drag a panel's edge", "Resize it; drag it shut, or pull a hidden one out from the window's edge"},
    };
    return kReg;
}

// ─────────────────────────────────────────────────────────────────────────────
// Collision detection
// ─────────────────────────────────────────────────────────────────────────────
std::vector<std::string> find_accel_collisions() {
    std::map<std::string, std::pair<int, bool>> seen;  // accel -> {count, any_action}
    for (const auto& s : shortcut_registry())
        for (const auto& a : s.accels) {
            auto& e = seen[a];
            e.first += 1;
            if (!s.action.empty()) e.second = true;
        }
    std::vector<std::string> out;
    for (const auto& [accel, e] : seen)
        if (e.first >= 2 && e.second) out.push_back(accel);  // std::map keeps it sorted+unique
    return out;
}

}  // namespace samson::core
