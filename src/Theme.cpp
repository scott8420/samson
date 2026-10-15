#include "Theme.hpp"
#include "prefs/Settings.hpp"
#include "Log.hpp"

#include <gdkmm/display.h>
#include <gtkmm/cssprovider.h>
#include <gtkmm/stylecontext.h>

#include <cmath>
#include <cstdio>
#include <string>

namespace samson::theme {

namespace {

Glib::RefPtr<Gtk::CssProvider> g_css;
std::string g_accent = "#3584e4";   // GNOME blue, when the desktop says nothing

// Neutrals are alpha(currentColor, ...) so one sheet reads on light and dark.
std::string sheet() {
    // s014: Preferences -> Appearance. The accent: GNOME's unless one is picked.
    const auto P = prefs::load();
    const std::string a = P.accent.empty() ? g_accent : P.accent;
    const auto tile_of = [&](const char* kind) {
        auto it = P.tiles.find(kind);
        return it == P.tiles.end() ? a : it->second;
    };
    std::string kinds;
    for (const auto& [kind, label] : prefs::tile_kinds()) {
        (void)label;
        if (std::string(kind) == "sidebar") continue;
        const std::string c = tile_of(kind.c_str());
        kinds += ".tile.kind-" + kind + " { background-image: linear-gradient(145deg, shade(" + c + ", 1.25), shade(" + c + ", 0.8)); }";
    }
    const std::string side = tile_of("sidebar");
    const bool compact = P.cards == "compact";
    return
        // Colour with meaning (s005). Green text was too dark on dark (Scott,
        // s006): success lines use a green check, not green words.
        ".success { color: #26a269; }"
        ".error   { color: " + P.dot_bad + "; }"
        ".warning { color: #c64600; }"
        ".card    { border-radius: 12px; border: 1px solid alpha(currentColor, 0.13);"
        "           background-color: alpha(currentColor, 0.035); }"

        // The accent: GTK's own suggested buttons and selections wear it too.
        "button.suggested-action { background-image: none; background-color: " + a + "; color: white; }"
        "button.suggested-action:hover { background-color: shade(" + a + ", 1.08); }"
        // s017 (Scott's dark theme: a switched-off Move to Trash looked lit): off
        // = no accent at all, a faint grey and dim words -- plainly not ready.
        "button.suggested-action:disabled { background-color: alpha(currentColor, 0.06); color: inherit; opacity: 0.45; }"
        "progressbar > trough > progress { background-color: " + a + "; }"

        // The title bar: tools, icon over label (Finder).
        "headerbar { min-height: 52px; }"
        "button.tool { padding: 3px 8px; min-width: 46px; border-radius: 8px; }"
        "button.tool .tool-label { font-size: 0.78em; }"
        "button.tool.suggested-action { background-color: " + a + "; color: white; }"
        "button.tool.suggested-action:disabled { background-color: transparent; color: inherit; opacity: 0.40; }"
        ".title-main { font-weight: bold; }"
        // s017: the Cheat Sheet (the info panel, F2).
        "togglebutton.cheat-toggle, button.cheat-toggle { font-size: 0.85em; padding: 2px 8px; }"
        "button.cheat-toggle:checked { background-color: alpha(" + a + ", 0.18); color: " + a + "; }"
        ".cheat-section { font-weight: bold; opacity: 0.55; letter-spacing: 0.04em; }"
        ".cheat-num { opacity: 0.55; font-feature-settings: 'tnum'; }"
        ".info-panel label > link { color: " + a + "; }"
        ".title-sub  { font-size: 0.82em; opacity: 0.62; }"

        // The sidebar: a source list.
        ".source-list { background-color: alpha(currentColor, 0.045); }"
        ".source-list list { background: none; }"
        ".source-list row { border-radius: 7px; margin: 1px 8px; padding: 0; min-height: 28px; }"
        ".source-list row:selected { background-color: " + a + "; color: white; }"
        ".source-list row:selected .side-icon { color: white; }"
        ".source-list row:selected .dot.on, .source-list row:selected .dot.off { background-color: white; }"
        ".source-list .side-icon { color: " + side + "; }"
        ".source-list .group-title { font-size: 0.78em; font-weight: bold; opacity: 0.55; }"
        ".source-list row.group { margin-top: 10px; min-height: 22px; }"
        ".source-list row.group:selected .group-title { opacity: 1; }"
        ".source-list button.fold { min-height: 18px; min-width: 18px; padding: 0; opacity: 0.55; }"
        ".source-list .side-empty { font-size: 0.9em; opacity: 0.5; }"

        // Cards (s013 CP3): list rows as rounded cards; the pick in accent.
        "list.cards { background: none; border: none; }"
        "list.cards > row { margin: 4px 0; border-radius: 12px; border: 1px solid alpha(currentColor, 0.12);"
        "                   background-color: alpha(currentColor, 0.035); }"
        "list.cards > row:hover { background-color: alpha(currentColor, 0.06); }"
        "list.cards > row:selected { background-color: alpha(" + a + ", 0.16); border-color: " + a + "; color: inherit; }"
        "list.cards > row:selected .dim-label { color: inherit; opacity: 0.7; }"
        // s014: the card GRID (the M9 mockup) -- a shade off the page, the pick
        // ringed in the accent (an inset ring, so nothing moves when it lights).
        "flowbox.cards { background: none; }"
        "flowbox.cards > flowboxchild { padding: 0; border-radius: 14px; border: 1px solid alpha(currentColor, 0.10);"
        "                   background-color: alpha(currentColor, 0.05); }"
        "flowbox.cards > flowboxchild:hover { background-color: alpha(currentColor, 0.075); }"
        "flowbox.cards > flowboxchild:selected { background-color: alpha(" + a + ", 0.10); border-color: " + a + ";"
        "                   box-shadow: inset 0 0 0 1px " + a + "; color: inherit; }"
        "flowbox.cards > flowboxchild:selected .dim-label { color: inherit; opacity: 0.7; }"
        "flowbox.cards .tile { min-width: 46px; min-height: 46px; border-radius: 12px; }"
        "flowbox.cards .card-title { font-size: 1.08em; }"
        ".tile { min-width: 40px; min-height: 40px; border-radius: 10px; color: white;"
        "        background-image: linear-gradient(145deg, shade(" + a + ", 1.25), shade(" + a + ", 0.8)); }"
        ".tile.off { background-image: linear-gradient(145deg, #8a8a8f, #5c5c61); }"
        ".card-title { font-weight: bold; }"
        ".prefs-path { font-family: monospace; font-size: 0.92em; }"
        ".prefs-group { padding: 0; }"
        + kinds +
        ".tile.off { background-image: linear-gradient(145deg, #8a8a8f, #5c5c61); }"
        // Cards: roomy or compact (Preferences -> Appearance).
        + std::string(compact ? "flowbox.cards .card-body { margin: 8px; }"
                                "flowbox.cards .tile { min-width: 34px; min-height: 34px; border-radius: 9px; }"
                                "flowbox.cards > flowboxchild { border-radius: 11px; }"
                              : "flowbox.cards .card-body { margin: 14px; }") +
        "levelbar.usage block.filled { background-color: " + a + "; }"
        "levelbar.usage trough { min-height: 5px; }"

        // Status dots.
        ".dot { min-width: 8px; min-height: 8px; border-radius: 4px; }"
        ".dot.on   { background-color: " + P.dot_on + "; }"
        ".dot.off  { background-color: alpha(currentColor, 0.30); }"
        ".dot.warn { background-color: " + P.dot_warn + "; }"
        ".dot.bad  { background-color: " + P.dot_bad + "; }"

        // The panels and their edge handles (as Folio's dividers: drag to
        // size; drag shut; a hidden panel pulls out from the window's edge).
        ".info-panel { background-color: alpha(currentColor, 0.03); }"
        ".info-panel .info-title { font-weight: bold; font-size: 1.15em; }"
        ".info-panel .info-icon { min-width: 52px; min-height: 52px; border-radius: 12px; margin-top: 6px;"
        "             background-image: linear-gradient(145deg, shade(" + a + ", 1.25), shade(" + a + ", 0.8)); color: white; }"
        ".info-panel .info-name { font-weight: bold; font-size: 1.2em; margin-top: 4px; }"
        ".info-panel .info-key  { opacity: 0.6; }"
        ".info-panel .info-note { font-size: 0.9em; }"
        ".panel-handle { min-width: 5px; background-color: transparent; }"
        ".panel-handle.left  { border-left: 1px solid alpha(black, 0.22); }"
        ".panel-handle.right { border-right: 1px solid alpha(black, 0.22); }"
        ".panel-handle.left.shut  { border-left: none; }"
        ".panel-handle.right.shut { border-right: none; }"
        // s014 (Scott, 15:57): only the LEFT edge lights; the right edge's
        // handle is the pull tab -- pointing at the edge lights the tab.
        ".panel-handle.left:hover { background-color: alpha(" + a + ", 0.45); }"
        // The info panel's pull tab (Scott's Sudoku drawer tab), and its
        // handle: shut, it waits unseen until the pointer finds the edge or
        // the tab; open, it always shows (quiet), lit in the accent when
        // pointed at. "lit" is shared by the edge and the tab (no flicker).
        ".pull-tab { min-width: 20px; min-height: 160px; padding: 0; font-size: 16px;"
        "            border-radius: 10px 0 0 10px; border: 1px solid alpha(currentColor, 0.22); border-right: none;"
        "            background-color: alpha(currentColor, 0.08); color: alpha(currentColor, 0.65);"
        "            box-shadow: -2px 0 8px alpha(black, 0.18); opacity: 0; transition: opacity 160ms ease; }"
        ".pull-tab.open { opacity: 1; }"
        ".pull-tab.lit { opacity: 1; background-color: " + a + "; color: white; border-color: " + a + "; }";
}

void load() {
    if (g_css) g_css->load_from_data(sheet());
}

std::string hex(double r, double g, double b) {
    auto c = [](double v) { return static_cast<int>(std::lround(std::fmin(1.0, std::fmax(0.0, v)) * 255.0)); };
    char buf[8];
    std::snprintf(buf, sizeof buf, "#%02x%02x%02x", c(r), c(g), c(b));
    return buf;
}

}  // namespace

void install() {
    if (g_css) return;
    g_css = Gtk::CssProvider::create();
    load();
    if (auto display = Gdk::Display::get_default())
        Gtk::StyleContext::add_provider_for_display(display, g_css, GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
}

void set_accent(double r, double g, double b) {
    // The portal says "unset" with values outside 0..1.
    if (r < 0 || r > 1 || g < 0 || g > 1 || b < 0 || b > 1) { clear_accent(); return; }
    g_accent = hex(r, g, b);
    if (auto lg = log::get(log::Area::App)) lg->info("appearance: accent {}", g_accent);
    load();
}

void reload() { load(); }
std::string desktop_accent() { return g_accent; }

void clear_accent() {
    g_accent = "#3584e4";
    load();
}

}  // namespace samson::theme
