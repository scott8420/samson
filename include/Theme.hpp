#pragma once
// Theme (s013, M9) -- Samson's one stylesheet: colour with meaning, the
// source-list sidebar, title-bar tools, cards, status dots, the panels and
// their edge handles. The accent follows GNOME's own accent setting
// (portal org.freedesktop.appearance accent-color, GNOME 47+), read by
// Appearance.cpp; blue when the desktop does not say.
namespace samson::theme {

void install();                                  // once, after the display exists
void set_accent(double r, double g, double b);   // 0..1 each; re-styles live
void clear_accent();                             // back to the default blue

}  // namespace samson::theme
