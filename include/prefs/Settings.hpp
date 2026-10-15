#pragma once
// Preferences (s014, M10 CP2) -- one settings file for every part of Samson:
// the window, samsond (the hot folder), samson-cli, the right-click scripts
// (through the CLI) and so the GNOME tile.
//
//   $XDG_CONFIG_HOME/samson/settings.json      (~/.config/samson/...)
//
// GTK-free, no OpenSSL: a plain JSON file, written .part -> rename. Every
// field has a default; a missing or unreadable file is all defaults (never
// an error -- Samson must still seal and open). Unknown keys are kept on
// save, so an older build never drops a newer build's settings.
//
// The test environment variables still win over the file:
//   SAMSON_HOT_DIR      the Samson folder (seal, sealed, seal-done)
//   SAMSON_CATALOG_DIR  the catalog
// An empty path field means "the default place".
#include <filesystem>
#include <map>
#include <string>

namespace samson::prefs {

namespace fs = std::filesystem;

struct Settings {
    // ── Paths ────────────────────────────────────────────────────────────────
    std::string samson_dir;        // seal/ sealed/ seal-done/          "" = ~/Samson
    std::string catalog_dir;       //                                   "" = ~/.local/share/samson/catalog
    std::string containers_dir;    // where New Container… starts       "" = home
    std::string outbox_dir;        // a new archive profile's outbox    "" = <samson_dir>/outbox
    std::string second_home;       // the copy of sealed/ (M10)         "" = none

    // ── Sealing ──────────────────────────────────────────────────────────────
    bool prove_window_seals = true;   // the Seal & Open page reads each seal back (as the hot folder does)
    int  settle_seconds = 3;          // the hot folder: unchanged this long = finished
    bool notify = true;               // a notification after a hot-folder / right-click seal
    bool notify_names = true;         // ... naming the files (off: counts only)

    // ── Containers ───────────────────────────────────────────────────────────
    bool lock_on_quit = true;
    bool lock_on_screen_lock = true;

    // ── Catalog + Health ─────────────────────────────────────────────────────
    std::string lease = "week";       // the unlock's default length: day | week | month
    int due_days = 30;                // Health: not checked this long = due
    // s016 (M10 CP4): the monthly spot check -- one PIN + touch, a few sealed
    // things read through in memory. samsond reminds once this many days have
    // passed since the last one (0 = never reminds).
    int spot_days = 30;
    int spot_count = 5;               // how many things one spot check reads

    // ── Originals (M10) ──────────────────────────────────────────────────────
    bool auto_trash = true;           // an original that passes the gate goes to Samson Trash by itself
    int  empty_trash_days = 0;        // Samson Trash empties items older than this; 0 = never
    bool mirror_after_seal = false;   // copy each new seal to the second home
    // s015 (M10 CP3b, Scott: kept originals live in a container): the
    // container file that holds seal-done/ and Samson Trash. "" = none
    // (both stay in the Samson folder, as before s015).
    std::string originals_container;

    // ── Appearance ───────────────────────────────────────────────────────────
    std::string style = "system";     // system | light | dark
    std::string accent;               // "#rrggbb"; "" = GNOME's accent
    std::map<std::string, std::string> tiles;   // kind -> "#rrggbb": container key file folder archive sidebar
    std::string dot_on = "#33d17a", dot_warn = "#f6d32d", dot_bad = "#e01b24";
    std::string cards = "roomy";      // roomy | compact
};

fs::path file();                       // the settings file
Settings load();                       // defaults where missing; never throws
void save(const Settings& s);          // throws std::runtime_error with plain words
Settings defaults();

// The resolved places (env var > setting > default).
fs::path home_dir();
fs::path samson_dir();
fs::path default_samson_dir();    // where an empty field points (no env var)
fs::path default_catalog_dir();
fs::path catalog_dir();
fs::path containers_dir();
fs::path outbox_dir();

// "#3584e4" style check (the colour buttons only ever write these).
bool is_colour(const std::string& s);

// The tile kinds, in the order the Preferences page shows them.
const std::map<std::string, std::string>& tile_kinds();   // kind -> "Containers"

}  // namespace samson::prefs
