#include "core/Recipes.hpp"

// Recipes.cpp -- the Cheat Sheet (s017). Written to Samson as it is after
// the s017 fixes; when a button or a page changes name, change it here too
// (the selftest catches a page or a shortcut that no longer exists, not a
// renamed button).

namespace samson::core {

const std::vector<std::string>& recipe_pages() {
    static const std::vector<std::string> k = {"files", "containers", "archive", "restore", "keys",
                                               "catalog", "health", "trash", "originals"};
    return k;
}

const std::vector<Recipe>& recipes() {
    static const std::vector<Recipe> k = {
        {"seal", "Seal a file or folder", {"files"},
         {"Everyday, many at once: drop them into `~/Samson/seal` (the hot folder). Each is sealed into "
          "`~/Samson/sealed`, checked, and the original kept in Originals.",
          "One thing, where it is: right-click it in Files -> *Scripts* -> *Seal with Samson*. Same result as the hot folder.",
          "From anywhere: the Samson tile (Quick Settings, top right) -> *Drop Files to Seal…*, then drop onto the window that opens.",
          "A sealed copy beside the file, the original left as it is: [Seal & Open|files] (Ctrl+1) -- drop it on the window, "
          "then *Seal* (Ctrl+Enter).",
          "A folder becomes ONE sealed file (`Taxes.tar.zst.smsn`) -- drop the folder itself, not its files one by one."},
         "Every seal is to both YubiKeys AND the paper key, read back before the original is touched -- any one key opens it."},

        {"edit", "Open a sealed file, edit it, seal it again", {"files", "originals"},
         {"Right-click the .smsn in Files -> *Scripts* -> *Open with Samson* (or drop it on [Seal & Open|files]) -> PIN, touch.",
          "It opens into the RAM folder -- *Show* (Ctrl+Shift+O) shows it in Files. Nothing lands on the disk.",
          "Edit it there and save.",
          "Copy it back to where it lives (e.g. `~/Documents`), then right-click -> *Scripts* -> *Seal with Samson*.",
          "Or: if the file at its From place changed, [Originals|originals] (Ctrl+9) -> *Revised* lists it -> pick it -> *Seal Again*."},
         "The RAM folder empties at log-out; the older seal stays until you remove it, so a mistake costs nothing."},

        {"find", "Find something you sealed", {"catalog"},
         {"[Catalog|catalog] (Ctrl+6) -> *Unlock…* -> for a week -> PIN, touch (once -- the lease).",
          "Type part of a name: files, where they came from, and names INSIDE sealed folders and archives.",
          "Click a hit: size, when sealed, From, Kept, the listing -- no PIN while the lease holds.",
          "*Open* -> the YubiKey (PIN, touch) -> that one file, into the RAM folder.",
          "Done for now: *Lock* on the Catalog page (or the tile's *Lock All*)."},
         "The lease lets you look without the key; opening anything always takes the YubiKey."},

        {"containers", "Containers: make, open, lock, grow", {"containers"},
         {"Make: [Containers|containers] (Ctrl+2) -> *New* -> a name and a size -> PIN, touch. It opens.",
          "Open: double-click its card (or *Open*) -> PIN, touch. The card says where; *Show* opens it in Files.",
          "Lock: pick its card -> *Lock* -- or switch the Samson tile off (locks them all).",
          "Grow: lock it first -> *Grow…* -> the new size.",
          "The default: click the star on its card -- the tile's switch then opens that one."},
         "A container is a LUKS2 disk in one file: for things you work on often, without sealing each one."},

        {"let-go", "Let originals go, safely", {"originals", "trash", "health"},
         {"Plug in the USB drive. [Originals|originals] (Ctrl+9) -> second home *Pick…* -> a folder on the drive (once).",
          "*Copy to Second Home* -- new and changed sealed files are copied there (it never deletes there).",
          "[Health|health] (Ctrl+7) -> *Select All* -> *Deep Check* -> PIN, touch.",
          "With *Move it to Samson Trash by itself* on (Preferences -> Originals), the ready ones went at the Deep Check.",
          "Otherwise [Originals|originals]: cards say *Ready to go to the Trash* (or what they wait for -- hover the line) -> *Move to Trash*.",
          "[Trash|trash] (Ctrl+8) holds them -- *Put Back* returns one. *Empty* only when you are sure."},
         "An original goes only when it is unchanged, read through after the seal, AND copied byte for byte to the second home."},

        {"spot", "The monthly spot check", {"health", "originals"},
         {"When Samson says *Time for the monthly spot check* (or any time): [Health|health] (Ctrl+7) -> *Spot Check*.",
          "PIN, touch -- a few sealed things (the longest unread first) are read through.",
          "*5 items spot-checked* -- all fine. A red dot: see \"Something looks wrong\".",
          "While the USB drive is in: [Originals|originals] -> *Copy to Second Home*."},
         "Bits rot quietly; reading a few each month finds it while the second home still has a good copy."},

        {"archive", "Yearly archive day", {"archive", "restore"},
         {"[Archive|archive] (Ctrl+3): pick the profile (or make one) -> *Add Folder…* for what to gather; leave-outs for junk.",
          "*Create* -- tar, seal and split into parts in the outbox (the folder at the top of the page).",
          "[Check & Restore|restore] (Ctrl+4) -> the new archive -> *Verify* (no key), then *Deep Verify* (YubiKey or paper).",
          "Upload the archive's folder from the outbox to Degoo; keep a copy on the USB drive too.",
          "Later: download it back from Degoo, *Add* it on Check & Restore, *Verify* -- proof the upload is whole."},
         "Degoo only ever holds sealed parts: what it sees is noise, whatever its own security is."},

        {"restore", "Restore: an archive, or the second home", {"restore"},
         {"An archive: [Check & Restore|restore] (Ctrl+4) -> *Add* -> its folder (from Degoo or the USB drive).",
          "*Verify* first -- every part's size and checksum.",
          "*Restore* -> the listing -> all, or pick some -> PIN, touch (or *Use Paper Code*).",
          "A sealed file lost from `~/Samson/sealed`: copy it back from the second home on the USB drive, then open it as usual."},
         "Verify before you need it -- a restore is the wrong moment to find a missing part."},

        {"key-lost", "A YubiKey lost or dead", {"keys"},
         {"[Keys|keys] (Ctrl+5) -> its card -> the trash can (Ctrl+Z puts it back).",
          "Until a new one is added Samson seals nothing new -- it wants all three keys. Everything opens with the other key or the paper.",
          "Plug in the new YubiKey -> *Set Up* -> Samson walks you through PIN, PUK, the key, a check.",
          "*Test* -- seals a message to all three and opens it with the one you unlock."},
         "A lost YubiKey still needs its PIN; three wrong guesses and it locks itself."},

        {"paper", "The paper key", {"keys"},
         {"Made once: [Keys|keys] (Ctrl+5) -> *Paper Key* -> write the code by hand, type it back to prove the copy.",
          "Keep the paper in the safe -- never on the computer, never photographed.",
          "Once a year: unplug both YubiKeys -> *Test* -> *Use Paper Code* -> type it in. It should open.",
          "No YubiKey to hand, ever: any PIN question offers *Use Paper Code*.",
          "Plug in each YubiKey now and then: [Keys|keys] checks its key against the keyring (*Plugged in · its key matches*)."},
         "The paper key opens everything Samson ever sealed -- the way back in if both YubiKeys are gone."},

        {"wrong", "Something looks wrong", {"health", "originals", "keys", "trash", "catalog", "containers", "archive", "restore", "files"},
         {"The dots: green -- fine; amber -- needs a look; red -- a problem; grey -- off, locked or not plugged in.",
          "Red in [Health|health]: *Deep Check* it again. Still red: the sealed file is damaged -- copy it back from the second home.",
          "Amber in [Originals|originals]: hover the card's line -- it says what to do (a Deep Check, Copy to Second Home…).",
          "*Changed since it was sealed*: the original was edited -- seal it again, or Put Back from Samson Trash.",
          "A key *Not plugged in* on [Keys|keys]: plug it in, *Refresh*.",
          "The tile says *Service off*: in a terminal `systemctl --user restart samsond`.",
          "[Keys|keys] says *The keyring changed outside Samson* (nothing is sealed): if you did not change it, do NOT "
          "*Trust* -- remove the red card, or put back a good `keyring.json`. If you did: plug in each YubiKey, *Refresh*, "
          "*Trust*, the paper code.",
          "To clear everything and begin again: ☰ -> *Start Over…* -- your keys, containers and Preferences stay; "
          "everything else goes to GNOME's Trash. Never empty folders by hand in Files."},
         "Samson never deletes on its own -- anything amber or red can wait for a calm look."},
    };
    return k;
}

std::vector<const Recipe*> recipes_for(const std::string& page) {
    // The page's own recipes first (it is their first page), then those it shares.
    std::vector<const Recipe*> out;
    for (const auto& r : recipes())
        if (!r.pages.empty() && r.pages.front() == page) out.push_back(&r);
    for (const auto& r : recipes())
        for (std::size_t i = 1; i < r.pages.size(); ++i)
            if (r.pages[i] == page) { out.push_back(&r); break; }
    return out;
}

namespace {
std::string esc(const std::string& s) {
    std::string o;
    for (char c : s) {
        switch (c) {
            case '&': o += "&amp;"; break;
            case '<': o += "&lt;"; break;
            case '>': o += "&gt;"; break;
            case '"': o += "&quot;"; break;
            case '\'': o += "&#39;"; break;
            default: o += c;
        }
    }
    return o;
}
}  // namespace

std::string recipe_markup(const std::string& t, std::string* bad) {
    std::string o;
    auto fail = [&](const std::string& why) { if (bad && bad->empty()) *bad = why; };
    for (std::size_t i = 0; i < t.size();) {
        const char c = t[i];
        if (c == '[') {
            const auto bar = t.find('|', i), end = t.find(']', i);
            if (bar == std::string::npos || end == std::string::npos || bar > end) { fail("a link with no page"); o += esc("["); ++i; continue; }
            const std::string words = t.substr(i + 1, bar - i - 1), page = t.substr(bar + 1, end - bar - 1);
            o += "<a href=\"page:" + esc(page) + "\">" + esc(words) + "</a>";
            i = end + 1;
        } else if (c == '*' || c == '`') {
            const auto end = t.find(c, i + 1);
            if (end == std::string::npos) { fail(std::string("an unclosed ") + c); o += esc(std::string(1, c)); ++i; continue; }
            const char* tag = c == '*' ? "b" : "tt";
            o += std::string("<") + tag + ">" + esc(t.substr(i + 1, end - i - 1)) + "</" + tag + ">";
            i = end + 1;
        } else {
            o += esc(std::string(1, c));
            ++i;
        }
    }
    return o;
}

std::vector<std::string> recipe_links(const std::string& t) {
    std::vector<std::string> out;
    for (std::size_t i = t.find('['); i != std::string::npos; i = t.find('[', i + 1)) {
        const auto bar = t.find('|', i), end = t.find(']', i);
        if (bar != std::string::npos && end != std::string::npos && bar < end) out.push_back(t.substr(bar + 1, end - bar - 1));
    }
    return out;
}

}  // namespace samson::core
