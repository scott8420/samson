#!/usr/bin/env bash
# install-desktop.sh -- M6 (s009): puts Samson into GNOME for this user.
# No sudo; everything goes under your home folder:
#   ~/.local/share/applications/io.github.example.Samson.desktop  (dock icon, "Open With")
#   ~/.local/share/icons/hicolor/scalable/apps/io.github.example.Samson.svg
#   ~/.local/share/mime/packages/samson.xml        (.smsn = "Samson sealed file")
#   ~/.local/share/nautilus/scripts/Seal with Samson, Open with Samson
#   ~/.config/systemd/user/samsond.service          (the hot folder, started now and at login)
#   ~/.local/share/dbus-1/services/io.github.example.Samson.service   (s011: the tile can start Samson)
#   ~/.local/share/gnome-shell/extensions/samson@scott8420.github.io/  (s011: the Quick Settings tile)
#
#   tools/install-desktop.sh              install (or refresh) -- run after ./build.sh
#   tools/install-desktop.sh --uninstall  take it all out (your ~/Samson folders are kept)
#
# Run through ./install.sh the paths point at ~/.local/lib/samson; run by hand,
# at build/ if there is one.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# install.sh sets SAMSON_BIN (~/.local/lib/samson). By hand: the dev build if there
# is one, else the installed programs.
bin="${SAMSON_BIN:-$root/build}"
if [[ -z ${SAMSON_BIN:-} && ! -x $bin/samson ]]; then bin="$HOME/.local/lib/samson"; fi
data="${XDG_DATA_HOME:-$HOME/.local/share}"
conf="${XDG_CONFIG_HOME:-$HOME/.config}"
app="$data/applications/io.github.example.Samson.desktop"
icon="$data/icons/hicolor/scalable/apps/io.github.example.Samson.svg"
mime="$data/mime/packages/samson.xml"
scripts="$data/nautilus/scripts"
unit="$conf/systemd/user/samsond.service"
dbussvc="$data/dbus-1/services/io.github.example.Samson.service"
uuid="samson@scott8420.github.io"
ext="$data/gnome-shell/extensions/$uuid"
have_systemd() { [[ -z ${SAMSON_NO_SYSTEMD:-} ]] && command -v systemctl >/dev/null && systemctl --user show-environment >/dev/null 2>&1; }

if [[ ${1:-} == --uninstall ]]; then
    if have_systemd; then systemctl --user disable --now samsond.service 2>/dev/null || true; fi
    command -v gnome-extensions >/dev/null && gnome-extensions disable "$uuid" >/dev/null 2>&1 || true
    rm -f "$app" "$icon" "$mime" "$unit" "$dbussvc" "$scripts/Seal with Samson" "$scripts/Open with Samson"
    rm -rf "$ext"
    if have_systemd; then systemctl --user daemon-reload; fi
    command -v update-mime-database >/dev/null && update-mime-database "$data/mime" >/dev/null 2>&1 || true
    command -v update-desktop-database >/dev/null && update-desktop-database "$data/applications" >/dev/null 2>&1 || true
    echo "Samson's desktop pieces removed. ~/Samson and your keys are untouched."
    exit 0
fi

for b in samson samson-cli samsond; do
    [[ -x $bin/$b ]] || { echo "missing $bin/$b -- run ./build.sh first"; exit 1; }
done
fill() { sed -e "s|@BIN@|$bin|g" -e "s|@ROOT@|$root|g" "$1"; }

mkdir -p "$(dirname "$app")" "$(dirname "$icon")" "$(dirname "$mime")" "$scripts" "$(dirname "$unit")"
fill "$root/resources/desktop/io.github.example.Samson.desktop.in" > "$app"
cp "$root/resources/icons/scalable/apps/samson-logo.svg" "$icon"
cp "$root/resources/desktop/samson-mime.xml" "$mime"
fill "$root/nautilus/seal-with-samson.sh.in" > "$scripts/Seal with Samson"
fill "$root/nautilus/open-with-samson.sh.in" > "$scripts/Open with Samson"
chmod 755 "$scripts/Seal with Samson" "$scripts/Open with Samson"
fill "$root/systemd/samsond.service.in" > "$unit"
command -v update-mime-database >/dev/null && update-mime-database "$data/mime" >/dev/null 2>&1 || true
command -v update-desktop-database >/dev/null && update-desktop-database "$data/applications" >/dev/null 2>&1 || true
command -v gtk-update-icon-cache >/dev/null && gtk-update-icon-cache -q -t "$data/icons/hicolor" 2>/dev/null || true
echo "installed: menu entry + icon, .smsn file type, Nautilus Scripts (Seal / Open with Samson)"

# s011 (M7): the tile. The D-Bus service lets it start Samson (Open…, Drop
# Files to Seal…) when the window is not open; the extension is the tile.
mkdir -p "$(dirname "$dbussvc")" "$ext/icons"
printf '[D-BUS Service]\nName=io.github.example.Samson\nExec=%s/samson --gapplication-service\n' "$bin" > "$dbussvc"
cp "$root/shell-extension/$uuid/metadata.json" "$root/shell-extension/$uuid/extension.js" \
   "$root/shell-extension/$uuid/stylesheet.css" "$ext/"
cp "$root/resources/icons/scalable/apps/samson-logo-symbolic.svg" "$ext/icons/"
new_ext=1
if command -v gnome-extensions >/dev/null && gnome-extensions info "$uuid" >/dev/null 2>&1; then new_ext=0; fi
if command -v gnome-extensions >/dev/null && gnome-extensions enable "$uuid" >/dev/null 2>&1; then
    echo "installed: the GNOME tile (enabled)"
elif [[ -z ${SAMSON_NO_SYSTEMD:-} ]] && command -v gsettings >/dev/null && gsettings get org.gnome.shell enabled-extensions >/dev/null 2>&1; then
    # GNOME does not know it yet: put it on the list it reads at login.
    cur=$(gsettings get org.gnome.shell enabled-extensions)
    if [[ $cur != *"'$uuid'"* ]]; then
        if [[ $cur == "@as []" || $cur == "[]" ]]; then new="['$uuid']"; else new="${cur%]}, '$uuid']"; fi
        gsettings set org.gnome.shell enabled-extensions "$new"
    fi
    echo "installed: the GNOME tile (switched on for your next login)"
else
    echo "installed: the GNOME tile"
fi
if [[ $new_ext == 1 ]]; then
    echo "  -> GNOME finds a NEW extension only at login: log out and back in."
else
    echo "  -> a changed tile shows after you log out and back in."
fi

if have_systemd; then
    systemctl --user daemon-reload
    systemctl --user enable samsond.service >/dev/null 2>&1
    systemctl --user restart samsond.service
    sleep 1
    if systemctl --user is-active --quiet samsond.service; then
        echo "samsond: running -- drop files in ~/Samson/seal"
    else
        echo "samsond did NOT start -- send me: journalctl --user -u samsond -n 20"
        exit 1
    fi
else
    echo "(no systemd user session here: samsond.service written, not started)"
fi
