#!/usr/bin/env bash
# install.sh -- s021: build Samson and put ALL of it into GNOME, one command.
# Runs, in order:
#   1. ./build.sh                    (incremental; skip with --no-build)
#   2. tools/install-desktop.sh      menu entry, icon, .smsn type, Nautilus Scripts,
#                                    samsond (hot folder), the Quick Settings tile
#   3. tools/install-brave.sh        only if Brave is installed for you
#   4. tools/install-udev-rule.sh    sudo, once: no automount of open containers
#                                    (skipped when the installed rule is already current)
#
#   ./install.sh               build + install (or refresh after a new zip)
#   ./install.sh --no-build    install what is already in build/
#   Undo: ./uninstall.sh
#
# Everything points at THIS folder's build/: re-run it if the project moves.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
conf="${XDG_CONFIG_HOME:-$HOME/.config}"
rule=/etc/udev/rules.d/61-samson.rules

build=1
for a in "$@"; do
    case $a in
        --no-build) build=0 ;;
        *) echo "usage: ./install.sh [--no-build]"; exit 2 ;;
    esac
done

step() { echo ""; echo "== $*"; }

if [[ $build == 1 ]]; then
    step "Building"
    "$root/build.sh"
fi

step "Desktop: menu, file type, Nautilus Scripts, hot folder, tile"
"$root/tools/install-desktop.sh"

step "Brave"
if [[ -d $conf/BraveSoftware/Brave-Browser ]]; then
    "$root/tools/install-brave.sh"
else
    echo "Brave not found for this user -- skipped. (Later: tools/install-brave.sh)"
fi

step "udev rule (containers open without a password prompt)"
if [[ -f $rule ]] && cmp -s "$root/tools/61-samson.rules" "$rule"; then
    echo "already installed: $rule"
else
    echo "This step needs your password (sudo)."
    "$root/tools/install-udev-rule.sh"
fi

echo ""
echo "Samson is installed. A new GNOME tile shows after you log out and back in."
