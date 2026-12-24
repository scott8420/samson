#!/usr/bin/env bash
# uninstall.sh -- s021: take Samson out of GNOME. The undo of ./install.sh.
#
# Removes: the programs in ~/.local/lib/samson, menu entry, icon, .smsn type, Nautilus Scripts, samsond (stopped
# and disabled), the Quick Settings tile, Brave's helper manifest, and the
# udev rule (sudo).
#
# KEEPS -- never touched here:
#   ~/Samson                  your sealed files, hot folder, archive
#   ~/.config/samson          the keyring (which YubiKeys + paper key open things)
#   this folder               the source
# Sealed files stay sealed; ./install.sh puts it all back.
#
#   ./uninstall.sh
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
rule=/etc/udev/rules.d/61-samson.rules

[[ $# -eq 0 ]] || { echo "usage: ./uninstall.sh"; exit 2; }
step() { echo ""; echo "== $*"; }

step "Desktop pieces"
"$root/tools/install-desktop.sh" --uninstall

step "Programs"
lib="$HOME/.local/lib/samson"
for p in samson samson-cli samsond samson-host; do rm -f "$lib/$p" "$lib/.$p.new"; done
rmdir "$lib" 2>/dev/null || true
echo "removed the programs in $lib"

step "Brave"
"$root/tools/install-brave.sh" --uninstall

step "udev rule"
if [[ -f $rule ]]; then
    echo "This step needs your password (sudo)."
    sudo rm -f "$rule"
    sudo udevadm control --reload
    echo "removed $rule"
else
    echo "not installed -- nothing to do"
fi

echo ""
echo "Samson is uninstalled. Kept: ~/Samson, ~/.config/samson (your keys), and this folder."
echo "The tile leaves GNOME at your next login."
