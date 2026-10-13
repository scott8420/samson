#!/usr/bin/env bash
# Install tools/61-samson.rules (one time, needs sudo): stops GNOME from
# automounting an unlocked Samson container, so opening one never asks for a
# password. Samson mounts it itself. Undo: sudo rm /etc/udev/rules.d/61-samson.rules
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
sudo install -m 0644 "$here/61-samson.rules" /etc/udev/rules.d/61-samson.rules
sudo udevadm control --reload
echo "installed /etc/udev/rules.d/61-samson.rules (takes effect at the next Open)"
