#!/usr/bin/env bash
# install-brave.sh -- s020 (M15 CP5): Samson's passwords in Brave.
#   Tells Brave where samson-host is (a native messaging host manifest):
#     ~/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/io.github.example.samson.json
#   and says how to load the extension (browser/extension) -- Brave wants
#   that click from you: brave://extensions -> Developer mode -> Load unpacked.
#
#   tools/install-brave.sh              install (or refresh) -- after ./build.sh
#   tools/install-brave.sh --uninstall  take the host manifest out
#   SAMSON_NM_DIR=dir                   another browser's NativeMessagingHosts (tests: Chromium)
#
# The paths point at THIS build folder: re-run it if the project moves.
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bin="${SAMSON_BIN:-$root/build}"
conf="${XDG_CONFIG_HOME:-$HOME/.config}"
dir="${SAMSON_NM_DIR:-$conf/BraveSoftware/Brave-Browser/NativeMessagingHosts}"
man="$dir/io.github.example.samson.json"

if [[ ${1:-} == --uninstall ]]; then
    rm -f "$man"
    echo "Samson's Brave helper removed. (Remove the extension itself in brave://extensions.)"
    exit 0
fi
[[ -x $bin/samson-host ]] || { echo "missing $bin/samson-host -- run ./build.sh first"; exit 1; }
mkdir -p "$dir"
sed -e "s|@BIN@|$bin|g" "$root/browser/io.github.example.samson.json.in" > "$man"
echo "installed: Samson's helper for Brave -> $man"
echo ""
echo "Now, once, in Brave:"
echo "  1. Go to  brave://extensions"
echo "  2. Turn on  Developer mode  (top right)"
echo "  3. Load unpacked  -> pick this folder:"
echo "       $root/browser/extension"
echo "  4. Pin it: the puzzle piece in the toolbar -> the pin beside Samson"
