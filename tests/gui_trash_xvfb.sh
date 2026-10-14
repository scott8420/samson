#!/usr/bin/env bash
# gui_trash_xvfb.sh -- Samson Trash (s014, M10 CP3a): Library -> Trash /
# Ctrl+8; cards two across; Put Back (to seal-done); Delete Permanently asks
# -- Cancel keeps it, Delete Permanently removes it; Empty asks, then all
# go; a double-click puts back; the .smsn files are never touched;
# Preferences -> Originals writes its switches.
#
#   tests/gui_trash_xvfb.sh [build-dir]     needs: xvfb, xdotool, imagemagick, dbus-run-session
# Click points: Samson 1000x700 at the top left; an alert at the top left.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
B="$(cd "${1:-$here/../build}" && pwd)"
for t in Xvfb xdotool import dbus-run-session; do
    command -v $t >/dev/null || { echo "SKIP: $t not installed"; exit 0; }
done
W="$(mktemp -d)"; echo "work + screenshots: $W"
export HOME=$W XDG_CONFIG_HOME=$W/config XDG_DATA_HOME=$W/data XDG_RUNTIME_DIR=$W/run SAMSON_CATALOG_DIR=$W/catalog
export SAMSON_HOT_DIR=$W/Samson DISPLAY=:94 GDK_BACKEND=x11 GSK_RENDERER=cairo NO_AT_BRIDGE=1 GTK_A11Y=none
mkdir -p $W/run $W/Samson/seal-done $W/Samson/sealed; chmod 700 $W/run
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  PASS  $1"; }
bad() { fail=$((fail+1)); echo "  FAIL  $1"; }
chk() { local n=$1; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }
shot() { import -window root "$W/$1.png"; }
click() { xdotool mousemove $1 $2 click 1; sleep ${3:-0.8}; }
T=$W/Samson/trash
mk() {   # slot name file|dir moved_at
    local slot=$T/$1; mkdir -p "$slot"
    if [[ $3 == dir ]]; then mkdir -p "$slot/$2/sub"; echo x > "$slot/$2/sub/a.txt"; else echo "$2" > "$slot/$2"; fi
    echo "sealed $2" > "$W/Samson/sealed/$2.smsn"
    printf '{"name": "%s", "from": "%s", "moved_at": "%s", "bytes": 1234567, "sealed": "%s"}' \
        "$2" "$W/Samson/seal-done/$2" "$4" "$W/Samson/sealed/$2.smsn" > "$slot/item.json"
}
mk 20261014-100000.000000001-a "return.pdf" file 2026-10-14T10:00:00Z
mk 20261001-100000.000000001-b "Taxes" dir 2026-10-01T10:00:00Z
mk 20260901-100000.000000001-c "notes.txt" file 2026-09-01T10:00:00Z
mk 20260801-100000.000000001-d "old.txt" file 2026-08-01T10:00:00Z
slots() { find "$T" -mindepth 1 -maxdepth 1 -type d | wc -l; }
start() { (dbus-run-session -- "$B/samson" >>$W/app.log 2>&1 &); sleep 3; }

Xvfb :94 -screen 0 1100x750x24 >/dev/null 2>&1 & xpid=$!
trap 'pkill -x samson; kill $xpid 2>/dev/null' EXIT
sleep 1

echo "-- Ctrl+8: Samson Trash, newest first --"
start
xdotool key ctrl+8; sleep 1; shot 00-trash
chk "four in Samson Trash" test "$(slots)" -eq 4

echo "-- Put Back --"
click 400 140; click 573 30 1; shot 01-put-back
chk "return.pdf back in seal-done" test -f "$W/Samson/seal-done/return.pdf"
chk "three left" test "$(slots)" -eq 3

echo "-- Delete Permanently: asks; Cancel keeps it --"
click 400 140; click 639 30 1.2; shot 02-ask
click 439 97 1; shot 03-cancelled
chk "Cancel: still three" test "$(slots)" -eq 3
click 400 140; click 639 30 1.2; click 146 97 1; shot 04-deleted
chk "Delete Permanently: Taxes gone for good" bash -c "! ls '$T'/*/Taxes >/dev/null 2>&1 && test \$(find '$T' -mindepth 1 -maxdepth 1 -type d | wc -l) -eq 2"

echo "-- a double-click puts back --"
xdotool mousemove 400 140 click --repeat 2 --delay 80 1; sleep 1; shot 05-double
chk "notes.txt back in seal-done by a double-click" test -f "$W/Samson/seal-done/notes.txt"

echo "-- Empty: asks, then all go --"
click 704 30 1.2; shot 06-empty-ask
click 146 97 1; shot 07-emptied
chk "Samson Trash empty" test "$(slots)" -eq 0
chk "the sealed files untouched" bash -c "ls '$W/Samson/sealed/'*.smsn | wc -l | grep -qx 4"

echo "-- Preferences -> Originals --"
xdotool key ctrl+comma; sleep 1.2; click 60 231; shot 08-prefs-originals
click 770 388 1
chk "auto_trash off in settings.json" grep -q '"auto_trash": false' $W/config/samson/settings.json
xdotool key ctrl+q; sleep 1.5
chk "no GTK warnings" bash -c "! grep -q 'Gtk-WARNING\|Gtk-CRITICAL' $W/app.log"

echo "-----------------------------------------------"
echo "$pass pass / $fail fail   (screenshots in $W)"
[[ $fail -eq 0 ]]
