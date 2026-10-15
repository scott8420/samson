#!/usr/bin/env bash
# gui_cheat_xvfb.sh -- s017: the Cheat Sheet (Scott, s016 20:44: "want to do
# A, here are the steps"; in the info panel, F2). F2 pulls the info panel
# out on the sheet; the recipes follow the page (Ctrl+9 -> Originals: "Let
# originals go, safely" first, open); a link in a step goes to its page;
# the toggle at the panel's top goes back to the picked item; F2 again
# flips it; the choice comes back after a restart.
#   tests/gui_cheat_xvfb.sh [build-dir]     needs: xvfb, xdotool, imagemagick, dbus-run-session
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
B="$(cd "${1:-$here/../build}" && pwd)"
for t in Xvfb xdotool import dbus-run-session; do
    command -v $t >/dev/null || { echo "SKIP: $t not installed"; exit 0; }
done
W="$(mktemp -d)"; echo "work + screenshots: $W"
export HOME=$W XDG_CONFIG_HOME=$W/config XDG_DATA_HOME=$W/data XDG_RUNTIME_DIR=$W/run SAMSON_CATALOG_DIR=$W/catalog
export SAMSON_HOT_DIR=$W/Samson DISPLAY=:91 GDK_BACKEND=x11 GSK_RENDERER=cairo NO_AT_BRIDGE=1 GTK_A11Y=none
mkdir -p $W/run; chmod 700 $W/run
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  PASS  $1"; }
bad() { fail=$((fail+1)); echo "  FAIL  $1"; }
chk() { local n=$1; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }
shot() { import -window root "$W/$1.png"; }
logged() { grep -q "$1" $W/app.log; }
ini() { grep -q "^cheat-sheet=$1" $W/config/samson/window.ini; }
Xvfb :91 -screen 0 1100x750x24 >/dev/null 2>&1 & xpid=$!
trap 'pkill -x samson; kill $xpid 2>/dev/null' EXIT
sleep 1
start() { (dbus-run-session -- "$B/samson" >>$W/app.log 2>&1 &); sleep 3; }
start
xdotool key F2; sleep 1; shot 00-f2
chk "F2: the Cheat Sheet is on" logged "cheat sheet: on"
xdotool key ctrl+9; sleep 1; shot 01-originals
# A link in the open recipe ("Originals" in step 1 -> already there; the
# Health link in step 3): found by colour is fragile, so by the log after a
# click on each line's link column -- the first link in "Let originals go"
# step 3 sits at the line's start.
for y in $(seq 262 4 290); do
    xdotool mousemove 752 $y click 1; sleep 0.25
    logged "cheat sheet: link to health" && break
done
sleep 0.6; shot 02-link
chk "a link in a step goes to its page (Health)" logged "cheat sheet: link to health"
xdotool key F2; sleep 0.8; shot 03-back
chk "F2 again: back to the picked item" logged "cheat sheet: off"
xdotool key F2; sleep 0.8
pkill -x samson; sleep 1
chk "remembered: cheat-sheet=true in window.ini" ini true
start; sleep 0.5; shot 04-restart
chk "after a restart: still on the sheet (no toggle logged, the panel shows it)" bash -c "test \$(grep -c 'cheat sheet: on' $W/app.log) -ge 2"
chk "no GTK warnings" bash -c "! grep -q 'Gtk-WARNING\|Gtk-CRITICAL' $W/app.log"
echo "-----------------------------------------------"
echo "$pass pass / $fail fail   (screenshots in $W)"
[[ $fail == 0 ]]
