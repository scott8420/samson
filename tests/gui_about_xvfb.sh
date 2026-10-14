#!/usr/bin/env bash
# gui_about_xvfb.sh -- s015: About (F1) has two tabs in its title bar, About
# and Credits; Credits lists who made Samson and what it is built on.
#   tests/gui_about_xvfb.sh [build-dir]     needs: xvfb, xdotool, imagemagick, dbus-run-session
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
B="$(cd "${1:-$here/../build}" && pwd)"
for t in Xvfb xdotool import dbus-run-session; do
    command -v $t >/dev/null || { echo "SKIP: $t not installed"; exit 0; }
done
W="$(mktemp -d)"; echo "work + screenshots: $W"
export HOME=$W XDG_CONFIG_HOME=$W/config XDG_DATA_HOME=$W/data XDG_RUNTIME_DIR=$W/run SAMSON_CATALOG_DIR=$W/catalog
export SAMSON_HOT_DIR=$W/Samson DISPLAY=:92 GDK_BACKEND=x11 GSK_RENDERER=cairo NO_AT_BRIDGE=1 GTK_A11Y=none
mkdir -p $W/run; chmod 700 $W/run
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  PASS  $1"; }
bad() { fail=$((fail+1)); echo "  FAIL  $1"; }
chk() { local n=$1; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }
shot() { import -window root "$W/$1.png"; }
Xvfb :92 -screen 0 1100x750x24 >/dev/null 2>&1 & xpid=$!
trap 'pkill -x samson; kill $xpid 2>/dev/null' EXIT
sleep 1
(dbus-run-session -- "$B/samson" >>$W/app.log 2>&1 &); sleep 3
xdotool key F1; sleep 1.2; shot 00-about
chk "About opens on F1" bash -c "xdotool search --name 'About Samson' >/dev/null"
xdotool key ctrl+Page_Down 2>/dev/null; sleep 0.3
wid=$(xdotool search --name 'About Samson' | head -1)
eval "$(xdotool getwindowgeometry --shell "$wid")"
# The Credits tab: right half of the switcher in the middle of the title bar.
xdotool mousemove $((X + WIDTH / 2 + 40)) $((Y + 22)) click 1; sleep 1; shot 01-credits
chk "no GTK warnings" bash -c "! grep -q 'Gtk-WARNING\|Gtk-CRITICAL' $W/app.log"
echo "-----------------------------------------------"
echo "$pass pass / $fail fail   (screenshots in $W)"
[[ $fail == 0 ]]
