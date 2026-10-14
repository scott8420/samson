#!/usr/bin/env bash
# gui_frame_xvfb.sh -- the window's frame (s013, M9): the sidebar and the
# info panel -- their keys (Ctrl+Shift+B / I, as Folio), the handle that
# sizes a panel, drags it shut, and pulls a hidden one out from the edge;
# the ✕; a folded group; the pages by Ctrl+1..6; all remembered in
# ~/.config/samson/window.ini across a restart.
#
#   tests/gui_frame_xvfb.sh [build-dir]     needs: xvfb, xdotool, imagemagick, dbus-run-session
# Click points assume the 1000x700 window at the top left (no window manager).
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
B="$(cd "${1:-$here/../build}" && pwd)"
for t in Xvfb xdotool import dbus-run-session; do
    command -v $t >/dev/null || { echo "SKIP: $t not installed"; exit 0; }
done
W="$(mktemp -d)"; echo "work + screenshots: $W"
export HOME=$W XDG_CONFIG_HOME=$W/config XDG_DATA_HOME=$W/data XDG_RUNTIME_DIR=$W/run SAMSON_CATALOG_DIR=$W/catalog
export DISPLAY=:91 GDK_BACKEND=x11 GSK_RENDERER=cairo NO_AT_BRIDGE=1 GTK_A11Y=none
mkdir -p $W/run; chmod 700 $W/run
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  PASS  $1"; }
bad() { fail=$((fail+1)); echo "  FAIL  $1"; }
chk() { local n=$1; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }
shot() { import -window root "$W/$1.png"; }
drag() { xdotool mousemove $1 $2 mousedown 1; sleep 0.2
         local x; for x in $(seq $1 $(( ($3-$1)/8 )) $3); do xdotool mousemove $x $2; sleep 0.05; done
         xdotool mousemove $3 $2; sleep 0.2; xdotool mouseup 1; sleep 0.6; }
INI=$W/config/samson/window.ini
ini() { grep -q "^$1=$2\$" $INI; }
start() { (dbus-run-session -- "$B/samson" >>$W/app.log 2>&1 &); sleep 3; }
quit() { xdotool key ctrl+q; sleep 1.5; pkill -x samson; sleep 0.3; }
winw() { xdotool search --onlyvisible --name '^Samson$' getwindowgeometry 2>/dev/null | sed -n 's/.*Geometry: \([0-9]*\)x.*/\1/p' | head -1; }

$B/samson-cli archive init alpha --outbox $W/out $W >/dev/null 2>&1
$B/samson-cli archive init beta --outbox $W/out $W >/dev/null 2>&1
Xvfb :91 -screen 0 1100x750x24 >/dev/null 2>&1 & xpid=$!
trap 'pkill -x samson; kill $xpid 2>/dev/null' EXIT
sleep 1

echo "-- first start: sidebar out, info in; the pages by key --"
start; shot 00-first
for k in 2 3 4 5 6 1; do xdotool key ctrl+$k; sleep 0.5; done; shot 01-pages
quit
chk "window.ini written on quit" test -f $INI
chk "defaults: sidebar shown 210 wide, info hidden" bash -c "grep -q '^sidebar=true' $INI && grep -q '^sidebar-width=210' $INI && grep -q '^info=false' $INI"

echo "-- the sidebar's handle: wider, then dragged shut, then pulled out --"
start
drag 217 400 297; shot 02-wider
quit
w=$(sed -n 's/^sidebar-width=//p' $INI)
chk "dragged 80 px wider: remembered (~290, got $w)" bash -c "(( $w >= 275 && $w <= 305 ))"
start; shot 03-restart-wide
drag 297 400 40; shot 04-shut
xdotool key ctrl+shift+b; sleep 0.6; xdotool key ctrl+shift+b; sleep 0.6; shot 05-key-twice
quit
chk "dragged shut, Ctrl+Shift+B twice -> shut again: remembered" ini sidebar false
start; shot 06-restart-shut
drag 7 400 120; shot 07-pulled-out
quit
chk "pulled out from the window's left edge" ini sidebar true

echo "-- the info panel: Ctrl+Shift+I, the ✕, the right edge --"
start
xdotool key ctrl+shift+i; sleep 0.8; shot 08-info
quit
chk "Ctrl+Shift+I opens it (remembered)" ini info true
start; shot 09-info-restart
w=$(winw); xdotool mousemove $(( w - 32 )) 84 click 1; sleep 0.8; shot 10-info-closed   # the ✕
quit
chk "the ✕ closes it" ini info false
start
w=$(winw); drag $(( w - 7 )) 400 $(( w - 100 )); shot 11-info-pulled
quit
chk "pulled out from the window's right edge" ini info true

echo "-- a group folded stays folded; a pick from the sidebar --"
start
sw=$(sed -n 's/^sidebar-width=//p' $INI); fx=$(( sw - 15 ))                  # the chevrons' x
xdotool mousemove $fx 179 click 1; sleep 0.8; shot 12-archives-folded     # Archives' chevron
xdotool mousemove $fx 116 click 1; sleep 0.8                                # Containers' chevron
quit
chk "folded groups remembered" bash -c "grep -q '^folded=.*archives' $INI && grep -q '^folded=.*containers' $INI"
start; shot 13-folded-restart
xdotool mousemove $fx 116 click 1; sleep 0.8                                # Containers open again
xdotool mousemove $fx 179 click 1; sleep 0.8; shot 14-archives-open         # Archives open again
xdotool mousemove 80 235 click 1; sleep 1; shot 15-beta-picked              # "beta" under Archives
chk "a pick in the sidebar opens its page" grep -q "page: archive" $W/app.log
quit
chk "nothing folded now" ini folded ""

echo "-----------------------------------------------"
echo "$pass pass / $fail fail   (screenshots in $W)"
[[ $fail -eq 0 ]]
