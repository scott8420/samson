#!/usr/bin/env bash
# gui_prefs_xvfb.sh -- Preferences (s014, M10 CP2): ☰ -> Preferences / Ctrl+,;
# a switch writes settings.json at once; Style -> Dark re-styles the window
# live and again after a restart; colours from settings.json (a red sidebar
# icon); the window is one (hide on close, the same values when it comes
# back); a broken settings.json still starts.
#
#   tests/gui_prefs_xvfb.sh [build-dir]     needs: xvfb, xdotool, imagemagick, dbus-run-session
# Click points assume both windows at the top left (no window manager):
# Samson 1000x700, Preferences 840x600.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
B="$(cd "${1:-$here/../build}" && pwd)"
for t in Xvfb xdotool import convert dbus-run-session; do
    command -v $t >/dev/null || { echo "SKIP: $t not installed"; exit 0; }
done
W="$(mktemp -d)"; echo "work + screenshots: $W"
export HOME=$W XDG_CONFIG_HOME=$W/config XDG_DATA_HOME=$W/data XDG_RUNTIME_DIR=$W/run SAMSON_CATALOG_DIR=$W/catalog
export DISPLAY=:93 GDK_BACKEND=x11 GSK_RENDERER=cairo NO_AT_BRIDGE=1 GTK_A11Y=none
mkdir -p $W/run $W/config/samson; chmod 700 $W/run
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  PASS  $1"; }
bad() { fail=$((fail+1)); echo "  FAIL  $1"; }
chk() { local n=$1; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }
shot() { import -window root "$W/$1.png"; }
click() { xdotool mousemove $1 $2 click 1; sleep ${3:-0.8}; }
S=$W/config/samson/settings.json
has() { grep -q "\"$1\": $2" $S; }
start() { (dbus-run-session -- "$B/samson" >>$W/app.log 2>&1 &); sleep 3; }
quit() { xdotool key ctrl+q; sleep 1.5; pkill -x samson; sleep 0.3; }
# How light is the pixel at x,y of a shot (0..255).
lum() { convert "$W/$1.png" -crop 1x1+$2+$3 -colorspace Gray -format "%[fx:int(255*u)]" info:; }
reddish() { convert "$W/$1.png" -crop $2 -format %c histogram:info:- | grep -oE '\(\s*[0-9]+,\s*[0-9]+,\s*[0-9]+' | tr -d '( ' \
            | awk -F, '$1 > 200 && $2 < 70 && $3 < 70 { n++ } END { exit !(n > 0) }'; }

Xvfb :93 -screen 0 1100x750x24 >/dev/null 2>&1 & xpid=$!
trap 'pkill -x samson; kill $xpid 2>/dev/null' EXIT
sleep 1

echo "-- no settings.json: defaults; Ctrl+, opens Preferences --"
start; shot 00-start
light=$(lum 00-start 600 400)
chk "light by default (pixel $light)" test "$light" -gt 150
xdotool key ctrl+comma; sleep 1.5; shot 01-prefs
chk "Ctrl+, opens Preferences" bash -c "xdotool search --onlyvisible --name '^Preferences\$' >/dev/null"

echo "-- Sealing: the check-each-seal switch writes at once --"
click 60 117; shot 02-sealing
click 770 150; shot 03-switched
chk "prove_window_seals false in settings.json" has prove_window_seals false
click 770 150
chk "and back on" has prove_window_seals true

echo "-- Appearance: Style -> Dark, live --"
click 60 269; shot 04-appearance        # s014 CP3a: Originals sits above it now
click 727 149 1; xdotool key Down Down Return; sleep 1.2; shot 05-dark
chk "style dark in settings.json" has style '"dark"'
dark=$(lum 05-dark 950 400)
chk "the main window turned dark live (pixel $dark)" test "$dark" -lt 100

echo "-- close and come back: one window, the saved values --"
click 812 29 1
chk "closed (hidden)" bash -c "! xdotool search --onlyvisible --name '^Preferences\$' >/dev/null"
xdotool key ctrl+comma; sleep 1.2; shot 06-again
chk "Ctrl+, again: back" bash -c "xdotool search --onlyvisible --name '^Preferences\$' >/dev/null"
chk "only one Preferences window" test "$(xdotool search --name '^Preferences$' | wc -l)" -eq 1
quit

echo "-- after a restart: still dark --"
start; shot 07-restart
d2=$(lum 07-restart 600 400)
chk "dark after restart (pixel $d2)" test "$d2" -lt 100
quit

echo "-- colours from settings.json: red sidebar icons --"
echo '{"style": "light", "tiles": {"sidebar": "#ff0000"}}' > $S
start; shot 08-red
chk "a red sidebar icon (Catalog's)" reddish 08-red 40x40+15+373   # s020: +63, Passwords above
quit

echo "-- a broken settings.json: Samson still starts --"
echo '{ not json' > $S
start; shot 09-broken
chk "started with a broken settings.json" bash -c "pgrep -x samson >/dev/null"
quit
chk "no warnings from GTK in the log" bash -c "! grep -q 'Gtk-WARNING\|Gtk-CRITICAL' $W/app.log"

echo "-----------------------------------------------"
echo "$pass pass / $fail fail   (screenshots in $W)"
[[ $fail -eq 0 ]]
