#!/usr/bin/env bash
# gui_tile_app_xvfb.sh -- the APP side of the GNOME tile (M7, s011), on a
# virtual display: D-Bus activation by ActivateAction (as the tile calls it),
# the Drop to Seal window with a REAL drag from another app, the tile's
# open-container (PIN dialog at once), and the star (default container) on
# the Containers page with Ctrl+Z. The tile itself: tests/gui_tile_shell.sh.
#
#   tests/gui_tile_app_xvfb.sh [build-dir]
#     needs: xvfb, xdotool, imagemagick, softhsm2, opensc, dbus-daemon, gdbus,
#            cryptsetup, python3 with dbus + gi (+ GTK 3 for the drag source)
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
B="$(cd "${1:-$here/../build}" && pwd)"
for t in Xvfb xdotool import softhsm2-util pkcs11-tool dbus-daemon gdbus cryptsetup; do
    command -v $t >/dev/null || { echo "SKIP: $t not installed"; exit 0; }
done
mockpy=""; gtkpy=""
for p in python3 python3.12 python3.11; do
    command -v $p >/dev/null || continue
    [[ -z $mockpy ]] && $p -c 'import dbus, dbus.mainloop.glib; from gi.repository import GLib' 2>/dev/null && mockpy=$p
    [[ -z $gtkpy ]] && $p -c 'import gi; gi.require_version("Gtk","3.0"); from gi.repository import Gtk' 2>/dev/null && gtkpy=$p
done
[[ -n $mockpy && -n $gtkpy ]] || { echo "SKIP: python3-dbus / python3-gi / GTK 3 typelib"; exit 0; }
mod=""
for m in /usr/lib/softhsm/libsofthsm2.so /usr/lib64/pkcs11/libsofthsm2.so; do [[ -f $m ]] && mod=$m && break; done
[[ -n $mod ]] || { echo "SKIP: softhsm2 module not found"; exit 0; }

W="$(mktemp -d)"; echo "work + screenshots: $W"
export HOME=$W SOFTHSM2_CONF=$W/softhsm2.conf XDG_CONFIG_HOME=$W/config XDG_DATA_HOME=$W/share XDG_RUNTIME_DIR=$W/run
export SAMSON_CATALOG_DIR="$W/catalog"   # s012: a test never writes the real catalog
export DISPLAY=:95 GDK_BACKEND=x11 GSK_RENDERER=cairo NO_AT_BRIDGE=1 GTK_A11Y=none SAMSON_PKCS11_MODULE=$mod
export SAMSON_HOT_DIR=$W/Samson
mkdir -p $W/tokens $W/run $W/media $W/share/dbus-1/services; chmod 700 $W/run
printf 'directories.tokendir = %s/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' $W > $SOFTHSM2_CONF
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  PASS  $1"; }
bad() { fail=$((fail+1)); echo "  FAIL  $1"; }
chk() { local n=$1; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }
shot() { import -window root "$W/$1.png"; }
logged() { grep -q "$1" $W/app.log; }

cat > $W/bus.conf <<BUS
<busconfig><type>system</type><listen>unix:path=$W/sys.sock</listen>
<policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/><allow user="*"/></policy>
<auth>EXTERNAL</auth></busconfig>
BUS
dbus-daemon --config-file=$W/bus.conf --fork --print-pid > $W/sys.pid
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=$W/sys.sock
# The D-Bus service file, as tools/install-desktop.sh writes it -- the app is
# started BY the bus (with this test's environment, through a wrapper).
cat > $W/samson-svc <<SH
#!/bin/sh
exec "$B/samson" --gapplication-service >>$W/app.log 2>&1
SH
chmod 755 $W/samson-svc
printf '[D-BUS Service]\nName=io.github.example.Samson\nExec=%s\n' "$W/samson-svc" > $W/share/dbus-1/services/io.github.example.Samson.service
cat > $W/session.conf <<BUS
<busconfig><type>session</type><listen>unix:path=$W/sess.sock</listen>
<servicedir>$W/share/dbus-1/services</servicedir>
<policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy>
<auth>EXTERNAL</auth></busconfig>
BUS
dbus-daemon --config-file=$W/session.conf --fork --print-pid > $W/sess.pid
export DBUS_SESSION_BUS_ADDRESS=unix:path=$W/sess.sock
setsid $mockpy $here/udisks_mock.py $W/media $W/udisks.log </dev/null >/dev/null 2>&1 & mockpid=$!
[[ -e /tmp/.X95-lock ]] && { echo "display :95 is taken (an old run?)"; exit 1; }
Xvfb :95 -screen 0 1100x750x24 >/dev/null 2>&1 & xpid=$!
trap 'pkill -x samson; pkill -f "^[^ ]*python[0-9.]* .*drag_source.py"; kill $xpid $mockpid $(cat $W/sys.pid) $(cat $W/sess.pid) 2>/dev/null' EXIT
for _ in $(seq 50); do grep -q ready $W/udisks.log 2>/dev/null && break; sleep 0.1; done
sleep 1
act() { gdbus call --session -d io.github.example.Samson -o /io/github/example/Samson -m org.freedesktop.Application.ActivateAction "$@" "{}" >>$W/act.log 2>&1; }

echo "-- keys (SoftHSM) and one container --"
for t in nfc ci; do
    softhsm2-util --init-token --free --label "yk-$t" --pin 123456 --so-pin 12345678 >/dev/null
    pkcs11-tool --module $mod --token-label yk-$t --login --pin 123456 --keypairgen --key-type EC:prime256v1 \
        --id 03 --label "Key Management" --usage-derive >/dev/null 2>&1
done
serial() { pkcs11-tool --module $mod -L 2>/dev/null | awk -v l="yk-$1" '/token label/ {lab=$NF} /serial num/ {if (lab==l) print $NF}'; }
echo 123456 | $B/samson-cli --module $mod keys add-yubikey --serial $(serial nfc) --label "5C NFC" >/dev/null 2>&1
echo 123456 | $B/samson-cli --module $mod keys add-yubikey --serial $(serial ci) --label "5Ci" >/dev/null 2>&1
mkfifo $W/fifo; $B/samson-cli keys add-recovery <$W/fifo >$W/paper 2>&1 & pid=$!
exec 7>$W/fifo; for _ in $(seq 50); do grep -q Fingerprint $W/paper && break; sleep 0.1; done
code=$(sed -n '/SAMSON RECOVERY KEY/,/Fingerprint/p' $W/paper | grep -E '^    [A-Z2-7]{4} ' | sed 's/^ *//' | tr '\n' ' ')
echo "$code" >&7; exec 7>&-; wait $pid
$B/samson-cli container create $W/Vault.samson --size 64M >/dev/null 2>&1
$B/samson-cli container close $W/Vault.samson >/dev/null 2>&1
L=$W/config/samson/containers.json
chk "setup: Vault made, listed, locked" bash -c "grep -q Vault.samson $L && $B/samson-cli container list | grep -q 'Vault.samson.*locked'"

echo "-- the tile's Drop Files to Seal…: the bus starts Samson, the drop window opens --"
act drop "[]"; sleep 4
chk "D-Bus activation started Samson (--gapplication-service)" bash -c "pgrep -x samson >/dev/null"
chk "the drop window is up (title 'Drop to Seal')" bash -c "xdotool search --name '^Drop to Seal$' >/dev/null"
chk "no main window with it" bash -c "! xdotool search --onlyvisible --name '^Samson$' >/dev/null 2>&1"
shot 01-drop-window
echo "-- a real drag from another app: a file and a folder --"
mkdir -p $W/out/Receipts/2025; echo "receipt one" > $W/out/Receipts/2025/r1.txt; head -c 50000 /dev/urandom > $W/out/scan.pdf
cp $W/out/scan.pdf $W/scan.orig
(setsid $gtkpy $here/drag_source.py $W/out/scan.pdf $W/out/Receipts </dev/null >/dev/null 2>&1 &); sleep 2
xdotool mousemove 790 455 mousedown 1; sleep 0.3
for x in 700 600 500 400 300 200 190; do xdotool mousemove $x $(( 455 - (790-x)/4 )); sleep 0.1; done
xdotool mousemove 190 150; sleep 0.5; xdotool mousemove 192 152; sleep 0.5; shot 02-hover
xdotool mouseup 1; sleep 4
shot 03-dropped
chk "sealed: Samson/sealed/scan.pdf.smsn" test -f $W/Samson/sealed/scan.pdf.smsn
chk "sealed: the folder as ONE Receipts.tar.zst.smsn" test -f $W/Samson/sealed/Receipts.tar.zst.smsn
chk "originals moved to seal-done (file and folder)" bash -c "test -f $W/Samson/seal-done/scan.pdf && test -f $W/Samson/seal-done/Receipts/2025/r1.txt && ! test -e $W/out/scan.pdf"
chk "s012: the drop window recorded both in the catalog" bash -c "test \$(ls $W/catalog/inbox/*.entry.smsn | wc -l) -eq 2"
chk "the paper code opens it -- same bytes" bash -c "mkdir -p $W/check && echo '$code' | $B/samson-cli open --recovery -o $W/check $W/Samson/sealed/scan.pdf.smsn >/dev/null 2>&1 && cmp -s $W/check/scan.pdf $W/scan.orig"
chk "log: counts only (no names)" bash -c "grep -q 'drop window: 2 sealed, 0 not' $W/app.log && ! grep -q 'scan.pdf\|Receipts' $W/app.log"
echo "-- a .smsn dropped: left alone, said so --"
pkill -f "^[^ ]*python[0-9.]* .*drag_source.py"; sleep 0.5
cp $W/Samson/sealed/scan.pdf.smsn $W/out/again.smsn
(setsid $gtkpy $here/drag_source.py $W/out/again.smsn </dev/null >/dev/null 2>&1 &); sleep 2
xdotool mousemove 790 455 mousedown 1; sleep 0.3
for x in 700 500 300 190; do xdotool mousemove $x 300; sleep 0.1; done
xdotool mousemove 190 150; sleep 0.5; xdotool mousemove 192 152; sleep 0.5; xdotool mouseup 1; sleep 2
shot 04-smsn
chk ".smsn left where it was" test -f $W/out/again.smsn
chk "log: 2 sealed, 1 not (the window's running count)" logged "drop window: 2 sealed, 1 not"
chk "log: once per batch" bash -c "[[ \$(grep -c 'drop window: ' $W/app.log) == 2 ]]"
pkill -f "^[^ ]*python[0-9.]* .*drag_source.py"
DW=$(xdotool search --name '^Drop to Seal$' | head -1)
xdotool mousemove 190 30 click 1; sleep 0.3; xdotool key ctrl+w
sleep 2
chk "closing the drop window ends Samson (nothing else open)" bash -c "! pgrep -x samson >/dev/null"

echo "-- the tile's Open… on a container: the window, PIN dialog at once --"
act open-container "[<'$W/Vault.samson'>]"; sleep 4
shot 05-pin
chk "log: tile asked to open a container" logged "tile: open a container"
xdotool type --delay 20 123456; xdotool key Return; sleep 4
shot 06-opened
chk "opened -- mounted (CLI agrees)" bash -c "$B/samson-cli container list | grep -q 'Vault.samson.*open at'"
act open-container "[<'$W/Vault.samson'>]"; sleep 2
chk "open-container on an OPEN one does not ask again (Show in Files)" bash -c "[[ \$(grep -c 'tile: open a container' $W/app.log) == 2 ]] && [[ \$(grep -c 'Unlock keyfile' $W/udisks.log) == 2 ]]"
$B/samson-cli container close $W/Vault.samson >/dev/null 2>&1

echo "-- the star: the default container, with Ctrl+Z --"
WID=$(xdotool search --onlyvisible --name '^Samson$' | head -1)
xdotool windowmove $WID 0 0; sleep 1; shot 07-containers
# The star: top right of the first card (the window at 0,0, 1000 wide; s014: the grid, half width).
xdotool mousemove 566 129 click 1; sleep 1
shot 08-starred
chk "the star makes Vault the default (containers.json)" grep -q "\"default\": \"$W/Vault.samson\"" $L
xdotool key ctrl+z; sleep 1
chk "Ctrl+Z takes the star off" bash -c "! grep -q '\"default\"' $L"
xdotool key ctrl+shift+z; sleep 1
chk "Ctrl+Shift+Z puts it back" grep -q "\"default\"" $L
shot 09-redo
echo "-----------------------------------------------"
echo "$pass pass / $fail fail"
[[ $fail -eq 0 ]]
