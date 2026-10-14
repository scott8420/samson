#!/usr/bin/env bash
# gui_originals_xvfb.sh -- s015 (M10 CP3b): kept originals inside a container.
# A fake udisks (tests/udisks_mock.py) on a private system bus, SoftHSM keys,
# an "Originals" container named in Preferences. Locked: the Trash page says
# where originals live and that one waits; opened: Refresh shows File Them,
# which files the waiting one into the container's seal-done (the older one
# in ~/Samson/seal-done waits for the catalog).
#
#   tests/gui_originals_xvfb.sh [build-dir]
#     needs: what gui_containers_xvfb.sh needs
# Click points assume the 1000x700 window at the top left.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
B="$(cd "${1:-$here/../build}" && pwd)"
for t in Xvfb xdotool import softhsm2-util pkcs11-tool dbus-daemon gdbus cryptsetup; do
    command -v $t >/dev/null || { echo "SKIP: $t not installed"; exit 0; }
done
mockpy=""
for p in python3 python3.12 python3.11; do
    command -v $p >/dev/null && $p -c 'import dbus, dbus.mainloop.glib; from gi.repository import GLib' 2>/dev/null && mockpy=$p && break
done
[[ -n $mockpy ]] || { echo "SKIP: python3-dbus / python3-gi"; exit 0; }
mod=""
for m in /usr/lib/softhsm/libsofthsm2.so /usr/lib64/pkcs11/libsofthsm2.so; do [[ -f $m ]] && mod=$m && break; done
[[ -n $mod ]] || { echo "SKIP: softhsm2 module not found"; exit 0; }

W="$(mktemp -d)"; echo "work + screenshots: $W"
export HOME=$W SOFTHSM2_CONF=$W/softhsm2.conf XDG_CONFIG_HOME=$W/config XDG_RUNTIME_DIR=$W/run
export SAMSON_CATALOG_DIR="$W/catalog"   # s012: a test never writes the real catalog
export DISPLAY=:93 GDK_BACKEND=x11 GSK_RENDERER=cairo NO_AT_BRIDGE=1 GTK_A11Y=none SAMSON_PKCS11_MODULE=$mod
mkdir -p $W/tokens $W/run $W/media; chmod 700 $W/run
printf 'directories.tokendir = %s/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' $W > $SOFTHSM2_CONF
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  PASS  $1"; }
bad() { fail=$((fail+1)); echo "  FAIL  $1"; }
chk() { local n=$1; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }
shot() { import -window root "$W/$1.png"; }
click() { xdotool mousemove $1 $2 click 1; sleep ${3:-1}; }
logged() { grep -q "$1" $W/app.log; }
said()   { grep -q "$1" $W/udisks.log; }

# Buses: a private system bus for the fake udisks, a session bus for the app
# (and for the fake GNOME screen-lock signal).
cat > $W/bus.conf <<BUS
<busconfig><type>system</type><listen>unix:path=$W/sys.sock</listen>
<policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/><allow user="*"/></policy>
<auth>EXTERNAL</auth></busconfig>
BUS
dbus-daemon --config-file=$W/bus.conf --fork --print-pid > $W/sys.pid
export DBUS_SYSTEM_BUS_ADDRESS=unix:path=$W/sys.sock
sess=$(dbus-daemon --session --fork --print-address=1 --print-pid=1)
export DBUS_SESSION_BUS_ADDRESS=$(echo "$sess" | sed -n 1p)
sess_pid=$(echo "$sess" | sed -n 2p)
setsid $mockpy $here/udisks_mock.py $W/media $W/udisks.log </dev/null >/dev/null 2>&1 & mockpid=$!
Xvfb :93 -screen 0 1100x750x24 >/dev/null 2>&1 & xpid=$!
trap 'pkill -x samson; kill $xpid $mockpid $(cat $W/sys.pid) $sess_pid 2>/dev/null' EXIT
for _ in $(seq 50); do grep -q ready $W/udisks.log 2>/dev/null && break; sleep 0.1; done
sleep 1
app() { (setsid "$B/samson" >>$W/app.log 2>&1 </dev/null &); sleep 3; }

echo "-- keys (SoftHSM) and one container from the CLI --"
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
export SAMSON_HOT_DIR=$W/Samson SAMSON_NOTIFY_LOG=$W/notes
$B/samson-cli container create $W/Originals.samson --size 64M >/dev/null 2>&1
$B/samson-cli container close $W/Originals.samson >/dev/null 2>&1
mkdir -p $W/config/samson $W/Samson/seal $W/Samson/seal-done
printf '{"originals_container": "%s"}\n' "$W/Originals.samson" > $W/config/samson/settings.json
echo "while locked" > $W/Samson/seal/waits.txt
$B/samsond --once >/dev/null 2>&1
echo "kept before" > $W/Samson/seal-done/older.txt

echo "-- locked: Trash says where, and what waits --"
chk "sealed while locked: waits in .waiting" test -f $W/Samson/.waiting/waits.txt
app
xdotool key ctrl+8; sleep 1.2; shot 00-locked
chk "nothing filed while locked" test -f $W/Samson/.waiting/waits.txt

echo "-- opened (CLI, PIN): Refresh -> File Them --"
echo 123456 | $B/samson-cli --module $mod container open $W/Originals.samson >/dev/null 2>&1
chk "Originals open (the fake mount)" test -d $W/media/Originals
click 126 30 1.2; shot 01-open
click ${FILE_X:-929} ${FILE_Y:-124} 3; shot 02-filed
chk "File Them: the waiting original is in the container" test -f $W/media/Originals/seal-done/waits.txt
chk "... gone from .waiting" test ! -e $W/Samson/.waiting/waits.txt
chk "the older one waits for the catalog (still in ~/Samson/seal-done)" test -f $W/Samson/seal-done/older.txt
chk "the app log names no file" bash -c "! grep -q 'waits.txt\|older.txt' $W/app.log"

echo "-- Preferences -> Originals shows the pick --"
xdotool key ctrl+comma; sleep 1.2; click 60 231; shot 03-prefs
xdotool key ctrl+q; sleep 1.5
chk "no GTK warnings" bash -c "! grep -q 'Gtk-WARNING\|Gtk-CRITICAL' $W/app.log"

echo "-----------------------------------------------"
echo "$pass pass / $fail fail   (screenshots in $W)"
[[ $fail == 0 ]]
