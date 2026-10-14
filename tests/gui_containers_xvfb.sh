#!/usr/bin/env bash
# gui_containers_xvfb.sh -- the Containers page on a virtual display (s007
# sandbox evidence). The sandbox has no device-mapper and no udisks, so a
# fake udisks (tests/udisks_mock.py) answers on a private system bus: it
# checks every call's shape and checks the key with the real cryptsetup, but
# its "mounts" are folders. Scott's GNOME + real udisks is the other channel.
#
#   tests/gui_containers_xvfb.sh [build-dir]
#     needs: xvfb, xdotool, imagemagick, softhsm2, opensc, dbus-daemon, gdbus,
#            cryptsetup, python3 with dbus + gi
# Click points assume the 1000x700 window at the top left (no window manager; s013).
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
export DISPLAY=:96 GDK_BACKEND=x11 GSK_RENDERER=cairo NO_AT_BRIDGE=1 GTK_A11Y=none SAMSON_PKCS11_MODULE=$mod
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
Xvfb :96 -screen 0 1100x750x24 >/dev/null 2>&1 & xpid=$!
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
$B/samson-cli container create $W/Vault.samson --size 64M >/dev/null 2>&1
$B/samson-cli container close $W/Vault.samson >/dev/null 2>&1
L=$W/config/samson/containers.json
chk "CLI made Vault and listed it" bash -c "grep -q Vault.samson $L && $B/samson-cli container list | grep -q 'Vault.samson.*locked'"

echo "-- the page --"
app
xdotool key ctrl+2; sleep 1; shot 01-containers
echo "-- Open: PIN, then mounted --"
click 705 30 1.5; shot 02-pin            # Open (s013: title bar)
xdotool type --delay 20 123456; xdotool key Return; sleep 3; shot 03-open
chk "opened (log)" logged "container open: Vault.samson -- ok"
chk "unlocked with the key as keyfile_contents" said "Unlock keyfile_contents=32 bytes"
chk "mounted" bash -c "$B/samson-cli container list | grep -q 'Vault.samson.*open at'"

echo "-- Lock while a file is in use: refused in words --"
touch $W/media/Vault/.busy
click 638 30 1.5; shot 04-busy          # Lock
chk "busy lock refused, said plainly" logged "container lock: Vault.samson -- .*still has files open"
chk "still open" bash -c "$B/samson-cli container list | grep -q 'Vault.samson.*open at'"
rm $W/media/Vault/.busy

echo "-- the screen locks: containers lock --"
gdbus emit --session --object-path /org/gnome/ScreenSaver --signal org.gnome.ScreenSaver.ActiveChanged true >/dev/null
sleep 1.5; shot 05-screen-locked
chk "auto-lock on screen lock" logged "auto-lock (screen locked): 1 locked, 0 would not"
chk "Vault locked" bash -c "$B/samson-cli container list | grep -q 'Vault.samson.*locked'"

echo "-- Remove from List, Ctrl+Z --"
click 507 30; shot 06-removed           # Remove
chk "removed from the list, file kept" bash -c "! grep -q Vault.samson $L && test -f $W/Vault.samson"
xdotool key ctrl+z; sleep 1; shot 07-undone
chk "Ctrl+Z put it back" grep -q Vault.samson $L

echo "-- New Container: name, size, made and open --"
click 125 30 2; shot 08-save-dialog     # New
xdotool type --delay 20 Taxes; xdotool key Return; sleep 2; shot 09-size
click 59 97 0.6; shot 10-filling
for _ in $(seq 60); do logged "container create: Taxes.samson --" && break; sleep 0.5; done
sleep 0.5; shot 11-made
xdotool key ctrl+shift+i; sleep 0.8; shot 11b-info; xdotool key ctrl+shift+i; sleep 0.5   # s013 CP2: the info panel (eyes)
chk "created (log)" logged "container create: Taxes.samson -- ok"
chk "1 GiB file, private" bash -c "test \$(stat -c %s $W/Taxes.samson) -eq 1073741824 && test \$(stat -c %a $W/Taxes.samson) = 600"
chk "ext4, labelled, owned by the user" said "Format ext4 label=Taxes take-ownership=True"
chk "listed and open" bash -c "grep -q Taxes.samson $L && $B/samson-cli container list | grep -q 'Taxes.samson.*open at'"
chk "the paper code opens it without Samson" bash -c "echo '$code' | SAMSON_RECOVER_TEST=1 $here/../tools/container-recover.sh $W/Taxes.samson 2>/dev/null | grep -q 'key OK'"

echo "-- Quit with a file in use: asked; Keep Working --"
touch $W/media/Taxes/.busy
xdotool key ctrl+q; sleep 1.5; shot 12-quit-busy
chk "asked, still running" bash -c "pgrep -x samson >/dev/null && grep -q 'auto-lock (quit): 0 locked, 1 would not' $W/app.log"
click 148 148 1; rm $W/media/Taxes/.busy

echo "-- Quit: locks and ends --"
xdotool key ctrl+q; sleep 2
chk "Samson ended" bash -c "! pgrep -x samson >/dev/null"
chk "Taxes locked on quit" bash -c "grep -q 'auto-lock (quit): 1 locked, 0 would not' $W/app.log && $B/samson-cli container list | grep -q 'Taxes.samson.*locked'"
chk "no PIN or key in the log" bash -c "! grep -q -e 123456 -e '$code' $W/app.log"

echo "-----------------------------------------------"
echo "$pass pass / $fail fail   (screenshots in $W)"
[[ $fail -eq 0 ]]
