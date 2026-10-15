#!/usr/bin/env bash
# gui_startover_xvfb.sh -- s019: Start Over (☰ -> Start Over…). SoftHSM keys,
# a real gnome-keyring-daemon (the catalog lease), two kept originals.
#   The window counts what goes, warns in red (no second home), the button
#   sleeps until START OVER is typed; Cancel changes nothing; then the PIN ->
#   everything to GNOME's Trash, the keys and their pin stay, the hot
#   folder's waiting file stays, the catalog page closed, a seal works after.
#   tests/gui_startover_xvfb.sh [build-dir]
# Click points assume the 1000x700 window at the top left.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
B="$(cd "${1:-$here/../build}" && pwd)"
for t in Xvfb xdotool import softhsm2-util pkcs11-tool dbus-daemon gnome-keyring-daemon secret-tool; do
    command -v $t >/dev/null || { echo "SKIP: $t not installed"; exit 0; }
done
mod=""
for m in /usr/lib/softhsm/libsofthsm2.so /usr/lib64/pkcs11/libsofthsm2.so; do [[ -f $m ]] && mod=$m && break; done
[[ -n $mod ]] || { echo "SKIP: softhsm2 module not found"; exit 0; }

W="$(mktemp -d)"; echo "work + screenshots: $W"
export HOME=$W SOFTHSM2_CONF=$W/softhsm2.conf XDG_CONFIG_HOME=$W/config XDG_RUNTIME_DIR=$W/run XDG_DATA_HOME=$W/data
export SAMSON_CATALOG_DIR="$W/catalog" SAMSON_HOT_DIR=$W/Samson SAMSON_NOTIFY_LOG=$W/notes
export DISPLAY=:88 GDK_BACKEND=x11 GSK_RENDERER=cairo NO_AT_BRIDGE=1 GTK_A11Y=none SAMSON_PKCS11_MODULE=$mod
mkdir -p $W/tokens $W/run; chmod 700 $W/run
printf 'directories.tokendir = %s/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' $W > $SOFTHSM2_CONF
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  PASS  $1"; }
bad() { fail=$((fail+1)); echo "  FAIL  $1"; }
chk() { local n=$1; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }
shot() { import -window root "$W/$1.png"; }
logged() { grep -q "$1" $W/app.log; }
click() { xdotool mousemove $1 $2 click 1; sleep ${3:-1}; }
waitlog() { for _ in $(seq ${2:-40}); do grep -q "$1" $W/app.log && return 0; sleep 0.25; done; return 1; }
nlog() { grep -c "$1" $W/app.log; }

cat > $W/session.conf <<BUS
<busconfig><type>session</type><listen>unix:path=$W/sess.sock</listen>
<policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy>
<auth>EXTERNAL</auth></busconfig>
BUS
dbus-daemon --config-file=$W/session.conf --fork --print-pid > $W/sess.pid
export DBUS_SESSION_BUS_ADDRESS=unix:path=$W/sess.sock
eval "$(printf 'login\n' | gnome-keyring-daemon --unlock --components=secrets 2>/dev/null)"
[[ -e /tmp/.X88-lock ]] && { echo "display :88 is taken (an old run?)"; exit 1; }
Xvfb :88 -screen 0 1100x750x24 >/dev/null 2>&1 & xpid=$!
trap 'pkill -x samson; pkill -f "gnome-keyring-daemon.*secrets"; kill $xpid $(cat $W/sess.pid) 2>/dev/null' EXIT
sleep 1

echo "-- keys (SoftHSM), two kept originals, the catalog unlocked --"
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
mkdir -p $W/docs/Taxes/2025
head -c 40000 /dev/urandom > $W/docs/Taxes/2025/Return_Final.pdf
echo "w2" > $W/docs/Taxes/2025/w2.pdf
echo "a letter" > $W/docs/letter.txt
$B/samson-cli hot seal $W/docs/Taxes >/dev/null 2>&1      # right-click Seal: kept in seal-done
$B/samson-cli hot seal $W/docs/letter.txt >/dev/null 2>&1
chk "setup: two kept originals in seal-done" test -d $W/Samson/seal-done/Taxes -a -f $W/Samson/seal-done/letter.txt
echo 123456 | $B/samson-cli --module $mod catalog unlock --for day >/dev/null 2>&1
chk "setup: the catalog unlocked (a lease)" bash -c "$B/samson-cli catalog status | grep -q 'held until'"

mkdir -p $W/Samson/seal; echo "not sealed yet" > $W/Samson/seal/waiting.txt
n_sealed=$(find $W/Samson/sealed -type f | wc -l)
($B/samson >>$W/app.log 2>&1 &); sleep 3
xdotool key ctrl+6; sleep 1.5; shot 00-catalog
chk "the catalog page opens on the lease" logged "catalog"
echo "-- ☰ -> Start Over… --"
xdotool mousemove 845 30 click 1; sleep 1; shot 01-menu


xdotool mousemove 766 271 click 1; sleep 1.2; shot 02-window
chk "the window counts what goes (2 sealed, 2 kept, the catalog), warns: no second home" logged "start over: looked -- "
chk "... 8 things to go, 2 sealed files with no copy elsewhere" logged "start over: looked -- 8 items, 2 only here"
xdotool mousemove 442 412 click 1; sleep 0.6                 # the red button, asleep: nothing
chk "the button sleeps until the words are typed" bash -c "! grep -q 'start over: going' $W/app.log"
xdotool mousemove 341 412 click 1; sleep 0.8; shot 03-cancelled   # Cancel
chk "Cancel: nothing moved" bash -c "test \$(find $W/Samson/sealed -type f | wc -l) -eq $n_sealed"
echo "-- again: the words, the PIN --"
xdotool mousemove 845 30 click 1; sleep 1; xdotool mousemove 766 271 click 1; sleep 1.2
xdotool mousemove 260 362 click 1; sleep 0.3
xdotool type --delay 30 "start over"; sleep 0.4
xdotool mousemove 442 412 click 1; sleep 0.6
chk "lower case is not the words" bash -c "! grep -q 'start over: going' $W/app.log"
xdotool key ctrl+a; xdotool type --delay 30 "START OVER"; sleep 0.4; shot 04-words
xdotool mousemove 442 412 click 1; sleep 1.5; shot 05-pin
xdotool type --delay 20 123456; xdotool key Return
waitlog "start over: done" 60; sleep 1; shot 06-done
chk "done: clean" logged "start over: done (clean)"
chk "sealed/ is there, empty" bash -c "test -d $W/Samson/sealed -a -z \"\$(ls -A $W/Samson/sealed)\""
chk "seal-done/ is empty" bash -c "test -z \"\$(ls -A $W/Samson/seal-done)\""
chk "the catalog folder is empty" bash -c "test -z \"\$(ls -A $SAMSON_CATALOG_DIR)\""
chk "all of it in GNOME's Trash (restorable)" bash -c "test \$(ls $XDG_DATA_HOME/Trash/files | wc -l) -ge 4"
chk "the hot folder's waiting file stays" test -f $W/Samson/seal/waiting.txt
chk "the keyring and its pin stay" bash -c "test -f $W/config/samson/keyring.json -a -f $W/config/samson/keyring.pin"
chk "the catalog's unlock ended" bash -c "! $B/samson-cli catalog status | grep -q 'held until'"
rm -f $W/Samson/seal/waiting.txt
echo "after" > $W/after.txt
chk "after: a seal works (the CLI)" bash -c "echo 123456 | $B/samson-cli --module $mod seal $W/after.txt >/dev/null 2>&1 && test -f $W/after.txt.smsn"
chk "app log: no PIN" bash -c "! grep -q 123456 $W/app.log"
chk "no GTK warnings" bash -c "! grep -q 'Gtk-WARNING\|Gtk-CRITICAL' $W/app.log"
echo "-----------------------------------------------"
echo "$pass pass / $fail fail   (screenshots in $W)"
[[ $fail == 0 ]]
