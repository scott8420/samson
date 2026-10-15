#!/usr/bin/env bash
# gui_originals_page_xvfb.sh -- s016 (M10 CP4): the Originals page and the
# monthly spot check. SoftHSM keys, a real gnome-keyring-daemon (the catalog
# lease), no container (kept originals in ~/Samson/seal-done).
#   Ctrl+9: each kept original as a card with the gate's verdict -- "no Deep
#   Check" -> Deep Check (CLI, PIN) -> "no second home" -> a home -> Copy to
#   Second Home -> "ready" -> Move to Trash -> in Samson Trash. Revised: a
#   right-click-sealed file edited at its From place -> Seal Again -> a new
#   seal, no longer revised. Health -> Spot Check -> PIN -> spot-check.json.
#
#   tests/gui_originals_page_xvfb.sh [build-dir]
#     needs: Xvfb xdotool import softhsm2-util pkcs11-tool dbus-daemon
#            gnome-keyring-daemon secret-tool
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
export DISPLAY=:95 GDK_BACKEND=x11 GSK_RENDERER=cairo NO_AT_BRIDGE=1 GTK_A11Y=none SAMSON_PKCS11_MODULE=$mod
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
[[ -e /tmp/.X95-lock ]] && { echo "display :95 is taken (an old run?)"; exit 1; }
Xvfb :95 -screen 0 1100x750x24 >/dev/null 2>&1 & xpid=$!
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

echo "-- Ctrl+9: the Originals page looks at each kept original --"
($B/samson >>$W/app.log 2>&1 &); sleep 3
xdotool key ctrl+9; waitlog "originals page: looked"; sleep 1; shot 00-originals
chk "looked: 2 kept, 0 revised" logged "originals page: looked -- 2 kept, 0 revised"
chk "the app log names no file" bash -c "! grep -q 'Taxes\|letter' $W/app.log"

OX_REFRESH=126; OX_MIRROR=584; OX_END=693     # the title bar: Refresh, Copy to Second Home, Move to Trash / Seal Again
echo "-- a Deep Check (CLI, PIN), then Refresh: no second home yet --"
echo 123456 | $B/samson-cli --module $mod catalog check --deep >/dev/null 2>&1
n=$(nlog "originals page: looked"); click $OX_REFRESH 30 0.2
waitlog "originals page: looked.*" ; for _ in $(seq 40); do [[ $(nlog "originals page: looked") -gt $n ]] && break; sleep 0.25; done
sleep 0.5; shot 01-no-home
chk "nothing moved without a second home" test -f $W/Samson/seal-done/letter.txt
mkdir -p $W/backup/Samson
$B/samson-cli originals home $W/backup/Samson >/dev/null 2>&1
n=$(nlog "originals page: looked"); click $OX_REFRESH 30 0.2
for _ in $(seq 40); do [[ $(nlog "originals page: looked") -gt $n ]] && break; sleep 0.25; done
sleep 0.5; shot 02-no-copy

echo "-- Copy to Second Home: the copies, then both ready --"
n=$(nlog "originals page: looked"); click $OX_MIRROR 30 0.2
for _ in $(seq 60); do [[ $(nlog "originals page: looked") -gt $n ]] && break; sleep 0.25; done
sleep 0.5; shot 03-ready
chk "the sealed files are in the second home" bash -c "test \$(ls $W/backup/Samson/*.smsn | wc -l) -eq 2"
chk "... byte for byte" bash -c "for f in $W/Samson/sealed/*.smsn; do cmp -s \$f $W/backup/Samson/\$(basename \"\$f\") || exit 1; done"

echo "-- Move to Trash: both to Samson Trash --"
n=$(nlog "originals page: looked"); click $OX_END 30 0.2
for _ in $(seq 60); do [[ $(nlog "originals page: looked") -gt $n ]] && break; sleep 0.25; done
sleep 0.5; shot 04-moved
chk "seal-done is empty" bash -c "test -z \"\$(ls -A $W/Samson/seal-done)\""
chk "both are in Samson Trash" bash -c "test \$(ls $W/Samson/trash | wc -l) -eq 2"
chk "the sealed files untouched" bash -c "test \$(ls $W/Samson/sealed/*.smsn | wc -l) -eq 2"
chk "summary: none kept, 2 let go" logged "originals page: looked -- 0 kept, 0 revised"

echo "-- Revised: the letter written again at its From place -> Seal Again --"
echo "a letter, revised" > $W/docs/letter.txt
n=$(nlog "originals page: looked"); click $OX_REFRESH 30 0.2
for _ in $(seq 40); do [[ $(nlog "originals page: looked") -gt $n ]] && break; sleep 0.25; done
chk "looked: 1 revised" logged "originals page: looked -- 0 kept, 1 revised"
click 936 85 1; shot 05-revised                    # Revised (n)
click 420 240 1; shot 06-revised-picked            # the card
click $OX_END 30 1.5; shot 07-seal-ask             # Seal Again -> it asks
n=$(nlog "originals page: looked"); xdotool key Return
for _ in $(seq 60); do [[ $(nlog "originals page: looked") -gt $n ]] && break; sleep 0.25; done
sleep 0.5; shot 08-sealed-again
chk "Seal Again: a new sealed file" bash -c "test \$(ls $W/Samson/sealed/*.smsn | wc -l) -eq 3"
chk "... the new letter kept in seal-done, as \"letter (2).txt\" (never over the older seal)" bash -c "grep -q revised '$W/Samson/seal-done/letter (2).txt' && test -f '$W/Samson/sealed/letter.txt.smsn'"
chk "... no longer revised; one kept again" logged "originals page: looked -- 1 kept, 0 revised"
chk "... it opens with the paper key to the new words" bash -c "
    mkdir -p $W/check; f=\$(ls -t $W/Samson/sealed/*.smsn | head -1); echo '$code' | $B/samson-cli open \"\$f\" --recovery -o $W/check >/dev/null 2>&1 &&
    grep -q revised '$W/check/letter (2).txt'"

echo "-- Spot Check… (Originals) -> Health, PIN, a few read through --"
click 865 85 1                                     # back to Kept
click 918 194 1.5; shot 09-spot-pin                # Spot Check… -> Health -> PIN (s016: under the scan line)
xdotool type --delay 20 123456; xdotool key Return
waitlog "health: spot done" 60; sleep 0.5; shot 10-spot-done
chk "the spot check read the picked items through" logged "health: spot done -- 3 ok, 0 problem"
chk "spot-check.json: the date and counts" bash -c "grep -q '\"items\": 3' $W/config/samson/spot-check.json && grep -q '\"ok\": 3' $W/config/samson/spot-check.json"
chk "... no names in it" bash -c "! grep -q 'Taxes\|letter' $W/config/samson/spot-check.json"
chk "recorded as deep checks in the catalog" bash -c "$B/samson-cli catalog check >/dev/null 2>&1"
xdotool key ctrl+9; sleep 1.5; shot 11-originals-after

echo "-- s016 scan and claim: a stray original with no seal is shown, left alone --"
echo stray > $W/Samson/seal-done/stray.txt
n=$(nlog "originals page: looked"); click $OX_REFRESH 30 0.2
for _ in $(seq 40); do [[ $(nlog "originals page: looked") -gt $n ]] && break; sleep 0.25; done
sleep 0.5; shot 12-stray
chk "the scan: 1 kept, 1 unknown" logged "originals page: scan -- 1 kept, 0 claimed, 1 unknown, 0 no fingerprint"
chk "the stray is still there, untouched" bash -c "grep -q stray $W/Samson/seal-done/stray.txt"

xdotool key ctrl+q; sleep 1.5
chk "app log: no file name" bash -c "! grep -q 'Taxes\|letter\|stray' $W/app.log"
chk "no GTK warnings" bash -c "! grep -q 'Gtk-WARNING\|Gtk-CRITICAL' $W/app.log"
echo "-----------------------------------------------"
echo "$pass pass / $fail fail   (screenshots in $W)"
[[ $fail == 0 ]]
