#!/usr/bin/env bash
# gui_xvfb.sh -- drive the Samson window on a virtual display (sandbox
# evidence; Scott's eyes on GNOME are the other channel). Asserts on what
# the app WROTE (files, the log), and saves a screenshot per step.
#
#   tests/gui_xvfb.sh [build-dir]    needs: xvfb, xdotool, imagemagick,
#                                    softhsm2, opensc, dbus (dbus-run-session)
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
B="$(cd "${1:-$here/../build}" && pwd)"
for t in Xvfb xdotool import softhsm2-util pkcs11-tool dbus-run-session; do
    command -v $t >/dev/null || { echo "SKIP: $t not installed"; exit 0; }
done
mod=""
for m in /usr/lib/softhsm/libsofthsm2.so /usr/lib64/pkcs11/libsofthsm2.so; do [[ -f $m ]] && mod=$m && break; done
[[ -n $mod ]] || { echo "SKIP: softhsm2 module not found"; exit 0; }

W="$(mktemp -d)"; echo "work + screenshots: $W"
export SOFTHSM2_CONF=$W/softhsm2.conf XDG_CONFIG_HOME=$W/config XDG_RUNTIME_DIR=$W/run
export SAMSON_CATALOG_DIR="$W/catalog"   # s012: a test never writes the real catalog
export DISPLAY=:97 GDK_BACKEND=x11 GSK_RENDERER=cairo NO_AT_BRIDGE=1 GTK_A11Y=none
mkdir -p $W/tokens $W/files/photos $W/run && chmod 700 $W/run
printf 'directories.tokendir = %s/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' $W > $SOFTHSM2_CONF
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  PASS  $1"; }
bad() { fail=$((fail+1)); echo "  FAIL  $1"; }
chk() { local n=$1; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }
shot() { import -window root "$W/$1.png"; }
Xvfb :97 -screen 0 1100x750x24 >/dev/null 2>&1 & xpid=$!
trap 'pkill -x samson; kill $xpid 2>/dev/null' EXIT
sleep 1
app() { (dbus-run-session -- env "$@" "$B/samson" ${FILES[@]+"${FILES[@]}"} >>$W/app.log 2>&1 &); sleep 3; }
quit() { pkill -x samson; sleep 0.7; }
go() { xdotool key ctrl+Return; sleep 1.5; }       # Seal / Open (s013: the button is in the title bar; its place moves with the title)
logged() { grep -q "$1" $W/app.log; }

echo "-- not ready: an empty keyring refuses to seal --"
echo "Tax return 2025" > $W/files/taxes.pdf; echo "a letter" > $W/files/letter.txt
head -c 300000 /dev/urandom > $W/files/photos/p1.jpg
FILES=($W/files/taxes.pdf); app SAMSON_PKCS11_MODULE=$mod
go; shot 01-not-ready
chk "nothing sealed with keys not set up" test ! -e $W/files/taxes.pdf.smsn
quit

echo "-- keys --"
for t in nfc ci; do
    softhsm2-util --init-token --free --label "yk-$t" --pin 123456 --so-pin 12345678 >/dev/null
    pkcs11-tool --module $mod --token-label yk-$t --login --pin 123456 --keypairgen --key-type EC:prime256v1 \
        --id 03 --label "Key Management" --usage-derive >/dev/null 2>&1
done
serial() { pkcs11-tool --module $mod -L 2>/dev/null | awk -v l="yk-$1" '/token label/ {lab=$NF} /serial num/ {if (lab==l) print $NF}'; }
echo 123456 | $B/samson-cli --module $mod keys add-yubikey --serial $(serial nfc) --label "5C NFC" >/dev/null
echo 123456 | $B/samson-cli --module $mod keys add-yubikey --serial $(serial ci) --label "5Ci" >/dev/null
mkfifo $W/fifo; $B/samson-cli keys add-recovery <$W/fifo >$W/paper 2>&1 & pid=$!
exec 7>$W/fifo; for _ in $(seq 50); do grep -q Fingerprint $W/paper && break; sleep 0.1; done
code=$(sed -n '/SAMSON RECOVERY KEY/,/Fingerprint/p' $W/paper | grep -E '^    [A-Z2-7]{4} ' | sed 's/^ *//' | tr '\n' ' ')
echo "$code" >&7; exec 7>&-; wait $pid
echo "old secret" > $W/files/old.txt; $B/samson-cli seal $W/files/old.txt >/dev/null; rm $W/files/old.txt
chk "keyring ready" bash -c "$B/samson-cli keys list | grep -q 'ready to seal'"

echo "-- seal 3 + open 1, one PIN (a wrong one first) --"
FILES=($W/files/taxes.pdf $W/files/letter.txt $W/files/photos $W/files/old.txt.smsn); app SAMSON_PKCS11_MODULE=$mod
shot 02-listed
chk "files from the command line listed" logged "added 4 file(s)"
go; shot 03-pin
xdotool type --delay 20 999999; xdotool key Return; sleep 1.2; shot 04-wrong-pin
chk "wrong PIN refused, dialog stays" logged "unlock 5C NFC: pin"
xdotool type --delay 20 123456; xdotool key Return; sleep 3; shot 05-done
xdotool mousemove 500 140 click 1; sleep 0.5; xdotool key ctrl+shift+i; sleep 0.8; shot 05b-info; xdotool key ctrl+shift+i; sleep 0.5   # s013 CP2: the info panel (eyes)
chk "unlocked with the 5C NFC" logged "unlocked 5C NFC"
chk "run: 3 sealed, 1 opened" logged "finished: 3 sealed, 1 opened"
chk "sealed files beside originals" test -e $W/files/taxes.pdf.smsn -a -e $W/files/letter.txt.smsn -a -e $W/files/photos/p1.jpg.smsn
chk "s012: each window seal left a catalog entry (3, + the setup's CLI seal of old.txt)" bash -c "test \$(ls $W/catalog/inbox/*.entry.smsn | wc -l) -eq 4"
chk "opened to the RAM folder" bash -c "[[ \$(cat $W/run/samson/open/old.txt) == 'old secret' ]]"

echo "-- lock, then opening asks again --"
xdotool key ctrl+l; sleep 0.8
chk "locked" logged "\[keys\] \[info\] locked"
quit; FILES=($W/files/old.txt.smsn); app SAMSON_PKCS11_MODULE=$mod
# s009: only .smsn handed over (right-click -> Open with Samson): no button
# press -- the PIN is asked at once.
shot 06-asks-again
xdotool type --delay 20 123456; xdotool key Return; sleep 2.5
chk "Open with Samson (only .smsn handed over): PIN asked at once, no button pressed, opened as \"old (2).txt\"" test -e "$W/run/samson/open/old (2).txt"
quit

echo "-- no YubiKey: the paper code --"
FILES=($W/files/old.txt.smsn); app SAMSON_PKCS11_MODULE=/nonexistent.so
shot 07-no-yubikey
xdotool mousemove 276 97 click 1; sleep 1.2       # "Use Paper Code"
xdotool type --delay 10 "C${code:1}"; xdotool key Return; sleep 1.2; shot 08-paper-typo
[[ -e "$W/run/samson/open/old (3).txt" ]] && bad "typo opened a file" || ok "typo opened nothing"
xdotool key ctrl+a; xdotool type --delay 10 "$(echo "$code" | tr 'A-Z' 'a-z' | sed 's/ /-/g')"; xdotool key Return; sleep 2.5; shot 09-paper-done
chk "opened with the paper code (lower case, dashes), no button pressed" test -e "$W/run/samson/open/old (3).txt"
quit

echo "-- no secrets in the log --"
chk "no PIN in the log" bash -c "! grep -q 123456 $W/app.log"
chk "no paper code in the log" bash -c "! grep -qi '${code:0:9}' $W/app.log"

echo "-----------------------------------------------"
echo "$pass pass / $fail fail   (screenshots in $W)"
[[ $fail -eq 0 ]]
