#!/usr/bin/env bash
# gui_archive_xvfb.sh -- the Archive and Check & Restore pages on a virtual
# display (s006 sandbox evidence; Scott's eyes on GNOME are the other
# channel). Asserts on what the app WROTE (archives, profile JSON, restored
# files, the log), and saves a screenshot per step.
#
#   tests/gui_archive_xvfb.sh [build-dir]   needs: xvfb, xdotool, imagemagick,
#                                           softhsm2, opensc, dbus-run-session
# Click points assume (s007: Containers is 2nd in the sidebar) the 860x680 window at the top left (no window manager).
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
export HOME=$W SOFTHSM2_CONF=$W/softhsm2.conf XDG_CONFIG_HOME=$W/config XDG_RUNTIME_DIR=$W/run
export SAMSON_CATALOG_DIR="$W/catalog"   # s012: a test never writes the real catalog
export DISPLAY=:98 GDK_BACKEND=x11 GSK_RENDERER=cairo NO_AT_BRIDGE=1 GTK_A11Y=none SAMSON_PKCS11_MODULE=$mod
mkdir -p $W/tokens $W/run $W/src/Documents/taxes/2025 $W/src/Documents/node_modules $W/src/Pictures $W/restored
chmod 700 $W/run
printf 'directories.tokendir = %s/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' $W > $SOFTHSM2_CONF
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  PASS  $1"; }
bad() { fail=$((fail+1)); echo "  FAIL  $1"; }
chk() { local n=$1; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }
shot() { import -window root "$W/$1.png"; }
click() { xdotool mousemove $1 $2 click 1; sleep ${3:-1}; }
Xvfb :98 -screen 0 1100x750x24 >/dev/null 2>&1 & xpid=$!
trap 'pkill -x samson; kill $xpid 2>/dev/null' EXIT
sleep 1
app() { (dbus-run-session -- "$B/samson" >>$W/app.log 2>&1 &); sleep 3; }
quit() { pkill -x samson; sleep 0.7; }
logged() { grep -q "$1" $W/app.log; }

echo "-- keys (SoftHSM) and a profile from the CLI --"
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
echo hello > $W/src/Documents/a.txt
head -c 200000000 /dev/urandom > $W/src/Documents/big.bin
echo return > $W/src/Documents/taxes/2025/return.pdf
echo w2 > $W/src/Documents/taxes/2025/w2.pdf
echo junk > $W/src/Documents/node_modules/m.js
head -c 5000 /dev/urandom > $W/src/Pictures/p.jpg
mkfifo $W/src/Documents/a-pipe
$B/samson-cli archive init yearly --outbox $W/Samson/outbox --part-size 128M $W/src/Documents $W/src/Pictures >/dev/null
P=$W/config/samson/archives/yearly.json
chk "keyring ready + profile" bash -c "$B/samson-cli keys list | grep -q 'ready to seal' && test -f $P"

echo "-- Archive page: Create --"
app
xdotool key ctrl+3; sleep 1; shot 01-archive-page
click 705 30 6; shot 02-created          # Create (s013: title bar)
A=$(ls -d $W/Samson/outbox/yearly-* 2>/dev/null | head -1)
chk "archive folder made, no .incomplete" bash -c "test -d '$A' && ! ls -d $W/Samson/outbox/*.incomplete 2>/dev/null"
chk "parts of 128M" bash -c "test \$(stat -c %s '$A'/*.smsn.000) -eq 134217728"
chk "not-archived reported (the pipe)" logged "archive made: .* 1 not archived"
chk "the archive verifies from the CLI" bash -c "$B/samson-cli archive verify '$A' >/dev/null 2>&1"

echo "-- Archive page: Delete profile, Ctrl+Z --"
click 940 85; shot 03-deleted            # Delete (the profile row)
chk "Delete removed the profile file" test ! -e $P
xdotool key ctrl+z; sleep 1; shot 04-undone
chk "Ctrl+Z brought it back, folders and all" bash -c "grep -q Documents $P && grep -q Pictures $P"

echo "-- Archive page: Cancel --"
rm -rf "$A"
head -c 1500000000 /dev/urandom > $W/src/Documents/big2.bin
click 705 30 2.5; shot 05-running
click 640 30 3; shot 06-cancelled        # Cancel (left of Create while it runs)
chk "Cancel left nothing in the outbox" bash -c "test -z \"\$(ls -A $W/Samson/outbox)\""
chk "cancel logged" logged "archive create: cancelled"
rm -f $W/src/Documents/big2.bin
click 705 30 6
A=$(ls -d $W/Samson/outbox/yearly-* 2>/dev/null | head -1)
chk "made again after the cancel" test -d "$A"

echo "-- Check & Restore: Verify, Deep Verify (PIN), Browse, ticked restore --"
xdotool key ctrl+4; sleep 1; shot 07-restore-page
click 561 30 3; shot 08-verified         # Verify
chk "Verify ok" logged "Verify: yearly-.* -- ok"
click 633 30 2; xdotool type 123456; xdotool key Return; sleep 4; shot 09-deep   # Deep Verify
chk "Deep verify ok (PIN, SoftHSM)" logged "Deep verify: yearly-.* -- ok"
click 705 30 3; shot 10-browse           # Restore (Browse & Restore)
# rows: Documents/ (102), a.txt, big.bin, sub?, ... -- tick by searching
xdotool mousemove 380 53 click 1; xdotool type "taxes"; sleep 1; shot 11-search
click 38 102; shot 12-ticked          # the first match: Documents/taxes/
click 674 570 2
xdotool key ctrl+l; sleep 0.5; xdotool type --delay 40 "$W/restored/"; sleep 0.5; xdotool key Delete; sleep 0.3; xdotool key Return; sleep 1
click 792 302 3; shot 13-restored
# The chooser's location entry type-ahead can add to a typed path under
# xdotool; find the restore wherever under restored/ the chooser put it.
R=$(find $W/restored -maxdepth 3 -type d -name "$(basename "$A")" | head -1)
chk "restored exactly the ticked folder" bash -c "test -f $R/Documents/taxes/2025/return.pdf && test -f $R/Documents/taxes/2025/w2.pdf && test ! -e $R/Documents/a.txt && test ! -e $R/Documents/big.bin"
chk "restored bytes identical" cmp -s $R/Documents/taxes/2025/return.pdf $W/src/Documents/taxes/2025/return.pdf
quit

echo "-- Check & Restore: a damaged part is named --"
printf '\x00' | dd of="$(ls "$A"/*.smsn.001)" bs=1 seek=5000000 conv=notrunc 2>/dev/null
app; xdotool key ctrl+4; sleep 1; click 561 30 3; shot 14-damaged
chk "damaged part caught" logged "Verify: yearly-.* -- problems"
quit

echo "-- no secrets in the log --"
chk "no PIN in the log" bash -c "! grep -q 123456 $W/app.log"
chk "no restored file names in the log" bash -c "! grep -q 'return.pdf' $W/app.log"

echo "-----------------------------------------------"
echo "$pass pass / $fail fail   (screenshots in $W)"
[[ $fail -eq 0 ]]
