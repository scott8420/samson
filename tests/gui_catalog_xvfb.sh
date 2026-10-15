#!/usr/bin/env bash
# gui_catalog_xvfb.sh -- the Catalog page (M8, s012) on a virtual display,
# with the lease in a REAL gnome-keyring-daemon on this test's session bus.
#   locked -> Unlock… (PIN) -> search "return" -> the hit inside a sealed
#   folder is picked in the listing -> Open -> that ONE file in the RAM
#   folder, same bytes; Lock ends the lease; a lease held elsewhere opens
#   the page with no PIN; Add Sealed Files… (older seals, outside only).
#
#   tests/gui_catalog_xvfb.sh [build-dir]
#     needs: xvfb, xdotool, imagemagick, softhsm2, opensc, dbus-daemon,
#            gnome-keyring, libsecret-tools (secret-tool)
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
export HOME=$W SOFTHSM2_CONF=$W/softhsm2.conf XDG_CONFIG_HOME=$W/config XDG_DATA_HOME=$W/share XDG_RUNTIME_DIR=$W/run
export SAMSON_CATALOG_DIR="$W/catalog"   # never the real catalog
export DISPLAY=:94 GDK_BACKEND=x11 GSK_RENDERER=cairo NO_AT_BRIDGE=1 GTK_A11Y=none SAMSON_PKCS11_MODULE=$mod
export SAMSON_HOT_DIR=$W/Samson
mkdir -p $W/tokens $W/run; chmod 700 $W/run
printf 'directories.tokendir = %s/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' $W > $SOFTHSM2_CONF
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  PASS  $1"; }
bad() { fail=$((fail+1)); echo "  FAIL  $1"; }
chk() { local n=$1; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }
shot() { import -window root "$W/$1.png"; }
logged() { grep -q "$1" $W/app.log; }
click() { xdotool mousemove $1 $2 click 1; sleep ${3:-1}; }
lease() { secret-tool search --all xdg:schema io.github.example.Samson.CatalogLease 2>/dev/null | grep -q "Samson catalog"; }

cat > $W/session.conf <<BUS
<busconfig><type>session</type><listen>unix:path=$W/sess.sock</listen>
<policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy>
<auth>EXTERNAL</auth></busconfig>
BUS
dbus-daemon --config-file=$W/session.conf --fork --print-pid > $W/sess.pid
export DBUS_SESSION_BUS_ADDRESS=unix:path=$W/sess.sock
eval "$(printf 'login\n' | gnome-keyring-daemon --unlock --components=secrets 2>/dev/null)"
[[ -e /tmp/.X94-lock ]] && { echo "display :94 is taken (an old run?)"; exit 1; }
Xvfb :94 -screen 0 1100x750x24 >/dev/null 2>&1 & xpid=$!
trap 'pkill -x samson; pkill -f "gnome-keyring-daemon.*secrets"; kill $xpid $(cat $W/sess.pid) 2>/dev/null' EXIT
sleep 1

echo "-- keys (SoftHSM) and some seals --"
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
mkdir -p $W/docs/Taxes/2025 $W/docs/older
head -c 40000 /dev/urandom > $W/docs/Taxes/2025/Return_Final.pdf; cp $W/docs/Taxes/2025/Return_Final.pdf $W/return.orig
echo "w2" > $W/docs/Taxes/2025/w2.pdf
echo "a letter" > $W/docs/letter.txt
$B/samson-cli hot seal $W/docs/Taxes >/dev/null 2>&1
$B/samson-cli seal $W/docs/letter.txt >/dev/null 2>&1
SAMSON_CATALOG_DIR=$W/elsewhere $B/samson-cli seal $W/docs/older 2>/dev/null; echo old > $W/docs/older/old.txt
SAMSON_CATALOG_DIR=$W/elsewhere $B/samson-cli seal $W/docs/older/old.txt >/dev/null 2>&1
chk "setup: two seals recorded (inbox)" bash -c "test \$(ls $W/catalog/inbox/*.entry.smsn | wc -l) -eq 2"

HX_CHECK=546; HX_DEEP=697     # Health's Check All / Deep Check in the title bar (s013; s016: Spot Check between)
echo "-- the window: Catalog page, locked --"
($B/samson >>$W/app.log 2>&1 &); sleep 3
shot 00-window
xdotool key ctrl+6; sleep 1.5; shot 01-locked     # Catalog (s013: Ctrl+6)
chk "locked: no lease yet" bash -c "! secret-tool search --all xdg:schema io.github.example.Samson.CatalogLease 2>/dev/null | grep -q 'Samson catalog'"

echo "-- Unlock… (PIN) --"
click 932 89 2; shot 02-pin                       # Unlock…
xdotool type --delay 20 123456; xdotool key Return; sleep 4; shot 03-unlocked
chk "the lease is in GNOME Keyring" lease
chk "the inbox was taken in" bash -c "test \$(ls $W/catalog/inbox/*.entry.smsn 2>/dev/null | wc -l) -eq 0 && test -f $W/catalog/catalog.db.smsn"
chk "logged: unlocked, 2 items, counts only" bash -c "grep -q 'catalog: unlocked -- 2 items' $W/app.log && ! grep -q 'Return_Final\|letter' $W/app.log"

echo "-- search, pick, Open --"
click 420 121 0.5; xdotool type --delay 30 "return"; sleep 1.5; shot 04-search
click 330 195 1; shot 05-picked
xdotool key ctrl+shift+i; sleep 0.8; shot 05b-info; xdotool key ctrl+shift+i; sleep 0.5   # s013 CP2: the info panel (eyes)
click 705 30 3; shot 06-opened                     # Open (title bar)
F="$W/run/samson/open/Taxes/2025/Return_Final.pdf"
chk "Open: ONE file out of the sealed folder, into the RAM folder" test -f "$F"
chk "...the same bytes" cmp -s "$F" $W/return.orig
chk "...and only that one, once (a click picks, it does not open)" bash -c "! test -e '$W/run/samson/open/Taxes/2025/w2.pdf' && test \$(find $W/run/samson/open -name Return_Final.pdf | wc -l) -eq 1"
chk "no PIN asked twice (the key was held from Unlock)" bash -c "test \$(grep -c 'PIN accepted\|unlocked:' $W/app.log) -le 2"

echo "-- a plain sealed file --"
click 420 121 0.3; xdotool key ctrl+a; xdotool type --delay 30 "letter"; sleep 1.5
click 330 195 1; shot 07-letter
click 705 30 3; shot 08-letter-opened
chk "Open a sealed file: into the RAM folder, same bytes" cmp -s $W/run/samson/open/letter.txt $W/docs/letter.txt

echo "-- Lock --"
click 945 85 1.5; shot 09-locked                   # Lock (the lease row)
chk "Lock ended the lease (GNOME Keyring empty)" bash -c "! secret-tool search --all xdg:schema io.github.example.Samson.CatalogLease 2>/dev/null | grep -q 'Samson catalog'"
chk "logged: locked" logged "catalog: locked (lease ended)"

echo "-- a lease from a terminal: the page opens with no PIN --"
echo 123456 | $B/samson-cli --module $mod catalog unlock --for day >/dev/null 2>&1
chk "(setup) the CLI unlocked for a day" lease
xdotool key ctrl+5; sleep 1; xdotool key ctrl+6; sleep 2; shot 10-lease-from-cli
chk "the page opened under the lease (no PIN asked)" logged "catalog: opened under the lease (no PIN) -- 2 items"

echo "-- the lease ended elsewhere: the page notices --"
$B/samson-cli catalog lock >/dev/null 2>&1
sleep 11; shot 11-ended-elsewhere
chk "within 10 s the page closed the catalog" logged "catalog: the lease ended elsewhere -- closed here"

echo "-- new seals show up when the page is looked at --"
echo 123456 | $B/samson-cli --module $mod catalog unlock --for day >/dev/null 2>&1
echo "new" > $W/docs/fresh.txt; $B/samson-cli seal $W/docs/fresh.txt >/dev/null 2>&1
xdotool key ctrl+5; sleep 1; xdotool key ctrl+6; sleep 2
click 420 121 0.3; xdotool key ctrl+a; xdotool type --delay 30 "fresh"; sleep 1.5; shot 12-fresh
chk "the new seal was taken in (3 items)" logged "catalog: opened under the lease (no PIN) -- 3 items"

echo "-- s013 Health (Ctrl+7): Check All (no key), Select All + Deep Check --"
xdotool key ctrl+7; sleep 1.5; shot 13-health
chk "Health lists the catalog's items" bash -c "grep -q 'page: health' $W/app.log"
click $HX_CHECK 30 4; shot 14-checked
chk "Check All: every item quick-checked, all fine" logged "health: quick done -- 3 ok, 0 problem"
click 120 30 1                                     # Select All
click $HX_DEEP 30 1.5; shot 15-deep-pin
xdotool type --delay 20 123456; xdotool key Return; sleep 5; shot 16-deep-done
chk "Deep Check of all three: read through, all fine" logged "health: deep done -- 3 ok, 0 problem"
xdotool key ctrl+shift+i; sleep 0.8; click 400 205 1; click 400 205 1; shot 17-health-info; xdotool key ctrl+shift+i; sleep 0.5

chk "app log: no file name from the catalog anywhere" bash -c "! grep -q 'Return_Final\|letter\|fresh\|Taxes' $W/app.log"
pkill -x samson; sleep 1
echo "$pass pass / $fail fail   (screenshots in $W)"
[[ $fail -eq 0 ]]
