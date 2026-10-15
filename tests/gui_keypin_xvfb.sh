#!/usr/bin/env bash
# gui_keypin_xvfb.sh -- s018: keyring integrity on the Keys page. SoftHSM
# "YubiKeys", no GNOME Keyring (the file copy of the pin only).
#   Clean: "Pinned since ..." and both YubiKeys "its key matches".
#   A stranger's key put under the 5Ci's name by hand: the red line, the 5Ci
#   card "NOT the key on this YubiKey", Trust shown -- and refused.
#   The good keyring back: clean. The 5Ci taken out by hand: Trust -> the
#   paper code -> "Keyring trusted"; a seal works again.
#   tests/gui_keypin_xvfb.sh [build-dir]
#     needs: Xvfb xdotool import softhsm2-util pkcs11-tool dbus-run-session
# Click points assume the 1000x700 window at the top left.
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
export HOME=$W SOFTHSM2_CONF=$W/softhsm2.conf XDG_CONFIG_HOME=$W/config XDG_RUNTIME_DIR=$W/run XDG_DATA_HOME=$W/data
export SAMSON_CATALOG_DIR="$W/catalog" SAMSON_HOT_DIR=$W/Samson SAMSON_KEYPIN_NO_SECRET=1
export DISPLAY=:89 GDK_BACKEND=x11 GSK_RENDERER=cairo NO_AT_BRIDGE=1 GTK_A11Y=none SAMSON_PKCS11_MODULE=$mod
mkdir -p $W/tokens $W/run; chmod 700 $W/run
printf 'directories.tokendir = %s/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' $W > $SOFTHSM2_CONF
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  PASS  $1"; }
bad() { fail=$((fail+1)); echo "  FAIL  $1"; }
chk() { local n=$1; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }
shot() { import -window root "$W/$1.png"; }
logged() { grep -q -- "$1" $W/app.log; }
ring=$W/config/samson/keyring.json
Xvfb :89 -screen 0 1100x750x24 >/dev/null 2>&1 & xpid=$!
trap 'pkill -x samson; kill $xpid 2>/dev/null' EXIT
sleep 1

for t in nfc ci evil; do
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
echo 123456 | $B/samson-cli --module $mod --keyring $W/evil.json keys add-yubikey --serial $(serial evil) --label evil >/dev/null 2>&1
cp $ring $W/good.json
chk "setup: pinned (keyring.pin beside keyring.json)" test -f $W/config/samson/keyring.pin

start() { (dbus-run-session -- "$B/samson" >>$W/app.log 2>&1 &); sleep 3; }
start
xdotool key ctrl+5; sleep 1.2; shot 00-clean
chk "clean: no keyring alarm, both YubiKeys match" logged "keyring pin: pinned, 0 not pinned, 0 gone; 0 YubiKey(s) differ"
pkill -x samson; sleep 1

echo "-- a stranger's key under the 5Ci's name, by hand --"
python3 -I - "$ring" "$W/evil.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1])); e = json.load(open(sys.argv[2]))["keys"][0]
for k in r["keys"]:
    if k["label"] == "5Ci": k["pub"], k["fp"] = e["pub"], e["fp"]
json.dump(r, open(sys.argv[1], "w"), indent=2)
PY
start
xdotool key ctrl+5; sleep 1.2; shot 01-swapped
chk "the alarm: changed, 1 not pinned, 1 gone, 1 YubiKey differs" logged "keyring pin: changed, 1 not pinned, 1 gone; 1 YubiKey(s) differ"
OX_TRUST=474                                     # Trust: first of the end tools while shown
xdotool mousemove $OX_TRUST 30 click 1; sleep 1
shot 02-trust-refused
chk "Trust while a YubiKey disagrees: refused (a dialog)" logged "keyring trust refused: YubiKey 5Ci differs"
xdotool key Escape; sleep 0.5; xdotool key Return; sleep 0.5
echo "a letter" > $W/letter.txt
chk "the CLI refuses to seal meanwhile (the pin)" bash -c "$B/samson-cli --module $mod seal $W/letter.txt 2>&1 | grep -q 'not one of your pinned keys'"
pkill -x samson; sleep 1

echo "-- the 5Ci taken out by hand: Trust with the paper code --"
cp $W/good.json $ring
python3 -I - "$ring" <<'PY'
import json, sys
r = json.load(open(sys.argv[1])); r["keys"] = [k for k in r["keys"] if k["label"] != "5Ci"]
json.dump(r, open(sys.argv[1], "w"), indent=2)
PY
start
xdotool key ctrl+5; sleep 1.2
xdotool mousemove $OX_TRUST 30 click 1; sleep 1.2; shot 03-paper-ask
xdotool type --delay 5 "$code"; xdotool key Return; sleep 1.5; shot 04-trusted
chk "Trust: the paper code, then trusted" logged "keyring trusted (2 keys)"
chk "... the pin now names the two keys" bash -c "$B/samson-cli --module $mod keys check | grep -q 'pinned -- keyring.json is what Samson last saved'"
pkill -x samson; sleep 1
cp $W/good.json $ring
echo 123456 | $B/samson-cli --module $mod keys trust </dev/null >/dev/null 2>&1   # (needs the paper: refused without it)
printf '%s\n' "$code" | $B/samson-cli --module $mod keys trust >/dev/null 2>&1
chk "all three again (CLI trust) -> a seal works" bash -c "echo 123456 | $B/samson-cli --module $mod seal $W/letter.txt >/dev/null 2>&1 && test -f $W/letter.txt.smsn"
chk "app log: no paper code, no PIN" bash -c "! grep -q -e '${code:0:9}' -e 123456 $W/app.log"
chk "no GTK warnings" bash -c "! grep -q 'Gtk-WARNING\|Gtk-CRITICAL' $W/app.log"
echo "-----------------------------------------------"
echo "$pass pass / $fail fail   (screenshots in $W)"
[[ $fail == 0 ]]
