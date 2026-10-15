#!/usr/bin/env bash
# gui_keys_xvfb.sh -- the Keys page in the window (s008) on a virtual
# display: the Set Up a YubiKey guide on a pretend YubiKey (build/
# libfake_ykpiv.so, libykpiv 2.3+ shapes), the paper key, Remove + Ctrl+Z.
# Asserts on what the app WROTE (the fake key's state, the keyring, the log)
# and saves a screenshot per step. Scott's GNOME is the other channel.
#
#   tests/gui_keys_xvfb.sh [build-dir]     needs: xvfb, xdotool, imagemagick, dbus-run-session
# Click points assume the 1000x700 window at the top left (no window manager; s013).
# Not covered: the guide's last step (PKCS#11) -- in the sandbox it fails as
# it should ("is pcscd running?"), and that failure + Try Again is tested.
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
B="$(cd "${1:-$here/../build}" && pwd)"
for t in Xvfb xdotool import dbus-run-session openssl; do
    command -v $t >/dev/null || { echo "SKIP: $t not installed"; exit 0; }
done
W="$(mktemp -d)"; echo "work + screenshots: $W"
export XDG_CONFIG_HOME=$W/config XDG_RUNTIME_DIR=$W/run HOME=$W
export SAMSON_CATALOG_DIR="$W/catalog"   # s012: a test never writes the real catalog
export DISPLAY=:93 GDK_BACKEND=x11 GSK_RENDERER=cairo NO_AT_BRIDGE=1 GTK_A11Y=none
export SAMSON_YKPIV=$B/libfake_ykpiv.so SAMSON_FAKE_YK=$W/yk.json SAMSON_FAKE_YK_LAYOUT=23
mkdir -p $W/run $W/config/samson && chmod 700 $W/run
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  PASS  $1"; }
bad() { fail=$((fail+1)); echo "  FAIL  $1"; }
chk() { local n=$1; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }
shot() { import -window root "$W/$1.png"; }
c() { xdotool mousemove $1 $2; sleep 0.3; xdotool click 1; sleep ${3:-0.8}; }
logged() { grep -q -- "$1" $W/app.log; }
yk() { python3 -I -c "import json; k=json.load(open('$W/yk.json'))['keys'][0]; print($1)"; }
ring_has() { grep -q "\"label\": \"$1\"" $W/config/samson/keyring.json; }

# Two YubiKeys in the keyring (fresh public keys), no paper key yet.
pub() { openssl ecparam -name prime256v1 -genkey -noout 2>/dev/null | openssl ec -pubout -conv_form compressed -outform DER 2>/dev/null | tail -c 33 | base64 -w0; }
cat > $W/config/samson/keyring.json <<J
{"v": 1, "keys": [
 {"kind": "yubikey", "label": "5C NFC", "serial": "10000001", "pub": "$(pub)", "added": "2026-10-11"},
 {"kind": "yubikey", "label": "5Ci", "serial": "10000002", "pub": "$(pub)", "added": "2026-10-11"}]}
J
# s018: a keyring written by hand has no pin -- write the pin beside it, as
# Samson would have (FORMAT.md "Keyring pin"), so this suite starts clean.
python3 -I - $W/config/samson/keyring.json <<'PY'
import base64, hashlib, json, sys
r = json.load(open(sys.argv[1]))
fps = sorted(hashlib.sha256(base64.b64decode(k["pub"])).hexdigest()[:16] for k in r["keys"])
open(sys.argv[1][:-5] + ".pin", "w").write(json.dumps({"v": 1, "at": "2026-10-14", "fps": fps}) + "\n")
PY
# A factory-fresh pretend YubiKey.
cat > $W/yk.json <<J
{"keys": [{"serial": 11111111, "firmware": "5.4.3", "pin": "123456", "puk": "12345678", "pin_tries": 3,
 "puk_tries": 3, "mgm": "010203040506070801020304050607080102030405060708", "mgm_protected": false, "slots": {}}]}
J

Xvfb :93 -screen 0 1100x750x24 >/dev/null 2>&1 & xpid=$!
trap 'pkill -x samson; kill $xpid 2>/dev/null' EXIT
sleep 1
(cd $W && dbus-run-session -- "$B/samson" >>$W/app.log 2>&1 &); sleep 3
xdotool key ctrl+5; sleep 1                     # Keys (s013: Ctrl+5)
shot k0

echo "-- the guide: practice run on a factory-fresh key --"
c 125 30 1.2; shot g1                            # Set Up (title bar)
c 300 268; xdotool key ctrl+a; xdotool type "Spare"
c 35 308                                        # Practice run
c 480 479                                       # Continue
c 260 163; xdotool type "654321"; c 260 207; xdotool type "999999"; xdotool key Return; sleep 0.8; shot g2
chk "PINs that differ: nothing sent to the key" [ "$(yk 'k["pin"]')" = 123456 ]
c 260 163; xdotool type "654321"; c 260 207; xdotool type "654321"; xdotool key Return; sleep 0.8
c 260 146; xdotool type "87654321"; c 260 190; xdotool type "87654321"; xdotool key Return; sleep 0.8; shot g3
chk "nothing written before Run Practice" [ "$(yk 'k["pin"]')" = 123456 ]
c 480 479 2; shot g4                             # Run Practice
chk "practice: PIN changed on the key" [ "$(yk 'k["pin"]')" = 654321 ]
chk "practice: PUK changed on the key" [ "$(yk 'k["puk"]')" = 87654321 ]
chk "practice: management key random + behind the PIN" [ "$(yk 'k["mgm_protected"] and not k["mgm"].startswith("0102")')" = True ]
chk "practice: key + certificate in the spare slot" [ "$(yk '"95" in k["slots"] and "cert" in k["slots"]["95"]')" = True ]
chk "practice: slot 9d untouched" [ "$(yk '"9d" in k["slots"]')" = False ]
chk "practice: keyring untouched" bash -c "! grep -q Spare $W/config/samson/keyring.json"
chk "practice: the log names the steps, no secrets" bash -c "grep -q 'guide: checked' $W/app.log && ! grep -q -e 654321 -e 87654321 $W/app.log"
c 501 479 1                                      # Close

echo "-- the guide: slot 9d, a wrong PIN, a failure, Try Again --"
c 125 30 1.2; c 480 479                          # Set Up (practice is off again), Continue
c 260 129; xdotool type "000000"; xdotool key Return; sleep 0.5; c 480 479 1.5; shot g5
chk "wrong PIN: back on the PIN page, one try spent" bash -c "grep -q 'wrong PIN -- 2 tries left' $W/app.log && [ \"\$(python3 -I -c \"import json; print(json.load(open('$W/yk.json'))['keys'][0]['pin_tries'])\")\" = 2 ]"
c 260 129; xdotool type "654321"; xdotool key Return; sleep 0.8; c 480 479 2; shot g6
chk "9d: key made, checked, then PKCS#11 (not in the sandbox) stops it" bash -c "grep -q 'key made in slot 9d' $W/app.log && grep -q 'guide: failed: pkcs11' $W/app.log"
key9d=$(yk 'k["slots"]["9d"]["pem"]')
tries=$(yk 'k["pin_tries"]')
c 490 479 1.5; shot g7                           # Try Again
chk "Try Again asks for the PIN -- no empty PIN sent" [ "$(yk 'k["pin_tries"]')" = "$tries" ]
c 260 129; xdotool type "654321"; xdotool key Return; sleep 0.8; c 480 479 2; shot g8
chk "retry checks the key already made -- slot 9d not made twice" [ "$(yk 'k["slots"]["9d"]["pem"]')" = "$key9d" ]
c 403 479 1; c 535 27 1                          # Back, then close the guide

echo "-- paper key, Remove, Ctrl+Z --"
BACK_X=373; BACK_Y=216    # the paper dialog's Back on its second page
xdotool key ctrl+5; sleep 1
c 194 30 1.2; shot p1                            # Paper Key (title bar)
c 452 307 1                                      # I Have Written It Down -- then a wrong code

xdotool type "AAAA BBBB CCCC"; xdotool key Return; sleep 0.8; shot p2
chk "a wrong paper code is refused, nothing added" bash -c "! grep -q recovery $W/config/samson/keyring.json"
c "$BACK_X" "$BACK_Y" 1; shot p3; c 317 307 1     # Back, then Cancel (discards the key)
chk "Back, Cancel: dialog closed, no paper key" bash -c "! grep -q recovery $W/config/samson/keyring.json && ! xdotool search --name 'Paper Recovery Key' >/dev/null 2>&1 || ! xdotool search --onlyvisible --name 'Paper Recovery Key' >/dev/null 2>&1"
c 943 130 1.2; shot r1                           # trash can on the 5Ci card (s014: the grid, top right)
c 437 148 1.2; shot r2                           # Remove
chk "Remove takes the 5Ci out of the keyring" bash -c "! grep -q '\"5Ci\"' $W/config/samson/keyring.json && grep -q 'removed' $W/app.log"
c 600 550 0.3; xdotool key ctrl+z; sleep 1.2; shot r3
xdotool key ctrl+shift+i; sleep 0.8; c 80 298 1; shot r4-info; xdotool key ctrl+shift+i; sleep 0.5   # s013 CP2: 5Ci picked in the sidebar
chk "Ctrl+Z puts it back, in place" python3 -I -c "import json,sys; k=json.load(open('$W/config/samson/keyring.json'))['keys']; sys.exit(0 if [e['label'] for e in k]==['5C NFC','5Ci'] else 1)"

echo "-----------------------------------------------"
echo "$pass pass / $fail fail   (screenshots in $W)"
[[ $fail == 0 ]]
