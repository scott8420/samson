#!/usr/bin/env bash
# piv_setup_e2e.sh -- the Keys guide's steps (s008) on a pretend YubiKey:
# build/libfake_ykpiv.so stands in for Yubico's libykpiv, its state in a JSON
# file, so a factory-fresh key can be set up, checked and refused for real.
#
#   tests/piv_setup_e2e.sh [build-dir]            (runs twice: libykpiv 2.2 and 2.3+ struct shapes)
#
# Not covered here: step 6 (adding through PKCS#11) -- SoftHSM cannot carry a
# YubiKey serial; that path is the one `keys add-yubikey` already proves in
# softhsm_e2e.sh.
set -euo pipefail
if [[ -z ${SAMSON_FAKE_YK_LAYOUT+x} ]]; then
    rc=0
    echo "== libykpiv 2.2 shapes =="; SAMSON_FAKE_YK_LAYOUT=22 "$0" "$@" || rc=1
    echo "== libykpiv 2.3+ shapes (Fedora) =="; SAMSON_FAKE_YK_LAYOUT=23 "$0" "$@" || rc=1
    exit $rc
fi
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
build="$(cd "${1:-$here/../build}" && pwd)"
cli="$build/samson-cli"
w="$(mktemp -d)"; trap 'rm -rf "$w"' EXIT
export SAMSON_YKPIV="$build/libfake_ykpiv.so"
export SAMSON_FAKE_YK="$w/yk.json"
export XDG_CONFIG_HOME="$w/config"
export SAMSON_CATALOG_DIR="$w/catalog"   # s012: a test never writes the real catalog
ring="$w/keyring.json"
S() { "$cli" --keyring "$ring" "$@"; }
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  PASS  $1"; }
bad() { fail=$((fail+1)); echo "  FAIL  $1"; }
# run NAME EXPECT(0|1) GREP INPUT CMD... : exit status and a line in the output
run() {
    local name=$1 want=$2 pat=$3 input=$4; shift 4
    local rc=0
    printf '%b' "$input" | "$@" >"$w/out" 2>&1 || rc=$?
    if { [[ $want == 0 && $rc == 0 ]] || [[ $want == 1 && $rc != 0 ]]; } && grep -qE -- "$pat" "$w/out"; then
        ok "$name"
    else
        bad "$name (exit $rc)"; sed 's/^/        /' "$w/out"
    fi
}
st() { python3 -I -c "import json,sys; k=json.load(open('$SAMSON_FAKE_YK'))['keys'][${2:-0}]; print($1)"; }

factory='{"serial": 11111111, "firmware": "5.4.3", "pin": "123456", "puk": "12345678",
          "pin_tries": 3, "puk_tries": 3, "mgm": "010203040506070801020304050607080102030405060708",
          "mgm_protected": false, "slots": {}}'
manual='{"serial": 22222222, "firmware": "5.4.3", "pin": "246810", "puk": "13579135",
         "pin_tries": 3, "puk_tries": 3, "mgm": "a1a2a3a4a5a6a7a8b1b2b3b4b5b6b7b8c1c2c3c4c5c6c7c8",
         "mgm_protected": false, "slots": {}}'
echo "{\"keys\": [$factory, $manual]}" > "$SAMSON_FAKE_YK"

echo "-- status --"
run "pcscd down: the plain message" 1 "is pcscd running" "" env SAMSON_FAKE_YK_NOPCSC=1 "$cli" --keyring "$ring" keys yubikeys
run "factory key: PIN reported FACTORY DEFAULT" 0 "PIN +FACTORY DEFAULT" "" S keys yubikeys
run "factory key: slot 9d empty, not ready" 0 "ready for Samson: no" "" S keys yubikeys
run "unknown serial refused" 1 "not plugged in" "" S keys setup --serial 999 --test-slot

echo "-- test mode on a factory-fresh key --"
run "new PINs that differ are asked again" 0 "They differ" \
    "111111\n222222\n654321\n654321\n87654321\n87654321\n" S keys setup --serial 11111111 --label T --test-slot
[[ $(st 'k["pin"]') == 654321 ]] && ok "PIN changed on the key" || bad "PIN changed on the key"
[[ $(st 'k["puk"]') == 87654321 ]] && ok "PUK changed on the key" || bad "PUK changed on the key"
[[ $(st 'k["mgm_protected"]') == True && $(st 'k["mgm"]') != 0102030405060708* ]] \
    && ok "management key random, stored behind the PIN" || bad "management key random, stored behind the PIN"
[[ $(st '"95" in k["slots"] and "cert" in k["slots"]["95"]') == True ]] && ok "test slot 20 holds key + certificate" \
    || bad "test slot 20 holds key + certificate"
[[ $(st '"9d" in k["slots"]') == False ]] && ok "slot 9d untouched in test mode" || bad "slot 9d untouched in test mode"
[[ ! -e $ring ]] && ok "keyring untouched in test mode" || bad "keyring untouched in test mode"
python3 -I -c "import json,sys; sys.stdout.buffer.write(bytes.fromhex(json.load(open('$SAMSON_FAKE_YK'))['keys'][0]['slots']['95']['cert']))" > "$w/cert.der"
openssl x509 -inform der -in "$w/cert.der" -out "$w/cert.pem" 2>/dev/null
if openssl verify -check_ss_sig -partial_chain -CAfile "$w/cert.pem" "$w/cert.pem" >/dev/null 2>&1 &&
   openssl x509 -in "$w/cert.pem" -noout -subject | grep -q "Samson T 11111111"; then
    ok "certificate: self-signed signature verifies (openssl), subject right"
else bad "certificate: self-signed signature verifies (openssl), subject right"; openssl x509 -in "$w/cert.pem" -noout -text | head -20; fi
run "status after: everything changed, kept behind the PIN" 0 "management key  changed, 3DES, stored on the key behind the PIN" "" S keys yubikeys

echo "-- an already-set-up key --"
run "wrong PIN: says how many tries are left" 1 "wrong PIN -- 2 tries left" "000000\n" S keys setup --serial 11111111 --test-slot
run "right PIN: test mode again (overwrites slot 20 only)" 0 "Test passed" "654321\n" S keys setup --serial 11111111 --test-slot
[[ $(st 'k["pin_tries"]') == 3 ]] && ok "a right PIN resets the tries" || bad "a right PIN resets the tries"

echo "-- slot 9d --"
run "9d: steps 1-5 run, then PKCS#11 (not in this test) stops it" 1 "PKCS#11|pkcs11|module" \
    "654321\n" S --module "$w/no-such-pkcs11.so" keys setup --serial 11111111 --label "5C NFC"
grep -q "5. Checked" "$w/out" && ok "9d: ECDH verified before PKCS#11" || bad "9d: ECDH verified before PKCS#11"
[[ $(st '"9d" in k["slots"]') == True ]] && ok "9d now holds the key" || bad "9d now holds the key"
pem_before=$(st 'k["slots"]["9d"]["pem"]')
run "9d already holds a key: never overwritten" 1 "never overwrites it" "654321\n" S keys setup --serial 11111111
[[ $(st 'k["slots"]["9d"]["pem"]') == "$pem_before" ]] && ok "9d key unchanged after the refusal" || bad "9d key unchanged"

echo "-- a management key set by hand --"
run "wrong typed management key refused" 1 "not this YubiKey" "246810\nffffffffffffffffffffffffffffffffffffffffffffffff\n" \
    S keys setup --serial 22222222 --test-slot
run "right one: replaced by a random protected one" 0 "typed by hand -- replacing" \
    "246810\na1a2a3a4a5a6a7a8b1b2b3b4b5b6b7b8c1c2c3c4c5c6c7c8\n" S keys setup --serial 22222222 --test-slot
[[ $(st 'k["mgm_protected"]' 1) == True && $(st 'k["mgm"]' 1) != a1a2* ]] && ok "hand-set key replaced, protected" \
    || bad "hand-set key replaced, protected"

echo "-- PIN lock --"
run "wrong PIN: 2 tries left" 1 "2 tries left" "000000\n" S keys setup --serial 22222222 --test-slot
run "again: 1 try left" 1 "1 try left" "000000\n" S keys setup --serial 22222222 --test-slot
run "3 wrong: locked, says the PUK unlocks it" 1 "PIN is locked" "000000\n" S keys setup --serial 22222222 --test-slot

echo "-----------------------------------------------"
echo "$pass pass / $fail fail"
[[ $fail == 0 ]]
