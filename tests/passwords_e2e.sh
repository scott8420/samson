#!/usr/bin/env bash
# passwords_e2e.sh -- M15 (s020): passwords through samson-cli, with the lease
# in a REAL GNOME Keyring's SESSION collection (private session bus).
# Two SoftHSM2 tokens stand in for the YubiKeys; a real paper code.
#
#   tests/passwords_e2e.sh [build-dir]    needs: softhsm2, opensc, gnome-keyring,
#                                       libsecret-tools (secret-tool), dbus-daemon
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
build="$(cd "${1:-$here/../build}" && pwd)"

# Our own session bus + keyring, so nothing touches the caller's.
if [[ -z ${SAMSON_PASSWORDS_E2E_INNER:-} ]]; then
    command -v gnome-keyring-daemon >/dev/null || { echo "SKIP: gnome-keyring not installed"; exit 0; }
    command -v secret-tool >/dev/null || { echo "SKIP: secret-tool (libsecret-tools) not installed"; exit 0; }
    export SAMSON_PASSWORDS_E2E_INNER=1
    exec dbus-run-session -- "$0" "$build" 2> >(grep -v 'fd limit' >&2)
fi

cli="$build/samson-cli"
mod=""
for m in /usr/lib/softhsm/libsofthsm2.so /usr/lib64/softhsm/libsofthsm.so /usr/lib64/pkcs11/libsofthsm2.so; do
    [[ -f $m ]] && mod=$m && break
done
[[ -n $mod ]] || { echo "SKIP: softhsm2 not installed"; exit 0; }

w="$(mktemp -d)"; trap 'rm -rf "$w"' EXIT
export HOME="$w/home" XDG_RUNTIME_DIR="$w/run" XDG_CONFIG_HOME="$w/home/.config" XDG_DATA_HOME="$w/home/.local/share"
mkdir -p "$HOME" "$XDG_RUNTIME_DIR" "$w/tokens" "$w/files"
chmod 700 "$XDG_RUNTIME_DIR"
export SOFTHSM2_CONF="$w/softhsm2.conf"
printf 'directories.tokendir = %s/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' "$w" > "$SOFTHSM2_CONF"
eval "$(printf 'login\n' | gnome-keyring-daemon --unlock --components=secrets 2>/dev/null)"
ring="$w/keyring.json"
pwdir="$XDG_DATA_HOME/samson/passwords"
S() { "$cli" --module "$mod" --keyring "$ring" "$@" </dev/null; }
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  PASS  $1"; }
bad() { fail=$((fail+1)); echo "  FAIL  $1"; }
expect() { local name=$1; shift; if "$@" >"$w/out" 2>&1; then ok "$name"; else bad "$name"; cat "$w/out"; fi; }
expect_fail() { local name=$1; shift; if "$@" >"$w/out" 2>&1; then bad "$name (succeeded)"; cat "$w/out"; else ok "$name"; fi; }
has() { grep -q -- "$1" "$w/out" && ok "$2" || { bad "$2"; cat "$w/out"; }; }

# ── keys: two tokens + paper ────────────────────────────────────────────────
for t in nfc ci; do
    softhsm2-util --init-token --free --label "yk-$t" --pin 123456 --so-pin 12345678 >/dev/null
    pkcs11-tool --module "$mod" --token-label "yk-$t" --login --pin 123456 --keypairgen \
        --key-type EC:prime256v1 --id 03 --label "Key Management" --usage-derive >/dev/null 2>&1
done
serial() { pkcs11-tool --module "$mod" -L 2>/dev/null | awk -v l="yk-$1" '
    /token label/ {lab=$NF} /serial num/ {if (lab==l) print $NF}'; }
echo 123456 | "$cli" --module "$mod" --keyring "$ring" keys add-yubikey --serial "$(serial nfc)" --label "5C NFC" >/dev/null
echo 123456 | "$cli" --module "$mod" --keyring "$ring" keys add-yubikey --serial "$(serial ci)" --label 5Ci >/dev/null
rm -f "$w/fifo"; mkfifo "$w/fifo"
"$cli" --keyring "$ring" keys add-recovery <"$w/fifo" >"$w/paper" 2>&1 & pid=$!
exec 7>"$w/fifo"
for _ in $(seq 50); do grep -q Fingerprint "$w/paper" 2>/dev/null && break; sleep 0.1; done
code=$(sed -n '/SAMSON RECOVERY KEY/,/Fingerprint/p' "$w/paper" | grep -E '^    [A-Z2-7]{4} ' | sed 's/^ *//' | tr '\n' ' ')
echo "$code" >&7; exec 7>&-; wait $pid
S keys list | grep -q 'ready to seal' || { echo "key setup failed"; exit 1; }

P() { "$cli" --module "$mod" --keyring "$ring" "$@"; }      # stdin from the caller

echo "-- before anything --"
expect "status: none yet" S pw status
has "none yet" "status says how to start"
expect_fail "list with no passwords: refused" S pw list
has "no passwords yet" "  in plain words"

echo "-- unlock: PIN once, 24 h or logout --"
expect "unlock (PIN)" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' pw unlock"
has "or logout" "says until when -- or logout"
has "0 logins" "an empty vault"
[[ -f $pwdir/passwords-key.json ]] && ok "the passwords key was made" || bad "the passwords key was made"
[[ $(stat -c %a "$pwdir") == 700 ]] && ok "passwords folder 0700" || bad "passwords folder 0700"
secret-tool search --all xdg:schema io.github.example.Samson.PasswordsLease >"$w/out" 2>&1 || true
has "Samson passwords (until" "the lease is in GNOME Keyring, labelled"
gdbus call --session --dest org.freedesktop.secrets --object-path /org/freedesktop/secrets/collection/session \
    --method org.freedesktop.DBus.Properties.Get org.freedesktop.Secret.Collection Items >"$w/out" 2>&1 || true
item=$(grep -o "/org/freedesktop/secrets/collection/session/[0-9]*" "$w/out" | head -1)
[[ -n $item ]] && gdbus call --session --dest org.freedesktop.secrets --object-path "$item" \
    --method org.freedesktop.DBus.Properties.Get org.freedesktop.Secret.Item Label >"$w/out" 2>&1 || true
has "Samson passwords" "  kept in the SESSION collection (memory only; the logout test below proves it goes)"
expect "status: lease held" S pw status
has "held until" "status: held until"

echo "-- add, under the lease (no PIN) --"
expect "add Gmail, password typed twice" bash -c "printf 'hunter2-SECRET\nhunter2-SECRET\n' | '$cli' --keyring '$ring' pw add Gmail --user scott@example.com --url https://mail.google.com --group Email"
has "added \"Gmail\"" "added"
has "tip" "a password-only login gets the YubiKey tip"
expect_fail "add with two different passwords: refused" bash -c "printf 'a1\na2\n' | '$cli' --keyring '$ring' pw add Other"
has "did not match" "  in plain words"
expect "add Bank --generate" S pw add Bank --user scott --group Money --generate --length 24
has "24 characters" "a 24-character password made"
expect "list" S pw list
has "2 logins" "list: 2"
has "Email" "list: grouped"
expect "search" S pw search mail scott
has "1 login" "search: two words"
expect "show: password hidden" S pw show gmail
has "\*\*\*\*\*\*\*\*" "show: the password is masked"
! grep -q hunter2 "$w/out" && ok "  not printed" || bad "  not printed"
expect "show --reveal" S pw show gmail --reveal
has "hunter2-SECRET" "show --reveal prints it"
! grep -rqa -e hunter2 -e Gmail -e scott "$pwdir" && ok "nothing readable in the passwords folder" || bad "nothing readable in the passwords folder"
head -c 9 "$pwdir/passwords.db.smsn" | grep -q 'SAMSON/1' && ok "the vault is a Samson sealed file" || bad "the vault is a Samson sealed file"

echo "-- the YubiKey ladder --"
expect "edit: password + YubiKey, one key named" S pw edit Gmail --protection password+key --keys "5C NFC"
has "register the other one too" "one key named -> told to register the other"
expect "edit: both keys, recovery codes" bash -c "printf 'abcd-efgh\nijkl-mnop\n' | '$cli' --keyring '$ring' pw edit Gmail --keys '5C NFC, 5Ci' --codes-stdin"
expect "show" S pw show Gmail
has "5C NFC, 5Ci" "both keys listed"
has "recovery    saved" "recovery codes saved (hidden)"
expect "status counts" S pw status
has "1 password only, 1 password + YubiKey" "the ladder counted"
expect "new password for Gmail" bash -c "printf 'new-one\nnew-one\n' | '$cli' --keyring '$ring' pw edit Gmail --password"
expect "history" S pw history Gmail
has "password  was: \*\*\*\*\*\*\*\*" "history: the old password kept, masked"
expect "history --reveal" S pw history Gmail --reveal
has "was: hunter2-SECRET" "history --reveal shows the old one"

echo "-- never the paper code --"
expect_fail "add with the paper code as password: refused" bash -c "printf '%s\n%s\n' '$code' '$code' | '$cli' --keyring '$ring' pw add Safe"
has "keep it on paper only" "  in plain words"
expect_fail "recovery codes holding the paper code: refused" bash -c "printf '%s\n' '$code' | '$cli' --keyring '$ring' pw edit Bank --codes-stdin"
expect "still 2" S pw list
has "2 logins" "nothing saved"

echo "-- trash --"
expect "rm Bank" S pw rm Bank
has "Samson Trash" "rm -> Samson Trash"
expect_fail "purge without --yes: nothing" S pw purge Bank
expect "list --trash" S pw list --trash
has "Bank" "Bank in the trash"
expect "restore" S pw restore Bank
expect "list" S pw list
has "2 logins" "back"
expect_fail "purge a login not in the trash: refused" S pw purge Bank --yes

echo "-- import KeePassXC's CSV --"
printf '"Group","Title","Username","Password","URL","Notes","TOTP","Icon","Last Modified","Created"\n"Root/Shop","Amazon","scott","amz-pass","https://amazon.com","","","0","",""\n"Root","Gmail","scott@example.com","x","https://mail.google.com","","","0","",""\n' > "$w/export.csv"
expect "import" S pw import "$w/export.csv"
has "imported 1, skipped 1" "1 new, Gmail already here"
has "delete the CSV" "says to delete the CSV"
has "/dev/shm" "  and to export to memory next time"

echo "-- next: where to start (2fa.directory) --"
expect "next" S pw next
! grep -q "^Amazon" "$w/out" && ok "Amazon is not listed (no security key there)" || bad "Amazon is not listed"
expect "add GitHub (a site that takes a key), password only" bash -c "printf 'gh-pass\ngh-pass\n' | '$cli' --keyring '$ring' pw add GitHub --url https://github.com/login"
expect "next" S pw next
has "^GitHub  (github.com)" "GitHub is where to start (password only, takes a key)"
has "how: https://" "  with the site's instructions"
has "1 password-only login at sites that take a YubiKey; 0 half done" "the count: 1 to start, Gmail done (both keys, codes)"

echo "-- gen --"
expect "gen" S pw gen --length 30 --no-symbols
[[ $(tr -d '\n' <"$w/out" | wc -c) == 30 ]] && ok "30 characters" || bad "30 characters"

echo "-- CP4: the YubiKeys as security keys (a fake libfido2) --"
export SAMSON_FIDO2="$build/libfake_fido2.so" FAKE_FIDO2_STATE="$w/fido.json"
cat > "$FAKE_FIDO2_STATE" <<'JSON'
{"devices":[{"path":"/fake/hid0","product":"YubiKey OTP+FIDO+CCID","fw":[5,4,3],"pin":"","tries":8,
             "rk_total":25,"rk_report":false,"rps":[["github.com","GitHub"],["accounts.example.org","Example"]]}]}
JSON
expect "fido list" S fido list
has "firmware 5.4.3" "list: the firmware"
has "NOT SET" "list: no FIDO2 PIN yet -- and how to set one"
expect_fail "set-pin: two different PINs refused" bash -c "printf '1234\n5678\n' | '$cli' --keyring '$ring' fido set-pin"
grep -qE '"pin": *""' "$FAKE_FIDO2_STATE" && ok "  nothing changed on the key" || bad "  nothing changed"
expect_fail "set-pin: 3 characters refused" bash -c "printf '123\n123\n' | '$cli' --keyring '$ring' fido set-pin"
expect "set-pin: a first FIDO2 PIN" bash -c "printf '24680\n24680\n' | '$cli' --keyring '$ring' fido set-pin"
has "FIDO2 PIN set" "  says so"
expect "fido list" S fido list
has "set (8 tries left)" "list: set, 8 tries left"
expect_fail "set-pin again: refused (only a first one)" bash -c "printf '1111\n1111\n' | '$cli' --keyring '$ring' fido set-pin"
has "already" "  in plain words"
expect_fail "passkeys: a wrong FIDO2 PIN" bash -c "printf '9999\n' | '$cli' --keyring '$ring' fido passkeys"
has "7 tries left" "  says how many tries are left"
expect "passkeys: the right FIDO2 PIN" bash -c "printf '24680\n' | '$cli' --keyring '$ring' fido passkeys"
has "2 passkeys on it, room for 23 more" "passkeys: how many, room left"
has "github.com  (GitHub)  -- in Passwords: GitHub" "passkeys: github.com matched to the GitHub login"
grep -q '"tries": 8' "$FAKE_FIDO2_STATE" && ok "  the right PIN put the tries back to 8" || bad "  tries back to 8"
python3 - "$FAKE_FIDO2_STATE" <<'PY'
import json, sys
p = sys.argv[1]; j = json.load(open(p))
j["devices"].append({"path":"/fake/hid1","product":"YubiKey OTP+FIDO+CCID","fw":[5,7,1],"pin":"","tries":8,
                     "rk_total":100,"rk_report":True,"rps":[]})
json.dump(j, open(p, "w"))
PY
expect "fido list: two keys" S fido list
has "100 places free" "a 5.7 key says its free places without the PIN"
expect_fail "passkeys with two keys and no --device: refused" bash -c "printf '24680\n' | '$cli' --keyring '$ring' fido passkeys"
has "add --device N" "  says to pick one"
expect "passkeys --device 1" bash -c "printf '24680\n' | '$cli' --keyring '$ring' fido passkeys --device 1"
unset SAMSON_FIDO2 FAKE_FIDO2_STATE

echo "-- CP5: samson-host, Brave's way in (native messaging) --"
O="chrome-extension://fkkmjhgnmkkedakphpnahpkgcodhidph/"
mkdir -p "$XDG_CONFIG_HOME/samson"; cp "$ring" "$XDG_CONFIG_HOME/samson/keyring.json"   # the host reads the usual keyring
NM() { python3 "$here/nm_call.py" "$build/samson-host" "$@"; }
expect_fail "another extension: refused" NM "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/" '{"cmd":"status"}'
has "only Samson's own extension" "  in plain words"
expect "status" NM "$O" '{"cmd":"status"}'
has '"unlocked": true' "status: unlocked (the lease, no PIN)"
expect "find on github.com" NM "$O" '{"cmd":"find","url":"https://github.com/login"}'
has '"title": "GitHub"' "find: the GitHub login"
! grep -q password "$w/out" && ok "  find never carries a password" || bad "  find carried a password"
has '"takes_key": true' "  and says the site takes a YubiKey"
gid=$(python3 -c "import json,sys; print(json.loads(open('$w/out').readline())['logins'][0]['id'])")
expect "get GitHub on github.com" NM "$O" "{\"cmd\":\"get\",\"id\":\"$gid\",\"url\":\"https://github.com/session\"}"
has '"password": "gh-pass"' "get: the password, for its own site"
expect "get GitHub on another site" NM "$O" "{\"cmd\":\"get\",\"id\":\"$gid\",\"url\":\"https://github.com.evil.example/login\"}"
has "not for this website" "get: refused on another site (a look-alike name)"
! grep -q gh-pass "$w/out" && ok "  no password sent" || bad "  a password was sent"
expect "find on http (not https)" NM "$O" '{"cmd":"find","url":"http://github.com/login"}'
has "not secure" "http pages get nothing"
expect "find on accounts.google.com" NM "$O" '{"cmd":"find","url":"https://accounts.google.com/signin"}'
has '"title": "Gmail"' "the Gmail login (mail.google.com) on Google's sign-in page (same base domain)"
expect "find on a site with no login" NM "$O" '{"cmd":"find","url":"https://example.net/"}'
has '"logins": \[\]' "no login: an empty list"
expect "two requests on one connection" NM "$O" '{"cmd":"status"}' '{"cmd":"find","url":"https://amazon.com/"}'
[[ $(grep -c '"ok": true' "$w/out") == 2 ]] && ok "  both answered" || bad "  both answered"
expect "a request that is not JSON" NM "$O" 'not json'
has '"ok": false' "  answered with an error, not a crash"

echo "-- lock, then the paper reads once --"
expect "lock" S pw lock
has "lease ended" "lock: ended"
expect_fail "list after lock: refused" S pw list
has "passwords are locked" "  in plain words"
expect "samson-host while locked" NM "$O" '{"cmd":"find","url":"https://github.com/login"}'
has '"locked": true' "samson-host: locked -- nothing given, says to unlock in Samson"
expect "list --recovery (paper, once)" bash -c "printf '%s\n' '$code' | '$cli' --module '$mod' --keyring '$ring' pw list --recovery"
has "4 logins" "the paper reads all four"
expect "status: still locked" S pw status
has "lease           none" "reading once leaves no lease"

echo "-- leases that are not right --"
fp=$(python3 -c "import json,sys; print(json.load(open('$pwdir/passwords-key.json'))['fp'])")
hex=$(printf '%064d' 7)
printf 'samson-pw-lease-v1 %s %s' "$(( $(date +%s) - 10 ))" "$hex" | secret-tool store --label old xdg:schema io.github.example.Samson.PasswordsLease fp "$fp"
expect_fail "an expired lease: refused" S pw list
has "ran out" "  says it ran out"
secret-tool search xdg:schema io.github.example.Samson.PasswordsLease fp "$fp" >"$w/out" 2>&1 || true
! grep -q "label" "$w/out" && ok "  and it was removed" || bad "  and it was removed"
printf 'samson-pw-lease-v1 %s %s' "$(( $(date +%s) + 90*86400 ))" "$hex" | secret-tool store --label long xdg:schema io.github.example.Samson.PasswordsLease fp "$fp"
expect_fail "a lease longer than 24 h (written by hand): refused" S pw list
has "not right" "  says so, and removes it"

echo "-- the tile (samsond): Passwords state; Lock All locks them --"
expect "unlock (for the tile)" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' pw unlock"
export SAMSON_HOT_DIR="$w/hot" SAMSON_NOTIFY_LOG="$w/notes"
"$build/samsond" --keyring "$ring" </dev/null >/dev/null 2>"$w/samsond.log" & sd=$!
G() { gdbus call --session -d io.github.example.Samson.Daemon -o /io/github/example/Samson/Daemon "$@" 2>&1; }
for _ in $(seq 50); do G -m org.freedesktop.DBus.Properties.Get io.github.example.Samson.Daemon1 Passwords 2>/dev/null | grep -q until && break; sleep 0.1; done
G -m org.freedesktop.DBus.Properties.Get io.github.example.Samson.Daemon1 Passwords >"$w/out"
has "until [0-9][0-9]:[0-9][0-9]" "the tile sees: Passwords unlocked until HH:MM"
G -m io.github.example.Samson.Daemon1.LockAll >"$w/out"
expect_fail "after Lock All: the CLI is locked out" S pw list
has "passwords are locked" "  Lock All ended the passwords lease"
grep -q "passwords locked" "$w/samsond.log" && ok "samsond logged: passwords locked" || { bad "samsond logged it"; cat "$w/samsond.log"; }
G -m org.freedesktop.DBus.Properties.Get io.github.example.Samson.Daemon1 Passwords >"$w/out"
has "'locked'" "the tile sees: Passwords locked"
kill $sd 2>/dev/null; wait $sd 2>/dev/null

echo "-- logout: the session collection goes --"
expect "unlock again" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' pw unlock"
expect "list under the lease" S pw list
# Only OUR daemon: the owner of org.freedesktop.secrets on this private bus.
kpid=$(gdbus call --session --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus \
    --method org.freedesktop.DBus.GetConnectionUnixProcessID org.freedesktop.secrets | tr -dc '0-9 ' | awk '{print $NF}')
[[ -n $kpid ]] && kill "$kpid"
sleep 0.5
eval "$(printf 'login\n' | gnome-keyring-daemon --unlock --components=secrets 2>/dev/null)"
sleep 0.3
expect_fail "after a new keyring session: locked" S pw list
has "passwords are locked" "the lease went with the session"

echo ""
echo "$pass passed, $fail failed"
[[ $fail == 0 ]]
