#!/usr/bin/env bash
# gui_passwords_xvfb.sh -- the Passwords page (M15 CP2, s020) on a virtual
# display, the lease in a REAL gnome-keyring-daemon on this test's own bus.
#   locked -> Unlock… (PIN) -> New (made password) -> Save; Copy -> the
#   clipboard holds it, then clears; the YubiKey ladder (protection, one key)
#   -> Ctrl+Z / Ctrl+Shift+Z; the paper code refused; Trash + Ctrl+Z; "is
#   this a YubiKey PIN?"; Import KeePassXC's CSV + delete it; Lock. The CLI
#   reads the same vault after each step (the trace beside the eyes).
#
#   tests/gui_passwords_xvfb.sh [build-dir]
#     needs: xvfb, xdotool, xclip, imagemagick, softhsm2, opensc, dbus-daemon,
#            gnome-keyring, libsecret-tools (secret-tool)
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
B="$(cd "${1:-$here/../build}" && pwd)"
for t in Xvfb xdotool xclip import softhsm2-util pkcs11-tool dbus-daemon gnome-keyring-daemon secret-tool; do
    command -v $t >/dev/null || { echo "SKIP: $t not installed"; exit 0; }
done
mod=""
for m in /usr/lib/softhsm/libsofthsm2.so /usr/lib64/pkcs11/libsofthsm2.so; do [[ -f $m ]] && mod=$m && break; done
[[ -n $mod ]] || { echo "SKIP: softhsm2 module not found"; exit 0; }

W="$(mktemp -d)"; echo "work + screenshots: $W"
export HOME=$W SOFTHSM2_CONF=$W/softhsm2.conf XDG_CONFIG_HOME=$W/config XDG_DATA_HOME=$W/share XDG_RUNTIME_DIR=$W/run
export SAMSON_CATALOG_DIR="$W/catalog" SAMSON_PASSWORDS_DIR="$W/passwords"   # never the real ones
export DISPLAY=:96 GDK_BACKEND=x11 GSK_RENDERER=cairo NO_AT_BRIDGE=1 GTK_A11Y=none SAMSON_PKCS11_MODULE=$mod
export SAMSON_HOT_DIR=$W/Samson
export SAMSON_FIDO2=$B/libfake_fido2.so FAKE_FIDO2_STATE=$W/fido.json     # s020 CP4: a pretend security key
mkdir -p $W/tokens $W/run; chmod 700 $W/run
printf '{"devices":[{"path":"/fake/hid0","product":"YubiKey OTP+FIDO+CCID","fw":[5,4,3],"pin":"","tries":8,"rk_total":25,"rps":[["github.com","GitHub"]]}]}' > $FAKE_FIDO2_STATE
printf 'directories.tokendir = %s/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' $W > $SOFTHSM2_CONF
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  PASS  $1"; }
bad() { fail=$((fail+1)); echo "  FAIL  $1"; }
chk() { local n=$1; shift; if "$@"; then ok "$n"; else bad "$n"; fi; }
shot() { import -window root "$W/$1.png"; }
logged() { grep -q "$1" $W/app.log; }
click() { xdotool mousemove $1 $2 click 1; sleep ${3:-1}; }
cli() { $B/samson-cli "$@" </dev/null 2>&1; }
shows() { cli pw show "$1" --reveal | grep -q -- "$2"; }

cat > $W/session.conf <<BUS
<busconfig><type>session</type><listen>unix:path=$W/sess.sock</listen>
<policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy>
<auth>EXTERNAL</auth></busconfig>
BUS
dbus-daemon --config-file=$W/session.conf --fork --print-pid > $W/sess.pid
export DBUS_SESSION_BUS_ADDRESS=unix:path=$W/sess.sock
eval "$(printf 'login\n' | gnome-keyring-daemon --unlock --components=secrets 2>/dev/null)"
[[ -e /tmp/.X96-lock ]] && { echo "display :96 is taken (an old run?)"; exit 1; }
Xvfb :96 -screen 0 1100x750x24 >/dev/null 2>&1 & xpid=$!
kpid=$(gdbus call --session --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus \
    --method org.freedesktop.DBus.GetConnectionUnixProcessID org.freedesktop.secrets 2>/dev/null | tr -dc '0-9 ' | awk '{print $NF}')
trap 'pkill -x samson; [[ -n ${kpid:-} ]] && kill $kpid; kill $xpid $(cat $W/sess.pid) 2>/dev/null' EXIT
sleep 1

echo "-- keys (SoftHSM) --"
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

echo "-- the page, locked --"
($B/samson >>$W/app.log 2>&1 &); sleep 3
xdotool key ctrl+0; sleep 1.5; shot 01-locked
chk "Ctrl+0 shows Passwords" logged "page: passwords"

echo "-- Unlock… (PIN) --"
click 932 85 2; xdotool type --delay 20 123456; xdotool key Return; sleep 4; shot 02-unlocked
chk "logged: unlocked" logged "passwords: unlocked"
chk "the lease is in GNOME Keyring" bash -c "secret-tool search --all xdg:schema io.github.example.Samson.PasswordsLease 2>/dev/null | grep -q 'Samson passwords'"
chk "the CLI reads under the same lease (no PIN)" bash -c "$B/samson-cli pw status </dev/null | grep -q 'held until'"

echo "-- New: a made password, Save --"
click 125 28 1                                         # New (the title field has the keyboard)
xdotool type --delay 20 "Gmail"
click 785 276 0.3; xdotool type --delay 20 "scott@example.com"
click 785 356 0.3; xdotool type --delay 20 "https://mail.google.com"
click 806 396 0.3; xdotool type --delay 20 "Email"
click 959 316 1; shot 03-maker                         # the maker
click 959 436 1                                        # Make Password (in the popover)
click 945 194 2; shot 04-saved                         # Save
chk "logged: a step" logged "passwords: a step (1 steps)"
chk "the CLI sees Gmail" shows Gmail "scott@example.com"
pwlen=$(cli pw show Gmail --reveal | awk '/^password/ {print length($2)}')
chk "...with a made 20-character password" test "$pwlen" = 20

echo "-- Copy: on the clipboard, then gone --"
click 705 28 1
chk "the clipboard holds the password" bash -c "test \$(xclip -o -selection clipboard 2>/dev/null | tr -d '\n' | wc -c) -eq 20"
sleep 31
chk "30 s later the clipboard is empty" bash -c "test \$(xclip -o -selection clipboard 2>/dev/null | wc -c) -eq 0"

echo "-- the ladder: Password + YubiKey, one key; Ctrl+Z / Ctrl+Shift+Z --"
shot 05-before-ladder
click 805 495 1; click 717 577 1                       # Protected by -> Password + YubiKey
click 646 531 0.5                                      # tick 5C NFC
click 945 211 2; shot 06-ladder                        # Save (the amber lines push the page down 17 px)
chk "the CLI: Password + YubiKey, 5C NFC" bash -c "$B/samson-cli pw show Gmail </dev/null | grep -q 'Password + YubiKey' && $B/samson-cli pw show Gmail </dev/null | grep -q '5C NFC'"
chk "the CLI's count notes the one key" bash -c "$B/samson-cli pw status </dev/null | grep -q 'only one of them'"
click 370 240 0.5; xdotool key ctrl+z; sleep 1.5; shot 07-undo
chk "Ctrl+Z: Password only again (on disk)" shows Gmail "Password only"
xdotool key ctrl+shift+z; sleep 1.5; shot 08-redo
chk "Ctrl+Shift+Z: Password + YubiKey again" shows Gmail "Password + YubiKey"

echo "-- Samson's paper code: refused --"
before=$(cli pw show Gmail --reveal | awk '/^password/ {print $2}')
click 750 372 0.3; xdotool key ctrl+a; xdotool type --delay 5 "$code"
click 945 228 2; shot 09-paper-refused
chk "nothing saved: the password is as it was" bash -c "test \"\$($B/samson-cli pw show Gmail --reveal </dev/null | awk '/^password/ {print \$2}')\" = '$before'"
click 870 228 1; shot 10-reverted                      # Revert

echo "-- Trash, and Ctrl+Z puts it back --"
click 638 28 2; shot 11-trashed
chk "the CLI: in Samson Trash" bash -c "$B/samson-cli pw list --trash </dev/null | grep -q Gmail && ! $B/samson-cli pw list </dev/null | grep -q Gmail"
xdotool key ctrl+z; sleep 1.5; shot 12-back
chk "Ctrl+Z: back from the Trash" bash -c "$B/samson-cli pw list </dev/null | grep -q Gmail"

echo "-- a 6-digit password: is this a YubiKey PIN? --"
click 125 28 1; xdotool type --delay 20 "Bank"
click 750 350 0.3; xdotool type --delay 20 "123456"
click 945 228 2; shot 13-pin-question
chk "the question came (nothing saved yet)" bash -c "! $B/samson-cli pw list </dev/null | grep -q Bank"
click 438 131 2; shot 14-pin-saved                     # (no window manager: the dialog sits top left)
chk "It Is the Site's -- Save: Bank saved" shows Bank "123456"

echo "-- Import KeePassXC's CSV, then delete it --"
mkdir -p $W/csv; printf '"Group","Title","Username","Password","URL","Notes","TOTP","Icon","Last Modified","Created"\n"Root/Shop","Amazon","scott","amz-pass","https://amazon.com","","","0","",""\n"Root","Gmail","scott@example.com","x","https://mail.google.com","","","0","",""\n' > $W/csv/export.csv
click 191 28 2; shot 15-import-dialog
click 500 160 0.5   # the dialog has the keyboard (no window manager here)
xdotool key ctrl+l; sleep 0.5; xdotool type --delay 10 "$W/csv/"; sleep 0.5; xdotool key Return; sleep 1.5   # its own folder
xdotool mousemove 207 88 click --repeat 2 --delay 120 1; sleep 3; shot 16-imported                          # export.csv, the only row
chk "logged: imported 1 (1 skipped)" logged "passwords: imported 1 (1 skipped, 0 refused)"
chk "the CLI sees Amazon" shows Amazon "amz-pass"
shot 17-delete-question
chk "the CSV is still there until asked" test -f $W/csv/export.csv
click 408 114 1.5; shot 18-csv-deleted                 # Delete It
chk "Delete It: the CSV is gone" bash -c "! test -e $W/csv/export.csv"
click 370 240 0.5; xdotool key ctrl+z; sleep 2; shot 19-import-undone
chk "Ctrl+Z undoes the import (Amazon gone, Gmail and Bank stay)" bash -c "! $B/samson-cli pw list </dev/null | grep -q Amazon && $B/samson-cli pw list </dev/null | grep -q Bank"

echo "-- CP3: 2fa.directory -- where to start --"
click 125 28 1; xdotool type --delay 20 "GitHub"
click 785 390 0.3; xdotool type --delay 20 "https://github.com/login"
click 945 228 2; shot 21-github
chk "GitHub saved" shows GitHub "github.com"
shot 22-ready-line
click 739 170 1.5; shot 23-ready-only                  # "Show them"
chk "Show them: the ready ones" logged "passwords: showing the ready ones"
shot 23b-ready-only
chk "...and Samson is still running" pgrep -x samson
xdotool key F2; sleep 1.5; shot 24-cheat-sheet; xdotool key ctrl+shift+i; sleep 0.8   # the recipes (eyes); the panel shut
echo "-- s021: the right-click menu --"
xdotool mousemove 370 255 click 3; sleep 1; shot 25-context-menu
click 370 319 1.5; shot 26-menu-trashed                # Move to Trash (the menu)
chk "the menu's Move to Trash: GitHub in Samson Trash" bash -c "$B/samson-cli pw list --trash </dev/null | grep -q GitHub"
xdotool key ctrl+z; sleep 1.5
chk "Ctrl+Z: GitHub back" bash -c "! $B/samson-cli pw list --trash </dev/null | grep -q GitHub"
echo "-- CP4: the Keys page -- the YubiKey as a security key --"
softhsm2-util --delete-token --token yk-ci >/dev/null 2>&1    # one YubiKey plugged in: Samson knows which
xdotool key ctrl+5; sleep 2.5; shot 27-keys-fido
chk "the FIDO2 section: no PIN yet" logged "fido2: 1 key(s) plugged in"
click 315 584 1.5; shot 28-set-pin                     # Set FIDO2 PIN…
xdotool type --delay 20 24680; xdotool key Return; sleep 1.2
xdotool type --delay 20 24680; xdotool key Return; sleep 1.5; shot 29-pin-set
chk "Set FIDO2 PIN: on the key" grep -q '"pin": "24680"' $FAKE_FIDO2_STATE
chk "logged: a first PIN set (no PIN in the log)" bash -c "grep -q 'fido2: a first PIN set' $W/app.log && ! grep -q 24680 $W/app.log"
click 315 584 1.5                                      # Passkeys… (the same place)
xdotool type --delay 20 24680; xdotool key Return; sleep 2; shot 30-passkeys
chk "Passkeys: 1, github.com" logged "fido2: 1 passkey(s), 1 site(s)"
click 425 71 1.5; shot 31-marked                        # Mark as Passkey
chk "Mark as Passkey: GitHub is Passkey on a YubiKey, 5C NFC ticked" bash -c "$B/samson-cli pw show GitHub </dev/null | grep -q 'Passkey on a YubiKey' && $B/samson-cli pw show GitHub </dev/null | grep -q '5C NFC'"
click 470 388 1                                         # Close
xdotool key ctrl+0; sleep 1.5; click 370 255 0.5; xdotool key ctrl+z; sleep 1.5; shot 32-mark-undone
chk "on Passwords, Ctrl+Z undoes the mark" bash -c "$B/samson-cli pw show GitHub </dev/null | grep -q 'Password only'"
echo "-- Lock --"
click 945 85 1.5; shot 20-locked
chk "logged: locked" logged "passwords: locked (lease ended)"
chk "the lease is gone from GNOME Keyring" bash -c "! secret-tool search --all xdg:schema io.github.example.Samson.PasswordsLease 2>/dev/null | grep -q 'Samson passwords'"
chk "the CLI is refused too" bash -c "$B/samson-cli pw list </dev/null 2>&1 | grep -q 'passwords are locked'"
chk "app log: no title, user, site, password or paper code" bash -c "! grep -qi -e 'gmail' -e 'scott@' -e 'amazon' -e 'amz-pass' -e 'bank' -e \"\$(echo '$code' | cut -c1-9)\" $W/app.log"

pkill -x samson; sleep 1
echo "$pass pass / $fail fail   (screenshots in $W)"
[[ $fail -eq 0 ]]
