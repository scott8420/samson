#!/usr/bin/env bash
# gui_brave_xvfb.sh -- Samson's extension (browser/extension) in a real
# Chromium on a virtual display, with the real samson-host and a vault
# unlocked in a real GNOME Keyring (s020, M15 CP5). Brave is Chromium: the
# same extension, the same native messaging -- only the manifest's folder
# differs (tools/install-brave.sh; SAMSON_NM_DIR here).
#   tests/gui_brave_xvfb.sh [build-dir]
#     needs: xvfb, node + playwright (with its Chromium), softhsm2, opensc,
#            dbus-daemon, gnome-keyring, python3
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
B="$(cd "${1:-$here/../build}" && pwd)"
root="$(cd "$here/.." && pwd)"
for t in Xvfb node softhsm2-util pkcs11-tool dbus-daemon gnome-keyring-daemon python3; do
    command -v $t >/dev/null || { echo "SKIP: $t not installed"; exit 0; }
done
node -e "require('playwright')" 2>/dev/null || { echo "SKIP: playwright (node) not installed"; exit 0; }
mod=""
for m in /usr/lib/softhsm/libsofthsm2.so /usr/lib64/pkcs11/libsofthsm2.so; do [[ -f $m ]] && mod=$m && break; done
[[ -n $mod ]] || { echo "SKIP: softhsm2 module not found"; exit 0; }

W="$(mktemp -d)"; echo "work + screenshots: $W"
export HOME=$W SOFTHSM2_CONF=$W/softhsm2.conf XDG_CONFIG_HOME=$W/config XDG_DATA_HOME=$W/share XDG_RUNTIME_DIR=$W/run
export SAMSON_PASSWORDS_DIR="$W/passwords" DISPLAY=:97
mkdir -p $W/tokens $W/run; chmod 700 $W/run
printf 'directories.tokendir = %s/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' $W > $SOFTHSM2_CONF
cat > $W/session.conf <<BUS
<busconfig><type>session</type><listen>unix:path=$W/sess.sock</listen>
<policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy>
<auth>EXTERNAL</auth></busconfig>
BUS
dbus-daemon --config-file=$W/session.conf --fork --print-pid > $W/sess.pid
export DBUS_SESSION_BUS_ADDRESS=unix:path=$W/sess.sock
eval "$(printf 'login\n' | gnome-keyring-daemon --unlock --components=secrets 2>/dev/null)"
[[ -e /tmp/.X97-lock ]] && { echo "display :97 is taken (an old run?)"; exit 1; }
Xvfb :97 -screen 0 1200x800x24 >/dev/null 2>&1 & xpid=$!
python3 -c "
import http.server, threading
P1='''<!doctype html><title>Sign in</title><form id=f><input id=user name=username type=text><input id=pw name=password type=password><button>Sign in</button></form>
<script>window.seenInput=0; for (const i of document.querySelectorAll('input')) i.addEventListener('input', () => window.seenInput++);</script>'''
P2='''<!doctype html><title>Step 1</title><form><input id=email type=email autocomplete=username><button>Next</button></form>'''
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b=(P1 if self.path.startswith('/login') else P2).encode()
        self.send_response(200); self.send_header('Content-Type','text/html'); self.end_headers(); self.wfile.write(b)
    def log_message(self,*a): pass
http.server.HTTPServer(('127.0.0.1', 8766), H).serve_forever()
" & web=$!
kpid=$(gdbus call --session --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus \
    --method org.freedesktop.DBus.GetConnectionUnixProcessID org.freedesktop.secrets 2>/dev/null | tr -dc '0-9 ' | awk '{print $NF}')
trap 'kill $web $xpid $(cat $W/sess.pid) ${kpid:-} 2>/dev/null' EXIT
sleep 1
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  PASS  $1"; }
bad() { fail=$((fail+1)); echo "  FAIL  $1"; }

echo "-- keys (SoftHSM), passwords unlocked, one login for the test page --"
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
echo 123456 | $B/samson-cli --module $mod pw unlock >/dev/null 2>&1 && ok "(setup) passwords unlocked" || bad "(setup) unlock"
printf 'p@ss w0rd!\np@ss w0rd!\n' | $B/samson-cli pw add Local --user scott --url http://127.0.0.1:8766/login >/dev/null 2>&1 \
    && ok "(setup) a login for the test page" || bad "(setup) the login"

echo "-- tools/install-brave.sh (Chromium's folder here) --"
# Chromium with its own profile folder (as here) reads <profile>/NativeMessagingHosts.
for d in "$XDG_CONFIG_HOME/chromium" "$W/profile"; do
    SAMSON_NM_DIR="$d/NativeMessagingHosts" "$root/tools/install-brave.sh" > $W/install.out 2>&1
done
grep -q "Load unpacked" $W/install.out && ok "install-brave.sh: the host manifest, and the steps for Brave" || { bad "install-brave.sh"; cat $W/install.out; }
grep -q "\"path\": \"$B/samson-host\"" "$XDG_CONFIG_HOME/chromium/NativeMessagingHosts/io.github.example.samson.json" \
    && ok "  the manifest points at this build's samson-host" || bad "  manifest path"

echo "-- the extension in Chromium --"
cd $W && NODE_PATH="$(npm root -g 2>/dev/null)" node "$here/brave_ext.js" "$root/browser/extension" http://127.0.0.1:8766/login "$W/profile" > $W/node.out 2>&1
cat $W/node.out | grep -E "PASS|FAIL|passed|failed"
p=$(grep -c "  PASS" $W/node.out); f=$(grep -c "  FAIL" $W/node.out)
pass=$((pass + p)); fail=$((fail + f))
[[ $p -gt 0 ]] || { bad "the browser part ran"; tail -20 $W/node.out; }
echo "$pass pass / $fail fail   (screenshots in $W)"
[[ $fail -eq 0 ]]
