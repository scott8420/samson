#!/usr/bin/env bash
# tile_bus.sh -- samsond's D-Bus face for the GNOME tile (M7, s011). Run by
# softhsm_e2e.sh inside dbus-run-session, with the fake udisks up and a
# container ($box) in the list. Prints PASS / FAIL lines; exit = failures.
#   env: build cli mod ring box w
set -uo pipefail
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  PASS  $1"; }
bad() { fail=$((fail+1)); echo "  FAIL  $1"; }
G() { gdbus call --session -d io.github.example.Samson.Daemon -o /io/github/example/Samson/Daemon "$@" 2>&1; }
P() { G -m org.freedesktop.DBus.Properties.Get io.github.example.Samson.Daemon1 "$1"; }
M() { local m=$1; shift; G -m "io.github.example.Samson.Daemon1.$m" "$@"; }

export SAMSON_HOT_DIR="$w/tileSamson" SAMSON_NOTIFY_LOG="$w/tile.notes"
: > "$SAMSON_NOTIFY_LOG"
echo 123456 | "$cli" --module "$mod" --keyring "$ring" container open "$box" >/dev/null 2>&1 || bad "(setup) open the container"
stdbuf -oL gdbus monitor --session -d io.github.example.Samson.Daemon > "$w/tile.mon" 2>&1 & mon=$!
"$build/samsond" --keyring "$ring" --settle 300 </dev/null >/dev/null 2>"$w/tile.log" & d=$!
for _ in $(seq 40); do P KeysReady 2>/dev/null | grep -q true && break; sleep 0.1; done

P KeysReady | grep -q '<true>' && ok "tile: KeysReady true (2 YubiKeys + paper)" || bad "tile: KeysReady"
P Containers | grep -q "('$box', 'Taxes', 'open', '$w/media/Taxes', false)" && ok "tile: Containers lists Taxes as open, with where" || { bad "tile: Containers open"; P Containers; }
P AnyOpen | grep -q '<true>' && ok "tile: AnyOpen true" || bad "tile: AnyOpen"

# The default (the star on the Containers page) shows up within 3 s.
python3 - "$XDG_CONFIG_HOME/samson/containers.json" "$box" <<'PY'
import json, sys
p, box = sys.argv[1], sys.argv[2]
j = json.load(open(p)); j["default"] = box; json.dump(j, open(p, "w"))
PY
for _ in $(seq 40); do P Containers | grep -q "true)" && break; sleep 0.1; done
P Containers | grep -q "'Taxes', 'open', '$w/media/Taxes', true)" && ok "tile: the default container is marked" || bad "tile: default marked"

touch "$w/media/Taxes/.busy"
out=$(M Lock "$box"); echo "$out" | grep -q "Error.Busy.*still has files open" && ok "tile: Lock while busy -> the plain words as a D-Bus error" || { bad "tile: Lock busy"; echo "$out"; }
grep -q "Could not lock Taxes" "$SAMSON_NOTIFY_LOG" && ok "tile: ...and a notification says so" || bad "tile: busy notification"
out=$(M LockAll); echo "$out" | grep -q "Taxes: .*still has files open" && ok "tile: LockAll returns what would not lock" || { bad "tile: LockAll busy"; echo "$out"; }
rm "$w/media/Taxes/.busy"
out=$(M LockAll); [[ $out == "(@as [],)" ]] && ok "tile: LockAll locks it" || { bad "tile: LockAll"; echo "$out"; }
P Containers | grep -q "'Taxes', 'locked', '', true)" && P AnyOpen | grep -q false && ok "tile: now locked, AnyOpen false (no wait for the 3 s look)" || bad "tile: locked after LockAll"
"$cli" container list | grep -q 'Taxes.samson.*locked' && ok "tile: the CLI agrees -- locked" || bad "tile: CLI agrees"
! grep -q 'Loop.Delete' "$w/udisks.log" && ok "tile: no Loop.Delete (no password window)" || bad "tile: Loop.Delete called"
out=$(M Lock /etc/passwd); echo "$out" | grep -q "NotListed" && ok "tile: Lock refuses a file not in Samson's list" || { bad "tile: NotListed"; echo "$out"; }

# Opened by someone else (the window, the CLI): seen within 3 s.
echo 123456 | "$cli" --module "$mod" --keyring "$ring" container open "$box" >/dev/null 2>&1
for _ in $(seq 50); do P AnyOpen | grep -q true && break; sleep 0.1; done
P AnyOpen | grep -q true && ok "tile: an open from elsewhere is seen (AnyOpen true)" || bad "tile: open from elsewhere"
out=$(M Lock "$box"); [[ $out == "()" ]] && ok "tile: Lock one" || { bad "tile: Lock one"; echo "$out"; }

# The hot folder numbers: a drop shows up as LastSeal, with PropertiesChanged.
mkdir -p "$SAMSON_HOT_DIR/seal"; echo "tile" > "$SAMSON_HOT_DIR/seal/t.txt"
for _ in $(seq 60); do P LastSeal | grep -q "1 file at" && break; sleep 0.1; done
P LastSeal | grep -q "1 file at [0-9][0-9]:[0-9][0-9]" && ok "tile: LastSeal '1 file at HH:MM'" || { bad "tile: LastSeal"; P LastSeal; }
P HotWaiting | grep -q "uint32 0" && ok "tile: HotWaiting back to 0" || bad "tile: HotWaiting"
for _ in $(seq 20); do grep -q "PropertiesChanged.*LastSeal" "$w/tile.mon" && break; sleep 0.1; done
grep -q "PropertiesChanged.*LastSeal" "$w/tile.mon" && ok "tile: PropertiesChanged carried LastSeal" || bad "tile: PropertiesChanged LastSeal"
grep -q "PropertiesChanged.*AnyOpen" "$w/tile.mon" && ok "tile: PropertiesChanged carried AnyOpen" || bad "tile: PropertiesChanged AnyOpen"

kill -TERM $d; wait $d && ok "tile: samsond (with the bus thread) stops cleanly on SIGTERM" || bad "tile: SIGTERM"
kill $mon 2>/dev/null
grep -q "Taxes\|t.txt" "$w/tile.log" && bad "tile: journal holds no names" || ok "tile: journal holds no names"
echo "TILE $pass $fail"
exit $fail
