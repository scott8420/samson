#!/usr/bin/env bash
# gui_tile_shell.sh -- the Samson tile inside a REAL (headless) GNOME Shell
# (M7, s011). Mock samsond + mock app on a private session bus
# (tests/tile_shell_mock.py); a helper extension turns on the Shell's unsafe
# mode so this script can drive it over org.gnome.Shell.Eval and take
# screenshots. Sandbox: Ubuntu 24.04's GNOME Shell 46 -- Scott runs 50.
#   tests/gui_tile_shell.sh [outdir]    needs: gnome-shell, python3-dbus, gdbus
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$here/.."
outdir="${1:-$(mktemp -d)}"; mkdir -p "$outdir"
command -v gnome-shell >/dev/null || { echo "SKIP: no gnome-shell"; exit 0; }
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
export HOME="$T" XDG_DATA_HOME="$T/share" XDG_CONFIG_HOME="$T/config" XDG_CACHE_HOME="$T/cache" XDG_RUNTIME_DIR="$T/run"
export SAMSON_CATALOG_DIR="$T/catalog"   # s012: a test never writes the real catalog
mkdir -p "$XDG_RUNTIME_DIR" && chmod 700 "$XDG_RUNTIME_DIR"
uuid=samson@scott8420.github.io
ext="$XDG_DATA_HOME/gnome-shell/extensions"
mkdir -p "$ext/$uuid/icons" "$ext/unsafe@samson.test"
cp "$root/shell-extension/$uuid/"* "$ext/$uuid/" 2>/dev/null
cp "$root/resources/icons/scalable/apps/samson-logo-symbolic.svg" "$ext/$uuid/icons/"
cat > "$ext/unsafe@samson.test/metadata.json" <<'J'
{"uuid": "unsafe@samson.test", "name": "test: unsafe mode", "description": "tests only", "shell-version": ["46","47","48","49","50"]}
J
cat > "$ext/unsafe@samson.test/extension.js" <<'J'
import * as Main from 'resource:///org/gnome/shell/ui/main.js';
export default class { enable() { global.context.unsafe_mode = true; globalThis.SamsonTestMain = Main; } disable() {} }
J
# GNOME Shell wants a system bus too (logind, accounts): an empty private one.
cat > "$T/sys.conf" <<B
<busconfig><type>system</type><listen>unix:path=$T/sys.sock</listen>
<policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/><allow user="*"/></policy>
<auth>EXTERNAL</auth></busconfig>
B
dbus-daemon --config-file="$T/sys.conf" --fork --print-pid > "$T/sys.pid"
for _ in $(seq 30); do [[ -S $T/sys.sock ]] && break; sleep 0.1; done; sleep 0.3
export DBUS_SYSTEM_BUS_ADDRESS="unix:path=$T/sys.sock"
trap 'kill "$(cat "$T/sys.pid")" 2>/dev/null; rm -rf "$T"' EXIT
py=""; for p in python3 python3.12 python3.11; do command -v $p >/dev/null && $p -c "import dbus, dbus.mainloop.glib; from gi.repository import GLib" 2>/dev/null && py=$p && break; done
[[ -n $py ]] || { echo "SKIP: no python3 with dbus + gi"; exit 0; }
export outdir uuid here py
dbus-run-session -- bash -c '
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  PASS  $1"; }
bad() { fail=$((fail+1)); echo "  FAIL  $1"; }
log="$outdir/calls.log"; : > "$log"
$py "$here/tile_shell_mock.py" "$log" & mock=$!
for _ in $(seq 50); do grep -q ready "$log" && break; sleep 0.1; done
gsettings set org.gnome.shell disable-user-extensions false
gsettings set org.gnome.shell enabled-extensions "[\"unsafe@samson.test\", \"$uuid\"]"
gsettings set org.gnome.desktop.interface color-scheme prefer-dark
gnome-shell --headless --wayland --no-x11 --virtual-monitor 1280x800 > "$outdir/shell.log" 2>&1 & shell=$!
for _ in $(seq 150); do gdbus call --session -d org.gnome.Shell -o /org/gnome/Shell -m org.gnome.Shell.Eval "1" 2>/dev/null | grep -q "(true" && break; sleep 0.2; done
E() { gdbus call --session -d org.gnome.Shell -o /org/gnome/Shell -m org.gnome.Shell.Eval "$1" 2>&1; }
shot() { gdbus call --session -d org.gnome.Shell -o /org/gnome/Shell/Screenshot -m org.gnome.Shell.Screenshot.Screenshot false false "$outdir/$1.png" >/dev/null 2>&1; }
info=$(gdbus call --session -d org.gnome.Shell -o /org/gnome/Shell -m org.gnome.Shell.Extensions.GetExtensionInfo "$uuid" 2>&1)
echo "$info" | grep -q "'"'"'state'"'"': <1.0>" && ok "the Shell loaded the extension: state ENABLED" || { bad "extension state"; echo "$info" | tr , "\n" | grep -E "state|error"; }
echo "$info" | grep -q "'"'"'error'"'"': <'"'"''"'"'>" && ok "no load error" || bad "load error"
E "1" | grep -q "(true" && ok "unsafe mode on (Eval works)" || bad "Eval not allowed"
Q="const qs = SamsonTestMain.panel.statusArea.quickSettings; const t = qs.menu._grid.get_children().find(c => c.title === \"Samson\");"
r=$(E "$Q t ? [t.subtitle, t.checked].join(\"|\") : \"none\"")
echo "$r" | grep -q "Taxes open|true" && ok "tile: subtitle \"Taxes open\", switch lit (a container is open)" || { bad "tile subtitle/checked: $r"; }
E "$Q qs.menu.open(); true" >/dev/null; sleep 1.2; shot 01-quick-settings
E "$Q t.menu.open(); true" >/dev/null; sleep 1.2; shot 02-tile-menu
r=$(E "$Q t.menu.box.get_children().length + \"|\" + t._boxSection.box.get_children().length + \"|\" + t._keysItem.label.text + \"|\" + t._hotItem.label.text + \"|\" + t._lastItem.label.text")
echo "  (menu: $r)"
echo "$r" | grep -q "|2|.*Keys ready to seal|Hot folder: 2 waiting|Last sealed: 3 files at 18:40" && ok "menu: 2 containers, keys ready, 2 waiting, last sealed" || bad "menu content: $r"
grep -q Refresh "$log" && ok "opening the menu asks samsond to Refresh" || bad "Refresh on menu open"
E "$Q t._boxSection.box.get_children()[0].emit(\"activate\", null); true" >/dev/null; sleep 0.8
grep -q "^Lock /home/user/Taxes.samson" "$log" && ok "the open row (Taxes) -> Lock on samsond" || bad "row Lock"
r=$(E "$Q [t.subtitle, t.checked].join(\"|\")")
echo "$r" | grep -q "Photos locked|false" && ok "after PropertiesChanged: \"Photos locked\" (the default), switch off" || bad "after lock: $r"
E "$Q qs.menu.open(); true" >/dev/null; sleep 0.5
E "$Q t.emit(\"clicked\", null); true" >/dev/null; sleep 0.8
grep -q "^ActivateAction open-container /home/user/Photos.samson" "$log" && ok "switch on -> the app opens the DEFAULT container (PIN in Samson)" || { bad "switch on -> open-container"; cat "$log"; }
E "$Q t.menu.open(); true" >/dev/null; sleep 0.5
E "$Q t._boxSection.box.get_children()[1].emit(\"activate\", null); true" >/dev/null; sleep 0.5
grep -c "^ActivateAction open-container /home/user/Photos.samson" "$log" | grep -q 2 && ok "a locked row -> Open… in the app" || bad "locked row open"
E "$Q t.menu.open(); const it = t.menu._getMenuItems().find(i => i.label && i.label.text.startsWith(\"Drop Files\")); it.activate(null); true" >/dev/null; sleep 0.5
grep -q "^ActivateAction drop" "$log" && ok "Drop Files to Seal… -> app.drop" || bad "drop action"
E "$Q t.menu.open(); const it = t.menu._getMenuItems().find(i => i.label && i.label.text === \"Open Samson\"); it.activate(null); true" >/dev/null; sleep 0.5
grep -q "^ActivateAction containers" "$log" && ok "Open Samson -> app.containers" || bad "open samson action"
# samsond gone: the tile says so instead of going blank.
kill $mock; sleep 1.5
r=$(E "$Q [t.subtitle, t.checked, t._keysItem.label.text].join(\"|\")")
echo "$r" | grep -q "Service off|false|.*samsond is not running" && ok "samsond stopped -> \"Service off\" and a plain line" || bad "service off: $r"
E "$Q qs.menu.open(); t.menu.open(); true" >/dev/null; sleep 1.2; shot 03-service-off
grep -iE "samson.*(error|exception)|JS ERROR" "$outdir/shell.log" | head -5
grep -qiE "JS ERROR|samson@.*Error" "$outdir/shell.log" && bad "JS errors in the Shell log" || ok "no JS errors in the Shell log"
kill $shell 2>/dev/null; wait $shell 2>/dev/null
echo "-----------------------------------------------"
echo "$pass pass / $fail fail"
[[ $fail -eq 0 ]]
'
