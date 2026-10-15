#!/usr/bin/env bash
# softhsm_e2e.sh -- M2 rehearsal without YubiKeys. Two SoftHSM2 tokens stand
# in for the 5C NFC and the 5Ci (same PKCS#11 calls as libykcs11), plus a
# real paper recovery code. Drives samson-cli end to end.
#
#   tests/softhsm_e2e.sh [build-dir]       needs: softhsm2, opensc (pkcs11-tool)
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
build="$(cd "${1:-$here/../build}" && pwd)"
cli="$build/samson-cli"
mod=""
for m in /usr/lib/softhsm/libsofthsm2.so /usr/lib64/softhsm/libsofthsm.so /usr/lib64/pkcs11/libsofthsm2.so; do
    [[ -f $m ]] && mod=$m && break
done
[[ -n $mod ]] || { echo "SKIP: softhsm2 not installed"; exit 0; }

w="$(mktemp -d)"; trap 'rm -rf "$w"' EXIT
export SOFTHSM2_CONF="$w/softhsm2.conf"
mkdir -p "$w/tokens" "$w/files" "$w/run"
printf 'directories.tokendir = %s/tokens\nobjectstore.backend = file\nlog.level = ERROR\n' "$w" > "$SOFTHSM2_CONF"
export XDG_RUNTIME_DIR="$w/run"
export XDG_CONFIG_HOME="$w/config"     # archive profiles live beside the default keyring
export SAMSON_CATALOG_DIR="$w/catalog"   # s012: a test never writes the real catalog
ring="$w/keyring.json"
S() { "$cli" --module "$mod" --keyring "$ring" "$@" </dev/null; }   # no stdin unless given
pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  PASS  $1"; }
bad() { fail=$((fail+1)); echo "  FAIL  $1"; }
expect() { local name=$1; shift; if "$@" >"$w/out" 2>&1; then ok "$name"; else bad "$name"; cat "$w/out"; fi; }
expect_fail() { local name=$1; shift; if "$@" >"$w/out" 2>&1; then bad "$name (succeeded)"; cat "$w/out"; else ok "$name"; fi; }

for t in nfc ci; do
    softhsm2-util --init-token --free --label "yk-$t" --pin 123456 --so-pin 12345678 >/dev/null
    pkcs11-tool --module "$mod" --token-label "yk-$t" --login --pin 123456 --keypairgen \
        --key-type EC:prime256v1 --id 03 --label "Key Management" --usage-derive >/dev/null 2>&1
done
serial() { pkcs11-tool --module "$mod" -L 2>/dev/null | awk -v l="yk-$1" '
    /token label/ {lab=$NF} /serial num/ {if (lab==l) print $NF}'; }
s_nfc=$(serial nfc); s_ci=$(serial ci)
echo "softhsm tokens: nfc=$s_nfc ci=$s_ci"

echo "-- keys --"
expect_fail "seal refused on an empty keyring" S seal /etc/hostname
expect "add YubiKey 1 (PIN, ECDH check)" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' keys add-yubikey --serial $s_nfc --label '5C NFC'"
expect_fail "wrong PIN refused" bash -c "echo 999999 | '$cli' --module '$mod' --keyring '$ring' keys add-yubikey --serial $s_ci --label 5Ci"
expect "add YubiKey 2" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' keys add-yubikey --serial $s_ci --label 5Ci"
expect_fail "same YubiKey twice refused" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' keys add-yubikey --serial $s_ci"

# add-recovery shows the code, then wants it typed back from paper -- in the
# SAME run. Drive it through a FIFO: read the printed code, answer with $1(code).
has_rec() { grep -q '"kind": "recovery"' "$ring"; }
code_of() { sed -n '/SAMSON RECOVERY KEY/,/Fingerprint/p' "$1" | grep -E '^    [A-Z2-7]{4} ' | sed 's/^ *//' | tr '\n' ' '; }
mangled() { echo "$1" | tr 'A-Z' 'a-z' | sed 's/ /-/g; s/o/0/g'; }   # sloppy hand copy
typo() { local c=${1:0:1}; [[ $c == A ]] && echo "C${1:1}" || echo "A${1:1}"; }   # always a real change
add_recovery() {   # $1 = answer filter: same | mangled | wrong
    rm -f "$w/fifo" "$w/paper"; mkfifo "$w/fifo"
    "$cli" --keyring "$ring" keys add-recovery <"$w/fifo" >"$w/paper" 2>&1 & local pid=$!
    exec 7>"$w/fifo"
    for _ in $(seq 50); do grep -q Fingerprint "$w/paper" 2>/dev/null && break; sleep 0.1; done
    code=$(code_of "$w/paper")
    case $1 in
        same)    echo "$code" >&7 ;;
        mangled) mangled "$code" >&7 ;;
        wrong)   typo "$code" >&7 ;;
    esac
    exec 7>&-
    wait $pid
}
expect_fail "recovery: typo in the typed-back code -> refused" add_recovery wrong
has_rec && bad "recovery: refused -> nothing saved" || ok "recovery: refused -> nothing saved"
expect "recovery: typed back (lower case, dashes, 0 for O) -> saved" add_recovery mangled
has_rec && ok "recovery key is in the keyring" || bad "recovery key is in the keyring"
expect "keys list: ready to seal" bash -c "S() { '$cli' --module '$mod' --keyring '$ring' \"\$@\"; }; S keys list | grep -q 'ready to seal: 2 YubiKeys + 1 recovery'"
expect_fail "second recovery key refused" S keys add-recovery
grep -q '"pub"' "$ring" && ! grep -qi 'priv\|scalar' "$ring" && ok "keyring holds public keys only" || bad "keyring holds public keys only"
[[ $(stat -c %a "$ring") == 600 ]] && ok "keyring is 0600" || bad "keyring is 0600"

echo "-- keys test --"
expect "keys test: both tokens + paper open the test seal" \
    bash -c "printf '123456\n123456\n%s\n' '$code' | '$cli' --module '$mod' --keyring '$ring' keys test --recovery"

echo "-- seal / open --"
head -c 300000 /dev/urandom > "$w/files/taxes.pdf"; echo hello > "$w/files/note.txt"
expect "seal a batch" S seal "$w/files/taxes.pdf" "$w/files/note.txt"
expect "inspect names the three keys" bash -c "'$cli' --keyring '$ring' inspect '$w/files/taxes.pdf.smsn' | grep -c -E '5C NFC|5Ci|Paper' | grep -q 3"
expect "open with a token -> tmpfs dir by default" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' open '$w/files/taxes.pdf.smsn' '$w/files/note.txt.smsn'"
cmp -s "$w/files/taxes.pdf" "$w/run/samson/open/taxes.pdf" && ok "opened bytes identical" || bad "opened bytes identical"
[[ $(stat -c %a "$w/run/samson/open") == 700 ]] && ok "open dir is 0700" || bad "open dir is 0700"
expect "open with the paper code, -o DIR" bash -c "mkdir -p '$w/o2'; echo '$code' | '$cli' --keyring '$ring' open --recovery -o '$w/o2' '$w/files/taxes.pdf.smsn'"
cmp -s "$w/files/taxes.pdf" "$w/o2/taxes.pdf" && ok "paper-opened bytes identical" || bad "paper-opened bytes identical"
expect_fail "a typo in the paper code is caught" bash -c "echo '$(typo "$code")' | '$cli' --keyring '$ring' open --recovery -o '$w/o3' '$w/files/taxes.pdf.smsn'"
expect_fail "open refuses to overwrite" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' open '$w/files/note.txt.smsn'"
# Python opener + paper code: the no-Samson path, end to end.
if python3 -c 'import cryptography' 2>/dev/null; then
    expect "python reference opener opens it with the paper code (no Samson)" bash -c "
        echo '$(mangled "$code")' | python3 -I '$here/reference_open.py' --paper '$w/files/taxes.pdf.smsn' '$w/py.pdf' &&
        cmp -s '$w/py.pdf' '$w/files/taxes.pdf'"
    expect_fail "python opener catches a paper typo" bash -c "
        echo '$(typo "$code")' | python3 -I '$here/reference_open.py' --paper '$w/files/taxes.pdf.smsn' '$w/py2.pdf'"
fi

echo "-- archive --"
mkdir -p "$w/data/Docs/taxes/2025" "$w/data/Docs/.cache" "$w/data/Docs/node_modules/x"
head -c 2500000 /dev/urandom > "$w/data/Docs/taxes/2025/return.pdf"
for i in $(seq 1 40); do echo "letter $i" > "$w/data/Docs/letter-$i.txt"; done
echo junk > "$w/data/Docs/.cache/c"; echo junk > "$w/data/Docs/node_modules/x/m.js"
ln -s taxes "$w/data/Docs/taxes-link"
expect "archive init (1M parts)" S archive init yearly --outbox "$w/outbox" --part-size 1M "$w/data/Docs"
expect "archive show" bash -c "'$cli' archive show yearly | grep -q 'parts:    1M'"
expect "archive create" bash -c "'$cli' --keyring '$ring' archive create yearly > '$w/create.out' 2>&1"
adir=$(ls -d "$w"/outbox/yearly-*)
nparts=$(ls "$adir"/*.smsn.[0-9]* | wc -l)
[[ $nparts -ge 3 ]] && ok "archive split into $nparts parts" || bad "archive split into parts ($nparts)"
expect "archive verify (hashes, no key)" S archive verify "$adir"
expect "archive verify --deep (token)" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' archive verify '$adir' --deep"
expect "archive list '*.pdf' (paper)" bash -c "echo '$code' | '$cli' --keyring '$ring' archive list '$adir' --recovery '*.pdf' | grep -q 'Docs/taxes/2025/return.pdf'"
expect "archive restore (token)" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' archive restore '$adir' -o '$w/rest'"
expect "restored tree == source (minus excludes)" \
    diff -r --no-dereference -x .cache -x node_modules "$w/data/Docs" "$w/rest/$(basename "$adir")/Docs"
expect_fail "restore without -o refused" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' archive restore '$adir'"
# Without Samson: cat, the Python opener with the paper code, tar.
if python3 -c 'import cryptography' 2>/dev/null && command -v zstd >/dev/null; then
    expect "no Samson: cat parts | reference_open --paper | tar --zstd -x" bash -c "
        cat '$adir'/*.smsn.[0-9]* > '$w/whole.smsn' &&
        echo '$code' | python3 -I '$here/reference_open.py' --paper '$w/whole.smsn' '$w/whole.tar.zst' &&
        mkdir -p '$w/plain' && tar --zstd -xf '$w/whole.tar.zst' -C '$w/plain' &&
        diff -r --no-dereference -x .cache -x node_modules '$w/data/Docs' '$w/plain/Docs'"
fi
p1=$(ls "$adir"/*.smsn.001)
printf 'X' | dd of="$p1" bs=1 seek=1000 conv=notrunc status=none
expect "a damaged part fails verify, naming it" bash -c "
    if '$cli' --keyring '$ring' archive verify '$adir' > '$w/vbad' 2>&1; then exit 1; fi
    grep -q 'smsn.001: SHA-256 does not match' '$w/vbad'"

echo "-- containers (fake udisks: tests/udisks_mock.py) --"
# The sandbox has no device-mapper: a fake udisks on a private bus checks the
# D-Bus calls and the key (real cryptsetup --test-passphrase). The mounts are
# folders. The real thing is Scott's W-steps.
mockpy=""
for p in python3 python3.12 python3.11; do
    command -v $p >/dev/null && $p -c 'import dbus, dbus.mainloop.glib; from gi.repository import GLib' 2>/dev/null && mockpy=$p && break
done
if [[ -z $mockpy ]] || ! command -v dbus-daemon >/dev/null || ! command -v cryptsetup >/dev/null; then
    echo "  SKIP  containers (needs dbus-daemon, cryptsetup, python3-dbus + python3-gi)"
else
    cat > "$w/bus.conf" <<BUS
<busconfig><type>system</type><listen>unix:path=$w/bus.sock</listen>
<policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/><allow user="*"/></policy>
<auth>EXTERNAL</auth></busconfig>
BUS
    dbus-daemon --config-file="$w/bus.conf" --fork --print-pid > "$w/bus.pid"
    export DBUS_SYSTEM_BUS_ADDRESS="unix:path=$w/bus.sock"
    mkdir -p "$w/media"
    $mockpy "$here/udisks_mock.py" "$w/media" "$w/udisks.log" & mockpid=$!
    for _ in $(seq 50); do grep -q ready "$w/udisks.log" 2>/dev/null && break; sleep 0.1; done
    box="$w/files/Taxes.samson"
    expect "container create 64M -> filled, formatted, mounted" bash -c "'$cli' --keyring '$ring' container create '$box' --size 64M > '$w/cc.out' 2>&1 && grep -q 'open at  $w/media/Taxes' '$w/cc.out'"
    [[ $(stat -c %s "$box" 2>/dev/null) == 67108864 ]] && ok "container file is 64 MiB" || bad "container file is 64 MiB"
    grep -q 'Format ext4 label=Taxes take-ownership=True' "$w/udisks.log" && ok "formatted ext4, labelled, owned by the user" || bad "formatted ext4"
    grep -q 'Unlock keyfile_contents=32 bytes passphrase=0 chars' "$w/udisks.log" && ok "unlocked with the 32-byte key as keyfile_contents" || bad "unlock call shape"
    # Autoclear only AFTER the unlock (before it, the kernel drops an idle loop
    # at once -- s007, Scott's Fedora): every SetAutoclear follows an Unlock
    # since the last LoopSetup.
    awk '/^LoopSetup/ {u=0} /^Unlock/ {u=1} /^SetAutoclear/ {if (!u) bad=1} END {exit bad}' "$w/udisks.log" \
        && grep -q 'SetAutoclear True' "$w/udisks.log" && ok "autoclear set only after the unlock" || bad "autoclear before the unlock"
    expect "container list: open" bash -c "'$cli' container list | grep -q 'Taxes.samson.*open at'"
    expect "container info names the three keys" bash -c "'$cli' --keyring '$ring' container info '$box' | grep -c -E '5C NFC|5Ci|Paper' | grep -q 3"
    expect_fail "grow refused while open" S container grow "$box" --size 96M
    touch "$w/media/Taxes/.busy"
    expect "lock while busy -> plain words" bash -c "! '$cli' container close '$box' 2> '$w/busy.err'; grep -q 'still has files open' '$w/busy.err'"
    rm "$w/media/Taxes/.busy"
    expect "container close" S container close "$box"
    ! grep -q 'Loop.Delete' "$w/udisks.log" && ok "lock needed no Loop.Delete (it asked for a password)" || bad "lock called Loop.Delete"
    expect "container list: locked" bash -c "'$cli' container list | grep -q 'Taxes.samson.*locked'"
    expect "open with a token (PIN)" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' container open '$box' | grep -q 'open at'"
    expect "close --all" S container close --all
    # GNOME automounts a newly unlocked disk before Samson asks: still opens.
    touch "$w/media/.automount"
    expect "open when GNOME automounts first" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' container open '$box' | grep -q 'open at'"
    grep -q '^automount' "$w/udisks.log" && ok "(the desktop mounted it first)" || bad "automount did not happen in the fake"
    S container close "$box" >/dev/null 2>&1
    rm -f "$w/media/.automount"
    # Right after Unlock udisks may refuse a quiet Mount for a moment: Samson
    # waits and tries again instead of showing a password window.
    touch "$w/media/.slowauth"
    expect "open when udisks is slow to count the disk as ours" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' container open '$box' 2>'$w/slow.err' | grep -q 'open at' && grep -q 'the mount needed' '$w/slow.err'"
    S container close "$box" >/dev/null 2>&1
    rm -f "$w/media/.slowauth"
    expect_fail "open with a wrong PIN refused" bash -c "echo 999999 | '$cli' --module '$mod' --keyring '$ring' container open '$box'"
    expect "open with the paper code" bash -c "echo '$code' | '$cli' --keyring '$ring' container open --recovery '$box' | grep -q 'open at'"
    S container close "$box" >/dev/null 2>&1
    expect "grow (locked) to 96M" S container grow "$box" --size 96M
    [[ $(stat -c %s "$box") == 100663296 ]] && ok "file is 96 MiB" || bad "file is 96 MiB"
    expect "open after grow -> the filesystem grows" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' container open '$box' | grep -q 'filesystem now fills'"
    grep -q '^Resize 0' "$w/udisks.log" && ok "Filesystem.Resize(0) called" || bad "Filesystem.Resize"
    S container close "$box" >/dev/null 2>&1
    expect_fail "create over an existing container refused" S container create "$box" --size 64M
    expect "the paper path without Samson (tools/container-recover.sh, test mode)" bash -c "
        echo '$(mangled "$code")' | SAMSON_RECOVER_TEST=1 '$here/../tools/container-recover.sh' '$box' | grep -q 'key OK'"
    # s011 (M7): samsond's D-Bus face for the GNOME tile, on a private session bus.
    if command -v dbus-run-session >/dev/null && command -v gdbus >/dev/null; then
        build="$build" cli="$cli" mod="$mod" ring="$ring" box="$box" w="$w" \
            dbus-run-session -- "$here/tile_bus.sh" > "$w/tile.out" 2>&1 || true
        grep -E '^  (PASS|FAIL)' "$w/tile.out"
        read -r _ tp tf < <(grep '^TILE ' "$w/tile.out" || echo "TILE 0 1")
        pass=$((pass+tp)); fail=$((fail+tf))
    else
        echo "  SKIP  tile bus (no dbus-run-session / gdbus)"
    fi
    # s015 (M10 CP3b): kept originals inside a container. Locked -> a sealed
    # original waits (hidden); opened -> samsond files it; open -> straight in.
    echo "-- originals in a container (s015) --"
    obox="$w/files/Originals.samson"
    ohd="$w/S015"
    O() { SAMSON_HOT_DIR="$ohd" SAMSON_NOTIFY_LOG="$w/onotes" "$@"; }
    expect "create the Originals container" bash -c "'$cli' --keyring '$ring' container create '$obox' --size 64M > /dev/null 2>&1"
    mkdir -p "$XDG_CONFIG_HOME/samson"
    printf '{"originals_container": "%s"}\n' "$obox" > "$XDG_CONFIG_HOME/samson/settings.json"
    expect "settings get originals_container" bash -c "'$cli' settings get originals_container | grep -q 'Originals.samson'"
    S container close "$obox" >/dev/null 2>&1
    mkdir -p "$ohd/seal"; echo "while locked" > "$ohd/seal/locked.txt"
    expect "locked: samsond --once seals it" O "$build/samsond" --once --keyring "$ring"
    [[ -f "$ohd/sealed/locked.txt.smsn" && -f "$ohd/.waiting/locked.txt" && -f "$ohd/.waiting/.entries/locked.txt.json" ]] \
        && ok "locked: the original waits in .waiting, its entry beside it" || bad "locked: the original waits"
    [[ ! -e "$ohd/seal-done" ]] && ok "locked: no seal-done made outside the container" || bad "locked: no seal-done outside"
    grep -q "wait until Originals is open" "$w/onotes" && ok "notification: the originals wait until Originals is open" || { bad "notification: wait"; cat "$w/onotes"; }
    expect "hot status: 1 original waits, Originals LOCKED" bash -c "SAMSON_HOT_DIR='$ohd' '$cli' hot status | grep -q 'originals wait  1' && SAMSON_HOT_DIR='$ohd' '$cli' hot status | grep -q LOCKED"
    expect "originals trash while locked: says so" bash -c "SAMSON_HOT_DIR='$ohd' '$cli' originals trash | grep -q 'which is locked'"
    expect "open Originals (PIN)" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' container open '$obox' | grep -q 'open at'"
    : > "$w/onotes"
    expect "open: samsond --once files what waited" O "$build/samsond" --once --keyring "$ring"
    [[ -f "$w/media/Originals/seal-done/locked.txt" && ! -e "$ohd/.waiting/locked.txt" && ! -e "$ohd/.waiting/.entries/locked.txt.json" ]] \
        && ok "filed: in the container's seal-done, gone from .waiting" || bad "filed into the container"
    grep -q "^Filed 1 original in Originals" "$w/onotes" && ok "notification: Filed 1 original in Originals" || { bad "notification: filed"; cat "$w/onotes"; }
    [[ $(stat -c %a "$w/media/Originals/seal-done") == 700 ]] && ok "the container's seal-done is 0700" || bad "seal-done 0700"
    echo "while open" > "$ohd/seal/open.txt"
    expect "open: samsond --once seals another" O "$build/samsond" --once --keyring "$ring"
    [[ -f "$w/media/Originals/seal-done/open.txt" && ! -e "$ohd/.waiting/open.txt" ]] && ok "open: the original goes straight into the container" || bad "open: straight in"
    grep -q "Originals moved into Originals" "$w/onotes" && ok "notification: moved into Originals" || { bad "notification: moved into"; cat "$w/onotes"; }
    expect "right-click Seal refuses a kept original" bash -c "SAMSON_HOT_DIR='$ohd' '$cli' --keyring '$ring' hot seal '$w/media/Originals/seal-done/open.txt' 2>&1 | grep -q 'a kept original'"
    expect "originals file: nothing waits -> 0 filed" bash -c "SAMSON_HOT_DIR='$ohd' '$cli' --keyring '$ring' originals file | grep -q '^0 original(s) filed in Originals'"
    S container close "$obox" >/dev/null 2>&1
    expect "originals file while locked: exit 1, says open it first" bash -c "SAMSON_HOT_DIR='$ohd' '$cli' --keyring '$ring' originals file > '$w/of.out'; [[ \$? == 1 ]] && grep -q 'is locked -- open it first' '$w/of.out'"
    rm -f "$XDG_CONFIG_HOME/samson/settings.json"
    S container remove "$obox" >/dev/null 2>&1
    expect "container remove (file kept)" bash -c "'$cli' container remove '$box' && [[ -f '$box' ]]"
    kill $mockpid 2>/dev/null; kill "$(cat "$w/bus.pid")" 2>/dev/null
    unset DBUS_SYSTEM_BUS_ADDRESS
fi

echo "-- hot folder (M6: samsond) --"
export SAMSON_HOT_DIR="$w/Samson"
export SAMSON_NOTIFY_LOG="$w/notes"
hd="$SAMSON_HOT_DIR"
D() { "$build/samsond" --keyring "$ring" "$@"; }
mkdir -p "$hd/seal/taxes/2025"
echo "receipt" > "$hd/seal/note.txt"
head -c 300000 /dev/urandom > "$hd/seal/taxes/2025/w2.pdf"
echo "top" > "$hd/seal/taxes/readme.txt"
echo "hidden" > "$hd/seal/.hidden"
echo "half"   > "$hd/seal/movie.mkv.part"
mkdir -p "$hd/seal/emptydir"
cp "$w/files/note.txt.smsn" "$hd/seal/old.smsn"
mkdir -p "$w/hotout" "$w/orig"; cp -a "$hd/seal/taxes" "$w/orig/"
expect "samsond --once seals what is waiting" D --once
[[ -f $hd/sealed/note.txt.smsn ]] && ok "a file -> sealed/note.txt.smsn" || bad "a file -> sealed/note.txt.smsn"
[[ -f $hd/sealed/taxes.tar.zst.smsn && ! -e $hd/sealed/taxes ]] && ok "a folder -> ONE sealed/taxes.tar.zst.smsn" || bad "a folder -> one taxes.tar.zst.smsn"
[[ -f $hd/seal-done/note.txt && -f $hd/seal-done/taxes/2025/w2.pdf ]] && ok "originals (file and whole folder) moved to seal-done/" || bad "originals moved to seal-done/"
[[ ! -e $hd/seal/note.txt && ! -e $hd/seal/taxes ]] && ok "seal/ emptied of what was sealed" || bad "seal/ emptied"
[[ -f $hd/seal/.hidden && -f $hd/seal/movie.mkv.part && -f $hd/seal/old.smsn && -d $hd/seal/emptydir ]] && ok "hidden, .part, .smsn and an empty folder left alone" || bad "hidden, .part, .smsn, empty folder left alone"
grep -q "Already sealed" "$w/notes" && ok "told: old.smsn already sealed" || bad "told: old.smsn already sealed"
grep -q "Sealed 1 folder and 1 file" "$w/notes" && ok "notification: Sealed 1 folder and 1 file" || bad "notification: Sealed 1 folder and 1 file"
[[ $(stat -c %a "$hd/seal") == 700 && $(stat -c %a "$hd/seal-done") == 700 ]] && ok "seal/ and seal-done/ are 0700" || bad "seal/ and seal-done/ are 0700"
expect "the paper code opens the folder seal; tar --zstd gives back the same folder" bash -c "
    echo '$code' | '$cli' --keyring '$ring' open --recovery -o '$w/hotout' '$hd/sealed/taxes.tar.zst.smsn' &&
    mkdir -p '$w/untar' && tar --zstd -xf '$w/hotout/taxes.tar.zst' -C '$w/untar' && diff -r '$w/orig/taxes' '$w/untar/taxes'"
echo "second" > "$hd/seal/note.txt"
mkdir -p "$hd/seal/taxes"; echo again > "$hd/seal/taxes/x.txt"
expect "same names again" D --once
[[ -f "$hd/sealed/note (2).txt.smsn" && -f "$hd/seal-done/note (2).txt" ]] && ok "file name taken -> 'note (2).txt', both sides paired" || bad "file name taken -> 'note (2).txt'"
[[ -f "$hd/sealed/taxes (2).tar.zst.smsn" && -d "$hd/seal-done/taxes (2)" && -f "$hd/seal-done/taxes/2025/w2.pdf" ]] && ok "folder name taken -> 'taxes (2)', nothing overwritten" || bad "folder name taken -> 'taxes (2)'"
# s014 (M10 CP2 / CP3a): Preferences reach samsond -- notification without
# names, a copy to the second home after a seal, Samson Trash's age limit.
mkdir -p "$w/home2" "$XDG_CONFIG_HOME/samson" "$hd/trash/20000101-000000.000000000-old/aged"
echo '{"name": "aged", "moved_at": "2000-01-01T00:00:00Z", "bytes": 4}' > "$hd/trash/20000101-000000.000000000-old/item.json"
printf '{"notify_names": false, "mirror_after_seal": true, "second_home": "%s", "empty_trash_days": 30}\n' "$w/home2" > "$XDG_CONFIG_HOME/samson/settings.json"
echo "third" > "$hd/seal/private name.txt"
: > "$w/notes"
expect "samsond --once with Preferences set" D --once
grep -q "^Sealed 1 file" "$w/notes" && ! grep -q "private name" "$w/notes" && ok "notification without the name (Preferences)" || { bad "notification without the name"; cat "$w/notes"; }
[[ -f "$w/home2/private name.txt.smsn" && -f "$w/home2/note.txt.smsn" ]] && ok "the new seal (and the rest of sealed/) copied to the second home" || bad "copied to the second home"
[[ ! -e "$hd/trash/20000101-000000.000000000-old" ]] && ok "Samson Trash: the 2000 item (older than 30 days) deleted" || bad "trash age limit"
rm -f "$XDG_CONFIG_HOME/samson/settings.json"
expect_fail "open -o into the hot folder: refused" bash -c "echo '$code' | '$cli' --keyring '$ring' open --recovery -o '$hd/seal/x' '$hd/sealed/note.txt.smsn'"
expect_fail "open -o into the hot folder via ..: refused" bash -c "echo '$code' | '$cli' --keyring '$ring' open --recovery -o '$hd/sealed/../seal' '$hd/sealed/note.txt.smsn'"
expect "hot status names the folders" bash -c "'$cli' hot status | grep -q 'waiting *0 items'"
# The service: a slow writer must be sealed only once it has finished.
"$build/samsond" --keyring "$ring" --settle 800 </dev/null >/dev/null 2>"$w/samsond.log" & dpid=$!   # the binary itself, so the TERM reaches it
sleep 0.5
( for i in 1 2 3 4 5; do head -c 20000 /dev/urandom >> "$hd/seal/slow.bin"; sleep 0.4; done )
cp "$hd/seal/slow.bin" "$w/slow.orig"
for _ in $(seq 60); do [[ -f $hd/sealed/slow.bin.smsn ]] && break; sleep 0.25; done
[[ -f $hd/sealed/slow.bin.smsn ]] && ok "samsond (running) sealed a file dropped while it ran" || bad "samsond (running) sealed a dropped file"
expect "slow writer: the seal holds all 100000 bytes" bash -c "
    echo '$code' | '$cli' --keyring '$ring' open --recovery -o '$w/hotout' '$hd/sealed/slow.bin.smsn' && cmp '$w/hotout/slow.bin' '$w/slow.orig'"
# A folder filled slowly (like a copy): bundled once, whole.
( mkdir -p "$hd/seal/new folder/deeper"; for i in 1 2 3 4; do echo "f$i" > "$hd/seal/new folder/deeper/d$i.txt"; sleep 0.4; done )
for _ in $(seq 60); do [[ -f "$hd/sealed/new folder.tar.zst.smsn" ]] && break; sleep 0.25; done
[[ -f "$hd/sealed/new folder.tar.zst.smsn" && ! -e "$hd/sealed/new folder (2).tar.zst.smsn" ]] && ok "a folder filled slowly: bundled once" || bad "a folder filled slowly: bundled once"
expect "...with all 4 files in it" bash -c "
    echo '$code' | '$cli' --keyring '$ring' open --recovery -o '$w/hotout' '$hd/sealed/new folder.tar.zst.smsn' &&
    [[ \$(tar --zstd -tf '$w/hotout/new folder.tar.zst' | grep -c 'd[0-9].txt') == 4 ]]"
mkdir -p "$hd/seal/stillempty"; sleep 2
[[ -d "$hd/seal/stillempty" ]] && ok "an empty folder is left alone (it may be filling)" || bad "an empty folder is left alone"
kill -TERM $dpid; wait $dpid && ok "samsond stops cleanly on SIGTERM" || bad "samsond stops cleanly on SIGTERM"
grep -q "slow\|d1.txt\|w2\|note\|taxes" "$w/samsond.log" && bad "journal log holds no file names" || ok "journal log holds no file names"
py=""; for c in python3 python3.12 python3.11; do command -v $c >/dev/null && $c -c 'from gi.repository import Gio' 2>/dev/null && py=$c && break; done
if command -v dbus-run-session >/dev/null && [[ -n $py ]]; then
    mkdir -p "$hd/seal"; echo "for the real bus" > "$hd/seal/bus.txt"
    expect "samsond's notification goes by GNOME's app route (org.gtk.Notifications, app id)" dbus-run-session -- bash -c "
        $py '$here/notify_mock.py' '$w/bus.got' & sleep 1
        env -u SAMSON_NOTIFY_LOG '$build/samsond' --once --keyring '$ring' 2>'$w/bus.log'; kill %1
        grep -q '^gtk|io.github.example.Samson|samsond-[0-9]*|Sealed 1 file|' '$w/bus.got' && ! grep -q '^fdo|' '$w/bus.got' && grep -q 'notification delivered (GNOME app route)' '$w/bus.log'"
    mkdir -p "$hd/seal"; echo "for the fallback" > "$hd/seal/bus2.txt"
    expect "no app route on the bus -> freedesktop Notify with the desktop-entry hint" dbus-run-session -- bash -c "
        $py '$here/notify_mock.py' '$w/bus2.got' --fdo-only & sleep 1
        env -u SAMSON_NOTIFY_LOG '$build/samsond' --once --keyring '$ring' 2>'$w/bus2.log'; kill %1
        grep -q '^fdo|Samson|Sealed 1 file|' '$w/bus2.got' && grep -q 'desktop-entry.*io.github.example.Samson' '$w/bus2.got' && grep -q 'trying freedesktop' '$w/bus2.log' && grep -q 'notification delivered (freedesktop)' '$w/bus2.log'"
else
    echo "  SKIP  real-bus notification (no dbus-run-session or python gi)"
fi
echo "-- desktop: install + right-click scripts (M6) --"
export XDG_DATA_HOME="$w/share"
expect "install-desktop.sh (no systemd here)" env SAMSON_NO_SYSTEMD=1 "$here/../tools/install-desktop.sh"
sc="$XDG_DATA_HOME/nautilus/scripts"
[[ -x "$sc/Seal with Samson" && -x "$sc/Open with Samson" ]] && ok "Nautilus scripts installed, executable" || bad "Nautilus scripts installed"
grep -q "^Exec=$build/samson %F" "$XDG_DATA_HOME/applications/io.github.example.Samson.desktop" && ok ".desktop Exec points at this build" || bad ".desktop Exec"
grep -q "ExecStart=$build/samsond" "$XDG_CONFIG_HOME/systemd/user/samsond.service" && ok "samsond.service written" || bad "samsond.service written"
grep -q "^Exec=$build/samson --gapplication-service" "$XDG_DATA_HOME/dbus-1/services/io.github.example.Samson.service" && ok "s011: D-Bus service file (the tile starts Samson)" || bad "D-Bus service file"
[[ -f "$XDG_DATA_HOME/gnome-shell/extensions/samson@scott8420.github.io/extension.js" && -f "$XDG_DATA_HOME/gnome-shell/extensions/samson@scott8420.github.io/icons/samson-logo-symbolic.svg" ]] && ok "s011: the tile extension + its icon installed" || bad "tile extension installed"
mkdir -p "$XDG_CONFIG_HOME/samson"; cp "$ring" "$XDG_CONFIG_HOME/samson/keyring.json"
# s018: a keyring copied by hand has no pin there -- the right-click seal must refuse it ...
echo one > "$w/unpinned.txt"
expect "s018: ... says 'not pinned yet'" bash -c "'$cli' hot seal '$w/unpinned.txt' 2>&1 | grep -q 'not pinned yet'"
[[ -f "$w/unpinned.txt" ]] && ok "s018: ... the file left where it was" || bad "s018: the file left where it was"
# ... and works once its pin travels with it.
cp "${ring%.json}.pin" "$XDG_CONFIG_HOME/samson/keyring.pin"
mkdir -p "$w/rc/folder/sub" "$w/rc2"; echo one > "$w/rc/a.txt"; echo two > "$w/rc/folder/sub/b.txt"; cp "$w/files/note.txt.smsn" "$w/rc/c.smsn"; echo other > "$w/rc2/a.txt"
echo "in hot" > "$hd/seal/inhot.txt"
: > "$w/notes"
expect "Seal with Samson: a file, a folder, a .smsn, a hot-folder file (one refused -> exit 0 still)" env NAUTILUS_SCRIPT_SELECTED_FILE_PATHS="$w/rc/a.txt
$w/rc/folder
$w/rc/c.smsn
$hd/seal/inhot.txt
" "$sc/Seal with Samson"
[[ -f $hd/sealed/a.txt.smsn && -f $hd/sealed/folder.tar.zst.smsn ]] && ok "right-click: the seals land in sealed/ (folder as one tar)" || bad "right-click: seals in sealed/"
[[ -f $hd/seal-done/a.txt && -f $hd/seal-done/folder/sub/b.txt && ! -e $w/rc/a.txt && ! -e $w/rc/folder ]] && ok "right-click: originals moved to seal-done/" || bad "right-click: originals moved to seal-done/"
[[ -f $w/rc/c.smsn && -f $hd/seal/inhot.txt ]] && ok "right-click: .smsn and the hot-folder file left where they were" || bad "right-click: .smsn and hot-folder file left"
grep -q "Sealed 2, 2 not sealed" "$w/notes" && ok "right-click notification: 2 sealed, 2 not" || { bad "right-click notification"; cat "$w/notes"; }
expect "Seal with Samson: another a.txt -> 'a (2).txt' on both sides" env NAUTILUS_SCRIPT_SELECTED_FILE_PATHS="$w/rc2/a.txt" "$sc/Seal with Samson"
[[ -f "$hd/sealed/a (2).txt.smsn" && -f "$hd/seal-done/a (2).txt" && $(cat "$hd/seal-done/a.txt") == one ]] && ok "no overwrite: the first a.txt is untouched" || bad "no overwrite"
grep -q "Sealed 1 item" "$w/notes" && ok "notification says where: Samson/sealed" || bad "notification says where"
if command -v dbus-run-session >/dev/null && [[ -n $py ]]; then
    mkdir -p "$w/rc3"; echo three > "$w/rc3/Scott's notes.txt"
    expect "right-click note on the real bus: GNOME's app route, apostrophe + two lines intact" dbus-run-session -- bash -c "
        $py '$here/notify_mock.py' '$w/bus3.got' & sleep 1
        env -u SAMSON_NOTIFY_LOG NAUTILUS_SCRIPT_SELECTED_FILE_PATHS=\"$w/rc3/Scott's notes.txt\" '$sc/Seal with Samson'; kill %1
        grep -q \"^gtk|io.github.example.Samson|samson-.*|Sealed 1 item|In Samson/sealed:\" '$w/bus3.got' && grep -q \"Scott's notes.txt.smsn\" '$w/bus3.got' && ! grep -q '^fdo|' '$w/bus3.got'"
fi
rm -f "$hd/seal/inhot.txt"
expect "the right-click folder seal opens with the paper code" bash -c "echo '$code' | '$cli' --keyring '$ring' open --recovery -o '$w/hotout' '$hd/sealed/folder.tar.zst.smsn' && [[ \$(tar --zstd -xOf '$w/hotout/folder.tar.zst' folder/sub/b.txt) == two ]]"
expect "install-desktop.sh --uninstall" env SAMSON_NO_SYSTEMD=1 "$here/../tools/install-desktop.sh" --uninstall
[[ ! -e "$sc/Seal with Samson" && ! -e "$XDG_CONFIG_HOME/systemd/user/samsond.service" && ! -e "$XDG_DATA_HOME/dbus-1/services/io.github.example.Samson.service" && ! -e "$XDG_DATA_HOME/gnome-shell/extensions/samson@scott8420.github.io" ]] && ok "uninstall removed them (tile + D-Bus service too)" || bad "uninstall removed them"
echo "-- removal --"
fp=$(grep -B3 '"label": "5Ci"' -A3 "$ring" | sed -n 's/.*"fp": "\([0-9a-f]*\)".*/\1/p')
expect "remove a YubiKey" S keys remove "$fp"
expect_fail "seal refused with one YubiKey left" S seal "$w/files/note.txt"
echo "-- hot folder: keys not ready --"
echo "wait" > "$hd/seal/later.txt"
rc=0; D --once || rc=$?
[[ $rc -eq 3 && -f $hd/seal/later.txt && ! -e $hd/sealed/later.txt.smsn ]] && ok "one YubiKey left: the file waits in seal/" || bad "one YubiKey left: the file waits (rc=$rc)"
grep -q "Hot folder is waiting" "$w/notes" && ok "told: hot folder is waiting" || bad "told: hot folder is waiting"

echo "-----------------------------------------------"
echo "$pass pass / $fail fail"
[[ $fail -eq 0 ]]
