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

echo "-- removal --"
fp=$(grep -B3 '"label": "5Ci"' -A3 "$ring" | sed -n 's/.*"fp": "\([0-9a-f]*\)".*/\1/p')
expect "remove a YubiKey" S keys remove "$fp"
expect_fail "seal refused with one YubiKey left" S seal "$w/files/note.txt"

echo "-----------------------------------------------"
echo "$pass pass / $fail fail"
[[ $fail -eq 0 ]]
