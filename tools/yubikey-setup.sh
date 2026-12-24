#!/usr/bin/env bash
# yubikey-setup.sh -- give one YubiKey its Samson key, then add it to the keyring.
#
#   tools/yubikey-setup.sh SERIAL LABEL          e.g.  10000001 "5C NFC"
#
# What it does, on THAT key only (ykman --device SERIAL):
#   1. refuses if PIV slot 9d already holds a key (overwriting one is the
#      single irreversible step in Samson: files sealed to the old key would
#      lose that way in -- the other YubiKey and the paper still open them)
#   2. generates a P-256 key ON the YubiKey in slot 9d (key management):
#      PIN once per session, touch cached for 15 s. The private key never
#      leaves the key.
#   3. self-signed certificate on it (so every PKCS#11 tool lists the key)
#   4. samson-cli keys add-yubikey: reads the public key, checks PIN + ECDH,
#      adds it to ~/.config/samson/keyring.json
#
# Before the first run, on each key: change the PIN, PUK and management key
# (HANDOFF lists the three ykman commands). Needs: yubikey-manager, pcsc-lite
# (pcscd running), yubico-piv-tool (libykcs11), and samson-cli built.
set -euo pipefail

[[ $# -eq 2 ]] || { sed -n '2,4p' "$0"; exit 2; }
serial=$1 label=$2
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cli="${SAMSON_CLI:-$here/build/samson-cli}"
[[ -x $cli ]] || cli="$HOME/.local/lib/samson/samson-cli"   # the installed one
[[ -x $cli ]] || { echo "build first: $cli not found" >&2; exit 1; }
command -v ykman >/dev/null || { echo "sudo dnf install yubikey-manager" >&2; exit 1; }

yk() { ykman --device "$serial" "$@"; }
yk info >/dev/null 2>&1 || { echo "YubiKey $serial not found (plugged in? pcscd running?)" >&2; exit 1; }

if yk piv keys info 9d >/dev/null 2>&1; then
    echo "Slot 9d on YubiKey $serial already holds a key:" >&2
    yk piv keys info 9d >&2 || true
    echo "Not touching it. If it is a Samson key, just run:" >&2
    echo "  $cli keys add-yubikey --serial $serial --label \"$label\"" >&2
    exit 1
fi

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
echo "Generating a P-256 key on YubiKey $serial, slot 9d (you will be asked for the PIN)..."
yk piv keys generate --algorithm ECCP256 --pin-policy ONCE --touch-policy CACHED 9d "$tmp/pub.pem"
echo "Self-signed certificate (PIN again if asked, then TOUCH the key when it blinks)..."
yk piv certificates generate --subject "CN=Samson $label $serial" --valid-days 36500 9d "$tmp/pub.pem"

echo "Adding to the Samson keyring (PIN once more; this proves the key works)..."
"$cli" keys add-yubikey --serial "$serial" --label "$label"
