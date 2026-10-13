#!/usr/bin/env bash
# container-recover.sh -- open a Samson container WITHOUT Samson, with the
# paper code. The last-resort path (RULES: always a way back in). Needs only
# cryptsetup, python3 + python3-cryptography, and tests/reference_open.py.
#
#   tools/container-recover.sh FILE.samson [NAME]
#
# What it does (docs/FORMAT.md "Containers"):
#   1. reads the "samson" token from the LUKS2 header (cryptsetup token export)
#   2. writes the sealed key out of it -- to tmpfs, never the disk
#   3. reference_open.py --paper opens that seal with the code you type
#   4. sudo cryptsetup open --key-file ... FILE NAME   -> /dev/mapper/NAME
#   5. the key file is shredded on the way out, whatever happened
# Then mount it yourself:  sudo mount /dev/mapper/NAME /mnt
# And when done:           sudo umount /mnt && sudo cryptsetup close NAME
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
opener="$here/../tests/reference_open.py"
file="${1:?usage: container-recover.sh FILE.samson [NAME]}"
name="${2:-samson-recover}"
[[ -f $file ]] || { echo "no such file: $file" >&2; exit 1; }
[[ -f $opener ]] || { echo "missing $opener" >&2; exit 1; }

base="${XDG_RUNTIME_DIR:-/dev/shm}"
w="$(mktemp -d "$base/samson-recover.XXXXXX")"
chmod 700 "$w"
cleanup() { [[ -f $w/key.bin ]] && shred -u "$w/key.bin" 2>/dev/null; rm -rf "$w"; }
trap cleanup EXIT

found=""
for id in $(seq 0 31); do
    if cryptsetup token export --token-id "$id" "$file" > "$w/tok.json" 2>/dev/null &&
       grep -q '"type":"samson"' "$w/tok.json"; then found=$id; break; fi
done
[[ -n $found ]] || { echo "no samson token in $file -- not a Samson container?" >&2; exit 1; }

python3 -I -c '
import base64, json, sys
t = json.load(open(sys.argv[1]))
open(sys.argv[2], "wb").write(base64.b64decode(t["seal"], validate=True))
' "$w/tok.json" "$w/key.smsn"

echo "Type the paper code (both rows, on one line):" >&2
python3 -I "$opener" --paper "$w/key.smsn" "$w/key.bin"
chmod 600 "$w/key.bin"

if [[ -n ${SAMSON_RECOVER_TEST:-} ]]; then          # the selftest: check the key, open nothing
    cryptsetup open --test-passphrase --key-file "$w/key.bin" "$file"
    echo "key OK (test mode: nothing opened)"
    exit 0
fi

sudo cryptsetup open --key-file "$w/key.bin" "$file" "$name"
echo "unlocked: /dev/mapper/$name"
echo "  sudo mkdir -p /mnt/$name && sudo mount /dev/mapper/$name /mnt/$name"
echo "  when done: sudo umount /mnt/$name && sudo cryptsetup close $name"
