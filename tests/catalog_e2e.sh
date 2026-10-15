#!/usr/bin/env bash
# catalog_e2e.sh -- M8 (s012): the catalog through samson-cli, with the lease
# in a REAL GNOME Keyring (gnome-keyring-daemon on a private session bus).
# Two SoftHSM2 tokens stand in for the YubiKeys; a real paper code.
#
#   tests/catalog_e2e.sh [build-dir]    needs: softhsm2, opensc, gnome-keyring,
#                                       libsecret-tools (secret-tool), dbus-daemon
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
build="$(cd "${1:-$here/../build}" && pwd)"

# Our own session bus + keyring, so nothing touches the caller's.
if [[ -z ${SAMSON_CATALOG_E2E_INNER:-} ]]; then
    command -v gnome-keyring-daemon >/dev/null || { echo "SKIP: gnome-keyring not installed"; exit 0; }
    command -v secret-tool >/dev/null || { echo "SKIP: secret-tool (libsecret-tools) not installed"; exit 0; }
    export SAMSON_CATALOG_E2E_INNER=1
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
catdir="$XDG_DATA_HOME/samson/catalog"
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

# ── some sealed things, from before the catalog ─────────────────────────────
mkdir -p "$w/files/Taxes/2025"
echo "return" > "$w/files/Taxes/2025/Return_Final.pdf"
echo "letter" > "$w/files/letter to aunt may.odt"
# (sealed into a throwaway catalog: as if sealed before M8, unrecorded)
SAMSON_CATALOG_DIR="$w/pre-m8" S seal "$w/files/letter to aunt may.odt" >/dev/null
tar --zstd -cf "$w/files/Taxes.tar.zst" -C "$w/files" Taxes   # stands in for a sealed folder
SAMSON_CATALOG_DIR="$w/pre-m8" S seal "$w/files/Taxes.tar.zst" >/dev/null

echo "-- status before anything --"
expect "status: no catalog key yet" S catalog status
has "none yet" "status says the key is made at the first seal"
expect_fail "search with no catalog at all: refused" S catalog search letter

echo "-- scan (no key, no PIN) --"
expect "scan the older sealed files" S catalog scan "$w/files"
has "1 files, 1 folders, 0 archives added" "scan: 1 file, 1 folder"
[[ -f $catdir/catalog-key.json ]] && ok "the catalog key was made (public keys only)" || bad "the catalog key was made"
[[ $(stat -c %a "$catdir") == 700 ]] && ok "catalog folder 0700" || bad "catalog folder 0700"
ls "$catdir/inbox/"*.entry.smsn >/dev/null 2>&1 && ok "entries waiting in the inbox" || bad "entries waiting in the inbox"
! grep -rqa "aunt" "$catdir" && ok "no name readable anywhere in the catalog folder" || bad "no name readable in the catalog folder"
expect "status: no lease, 2 waiting" S catalog status
has "lease           none" "status: lease none"
has "waiting         2 new entries" "status: 2 waiting"

echo "-- locked --"
expect_fail "search without a lease: refused" S catalog search letter
has "the catalog is locked" "refusal in plain words (catalog is locked ... unlock)"

echo "-- read once with the paper, no lease --"
expect "search --recovery reads once" bash -c "printf '%s\n' '$code' | '$cli' --module '$mod' --keyring '$ring' catalog search letter --recovery"
has "letter to aunt may.odt" "found the letter"
[[ ! -f $catdir/inbox/*.entry.smsn ]] 2>/dev/null; ls "$catdir/inbox/"*.entry.smsn >/dev/null 2>&1 && bad "inbox merged" || ok "inbox merged into the db"
[[ -f $catdir/catalog.db.smsn ]] && ok "catalog.db.smsn written" || bad "catalog.db.smsn written"
head -c 9 "$catdir/catalog.db.smsn" | grep -q 'SAMSON/1' && ok "db is a Samson sealed file" || bad "db is a Samson sealed file"
expect "status after: still no lease" S catalog status
has "lease           none" "reading once leaves no lease"

echo "-- unlock --"
expect_fail "unlock for a year: refused" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' catalog unlock --for year"
expect "unlock --for week (PIN once)" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' catalog unlock --for week"
has "catalog unlocked until" "says until when"
has "2 items" "says what it holds"
secret-tool search --all xdg:schema io.github.example.Samson.CatalogLease >"$w/out" 2>&1 || true
has "Samson catalog (until" "the lease is in GNOME Keyring, labelled"
expect "status: lease held" S catalog status
has "lease           held until" "status: held until"

echo "-- under the lease: no PIN --"
expect "search (stdin closed -- no PIN possible)" S catalog search aunt
has "letter to aunt may.odt" "search by part of a name"
expect "search: two words" S catalog search LETTER may
has "1 hit" "two words, any case: 1 hit"
expect "list" S catalog list
has "2 hits" "list: both"
expect "peek by name" S catalog peek "letter to aunt may.odt"
has "from outside" "peek: a scanned entry says so"
expect "a new scan merges at the next search" S catalog scan "$w/files"
expect "search after a re-scan: still one letter" S catalog search letter
has "1 hit" "a re-scan does not double an item"

echo "-- lock --"
expect "lock" S catalog lock
has "catalog locked" "lock says so"
expect_fail "search after lock: refused" S catalog search letter
secret-tool search --all xdg:schema io.github.example.Samson.CatalogLease >"$w/out" 2>&1 || true
! grep -q "Samson catalog" "$w/out" && ok "nothing left in GNOME Keyring" || bad "nothing left in GNOME Keyring"
expect "lock again: nothing held" S catalog lock
has "no lease was held" "second lock: no lease"

echo "-- expiry and a spoiled lease --"
fp=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['fp'])" "$catdir/catalog-key.json")
printf 'samson-lease-v1 1000 %064d' 0 | secret-tool store --label "old" xdg:schema io.github.example.Samson.CatalogLease fp "$fp"
expect "status with an expired lease" S catalog status
has "ran out" "status: ran out"
secret-tool lookup xdg:schema io.github.example.Samson.CatalogLease fp "$fp" >"$w/out" 2>&1 || true
[[ ! -s $w/out ]] && ok "an expired lease is removed" || bad "an expired lease is removed"
printf 'samson-lease-v1 9999999999 %064d' 7 | secret-tool store --label "bad" xdg:schema io.github.example.Samson.CatalogLease fp "$fp"
expect "status with a lease that is not the catalog key" S catalog status
has "did not match" "a wrong key in the lease: removed, said"
expect_fail "and it does not read the catalog" S catalog search letter

echo "-- the paper unlocks too; a day --"
expect "unlock --for day --recovery" bash -c "printf '%s\n' '$code' | '$cli' --module '$mod' --keyring '$ring' catalog unlock --for day --recovery"
expect "search under the paper's lease" S catalog search Taxes
has "Taxes" "found the folder"

echo "-- every seal records (CP2) --"
echo "fresh words" > "$w/files/minutes.txt"
expect "CLI seal" S seal "$w/files/minutes.txt"
! grep -q "not in the catalog" "$w/out" && ok "CLI seal: no catalog note" || bad "CLI seal: catalog note"
expect "search finds the CLI seal (no PIN)" S catalog search minutes
has "minutes.txt  \[file\]" "a real seal is a file, not 'from outside'"
expect "peek it" S catalog peek minutes.txt
has "sha256  $(sha256sum "$w/files/minutes.txt" | cut -c1-64)" "peek shows the plaintext SHA-256 (matches sha256sum)"
has "by cli" "peek: sealed by cli"
! grep -q "^    kept" "$w/out" && ok "CLI seal: no kept line (original not moved)" || bad "CLI seal: kept line"
export SAMSON_HOT_DIR="$w/hot"
mkdir -p "$w/files/Receipts/2026"; echo r1 > "$w/files/Receipts/2026/hardware store.pdf"; echo r2 > "$w/files/Receipts/gas.pdf"
expect "right-click Seal a folder (hot seal)" S hot seal "$w/files/Receipts"
expect "search inside the folder's tar" S catalog search hardware
has "inside Receipts" "found inside Receipts"
has "Receipts/2026/hardware store.pdf" "the path inside"
expect "peek the folder" S catalog peek Receipts
has "by right-click" "folder: sealed by right-click"
has "kept    $SAMSON_HOT_DIR/seal-done/Receipts" "folder: kept in seal-done (s013)"
has "holds   2 files, 2 folders" "folder: counts"
mkdir -p "$w/src/Pictures/2019"; echo jpg > "$w/src/Pictures/2019/lake sunset.jpg"
expect "archive init" S archive init yearly --outbox "$w/outbox" "$w/src/Pictures"
expect "archive create" S archive create yearly
! grep -q "not in the catalog" "$w/out" && ok "archive: no catalog note" || bad "archive: catalog note"
expect "search inside the archive" S catalog search sunset
has "Pictures/2019/lake sunset.jpg" "an archive's listing is searchable"
expect "peek the archive" S catalog peek "yearly-$(date +%F)"
has "\[archive\]" "the archive is an archive"

echo "-- s013 Health: quick (no key), deep (PIN), a damaged file caught, results recorded --"
expect "catalog check: everything, no key" S catalog check
has "quick check: .* ok, 0 problems" "quick: every item fine"
expect "catalog check --deep minutes (PIN once)" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' catalog check --deep minutes"
has "SHA-256 matches the seal's" "deep: minutes.txt read through, SHA-256 matches"
m=$(ls "$w/files/"minutes.txt.smsn); cp "$m" "$w/minutes.bak"
printf 'X' | dd of="$m" bs=1 seek=300 conv=notrunc 2>/dev/null
expect_fail "deep check of a damaged file: exit 1" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' catalog check --deep minutes"
has "PROBLEM minutes.txt" "deep: the damaged byte is caught"
cp "$w/minutes.bak" "$m"
! grep -rqa "minutes" "$catdir" && ok "no name in the clear in the catalog folder (checks are sealed)" || bad "a name in the clear"
expect "the checks merged into the catalog" S catalog list
! ls "$catdir"/inbox/*.entry.smsn >/dev/null 2>&1 && ok "inbox empty: checks merged" || bad "inbox not merged"

echo "-- s014 M10: removing originals -- the gate, the second home, Samson Trash, revised files --"
expect "originals: a look (the lease, no PIN)" S originals
has "wait    Receipts  -- no fingerprint yet" "Receipts waits: no fingerprint yet (s016: a folder needs its content fingerprint from a Deep Check)"
! grep -q "minutes.txt" "$w/out" && ok "a CLI seal (original not kept) is not listed" || bad "CLI seal listed"
expect "clean --yes before the gate holds" S originals clean --yes
has "0 original(s) to Samson Trash" "nothing goes"
[[ -d "$SAMSON_HOT_DIR/seal-done/Receipts" ]] && ok "Receipts still kept" || bad "Receipts still kept"
expect "deep check Receipts (PIN once)" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' catalog check --deep Receipts"
expect "originals after the deep check" S originals
has "no second home picked" "next it wants a second home"
expect_fail "a second home inside ~/Samson: refused" S originals home "$SAMSON_HOT_DIR/backup"
mkdir -p "$w/drive/Samson"
expect "originals home DIR" S originals home "$w/drive/Samson"
has "second home     $w/drive/Samson" "the second home set"
expect "originals still waits (no copy there)" S originals
has "no copy in the second home" "no copy yet"
expect "originals mirror" S originals mirror
has "copied [1-9]" "sealed/ copied to the second home"
expect "mirror again" S originals mirror
has "copied 0 (0 B), 1 already there" "again: nothing to copy"
expect "originals: ready" S originals
has "ready   Receipts" "Receipts is ready"
expect "clean without --yes: a look only" S originals clean
[[ -d "$SAMSON_HOT_DIR/seal-done/Receipts" ]] && ok "a look moves nothing" || bad "a look moved something"
expect "deep check again (PIN): passes -> moves by itself (Preferences: on by default)" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' catalog check --deep Receipts"
has "1 original(s) passed every check -> Samson Trash" "said it moved"
[[ ! -e "$SAMSON_HOT_DIR/seal-done/Receipts" ]] && ls "$SAMSON_HOT_DIR"/trash/*/Receipts/2026/"hardware store.pdf" >/dev/null 2>&1 \
    && ok "Receipts is in Samson Trash, whole" || bad "Receipts in Samson Trash"
[[ $(stat -c %a "$SAMSON_HOT_DIR/trash") == 700 ]] && ok "Samson Trash is private (700)" || bad "Samson Trash 700"
expect "originals trash: listed" S originals trash
has "from $SAMSON_HOT_DIR/seal-done/Receipts" "where it came from"
expect "put-back Receipts" S originals put-back Receipts
[[ -f "$SAMSON_HOT_DIR/seal-done/Receipts/gas.pdf" ]] && ok "back in seal-done" || bad "back in seal-done"
expect "clean --yes" S originals clean --yes
has "1 original(s) to Samson Trash" "clean moves it again"
expect "delete without --yes: a look only" S originals delete Receipts
has "would delete for good  Receipts" "says what it would do"
ls "$SAMSON_HOT_DIR"/trash/*/Receipts >/dev/null 2>&1 && ok "a look deletes nothing" || bad "a look deleted"
expect "delete Receipts --yes" S originals delete Receipts --yes
! ls "$SAMSON_HOT_DIR"/trash/*/Receipts >/dev/null 2>&1 && ok "deleted for good" || bad "deleted for good"
expect "empty --yes: nothing left" S originals empty --yes
has "0 deleted for good" "nothing left to empty"
ls "$SAMSON_HOT_DIR"/sealed/Receipts*.smsn >/dev/null 2>&1 && ok "the sealed file stays" || bad "the sealed file stays"
expect "revised: nothing yet" S originals revised
has "^0 changed since sealed" "nothing changed"
echo "more words" >> "$w/files/minutes.txt"
mkdir -p "$w/files/Receipts/2026"; echo r1 > "$w/files/Receipts/2026/hardware store.pdf"; echo r2-new > "$w/files/Receipts/gas.pdf"
expect "revised: after editing" S originals revised
has "changed $w/files/minutes.txt" "the edited file is listed"
has "changed $w/files/Receipts" "the folder back at its From place, changed, is listed"
expect "originals home --clear" S originals home --clear

echo "-- s016: scan and claim -- originals the catalog does not know as kept --"
H="$SAMSON_HOT_DIR"; other="$w/other-catalog"
echo "old letter" > "$H/sealed/old letter.txt"                       # (1) as s012: sealed, no Kept
S seal "$H/sealed/old letter.txt" >/dev/null 2>&1; mv "$H/sealed/old letter.txt" "$H/seal-done/"
echo "keys photo" > "$w/keys.jpeg"                                     # (2) a file and (3) a folder this
mkdir -p "$w/Larkspur/sub"; echo l1 > "$w/Larkspur/a.txt"; echo l2 > "$w/Larkspur/sub/b.txt"   # catalog only
SAMSON_CATALOG_DIR="$other" S hot seal "$w/keys.jpeg" >/dev/null 2>&1   # knows from "Add Sealed"
SAMSON_CATALOG_DIR="$other" S hot seal "$w/Larkspur" >/dev/null 2>&1
expect "Add Sealed: the outside of sealed/" S catalog scan "$H/sealed"
echo stray > "$H/seal-done/stray.txt"                                  # (4) no seal at all
snap() { (cd "$H" && find . -path ./trash -prune -o -printf '%p %s %T@\n' | sort | md5sum); }
before=$(snap)
expect "originals scan" S originals scan
has "unknown stray.txt  -- no seal found" "the stray is listed, left alone"
has "(3 claimed now), 1 unknown, 2 with no fingerprint" "3 claimed by name; 2 known only from the outside"
[[ "$(snap)" == "$before" ]] && ok "the scan moved, renamed and touched nothing" || bad "the scan changed the Samson folder"
expect "scan again" S originals scan
has "(0 claimed now)" "again: nothing new to claim"
expect "originals: the claimed ones are judged" S originals
has "wait    old letter.txt  -- no Deep Check since the seal" "the s012-style one: wants a Deep Check"
has "wait    keys.jpeg  -- no fingerprint yet" "the outside-only file: no fingerprint yet"
has "wait    Larkspur  -- no fingerprint yet" "the outside-only folder: no fingerprint yet"
expect "deep check keys (PIN): takes the fingerprint" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' catalog check --deep keys"
has "keys.jpeg  -- opened; every chunk authentic; its fingerprint taken" "the file's fingerprint taken from the seal"
expect "deep check Larkspur (PIN): takes the listing" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' catalog check --deep Larkspur"
has "Larkspur  -- opened; every chunk authentic; its listing taken (2 files)" "the folder's listing taken from the seal"
expect "originals: after the deep check" S originals
has "wait    keys.jpeg  -- no second home picked" "keys.jpeg: fingerprint matches, on to the next check"
has "wait    Larkspur  -- no second home picked" "Larkspur: listing matches, on to the next check"
mkdir -p "$w/drive2"; S originals home "$w/drive2" >/dev/null 2>&1; S originals mirror >/dev/null 2>&1
expect "originals: with a second home" S originals
has "ready   keys.jpeg" "keys.jpeg READY: its original matches the fingerprint taken from the seal"
has "ready   Larkspur" "Larkspur READY: its folder matches the listing taken from the seal"
echo "edited" >> "$H/seal-done/keys.jpeg"
expect "originals: an edited original" S originals
has "wait    keys.jpeg  -- changed since it was sealed" "the learned fingerprint catches an edit"
echo "keys photo" > "$H/seal-done/keys.jpeg"; touch -d @0 "$H/seal-done/keys.jpeg"
echo l3 > "$H/seal-done/Larkspur/new.txt"
expect "originals: a file added to a claimed folder" S originals
has "wait    Larkspur  -- changed since it was sealed" "the learned listing catches an added file"
rm "$H/seal-done/Larkspur/new.txt"
f="$H/seal-done/Larkspur/a.txt"; t=$(stat -c %Y "$f"); printf 'L1\n' > "$f"; touch -d "@$t" "$f"   # same size, same date
expect "originals: a file in the folder edited, size and date kept" S originals
has "wait    Larkspur  -- changed since it was sealed" "the folder's content fingerprint (from the seal) catches it"
printf 'l1\n' > "$f"; touch -d "@$t" "$f"
expect "originals: put back as sealed" S originals
has "ready   Larkspur" "Larkspur ready again"
S originals home --clear >/dev/null 2>&1
mkdir -p "$w/cut"; echo c1 > "$w/cut/x.txt"
SAMSON_CATALOG_DIR="$other" S hot seal "$w/cut" >/dev/null 2>&1
cutf="$H/sealed/cut.tar.zst.smsn"; truncate -s $(( $(stat -c %s "$cutf") - 40 )) "$cutf"
S catalog scan "$H/sealed" >/dev/null 2>&1; S originals scan >/dev/null 2>&1
expect_fail "deep check of a cut-off sealed folder: exit 1" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' catalog check --deep cut"
! grep -q "listing taken" "$w/out" && ok "a cut-off seal hands over no listing" || bad "a cut-off seal gave a listing"
expect "originals: the cut one" S originals
has "wait    cut  -- no fingerprint yet" "still no fingerprint -- nothing learned from a bad seal"
rm -rf "$H/seal-done/cut" "$cutf"
! grep -qa "keys\|Larkspur\|stray\|old letter" "$XDG_CONFIG_HOME/samson/originals-scan.json" && grep -q '"unknown": 1' "$XDG_CONFIG_HOME/samson/originals-scan.json" \
    && ok "originals-scan.json: counts, no names" || bad "originals-scan.json"
echo "memo" > "$H/sealed/memo.txt"; S seal "$H/sealed/memo.txt" >/dev/null 2>&1; mv "$H/sealed/memo.txt" "$H/seal-done/"
SAMSON_NOTIFY_LOG="$w/claim-notes" timeout 3 "$build/samsond" --keyring "$ring" --settle 300 </dev/null >/dev/null 2>"$w/claim-d.log" || true
grep -q "originals scan: .*(1 claimed now), 1 with no seal known" "$w/claim-d.log" && ok "samsond (the lease held): claimed the new one in the background" \
    || { bad "samsond background claim"; cat "$w/claim-d.log"; }
! grep -q "memo\|stray\|keys\|Larkspur" "$w/claim-d.log" && ok "samsond's journal names no file" || bad "samsond's journal names a file"
expect "scan after samsond" S originals scan
has "(0 claimed now)" "samsond's claim is in the catalog"
rm -f "$H/seal-done/stray.txt"

echo "-- the hot folder (samsond) records; Lock All ends the lease --"
"$build/samsond" --keyring "$ring" --settle 300 </dev/null >/dev/null 2>"$w/d.log" & d=$!
G() { gdbus call --session -d io.github.example.Samson.Daemon -o /io/github/example/Samson/Daemon "$@" 2>&1; }
for _ in $(seq 50); do G -m org.freedesktop.DBus.Properties.Get io.github.example.Samson.Daemon1 KeysReady 2>/dev/null | grep -q true && break; sleep 0.1; done
echo "dropped" > "$SAMSON_HOT_DIR/seal/dropped note.txt"
for _ in $(seq 80); do grep -q "sealed and proved" "$w/d.log" && break; sleep 0.1; done
grep -q "sealed and proved 1 file" "$w/d.log" && ok "samsond sealed the drop" || { bad "samsond sealed the drop"; cat "$w/d.log"; }
! grep -q "catalog:" "$w/d.log" && ok "samsond: no catalog trouble logged" || { bad "samsond: catalog trouble"; cat "$w/d.log"; }
! grep -q "dropped note" "$w/d.log" && ok "samsond's log still names no file" || bad "samsond's log names a file"
expect "search finds the hot-folder seal" S catalog search dropped
expect "peek: by hot" S catalog peek "dropped note.txt"
has "by hot" "hot-folder seal recorded by hot"
has "kept    $SAMSON_HOT_DIR/seal-done/dropped note.txt" "hot: kept in seal-done (s013)"
out=$(G -m io.github.example.Samson.Daemon1.LockAll)
[[ $out == "(@as [],)" ]] && ok "tile Lock All (nothing open)" || { bad "tile Lock All"; echo "$out"; }
grep -q "catalog lease ended" "$w/d.log" && ok "Lock All ended the catalog lease (journal says so)" || { bad "Lock All ended the lease"; cat "$w/d.log"; }
expect_fail "search after Lock All: locked" S catalog search dropped
kill -TERM $d; wait $d || true
unset SAMSON_HOT_DIR

echo "-- s016: the monthly spot check (CLI) and samsond's reminder --"
echo 123456 | "$cli" --module "$mod" --keyring "$ring" catalog unlock --for day >/dev/null 2>&1
expect "catalog spot --count 2 (PIN once)" bash -c "echo 123456 | '$cli' --module '$mod' --keyring '$ring' catalog spot --count 2"
has "spot check: 2 read through" "spot: two things read through, said so"
spot="$XDG_CONFIG_HOME/samson/spot-check.json"
grep -q '"items": 2' "$spot" && ok "spot-check.json: 2 items, dated" || { bad "spot-check.json written"; cat "$spot"; }
! grep -qa "Return_Final\|aunt\|minutes\|Receipts" "$spot" && ok "spot-check.json: no names" || bad "spot-check.json names a file"
notes="$w/spot-notes"; rm -f "$notes"
spotd() { SAMSON_NOTIFY_LOG="$notes" timeout 3 "$build/samsond" --keyring "$ring" --settle 300 </dev/null >/dev/null 2>>"$w/spot-d.log" || true; }
spotd
! grep -q "spot check" "$notes" 2>/dev/null && ok "samsond: just spot-checked -> no reminder" || bad "samsond reminded right after a spot check"
printf '{"at": "2000-01-01T00:00:00Z", "items": 2, "ok": 2, "bad": 0, "reminded_at": ""}\n' > "$spot"
spotd
[[ $(grep -c "monthly spot check" "$notes" 2>/dev/null) == 1 ]] && ok "samsond: overdue -> one reminder" || { bad "samsond: overdue -> one reminder"; cat "$notes" 2>/dev/null; }
grep -q '"reminded_at": "20' "$spot" && grep -q '"at": "2000' "$spot" && ok "the reminder is noted (the spot date kept)" || { bad "reminder noted"; cat "$spot"; }
spotd
[[ $(grep -c "monthly spot check" "$notes") == 1 ]] && ok "samsond restarted the same day: no second reminder" || bad "a second reminder the same day"
printf '{"at": "2000-01-01T00:00:00Z", "items": 2, "ok": 2, "bad": 0, "reminded_at": ""}\n' > "$spot"
cp "$XDG_CONFIG_HOME/samson/settings.json" "$w/settings.keep" 2>/dev/null || echo '{}' > "$w/settings.keep"
python3 -I -c "import json,sys; p=sys.argv[1]; j=json.load(open(p)) if open(p).read().strip() else {}; j['spot_days']=0; json.dump(j,open(p,'w'))" "$w/settings.keep"
cp "$w/settings.keep" "$XDG_CONFIG_HOME/samson/settings.json"
spotd
[[ $(grep -c "monthly spot check" "$notes") == 1 ]] && ok "spot_days 0: never reminds" || bad "spot_days 0 still reminded"
S settings get spot_days >"$w/out" 2>&1; has "^0" "settings get spot_days: 0"
! grep -q "Return_Final\|aunt" "$w/spot-d.log" && ok "samsond's log names no file" || bad "samsond's log names a file"

echo "-- no GNOME Keyring --"
DBUS_SESSION_BUS_ADDRESS=unix:path=$w/nobus "$cli" --module "$mod" --keyring "$ring" catalog status </dev/null >"$w/out" 2>&1 || true
has "GNOME Keyring did not answer" "status without a keyring: says so"
expect_fail "search without a keyring: refused" env DBUS_SESSION_BUS_ADDRESS=unix:path=$w/nobus "$cli" --module "$mod" --keyring "$ring" catalog search letter

echo "-- without Samson (FORMAT.md) --"
if command -v sqlite3 >/dev/null && python3 -c "import cryptography" 2>/dev/null; then
    printf '%s\n' "$code" | python3 -I "$here/reference_open.py" --paper "$catdir/catalog.db.smsn" "$w/plain.db" >/dev/null 2>&1 \
        && ok "reference_open.py --paper opens the db" || bad "reference_open.py --paper opens the db"
    [[ $(sqlite3 "$w/plain.db" "select count(*) from items where name like '%aunt%'") == 1 ]] \
        && ok "sqlite3 reads it: the letter is there" || bad "sqlite3 reads it"
    rm -f "$w/plain.db"
else
    echo "  (skipped: sqlite3 or python3-cryptography missing)"
fi

echo "-- s018: keyring integrity (the pin, the YubiKeys themselves, Trust) --"
expect "keys check: pinned, both YubiKeys match themselves" S keys check
has "pinned -- keyring.json is what Samson last saved" "... pinned"
has "kept in: GNOME Keyring" "... a copy in GNOME Keyring"
has "kept in: .*keyring.pin" "... and in keyring.pin"
[[ $(grep -c "matches the YubiKey" "$w/out") == 2 ]] && ok "... both YubiKeys: their keys match" || { bad "both match"; cat "$w/out"; }
secret-tool search --all keyring "$ring" 2>/dev/null | grep -q "Samson keyring pin" && ok "GNOME Keyring holds the pin (secret-tool)" || bad "GNOME Keyring holds the pin"
cp "$ring" "$w/good.json"
# A stranger's key put under the 5Ci's name: another token's key, by hand.
softhsm2-util --init-token --free --label "yk-evil" --pin 123456 --so-pin 12345678 >/dev/null
pkcs11-tool --module "$mod" --token-label "yk-evil" --login --pin 123456 --keypairgen \
    --key-type EC:prime256v1 --id 03 --label "Key Management" --usage-derive >/dev/null 2>&1
echo 123456 | "$cli" --module "$mod" --keyring "$w/evil.json" keys add-yubikey --serial "$(serial evil)" --label evil >/dev/null 2>&1
python3 -I - "$ring" "$w/evil.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1])); e = json.load(open(sys.argv[2]))["keys"][0]
for k in r["keys"]:
    if k["label"] == "5Ci": k["pub"], k["fp"] = e["pub"], e["fp"]
json.dump(r, open(sys.argv[1], "w"), indent=2)
PY
echo "a new letter" > "$w/files/after-swap.txt"
expect_fail "swapped keyring: seal refused" S seal "$w/files/after-swap.txt"
has "not one of your pinned keys" "... says why"
[[ ! -e "$w/files/after-swap.txt.smsn" ]] && ok "... nothing written" || bad "nothing written"
expect_fail "keys check: exit 1" S keys check
has "CHANGED OUTSIDE SAMSON" "... the pin says changed"
has "NOT PINNED" "... names the stranger"
has "is NOT the key on the YubiKey" "... the 5Ci itself says it is not its key"
expect_fail "keys trust: refused while a YubiKey disagrees" bash -c "printf '%s\n' '$code' | '$cli' --module '$mod' --keyring '$ring' keys trust"
has "every YubiKey in the keyring must be plugged in and match" "... says why"
expect_fail "hot seal (right-click) refused too" S hot seal "$w/files/after-swap.txt"
# The file copy alone gone: GNOME Keyring's copy still says no.
rm -f "${ring%.json}.pin"
expect_fail "pin file deleted: GNOME Keyring's copy still refuses" S seal "$w/files/after-swap.txt"
cp "$w/good.json" "$ring"
expect "the good keyring back: seal works" S seal "$w/files/after-swap.txt"
expect "... keys check clean (the file copy written again)" S keys check
[[ -f "${ring%.json}.pin" ]] && ok "... keyring.pin is back" || bad "keyring.pin is back"
# The review's hole: swap AND delete both copies of the pin -> not a first
# pin from the file, but "not pinned yet": still no seal.
python3 -I - "$ring" "$w/evil.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1])); e = json.load(open(sys.argv[2]))["keys"][0]
for k in r["keys"]:
    if k["label"] == "5Ci": k["pub"], k["fp"] = e["pub"], e["fp"]
json.dump(r, open(sys.argv[1], "w"), indent=2)
PY
rm -f "${ring%.json}.pin"; secret-tool clear keyring "$ring" 2>/dev/null
echo "x" > "$w/files/after-wipe.txt"
expect_fail "swap + both pins wiped: seal still refused" S seal "$w/files/after-wipe.txt"
has "not pinned yet" "... 'not pinned yet', never a pin taken from the file"
[[ ! -f "${ring%.json}.pin" ]] && ok "... no pin written from the swapped file" || bad "no pin written from the swapped file"
expect_fail "... and keys trust refuses (the 5Ci disagrees with itself)" bash -c "printf '%s\n' '$code' | '$cli' --module '$mod' --keyring '$ring' keys trust"
cp "$w/good.json" "$ring"
expect "the good keyring, no pin: trust once (both YubiKeys + paper)" bash -c "printf '%s\n' '$code' | '$cli' --module '$mod' --keyring '$ring' keys trust"
expect "... seal works" S seal "$w/files/after-wipe.txt"
# An honest change made by hand (the 5Ci taken out of the file): Trust.
python3 -I - "$ring" <<'PY'
import json, sys
r = json.load(open(sys.argv[1])); r["keys"] = [k for k in r["keys"] if k["label"] != "5Ci"]
json.dump(r, open(sys.argv[1], "w"), indent=2)
PY
expect_fail "5Ci removed by hand: changed" S keys check
expect_fail "trust with the wrong paper code: refused" bash -c "printf 'AAAA AAAA AAAA AAAA AAAA AAAA AAAA AAAA AAAA AAAA AAAA AAAA AAAA AAAA\n' | '$cli' --module '$mod' --keyring '$ring' keys trust"
expect "trust with the paper code: pinned" bash -c "printf '%s\n' '$code' | '$cli' --module '$mod' --keyring '$ring' keys trust"
expect "... keys check: clean" S keys check
cp "$w/good.json" "$ring"
expect_fail "the 5Ci back by hand: changed again (added outside Samson)" S keys check
expect "trust again: pinned with all three" bash -c "printf '%s\n' '$code' | '$cli' --module '$mod' --keyring '$ring' keys trust"
echo "after trust" > "$w/files/after-trust.txt"
expect "seal works again" S seal "$w/files/after-trust.txt"

# Scott's 5C NFC (s018 22:39): a YubiKey whose Samson key is NOT in slot 9d
# (an early setup) must still read as "matches" -- the key is on it.
softhsm2-util --init-token --free --label "yk-old" --pin 123456 --so-pin 12345678 >/dev/null
pkcs11-tool --module "$mod" --token-label "yk-old" --login --pin 123456 --keypairgen \
    --key-type EC:prime256v1 --id 01 --label "PIV AUTH key" --usage-derive >/dev/null 2>&1
echo 123456 | "$cli" --module "$mod" --keyring "$w/old.json" keys add-yubikey --serial "$(serial old)" --label old >/dev/null 2>&1
"$cli" --module "$mod" --keyring "$w/old.json" keys check >"$w/out" 2>&1
has "yubikey old (.*): matches the YubiKey" "a key outside slot 9d: still 'matches the YubiKey'"
echo "-- s019: Start Over (samson-cli reset) --"
export SAMSON_HOT_DIR="$w/hot"
echo "keep me" > "$SAMSON_HOT_DIR/seal/waiting-to-seal.txt" 2>/dev/null || { mkdir -p "$SAMSON_HOT_DIR/seal"; echo "keep me" > "$SAMSON_HOT_DIR/seal/waiting-to-seal.txt"; }
n_sealed=$(find "$SAMSON_HOT_DIR/sealed" -type f | wc -l)
expect "reset: a look" S reset
has "THIS IS DESTRUCTIVE" "... says it is destructive"
has "sealed files" "... counts the sealed files"
has "Stays: your keys" "... says what stays"
has "A look only -- nothing changed" "... and that nothing changed"
[[ $(find "$SAMSON_HOT_DIR/sealed" -type f | wc -l) == "$n_sealed" ]] && ok "... nothing moved" || bad "a look moved something"
expect_fail "reset --yes, the wrong words: refused" bash -c "printf 'start over\n' | '$cli' --module '$mod' --keyring '$ring' reset --yes"
has "not confirmed -- nothing changed" "... nothing changed"
[[ $(find "$SAMSON_HOT_DIR/sealed" -type f | wc -l) == "$n_sealed" && $n_sealed -gt 0 ]] && ok "... the sealed files still there ($n_sealed)" || bad "sealed still there"
expect "reset --yes, START OVER, PIN + touch" bash -c "printf 'START OVER\n123456\n' | '$cli' --module '$mod' --keyring '$ring' reset --yes"
has "started over:" "... says it started over"
[[ -d "$SAMSON_HOT_DIR/sealed" && -z "$(ls -A "$SAMSON_HOT_DIR/sealed")" ]] && ok "sealed/ is there, empty" || bad "sealed/ empty"
[[ -z "$(ls -A "$SAMSON_HOT_DIR/seal-done" 2>/dev/null)" ]] && ok "seal-done/ empty" || bad "seal-done empty"
[[ -z "$(ls -A "$catdir" 2>/dev/null)" ]] && ok "the catalog folder empty" || { bad "catalog empty"; ls -A "$catdir"; }
[[ -f "$SAMSON_HOT_DIR/seal/waiting-to-seal.txt" ]] && ok "the hot folder's waiting file stays (yours)" || bad "hot folder file stays"
[[ -f "$ring" && -f "${ring%.json}.pin" ]] && ok "the keyring and its pin stay" || bad "keyring stays"
[[ $(find "$XDG_DATA_HOME/Trash/files" -mindepth 1 -maxdepth 1 | wc -l) -gt 0 ]] && ok "it all went to GNOME's Trash (restorable)" || bad "went to the Trash"
S catalog status >"$w/out" 2>&1; ! grep -q "held until" "$w/out" && ok "the catalog's unlock ended" || bad "lease ended"
echo "after" > "$w/files/after-reset.txt"
expect "after Start Over: a seal works" S seal "$w/files/after-reset.txt"
expect "reset again: nothing to clear (only the new seal's catalog)" S reset
rm -f "$SAMSON_HOT_DIR/seal/waiting-to-seal.txt"

echo "-- logs / leaks --"
! grep -rqa "Return_Final\|aunt" "$catdir" && ok "after all that: no name in the clear on disk" || bad "no name in the clear on disk"

echo "$pass pass / $fail fail"
[[ $fail -eq 0 ]]
