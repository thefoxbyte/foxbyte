#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Encryption at rest with the customer's own key (review follow-up B3), end to
# end, in the throwaway test VM:
#   make integration-encryption
#
# Every `fox encryption` command: setup on a new install and its refusals,
# the unlock at `fox start`, status (text and JSON), `fox check`, the API, a
# locked install and what it refuses, a revoked key (nothing starts), rotate
# and both wrap-only forms, the optional recovery copy exported and imported
# after the key was lost, migrate with rollback and finalize on an install
# that has data, and uninstall taking the boot file.
#
# A key-encryption key in a file stands in for the KMS (the `command`
# provider, with openssl): revoking it is moving the file away. A reboot is
# stood in for by stopping the stack, unmounting the encrypted datasets and
# unloading their keys, which leaves the machine as a reboot does; the
# reboots themselves were run by hand on the test VM (design, section 5).
#
# It starts and ends by uninstalling everything.
set -uo pipefail

# Refuses to run anywhere but the throwaway test VM (see scripts/lib/test_guard.sh).
. "$(cd "$(dirname "$0")" && pwd)/lib/test_guard.sh" || exit 2
. "$(cd "$(dirname "$0")" && pwd)/lib/brand.sh"

S="${FOX_BIN:-/tmp/fox}"
T="$(mktemp -d /var/tmp/enc.XXXXXX)"
BOOT=/etc/dbengine/encryption.json
STATE="$HOME/$BRAND_STATE_DIR"
API=https://localhost:8080
EMAIL="enc@$BRAND_SLUG.dev"
ROOTS="$DB_POOL/branches $DB_POOL/audit $DB_POOL/objstore $DB_POOL/state"
PASS=0
FAIL=0

ok()  { echo "  PASS: $1"; PASS=$((PASS + 1)); }
bad() { echo "  FAIL: $1"; FAIL=$((FAIL + 1)); }
assert_eq() { if [ "$2" = "$3" ]; then ok "$1"; else bad "$1 (got '$2', want '$3')"; fi; }
contains() { if grep -qF -- "$2" <<<"$3"; then ok "$1"; else bad "$1 (no '$2' in output)"; tail -n 12 <<<"$3" | sed 's/^/      /'; fi; }
lacks()    { if grep -qF -- "$2" <<<"$3"; then bad "$1 ('$2' in output)"; else ok "$1"; fi; }
pg() { local c="$1"; shift; sudo docker exec "$c" psql -U "$DB_SUPERUSER" -d "$DB_DATABASE" -tAc "$*" 2>/dev/null; }
# pgw is pg waiting (up to 60 s) for an answer: main may still be starting.
pgw() { local i out; for i in $(seq 60); do out="$(pg "$@")"; [ -n "$out" ] && { echo "$out"; return; }; sleep 1; done; }
running() { sudo docker ps -q --filter "label=$DB_MANAGED_LABEL" | wc -l | tr -d ' '; }
keystatus() { sudo zfs get -H -o value keystatus "$1" 2>/dev/null; }
encroot() { sudo zfs get -H -o value encryptionroot "$1" 2>/dev/null; }
jfield() { python3 -c 'import sys,json; d=json.load(sys.stdin); print(d.get(sys.argv[1]))' "$1"; }

# A key-encryption key in a file, standing in for a KMS key.
kek() { (umask 077; head -c 32 /dev/urandom | base64 >"$T/$1"); }
wrap() { echo "openssl enc -aes-256-cbc -pbkdf2 -salt -pass file:$T/$1"; }
unwrap() { echo "openssl enc -d -aes-256-cbc -pbkdf2 -pass file:$T/$1"; }
# withp <kek> <fox args…>: the command with that key's provider flags after it.
withp() { local k="$1"; shift; "$S" "$@" --provider command --wrap "$(wrap "$k")" --unwrap "$(unwrap "$k")" --key-id "$k"; }

# lock leaves the machine as a reboot does: the stack stopped, every encrypted
# dataset unmounted, its key unloaded.
lock() {
	$S stop >/dev/null 2>&1
	local r d
	for r in $ROOTS $DB_POOL/standby; do
		sudo zfs list -H -o name "$r" >/dev/null 2>&1 || continue
		for d in $(sudo zfs list -H -o name -r "$r" | sort -r); do
			sudo zfs unmount -f "$d" 2>/dev/null
		done
		sudo zfs unload-key "$r" 2>/dev/null
	done
}

cleanup() {
	$S uninstall --yes >/dev/null 2>&1
	sudo rm -rf "$T"
}
trap cleanup EXIT

start_fresh() {
	$S uninstall --yes >/dev/null 2>&1
	[ -f "$S.licence.json" ] && $S license activate "$S.licence.json" >/dev/null 2>&1
}

echo "### 1. setup on a new install"
start_fresh
kek kek1
assert_eq "a new install has no boot file" "$(sudo test -e "$BOOT" && echo there || echo none)" "none"
contains "setup without a provider is refused" "--provider is required" "$($S encryption setup 2>&1)"
contains "…and a flag of another provider" "--key is not a setting of command" "$($S encryption setup --provider command --wrap x --key k 2>&1)"
OUT="$(withp kek1 encryption setup 2>&1)"
contains "without --yes it checks the provider and shows the plan" "wrapping a test key and unwrapping it" "$OUT"
contains "…and changes nothing" "Nothing was changed" "$OUT"
assert_eq "…no boot file yet" "$(sudo test -e "$BOOT" && echo there || echo none)" "none"
OUT="$(withp kek1 encryption setup --yes 2>&1)"
RC=$?
assert_eq "setup --yes succeeds" "$RC" "0"
[ "$RC" = 0 ] || tail -n 20 <<<"$OUT" | sed 's/^/      /'
for r in $ROOTS; do
	assert_eq "$r is its own encryption root" "$(encroot "$r")" "$r"
done
assert_eq "…aes-256-gcm" "$(sudo zfs get -H -o value encryption "$DB_POOL/branches")" "aes-256-gcm"
assert_eq "the boot file is root's, 0600" "$(sudo stat -c '%U %a' "$BOOT")" "root 600"
assert_eq "…and the datasets' key is never on the disk: given at each unlock" "$(sudo zfs get -H -o value keyformat,keylocation "$DB_POOL/branches" | tr '\n' ' ')" "raw prompt "
assert_eq "the state directory is the encrypted dataset" "$(findmnt -n -o SOURCE "$STATE")" "$DB_POOL/state"
contains "setup again is refused" "already set up" "$(withp kek1 encryption setup --yes 2>&1)"

echo "### 2. the unlock at start, and the data"
OUT="$($S start 2>&1)"
assert_eq "fox start succeeds" "$?" "0"
lacks "…and has nothing to unlock: setup left it unlocked" "Unlocking" "$OUT"
[ -f "$S.licence.json" ] && $S license activate "$S.licence.json" >/dev/null 2>&1
pg pg-main "CREATE TABLE enc_rows (v text); INSERT INTO enc_rows VALUES ('written encrypted');" >/dev/null
$S branch create encfeat >/dev/null 2>&1
assert_eq "a branch is encrypted under the branches' root" "$(encroot "$DB_POOL/branches/encfeat")" "$DB_POOL/branches"
assert_eq "…with main's data" "$(pg pg-encfeat 'SELECT v FROM enc_rows')" "written encrypted"
assert_eq "the object store writes into its encrypted dataset" \
	"$(sudo docker inspect objstore -f '{{range .Mounts}}{{.Source}} {{end}}' 2>/dev/null | grep -c "/$DB_POOL/objstore/data")" "1"
printf 'password123\n' | $S user create "$EMAIL" >/dev/null 2>&1
$S mfa policy none --reason "the encryption suite's own account" >/dev/null 2>&1
KEY="$($S apikey create "$EMAIL" enc 2>/dev/null | grep -o "${DB_KEY_PREFIX:-key_}[A-Za-z0-9_-]*")"

echo "### 3. status, fox check and the API"
OUT="$($S encryption status 2>&1)"
assert_eq "status exits 0 when all is well" "$?" "0"
contains "…says on, unlocked" "on, unlocked" "$OUT"
contains "…names the key" "kek1" "$OUT"
contains "…and that there is no recovery copy" "none (optional:" "$OUT"
JSON="$($S encryption status --json 2>/dev/null)"
assert_eq "status --json: on, unlocked, no problems" "$(jfield on <<<"$JSON")|$(jfield locked <<<"$JSON")|$(jfield problems <<<"$JSON")" "True|False|None"
assert_eq "fox check passes it" "$($S check 2>&1 | grep -c '^ok    encryption at rest .*encrypted with command, key kek1')" "1"
assert_eq "GET /api/encryption, as an admin" "$(curl -sk -H "Authorization: Bearer $KEY" "$API/api/encryption" | jfield keyId)" "kek1"
assert_eq "…and nothing without a key" "$(curl -sk -o /dev/null -w '%{http_code}' "$API/api/encryption")" "401"
assert_eq "the setup is in the security log" "$($S audit 2>/dev/null | grep -c 'encryption.setup')" "1"

echo "### 4. locked, as after a reboot"
lock
assert_eq "every root is locked" "$(for r in $ROOTS; do keystatus "$r"; done | sort -u)" "unavailable"
OUT="$($S encryption status 2>&1)"
assert_eq "status exits 1 while locked" "$?" "1"
contains "…and says LOCKED" "LOCKED" "$OUT"
contains "commands that read the state are refused" "encrypted and locked" "$($S branch list 2>&1)"
assert_eq "…and wrote nothing into the empty directory" "$(sudo find "$STATE" -mindepth 1 | wc -l | tr -d ' ')" "0"
OUT="$($S start 2>&1)"
assert_eq "fox start unlocks it" "$?" "0"
contains "…saying what it unlocked" "Unlocked $DB_POOL/branches" "$OUT"
assert_eq "…main has its data" "$(pgw pg-main 'SELECT v FROM enc_rows')" "written encrypted"
assert_eq "…the unlock is in the security log" "$($S audit 2>/dev/null | grep -c 'encryption.unlock')" "1"

echo "### 5. a revoked key: nothing starts"
lock
mv "$T/kek1" "$T/kek1.revoked"
OUT="$($S start 2>&1)"
assert_eq "fox start fails" "$?" "1"
contains "…and says the data stays locked" "The data stays locked, and nothing was started" "$OUT"
assert_eq "…no container runs" "$(running)" "0"
assert_eq "…every root is still locked" "$(for r in $ROOTS; do keystatus "$r"; done | sort -u)" "unavailable"
mv "$T/kek1.revoked" "$T/kek1"
assert_eq "the key back, fox start unlocks" "$($S start >/dev/null 2>&1; echo $?)|$(pgw pg-main 'SELECT count(*) FROM enc_rows')" "0|1"

echo "### 6. rotate"
contains "rotate without --yes changes nothing" "Nothing was changed" "$($S encryption rotate 2>&1)"
contains "--provider without --wrap-only is refused" "goes with --wrap-only" "$(withp kek1 encryption rotate 2>&1)"
CHECK1="$(sudo python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["key_check"])' "$BOOT")"
assert_eq "a full rotation succeeds" "$($S encryption rotate --yes >/dev/null 2>&1; echo $?)" "0"
CHECK2="$(sudo python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["key_check"])' "$BOOT")"
assert_eq "…with a new data key" "$([ "$CHECK1" != "$CHECK2" ] && echo new || echo same)" "new"
assert_eq "…and no rotation left half-way" "$(sudo test -e "$BOOT.rotating" && echo left || echo none)" "none"
lock
assert_eq "…which unlocks after a reboot" "$($S start >/dev/null 2>&1; echo $?)|$(pgw pg-main 'SELECT count(*) FROM enc_rows')" "0|1"
assert_eq "wrap-only keeps the data key" "$($S encryption rotate --wrap-only --yes >/dev/null 2>&1; echo $?)|$(sudo python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["key_check"])' "$BOOT")" "0|$CHECK2"
kek kek2
OUT="$(withp kek2 encryption rotate --wrap-only --yes 2>&1)"
assert_eq "wrap-only moves it to another key" "$?|$(sudo python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["key_id"])' "$BOOT")" "0|kek2"
mv "$T/kek1" "$T/kek1.gone"
lock
assert_eq "…and the old key is no longer needed" "$($S start >/dev/null 2>&1; echo $?)|$(pgw pg-main 'SELECT count(*) FROM enc_rows')" "0|1"
assert_eq "rotations are in the security log" "$($S audit 2>/dev/null | grep -c 'encryption.rotate')" "3"

echo "### 7. the recovery copy"
contains "a copy inside the encrypted state is refused" "keep it off this machine" \
	"$(echo 'correct horse battery' | $S encryption recovery export --out "$STATE/rec.json" 2>&1)"
contains "…and a short passphrase" "at least 12 characters" "$(echo short | $S encryption recovery export --out "$T/rec.json" 2>&1)"
assert_eq "export succeeds" "$(echo 'correct horse battery' | $S encryption recovery export --out "$T/rec.json" >/dev/null 2>&1; echo $?)" "0"
assert_eq "…the file is 0600 and names its format" "$(stat -c %a "$T/rec.json")|$(jfield format <"$T/rec.json")" "600|encryption-recovery/1"
contains "…status says it is of this key" "of this key" "$($S encryption status 2>&1)"
contains "…and it is in the security log" "recovery copy of the data key exported" "$($S audit 2>/dev/null)"
cp "$T/rec.json" "$T/rec-old.json"
$S encryption rotate --yes >/dev/null 2>&1
contains "after a rotation, status says the copy opens nothing" "of an earlier key" "$($S encryption status 2>&1)"
assert_eq "…and fox check warns" "$($S check 2>&1 | grep -c '^warn  encryption at rest .*earlier key')" "1"
echo 'correct horse battery' | $S encryption recovery export --out "$T/rec.json" --force >/dev/null 2>&1
assert_eq "a new export is current again" "$($S check 2>&1 | grep -c '^ok    encryption at rest')" "1"
lock
mv "$T/kek2" "$T/kek2.lost"
assert_eq "the provider's key lost: start fails" "$($S start >/dev/null 2>&1; echo $?)|$(running)" "1|0"
kek kek3
contains "import of the copy of the old key is refused" "another key" \
	"$(echo 'correct horse battery' | withp kek3 encryption recovery import "$T/rec-old.json" --yes 2>&1)"
contains "…and a wrong passphrase" "passphrase is wrong" \
	"$(echo 'wrong horse battery' | withp kek3 encryption recovery import "$T/rec.json" --yes 2>&1)"
OUT="$(echo 'correct horse battery' | withp kek3 encryption recovery import "$T/rec.json" --yes 2>&1)"
assert_eq "import with a new key succeeds" "$?" "0"
contains "…and says the next start unlocks" "unlocks the install with it" "$OUT"
assert_eq "…queued for the locked security log" "$(sudo test -s "$BOOT.log-pending" && echo queued || echo none)" "queued"
assert_eq "fox start unlocks with the new key" "$($S start >/dev/null 2>&1; echo $?)|$(pgw pg-main 'SELECT v FROM enc_rows')" "0|written encrypted"
contains "…and the import is in the security log" "while locked" "$($S audit 2>/dev/null | grep 'encryption.recovery')"
assert_eq "…the queue is gone" "$(sudo test -e "$BOOT.log-pending" && echo left || echo none)" "none"

echo "### 8. migrate an install that has data"
start_fresh
$S start >/dev/null 2>&1
[ -f "$S.licence.json" ] && $S license activate "$S.licence.json" >/dev/null 2>&1
pg pg-main "CREATE TABLE plain_rows (v text); INSERT INTO plain_rows VALUES ('written plain');" >/dev/null
$S branch create plainfeat >/dev/null 2>&1
contains "setup is refused on an install with data" "encryption migrate" "$($S stop >/dev/null 2>&1; withp kek3 encryption setup --yes 2>&1)"
$S start >/dev/null 2>&1
OUT="$(withp kek3 encryption migrate 2>&1)"
contains "migrate without --yes shows the plan" "Nothing was changed" "$OUT"
OUT="$(withp kek3 encryption migrate --yes 2>&1)"
RC=$?
assert_eq "migrate succeeds while the install serves" "$RC" "0"
[ "$RC" = 0 ] || tail -n 20 <<<"$OUT" | sed 's/^/      /'
assert_eq "…the branches are encrypted, a branch's clone kept" \
	"$(encroot "$DB_POOL/branches/plainfeat")|$(sudo zfs get -H -o value origin "$DB_POOL/branches/plainfeat" | grep -c "$DB_POOL/branches/main@")" "$DB_POOL/branches|1"
assert_eq "…the data came across" "$(pgw pg-main 'SELECT v FROM plain_rows')" "written plain"
assert_eq "…the plain copies are kept" "$(sudo zfs list -H -o name "$DB_POOL/branches.plain" 2>/dev/null)" "$DB_POOL/branches.plain"
assert_eq "…and fox check warns of them" "$($S check 2>&1 | grep -c '^warn  encryption at rest .*plain copies')" "1"
pg pg-main "INSERT INTO plain_rows VALUES ('written after the migration');" >/dev/null
OUT="$($S encryption migrate --rollback --yes 2>&1)"
assert_eq "rollback succeeds" "$?" "0"
assert_eq "…the install is plain again" "$(sudo test -e "$BOOT" && echo there || echo none)|$(sudo zfs get -H -o value encryption "$DB_POOL/branches")" "none|off"
assert_eq "…with what it had before, and not what came after" "$(pgw pg-main 'SELECT string_agg(v, ",") FROM plain_rows')" "written plain"
OUT="$(withp kek3 encryption migrate --yes 2>&1)"
assert_eq "migrate again" "$?" "0"
assert_eq "finalize removes the plain copies" \
	"$($S encryption migrate --finalize --yes >/dev/null 2>&1; echo $?)|$(sudo zfs list -H -o name "$DB_POOL/branches.plain" 2>/dev/null | wc -l | tr -d ' ')" "0|0"
assert_eq "…and fox check passes" "$($S check 2>&1 | grep -c '^ok    encryption at rest')" "1"
lock
assert_eq "…and it unlocks after a reboot" "$($S start >/dev/null 2>&1; echo $?)|$(pgw pg-main 'SELECT v FROM plain_rows')" "0|written plain"

echo "### 9. uninstall"
$S uninstall --keep-data --yes >/dev/null 2>&1
assert_eq "uninstall --keep-data keeps the boot file" "$(sudo test -e "$BOOT" && echo kept || echo gone)" "kept"
$S uninstall --yes >/dev/null 2>&1
assert_eq "uninstall removes it with the data" "$(sudo test -e "$BOOT" && echo left || echo gone)|$(sudo zpool list -H -o name "$DB_POOL" 2>/dev/null | wc -l | tr -d ' ')" "gone|0"

echo
echo "integration-encryption: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
