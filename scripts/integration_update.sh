#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# `fox start`'s new-release notice and `fox update`, end to end, in the Linux dev
# VM (ZFS + Docker) against a local fake GitHub:
#   make integration-update
# Builds two test releases (0.98.0 installed, 0.99.0 published), updates, and
# checks the servers restarted on the new binary while containers, data,
# branches, Blackbox history and settings stayed exactly as they were. The
# stack is put back on /usr/local/bin/fox at the end.
set -uo pipefail

# Refuses to run anywhere but the throwaway test VM (see scripts/lib/test_guard.sh).
# A guard that can't be found must stop the suite, not let it carry on.
. "$(cd "$(dirname "$0")" && pwd)/lib/test_guard.sh" || exit 2
# Names in one place (generated from brand.json by `make brand`).
. "$(cd "$(dirname "$0")" && pwd)/lib/brand.sh"
# ok/bad/assert_eq/assert_contains, and what they print when one fails: the
# line and section it came from, which of several joined readings was wrong,
# and what the database said (scripts/lib/assert.sh).
. "$(cd "$(dirname "$0")" && pwd)/lib/assert.sh"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ARCH="$(go env GOARCH)"
T="$(mktemp -d /tmp/odbupd.XXXXXX)"
PORT=18931
export FOX_UPDATE_BASE_URL="http://127.0.0.1:$PORT"
V="$T/bin/fox"
ENGINE="fox-linux-$ARCH"
ENT_ENGINE="fox-enterprise-linux-$ARCH"   # what `fox upgrade --edition enterprise` fetches
PASS=0
FAIL=0
HTTP_PID=""

contains() { if grep -qF -- "$2" <<<"$3"; then ok "$1"; else bad "$1 (no '$2' in output)"; tail -n 15 <<<"$3" | sed 's/^/      /'; fi; }
lacks()    { if grep -qF -- "$2" <<<"$3"; then bad "$1 ('$2' in output)"; else ok "$1"; fi; }
pg() { local c="$1"; shift; sudo docker exec "$c" psql -U dbadmin -d appdb -tAc "$*" 2>>"$ASSERT_ERRLOG"; }
pid_of() { "$V" status 2>/dev/null | sed -n "s/^$1: running (pid \([0-9]*\)).*/\1/p"; }
# `fox version` prints "fox <version>" and then whatever else it has to say —
# the edition, since the editions split. Compare the version itself rather than
# the whole line: asserting on the line made every check here fail the day the
# edition was added, which buried the one real regression in ten false ones.
fox_version() { "$1" version 2>/dev/null | awk '{print $2}'; }
# ledger_digest <container> <max id>  -> count and hash of the entries up to that id
ledger_digest() { pg "$1" "SELECT count(*) || ':' || coalesce(md5(string_agg(row_hash, ',' ORDER BY id)), '') FROM bb.schema_ledger WHERE id <= ${2:-0}"; }
EMAIL="updtest@foxbyte.dev"

cleanup() {
	[ -n "$HTTP_PID" ] && kill "$HTTP_PID" 2>/dev/null
	for k in $("$V" apikey list "$EMAIL" 2>/dev/null | awk '$2 == "upd" { print $1 }'); do
		"$V" apikey revoke "$EMAIL" "$k" >/dev/null 2>&1
	done
	pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS updkeep" >/dev/null
	"$V" branch delete updb >/dev/null 2>&1
	rm -rf "$HOME/.fox/updates" "$HOME/.fox/update-check.json" "$HOME/.fox/update-notice.json"
	# Put the stack back on the installed binary.
	"$V" stop >/dev/null 2>&1
	/usr/local/bin/fox start >/dev/null 2>&1
	rm -rf "$T"
}
trap cleanup EXIT

echo "### setup: build test releases 0.98.0 and 0.99.0, serve a fake GitHub"
# Releases are signed (audit v2 G22), and fox updates only to one signed with
# the release key it carries. These test builds carry a test key's public half
# instead, and the fake releases below are signed with it.
openssl genpkey -algorithm ed25519 -out "$T/release.key" 2>/dev/null
RELEASE_PUB="$(openssl pkey -in "$T/release.key" -pubout -outform DER 2>/dev/null | tail -c 32 | base64)"
build() { (cd "$ROOT" && go build -ldflags "-X github.com/thefoxbyte/foxbyte/internal/version.Version=$1 -X github.com/thefoxbyte/foxbyte/internal/update.releasePublicKey=$RELEASE_PUB" -o "$2" ./cmd/fox); }
mkdir -p "$T/bin" "$T/www/dl/v0.98.0" "$T/www/dl/v0.99.0" "$T/www/dl/v0.99.5" "$T/www/dl/v1.0.0"
build 0.98.0 "$V" || { echo "build failed"; exit 1; }
build 0.99.0 "$T/www/dl/v0.99.0/$ENGINE" || { echo "build failed"; exit 1; }
# The Enterprise build of the same version, published beside it as a release does.
(cd "$ROOT" && go build -tags enterprise -ldflags "-X github.com/thefoxbyte/foxbyte/internal/version.Version=0.99.0 -X github.com/thefoxbyte/foxbyte/internal/update.releasePublicKey=$RELEASE_PUB" \
	-o "$T/www/dl/v0.99.0/$ENT_ENGINE" ./cmd/fox) || { echo "enterprise build failed"; exit 1; }
cp "$V" "$T/www/dl/v0.98.0/$ENGINE"
cp "$T/www/dl/v0.99.0/$ENGINE" "$T/www/dl/v1.0.0/$ENGINE"
cp "$T/www/dl/v0.99.0/$ENGINE" "$T/good-engine"
# v1.0.0 is a prerelease and v0.99.5 has no engine yet: neither may be offered.
python3 - "$FOX_UPDATE_BASE_URL" "$T/www" "$ENGINE" "$T/release.key" "$ENT_ENGINE" <<'PY'
import hashlib, json, os, subprocess, sys
base, www, engine, key, ent = sys.argv[1:6]
def rel(tag, files, pre=False):
    d = os.path.join(www, "dl", tag)
    assets, sums = [], ""
    for name in files:
        p = os.path.join(d, name)
        sums += hashlib.sha256(open(p, "rb").read()).hexdigest() + "  " + name + "\n"
        assets.append({"name": name, "size": os.path.getsize(p), "browser_download_url": f"{base}/dl/{tag}/{name}"})
    open(os.path.join(d, "SHA256SUMS"), "w").write(sums)
    assets.append({"name": "SHA256SUMS", "size": len(sums), "browser_download_url": f"{base}/dl/{tag}/SHA256SUMS"})
    # openssl cannot sign an empty file with -rawin; a release that lists
    # nothing (v0.99.5 below) is never offered anyway, signed or not.
    if sums:
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", os.path.join(d, "SHA256SUMS"),
                        "-out", os.path.join(d, "SHA256SUMS.sig")], check=True)
        assets.append({"name": "SHA256SUMS.sig", "size": 64, "browser_download_url": f"{base}/dl/{tag}/SHA256SUMS.sig"})
    return {"tag_name": tag, "draft": False, "prerelease": pre, "html_url": f"{base}/releases/tag/{tag}", "assets": assets}
rels = [rel("v1.0.0", [engine], pre=True), rel("v0.99.5", []), rel("v0.99.0", [engine, ent]), rel("v0.98.0", [engine])]
os.makedirs(os.path.join(www, "repos/thefoxbyte/foxbyte"), exist_ok=True)
json.dump(rels, open(os.path.join(www, "repos/thefoxbyte/foxbyte/releases"), "w"))
PY
start_fake_github() {
	python3 -m http.server "$PORT" --bind 127.0.0.1 --directory "$T/www" >/dev/null 2>&1 &
	HTTP_PID=$!
	for _ in $(seq 50); do curl -sf "$FOX_UPDATE_BASE_URL/repos/thefoxbyte/foxbyte/releases" >/dev/null && break; sleep 0.2; done
}
stop_fake_github() { [ -n "$HTTP_PID" ] && kill "$HTTP_PID" 2>/dev/null; HTTP_PID=""; }
start_fake_github
assert_eq "test binary is 0.98.0" "$(fox_version "$V")" "0.98.0"

# Stack on the 0.98.0 binary, with data on main and on a branch.
/usr/local/bin/fox stop >/dev/null 2>&1
"$V" stop >/dev/null 2>&1; sleep 1
FOX_NO_UPDATE_CHECK=1 "$V" start >/dev/null 2>&1; sleep 5
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS updkeep; CREATE TABLE updkeep(id int); INSERT INTO updkeep SELECT generate_series(1,3);" >/dev/null
"$V" branch delete updb >/dev/null 2>&1
"$V" branch create updb >/dev/null 2>&1
pg pg-updb "CREATE TABLE onbranch(x int); INSERT INTO onbranch VALUES (7);" >/dev/null
MAIN_ID="$(sudo docker inspect -f '{{.Id}}' pg-main)"
BR_ID="$(sudo docker inspect -f '{{.Id}}' pg-updb)"
SECRETS="$(md5sum "$HOME/.fox/secrets.json" 2>/dev/null)"
TLS="$(cd "$HOME/.fox" && find tls -type f -exec md5sum {} + 2>/dev/null | sort)"
MAIN_MAX="$(pg pg-main "SELECT max(id) FROM bb.schema_ledger")"
BR_MAX="$(pg pg-updb "SELECT max(id) FROM bb.schema_ledger")"
MAIN_HIST="$(ledger_digest pg-main "$MAIN_MAX")"
BR_HIST="$(ledger_digest pg-updb "$BR_MAX")"
printf 'password123\n' | "$V" user create "$EMAIL" >/dev/null 2>&1 || true
KEY="$("$V" apikey create "$EMAIL" upd 2>/dev/null | grep -o 'key_[A-Za-z0-9_-]*')"
CP_PID="$(pid_of 'control API')"
assert_eq "secrets.json and TLS certificates exist" "$([ -n "$SECRETS" ] && [ -n "$TLS" ] && echo yes)" "yes"
assert_eq "Blackbox has entries on main and the branch" "$([ -n "$MAIN_MAX" ] && [ -n "$BR_MAX" ] && echo yes)" "yes"
assert_eq "test API key minted" "$([ -n "$KEY" ] && echo yes)" "yes"
assert_eq "branch has its data" "$(pg pg-updb 'SELECT x FROM onbranch')" "7"
assert_eq "control API runs on 0.98.0" "$(readlink "/proc/$CP_PID/exe")" "$V"

echo "### 1. fox start prints the notice, last"
OUT="$("$V" start 2>&1)"
assert_eq "notice is the last line" "$(tail -n 1 <<<"$OUT")" \
	'FoxByte v0.99.0 is available (you have 0.98.0). Run `fox update` to get the new capabilities.'
assert_eq "notice printed once" "$(grep -c 'is available' <<<"$OUT")" "1"
contains "banner still printed" "FoxByte is up (background)" "$OUT"

echo "### 1b. a found release is remembered between starts"
# GitHub throttles repeated downloads of a release asset, so the check asks only
# for the releases list, and remembers a found release (default 6h) — never
# "up to date", which would hide a release published inside that window.
stop_fake_github
lacks "a forced check with GitHub unreachable prints nothing" "is available" "$(FOX_UPDATE_CHECK_INTERVAL=0 "$V" start 2>&1)"
assert_eq "the remembered notice still prints with GitHub unreachable" "$(tail -n 1 <<<"$("$V" start 2>&1)")" \
	'FoxByte v0.99.0 is available (you have 0.98.0). Run `fox update` to get the new capabilities.'
start_fake_github

echo "### 2. FOX_NO_UPDATE_CHECK=1 turns it off"
lacks "no notice when turned off" "is available" "$(FOX_NO_UPDATE_CHECK=1 FOX_UPDATE_CHECK_INTERVAL=0 "$V" start 2>&1)"

echo "### 3. offline: nothing printed, no noticeable delay"
S=$(date +%s)
OUT="$(FOX_UPDATE_BASE_URL=http://127.0.0.1:9 FOX_UPDATE_CHECK_INTERVAL=0 "$V" start 2>&1)"
lacks "no notice offline" "is available" "$OUT"
lacks "no error offline" "error" "$OUT"
assert_eq "offline start not slowed (<15s)" "$([ $(( $(date +%s) - S )) -lt 15 ] && echo yes)" "yes"

echo "### 4-5. fox update --check picks the newest complete, non-prerelease release"
OUT="$("$V" update --check 2>&1)"; CODE=$?
assert_eq "--check exits 0" "$CODE" "0"
contains "--check reports v0.99.0" "FoxByte v0.99.0 is available (you have 0.98.0)." "$OUT"
lacks "prerelease v1.0.0 not offered" "v1.0.0" "$OUT"
lacks "incomplete v0.99.5 not offered" "v0.99.5" "$OUT"
assert_eq "--check changes nothing" "$(fox_version "$V")" "0.98.0"
OUT="$("$V" update </dev/null 2>&1)"; CODE=$?
assert_eq "without a terminal, update needs --yes" "$CODE:$(grep -c -- '--yes' <<<"$OUT")" "1:1"

echo "### 6. a tampered download is refused and nothing changes"
printf 'X' | dd of="$T/www/dl/v0.99.0/$ENGINE" bs=1 seek=4096 conv=notrunc 2>/dev/null
OUT="$("$V" update --yes 2>&1)"; CODE=$?
assert_eq "tampered update fails" "$CODE" "1"
contains "reports the checksum mismatch" "checksum mismatch" "$OUT"
contains "says nothing changed" "Nothing was changed" "$OUT"
assert_eq "still 0.98.0" "$(fox_version "$V")" "0.98.0"
assert_eq "servers untouched" "$(pid_of 'control API')" "$CP_PID"
assert_eq "no partial download left" "$(ls "$HOME/.fox/updates/v0.99.0" 2>/dev/null | wc -l | tr -d ' ')" "0"
cp "$T/good-engine" "$T/www/dl/v0.99.0/$ENGINE"

echo "### 7. fox update --yes"
OUT="$("$V" update --yes 2>&1)"; CODE=$?
assert_eq "update exits 0" "$CODE" "0"
[ "$CODE" = 0 ] || tail -n 30 <<<"$OUT" | sed 's/^/      /'
contains "says done" "Done — FoxByte is now v0.99.0. Your data was not touched." "$OUT"
contains "upgraded Blackbox on the branch" "updb: ledger up to date" "$OUT"
assert_eq "fox is 0.99.0" "$(fox_version "$V")" "0.99.0"
NEW_CP="$(pid_of 'control API')"
assert_eq "control API restarted" "$([ -n "$NEW_CP" ] && [ "$NEW_CP" != "$CP_PID" ] && echo yes)" "yes"
for svc in "control API" "gateway" "agent API"; do
	assert_eq "$svc runs the new binary" "$(readlink "/proc/$(pid_of "$svc")/exe")" "$V"
done
assert_eq "main container not recreated" "$(sudo docker inspect -f '{{.Id}}' pg-main)" "$MAIN_ID"
assert_eq "branch container not recreated" "$(sudo docker inspect -f '{{.Id}}' pg-updb)" "$BR_ID"
assert_eq "main data intact" "$(pg pg-main 'SELECT count(*) FROM updkeep')" "3"
assert_eq "branch data intact" "$(pg pg-updb 'SELECT x FROM onbranch')" "7"
# Starting and upgrading add entries; every entry from before must be untouched.
assert_eq "main Blackbox history unchanged" "$(ledger_digest pg-main "$MAIN_MAX")" "$MAIN_HIST"
assert_eq "branch Blackbox history unchanged" "$(ledger_digest pg-updb "$BR_MAX")" "$BR_HIST"
contains "main Blackbox chain intact" "ledger intact" "$("$V" ledger verify main 2>&1)"
contains "branch Blackbox chain intact" "ledger intact" "$("$V" ledger verify updb 2>&1)"
# What `ledger upgrade` installs in *this* edition. blast_radius was the probe
# here until the Blackbox schema split along the edition line and it became an
# Enterprise object -- so on a Standard build it is correctly absent, and this
# assertion broke a suite that has nothing to do with licensing. ledger_ext is
# the free half of the same upgrade and proves the same thing: the branch was
# upgraded by the new binary.
assert_eq "the 2.0 capture table is present on the branch" "$(pg pg-updb "SELECT count(*) > 0 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'bb' AND c.relname = 'ledger_ext'")" "t"
assert_eq "secrets.json unchanged" "$(md5sum "$HOME/.fox/secrets.json" 2>/dev/null)" "$SECRETS"
assert_eq "TLS certificates unchanged" "$(cd "$HOME/.fox" && find tls -type f -exec md5sum {} + 2>/dev/null | sort)" "$TLS"
assert_eq "previous engine kept" "$(fox_version "$HOME/.fox/updates/prev/fox")" "0.98.0"
assert_eq "gateway serves main with a key made before the update" "$(PGPASSWORD="$KEY" psql "postgresql://dbadmin@127.0.0.1:6432/main?sslmode=require" -tAc 'SELECT count(*) FROM updkeep' 2>&1)" "3"
assert_eq "control plane answers" "$(curl -sk -o /dev/null -w '%{http_code}' https://localhost:8080/api/status | grep -vc '^000$')" "1"

echo "### 8. up to date afterwards"
contains "--check says up to date" "FoxByte 0.99.0 is up to date." "$("$V" update --check 2>&1)"
lacks "start shows no notice" "is available" "$(FOX_UPDATE_CHECK_INTERVAL=0 "$V" start 2>&1)"

echo "### 9. fox upgrade switches edition at the version it runs"
# Moving to Enterprise means another licence: --yes alone never accepts it.
OUT="$("$V" upgrade --edition enterprise --yes </dev/null 2>&1)"; CODE=$?
assert_eq "without --accept-license it refuses, naming the flag" "$CODE:$(grep -c -- '--accept-license' <<<"$OUT")" "1:1"
contains "…and shows where the licence is" "enterprise/LICENSE" "$OUT"
lacks "…and is still Standard" "enterprise edition" "$("$V" version 2>&1)"
CP_PID="$(pid_of 'control API')"
OUT="$("$V" upgrade --edition enterprise --accept-license --yes 2>&1)"; CODE=$?
assert_eq "upgrade exits 0" "$CODE" "0"
[ "$CODE" = 0 ] || tail -n 30 <<<"$OUT" | sed 's/^/      /'
contains "fetched the Enterprise file" "$ENT_ENGINE ✓" "$OUT"
contains "says it switched" "FoxByte v0.99.0 is now the Enterprise edition. Your data was not touched." "$OUT"
contains "says how to activate a licence" "license activate" "$OUT"
contains "fox is now the Enterprise build" "enterprise edition" "$("$V" version 2>&1)"
assert_eq "…of the same version" "$(fox_version "$V")" "0.99.0"
NEW_CP="$(pid_of 'control API')"
assert_eq "the servers restarted onto it" "$([ -n "$NEW_CP" ] && [ "$NEW_CP" != "$CP_PID" ] && echo yes)" "yes"
assert_eq "main data intact" "$(pg pg-main 'SELECT count(*) FROM updkeep')" "3"
assert_eq "branch data intact" "$(pg pg-updb 'SELECT x FROM onbranch')" "7"
assert_eq "a key made before still works" "$(PGPASSWORD="$KEY" psql "postgresql://dbadmin@127.0.0.1:6432/main?sslmode=require" -tAc 'SELECT count(*) FROM updkeep' 2>&1)" "3"
contains "asking again says it is already Enterprise" "already the Enterprise edition" "$("$V" upgrade --edition enterprise 2>&1)"
OUT="$("$V" upgrade --edition standard --yes 2>&1)"; CODE=$?
# Its own words, if it failed: the assertion below reads only its exit status.
if [ "$CODE" != 0 ]; then assert_note "it exited $CODE and said: $OUT"; fi
assert_eq "switching back exits 0, with no licence to accept" "$CODE" "0"
lacks "fox is Standard again" "enterprise edition" "$("$V" version 2>&1)"
assert_eq "main data still intact" "$(pg pg-main 'SELECT count(*) FROM updkeep')" "3"

echo "### 10. the console's Install button switches the engine"
# The Upgrade modal starts the same switch through the API, as a job the
# engine runs detached, and reads its progress back from the control plane
# that comes up on the other edition.
"$V" admin grant "$EMAIL" >/dev/null 2>&1; sleep 2   # a grant reaches the servers within a second
api() { curl -sk -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' "$@"; }
code() { curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' "$@"; }
contains "the public edition answer, without signing in" '"edition":"standard"' "$(curl -sk https://localhost:8080/api/edition)"
assert_eq "the Install button needs the licence accepted" \
	"$(code -X POST -d '{"edition":"enterprise"}' https://localhost:8080/api/edition/switch)" "400"
assert_eq "…and starts the switch when it is" \
	"$(code -X POST -d '{"edition":"enterprise","accept_license":true}' https://localhost:8080/api/edition/switch)" "202"
STATE=""
for _ in $(seq 90); do
	STATE="$(api https://localhost:8080/api/edition/switch 2>/dev/null | python3 -c 'import sys,json; print(json.load(sys.stdin).get("state",""))' 2>/dev/null)"
	case "$STATE" in done|failed) break ;; esac
	sleep 2
done
assert_eq "the switch finishes, reported by the control plane that came back" "$STATE" "done"
[ "$STATE" = done ] || api https://localhost:8080/api/edition/switch | head -c 2000 | sed 's/^/      /'
contains "the engine is now the Enterprise build" "enterprise edition" "$("$V" version 2>&1)"
contains "and says so publicly" '"edition":"enterprise"' "$(curl -sk https://localhost:8080/api/edition)"
assert_eq "main data intact after the button" "$(pg pg-main 'SELECT count(*) FROM updkeep')" "3"
contains "the security log records who switched, and that the licence was accepted" \
	"Enterprise License accepted" "$(api https://localhost:8080/api/audit)"
"$V" upgrade --edition standard --yes >/dev/null 2>&1   # back, for whatever runs next

echo
# Gathered here because this log is long and CI shows its tail.
assert_replay
echo "integration-update: $PASS passed, $FAIL failed"
assert_cleanup
[ "$FAIL" = 0 ]
