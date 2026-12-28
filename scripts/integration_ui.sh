#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The web console's end-to-end tests (audit v2 G26): Playwright drives a real
# browser against a real engine — sign-in, the dashboard, a branch, SQL, the
# Blackbox and an API key — so a console regression fails here instead of
# reaching a user. Nothing is mocked: what the console shows has to be what
# the engine wrote.
#
#   make integration-ui      # in the throwaway VM
#
# The first run downloads Chromium (~150 MB) into the VM.
set -uo pipefail

. "$(cd "$(dirname "$0")" && pwd)/lib/test_guard.sh" || exit 2
. "$(cd "$(dirname "$0")" && pwd)/lib/brand.sh"
. "$(cd "$(dirname "$0")" && pwd)/lib/apparmor.sh"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
S="${FOX_BIN:-/tmp/fox}"
API="${FOX_API_URL:-https://localhost:8080}"
EMAIL="e2e@foxbyte.dev"
PASSWORD="password123"
BRANCH="e2eui"
NEW_BRANCH="e2eui2"
# The promotion test's target. Made here rather than by the test, because making
# a branch starts a container, and starting a container changes the host's
# network interfaces — which makes Chromium abort every request in flight
# (net::ERR_NETWORK_CHANGED). A test that did that to itself moments before the
# interaction it measures failed for reasons that had nothing to do with the
# console, and failed differently on each retry.
TARGET_BRANCH="e2eui3"
# vaultmigrate.spec.ts's branch: new each run (the orphaned-keys table names it),
# made before the browser starts, so its container starting cannot abort a
# request in flight; the spec deletes it.
VMIG_BRANCH="vmig$(date +%s | tail -c 8)"
TABLE="e2e_notes"

echo "### setup: a running stack, an account, a clean branch"
# The scheduled restore check is off for this suite. It runs five minutes after
# the control plane starts whenever none has run in a week, which on a fresh
# runner is every night, and it starts and stops a container (pg-restore-check)
# to restore into: that changes the host's network interfaces, and Chromium
# aborts every request in flight. It landed under a different spec each night
# (realtime, masking, personal data) from 15 Nov 2026, each time within the
# three seconds the container lived. integration_test.sh and
# integration_realtime.sh test the check itself, through `backup verify`.
export FOX_RESTORE_CHECK_INTERVAL=off
# A step-up stands this long here, so mfa.spec.ts can see one asked (point 15).
export FOX_MFA_STEPUP=8s
# Restarted with this binary: another suite may have left services running from
# a build without the console (`-tags embedui`), and those would serve the API
# with no UI behind it.
"$S" stop >/dev/null 2>&1
"$S" start >/dev/null 2>&1
for _ in $(seq 60); do curl -sk "$API/api/status" >/dev/null 2>&1 && break; sleep 1; done
# The gateway is swapped for one that never suspends a branch. Its reaper stops
# a branch two minutes after the last connection, and stopping a container
# changes the host's network interfaces, which makes Chromium abort every
# request in flight. $NEW_BRANCH, made by the dashboard test, went idle that
# way about two and a half minutes in, and the reaper stopped it under
# whichever spec was running by then: the recurring "Failed to fetch". The
# reaper has its own tests in integration_test.sh. Written to the same pid file
# so `fox stop` stops this one too.
GW_PID="$HOME/$BRAND_STATE_DIR/gateway.pid"
kill "$(cat "$GW_PID" 2>/dev/null)" 2>/dev/null
for _ in $(seq 30); do ss -ltn | grep -q ':6432 ' || break; sleep 0.2; done
setsid nohup "$S" gateway --addr "${FOX_LISTEN:-127.0.0.1}:6432" --idle 0 \
	>>"$HOME/$BRAND_STATE_DIR/gateway.log" 2>&1 </dev/null &
echo $! >"$GW_PID"
printf '%s\n' "$PASSWORD" | "$S" user create "$EMAIL" >/dev/null 2>&1
# An install admin from the start: the access review report (point 4.8) is for
# admins only, and no spec depends on this account not being one. The upgrade
# test below granted it anyway; this only makes it so before the first spec.
"$S" admin grant "$EMAIL" >/dev/null 2>&1
# Point 15: the specs sign in with a password; mfa.spec.ts sets a second factor
# up on an admin of its own, reset here so each run starts without one.
"$S" mfa policy none --reason "the UI suite's own accounts" >/dev/null 2>&1
# Point 16: the DPDP Act alone, as a fresh install has it; privacy.spec.ts
# chooses the GDPR and puts this back.
"$S" privacy laws dpdp --reason "a fresh run of the UI suite" >/dev/null 2>&1
printf '%s\n' "$PASSWORD" | "$S" user create e2e-mfa@foxbyte.dev >/dev/null 2>&1
# Point 4.9: campaigns.spec.ts revokes this account's key and the account
# itself from a review campaign, then enables it again. Made afresh each run.
"$S" user delete e2e-review@foxbyte.dev >/dev/null 2>&1
printf '%s\n' "$PASSWORD" | "$S" user create e2e-review@foxbyte.dev >/dev/null 2>&1
"$S" admin grant e2e-mfa@foxbyte.dev >/dev/null 2>&1
# F35: a second admin for the promotion test in console.spec.ts. The console's
# account may not approve its own request while another admin could, so this
# one asks for the change the console's account then applies. Made afresh each
# run; an admin grant left under a deleted account's email is not inherited.
"$S" user delete e2e-approver@foxbyte.dev >/dev/null 2>&1
printf '%s\n' "$PASSWORD" | "$S" user create e2e-approver@foxbyte.dev >/dev/null 2>&1
"$S" admin grant e2e-approver@foxbyte.dev >/dev/null 2>&1
"$S" user mfa reset e2e-mfa@foxbyte.dev --reason "a fresh run of the UI suite" >/dev/null 2>&1
# Point 14.1: a Keycloak of the suite's own (scripts/lib/keycloak.sh), started
# here before Chromium exists, as realtime is below: a container coming up
# changes the host's network and aborts Chromium's requests in flight.
# sso.spec.ts adds the provider from its page and signs alice in through it;
# alice is an account with no password, made as an admin makes one.
. "$(cd "$(dirname "$0")" && pwd)/lib/keycloak.sh"
"$S" sso oidc off kcui --reason "a fresh run of the UI suite" >/dev/null 2>&1
"$S" user delete alice@corp.example >/dev/null 2>&1
"$S" user create alice@corp.example --sso </dev/null >/dev/null 2>&1
kc_up || echo "  (the suite's Keycloak did not start: sso.spec.ts will fail)"
# The console and Blackbox tests need a branch of their own, and a branch made
# here belongs to no account until it is handed over (audit v2 G02).
for b in "$BRANCH" "$NEW_BRANCH" "$TARGET_BRANCH"; do "$S" branch delete "$b" >/dev/null 2>&1; done
for b in "$BRANCH" "$TARGET_BRANCH" "$VMIG_BRANCH"; do
	"$S" branch create "$b" >/dev/null 2>&1
	"$S" branch owner "$b" "$EMAIL" >/dev/null 2>&1
done
# F31: a parent and a branch made from it, for the delete the dashboard must
# refuse. Made here, not by the test: a container starting mid-test makes
# Chromium abort what is in flight. The child first, so a parent left by an
# earlier run can go.
"$S" branch delete e2euikid >/dev/null 2>&1; "$S" branch delete e2euipar >/dev/null 2>&1
"$S" branch create e2euipar >/dev/null 2>&1 && "$S" branch owner e2euipar "$EMAIL" >/dev/null 2>&1
"$S" branch create e2euikid --from e2euipar >/dev/null 2>&1
# main is left alone by these tests, deliberately: a change applied to main would
# be inherited by every branch made afterwards, and the next run's `CREATE TABLE`
# would fail as a duplicate. The promotion test's target is $TARGET_BRANCH, above.
# Any table an earlier version of these tests did leave on main is removed here.
sudo docker exec -e PGPASSWORD=foxbyte "pg-main" psql -U dbadmin -d appdb -q -c \
	"SET bb.allow_destructive=on; DROP TABLE IF EXISTS $TABLE" >/dev/null 2>&1

# ── Realtime, set up before Chromium exists ─────────────────────────────────
#
# `realtime setup` turns on logical decoding and restarts main, and a container
# coming up changes the host's network interfaces — which makes Chromium abort
# every request in flight. So it happens here, for the same reason
# $TARGET_BRANCH is made here rather than by a test.
#
# The branch's own tables are made here too, in the three states the page has a
# different answer for: ready, fixable for free, and fixable only at a cost.
# A test that created them would be creating them through SQL it also has to
# wait for, and would still be measuring the console afterwards.
"$S" realtime setup --yes >/dev/null 2>&1
RT_BRANCH_PG="pg-$BRANCH"
rtsql() { sudo docker exec -e PGPASSWORD=foxbyte "$RT_BRANCH_PG" psql -U dbadmin -d appdb -q -c "$1" >/dev/null 2>&1; }
rtsql "SET bb.allow_destructive=on; DROP TABLE IF EXISTS public.rt_ready, public.rt_grant, public.rt_keyless CASCADE"
# Ready: a primary key, and the role a subscriber reads as can already see it.
rtsql "CREATE TABLE public.rt_ready (id bigint PRIMARY KEY, note text)"
rtsql "GRANT SELECT ON public.rt_ready TO db_client"
# Needs one free change: the grant is missing, and nothing else is.
rtsql "CREATE TABLE public.rt_grant (id bigint PRIMARY KEY, note text)"
rtsql "REVOKE SELECT ON public.rt_grant FROM db_client"
# Needs a change with a price: nothing unique identifies a row, so the only way
# is REPLICA IDENTITY FULL. This is the row whose button must ask first.
#
# With rows and updates behind it, deliberately. The cost is measured from
# pg_stat_user_tables, and a table created seconds ago has no statistics — so
# the dialog can only say what FULL does rather than what it would cost here,
# which is the engine being honest and a weaker thing to put in front of a
# person. 200 updates over 200 rows gives it something real to quote.
rtsql "CREATE TABLE public.rt_keyless (a text, b text)"
rtsql "GRANT SELECT ON public.rt_keyless TO db_client"
rtsql "INSERT INTO public.rt_keyless SELECT 'row-'||g, repeat('x', 200) FROM generate_series(1, 200) g"
rtsql "UPDATE public.rt_keyless SET b = repeat('y', 200)"
rtsql "ANALYZE public.rt_keyless"

# Personal data for the scan (point 4.1), made here for the same reason. All
# synthetic: 234567890124 and 456789012341 pass Verhoeff, 4111111111111111 is
# the usual Luhn test card.
rtsql "SET bb.allow_destructive=on; DROP TABLE IF EXISTS public.pii_people"
rtsql "CREATE TABLE public.pii_people (id int PRIMARY KEY, aadhaar_no text, email text, card_no text, status text, profile jsonb)"
rtsql "INSERT INTO public.pii_people VALUES (1, '234567890124', 'a@example.com', '4111111111111111', 'open', '{\"contact\": {\"phone\": \"9876543210\"}, \"theme\": \"dark\"}'), (2, '456789012341', 'b@example.org', NULL, 'closed', '{\"contact\": {\"phone\": \"+91 98765 43211\"}}')"

# Masking (F5), made here for the same reason: its setup restarts the branch to
# mount the key. A table whose personal data a reviewer confirmed, and an
# account to mask that is not an admin; the page sets the rules.
"$S" branch delete e2emb >/dev/null 2>&1
"$S" branch delete e2emask >/dev/null 2>&1; "$S" branch create e2emask >/dev/null 2>&1
sudo docker exec -e PGPASSWORD=foxbyte pg-e2emask psql -U dbadmin -d appdb -q -c \
	"CREATE TABLE public.m_people (id int PRIMARY KEY, aadhaar_no text, email text UNIQUE); INSERT INTO public.m_people VALUES (1, '234567890124', 'a@example.com'), (2, '456789012341', 'b@example.org')" >/dev/null 2>&1
# For the access paths (step 4): a table with a foreign key into the email, and
# a definer function that reads it as its owner, a superuser.
sudo docker exec -e PGPASSWORD=foxbyte pg-e2emask psql -U dbadmin -d appdb -q -c \
	"CREATE TABLE public.m_logins (id int PRIMARY KEY, login text REFERENCES public.m_people(email));
	 CREATE FUNCTION public.m_email_of(i int) RETURNS text LANGUAGE sql SECURITY DEFINER AS \$\$ SELECT email FROM public.m_people WHERE id = i \$\$" >/dev/null 2>&1
"$S" pii scan --branch e2emask >/dev/null 2>&1
for id in $("$S" pii --branch e2emask --json 2>/dev/null | python3 -c 'import sys,json; print(" ".join(str(f["id"]) for f in json.load(sys.stdin)["findings"] if f["table"] == "m_people"))'); do
	"$S" pii mark "$id" confirm --branch e2emask >/dev/null 2>&1
done
"$S" mask setup --branch e2emask --yes >/dev/null 2>&1
# masking.spec.ts's key test makes e2e_tenant and deletes it; a run cut short
# may have left it.
"$S" mask key drop e2e_tenant --yes >/dev/null 2>&1
printf '%s\n' "$PASSWORD" | "$S" user create e2e-masked@foxbyte.dev >/dev/null 2>&1
"$S" mask account e2e-masked@foxbyte.dev --off --yes >/dev/null 2>&1
# The masked account owns the branch, as a developer owns the one they made:
# masking.spec.ts's access-path test signs in as it and still reads masks.
"$S" branch owner e2emask e2e-masked@foxbyte.dev >/dev/null 2>&1

# The vault (point 13), with FoxByte's own software token, for vault.spec.ts.
# Its image is built from this checkout when it cannot be pulled; a vault set
# up by an earlier run is kept, and setup says so.
FOX_VAULT_IMAGE_CONTEXT="$ROOT" "$S" vault setup --yes >/dev/null 2>&1 || "$S" vault status >/dev/null 2>&1 || echo "warning: the vault could not be set up; vault.spec.ts will fail"
# vaultbackup.spec.ts rehearses a restore from the bucket: a base backup of
# the vault there first (review B1).
"$S" vault backup now >/dev/null 2>&1 || echo "warning: no base backup of the vault; vaultbackup.spec.ts will fail"

# Incremental pipelines (points 2.2, 2.4): pipelines-incremental.spec.ts reads
# a Postgres of its own, started here for the same reason as the others: a
# container coming up aborts Chromium's requests in flight. Not a branch: a
# run's extract dumps the whole database, and a branch's holds the Blackbox.
# The spec changes its rows with docker exec, which starts nothing. A run that
# makes the pipeline's branch starts a container, so the spec makes its first
# run with the page on about:blank; later runs only snapshot it and read
# through docker exec.
PL_SRC="uiplsrc"
sudo docker rm -fv "$PL_SRC" >/dev/null 2>&1
# At wal_level=logical, for change data capture (point 2.3,
# pipelines-cdc.spec.ts), which reads a replication slot on it.
sudo docker run -d $(fox_aa) --name "$PL_SRC" --network "$DB_NETWORK" -e POSTGRES_PASSWORD=plsrcpw \
	"$(sudo docker inspect -f '{{.Config.Image}}' pg-main)" postgres -c wal_level=logical >/dev/null 2>&1
for _ in $(seq 60); do sudo docker exec "$PL_SRC" pg_isready -h 127.0.0.1 -U postgres -q 2>/dev/null && break; sleep 1; done
sudo docker exec "$PL_SRC" psql -U postgres -h 127.0.0.1 -q -c \
	"CREATE TABLE public.pl_orders (id int PRIMARY KEY, total numeric NOT NULL, updated_at timestamptz NOT NULL, deleted_at timestamptz);
	 CREATE TABLE public.pl_cdc (id int PRIMARY KEY, total numeric NOT NULL)" >/dev/null 2>&1 \
	|| echo "warning: the pipelines' source could not be made; pipelines-incremental.spec.ts will fail"
PL_SOURCE="postgresql://postgres:plsrcpw@$PL_SRC:5432/postgres"

# Application identity (F1), for the Blackbox's "for" test: a table made on the
# branch in a transaction that asserted alice, with a token signed by an
# application registered for this account. Through the Gateway, as an
# application would; the token is a bind parameter, never in the SQL text.
F1D="$(mktemp -d)"
( cd "$ROOT" && go build -o "$F1D/mint" ./scripts/f1/mint ) >/dev/null 2>&1
"$F1D/mint" keygen "$F1D" ui >"$F1D/ui.pub"
"$S" app remove uishop >/dev/null 2>&1
"$S" app register uishop --account "$EMAIL" --key "$F1D/ui.pub" --kid ui >/dev/null 2>&1
AUD="$("$S" app list --json | python3 -c 'import sys,json; print(json.load(sys.stdin)["install_id"])')"
FKEY="$("$S" apikey create "$EMAIL" e2e-for 2>/dev/null | grep -o "${DB_KEY_PREFIX}[A-Za-z0-9_-]*")"
FTOK="$("$F1D/mint" token "$F1D/ui.seed" -kid ui -iss uishop -aud "$AUD" -sub alice)"
rtsql "SET bb.allow_destructive=on; DROP TABLE IF EXISTS public.e2e_for_alice, public.e2e_for_rows"
# And a tracked table with a row changed in such a transaction, for row
# tracking's last_modified_for (point 5.2).
rtsql "CREATE TABLE public.e2e_for_rows (id int PRIMARY KEY, v text)"
rtsql "GRANT ALL ON public.e2e_for_rows TO db_client"
"$S" track e2e_for_rows --branch "$BRANCH" >/dev/null 2>&1
PGPASSWORD="$FKEY" psql "postgresql://dbadmin@127.0.0.1:6432/$BRANCH?sslmode=require" -X -q >/dev/null 2>&1 <<SQL
BEGIN;
SELECT bb.act_for(\$1) \bind '$FTOK' \g
CREATE TABLE public.e2e_for_alice (id int);
INSERT INTO public.e2e_for_rows VALUES (1, 'for alice');
COMMIT;
SQL
rm -rf "$F1D"

# The console has to be there: a binary built without `-tags embedui` serves
# the API but no UI, and every test below would fail on a blank page.
if ! curl -sk "$API/login" | grep -qi '<div id="root"\|<title'; then
	echo "the engine at $API is not serving the web console."
	echo "Build it with the UI embedded:  make web-build && go build -tags embedui -o $S ./cmd/fox"
	exit 2
fi

# The console is served by the engine, but node_modules cannot be written on
# the read-only mount, so the tests run from a copy.
UI="${TMPDIR:-/tmp}/fox-ui-e2e"
rm -rf "$UI"; mkdir -p "$UI"
cp -r "$ROOT/web/tests" "$ROOT/web/playwright.config.ts" "$ROOT/web/package.json" "$ROOT/web/package-lock.json" "$UI/"
cd "$UI" || exit 1
echo "### installing @playwright/test and Chromium (first run downloads it)"
npm install --silent --no-audit --no-fund >/dev/null 2>&1 || { echo "npm install failed"; exit 1; }
npx --yes playwright install --with-deps chromium >/dev/null 2>&1 || {
	echo "could not install Chromium"; exit 1; }

echo "### the console's smoke tests"
# A retry in the log means a container started or stopped while a spec ran,
# which changes the host's network interfaces, and Chromium aborts requests in
# flight when they do. The known causes are removed (the gateway above, and
# backups listed inside main); web/playwright.config.ts has the detail. A
# test that fails twice running is a real failure.
#
# This comment used to sit *inside* the command below, after a line ending in a
# backslash. Bash ends a command at a `#`, so the first line's FOX_E2E_URL,
# FOX_E2E_EMAIL and FOX_E2E_PASSWORD were set as shell variables and never
# reached Playwright — which went on working only because its defaults happen
# to be the same values. A FOX_API_URL pointing anywhere else was ignored.
#
# Every container start and stop meanwhile is recorded, and printed if a spec
# fails, so the next cause of an aborted request names itself.
EVLOG="$(mktemp)"
sudo docker events --filter type=container --filter event=start --filter event=die \
	--format '{{.Time}} {{.Action}} {{.Actor.Attributes.name}}' >"$EVLOG" 2>/dev/null &
EVP=$!
FOX_E2E_URL="$API" FOX_E2E_EMAIL="$EMAIL" FOX_E2E_PASSWORD="$PASSWORD" \
	FOX_E2E_BRANCH="$BRANCH" FOX_E2E_NEW_BRANCH="$NEW_BRANCH" FOX_E2E_TABLE="$TABLE" \
	FOX_E2E_TARGET_BRANCH="$TARGET_BRANCH" FOX_E2E_RT_BRANCH="$BRANCH" FOX_E2E_VMIG_BRANCH="$VMIG_BRANCH" \
	FOX_E2E_PL_SOURCE="$PL_SOURCE" FOX_E2E_PL_SOURCE_CONTAINER="$PL_SRC" \
	npx playwright test --grep-invert "licence file uploaded"
rc=$?
sudo kill "$EVP" 2>/dev/null
if [ "$rc" != 0 ]; then
	echo "  containers started (start) or stopped (die) during the specs:"
	while read -r t a n; do echo "    $(date -d "@$t" +%T) $a $n"; done <"$EVLOG"
fi
rm -f "$EVLOG"

# Upgrading needs a starting point with no licence, and every spec above needs
# one — so it runs last, on its own, with the licence taken away first and put
# back afterwards whatever happened. Taken away with the engine left running:
# that the console then shows Standard, and unlocks after the modal with no
# restart in between, is half of what it checks.
echo "### upgrading to Enterprise in the console"
LICENCE="${S}.licence.json"   # written by scripts/build_test_fox.sh beside the binary
"$S" admin grant "$EMAIL" >/dev/null 2>&1   # only an admin is offered Upgrade
"$S" license remove >/dev/null 2>&1
# Waited for, not slept on. The engine notices a removed licence within a few
# seconds (license.Watch), but it remembers who is an admin for up to 30
# (access.adminTTL), and the specs above asked as this account moments ago — so
# a fixed four-second sleep left the Upgrade button missing about as often as not.
UKEY="$("$S" apikey create "$EMAIL" upgrade 2>/dev/null | grep -o "${DB_KEY_PREFIX}[A-Za-z0-9_-]*")"
ready=""
for _ in $(seq 45); do
	lic="$(curl -sk -H "Authorization: Bearer $UKEY" "$API/api/license")"
	if grep -q '"you_are_admin":true' <<<"$lic" && grep -q '"unlocks":false' <<<"$lic"; then ready=1; break; fi
	sleep 1
done
[ -n "$ready" ] || echo "  the engine did not report an admin with no licence within 45s: $lic"
FOX_E2E_URL="$API" FOX_E2E_EMAIL="$EMAIL" FOX_E2E_PASSWORD="$PASSWORD" FOX_E2E_LICENCE="$LICENCE" \
	npx playwright test --grep "licence file uploaded" --output test-results-upgrade
urc=$?
"$S" license activate "$LICENCE" >/dev/null 2>&1   # back, for whatever runs next
[ "$rc" = 0 ] && rc=$urc

vm_pause_report

echo "### cleanup"
# Realtime is an engine-wide setting, so it is turned off again: a later suite
# that asserts main's container arguments are byte-identical to a build with
# the feed off would otherwise fail for a reason this suite caused.
"$S" realtime teardown --yes >/dev/null 2>&1
"$S" app remove uishop >/dev/null 2>&1
"$S" sso oidc off kcui --reason "the UI suite's cleanup" >/dev/null 2>&1
"$S" user delete alice@corp.example >/dev/null 2>&1
kc_down
"$S" mask account e2e-masked@foxbyte.dev --off --yes >/dev/null 2>&1
"$S" user delete e2e-masked@foxbyte.dev >/dev/null 2>&1
"$S" mask key drop e2e_tenant --yes >/dev/null 2>&1
for b in "$BRANCH" "$NEW_BRANCH" e2eui3 e2emb e2emask "$VMIG_BRANCH" e2euikid e2euipar; do "$S" branch delete "$b" >/dev/null 2>&1; done
sudo docker rm -fv "$PL_SRC" >/dev/null 2>&1
cd "$ROOT" || exit 1
# A failure leaves the screenshots and traces where CI can collect them.
if [ "$rc" = 0 ]; then
	rm -rf "$UI"
else
	echo "the screenshots and traces of the failures are in $UI/test-results and $UI/test-results-upgrade"
fi
exit "$rc"
