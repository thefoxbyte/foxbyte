#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Realtime change-feed integration checks. Run inside the Linux dev VM:
#   make integration-realtime
#
# This is the suite that exercises a real decoder against a real write-ahead
# log. Everything up to here was unit-tested; none of it had decoded an actual
# WAL record. The assertions that matter most are the ones only a live database
# can make: that a refusal prevents the breakage it exists for, that an
# unchanged TOASTed column really does arrive unsent, and that replay resumes
# where a subscriber left off.
#
# Exits non-zero if any assertion fails.
set -uo pipefail

. "$(cd "$(dirname "$0")" && pwd)/lib/test_guard.sh" || exit 2
. "$(cd "$(dirname "$0")" && pwd)/lib/brand.sh"
# ok/bad/assert_eq/assert_contains, and what they print when one fails: the
# line and section it came from, which of several joined readings was wrong,
# and what the database said (scripts/lib/assert.sh).
. "$(cd "$(dirname "$0")" && pwd)/lib/assert.sh"

REPO="$(cd "$(dirname "$0")/.." && pwd)"
S=/tmp/fox-rt            # the Enterprise build, with a throwaway licence key
STD=/tmp/fox-rt-standard # the Standard build, for the boundary checks
API="https://localhost:8080"
PASS=0
FAIL=0

assert_missing()  { case "$2" in *"$3"*) bad "$1 (got '$2', which must not contain '$3')";; *) ok "$1";; esac; }

pg() { local c="$1"; shift; sudo docker exec "$c" psql -U dbadmin -d appdb -tAc "$*" 2>>"$ASSERT_ERRLOG"; }
# pgx keeps stderr. Setup steps use it: the first version hid a DROP that the
# engine's own guardrail was refusing, so the tables survived between runs and
# three assertions failed for reasons that had nothing to do with them.
pgx() { local c="$1"; shift; sudo docker exec "$c" psql -U dbadmin -d appdb -tAc "$*" 2>&1; }
# ddl runs a destructive statement the Blackbox guardrail would otherwise
# refuse. That refusal is a feature of the product -- blocking DROP TABLE is one
# of the two guardrails that stay free in every edition -- so the suite has to
# ask for the override the same way a person would, rather than pretend it is
# not there.
ddl() { pgx "$1" "SET bb.allow_destructive=on; $2"; }

main_ready() {
  local i
  for i in $(seq 1 90); do
    [ "$(sudo docker exec -e PGPASSWORD=foxbyte pg-main psql -h localhost -U dbadmin -d appdb -tAc 'SELECT 1' 2>/dev/null)" = "1" ] && return 0
    sleep 1
  done
  echo "  (main did not become ready)" >&2
  return 1
}

# ── A licence this build will accept ────────────────────────────────────────
#
# The signing key is deliberately not in the repository or in CI, so the suite
# makes a throwaway one and pins its public half into the binary under test with
# -ldflags -X -- exactly how the release key is given to a test build. The key
# lives and dies with this run.
echo
echo "0. a build and a licence to test with"
cd "$REPO" || exit 2

# The Enterprise build and its throwaway licence come from the same helper every
# other suite uses (scripts/build_test_fox.sh): it mints a signing key, pins the
# public half in with -ldflags -X, issues a licence and activates it. This suite
# had its own copy of that first; one place is better, and it is the place the
# nightly fix put it.
scripts/build_test_fox.sh "$S" >/dev/null || { bad "the Enterprise build"; exit 1; }

# And a Standard build that trusts the *same* key, for the boundary checks
# below. Deliberately given the licence rather than withheld from it: "a
# Standard build with a valid licence activated still contains none of this" is
# the property worth proving, and a build that was never offered one proves
# less.
PUB="$(cat "$S.licence.pub")"
go build -ldflags "-X github.com/thefoxbyte/foxbyte/internal/license.licensePublicKey=$PUB" \
  -o "$STD" ./cmd/fox || { bad "the Standard build"; exit 1; }
"$STD" license activate "$S.licence.json" >/dev/null 2>&1
ok "both editions built, and both given the same licence"

assert_contains "the licence unlocks this build" "$("$S" version)" "features licensed"

# Start from a known state. The suite has to be re-runnable: the first version
# assumed a clean install, so a second run found the feed already set up, the
# tables already published, and reported six failures that were its own doing.
#
# The stack has to be up before anything can be cleaned: slots live in Postgres,
# and a stopped branch cannot be asked to drop one. The first version reset
# before starting, so on a run that followed a failed one it found the stack
# down, could clean nothing, and then reported five failures in later sections
# that were all the same inherited state.
"$S" stop >/dev/null 2>&1; sleep 1
"$S" start >/dev/null 2>&1; sleep 5; main_ready

# And put HA back where this suite expects to find it.
#
# A run that was interrupted after section 12's failover leaves 'main' served
# by the promoted standby, and `fox start` then brings that standby up -- which
# is right, and is not what this suite starts from. Section 12's `ha enable` is
# refused in that state, every assertion after it fails for that one reason,
# and the count was fifty-two. Both of these are no-ops on an install that is
# already where it should be.
"$S" ha failback >/dev/null 2>&1
"$S" ha disable >/dev/null 2>&1
main_ready

# Now that Postgres is running, clear anything the last run left behind. A run
# killed mid-stream leaves an active slot, and `realtime teardown` rightly
# refuses to pull one out from under a live subscriber -- correct for a person,
# wrong for a suite.
sudo docker exec pg-main psql -U dbadmin -d appdb -tAc "
  SELECT pg_terminate_backend(active_pid) FROM pg_replication_slots
   WHERE slot_name LIKE 'fox_rt_%' AND active_pid IS NOT NULL" >/dev/null 2>&1
sudo docker exec pg-main psql -U dbadmin -d appdb -tAc "
  SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots
   WHERE slot_name LIKE 'fox_rt_%'" >/dev/null 2>&1
TEARDOWN="$("$S" realtime teardown --yes 2>&1)"
case "$TEARDOWN" in *"left on"*) echo "  (could not reset the feed on entry: $TEARDOWN)";; esac
main_ready
USER_EMAIL="rt@foxbyte.dev"
printf 'password123\n' | "$S" user create "$USER_EMAIL" >/dev/null 2>&1 || true
KEY="$("$S" apikey create "$USER_EMAIL" rt 2>/dev/null | grep -o 'key_[A-Za-z0-9_-]*')"
[ -n "$KEY" ] && ok "an API key for the feed" || bad "could not mint an API key"
# Branch feeds, from section 9 on. A plain account reaches `main` and the
# branches it owns and nothing else (access.Checker.Level), and a branch made
# from the CLI has no owner -- so without this the stream route would answer
# 404 to the very key these sections subscribe with, and for the right reason.
# Granted here rather than later because the answer is cached for 30 seconds,
# and a suite that depended on that window elapsing would pass or fail by how
# fast the sections before it ran.
"$S" admin grant --branch main "$USER_EMAIL" >/dev/null 2>&1

# ── 1. The Standard boundary ────────────────────────────────────────────────
echo
echo "1. the Standard build has none of it, licence or no licence"
assert_eq "no pglogrepl symbols in the Standard binary" \
  "$(go tool nm "$STD" 2>/dev/null | grep -c pglogrepl)" "0"
# The licence above was activated against this binary too, and it unlocks
# nothing: the code is not in it. That is the property the edition split exists
# for, and it is worth asserting against a build that was *offered* a licence
# rather than one that never saw one.
assert_missing "and a valid licence unlocks nothing in it" \
  "$("$STD" version)" "features licensed"
assert_contains "\`realtime enable\` is not a command there" \
  "$("$STD" realtime enable orders 2>&1 | head -1)" "unknown"
# setup, teardown, status and slots stay, so somebody who goes back to Standard
# can still see and undo what they turned on.
assert_contains "but \`realtime status\` is" "$("$STD" realtime status 2>&1 | head -1)" "change feed"

# ── 2. Setup says what it will do ───────────────────────────────────────────
echo
echo "2. setup is an opt-in, and says so first"
BEFORE_WAL="$(pg pg-main 'SHOW wal_level')"
assert_eq "main starts at wal_level=replica" "$BEFORE_WAL" "replica"
OUT="$("$S" realtime setup 2>&1)"
assert_contains "setup without --yes explains" "$OUT" "--yes"
assert_eq "and changes nothing" "$(pg pg-main 'SHOW wal_level')" "replica"

"$S" realtime setup --yes >/dev/null 2>&1
main_ready
assert_eq "with --yes, main is logical" "$(pg pg-main 'SHOW wal_level')" "logical"
assert_contains "and holds a bounded amount of WAL" "$(pg pg-main 'SHOW max_slot_wal_keep_size')" "GB"

# ── 3. The refusals, and the breakage they prevent ──────────────────────────
echo
echo "3. enable refuses what a feed cannot carry safely"
ddl pg-main 'DROP TABLE IF EXISTS public.nokey, public.rls_t, public.ok_t, public.full_t CASCADE' >/dev/null
pg pg-main 'CREATE TABLE public.ok_t (id bigint PRIMARY KEY, note text, body text)'
# STORAGE EXTERNAL so `body` is stored out-of-line and uncompressed. Without it
# the unchanged-TOAST case cannot be tested at all: a 12 kB run of one character
# compresses to 147 bytes and is kept inline, Postgres sends it with the update
# like any ordinary column, and the assertion fails against a decoder that was
# right all along.
pg pg-main 'ALTER TABLE public.ok_t ALTER COLUMN body SET STORAGE EXTERNAL'
pg pg-main 'CREATE TABLE public.nokey (a int, b text)'
pg pg-main 'CREATE TABLE public.rls_t (id int PRIMARY KEY, who text)'
pg pg-main 'ALTER TABLE public.rls_t ENABLE ROW LEVEL SECURITY'
# The same shape as ok_t but streamed under REPLICA IDENTITY FULL, so the two
# halves of the promise about old rows can be compared side by side in one
# capture rather than inferred from one table twice.
pg pg-main 'CREATE TABLE public.full_t (id bigint PRIMARY KEY, a text, b text)'
pg pg-main 'GRANT SELECT ON public.ok_t, public.nokey, public.rls_t, public.full_t TO db_client'
assert_eq "the test tables start empty" "$(pg pg-main 'SELECT count(*) FROM public.nokey')" "0"
assert_eq "and nokey starts at the default replica identity" \
  "$(pg pg-main "SELECT relreplident FROM pg_class WHERE relname='nokey'")" "d"

assert_contains "an RLS table is refused" "$("$S" realtime enable rls_t 2>&1)" "row-level security"
assert_missing  "and offers no override"  "$("$S" realtime enable rls_t 2>&1)" "--replica-identity"
# Refused for one of two reasons depending on what db_client may read, and
# which one is not this suite's business: that it is never streamed is.
"$S" realtime enable bb.schema_ledger >/dev/null 2>&1
assert_missing "the Blackbox is never streamed" "$("$S" realtime tables 2>&1)" "schema_ledger"

# The regression the no-primary-key refusal exists for: adding such a table to a
# publication that publishes updates makes every later UPDATE on it fail. So the
# refusal has to hold, and UPDATE has to still work afterwards.
pg pg-main "INSERT INTO public.nokey VALUES (1,'x')"
assert_contains "a table with no primary key is refused" "$("$S" realtime enable nokey 2>&1)" "no primary key"
pg pg-main "UPDATE public.nokey SET b='y' WHERE a=1" >/dev/null
assert_eq "and UPDATE on it still works" "$(pg pg-main "SELECT b FROM public.nokey WHERE a=1")" "y"

assert_contains "--events=insert is accepted" "$("$S" realtime enable nokey --events insert 2>&1)" "Streaming"
"$S" realtime disable nokey >/dev/null 2>&1
assert_contains "--replica-identity=full is accepted" "$("$S" realtime enable nokey --replica-identity=full 2>&1)" "Streaming"
assert_eq "and the table really is FULL now" "$(pg pg-main "SELECT relreplident FROM pg_class WHERE relname='nokey'")" "f"

# ── 4. The feed itself ──────────────────────────────────────────────────────
echo
echo "4. a feed carries what the wire format promises"
"$S" realtime enable ok_t >/dev/null 2>&1
# Both in the same publication (one per event set), so one capture carries a
# table under each identity setting.
assert_contains "a table can be streamed under FULL" \
  "$("$S" realtime enable full_t --replica-identity=full 2>&1)" "Streaming"
assert_eq "…and it really is FULL" \
  "$(pg pg-main "SELECT relreplident FROM pg_class WHERE relname='full_t'")" "f"
CAP=/tmp/rt-capture.ndjson
: > "$CAP"
# --max-time, not kill: the server holds a stream open for an hour by design, so
# killing the pipeline left `wait` blocked on it. Letting curl end itself is
# both simpler and what a client would actually do.
( curl -skN --max-time 16 -H "Authorization: Bearer $KEY" \
    "$API/api/branches/main/realtime" | sed -u -n 's/^data: //p' >> "$CAP" ) &
STREAM=$!
sleep 3

# Big *and* incompressible, so it really is stored out-of-line: that is the only
# case in which Postgres omits an untouched column from an update.
pg pg-main "INSERT INTO public.ok_t VALUES (1, '', repeat(md5(random()::text), 400))"
# Asserted, so a future failure says which of the two things went wrong.
TOASTED="$(pg pg-main "SELECT pg_column_size(body) > 2000 FROM public.ok_t WHERE id=1")"
assert_eq "the test value really is stored out-of-line" "$TOASTED" "t"
pg pg-main "UPDATE public.ok_t SET note = 'changed' WHERE id = 1"
pg pg-main "INSERT INTO public.ok_t VALUES (2, NULL, 'small')"
pg pg-main "DELETE FROM public.ok_t WHERE id = 2"
# The same three statements against the FULL table, so one capture holds both
# answers to "what does a subscriber learn about the row that was there".
pg pg-main "INSERT INTO public.full_t VALUES (1, 'before', 'keep')"
pg pg-main "UPDATE public.full_t SET a = 'after' WHERE id = 1"
pg pg-main "DELETE FROM public.full_t WHERE id = 1"
wait "$STREAM" 2>/dev/null

have_in() { python3 - "$1" "$2" <<'PY' 2>/dev/null
import json,sys
want=sys.argv[2]
for line in open(sys.argv[1]):
    line=line.strip()
    if not line: continue
    try: e=json.loads(line)
    except Exception: continue
    if eval(want, {"e": e}): print("yes"); break
PY
}
# The capture section 4 is reading. Later sections watch their own branches, so
# they name the file; this keeps the ones here short.
have() { have_in "$CAP" "$1"; }

assert_eq "an insert arrives" "$(have "e.get('type')=='change' and e.get('action')=='insert'")" "yes"
# This is what the first run got wrong. --events was publication-wide in
# Postgres but per-table in the API, so a table enabled earlier with
# --events=insert silently decided that updates would never arrive for any
# later table. One publication per event set is the fix; this is the assertion
# that would have caught it.
assert_eq "an update arrives" "$(have "e.get('type')=='change' and e.get('action')=='update'")" "yes"
assert_eq "a delete arrives"  "$(have "e.get('type')=='change' and e.get('action')=='delete'")" "yes"
assert_eq "no change arrives without an identity" \
  "$(have "e.get('type')=='change' and not e.get('identity')")" ""
# grep -c prints 0 and exits 1 when nothing matches, so `|| echo 0` appends a
# second line and the arithmetic below dies with "integer expected" rather than
# failing as a test. Take the count and default it if empty.
CHANGES="$(grep -c '"type":"change"' "$CAP" 2>/dev/null)"; CHANGES="${CHANGES:-0}"
if [ "$CHANGES" -gt 0 ]; then ok "the feed delivered $CHANGES changes"; else bad "the feed delivered nothing at all"; fi
# The one that silently corrupts a subscriber's copy if it is got wrong.
assert_eq "an unchanged TOASTed column is named, not nulled" \
  "$(have "e.get('action')=='update' and 'body' in (e.get('unchanged') or []) and 'body' not in (e.get('new') or {})")" "yes"
# An empty string and a NULL have to stay different things.
assert_eq "an empty string arrives as \"\"" \
  "$(have "e.get('action')=='insert' and (e.get('new') or {}).get('note')==''")" "yes"
assert_eq "a NULL arrives as null" \
  "$(have "e.get('action')=='insert' and 'note' in (e.get('new') or {}) and (e.get('new') or {}).get('note') is None")" "yes"
# Values are text, so a bigint survives.
assert_eq "values are strings, not numbers" \
  "$(have "e.get('action')=='insert' and isinstance((e.get('identity') or {}).get('id'), str)")" "yes"

# What a subscriber is told about the row that is no longer there, which is the
# one question the two identity settings answer differently. Both halves, in one
# capture: a client that assumes the FULL answer and is given the default one
# has a deletion it cannot attribute to a row it holds.
assert_eq "a delete under the default identity carries the key and nothing else" \
  "$(have "e.get('action')=='delete' and e.get('table','').endswith('ok_t') and sorted((e.get('identity') or {}).keys())==['id'] and not e.get('old')")" "yes"
assert_eq "a delete under FULL carries the whole old row" \
  "$(have "e.get('action')=='delete' and e.get('table','').endswith('full_t') and (e.get('old') or {})=={'id':'1','a':'after','b':'keep'}")" "yes"
# Under FULL, Postgres marks every column as part of the replica identity, so
# the identity is the whole row too. Surprising, load-bearing for a client that
# builds a key from it, and therefore asserted rather than left to be noticed.
assert_eq "…and FULL makes every column part of the identity" \
  "$(have "e.get('action')=='delete' and e.get('table','').endswith('full_t') and sorted((e.get('identity') or {}).keys())==['a','b','id']")" "yes"

# And what an update says about the row as it was.
assert_eq "an update under FULL names exactly the column that changed" \
  "$(have "e.get('action')=='update' and e.get('table','').endswith('full_t') and e.get('changed')==['a']")" "yes"
assert_eq "…and carries the row as it was before" \
  "$(have "e.get('action')=='update' and e.get('table','').endswith('full_t') and (e.get('old') or {})=={'id':'1','a':'before','b':'keep'}")" "yes"
# The other half of the same rule: under the default identity there is no old
# row to compare against, so neither field is offered. A `changed` guessed from
# the new row alone would be a client's silent licence to skip a write.
assert_eq "an update under the default identity offers neither" \
  "$(have "e.get('action')=='update' and e.get('table','').endswith('ok_t') and not e.get('old') and not e.get('changed')")" "yes"

# ── 5. The scoped key reaches its branch and nothing else ───────────────────
echo
echo "5. a branch-scoped key is narrow"
# A branch-scoped key is minted by the Agent API for its own branch, but is not
# returned over HTTP -- so there is no way to get one from a shell, which is
# itself the point: it is a credential a program is handed, not one a person
# copies. That it reaches only its own branch is covered by
# TestUserForBranchStream in internal/auth.
#
# What this suite can prove is the route's own half of the same rule: a caller
# who may not reach a branch is told it does not exist rather than that they
# may not have it.
CODE="$(curl -sk -o /dev/null -w '%{http_code}' "$API/api/branches/main/realtime")"
assert_eq "no credentials at all: refused" "$CODE" "401"

OTHER="other@foxbyte.dev"
printf 'password123\n' | "$S" user create "$OTHER" >/dev/null 2>&1 || true
OKEY="$("$S" apikey create "$OTHER" rt 2>/dev/null | grep -o 'key_[A-Za-z0-9_-]*')"
"$S" branch create rtprivate >/dev/null 2>&1
if [ -n "$OKEY" ]; then
  CODE="$(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $OKEY" \
    "$API/api/branches/rtprivate/realtime")"
  # 404 rather than 403, so a branch's name is not confirmed to somebody who
  # cannot use it -- the same answer `allowed` gives everywhere else.
  assert_eq "somebody else's branch is 404, not 403" "$CODE" "404"
else
  bad "could not mint a second account's key"
fi

# ── 6. Slots are accounted for ──────────────────────────────────────────────
echo
echo "6. slots are found, listed and swept"
assert_contains "the feed's slot is listed" "$("$S" realtime slots main 2>&1)" "fox_rt_"
# An idle slot survives, because it is exactly what a reconnecting subscriber
# resumes from and max_slot_wal_keep_size already bounds what it can cost. Only
# a *lost* one is swept -- see SweepRealtimeSlots, and section 8.
BEFORE="$(pg pg-main "SELECT count(*) FROM pg_replication_slots WHERE slot_name LIKE 'fox_rt_%'")"
"$S" up >/dev/null 2>&1
sleep 2
AFTER="$(pg pg-main "SELECT count(*) FROM pg_replication_slots WHERE slot_name LIKE 'fox_rt_%'")"
assert_eq "an idle slot survives \`fox up\`, so a subscriber can still resume" "$AFTER" "$BEFORE"

# ── 7. Replay: a subscriber resumes where it left off ───────────────────────
echo
echo "7. replay, and the budget that bounds it"

# stream_for <seconds> <file> [since]  -- capture the feed for a while.
stream_for() {
  local secs="$1" out="$2" since="${3:-}" url="$API/api/branches/main/realtime"
  [ -n "$since" ] && url="$url?since=$since"
  : > "$out"
  curl -skN --max-time "$secs" -H "Authorization: Bearer $KEY" "$url" \
    | sed -u -n 's/^data: //p' >> "$out"
}
# last_lsn <file> -- the commit_lsn of the last change in a capture.
last_lsn() { python3 -c '
import json,sys
lsn=""
for line in open(sys.argv[1]):
    line=line.strip()
    if not line: continue
    try: e=json.loads(line)
    except Exception: continue
    if e.get("type")=="change" and e.get("commit_lsn"): lsn=e["commit_lsn"]
print(lsn)' "$1" 2>/dev/null; }
# ids_in <file> -- the identity ids of every change, in order.
ids_in() { python3 -c '
import json,sys
out=[]
for line in open(sys.argv[1]):
    line=line.strip()
    if not line: continue
    try: e=json.loads(line)
    except Exception: continue
    if e.get("type")=="change":
        v=(e.get("identity") or {}).get("id")
        if v is not None: out.append(str(v))
print(",".join(out))' "$1" 2>/dev/null; }

pg pg-main "DELETE FROM public.ok_t" >/dev/null
A=/tmp/rt-before.ndjson
B=/tmp/rt-after.ndjson

# Watch, write one row, and note where we got to.
( stream_for 8 "$A" ) &
W=$!
sleep 3
pg pg-main "INSERT INTO public.ok_t VALUES (100, 'first', 'x')" >/dev/null
wait "$W" 2>/dev/null
MARK="$(last_lsn "$A")"
# The DELETE above is itself a change, so the capture legitimately opens with
# those deletes. What matters is that the insert arrived and is last.
case "$(ids_in "$A")" in
  *100) ok "the first change arrives and carries a position" ;;
  *) bad "the first change did not arrive (got '$(ids_in "$A")')" ;;
esac
if [ -n "$MARK" ]; then ok "and the position is usable ($MARK)"; else bad "no commit_lsn to resume from"; fi

# Now nobody is listening. These are the changes a subscriber must not lose.
pg pg-main "INSERT INTO public.ok_t VALUES (101, 'missed one', 'x')" >/dev/null
pg pg-main "INSERT INTO public.ok_t VALUES (102, 'missed two', 'x')" >/dev/null
pg pg-main "INSERT INTO public.ok_t VALUES (103, 'missed three', 'x')" >/dev/null

# Reconnect from the mark. This is the promise durable replay was chosen for:
# changes made while disconnected arrive, in order, rather than silently never
# arriving at all.
stream_for 8 "$B" "$MARK"
GOT="$(ids_in "$B")"
case "$GOT" in
  *101*102*103*) ok "every change made while disconnected is replayed, in order" ;;
  *) bad "replay lost changes (got '$GOT', want 101,102,103 in order)" ;;
esac

# ── 7b. A position the feed cannot serve, and what it is told ───────────────
#
# Replay above is the single-subscriber case, and it was the only case: it ran
# with nobody else listening, which is exactly the condition under which the
# bug below does not appear. Both of these were silent.
echo
echo "7b. a position the feed cannot serve is said out loud"

# codes_in <file> -- the type/code of every event that is not a row.
codes_in() { python3 -c '
import json,sys
out=[]
for line in open(sys.argv[1]):
    line=line.strip()
    if not line: continue
    try: e=json.loads(line)
    except Exception: continue
    if e.get("type")!="change": out.append(e.get("type","?")+"/"+str(e.get("code","")))
print(",".join(out))' "$1" 2>/dev/null; }
confirmed_lsn() { pg pg-main "SELECT coalesce((SELECT confirmed_flush_lsn::text FROM pg_replication_slots WHERE slot_name='fox_rt_main_stream'),'none')"; }

# One subscriber keeps reading while another drops and comes back. The second
# one's position is behind what the first has already been given, and a fan-out
# cannot replay: what it published went to whoever was attached. It used to be
# attached to the live stream and told nothing, so it carried on with a hole in
# its copy and no way to know.
G=/tmp/rt-gap-a.ndjson
LONG=/tmp/rt-gap-b.ndjson
( stream_for 30 "$LONG" ) &   # B, the subscriber that stays
BPID=$!
sleep 2
( stream_for 6 "$G" ) &       # A, which drops
APID=$!
sleep 2
pg pg-main "INSERT INTO public.ok_t VALUES (110, 'seen by both', 'x')" >/dev/null
wait "$APID" 2>/dev/null
GMARK="$(last_lsn "$G")"
pg pg-main "INSERT INTO public.ok_t VALUES (111, 'while A is away', 'x')" >/dev/null
pg pg-main "INSERT INTO public.ok_t VALUES (112, 'while A is away', 'x')" >/dev/null
sleep 2
A2=/tmp/rt-gap-a2.ndjson
stream_for 8 "$A2" "$GMARK"
kill "$BPID" 2>/dev/null; wait "$BPID" 2>/dev/null
GOT="$(ids_in "$A2")"
GOTC="$(codes_in "$A2")"
case "$GOT,$GOTC" in
  *111*112*)
    ok "a subscriber rejoining a live stream is given what it missed" ;;
  *cursor_expired*)
    ok "a subscriber rejoining a live stream is told to refetch, not given a hole"
    # The position it could not serve is in the message, because "resync" with
    # no position is not something a developer can debug.
    assert_contains "…and the answer names that position" "$(cat "$A2")" "$GMARK" ;;
  *)
    bad "rejoining a live stream was answered with '$GOT' and '$GOTC' — a silent gap" ;;
esac

# A position ahead of the branch's log. One request used to set the slot's
# confirmed position past the end of the WAL -- the decoder reports `since` as
# flushed -- and from then on the branch's feed delivered nothing to anybody,
# across restarts, with `fox realtime slots` still calling the slot idle.
# --max-time on both, because the failure being tested for is a *stream*: a
# route that answers this with 200 and an open stream would hang the suite for
# the hour a stream is allowed to live. It did, once, while this was written.
CODE="$(curl -sk --max-time 10 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" \
  "$API/api/branches/main/realtime?since=FFFFFFFF/FFFFFFF0")"
assert_eq "a position ahead of the branch is refused with 400" "$CODE" "400"
BODY="$(curl -sk --max-time 10 -H "Authorization: Bearer $KEY" "$API/api/branches/main/realtime?since=FFFFFFFF/FFFFFFF0")"
assert_contains "…and says why, naming the branch's own log" "$BODY" "ahead of"
# Held open past the standby interval, which is what used to be enough to move
# the slot past the end of the WAL. A refusal writes nothing and flushes nothing.
curl -skN --max-time 13 -H "Authorization: Bearer $KEY" \
  "$API/api/branches/main/realtime?since=FFFFFFFF/FFFFFFF0" >/dev/null 2>&1
# A quiet keepalive may acknowledge WAL that was already written, so the slot
# can move forward without anyone asking. What asking must not do is flush the
# position that was refused, or any position past the end of this branch's log:
# that is the poisoned slot, and the feed then delivers nothing.
AFTER="$(pg pg-main "SELECT coalesce((SELECT confirmed_flush_lsn::text FROM pg_replication_slots WHERE slot_name='fox_rt_main_stream'),'none') || '|' || pg_current_wal_lsn()")"
SLOT_OK="$(python3 - "$AFTER" <<'PY'
import sys
def lsn(s):
    hi, lo = s.split("/")
    return (int(hi, 16) << 32) | int(lo, 16)
conf, end = sys.argv[1].split("|")
print("yes" if "/" in conf and conf != "FFFFFFFF/FFFFFFF0" and lsn(conf) <= lsn(end) else "no")
PY
)"
assert_eq "…and the slot is not moved by asking" "$SLOT_OK" "yes"
# The proof that matters: the feed still works for everybody else.
ALIVE=/tmp/rt-alive.ndjson
( stream_for 8 "$ALIVE" ) &
PID=$!
sleep 3
pg pg-main "INSERT INTO public.ok_t VALUES (113, 'after the refusal', 'x')" >/dev/null
wait "$PID" 2>/dev/null
assert_contains "…and the branch's feed still delivers" "$(ids_in "$ALIVE")" "113"

# A transaction larger than one subscriber's buffer cannot be streamed whole --
# pgoutput proto 1 sends it in one piece -- and it used to end the stream with
# `overflow` and the advice to reconnect with ?since=. Every change in it
# carries that transaction's commit position, so that advice either replays the
# transaction and overflows in the same place for ever, or skips the rest of it
# without a word. It now says to refetch.
BIG=/tmp/rt-big.ndjson
( stream_for 40 "$BIG" ) &
PID=$!
sleep 3
# 5,000 rows in one statement, which is one transaction: comfortably past the
# 256-event buffer and quick to write.
pg pg-main "INSERT INTO public.ok_t SELECT i, 'bulk', 'x' FROM generate_series(5000,9999) i" >/dev/null
wait "$PID" 2>/dev/null
BIGC="$(codes_in "$BIG")"
assert_contains "a transaction too large for the buffer ends the stream" "$BIGC" "tx_too_large"
assert_missing  "…and not as something to resume from" "$BIGC" "/overflow"
assert_contains "…saying what to do instead" "$(cat "$BIG")" "refetch"
assert_contains "…and naming the limit that can be raised" "$(cat "$BIG")" "REALTIME_BUFFER"
# And the feed is not wedged by it: a subscriber that refetches and comes back
# without a position is served. Its row comes after the 5,000 the slot still
# has to read past, and 7 s was not always enough: the check failed twice in
# seven full runs (both on 7 Dec, A4's and B1's), each passing on its rerun. 27 s now.
AFTER=/tmp/rt-after-big.ndjson
( stream_for 30 "$AFTER" ) &
PID=$!
sleep 3
pg pg-main "INSERT INTO public.ok_t VALUES (114, 'after the big one', 'x')" >/dev/null
wait "$PID" 2>/dev/null
assert_contains "…and the feed carries on for a subscriber that refetched" "$(ids_in "$AFTER")" "114"

# A position with no slot behind it at all: there is nothing to replay from, so
# a decoder would create a slot starting now and the client would silently lose
# everything up to this moment.
pg pg-main "SELECT pg_terminate_backend(active_pid) FROM pg_replication_slots
  WHERE slot_name = 'fox_rt_main_stream' AND active_pid IS NOT NULL" >/dev/null
pg pg-main "SELECT pg_drop_replication_slot('fox_rt_main_stream')
  WHERE EXISTS (SELECT 1 FROM pg_replication_slots WHERE slot_name='fox_rt_main_stream')" >/dev/null
NOSLOT=/tmp/rt-noslot.ndjson
stream_for 6 "$NOSLOT" "$GMARK"
assert_contains "a position with no slot to replay from is told to refetch" "$(codes_in "$NOSLOT")" "cursor_expired"
# Leave a slot behind, as the sections before this one did: §8 tears the feed
# down and rebuilds it, and starting from a different state than it used to is
# how a suite grows failures that belong to the test rather than the product.
stream_for 5 /tmp/rt-reseed.ndjson

# ── 8. The budget: a slot past saving says so ───────────────────────────────
echo
echo "8. exceeding the WAL budget costs a resync, not a full disk"

# A tiny budget. It has to be set the way an operator would -- the environment
# variable, then `realtime setup` -- because Postgres gives a setting from the
# command line precedence over ALTER SYSTEM, and the engine passes this one on
# the command line. An ALTER SYSTEM here is accepted and silently ignored, which
# is how the first version of this test "proved" the budget does not work.
"$S" realtime teardown --yes >/dev/null 2>&1
FOX_REALTIME_WAL_KEEP=0 "$S" realtime setup --yes >/dev/null 2>&1
main_ready
assert_eq "the budget really is what we asked for" \
  "$(pg pg-main "SELECT setting FROM pg_settings WHERE name='max_slot_wal_keep_size'")" "0"
"$S" realtime enable ok_t >/dev/null 2>&1

# A brief connection, to leave a slot behind for the WAL to outrun.
stream_for 4 /tmp/rt-seed.ndjson
SEED="$(last_lsn /tmp/rt-seed.ndjson)"
[ -z "$SEED" ] && SEED="$MARK"

for i in 1 2 3 4 5 6; do
  pg pg-main "INSERT INTO public.ok_t SELECT 200+$i*1000+g, 'bulk', repeat(md5(random()::text), 50) FROM generate_series(1,2000) g" >/dev/null
  pg pg-main "SELECT pg_switch_wal()" >/dev/null
  pg pg-main "CHECKPOINT" >/dev/null
done
sleep 2
STATUS="$(pg pg-main "SELECT wal_status FROM pg_replication_slots WHERE slot_name LIKE 'fox_rt_%' LIMIT 1")"
assert_eq "Postgres invalidated the slot rather than hold more WAL" "$STATUS" "lost"

# A lost slot can never be resumed from, and the subscriber has to be told --
# silence is a gap in its copy that nothing downstream could detect.
C=/tmp/rt-lost.ndjson
stream_for 12 "$C" "$SEED"
assert_contains "the subscriber is told to resync, not left waiting" \
  "$(cat "$C" 2>/dev/null)" "resync"

# And the lost slot is cleaned up: it holds a catalog entry and can do nothing
# else for anyone.
"$S" up >/dev/null 2>&1
sleep 2
assert_eq "a lost slot is swept by \`fox up\`" \
  "$(pg pg-main "SELECT count(*) FROM pg_replication_slots WHERE slot_name LIKE 'fox_rt_%' AND wal_status='lost'")" "0"

# ── 9. The reaper, and a branch somebody is listening to ────────────────────
echo
echo "9. a subscribed branch is not suspended out from under its subscribers"

# Back to a usable budget: section 8 deliberately left it at 0 so a slot would
# be invalidated, and every assertion from here on wants a slot that survives.
"$S" up >/dev/null 2>&1
"$S" realtime teardown --yes >/dev/null 2>&1
"$S" realtime setup --yes >/dev/null 2>&1
main_ready
assert_eq "the budget is back to its default" \
  "$(pg pg-main 'SHOW max_slot_wal_keep_size')" "1GB"

"$S" branch delete rtfeed >/dev/null 2>&1
"$S" branch delete rtidle >/dev/null 2>&1
"$S" branch create rtfeed >/dev/null 2>&1
# The control. Without an ordinary branch beside the subscribed one, a reaper
# that suspended nothing at all would look exactly like one that spared the
# right branch -- which is the shape of mistake this suite has made before.
"$S" branch create rtidle >/dev/null 2>&1
# A branch container has never been given a command line before this feature, so
# this is the assertion that the new one is right rather than merely accepted.
assert_eq "a branch starts with logical decoding available" \
  "$(pg pg-rtfeed 'SHOW wal_level')" "logical"
pg pg-rtfeed 'CREATE TABLE public.feed (id bigint PRIMARY KEY, v text)'
pg pg-rtfeed 'GRANT SELECT ON public.feed TO db_client'
assert_contains "and a table on it can be streamed" \
  "$("$S" realtime enable feed --branch rtfeed 2>&1)" "Streaming"

# A gateway of its own with a short idle window. The reaper reaches the same
# decision at 8 seconds as at two minutes -- canSuspend asks Postgres what is
# attached, not the clock -- and the alternative is two and a half minutes of
# waiting in every run. This is the pattern the continuous-import test in
# integration_test.sh already uses, for the same reason.
F=/tmp/rt-feed-branch.ndjson
: > "$F"
( curl -skN --max-time 40 -H "Authorization: Bearer $KEY" \
    "$API/api/branches/rtfeed/realtime" | sed -u -n 's/^data: //p' >> "$F" ) &
STREAM=$!
sleep 5
nohup "$S" gateway --addr :6503 --idle 8s >/tmp/rt-gateway.log 2>&1 &
GWPID=$!
sleep 25
assert_eq "a subscribed branch survives the reaper" \
  "$(sudo docker inspect -f '{{.State.Status}}' pg-rtfeed 2>/dev/null)" "running"
assert_eq "…while an idle one beside it is suspended" \
  "$(sudo docker inspect -f '{{.State.Status}}' pg-rtidle 2>/dev/null)" "exited"
# Still running is not the same as still working: a branch can be left up by a
# probe that failed rather than by one that answered.
pg pg-rtfeed "INSERT INTO public.feed VALUES (1,'alive')"
wait "$STREAM" 2>/dev/null
assert_eq "…and the feed was still delivering 25 seconds in" \
  "$(have_in "$F" "e.get('type')=='change' and (e.get('identity') or {}).get('id')=='1'")" "yes"

# Nobody is listening now. The slot stays -- it is what a reconnecting
# subscriber resumes from, and the budget bounds what it can cost -- but an idle
# slot must not pin a branch awake for ever.
sleep 20
assert_eq "once the last subscriber leaves, the branch suspends" \
  "$(sudo docker inspect -f '{{.State.Status}}' pg-rtfeed 2>/dev/null)" "exited"

# And a subscriber arriving at a suspended branch is served rather than told
# that nothing is there.
G=/tmp/rt-resumed.ndjson
: > "$G"
( curl -skN --max-time 30 -H "Authorization: Bearer $KEY" \
    "$API/api/branches/rtfeed/realtime" | sed -u -n 's/^data: //p' >> "$G" ) &
STREAM=$!
sleep 12
assert_eq "a new subscriber resumes a suspended branch" \
  "$(sudo docker inspect -f '{{.State.Status}}' pg-rtfeed 2>/dev/null)" "running"
pg pg-rtfeed "INSERT INTO public.feed VALUES (2,'resumed')"
wait "$STREAM" 2>/dev/null
assert_eq "…and the feed it resumed for delivers" \
  "$(have_in "$G" "e.get('type')=='change' and (e.get('identity') or {}).get('id')=='2'")" "yes"
kill "$GWPID" 2>/dev/null

# The Realtime page reads a branch's tables (realtime/v1/…/tables), and its
# enable, disable and prepare run SQL there. Each wakes a suspended branch, as
# the console's SQL always has, rather than answering that the container is not
# running: which is what the page showed once a branch had been left alone for
# two minutes (found 20 Oct 2026, when every realtime UI test after an idle
# minute failed). rtidle is still suspended from the reaper above.
assert_eq "the table survey wakes a suspended branch, and answers" \
  "$(sudo docker inspect -f '{{.State.Status}}' pg-rtidle 2>/dev/null)|$(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" "$API/realtime/v1/branches/rtidle/tables")|$(sudo docker inspect -f '{{.State.Status}}' pg-rtidle 2>/dev/null)" \
  "exited|200|running"
pg pg-rtidle 'CREATE TABLE public.idle_t (id bigint PRIMARY KEY)'
pg pg-rtidle 'GRANT SELECT ON public.idle_t TO db_client'
"$S" branch suspend rtidle >/dev/null 2>&1
assert_eq "…and so does enabling a table on one" \
  "$(sudo docker inspect -f '{{.State.Status}}' pg-rtidle 2>/dev/null)|$(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' -X POST -d '{"schema":"public","table":"idle_t"}' "$API/api/branches/rtidle/realtime/enable")|$(sudo docker inspect -f '{{.State.Status}}' pg-rtidle 2>/dev/null)" \
  "exited|200|running"
curl -sk -o /dev/null -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' -X POST -d '{"schema":"public","table":"idle_t"}' "$API/api/branches/rtidle/realtime/disable"

# `fox check` is where somebody looks when a slot is holding WAL and nothing is
# draining it. The slot on rtfeed is idle now, which is the case worth a word.
#
# Asked while the branch is up, which is the whole difficulty: `check` reports
# slots on *running* branches, and this branch suspends as soon as its last
# subscriber leaves -- the behaviour asserted two assertions ago. So a brief
# subscriber resumes it and `check` follows immediately, and the pair is retried
# because the reaper may still win the race. Without the retry this assertion
# passes or fails on how fast the machine is, which it did: twice each way.
"$S" up >/dev/null 2>&1
CHECK=""
for _ in $(seq 1 5); do
  ( curl -skN --max-time 3 -H "Authorization: Bearer $KEY" \
      "$API/api/branches/rtfeed/realtime" >/dev/null 2>&1 ) &
  sleep 4; wait 2>/dev/null
  CHECK="$("$S" check 2>&1 | grep 'change feed')"
  case "$CHECK" in *idle*) break;; esac
done
assert_contains "\`check\` reports the feed" "$CHECK" "change feed"
assert_contains "…and names the idle slot it found" "$CHECK" "idle"

"$S" realtime disable feed --branch rtfeed >/dev/null 2>&1
"$S" branch delete rtfeed >/dev/null 2>&1
"$S" branch delete rtidle >/dev/null 2>&1

# ── 10. The control plane dying mid-stream ──────────────────────────────────
echo
echo "10. a crashed control plane leaves a slot, not an unbounded one"

# A small budget, so "bounded" can be shown in a minute rather than an hour.
# Set the way an operator would -- the variable, then `realtime setup` -- for
# the reason section 8 records: a command-line setting beats ALTER SYSTEM.
"$S" realtime teardown --yes >/dev/null 2>&1
FOX_REALTIME_WAL_KEEP=32MB "$S" realtime setup --yes >/dev/null 2>&1
main_ready
assert_eq "the budget is 32MB for this section" \
  "$(pg pg-main "SELECT setting FROM pg_settings WHERE name='max_slot_wal_keep_size'")" "32"
"$S" realtime enable ok_t >/dev/null 2>&1

# A subscriber, and then the process it lives in is killed outright: no
# shutdown, no deferred close, nothing released. The slot is left behind
# holding a position in the WAL, which is what makes replay work and what would
# fill a disk if nothing bounded it.
( curl -skN --max-time 90 -H "Authorization: Bearer $KEY" \
    "$API/api/branches/main/realtime" >/dev/null 2>&1 ) &
sleep 6
CPPID="$(cat "$HOME/.fox/controlplane.pid" 2>/dev/null)"
if [ -n "$CPPID" ] && { kill -9 "$CPPID" 2>/dev/null || sudo kill -9 "$CPPID" 2>/dev/null; }; then
  ok "the control plane was killed outright (pid $CPPID)"
else
  bad "could not kill the control plane (pid '$CPPID')"
fi
sleep 2
assert_eq "it really is gone" "$(kill -0 "$CPPID" 2>/dev/null; echo $?)" "1"
assert_eq "the slot it was reading is still there, to resume from" \
  "$(pg pg-main "SELECT count(*) FROM pg_replication_slots WHERE slot_name LIKE 'fox_rt_%'")" "1"

# Now write far more WAL than the budget allows, with nothing draining the slot.
LSN0="$(pg pg-main 'SELECT pg_current_wal_lsn()')"
for i in 1 2 3 4 5 6 7 8 9 10; do
  pg pg-main "INSERT INTO public.ok_t SELECT 900000+$i*5000+g, 'crashfill', repeat(md5(random()::text), 60) FROM generate_series(1,4000) g" >/dev/null
  pg pg-main "SELECT pg_switch_wal()" >/dev/null
  pg pg-main "CHECKPOINT" >/dev/null
done
sleep 2
WROTE="$(pg pg-main "SELECT (pg_wal_lsn_diff(pg_current_wal_lsn(), '$LSN0')/1024/1024)::bigint")"
HELD="$(pg pg-main "SELECT (coalesce(pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn), 0)/1024/1024)::bigint
  FROM pg_replication_slots WHERE slot_name LIKE 'fox_rt_%' LIMIT 1")"
# Asserted, so a pass cannot come from a test that wrote nothing -- the way the
# first version of section 4 "passed" with no events at all.
if [ "${WROTE:-0}" -gt 64 ]; then ok "the test generated ${WROTE}MB of WAL, well past the budget"
else bad "the test only generated ${WROTE:-0}MB of WAL, so it proves nothing"; fi
if [ "${HELD:-0}" -lt 64 ]; then ok "the abandoned slot holds ${HELD}MB, not the ${WROTE}MB written"
else bad "the abandoned slot is holding ${HELD}MB of WAL after a crash"; fi

# Nothing restarts a crashed daemon on this install -- there is no supervisor,
# which is written down as a gap rather than papered over -- so it comes back
# the way a person would bring it back, and the stale pidfile must not stop it.
"$S" start >/dev/null 2>&1
sleep 4
NEWPID="$(cat "$HOME/.fox/controlplane.pid" 2>/dev/null)"
if [ -n "$NEWPID" ] && [ "$NEWPID" != "$CPPID" ]; then ok "it starts again over the stale pidfile"
else bad "the control plane did not come back (pid '$NEWPID', was '$CPPID')"; fi

H=/tmp/rt-aftercrash.ndjson
: > "$H"
( curl -skN --max-time 12 -H "Authorization: Bearer $KEY" \
    "$API/api/branches/main/realtime" | sed -u -n 's/^data: //p' >> "$H" ) &
STREAM=$!
sleep 4
pg pg-main "INSERT INTO public.ok_t VALUES (990001, 'after the crash', 'x')"
wait "$STREAM" 2>/dev/null
assert_eq "and a subscriber after the crash gets a working feed" \
  "$(have_in "$H" "e.get('type')=='change' and (e.get('identity') or {}).get('id')=='990001'")" "yes"

# ── 11. The neighbours: a continuous import under logical decoding ──────────
echo
echo "11. a continuous import still works, and is decodable"

# Branch containers are started with a command line for the first time by this
# feature, and a continuous import is the one thing that uses a branch for
# something other than queries: its apply worker has no client connection of
# its own, which is the reason canSuspend asks about replication at all.
IMG="$(sudo docker inspect -f '{{.Config.Image}}' pg-main)"
sudo docker rm -fv rtsrc >/dev/null 2>&1
"$S" branch delete rtimp >/dev/null 2>&1
sudo docker run -d --name rtsrc --network "$DB_NETWORK" -e POSTGRES_PASSWORD=srcpw \
  "$IMG" postgres -c wal_level=logical >/dev/null
# Over TCP, not the socket: the first start's temporary server answers there
# and then shuts down (see integration_test.sh §5b).
for i in $(seq 1 60); do sudo docker exec rtsrc pg_isready -h 127.0.0.1 -U postgres -q && break; sleep 1; done
sudo docker exec rtsrc psql -U postgres -q -c \
  "CREATE TABLE items(id int PRIMARY KEY, v text); INSERT INTO items VALUES (1,'a'),(2,'b'),(3,'c');" >/dev/null
"$S" import --from "postgresql://postgres:srcpw@rtsrc:5432/postgres" --continuous --as rtimp >/tmp/rt-import.log 2>&1
assert_eq "the initial copy lands" "$(pg pg-rtimp 'SELECT count(*) FROM items')" "3"
assert_eq "…on a branch running logical" "$(pg pg-rtimp 'SHOW wal_level')" "logical"
assert_eq "…with its subscription in place" "$(pg pg-rtimp 'SELECT count(*) FROM pg_subscription')" "1"
sudo docker exec rtsrc psql -U postgres -q -c "INSERT INTO items VALUES (4,'d')" >/dev/null
for i in $(seq 1 30); do [ "$(pg pg-rtimp 'SELECT count(*) FROM items')" = 4 ] && break; sleep 1; done
assert_eq "a later source change streams across" "$(pg pg-rtimp 'SELECT count(*) FROM items')" "4"

# And the imported table is readable by the role every gateway client is logged
# in as. This is why the cross-feature assertion below failed the first time:
# `prepareTarget` drops and recreates the target's public schema, which took
# the grants ledger.sql had made with it -- so an imported instance could be
# read by the superuser the import itself uses and by nobody else. Every test
# of the import had used that superuser, which is how it survived this long.
assert_eq "db_client can read what was imported" \
  "$(pg pg-rtimp "SELECT has_table_privilege('db_client','public.items','SELECT')")" "t"
assert_eq "…and reach the schema it is in" \
  "$(pg pg-rtimp "SELECT has_schema_privilege('db_client','public','USAGE')")" "t"

# `fox up` sweeps the feed's lost slots, and the import's subscription is not
# one of them: the sweep matches on the feed's own prefix, and this is the
# assertion that keeps it that way.
"$S" up >/dev/null 2>&1; sleep 2
assert_eq "\`up\` leaves the import's subscription alone" \
  "$(pg pg-rtimp 'SELECT count(*) FROM pg_subscription')" "1"

# Two logical features on one branch: rows arriving over replication are written
# to WAL by the apply worker like any other write, so they decode like any other
# change. Nothing about that is obvious from either feature on its own.
"$S" realtime enable items --branch rtimp >/dev/null 2>&1
I=/tmp/rt-imported.ndjson
: > "$I"
( curl -skN --max-time 20 -H "Authorization: Bearer $KEY" \
    "$API/api/branches/rtimp/realtime" | sed -u -n 's/^data: //p' >> "$I" ) &
STREAM=$!
sleep 6
sudo docker exec rtsrc psql -U postgres -q -c "INSERT INTO items VALUES (5,'e')" >/dev/null
for i in $(seq 1 20); do [ "$(pg pg-rtimp 'SELECT count(*) FROM items')" = 5 ] && break; sleep 1; done
wait "$STREAM" 2>/dev/null
assert_eq "a replicated-in row arrives on the change feed" \
  "$(have_in "$I" "e.get('type')=='change' and (e.get('identity') or {}).get('id')=='5'")" "yes"

"$S" realtime disable items --branch rtimp >/dev/null 2>&1
"$S" branch delete rtimp >/dev/null 2>&1
sudo docker rm -fv rtsrc >/dev/null 2>&1

# ── 12. The neighbours: backups, and a failover that keeps the feed ─────────
echo
echo "12. backups and HA under logical decoding"

BEFORE_B="$("$S" backup list 2>/dev/null | grep -c 'base_')"
"$S" backup create >/dev/null 2>&1
assert_eq "a base backup is taken with the feed on" \
  "$("$S" backup list 2>/dev/null | grep -c 'base_')" "$((BEFORE_B + 1))"
VERIFY="$("$S" backup verify 2>&1)"; VRC=$?
assert_eq "…and a restore from it is proved to work" "$VRC" "0"
# What it said, when it failed. The same reason `ha enable` below prints its
# log: a restore that refuses has one cause and the assertion carries none of
# it, and this one has failed once for a reason nobody could name afterwards.
[ "$VRC" = 0 ] || { echo "  (backup verify said:)"; sed 's/^/    /' <<<"$VERIFY" | tail -20; }
sudo docker rm -fv pg-restore >/dev/null 2>&1

# Kept, like the failback below: when a standby fails to build, every assertion
# in the rest of this section fails for that one reason and none of them says
# so. The first run of the slot-synchronisation assertions below reported
# fifteen failures across this section, all of them one base backup that had
# refused -- and the message saying why went to /dev/null from this line.
#
# The whole log, not a tail of it: pg_basebackup's own last line is "background
# process terminated unexpectedly", and the error that actually matters is what
# the background process said two lines earlier.
"$S" ha enable >/tmp/rt-ha-enable.log 2>&1 || {
  echo "  (ha enable failed:)"; sed 's/^/    /' /tmp/rt-ha-enable.log
}
sleep 3
assert_eq "a standby streams from a logical primary" \
  "$(pg pg-main "SELECT count(*) FROM pg_stat_replication WHERE state='streaming'")" "1"
# A standby is a primary in waiting, and its command line is fixed when its
# container is made. One built before `realtime setup` would come up after a
# failover unable to decode at all -- and RealtimeHAGuard then refuses the
# setup that would fix it until a failback, so the feed would be stuck off.
"$S" realtime teardown --yes >/tmp/rt-ha-teardown.log 2>&1
"$S" realtime setup --yes >/tmp/rt-ha-setup.log 2>&1
main_ready
# `realtime setup` restarts the standby by removing its container and making it
# again, so a failure there leaves no standby at all -- and says so only here.
case "$(cat /tmp/rt-ha-setup.log /tmp/rt-ha-teardown.log 2>/dev/null)" in
  *"kept its old settings"*) echo "  (the standby was not restarted: $(grep -h 'kept its old settings' /tmp/rt-ha-setup.log /tmp/rt-ha-teardown.log))";;
esac
assert_eq "the standby picks up a setup that happened after it" \
  "$(pg pg-standby 'SHOW wal_level')" "logical"

"$S" realtime enable ok_t >/dev/null 2>&1

# ---- A subscriber's position crosses the promotion. ------------------------
#
# Slot synchronisation needs four things true at once and fails by logging a
# warning nobody reads, so each one is asserted rather than assumed. Three are
# settings on the standby's command line, the slot among them -- deliberately
# not written by pg_basebackup -R, because a backup that streams through the
# slot fails outright when the slot is invalidated for falling behind. The
# fourth is in the data directory: the database name in primary_conninfo, which
# is why the base backup passes -d instead of -h and -U (those produce a
# conninfo with no database name at all, and the sync worker connects to a
# database).
assert_eq "the standby synchronises slots" \
  "$(pg pg-standby 'SHOW sync_replication_slots')" "on"
assert_eq "…and feeds its position back to the primary" \
  "$(pg pg-standby 'SHOW hot_standby_feedback')" "on"
assert_eq "…through its own physical slot, which is not one of the feed's" \
  "$(pg pg-main "SELECT count(*) FROM pg_replication_slots WHERE slot_name='fox_standby' AND slot_type='physical'")" "1"
assert_eq "…named in the recovery settings it was built with" \
  "$(pg pg-standby 'SHOW primary_slot_name')" "fox_standby"
assert_contains "…and a database to reach the primary's slots through" \
  "$(sudo docker exec pg-standby bash -c 'cat "$PGDATA/postgresql.auto.conf"' 2>/dev/null)" "dbname="

# A subscriber that stays attached while the standby copies its slot, which is
# the part of this that cannot be hurried.
#
# PostgreSQL refuses to copy a slot whose position is behind the standby's
# catalog horizon -- "Synchronization could lead to data loss, because the
# remote slot needs ... catalog xmin N, but the standby has ... catalog xmin
# N+1" -- and the horizon of an otherwise idle database sits exactly one
# transaction ahead of a slot nobody is consuming. So the copy completes only
# while changes are being consumed, and it never completes for a slot that was
# read once and abandoned. The first version of this waited six seconds with
# nobody attached, got `synced=true` on a slot that was still *temporary*, and
# promotion dropped it -- which is PostgreSQL being careful, not a fault.
#
# `synced` is therefore the wrong thing to wait for. The condition that means a
# position will survive a promotion is a copy that is no longer temporary and
# has a position of its own.
( curl -skN --max-time 90 -H "Authorization: Bearer $KEY" \
    "$API/api/branches/main/realtime" >/dev/null 2>&1 ) &
SUB=$!
assert_eq "the feed's slot is marked to survive a promotion" \
  "$(for _ in $(seq 1 10); do
       v="$(pg pg-main "SELECT failover FROM pg_replication_slots WHERE slot_name='fox_rt_main_stream'")"
       [ -n "$v" ] && { echo "$v"; break; }; sleep 1
     done)" "t"
READY=no
for i in $(seq 1 15); do
  pg pg-main "INSERT INTO public.ok_t VALUES (99005$i,'a change to consume','x')" >/dev/null
  sleep 4
  [ "$(pg pg-standby "SELECT count(*) FROM pg_replication_slots
        WHERE slot_name='fox_rt_main_stream' AND NOT temporary AND confirmed_flush_lsn IS NOT NULL")" = "1" ] \
    && { READY=yes; break; }
done
assert_eq "…and the standby holds a usable copy of it, not a temporary one" "$READY" "yes"
kill "$SUB" 2>/dev/null; wait 2>/dev/null
sleep 2
assert_eq "…at the position the subscriber left it" \
  "$(pg pg-standby "SELECT confirmed_flush_lsn FROM pg_replication_slots WHERE slot_name='fox_rt_main_stream'")" \
  "$(pg pg-main "SELECT confirmed_flush_lsn FROM pg_replication_slots WHERE slot_name='fox_rt_main_stream'")"

# The change nobody is listening to, written before the promotion.
#
# Delivering it *after* the promotion is the whole of this: the slot carried its
# position across, so the subscriber resumes from where it was. Without that the
# decoder would find no slot on the promoted standby, make a fresh one starting
# from "now", and this row would never be delivered to anyone -- the subscriber
# would be told to resync and would have to re-read the table to find it.
pg pg-main "INSERT INTO public.ok_t VALUES (990004, 'written before the failover', 'x')"
sleep 3

"$S" ha failover >/dev/null 2>&1; sleep 4
assert_eq "the promoted standby is the primary" "$(pg pg-standby 'SELECT pg_is_in_recovery()')" "f"
assert_eq "…and it is realtime-capable" "$(pg pg-standby 'SHOW wal_level')" "logical"
# Refused rather than attempted: teardown restarts the container now serving
# main, and would lower wal_level under a live feed. (`setup` is already on at
# this point and says "already set up" before it reaches the guard, which is
# right -- it changes nothing, so there is nothing to refuse. The guard itself
# is covered by TestRealtimeHAGuard.)
assert_contains "teardown is refused while failed over, and says what to run" \
  "$("$S" realtime teardown --yes 2>&1)" "ha failback"

# The feed on `main` now means the feed on the promoted standby, which is the
# situation RealtimeDSN resolves by address rather than by container name.
#
# The slot did come across, which it would not have before failover-aware slots
# -- so this capture proves two things at once: the change written before the
# promotion arrives from the position the slot carried over, and the feed goes
# on working for changes written after it.
J=/tmp/rt-failover.ndjson
: > "$J"
( curl -skN --max-time 25 -H "Authorization: Bearer $KEY" \
    "$API/api/branches/main/realtime" | sed -u -n 's/^data: //p' >> "$J" ) &
STREAM=$!
sleep 8
pg pg-standby "INSERT INTO public.ok_t VALUES (990002, 'after the failover', 'x')"
wait "$STREAM" 2>/dev/null
assert_eq "the feed follows main onto the promoted standby" \
  "$(have_in "$J" "e.get('type')=='change' and (e.get('identity') or {}).get('id')=='990002'")" "yes"
# The discriminating one. This row was written while nobody was attached, on a
# primary that no longer exists; it can only arrive from a position that crossed
# the promotion.
assert_eq "…and a subscriber's position survives the promotion" \
  "$(have_in "$J" "e.get('type')=='change' and (e.get('identity') or {}).get('id')=='990004'")" "yes"

"$S" ha failback >/tmp/rt-failback.log 2>&1
assert_eq "failback puts main back" "$(pg pg-main 'SELECT pg_is_in_recovery()')" "f"
assert_eq "…still logical" "$(pg pg-main 'SHOW wal_level')" "logical"
assert_eq "…and keeps the write made on the standby" \
  "$(pg pg-main "SELECT count(*) FROM public.ok_t WHERE id=990002")" "1"
K=/tmp/rt-failedback.ndjson
: > "$K"
( curl -skN --max-time 20 -H "Authorization: Bearer $KEY" \
    "$API/api/branches/main/realtime" | sed -u -n 's/^data: //p' >> "$K" ) &
STREAM=$!
sleep 6
pg pg-main "INSERT INTO public.ok_t VALUES (990003, 'after the failback', 'x')"
wait "$STREAM" 2>/dev/null
assert_eq "and the feed comes back with it" \
  "$(have_in "$K" "e.get('type')=='change' and (e.get('identity') or {}).get('id')=='990003'")" "yes"
"$S" ha disable >/dev/null 2>&1


# ── 13. Readiness: what can stream, and what it takes ───────────────────────
echo
echo "13. doctor and prepare, against a real catalog"

# Back to a working feed for this section.
"$S" up >/dev/null 2>&1
"$S" realtime teardown --yes >/dev/null 2>&1
"$S" realtime setup --yes >/dev/null 2>&1
main_ready

ddl pg-main 'DROP TABLE IF EXISTS public.rdy_grant, public.rdy_uix, public.rdy_nokey CASCADE' >/dev/null
ddl pg-main 'DROP SCHEMA IF EXISTS rdyapp CASCADE' >/dev/null

# One table per rung of the ladder.
pg pg-main 'CREATE TABLE public.rdy_grant (id bigint PRIMARY KEY, v text)'
pg pg-main 'REVOKE SELECT ON public.rdy_grant FROM db_client'
# No primary key, but a unique NOT NULL index: the rung that costs what a key
# costs. If this one falls through to FULL the whole cost argument is lost.
pg pg-main 'CREATE TABLE public.rdy_uix (ref text NOT NULL, v text)'
pg pg-main 'CREATE UNIQUE INDEX ix_rdy_uix_ref ON public.rdy_uix (ref)'
# Nothing unique at all: the only table that has to pay.
pg pg-main 'CREATE TABLE public.rdy_nokey (a int, b text)'
# An application schema, which the old public-only rule refused outright.
pg pg-main 'CREATE SCHEMA rdyapp'
pg pg-main 'CREATE TABLE rdyapp.t (id bigint PRIMARY KEY, v text)'

DOC="$("$S" realtime doctor 2>&1)"
assert_contains "doctor lists an application table" "$DOC" "public.rdy_uix"
assert_contains "…and one in the application's own schema" "$DOC" "rdyapp.t"
# The rule that protects the Blackbox, seen from the outside.
assert_missing "…and never the Blackbox" "$DOC" "bb.schema_ledger"
assert_contains "…while saying how many it hid" "$DOC" "system tables not listed"

# A dry run has to change nothing. This is the assertion that makes --yes
# meaningful; without it "dry run" is a label on the same behaviour.
BEFORE="$(pg pg-main "SELECT has_table_privilege('db_client','public.rdy_grant','SELECT')")"
PREP="$("$S" realtime prepare rdy_grant 2>&1)"
assert_contains "prepare names the exact statement" "$PREP" "GRANT SELECT ON public.rdy_grant TO db_client"
assert_contains "…and says nothing was changed" "$PREP" "Nothing was changed"
assert_eq "…and nothing was" \
  "$(pg pg-main "SELECT has_table_privilege('db_client','public.rdy_grant','SELECT')")" "$BEFORE"

"$S" realtime prepare rdy_grant --yes >/dev/null 2>&1
assert_eq "with --yes the grant is made" \
  "$(pg pg-main "SELECT has_table_privilege('db_client','public.rdy_grant','SELECT')")" "t"

# The rung that matters. A unique index must be used instead of FULL, and the
# table must end at relreplident 'i' rather than 'f'.
PREP="$("$S" realtime prepare rdy_uix 2>&1)"
assert_contains "a unique index is offered before FULL" "$PREP" "REPLICA IDENTITY USING INDEX"
assert_missing "…and FULL is not mentioned at all" "$PREP" "REPLICA IDENTITY FULL"
"$S" realtime prepare rdy_uix --yes >/dev/null 2>&1
assert_eq "…and the table ends at index identity, not full" \
  "$(pg pg-main "SELECT relreplident FROM pg_class WHERE relname='rdy_uix'")" "i"

# A table outside public needs the schema grant as well, which a table grant
# alone does not give — has_table_privilege answers about the table's own ACL
# and says nothing about reaching it. Checked before `prepare --all`, which
# would otherwise have fixed it: a free fix on another schema is exactly what
# --all is for, and asserting afterwards tests nothing.
PREP="$("$S" realtime prepare rdyapp.t 2>&1)"
assert_contains "a table outside public needs schema usage" "$PREP" "GRANT USAGE ON SCHEMA"
assert_eq "…and db_client cannot read it until that is granted" \
  "$(pgx pg-main "SET ROLE db_client; SELECT count(*) FROM rdyapp.t" | grep -c 'permission denied')" "1"

# The expensive rung: offered with a measured cost, and never applied in bulk.
PREP="$("$S" realtime prepare rdy_nokey 2>&1)"
assert_contains "a table with nothing unique is offered FULL" "$PREP" "REPLICA IDENTITY FULL"
assert_contains "…with the cost stated" "$PREP" "cost:"
"$S" realtime prepare --all --yes >/dev/null 2>&1
assert_eq "\`prepare --all\` leaves the costly one alone" \
  "$(pg pg-main "SELECT relreplident FROM pg_class WHERE relname='rdy_nokey'")" "d"
assert_contains "…and says which it skipped" "$("$S" realtime prepare --all 2>&1)" "rdy_nokey"

# …while the free fix on the other schema was applied, which is the other half
# of what `--all` promises: everything cheap, nothing costly.
assert_eq "\`prepare --all\` did make the free fix on another schema" \
  "$(pg pg-main "SET ROLE db_client; SELECT count(*) FROM rdyapp.t" 2>&1 | tail -1)" "0"

# End to end: a prepared table enables and streams.
assert_contains "a prepared table enables" "$("$S" realtime enable rdy_uix 2>&1)" "Streaming"
R=/tmp/rt-ready.ndjson
: > "$R"
( curl -skN --max-time 14 -H "Authorization: Bearer $KEY" \
    "$API/api/branches/main/realtime" | sed -u -n 's/^data: //p' >> "$R" ) &
STREAM=$!
sleep 4
pg pg-main "INSERT INTO public.rdy_uix VALUES ('r1','one')"
pg pg-main "UPDATE public.rdy_uix SET v='two' WHERE ref='r1'"
wait "$STREAM" 2>/dev/null
assert_eq "…and an update on it streams with its index identity" \
  "$(have_in "$R" "e.get('action')=='update' and (e.get('identity') or {}).get('ref')=='r1'")" "yes"

# The changes prepare made are in the Blackbox, attributed, like any other DDL.
assert_eq "prepare's statements are recorded in the Blackbox" \
  "$(pg pg-main "SELECT count(*) > 0 FROM bb.schema_ledger WHERE statement ILIKE '%REPLICA IDENTITY USING INDEX%'")" "t"

"$S" realtime disable rdy_uix >/dev/null 2>&1
ddl pg-main 'DROP TABLE IF EXISTS public.rdy_grant, public.rdy_uix, public.rdy_nokey CASCADE' >/dev/null
ddl pg-main 'DROP SCHEMA IF EXISTS rdyapp CASCADE' >/dev/null

# ── 14. The front door: /realtime/v1, and a key that only streams ───────────
echo
echo "14. the front door"
# Stage 2 of Realtime Fox. Until now a subscriber reached the feed with a
# branch-scoped gateway key, defended as a strict subset: that key already
# opened all SQL on the branch, so a read-only feed of tables somebody had
# explicitly enabled widened nothing. True, and still a poor trade -- an
# application that only wants to know when a row changed had to hold a
# credential that could also read every table and drop them.
#
# So this section's central assertion is a negative one: a realtime key is
# refused at the Gateway. Everything else here is ergonomics; that one is the
# security claim, and it is the only place a real connection can prove it.

# The connection string, with no key in it -- what goes in documentation or a
# deployment template.
URL="$("$S" realtime url main 2>&1 | head -1)"
assert_contains "\`realtime url\` prints a connection string" "$URL" "fox-realtime://"
assert_contains "…naming the branch" "$URL" "/main"
assert_missing  "…and carrying no secret" "$URL" "rtk_"

# A key, shown once, inside a DSN an application can use as-is.
CREATE="$("$S" realtime key create main --name ci 2>&1)"
RTK="$(printf '%s' "$CREATE" | grep -o 'rtk_[A-Za-z0-9_-]*' | head -1)"
assert_eq "\`key create\` mints a realtime key" "$([ -n "$RTK" ] && echo yes)" "yes"
assert_contains "…printed as a connection string" "$CREATE" "fox-realtime://$RTK@"
assert_contains "…said to be shown only once" "$CREATE" "only time"
# The refusals are told to whoever holds the key, not just to the test suite:
# a credential whose limits are undocumented gets used outside them.
assert_contains "…and what it cannot do" "$CREATE" "not SQL through the Gateway"
RTID="$(printf '%s' "$CREATE" | sed -n 's/^Realtime key \([A-Za-z0-9_-]*\) .*/\1/p' | head -1)"

# ---- The whole point: this key does not open SQL. --------------------------
nohup "$S" gateway --addr :6505 --idle 10m >/tmp/rt-door-gateway.log 2>&1 &
DOORGW=$!
sleep 3
GWOUT="$(PGPASSWORD="$RTK" psql "postgresql://dbadmin@127.0.0.1:6505/main" -tAc 'SELECT 1' 2>&1)"
assert_contains "a realtime key is refused at the Gateway" "$GWOUT" "realtime key"
assert_missing  "…and runs no SQL at all" "$GWOUT" "1 row"
# Said in a way that points somewhere, rather than just failing.
assert_contains "…naming what to use instead" "$GWOUT" "key_"
# An ordinary account key still opens SQL through the same gateway on the same
# connection: the refusal is by kind, not a gateway that stopped working.
assert_eq "an account key still opens SQL there" \
  "$(PGPASSWORD="$KEY" psql "postgresql://dbadmin@127.0.0.1:6505/main" -tAc 'SELECT 1' 2>/dev/null)" "1"
kill "$DOORGW" >/dev/null 2>&1; wait "$DOORGW" 2>/dev/null
sudo pkill -f "gateway --addr :6505" >/dev/null 2>&1

# ---- Nor the control plane. ------------------------------------------------
for P in /api/status /api/branches /api/license; do
  CODE="$(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $RTK" "$API$P")"
  assert_eq "a realtime key is refused at $P" "$CODE" "401"
done

# ---- Nor the MCP server, which runs SQL as the key's account. ---------------
MCPINIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
MCPOUT="$(printf '%s\n' "$MCPINIT" | env FOX_API_KEY="$RTK" timeout 30 "$S" mcp 2>&1)"; MCPRC=$?
assert_eq "a realtime key is refused by the MCP server, which does not start; an account key still starts it" \
  "$([ "$MCPRC" -ne 0 ] && echo refused)|$(grep -c 'realtime key' <<<"$MCPOUT")|$(grep -c '"result"' <<<"$MCPOUT")|$(printf '%s\n' "$MCPINIT" | env FOX_API_KEY="$KEY" timeout 30 "$S" mcp 2>/dev/null | grep -c '"result"')" \
  "refused|1|0|1"

# ---- What it can do: the three routes behind the front door. ---------------
HELLO="$(curl -sk -H "Authorization: Bearer $RTK" "$API/realtime/v1/branches/main/hello")"
assert_contains "hello confirms the branch" "$HELLO" '"branch":"main"'
assert_contains "…and the feed is set up" "$HELLO" '"realtime":"ok"'

# The feed itself, on the new route, with the new kind of key.
#
# On a table of this section's own. The first version read public.ok_t, enabled
# back in section 4 -- but by here no publication survives sections 10 to 13, so
# the stream delivered a replayed rdy_uix change from the slot's backlog and the
# assertion failed for a reason that had nothing to do with the front door. The
# same trap the teardown section already carries a note about.
ddl pg-main 'DROP TABLE IF EXISTS public.door_t CASCADE' >/dev/null
pg pg-main 'CREATE TABLE public.door_t (id bigint PRIMARY KEY, note text)' >/dev/null
pg pg-main 'GRANT SELECT ON public.door_t TO db_client' >/dev/null
"$S" realtime enable door_t >/dev/null 2>&1
assert_eq "the section's own table is published" \
  "$(pg pg-main "SELECT count(*) FROM pg_publication_tables WHERE tablename='door_t'")" "1"

TABLES="$(curl -sk -H "Authorization: Bearer $RTK" "$API/realtime/v1/branches/main/tables")"
assert_contains "tables answers over the front door" "$TABLES" '"tables"'
# Stage 1's verdicts, over HTTP: the same ladder the CLI prints. Asserted as a
# non-empty status rather than the presence of the key -- the first version of
# this check looked for '"status"' and passed while every value on the wire was
# the empty string, which is how Assess's unnamed result went unnoticed.
assert_missing  "…with a readiness status that is not empty" "$TABLES" '"status":""'
# Never the Blackbox. An application holds this key; the names, row counts and
# column shapes of bb are the hash-chained ledger's, and none of its business.
assert_missing  "…and never the Blackbox" "$TABLES" '"schema":"bb"'
assert_missing  "…nor a Postgres catalog" "$TABLES" '"schema":"pg_catalog"'
# Withheld rather than silently absent: "nothing else is here" and "tables are
# here and you may not have them" are different answers.
assert_contains "…saying how many it withheld" "$TABLES" '"withheld":'
# And this branch's own table is in it, streaming, which is what makes the
# assertions above mean something: an empty list would satisfy every one of
# them. Earlier sections drop most of their tables, so the list is only
# reliably non-empty once this section has made one.
assert_contains "…listing this section's table" "$TABLES" '"name":"door_t"'
assert_contains "…as streaming" "$TABLES" '"status":"streaming"'

D=/tmp/rt-door-feed.ndjson
: > "$D"
# --max-time and `wait`, never kill. `kill` ends the subshell and leaves curl
# attached to the stream, which holds the replication slot open -- the suite
# already learned this at section 4, and ignoring that note here cost two runs:
# teardown refused, correctly, because a subscriber was still attached.
( curl -skN --max-time 18 -H "Authorization: Bearer $RTK" \
    "$API/realtime/v1/branches/main/stream" | sed -u -n 's/^data: //p' >> "$D" ) &
DOORSTREAM=$!
sleep 4
pg pg-main "INSERT INTO public.door_t VALUES (940, 'door')" >/dev/null
wait "$DOORSTREAM" 2>/dev/null
assert_contains "the feed streams on /realtime/v1" "$(cat "$D")" '"type":"change"'
assert_contains "…carrying the row that changed" "$(cat "$D")" '"door"'
assert_contains "…from the table this section enabled" "$(cat "$D")" 'public.door_t'

# ---- And nowhere else. -----------------------------------------------------
"$S" branch create rtdoorother >/dev/null 2>&1
for R in hello tables stream; do
  CODE="$(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $RTK" \
    "$API/realtime/v1/branches/rtdoorother/$R")"
  # 401: this key is not authenticated for that branch at all, so the question
  # of whether the branch exists never arises.
  assert_eq "a key for main cannot reach another branch's $R" "$CODE" "401"
done
# A key in the query string is not a credential. A URL reaches access logs,
# browser history and Referer, so accepting one there would turn every
# subscriber's URL into a disclosed secret.
CODE="$(curl -sk -o /dev/null -w '%{http_code}' "$API/realtime/v1/branches/main/stream?key=$RTK")"
assert_eq "a key in the query string does not authenticate" "$CODE" "401"
CODE="$(curl -sk -o /dev/null -w '%{http_code}' "$API/realtime/v1/branches/main/stream?access_token=$RTK")"
assert_eq "…nor as access_token" "$CODE" "401"

# ---- Listing, revoking, and the audit trail. ------------------------------
assert_contains "\`key ls\` shows it" "$("$S" realtime key ls main 2>&1)" "$RTID"
assert_missing  "…without the secret" "$("$S" realtime key ls main 2>&1)" "$RTK"
assert_contains "it is recorded in the security log" \
  "$("$S" audit --limit 200 2>&1 | grep realtime.key_created | tail -1)" "realtime.key_created"

"$S" realtime key revoke "$RTID" >/dev/null 2>&1
CODE="$(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $RTK" \
  "$API/realtime/v1/branches/main/hello")"
assert_eq "a revoked key is refused" "$CODE" "401"
assert_contains "…and the revocation is recorded" \
  "$("$S" audit --limit 200 2>&1 | grep realtime.key_revoked | tail -1)" "realtime.key_revoked"

# ---- The old door still opens. --------------------------------------------
# This is the additive claim, and the only assertion here that protects
# somebody already running: /api/branches/{name}/realtime is unchanged.
O=/tmp/rt-door-old.ndjson
: > "$O"
( curl -skN --max-time 18 -H "Authorization: Bearer $KEY" \
    "$API/api/branches/main/realtime" | sed -u -n 's/^data: //p' >> "$O" ) &
OLDSTREAM=$!
sleep 4
pg pg-main "INSERT INTO public.door_t VALUES (941, 'oldroute')" >/dev/null
wait "$OLDSTREAM" 2>/dev/null
assert_contains "the original route still streams" "$(cat "$O")" '"oldroute"'

"$S" realtime disable door_t >/dev/null 2>&1
ddl pg-main 'DROP TABLE IF EXISTS public.door_t CASCADE' >/dev/null

# Wait for the slot to go idle before the next section tears the feed down.
#
# This section is the first to stream `main` immediately before teardown --
# sections 9 and 10 stream rtfeed -- and Postgres keeps a slot marked active for
# a few seconds after the subscriber's connection drops. Teardown then refuses,
# correctly: it will not lower wal_level while a logical slot is attached,
# because Postgres would not start again. A blind sleep raced that; this waits
# for the condition the engine actually requires, and the refusal itself is
# proved in section 8.
for i in $(seq 1 30); do
  [ "$(pg pg-main "SELECT count(*) FROM pg_replication_slots WHERE slot_name LIKE 'fox_rt_%' AND active")" = "0" ] && break
  sleep 1
done
assert_eq "the slot goes idle once the last subscriber leaves" \
  "$(pg pg-main "SELECT count(*) FROM pg_replication_slots WHERE slot_name LIKE 'fox_rt_%' AND active")" "0"

"$S" branch delete rtdoorother >/dev/null 2>&1

# ── 15. What staying warm costs, measured ───────────────────────────────────
echo
echo "15. the meter"
# The feed keeps a branch warm on purpose -- a subscribed branch is never
# suspended, because a cold start defeats the point of realtime. That is the
# right trade and it is not a free one, so this section proves the bill is
# legible: how long it has been warm, what work went through it, and what the
# bookmarks hold.
#
# Only a live database can check most of this. The subtraction's awkward cases
# (a statistics reset, a counter that rewound, a suspension mid-period) are
# table-tested in enterprise/realtime/activity_test.go, because reproducing a
# statistics reset here would tell us less and cost a restart.

ddl pg-main 'DROP TABLE IF EXISTS public.meter_t CASCADE' >/dev/null
pg pg-main 'CREATE TABLE public.meter_t (id bigint PRIMARY KEY, note text)' >/dev/null
pg pg-main 'GRANT SELECT ON public.meter_t TO db_client' >/dev/null
"$S" realtime enable meter_t >/dev/null 2>&1

# Warm for how long, read from the container rather than from anything we wrote
# down: it is the truth, and it survives the control plane restarting.
ACT="$("$S" realtime activity main 2>&1)"
assert_contains "activity says the branch is warm" "$ACT" "Warm for"
assert_contains "…and how many tables stream" "$ACT" "table(s) streaming"
# Transactions, said as transactions. Without pg_stat_statements -- not loaded,
# and loading it costs a restart -- that is what Postgres counts, and "queries"
# would be a word that is not true about a number somebody may bill from.
assert_missing  "…and never calls them queries" "$ACT" "queries"

# One reading cannot be subtracted from itself, and a branch with no readings
# at all says so rather than inventing a rate.
#
# Asserted on a branch the meter does not sample -- it reads only branches with
# a published table or a feed slot -- because `activity` takes a reading each
# time it runs, so by the second invocation on main there are two. The first
# version asserted this on main's second call and failed for that reason.
"$S" branch create rtnometer >/dev/null 2>&1
FIRST="$("$S" realtime activity rtnometer --window 2m 2>&1)"
assert_contains "a branch with no readings reports no rate, and says why" "$FIRST" "not enough readings"
assert_missing  "…and invents no per-day figure" "$FIRST" "/day"
"$S" branch delete rtnometer >/dev/null 2>&1

# Do some work, take a second reading, and the period becomes measurable. The
# command takes a reading each time it runs, which is what makes this possible
# without waiting for the meter's timer.
# Two minutes wide, deliberately: earlier sections stop and start containers,
# and Postgres discards its statistics on an unclean shutdown, so a wider window
# spans a restart and the report then measures only the part after it.
pg pg-main "INSERT INTO public.meter_t SELECT g, 'x' FROM generate_series(1, 50) g" >/dev/null
for i in $(seq 1 20); do pg pg-main "SELECT count(*) FROM public.meter_t" >/dev/null; done
sleep 2
SECOND="$("$S" realtime activity main --window 2m 2>&1)"
assert_contains "two readings give a measured period" "$SECOND" "transactions"
assert_contains "…with a per-day rate" "$SECOND" "/day"
assert_contains "…over a stated window" "$SECOND" "over the last"
# The work really is counted: the inserts and selects above are more than zero.
COUNTED="$(printf '%s' "$SECOND" | sed -n 's/.*  \([0-9][0-9]*\) transactions.*/\1/p' | head -1)"
assert_eq "…and the count is not zero" "$([ "${COUNTED:-0}" -gt 0 ] && echo yes)" "yes"

# A subscriber attached is the expensive state, and the report says so while it
# is happening.
M=/tmp/rt-meter-feed.ndjson
: > "$M"
( curl -skN --max-time 20 -H "Authorization: Bearer $KEY" \
    "$API/api/branches/main/realtime" | sed -u -n 's/^data: //p' >> "$M" ) &
METERSTREAM=$!
sleep 5
LIVE="$("$S" realtime activity main 2>&1)"
assert_contains "a subscriber shows in the report" "$LIVE" "subscribers attached"
# The cap beside the count, so "1" reads as "1 of 8" rather than as a number
# with no scale. 8 is the default; this suite does not override it here.
assert_contains "…with the cap alongside the count" "$LIVE" "of 8 subscribers"
# And the bookmark it holds, with the room left before Postgres drops it.
assert_contains "the bookmark's slot is listed" "$LIVE" "fox_rt_main_stream"
assert_contains "…with what it is holding" "$LIVE" "holding"
assert_contains "…and how much room is left" "$LIVE" "before it is dropped"
wait "$METERSTREAM" 2>/dev/null

# The API says the same thing, so the console and the CLI cannot disagree.
AJSON="$(curl -sk -H "Authorization: Bearer $KEY" "$API/api/branches/main/realtime/activity?window=2m")"
assert_contains "the activity endpoint answers" "$AJSON" '"activity"'
assert_contains "…with the cost sentence" "$AJSON" '"cost"'
assert_contains "…the warm flag" "$AJSON" '"warm":true'
assert_contains "…the subscriber cap" "$AJSON" '"max_subscribers"'
assert_contains "…and a measured section" "$AJSON" '"transactions"'
# A window that is not a duration is refused rather than defaulted: a report
# over a period nobody asked for is worse than an error.
CODE="$(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" \
  "$API/api/branches/main/realtime/activity?window=soon")"
assert_eq "a nonsense window is refused" "$CODE" "400"
# And a bad resume position on the stream itself, as a status code rather than
# as an error object inside a response that already said 200. That was the
# shape of the bug this section found in the subscriber cap, and the ?since=
# check had it too.
SCODE="$(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" \
  "$API/api/branches/main/realtime?since=not-a-log-position")"
assert_eq "a bad resume position is 400, not a 200 with an error in it" "$SCODE" "400"

# The cap. Eight by default; one here, so the second stream is refused with the
# number rather than accepted until something runs out.
#
# The restart carries the setting because `fox start` launches the servers with
# exec.Command and no Env, which inherits this shell's environment.
FOX_REALTIME_MAX_SUBSCRIBERS=1 "$S" stop >/dev/null 2>&1
FOX_REALTIME_MAX_SUBSCRIBERS=1 "$S" start >/dev/null 2>&1
for _ in $(seq 60); do curl -sk "$API/api/status" >/dev/null 2>&1 && break; sleep 1; done
C=/tmp/rt-cap-first.ndjson
: > "$C"
( curl -skN --max-time 30 -H "Authorization: Bearer $KEY" \
    "$API/api/branches/main/realtime" | sed -u -n 's/^data: //p' >> "$C" ) &
CAPSTREAM=$!
# Wait for proof that the first subscriber is attached, rather than sleeping and
# hoping. The first version slept six seconds and probed: the probe arrived
# before the decoder had attached, so it was itself admitted as subscriber one
# and answered 200 -- and the check that followed it then passed, which is how
# a race reads as a contradiction.
for i in $(seq 1 30); do
  [ "$(pg pg-main "SELECT count(*) FROM pg_replication_slots WHERE slot_name LIKE 'fox_rt_%' AND active")" = "1" ] && break
  sleep 1
done
assert_eq "the first subscriber is attached" \
  "$(pg pg-main "SELECT count(*) FROM pg_replication_slots WHERE slot_name LIKE 'fox_rt_%' AND active")" "1"
CAPBODY="$(curl -sk -w '\n%{http_code}' -H "Authorization: Bearer $KEY" "$API/api/branches/main/realtime")"
assert_eq "a second subscriber is refused at a cap of one" "$(printf '%s' "$CAPBODY" | tail -1)" "429"
assert_contains "…naming the count" "$CAPBODY" "already serving 1"
assert_contains "…and how to raise it" "$CAPBODY" "MAX_SUBSCRIBERS"
wait "$CAPSTREAM" 2>/dev/null
# A place frees up when a subscriber leaves: the cap is concurrent streams, not
# a quota on how many a branch may ever serve.
for i in $(seq 1 30); do
  [ "$(pg pg-main "SELECT count(*) FROM pg_replication_slots WHERE slot_name LIKE 'fox_rt_%' AND active")" = "0" ] && break
  sleep 1
done
# A streaming response answers 200 and then runs until --max-time cuts it off,
# so the code is what matters here and the timeout is expected.
AGAINCODE="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 8 -H "Authorization: Bearer $KEY" \
  "$API/api/branches/main/realtime")"
assert_eq "a place frees up once the stream ends" "$AGAINCODE" "200"

# Back to the default cap for whatever runs next.
"$S" stop >/dev/null 2>&1
"$S" start >/dev/null 2>&1
for _ in $(seq 60); do curl -sk "$API/api/status" >/dev/null 2>&1 && break; sleep 1; done

"$S" realtime disable meter_t >/dev/null 2>&1
ddl pg-main 'DROP TABLE IF EXISTS public.meter_t CASCADE' >/dev/null
for i in $(seq 1 30); do
  [ "$(pg pg-main "SELECT count(*) FROM pg_replication_slots WHERE slot_name LIKE 'fox_rt_%' AND active")" = "0" ] && break
  sleep 1
done

# ── 16. Transaction framing ─────────────────────────────────────────────────
echo
echo "16. transaction framing"
# The case this exists for: an application moves money between two rows in one
# transaction. Without frames a subscriber sees two independent changes and
# cannot tell they belong together, so anything it derives from the feed passes
# through a state where one side moved and the other had not.
#
# The sequences are unit-tested against a parsed message stream. What only a
# real WAL can show is that Postgres actually groups the changes this way, that
# the boundary is the same on every change in a transaction, and that an
# unframed subscriber is unaffected.

ddl pg-main 'DROP TABLE IF EXISTS public.tx_t CASCADE' >/dev/null
pg pg-main 'CREATE TABLE public.tx_t (id bigint PRIMARY KEY, balance bigint)' >/dev/null
pg pg-main 'GRANT SELECT ON public.tx_t TO db_client' >/dev/null
"$S" realtime enable tx_t >/dev/null 2>&1
pg pg-main "INSERT INTO public.tx_t VALUES (1, 100), (2, 100)" >/dev/null

# A framed subscriber, and the transfer it is watching for.
TXF=/tmp/rt-tx-framed.ndjson
: > "$TXF"
( curl -skN --max-time 20 -H "Authorization: Bearer $KEY" \
    "$API/api/branches/main/realtime?transactions=1" | sed -u -n 's/^data: //p' >> "$TXF" ) &
TXSTREAM=$!
sleep 4
# One transaction, two rows. This is the whole point.
pg pg-main "BEGIN; UPDATE public.tx_t SET balance = balance - 10 WHERE id = 1; UPDATE public.tx_t SET balance = balance + 10 WHERE id = 2; COMMIT;" >/dev/null
wait "$TXSTREAM" 2>/dev/null

assert_eq "a begin frame arrives" "$(have_in "$TXF" "e.get('type')=='begin'")" "yes"
assert_eq "a commit frame arrives" "$(have_in "$TXF" "e.get('type')=='commit'")" "yes"
# A commit carries a count, so a subscriber can tell a frame it received whole
# from one it did not. Only that it is present and positive here — a commit
# event names no table, so this cannot be tied to one transaction; the exact
# count for the transfer is checked in the frame assertion below.
assert_eq "a commit carries a change count" \
  "$(have_in "$TXF" "e.get('type')=='commit' and e.get('changes',0)>0")" "yes"
# Every change carries the transaction it belongs to.
assert_eq "changes carry an xid" "$(have_in "$TXF" "e.get('type')=='change' and e.get('xid',0)>0")" "yes"
# And its own record position, which is a different number from the boundary.
assert_eq "changes carry their own log position" \
  "$(have_in "$TXF" "e.get('type')=='change' and e.get('lsn') and e.get('lsn')!=e.get('commit_lsn')")" "yes"

# The property the whole feature rests on: both halves of the transfer share one
# boundary, and it is the boundary the commit announced. Checked across events
# rather than within one, which have_in cannot do.
#
# The frame is selected by table, not by being first in the capture. A durable
# slot replays what it retained, so the first frame here was section 15's
# 50-row insert -- one xid, one boundary, 50 changes, which is framing working
# and not the transfer this section wrote.
FRAMING="$(python3 - "$TXF" <<'PYEOF' 2>/dev/null
import json, sys

frames, cur = [], None
for line in open(sys.argv[1]):
    line = line.strip()
    if not line:
        continue
    try:
        e = json.loads(line)
    except Exception:
        continue
    t = e.get("type")
    if t == "begin":
        cur = {"begin": e, "changes": []}
    elif t == "change" and cur is not None:
        cur["changes"].append(e)
    elif t == "commit" and cur is not None:
        cur["commit"] = e
        frames.append(cur)
        cur = None

# The transfer: a frame whose changes are all updates to public.tx_t.
want = [
    f for f in frames
    if f["changes"]
    and all(c.get("table") == "public.tx_t" and c.get("action") == "update" for c in f["changes"])
]
if not want:
    print("no-frame")
    sys.exit()
f = want[-1]
b, c, changes = f["begin"], f["commit"], f["changes"]
if len(changes) != 2:
    print("wrong-count:%d" % len(changes))
    sys.exit()
xids = {b.get("xid"), c.get("xid")} | {ch.get("xid") for ch in changes}
lsns = {b.get("commit_lsn"), c.get("commit_lsn")} | {ch.get("commit_lsn") for ch in changes}
ids = sorted(str((ch.get("identity") or {}).get("id")) for ch in changes)
problems = []
if len(xids) != 1:
    problems.append("xids=%s" % sorted(map(str, xids)))
if len(lsns) != 1:
    problems.append("boundaries=%s" % sorted(map(str, lsns)))
if ids != ["1", "2"]:
    problems.append("rows=%s" % ids)
if c.get("changes") != 2:
    problems.append("commit-count=%s" % c.get("changes"))
print("ok" if not problems else ";".join(problems))
PYEOF
)"
assert_eq "both halves of one transaction share its xid and boundary" "$FRAMING" "ok"

# An unframed subscriber sees exactly what it always did. One decoder serves
# every subscriber of a branch, so the frames are produced either way and
# dropped per subscriber -- this is the assertion that the dropping works.
TXU=/tmp/rt-tx-unframed.ndjson
: > "$TXU"
( curl -skN --max-time 18 -H "Authorization: Bearer $KEY" \
    "$API/api/branches/main/realtime" | sed -u -n 's/^data: //p' >> "$TXU" ) &
TXU_PID=$!
sleep 4
pg pg-main "BEGIN; UPDATE public.tx_t SET balance = balance + 1 WHERE id = 1; COMMIT;" >/dev/null
wait "$TXU_PID" 2>/dev/null
assert_eq "an unframed subscriber still receives the change" \
  "$(have_in "$TXU" "e.get('type')=='change'")" "yes"
assert_missing "…and no begin frame" "$(cat "$TXU")" '"type":"begin"'
assert_missing "…and no commit frame" "$(cat "$TXU")" '"type":"commit"'
# It still gets a usable resume position, which is now the transaction's.
assert_eq "…and still a resume position" \
  "$(have_in "$TXU" "e.get('type')=='change' and e.get('commit_lsn')")" "yes"

# A value nobody recognises is refused rather than read as "no": a subscriber
# that asked for frames and silently did not get them would apply a transaction
# in pieces and never learn why.
CODE="$(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $KEY" \
  "$API/api/branches/main/realtime?transactions=yes")"
assert_eq "transactions=yes is refused, not assumed" "$CODE" "400"

"$S" realtime disable tx_t >/dev/null 2>&1
ddl pg-main 'DROP TABLE IF EXISTS public.tx_t CASCADE' >/dev/null
for i in $(seq 1 30); do
  [ "$(pg pg-main "SELECT count(*) FROM pg_replication_slots WHERE slot_name LIKE 'fox_rt_%' AND active")" = "0" ] && break
  sleep 1
done

# ── 16b. An India-only table and realtime (review A4) ───────────────────────
echo
echo "16b. an India-only table is not streamed unless realtime is recorded in India"
# Rule 13(4): data the Government says stays in India. FoxByte does not know
# where realtime's subscribers are, so an admin records it; until it is IN, a
# table marked India-only is refused, and recording it abroad, or marking a
# table already streamed, takes the table out of the feed at once.
IOOFF() {
  "$S" realtime disable io_t >/dev/null 2>&1
  "$S" dpdp india-only public.io_t --off --reason "16b cleanup" >/dev/null 2>&1
  "$S" dpdp transfers country realtime none --reason "16b cleanup" >/dev/null 2>&1
  ddl pg-main 'DROP TABLE IF EXISTS public.io_t CASCADE' >/dev/null
}
IOOFF
pg pg-main 'CREATE TABLE public.io_t (id bigint PRIMARY KEY, pan text)' >/dev/null
pg pg-main 'GRANT SELECT ON public.io_t TO db_client' >/dev/null
iopub() { pg pg-main "SELECT count(*) FROM pg_publication_tables WHERE schemaname='public' AND tablename='io_t'"; }
assert_contains "the transfers map lists realtime as a place, with no country" \
  "$("$S" dpdp transfers 2>&1 | grep '^realtime')" "none"
assert_contains "a table marked India-only says realtime refuses it" \
  "$("$S" dpdp india-only public.io_t --reason 'Rule 13(4), 16b' 2>&1)" "realtime refuses it unless realtime is recorded in IN"
OUT="$("$S" realtime enable io_t 2>&1)"
assert_contains "realtime refuses it while realtime has no country" "$OUT" "is marked India-only (Rule 13(4)) and realtime's subscribers are with no country recorded"
assert_eq "…and it is not published" "$(iopub)" "0"
"$S" dpdp transfers country realtime IN --reason 'the subscribers are in Mumbai' >/dev/null
assert_contains "recorded in India, it streams" "$("$S" realtime enable io_t 2>&1)" "Streaming"
assert_eq "…published" "$(iopub)" "1"
assert_contains "recorded abroad, the table is taken out of the feed at once" \
  "$("$S" dpdp transfers country realtime IE --reason 'the subscribers moved to Dublin' 2>&1)" "stopped streaming public.io_t: it is India-only"
assert_eq "…not published" "$(iopub)" "0"
assert_contains "…and refused again" "$("$S" realtime enable io_t 2>&1)" "realtime's subscribers are recorded in IE"
"$S" dpdp india-only public.io_t --off --reason '16b: unmarked' >/dev/null
assert_contains "unmarked, it streams abroad" "$("$S" realtime enable io_t 2>&1)" "Streaming"
assert_contains "marking a table streamed abroad stops it" \
  "$("$S" dpdp india-only public.io_t --reason 'Rule 13(4), 16b again' 2>&1)" "stopped streaming public.io_t"
assert_eq "…not published" "$(iopub)" "0"
assert_contains "the map says realtime is in IE and carries no India-only table" \
  "$("$S" dpdp transfers --json | python3 -c 'import json,sys; d=json.load(sys.stdin); p=[p for p in d["places"] if p["id"]=="realtime"][0]; print(p["country"], "public.io_t" in (p.get("tables") or []))')" "IE False"
IOOFF

# ── 17. Teardown leaves the database working ─────────────────────────────────
echo
echo "17. teardown undoes it, and breaks nothing"
# Output kept. It was discarded, so when this section failed with wal_level
# still logical there was nothing to read but the assertion -- and teardown run
# by hand afterwards worked, which is the least useful kind of evidence.
TD="$("$S" realtime teardown --yes 2>&1)"
main_ready
WL="$(pg pg-main 'SHOW wal_level')"
if [ "$WL" != "replica" ]; then
  echo "    (teardown said: $(printf '%s' "$TD" | tr '\n' ' '))"
fi
assert_eq "main is back to replica" "$WL" "replica"
assert_eq "no publications are left" \
  "$(pg pg-main "SELECT count(*) FROM pg_publication WHERE pubname LIKE 'fox_rt_%'")" "0"
# The point of the whole exercise: nothing it touched is worse off.
# A row of its own: section 7 empties this table, so reading one written in
# section 4 found nothing and the assertion failed for a reason that had no
# bearing on what it was testing.
pg pg-main "INSERT INTO public.ok_t VALUES (900, 'before', 'x') ON CONFLICT (id) DO NOTHING" >/dev/null
pg pg-main "UPDATE public.ok_t SET note='after' WHERE id=900" >/dev/null
assert_eq "UPDATE on a formerly-streamed table still works" \
  "$(pg pg-main "SELECT note FROM public.ok_t WHERE id=900")" "after"
pg pg-main "UPDATE public.nokey SET b='z' WHERE a=1" >/dev/null
assert_eq "and on the one that was set to FULL" \
  "$(pg pg-main "SELECT b FROM public.nokey WHERE a=1")" "z"

# Nothing left behind on main for the next suite. ok_t's body is random text
# with 12-digit runs in it; left on main, the integration suite run next on the
# same install read them as Aadhaar numbers and 17 of its checks failed
# (6 Dec 2026). Section 3 drops these before it starts; this drops them after,
# with the one branch no later section deleted.
ddl pg-main 'DROP TABLE IF EXISTS public.nokey, public.rls_t, public.ok_t, public.full_t CASCADE' >/dev/null
"$S" branch delete rtprivate >/dev/null 2>&1
assert_eq "it leaves none of its tables on main, nor a branch of its own" \
  "$(pg pg-main "SELECT count(*) FROM pg_tables WHERE schemaname = 'public' AND tablename IN ('nokey', 'rls_t', 'ok_t', 'full_t', 'rdy_grant', 'rdy_uix', 'rdy_nokey', 'door_t', 'meter_t', 'tx_t')")|$(pg pg-main "SELECT count(*) FROM pg_namespace WHERE nspname = 'rdyapp'")|$("$S" branch list 2>/dev/null | grep -cwE 'rtprivate|rtfeed|rtidle|rtimp|rtdoorother|rtnometer')" \
  "0|0|0"

echo
# Gathered here because this log is long and CI shows its tail.
assert_replay
echo "$PASS passed, $FAIL failed"
assert_cleanup
[ "$FAIL" -eq 0 ]
