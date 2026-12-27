#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Contract tests for the published clients (audit v2 G26): clients/python and
# clients/typescript are what other people's code calls, and nothing checked
# that they still match the API. Each one is driven against a live engine —
# branches, SQL, the Blackbox, suspend/resume, and the error a bad call gives.
#
#   make integration-sdks     # in the throwaway VM
set -uo pipefail

. "$(cd "$(dirname "$0")" && pwd)/lib/test_guard.sh" || exit 2
. "$(cd "$(dirname "$0")" && pwd)/lib/brand.sh"
# ok/bad/assert_eq/assert_contains, and what they print when one fails: the
# line and section it came from, which of several joined readings was wrong,
# and what the database said (scripts/lib/assert.sh).
. "$(cd "$(dirname "$0")" && pwd)/lib/assert.sh"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
S="${FOX_BIN:-/tmp/fox}"
API="${FOX_API_URL:-https://localhost:8080}"
EMAIL="sdk@foxbyte.dev"
PASS=0
FAIL=0

echo "### setup: a running stack, an account and a key"
# Restarted with this binary, not merely started. Every build mints its own
# licence key (scripts/build_test_fox.sh), so servers another suite left running
# cannot verify this build's licence: the realtime checks below then failed with
# "Enterprise is needed" whenever this suite ran straight after integration-ui.
"$S" stop >/dev/null 2>&1
"$S" start >/dev/null 2>&1
for _ in $(seq 60); do curl -sk "$API/api/status" >/dev/null 2>&1 && break; sleep 1; done
printf 'password123\n' | "$S" user create "$EMAIL" >/dev/null 2>&1
KEY="$("$S" apikey create "$EMAIL" sdk 2>/dev/null | grep -o "${DB_KEY_PREFIX}[A-Za-z0-9_-]*")"
assert_eq "an API key for the SDKs" "$([ -n "$KEY" ] && echo yes)" "yes"
for b in sdkpy sdkts; do "$S" branch delete "$b" >/dev/null 2>&1; done

echo "### 1. the Python client (clients/python)"
PY_OUT="$(FOX_KEY="$KEY" FOX_API="$API" python3 - "$ROOT/clients/python" <<'PY' 2>&1
import os, sys
sys.path.insert(0, sys.argv[1])
from foxbyte import FoxByte, FoxByteError

db = FoxByte(api_key=os.environ["FOX_KEY"], base_url=os.environ["FOX_API"], verify_tls=False)
say = lambda name, got, want: print(f"{'PASS' if got == want else 'FAIL'}|{name}|{got}|{want}")

say("status reports main ready", db.status()["mainReady"], True)
db.create_branch("sdkpy")
say("create_branch then branches lists it", any(b["name"] == "sdkpy" for b in db.branches()), True)
# One statement per call: the query endpoint runs a single statement (a
# multi-statement string is refused by the extended protocol).
db.query("sdkpy", "CREATE TABLE t (id int)")
db.query("sdkpy", "INSERT INTO t VALUES (1),(2)")
r = db.query("sdkpy", "SELECT count(*) AS n FROM t")
say("query returns columns and rows", (r.get("columns"), r.get("rows"), r.get("error")), (["n"], [[2]], None))
# ledger() and verify_ledger() answer with a result set: columns and rows.
entries = db.ledger("sdkpy")
tags = [row[entries["columns"].index("command_tag")] for row in entries["rows"]]
say("the Blackbox lists the CREATE TABLE", "CREATE TABLE" in tags, True)
say("blackbox() is the same call", db.blackbox("sdkpy")["columns"], entries["columns"])
v = db.verify_ledger("sdkpy")
say("verify_ledger reports an intact chain", v["rows"][0][v["columns"].index("broken")], 0)
db.suspend("sdkpy")
say("suspend stops the branch", next(b["state"] for b in db.branches() if b["name"] == "sdkpy"), "exited")
db.resume("sdkpy")
say("resume starts it again", next(b["state"] for b in db.branches() if b["name"] == "sdkpy"), "running")
try:
    db.query("nosuchbranch", "select 1")
    say("a call on a branch that is not there raises", "no error", "FoxByteError")
except FoxByteError as e:
    say("a call on a branch that is not there raises", "404" in str(e), True)
db.delete_branch("sdkpy")
say("delete_branch removes it", any(b["name"] == "sdkpy" for b in db.branches()), False)
PY
)"
while IFS='|' read -r st name got want; do
	case "$st" in
	PASS) ok "python: $name" ;;
	FAIL) bad "python: $name (got '$got', want '$want')" ;;
	esac
done <<<"$PY_OUT"
if grep -q 'Traceback\|^PASS|\|^FAIL|' <<<"$PY_OUT" && ! grep -q Traceback <<<"$PY_OUT"; then
	: # every check ran
else
	bad "python: the client stopped part way"
	sed 's/^/      /' <<<"$PY_OUT" | tail -6
fi

echo "### 2. the TypeScript client (clients/typescript)"
# Built in a copy: the repository is mounted read-only in the test VM, so
# npm cannot write node_modules beside the sources.
TS="${TMPDIR:-/tmp}/fox-sdk-ts"
rm -rf "$TS"; mkdir -p "$TS"; cp -r "$ROOT/clients/typescript/." "$TS/"
TS_OUT="$(cd "$TS" && npm install --silent --no-audit --no-fund 2>&1 && npx --yes tsc 2>&1)"
assert_eq "it compiles with its own tsconfig" "$([ -f "$TS/dist/index.js" ] && echo yes || echo "no: $(tail -2 <<<"$TS_OUT")")" "yes"
if [ -f "$TS/dist/index.js" ]; then
	TS_OUT="$(cd "$TS" && FOX_KEY="$KEY" FOX_API="$API" NODE_TLS_REJECT_UNAUTHORIZED=0 node --input-type=module -e '
import { FoxByte, FoxByteError } from "./dist/index.js"
const db = new FoxByte(process.env.FOX_KEY, process.env.FOX_API)
const say = (name, got, want) => console.log(`${JSON.stringify(got) === JSON.stringify(want) ? "PASS" : "FAIL"}|${name}|${JSON.stringify(got)}|${JSON.stringify(want)}`)

say("status reports main ready", (await db.status()).mainReady, true)
await db.createBranch("sdkts")
say("createBranch then branches lists it", (await db.branches()).some(b => b.name === "sdkts"), true)
await db.query("sdkts", "CREATE TABLE t (id int)")
await db.query("sdkts", "INSERT INTO t VALUES (1),(2)")
const r = await db.query("sdkts", "SELECT count(*) AS n FROM t")
say("query returns columns and rows", [r.columns, r.rows, r.error ?? null], [["n"], [[2]], null])
const entries = await db.ledger("sdkts")
const tags = entries.rows.map(r => r[entries.columns.indexOf("command_tag")])
say("the Blackbox lists the CREATE TABLE", tags.includes("CREATE TABLE"), true)
const v = await db.verifyLedger("sdkts")
say("verifyLedger reports an intact chain", v.rows[0][v.columns.indexOf("broken")], 0)
await db.suspend("sdkts")
say("suspend stops the branch", (await db.branches()).find(b => b.name === "sdkts").state, "exited")
await db.resume("sdkts")
say("resume starts it again", (await db.branches()).find(b => b.name === "sdkts").state, "running")
try {
  await db.query("nosuchbranch", "select 1")
  say("a call on a branch that is not there throws", "no error", "FoxByteError")
} catch (e) {
  say("a call on a branch that is not there throws", e instanceof FoxByteError && e.message.includes("404"), true)
}
await db.deleteBranch("sdkts")
say("deleteBranch removes it", (await db.branches()).some(b => b.name === "sdkts"), false)
' 2>&1)"
	while IFS='|' read -r st name got want; do
		case "$st" in
		PASS) ok "typescript: $name" ;;
		FAIL) bad "typescript: $name (got '$got', want '$want')" ;;
		esac
	done <<<"$TS_OUT"
	if grep -qE '^(node:|.*Error:)' <<<"$TS_OUT" || ! grep -q '^PASS|\|^FAIL|' <<<"$TS_OUT"; then
		bad "typescript: the client stopped part way"
		sed 's/^/      /' <<<"$TS_OUT" | tail -6
	fi
fi

# ── 3. the change-feed subscribers ──────────────────────────────────────────
echo "### 3. the clients' change-feed subscribers"
# What a subscriber written against these clients actually receives. The
# parsing, the resume rule and the unchanged-column trap are unit-tested in
# each client; what only a live engine can show is that the wire format they
# were written against is the one the engine sends.
#
# One UPDATE touching two rows, deliberately: that is a single statement — the
# query endpoint runs one per call — and a single transaction with two changes,
# which is the case transaction framing exists for.
"$S" realtime setup --yes >/dev/null 2>&1
RTSQL() { sudo docker exec -e PGPASSWORD=foxbyte pg-main psql -U dbadmin -d appdb -q -c "$1" >/dev/null 2>&1; }
RTQ() { sudo docker exec pg-main psql -U dbadmin -d appdb -tAc "$1" 2>/dev/null; }
RTSQL "SET bb.allow_destructive=on; DROP TABLE IF EXISTS public.sdk_rt CASCADE"
RTSQL "CREATE TABLE public.sdk_rt (id bigint PRIMARY KEY, bal bigint)"
RTSQL "GRANT SELECT ON public.sdk_rt TO db_client"
RTSQL "INSERT INTO public.sdk_rt VALUES (1, 100), (2, 100)"
"$S" realtime enable sdk_rt >/dev/null 2>&1
assert_eq "the table is published for the SDKs" \
  "$(RTQ "SELECT count(*) FROM pg_publication_tables WHERE tablename='sdk_rt'")" "1"

# A realtime key: the credential an application should be given, which cannot
# reach the control plane and cannot run SQL.
RTKEY="$("$S" realtime key create main --name sdk 2>/dev/null | grep -o 'rtk_[A-Za-z0-9_-]*' | head -1)"
assert_eq "a realtime key for the SDKs" "$([ -n "$RTKEY" ] && echo yes)" "yes"
RTURL="fox-realtime://${RTKEY}@127.0.0.1:8080/main"

PYRT_OUT="$(FOX_RT_URL="$RTURL" FOX_KEY="$KEY" FOX_API="$API" python3 - "$ROOT/clients/python" <<'PYRT' 2>&1
import os, sys, threading
sys.path.insert(0, sys.argv[1])
from foxbyte import FoxByte, Transaction, parse_realtime_url, subscribe

say = lambda name, got, want: print(f"{'PASS' if got == want else 'FAIL'}|{name}|{got}|{want}")

# The connection string the CLI printed parses, and the key is in it rather
# than in any URL this client will request.
dsn = parse_realtime_url(os.environ["FOX_RT_URL"])
say("the printed connection string parses", dsn.branch, "main")
say("the key is in userinfo", dsn.key.startswith("rtk_"), True)

# on_error matters here: without it the retry loop swallows a refused stream,
# and the only symptom is a transaction that never arrives. The first run of
# this test reported "got 0, want 1" and nothing else.
errs = []
sub = subscribe(os.environ["FOX_RT_URL"], transactions=True, verify_tls=False,
                on_error=errs.append)
got = []

def read():
    for item in sub:
        if isinstance(item, Transaction) and any(c.table == "public.sdk_rt" for c in item.changes):
            got.append(item)
            return

t = threading.Thread(target=read, daemon=True)
t.start()
threading.Event().wait(4)  # let the stream attach before anything is written

db = FoxByte(api_key=os.environ["FOX_KEY"], base_url=os.environ["FOX_API"], verify_tls=False)
# One statement, one transaction, two rows. Asserted, so a guardrail refusing
# the write does not read as a feed that failed to deliver it.
res = db.query("main", "UPDATE public.sdk_rt SET bal = bal + 1 WHERE id IN (1, 2)")
say("the write the feed should carry succeeded", (res or {}).get("error"), None)
t.join(timeout=30)
position = sub.position
sub.close()

if errs:
    print("|".join(["FAIL", "the subscription reported no error", str(errs[0])[:120], "none"]))
say("a transaction reaches the Python client", len(got), 1)
if got:
    tx = got[0]
    say("it carries both rows", len(tx.changes), 2)
    say("under one transaction id", len({c.xid for c in tx.changes}), 1)
    # The boundary is the same on the frame and on every change in it, which is
    # what makes it safe to resume from.
    say("and one boundary", len({tx.commit_lsn} | {c.commit_lsn for c in tx.changes}), 1)
    say("which becomes the resume position", position, tx.commit_lsn)
    # Values are Postgres text: a bigint does not survive a float.
    say("with values as strings", isinstance(tx.changes[0].new["bal"], str), True)
    # apply() against the real payload, not a fixture.
    row = tx.changes[0].apply({"id": tx.changes[0].identity["id"], "bal": "100"})
    say("and apply() produces the new row", row["bal"], tx.changes[0].new["bal"])
PYRT
)"
while IFS='|' read -r st name got want; do
	case "$st" in
	PASS) ok "python realtime: $name" ;;
	FAIL) bad "python realtime: $name (got '$got', want '$want')" ;;
	esac
done <<<"$PYRT_OUT"
if ! grep -q '^PASS|' <<<"$PYRT_OUT" && ! grep -q '^FAIL|' <<<"$PYRT_OUT"; then
	bad "python realtime: the client stopped part way"
	sed 's/^/      /' <<<"$PYRT_OUT" | tail -6
fi

if [ -d "$TS" ]; then
	TSRT_OUT="$(cd "$TS" && FOX_RT_URL="$RTURL" FOX_KEY="$KEY" FOX_API="$API" \
		NODE_TLS_REJECT_UNAUTHORIZED=0 node --input-type=module -e '
import { FoxByte, subscribe, parseRealtimeUrl, applyChange } from "./dist/index.js"
const say = (name, got, want) =>
  console.log(`${JSON.stringify(got) === JSON.stringify(want) ? "PASS" : "FAIL"}|${name}|${got}|${want}`)

const dsn = parseRealtimeUrl(process.env.FOX_RT_URL)
say("the printed connection string parses", dsn.branch, "main")
say("the key is in userinfo", dsn.key.startsWith("rtk_"), true)

const txs = []
const errs = []
const sub = subscribe(process.env.FOX_RT_URL, {
  onTransaction: tx => { if (tx.changes.some(c => c.table === "public.sdk_rt")) txs.push(tx) },
  onError: e => errs.push(e),
})
await new Promise(r => setTimeout(r, 4000))

const db = new FoxByte(process.env.FOX_KEY, process.env.FOX_API)
const res = await db.query("main", "UPDATE public.sdk_rt SET bal = bal + 1 WHERE id IN (1, 2)")
say("the write the feed should carry succeeded", res?.error ?? null, null)

const until = Date.now() + 30000
while (Date.now() < until && txs.length === 0) await new Promise(r => setTimeout(r, 100))
// Close before reading the position. The feed can deliver another
// transaction in the gap, and the position moves to that later commit
// (it is set after onTransaction returns). The resume point is then one
// of the transactions this client actually saw, not necessarily the first.
sub.close()
const position = sub.position()

if (errs.length) say("the subscription reported no error", String(errs[0]).slice(0, 120), "none")
say("a transaction reaches the TypeScript client", txs.length >= 1, true)
if (txs.length) {
  const tx = txs[0]
  say("it carries both rows", tx.changes.length, 2)
  say("under one transaction id", new Set(tx.changes.map(c => c.xid)).size, 1)
  say("and one boundary", new Set([tx.commitLsn, ...tx.changes.map(c => c.commit_lsn)]).size, 1)
  say("which becomes the resume position", txs.some(t => t.commitLsn === position), true)
  say("with values as strings", typeof tx.changes[0].new.bal, "string")
  const row = applyChange({ id: tx.changes[0].identity.id, bal: "100" }, tx.changes[0])
  say("and applyChange produces the new row", row.bal, tx.changes[0].new.bal)
}
' 2>&1)"
	while IFS='|' read -r st name got want; do
		case "$st" in
		PASS) ok "typescript realtime: $name" ;;
		FAIL) bad "typescript realtime: $name (got '$got', want '$want')" ;;
		esac
	done <<<"$TSRT_OUT"
	if ! grep -q '^PASS|' <<<"$TSRT_OUT" && ! grep -q '^FAIL|' <<<"$TSRT_OUT"; then
		bad "typescript realtime: the client stopped part way"
		sed 's/^/      /' <<<"$TSRT_OUT" | tail -6
	fi
fi

echo "### 4. application identity through the clients (F1)"
# An application registered with fox app passes a token naming its user, and
# the engine records each change for that user. Through the clients: a query's
# act_for, and withActor / with_actor, which require the token to be taken.
F1D="$(mktemp -d)"
( cd "$ROOT" && go build -o "$F1D/mint" ./scripts/f1/mint ) || bad "the token tool builds"
"$F1D/mint" keygen "$F1D" k1 >"$F1D/k1.pub"
"$S" app remove sdkapp >/dev/null 2>&1
"$S" app register sdkapp --account "$EMAIL" --key "$F1D/k1.pub" --kid k1 >/dev/null 2>&1
SDKAUD="$("$S" app list --json | python3 -c 'import sys,json; print(json.load(sys.stdin)["install_id"])')"
TOK="$("$F1D/mint" token "$F1D/k1.seed" -kid k1 -iss sdkapp -aud "$SDKAUD" -sub alice)"
BADTOK="$("$F1D/mint" token "$F1D/k1.seed" -kid k1 -iss sdkapp -aud install-other -sub alice)"
RTSQL "SET bb.allow_destructive=on; DROP TABLE IF EXISTS public.sdk_f1_py, public.sdk_f1_ts, public.sdk_f1_rows, public.sdk_f1_no; CREATE TABLE public.sdk_f1_rows (id int PRIMARY KEY); GRANT ALL ON public.sdk_f1_rows TO db_client"
"$S" track sdk_f1_rows >/dev/null 2>&1
forof() { "$S" blackbox main --limit 60 | grep -w "public.$1" | head -1 | awk -F'|' '{gsub(/^ +| +$/, "", $3); print $3}'; }
F1PY="$(FOX_KEY="$KEY" FOX_API="$API" TOK="$TOK" BADTOK="$BADTOK" python3 - "$ROOT/clients/python" <<'PY' 2>&1
import os, sys
sys.path.insert(0, sys.argv[1])
from foxbyte import FoxByte
db = FoxByte(os.environ["FOX_KEY"], os.environ["FOX_API"], verify_tls=False)
say = lambda n, got, want: print(("PASS" if got == want else "FAIL") + f"|{n}|{got!r}|{want!r}")
r = db.query("main", "CREATE TABLE sdk_f1_py (id int)", act_for=os.environ["TOK"])
say("python: a query acting for a user says whom it ran for", (r.get("error"), r.get("act_for")), (None, {"user": "alice"}))
with db.with_actor(os.environ["TOK"]) as acting:
    r = acting.query("main", "INSERT INTO sdk_f1_rows VALUES (1)")
say("python: with_actor's query runs for the user", r.get("error"), None)
with db.with_actor(os.environ["BADTOK"]) as acting:
    r = acting.query("main", "CREATE TABLE sdk_f1_no (id int)")
say("python: with_actor refuses a token the engine does not take, and runs nothing",
    ("refused" in (r.get("error") or ""), (r.get("act_for") or {}).get("refused")), (True, "wrong audience"))
r = db.query("main", "SELECT 1", act_for=os.environ["BADTOK"])
say("python: without required, a query runs for nobody and says why", (r.get("error"), (r.get("act_for") or {}).get("refused")), (None, "wrong audience"))
PY
)"
while IFS='|' read -r st name got want; do
	case "$st" in PASS) ok "$name" ;; FAIL) bad "$name (got $got, want $want)" ;; esac
done <<<"$F1PY"
grep -q '^PASS|' <<<"$F1PY" || { bad "python: application identity stopped part way"; tail -5 <<<"$F1PY" | sed 's/^/      /'; }
if [ -f "$TS/dist/index.js" ]; then
	F1TS="$(cd "$TS" && npx --yes tsc >/dev/null 2>&1; FOX_KEY="$KEY" FOX_API="$API" TOK="$TOK" BADTOK="$BADTOK" NODE_TLS_REJECT_UNAUTHORIZED=0 node --input-type=module -e '
import { FoxByte } from "./dist/index.js"
const db = new FoxByte(process.env.FOX_KEY, process.env.FOX_API)
const say = (name, got, want) => console.log(`${JSON.stringify(got) === JSON.stringify(want) ? "PASS" : "FAIL"}|${name}|${JSON.stringify(got)}|${JSON.stringify(want)}`)
const r = await db.withActor(process.env.TOK, (as) => as.query("main", "CREATE TABLE sdk_f1_ts (id int)"))
say("typescript: withActor runs for the user", [r.error ?? null, r.act_for], [null, { user: "alice" }])
await db.withActor(process.env.TOK, (as) => as.query("main", "UPDATE sdk_f1_rows SET id = 2 WHERE id = 1"))
const bad = await db.withActor(process.env.BADTOK, (as) => as.query("main", "CREATE TABLE sdk_f1_no (id int)"))
say("typescript: withActor refuses a token the engine does not take, and runs nothing", [/refused/.test(bad.error ?? ""), bad.act_for?.refused], [true, "wrong audience"])
' 2>&1)"
	while IFS='|' read -r st name got want; do
		case "$st" in PASS) ok "$name" ;; FAIL) bad "$name (got $got, want $want)" ;; esac
	done <<<"$F1TS"
	grep -q '^PASS|' <<<"$F1TS" || { bad "typescript: application identity stopped part way"; tail -5 <<<"$F1TS" | sed 's/^/      /'; }
fi
assert_eq "the Blackbox records what the clients ran as made for alice" \
  "$(forof sdk_f1_py)|$(forof sdk_f1_ts)" "alice, asserted by sdkapp|alice, asserted by sdkapp"
assert_eq "…a refused token ran nothing" "$(RTQ "SELECT to_regclass('public.sdk_f1_no') IS NULL")" "t"
assert_eq "…and a tracked row keeps whom it was changed for" \
  "$(RTQ "SELECT last_modified_for FROM public.sdk_f1_rows")" "asserted:sdkapp:alice"
# -e: the slice is base64url, which starts with '-' one time in 64, and grep
# then took it for an option and printed nothing (seen 25 Dec, "invalid option").
assert_eq "…and no token is in the account's query history" \
  "$("$S" history --user "$EMAIL" --limit 200 2>/dev/null | grep -c -F -e "$(cut -d. -f3 <<<"$TOK" | cut -c1-24)")" "0"
"$S" app remove sdkapp >/dev/null 2>&1
RTSQL "SET bb.allow_destructive=on; DROP TABLE IF EXISTS public.sdk_f1_py, public.sdk_f1_ts, public.sdk_f1_rows, public.sdk_f1_no"
rm -rf "$F1D"

echo "### cleanup"
"$S" realtime disable sdk_rt >/dev/null 2>&1
RTSQL "SET bb.allow_destructive=on; DROP TABLE IF EXISTS public.sdk_rt CASCADE"
# Realtime is an engine-wide setting, and a later suite asserts main's container
# arguments are byte-identical with the feed off. Teardown refuses while a slot
# is still attached, so wait for the subscribers' slots to go idle first.
for i in $(seq 1 30); do
	[ "$(RTQ "SELECT count(*) FROM pg_replication_slots WHERE slot_name LIKE 'fox_rt_%' AND active")" = "0" ] && break
	sleep 1
done
"$S" realtime teardown --yes >/dev/null 2>&1
for b in sdkpy sdkts; do "$S" branch delete "$b" >/dev/null 2>&1; done
rm -rf "$TS"

echo
# Gathered here because this log is long and CI shows its tail.
assert_replay
echo "==== ${PASS} passed, ${FAIL} failed ===="
assert_cleanup
[ "$FAIL" -eq 0 ]
