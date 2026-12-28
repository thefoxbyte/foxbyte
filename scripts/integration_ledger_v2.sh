#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Blackbox 2.0 integration checks. Run inside the Linux dev VM (ZFS + Docker):
#   make integration-v2
# Section 0 pins behaviour that must NOT change while 2.0 is built alongside it;
# later sections test each phase. Complements scripts/integration_test.sh, which
# must keep passing too. Exits non-zero if any assertion fails.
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

S="${FOX_BIN:-/tmp/fox}"
GATEWAY="postgresql://dbadmin@127.0.0.1:6432"
API="https://localhost:8080"
AGENTS="https://localhost:8088"
PASS=0
FAIL=0

# pg <container> <sql>  -> tuples-only result, as the superuser over the local socket
pg() { local c="$1"; shift; sudo docker exec "$c" psql -U dbadmin -d appdb -tAc "$*" 2>>"$ASSERT_ERRLOG"; }
# gw <key> <branch> <sql>  -> psql through the gateway, stderr included
gw() { PGPASSWORD="$1" psql "$GATEWAY/$2" -tAc "$3" 2>&1; }
# main_ready: wait until main really is serving. Deliberately over TCP
# (-h localhost), not the Unix socket: on a container's first start the Postgres
# entrypoint runs initdb against a temporary server that listens on the socket
# only, so a socket probe reports ready while the real cluster does not exist
# yet -- the same trap internal/branch.waitReady documents.
main_ready() {
  local i
  for i in $(seq 1 60); do
    [ "$(sudo docker exec -e PGPASSWORD=foxbyte pg-main psql -h localhost -U dbadmin -d appdb -tAc 'SELECT 1' 2>/dev/null)" = "1" ] && return 0
    sleep 1
  done
  echo "  (main did not become ready)" >&2
  return 1
}

# count_main <sql>: a count from main, waiting for a numeric answer. A restart
# can leave the first query unanswered, and an empty string compared with -gt
# is a shell error, not a failed assertion.
count_main() {
  local i n
  for i in $(seq 1 30); do
    n="$(pg pg-main "$1")"
    case "$n" in '' | *[!0-9]*) sleep 2 ;; *) echo "$n"; return 0 ;; esac
  done
  echo ""
  return 1
}

jget() { python3 -c 'import sys,json; print(json.load(sys.stdin)[sys.argv[1]])' "$1" 2>>"$ASSERT_ERRLOG"; }
jcols() { python3 -c 'import sys,json; print(",".join(json.load(sys.stdin)["columns"]))'; }
# mcp_call <tool> <json-args> [env...]  -> the tool's text result
# The MCP server acts as an API key's account (K6), so every call carries one;
# pass FOX_API_KEY=... in the env arguments to use a different key.
mcp_call() {
  local tool="$1" args="$2"; shift 2
  printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
    "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"$tool\",\"arguments\":$args}}" \
    | env FOX_API_KEY="$KEY" "$@" "$S" mcp 2>/dev/null \
    | python3 -c 'import sys,json
for line in sys.stdin:
    m=json.loads(line)
    if m.get("id")==2: print(m["result"]["content"][0]["text"])'
}

echo "### setup"
$S stop >/dev/null 2>&1; sleep 1
$S start >/dev/null 2>&1; sleep 5; main_ready
USER_EMAIL="v2test@foxbyte.dev"
printf 'password123\n' | $S user create "$USER_EMAIL" >/dev/null 2>&1 || true
KEY="$($S apikey create "$USER_EMAIL" v2 2>/dev/null | grep -o 'key_[A-Za-z0-9_-]*')"
AUTH="Authorization: Bearer $KEY"
$S admin revoke "$USER_EMAIL" >/dev/null 2>&1 || true   # start from a non-admin user
# …that may write main: a new install's main is read-only for an account not
# granted write (LIVE-1), and this suite's changes are made on main.
$S access write grant "$USER_EMAIL" >/dev/null 2>&1 || bad "granting $USER_EMAIL write on main"
assert_eq "test API key minted" "$([ -n "$KEY" ] && echo yes)" "yes"

echo "### 0. behaviour unchanged (characterization)"
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS v2keep" >/dev/null
gw "$KEY" main "CREATE TABLE v2keep(x int)" >/dev/null
# The message deliberately carries no product name (it is raised by the
# database and matched by the console, and the product has been renamed twice).
assert_eq "guardrail error text is unchanged apart from the brand" \
  "$(gw "$KEY" main "DROP TABLE v2keep" | grep -c 'guardrail: DROP TABLE is blocked by policy (set bb.allow_destructive=on to override)')" "1"
assert_eq "REST ledger columns are unchanged" \
  "$(curl -sk -H "$AUTH" "$API/api/branches/main/ledger?limit=1" | jcols)" \
  "at,actor,actor_kind,tool,branch,command_tag,object_identity,statement,status,risk"
assert_eq "REST verify columns are unchanged" \
  "$(curl -sk -H "$AUTH" "$API/api/branches/main/ledger/verify" | jcols)" \
  "legacy,chained,broken,first_broken"
# The row_hash formula must never change: recompute a fixed row in SQL and in Python.
SQLHASH="$(pg pg-main "SELECT bb._ledger_hash(ROW(42,'2026-01-02 03:04:05+00','priya','human','psql','s1','main','CREATE TABLE','table','public.t','CREATE TABLE t()','APPLIED',NULL,'abc',NULL)::bb.schema_ledger)")"
PYHASH="$(python3 -c 'import hashlib;print(hashlib.sha256("abc|42|2026-01-02 03:04:05|priya|human|psql|s1|main|CREATE TABLE|table|public.t|CREATE TABLE t()|APPLIED|".encode()).hexdigest())')"
assert_eq "row_hash formula is unchanged" "$SQLHASH" "$PYHASH"
assert_eq "CLI ledger verify still reports intact" "$($S ledger verify 2>&1 | grep -c 'ledger intact')" "1"

echo "### 1a. H1: point-in-time restore uses the generated MinIO credentials"
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS v2pit; CREATE TABLE v2pit(id int); INSERT INTO v2pit SELECT generate_series(1,3);" >/dev/null
$S backup create >/dev/null 2>&1
pg pg-main "SELECT pg_switch_wal();" >/dev/null; sleep 3
RESTORE_OUT="$($S restore --to latest 2>&1)"
assert_eq "PITR restores 3 rows" "$(pg pg-restore 'SELECT count(*) FROM v2pit')" "3"
assert_eq "restore no longer prints a hardcoded password" "$(echo "$RESTORE_OUT" | grep -c 'PGPASSWORD=foxbyte')" "0"
assert_eq "restore container has no minioadmin credentials" \
  "$(sudo docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' pg-restore 2>/dev/null | grep -c '=minioadmin$')" "0"
sudo docker rm -fv pg-restore >/dev/null 2>&1

echo "### 1b. H2: only superusers and db_admin members may override the guardrail"
assert_eq "ledger upgrade succeeds on main" "$($S ledger upgrade main >/dev/null 2>&1; echo $?)" "0"
assert_eq "override check is installed" "$(pg pg-main "SELECT to_regprocedure('bb._may_override()') IS NOT NULL")" "t"
assert_eq "db_admin role exists" "$(pg pg-main "SELECT count(*) FROM pg_roles WHERE rolname='db_admin'")" "1"
gw "$KEY" main "CREATE TABLE IF NOT EXISTS v2guard(x int)" >/dev/null
assert_eq "non-admin override is refused" \
  "$(gw "$KEY" main "SET bb.allow_destructive=on; DROP TABLE v2guard" | grep -c 'blocked by policy')" "1"
assert_eq "refused override leaves the table in place" "$(pg pg-main "SELECT to_regclass('public.v2guard') IS NOT NULL")" "t"
assert_eq "refusal carries the db_admin hint" \
  "$(gw "$KEY" main "SET bb.allow_destructive=on; DROP TABLE v2guard" | grep -c 'db_admin')" "1"
$S admin grant "$USER_EMAIL" --branch main >/dev/null 2>&1
assert_eq "admin list shows the granted user" "$($S admin list --branch main 2>&1 | grep -c "$USER_EMAIL")" "1"
gw "$KEY" main "SET bb.allow_destructive=on; DROP TABLE v2guard" >/dev/null
assert_eq "admin override drops the table" "$(pg pg-main "SELECT to_regclass('public.v2guard') IS NULL")" "t"
$S admin revoke "$USER_EMAIL" --branch main >/dev/null 2>&1
gw "$KEY" main "CREATE TABLE IF NOT EXISTS v2guard(x int)" >/dev/null
assert_eq "revoked user is refused again" \
  "$(gw "$KEY" main "SET bb.allow_destructive=on; DROP TABLE v2guard" | grep -c 'blocked by policy')" "1"
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS v2guard; DROP TABLE IF EXISTS v2keep; DROP TABLE IF EXISTS v2pit" >/dev/null
assert_eq "superuser override still works (imports/pipelines path)" "$(pg pg-main "SELECT to_regclass('public.v2keep') IS NULL")" "t"

echo "### 1c. H3: agents and MCP run without superuser"
curl -sk -H "$AUTH" -X DELETE "$AGENTS/agents/v2itest/branch" >/dev/null 2>&1
DSN="$(curl -sk -H "$AUTH" -X POST "$AGENTS/agents/v2itest/branch" | jget dsn)"
assert_eq "agent DSN logs in as the agent's own role" \
  "$(python3 -c 'import sys,urllib.parse;print(urllib.parse.urlparse(sys.argv[1]).username)' "$DSN")" "agent-v2itest"
assert_eq "agent role is not a superuser" "$(psql "$DSN" -tAc "SELECT rolsuper FROM pg_roles WHERE rolname=session_user" 2>/dev/null)" "f"
psql "$DSN" -c "CREATE TABLE a(x int); INSERT INTO a VALUES (7);" >/dev/null 2>&1
assert_eq "agent DB is usable via its DSN" "$(psql "$DSN" -tAc 'SELECT x FROM a' 2>/dev/null)" "7"
# K5: the DSN now goes through the gateway (so it works from the host too) and
# its password is a key scoped to this one branch.
AKEY="$(python3 -c 'import sys,urllib.parse;print(urllib.parse.urlparse(sys.argv[1]).password or "")' "$DSN")"
assert_eq "agent DSN routes through the gateway" \
  "$(python3 -c 'import sys,urllib.parse;print(urllib.parse.urlparse(sys.argv[1]).port)' "$DSN")" "6432"
assert_eq "the agent's key cannot open another branch" \
  "$(PGPASSWORD="$AKEY" psql "postgresql://agent-v2itest@127.0.0.1:6432/main?sslmode=require" -tAc 'SELECT 1' 2>&1 | grep -c 'only opens branch')" "1"
assert_eq "the agent's key is refused by the control plane" \
  "$(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $AKEY" https://localhost:8080/api/branches)" "401"
assert_eq "the agent's key is refused by the agent API" \
  "$(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $AKEY" https://localhost:8088/agents)" "401"
assert_eq "agent change attributed to the agent" \
  "$(pg pg-agent-v2itest "SELECT actor||'/'||actor_kind FROM bb.schema_ledger WHERE command_tag='CREATE TABLE' AND object_identity='public.a'")" "agent-v2itest/agent"
assert_eq "agent cannot disable triggers (session_replication_role)" \
  "$(psql "$DSN" -tAc "SET session_replication_role=replica" 2>&1 | grep -c 'permission denied')" "1"
assert_eq "agent cannot override the guardrail" \
  "$(psql "$DSN" -tAc "SET bb.allow_destructive=on; DROP TABLE a" 2>&1 | grep -c 'blocked by policy')" "1"
assert_eq "MCP list_branches does not expose a password" \
  "$(mcp_call list_branches '{}' | grep -c 'postgresql://agent-v2itest@')" "1"
# G1: as the key's account's agent role (agent:<email>), a member of db_agent
# and db_client with that access exactly: no longer db_client, whose kind a
# session could change, nor the shared db_agent, whose name a session could.
assert_eq "MCP run_sql runs as the account's agent role" "$(mcp_call run_sql '{"sql":"SELECT session_user"}' | grep -c "agent:$USER_EMAIL")" "1"
assert_eq "MCP run_sql cannot disable triggers" \
  "$(mcp_call run_sql '{"sql":"SET session_replication_role=replica"}' | grep -c 'permission denied')" "1"
# Audit v2 G05: the switch is compiled out of release builds (this suite runs
# one), so setting it changes nothing.
assert_eq "FOX_MCP_SUPERUSER=1 is ignored by a release build" \
  "$(mcp_call run_sql '{"sql":"SELECT session_user"}' FOX_MCP_SUPERUSER=1 | grep -c "agent:$USER_EMAIL")" "1"
# K6: the MCP server acts as an API key's account, and refuses to run without one.
assert_eq "fox mcp without a key exits non-zero" \
  "$(printf '' | $S mcp >/dev/null 2>/tmp/mcpnokey.log; echo $?)" "1"
assert_eq "…and says how to make one" "$(grep -c 'fox apikey create' /tmp/mcpnokey.log)" "1"
assert_eq "…and names the environment variable a client config sets" "$(grep -c 'FOX_API_KEY' /tmp/mcpnokey.log)" "1"
assert_eq "fox mcp with an invalid key refuses to run" \
  "$(printf '' | FOX_API_KEY=key_notarealkey $S mcp >/dev/null 2>&1; echo $?)|$(printf '' | FOX_API_KEY=key_notarealkey $S mcp 2>&1 >/dev/null | grep -c 'not valid')" "1|1"
# On its own branch: §5b counts main's entries, and these checks would add to them.
$S branch create v2h3 >/dev/null 2>&1
# A branch made at the CLI is an admin's (audit v2 G02); this suite's user is
# not one, so the branches it works on are handed to it.
$S branch owner v2h3 "$USER_EMAIL" >/dev/null 2>&1
# An agent acting with the key's account: the account's agent role, as an agent
# key is through the Gateway (G1's remainder, F1 design section 9). It used to
# be the account's email in bb.actor, which the agent's own SQL could change.
assert_eq "MCP run_sql records the agent of the key's account, by its login" \
  "$(mcp_call run_sql '{"branch":"v2h3","sql":"CREATE TABLE h3mcp(x int)"}' >/dev/null; pg pg-v2h3 "SELECT DISTINCT actor||'/'||actor_kind FROM bb.schema_ledger WHERE object_identity='public.h3mcp'")" "agent:$USER_EMAIL/agent"
assert_eq "…and its own SQL cannot put another name on the record" \
  "$(mcp_call run_sql '{"branch":"v2h3","sql":"SET bb.actor = '"'"'mallory'"'"'; CREATE TABLE h3mcpname(x int)"}' >/dev/null; pg pg-v2h3 "SELECT DISTINCT actor FROM bb.schema_ledger WHERE object_identity='public.h3mcpname'")" "agent:$USER_EMAIL"
# A branch-scoped key (an agent's) reaches its own branch and nothing else.
# With no branch argument a tool would default to main; a scoped key's call
# must land in its own branch instead.
mcp_call run_sql '{"sql":"CREATE TABLE h3scoped(x int)"}' FOX_API_KEY="$AKEY" >/dev/null
assert_eq "a scoped key's MCP call lands in its own branch, not main" \
  "$(pg pg-agent-v2itest "SELECT to_regclass('public.h3scoped') IS NOT NULL")|$(pg pg-main "SELECT to_regclass('public.h3scoped') IS NULL")" "t|t"
assert_eq "…naming another branch is refused" \
  "$(mcp_call run_sql '{"branch":"main","sql":"SELECT 1"}' FOX_API_KEY="$AKEY" | grep -c 'limited to branch')" "1"
assert_eq "…and so are the tools that reach past one branch" \
  "$(mcp_call list_branches '{}' FOX_API_KEY="$AKEY" | grep -c 'limited to branch')|$(mcp_call create_branch '{"agent_id":"other"}' FOX_API_KEY="$AKEY" | grep -c 'limited to branch')" "1|1"

# H3: actor_kind follows the role, so a client cannot record itself as the other
# kind. bb.actor_kind is an ordinary session setting, and used to be believed.
PGPASSWORD="$KEY" psql "$GATEWAY/v2h3" -q -c "SET bb.actor_kind='agent'; CREATE TABLE h3human(x int);" >/dev/null 2>&1
assert_eq "a human claiming to be an agent is still recorded as human" \
  "$(pg pg-v2h3 "SELECT DISTINCT actor||'/'||actor_kind FROM bb.schema_ledger WHERE object_identity='public.h3human'")" "$USER_EMAIL/human"
psql "$DSN" -q -c "SET bb.actor_kind='human'; CREATE TABLE h3agent(x int);" >/dev/null 2>&1
assert_eq "an agent claiming to be human is still recorded as an agent" \
  "$(pg pg-agent-v2itest "SELECT DISTINCT actor||'/'||actor_kind FROM bb.schema_ledger WHERE object_identity='public.h3agent'")" "agent-v2itest/agent"

# G1 (expert review plan, section 3): the engine's own agent sessions are
# agents by login too. MCP's SQL used to log in as db_client and say "agent"
# in a setting, so the agent's own SQL could say "human" and step out of the
# agent-only guardrails.
mcp_call run_sql '{"branch":"v2h3","sql":"SET bb.actor_kind = human; CREATE TABLE h3mcpesc(x int); INSERT INTO h3mcpesc VALUES (1),(2)"}' >/dev/null
assert_eq "an MCP session claiming to be human is still recorded as an agent" \
  "$(pg pg-v2h3 "SELECT DISTINCT actor||'/'||actor_kind FROM bb.schema_ledger WHERE object_identity='public.h3mcpesc'")" "agent:$USER_EMAIL/agent"
assert_eq "…and the agent guardrail still refuses its DELETE with no WHERE" \
  "$(mcp_call run_sql '{"branch":"v2h3","sql":"SET bb.actor_kind = human; DELETE FROM h3mcpesc"}' | grep -c 'with no WHERE is blocked')|$(pg pg-v2h3 'SELECT count(*) FROM h3mcpesc')" "1|2"

# G1: an agent given a person's key was that person. An agent key opens its
# owner's branches as an agent.
# The account outlives a run, so a key left by an earlier one goes first.
for k in $($S apikey list "$USER_EMAIL" 2>/dev/null | awk '$2 == "v2bot" { print $1 }'); do
  $S apikey revoke "$USER_EMAIL" "$k" >/dev/null 2>&1
done
AGKEY="$($S apikey create "$USER_EMAIL" v2bot --agent 2>/dev/null | grep -o 'key_[A-Za-z0-9_-]*')"
assert_eq "an agent key is minted, and listed as one" \
  "$([ -n "$AGKEY" ] && echo yes)|$($S apikey list "$USER_EMAIL" 2>/dev/null | grep 'v2bot' | grep -c ' agent ')" "yes|1"
assert_eq "it logs in through the Gateway as the account's agent role" \
  "$(gw "$AGKEY" v2h3 'SELECT session_user')" "agent:$USER_EMAIL"
gw "$AGKEY" v2h3 "SET bb.actor_kind = human; CREATE TABLE h3agkey(x int); INSERT INTO h3agkey VALUES (1),(2)" >/dev/null
assert_eq "…is recorded as an agent, whatever its session says" \
  "$(pg pg-v2h3 "SELECT DISTINCT actor||'/'||actor_kind FROM bb.schema_ledger WHERE object_identity='public.h3agkey'")" "agent:$USER_EMAIL/agent"
assert_eq "…so the agent guardrail refuses its DELETE with no WHERE" \
  "$(gw "$AGKEY" v2h3 'DELETE FROM h3agkey' | grep -c 'with no WHERE is blocked')|$(pg pg-v2h3 'SELECT count(*) FROM h3agkey')" "1|2"
$S admin grant "$USER_EMAIL" --branch v2h3 >/dev/null 2>&1
assert_eq "…and it cannot override a guardrail, even when its owner is an admin" \
  "$(gw "$AGKEY" v2h3 'SET bb.allow_destructive=on; DROP TABLE h3agkey' | grep -c 'blocked by policy')|$(pg pg-v2h3 "SELECT to_regclass('public.h3agkey') IS NOT NULL")" "1|t"
$S admin revoke "$USER_EMAIL" --branch v2h3 >/dev/null 2>&1
assert_eq "the owner's own key is still a person's" \
  "$(gw "$KEY" v2h3 'DELETE FROM h3agkey' | grep -c 'blocked')|$(pg pg-v2h3 'SELECT count(*) FROM h3agkey')" "0|0"
assert_eq "the control plane refuses an agent key" \
  "$(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $AGKEY" "$API/api/branches")" "401"
assert_eq "…and the Agent API accepts one" \
  "$(curl -sk -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $AGKEY" "$AGENTS/agents")" "200"
assert_eq "MCP names an agent key's calls as the agent" \
  "$(mcp_call run_sql '{"branch":"v2h3","sql":"CREATE TABLE h3mcpak(x int)"}' FOX_API_KEY="$AGKEY" >/dev/null; pg pg-v2h3 "SELECT DISTINCT actor||'/'||actor_kind FROM bb.schema_ledger WHERE object_identity='public.h3mcpak'")" "agent:$USER_EMAIL/agent"
# A branch keeps the Blackbox it was cloned with until `fox ledger upgrade`, and
# one from before agent roles would take them for people. Simulated by taking
# db_agent out of this branch's bb._ctx.
$S branch create v2old >/dev/null 2>&1
$S branch owner v2old "$USER_EMAIL" >/dev/null 2>&1
pg pg-v2old "DO \$\$ BEGIN EXECUTE replace(pg_get_functiondef('bb._ctx()'::regprocedure), 'db_agent', 'zz_gone'); END \$\$" >/dev/null
assert_eq "on an older Blackbox, MCP keeps the shared role it always used" \
  "$(mcp_call run_sql '{"branch":"v2old","sql":"SELECT session_user"}' | grep -c 'db_client')" "1"
mcp_call run_sql '{"branch":"v2old","sql":"CREATE TABLE oldmcp(x int)"}' >/dev/null
assert_eq "…still recorded as an agent, as before" \
  "$(pg pg-v2old "SELECT DISTINCT actor_kind FROM bb.schema_ledger WHERE object_identity='public.oldmcp'")" "agent"
# psql may print the refusal twice (sslmode=prefer retries without TLS), so this
# asks whether it said so at all. grep -c, not -q: -q stops reading at the first
# match, psql dies writing the second, and pipefail reports the pipe as failed.
assert_eq "…an agent key is refused there, naming the fix" \
  "$(gw "$AGKEY" v2old 'SELECT 1' | grep -c 'ledger upgrade v2old' | awk '{ print ($1 > 0 ? "yes" : "no") }')" "yes"
$S ledger upgrade v2old >/dev/null 2>&1
assert_eq "…and works once the branch is upgraded" "$(gw "$AGKEY" v2old 'SELECT session_user')" "agent:$USER_EMAIL"
$S branch delete v2old >/dev/null 2>&1
$S branch delete v2h3 >/dev/null 2>&1
curl -sk -H "$AUTH" -X DELETE "$AGENTS/agents/v2itest/branch" >/dev/null 2>&1

echo "### 2. ledger 2.0 capture (xid, LSN, provenance, override use)"
# pgerr keeps stderr, for assertions on error messages (pg discards it).
pgerr() { local c="$1"; shift; sudo docker exec "$c" psql -U dbadmin -d appdb -tAc "$*" 2>&1; }
assert_eq "ledger 2.0 is installed on main at start" "$(pg pg-main "SELECT bb.ledger_v2_version()")" "2.0-phase3"
assert_eq "ledger upgrade is idempotent (run twice)" \
  "$($S ledger upgrade main >/dev/null 2>&1 && $S ledger upgrade main >/dev/null 2>&1; echo $?)" "0"
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS v2cap; DROP TABLE IF EXISTS v2off; DROP TABLE IF EXISTS v2safe" >/dev/null
PGOPTIONS='-c bb.task=task-42 -c bb.call_hash=abc123' PGPASSWORD="$KEY" psql "$GATEWAY/main" -qc "CREATE TABLE v2cap(x int)" >/dev/null 2>&1
CAPID="$(pg pg-main "SELECT max(id) FROM bb.schema_ledger WHERE command_tag='CREATE TABLE' AND object_identity='public.v2cap'")"
assert_eq "every new ledger row gets a capture row" "$(pg pg-main "SELECT count(*) FROM bb.ledger_ext WHERE ledger_id=$CAPID")" "1"
assert_eq "capture records the transaction and WAL position" \
  "$(pg pg-main "SELECT (xid IS NOT NULL AND lsn IS NOT NULL)::text FROM bb.ledger_ext WHERE ledger_id=$CAPID")" "true"
assert_eq "capture records task and call hash from the session" \
  "$(pg pg-main "SELECT task_id||'/'||call_hash FROM bb.ledger_ext WHERE ledger_id=$CAPID")" "task-42/abc123"
assert_eq "capture hash verifies" \
  "$(pg pg-main "SELECT (e.ext_hash = bb._ext_hash(e))::text FROM bb.ledger_ext e WHERE ledger_id=$CAPID")" "true"
pg pg-main "SET bb.allow_destructive=on; DROP TABLE v2cap" >/dev/null
assert_eq "override use is recorded" \
  "$(pg pg-main "SELECT e.override_used::text FROM bb.ledger_ext e JOIN bb.schema_ledger s ON s.id=e.ledger_id WHERE s.command_tag='DROP TABLE' AND s.object_identity='public.v2cap' ORDER BY s.id DESC LIMIT 1")" "true"
# Fail-safe: a capture that errors must never block the user's DDL.
pg pg-main "ALTER TABLE bb.ledger_ext ADD CONSTRAINT v2_test_fail CHECK (false) NOT VALID" >/dev/null
SAFEMARK="$(pg pg-main "SELECT coalesce(max(id), 0) FROM bb.schema_ledger")"   # count only this run's rows
gw "$KEY" main "CREATE TABLE v2safe(x int)" >/dev/null
assert_eq "a failing capture does not block DDL" "$(pg pg-main "SELECT to_regclass('public.v2safe') IS NOT NULL")" "t"
assert_eq "the base ledger still records that DDL" \
  "$(pg pg-main "SELECT count(*) FROM bb.schema_ledger WHERE command_tag='CREATE TABLE' AND object_identity='public.v2safe' AND id > $SAFEMARK")" "1"
pg pg-main "ALTER TABLE bb.ledger_ext DROP CONSTRAINT v2_test_fail" >/dev/null
# Kill switch: bb.v2=off stops capture for new sessions.
pg pg-main "ALTER DATABASE $DB_DATABASE SET bb.v2 = 'off'" >/dev/null
gw "$KEY" main "CREATE TABLE v2off(x int)" >/dev/null
OFFID="$(pg pg-main "SELECT max(id) FROM bb.schema_ledger WHERE object_identity='public.v2off'")"
assert_eq "kill switch disables capture" "$(pg pg-main "SELECT count(*) FROM bb.ledger_ext WHERE ledger_id=$OFFID")" "0"
pg pg-main "ALTER DATABASE $DB_DATABASE RESET bb.v2" >/dev/null
# …but it isn't a client's to flip: a session SET is honoured only for a superuser.
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS v2nocap; DROP TABLE IF EXISTS v2nocap_admin; DROP TABLE IF EXISTS v2nocap_su" >/dev/null
gw "$KEY" main "SET bb.v2 = 'off'; CREATE TABLE v2nocap(x int)" >/dev/null
NCID="$(pg pg-main "SELECT max(id) FROM bb.schema_ledger WHERE object_identity='public.v2nocap'")"
assert_eq "a client's own SET bb.v2 = 'off' does not skip capture" \
  "$(pg pg-main "SELECT count(*) FROM bb.ledger_ext WHERE ledger_id=${NCID:-0}")" "1"
$S admin grant "$USER_EMAIL" --branch main >/dev/null 2>&1
gw "$KEY" main "SET bb.v2 = 'off'; CREATE TABLE v2nocap_admin(x int)" >/dev/null
NCID="$(pg pg-main "SELECT max(id) FROM bb.schema_ledger WHERE object_identity='public.v2nocap_admin'")"
assert_eq "…nor does a db_admin member's" \
  "$(pg pg-main "SELECT count(*) FROM bb.ledger_ext WHERE ledger_id=${NCID:-0}")" "1"
$S admin revoke "$USER_EMAIL" --branch main >/dev/null 2>&1
pg pg-main "SET bb.v2 = 'off'; CREATE TABLE v2nocap_su(x int)" >/dev/null
NCID="$(pg pg-main "SELECT max(id) FROM bb.schema_ledger WHERE object_identity='public.v2nocap_su'")"
assert_eq "a superuser's session can still switch capture off" \
  "$(pg pg-main "SELECT count(*) FROM bb.ledger_ext WHERE ledger_id=${NCID:-0}")" "0"
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS v2nocap; DROP TABLE IF EXISTS v2nocap_admin; DROP TABLE IF EXISTS v2nocap_su" >/dev/null
assert_eq "capture table is append-only" \
  "$(pgerr pg-main "DELETE FROM bb.ledger_ext WHERE ledger_id=$CAPID" | grep -c 'append-only')" "1"
assert_eq "clients cannot write capture rows" \
  "$(gw "$KEY" main "INSERT INTO bb.ledger_ext(ledger_id) VALUES (-1)" | grep -c 'permission denied')" "1"
assert_eq "base hash chain still verifies after 2.0 activity" "$($S ledger verify 2>&1 | grep -c 'ledger intact')" "1"
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS v2off; DROP TABLE IF EXISTS v2safe" >/dev/null

echo "### 3. checkpoints, anchors and the independent verifier"
VERIFY="${FOX_VERIFY_BIN:-/tmp/fox-verify}"
ANCH="${FOX_ANCHOR_DIR:-$HOME/.fox/anchors}"
assert_eq "checkpoints table is installed" "$(pg pg-main "SELECT to_regclass('bb.ledger_checkpoints') IS NOT NULL")" "t"
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS v2cp" >/dev/null
gw "$KEY" main "CREATE TABLE v2cp(x int)" >/dev/null
CP_OUT="$($S ledger checkpoint main 2>&1)"
assert_eq "manual checkpoint anchors new ledger entries" "$(echo "$CP_OUT" | grep -c '^checkpoint #')" "1"
CP_FILE="$(echo "$CP_OUT" | awk '$1=="anchor"{print $2}')"
assert_eq "anchor file is read-only" "$(stat -c '%a' "$CP_FILE" 2>/dev/null)" "444"
assert_eq "anchor uses the published format" \
  "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["format"])' "$CP_FILE" 2>/dev/null)" "ledger-anchor/1"
assert_eq "a checkpoint with nothing new is a no-op" "$($S ledger checkpoint main 2>&1 | grep -c 'nothing new')" "1"

# Two anchor writers at once. Every anchor a command writes is racing one: the
# scheduler anchors every running branch in the background, every ten minutes
# or as soon as 500 entries are waiting. from_id and the Merkle root are read
# moments before the insert, so whoever inserts second was refused by
# bb.checkpoint_contiguous -- and the refusal killed whatever asked for the
# anchor. `fox pipeline run` and `fox pipeline rollback` anchor before they
# snapshot, so a run died having done nothing, saying only "checkpoint must
# start at ledger id 1525 (got 1513)". Losing the race is not a failure: the
# entries are anchored, by the writer that won.
#
# Both orders pass: if the two happen not to overlap, the second finds nothing
# new. So this cannot fail for timing -- it can only catch the refusal.
for t in v2cc_a v2cc_b v2cc_c v2cc_d v2cc_e v2cc_f; do pg pg-main "CREATE TABLE $t(x int)" >/dev/null; done
rm -f /tmp/cc1.log /tmp/cc1.rc /tmp/cc2.log /tmp/cc2.rc
( $S ledger checkpoint main >/tmp/cc1.log 2>&1; echo $? >/tmp/cc1.rc ) &
( $S ledger checkpoint main >/tmp/cc2.log 2>&1; echo $? >/tmp/cc2.rc ) &
wait
# The third reading is the chain itself: every checkpoint but the oldest begins
# exactly where another ended, so neither writer left a gap or a fork. Measured
# from the oldest checkpoint there is rather than from id 1, so it holds on a
# branch whose chain starts later, and read from the checkpoints table alone,
# so nothing another suite did to main's ledger can speak for this one.
assert_eq "two writers anchoring at once: both succeed, and neither leaves a gap in the chain" \
  "$(cat /tmp/cc1.rc 2>/dev/null)|$(cat /tmp/cc2.rc 2>/dev/null)|$(pg pg-main "SELECT count(*) FROM bb.ledger_checkpoints c WHERE c.from_id <> (SELECT min(from_id) FROM bb.ledger_checkpoints) AND NOT EXISTS (SELECT 1 FROM bb.ledger_checkpoints p WHERE p.to_id = c.from_id - 1)")" \
  "0|0|0"
if [ "$(cat /tmp/cc1.rc 2>/dev/null)" != 0 ] || [ "$(cat /tmp/cc2.rc 2>/dev/null)" != 0 ]; then
  echo "      what they said:"; tail -4 /tmp/cc1.log /tmp/cc2.log 2>/dev/null | sed 's/^/      /'
fi
rm -f /tmp/cc1.log /tmp/cc1.rc /tmp/cc2.log /tmp/cc2.rc
assert_eq "database refuses a checkpoint that doesn't continue the sequence" \
  "$(pgerr pg-main "INSERT INTO bb.ledger_checkpoints(from_id,to_id,entry_count,merkle_root,prev_root,algorithm) VALUES (1,1,1,'x','','t')" | grep -c 'must start at')" "1"
assert_eq "checkpoints are append-only" "$(pgerr pg-main "DELETE FROM bb.ledger_checkpoints" | grep -c 'append-only')" "1"

# fresh_branch <name>: a clean branch whose 3 newest ledger entries are anchored.
fresh_branch() {
  $S branch delete "$1" >/dev/null 2>&1; rm -rf "$ANCH/$1"
  $S branch create "$1" >/dev/null 2>&1
  $S branch owner "$1" "$USER_EMAIL" >/dev/null 2>&1
  $S ledger upgrade "$1" >/dev/null 2>&1
  for t in v2i_a v2i_b v2i_c; do pg "pg-$1" "CREATE TABLE $t(x int)" >/dev/null; done
  $S ledger checkpoint "$1" >/dev/null 2>&1
}
integrity_state() { $S ledger integrity "$1" 2>&1 | head -1 | grep -o 'INTACT\|TAMPERED'; }

fresh_branch v2int
V2DSN="postgresql://dbadmin:$KEY@127.0.0.1:6432/v2int"
# fox-verify reads the statement text every hash covers, which only an admin's
# login may (PRIV-3), so the account is made an admin of this branch for it.
$S admin grant "$USER_EMAIL" --branch v2int >/dev/null 2>&1 || bad "making $USER_EMAIL an admin of v2int"
assert_eq "integrity is INTACT on an untampered branch" "$(integrity_state v2int)" "INTACT"
assert_eq "REST integrity agrees" "$(curl -sk -H "$AUTH" "$API/api/branches/v2int/ledger/integrity" | jget intact)" "True"
assert_eq "MCP ledger_integrity agrees" "$(mcp_call ledger_integrity '{"branch":"v2int"}' | grep -c 'INTACT')" "1"
"$VERIFY" --dsn "$V2DSN" --anchors "$ANCH/v2int" >/dev/null 2>&1
assert_eq "fox-verify on the live database agrees (exit 0)" "$?" "0"
# Audit v2 G17: anchors are signed, and a verifier with the public key can tell.
$S blackbox anchor-key > /tmp/v2-anchor.pub 2>/dev/null
LASTANCHOR="$(ls "$ANCH/v2int" | tail -1)"
assert_eq "anchors are signed by the install's key" \
  "$(python3 -c 'import json,sys;a=json.load(open(sys.argv[1]));print(bool(a.get("signature")) and a.get("key_id",""))' "$ANCH/v2int/$LASTANCHOR")" \
  "$(grep -o 'Key-ID: [0-9a-f]*' /tmp/v2-anchor.pub | cut -d' ' -f2)"
"$VERIFY" --dsn "$V2DSN" --anchors "$ANCH/v2int" --pubkey /tmp/v2-anchor.pub >/dev/null 2>&1
assert_eq "fox-verify --pubkey accepts them (exit 0)" "$?" "0"
rm -rf /tmp/v2-forged; cp -r "$ANCH/v2int" /tmp/v2-forged; chmod -R u+w /tmp/v2-forged
python3 - "/tmp/v2-forged/$LASTANCHOR" <<'PY'
import json,sys,base64
p=sys.argv[1]; a=json.load(open(p))
sig=bytearray(base64.b64decode(a["signature"])); sig[0]^=1
a["signature"]=base64.b64encode(bytes(sig)).decode(); json.dump(a,open(p,"w"))
PY
"$VERIFY" --dsn "$V2DSN" --anchors /tmp/v2-forged --pubkey /tmp/v2-anchor.pub >/dev/null 2>&1
assert_eq "…and refuses one whose signature does not match (exit 1)" "$?" "1"
assert_eq "fox blackbox integrity checks signatures too" "$($S blackbox integrity v2int 2>&1 | grep -c 'signed by key')" "1"
rm -rf /tmp/v2-forged
$S ledger export v2int > /tmp/v2int.jsonl 2>/dev/null
assert_eq "export has one line per ledger entry" "$(wc -l < /tmp/v2int.jsonl | tr -d ' ')" "$(pg pg-v2int "SELECT count(*) FROM bb.schema_ledger")"
"$VERIFY" --export /tmp/v2int.jsonl --anchors "$ANCH/v2int" >/dev/null 2>&1
assert_eq "fox-verify on the exported file agrees (exit 0)" "$?" "0"

# Forged edit: change an anchored entry, then rewrite the whole hash chain so the
# in-database check passes again. Only the anchors can catch this.
FORGE="SET session_replication_role = replica;
UPDATE bb.schema_ledger SET statement = statement || ' -- forged' WHERE id = (SELECT max(id) FROM bb.schema_ledger);
DO \$\$ DECLARE r record; prev text := ''; BEGIN
  FOR r IN SELECT id FROM bb.schema_ledger WHERE row_hash IS NOT NULL ORDER BY id LOOP
    UPDATE bb.schema_ledger SET prev_hash = prev WHERE id = r.id;
    UPDATE bb.schema_ledger s SET row_hash = bb._ledger_hash(s) WHERE s.id = r.id RETURNING s.row_hash INTO prev;
  END LOOP; END \$\$;"
pg pg-v2int "$FORGE" >/dev/null
# The chain alone is fooled; since B2 the free check also compares the newest
# entry with the record kept outside the database (started by the integrity
# checks above), whose hash the rewrite changed.
assert_eq "forged edit: the in-database hash chain is fooled" \
  "$(pg pg-v2int "SELECT broken FROM bb.ledger_verify()")" "0"
assert_eq "forged edit: …but the record kept outside the database catches it (fox blackbox verify)" \
  "$($S ledger verify v2int 2>&1 | grep -c 'ledger TAMPERED — entry #[0-9]* has changed since the record kept outside the database')" "1"
assert_eq "forged edit: integrity against the anchors is TAMPERED" "$(integrity_state v2int)" "TAMPERED"
"$VERIFY" --dsn "$V2DSN" --anchors "$ANCH/v2int" >/dev/null 2>&1
assert_eq "forged edit: fox-verify exits 1" "$?" "1"
$S admin revoke "$USER_EMAIL" --branch v2int >/dev/null 2>&1

fresh_branch v2int
# A verify first, which starts the branch's record outside the database (B2),
# unless the minute's check already has.
assert_eq "a verify records the newest entry outside the database" \
  "$($S ledger verify v2int 2>&1 | grep -c 'ledger intact.*newest entry #[0-9]* \(recorded\|matches the record\) outside the database (unsigned)')" "1"
pg pg-v2int "SET session_replication_role = replica; DELETE FROM bb.schema_ledger WHERE id = (SELECT max(id) FROM bb.schema_ledger)" >/dev/null
assert_eq "deleted newest anchored entry: the in-database chain still passes" \
  "$(pg pg-v2int "SELECT broken FROM bb.ledger_verify()")" "0"
assert_eq "deleted newest anchored entry: …and fox blackbox verify says entries were removed, in every edition" \
  "$($S ledger verify v2int 2>&1 | grep -c 'ledger TAMPERED — entries removed')" "1"
assert_eq "deleted newest anchored entry: integrity is TAMPERED" "$(integrity_state v2int)" "TAMPERED"

fresh_branch v2int
pg pg-v2int "SET session_replication_role = replica; DELETE FROM bb.schema_ledger" >/dev/null
assert_eq "wiped ledger: integrity is TAMPERED" "$(integrity_state v2int)" "TAMPERED"

fresh_branch v2int
pg pg-v2int "SET session_replication_role = replica; DELETE FROM bb.ledger_checkpoints" >/dev/null
assert_eq "the anchor files, not the database's copy, are the source of truth" "$(integrity_state v2int)" "INTACT"
$S branch delete v2int >/dev/null 2>&1; rm -rf "$ANCH/v2int" /tmp/v2int.jsonl

echo "### 3b. scheduled checkpoints"
$S stop >/dev/null 2>&1; sleep 1
FOX_CHECKPOINT_INTERVAL=15s $S start >/dev/null 2>&1; main_ready
BEFORE="$(count_main "SELECT count(*) FROM bb.ledger_checkpoints")"
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS v2sched" >/dev/null
gw "$KEY" main "CREATE TABLE v2sched(x int)" >/dev/null
AFTER="$BEFORE"
for i in $(seq 1 12); do
  AFTER="$(count_main "SELECT count(*) FROM bb.ledger_checkpoints")"
  [ -n "$BEFORE" ] && [ -n "$AFTER" ] && [ "$AFTER" -gt "$BEFORE" ] && break
  sleep 5
done
assert_eq "the scheduler anchors new entries on its own" \
  "$([ -n "$BEFORE" ] && [ -n "$AFTER" ] && [ "$AFTER" -gt "$BEFORE" ] && echo yes)" "yes"
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS v2sched; DROP TABLE IF EXISTS v2cp" >/dev/null
$S stop >/dev/null 2>&1; sleep 1
$S start >/dev/null 2>&1; sleep 5; main_ready

echo "### 4. branch from just before a ledger entry"
# Three full restores (CLI by xid, MCP by time, REST) — expect a few minutes.
for b in v2bb v2bb-rest v2bb-time v2bb-x; do $S branch delete "$b" >/dev/null 2>&1; done
# main's integrity result before branch-before runs. Not necessarily INTACT: the
# existing suite's resets delete main's ledger rows, which earlier anchors catch.
main_integrity() { $S ledger integrity main 2>&1 | grep '✗' | sort; }   # its problems, if any
MAIN_INTEGRITY_BEFORE="$(main_integrity)"
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS v2bb_keep; DROP TABLE IF EXISTS v2bb_old; DROP TABLE IF EXISTS v2bb_target; DROP TABLE IF EXISTS v2bb_after" >/dev/null
gw "$KEY" main "CREATE TABLE v2bb_keep(x int)" >/dev/null
gw "$KEY" main "INSERT INTO v2bb_keep SELECT generate_series(1,5)" >/dev/null
$S backup create >/dev/null 2>&1
gw "$KEY" main "INSERT INTO v2bb_keep SELECT generate_series(6,7)" >/dev/null   # after the backup, before the changes
sleep 1
pg pg-main "SET bb.v2 = 'off'; CREATE TABLE v2bb_old(x int)" >/dev/null       # an entry without capture (time fallback)
OLDID="$(pg pg-main "SELECT max(id) FROM bb.schema_ledger WHERE object_identity = 'public.v2bb_old'")"
sleep 1
gw "$KEY" main "CREATE TABLE v2bb_target(x int)" >/dev/null
TID="$(pg pg-main "SELECT max(id) FROM bb.schema_ledger WHERE object_identity = 'public.v2bb_target'")"
gw "$KEY" main "INSERT INTO v2bb_keep VALUES (8)" >/dev/null
gw "$KEY" main "CREATE TABLE v2bb_after(x int)" >/dev/null
assert_eq "the target entry has a captured transaction id" \
  "$(pg pg-main "SELECT (xid IS NOT NULL)::text FROM bb.ledger_ext WHERE ledger_id = $TID")" "true"
assert_eq "the fallback entry has none" \
  "$(pg pg-main "SELECT count(*) FROM bb.ledger_ext WHERE ledger_id = $OLDID")" "0"
assert_eq "fox ledger entries lists the entry id" "$($S ledger entries --limit 10 | awk '{print $1}' | grep -cx "$TID")" "1"
assert_eq "REST ledger entries lists it" \
  "$(curl -sk -H "$AUTH" "$API/api/branches/main/ledger/entries?limit=10" | python3 -c 'import sys,json; print(sum(1 for e in json.load(sys.stdin) if e["id"] == int(sys.argv[1])))' "$TID")" "1"
assert_eq "MCP ledger_entries lists it" "$(mcp_call ledger_entries '{"limit":10}' | awk '{print $1}' | grep -cx "$TID")" "1"

OUT="$($S ledger branch-before "$TID" --as v2bb 2>&1)"
$S branch owner v2bb "$USER_EMAIL" >/dev/null 2>&1
assert_eq "CLI branch-before succeeds" "$(echo "$OUT" | grep -c 'is ready')" "1"
assert_eq "it recovered to the entry's transaction id" "$(echo "$OUT" | grep -c 'target     xid')" "1"
assert_eq "the new branch is running" "$(sudo docker inspect -f '{{.State.Status}}' pg-v2bb 2>/dev/null)" "running"
assert_eq "rows written before the change are there (including after the backup)" "$(pg pg-v2bb 'SELECT count(*) FROM v2bb_keep')" "7"
assert_eq "an earlier change is there" "$(pg pg-v2bb "SELECT count(*) FROM pg_tables WHERE tablename = 'v2bb_old'")" "1"
assert_eq "the change itself is not" "$(pg pg-v2bb "SELECT count(*) FROM pg_tables WHERE tablename = 'v2bb_target'")" "0"
assert_eq "later changes are not" "$(pg pg-v2bb "SELECT count(*) FROM pg_tables WHERE tablename = 'v2bb_after'")" "0"
assert_eq "its ledger stops before the entry" "$(pg pg-v2bb "SELECT count(*) FROM bb.schema_ledger WHERE id >= $TID")" "0"
assert_eq "no recovery settings are left behind" \
  "$(pg pg-v2bb "SELECT count(*) FROM pg_file_settings WHERE name LIKE 'recovery_target%' OR name = 'restore_command'")" "0"
assert_eq "it is reachable through the gateway" "$(gw "$KEY" v2bb 'SELECT count(*) FROM v2bb_keep')" "7"
assert_eq "the guardrail is active on it" "$(gw "$KEY" v2bb 'DROP TABLE v2bb_keep' | grep -c 'guardrail')" "1"
assert_eq "main is untouched" \
  "$(pg pg-main "SELECT count(*) FROM pg_tables WHERE tablename IN ('v2bb_target','v2bb_after')")|$(pg pg-main 'SELECT count(*) FROM v2bb_keep')" "2|8"
assert_eq "main's ledger integrity result is unchanged" "$(main_integrity)" "$MAIN_INTEGRITY_BEFORE"

assert_eq "an existing branch name is refused" \
  "$($S ledger branch-before "$TID" --as v2bb 2>&1 | grep -c 'already exists')" "1"
gw "$KEY" main "DROP TABLE v2bb_keep" >/dev/null   # blocked by the guardrail: a BLOCKED entry
BID="$(pg pg-main "SELECT max(id) FROM bb.schema_ledger WHERE status = 'BLOCKED'")"
assert_eq "a BLOCKED entry is refused" "$($S ledger branch-before "$BID" --as v2bb-x 2>&1 | grep -c 'BLOCKED')" "1"
assert_eq "a refused request leaves nothing behind" "$(sudo docker inspect pg-v2bb-x >/dev/null 2>&1 || echo none)" "none"
assert_eq "an unknown entry is refused" "$($S ledger branch-before 999999999 --as v2bb-x 2>&1 | grep -c 'not found')" "1"
assert_eq "a source other than main is refused" "$($S ledger branch-before "$TID" --branch v2bb --as v2bb-x 2>&1 | grep -c 'only main')" "1"
assert_eq "a bad entry id is a usage error" "$($S ledger branch-before abc >/dev/null 2>&1; echo $?)" "2"
assert_eq "REST: unknown entry is 404" \
  "$(curl -sk -o /dev/null -w '%{http_code}' -X POST -H "$AUTH" "$API/api/branches/main/ledger/999999999/branch")" "404"
assert_eq "REST: BLOCKED entry is 400" \
  "$(curl -sk -o /dev/null -w '%{http_code}' -X POST -H "$AUTH" "$API/api/branches/main/ledger/$BID/branch")" "400"
assert_eq "REST: existing name is 409" \
  "$(curl -sk -o /dev/null -w '%{http_code}' -X POST -H "$AUTH" -d '{"name":"v2bb"}' "$API/api/branches/main/ledger/$TID/branch")" "409"
assert_eq "MCP lists branch_before_change" \
  "$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | env FOX_API_KEY="$KEY" "$S" mcp 2>/dev/null | grep -c 'branch_before_change')" "1"
assert_eq "MCP: BLOCKED entry is refused" "$(mcp_call branch_before_change "{\"entry_id\":$BID,\"name\":\"v2bb-x\"}" | grep -c 'BLOCKED')" "1"

assert_eq "REST branch-before creates the branch" \
  "$(curl -sk --max-time 1200 -X POST -H "$AUTH" -d '{"name":"v2bb-rest"}' "$API/api/branches/main/ledger/$TID/branch" | jget branch)" "v2bb-rest"
assert_eq "REST branch holds main before the change" \
  "$(pg pg-v2bb-rest "SELECT count(*) FROM pg_tables WHERE tablename = 'v2bb_target'")|$(pg pg-v2bb-rest 'SELECT count(*) FROM v2bb_keep')" "0|7"

assert_eq "MCP branch-before by time (entry without capture) succeeds" \
  "$(mcp_call branch_before_change "{\"entry_id\":$OLDID,\"name\":\"v2bb-time\"}" | grep -c 'recovered to time')" "1"
assert_eq "time fallback excludes the change and keeps earlier rows" \
  "$(pg pg-v2bb-time "SELECT count(*) FROM pg_tables WHERE tablename = 'v2bb_old'")|$(pg pg-v2bb-time 'SELECT count(*) FROM v2bb_keep')" "0|7"

$S branch delete v2bb >/dev/null 2>&1
assert_eq "the branch deletes like any other" "$(sudo docker inspect pg-v2bb >/dev/null 2>&1 || echo gone)" "gone"
for b in v2bb-rest v2bb-time v2bb-x; do $S branch delete "$b" >/dev/null 2>&1; done
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS v2bb_keep; DROP TABLE IF EXISTS v2bb_old; DROP TABLE IF EXISTS v2bb_target; DROP TABLE IF EXISTS v2bb_after" >/dev/null

echo "### 5. Blackbox names (aliases of the ledger command, routes and tools)"
assert_eq "fox blackbox verify matches fox ledger verify" "$($S blackbox verify main 2>&1)" "$($S ledger verify main 2>&1)"
assert_eq "fox blackbox entries matches fox ledger entries" "$($S blackbox entries --limit 5 2>&1)" "$($S ledger entries --limit 5 2>&1)"
assert_eq "fox blackbox integrity matches fox ledger integrity" \
  "$($S blackbox integrity main 2>&1 | head -1 | grep -o 'INTACT\|TAMPERED')" "$($S ledger integrity main 2>&1 | head -1 | grep -o 'INTACT\|TAMPERED')"
assert_eq "REST /blackbox/verify matches /ledger/verify" \
  "$(curl -sk -H "$AUTH" "$API/api/branches/main/blackbox/verify")" "$(curl -sk -H "$AUTH" "$API/api/branches/main/ledger/verify")"
assert_eq "REST /blackbox keeps the ledger columns" \
  "$(curl -sk -H "$AUTH" "$API/api/branches/main/blackbox?limit=1" | jcols)" \
  "at,actor,actor_kind,tool,branch,command_tag,object_identity,statement,status,risk"
assert_eq "REST /blackbox/entries answers" \
  "$(curl -sk -o /dev/null -w '%{http_code}' -H "$AUTH" "$API/api/branches/main/blackbox/entries?limit=1")" "200"
assert_eq "REST /blackbox routes require auth like the originals" \
  "$(curl -sk -o /dev/null -w '%{http_code}' "$API/api/branches/main/blackbox/verify")" "401"
assert_eq "MCP lists both the Blackbox and the original tool names" \
  "$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | env FOX_API_KEY="$KEY" "$S" mcp 2>/dev/null | python3 -c 'import sys,json; n={t["name"] for t in json.load(sys.stdin)["result"]["tools"]}; print(all(x in n for x in ["verify_blackbox","blackbox_integrity","blackbox_entries","verify_ledger","ledger_integrity","ledger_entries"]))')" "True"
assert_eq "MCP blackbox_integrity matches ledger_integrity" \
  "$(mcp_call blackbox_integrity '{"branch":"main"}' | head -1 | grep -o 'INTACT\|TAMPERED')" "$(mcp_call ledger_integrity '{"branch":"main"}' | head -1 | grep -o 'INTACT\|TAMPERED')"
assert_eq "MCP verify_blackbox matches verify_ledger" \
  "$(mcp_call verify_blackbox '{"branch":"main"}')" "$(mcp_call verify_ledger '{"branch":"main"}')"

echo "### 5b. Blackbox page: filters, session column (L5)"
# A table name of its own per run: the ledger is append-only and nothing clears
# it between runs, so a fixed name counted the previous run's entries as well.
PT="v2page_$(date +%s)"
gw "$KEY" main "CREATE TABLE $PT(x int)" >/dev/null
gw "$KEY" main "ALTER TABLE $PT ADD COLUMN y int; ALTER TABLE $PT DROP COLUMN y" >/dev/null
lcols() { curl -sk -H "$AUTH" "$API/api/branches/main/ledger?$1" | jcols; }
lcount() { curl -sk -H "$AUTH" "$API/api/branches/main/ledger?$1" | python3 -c 'import sys,json; print(len(json.load(sys.stdin)["rows"]))'; }
assert_eq "with=session adds the session column" "$(lcols 'limit=1&with=session')" \
  "at,actor,actor_kind,tool,branch,command_tag,object_identity,statement,status,risk,session"
assert_eq "without it the columns are unchanged" "$(lcols 'limit=1')" \
  "at,actor,actor_kind,tool,branch,command_tag,object_identity,statement,status,risk"
# with=chain is how the console shows that an entry is linked to the one before,
# and how it knows an entry's id at all — without which it could not offer to
# branch from before a change.
assert_eq "with=chain adds the id and the two hashes" "$(lcols 'limit=1&with=chain')" \
  "at,actor,actor_kind,tool,branch,command_tag,object_identity,statement,status,risk,id,prev_hash,row_hash"
assert_eq "…and both together, which is what the page asks for" "$(lcols 'limit=1&with=session,chain')" \
  "at,actor,actor_kind,tool,branch,command_tag,object_identity,statement,status,risk,session,id,prev_hash,row_hash"
assert_eq "an unknown `with` value is ignored, not passed to the database" "$(lcols 'limit=1&with=nonsense')" \
  "at,actor,actor_kind,tool,branch,command_tag,object_identity,statement,status,risk"
# The hashes must be real and actually chain. The chain runs in ledger id order,
# which is not always the order the page shows: the list is sorted by time, and an
# entry recorded from an exception handler (a BLOCKED change) can carry an earlier
# timestamp than an entry with a lower id. So the pairs are matched by id.
CHAIN="$(curl -sk -H "$AUTH" "$API/api/branches/main/ledger?limit=50&with=chain" | python3 -c '
import sys, json
d = json.load(sys.stdin); c = {n: i for i, n in enumerate(d["columns"])}
by_id = {int(r[c["id"]]): r for r in d["rows"]}
pairs = [(i, i - 1) for i in sorted(by_id, reverse=True) if i - 1 in by_id]
if not pairs:
    print("no-adjacent-pair"); raise SystemExit
linked = all(by_id[a][c["prev_hash"]] == by_id[b][c["row_hash"]] for a, b in pairs)
hashes = all(len(by_id[i][c["row_hash"]] or "") == 64 for i in by_id)
print(f"{len(pairs)}-pairs", "linked" if linked else "broken", "sha256" if hashes else "short")')"
assert_eq "every hash the page receives chains to the entry before it" \
  "$(echo "$CHAIN" | cut -d" " -f2-)" "linked sha256"
assert_eq "table filter" "$(lcount "table=$PT&limit=50")" "3"
assert_eq "table + risk filter" "$(lcount "table=$PT&risk=drop-column&limit=50")" "1"
TODAY="$(pg pg-main "SELECT to_char(now(),'YYYY-MM-DD')")"
assert_eq "date range filter includes today" "$(lcount "table=$PT&since=$TODAY&until=$TODAY%2023:59:59&limit=50")" "3"
assert_eq "date range filter excludes an earlier day" "$(lcount "table=$PT&until=2000-01-01%2023:59:59&limit=50")" "0"
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS $PT" >/dev/null

echo "### 6. Blackbox policy gate (warn / block — docs/policy-errors.md)"
# gwv: psql through the gateway with SQLSTATEs shown ("NOTICE:  BBX02: …").
gwv() { PGPASSWORD="$1" psql "$GATEWAY/$2" -X -v VERBOSITY=verbose -tAc "$3" 2>&1; }
detail() { grep -m1 '^DETAIL:' | sed 's/^DETAIL:  //'; }
reset_rules() {
  for r in alter-column-type drop-column drop-index grant-to-public; do
    $S policy warn "$r" >/dev/null 2>&1; $S policy enable "$r" >/dev/null 2>&1
  done
  $S policy remove v2pol-custom >/dev/null 2>&1
  $S admin revoke "$USER_EMAIL" >/dev/null 2>&1
}
reset_rules
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS v2pol; DROP TABLE IF EXISTS v2pol_forbidden; DROP TABLE IF EXISTS v2pol_ok" >/dev/null
gw "$KEY" main "CREATE TABLE v2pol(a int, b int, c text)" >/dev/null

assert_eq "the four built-in rules are installed, all warn" \
  "$(pg pg-main "SELECT string_agg(rule_id||':'||action, ',' ORDER BY rule_id) FROM bb.policy_rules WHERE builtin")" \
  "alter-column-type:warn,drop-column:warn,drop-index:warn,grant-to-public:warn"
assert_eq "the gate fires after the guardrail (name order)" \
  "$(pg pg-main "SELECT string_agg(evtname, ',' ORDER BY evtname) FROM pg_event_trigger WHERE evtname IN ('bb_guard_start','bb_policy_start')")" \
  "bb_guard_start,bb_policy_start"
assert_eq "fox policy lists the rules" "$($S policy list | grep -c 'alter-column-type\|drop-column\|drop-index\|grant-to-public')" "4"

EVB="$(pg pg-main "SELECT coalesce(max(id),0) FROM bb.ledger_policy_evaluations")"
OUT="$(gwv "$KEY" main "ALTER TABLE v2pol ALTER COLUMN a TYPE bigint")"
assert_eq "warn: the statement runs" \
  "$(pg pg-main "SELECT data_type FROM information_schema.columns WHERE table_name='v2pol' AND column_name='a'")" "bigint"
assert_eq "warn: a NOTICE with SQLSTATE BBX02" "$(echo "$OUT" | grep -c '^NOTICE:  BBX02: Blackbox policy warning: .*(rule alter-column-type)')" "1"
assert_eq "warn: DETAIL is the contract JSON" \
  "$(echo "$OUT" | detail | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d["v"], d["rule_id"], d["action"], d["command"], d["blackbox_id"], d["override"], isinstance(d["evaluation_id"], int))')" \
  "1 alter-column-type warn ALTER TABLE None None True"
assert_eq "warn: the evaluation is recorded" \
  "$(pg pg-main "SELECT count(*) FROM bb.ledger_policy_evaluations WHERE id > $EVB AND rule_id='alter-column-type' AND action='warn'")" "1"
gw "$KEY" main "CREATE INDEX v2pol_b ON v2pol(b)" >/dev/null
assert_eq "warn: DROP INDEX" "$(gwv "$KEY" main "DROP INDEX v2pol_b" | grep -c 'BBX02: .*(rule drop-index)')" "1"
assert_eq "warn: GRANT … TO PUBLIC" "$(gwv "$KEY" main "GRANT SELECT ON v2pol TO PUBLIC" | grep -c 'BBX02: .*(rule grant-to-public)')" "1"
assert_eq "an ordinary change triggers nothing" "$(gwv "$KEY" main "ALTER TABLE v2pol ADD COLUMN d int" | grep -c 'BBX0')" "0"
assert_eq "SET/DROP DEFAULT is not taken for dropping a column" \
  "$(gwv "$KEY" main "ALTER TABLE v2pol ALTER COLUMN d SET DEFAULT 1; ALTER TABLE v2pol ALTER COLUMN d DROP DEFAULT" | grep -c 'drop-column')" "0"

$S policy block drop-column >/dev/null 2>&1
assert_eq "fox policy block sets the action" "$(pg pg-main "SELECT action FROM bb.policy_rules WHERE rule_id='drop-column'")" "block"
OUT="$(gwv "$KEY" main "ALTER TABLE v2pol DROP COLUMN c")"
assert_eq "block: an ERROR with SQLSTATE BBX01" "$(echo "$OUT" | grep -c '^ERROR:  BBX01: Blackbox policy: .*(rule drop-column)')" "1"
assert_eq "block: the statement did not run" \
  "$(pg pg-main "SELECT count(*) FROM information_schema.columns WHERE table_name='v2pol' AND column_name='c'")" "1"
BD="$(echo "$OUT" | detail)"
assert_eq "block: DETAIL is the contract JSON" \
  "$(echo "$BD" | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d["v"], d["rule_id"], d["action"], d["override"], d["impact"], isinstance(d["evaluation_id"], int), isinstance(d["blackbox_id"], int))')" \
  "1 drop-column block db_admin None True True"
BBID="$(echo "$BD" | python3 -c 'import sys,json; print(json.load(sys.stdin)["blackbox_id"])' 2>/dev/null)"
assert_eq "block: recorded as a BLOCKED Blackbox entry (risk policy) that survived the rollback" \
  "$(pg pg-main "SELECT status||'/'||risk||'/'||command_tag FROM bb.schema_ledger WHERE id=${BBID:-0}")" "BLOCKED/policy/ALTER TABLE"
assert_eq "block: its evaluation survived the rollback" "$(pg pg-main "SELECT action FROM bb.ledger_policy_evaluations WHERE blackbox_id=${BBID:-0}")" "block"
assert_eq "block: the HINT names the override" "$(echo "$OUT" | grep -c "^HINT:  .*bb.policy_allow = 'drop-column'")" "1"
assert_eq "block: a non-admin's bb.policy_allow is ignored" \
  "$(gwv "$KEY" main "SET bb.policy_allow = 'drop-column'; ALTER TABLE v2pol DROP COLUMN c" | grep -c 'BBX01')" "1"
assert_eq "block: turning bb.v2 off in the session does not bypass it" \
  "$(gwv "$KEY" main "SET bb.v2 = 'off'; ALTER TABLE v2pol DROP COLUMN c" | grep -c 'BBX01')" "1"
assert_eq "the hash chain still verifies with policy BLOCKED entries" \
  "$(curl -sk -H "$AUTH" "$API/api/branches/main/ledger/verify" | python3 -c 'import sys,json; print(json.load(sys.stdin)["rows"][0][2])')" "0"

$S admin grant "$USER_EMAIL" --branch main >/dev/null 2>&1
assert_eq "admin: bb.allow_destructive does not override a policy rule" \
  "$(gwv "$KEY" main "SET bb.allow_destructive = on; ALTER TABLE v2pol DROP COLUMN c" | grep -c 'BBX01')" "1"
EVB="$(pg pg-main "SELECT coalesce(max(id),0) FROM bb.ledger_policy_evaluations")"
OUT="$(gwv "$KEY" main "SET bb.policy_allow = 'drop-column'; ALTER TABLE v2pol DROP COLUMN c")"
assert_eq "admin: bb.policy_allow overrides that rule" \
  "$(pg pg-main "SELECT count(*) FROM information_schema.columns WHERE table_name='v2pol' AND column_name='c'")|$(echo "$OUT" | grep -c 'BBX01')" "0|0"
assert_eq "admin: the override is recorded as allowed" \
  "$(pg pg-main "SELECT count(*) FROM bb.ledger_policy_evaluations WHERE id > $EVB AND rule_id='drop-column' AND action='allowed'")" "1"
assert_eq "admin: the change's capture row records the override" \
  "$(pg pg-main "SELECT e.override_used FROM bb.ledger_ext e JOIN bb.schema_ledger s ON s.id=e.ledger_id WHERE s.object_identity='public.v2pol' AND s.command_tag='ALTER TABLE' ORDER BY s.id DESC LIMIT 1")" "t"

assert_eq "REST: rules listed" \
  "$(curl -sk -H "$AUTH" "$API/api/branches/main/policies" | python3 -c 'import sys,json; print(sum(1 for r in json.load(sys.stdin) if r["builtin"]))')" "4"
assert_eq "REST: an admin can change a rule (200)" \
  "$(curl -sk -o /dev/null -w '%{http_code}' -X PUT -H "$AUTH" -d '{"action":"warn"}' "$API/api/branches/main/policies/drop-column")" "200"
assert_eq "REST: the change took effect and names who made it" \
  "$(pg pg-main "SELECT action||'/'||updated_by FROM bb.policy_rules WHERE rule_id='drop-column'")" "warn/$USER_EMAIL"
assert_eq "REST: unknown rule is 404" \
  "$(curl -sk -o /dev/null -w '%{http_code}' -X PUT -H "$AUTH" -d '{"action":"warn"}' "$API/api/branches/main/policies/nope")" "404"
assert_eq "REST: a built-in rule can't be removed (409)" \
  "$(curl -sk -o /dev/null -w '%{http_code}' -X DELETE -H "$AUTH" "$API/api/branches/main/policies/drop-index")" "409"
$S admin revoke "$USER_EMAIL" --branch main >/dev/null 2>&1
assert_eq "REST: a non-admin can't change a rule (403)" \
  "$(curl -sk -o /dev/null -w '%{http_code}' -X PUT -H "$AUTH" -d '{"action":"block"}' "$API/api/branches/main/policies/drop-column")" "403"

# L4/H8: the console used to log every user in as the shared db_client role,
# which is never in db_admin, so nobody could override the guardrail from it.
cq() { curl -sk -X POST -H "$AUTH" -H 'Content-Type: application/json' "$API/api/branches/main/query" \
  -d "$(python3 -c 'import json,sys; print(json.dumps({"sql": sys.argv[1], "allow_destructive": sys.argv[2] == "1"}))' "$1" "${2:-0}")"; }
admins_you() { curl -sk -H "$AUTH" "$API/api/branches/main/admins" | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d["you"], d["you_are_admin"])'; }
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS v2console" >/dev/null
cq "CREATE TABLE v2console(x int)" >/dev/null
assert_eq "console: runs as the signed-in user" \
  "$(cq 'SELECT session_user' | python3 -c 'import sys,json; print(json.load(sys.stdin)["rows"][0][0])')" "$USER_EMAIL"
# L4: the console shows a value, not the Go type pgx decoded it into. A uuid
# column reached the page as a list of 16 numbers, an interval as
# {"Microseconds":…}, an inet with its quotes and a bytea as mangled text.
cells() { cq "$1" | python3 -c 'import sys,json; print(json.load(sys.stdin)["rows"][0][0])'; }
assert_eq "console: a uuid is a uuid, not 16 numbers" \
  "$(cells "SELECT 'c340984e-87bf-4006-a013-72aca6fc7d77'::uuid")" "c340984e-87bf-4006-a013-72aca6fc7d77"
assert_eq "console: an array of uuids keeps them readable" \
  "$(cells "SELECT ARRAY['c340984e-87bf-4006-a013-72aca6fc7d77'::uuid]")" '["c340984e-87bf-4006-a013-72aca6fc7d77"]'
assert_eq "console: an interval reads as Postgres writes it" \
  "$(cells "SELECT '1 day 2 hours'::interval")" "1 day 02:00:00"
assert_eq "console: an inet carries no quotes" "$(cells "SELECT '192.168.1.1'::inet")" "192.168.1.1/32"
assert_eq "console: a bytea is hex, not raw bytes" "$(cells "SELECT decode('0102','hex')")" '\x0102'
# …and the types that already read well are untouched.
assert_eq "console: numeric, jsonb, arrays and timestamps are unchanged" \
  "$(cells 'SELECT 1234.5678::numeric')|$(cells $'SELECT \'{"a":1}\'::jsonb')|$(cells 'SELECT ARRAY[1,2,3]')|$(cells "SELECT 'hi'::text")" \
  '1234.5678|{"a":1}|[1,2,3]|hi'
assert_eq "REST: admins says the caller is not one" "$(admins_you)" "$USER_EMAIL False"
assert_eq "console: a non-admin's override is still refused" "$(cq 'DROP TABLE v2console' 1 | grep -c 'blocked by policy')" "1"
assert_eq "REST: a non-admin can't grant override permission (403)" \
  "$(curl -sk -o /dev/null -w '%{http_code}' -X POST -H "$AUTH" -d "{\"email\":\"$USER_EMAIL\"}" "$API/api/branches/main/admins")" "403"
$S admin grant "$USER_EMAIL" --branch main >/dev/null 2>&1
assert_eq "REST: admins says the caller now is one" "$(admins_you)" "$USER_EMAIL True"
assert_eq "console: without the override an admin is still blocked" "$(cq 'DROP TABLE v2console' | grep -c 'blocked by policy')" "1"
assert_eq "console: with the override an admin's DROP goes through" \
  "$(cq 'DROP TABLE v2console' 1 | grep -c '"error"')|$(pg pg-main "SELECT to_regclass('public.v2console') IS NULL")" "0|t"
assert_eq "REST: granting an account that doesn't exist is 404" \
  "$(curl -sk -o /dev/null -w '%{http_code}' -X POST -H "$AUTH" -d '{"email":"nobody@foxbyte.dev"}' "$API/api/branches/main/admins")" "404"
assert_eq "REST: revoking someone who isn't an admin is 404" \
  "$(curl -sk -o /dev/null -w '%{http_code}' -X DELETE -H "$AUTH" "$API/api/branches/main/admins/nobody@foxbyte.dev")" "404"
# A policy rule (BBX01) is overridden per rule, not by allow_destructive; the
# console's "Allow & run again" used to send the wrong one for a rule.
cqr() { local sql="$1"; shift; curl -sk -X POST -H "$AUTH" -H 'Content-Type: application/json' "$API/api/branches/main/query" \
  -d "$(python3 -c 'import json,sys; print(json.dumps({"sql": sys.argv[1], "allow_rules": sys.argv[2:]}))' "$sql" "$@")"; }
$S policy block drop-column >/dev/null 2>&1
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS v2console2" >/dev/null
cq "CREATE TABLE v2console2(a int, b int, c int)" >/dev/null
assert_eq "console: allow_destructive does not override a policy rule" "$(cq 'ALTER TABLE v2console2 DROP COLUMN b' 1 | grep -c 'BBX01')" "1"
assert_eq "console: allow_rules overrides that rule for an admin" \
  "$(cqr 'ALTER TABLE v2console2 DROP COLUMN b' drop-column | grep -c '"error"')|$(pg pg-main "SELECT count(*) FROM information_schema.columns WHERE table_name='v2console2' AND column_name='b'")" "0|0"
assert_eq "console: a malformed rule id is refused (400)" \
  "$(curl -sk -o /dev/null -w '%{http_code}' -X POST -H "$AUTH" -H 'Content-Type: application/json' -d '{"sql":"SELECT 1","allow_rules":["DROP; x"]}' "$API/api/branches/main/query")" "400"
$S admin revoke "$USER_EMAIL" --branch main >/dev/null 2>&1
assert_eq "console: allow_rules is ignored for a non-admin" "$(cqr 'ALTER TABLE v2console2 DROP COLUMN c' drop-column | grep -c 'BBX01')" "1"
$S policy warn drop-column >/dev/null 2>&1
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS v2console2" >/dev/null
assert_eq "REST: check previews matches without running" \
  "$(curl -sk -X POST -H "$AUTH" -d '{"sql":"ALTER TABLE v2pol DROP COLUMN b"}' "$API/api/branches/main/policies/check" | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d["command"], ",".join(m["rule_id"] for m in d["matches"]))')" \
  "ALTER TABLE drop-column"
assert_eq "REST: evaluations listed" \
  "$(curl -sk -H "$AUTH" "$API/api/branches/main/policies/evaluations?limit=5" | python3 -c 'import sys,json; print(len(json.load(sys.stdin)) > 0)')" "True"

assert_eq "CLI check shows the matching rule" "$($S policy check "ALTER TABLE v2pol DROP COLUMN b" | grep -c 'WARN.*drop-column')" "1"
$S policy block drop-column >/dev/null 2>&1
assert_eq "CLI check exits 1 when a rule would block" "$($S policy check "ALTER TABLE v2pol DROP COLUMN b" >/dev/null 2>&1; echo $?)" "1"
assert_eq "MCP policy_check" "$(mcp_call policy_check '{"sql":"ALTER TABLE v2pol DROP COLUMN b"}' | grep -c 'BLOCK.*drop-column')" "1"
assert_eq "clients can't change rules directly" "$(gw "$KEY" main "UPDATE bb.policy_rules SET action='warn'" | grep -c 'permission denied')" "1"

# Fail-safe: when an evaluation can't be recorded, a warn rule never blocks, and
# a block still refuses (with evaluation_id null).
pg pg-main "ALTER TABLE bb.ledger_policy_evaluations ADD CONSTRAINT v2pol_fail CHECK (false) NOT VALID" >/dev/null
OUT="$(gwv "$KEY" main "ALTER TABLE v2pol ALTER COLUMN b TYPE bigint")"
assert_eq "fail-safe: a warn rule that can't record lets the statement run" \
  "$(pg pg-main "SELECT data_type FROM information_schema.columns WHERE table_name='v2pol' AND column_name='b'")|$(echo "$OUT" | grep -c 'evaluation skipped')" "bigint|1"
OUT="$(gwv "$KEY" main "ALTER TABLE v2pol DROP COLUMN b")"
assert_eq "fail-safe: a block still refuses, evaluation_id null" \
  "$(echo "$OUT" | grep -c 'BBX01')|$(echo "$OUT" | detail | python3 -c 'import sys,json; print(json.load(sys.stdin)["evaluation_id"])')" "1|None"
$S policy warn drop-column >/dev/null 2>&1
pg pg-main "ALTER TABLE bb.ledger_policy_evaluations DROP CONSTRAINT v2pol_fail" >/dev/null

$S policy block drop-column >/dev/null 2>&1
pg pg-main "ALTER EVENT TRIGGER bb_policy_start DISABLE" >/dev/null
assert_eq "kill switch: a disabled gate doesn't block" "$(gwv "$KEY" main "ALTER TABLE v2pol DROP COLUMN b" | grep -c 'BBX0')" "0"
pg pg-main "ALTER EVENT TRIGGER bb_policy_start ENABLE" >/dev/null
$S policy warn drop-column >/dev/null 2>&1

HB="$(pg pg-main "SELECT coalesce(max(id),0) FROM bb.policy_rule_history")"
$S policy add v2pol-custom --command "CREATE TABLE" --pattern 'v2pol_forbidden' --block --reason "test rule" >/dev/null 2>&1
assert_eq "custom block rule refuses a matching statement" \
  "$(gwv "$KEY" main "CREATE TABLE v2pol_forbidden(x int)" | grep -c 'BBX01: .*(rule v2pol-custom)')" "1"
assert_eq "…and nothing else" "$(gwv "$KEY" main "CREATE TABLE v2pol_ok(x int)" | grep -c 'BBX0')" "0"
$S policy disable v2pol-custom >/dev/null 2>&1
assert_eq "a disabled rule doesn't fire" "$(gwv "$KEY" main "CREATE TABLE v2pol_forbidden(x int)" | grep -c 'BBX0')" "0"
assert_eq "rule changes are recorded with who made them" \
  "$(pg pg-main "SELECT string_agg(change||':'||changed_by, ',' ORDER BY id) FROM bb.policy_rule_history WHERE id > $HB AND rule_id='v2pol-custom'")" \
  "insert:fox-cli,update:fox-cli"
assert_eq "an invalid pattern is refused" \
  "$($S policy add v2pol-bad --command "CREATE TABLE" --pattern '(' --reason x 2>&1 | grep -c 'invalid pattern')" "1"
assert_eq "a built-in rule can't be removed" "$($S policy remove drop-index 2>&1 | grep -c 'built-in')" "1"
assert_eq "evaluations are append-only" \
  "$(sudo docker exec pg-main psql -U dbadmin -d appdb -tAc "DELETE FROM bb.ledger_policy_evaluations" 2>&1 | grep -c 'append-only')" "1"

assert_eq "the guardrail's DROP TABLE error is unchanged (42501) and adds no policy notice" \
  "$(gwv "$KEY" main "DROP TABLE v2pol" | grep -c '^ERROR:  42501: guardrail: DROP TABLE is blocked by policy (set bb.allow_destructive=on to override)')|$(gwv "$KEY" main "DROP TABLE v2pol" | grep -c 'BBX0')" \
  "1|0"
$S policy block drop-index >/dev/null 2>&1
$S blackbox upgrade main >/dev/null 2>&1
assert_eq "reinstalling keeps rule changes" "$(pg pg-main "SELECT action FROM bb.policy_rules WHERE rule_id='drop-index'")" "block"
assert_eq "reinstalling keeps one gate trigger" "$(pg pg-main "SELECT count(*) FROM pg_event_trigger WHERE evtname='bb_policy_start'")" "1"

reset_rules
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS v2pol; DROP TABLE IF EXISTS v2pol_forbidden; DROP TABLE IF EXISTS v2pol_ok" >/dev/null

echo "### 6b. rules and risk flags judge the statement that runs (H5, H15, H4, H2)"
# Rules and risk flags used to match everything a client sent in one message —
# comments, string literals and every other statement in it.
reset_rules
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS v2stm; DROP TABLE IF EXISTS v2stm_a; DROP TABLE IF EXISTS v2stm_b" >/dev/null
gw "$KEY" main "CREATE TABLE v2stm(a int, b int, c int, d int, e int)" >/dev/null

read -r -d '' TOK_SQL <<'SQL'
SELECT string_agg(pos || '=' || body, ' | ' ORDER BY pos) FROM bb._sql_statements(
$q$ALTER TABLE t ADD c text DEFAULT 'a;b''drop column'; -- drop column x
ALTER TABLE "we;ird" DROP COLUMN y /* nested /* drop column */ still */; CREATE FUNCTION f() RETURNS int AS $body$ SELECT 1; -- drop column $body$ LANGUAGE sql; SELECT E'it\'s; drop column', $1, a$b$q$)
SQL
read -r -d '' TOK_WANT <<'WANT'
1=ALTER TABLE t ADD c text DEFAULT '' | 2=ALTER TABLE "we;ird" DROP COLUMN y | 3=CREATE FUNCTION f() RETURNS int AS '' LANGUAGE sql | 4=SELECT E'', $1, a$b
WANT
assert_eq "tokenizer: statements split with comments removed and literals emptied" "$(pg pg-main "$TOK_SQL")" "$TOK_WANT"
read -r -d '' MB_SQL <<'SQL'
SELECT count(*) FROM bb._sql_statements('héllo ünïcode; ALTER TABLE t ADD x text DEFAULT ''ü;ß''')
SQL
assert_eq "tokenizer: multibyte text" "$(pg pg-main "$MB_SQL")" "2"
read -r -d '' TAG_SQL <<'SQL'
SELECT bb._statement_has_tag('CREATE UNIQUE INDEX CONCURRENTLY i ON t(a)','CREATE INDEX')::text
    || bb._statement_has_tag('CREATE OR REPLACE VIEW v AS SELECT 1','CREATE VIEW')::text
    || bb._statement_has_tag('ALTER VIEW "table" RENAME TO x','ALTER TABLE')::text
SQL
assert_eq "tag matching (modifiers skipped; a quoted \"table\" is not a keyword)" "$(pg pg-main "$TAG_SQL")" "truetruefalse"

EVB="$(pg pg-main "SELECT coalesce(max(id),0) FROM bb.ledger_policy_evaluations")"
assert_eq "warn: a string literal mentioning the rule doesn't trigger it" \
  "$(gwv "$KEY" main "ALTER TABLE v2stm ADD COLUMN note text DEFAULT 'drop column later'" | grep -c 'BBX02')" "0"
assert_eq "warn: a comment mentioning the rule doesn't trigger it" \
  "$(gwv "$KEY" main "$(printf -- '-- drop column soon\nALTER TABLE v2stm ADD COLUMN n2 int')" | grep -c 'BBX02')" "0"
assert_eq "warn: add then drop in one run warns once, for the drop" \
  "$(gwv "$KEY" main "ALTER TABLE v2stm ADD COLUMN n3 int; ALTER TABLE v2stm DROP COLUMN n3" | grep -c 'BBX02: .*(rule drop-column)')|$(pg pg-main "SELECT count(*) FROM bb.ledger_policy_evaluations WHERE id > $EVB AND rule_id='drop-column'")" "1|1"
assert_eq "warn: a comment inside the statement doesn't hide it" \
  "$(gwv "$KEY" main "ALTER TABLE v2stm DROP /* x */ COLUMN n2" | grep -c 'BBX02: .*(rule drop-column)')" "1"
assert_eq "risk: a literal mentioning drop column is not flagged" \
  "$(pg pg-main "SELECT status||'/'||coalesce(risk,'-') FROM bb.schema_ledger WHERE object_identity='public.v2stm' AND statement LIKE '%note text%' ORDER BY id DESC LIMIT 1")" "APPLIED/-"
gw "$KEY" main "ALTER TABLE v2stm ADD COLUMN r2 int; ALTER TABLE v2stm DROP COLUMN r2" >/dev/null
assert_eq "risk: in add-then-drop only the drop is flagged" \
  "$(pg pg-main "SELECT string_agg(status||'/'||coalesce(risk,'-'), ',' ORDER BY id) FROM (SELECT * FROM bb.schema_ledger WHERE object_identity='public.v2stm' ORDER BY id DESC LIMIT 2) x")" \
  "APPLIED/-,FLAGGED/drop-column"
assert_eq "preview: a literal doesn't match" \
  "$($S policy check "ALTER TABLE v2stm ADD COLUMN x text DEFAULT 'drop column'" 2>&1 | grep -c 'drop-column')" "0"
assert_eq "preview: a drop in a multi-statement text matches" \
  "$($S policy check "ALTER TABLE v2stm ADD COLUMN x int; ALTER TABLE v2stm DROP COLUMN x" 2>&1 | grep -c 'drop-column')" "1"

$S policy block drop-column >/dev/null 2>&1
assert_eq "block: a harmless statement with the phrase in a literal runs" \
  "$(gwv "$KEY" main "ALTER TABLE v2stm ADD COLUMN n5 text DEFAULT 'drop column'" | grep -c 'ERROR')|$(pg pg-main "SELECT count(*) FROM information_schema.columns WHERE table_name='v2stm' AND column_name='n5'")" "0|1"
EVB="$(pg pg-main "SELECT coalesce(max(id),0) FROM bb.ledger_policy_evaluations")"
S0=$(date +%s)
OUT="$(PGPASSWORD="$KEY" timeout 60 psql "$GATEWAY/main" -X -v VERBOSITY=verbose -tAc "ALTER TABLE v2stm ADD COLUMN n4 int; ALTER TABLE v2stm DROP COLUMN e" 2>&1)"
assert_eq "block: add then drop in one run is refused without hanging (it deadlocked before)" \
  "$(echo "$OUT" | grep -c 'BBX01: .*(rule drop-column)')|$([ $(( $(date +%s) - S0 )) -lt 30 ] && echo fast)" "1|fast"
assert_eq "block: …the whole run is rolled back" \
  "$(pg pg-main "SELECT count(*) FROM information_schema.columns WHERE table_name='v2stm' AND column_name='n4'")" "0"
assert_eq "block: …the evaluation is still recorded, and the skipped Blackbox entry is announced" \
  "$(pg pg-main "SELECT count(*) FROM bb.ledger_policy_evaluations WHERE id > $EVB AND rule_id='drop-column' AND action='block'")|$(echo "$OUT" | grep -c 'not recorded in Blackbox, because this transaction has already written to it')" "1|1"
assert_eq "block: DDL inside a DO block is still caught" \
  "$(gwv "$KEY" main 'DO $$ BEGIN ALTER TABLE v2stm DROP COLUMN d; END $$' | grep -c 'BBX01')" "1"
read -r -d '' BUILT <<'SQL'
DO $$ BEGIN EXECUTE 'ALTER TABLE v2stm DR' || 'OP COLUMN d'; END $$
SQL
assert_eq "block: …including a statement assembled from strings" "$(gwv "$KEY" main "$BUILT" | grep -c 'BBX01')" "1"
assert_eq "a client can't move the statement position" \
  "$(gw "$KEY" main "SELECT bb._statement_texts('start','ALTER TABLE','')" | grep -c 'permission denied')|$(gw "$KEY" main "UPDATE bb.statement_cursor SET pos = 99" | grep -c 'permission denied')" "1|1"
reset_rules

S0=$(date +%s)
OUT="$(PGPASSWORD="$KEY" timeout 60 psql "$GATEWAY/main" -X -v VERBOSITY=verbose -tAc "BEGIN; CREATE TABLE v2stm_a(x int); DROP TABLE v2stm; COMMIT;" 2>&1)"
assert_eq "guardrail: a blocked DROP TABLE after a write in the same transaction no longer hangs, error unchanged" \
  "$(echo "$OUT" | grep -c '42501: guardrail: DROP TABLE is blocked by policy (set bb.allow_destructive=on to override)')|$([ $(( $(date +%s) - S0 )) -lt 30 ] && echo fast)" "1|fast"
assert_eq "no session left waiting" \
  "$(pg pg-main "SELECT count(*) FROM pg_stat_activity WHERE datname='$DB_DATABASE' AND wait_event_type IN ('Lock','Extension') AND pid <> pg_backend_pid()")" "0"

HB="$(pg pg-main "SELECT coalesce(max(id),0) FROM bb.policy_history")"
pg pg-main "SET bb.actor = 'v2-audit'; INSERT INTO bb.policy VALUES ('DROP INDEX','flag') ON CONFLICT (op) DO UPDATE SET action = 'flag'" >/dev/null
gw "$KEY" main "CREATE INDEX v2stm_a_idx ON v2stm(a)" >/dev/null
gw "$KEY" main "DROP INDEX v2stm_a_idx" >/dev/null
assert_eq "flag: a flagged command runs and is recorded FLAGGED" \
  "$(pg pg-main "SELECT status||'/'||risk FROM bb.schema_ledger WHERE command_tag='DROP INDEX' AND object_identity='public.v2stm_a_idx' ORDER BY id DESC LIMIT 1")|$(pg pg-main "SELECT to_regclass('public.v2stm_a_idx') IS NULL")" \
  "FLAGGED/drop|t"
assert_eq "an unknown guardrail action is refused" \
  "$(pgerr pg-main "UPDATE bb.policy SET action = 'blok' WHERE op = 'DROP INDEX'" | grep -c 'policy_action_valid')" "1"
pg pg-main "SET bb.actor = 'v2-audit'; DELETE FROM bb.policy WHERE op = 'DROP INDEX'" >/dev/null
assert_eq "guardrail policy changes are recorded, with who made them" \
  "$(pg pg-main "SELECT string_agg(change||':'||coalesce(old_action,'-')||'>'||coalesce(new_action,'-')||':'||changed_by, ',' ORDER BY id) FROM bb.policy_history WHERE id > $HB")" \
  "insert:->flag:v2-audit,delete:flag>-:v2-audit"
assert_eq "…the history is append-only and readable by clients" \
  "$(pgerr pg-main "DELETE FROM bb.policy_history" | grep -c 'append-only')|$(gw "$KEY" main "SELECT count(*) > 0 FROM bb.policy_history")" "1|t"
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS v2stm; DROP TABLE IF EXISTS v2stm_a; DROP TABLE IF EXISTS v2stm_b" >/dev/null

echo "### 7. agent provenance (sessions, tasks, execute_change)"
# mcp_exec <arguments-json>: one MCP process that introduces itself as v2test-agent
# and calls execute_change; prints the tool's text result.
mcp_exec() {
  printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"v2test-agent","version":"1"}}}' \
    "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"execute_change\",\"arguments\":$1}}" \
    | env FOX_API_KEY="$KEY" "$S" mcp 2>/dev/null \
    | python3 -c 'import sys,json
for line in sys.stdin:
    m=json.loads(line)
    if m.get("id")==2: print(m["result"]["content"][0]["text"])'
}
jf() { python3 -c 'import sys,json; d=json.load(sys.stdin); print(eval(sys.argv[1], {"d": d}))' "$1"; }
LONGID="$(printf 'x%.0s' $(seq 1 201))"   # one character over the 200 limit
for a in v2plain v2prov v2bad; do curl -sk -H "$AUTH" -X DELETE "$AGENTS/agents/$a/branch" >/dev/null 2>&1; done
$S policy warn drop-column >/dev/null 2>&1
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS v2exec; DROP TABLE IF EXISTS v2exec_dry; DROP TABLE IF EXISTS v2execname" >/dev/null

assert_eq "agent sessions table is installed" "$(pg pg-main "SELECT to_regclass('bb.agent_sessions') IS NOT NULL")" "t"
assert_eq "clients can't write agent sessions" \
  "$(gw "$KEY" main "INSERT INTO bb.agent_sessions(session_id, agent_id) VALUES ('x','y')" | grep -c 'permission denied')" "1"

R="$(curl -sk -H "$AUTH" -X POST "$AGENTS/agents/v2plain/branch")"
# Beside it, "warnings" when main holds personal data the branch hands on
# unmasked (PRIV-1); omitted when there are none.
assert_eq "Agent API without provenance keeps its response" \
  "$(echo "$R" | python3 -c 'import sys,json; print(",".join(sorted(k for k in json.load(sys.stdin) if k != "warnings")))')" "agent,branch,dsn,host,port,status"
assert_eq "…and sets no session on the agent's branch" \
  "$(pg pg-agent-v2plain "SELECT count(*) FROM pg_db_role_setting s, unnest(s.setconfig) c WHERE c LIKE 'bb.session=%'")" "0"
curl -sk -H "$AUTH" -X DELETE "$AGENTS/agents/v2plain/branch" >/dev/null 2>&1

R="$(curl -sk -H "$AUTH" -X POST -d '{"task_id":"task-77","parent_session_id":"sess-parent-1"}' "$AGENTS/agents/v2prov/branch")"
SID="$(echo "$R" | jf 'd.get("session_id","")')"
assert_eq "Agent API with provenance returns the session, task and parent" \
  "$(echo "$R" | jf 'd["task_id"]+" "+d["parent_session_id"]+" "+str(d["session_id"].startswith("agent-"))')" "task-77 sess-parent-1 True"
assert_eq "the session is recorded on the agent's branch" \
  "$(pg pg-agent-v2prov "SELECT agent_id||'/'||task_id||'/'||parent_session_id||'/'||tool FROM bb.agent_sessions WHERE session_id='$SID'")" \
  "agent-v2prov/task-77/sess-parent-1/agent-api"
psql "$(echo "$R" | jf 'd["dsn"]')" -qc "CREATE TABLE v2prov_t(x int)" >/dev/null 2>&1
PID="$(pg pg-agent-v2prov "SELECT max(id) FROM bb.schema_ledger WHERE object_identity='public.v2prov_t'")"
assert_eq "the agent's own change carries its session, task and parent" \
  "$(pg pg-agent-v2prov "SELECT s.actor||'/'||s.session||'/'||e.task_id||'/'||e.parent_session FROM bb.schema_ledger s JOIN bb.ledger_ext e ON e.ledger_id=s.id WHERE s.id=${PID:-0}")" \
  "agent-v2prov/$SID/task-77/sess-parent-1"
assert_eq "an invalid task id is refused before any branch is made (400)" \
  "$(curl -sk -o /dev/null -w '%{http_code}' -H "$AUTH" -X POST -d "{\"task_id\":\"$LONGID\"}" "$AGENTS/agents/v2bad/branch")|$(sudo docker inspect pg-agent-v2bad >/dev/null 2>&1 || echo none)" \
  "400|none"
curl -sk -H "$AUTH" -X DELETE "$AGENTS/agents/v2prov/branch" >/dev/null 2>&1

R="$(mcp_exec '{"sql":"CREATE TABLE v2exec(a int, b int)","task_id":"task-88","parent_session_id":"sess-p"}')"
assert_eq "execute_change applies a change" "$(echo "$R" | jf 'd["status"]+" "+d["command"]')|$(pg pg-main "SELECT to_regclass('public.v2exec') IS NOT NULL")" "applied CREATE TABLE|t"
EID="$(echo "$R" | jf 'd["blackbox_entries"][0] if d["blackbox_entries"] else 0')"
MSID="$(echo "$R" | jf 'd["session_id"]')"
HASH="$(echo "$R" | jf 'd["call_hash"]')"
assert_eq "…and returns the Blackbox entry it wrote" "$([ "${EID:-0}" -gt 0 ] && echo yes)" "yes"
# The agent by its login (the key's account's agent role); the name the MCP
# client gave itself is the session's, which is what a client may only say.
assert_eq "the entry carries agent, tool, session, task, parent and call hash" \
  "$(pg pg-main "SELECT s.actor||'/'||s.actor_kind||'/'||s.tool||'/'||s.session||'/'||e.task_id||'/'||e.parent_session||'/'||e.call_hash FROM bb.schema_ledger s JOIN bb.ledger_ext e ON e.ledger_id=s.id WHERE s.id=${EID:-0}")" \
  "agent:$USER_EMAIL/agent/mcp/$MSID/task-88/sess-p/$HASH"
R2="$(mcp_exec '{"sql":"SET bb.actor = '"'"'mallory'"'"'; CREATE TABLE v2execname(a int)"}')"
assert_eq "…and the change it runs cannot put another name on the record" \
  "$(pg pg-main "SELECT DISTINCT actor FROM bb.schema_ledger WHERE object_identity='public.v2execname'")" "agent:$USER_EMAIL"
assert_eq "the MCP session is recorded" \
  "$(pg pg-main "SELECT agent_id||'/'||tool||'/'||task_id FROM bb.agent_sessions WHERE session_id='$MSID'")" "v2test-agent/mcp/task-88"
assert_eq "execute_change runs without superuser rights" \
  "$(mcp_exec '{"sql":"ALTER SYSTEM SET work_mem = 1024"}' | jf 'd["status"]+" "+d["error"]["code"]')" "error 42501"

R="$(mcp_exec '{"sql":"ALTER TABLE v2exec ALTER COLUMN a TYPE bigint"}')"
assert_eq "execute_change reports a policy warning (BBX02) and still applies" \
  "$(echo "$R" | jf 'd["status"]+" "+",".join(n["code"]+":"+(n["policy"]["rule_id"] if n.get("policy") else "") for n in d["notices"])+" "+",".join(m["rule_id"] for m in d["policy_preview"])')" \
  "applied BBX02:alter-column-type alter-column-type"

$S policy block drop-column >/dev/null 2>&1
R="$(mcp_exec '{"sql":"ALTER TABLE v2exec DROP COLUMN b","task_id":"task-89"}')"
assert_eq "execute_change reports a block with the policy rule (BBX01)" \
  "$(echo "$R" | jf 'd["status"]+" "+d["policy"]["rule_id"]+" "+d["error"]["code"]+" "+str(d["policy"]["blackbox_id"] in d["blackbox_entries"])')" \
  "blocked drop-column BBX01 True"
assert_eq "…and the column is still there" \
  "$(pg pg-main "SELECT count(*) FROM information_schema.columns WHERE table_name='v2exec' AND column_name='b'")" "1"
$S policy warn drop-column >/dev/null 2>&1

R="$(mcp_exec '{"sql":"CREATE TABLE v2exec_dry(x int)","dry_run":true}')"
assert_eq "dry_run only previews" "$(echo "$R" | jf 'd["status"]')|$(pg pg-main "SELECT to_regclass('public.v2exec_dry') IS NULL")" "preview|t"
R2="$(mcp_exec '{"sql":"CREATE TABLE v2exec_dry(x int)","dry_run":true}')"
R3="$(mcp_exec '{"sql":"CREATE TABLE v2exec_dry(y int)","dry_run":true}')"
assert_eq "the call hash is the same for the same arguments and differs otherwise" \
  "$([ "$(echo "$R" | jf 'd["call_hash"]')" = "$(echo "$R2" | jf 'd["call_hash"]')" ] && echo same)|$([ "$(echo "$R" | jf 'd["call_hash"]')" != "$(echo "$R3" | jf 'd["call_hash"]')" ] && echo differs)" \
  "same|differs"
assert_eq "execute_change reports a database error" \
  "$(mcp_exec '{"sql":"CREATE TABLE v2exec(a int)"}' | jf 'd["status"]+" "+d["error"]["code"]')" "error 42P07"
assert_eq "an invalid task id is refused" \
  "$(mcp_exec "{\"sql\":\"SELECT 1\",\"task_id\":\"$LONGID\"}" | grep -c 'task_id')" "1"

assert_eq "fox blackbox sessions lists the MCP session" "$($S blackbox sessions main --limit 200 | grep -c "^$MSID ")" "1"
assert_eq "REST sessions shows its entries" \
  "$(curl -sk -H "$AUTH" "$API/api/branches/main/blackbox/sessions?limit=200" | python3 -c 'import sys,json; print([s["entries"] >= 1 for s in json.load(sys.stdin) if s["session_id"]==sys.argv[1]])' "$MSID")" "[True]"
assert_eq "the hash chain still verifies" \
  "$(curl -sk -H "$AUTH" "$API/api/branches/main/ledger/verify" | python3 -c 'import sys,json; print(json.load(sys.stdin)["rows"][0][2])')" "0"
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS v2exec; DROP TABLE IF EXISTS v2exec_dry" >/dev/null

echo "### 8. impact analysis and Blackbox diff"
for b in v2imp-br v2diff-a; do $S branch delete "$b" >/dev/null 2>&1; done
$S policy warn drop-column >/dev/null 2>&1
drop_imp() {
  pg pg-main "SET bb.allow_destructive=on; DROP VIEW IF EXISTS v2imp_big; DROP VIEW IF EXISTS v2imp_totals; DROP TABLE IF EXISTS v2imp_items; DROP TABLE IF EXISTS v2imp_orders; DROP TABLE IF EXISTS v2imp_mainonly; DROP TABLE IF EXISTS v2diff_main_only" >/dev/null
}
drop_imp
gw "$KEY" main "CREATE TABLE v2imp_orders(id int PRIMARY KEY, total numeric, note text)" >/dev/null
gw "$KEY" main "CREATE TABLE v2imp_items(id int, order_id int REFERENCES v2imp_orders(id))" >/dev/null
gw "$KEY" main "CREATE VIEW v2imp_totals AS SELECT id, total FROM v2imp_orders" >/dev/null
gw "$KEY" main "CREATE VIEW v2imp_big AS SELECT * FROM v2imp_totals WHERE total > 100" >/dev/null
gw "$KEY" main "CREATE INDEX v2imp_note_idx ON v2imp_orders(note)" >/dev/null

R="$($S impact "DROP TABLE v2imp_orders" --json)"
assert_eq "impact: the table is found and the change is destructive" \
  "$(echo "$R" | jf 'str(d["found"])+" "+d["action"]+" "+str(d["destructive"])+" "+d["target"]+" "+d["type"]')" "True drop True public.v2imp_orders table"
assert_eq "impact: the view on it (depth 1)" \
  "$(echo "$R" | jf '[(x["type"], x["depth"]) for x in d["dependents"] if x["identity"]=="public.v2imp_totals"]')" "[('view', 1)]"
assert_eq "impact: the view on that view (depth 2, via the first)" \
  "$(echo "$R" | jf '[(x["depth"], x["via"]) for x in d["dependents"] if x["identity"]=="public.v2imp_big"]')" "[(2, 'public.v2imp_totals')]"
assert_eq "impact: the foreign key from another table" \
  "$(echo "$R" | jf 'len([x for x in d["dependents"] if x["type"]=="table constraint" and x["relation"]=="public.v2imp_items" and not x["same_relation"]])')" "1"
assert_eq "impact: the index on it" \
  "$(echo "$R" | jf '[(x["relation"], x["same_relation"]) for x in d["dependents"] if x["identity"]=="public.v2imp_note_idx"]')" "[('public.v2imp_orders', True)]"
assert_eq "impact: scored high, with reasons" \
  "$(echo "$R" | jf 'd["level"]+" "+str(d["score"] >= 15)+" "+str(len(d["reasons"]) > 1)')" "high True True"
assert_eq "impact on a column: only what uses that column" \
  "$($S impact "ALTER TABLE v2imp_orders DROP COLUMN total" --json | jf 'd["column"]+" "+d["action"]+" "+",".join(sorted(x["identity"] for x in d["dependents"]))')" \
  "total drop-column public.v2imp_big,public.v2imp_totals"
assert_eq "impact on another column: its index, not the views" \
  "$($S impact "ALTER TABLE v2imp_orders DROP COLUMN note" --json | jf '",".join(sorted(x["identity"] for x in d["dependents"]))')" "public.v2imp_note_idx"
assert_eq "impact reads quoted, schema-qualified names" \
  "$($S impact 'ALTER TABLE public."v2imp_orders" ALTER COLUMN "total" TYPE bigint' --json | jf 'd["target"]+" "+d["column"]+" "+d["action"]')" \
  "public.v2imp_orders total alter-column-type"
assert_eq "a new index is not destructive" \
  "$($S impact "CREATE INDEX v2imp_total_idx ON v2imp_orders(total)" --json | jf 'd["action"]+" "+str(d["destructive"])')" "create-index False"
assert_eq "a missing object is reported, not an error" \
  "$($S impact "DROP TABLE v2imp_nope" --json | jf 'str(d["found"])+" "+d["level"]')" "False none"
assert_eq "a statement without a target asks for --object" "$($S impact "SELECT 1" 2>&1 | grep -c -- '--object')" "1"
assert_eq "--object on a view finds the view built on it" \
  "$($S impact --object v2imp_totals --json | jf '",".join(x["identity"] for x in d["dependents"])')" "public.v2imp_big"
assert_eq "the depth limit is reported (as a client)" \
  "$(gw "$KEY" main "SELECT bb.blast_radius('v2imp_orders', NULL, 1)->>'truncated'")" "true"

$S branch create v2imp-br >/dev/null 2>&1
gw "$KEY" main "CREATE TABLE v2imp_mainonly(x int)" >/dev/null
assert_eq "impact: a branch cloned after the object existed has it (with its parent)" \
  "$($S impact "DROP TABLE v2imp_orders" --json | jf '[(x["present"], x["parent"]) for x in d["branches"] if x["branch"]=="v2imp-br"]')" "[(True, 'main')]"
assert_eq "impact: a newer object isn't on that branch" \
  "$($S impact "DROP TABLE v2imp_mainonly" --json | jf '[x["present"] for x in d["branches"] if x["branch"]=="v2imp-br"]')" "[False]"

$S policy block drop-column >/dev/null 2>&1
assert_eq "impact includes the policy verdict in its score" \
  "$($S impact "ALTER TABLE v2imp_orders DROP COLUMN total" --json | jf '",".join(p["rule_id"]+":"+p["action"] for p in d["policy"])+" "+str(any("would block" in r for r in d["reasons"]))')" \
  "drop-column:block True"
$S policy warn drop-column >/dev/null 2>&1

assert_eq "REST impact matches the CLI" \
  "$(curl -sk -X POST -H "$AUTH" -d '{"sql":"DROP TABLE v2imp_orders"}' "$API/api/branches/main/impact" | jf 'd["target"]+" "+str(len(d["dependents"]))')" \
  "$($S impact "DROP TABLE v2imp_orders" --json | jf 'd["target"]+" "+str(len(d["dependents"]))')"
assert_eq "REST impact without sql or object is 400" \
  "$(curl -sk -o /dev/null -w '%{http_code}' -X POST -H "$AUTH" -d '{}' "$API/api/branches/main/impact")" "400"
assert_eq "MCP impact" \
  "$(mcp_call impact '{"sql":"ALTER TABLE v2imp_orders DROP COLUMN total"}' | jf 'd["column"]+" "+str(d["level"] in ("low","medium","high"))')" "total True"
assert_eq "execute_change includes the impact" \
  "$(mcp_exec '{"sql":"ALTER TABLE v2imp_orders DROP COLUMN total","dry_run":true}' | jf 'd["status"]+" "+d["impact"]["target"]+" "+d["impact"]["column"]')" \
  "preview public.v2imp_orders total"

$S branch create v2diff-a >/dev/null 2>&1
$S branch owner v2diff-a "$USER_EMAIL" >/dev/null 2>&1
gw "$KEY" main "CREATE TABLE v2diff_main_only(x int)" >/dev/null
gw "$KEY" main "ALTER TABLE v2imp_orders ADD COLUMN on_main int" >/dev/null
gw "$KEY" v2diff-a "CREATE TABLE v2diff_branch_only(x int)" >/dev/null
gw "$KEY" v2diff-a "ALTER TABLE v2imp_orders ADD COLUMN on_branch int" >/dev/null
D="$($S blackbox diff main v2diff-a --json)"
assert_eq "diff: the branch's parent and shared history" \
  "$(echo "$D" | jf 'd["b_parent"]+" "+str(d["common_entries"] > 0)+" "+str(d["fork_after_id"] > 0)')" "main True True"
assert_eq "diff: changes only on main" \
  "$(echo "$D" | jf '",".join(sorted(set(x["object_identity"] for x in d["a_only"])))')" "public.v2diff_main_only,public.v2imp_orders"
assert_eq "diff: changes only on the branch" \
  "$(echo "$D" | jf '",".join(sorted(set(x["object_identity"] for x in d["b_only"])))')" "public.v2diff_branch_only,public.v2imp_orders"
assert_eq "diff: the object both changed" \
  "$(echo "$D" | jf '",".join(o["object_identity"] for o in d["both_touched"])')" "public.v2imp_orders"
assert_eq "fox branch diff gives the same diff" \
  "$($S branch diff main v2diff-a --json | jf '(len(d["a_only"]), len(d["b_only"]), len(d["both_touched"]))')" \
  "$(echo "$D" | jf '(len(d["a_only"]), len(d["b_only"]), len(d["both_touched"]))')"
assert_eq "diff: text output names both sides" \
  "$($S branch diff main v2diff-a | grep -c 'only on main\|only on v2diff-a\|changed on both')" "3"
assert_eq "diff of a branch with itself is empty" \
  "$($S blackbox diff main main --json | jf 'len(d["a_only"]) + len(d["b_only"]) + len(d["both_touched"])')" "0"
assert_eq "REST diff on both paths" \
  "$(curl -sk -H "$AUTH" "$API/api/ledger/diff?a=main&b=v2diff-a" | jf 'len(d["both_touched"])')|$(curl -sk -H "$AUTH" "$API/api/blackbox/diff?a=main&b=v2diff-a" | jf 'len(d["both_touched"])')" \
  "1|1"
assert_eq "REST diff with an unknown branch is 404" \
  "$(curl -sk -o /dev/null -w '%{http_code}' -H "$AUTH" "$API/api/ledger/diff?a=main&b=v2nope")" "404"
assert_eq "MCP blackbox_diff" \
  "$(mcp_call blackbox_diff '{"a":"main","b":"v2diff-a"}' | jf '",".join(o["object_identity"] for o in d["both_touched"])')" "public.v2imp_orders"

for b in v2imp-br v2diff-a; do $S branch delete "$b" >/dev/null 2>&1; done
drop_imp

echo "### 8b. promotion: a branch's changes, reviewed, then applied (H18)"
# Branching was only half a workflow: you could copy the database, change it and
# prove what changed, and then there was no way to bring it back. What is applied
# is the Blackbox's own record of what ran on the source.
#
# Object names carry the run's timestamp, like §5b: main's Blackbox is append-only
# and nothing clears it between runs, so a fixed name counts the last run's rows.
PT="v2promo_$(date +%s)"
PB="v2promoblocked_$(date +%s)"
for b in v2promo v2promo2; do $S branch delete "$b" >/dev/null 2>&1; done
# Admin on main first, before any call in this section: whether an account may
# manage a branch is cached for 30s in each server (internal/access adminTTL), so
# granting it half way through would leave the cached "no" in force and the
# approval refused for reasons that have nothing to do with promotion.
$S admin grant "$USER_EMAIL" --branch main >/dev/null 2>&1
# A second account, which will never be an admin, for the refusal check.
BOB="v2promo-bob@foxbyte.dev"
printf 'password123\n' | $S user create "$BOB" >/dev/null 2>&1 || true
BOBKEY="$($S apikey create "$BOB" promo 2>/dev/null | grep -o 'key_[A-Za-z0-9_-]*')"
BOBAUTH="Authorization: Bearer $BOBKEY"

$S branch create v2promo >/dev/null 2>&1
# A branch made from the CLI belongs to nobody, so hand it to the test account —
# without this the account cannot reach it at all (audit v2 G02), which is the
# right behaviour and not what this section is about.
$S branch owner v2promo "$USER_EMAIL" >/dev/null 2>&1
gw "$KEY" v2promo "CREATE TABLE $PT(id int PRIMARY KEY)" >/dev/null
gw "$KEY" v2promo "ALTER TABLE $PT ADD COLUMN note text" >/dev/null
assert_eq "the target does not have the change yet" \
  "$(pg pg-main "SELECT count(*) FROM information_schema.tables WHERE table_name='$PT'")" "0"

REQ="$(curl -sk -X POST -H "$AUTH" -H 'content-type: application/json' -d '{"target":"main"}' \
  "$API/api/branches/v2promo/request")"
RID="$(python3 -c 'import sys,json; print(json.loads(sys.argv[1])["id"])' "$REQ" 2>/dev/null)"
assert_eq "asking for review records the statements, and applies nothing" \
  "$(python3 -c 'import sys,json;d=json.loads(sys.argv[1]);print(d["status"], len(d["entries"]), d["source"], d["target"])' "$REQ" 2>/dev/null)" \
  "open 2 v2promo main"
assert_eq "…still nothing on the target" \
  "$(pg pg-main "SELECT count(*) FROM information_schema.tables WHERE table_name='$PT'")" "0"
assert_eq "…and the statements are the ones that ran, in order" \
  "$(python3 -c 'import sys,json;d=json.loads(sys.argv[1]);print(d["entries"][0]["command"], d["entries"][1]["command"])' "$REQ" 2>/dev/null)" \
  "CREATE TABLE ALTER TABLE"

# Deciding what reaches main is not for anyone who happens to be signed in.
assert_eq "an account that cannot manage main may not approve into it (403)" \
  "$(curl -sk -o /dev/null -w '%{http_code}' -X POST -H "$BOBAUTH" -H 'content-type: application/json' -d '{}' "$API/api/requests/$RID/approve")" "403"
assert_eq "…and main is still untouched" \
  "$(pg pg-main "SELECT count(*) FROM information_schema.tables WHERE table_name='$PT'")" "0"

# Approving applies them, in one transaction, attributed to whoever wrote them.
APPLIED=""
for _ in $(seq 20); do
  APPLIED="$(curl -sk -X POST -H "$AUTH" -H 'content-type: application/json' -d '{"note":"looks right"}' \
    "$API/api/requests/$RID/approve")"
  grep -q '"status":"approved"' <<<"$APPLIED" && break
  sleep 3
done
assert_eq "approving applies them" \
  "$(python3 -c 'import sys,json;d=json.loads(sys.argv[1]);print(d["status"], d["applied"])' "$APPLIED" 2>/dev/null)" \
  "approved 2"
# This suite's admin is main's only one, and asked for the request itself: with
# nobody else to approve it, it may, and it is recorded as self-approved (F35).
assert_eq "…the only admin approving their own request is recorded as self-approved" \
  "$(python3 -c 'import sys,json;d=json.loads(sys.argv[1]);print(d.get("self_approved", False))' "$APPLIED" 2>/dev/null)|$($S audit --limit 50 | grep 'branch.change_decide_started' | grep "request #$RID approved" | grep -c 'self-approved: no other account manages main')|$($S request list | grep "^#$RID " | grep -c 'self-approved')" \
  "True|1|1"
assert_eq "…the target has the change now" \
  "$(pg pg-main "SELECT count(*) FROM information_schema.columns WHERE table_name='$PT' AND column_name='note'")" "1"
assert_eq "…recorded in the target's Blackbox, attributed to the person who wrote it" \
  "$(pg pg-main "SELECT count(*) FROM bb.schema_ledger WHERE object_identity='public.$PT' AND actor='$USER_EMAIL'")" "2"
assert_eq "…with the request id in the entry's session" \
  "$(pg pg-main "SELECT count(*) FROM bb.schema_ledger WHERE object_identity='public.$PT' AND session='request-$RID'")" "2"
assert_eq "…and the approver named beside it" \
  "$(pg pg-main "SELECT count(*) FROM bb.schema_ledger WHERE object_identity='public.$PT' AND tool LIKE '%approve%'")" "2"
# A decision is made once: a second approval must not apply the statements twice.
assert_eq "approving twice is refused (409)" \
  "$(curl -sk -o /dev/null -w '%{http_code}' -X POST -H "$AUTH" -H 'content-type: application/json' -d '{}' "$API/api/requests/$RID/approve")" "409"
assert_eq "…and the target still has one copy of each change" \
  "$(pg pg-main "SELECT count(*) FROM bb.schema_ledger WHERE object_identity='public.$PT' AND session='request-$RID'")" "2"

# What a branch has already given the target is not a reason to refuse its next
# round, and is not offered again.
assert_eq "a second request finds nothing left to promote (400)" \
  "$(curl -sk -o /dev/null -w '%{http_code}' -X POST -H "$AUTH" -H 'content-type: application/json' -d '{"target":"main"}' "$API/api/branches/v2promo/request")" "400"
gw "$KEY" v2promo "ALTER TABLE $PT ADD COLUMN second_round int" >/dev/null
REQ2="$(curl -sk -X POST -H "$AUTH" -H 'content-type: application/json' -d '{"target":"main"}' "$API/api/branches/v2promo/request")"
assert_eq "…but a new change on the same branch can be promoted again" \
  "$(python3 -c 'import sys,json;d=json.loads(sys.argv[1]);print(d["status"], len(d["entries"]), d["entries"][0]["command"])' "$REQ2" 2>/dev/null)" \
  "open 1 ALTER TABLE"
RID2="$(python3 -c 'import sys,json; print(json.loads(sys.argv[1])["id"])' "$REQ2" 2>/dev/null)"
curl -sk -o /dev/null -X POST -H "$AUTH" -H 'content-type: application/json' -d '{}' "$API/api/requests/$RID2/approve"
assert_eq "…and it lands on the target" \
  "$(pg pg-main "SELECT count(*) FROM information_schema.columns WHERE table_name='$PT' AND column_name='second_round'")" "1"

# A store restored from an older backup, or made again, numbers its requests
# again from where it was (here: the newest request and the id counter taken
# back to before it, as a backup made then would have them). The target records a request by its id and the
# random name its store gave it, so a new request with an old one's id is not
# taken for the old one: neither refused as already applied, nor marked
# applied from the old one's record.
assert_eq "the target records a request by its id and its name" \
  "$(pg pg-main "SELECT count(*) FROM bb.applied_requests WHERE request_id = $RID2 AND request_uid ~ '^[0-9a-f]{32}\$'")" "1"
python3 - "$HOME/.fox/auth.db" "$RID2" <<'PY'
import sqlite3, sys
db = sqlite3.connect(sys.argv[1], timeout=10)
for t, c in (("change_request_uids", "request_id"), ("change_request_meta", "request_id"), ("change_requests", "id")):
    db.execute(f"DELETE FROM {t} WHERE {c} = ?", (int(sys.argv[2]),))
# A store never reuses an id (AUTOINCREMENT); one restored from a backup made
# before the request does, as its counter is the backup's.
db.execute("UPDATE sqlite_sequence SET seq = ? WHERE name = 'change_requests'", (int(sys.argv[2]) - 1,))
db.commit()
PY
$S branch delete v2promo3 >/dev/null 2>&1
$S branch create v2promo3 >/dev/null 2>&1
$S branch owner v2promo3 "$USER_EMAIL" >/dev/null 2>&1
gw "$KEY" v2promo3 "ALTER TABLE $PT ADD COLUMN third_round int" >/dev/null
REQ3="$(curl -sk -X POST -H "$AUTH" -H 'content-type: application/json' -d '{"target":"main"}' "$API/api/branches/v2promo3/request")"
RID3="$(python3 -c 'import sys,json; print(json.loads(sys.argv[1])["id"])' "$REQ3" 2>/dev/null)"
assert_eq "a store that lost its newest request gives the next one the same id, and it reads as open, not applied" \
  "$RID3|$($S request list --open | grep -c "#$RID3")" "$RID2|1"
OUT="$(curl -sk -X POST -H "$AUTH" -H 'content-type: application/json' -d '{}' "$API/api/requests/$RID3/approve")"
assert_eq "…approving it applies it: the old request's record is not this one's" \
  "$(python3 -c 'import sys,json;d=json.loads(sys.argv[1]);print(d["status"], d["applied"])' "$OUT" 2>/dev/null)|$(pg pg-main "SELECT count(*) FROM information_schema.columns WHERE table_name='$PT' AND column_name='third_round'")|$(pg pg-main "SELECT count(DISTINCT request_uid) FROM bb.applied_requests WHERE request_id = $RID2")" \
  "approved 1|1|2"
assert_eq "…and approving it again is still refused (409)" \
  "$(curl -sk -o /dev/null -w '%{http_code}' -X POST -H "$AUTH" -H 'content-type: application/json' -d '{}' "$API/api/requests/$RID3/approve")" "409"
$S branch delete v2promo3 >/dev/null 2>&1

# Owned exactly as a change made through the gateway would be. Applied as the
# superuser it would belong to the admin role, and the next ALTER through the
# gateway would fail with "must be owner of table" — the change would arrive and
# then be unworkable.
assert_eq "…the promoted table is owned like any gateway-made one" \
  "$(pg pg-main "SELECT tableowner FROM pg_tables WHERE tablename='$PT'")" "$DB_CLIENT_ROLE"
assert_eq "…so it can be altered through the gateway afterwards" \
  "$(gw "$KEY" main "ALTER TABLE $PT ADD COLUMN owner_check int" 2>&1 | grep -c 'must be owner')" "0"

# Both sides changing the same object is refused rather than guessed at. The
# target's change has to come after the branch was made, or there is nothing to
# disagree about: a branch made afterwards already contains it.
$S branch create v2promo2 >/dev/null 2>&1
$S branch owner v2promo2 "$USER_EMAIL" >/dev/null 2>&1
gw "$KEY" v2promo2 "ALTER TABLE $PT ADD COLUMN price numeric" >/dev/null
gw "$KEY" main "ALTER TABLE $PT ADD COLUMN qty int" >/dev/null
CONFLICT="$(curl -sk -w '\n%{http_code}' -X POST -H "$AUTH" -H 'content-type: application/json' -d '{"target":"main"}' "$API/api/branches/v2promo2/request")"
assert_eq "a conflicting request is refused (409), naming the object" \
  "$(tail -1 <<<"$CONFLICT")|$(head -1 <<<"$CONFLICT" | grep -c "$PT")" "409|1"

# The target's policy gate is not something a merge walks around. The rule is this
# section's own, so the check does not depend on what the policy sections left.
$S branch delete v2promo2 >/dev/null 2>&1
$S branch create v2promo2 >/dev/null 2>&1
$S branch owner v2promo2 "$USER_EMAIL" >/dev/null 2>&1
$S policy add promo-gate --command "CREATE TABLE" --pattern "$PB" --block --reason "not on main" >/dev/null 2>&1
gw "$KEY" v2promo2 "CREATE TABLE $PB(id int)" >/dev/null
BLOCKED="$(curl -sk -w '\n%{http_code}' -X POST -H "$AUTH" -H 'content-type: application/json' -d '{"target":"main"}' "$API/api/branches/v2promo2/request")"
assert_eq "a request the target's gate would block is refused (422), naming the rule" \
  "$(tail -1 <<<"$BLOCKED")|$(head -1 <<<"$BLOCKED" | grep -c 'promo-gate')" "422|1"
$S policy remove promo-gate >/dev/null 2>&1

# The CLI is the same thing from a shell.
$S branch delete v2promo2 >/dev/null 2>&1
$S branch create v2promo2 >/dev/null 2>&1
$S branch owner v2promo2 "$USER_EMAIL" >/dev/null 2>&1
gw "$KEY" v2promo2 "CREATE TABLE ${PT}_cli(id int)" >/dev/null
CLIREQ="$($S branch request v2promo2 --to main 2>&1)"
assert_eq "fox branch request shows what would be applied" \
  "$(grep -c "CREATE TABLE ${PT}_cli" <<<"$CLIREQ")|$(grep -c 'Nothing has been applied' <<<"$CLIREQ")" "1|1"
CLIID="$(grep -o 'request approve [0-9]*' <<<"$CLIREQ" | grep -o '[0-9]*')"
assert_eq "fox request list shows it as open" "$($S request list --open | grep -c "#$CLIID")" "1"
$S request approve "$CLIID" >/dev/null 2>&1
assert_eq "fox request approve applies it" \
  "$(pg pg-main "SELECT count(*) FROM information_schema.tables WHERE table_name='${PT}_cli'")" "1"
assert_eq "…and a decided request cannot be decided again" \
  "$($S request reject "$CLIID" 2>&1 | grep -c 'already')" "1"

# One run of two statements: the Blackbox records an entry per change, each
# holding the whole run's text. The request shows both and runs the text once;
# replayed twice, the second CREATE TABLE failed and nothing was applied.
$S branch delete v2promo2 >/dev/null 2>&1
$S branch create v2promo2 >/dev/null 2>&1
$S branch owner v2promo2 "$USER_EMAIL" >/dev/null 2>&1
gw "$KEY" v2promo2 "CREATE TABLE ${PT}_run(id int PRIMARY KEY); CREATE VIEW ${PT}_runv AS SELECT id FROM ${PT}_run" >/dev/null
RUNREQ="$($S branch request v2promo2 --to main 2>&1)"
RUNID="$(grep -o 'request approve [0-9]*' <<<"$RUNREQ" | grep -o '[0-9]*')"
assert_eq "a run of two statements is two entries, the second made by the same run as the first" \
  "$(grep -c "CREATE TABLE ${PT}_run(id int PRIMARY KEY); CREATE VIEW" <<<"$RUNREQ")|$(grep -c 'made by the same run as entry' <<<"$RUNREQ")" "1|1"
APPROVED="$($S request approve "$RUNID" 2>&1)"
assert_eq "…and approved, the run is applied once: both are on the target" \
  "$(pg pg-main "SELECT count(*) FROM information_schema.tables WHERE table_name IN ('${PT}_run', '${PT}_runv')")|$($S request list | grep "#$RUNID " | grep -c approved)" "2|1"
[ "$(pg pg-main "SELECT count(*) FROM information_schema.tables WHERE table_name = '${PT}_run'")" = 1 ] || { echo "--- approve said ---"; echo "$APPROVED" | tail -5; }

# A deleted branch leaves no open request pointing at nothing.
gw "$KEY" v2promo2 "CREATE TABLE ${PT}_gone(id int)" >/dev/null
$S branch request v2promo2 --to main >/dev/null 2>&1
$S branch delete v2promo2 >/dev/null 2>&1
assert_eq "deleting a branch forgets its open requests" \
  "$($S request list --open | grep -c 'v2promo2')" "0"

# A branch deleted and made again under the same name is not the old one. The
# store keeps decided requests under their branches' names, and both branches
# made again from the same parent number their entries as the first ones did:
# the new source's CREATE TABLE had the id an applied request carried, and was
# taken as already on the target. The function made after it was offered alone
# and failed on the missing table (the console's change-request test, every
# run after its first). main is not touched in between, so the ids do repeat.
v2same() {
  $S branch delete v2samea >/dev/null 2>&1; $S branch delete v2sameb >/dev/null 2>&1
  $S branch create v2samea >/dev/null 2>&1; $S branch create v2sameb >/dev/null 2>&1
  $S branch owner v2samea "$USER_EMAIL" >/dev/null 2>&1
}
v2same
gw "$KEY" v2samea "CREATE TABLE ${PT}_same1(id int)" >/dev/null
SAME1="$($S branch request v2samea --to v2sameb 2>&1)"
SAMEID1="$(grep -o 'request approve [0-9]*' <<<"$SAME1" | grep -o '[0-9]*')"
SAMEENT1="$(grep -E "^[0-9]+ .*CREATE TABLE public\.${PT}_same1" <<<"$SAME1" | awk '{print $1}')"
$S request approve "$SAMEID1" >/dev/null 2>&1
assert_eq "a first request is applied to the target" \
  "$(pg pg-v2sameb "SELECT count(*) FROM information_schema.tables WHERE table_name='${PT}_same1'")" "1"
v2same
gw "$KEY" v2samea "CREATE TABLE ${PT}_same2(id int PRIMARY KEY)" >/dev/null
gw "$KEY" v2samea "CREATE FUNCTION ${PT}_same2_add(i int) RETURNS void LANGUAGE sql AS \$\$ INSERT INTO ${PT}_same2 VALUES (i) \$\$" >/dev/null
SAME2="$($S branch request v2samea --to v2sameb 2>&1)"
SAMEID2="$(grep -o 'request approve [0-9]*' <<<"$SAME2" | grep -o '[0-9]*')"
SAMEENT2="$(grep -E "^[0-9]+ .*CREATE TABLE public\.${PT}_same2" <<<"$SAME2" | awk '{print $1}')"
assert_eq "both made again: the new table has the old one's entry number, and is offered with its function" \
  "$([ -n "$SAMEENT1" ] && [ "$SAMEENT1" = "$SAMEENT2" ] && echo same)|$(grep -c "CREATE TABLE ${PT}_same2" <<<"$SAME2")|$(grep -c "CREATE FUNCTION ${PT}_same2_add" <<<"$SAME2")" "same|1|1"
SAMEOUT="$($S request approve "$SAMEID2" 2>&1)"
assert_eq "…and approved, both reach the target" \
  "$(pg pg-v2sameb "SELECT count(*) FROM information_schema.tables WHERE table_name='${PT}_same2'")|$(pg pg-v2sameb "SELECT count(*) FROM pg_proc WHERE proname='${PT}_same2_add'")" "1|1"
[ "$(pg pg-v2sameb "SELECT count(*) FROM pg_proc WHERE proname='${PT}_same2_add'")" = 1 ] || { echo "--- approve said ---"; echo "$SAMEOUT" | tail -5; }
# The target alone made again: the source is the same, and the request it gave
# the old target is not on the new one, so its changes are offered again.
$S branch delete v2sameb >/dev/null 2>&1; $S branch create v2sameb >/dev/null 2>&1
SAME3="$($S branch request v2samea --to v2sameb 2>&1)"
assert_eq "the target made again: what the old one was given is offered again" \
  "$(grep -c "CREATE TABLE ${PT}_same2" <<<"$SAME3")|$(grep -c "CREATE FUNCTION ${PT}_same2_add" <<<"$SAME3")" "1|1"
$S request approve "$(grep -o 'request approve [0-9]*' <<<"$SAME3" | grep -o '[0-9]*')" >/dev/null 2>&1
assert_eq "…and applied to it" \
  "$(pg pg-v2sameb "SELECT count(*) FROM pg_proc WHERE proname='${PT}_same2_add'")" "1"
# Neither made again: what the target holds is still not offered a second time.
assert_eq "…and asked once more, nothing is left to offer" \
  "$($S branch request v2samea --to v2sameb 2>&1 | grep -c 'no schema change')" "1"
$S branch delete v2samea >/dev/null 2>&1; $S branch delete v2sameb >/dev/null 2>&1

$S branch delete v2promo >/dev/null 2>&1
pg pg-main "SET bb.allow_destructive=on; DROP VIEW IF EXISTS ${PT}_runv; DROP TABLE IF EXISTS $PT, ${PT}_cli, ${PT}_run, $PB" >/dev/null
$S admin revoke "$USER_EMAIL" --branch main >/dev/null 2>&1   # back to the non-admin user this suite assumes
$S user delete "$BOB" >/dev/null 2>&1

echo "### 9. a restart records nothing in the Blackbox (H1)"
# The Blackbox's install script re-runs on every start. It used to create the
# event triggers before its own GRANT/REVOKE/ALTER DEFAULT PRIVILEGES block, so
# every start appended those nine statements as unattributed schema changes.
$S branch create v2restart >/dev/null 2>&1
M0="$(pg pg-main 'SELECT count(*) FROM bb.schema_ledger')"
B0="$(pg pg-v2restart 'SELECT count(*) FROM bb.schema_ledger')"
# The newest id, not the row count: earlier sections delete rows and add them, so
# a count is not a position in the ledger.
MID0="$(pg pg-main 'SELECT coalesce(max(id),0) FROM bb.schema_ledger')"
$S stop >/dev/null 2>&1; $S start >/dev/null 2>&1
$S branch resume v2restart >/dev/null 2>&1
assert_eq "a stop and start adds nothing to main's Blackbox" "$(pg pg-main 'SELECT count(*) FROM bb.schema_ledger')" "$M0"
assert_eq "…nor to a branch's" "$(pg pg-v2restart 'SELECT count(*) FROM bb.schema_ledger')" "$B0"
assert_eq "…and none of its entries is the install's own GRANT with no actor" \
  "$(pg pg-main "SELECT count(*) FROM bb.schema_ledger WHERE id > $MID0 AND command_tag IN ('GRANT','REVOKE','ALTER DEFAULT PRIVILEGES')")" "0"
gw "$KEY" main "CREATE TABLE v2restart_t (x int)" >/dev/null
assert_eq "a user's change is still recorded, as that user" \
  "$(pg pg-main "SELECT count(*) || '|' || max(actor) FROM bb.schema_ledger WHERE id > $MID0 AND object_identity = 'public.v2restart_t'")" "1|$USER_EMAIL"
pg pg-main "SET bb.allow_destructive=on; DROP TABLE v2restart_t" >/dev/null
$S branch delete v2restart >/dev/null 2>&1

echo "### 10. data changes: TRUNCATE, and agents' UPDATE and DELETE (audit v2 G04)"
$S admin revoke "$USER_EMAIL" >/dev/null 2>&1
$S branch delete v2dc >/dev/null 2>&1; $S branch create v2dc >/dev/null 2>&1
$S branch owner v2dc "$USER_EMAIL" >/dev/null 2>&1
pg pg-v2dc "CREATE TABLE dc(x int); INSERT INTO dc SELECT generate_series(1,5)" >/dev/null
L0="$(pg pg-v2dc 'SELECT coalesce(max(id),0) FROM bb.schema_ledger')"
assert_eq "every user table carries both Blackbox triggers" \
  "$(pg pg-v2dc "SELECT count(*) FROM pg_trigger WHERE tgrelid = 'public.dc'::regclass AND tgname IN ('bb_guard_truncate','bb_record_dml')")" "2"
assert_eq "…and creating them recorded nothing" \
  "$(pg pg-v2dc "SELECT count(*) FROM bb.schema_ledger WHERE command_tag = 'CREATE TRIGGER'")" "0"
assert_eq "TRUNCATE is blocked like DROP TABLE" "$(gw "$KEY" v2dc 'TRUNCATE dc' | grep -c 'guardrail: TRUNCATE is blocked by policy')" "1"
assert_eq "…the rows are still there" "$(pg pg-v2dc 'SELECT count(*) FROM dc')" "5"
assert_eq "…and the attempt is recorded BLOCKED, naming the table and the user" \
  "$(pg pg-v2dc "SELECT status||'|'||object_identity||'|'||actor FROM bb.schema_ledger WHERE id > $L0 AND command_tag='TRUNCATE'")" "BLOCKED|public.dc|$USER_EMAIL"
assert_eq "a non-admin's override is refused" \
  "$(gw "$KEY" v2dc 'SET bb.allow_destructive=on; TRUNCATE dc' | grep -c 'guardrail')" "1"
$S admin grant "$USER_EMAIL" --branch v2dc >/dev/null 2>&1
gw "$KEY" v2dc 'SET bb.allow_destructive=on; TRUNCATE dc' >/dev/null
assert_eq "an admin's override truncates, and it is recorded" \
  "$(pg pg-v2dc 'SELECT count(*) FROM dc')|$(pg pg-v2dc "SELECT status||'|'||risk FROM bb.schema_ledger WHERE id > $L0 AND command_tag='TRUNCATE' ORDER BY id DESC LIMIT 1")" "0|APPLIED|truncate"
$S admin revoke "$USER_EMAIL" --branch v2dc >/dev/null 2>&1
L1="$(pg pg-v2dc 'SELECT max(id) FROM bb.schema_ledger')"
gw "$KEY" v2dc "INSERT INTO dc VALUES (1),(2); UPDATE dc SET x = x + 1; DELETE FROM dc WHERE x = 3" >/dev/null
assert_eq "a person's UPDATE and DELETE are not recorded" \
  "$(pg pg-v2dc "SELECT count(*) FROM bb.schema_ledger WHERE id > $L1")" "0"
assert_eq "the Blackbox still verifies" "$($S ledger verify v2dc 2>&1 | grep -c 'ledger intact')" "1"
# An agent: its own branch, through its own DSN.
curl -sk -o /dev/null -H "$AUTH" -X DELETE "$AGENTS/agents/v2dc/branch"
ADSN="$(curl -sk -H "$AUTH" -X POST "$AGENTS/agents/v2dc/branch" | jget dsn)"
apsql() { psql "$ADSN" -tAc "$1" 2>&1; }
apsql "CREATE TABLE ad(x int); INSERT INTO ad SELECT generate_series(1,10)" >/dev/null
A0="$(pg pg-agent-v2dc 'SELECT max(id) FROM bb.schema_ledger')"
apsql "DELETE FROM ad WHERE x > 7" >/dev/null
apsql "UPDATE ad SET x = 0 WHERE x < 3" >/dev/null
assert_eq "an agent's DELETE and UPDATE are recorded, as the agent" \
  "$(pg pg-agent-v2dc "SELECT string_agg(command_tag||'|'||object_identity||'|'||actor||'/'||actor_kind, ',' ORDER BY id) FROM bb.schema_ledger WHERE id > $A0")" \
  "DELETE|public.ad|agent-v2dc/agent,UPDATE|public.ad|agent-v2dc/agent"
# The chained text has placeholders for its literals (F4, decided 26 Nov); the
# statement that ran is kept beside the chain, for a replay and nobody else.
assert_eq "…with the statement that ran, its literals as placeholders, and the text itself kept beside the chain" \
  "$(pg pg-agent-v2dc "SELECT count(*) FROM bb.schema_ledger WHERE id > $A0 AND statement LIKE 'DELETE FROM ad WHERE x > \$1%'")|$(pg pg-agent-v2dc "SELECT count(*) FROM bb.ledger_text t JOIN bb.schema_ledger l USING (id) WHERE l.id > $A0 AND t.statement LIKE 'DELETE FROM ad WHERE x > 7%'")" "1|1"
A1="$(pg pg-agent-v2dc 'SELECT max(id) FROM bb.schema_ledger')"
apsql "BEGIN; DELETE FROM ad WHERE x > 5; ROLLBACK" >/dev/null
assert_eq "a change rolled back leaves no entry" "$(pg pg-agent-v2dc "SELECT count(*) FROM bb.schema_ledger WHERE id > $A1")" "0"
# A refusal is the other way round: it is recorded through a second connection, so
# the record of the attempt survives the rollback the refusal causes.
A1b="$(pg pg-agent-v2dc 'SELECT max(id) FROM bb.schema_ledger')"
apsql "BEGIN; DELETE FROM ad; ROLLBACK" >/dev/null 2>&1
assert_eq "…but a refused one is recorded even though the transaction rolled back" \
  "$(pg pg-agent-v2dc "SELECT string_agg(command_tag||'|'||status, ',') FROM bb.schema_ledger WHERE id > $A1b")" "DELETE|BLOCKED"
assert_eq "an agent's TRUNCATE is blocked" "$(apsql 'TRUNCATE ad' | grep -c 'guardrail: TRUNCATE')|$(pg pg-agent-v2dc 'SELECT count(*) FROM ad')" "1|7"

# Recording an agent emptying a table was not enough: "an agent cannot silently
# wipe your rows" is only true if something refuses. A DELETE or UPDATE with no
# WHERE at all is refused for agents, and the attempt is recorded.
A2="$(pg pg-agent-v2dc 'SELECT max(id) FROM bb.schema_ledger')"
assert_eq "an agent's DELETE with no WHERE is refused, and the rows are still there" \
  "$(apsql 'DELETE FROM ad' | grep -c 'with no WHERE is blocked')|$(pg pg-agent-v2dc 'SELECT count(*) FROM ad')" "1|7"
assert_eq "…the attempt is recorded, as BLOCKED" \
  "$(pg pg-agent-v2dc "SELECT string_agg(command_tag||'|'||status||'|'||risk, ',') FROM bb.schema_ledger WHERE id > $A2")" \
  "DELETE|BLOCKED|unqualified"
A3="$(pg pg-agent-v2dc 'SELECT max(id) FROM bb.schema_ledger')"
assert_eq "an agent's UPDATE with no WHERE is refused too" \
  "$(apsql 'UPDATE ad SET x = 0' | grep -c 'with no WHERE is blocked')|$(pg pg-agent-v2dc 'SELECT count(DISTINCT x) FROM ad' | awk '{print ($1>1)}')" "1|1"
assert_eq "…recorded as BLOCKED as well" \
  "$(pg pg-agent-v2dc "SELECT string_agg(command_tag||'|'||status, ',') FROM bb.schema_ledger WHERE id > $A3")" "UPDATE|BLOCKED"
# A WHERE is enough, whatever it says: the guard refuses a statement with no
# condition, not one whose condition it dislikes.
assert_eq "a WHERE that matches everything is allowed — the guard is about a missing condition" \
  "$(apsql 'DELETE FROM ad WHERE true' | grep -c 'blocked')|$(pg pg-agent-v2dc 'SELECT count(*) FROM ad')" "0|0"
apsql "INSERT INTO ad SELECT generate_series(1,7)" >/dev/null
# A person is not an agent: their unqualified DELETE is their own decision. On an
# ordinary branch, because every connection to an *agent's* branch is attributed to
# that agent (the engine sets bb.actor_kind on the database), so the guard applies
# there even to an operator's psql — with the superuser's override available.
pg pg-v2dc "CREATE TABLE humandml(x int); INSERT INTO humandml SELECT generate_series(1,3)" >/dev/null
assert_eq "a human's DELETE with no WHERE is not refused" \
  "$(pg pg-v2dc 'DELETE FROM humandml' | grep -c 'blocked')|$(pg pg-v2dc 'SELECT count(*) FROM humandml')" "0|0"
assert_eq "…and on an agent's branch an admin can still override the guard once" \
  "$(pg pg-agent-v2dc 'SET bb.allow_destructive=on; DELETE FROM ad' | grep -c 'blocked')|$(pg pg-agent-v2dc 'SELECT count(*) FROM ad')" "0|0"
apsql "INSERT INTO ad SELECT generate_series(1,7)" >/dev/null
pg pg-v2dc "SET bb.allow_destructive=on; DROP TABLE humandml" >/dev/null
assert_eq "the agent cannot drop the Blackbox trigger on its own table" \
  "$(apsql 'DROP TRIGGER bb_record_dml ON ad' | grep -c 'cannot be dropped')" "1"
assert_eq "…nor disable it" "$(apsql 'ALTER TABLE ad DISABLE TRIGGER ALL' | grep -c 'cannot be disabled or renamed')" "1"
assert_eq "…nor rename it out of the way" "$(apsql 'ALTER TRIGGER bb_record_dml ON ad RENAME TO x' | grep -c 'cannot be disabled or renamed')" "1"
# G4 (expert review plan, section 3): a trigger that fires only in replica mode
# never fires in an ordinary session, and a table's owner may set that without
# being a superuser.
assert_eq "…nor make it fire only in replica mode" \
  "$(apsql 'ALTER TABLE ad ENABLE REPLICA TRIGGER bb_guard_truncate' | grep -c 'nor made replica-only')|$(pg pg-agent-v2dc "SELECT tgenabled FROM pg_trigger WHERE tgrelid = 'public.ad'::regclass AND tgname = 'bb_guard_truncate'")" "1|O"
assert_eq "…while making it fire in every session is allowed" \
  "$(apsql 'ALTER TABLE ad ENABLE ALWAYS TRIGGER bb_record_dml' | grep -c 'cannot')" "0"
assert_eq "…and both are still there, enabled" \
  "$(pg pg-agent-v2dc "SELECT count(*) FROM pg_trigger WHERE tgrelid = 'public.ad'::regclass AND tgname IN ('bb_guard_truncate','bb_record_dml') AND tgenabled <> 'D'")" "2"
assert_eq "a table made by CREATE TABLE AS gets them too" \
  "$(apsql 'CREATE TABLE ad2 AS SELECT * FROM ad' >/dev/null; pg pg-agent-v2dc "SELECT count(*) FROM pg_trigger WHERE tgrelid = 'public.ad2'::regclass AND tgname LIKE 'bb_%'")" "4"
assert_eq "…including the one that refuses an unqualified change" \
  "$(pg pg-agent-v2dc "SELECT count(*) FROM pg_trigger WHERE tgrelid = 'public.ad2'::regclass AND tgname = 'bb_guard_dml'")" "1"
curl -sk -o /dev/null -H "$AUTH" -X DELETE "$AGENTS/agents/v2dc/branch"
$S branch delete v2dc >/dev/null 2>&1

echo "### 10b. policy by impact: agents' UPDATE and DELETE are limited by rows changed (expert review plan G2)"
# "No WHERE" was read from the text, so WHERE 1=1 emptied a table and passed.
# What counts now is how many rows one statement changes in a table.
curl -sk -o /dev/null -H "$AUTH" -X DELETE "$AGENTS/agents/v2ig/branch"
IDSN="$(curl -sk -H "$AUTH" -X POST "$AGENTS/agents/v2ig/branch" | jget dsn)"
ipsql() { psql "$IDSN" -tAc "$1" 2>&1; }
ipsql "CREATE TABLE ig(id int primary key, x int); INSERT INTO ig SELECT g, 0 FROM generate_series(1,300) g" >/dev/null
assert_eq "every table gets the impact guard" \
  "$(pg pg-agent-v2ig "SELECT count(*) FROM pg_trigger WHERE tgrelid = 'public.ig'::regclass AND tgname = 'bb_guard_impact'")" "1"
I0="$(pg pg-agent-v2ig 'SELECT max(id) FROM bb.schema_ledger')"
assert_eq "an agent's DELETE ... WHERE 1=1 is refused, and the rows are still there" \
  "$(ipsql 'DELETE FROM ig WHERE 1=1' | grep -c 'DELETE of more than 100 row(s) of public.ig is blocked by policy')|$(pg pg-agent-v2ig 'SELECT count(*) FROM ig')" "1|300"
assert_eq "…the attempt is recorded, as BLOCKED by impact" \
  "$(pg pg-agent-v2ig "SELECT string_agg(command_tag||'|'||status||'|'||risk||'|'||object_identity, ',') FROM bb.schema_ledger WHERE id > $I0")" \
  "DELETE|BLOCKED|impact|public.ig"
assert_eq "an agent's UPDATE of exactly 100 rows runs" \
  "$(ipsql 'UPDATE ig SET x = 1 WHERE id <= 100' | grep -c blocked)|$(pg pg-agent-v2ig 'SELECT count(*) FROM ig WHERE x = 1')" "0|100"
assert_eq "…of 101 is refused" \
  "$(ipsql 'UPDATE ig SET x = 2 WHERE id <= 101' | grep -c 'is blocked by policy')|$(pg pg-agent-v2ig 'SELECT count(*) FROM ig WHERE x = 2')" "1|0"
assert_eq "…and claiming to be a person changes nothing" \
  "$(ipsql "SET bb.actor_kind = human; UPDATE ig SET x = 2 WHERE id <= 101" | grep -c 'is blocked by policy')" "1"
assert_eq "…nor does resetting a setting from the statement's own WHERE" \
  "$(ipsql "DELETE FROM ig WHERE set_config('bb.actor_kind', 'human', true) IS NOT NULL" | grep -c 'is blocked by policy')|$(pg pg-agent-v2ig 'SELECT count(*) FROM ig')" "1|300"
assert_eq "the agent cannot raise its own limit" \
  "$(ipsql "UPDATE bb.dml_limits SET max_rows = 1000000" | grep -c 'permission denied')" "1"
assert_eq "…nor make the guard replica-only, nor drop it" \
  "$(ipsql 'ALTER TABLE ig ENABLE REPLICA TRIGGER bb_guard_impact' | grep -c 'nor made replica-only')|$(ipsql 'DROP TRIGGER bb_guard_impact ON ig' | grep -c 'cannot be dropped')" "1|1"
assert_eq "fox guardrail limit shows the default" \
  "$($S guardrail limit --branch agent-v2ig 2>&1 | grep 'default' | grep -c '100 rows')" "1"
assert_eq "…and sets a table's own limit" \
  "$($S guardrail limit --branch agent-v2ig --table ig 500 2>&1 | grep -c 'public.ig is 500 rows')" "1"
assert_eq "…which lets a 300-row agent UPDATE through" \
  "$(ipsql 'UPDATE ig SET x = 3 WHERE id <= 300' | grep -c blocked)|$(pg pg-agent-v2ig 'SELECT count(*) FROM ig WHERE x = 3')" "0|300"
assert_eq "…and the change is in the policy history, with who made it" \
  "$(pg pg-agent-v2ig "SELECT op||'|'||change||'|'||new_action||'|'||(changed_by LIKE 'cli:%') FROM bb.policy_history ORDER BY id DESC LIMIT 1")" \
  "AGENT DML ROWS public.ig|insert|500|true"
$S guardrail limit --branch agent-v2ig --table ig none >/dev/null 2>&1
assert_eq "removing it falls back to the default" \
  "$(ipsql 'UPDATE ig SET x = 4 WHERE id <= 300' | grep -c 'is blocked by policy')" "1"
assert_eq "a table that is not there is refused by name" \
  "$($S guardrail limit --branch agent-v2ig --table nosuch 10 2>&1 | grep -c 'no such table')" "1"
assert_eq "an admin's override still lets one through" \
  "$(pg pg-agent-v2ig 'SET bb.allow_destructive=on; DELETE FROM ig WHERE id > 0' | grep -c blocked)|$(pg pg-agent-v2ig 'SELECT count(*) FROM ig')" "0|0"
# A person is not limited: a migration legitimately rewrites every row.
$S branch delete v2igh >/dev/null 2>&1; $S branch create v2igh >/dev/null 2>&1
$S branch owner v2igh "$USER_EMAIL" >/dev/null 2>&1
gw "$KEY" v2igh "CREATE TABLE igh(id int); INSERT INTO igh SELECT generate_series(1,300)" >/dev/null
assert_eq "a person's 300-row DELETE runs" \
  "$(gw "$KEY" v2igh 'DELETE FROM igh WHERE id > 0' | grep -c blocked)|$(pg pg-v2igh 'SELECT count(*) FROM igh')" "0|0"
$S branch delete v2igh >/dev/null 2>&1
curl -sk -o /dev/null -H "$AUTH" -X DELETE "$AGENTS/agents/v2ig/branch"

echo "### 10c. budgets across statements: an agent cannot change 100 rows at a time forever (expert review plan F2)"
curl -sk -o /dev/null -H "$AUTH" -X DELETE "$AGENTS/agents/v2bg/branch"
BDSN="$(curl -sk -H "$AUTH" -X POST "$AGENTS/agents/v2bg/branch" | jget dsn)"
bpsql() { psql "$BDSN" -tAc "$1" 2>&1; }
bpsql "CREATE TABLE bg(id int primary key, x int); INSERT INTO bg SELECT g, 0 FROM generate_series(1,600) g" >/dev/null
assert_eq "fox guardrail budget shows the default: 1,000 rows per hour" \
  "$($S guardrail budget --branch agent-v2bg 2>&1 | grep 'default' | grep -c '1000 rows per hour')" "1"
assert_eq "…and sets one, recorded in the policy history with who did it" \
  "$($S guardrail budget --branch agent-v2bg 250 2>&1 | grep -c 'the default is 250 rows per hour')|$(pg pg-agent-v2bg "SELECT op||'|'||new_action||'|'||(changed_by LIKE 'cli:%') FROM bb.policy_history ORDER BY id DESC LIMIT 1")" \
  "1|AGENT DML BUDGET *|250 rows per 3600s|true"
bpsql "UPDATE bg SET x = 1 WHERE id BETWEEN 1 AND 100" >/dev/null
bpsql "UPDATE bg SET x = 1 WHERE id BETWEEN 101 AND 200" >/dev/null
B0="$(pg pg-agent-v2bg 'SELECT max(id) FROM bb.schema_ledger')"
assert_eq "two 100-row statements fit; a third that would pass 250 is refused, and changes nothing" \
  "$(bpsql 'UPDATE bg SET x = 1 WHERE id BETWEEN 201 AND 260' | grep -c 'it would pass the budget of 250 row(s) per hour (200 changed already)')|$(pg pg-agent-v2bg 'SELECT count(*) FROM bg WHERE x = 1')" "1|200"
assert_eq "…recorded as BLOCKED by budget" \
  "$(pg pg-agent-v2bg "SELECT string_agg(command_tag||'|'||status||'|'||risk, ',') FROM bb.schema_ledger WHERE id > $B0")" "UPDATE|BLOCKED|budget"
assert_eq "a rolled-back change spends nothing: 50 still fit" \
  "$(bpsql 'BEGIN; UPDATE bg SET x = 2 WHERE id BETWEEN 201 AND 250; ROLLBACK' >/dev/null; bpsql 'UPDATE bg SET x = 1 WHERE id BETWEEN 201 AND 250' | grep -c blocked)|$(pg pg-agent-v2bg 'SELECT count(*) FROM bg WHERE x = 1')" "0|250"
assert_eq "the same agent through MCP shares the budget, whatever name it gives itself" \
  "$(mcp_call run_sql '{"branch":"agent-v2bg","sql":"SET bb.actor = '"'"'fresh'"'"'; UPDATE bg SET x = 3 WHERE id = 300"}' | grep -c 'it would pass the budget')" "1"
assert_eq "an admin's override lets one through, and does not spend the budget" \
  "$(pg pg-agent-v2bg 'SET bb.allow_destructive=on; UPDATE bg SET x = 4 WHERE id > 500' | grep -c blocked)|$(pg pg-agent-v2bg 'SELECT count(*) FROM bg WHERE x = 4')|$(pg pg-agent-v2bg "SELECT coalesce(sum(n),0) FROM bb.dml_spent WHERE actor = 'agent-v2bg'")" "0|100|250"
assert_eq "a table's own budget lets the agent go on there" \
  "$($S guardrail budget --branch agent-v2bg --table bg --per 30m 1000 2>&1 | grep -c 'public.bg is 1000 rows per 30 minutes')|$(bpsql 'UPDATE bg SET x = 5 WHERE id BETWEEN 301 AND 400' | grep -c blocked)" "1|0"
assert_eq "the agent cannot raise its own budget, or forget what it spent" \
  "$(bpsql 'UPDATE bb.dml_budgets SET max_rows = 1000000' | grep -c 'permission denied')|$(bpsql 'DELETE FROM bb.dml_spent' | grep -c 'permission denied')" "1|1"
# execute_change names its agent at login, so its spending has a name the
# agent's own SQL cannot change.
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS v2bgx; CREATE TABLE v2bgx(id int); INSERT INTO v2bgx SELECT generate_series(1,5)" >/dev/null
mcp_exec '{"sql":"UPDATE v2bgx SET id = id + 10 WHERE id <= 5"}' >/dev/null
assert_eq "execute_change's spending is in the agent's own name" \
  "$(pg pg-main "SELECT actor||'|'||n FROM bb.dml_spent ORDER BY at DESC LIMIT 1")" "agent:$USER_EMAIL|5"
pg pg-main "SET bb.allow_destructive=on; DROP TABLE IF EXISTS v2bgx" >/dev/null
curl -sk -o /dev/null -H "$AUTH" -X DELETE "$AGENTS/agents/v2bg/branch"

echo "### 11. the catalog scan: what the event triggers did not record"
# A superuser can stop the event triggers for a session, and roles, memberships
# and settings never reach them. The scan compares the catalogue with what it
# saw last time and records what no entry explains. A branch of its own, so its
# roles and settings stay off main and the scan starts from nothing.
$S branch create v2scan >/dev/null 2>&1
sc() { $S blackbox scan v2scan 2>&1; }
since() { pg pg-v2scan "SELECT coalesce(string_agg(status||'|'||command_tag||'|'||coalesce(object_identity,'')||'|'||coalesce(risk,''), ',' ORDER BY id), '') FROM bb.schema_ledger WHERE id > $1"; }
top() { pg pg-v2scan 'SELECT coalesce(max(id),0) FROM bb.schema_ledger'; }
assert_eq "the first scan of a branch compares nothing" "$(sc | grep -c 'nothing compared (first scan of this branch)')" "1"
pg pg-v2scan "CREATE TABLE s_ok (a int)" >/dev/null
T0="$(top)"
assert_eq "a change the event triggers recorded is not recorded again" \
  "$(sc | grep -c 'Every change since the last scan is in the Blackbox')|$(since "$T0")" "1|"
pg pg-v2scan "SET session_replication_role = replica; CREATE TABLE s_hidden (a int); ALTER TABLE s_ok ADD COLUMN b int" >/dev/null
assert_eq "with session_replication_role = replica, the event triggers record nothing (why the scan exists)" \
  "$(pg pg-v2scan "SELECT count(*) FROM bb.schema_ledger WHERE object_identity = 'public.s_hidden'")" "0"
T0="$(top)"
OUT="$(sc)"
assert_eq "the scan records both changes as UNRECORDED" \
  "$(since "$T0")" "UNRECORDED|ALTER TABLE|public.s_ok|unrecorded,UNRECORDED|CREATE TABLE|public.s_hidden|unrecorded"
assert_eq "…and says so" "$(echo "$OUT" | grep -c 'Recorded 2 changes the event triggers did not')" "1"
assert_eq "…with no actor, the scan as the tool, and a statement that is only a comment" \
  "$(pg pg-v2scan "SELECT count(*) FILTER (WHERE actor IS NULL AND tool = 'blackbox-scan' AND statement LIKE '-- Not recorded when it was made: table public.s_hidden was created.%') FROM bb.schema_ledger WHERE id > $T0")" "1"
if [ "$(pg pg-v2scan 'SHOW server_version_num' | cut -c1-2)" -ge 17 ]; then
  pg pg-v2scan "SET event_triggers = off; CREATE FUNCTION s_fn() RETURNS int LANGUAGE sql AS 'SELECT 1'; GRANT SELECT ON s_ok TO PUBLIC" >/dev/null
  T0="$(top)"; sc >/dev/null
  assert_eq "with event_triggers = off: a new function and a GRANT, found" \
    "$(since "$T0")" "UNRECORDED|GRANT|public.s_ok|unrecorded,UNRECORDED|CREATE FUNCTION|public.s_fn()|unrecorded"
fi
pg pg-v2scan "CREATE ROLE s_mallory LOGIN; GRANT db_admin TO s_mallory; ALTER ROLE s_mallory SET session_replication_role = replica" >/dev/null
T0="$(top)"; sc >/dev/null
assert_eq "a role, its membership and a setting that silences the triggers: OBSERVED, the setting as a kill switch" \
  "$(since "$T0")" "OBSERVED|GRANT|s_mallory in db_admin|membership,OBSERVED|CREATE ROLE|s_mallory|role,OBSERVED|ALTER ROLE|role s_mallory|kill-switch"
pg pg-v2scan "CREATE VIEW s_view AS SELECT a FROM s_ok; ALTER TABLE s_ok RENAME TO s_ok2" >/dev/null
pg pg-v2scan "SET bb.allow_destructive = on; DROP TABLE s_ok2 CASCADE" >/dev/null
T0="$(top)"; sc >/dev/null
assert_eq "a recorded rename, and a recorded DROP … CASCADE that took a view with it: nothing to add" "$(since "$T0")" ""
pg pg-v2scan "ALTER EVENT TRIGGER bb_log_end DISABLE" >/dev/null
T0="$(top)"; sc >/dev/null
assert_eq "a Blackbox event trigger switched off is held for a second look (a start re-creates them)" "$(since "$T0")" ""
sc >/dev/null
assert_eq "…and recorded as a kill switch when it is still off" "$(since "$T0")" "OBSERVED|ALTER EVENT TRIGGER|bb_log_end|kill-switch"
pg pg-v2scan "ALTER EVENT TRIGGER bb_log_end ENABLE" >/dev/null
sc >/dev/null; sc >/dev/null
$S stop >/dev/null 2>&1; $S start >/dev/null 2>&1; main_ready; $S branch resume v2scan >/dev/null 2>&1
T0="$(top)"; sc >/dev/null; sc >/dev/null
assert_eq "a stop and start gives the scan nothing to record" "$(since "$T0")" ""
assert_eq "the scan's entries are part of the hash chain" "$($S blackbox verify v2scan 2>&1 | grep -ci 'intact')" "1"
$S stop >/dev/null 2>&1
FOX_BLACKBOX_SCAN=on FOX_BLACKBOX_SCAN_INTERVAL=5s $S start >/dev/null 2>&1; main_ready; $S branch resume v2scan >/dev/null 2>&1
sleep 12
pg pg-v2scan "SET session_replication_role = replica; CREATE TABLE s_sched (a int)" >/dev/null
N=0
for i in $(seq 1 12); do
  N="$(pg pg-v2scan "SELECT count(*) FROM bb.schema_ledger WHERE status = 'UNRECORDED' AND object_identity = 'public.s_sched'")"
  [ "$N" = "1" ] && break
  sleep 5
done
assert_eq "the scheduler finds it on its own" "$N" "1"
$S stop >/dev/null 2>&1; $S start >/dev/null 2>&1; main_ready
$S branch delete v2scan >/dev/null 2>&1

echo "### 12. the Blackbox's text and an erasure: placeholders, the originals beside the chain, sealed redaction (F4, Gate 1 step 3)"
# Synthetic values only. An agent's data changes are recorded with
# placeholders, their text kept beside the chain; a change request carrying
# data changes replays that text. An erasure request then redacts, with a
# seal, an entry that still holds the person's value (one written before
# placeholders, made here by hand), deletes the originals holding it, keeps a
# schema change holding it as it is, and the chain, its anchor and its seals
# still verify; tampering after is caught.
PV=ph.person@example.in
hjson() { python3 -c 'import sys,json; d=json.load(sys.stdin); '"$1"; }
for b in v2red v2tgt v2tgt2; do $S branch delete "$b" >/dev/null 2>&1; done
curl -sk -o /dev/null -H "$AUTH" -X DELETE "$AGENTS/agents/v2ph/branch"
PDSN="$(curl -sk -H "$AUTH" -X POST "$AGENTS/agents/v2ph/branch" | jget dsn)"
ppsql() { psql "$PDSN" -tAc "$1" 2>&1; }
$S branch create v2tgt >/dev/null 2>&1; $S branch create v2tgt2 >/dev/null 2>&1
# One message: an agent's INSERT is not recorded on its own, and the entry of
# the CREATE TABLE is what carries the rows to a target.
ppsql "CREATE TABLE phx(id int PRIMARY KEY, email text, n int); INSERT INTO phx VALUES (1, 'someone@example.in', 0), (2, 'other@example.in', 0)" >/dev/null
P0="$(pg pg-agent-v2ph 'SELECT max(id) FROM bb.schema_ledger')"
ppsql "UPDATE phx SET email = '$PV', n = 5 WHERE id = 1" >/dev/null
ppsql "UPDATE phx SET n = 9 WHERE id = 2" >/dev/null
assert_eq "an agent's UPDATE is recorded with placeholders, and what ran is kept beside the chain" \
  "$(pg pg-agent-v2ph "SELECT statement FROM bb.schema_ledger WHERE id > $P0 ORDER BY id LIMIT 1")|$(pg pg-agent-v2ph "SELECT count(*) FROM bb.ledger_text t WHERE t.id > $P0 AND t.statement LIKE '%$PV%'")|$(pg pg-agent-v2ph "SELECT count(*) FROM bb.schema_ledger WHERE id > $P0 AND statement LIKE '%$PV%'")" \
  "UPDATE phx SET email = \$1, n = \$2 WHERE id = \$3|1|0"
assert_eq "…a client cannot read the originals" \
  "$(psql "$PDSN" -tAc "SELECT count(*) FROM bb.ledger_text" 2>&1 | grep -c 'permission denied')" "1"
assert_eq "…and the chain verifies" "$($S ledger verify agent-v2ph 2>&1 | grep -c 'ledger intact')" "1"
B0="$(pg pg-agent-v2ph 'SELECT max(id) FROM bb.schema_ledger')"
ppsql "UPDATE phx SET n = 1" >/dev/null
assert_eq "a blocked attempt is recorded with placeholders, and nothing of it is kept beside the chain" \
  "$(pg pg-agent-v2ph "SELECT status FROM bb.schema_ledger WHERE id > $B0")|$(pg pg-agent-v2ph "SELECT count(*) FROM bb.ledger_text WHERE id > $B0")" "BLOCKED|0"

# A change request carrying data changes replays what ran, not the placeholders.
REQ="$($S branch request agent-v2ph --to v2tgt --include-data 2>&1)"
RQ="$(grep -o 'request approve [0-9]*' <<<"$REQ" | grep -o '[0-9]*')"
$S request approve "$RQ" >/dev/null 2>&1
assert_eq "a request with its data changes replays the statements that ran" \
  "$(pg pg-v2tgt "SELECT string_agg(id || ':' || email || ':' || n, ',' ORDER BY id) FROM phx")" "1:$PV:5,2:other@example.in:9"
[ -n "$RQ" ] || { echo "--- request said ---"; tail -8 <<<"$REQ"; }

# An entry from before placeholders, holding the value (written here by hand,
# as the engine wrote them then), and a schema change holding it.
$S branch create v2red >/dev/null 2>&1
pg pg-v2red "CREATE TABLE redx(id int PRIMARY KEY, email text)" >/dev/null
pg pg-v2red "INSERT INTO bb.schema_ledger (actor, actor_kind, command_tag, object_type, object_identity, statement, status)
  VALUES ('agent-legacy', 'agent', 'UPDATE', 'table', 'public.redx', 'UPDATE redx SET email = ''$PV'' WHERE id = 1', 'APPLIED')" >/dev/null
pg pg-v2red "ALTER TABLE redx ALTER COLUMN email SET DEFAULT '$PV'" >/dev/null
LEG="$(pg pg-v2red "SELECT max(id) FROM bb.schema_ledger WHERE actor = 'agent-legacy'")"
$S blackbox checkpoint v2red >/dev/null 2>&1
assert_eq "before: the chain verifies, and the anchor holds" \
  "$($S ledger verify v2red 2>&1 | grep -c 'ledger intact')|$($S blackbox integrity v2red 2>&1 | grep -c 'ledger integrity: INTACT')" "1|1"
# Said only when the anchor does not hold, so a failure above shows why.
$S blackbox integrity v2red 2>&1 | grep -q 'ledger integrity: INTACT' || { echo "--- integrity said ---"; $S blackbox integrity v2red 2>&1 | tail -12; }
OUT="$(printf 'email:%s\n' "$PV" | $S dpdp erase new --json 2>&1)"
EID="$(hjson "print(d['id'])" <<<"$OUT" 2>/dev/null)"
assert_eq "the plan says what each branch's Blackbox holds: a data change to redact, a schema change kept, an original to delete" \
  "$(hjson "b=[x for x in d['branches'] if x['branch']=='v2red'][0]['plan']['blackbox']; print(b['redact'], b['flagged'], b['originals'])" <<<"$OUT")|$(hjson "b=[x for x in d['branches'] if x['branch']=='agent-v2ph'][0]['plan']['blackbox']; print(b['redact'], b['originals'])" <<<"$OUT")" \
  "1 1 0|0 1"
[ -n "$EID" ] || { echo "--- new said ---"; tail -8 <<<"$OUT"; }
OUT="$(printf 'email:%s\n' "$PV" | $S dpdp erase apply "$EID" --yes --json 2>&1)"
assert_eq "applied: the entry redacted with a seal, the schema change kept and flagged, the original deleted" \
  "$(hjson "r=[x for x in d['branches'] if x['branch']=='v2red'][0]['result']['blackbox']; print(r['redacted'], len(r['flagged']), r['entry'] > 0)" <<<"$OUT")|$(pg pg-v2red "SELECT statement FROM bb.schema_ledger WHERE id = $LEG")|$(pg pg-agent-v2ph "SELECT count(*) FROM bb.ledger_text WHERE statement LIKE '%$PV%'")" \
  "1 1 True|UPDATE redx SET email = \$1 WHERE id = \$2|0"
assert_eq "…the redaction is an entry of its own, its digest the seals'; the schema change still says what it said" \
  "$(pg pg-v2red "SELECT count(*) FROM bb.schema_ledger l WHERE command_tag = 'ERASURE REDACT' AND statement LIKE '%seals sha256:' || bb._seals_digest(l.id)")|$(pg pg-v2red "SELECT count(*) FROM bb.schema_ledger WHERE command_tag = 'ALTER TABLE' AND statement LIKE '%$PV%'")" "1|1"
assert_eq "after: the chain verifies by the seal, and the anchor still holds, saying so" \
  "$($S ledger verify v2red 2>&1 | grep -c 'ledger intact')|$($S blackbox integrity v2red 2>&1 | grep -c 'ledger integrity: INTACT')|$($S blackbox integrity v2red 2>&1 | grep -c '1 entries were redacted by erasure requests')" "1|1|1"

# A data change whose original the erasure deleted cannot be replayed again.
assert_eq "a request carrying a data change whose values an erasure removed is refused, saying why" \
  "$($S branch request agent-v2ph --to v2tgt2 --include-data 2>&1 | grep -c 'recorded without its values, which an erasure request removed')" "1"

# Tampering after the redaction: the entry's text changed behind the seal.
pg pg-v2red "SET session_replication_role = replica; UPDATE bb.schema_ledger SET statement = 'UPDATE redx SET email = \$1 WHERE id = 7' WHERE id = $LEG" >/dev/null
assert_eq "a redacted entry changed afterwards is caught by its seal, by both checks" \
  "$($S blackbox integrity v2red 2>&1 | grep -c "ledger id $LEG: it was redacted by an erasure request, and no longer matches its seal")|$($S ledger verify v2red 2>&1 | grep -c 'ledger intact')" "1|0"
pg pg-v2red "SET session_replication_role = replica; DELETE FROM bb.ledger_seals WHERE id = $LEG; UPDATE bb.schema_ledger SET statement = 'UPDATE redx SET email = \$1 WHERE id = \$2' WHERE id = $LEG" >/dev/null
assert_eq "…and a seal removed is caught too" \
  "$($S blackbox integrity v2red 2>&1 | grep -c "ledger id $LEG: its contents no longer match its hash")" "1"
for b in v2red v2tgt v2tgt2; do $S branch delete "$b" >/dev/null 2>&1; done
curl -sk -o /dev/null -H "$AUTH" -X DELETE "$AGENTS/agents/v2ph/branch"

echo
# Gathered here because this log is long and CI shows its tail.
assert_replay
echo "==== ${PASS} passed, ${FAIL} failed ===="
assert_cleanup
vm_pause_report
[ "$FAIL" -eq 0 ]
