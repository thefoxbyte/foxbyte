// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/ledger"
)

// A cutover ends a continuous import (ImportContinuous) and leaves the branch
// standalone. Before review follow-up F33 it only dropped the subscription,
// which left two things wrong:
//
//   - Logical replication copies rows, not sequences. Every serial and identity
//     column's sequence stayed where the schema copy left it, so the first
//     insert into such a table on the new database failed with a duplicate key
//     (reproduced on fox-test 20 Dec: 5 rows copied, cutover 0, then 23505).
//   - It did not ask whether the copy was complete. A table still in its
//     initial copy, or changes the source had written and not yet sent, were
//     cut off without a word.
//
// Now it refuses while a table is still copying, waits for the source's
// changes up to the moment the cutover began, and then moves each sequence
// past both the source's value and the highest key in the table.

// ErrCutoverNotReady is a cutover refused because the copy is not complete
// yet; the APIs answer 409.
var ErrCutoverNotReady = errors.New("the continuous import has not caught up")

// EnvCutoverWait bounds how long a cutover waits for the source's last changes
// to arrive (a Go duration; default 2m).
const EnvCutoverWait = "CUTOVER_WAIT"

func cutoverWait() time.Duration {
	if d, err := time.ParseDuration(strings.TrimSpace(brand.Getenv(EnvCutoverWait))); err == nil && d >= 0 {
		return d
	}
	return 2 * time.Minute
}

// cutoverPoll is how often the catch-up is looked at; a variable for tests.
var cutoverPoll = time.Second

// sourceQuery asks the import's source a question, from inside the target's
// container (where the subscription reaches it from), with the source's own
// credentials and never the container's.
var sourceQuery = func(target, conninfo, sql string) (string, error) {
	args := append([]string{"exec", "-e", "PGCONNECT_TIMEOUT=10"}, noAmbientPasswordEnv...)
	args = append(args, container(target), "psql", conninfo, "-X", "-q", "-tA", "-c", sql)
	return capture("docker", args...)
}

// targetLines runs SQL on the target as the superuser; a variable for tests.
var targetLines = func(target, sql string) ([]string, error) { return ledgerLines(target, sql) }

func lastLine(lines []string) string {
	for i := len(lines) - 1; i >= 0; i-- {
		if s := strings.TrimSpace(lines[i]); s != "" {
			return s
		}
	}
	return ""
}

// catchUp makes sure the target holds everything: every table past its initial
// copy, and every change the source had made when the cutover began. It
// returns the source's sequence values, read once the two agree, as JSON.
func catchUp(p *Progress, target string, r Replication, force bool) (string, error) {
	if !r.Ready() {
		if !force {
			return "", fmt.Errorf("%w: %d of %d tables of %q are still in their initial copy; cutting over now would leave them incomplete. Cut over once every table is ready (the console's Import page, or GET /api/branches/%s/replication), or pass --force to cut over anyway",
				ErrCutoverNotReady, r.Tables-r.TablesReady, r.Tables, target, target)
		}
		p.Logf("! --force: %d of %d tables are still in their initial copy, and are cut over as they are.\n", r.Tables-r.TablesReady, r.Tables)
	}
	conninfo := lastLine(mustLines(targetLines(target, `SELECT subconninfo FROM pg_subscription WHERE subname = 'bb_sub'`)))
	if conninfo == "" {
		return "", fmt.Errorf("reading the source of %q's continuous import: no subscription", target)
	}
	unreachable := func(err error) error {
		return fmt.Errorf("%w: could not reach the source to check that everything has arrived (%v). Cut over once it answers, or pass --force if the source is gone (whatever it had not sent yet is lost)", ErrCutoverNotReady, err)
	}
	lsn, err := sourceQuery(target, conninfo, "SELECT pg_current_wal_lsn()")
	if err != nil || strings.TrimSpace(lsn) == "" {
		if !force {
			return "", unreachable(err)
		}
		p.Logf("! --force: the source did not answer (%v); cutting over with what has arrived.\n", err)
		return "", nil
	}
	lsn = strings.TrimSpace(lsn)
	p.Logf("Waiting for the source's changes up to %s…\n", lsn)
	caught := fmt.Sprintf(`SELECT coalesce((SELECT confirmed_flush_lsn >= %s::pg_lsn FROM pg_replication_slots WHERE slot_name = 'bb_sub'), false)`, quoteLiteral(lsn))
	deadline := time.Now().Add(cutoverWait())
	for {
		out, err := sourceQuery(target, conninfo, caught)
		if err == nil && strings.TrimSpace(out) == "t" {
			break
		}
		if time.Now().After(deadline) {
			if force {
				p.Logf("! --force: the import had not caught up with %s; cutting over with what has arrived.\n", lsn)
				break
			}
			behind, _ := sourceQuery(target, conninfo, fmt.Sprintf(`SELECT pg_size_pretty(pg_wal_lsn_diff(%s::pg_lsn, confirmed_flush_lsn)) FROM pg_replication_slots WHERE slot_name = 'bb_sub'`, quoteLiteral(lsn)))
			if b := strings.TrimSpace(behind); b != "" {
				behind = " (" + b + " behind)"
			}
			return "", fmt.Errorf("%w: after %s %q has still not received everything the source had written when the cutover began%s. Stop the writes to the source and cut over again (%s=%s waits longer), or pass --force to cut over without it",
				ErrCutoverNotReady, cutoverWait(), target, behind, brand.EnvName(EnvCutoverWait), "5m")
		}
		time.Sleep(cutoverPoll)
	}
	seqs, err := sourceQuery(target, conninfo, `SELECT coalesce(json_object_agg(format('%I.%I', schemaname, sequencename), last_value), '{}') FROM pg_sequences WHERE last_value IS NOT NULL AND schemaname NOT IN ('pg_catalog', 'information_schema')`)
	if err != nil {
		p.Logf("! could not read the source's sequences (%v): each is moved past its table's highest key instead.\n", err)
		return "", nil
	}
	return strings.TrimSpace(seqs), nil
}

func mustLines(l []string, err error) []string {
	if err != nil {
		return nil
	}
	return l
}

// moveSequencesSQL moves every sequence of the target's own schemas to the
// greatest of: where it is, the source's value (src, JSON of "schema.seq" to
// last_value), and the highest value of the column it belongs to. It never moves
// one back, and leaves a descending one at the source's value or where it is.
// It answers how many it moved.
func moveSequencesSQL(src string) string {
	if strings.TrimSpace(src) == "" {
		src = "{}"
	}
	return `CREATE FUNCTION pg_temp.fox_move_sequences(src json) RETURNS int LANGUAGE plpgsql AS $f$
DECLARE r record; m bigint; v bigint; cur bigint; n int := 0;
BEGIN
  FOR r IN
    SELECT c.oid, format('%I.%I', ns.nspname, c.relname) AS seq, s.seqincrement AS inc, s.seqmin, s.seqmax,
      (SELECT format('SELECT max(%I)::bigint FROM %I.%I', a.attname, tn.nspname, t.relname)
         FROM pg_depend d JOIN pg_class t ON t.oid = d.refobjid JOIN pg_namespace tn ON tn.oid = t.relnamespace
         JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = d.refobjsubid
        WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid AND d.refclassid = 'pg_class'::regclass
          AND d.deptype IN ('a', 'i') LIMIT 1) AS maxq
      FROM pg_class c JOIN pg_namespace ns ON ns.oid = c.relnamespace JOIN pg_sequence s ON s.seqrelid = c.oid
     WHERE c.relkind = 'S' AND ns.nspname NOT IN ('pg_catalog', 'information_schema', ` + quoteLiteral(ledger.SchemaName) + `, ` + quoteLiteral(ledger.PrivateSchemaName) + `)
  LOOP
    cur := pg_sequence_last_value(r.oid);
    v := (src ->> r.seq)::bigint;
    IF r.inc > 0 THEN
      IF r.maxq IS NOT NULL THEN
        EXECUTE r.maxq INTO m;
        v := greatest(v, m);
      END IF;
      CONTINUE WHEN v IS NULL OR (cur IS NOT NULL AND v <= cur);
    ELSE
      CONTINUE WHEN v IS NULL OR (cur IS NOT NULL AND v >= cur);
    END IF;
    CONTINUE WHEN v < r.seqmin OR v > r.seqmax;
    PERFORM setval(r.oid, v, true);
    n := n + 1;
  END LOOP;
  RETURN n;
END $f$;
SELECT pg_temp.fox_move_sequences(` + quoteLiteral(src) + `::json);`
}

// moveSequences runs moveSequencesSQL on the target.
func moveSequences(target, src string) (int, error) {
	out, err := targetLines(target, moveSequencesSQL(src))
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(lastLine(out))
}
