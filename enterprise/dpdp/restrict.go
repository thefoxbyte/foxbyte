//go:build enterprise

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

package dpdp

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/thefoxbyte/foxbyte/enterprise/schema"
	"github.com/thefoxbyte/foxbyte/internal/branch"
)

// A person's restriction and correction on one branch (point 16.3).
//
// A restriction keeps the person's rows by key in bb.restricted_rows, and puts
// on each table holding them a RESTRICTIVE row-level policy calling
// bb_rls.row_restricted: a row whose key is restricted is neither read nor
// changed by any role but a superuser, FoxByte's own. Row security is FORCEd,
// so the table's owner is held too. A table with no row security before gets
// a permissive policy letting everything else through, which a table with
// policies of its own does not: theirs still decide, ours only narrows.
// Lifting the last restriction on a table puts its row security back as it
// was. All of it lives in the branch, so a branch made later carries it.

func init() {
	branch.SetPrivacyEngine(branch.PrivacyEngine{Restrict: restrictOn, Lift: liftOn, Restricted: restrictedOn, Rectify: rectifyOn,
		RestrictKeys: restrictKeysOn})
}

const privacySQL = `
SET session_replication_role = replica;
SET client_min_messages = warning;
CREATE TABLE IF NOT EXISTS bb.restricted_rows (
  uid text NOT NULL,
  rel text NOT NULL,
  key text NOT NULL,
  at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (uid, rel, key)
);
CREATE INDEX IF NOT EXISTS restricted_rows_rel_key ON bb.restricted_rows (rel, key);
CREATE TABLE IF NOT EXISTS bb.restricted_tables (
  rel       text PRIMARY KEY,
  had_rls   boolean NOT NULL,
  had_force boolean NOT NULL
);
REVOKE ALL ON bb.restricted_rows, bb.restricted_tables FROM PUBLIC;
-- The policy's check runs as whoever reads the table, the owner included, so
-- every role must reach it: it is alone in a schema of its own, so that
-- reaching it opens nothing else of bb's.
CREATE SCHEMA IF NOT EXISTS bb_rls;
REVOKE ALL ON SCHEMA bb_rls FROM PUBLIC;
GRANT USAGE ON SCHEMA bb_rls TO PUBLIC;
CREATE OR REPLACE FUNCTION bb_rls.row_restricted(rel text, key text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS
$$ SELECT EXISTS (SELECT 1 FROM bb.restricted_rows r WHERE r.rel = $1 AND r.key = $2) $$;
REVOKE ALL ON FUNCTION bb_rls.row_restricted(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION bb_rls.row_restricted(text, text) TO PUBLIC;
`

// keyOf is a row's key as the finder keeps it (relInfo.keyExpr), with no alias.
func keyOf(cols []string) string {
	parts := make([]string, len(cols))
	for i, c := range cols {
		parts[i] = branch.QuoteIdent(c) + "::text"
	}
	return "jsonb_build_array(" + strings.Join(parts, ", ") + ")::text"
}

// personOn finds the person's rows on a branch in tx: each table's, by key.
func personOn(ctx context.Context, tx pgx.Tx, name string, values []branch.ErasureValue, actor string) (*state, error) {
	ms, refs, err := valuesOf(values, false)
	if err != nil {
		return nil, err
	}
	_, _, st, _, err := build(ctx, tx, name, ms, refs, nil, actor, false, nil, nil, buildOpts{noText: true})
	return st, err
}

func openPrivacy(name string) (context.Context, context.CancelFunc, *pgx.Conn, error) {
	if err := schema.EnsureDPDP(name); err != nil {
		return nil, nil, nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), eraseTimeout)
	conn, err := branch.OpenSuper(ctx, name)
	if err != nil {
		cancel()
		return nil, nil, nil, err
	}
	if _, err := conn.Exec(ctx, privacySQL); err != nil {
		conn.Close(context.Background())
		cancel()
		return nil, nil, nil, err
	}
	// Back to normal: the policies below are changes to the customer's
	// tables, and the Blackbox records them.
	if _, err := conn.Exec(ctx, "SET session_replication_role = origin"); err != nil {
		conn.Close(context.Background())
		cancel()
		return nil, nil, nil, err
	}
	return ctx, cancel, conn, nil
}

func restrictOn(name, uid string, values []branch.ErasureValue, actor string) (branch.PrivacyBranch, error) {
	pb := branch.PrivacyBranch{Branch: name, Tables: []string{}}
	ctx, cancel, conn, err := openPrivacy(name)
	if err != nil {
		return pb, err
	}
	defer cancel()
	defer conn.Close(context.Background())
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return pb, err
	}
	defer tx.Rollback(context.Background())
	st, err := personOn(ctx, tx, name, values, actor)
	if err != nil {
		return pb, err
	}
	for _, k := range st.order {
		t := st.tables[k]
		if len(t.order) == 0 {
			continue
		}
		if len(t.rel.keyCols) == 0 {
			pb.Skipped = append(pb.Skipped, k.String())
			continue
		}
		var keys []string
		for _, id := range t.order {
			if r := t.rows[id]; r.key != "" {
				keys = append(keys, r.key)
			}
		}
		if len(keys) == 0 {
			continue
		}
		if _, err := tx.Exec(ctx, `INSERT INTO bb.restricted_rows (uid, rel, key) SELECT $1, $2, unnest($3::text[]) ON CONFLICT DO NOTHING`,
			uid, k.String(), keys); err != nil {
			return pb, err
		}
		if err := guard(ctx, tx, t.rel); err != nil {
			return pb, fmt.Errorf("%s: %w", k, err)
		}
		pb.Rows += len(keys)
		pb.Tables = append(pb.Tables, k.String())
		if pb.Keys == nil {
			pb.Keys = branch.ErasureSeed{}
		}
		pb.Keys[k.String()] = keys
	}
	sort.Strings(pb.Tables)
	return pb, tx.Commit(ctx)
}

// restrictKeysOn restricts, under uid, a branch's rows with the keys given and
// no others: on a masked branch, the rows main's restriction took (F34). Its
// values are masked, so a search by them finds nothing; its keys are main's,
// as an erasure finds them (matchKeys). No foreign key is followed, so it
// takes exactly what main took and never more (a consent withdrawal restricts
// only the tables resting on consent). A table that is not there, or has no
// primary key there, is listed as skipped.
func restrictKeysOn(name, uid string, seed branch.ErasureSeed) (branch.PrivacyBranch, error) {
	pb := branch.PrivacyBranch{Branch: name, Tables: []string{}, Masked: true}
	ctx, cancel, conn, err := openPrivacy(name)
	if err != nil {
		return pb, err
	}
	defer cancel()
	defer conn.Close(context.Background())
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return pb, err
	}
	defer tx.Rollback(context.Background())
	st := &state{cat: &catalog{ctx: ctx, tx: tx, rels: map[tkey]*relInfo{}}, tables: map[tkey]*tableRows{}}
	if err := st.matchKeys(seed); err != nil {
		return pb, err
	}
	// Skipped names tables, as it does by value: here, one of main's that is
	// not a table on this branch, or has no primary key to find its rows by.
	for n := range seed {
		sc, tb, _ := strings.Cut(n, ".")
		if t, ok := st.tables[tkey{sc, tb}]; !ok || len(t.rel.keyCols) == 0 {
			pb.Skipped = append(pb.Skipped, n)
		}
	}
	sort.Strings(pb.Skipped)
	for _, k := range st.order {
		t := st.tables[k]
		var keys []string
		for _, id := range t.order {
			if r := t.rows[id]; r.key != "" {
				keys = append(keys, r.key)
			}
		}
		if len(keys) == 0 {
			continue
		}
		if _, err := tx.Exec(ctx, `INSERT INTO bb.restricted_rows (uid, rel, key) SELECT $1, $2, unnest($3::text[]) ON CONFLICT DO NOTHING`,
			uid, k.String(), keys); err != nil {
			return pb, err
		}
		if err := guard(ctx, tx, t.rel); err != nil {
			return pb, fmt.Errorf("%s: %w", k, err)
		}
		pb.Rows += len(keys)
		pb.Tables = append(pb.Tables, k.String())
	}
	sort.Strings(pb.Tables)
	return pb, tx.Commit(ctx)
}

// guard puts the policies on a table, once, recording its row security as it was.
func guard(ctx context.Context, tx pgx.Tx, r *relInfo) error {
	rel := r.key.String()
	var hadRLS, hadForce bool
	if err := tx.QueryRow(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE oid = $1::regclass`, r.rel).Scan(&hadRLS, &hadForce); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO bb.restricted_tables (rel, had_rls, had_force) VALUES ($1, $2, $3) ON CONFLICT (rel) DO NOTHING`,
		rel, hadRLS, hadForce); err != nil {
		return err
	}
	var was struct{ rls bool }
	if err := tx.QueryRow(ctx, `SELECT had_rls FROM bb.restricted_tables WHERE rel = $1`, rel).Scan(&was.rls); err != nil {
		return err
	}
	has := func(policy string) (bool, error) {
		var n int
		err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_policy WHERE polrelid = $1::regclass AND polname = $2`, r.rel, policy).Scan(&n)
		return n > 0, err
	}
	if !was.rls {
		ok, err := has("bb_restrict_others")
		if err != nil {
			return err
		}
		if !ok {
			if _, err := tx.Exec(ctx, `CREATE POLICY bb_restrict_others ON `+r.rel+` AS PERMISSIVE FOR ALL USING (true) WITH CHECK (true)`); err != nil {
				return err
			}
		}
	}
	ok, err := has("bb_restricted")
	if err != nil {
		return err
	}
	if !ok {
		if _, err := tx.Exec(ctx, `CREATE POLICY bb_restricted ON `+r.rel+` AS RESTRICTIVE FOR ALL USING (NOT bb_rls.row_restricted(`+
			branch.QuoteLiteral(rel)+`, `+keyOf(r.keyCols)+`)) WITH CHECK (NOT bb_rls.row_restricted(`+branch.QuoteLiteral(rel)+`, `+keyOf(r.keyCols)+`))`); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `ALTER TABLE `+r.rel+` ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY`)
	return err
}

func liftOn(name, uid string) (int, error) {
	ctx, cancel, conn, err := openPrivacy(name)
	if err != nil {
		return 0, err
	}
	defer cancel()
	defer conn.Close(context.Background())
	tx, err := conn.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(context.Background())
	var rels []string
	rows, err := tx.Query(ctx, `DELETE FROM bb.restricted_rows WHERE uid = $1 RETURNING rel`, uid)
	if err != nil {
		return 0, err
	}
	n := 0
	seen := map[string]bool{}
	for rows.Next() {
		var rel string
		if err := rows.Scan(&rel); err != nil {
			rows.Close()
			return 0, err
		}
		n++
		if !seen[rel] {
			seen[rel] = true
			rels = append(rels, rel)
		}
	}
	rows.Close()
	for _, rel := range rels {
		var left int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM bb.restricted_rows WHERE rel = $1`, rel).Scan(&left); err != nil {
			return 0, err
		}
		if left > 0 {
			continue
		}
		if err := unguard(ctx, tx, rel); err != nil {
			return 0, err
		}
	}
	return n, tx.Commit(ctx)
}

// unguard takes the policies off and puts the table's row security back.
func unguard(ctx context.Context, tx pgx.Tx, rel string) error {
	sc, t, _ := strings.Cut(rel, ".")
	q := branch.QuoteIdent(sc) + "." + branch.QuoteIdent(t)
	var hadRLS, hadForce bool
	if err := tx.QueryRow(ctx, `SELECT had_rls, had_force FROM bb.restricted_tables WHERE rel = $1`, rel).Scan(&hadRLS, &hadForce); err != nil {
		return err
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, q).Scan(&exists); err != nil {
		return err
	}
	if exists {
		for _, stmt := range []string{`DROP POLICY IF EXISTS bb_restricted ON ` + q, `DROP POLICY IF EXISTS bb_restrict_others ON ` + q} {
			if _, err := tx.Exec(ctx, stmt); err != nil {
				return err
			}
		}
		if !hadRLS {
			if _, err := tx.Exec(ctx, `ALTER TABLE `+q+` DISABLE ROW LEVEL SECURITY`); err != nil {
				return err
			}
		}
		if !hadForce {
			if _, err := tx.Exec(ctx, `ALTER TABLE `+q+` NO FORCE ROW LEVEL SECURITY`); err != nil {
				return err
			}
		}
	}
	_, err := tx.Exec(ctx, `DELETE FROM bb.restricted_tables WHERE rel = $1`, rel)
	return err
}

func restrictedOn(name, uid string) ([]branch.AccessTable, error) {
	ctx, cancel, conn, err := openPrivacy(name)
	if err != nil {
		return nil, err
	}
	defer cancel()
	defer conn.Close(context.Background())
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(context.Background())
	byRel := map[string][]string{}
	var rels []string
	rows, err := tx.Query(ctx, `SELECT rel, key FROM bb.restricted_rows WHERE uid = $1 ORDER BY rel, key`, uid)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var rel, key string
		if err := rows.Scan(&rel, &key); err != nil {
			rows.Close()
			return nil, err
		}
		if _, ok := byRel[rel]; !ok {
			rels = append(rels, rel)
		}
		byRel[rel] = append(byRel[rel], key)
	}
	rows.Close()
	cat := &catalog{ctx: ctx, tx: tx, rels: map[tkey]*relInfo{}}
	out := []branch.AccessTable{}
	for _, rel := range rels {
		sc, t, _ := strings.Cut(rel, ".")
		r, err := cat.rel(tkey{sc, t})
		if err != nil {
			out = append(out, branch.AccessTable{Schema: sc, Table: t, Why: err.Error(), Rows: []map[string]any{}})
			continue
		}
		at := branch.AccessTable{Schema: sc, Table: t, Why: "restricted", Rows: []map[string]any{}}
		q, err := tx.Query(ctx, `SELECT row_to_json(x)::text FROM `+r.rel+` x WHERE `+r.keyExpr("x")+` = ANY($1::text[])`, byRel[rel])
		if err != nil {
			return nil, err
		}
		for q.Next() {
			var s string
			if err := q.Scan(&s); err != nil {
				q.Close()
				return nil, err
			}
			var m map[string]any
			_ = json.Unmarshal([]byte(s), &m)
			at.Rows = append(at.Rows, m)
		}
		q.Close()
		out = append(out, at)
	}
	return out, nil
}

func rectifyOn(name string, values []branch.ErasureValue, sets []branch.RectifySet, actor string) (branch.PrivacyBranch, error) {
	pb := branch.PrivacyBranch{Branch: name, Tables: []string{}}
	ctx, cancel, conn, err := openPrivacy(name)
	if err != nil {
		return pb, err
	}
	defer cancel()
	defer conn.Close(context.Background())
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		return pb, err
	}
	defer tx.Rollback(context.Background())
	st, err := personOn(ctx, tx, name, values, actor)
	if err != nil {
		return pb, err
	}
	for _, set := range sets {
		k := tkey{set.Schema, set.Table}
		t, ok := st.tables[k]
		if !ok || len(t.order) == 0 {
			continue
		}
		ci, ok := t.rel.cols[set.Column]
		switch {
		case !ok:
			return pb, fmt.Errorf("%w: %s has no column %s", branch.ErrInvalidRequest, k, set.Column)
		case ci.generated:
			return pb, fmt.Errorf("%w: %s is generated: it is corrected where it comes from", branch.ErrInvalidRequest, set.Place())
		case len(t.rel.keyCols) == 0:
			pb.Skipped = append(pb.Skipped, k.String())
			continue
		}
		for _, kc := range t.rel.keyCols {
			if kc == set.Column {
				return pb, fmt.Errorf("%w: %s names the row: a key is not corrected here", branch.ErrInvalidRequest, set.Place())
			}
		}
		var keys []string
		for _, id := range t.order {
			if r := t.rows[id]; r.key != "" {
				keys = append(keys, r.key)
			}
		}
		tag, err := tx.Exec(ctx, `UPDATE `+t.rel.rel+` x SET `+branch.QuoteIdent(set.Column)+` = $1::text::`+ci.typ+
			` WHERE `+t.rel.keyExpr("x")+` = ANY($2::text[])`, set.Value, keys)
		if err != nil {
			return pb, fmt.Errorf("%s: %w", set.Place(), readErr(err))
		}
		pb.Rows += int(tag.RowsAffected())
		pb.Tables = append(pb.Tables, set.Place())
	}
	return pb, tx.Commit(ctx)
}
