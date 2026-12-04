//go:build enterprise

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

package pii

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/thefoxbyte/foxbyte/enterprise/schema"
	"github.com/thefoxbyte/foxbyte/internal/branch"
)

// What vectors were built from (point 4.4). A vector's numbers say nothing a
// recogniser can read, so it is classified by lineage: the text it was made
// from. Postgres does not record that, so a scan suggests it from the schema
// alone (a text beside the vector, or in the one table the vector's row refers
// to) and a reviewer confirms it. A vector with no clear source is said to be
// untraced, never assumed clean.

// Derived is the category of a column built from another one's text.
const Derived Category = branch.PIIDerived

func init() { branch.SetPIILineage(declare) }

// traced is one vector column and what it seems to be built from.
type traced struct {
	t   table
	col string
	src *branch.PIISource // nil: no clear source
	sig Signal
}

// foreignKey is one table's reference to another.
type foreignKey struct {
	child, parent [2]string // schema, table
	on            []branch.PIIJoin
}

// isVector reports whether a column holds vectors: pgvector's types, or an
// array of numbers called one.
func isVector(c column) bool {
	switch c.typname {
	case "vector", "halfvec", "sparsevec":
		return true
	case "_float4", "_float8", "_numeric":
		return nameStem(c.name) != strings.ToLower(c.name) || strings.Contains(strings.ToLower(c.name), "embedding")
	}
	return false
}

// vectorWords are how a vector's column is named beside its text's:
// body_embedding, embedding_body, title_vec.
var vectorWords = []string{"embeddings", "embedding", "embed", "emb", "vectors", "vector", "vec"}

// nameStem is a vector column's name without the word that says it is one:
// "body" for body_embedding, "" for embedding.
func nameStem(name string) string {
	n := strings.ToLower(name)
	for _, w := range vectorWords {
		switch {
		case n == w:
			return ""
		case strings.HasSuffix(n, "_"+w):
			return strings.TrimSuffix(n, "_"+w)
		case strings.HasPrefix(n, w+"_"):
			return strings.TrimPrefix(n, w+"_")
		}
	}
	return n
}

// textNames are what a table's main text is usually called, likeliest first.
var textNames = []string{"content", "body", "text", "chunk", "chunk_text", "page_content", "document", "summary",
	"description", "notes", "note", "message", "comment", "transcript", "bio", "abstract", "title"}

// sourceIn is the text column of t a vector named vec was likely built from.
func sourceIn(t table, vec string, mentions func(string) bool) string {
	var texts []string
	for _, c := range t.cols {
		if c.typcat == "S" {
			texts = append(texts, c.name)
		}
	}
	stem := nameStem(vec)
	for _, c := range texts {
		if stem != "" && strings.EqualFold(c, stem) {
			return c
		}
	}
	for _, n := range textNames {
		for _, c := range texts {
			if strings.EqualFold(c, n) {
				return c
			}
		}
	}
	// Text a scan found people in, when there is only one such column.
	found := ""
	for _, c := range texts {
		if mentions(c) {
			if found != "" {
				return ""
			}
			found = c
		}
	}
	return found
}

// traceVectors suggests what every vector was built from. personal reports a
// category found at a column by any scan, "" for nothing.
func traceVectors(tables []table, fks []foreignKey, personal func(schema, table, col string) Category) []traced {
	byName := map[[2]string]table{}
	for _, t := range tables {
		byName[[2]string{t.schema, t.name}] = t
	}
	var out []traced
	for _, t := range tables {
		if t.kind == "f" {
			continue
		}
		me := [2]string{t.schema, t.name}
		for _, c := range t.cols {
			if !isVector(c) {
				continue
			}
			tr := traced{t: t, col: c.name, sig: Signal{Category: Derived, Rule: "name", Confidence: Medium}}
			mentionsIn := func(t table) func(string) bool {
				return func(col string) bool { return personal(t.schema, t.name, col) == FreeText }
			}
			if s := sourceIn(t, c.name, mentionsIn(t)); s != "" {
				tr.src = &branch.PIISource{Schema: t.schema, Table: t.name, Columns: []string{s}}
			} else {
				var from []branch.PIISource
				for _, fk := range fks {
					p, ok := byName[fk.parent]
					if fk.child != me || fk.parent == me || !ok {
						continue
					}
					if s := sourceIn(p, c.name, mentionsIn(p)); s != "" {
						from = append(from, branch.PIISource{Schema: p.schema, Table: p.name, Columns: []string{s}, On: fk.on})
					}
				}
				if len(from) == 1 {
					tr.src = &from[0]
				}
			}
			switch {
			case tr.src == nil:
				tr.sig.Why = "a vector, and what it was built from could not be traced: say what it was, or reject it if it was not personal data"
			case personal(tr.src.Schema, tr.src.Table, tr.src.Columns[0]) != "":
				tr.sig.Confidence = High
				tr.sig.Why = "a vector that seems to be built from " + tr.src.String() + ", which holds personal data"
			default:
				tr.sig.Confidence = Low
				tr.sig.Why = "a vector that seems to be built from " + tr.src.String() + ", where no scan has found personal data"
			}
			out = append(out, tr)
		}
	}
	return out
}

// foreignKeys reads every foreign key on a branch, each once.
func foreignKeys(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}) ([]foreignKey, error) {
	rows, err := q.Query(ctx, `SELECT cn.nspname, c.relname, pn.nspname, p.relname,
			(SELECT array_agg(a.attname ORDER BY k.ord) FROM unnest(con.conkey) WITH ORDINALITY AS k(n, ord)
				JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.n),
			(SELECT array_agg(a.attname ORDER BY k.ord) FROM unnest(con.confkey) WITH ORDINALITY AS k(n, ord)
				JOIN pg_attribute a ON a.attrelid = con.confrelid AND a.attnum = k.n)
		FROM pg_constraint con
		JOIN pg_class c ON c.oid = con.conrelid JOIN pg_namespace cn ON cn.oid = c.relnamespace
		JOIN pg_class p ON p.oid = con.confrelid JOIN pg_namespace pn ON pn.oid = p.relnamespace
		WHERE con.contype = 'f' AND con.conparentid = 0 ORDER BY con.conname, c.oid`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []foreignKey
	for rows.Next() {
		var k foreignKey
		var cols, refs []string
		if err := rows.Scan(&k.child[0], &k.child[1], &k.parent[0], &k.parent[1], &cols, &refs); err != nil {
			return nil, err
		}
		for i := range cols {
			k.on = append(k.on, branch.PIIJoin{Column: cols[i], Source: refs[i]})
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// earlier is what scans before this one found, and nobody rejected, by column:
// a scan of what is new reads few tables, and traces every vector.
func earlier(ctx context.Context, conn *pgx.Conn) (map[[3]string]Category, error) {
	rows, err := conn.Query(ctx, `SELECT schema_name, table_name, column_name, category FROM bb.pii_findings
		WHERE state <> 'rejected' AND category <> $1 ORDER BY category = 'free_text'`, string(Derived))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[[3]string]Category{}
	for rows.Next() {
		var k [3]string
		var c string
		if err := rows.Scan(&k[0], &k[1], &k[2], &c); err != nil {
			return nil, err
		}
		out[k] = Category(c)
	}
	return out, rows.Err()
}

// recordLineage keeps what was traced. A reviewer's decision keeps the source
// it was made on; and a column a reviewer declared, which no scan looks for, is
// seen as long as it is there.
func recordLineage(ctx context.Context, tx pgx.Tx, found []traced, scan int64) error {
	for _, f := range found {
		var src []byte
		if f.src != nil {
			src, _ = json.Marshal(f.src)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO bb.pii_findings AS f
				(schema_name, table_name, column_name, category, rule, confidence, why, matched, sampled, source, first_scan, last_scan)
				VALUES ($1, $2, $3, $4, $5, $6, $7, 0, 0, $8::jsonb, $9, $9)
				ON CONFLICT (schema_name, table_name, column_name, json_path, category) DO UPDATE SET
				  rule = EXCLUDED.rule, confidence = EXCLUDED.confidence, why = EXCLUDED.why, source = EXCLUDED.source
				WHERE f.state = 'suggested'`,
			f.t.schema, f.t.name, f.col, string(Derived), f.sig.Rule, string(f.sig.Confidence), f.sig.Why, textOrNil(src), scan); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `UPDATE bb.pii_findings f SET last_scan = $1, last_seen = now()
		WHERE f.category = $2 AND EXISTS (SELECT 1 FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = f.schema_name AND c.relname = f.table_name AND a.attname = f.column_name AND a.attnum > 0 AND NOT a.attisdropped)`,
		scan, string(Derived))
	return err
}

func textOrNil(b []byte) *string {
	if b == nil {
		return nil
	}
	s := string(b)
	return &s
}

// lineageLimits is what the tracing cannot claim, said when there is a vector.
func lineageLimits(found []traced) []string {
	if len(found) == 0 {
		return nil
	}
	lost := 0
	for _, f := range found {
		if f.src == nil {
			lost++
		}
	}
	l := fmt.Sprintf("Vectors are traced by the schema (%d column(s)", len(found))
	if lost > 0 {
		l += fmt.Sprintf(", %d with no clear source", lost)
	}
	return []string{l + "): the text beside one, or in the table its row refers to. It is a suggestion until a reviewer confirms it. " +
		"An embedding kept as bytes, in JSON, or outside this database is not traced."}
}

// declare records what a reviewer says a column was built from, confirmed.
func declare(name string, d branch.SourceDecl, actor string) (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), reviewTimeout)
	defer cancel()
	var f branch.PIIFinding
	var err error
	if f.Schema, f.Table, f.Column, err = branch.SplitPlace(d.Column); err != nil {
		return 0, err
	}
	src := branch.PIISource{On: d.On}
	for i, p := range d.From {
		s, t, c, err := branch.SplitPlace(p)
		if err != nil {
			return 0, err
		}
		if i > 0 && (s != src.Schema || t != src.Table) {
			return 0, fmt.Errorf("%w: a column is built from one table's columns, and %s is not in %s.%s", branch.ErrInvalidRequest, p, src.Schema, src.Table)
		}
		src.Schema, src.Table = s, t
		if !src.Holds(s, t, c) {
			src.Columns = append(src.Columns, c)
		}
	}
	if src.Holds(f.Schema, f.Table, f.Column) {
		return 0, fmt.Errorf("%w: a column is not built from itself", branch.ErrInvalidRequest)
	}
	if err := schema.EnsurePII(name); err != nil {
		return 0, err
	}
	conn, err := branch.OpenSuper(ctx, name)
	if err != nil {
		return 0, err
	}
	defer conn.Close(context.Background())
	tx, err := conn.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(context.Background())
	if err := joinOf(ctx, tx, f, &src); err != nil {
		return 0, err
	}
	var scan *int64
	if err := tx.QueryRow(ctx, "SELECT max(id) FROM bb.pii_scans").Scan(&scan); err != nil {
		return 0, err
	}
	if scan == nil {
		return 0, fmt.Errorf("%w: %s has not been scanned; scan it first", branch.ErrInvalidRequest, name)
	}
	raw, err := json.Marshal(src)
	if err != nil {
		return 0, err
	}
	var id int64
	if err := tx.QueryRow(ctx, `INSERT INTO bb.pii_findings
			(schema_name, table_name, column_name, category, rule, confidence, why, matched, sampled, source, first_scan, last_scan,
			 state, decided_by, decided_at, note)
			VALUES ($1, $2, $3, $4, 'name', 'high', $5, 0, 0, $6::jsonb, $7, $7, 'confirmed', $8, now(), $9)
			ON CONFLICT (schema_name, table_name, column_name, json_path, category) DO UPDATE SET
			  confidence = EXCLUDED.confidence, why = EXCLUDED.why, source = EXCLUDED.source, state = EXCLUDED.state,
			  decided_by = EXCLUDED.decided_by, decided_at = EXCLUDED.decided_at, note = EXCLUDED.note
			RETURNING id`,
		f.Schema, f.Table, f.Column, string(Derived), "a reviewer said it is built from "+src.String(), string(raw), *scan, actor, d.Note).Scan(&id); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO bb.pii_decisions (finding_id, state, actor, note) VALUES ($1, 'confirmed', $2, $3)`,
		id, actor, sourceNote(&src, d.Note)); err != nil {
		return 0, err
	}
	if err := followInventory(ctx, tx, id, branch.PIIConfirmed, actor); err != nil {
		return 0, err
	}
	return id, tx.Commit(ctx)
}

// sourceNote is a decision's note with the source it was made on, which a
// later decision can change.
func sourceNote(src *branch.PIISource, note string) string {
	if src == nil {
		return note
	}
	w := "built from " + src.String()
	if note != "" {
		w += ". " + note
	}
	return w
}

// joinOf finds how a derived row names its source's, when it was not said, and
// checks that both are there and can be compared.
func joinOf(ctx context.Context, tx pgx.Tx, f branch.PIIFinding, src *branch.PIISource) error {
	same := f.Schema == src.Schema && f.Table == src.Table
	if same && len(src.On) > 0 {
		return fmt.Errorf("%w: a column built from its own row needs no link", branch.ErrInvalidRequest)
	}
	if !same && len(src.On) == 0 {
		fks, err := foreignKeys(ctx, tx)
		if err != nil {
			return err
		}
		var on [][]branch.PIIJoin
		for _, k := range fks {
			if k.child == [2]string{f.Schema, f.Table} && k.parent == [2]string{src.Schema, src.Table} {
				on = append(on, k.on)
			}
		}
		if len(on) != 1 {
			return fmt.Errorf("%w: %s.%s has %s to %s.%s, so say which of its columns names the row it was built from (its column = the source's)",
				branch.ErrInvalidRequest, f.Schema, f.Table, map[bool]string{true: "no foreign key", false: "several foreign keys"}[len(on) == 0], src.Schema, src.Table)
		}
		src.On = on[0]
	}
	q := func(s string) string { return branch.QuoteIdent(s) }
	sel := []string{"d." + q(f.Column)}
	for _, c := range src.Columns {
		sel = append(sel, "s."+q(c))
	}
	on := []string{"true"}
	for _, j := range src.On {
		on = append(on, "d."+q(j.Column)+" = s."+q(j.Source))
	}
	sql := "SELECT " + strings.Join(sel, ", ") + " FROM " + q(f.Schema) + "." + q(f.Table) + " d JOIN " + q(src.Schema) + "." + q(src.Table) + " s ON " +
		strings.Join(on, " AND ") + " LIMIT 0"
	if _, err := tx.Exec(ctx, "SAVEPOINT bb_lineage"); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, sql); err != nil {
		// Planned, with no row read, so the message names columns and types.
		return fmt.Errorf("%w: %s cannot be built from %s: %v", branch.ErrInvalidRequest, f.Where(), src, err)
	}
	var kind string
	err := tx.QueryRow(ctx, `SELECT c.relkind::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = $1 AND c.relname = $2`, f.Schema, f.Table).Scan(&kind)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if kind != "r" && kind != "p" {
		return fmt.Errorf("%w: %s.%s is not a table: an erasure could not clear it", branch.ErrInvalidRequest, f.Schema, f.Table)
	}
	return nil
}

// MaskDerived is a derived value as a reviewer sees it: a vector's size, or
// what a text mentions. Never the numbers, which the text can be read from.
func MaskDerived(v string) string {
	if t := strings.TrimSpace(v); strings.HasPrefix(t, "[") || strings.HasPrefix(t, "{") {
		return fmt.Sprintf("a vector of %d numbers", strings.Count(t, ",")+1)
	}
	return MaskText(v)
}
