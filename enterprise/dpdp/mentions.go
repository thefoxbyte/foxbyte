//go:build enterprise

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

package dpdp

import (
	"encoding/json"
	"sort"

	"github.com/thefoxbyte/foxbyte/enterprise/pii"
	"github.com/thefoxbyte/foxbyte/internal/branch"
)

// Rows whose text mentions the person (point 4.3). A request finds the
// person's own rows by the columns that hold their identifiers; a support note
// on somebody else's ticket can mention them too. Which of those to edit, keep
// or delete is a person's decision, since the row and the rest of its text are
// not theirs: they are listed, by key, and left alone.

// mentionTimeout bounds one place's search. Text has no index that helps, so
// it is a read of the whole table; one too large is said to be unsearched,
// and never stops the request.
const mentionTimeout = "60s"

// textPattern finds any of the request's values in a text; "" when it has
// none that can be looked for there.
func (ms matchSet) textPattern() string {
	cats := make([]string, 0, len(ms))
	for c := range ms {
		cats = append(cats, string(c))
	}
	sort.Strings(cats)
	var all []pii.SubjectMatch
	for _, c := range cats {
		for _, v := range ms[pii.Category(c)] {
			all = append(all, pii.SubjectMatch{Category: pii.Category(c), Value: v})
		}
	}
	return pii.TextPatterns(all)
}

// mentions searches every confirmed place of free text, leaving out the rows
// the plan already erases it from, and the person's own that a law keeps. The
// second result is how many places there were.
func (s *state) mentions(ds map[tkey]*decided) ([]branch.ErasureMention, int) {
	pattern := s.ms.textPattern()
	if pattern == "" {
		return nil, 0
	}
	var out []branch.ErasureMention
	n := 0
	for _, f := range s.findings {
		if f.State != branch.PIIConfirmed || f.Category != branch.PIIFreeText {
			continue
		}
		n++
		m := branch.ErasureMention{Schema: f.Schema, Table: f.Table, Column: f.Column, Path: f.Path}
		if err := s.searchText(&m, pattern, ds[tkey{f.Schema, f.Table}]); err != nil {
			m.Rows, m.Keys, m.Note = 0, nil, "not searched: "+readErr(err).Error()
		}
		if m.Rows > 0 {
			m.Rebuild = s.rebuild(m.Schema, m.Table, m.Column)
		}
		if m.Rows > 0 || m.Note != "" {
			out = append(out, m)
		}
	}
	return out, n
}

func (s *state) searchText(m *branch.ErasureMention, pattern string, d *decided) error {
	ctx, tx := s.cat.ctx, s.cat.tx
	// Rolled back either way: a search that fails leaves the transaction as
	// it was, and the limit on it goes with the savepoint.
	if _, err := tx.Exec(ctx, "SAVEPOINT bb_erasure_text"); err != nil {
		return err
	}
	defer func() {
		_, _ = tx.Exec(ctx, "ROLLBACK TO SAVEPOINT bb_erasure_text")
		_, _ = tx.Exec(ctx, "RELEASE SAVEPOINT bb_erasure_text")
	}()
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout = '"+mentionTimeout+"'"); err != nil {
		return err
	}
	k := tkey{m.Schema, m.Table}
	rel, err := s.cat.rel(k)
	if err != nil {
		return err
	}
	m.KeyColumns = rel.keyCols
	where, args := pii.TextWhere("x."+branch.QuoteIdent(m.Column), m.Path, pattern)
	rows, err := tx.Query(ctx, "SELECT x.tableoid, x.ctid::text, "+rel.keyExpr("x")+" FROM "+rel.rel+" x WHERE "+where, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id rowID
		var key *string
		if err := rows.Scan(&id.oid, &id.ctid, &key); err != nil {
			return err
		}
		if t := s.tables[k]; t != nil && t.rows[id] != nil && settled(t.rows[id].fate, d, m.Column, m.Path) {
			continue
		}
		m.Rows++
		if key != nil && len(m.Keys) < branch.ErasureMentionKeys {
			m.Keys = append(m.Keys, json.RawMessage(*key))
		}
	}
	return rows.Err()
}

// settled reports whether the plan already says what happens to a row's text:
// erased with the row, cleared, or kept under a law.
func settled(fate string, d *decided, column, path string) bool {
	switch fate {
	case branch.ErasureActDelete, branch.ErasureActCascade, branch.ErasureActKeptLaw:
		return true
	case branch.ErasureActClear:
		if d == nil {
			return false
		}
		if keptColumn(d, column) {
			return true
		}
		for _, c := range d.columns {
			if c.Column == column && (c.Path == "" || c.Path == path) {
				return true
			}
		}
	}
	return false
}
