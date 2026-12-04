//go:build enterprise

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

package pipeline

import (
	"fmt"
	"strings"

	"github.com/thefoxbyte/foxbyte/internal/branch"
)

// Change data capture (point 2.3, decided 4 Dec 2026). A cdc table is read
// from the pipeline's logical replication slot on each run: every insert,
// update, delete and truncate since the last run, without a watermark column
// and with hard deletes seen. The slot is read without being consumed, each
// batch merged by key in one transaction, and only then is the slot moved on.
//
// The branch keeps the slot position it has applied (fox_pipeline.tables'
// watermark). Where the slot is not there, or stands anywhere else, the branch
// cannot be brought up to date from it — FoxByte dropped it to save the
// source's disk, or the branch was rolled back past what the slot gave it —
// and its cdc tables are read in full before the slot is read again.

// cdcSlot returns where the slot stands, making it again (and saying so)
// when it was dropped or lost. Setup must have made the publication.
func cdcSlot(source, b string) (string, string, error) {
	name := branch.CDCName(b)
	ss, err := branch.CDCSlotState(source, name)
	if err != nil {
		return "", "", fmt.Errorf("change data capture: %w", err)
	}
	note := ""
	if !ss.Exists || ss.Lost {
		pub, err := branch.CDCPublicationExists(source, name)
		if err != nil {
			return "", "", fmt.Errorf("change data capture: %w", err)
		}
		if !pub {
			return "", "", fmt.Errorf("change data capture is not set up on this source for %s: run fox pipeline cdc setup <spec> --as %s, which shows its SQL first", b, b)
		}
		if ss.Lost {
			note = "The source invalidated the change data capture slot (its max_slot_wal_keep_size), so it was made again and the cdc tables were read in full."
			if err := branch.DropCDCSlot(source, name); err != nil {
				return "", "", err
			}
		} else {
			note = "The change data capture slot was not on the source (FoxByte drops it past its limits), so it was made again and the cdc tables were read in full."
		}
		if err := branch.CreateCDCSlot(source, name); err != nil {
			return "", "", fmt.Errorf("change data capture: %w", err)
		}
		if ss, err = branch.CDCSlotState(source, name); err != nil {
			return "", "", err
		}
	}
	if ss.Confirmed == "" {
		return "", "", fmt.Errorf("change data capture: the slot %s has no position yet", name)
	}
	return ss.Confirmed, note, nil
}

// cdcLoad brings a kept branch's cdc tables up to date: read in full when the
// slot cannot do it, then the slot's changes batch by batch.
func cdcLoad(p *branch.Progress, spec branch.PipelineSpec, b string, as branch.As, runID int64,
	tables map[string]rawTable, state map[string]tableState, track map[string]bool) ([]branch.PipelineCount, []string, error) {
	kind := branch.PipelineSourceKind(spec.Source)
	slot := branch.CDCName(b)
	names := spec.CDCTables()
	var notes []string
	keys := map[string][]string{}
	for _, name := range names {
		t, ok := tables[name]
		if !ok {
			continue
		}
		k, err := keysOf(t, spec.Tables[name], kind)
		if err != nil {
			return nil, notes, err
		}
		if len(k) == 0 {
			return nil, notes, fmt.Errorf("table %q has no primary key: say what its rows are merged by (\"key\": [\"id\"])", name)
		}
		keys[name] = k
	}
	before, err := branch.CDCSlotState(spec.Source, slot)
	if err != nil {
		return nil, notes, fmt.Errorf("change data capture: %w", err)
	}
	from, note, err := cdcSlot(spec.Source, b)
	if err != nil {
		return nil, notes, err
	}
	if note != "" {
		notes = append(notes, note)
	}
	why := ""
	switch {
	case note != "":
		why = "the slot was made again"
	default:
		for _, name := range names {
			if _, ok := keys[name]; ok && state[name].Watermark != before.Confirmed {
				why = "the branch is not where the slot is (it was rolled back, or a run stopped between the two)"
				notes = append(notes, fmt.Sprintf("The cdc tables were read in full: %s.", why))
				break
			}
		}
	}

	// Each table's counts row, added to batch by batch.
	counts := map[string]*branch.PipelineCount{}
	var trackedTruncate []string
	for _, name := range names {
		if _, ok := keys[name]; !ok {
			continue
		}
		c := &branch.PipelineCount{Name: name, Kind: "table", Mode: "cdc", From: state[name].Watermark}
		counts[name] = c
		if why != "" {
			p.Logf("  %s (cdc): read in full, %s\n", name, why)
			fc, err := mergeTable(spec.Source, kind, as, b, runID, tables[name], branch.PipelineTable{Mode: "full", Key: keys[name]}, state[name], track[name])
			if err != nil {
				return nil, notes, err
			}
			c.Inserted, c.Updated, c.Deleted, c.Unchanged = fc.Inserted, fc.Updated, fc.Deleted, fc.Unchanged
			c.Note = "read in full: " + why
			if err := branch.ExecSQLAs(b, fmt.Sprintf(`UPDATE fox_pipeline.counts SET mode = 'cdc', note = %s WHERE run = %d AND kind = 'table' AND name = %s;
UPDATE fox_pipeline.tables SET mode = 'cdc', watermark_column = NULL, watermark = %s WHERE name = %s;`,
				branch.QuoteLiteral(c.Note), runID, branch.QuoteLiteral(name), branch.QuoteLiteral(from), branch.QuoteLiteral(name)), as); err != nil {
				return nil, notes, err
			}
		} else {
			if track[name] {
				trackedTruncate = append(trackedTruncate, "changed."+branch.QuoteIdent(name), "changed."+branch.QuoteIdent(name+"__deleted"))
			}
			if err := branch.ExecSQLAs(b, fmt.Sprintf(`INSERT INTO fox_pipeline.counts (run, name, kind, mode, wm_from) VALUES (%d, %s, 'table', 'cdc', %s) ON CONFLICT DO NOTHING;`,
				runID, branch.QuoteLiteral(name), nullable(state[name].Watermark)), as); err != nil {
				return nil, notes, err
			}
		}
	}
	if len(trackedTruncate) > 0 {
		if err := branch.ExecSQLAs(b, "TRUNCATE "+strings.Join(trackedTruncate, ", ")+";", as); err != nil {
			return nil, notes, err
		}
	}

	// The slot, batch by batch: merged, the branch's position moved, then the slot's.
	at := from
	for batchN := 1; ; batchN++ {
		lines, err := branch.PeekCDC(spec.Source, b, slot, slot, branch.CDCBatchSize)
		if err != nil {
			return nil, notes, fmt.Errorf("change data capture: reading the slot: %w", err)
		}
		batch, err := branch.DecodeCDC(lines, nil)
		if err != nil {
			return nil, notes, err
		}
		if batch.Commits == 0 || batch.EndLSN == at {
			break
		}
		p.Logf("  change data capture: %d change(s) in %d transaction(s), to %s\n", batch.Changes, batch.Commits, batch.EndLSN)
		for _, name := range names {
			tb := batch.Tables["public."+name]
			if tb == nil || keys[name] == nil {
				continue
			}
			script, err := cdcMergeScript(name, tables[name], keys[name], tb, runID, track[name])
			if err != nil {
				return nil, notes, err
			}
			out, err := branch.RunPipelineScript(b, as, strings.NewReader(script))
			if err != nil {
				return nil, notes, fmt.Errorf("table %q: %w", name, err)
			}
			var bc branch.PipelineCount
			if err := parseCounts(out, &bc); err != nil {
				return nil, notes, fmt.Errorf("table %q: %w", name, err)
			}
			c := counts[name]
			c.Inserted, c.Updated, c.Deleted, c.Unchanged = c.Inserted+bc.Inserted, c.Updated+bc.Updated, c.Deleted+bc.Deleted, c.Unchanged+bc.Unchanged
		}
		var lits []string
		for _, name := range names {
			lits = append(lits, branch.QuoteLiteral(name))
		}
		if err := branch.ExecSQLAs(b, fmt.Sprintf(`UPDATE fox_pipeline.tables SET watermark = %s, last_run = %d WHERE name IN (%s);
UPDATE fox_pipeline.counts SET wm_to = %s WHERE run = %d AND kind = 'table' AND name IN (%s);`,
			branch.QuoteLiteral(batch.EndLSN), runID, strings.Join(lits, ", "), branch.QuoteLiteral(batch.EndLSN), runID, strings.Join(lits, ", ")), as); err != nil {
			return nil, notes, err
		}
		if err := branch.AdvanceCDC(spec.Source, b, slot, batch.EndLSN); err != nil {
			return nil, notes, fmt.Errorf("change data capture: moving the slot on: %w", err)
		}
		at = batch.EndLSN
		// A peek that came back short has read everything there was: stop,
		// rather than chase a source that is written to all the time.
		if strings.Count(strings.TrimSpace(lines), "\n")+1 < branch.CDCBatchSize {
			break
		}
	}
	if at == from && why == "" {
		// Nothing new: the counts row still says where the branch stands.
		var lits []string
		for _, name := range names {
			lits = append(lits, branch.QuoteLiteral(name))
		}
		_ = branch.ExecSQLAs(b, fmt.Sprintf(`UPDATE fox_pipeline.counts SET wm_to = %s WHERE run = %d AND kind = 'table' AND name IN (%s);`,
			branch.QuoteLiteral(at), runID, strings.Join(lits, ", ")), as)
	}
	var out []branch.PipelineCount
	for _, name := range names {
		if c := counts[name]; c != nil {
			c.To = at
			p.Logf("  %s (cdc): %d inserted, %d updated, %d deleted, %d unchanged\n", name, c.Inserted, c.Updated, c.Deleted, c.Unchanged)
			out = append(out, *c)
		}
	}
	return out, notes, nil
}

// cdcMergeScript is one batch's changes to one table, merged in one
// transaction: the stage loaded by COPY, then deletes, updates (a value the
// source did not send kept as the branch has it) and inserts.
func cdcMergeScript(name string, t rawTable, keys []string, tb *branch.CDCTable, runID int64, track bool) (string, error) {
	qt := "raw." + branch.QuoteIdent(name)
	cols := colNames(t.Columns)
	have := map[string]bool{}
	for _, c := range cols {
		have[c] = true
	}
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("BEGIN;")
	w("CREATE TEMP TABLE stage ON COMMIT DROP AS SELECT %s FROM %s WITH NO DATA;", identList(cols), qt)
	w(`ALTER TABLE pg_temp.stage ADD COLUMN fox_op "char", ADD COLUMN fox_unch text[];`)
	w("COPY pg_temp.stage (%s, fox_op, fox_unch) FROM STDIN;", identList(cols))
	for _, k := range tb.Order {
		row := tb.Rows[k]
		vals := make([]string, 0, len(cols)+2)
		for _, c := range cols {
			v, ok := row.Values[c]
			if !ok && (!row.Delete || contains(keys, c)) {
				return "", fmt.Errorf("table %q: the source no longer sends column %q; read the table again with --rebuild", name, c)
			}
			vals = append(vals, branch.CopyText(v))
		}
		op := "U"
		if row.Delete {
			op = "D"
		}
		var unch []string
		for _, c := range cols {
			if row.Unchanged[c] {
				unch = append(unch, `"`+strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(c)+`"`)
			}
		}
		arr := "{" + strings.Join(unch, ",") + "}"
		vals = append(vals, op, branch.CopyText(&arr))
		w("%s", strings.Join(vals, "\t"))
	}
	w(`\.`)
	on := joinOn("r", "s", keys)
	k1 := "r." + branch.QuoteIdent(keys[0])
	merged := make([]string, len(cols))
	for i, c := range cols {
		q := branch.QuoteIdent(c)
		merged[i] = fmt.Sprintf("CASE WHEN %s = ANY(s.fox_unch) THEN r.%s ELSE s.%s END", branch.QuoteLiteral(c), q, q)
	}
	differs := fmt.Sprintf("to_jsonb(ROW(%s)) IS DISTINCT FROM to_jsonb(ROW(%s))", prefixed("r", cols), strings.Join(merged, ", "))
	w("CREATE TEMP TABLE n ON COMMIT DROP AS SELECT 0::bigint AS ins, 0::bigint AS upd, 0::bigint AS del, 0::bigint AS unch;")
	if tb.Truncated {
		// Emptied at the source: emptied here first, every row counted deleted.
		gone := fmt.Sprintf("DELETE FROM %s r RETURNING %s", qt, prefixed("r", keys))
		if track {
			w("WITH d AS (%s), x AS (INSERT INTO changed.%s (%s) SELECT * FROM d) UPDATE pg_temp.n SET del = (SELECT count(*) FROM d);",
				gone, branch.QuoteIdent(name+"__deleted"), identList(keys))
			w("TRUNCATE changed.%s;", branch.QuoteIdent(name))
		} else {
			w("WITH d AS (%s) UPDATE pg_temp.n SET del = (SELECT count(*) FROM d);", gone)
		}
	}
	w("UPDATE pg_temp.n SET ins = ins + x.i, upd = upd + x.u, del = del + x.d, unch = unch + x.c FROM (SELECT")
	w("  count(*) FILTER (WHERE s.fox_op = 'U' AND %s IS NULL) AS i,", k1)
	w("  count(*) FILTER (WHERE s.fox_op = 'U' AND %s IS NOT NULL AND %s) AS u,", k1, differs)
	w("  count(*) FILTER (WHERE s.fox_op = 'D' AND %s IS NOT NULL) AS d,", k1)
	w("  count(*) FILTER (WHERE s.fox_op = 'U' AND %s IS NOT NULL AND NOT %s) AS c", k1, differs)
	w("  FROM pg_temp.stage s LEFT JOIN %s r ON %s) x;", qt, on)
	if track {
		ct, cd := "changed."+branch.QuoteIdent(name), "changed."+branch.QuoteIdent(name+"__deleted")
		// A row changed in an earlier batch of this run is kept once, as it ends.
		w("DELETE FROM %s r USING pg_temp.stage s WHERE %s;", ct, on)
		w("DELETE FROM %s r USING pg_temp.stage s WHERE %s;", cd, on)
		w("INSERT INTO %s (%s) SELECT %s FROM pg_temp.stage s LEFT JOIN %s r ON %s WHERE s.fox_op = 'U' AND (%s IS NULL OR %s);",
			ct, identList(cols), strings.Join(merged, ", "), qt, on, k1, differs)
		w("INSERT INTO %s (%s) SELECT %s FROM pg_temp.stage s JOIN %s r ON %s WHERE s.fox_op = 'D';", cd, identList(keys), prefixed("s", keys), qt, on)
	}
	w("DELETE FROM %s r USING pg_temp.stage s WHERE %s AND s.fox_op = 'D';", qt, on)
	var sets []string
	for i, c := range cols {
		if !contains(keys, c) {
			sets = append(sets, branch.QuoteIdent(c)+" = "+merged[i])
		}
	}
	if len(sets) > 0 {
		w("UPDATE %s r SET %s FROM pg_temp.stage s WHERE %s AND s.fox_op = 'U' AND %s;", qt, strings.Join(sets, ", "), on, differs)
	}
	over := ""
	if t.Identity {
		over = " OVERRIDING SYSTEM VALUE"
	}
	w("INSERT INTO %s (%s)%s SELECT %s FROM pg_temp.stage s WHERE s.fox_op = 'U' AND NOT EXISTS (SELECT 1 FROM %s r WHERE %s);",
		qt, identList(cols), over, prefixed("s", cols), qt, on)
	w(`INSERT INTO fox_pipeline.counts AS c (run, name, kind, mode, inserted, updated, deleted, unchanged)
  SELECT %d, %s, 'table', 'cdc', ins, upd, del, unch FROM pg_temp.n
  ON CONFLICT (run, kind, name) DO UPDATE SET inserted = c.inserted + EXCLUDED.inserted, updated = c.updated + EXCLUDED.updated,
  deleted = c.deleted + EXCLUDED.deleted, unchanged = c.unchanged + EXCLUDED.unchanged;`, runID, branch.QuoteLiteral(name))
	w("SELECT ins || '|' || upd || '|' || del || '|' || unch FROM pg_temp.n;")
	w("COMMIT;")
	return b.String(), nil
}
