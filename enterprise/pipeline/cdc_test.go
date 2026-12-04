//go:build enterprise

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

package pipeline

import (
	"strings"
	"testing"

	"github.com/thefoxbyte/foxbyte/internal/branch"
)

func sp(s string) *string { return &s }

// One batch's rows: staged by COPY with what each does, then deletes, updates
// that keep a value the source did not send, and inserts.
func TestCDCMergeScript(t *testing.T) {
	tb := &branch.CDCTable{Keys: []string{"id"}, Order: []string{"a", "b"}, Rows: map[string]*branch.CDCRow{
		"a": {Values: map[string]*string{"id": sp("1"), "total": sp("1\t1"), "note": nil}, Unchanged: map[string]bool{"note": true}},
		"b": {Delete: true, Values: map[string]*string{"id": sp("2"), "total": nil, "note": nil}},
	}}
	tab := rawTable{Name: "orders", Columns: []branch.PipelineColumn{{Name: "id"}, {Name: "total"}, {Name: "note"}}}
	sql, err := cdcMergeScript("orders", tab, []string{"id"}, tb, 5, true)
	if err != nil {
		t.Fatal(err)
	}
	has(t, "the cdc merge", sql,
		"BEGIN;", `COPY pg_temp.stage ("id", "total", "note", fox_op, fox_unch) FROM STDIN;`,
		"1\t1\\t1\t\\N\tU\t{\"note\"}\n", "2\t\\N\t\\N\tD\t{}\n", "\\.\n",
		`CASE WHEN 'note' = ANY(s.fox_unch) THEN r."note" ELSE s."note" END`,
		`DELETE FROM raw."orders" r USING pg_temp.stage s WHERE r."id" = s."id" AND s.fox_op = 'D';`,
		`UPDATE raw."orders" r SET "total" = CASE WHEN 'total' = ANY(s.fox_unch) THEN r."total" ELSE s."total" END`,
		`INSERT INTO raw."orders" ("id", "total", "note") SELECT s."id", s."total", s."note" FROM pg_temp.stage s WHERE s.fox_op = 'U' AND NOT EXISTS`,
		`DELETE FROM changed."orders" r USING pg_temp.stage s`, `INSERT INTO changed."orders__deleted" ("id")`,
		"ON CONFLICT (run, kind, name) DO UPDATE SET inserted = c.inserted + EXCLUDED.inserted", "COMMIT;")
	hasNot(t, "the cdc merge", sql, `SET "id" =`, "TRUNCATE")

	tb.Truncated = true
	sql, _ = cdcMergeScript("orders", tab, []string{"id"}, tb, 5, false)
	has(t, "a truncate", sql, `WITH d AS (DELETE FROM raw."orders" r RETURNING r."id") UPDATE pg_temp.n SET del = (SELECT count(*) FROM d);`)
	hasNot(t, "a truncate, untracked", sql, "changed.")

	// A column the branch has and the source stopped sending cannot be merged.
	delete(tb.Rows["a"].Values, "total")
	if _, err := cdcMergeScript("orders", tab, []string{"id"}, tb, 5, false); err == nil || !strings.Contains(err.Error(), "--rebuild") {
		t.Errorf("a missing column: %v", err)
	}
}

func TestCDCSpecChecks(t *testing.T) {
	ok := branch.PipelineSpec{Source: "postgres://u@h/db", Tables: map[string]branch.PipelineTable{"o": {Mode: "cdc"}},
		CDC: &branch.PipelineCDC{MaxRetainedWAL: "512MB", MaxIdle: "24h"}}
	if err := ok.CheckLoadModes(); err != nil {
		t.Fatal(err)
	}
	if !ok.Incremental() || strings.Join(ok.CDCTables(), ",") != "o" {
		t.Error("a cdc table keeps its branch")
	}
	if wal, idle, _ := ok.CDCLimits(); wal != 512<<20 || idle.Hours() != 24 {
		t.Errorf("limits %d %v", wal, idle)
	}
	if wal, idle, _ := (branch.PipelineSpec{}).CDCLimits(); wal != branch.DefaultCDCMaxRetainedWAL || idle != branch.DefaultCDCMaxIdle {
		t.Error("defaults")
	}
	for name, s := range map[string]branch.PipelineSpec{
		"mysql":     {Source: "mysql://u@h/db", Tables: map[string]branch.PipelineTable{"o": {Mode: "cdc"}}},
		"watermark": {Source: "postgres://u@h/db", Tables: map[string]branch.PipelineTable{"o": {Mode: "cdc", Watermark: "u"}}},
		"size":      {Source: "postgres://u@h/db", CDC: &branch.PipelineCDC{MaxRetainedWAL: "lots"}},
		"idle":      {Source: "postgres://u@h/db", CDC: &branch.PipelineCDC{MaxIdle: "5s"}},
	} {
		if err := s.CheckLoadModes(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if branch.CDCName("Shop-ETL.v2") != "fox_pl_shop_etl_v2" || len(branch.CDCName(strings.Repeat("x", 80))) != 63 {
		t.Error("CDCName")
	}
}
