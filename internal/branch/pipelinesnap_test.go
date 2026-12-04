// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/ledger"
)

func TestSnapRunReadsOnlyAPipelineSnapshot(t *testing.T) {
	for tag, want := range map[string]int64{"pl-3": 3, "pl-12": 12, "for-dev": 0, "pl-": 0, "pl-x": 0, "pl--1": 0, "pl-0": 0} {
		if got := snapRun(tag); got != want {
			t.Errorf("snapRun(%q) = %d, want %d", tag, got, want)
		}
	}
	if PipelineSnapTag(7) != "pl-7" {
		t.Errorf("tag: %s", PipelineSnapTag(7))
	}
}

// A rollback destroys the snapshots after its own, and so must refuse while a
// branch was cloned from one of them.
func TestClonesAfterNamesOnlyBranchesMadeAfterTheSnapshot(t *testing.T) {
	listing := strings.Join([]string{
		"dbpool/branches/shop@for-early\tdbpool/branches/early",
		"dbpool/branches/shop@pl-2\t-",
		"dbpool/branches/shop@pl-3\t-",
		"dbpool/branches/shop@for-qa\tdbpool/branches/qa,dbpool/branches/qa2",
		"dbpool/branches/shop@pl-4\t-",
	}, "\n")
	if got := strings.Join(clonesAfter(listing, "pl-3"), ","); got != "qa,qa2" {
		t.Errorf("after pl-3: %q", got)
	}
	if got := clonesAfter(listing, "pl-4"); len(got) != 0 {
		t.Errorf("after pl-4: %v", got)
	}
}

// The anchors over the entries a rollback takes away are set aside with their
// markers; those before it stay where Integrity reads them.
func TestSetAsideAnchorsMovesOnlyThoseAfterTheSnapshot(t *testing.T) {
	dir := t.TempDir()
	write := func(to int64, suffixes ...string) {
		a := ledger.Anchor{FromID: to - 9, ToID: to}
		if _, err := ledger.WriteAnchor(dir, a); err != nil {
			t.Fatal(err)
		}
		for _, s := range suffixes {
			if err := os.WriteFile(filepath.Join(dir, ledger.AnchorFileName(to)+s), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	write(10)
	write(20, mirroredSuffix)
	write(30, lockedSuffix)
	keep := filepath.Join(dir, "rolled-back", "run-3")
	moved, err := setAsideAnchors(dir, keep, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(moved) != 1 || moved[0] != ledger.AnchorFileName(30) {
		t.Fatalf("moved %v", moved)
	}
	left, _ := ledger.LoadAnchors(dir)
	if len(left) != 2 {
		t.Errorf("%d anchors left, want 2", len(left))
	}
	for _, f := range []string{ledger.AnchorFileName(30), ledger.AnchorFileName(30) + lockedSuffix} {
		if _, err := os.Stat(filepath.Join(keep, f)); err != nil {
			t.Errorf("%s not set aside: %v", f, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, ledger.AnchorFileName(20)+mirroredSuffix)); err != nil {
		t.Errorf("an earlier anchor's marker moved: %v", err)
	}
}

func TestCheckLoadModes(t *testing.T) {
	ok := PipelineSpec{Tables: map[string]PipelineTable{"orders": {Mode: "incremental", Watermark: "updated_at", Lookback: "10m", CompareKeys: 5}},
		Models: []PipelineModel{{Name: "m", Materialized: "incremental", UniqueKey: []string{"id"}, DeletesFrom: "orders"}}}
	if err := ok.CheckLoadModes(); err != nil {
		t.Fatalf("a good spec: %v", err)
	}
	if !ok.Incremental() || (PipelineSpec{}).Incremental() {
		t.Error("Incremental")
	}
	bad := map[string]PipelineSpec{
		"no watermark": {Tables: map[string]PipelineTable{"o": {Mode: "incremental"}}},
		"a bad mode":   {Tables: map[string]PipelineTable{"o": {Mode: "cdc"}}},
		"lookback":     {Tables: map[string]PipelineTable{"o": {Mode: "incremental", Watermark: "u", Lookback: "soon"}}},
		"negative":     {Tables: map[string]PipelineTable{"o": {Mode: "incremental", Watermark: "u", CompareKeys: -1}}},
		"snapshots":    {KeepSnapshots: 21},
		"model key":    {Models: []PipelineModel{{Name: "m", Materialized: "incremental"}}},
		"deletes_from": {Models: []PipelineModel{{Name: "m", Materialized: "table", DeletesFrom: "o"}}},
	}
	for name, s := range bad {
		if err := s.CheckLoadModes(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestReadSQLForEachSource(t *testing.T) {
	r := PipelineRead{Table: `or"ders`, Columns: []PipelineColumn{{Name: "id", Type: "integer"}, {Name: "updated_at", Type: "timestamp with time zone"}},
		Since: &PipelineSince{Column: "updated_at", Type: "timestamp with time zone", From: "2026-12-04 10:00:00+00", Lookback: 10 * time.Minute}}
	if got, want := pgReadSQL(r), `SELECT "id", "updated_at" FROM public."or""ders" WHERE "updated_at" >= ('2026-12-04 10:00:00+00'::timestamp with time zone - interval '600 seconds')`; got != want {
		t.Errorf("postgres:\n got %s\nwant %s", got, want)
	}
	if got, want := myWhere(&PipelineSince{Column: "up`d", From: `it's \ 1`}), "`up``d` >= 'it''s \\\\ 1'"; got != want {
		t.Errorf("mysql: %s, want %s", got, want)
	}
	if got := myWhere(&PipelineSince{Column: "u", From: "2026-12-04 10:00:00", Lookback: time.Hour}); got != "`u` >= DATE_SUB('2026-12-04 10:00:00', INTERVAL 3600 SECOND)" {
		t.Errorf("mysql lookback: %s", got)
	}
	js := mongoReadJS(PipelineRead{Table: "buildings", Columns: r.Columns, Watermark: "updatedAt",
		Since: &PipelineSince{Column: "updatedAt", From: `{"v":{"$date":{"$numberLong":"1"}}}`, Lookback: time.Second}})
	for _, want := range []string{`EJSON.parse("{\"v\":{\"$date\":{\"$numberLong\":\"1\"}}}").v`, "w=new Date(w.getTime()-1000)",
		`q["updatedAt"]={$gte:w}`, `db.getCollection("buildings").find(q)`, `EJSON.stringify({v:m},{relaxed:false})`} {
		if !strings.Contains(js, want) {
			t.Errorf("mongo script lacks %s", want)
		}
	}
	keys := mongoReadJS(PipelineRead{Table: "b", KeysOnly: true, Columns: []PipelineColumn{{Name: "_id", Type: "text"}}})
	if !strings.Contains(keys, "find(q,{_id:1})") || strings.Contains(keys, "$gte") {
		t.Errorf("mongo keys: %s", keys)
	}
}

func TestMongoColumnExprReadsAsTheFirstImportWrote(t *testing.T) {
	for c, want := range map[PipelineColumn]string{
		{Name: "_id", Type: "text"}:       `coalesce(doc->'_id'->>'$oid', doc->>'_id')`,
		{Name: "addr", Type: "jsonb"}:     `doc->'addr'`,
		{Name: "it's", Type: "text"}:      `doc->>'it''s'`,
		{Name: "floors", Type: "numeric"}: `(doc->>'floors')::numeric`,
		{Name: "open", Type: "boolean"}:   `(doc->>'open')::boolean`,
	} {
		if got := MongoColumnExpr(c); got != want {
			t.Errorf("%v: %s, want %s", c, got, want)
		}
	}
}
