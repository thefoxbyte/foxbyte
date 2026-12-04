//go:build enterprise

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

package pipeline

import (
	"strings"
	"testing"

	"github.com/thefoxbyte/foxbyte/internal/branch"
)

var orders = []branch.PipelineColumn{{Name: "id", Type: "integer"}, {Name: "total", Type: "numeric"}, {Name: "updated_at", Type: "timestamp without time zone"}, {Name: "deleted_at", Type: "timestamp without time zone"}}

func has(t *testing.T, what, sql string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(sql, w) {
			t.Errorf("%s lacks %q:\n%s", what, w, sql)
		}
	}
}

func hasNot(t *testing.T, what, sql string, nots ...string) {
	t.Helper()
	for _, w := range nots {
		if strings.Contains(sql, w) {
			t.Errorf("%s has %q:\n%s", what, w, sql)
		}
	}
}

// An incremental read merges by key: a changed row is replaced, a new one
// inserted, a soft-deleted one deleted, and the watermark moves in the same
// transaction to the highest value read, or stays where it was.
func TestMergeSQLIncremental(t *testing.T) {
	m := merge{Table: "orders", Cols: orders, Keys: []string{"id"}, Soft: "deleted_at", Run: 4, Mode: "incremental",
		WMColumn: "updated_at", From: "2026-12-04 10:00:00", SinceCompare: 3}
	sql := m.sql("")
	has(t, "the merge", sql,
		`count(DISTINCT ROW(s."id"))`, "is not unique at the source",
		`s."deleted_at" IS NOT NULL AND s."deleted_at"::text NOT IN ('false', 'f', '0')`,
		`DELETE FROM raw."orders" r USING pg_temp.stage s WHERE r."id" = s."id" AND ((s."deleted_at" IS NOT NULL AND s."deleted_at"::text NOT IN ('false', 'f', '0')) OR to_jsonb(ROW(r."id", r."total", r."updated_at", r."deleted_at")) IS DISTINCT FROM to_jsonb(ROW(s."id", s."total", s."updated_at", s."deleted_at")));`,
		`INSERT INTO raw."orders" ("id", "total", "updated_at", "deleted_at") SELECT s."id", s."total", s."updated_at", s."deleted_at" FROM pg_temp.stage s WHERE NOT (s."deleted_at" IS NOT NULL`,
		`coalesce((SELECT max(s."updated_at")::text FROM pg_temp.stage s), '2026-12-04 10:00:00')`,
		"runs_since_compare = EXCLUDED.runs_since_compare", "VALUES ('orders', 'incremental', 'updated_at', coalesce(", ", 3, 4)",
		"SELECT inserted || '|' || updated || '|' || deleted || '|' || unchanged || '|' || coalesce(wm_to, '')")
	// Not every row was read: nothing is deleted for missing from the stage,
	// and no changes are kept for a model that does not read them.
	hasNot(t, "an incremental merge", sql, "WITH d AS", "changed.", "OVERRIDING")
}

// A full read of a keyed table is the same merge, then a delete of whatever
// the source no longer has, unless it returned nothing at all.
func TestMergeSQLCompleteDeletesWhatIsGone(t *testing.T) {
	m := merge{Table: "orders", Cols: orders, Keys: []string{"id"}, Complete: true, Run: 2, Mode: "full", Identity: true, Track: true}
	sql := m.sql("")
	has(t, "a full merge", sql,
		`WITH d AS (DELETE FROM raw."orders" r WHERE EXISTS (SELECT 1 FROM pg_temp.stage) AND NOT EXISTS (SELECT 1 FROM pg_temp.stage s WHERE r."id" = s."id") RETURNING r."id"), x AS (INSERT INTO changed."orders__deleted" ("id") SELECT * FROM d)`,
		`TRUNCATE changed."orders", changed."orders__deleted";`, "OVERRIDING SYSTEM VALUE",
		"VALUES ('orders', 'full', NULL, NULL,")
}

// With no key the table is replaced, and only when something was read.
func TestMergeSQLWithoutAKeyReplacesWhenSomethingWasRead(t *testing.T) {
	sql := merge{Table: "log", Cols: orders[:2], Complete: true, Run: 2, Mode: "full"}.sql("")
	has(t, "a keyless merge", sql, `DELETE FROM raw."log" WHERE EXISTS (SELECT 1 FROM pg_temp.stage);`,
		`INSERT INTO raw."log" ("id", "total") SELECT "id", "total" FROM pg_temp.stage;`)
	hasNot(t, "a keyless merge", sql, "DISTINCT ROW")
}

// A collection's watermark comes from the read itself, as extended JSON.
func TestMergeSQLMongoWatermark(t *testing.T) {
	m := merge{Table: "b", Cols: []branch.PipelineColumn{{Name: "_id", Type: "text"}}, Keys: []string{"_id"}, Run: 3, Mode: "incremental",
		WMColumn: "updatedAt", From: `{"v":1}`, Mongo: true}
	has(t, "a mongo merge", m.sql(`{"v":2}`), `coalesce('{"v":2}', '{"v":1}')`)
	has(t, "a mongo merge that read nothing", m.sql(""), `coalesce(NULL, '{"v":1}')`)
}

func TestCompareSQL(t *testing.T) {
	sql := compareSQL("orders", []string{"id", "site"}, 7, false)
	has(t, "the comparison", sql,
		`DELETE FROM raw."orders" r WHERE EXISTS (SELECT 1 FROM pg_temp.stage) AND NOT EXISTS (SELECT 1 FROM pg_temp.stage s WHERE r."id" = s."id" AND r."site" = s."site") RETURNING r."id", r."site"`,
		"compared = true WHERE run = 7", "runs_since_compare = 0, last_compare = 7", "SELECT gone || '|' || keys FROM pg_temp.n;")
	hasNot(t, "the comparison", sql, "changed.")
	has(t, "the comparison, kept for a model", compareSQL("orders", []string{"id"}, 7, true), `INSERT INTO changed."orders__deleted" ("id")`)
}

func TestRenderModelSQL(t *testing.T) {
	in := "SELECT * FROM {{ changed('orders') }} o WHERE o.id NOT IN (SELECT id FROM {{ deleted('orders') }}) AND o.r IN (SELECT 1 FROM {{ source('regions') }})"
	if got := renderModelSQL(in, true); got != `SELECT * FROM changed."orders" o WHERE o.id NOT IN (SELECT id FROM changed."orders__deleted") AND o.r IN (SELECT 1 FROM raw."regions")` {
		t.Errorf("changes: %s", got)
	}
	if got := renderModelSQL(in, false); got != `SELECT * FROM raw."orders" o WHERE o.id NOT IN (SELECT id FROM (SELECT * FROM changed."orders__deleted" WHERE false)) AND o.r IN (SELECT 1 FROM raw."regions")` {
		t.Errorf("every row: %s", got)
	}
	spec := branch.PipelineSpec{Models: []branch.PipelineModel{
		{Name: "a", Materialized: "incremental", SQL: in, DeletesFrom: "customers"},
		{Name: "b", Materialized: "table", SQL: "SELECT * FROM {{ changed('ignored') }}"},
	}}
	got := changedTables(spec)
	if len(got) != 2 || !got["orders"] || !got["customers"] {
		t.Errorf("changedTables: %v", got)
	}
}

func TestModelMergeSQL(t *testing.T) {
	sql := modelMergeSQL("daily", `SELECT 1 AS id`, []string{"id"}, "orders", "INSERT INTO fox_pipeline.models …;")
	has(t, "a model merge", sql, "BEGIN;", "CREATE TEMP TABLE mr ON COMMIT DROP AS SELECT 1 AS id;",
		"its unique_key (id) is not unique in what it selected",
		`DELETE FROM public."daily" r USING pg_temp.mr s WHERE r."id" = s."id" AND to_jsonb(r) IS DISTINCT FROM to_jsonb(s);`,
		`DELETE FROM public."daily" r USING changed."orders__deleted" s WHERE r."id" = s."id" AND NOT EXISTS (SELECT 1 FROM pg_temp.mr x WHERE r."id" = x."id")`,
		"INSERT INTO fox_pipeline.models …;", "COMMIT;")
	if modelHash(branch.PipelineModel{SQL: "a"}) == modelHash(branch.PipelineModel{SQL: "a", UniqueKey: []string{"id"}}) {
		t.Error("a model's key is part of what it is")
	}
}

func TestParseCounts(t *testing.T) {
	var c branch.PipelineCount
	if err := parseCounts("NOTICE: x\n1|2|3|4|{\"v\":\"a|b\"}\n", &c); err != nil {
		t.Fatal(err)
	}
	if c.Inserted != 1 || c.Updated != 2 || c.Deleted != 3 || c.Unchanged != 4 || c.To != `{"v":"a|b"}` {
		t.Errorf("%+v", c)
	}
	// A model's merge ends in COMMIT, after its counts.
	if err := parseCounts("BEGIN\nSELECT 2\nDELETE 1\n1|1|1|0\nCOMMIT\n", &c); err != nil || c.Inserted != 1 || c.Unchanged != 0 || c.To != "" {
		t.Errorf("after COMMIT: %+v %v", c, err)
	}
	if err := parseCounts("ERROR", &c); err == nil {
		t.Error("an unreadable answer was read")
	}
}

func TestKeysOf(t *testing.T) {
	tb := rawTable{Name: "b", Columns: []branch.PipelineColumn{{Name: "_id"}, {Name: "code"}}}
	if k, _ := keysOf(tb, branch.PipelineTable{}, "mongodb"); strings.Join(k, ",") != "_id" {
		t.Errorf("a collection: %v", k)
	}
	if k, _ := keysOf(tb, branch.PipelineTable{}, "postgres"); len(k) != 0 {
		t.Errorf("no primary key: %v", k)
	}
	if k, _ := keysOf(tb, branch.PipelineTable{Key: []string{"code"}}, "postgres"); strings.Join(k, ",") != "code" {
		t.Errorf("the spec's key: %v", k)
	}
	if _, err := keysOf(tb, branch.PipelineTable{Key: []string{"nope"}}, "postgres"); err == nil {
		t.Error("a key that is not there was accepted")
	}
}
