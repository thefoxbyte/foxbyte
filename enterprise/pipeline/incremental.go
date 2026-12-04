//go:build enterprise

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

package pipeline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/branch"
)

// Incremental loads (point 2.2) and incremental models (point 2.4).
//
// The branch is kept between runs. Its first run, or a rebuild, lands the whole
// source as a full run does. Every run after it:
//
//  1. snapshots the branch, so it can be put back as it was (pipelinesnap.go);
//  2. reads each incremental table's rows changed since its watermark, each
//     full table's rows all again, and merges them by key into raw, the
//     watermark moved and the counts kept in the same transaction;
//  3. every so many runs, or when asked, reads every key at the source and
//     deletes the rows whose key is gone;
//  4. makes the ordinary models again and merges the incremental ones;
//  5. tests, and records the run.
//
// The run's history, the watermarks and the counts are in the branch itself
// (schema fox_pipeline), so a rollback takes them back with the rows.

// stateDDL makes a kept branch's pipeline schema. FoxByte's own, made by the
// superuser; the run's account writes to it, inside its own transactions.
const stateDDL = `CREATE SCHEMA IF NOT EXISTS fox_pipeline;
CREATE TABLE IF NOT EXISTS fox_pipeline.runs (
  id bigint PRIMARY KEY, started timestamptz NOT NULL DEFAULT now(), finished timestamptz,
  mode text NOT NULL, status text NOT NULL DEFAULT 'running', snapshot text, ledger_before bigint,
  by_account text, notes jsonb NOT NULL DEFAULT '[]', tests jsonb);
CREATE TABLE IF NOT EXISTS fox_pipeline.tables (
  name text PRIMARY KEY, mode text NOT NULL, watermark_column text, watermark text,
  runs_since_compare int NOT NULL DEFAULT 0, last_compare bigint, last_run bigint);
CREATE TABLE IF NOT EXISTS fox_pipeline.counts (
  run bigint NOT NULL, name text NOT NULL, kind text NOT NULL, mode text NOT NULL,
  inserted bigint NOT NULL DEFAULT 0, updated bigint NOT NULL DEFAULT 0, deleted bigint NOT NULL DEFAULT 0,
  unchanged bigint NOT NULL DEFAULT 0, wm_from text, wm_to text, compared boolean NOT NULL DEFAULT false, note text,
  PRIMARY KEY (run, kind, name));
CREATE TABLE IF NOT EXISTS fox_pipeline.models (name text PRIMARY KEY, hash text NOT NULL, last_run bigint);
CREATE SCHEMA IF NOT EXISTS changed;
GRANT USAGE ON SCHEMA fox_pipeline TO db_client;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA fox_pipeline TO db_client;
GRANT USAGE, CREATE ON SCHEMA changed TO db_client;`

// kept reports whether a branch is a pipeline's kept branch.
func kept(name string) bool {
	if !branch.Exists(name) {
		return false
	}
	out, err := branch.QuerySQL(name, `SELECT to_regclass('fox_pipeline.runs') IS NOT NULL`)
	return err == nil && strings.TrimSpace(out) == "t"
}

// rawTable is a landed source table, as the branch's catalog has it.
type rawTable struct {
	Name     string                  `json:"table"`
	Columns  []branch.PipelineColumn `json:"columns"`
	Gen      []string                `json:"generated"` // generated columns: never written
	Identity bool                    `json:"identity"`  // a GENERATED ALWAYS identity column
	PK       []string                `json:"pk"`
}

func (t rawTable) has(col string) (branch.PipelineColumn, bool) {
	for _, c := range t.Columns {
		if c.Name == col {
			return c, true
		}
	}
	return branch.PipelineColumn{}, false
}

// rawTables reads the tables in raw, by name.
func rawTables(b string) (map[string]rawTable, error) {
	out, err := branch.QuerySQL(b, `SELECT coalesce(json_agg(json_build_object('table', c.relname,
  'columns', coalesce((SELECT json_agg(json_build_object('name', a.attname, 'type', format_type(a.atttypid, a.atttypmod)) ORDER BY a.attnum)
     FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated = ''), '[]'),
  'generated', coalesce((SELECT json_agg(a.attname) FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attnum > 0
     AND NOT a.attisdropped AND a.attgenerated <> ''), '[]'),
  'identity', EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attidentity = 'a' AND NOT a.attisdropped),
  'pk', coalesce((SELECT json_agg(a.attname ORDER BY array_position(i.indkey::int2[], a.attnum)) FROM pg_index i
     JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY (i.indkey) WHERE i.indrelid = c.oid AND i.indisprimary), '[]'))
  ORDER BY c.relname), '[]')
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'raw' AND c.relkind IN ('r', 'p')`)
	if err != nil {
		return nil, fmt.Errorf("reading the landed tables: %w (%s)", err, strings.TrimSpace(out))
	}
	var ts []rawTable
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &ts); err != nil {
		return nil, fmt.Errorf("reading the landed tables: %w", err)
	}
	m := map[string]rawTable{}
	for _, t := range ts {
		m[t.Name] = t
	}
	return m, nil
}

// tableState is what the branch remembers of a table between runs.
type tableState struct {
	Name         string `json:"name"`
	Mode         string `json:"mode"`
	Column       string `json:"watermark_column"`
	Watermark    string `json:"watermark"`
	SinceCompare int    `json:"runs_since_compare"`
}

func readState(b string) (map[string]tableState, map[string]string, int64, error) {
	out, err := branch.QuerySQL(b, `SELECT json_build_object(
  'tables', coalesce((SELECT json_agg(json_build_object('name', name, 'mode', mode, 'watermark_column', coalesce(watermark_column, ''),
     'watermark', coalesce(watermark, ''), 'runs_since_compare', runs_since_compare)) FROM fox_pipeline.tables), '[]'),
  'models', coalesce((SELECT json_object_agg(name, hash) FROM fox_pipeline.models), '{}'),
  'next', coalesce((SELECT max(id) FROM fox_pipeline.runs), 0) + 1)`)
	if err != nil {
		return nil, nil, 0, fmt.Errorf("reading the pipeline's state: %w (%s)", err, strings.TrimSpace(out))
	}
	var st struct {
		Tables []tableState      `json:"tables"`
		Models map[string]string `json:"models"`
		Next   int64             `json:"next"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &st); err != nil {
		return nil, nil, 0, err
	}
	m := map[string]tableState{}
	for _, t := range st.Tables {
		m[t.Name] = t
	}
	return m, st.Models, st.Next, nil
}

// keysOf is what a table's rows are merged by: the spec's key, its primary
// key, or a collection's _id.
func keysOf(t rawTable, cfg branch.PipelineTable, kind string) ([]string, error) {
	keys := cfg.Key
	if len(keys) == 0 {
		keys = t.PK
	}
	if len(keys) == 0 && kind == "mongodb" {
		if _, ok := t.has("_id"); ok {
			keys = []string{"_id"}
		}
	}
	for _, k := range keys {
		if _, ok := t.has(k); !ok {
			return nil, fmt.Errorf("table %q: the key column %q is not there", t.Name, k)
		}
	}
	return keys, nil
}

func modeOf(cfg branch.PipelineTable) string {
	if cfg.Mode == "incremental" || cfg.Mode == "cdc" {
		return cfg.Mode
	}
	return "full"
}

// runFirst lands the whole source into a new kept branch: the first run of an
// incremental pipeline, or a rebuild.
func runFirst(p *branch.Progress, spec branch.PipelineSpec, b string, as branch.As, o branch.RunOptions) (branch.RunResult, error) {
	res := branch.RunResult{Branch: b, Mode: "first", Run: 1}
	if o.Rebuild && branch.Exists(b) {
		res.Mode = "rebuild"
		res.Notes = append(res.Notes, "Rebuilt from the whole source: the branch was made again, and its snapshots went with it.")
	}
	kind := branch.PipelineSourceKind(spec.Source)
	// A collection's watermark is read before its documents, so nothing
	// changed while they are read is missed: it is read again next run.
	mongoWM := map[string]string{}
	if kind == "mongodb" {
		for name, cfg := range spec.Tables {
			if cfg.Mode == "incremental" {
				wm, err := branch.MongoMaxWatermark(spec.Source, as, name, cfg.Watermark)
				if err != nil {
					return res, fmt.Errorf("reading %s's watermark: %w", name, err)
				}
				mongoWM[name] = wm
			}
		}
	}
	// A cdc table's slot position is read before the source is: whatever
	// changes while it is read is read again from the slot next run, and
	// merging by key makes that harmless.
	cdcFrom := ""
	if len(spec.CDCTables()) > 0 {
		from, note, err := cdcSlot(spec.Source, b)
		if err != nil {
			return res, err
		}
		cdcFrom, res.CDC = from, true
		if note != "" {
			res.Notes = append(res.Notes, note)
		}
	}
	if err := land(p, spec, b, as); err != nil {
		return res, err
	}
	branch.SetGuard(b, false)
	defer branch.SetGuard(b, true)
	if err := branch.ExecSQL(b, stateDDL); err != nil {
		return res, fmt.Errorf("the pipeline's state: %w", err)
	}
	if err := branch.ExecSQLAs(b, fmt.Sprintf(`INSERT INTO fox_pipeline.runs (id, mode, by_account) VALUES (1, %s, %s)`,
		branch.QuoteLiteral(res.Mode), branch.QuoteLiteral(as.Account)), as); err != nil {
		return res, err
	}
	tables, err := rawTables(b)
	if err != nil {
		return res, err
	}
	p.Logf("== Watermarks ==\n")
	for _, name := range sortedTables(tables) {
		t, cfg := tables[name], spec.Tables[name]
		c := branch.PipelineCount{Name: name, Kind: "table", Mode: "loaded", Inserted: countRows(b, "raw."+branch.QuoteIdent(name))}
		wmCol, wm := "", "NULL"
		if cfg.Mode == "incremental" {
			col, ok := t.has(cfg.Watermark)
			if !ok {
				return res, fmt.Errorf("table %q: the watermark column %q is not there", name, cfg.Watermark)
			}
			if _, err := keysOf(t, cfg, kind); err != nil {
				return res, err
			}
			wmCol = cfg.Watermark
			if kind == "mongodb" {
				wm = branch.QuoteLiteral(mongoWM[name])
				if mongoWM[name] == "" {
					wm = "NULL"
				}
			} else {
				wm = fmt.Sprintf("(SELECT max(%s)::text FROM raw.%s)", branch.QuoteIdent(col.Name), branch.QuoteIdent(name))
			}
			p.Logf("  %s: incremental by %s\n", name, wmCol)
		}
		if cfg.Mode == "cdc" {
			if k, err := keysOf(t, cfg, kind); err != nil {
				return res, err
			} else if len(k) == 0 {
				return res, fmt.Errorf("table %q has no primary key: say what its rows are merged by (\"key\": [\"id\"])", name)
			}
			wm = branch.QuoteLiteral(cdcFrom)
			p.Logf("  %s: change data capture from %s\n", name, cdcFrom)
		}
		sql := fmt.Sprintf(`INSERT INTO fox_pipeline.tables (name, mode, watermark_column, watermark, last_run) VALUES (%s, %s, %s, %s, 1);
INSERT INTO fox_pipeline.counts (run, name, kind, mode, inserted, wm_to) VALUES (1, %s, 'table', 'loaded', %d, (SELECT watermark FROM fox_pipeline.tables WHERE name = %s));
SELECT coalesce(watermark, '') FROM fox_pipeline.tables WHERE name = %s;`,
			branch.QuoteLiteral(name), branch.QuoteLiteral(modeOf(cfg)), nullable(wmCol), wm,
			branch.QuoteLiteral(name), c.Inserted, branch.QuoteLiteral(name), branch.QuoteLiteral(name))
		out, err := branch.QuerySQLAs(b, sql, as)
		if err != nil {
			return res, fmt.Errorf("table %q: %v (%s)", name, err, out)
		}
		c.To = lastLine(out) // after the INSERTs' command tags
		res.Counts = append(res.Counts, c)
	}
	for name := range spec.Tables {
		if _, ok := tables[name]; !ok {
			res.Notes = append(res.Notes, fmt.Sprintf("The spec names %s, which the source does not have.", name))
		}
	}
	if err := ensureChanged(spec, b, tables, kind, as); err != nil {
		return res, err
	}
	return endRun(p, spec, b, as, 1, false, res)
}

// runKept snapshots a kept branch and merges what changed into it.
func runKept(p *branch.Progress, spec branch.PipelineSpec, b string, as branch.As, o branch.RunOptions) (branch.RunResult, error) {
	res := branch.RunResult{Branch: b, Mode: "incremental"}
	if _, err := branch.EnsureRunning(b); err != nil {
		return res, err
	}
	state, _, next, err := readState(b)
	if err != nil {
		return res, err
	}
	res.Run = next
	ledgerBefore := strings.TrimSpace(mustQuery(b, `SELECT coalesce(max(id), 0) FROM bb.schema_ledger`))
	if _, err := strconv.ParseInt(ledgerBefore, 10, 64); err != nil {
		ledgerBefore = "0"
	}
	p.Logf("== Snapshot ==\n")
	tag, err := branch.SnapshotForRun(b, next, spec.KeepSnapshots)
	if err != nil {
		return res, err
	}
	res.Snapshot = tag
	p.Logf("  %s: run %d can be undone (fox pipeline rollback %s)\n", tag, next, b)
	branch.SetGuard(b, false)
	defer branch.SetGuard(b, true)
	if err := branch.ExecSQL(b, stateDDL); err != nil { // a branch from before a table was added to it
		return res, fmt.Errorf("the pipeline's state: %w", err)
	}
	if err := branch.ExecSQLAs(b, fmt.Sprintf(`INSERT INTO fox_pipeline.runs (id, mode, snapshot, ledger_before, by_account) VALUES (%d, 'incremental', %s, %s, %s)`,
		next, branch.QuoteLiteral(tag), ledgerBefore, branch.QuoteLiteral(as.Account)), as); err != nil {
		return res, err
	}
	fail := func(err error) (branch.RunResult, error) {
		res.Notes = append(res.Notes, err.Error())
		recordEnd(b, as, next, "error", res)
		return res, fmt.Errorf("%w — the branch can be put back as it was before this run: fox pipeline rollback %s", err, b)
	}
	tables, err := rawTables(b)
	if err != nil {
		return fail(err)
	}
	kind := branch.PipelineSourceKind(spec.Source)
	if err := ensureChanged(spec, b, tables, kind, as); err != nil {
		return fail(err)
	}
	track := changedTables(spec)
	p.Logf("== Load ==\n")
	names := sortedTables(tables)
	for i, name := range names {
		p.Report(i+1, len(names), "table "+name)
		cfg := spec.Tables[name]
		if cfg.Mode == "cdc" {
			continue // read from the slot below, all of them at once
		}
		c, err := mergeTable(spec.Source, kind, as, b, next, tables[name], cfg, state[name], track[name])
		if err != nil {
			return fail(err)
		}
		due := cfg.Mode == "incremental" && (o.CompareKeys || cfg.CompareKeys > 0 && state[name].SinceCompare+1 >= cfg.CompareKeys)
		if due && c.Note == "" {
			n, keys, err := compareKeys(spec.Source, kind, as, b, next, tables[name], cfg, track[name])
			if err != nil {
				return fail(err)
			}
			c.Deleted, c.Compared = c.Deleted+n, true
			if keys == 0 {
				c.Note = "the source returned no keys, so nothing was deleted for missing from it"
			}
		}
		p.Logf("  %s (%s): %d inserted, %d updated, %d deleted, %d unchanged%s\n", name, c.Mode,
			c.Inserted, c.Updated, c.Deleted, c.Unchanged, compared(c))
		res.Counts = append(res.Counts, c)
	}
	if len(spec.CDCTables()) > 0 {
		counts, notes, err := cdcLoad(p, spec, b, as, next, tables, state, track)
		res.Counts, res.Notes, res.CDC = append(res.Counts, counts...), append(res.Notes, notes...), true
		if err != nil {
			return fail(err)
		}
	}
	for name := range spec.Tables {
		if _, ok := tables[name]; !ok {
			res.Notes = append(res.Notes, fmt.Sprintf("The spec names %s, which this branch does not have: a table added at the source arrives with a rebuild.", name))
		}
	}
	return endRun(p, spec, b, as, next, true, res)
}

// endRun builds the models, tests, and records how the run ended.
func endRun(p *branch.Progress, spec branch.PipelineSpec, b string, as branch.As, runID int64, keptRun bool, res branch.RunResult) (branch.RunResult, error) {
	if err := buildModels(p, spec, b, as, keptRun, runID, &res); err != nil {
		res.Notes = append(res.Notes, err.Error())
		recordEnd(b, as, runID, "error", res)
		if keptRun {
			return res, fmt.Errorf("%w — the branch can be put back as it was before this run: fox pipeline rollback %s", err, b)
		}
		return res, err
	}
	test(p, spec, b, as, &res)
	status := "success"
	if res.Failed {
		status = "failed"
	}
	recordEnd(b, as, runID, status, res)
	finish(p, b, &res)
	return res, nil
}

// recordEnd writes how a run ended into the branch. Best effort: the run's
// result is returned whatever this does.
func recordEnd(b string, as branch.As, runID int64, status string, res branch.RunResult) {
	notes, _ := json.Marshal(nonNil(res.Notes))
	tests, _ := json.Marshal(res.Tests)
	var models strings.Builder
	for _, c := range res.Counts {
		if c.Kind == "model" {
			fmt.Fprintf(&models, "INSERT INTO fox_pipeline.counts (run, name, kind, mode, inserted, updated, deleted, unchanged) VALUES (%d, %s, 'model', %s, %d, %d, %d, %d) ON CONFLICT DO NOTHING;\n",
				runID, branch.QuoteLiteral(c.Name), branch.QuoteLiteral(c.Mode), c.Inserted, c.Updated, c.Deleted, c.Unchanged)
		}
	}
	_ = branch.ExecSQLAs(b, models.String()+fmt.Sprintf(`UPDATE fox_pipeline.runs SET finished = now(), status = %s, notes = %s::jsonb, tests = %s::jsonb WHERE id = %d;`,
		branch.QuoteLiteral(status), branch.QuoteLiteral(string(notes)), branch.QuoteLiteral(string(tests)), runID), as)
}

// mergeTable reads one table again and merges it into raw.
func mergeTable(source, kind string, as branch.As, b string, runID int64, t rawTable, cfg branch.PipelineTable, st tableState, track bool) (branch.PipelineCount, error) {
	c := branch.PipelineCount{Name: t.Name, Kind: "table", Mode: modeOf(cfg)}
	keys, err := keysOf(t, cfg, kind)
	if err != nil {
		return c, err
	}
	m := merge{Table: t.Name, Cols: t.Columns, Keys: keys, Run: runID, Mode: c.Mode, Identity: t.Identity, Track: track && len(keys) > 0,
		SinceCompare: st.SinceCompare + 1}
	read := branch.PipelineRead{Table: t.Name, Columns: t.Columns}
	if cfg.Mode == "incremental" {
		col, ok := t.has(cfg.Watermark)
		if !ok {
			return c, fmt.Errorf("table %q: the watermark column %q is not there", t.Name, cfg.Watermark)
		}
		if len(keys) == 0 {
			return c, fmt.Errorf("table %q has no primary key: say what its rows are merged by (\"key\": [\"id\"])", t.Name)
		}
		m.WMColumn = col.Name
		if st.Column == col.Name && st.Watermark != "" {
			lb, _ := time.ParseDuration(cfg.Lookback)
			if lb > 0 && !timeLike(col.Type) && kind != "mongodb" {
				return c, fmt.Errorf("table %q: lookback is for a timestamp watermark, and %s is %s", t.Name, col.Name, col.Type)
			}
			read.Since = &branch.PipelineSince{Column: col.Name, Type: col.Type, From: st.Watermark, Lookback: lb}
			m.From = st.Watermark
		}
		if kind == "mongodb" {
			read.Watermark = col.Name
		}
		m.Mongo = kind == "mongodb"
	}
	if cfg.SoftDelete != "" {
		if _, ok := t.has(cfg.SoftDelete); !ok {
			return c, fmt.Errorf("table %q: the soft-delete column %q is not there", t.Name, cfg.SoftDelete)
		}
		m.Soft = cfg.SoftDelete
	}
	m.Complete = read.Since == nil
	before := fmt.Sprintf("BEGIN;\nCREATE TEMP TABLE stage ON COMMIT DROP AS SELECT %s FROM raw.%s WITH NO DATA;",
		identList(colNames(t.Columns)), branch.QuoteIdent(t.Name))
	out, _, err := branch.StagePipelineRows(source, as, b, read, "stage", before, m.sql)
	if err != nil {
		return c, err
	}
	if err := parseCounts(out, &c); err != nil {
		return c, fmt.Errorf("table %q: %w", t.Name, err)
	}
	c.From = m.From
	if m.Complete && c.Inserted+c.Updated+c.Unchanged == 0 && len(keys) > 0 {
		c.Note = "nothing was read from the source, so nothing here was deleted for missing from it"
	}
	return c, nil
}

// compareKeys reads every key at the source and deletes what is gone.
func compareKeys(source, kind string, as branch.As, b string, runID int64, t rawTable, cfg branch.PipelineTable, track bool) (int64, int64, error) {
	keys, err := keysOf(t, cfg, kind)
	if err != nil {
		return 0, 0, err
	}
	var cols []branch.PipelineColumn
	for _, k := range keys {
		col, _ := t.has(k)
		cols = append(cols, col)
	}
	before := fmt.Sprintf("BEGIN;\nCREATE TEMP TABLE stage ON COMMIT DROP AS SELECT %s FROM raw.%s WITH NO DATA;",
		identList(keys), branch.QuoteIdent(t.Name))
	sql := compareSQL(t.Name, keys, runID, track)
	out, _, err := branch.StagePipelineRows(source, as, b, branch.PipelineRead{Table: t.Name, Columns: cols, KeysOnly: true}, "stage", before,
		func(string) string { return sql })
	if err != nil {
		return 0, 0, err
	}
	f := strings.Split(lastLine(out), "|")
	if len(f) != 2 {
		return 0, 0, fmt.Errorf("table %q: comparing keys said %q", t.Name, strings.TrimSpace(out))
	}
	n, _ := strconv.ParseInt(f[0], 10, 64)
	k, _ := strconv.ParseInt(f[1], 10, 64)
	return n, k, nil
}

// merge is the SQL that merges a staged table into raw.
type merge struct {
	Table        string
	Cols         []branch.PipelineColumn
	Keys         []string
	Soft         string
	Complete     bool // the stage holds every source row: what is not in it is gone
	Identity     bool
	Track        bool // keep what changed for incremental models
	Run          int64
	Mode         string
	WMColumn     string
	From         string
	Mongo        bool
	SinceCompare int
}

func (m merge) sql(mongoWM string) string {
	qt := "raw." + branch.QuoteIdent(m.Table)
	cols := colNames(m.Cols)
	on := joinOn("r", "s", m.Keys)
	rowR, rowS := "to_jsonb(ROW("+prefixed("r", cols)+"))", "to_jsonb(ROW("+prefixed("s", cols)+"))"
	soft := "false"
	if m.Soft != "" {
		q := "s." + branch.QuoteIdent(m.Soft)
		soft = "(" + q + " IS NOT NULL AND " + q + "::text NOT IN ('false', 'f', '0'))"
	}
	over := ""
	if m.Identity {
		over = " OVERRIDING SYSTEM VALUE"
	}
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	if len(m.Keys) == 0 {
		// No key: the table is replaced, when anything was read.
		w("CREATE TEMP TABLE n ON COMMIT DROP AS SELECT (SELECT count(*) FROM pg_temp.stage) AS ins, 0::bigint AS upd,")
		w("  CASE WHEN EXISTS (SELECT 1 FROM pg_temp.stage) THEN (SELECT count(*) FROM %s) ELSE 0 END AS del, 0::bigint AS unch;", qt)
		w("DELETE FROM %s WHERE EXISTS (SELECT 1 FROM pg_temp.stage);", qt)
		w("INSERT INTO %s (%s)%s SELECT %s FROM pg_temp.stage;", qt, identList(cols), over, identList(cols))
	} else {
		w("DO $$BEGIN IF (SELECT count(*) - count(DISTINCT ROW(%s)) FROM pg_temp.stage s) > 0 THEN", prefixed("s", m.Keys))
		w("  RAISE EXCEPTION 'table %s: the key (%s) is not unique at the source, so its rows cannot be merged by it'; END IF; END$$;",
			strings.ReplaceAll(m.Table, "'", "''"), strings.ReplaceAll(strings.Join(m.Keys, ", "), "'", "''"))
		k1 := "r." + branch.QuoteIdent(m.Keys[0])
		w("CREATE TEMP TABLE n ON COMMIT DROP AS SELECT")
		w("  count(*) FILTER (WHERE %s IS NULL AND NOT %s) AS ins,", k1, soft)
		w("  count(*) FILTER (WHERE %s IS NOT NULL AND NOT %s AND %s IS DISTINCT FROM %s) AS upd,", k1, soft, rowR, rowS)
		w("  count(*) FILTER (WHERE %s IS NOT NULL AND %s) AS del,", k1, soft)
		w("  count(*) FILTER (WHERE %s IS NOT NULL AND NOT %s AND %s IS NOT DISTINCT FROM %s) AS unch", k1, soft, rowR, rowS)
		w("FROM pg_temp.stage s LEFT JOIN %s r ON %s;", qt, on)
		if m.Track {
			ct, cd := "changed."+branch.QuoteIdent(m.Table), "changed."+branch.QuoteIdent(m.Table+"__deleted")
			w("TRUNCATE %s, %s;", ct, cd)
			w("INSERT INTO %s (%s) SELECT %s FROM pg_temp.stage s WHERE NOT %s AND NOT EXISTS (SELECT 1 FROM %s r WHERE %s AND %s IS NOT DISTINCT FROM %s);",
				ct, identList(cols), prefixed("s", cols), soft, qt, on, rowR, rowS)
			w("INSERT INTO %s (%s) SELECT %s FROM pg_temp.stage s WHERE %s AND EXISTS (SELECT 1 FROM %s r WHERE %s);",
				cd, identList(m.Keys), prefixed("s", m.Keys), soft, qt, on)
		}
		w("DELETE FROM %s r USING pg_temp.stage s WHERE %s AND (%s OR %s IS DISTINCT FROM %s);", qt, on, soft, rowR, rowS)
		w("INSERT INTO %s (%s)%s SELECT %s FROM pg_temp.stage s WHERE NOT %s AND NOT EXISTS (SELECT 1 FROM %s r WHERE %s);",
			qt, identList(cols), over, prefixed("s", cols), soft, qt, on)
		if m.Complete {
			// Every source row was read: a row here that was not is gone there.
			gone := fmt.Sprintf("DELETE FROM %s r WHERE EXISTS (SELECT 1 FROM pg_temp.stage) AND NOT EXISTS (SELECT 1 FROM pg_temp.stage s WHERE %s) RETURNING %s",
				qt, on, prefixed("r", m.Keys))
			if m.Track {
				w("WITH d AS (%s), x AS (INSERT INTO %s (%s) SELECT * FROM d) UPDATE pg_temp.n SET del = del + (SELECT count(*) FROM d);",
					gone, "changed."+branch.QuoteIdent(m.Table+"__deleted"), identList(m.Keys))
			} else {
				w("WITH d AS (%s) UPDATE pg_temp.n SET del = del + (SELECT count(*) FROM d);", gone)
			}
		}
	}
	wm := "NULL"
	switch {
	case m.WMColumn != "" && m.Mongo:
		wm = "coalesce(" + nullable(mongoWM) + ", " + nullable(m.From) + ")"
	case m.WMColumn != "":
		wm = fmt.Sprintf("coalesce((SELECT max(s.%s)::text FROM pg_temp.stage s), %s)", branch.QuoteIdent(m.WMColumn), nullable(m.From))
	}
	name := branch.QuoteLiteral(m.Table)
	w(`INSERT INTO fox_pipeline.tables AS x (name, mode, watermark_column, watermark, runs_since_compare, last_run) VALUES (%s, %s, %s, %s, %d, %d)
  ON CONFLICT (name) DO UPDATE SET mode = EXCLUDED.mode, watermark_column = EXCLUDED.watermark_column, watermark = EXCLUDED.watermark,
  runs_since_compare = EXCLUDED.runs_since_compare, last_run = EXCLUDED.last_run;`,
		name, branch.QuoteLiteral(m.Mode), nullable(m.WMColumn), wm, m.SinceCompare, m.Run)
	w(`INSERT INTO fox_pipeline.counts (run, name, kind, mode, inserted, updated, deleted, unchanged, wm_from, wm_to)
  SELECT %d, %s, 'table', %s, ins, upd, del, unch, %s, (SELECT watermark FROM fox_pipeline.tables WHERE name = %s) FROM pg_temp.n;`,
		m.Run, name, branch.QuoteLiteral(m.Mode), nullable(m.From), name)
	w("SELECT inserted || '|' || updated || '|' || deleted || '|' || unchanged || '|' || coalesce(wm_to, '') FROM fox_pipeline.counts WHERE run = %d AND kind = 'table' AND name = %s;",
		m.Run, name)
	return b.String()
}

// compareSQL deletes the rows whose keys the source no longer has, unless it
// returned none at all.
func compareSQL(table string, keys []string, runID int64, track bool) string {
	qt := "raw." + branch.QuoteIdent(table)
	name := branch.QuoteLiteral(table)
	gone := fmt.Sprintf("DELETE FROM %s r WHERE EXISTS (SELECT 1 FROM pg_temp.stage) AND NOT EXISTS (SELECT 1 FROM pg_temp.stage s WHERE %s) RETURNING %s",
		qt, joinOn("r", "s", keys), prefixed("r", keys))
	keep := ""
	if track {
		keep = fmt.Sprintf(", x AS (INSERT INTO changed.%s (%s) SELECT * FROM d)", branch.QuoteIdent(table+"__deleted"), identList(keys))
	}
	return fmt.Sprintf(`CREATE TEMP TABLE n ON COMMIT DROP AS SELECT count(*) AS keys, 0::bigint AS gone FROM pg_temp.stage;
WITH d AS (%s)%s UPDATE pg_temp.n SET gone = (SELECT count(*) FROM d);
UPDATE fox_pipeline.counts SET deleted = deleted + (SELECT gone FROM pg_temp.n), compared = true WHERE run = %d AND kind = 'table' AND name = %s;
UPDATE fox_pipeline.tables SET runs_since_compare = 0, last_compare = %d WHERE name = %s;
SELECT gone || '|' || keys FROM pg_temp.n;`,
		gone, keep, runID, name, runID, name)
}

// --- incremental models (point 2.4) ---

var (
	reChanged = regexp.MustCompile(`\{\{\s*changed\(\s*['"]([^'"]+)['"]\s*\)\s*\}\}`)
	reDeleted = regexp.MustCompile(`\{\{\s*deleted\(\s*['"]([^'"]+)['"]\s*\)\s*\}\}`)
)

// renderModelSQL is renderSQL, with {{ changed('t') }} and {{ deleted('t') }}:
// in an incremental model's merge, the rows of a source table this run
// inserted or updated, and the keys it deleted; otherwise every row, and none.
func renderModelSQL(sql string, changes bool) string {
	sql = reChanged.ReplaceAllStringFunc(sql, func(m string) string {
		t := reChanged.FindStringSubmatch(m)[1]
		if changes {
			return "changed." + branch.QuoteIdent(t)
		}
		return "raw." + branch.QuoteIdent(t)
	})
	sql = reDeleted.ReplaceAllStringFunc(sql, func(m string) string {
		d := "changed." + branch.QuoteIdent(reDeleted.FindStringSubmatch(m)[1]+"__deleted")
		if changes {
			return d
		}
		return "(SELECT * FROM " + d + " WHERE false)"
	})
	return renderSQL(sql)
}

// changedTables is the source tables whose changes some incremental model
// reads: what each run keeps in schema changed.
func changedTables(spec branch.PipelineSpec) map[string]bool {
	out := map[string]bool{}
	for _, m := range spec.Models {
		if m.Materialized != "incremental" {
			continue
		}
		for _, re := range []*regexp.Regexp{reChanged, reDeleted} {
			for _, x := range re.FindAllStringSubmatch(m.SQL, -1) {
				out[x[1]] = true
			}
		}
		if m.DeletesFrom != "" {
			out[m.DeletesFrom] = true
		}
	}
	return out
}

// ensureChanged makes the tables that keep a run's changes, as the run's
// account, for every table an incremental model reads them from.
func ensureChanged(spec branch.PipelineSpec, b string, tables map[string]rawTable, kind string, as branch.As) error {
	var sql strings.Builder
	for name := range changedTables(spec) {
		t, ok := tables[name]
		if !ok {
			return fmt.Errorf("an incremental model reads the changes of %q, which is not a source table", name)
		}
		keys, err := keysOf(t, spec.Tables[name], kind)
		if err != nil {
			return err
		}
		if len(keys) == 0 {
			return fmt.Errorf("an incremental model reads the changes of %q, which has no key to tell its rows apart (\"key\": [\"id\"])", name)
		}
		fmt.Fprintf(&sql, "CREATE TABLE IF NOT EXISTS changed.%s AS SELECT %s FROM raw.%s WITH NO DATA;\n",
			branch.QuoteIdent(name), identList(colNames(t.Columns)), branch.QuoteIdent(name))
		fmt.Fprintf(&sql, "CREATE TABLE IF NOT EXISTS changed.%s AS SELECT %s FROM raw.%s WITH NO DATA;\n",
			branch.QuoteIdent(name+"__deleted"), identList(keys), branch.QuoteIdent(name))
	}
	if sql.Len() == 0 {
		return nil
	}
	return branch.ExecSQLAs(b, sql.String(), as)
}

// dropModels drops the models a kept branch made last time, last first, but
// for the incremental ones, which are merged into.
func dropModels(spec branch.PipelineSpec, b string, as branch.As) error {
	var sql strings.Builder
	for i := len(spec.Models) - 1; i >= 0; i-- {
		m := spec.Models[i]
		if m.Materialized == "incremental" || strings.TrimSpace(m.Name) == "" {
			continue
		}
		q := "public." + branch.QuoteIdent(strings.TrimSpace(m.Name))
		fmt.Fprintf(&sql, "DROP VIEW IF EXISTS %s CASCADE; DROP TABLE IF EXISTS %s CASCADE;\n", q, q)
	}
	if sql.Len() == 0 {
		return nil
	}
	// A model that was a view is dropped as one, and the other statement finds
	// nothing; psql would stop at "is not a view", so each runs on its own.
	for _, stmt := range strings.Split(strings.TrimSpace(sql.String()), "\n") {
		for _, s := range strings.SplitAfter(stmt, ";") {
			if s = strings.TrimSpace(s); s != "" {
				_ = branch.ExecSQLAs(b, s, as)
			}
		}
	}
	return nil
}

// modelHash names what an incremental model is: when it changes, the model is
// made again from every row.
func modelHash(m branch.PipelineModel) string {
	h := sha256.Sum256([]byte(m.SQL + "\x00" + strings.Join(m.UniqueKey, "\x00") + "\x00" + m.DeletesFrom))
	return hex.EncodeToString(h[:8])
}

// incrementalModel makes an incremental model the first time, or when it
// changed, and merges this run's changes into it after that.
func incrementalModel(p *branch.Progress, spec branch.PipelineSpec, m branch.PipelineModel, b string, as branch.As, keptRun bool, runID int64) (branch.PipelineCount, error) {
	name := strings.TrimSpace(m.Name)
	q := "public." + branch.QuoteIdent(name)
	c := branch.PipelineCount{Name: name, Kind: "model", Mode: "incremental"}
	_, models, _, err := readState(b)
	if err != nil {
		return c, err
	}
	exists := strings.TrimSpace(mustQuery(b, "SELECT to_regclass("+branch.QuoteLiteral(q)+") IS NOT NULL")) == "t"
	hash := modelHash(m)
	record := fmt.Sprintf("INSERT INTO fox_pipeline.models (name, hash, last_run) VALUES (%s, %s, %d) ON CONFLICT (name) DO UPDATE SET hash = EXCLUDED.hash, last_run = EXCLUDED.last_run;",
		branch.QuoteLiteral(name), branch.QuoteLiteral(hash), runID)
	if !keptRun || !exists || models[name] != hash {
		p.Logf("  model %q (incremental, made from every row)…\n", name)
		sql := fmt.Sprintf("DROP TABLE IF EXISTS %s; CREATE TABLE %s AS %s;\n%s", q, q, renderModelSQL(m.SQL, false), record)
		if err := branch.ExecSQLAs(b, sql, as); err != nil {
			return c, err
		}
		c.Mode, c.Inserted = "rebuilt", countRows(b, q)
		return c, nil
	}
	p.Logf("  model %q (incremental)…\n", name)
	cols, err := modelColumns(b, name)
	if err != nil {
		return c, err
	}
	for _, k := range m.UniqueKey {
		if !contains(cols, k) {
			return c, fmt.Errorf("its unique_key column %q is not in it", k)
		}
	}
	var del []string
	if m.DeletesFrom != "" {
		tables, err := rawTables(b)
		if err != nil {
			return c, err
		}
		del, err = keysOf(tables[m.DeletesFrom], spec.Tables[m.DeletesFrom], branch.PipelineSourceKind(spec.Source))
		if err != nil {
			return c, err
		}
		if strings.Join(del, ",") != strings.Join(m.UniqueKey, ",") {
			return c, fmt.Errorf("deletes_from %s needs the model's unique_key to name that table's key (%s)", m.DeletesFrom, strings.Join(del, ", "))
		}
	}
	out, err := branch.QuerySQLAs(b, modelMergeSQL(name, renderModelSQL(m.SQL, true), m.UniqueKey, m.DeletesFrom, record), as)
	if err != nil {
		return c, fmt.Errorf("%v (%s)", err, out)
	}
	if err := parseCounts(out, &c); err != nil {
		return c, err
	}
	return c, nil
}

// modelMergeSQL merges an incremental model's rows for this run's changes.
func modelMergeSQL(name, sql string, keys []string, deletesFrom, record string) string {
	q := "public." + branch.QuoteIdent(name)
	on := joinOn("r", "s", keys)
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("BEGIN;")
	w("CREATE TEMP TABLE mr ON COMMIT DROP AS %s;", sql)
	w("DO $$BEGIN IF (SELECT count(*) - count(DISTINCT ROW(%s)) FROM pg_temp.mr s) > 0 THEN", prefixed("s", keys))
	w("  RAISE EXCEPTION 'model %s: its unique_key (%s) is not unique in what it selected'; END IF; END$$;",
		strings.ReplaceAll(name, "'", "''"), strings.ReplaceAll(strings.Join(keys, ", "), "'", "''"))
	k1 := "r." + branch.QuoteIdent(keys[0])
	w("CREATE TEMP TABLE n ON COMMIT DROP AS SELECT count(*) FILTER (WHERE %s IS NULL) AS ins,", k1)
	w("  count(*) FILTER (WHERE %s IS NOT NULL AND to_jsonb(r) IS DISTINCT FROM to_jsonb(s)) AS upd, 0::bigint AS del,", k1)
	w("  count(*) FILTER (WHERE %s IS NOT NULL AND to_jsonb(r) IS NOT DISTINCT FROM to_jsonb(s)) AS unch", k1)
	w("FROM pg_temp.mr s LEFT JOIN %s r ON %s;", q, on)
	w("DELETE FROM %s r USING pg_temp.mr s WHERE %s AND to_jsonb(r) IS DISTINCT FROM to_jsonb(s);", q, on)
	w("INSERT INTO %s SELECT s.* FROM pg_temp.mr s WHERE NOT EXISTS (SELECT 1 FROM %s r WHERE %s);", q, q, on)
	if deletesFrom != "" {
		w("WITH d AS (DELETE FROM %s r USING changed.%s s WHERE %s AND NOT EXISTS (SELECT 1 FROM pg_temp.mr x WHERE %s) RETURNING 1)",
			q, branch.QuoteIdent(deletesFrom+"__deleted"), on, joinOn("r", "x", keys))
		w("UPDATE pg_temp.n SET del = (SELECT count(*) FROM d);")
	}
	w("%s", record)
	w("SELECT ins || '|' || upd || '|' || del || '|' || unch FROM pg_temp.n;")
	w("COMMIT;")
	return b.String()
}

func modelColumns(b, name string) ([]string, error) {
	out, err := branch.QuerySQL(b, fmt.Sprintf(`SELECT coalesce(json_agg(attname ORDER BY attnum), '[]') FROM pg_attribute
  WHERE attrelid = %s::regclass AND attnum > 0 AND NOT attisdropped`, branch.QuoteLiteral("public."+branch.QuoteIdent(name))))
	if err != nil {
		return nil, fmt.Errorf("reading its columns: %w", err)
	}
	var cols []string
	err = json.Unmarshal([]byte(strings.TrimSpace(out)), &cols)
	return cols, err
}

// --- small helpers ---

// loadedCounts is a full run's counts: what each landed table holds.
func loadedCounts(b string) []branch.PipelineCount {
	tables, err := rawTables(b)
	if err != nil {
		return nil
	}
	var out []branch.PipelineCount
	for _, name := range sortedTables(tables) {
		out = append(out, branch.PipelineCount{Name: name, Kind: "table", Mode: "loaded", Inserted: countRows(b, "raw."+branch.QuoteIdent(name))})
	}
	return out
}

func countRows(b, rel string) int64 {
	n, _ := strconv.ParseInt(strings.TrimSpace(mustQuery(b, "SELECT count(*) FROM "+rel)), 10, 64)
	return n
}

func mustQuery(b, sql string) string {
	out, err := branch.QuerySQL(b, sql)
	if err != nil {
		return ""
	}
	return out
}

// parseCounts reads "inserted|updated|deleted|unchanged|watermark": the last
// line of out that holds them, whatever psql printed after it (COMMIT).
func parseCounts(out string, c *branch.PipelineCount) error {
	ls := strings.Split(strings.TrimSpace(out), "\n")
	for i := len(ls) - 1; i >= 0; i-- {
		f := strings.SplitN(strings.TrimSpace(ls[i]), "|", 5)
		if len(f) < 4 {
			continue
		}
		var n [4]int64
		ok := true
		for j := range n {
			v, err := strconv.ParseInt(f[j], 10, 64)
			if err != nil {
				ok = false
				break
			}
			n[j] = v
		}
		if !ok {
			continue
		}
		c.Inserted, c.Updated, c.Deleted, c.Unchanged = n[0], n[1], n[2], n[3]
		c.To = ""
		if len(f) == 5 {
			c.To = f[4]
		}
		return nil
	}
	return fmt.Errorf("its counts could not be read (%q)", strings.TrimSpace(out))
}

func lastLine(s string) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(ls[len(ls)-1])
}

func sortedTables(m map[string]rawTable) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func colNames(cs []branch.PipelineColumn) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.Name
	}
	return out
}

func identList(cols []string) string {
	q := make([]string, len(cols))
	for i, c := range cols {
		q[i] = branch.QuoteIdent(c)
	}
	return strings.Join(q, ", ")
}

func prefixed(alias string, cols []string) string {
	q := make([]string, len(cols))
	for i, c := range cols {
		q[i] = alias + "." + branch.QuoteIdent(c)
	}
	return strings.Join(q, ", ")
}

func joinOn(a, b string, keys []string) string {
	q := make([]string, len(keys))
	for i, k := range keys {
		q[i] = a + "." + branch.QuoteIdent(k) + " = " + b + "." + branch.QuoteIdent(k)
	}
	return strings.Join(q, " AND ")
}

func nullable(s string) string {
	if s == "" {
		return "NULL"
	}
	return branch.QuoteLiteral(s)
}

func timeLike(typ string) bool {
	t := strings.ToLower(typ)
	return strings.HasPrefix(t, "timestamp") || t == "date"
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}

func nonNil(xs []string) []string {
	if xs == nil {
		return []string{}
	}
	return xs
}

func compared(c branch.PipelineCount) string {
	if c.Compared {
		return ", keys compared with the source"
	}
	return ""
}
