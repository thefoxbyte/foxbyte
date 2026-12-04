//go:build enterprise

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

// Package pipeline is the ETL engine: extract, land raw, transform with SQL
// models, test, load. It is the paid half of `fox pipeline`; the types it works
// on stay in internal/branch, where untagged code in cmd/fox and the control
// plane names them.
package pipeline

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/thefoxbyte/foxbyte/internal/branch"
)

// init registers the engine with internal/branch, which is how the free half
// reaches it without importing this package — the dependency only ever points
// inwards. A blank import from the tagged files in cmd/fox and the control
// plane is what causes this to run; in a Standard build neither exists.
func init() { branch.SetPipelineRunner(run) }

// renderSQL resolves {{ ref('m') }} → public."m" and {{ source('t') }} → raw."t",
// preserving the exact name (case-sensitive) so it matches the schema-faithful
// tables the extract created.
func renderSQL(sql string) string {
	sql = reRef.ReplaceAllStringFunc(sql, func(m string) string {
		return "public." + branch.QuoteIdent(reRef.FindStringSubmatch(m)[1])
	})
	sql = reSource.ReplaceAllStringFunc(sql, func(m string) string {
		return "raw." + branch.QuoteIdent(reSource.FindStringSubmatch(m)[1])
	})
	return sql
}

var (
	reRef    = regexp.MustCompile(`\{\{\s*ref\(\s*['"]([^'"]+)['"]\s*\)\s*\}\}`)
	reSource = regexp.MustCompile(`\{\{\s*source\(\s*['"]([^'"]+)['"]\s*\)\s*\}\}`)
)

// run is the engine. branch.RunPipeline checks the licence and calls this.
//
// as is whose run it is. For an ordinary account, the extract, every model and
// every test run as that account (see branch.As); the staging step between
// them is FoxByte's own SQL and stays with the superuser.
//
// A pipeline with no incremental table or model makes its branch again each
// run, as it always has. One with either keeps the branch: the first run (or
// a rebuild) lands the whole source, and every run after it snapshots the
// branch and merges only what changed (incremental.go).
func run(p *branch.Progress, spec branch.PipelineSpec, branchName string, as branch.As, o branch.RunOptions) (branch.RunResult, error) {
	if strings.TrimSpace(spec.Source) == "" {
		return branch.RunResult{Branch: branchName}, fmt.Errorf("pipeline needs a source connection string")
	}
	if !spec.Incremental() {
		return runFull(p, spec, branchName, as)
	}
	if branch.PipelineSourceKind(spec.Source) == "" {
		return branch.RunResult{Branch: branchName}, fmt.Errorf("an incremental pipeline reads from postgres://, mysql:// or mongodb:// sources")
	}
	if !o.Rebuild && kept(branchName) {
		return runKept(p, spec, branchName, as, o)
	}
	return runFirst(p, spec, branchName, as, o)
}

// runFull is a run that makes its branch again from the whole source.
func runFull(p *branch.Progress, spec branch.PipelineSpec, branchName string, as branch.As) (branch.RunResult, error) {
	res := branch.RunResult{Branch: branchName, Mode: "full"}
	if err := land(p, spec, branchName, as); err != nil {
		return res, err
	}
	branch.SetGuard(branchName, false)
	defer branch.SetGuard(branchName, true)
	res.Counts = loadedCounts(branchName)
	if err := buildModels(p, spec, branchName, as, false, 0, &res); err != nil {
		return res, err
	}
	test(p, spec, branchName, as, &res)
	finish(p, branchName, &res)
	return res, nil
}

// land extracts the whole source into a fresh branchName and moves it to raw.
func land(p *branch.Progress, spec branch.PipelineSpec, branchName string, as branch.As) error {
	// 1. Extract + land raw (into a fresh branchName's public schema).
	p.Logf("== Extract ==\n")
	_ = branch.Delete(branchName) // refresh the target instance if a previous run left one
	if _, err := branch.ImportToAs(p, spec.Source, branchName, as); err != nil {
		return fmt.Errorf("extract: %w", err)
	}

	// From here on we issue our own DDL; relax the destructive-DDL guard (the
	// ledger still records everything). ImportTo re-armed it when it returned.
	branch.SetGuard(branchName, false)
	defer branch.SetGuard(branchName, true)

	// 2. Move the extracted tables aside into schema `raw`, leaving a clean public
	// for the transformed models (avoids threading a schema arg through every loader).
	p.Logf("== Stage raw ==\n")
	if err := branch.ExecSQL(branchName, `DROP SCHEMA IF EXISTS raw CASCADE; ALTER SCHEMA public RENAME TO raw; CREATE SCHEMA public;`); err != nil {
		return fmt.Errorf("stage raw: %w", err)
	}
	// The rename carried the Blackbox's dblink into raw, out of its triggers'
	// reach: put it back, or a refused change on this branch goes unrecorded.
	if err := branch.EnsureDblink(branchName); err != nil {
		return fmt.Errorf("stage raw: %w", err)
	}
	// The new public is the superuser's and bare. An account's models are made
	// as that account, which acts as db_client, so db_client needs to use it.
	// So does whoever reads the models afterwards, an admin whose run made them
	// as the superuser included: before, only an account's run granted it, and
	// an admin's pipeline could not be read from the SQL console it links to.
	// Default privileges belong to a schema, and the old public's went to raw
	// with it: the superuser's are set again, as an import sets them, so what
	// it makes here is db_client's to use too.
	cr := branch.ClientRole
	if err := branch.ExecSQL(branchName, `GRANT USAGE, CREATE ON SCHEMA public TO `+cr+`;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO `+cr+`;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON SEQUENCES TO `+cr+`;`); err != nil {
		return fmt.Errorf("stage raw: %w", err)
	}
	return nil
}

// buildModels materializes each model in order. On a kept branch the models
// made the last time are dropped first, and an incremental one is merged into
// rather than made again (incremental.go).
func buildModels(p *branch.Progress, spec branch.PipelineSpec, branchName string, as branch.As, keptRun bool, runID int64, res *branch.RunResult) error {
	p.Logf("== Transform (%d model%s) ==\n", len(spec.Models), plural(len(spec.Models)))
	if keptRun {
		if err := dropModels(spec, branchName, as); err != nil {
			return err
		}
	}
	for i, m := range spec.Models {
		name := strings.TrimSpace(m.Name) // model names are kept verbatim (quoted), like ref()
		if name == "" {
			return fmt.Errorf("model %d has no name", i+1)
		}
		p.Report(i+1, len(spec.Models), "model "+name)
		if m.Materialized == "incremental" {
			c, err := incrementalModel(p, spec, m, branchName, as, keptRun, runID)
			if err != nil {
				return fmt.Errorf("model %q: %w", name, err)
			}
			res.Counts = append(res.Counts, c)
			res.Models = append(res.Models, name)
			continue
		}
		mat := "TABLE"
		if strings.EqualFold(strings.TrimSpace(m.Materialized), "view") {
			mat = "VIEW"
		}
		p.Logf("  model %q (%s)…\n", name, strings.ToLower(mat))
		ddl := fmt.Sprintf(`CREATE %s public.%s AS %s;`, mat, branch.QuoteIdent(name), renderModelSQL(m.SQL, false))
		if err := branch.ExecSQLAs(branchName, ddl, as); err != nil {
			return fmt.Errorf("model %q: %w", name, err)
		}
		res.Models = append(res.Models, name)
		if mat == "TABLE" {
			res.Counts = append(res.Counts, branch.PipelineCount{Name: name, Kind: "model", Mode: "rebuilt",
				Inserted: countRows(branchName, "public."+branch.QuoteIdent(name))})
		}
	}
	return nil
}

// test runs every assertion.
func test(p *branch.Progress, spec branch.PipelineSpec, branchName string, as branch.As, res *branch.RunResult) {
	if len(spec.Tests) > 0 {
		p.Logf("== Test (%d) ==\n", len(spec.Tests))
	}
	for _, t := range spec.Tests {
		tr := runTest(branchName, t, as)
		res.Tests = append(res.Tests, tr)
		if tr.Passed {
			p.Logf("  [PASS] %s\n", tr.Name)
		} else {
			res.Failed = true
			p.Logf("  [FAIL] %s — %s\n", tr.Name, tr.Detail)
		}
	}
}

// finish says how the run ended.
func finish(p *branch.Progress, branchName string, res *branch.RunResult) {
	res.Tables = branch.TableCount(branchName)
	for _, n := range res.Notes {
		p.Logf("  note: %s\n", n)
	}
	if res.Failed {
		p.Logf("\n✗ Pipeline finished with test failures — data kept in %q for inspection.\n", branchName)
	} else {
		p.Logf("\n✓ Pipeline complete → %q (%d table%s, %d test%s passed).\n",
			branchName, res.Tables, plural(res.Tables), len(res.Tests), plural(len(res.Tests)))
	}
}

// testName returns a human-readable label for an assertion.
func testName(t branch.PipelineTest) string {
	if n := strings.TrimSpace(t.Name); n != "" {
		return n
	}
	return strings.TrimSpace(fmt.Sprintf("%s %s %s", t.Type, t.Model, t.Column))
}

// testQuery builds the scalar "count of violating rows" query for an assertion
// (0 = pass). It is pure (no DB access), so it can be unit-tested.
func testQuery(t branch.PipelineTest) (string, error) {
	model := "public." + branch.QuoteIdent(t.Model)
	col := branch.QuoteIdent(t.Column)
	switch t.Type {
	case "not_null":
		return fmt.Sprintf(`SELECT count(*) FROM %s WHERE %s IS NULL`, model, col), nil
	case "unique":
		return fmt.Sprintf(`SELECT count(*) FROM (SELECT %s FROM %s GROUP BY %s HAVING count(*)>1) x`, col, model, col), nil
	case "accepted_values":
		if len(t.Values) == 0 {
			return "", fmt.Errorf("accepted_values needs a values list")
		}
		vals := make([]string, len(t.Values))
		for i, v := range t.Values {
			vals[i] = branch.QuoteLiteral(v)
		}
		return fmt.Sprintf(`SELECT count(*) FROM %s WHERE %s NOT IN (%s)`, model, col, strings.Join(vals, ",")), nil
	case "row_count_min":
		return fmt.Sprintf(`SELECT CASE WHEN count(*)>=%d THEN 0 ELSE 1 END FROM %s`, t.Min, model), nil
	case "custom":
		return fmt.Sprintf(`SELECT count(*) FROM (%s) x`, renderSQL(t.SQL)), nil
	default:
		return "", fmt.Errorf("unknown test type %q", t.Type)
	}
}

// runTest evaluates one assertion against the branchName (0 violating rows = pass).
func runTest(branchName string, t branch.PipelineTest, as branch.As) branch.TestResult {
	name := testName(t)
	query, err := testQuery(t)
	if err != nil {
		return branch.TestResult{Name: name, Passed: false, Detail: err.Error()}
	}
	out, err := branch.QuerySQLAs(branchName, query, as)
	if err != nil {
		return branch.TestResult{Name: name, Passed: false, Detail: "query error: " + strings.TrimSpace(out)}
	}
	n, _ := strconv.Atoi(strings.TrimSpace(out))
	if n == 0 {
		return branch.TestResult{Name: name, Passed: true}
	}
	return branch.TestResult{Name: name, Passed: false, Detail: fmt.Sprintf("%d violating row(s)", n)}
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
