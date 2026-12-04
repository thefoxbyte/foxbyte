// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// ETL pipelines (ELT). Because FoxByte *is* Postgres, a pipeline extracts a
// source, lands it raw, then transforms it with SQL models run on the branch's
// own Postgres, and validates the result with data-quality tests:
//
//	Extract (existing connectors) → land raw → Transform (SQL models) → Test → Load
//
// Each run targets a fresh branch (safe, reversible staging). Raw source tables
// live in schema `raw`; transformed models land in `public`. NoSQL is handled by
// the Extract step's relationalization (keys → columns, nesting → jsonb), so the
// SQL models operate on ordinary relational tables + jsonb columns.

// PipelineModel is one named SQL transform, materialized as a table or view.
type PipelineModel struct {
	Name         string `json:"name"`
	SQL          string `json:"sql"`
	Materialized string `json:"materialized"` // "table" (default) | "view" | "incremental"
	// UniqueKey is an incremental model's key: what its rows are merged by.
	UniqueKey []string `json:"unique_key,omitempty"`
	// DeletesFrom is a source table whose deleted rows an incremental model
	// loses too: the model's rows with their keys (its unique_key names the
	// source's key columns).
	DeletesFrom string `json:"deletes_from,omitempty"`
}

// PipelineTable is how one source table is loaded (point 2.2). A table the
// spec does not name is loaded in full each run.
type PipelineTable struct {
	Mode string `json:"mode,omitempty"` // "full" (default) | "incremental" | "cdc"
	// Watermark is the source's own column that says a row changed, such as
	// its updated_at: only rows at or after the highest one read last time
	// are read again.
	Watermark string `json:"watermark,omitempty"`
	// Key is what rows are merged by; the table's primary key when empty
	// (_id for a MongoDB collection).
	Key []string `json:"key,omitempty"`
	// SoftDelete is a column that marks a row deleted at the source (set, and
	// not false): such a row is deleted here.
	SoftDelete string `json:"soft_delete,omitempty"`
	// CompareKeys reads every key at the source every N runs and deletes the
	// rows whose key is gone; 0 never, except when a run asks for it.
	CompareKeys int `json:"compare_keys,omitempty"`
	// Lookback reads again rows up to this long before the watermark, for
	// rows committed late with an earlier timestamp ("10m"). Timestamps only.
	Lookback string `json:"lookback,omitempty"`
}

// PipelineTest is a data-quality assertion that must hold after the transform.
type PipelineTest struct {
	Name   string   `json:"name"`
	Model  string   `json:"model"`
	Type   string   `json:"type"` // not_null | unique | accepted_values | row_count_min | custom
	Column string   `json:"column"`
	Values []string `json:"values"` // accepted_values
	Min    int      `json:"min"`    // row_count_min
	SQL    string   `json:"sql"`    // custom: a query that must return zero rows
}

// PipelineSpec is a re-runnable ETL definition.
type PipelineSpec struct {
	Source string          `json:"source"` // a connection string (postgres/mysql/mongodb)
	Models []PipelineModel `json:"models"`
	Tests  []PipelineTest  `json:"tests"`
	// Tables says how each source table is loaded. With an incremental one,
	// or an incremental model, the branch is kept between runs: snapshotted,
	// then merged into (point 2.2).
	Tables map[string]PipelineTable `json:"tables,omitempty"`
	// KeepSnapshots is how many runs back the branch can be rolled.
	KeepSnapshots int `json:"keep_snapshots,omitempty"`
	// CDC limits what the slot of the pipeline's cdc tables may keep on the
	// source (point 2.3): past either, FoxByte drops the slot, and the next
	// run reads those tables in full.
	CDC *PipelineCDC `json:"cdc,omitempty"`
}

// Incremental reports whether runs keep the branch and merge into it.
func (s PipelineSpec) Incremental() bool {
	for _, t := range s.Tables {
		if t.Mode == "incremental" || t.Mode == "cdc" {
			return true
		}
	}
	for _, m := range s.Models {
		if m.Materialized == "incremental" {
			return true
		}
	}
	return false
}

// CheckLoadModes checks what the spec says of tables and models, before it is
// stored or run.
func (s PipelineSpec) CheckLoadModes() error {
	for name, t := range s.Tables {
		switch t.Mode {
		case "", "full", "incremental":
		case "cdc":
			if PipelineSourceKind(s.Source) != "postgres" {
				return fmt.Errorf("table %q: change data capture reads Postgres sources only; load it incremental by a watermark", name)
			}
			if t.Watermark != "" || t.SoftDelete != "" || t.CompareKeys != 0 || t.Lookback != "" {
				return fmt.Errorf("table %q: a cdc table takes every change from the source's log, so it has no watermark, soft_delete, compare_keys or lookback", name)
			}
		default:
			return fmt.Errorf("table %q: mode is full, incremental or cdc, not %q", name, t.Mode)
		}
		if t.Mode == "incremental" && strings.TrimSpace(t.Watermark) == "" {
			return fmt.Errorf("table %q: an incremental table needs a watermark, the source's column that says a row changed (its updated_at, say)", name)
		}
		if t.CompareKeys < 0 {
			return fmt.Errorf("table %q: compare_keys is a number of runs, 0 for never", name)
		}
		if t.Lookback != "" {
			d, err := time.ParseDuration(t.Lookback)
			if err != nil || d < 0 || d > 30*24*time.Hour {
				return fmt.Errorf("table %q: lookback is a duration such as 10m or 2h, at most 720h", name)
			}
		}
	}
	if _, _, err := s.CDCLimits(); err != nil {
		return err
	}
	if s.KeepSnapshots < 0 || s.KeepSnapshots > 20 {
		return fmt.Errorf("keep_snapshots is between 1 and 20 (0 for the default, %d)", DefaultKeepSnapshots)
	}
	for _, m := range s.Models {
		switch m.Materialized {
		case "", "table", "view", "incremental":
		default:
			return fmt.Errorf("model %q: materialized is table, view or incremental, not %q", m.Name, m.Materialized)
		}
		if m.Materialized == "incremental" && len(m.UniqueKey) == 0 {
			return fmt.Errorf("model %q: an incremental model needs a unique_key, what its rows are merged by", m.Name)
		}
		if m.DeletesFrom != "" && m.Materialized != "incremental" {
			return fmt.Errorf("model %q: deletes_from is for an incremental model", m.Name)
		}
	}
	return nil
}

// PipelineCDC is a pipeline's limits on its slot (point 2.3).
type PipelineCDC struct {
	MaxRetainedWAL string `json:"max_retained_wal,omitempty"` // such as 4GB
	MaxIdle        string `json:"max_idle,omitempty"`         // such as 72h
}

// The defaults: a slot is dropped once it keeps 4 GB of the source's WAL, or
// has gone three days without a run reading it.
const (
	DefaultCDCMaxRetainedWAL = int64(4) << 30
	DefaultCDCMaxIdle        = 72 * time.Hour
)

// CDCTables names the tables loaded by change data capture, sorted.
func (s PipelineSpec) CDCTables() []string {
	var out []string
	for name, t := range s.Tables {
		if t.Mode == "cdc" {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// CDCLimits reads the spec's limits, or the defaults.
func (s PipelineSpec) CDCLimits() (int64, time.Duration, error) {
	wal, idle := DefaultCDCMaxRetainedWAL, DefaultCDCMaxIdle
	if s.CDC == nil {
		return wal, idle, nil
	}
	if s.CDC.MaxRetainedWAL != "" {
		n, err := ParseSize(s.CDC.MaxRetainedWAL)
		if err != nil {
			return 0, 0, fmt.Errorf("cdc.max_retained_wal: %w", err)
		}
		wal = n
	}
	if s.CDC.MaxIdle != "" {
		d, err := time.ParseDuration(s.CDC.MaxIdle)
		if err != nil || d < time.Minute {
			return 0, 0, fmt.Errorf("cdc.max_idle is a duration such as 72h, at least 1m")
		}
		idle = d
	}
	return wal, idle, nil
}

// PipelineCount is what a run did to one table or model (point 2.4).
type PipelineCount struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"` // table | model
	Mode      string `json:"mode"` // loaded | full | incremental | rebuilt
	Inserted  int64  `json:"inserted"`
	Updated   int64  `json:"updated"`
	Deleted   int64  `json:"deleted"`
	Unchanged int64  `json:"unchanged"`
	From      string `json:"from,omitempty"` // the watermark read from
	To        string `json:"to,omitempty"`   // and the one kept for next time
	Compared  bool   `json:"compared,omitempty"`
	Note      string `json:"note,omitempty"`
}

// RunOptions are a run's own choices, beside its spec.
type RunOptions struct {
	// Rebuild makes the branch again from the whole source, as a pipeline
	// with no incremental table always does. Its snapshots go with it.
	Rebuild bool
	// CompareKeys compares every incremental table's keys with the source's
	// this run, to find what was deleted there.
	CompareKeys bool
}

// TestResult is the outcome of one assertion.
type TestResult struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}

// RunResult summarizes a pipeline run.
type RunResult struct {
	Branch string       `json:"branch"`
	Tables int          `json:"tables"`
	Models []string     `json:"models"`
	Tests  []TestResult `json:"tests"`
	Failed bool         `json:"failed"` // true if any test failed (data is still kept)
	// Run is the run's number in the branch's history, for a pipeline whose
	// branch is kept (0 otherwise).
	Run      int64           `json:"run,omitempty"`
	Mode     string          `json:"mode,omitempty"` // full | first | incremental | rebuild
	Snapshot string          `json:"snapshot,omitempty"`
	Counts   []PipelineCount `json:"counts,omitempty"`
	Notes    []string        `json:"notes,omitempty"`
	// CDC is set when the run read its change data capture slot, so whoever
	// ran it can start the slot's idle clock again (point 2.3).
	CDC bool `json:"cdc,omitempty"`
}

// runPipeline is the engine, supplied by enterprise/pipeline in an Enterprise
// build and nil in a Standard one — where that code is not compiled in at all.
//
// This indirection is the seam. internal/branch may not import enterprise/, so
// the paid half registers itself here instead, and the free half keeps the
// types because they are named by untagged code in cmd/fox and the control
// plane. A struct definition is not the feature; the engine is.
var runPipeline func(*Progress, PipelineSpec, string, As, RunOptions) (RunResult, error)

// SetPipelineRunner installs the engine. Called from enterprise/pipeline's
// init, and from nowhere else.
func SetPipelineRunner(fn func(*Progress, PipelineSpec, string, As, RunOptions) (RunResult, error)) {
	runPipeline = fn
}

// RunPipeline runs a pipeline into a fresh branch (refreshing it if it exists):
// extract + land raw, move the raw tables to a `raw` schema, run the SQL models
// into `public`, then run the tests. Test failures set RunResult.Failed but the
// data is left in place for inspection.
func RunPipeline(p *Progress, spec PipelineSpec, branch string) (RunResult, error) {
	return RunPipelineAs(p, spec, branch, As{})
}

// RunPipelineAs is RunPipeline on behalf of a: an ordinary account's pipeline
// extracts, transforms and tests as that account (see As).
func RunPipelineAs(p *Progress, spec PipelineSpec, branch string, a As) (RunResult, error) {
	return RunPipelineWith(p, spec, branch, a, RunOptions{})
}

// RunPipelineWith is RunPipelineAs with the run's own options.
func RunPipelineWith(p *Progress, spec PipelineSpec, branch string, a As, o RunOptions) (RunResult, error) {
	// `fox import` is deliberately not gated: migrating data in is onboarding,
	// not ETL, and charging for the way in is a bad trade for both sides.
	if err := requireFeature(edition.Pipelines); err != nil {
		return RunResult{}, err
	}
	// Licensed, but this is a Standard binary, so the engine is not here. The
	// licence check above cannot reach this in practice — edition.Has is false
	// in a Standard build whatever a licence says — but an entitlement is a
	// run-time thing and a missing engine should say so rather than panic.
	if runPipeline == nil {
		return RunResult{}, ErrPipelinesNotLicensed
	}
	if err := spec.CheckLoadModes(); err != nil {
		return RunResult{}, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	return runPipeline(p, spec, branch, a, o)
}
