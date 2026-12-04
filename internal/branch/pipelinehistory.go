// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// A kept pipeline branch's history (points 2.2 and 2.4). The engine writes it
// into the branch itself, in schema fox_pipeline, in the same transactions as
// the rows it counts: a rollback takes it back with them, and it can never
// say a run merged what the branch does not hold.

// PipelineStateSchema is where a kept branch holds its runs and watermarks.
const PipelineStateSchema = "fox_pipeline"

// PipelineRunRecord is one run, as the branch recorded it.
type PipelineRunRecord struct {
	ID       int64           `json:"id"`
	Started  string          `json:"started"`
	Finished string          `json:"finished,omitempty"`
	Mode     string          `json:"mode"`
	Status   string          `json:"status"` // running | success | failed | error
	By       string          `json:"by,omitempty"`
	Notes    []string        `json:"notes"`
	Tests    []TestResult    `json:"tests"`
	Counts   []PipelineCount `json:"counts"`
	// Undo says the branch can be put back as it was before this run.
	Undo         bool  `json:"undo"`
	LedgerBefore int64 `json:"-"`
}

// PipelineHistory is a branch's runs, newest first, and its watermarks.
type PipelineHistory struct {
	Branch     string              `json:"branch"`
	Kept       bool                `json:"kept"` // false: each run makes the branch again
	Runs       []PipelineRunRecord `json:"runs"`
	Watermarks []PipelineWatermark `json:"watermarks"`
}

// PipelineWatermark is where an incremental table reads from next.
type PipelineWatermark struct {
	Table  string `json:"table"`
	Mode   string `json:"mode"`
	Column string `json:"column,omitempty"`
	From   string `json:"from,omitempty"`
	// SinceCompare is the runs since its keys were last compared with the
	// source's; LastCompare the run that did it.
	SinceCompare int   `json:"sinceCompare"`
	LastCompare  int64 `json:"lastCompare,omitempty"`
}

// ReadPipelineHistory reads a branch's pipeline history. Reading is free.
func ReadPipelineHistory(name string) (PipelineHistory, error) {
	h := PipelineHistory{Branch: name, Runs: []PipelineRunRecord{}, Watermarks: []PipelineWatermark{}}
	if !Exists(name) {
		return h, fmt.Errorf("%w: no branch %q", ErrNotFound, name)
	}
	out, err := QuerySQL(name, `SELECT to_regclass('fox_pipeline.runs') IS NOT NULL`)
	if err != nil {
		return h, err
	}
	if strings.TrimSpace(out) != "t" {
		return h, nil
	}
	h.Kept = true
	out, err = QuerySQL(name, `SELECT coalesce(json_agg(r ORDER BY r.id DESC), '[]') FROM (
  SELECT r.id, to_char(r.started AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS started,
         coalesce(to_char(r.finished AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"'), '') AS finished,
         r.mode, r.status, coalesce(r.by_account, '') AS by, r.notes, coalesce(r.tests, '[]') AS tests,
         coalesce(r.ledger_before, 0) AS ledger_before,
         coalesce((SELECT json_agg(json_build_object('name', c.name, 'kind', c.kind, 'mode', c.mode,
             'inserted', c.inserted, 'updated', c.updated, 'deleted', c.deleted, 'unchanged', c.unchanged,
             'from', coalesce(c.wm_from, ''), 'to', coalesce(c.wm_to, ''), 'compared', c.compared, 'note', coalesce(c.note, ''))
           ORDER BY c.kind DESC, c.name) FROM fox_pipeline.counts c WHERE c.run = r.id), '[]') AS counts
  FROM fox_pipeline.runs r) r`)
	if err != nil {
		return h, fmt.Errorf("reading %s's pipeline runs: %w (%s)", name, err, strings.TrimSpace(out))
	}
	var runs []struct {
		PipelineRunRecord
		LedgerBefore int64 `json:"ledger_before"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &runs); err != nil {
		return h, fmt.Errorf("reading %s's pipeline runs: %w", name, err)
	}
	undo := map[int64]bool{}
	for _, r := range PipelineSnapshots(name) {
		undo[r] = true
	}
	for _, r := range runs {
		rec := r.PipelineRunRecord
		rec.LedgerBefore, rec.Undo = r.LedgerBefore, undo[rec.ID]
		if rec.Notes == nil {
			rec.Notes = []string{}
		}
		h.Runs = append(h.Runs, rec)
	}
	out, err = QuerySQL(name, `SELECT coalesce(json_agg(json_build_object('table', name, 'mode', mode,
    'column', coalesce(watermark_column, ''), 'from', coalesce(watermark, ''), 'sinceCompare', runs_since_compare,
    'lastCompare', coalesce(last_compare, 0)) ORDER BY name), '[]') FROM fox_pipeline.tables`)
	if err == nil {
		_ = json.Unmarshal([]byte(strings.TrimSpace(out)), &h.Watermarks)
	}
	return h, nil
}

// RollbackPipelineRun puts a kept pipeline branch back as it was before run
// (0: the latest run it can undo).
func RollbackPipelineRun(name string, run int64) (PipelineRollback, error) {
	if err := requireFeature(edition.Pipelines); err != nil {
		return PipelineRollback{Branch: name}, err
	}
	h, err := ReadPipelineHistory(name)
	if err != nil {
		return PipelineRollback{Branch: name}, err
	}
	if !h.Kept {
		return PipelineRollback{Branch: name}, fmt.Errorf("%w: %s is not a pipeline branch that is kept between runs", ErrInvalidRequest, name)
	}
	if run == 0 {
		for _, r := range h.Runs {
			if r.Undo {
				run = r.ID
				break
			}
		}
	}
	var ledgerBefore int64 = -1
	for _, r := range h.Runs {
		if r.ID == run {
			ledgerBefore = r.LedgerBefore
		}
	}
	if ledgerBefore < 0 {
		return PipelineRollback{Branch: name}, fmt.Errorf("%w: %s has no run %s that can be undone", ErrNoSnapshot, name, strconv.FormatInt(run, 10))
	}
	return RollbackPipeline(name, run, ledgerBefore)
}
