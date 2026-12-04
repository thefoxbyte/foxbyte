// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// pipelineCmd handles `fox pipeline run|runs|rollback`: an ETL pipeline
// (extract → land raw → SQL transforms → tests), and, for one whose branch is
// kept between runs (point 2.2), its history and its rollback.
func pipelineCmd(args []string) {
	if len(args) == 0 {
		pipelineUsage()
	}
	switch args[0] {
	case "run":
		pipelineRun(args[1:])
	case "runs":
		pipelineRuns(args[1:])
	case "rollback":
		pipelineRollback(args[1:])
	case "cdc":
		pipelineCDC(args[1:])
	default:
		pipelineUsage()
	}
}

func pipelineUsage() {
	fmt.Printf("usage: %s pipeline run <spec.json> [--as <name>] [--rebuild] [--compare-keys]\n"+
		"       %s pipeline runs <name> [--json]\n"+
		"       %s pipeline rollback <name> [--to <run>] [--yes]\n"+
		"       %s pipeline cdc setup <spec.json> [--as <name>] [--yes] [--json]\n"+
		"       %s pipeline cdc teardown <name> [--yes] [--forget]\n"+
		"       %s pipeline cdc status|sweep [--json]\n", brand.CLI, brand.CLI, brand.CLI, brand.CLI, brand.CLI, brand.CLI)
	os.Exit(2)
}

func pipelineRun(args []string) {
	if len(args) < 1 || strings.HasPrefix(args[0], "-") {
		pipelineUsage()
	}
	specPath, target := args[0], optValue(args, "--as")
	b, err := os.ReadFile(specPath)
	must(err)
	var spec branch.PipelineSpec
	must(json.Unmarshal(b, &spec))
	if target == "" {
		target = "pl-" + strings.TrimSuffix(filepath.Base(specPath), filepath.Ext(specPath))
	}
	must(branch.CheckNewName(target))
	// A run deletes and re-creates its target, or merges into it. A branch an
	// account owns is not this command's to change; deleting it first is a
	// decision made out loud.
	if branch.Exists(target) && accountOwnsBranch(target) {
		must(fmt.Errorf("the branch %q belongs to an account: delete it first, or choose another name with --as", target))
	}
	o := branch.RunOptions{Rebuild: hasFlag(args, "--rebuild"), CompareKeys: hasFlag(args, "--compare-keys")}
	res, err := branch.RunPipelineWith(&branch.Progress{Log: os.Stdout}, spec, target, branch.As{}, o)
	if res.CDC {
		// The slot was read (or made again): its idle clock starts over.
		_ = openStore().CDCRead(target)
	}
	must(err)
	if res.Failed {
		os.Exit(1)
	}
}

func pipelineRuns(args []string) {
	if len(args) < 1 || strings.HasPrefix(args[0], "-") {
		pipelineUsage()
	}
	h, err := branch.ReadPipelineHistory(args[0])
	must(err)
	if hasFlag(args, "--json") {
		printJSON(h)
		return
	}
	if !h.Kept {
		fmt.Printf("%s keeps no pipeline history: each run of a pipeline with no incremental table makes it again.\n", h.Branch)
		return
	}
	fmt.Printf("Pipeline runs on %s, newest first:\n\n", h.Branch)
	for _, r := range h.Runs {
		undo := ""
		if r.Undo {
			undo = fmt.Sprintf("  (can be undone: %s pipeline rollback %s --to %d)", brand.CLI, h.Branch, r.ID)
		}
		fmt.Printf("#%d  %s  %s, %s%s\n", r.ID, r.Started, r.Mode, r.Status, undo)
		for _, c := range r.Counts {
			wm := ""
			if c.To != "" {
				wm = "; watermark " + c.To
			}
			cmp := ""
			if c.Compared {
				cmp = "; keys compared"
			}
			fmt.Printf("    %-5s %-24s %-11s +%d ~%d -%d =%d%s%s\n", c.Kind, c.Name, c.Mode, c.Inserted, c.Updated, c.Deleted, c.Unchanged, wm, cmp)
			if c.Note != "" {
				fmt.Printf("          %s\n", c.Note)
			}
		}
		for _, t := range r.Tests {
			mark := "PASS"
			if !t.Passed {
				mark = "FAIL"
			}
			fmt.Printf("    [%s] %s\n", mark, t.Name)
		}
		for _, n := range r.Notes {
			fmt.Printf("    note: %s\n", n)
		}
	}
	fmt.Println("\n+ inserted, ~ updated, - deleted, = unchanged")
	if len(h.Watermarks) > 0 {
		fmt.Println("\nNext run reads:")
		for _, w := range h.Watermarks {
			if w.Mode == "cdc" {
				fmt.Printf("  %-24s what changed on the source after %s (its slot)\n", w.Table, orDash(w.From))
				continue
			}
			if w.Mode != "incremental" {
				fmt.Printf("  %-24s every row\n", w.Table)
				continue
			}
			fmt.Printf("  %-24s %s at or after %s (keys last compared %s)\n", w.Table, w.Column, orDash(w.From), lastCompare(w))
		}
	}
}

func pipelineRollback(args []string) {
	if len(args) < 1 || strings.HasPrefix(args[0], "-") {
		pipelineUsage()
	}
	name := args[0]
	var run int64
	if v := optValue(args, "--to"); v != "" {
		n, err := strconv.ParseInt(strings.TrimPrefix(v, "#"), 10, 64)
		if err != nil || n <= 0 {
			must(fmt.Errorf("--to is a run's number, as `%s pipeline runs %s` lists them", brand.CLI, name))
		}
		run = n
	}
	if !hasFlag(args, "--yes") {
		h, err := branch.ReadPipelineHistory(name)
		must(err)
		target := run
		for _, r := range h.Runs {
			if target == 0 && r.Undo {
				target = r.ID
			}
		}
		if target == 0 {
			must(fmt.Errorf("%s has no run that can be undone", name))
		}
		fmt.Printf("This puts %s back as it was before run #%d, undoing that run and every one after it:\n"+
			"their rows, their watermarks and their history. Connections to %s drop while it is done.\n"+
			"The Blackbox's entries for those runs are kept beside its anchors, so they stay provable.\n\n"+
			"Run again with --yes to go ahead.\n", name, target, name)
		return
	}
	res, err := branch.RollbackPipelineRun(name, run)
	must(err)
	detail := fmt.Sprintf("put back as it was before run %d", res.Run)
	if len(res.Anchors) > 0 {
		detail += fmt.Sprintf("; %d anchor(s) set aside in %s", len(res.Anchors), res.KeptIn)
	}
	s := openStore()
	s.Audit(auth.EvPipelineRolledBack, cliActor(), name, "", detail)
	fmt.Printf("%s is as it was before run #%d.\n", name, res.Run)
	if len(res.Anchors) > 0 {
		fmt.Printf("The anchors over the runs undone, and the ledger they prove, are in %s.\n", res.KeptIn)
	}
	if len(res.Snapshot) > 0 {
		fmt.Printf("It can still be rolled back to before run %s.\n", joinInts(res.Snapshot))
	}
}

func orDash(s string) string {
	if s == "" {
		return "the start"
	}
	return s
}

func lastCompare(w branch.PipelineWatermark) string {
	if w.LastCompare == 0 {
		return "never"
	}
	return fmt.Sprintf("in run #%d", w.LastCompare)
}

func joinInts(xs []int64) string {
	s := make([]string, len(xs))
	for i, x := range xs {
		s[i] = "#" + strconv.FormatInt(x, 10)
	}
	return strings.Join(s, ", ")
}
