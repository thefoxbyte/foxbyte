// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// pipelineCDC handles `fox pipeline cdc setup|teardown|status|sweep` (point
// 2.3). Setting up writes to someone's database, so it prints what it would
// run first and acts only with --yes. Teardown, status and the sweep need no
// licence: a setup made under one that has since lapsed must still be
// removable, and must still not fill the source's disk.
func pipelineCDC(args []string) {
	if len(args) == 0 {
		pipelineUsage()
	}
	switch args[0] {
	case "setup":
		pipelineCDCSetup(args[1:])
	case "teardown":
		pipelineCDCTeardown(args[1:])
	case "status":
		pipelineCDCStatus(args[1:], false)
	case "sweep":
		pipelineCDCStatus(args[1:], true)
	default:
		pipelineUsage()
	}
}

func pipelineCDCSetup(args []string) {
	if len(args) < 1 || strings.HasPrefix(args[0], "-") {
		pipelineUsage()
	}
	requireFeature(edition.Pipelines)
	specPath, target := args[0], optValue(args, "--as")
	b, err := os.ReadFile(specPath)
	must(err)
	var spec branch.PipelineSpec
	must(json.Unmarshal(b, &spec))
	must(spec.CheckLoadModes())
	if target == "" {
		target = "pl-" + strings.TrimSuffix(filepath.Base(specPath), filepath.Ext(specPath))
	}
	must(branch.CheckNewName(target))
	maxWAL, maxIdle, err := spec.CDCLimits()
	must(err)
	plan, err := branch.PlanCDC(spec.Source, target, spec.CDCTables())
	must(err)
	if hasFlag(args, "--json") && !hasFlag(args, "--yes") {
		printJSON(plan)
		if len(plan.Problems) > 0 {
			os.Exit(1)
		}
		return
	}
	fmt.Printf("Change data capture for %s, reading %s from the source.\n\n", target, strings.Join(plan.Tables, ", "))
	if len(plan.Problems) > 0 {
		fmt.Println("The source is not ready:")
		for _, p := range plan.Problems {
			fmt.Printf("  - %s\n", p)
		}
		os.Exit(1)
	}
	fmt.Println("On the source, this runs:")
	for _, q := range plan.SQL {
		fmt.Printf("  %s\n", q)
	}
	if plan.Exists {
		fmt.Printf("\nThe slot %s is already there and is kept: reading goes on from where it stands.\n", plan.Slot)
	}
	fmt.Printf("\nA slot keeps the source's WAL until a run reads it. %s drops this one if it keeps more\n"+
		"than %s, or no run reads it for %s; the next run then reads these tables in full.\n"+
		"`%s pipeline cdc teardown %s` removes the slot and the publication.\n",
		brand.Product, branch.HumanSize(maxWAL), maxIdle, brand.CLI, target)
	if !hasFlag(args, "--yes") {
		fmt.Println("\nRun again with --yes to run it.")
		return
	}
	must(branch.ApplyCDC(spec.Source, plan))
	s := openStore()
	must(s.SetCDC(auth.CDCSetup{Branch: target, Slot: plan.Slot, Publication: plan.Publication, Tables: plan.Tables,
		MaxWAL: maxWAL, MaxIdle: maxIdle, CreatedBy: cliActor()}, spec.Source))
	s.Audit(auth.EvPipelineCDCSetup, cliActor(), target, "",
		fmt.Sprintf("publication and slot %s on the source, for %s", plan.Slot, strings.Join(plan.Tables, ", ")))
	if hasFlag(args, "--json") {
		printJSON(plan)
		return
	}
	fmt.Printf("\nDone. The next `%s pipeline run %s --as %s` reads the source in full once, then each run reads only what changed.\n",
		brand.CLI, specPath, target)
}

func pipelineCDCTeardown(args []string) {
	if len(args) < 1 || strings.HasPrefix(args[0], "-") {
		pipelineUsage()
	}
	name := args[0]
	s := openStore()
	c, err := s.CDC(name)
	if errors.Is(err, auth.ErrNoCDC) {
		must(fmt.Errorf("%s has no change data capture set up (`%s pipeline cdc status` lists them)", name, brand.CLI))
	}
	must(err)
	if !hasFlag(args, "--yes") {
		fmt.Printf("This removes %s's change data capture. On the source, this runs:\n", name)
		for _, q := range branch.TeardownCDCSQL(name) {
			fmt.Printf("  %s\n", q)
		}
		fmt.Printf("\nThe branch and its rows stay. A run after this fails on its cdc tables until they are\n" +
			"set up again, or their mode is changed.\n\nRun again with --yes to run it.\n")
		return
	}
	src, err := s.CDCSource(name)
	must(err)
	if err := branch.TeardownCDC(src, name); err != nil {
		// The source may be gone for good: say so, and keep the record unless
		// asked to forget it, so the slot is not forgotten while it still holds WAL.
		if !hasFlag(args, "--forget") {
			must(fmt.Errorf("%v\n\nIf the source is gone for good, --forget removes the setup from %s without reaching it", err, brand.Product))
		}
		fmt.Fprintf(os.Stderr, "warning: the source could not be reached (%v); the setup is forgotten, and a slot left there must be dropped by hand\n", err)
	}
	must(s.DeleteCDC(name))
	s.Audit(auth.EvPipelineCDCTeardown, cliActor(), name, "", fmt.Sprintf("slot and publication %s removed from the source", c.Slot))
	fmt.Printf("%s's change data capture is removed.\n", name)
}

// pipelineCDCStatus prints each setup's slot; with sweep set it also drops
// those past their limits, as the control plane does on its own schedule.
func pipelineCDCStatus(args []string, sweep bool) {
	s := openStore()
	res, err := branch.SweepCDC(s, sweep)
	must(err)
	if hasFlag(args, "--json") {
		if res == nil {
			res = []branch.CDCStatus{}
		}
		printJSON(res)
		return
	}
	if len(res) == 0 {
		fmt.Println("No change data capture is set up.")
		return
	}
	for _, r := range res {
		fmt.Printf("%s  slot %s, tables %s\n", r.Branch, r.CDCSetup.Slot, strings.Join(r.Tables, ", "))
		switch {
		case r.Error != "":
			fmt.Printf("    the source could not be asked: %s\n", r.Error)
		case r.Dropped != "":
			fmt.Printf("    dropped now: %s\n", r.Dropped)
		case !r.Slot.Exists && r.DroppedWhy != "":
			fmt.Printf("    dropped %s: %s; the next run reads its tables in full\n", time.Unix(r.CDCSetup.Dropped, 0).UTC().Format(time.RFC3339), r.DroppedWhy)
		case !r.Slot.Exists:
			fmt.Println("    no slot on the source; the next run makes it and reads its tables in full")
		default:
			fmt.Printf("    keeps %s of the source's WAL (limit %s); read %s ago (limit %s); resumes at %s\n",
				branch.HumanSize(r.Slot.RetainedWAL), branch.HumanSize(r.MaxWAL), r.IdleFor, r.MaxIdle, r.Slot.Confirmed)
		}
		if r.Warning != "" {
			fmt.Printf("    warning: %s\n", r.Warning)
		}
	}
}
