// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// erasureCmd is `fox dpdp erase` (point 11.2, F4): erasing one person's
// personal data. Gate 1 step 1 erases main.
//
//	fox dpdp erase new [--note "…"] [--event account_closed=2025-03-31]   (Enterprise)
//	fox dpdp erase plan <id>                                            (Enterprise)
//	fox dpdp erase apply <id> [--yes] [--branch b]                      (Enterprise)
//	fox dpdp erase rewrite <id> [--branch b] [--table schema.table]     (Enterprise)
//	fox dpdp erase status <id> [--json]
//	fox dpdp erase withdraw <id>                                        (Enterprise)
//	fox dpdp erase mentions <id> [--decided "what was done"]             (Enterprise to record)
//	fox dpdp erase list [--json]
//	fox dpdp erase show <id> [--json]
//
// The values the person is known by are read from the terminal, or from
// standard input, one a line ("email:asha@example.com", or the value alone to
// be recognised by its shape), never from the command line, where the shell's
// history and the process list would keep them. A request keeps none of them:
// applying asks for them again.
func erasureCmd(args []string) {
	// The host's exports folder, as a host listed it for the VM (F4 step 5):
	// kept for every request to read, and taken out of the arguments.
	args = takeHostExports(args)
	ps := positionals(args, "--decided", "--note", "--event", "--table", "--branch", "--reason", "--ground", "--request")
	onBranch := optValue(args, "--branch")
	if onBranch == "main" {
		onBranch = ""
	}
	sub := ""
	if len(ps) > 0 {
		sub = ps[0]
	}
	id := func() int64 {
		if len(ps) < 2 {
			fmt.Fprintf(os.Stderr, "usage: %s dpdp erase %s <request>\n", brand.CLI, sub)
			os.Exit(2)
		}
		n, err := strconv.ParseInt(strings.TrimPrefix(ps[1], "#"), 10, 64)
		if err != nil || n <= 0 {
			fmt.Fprintf(os.Stderr, "%q is not a request's number\n", ps[1])
			os.Exit(2)
		}
		return n
	}
	switch sub {
	case "new":
		requirePrivacy()
		events := map[string]string{}
		for _, e := range optValues(args, "--event") {
			k, v, ok := strings.Cut(e, "=")
			if !ok {
				die(fmt.Errorf("--event is event=YYYY-MM-DD, such as account_closed=2025-03-31, not %q", e))
			}
			events[strings.ReplaceAll(strings.TrimSpace(k), "-", "_")] = strings.TrimSpace(v)
		}
		values := readErasureValues("The values the person is known by")
		s := openStore()
		defer s.Close()
		var v branch.ErasureView
		note, err := branch.ForRights(s, rightsFlag(args), "erasure", values, cliActor(), func() (string, string, error) {
			var err error
			v, err = branch.NewErasureWithGround(s, values, events, optValue(args, "--note"), optValue(args, "--ground"), cliActor())
			return strconv.FormatInt(v.ID, 10), fmt.Sprintf("erasure request #%d planned: %s", v.ID, v.Plan.Summary()), err
		})
		must(err)
		rightsNote(note)
		s.Audit(auth.EvErasurePlanned, cliActor(), v.Branch, "", fmt.Sprintf("request #%d: %s", v.ID, v.Plan.Summary()))
		printErasureOr(args, v)
		if !hasFlag(args, "--json") {
			next(v)
		}
	case "plan":
		requirePrivacy()
		n := id()
		values := readErasureValues(fmt.Sprintf("The values request #%d was made for", n))
		s := openStore()
		defer s.Close()
		v, err := branch.ReplanErasure(s, n, values, cliActor())
		must(err)
		s.Audit(auth.EvErasurePlanned, cliActor(), v.Branch, "", fmt.Sprintf("request #%d planned again: %s", v.ID, v.Plan.Summary()))
		printErasureOr(args, v)
		if !hasFlag(args, "--json") {
			next(v)
		}
	case "apply":
		requirePrivacy()
		n := id()
		s := openStore()
		defer s.Close()
		cur, err := branch.GetErasure(s, n)
		must(err)
		where := cur.Branch + " and every branch"
		if onBranch != "" {
			where = onBranch
		}
		if !hasFlag(args, "--yes") {
			if !isTerminal(os.Stdin) {
				die(fmt.Errorf("applying erases %s's rows for good; say --yes to apply without being asked", where))
			}
			printErasure(os.Stdout, cur)
		}
		values := readErasureValues(fmt.Sprintf("The values request #%d was made for, again", n))
		if !hasFlag(args, "--yes") {
			fmt.Printf("Apply request #%d to %s? It cannot be undone. Type the request's number to apply: ", n, where)
			line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			if strings.TrimPrefix(strings.TrimSpace(line), "#") != strconv.FormatInt(n, 10) {
				fmt.Println("Not applied.")
				return
			}
		}
		if onBranch != "" {
			v, err := branch.ApplyErasureBranch(s, n, onBranch, values, cliActor())
			if err == nil || errors.Is(err, branch.ErrErasurePlanChanged) {
				auditBranches(s, v, onBranch) // what this apply did; a refusal did nothing
			}
			if errors.Is(err, branch.ErrErasurePlanChanged) {
				printErasureBranch(os.Stdout, v, onBranch)
				die(fmt.Errorf("nothing was applied to %s: %w. Review its plan above, then apply again", onBranch, err))
			}
			must(err)
			printErasureOr(args, v)
			return
		}
		v, err := branch.ApplyErasure(s, n, values, cliActor())
		if errors.Is(err, branch.ErrErasurePlanChanged) {
			s.Audit(auth.EvErasurePlanned, cliActor(), v.Branch, "", fmt.Sprintf("request #%d planned again at apply: %s", v.ID, v.Plan.Summary()))
			printErasure(os.Stdout, v)
			die(fmt.Errorf("nothing was applied: %w. Review the plan above, then apply again", err))
		}
		must(err)
		s.Audit(auth.EvErasureApplied, cliActor(), v.Branch, "", appliedSummary(v))
		auditBranches(s, v, "")
		printErasureOr(args, v)
	case "rewrite":
		requirePrivacy()
		n := id()
		s := openStore()
		defer s.Close()
		var only []string
		for _, t := range optValues(args, "--table") {
			if !strings.Contains(t, ".") {
				t = "public." + t
			}
			only = append(only, t)
		}
		v, err := branch.RewriteErasureOn(s, n, onBranch, only, cliActor())
		must(err)
		s.Audit(auth.EvErasureRewritten, cliActor(), v.Branch, "", fmt.Sprintf("request #%d: %s", v.ID, rewriteSummary(v)))
		printErasureOr(args, v)
	case "withdraw":
		requirePrivacy()
		n := id()
		s := openStore()
		defer s.Close()
		v, err := branch.WithdrawErasure(s, n, cliActor())
		must(err)
		s.Audit(auth.EvErasureWithdrawn, cliActor(), v.Branch, "", fmt.Sprintf("request #%d withdrawn", v.ID))
		fmt.Printf("request #%d withdrawn; nothing was applied\n", v.ID)
	case "mentions":
		n := id()
		s := openStore()
		defer s.Close()
		if hasFlag(args, "--decided") {
			requirePrivacy()
			v, err := branch.DecideMentions(s, n, optValue(args, "--decided"), cliActor())
			must(err)
			s.Audit(auth.EvErasureMentions, cliActor(), v.Branch, "", fmt.Sprintf("request #%d: the text that mentions the person decided", v.ID))
			fmt.Printf("request #%d: recorded for every branch\n", v.ID)
			return
		}
		v, err := branch.GetErasure(s, n)
		must(err)
		printRequestMentions(os.Stdout, v)
	case "list":
		s := openStore()
		defer s.Close()
		vs, err := branch.ListErasures(s)
		must(err)
		if hasFlag(args, "--json") {
			printJSON(vs)
			return
		}
		if len(vs) == 0 {
			fmt.Printf("no erasure requests; %s dpdp erase new makes one\n", brand.CLI)
			return
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "#\tSTATE\tBRANCH\tVALUES\tROWS\tMADE\tBY")
		for _, v := range vs {
			rows := strconv.Itoa(v.Plan.Rows)
			if v.Result != nil {
				rows = strconv.Itoa(v.Result.Rows) + " changed"
			}
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n", v.ID, v.State, v.Branch, refText(v.Refs), rows,
				v.Created.Local().Format("2006-01-02 15:04"), v.CreatedBy)
		}
		tw.Flush()
	case "show", "status":
		s := openStore()
		defer s.Close()
		v, err := branch.GetErasure(s, id())
		must(err)
		if onBranch != "" && !hasFlag(args, "--json") {
			printErasureBranch(os.Stdout, v, onBranch)
			return
		}
		if sub == "show" || v.Result == nil {
			printErasureOr(args, v)
			return
		}
		// status reads the outcomes now, and searches the branches again
		// where this edition can (F4 step 5).
		o, rerr := branch.RecheckErasure(s, v)
		if rerr != nil {
			o = branch.ErasureOutcomesFor(s, v)
			o.Notes = append(o.Notes, "The branches were not searched again: "+rerr.Error())
		}
		if hasFlag(args, "--json") {
			printJSON(struct {
				branch.ErasureView
				Outcomes branch.ErasureOutcomes `json:"outcomes"`
			}{v, o})
			return
		}
		printErasure(os.Stdout, v)
		printOutcomes(os.Stdout, o)
	case "evidence":
		s := openStore()
		defer s.Close()
		ev, err := branch.ErasureEvidenceFor(s, id(), branch.ErasureEvidenceOptions{Keys: hasFlag(args, "--keys"), By: cliActor()})
		must(err)
		if hasFlag(args, "--json") {
			printJSON(ev)
			return
		}
		printEvidence(os.Stdout, ev)
	default:
		fmt.Fprintf(os.Stderr, `usage:
  %[1]s dpdp erase new [--note "…"] [--event account_closed=YYYY-MM-DD] [--ground 17a…17f] [--request <id>]   make a request, and show its plan
        (--ground: the GDPR's Article 17(1) ground, asked of an install that follows it)
  %[1]s dpdp erase plan <request>                                      plan it again
  %[1]s dpdp erase apply <request> [--yes]                             apply it to main and every branch
  %[1]s dpdp erase apply <request> --branch <b> [--yes]                apply it to a branch it skipped
  %[1]s dpdp erase rewrite <request> [--branch b] [--table schema.table]   rewrite the tables left for later
  %[1]s dpdp erase status <request> [--branch b] [--json]              the branches, the outcomes and "clears on", searched again
  %[1]s dpdp erase evidence <request> [--keys] [--json]                the evidence for an auditor (--keys adds the row keys)
  %[1]s dpdp erase mentions <request> [--decided "what was done"]      the rows whose text mentions the person, and what was done about them
  %[1]s dpdp erase withdraw <request>                                  close a request without applying it
  %[1]s dpdp erase list [--json]
  %[1]s dpdp erase show <request> [--json]

The values are read from the terminal or standard input, one a line, as
category:value (email:asha@example.com, mobile:98765 43210) or the value alone.
A request keeps only each value's last four characters, so plan and apply ask
for them again.
`, brand.CLI)
		os.Exit(2)
	}
}

// optValues is every value given for a flag that may be repeated.
func optValues(args []string, flag string) []string {
	var out []string
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag {
			out = append(out, args[i+1])
		}
	}
	return out
}

func die(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

// readErasureValues reads the person's values, one a line, until a blank
// line or the end of input.
func readErasureValues(prompt string) []branch.ErasureValue {
	term := isTerminal(os.Stdin)
	if term {
		fmt.Printf("%s, one a line (category:value, or the value alone); a blank line ends them:\n", prompt)
	}
	in := bufio.NewReader(io.LimitReader(os.Stdin, 64<<10))
	var out []branch.ErasureValue
	for {
		if term {
			fmt.Print("  > ")
		}
		line, err := in.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			if term || err != nil {
				break
			}
			continue
		}
		out = append(out, branch.ParseErasureValue(line))
		if err != nil {
			break
		}
		if len(out) > 50 {
			die(fmt.Errorf("at most 50 values a request"))
		}
	}
	if len(out) == 0 {
		die(fmt.Errorf("no values were given: give them one a line on standard input"))
	}
	return out
}

func printErasureOr(args []string, v branch.ErasureView) {
	if hasFlag(args, "--json") {
		printJSON(v)
		return
	}
	printErasure(os.Stdout, v)
}

func next(v branch.ErasureView) {
	if v.Plan.Blocked {
		fmt.Printf("\nThe plan cannot be applied until the problems above are dealt with; then %s dpdp erase plan %d.\n", brand.CLI, v.ID)
		return
	}
	fmt.Printf("\nNothing has been changed. To apply it (you will be asked for the values again):\n  %s dpdp erase apply %d\n", brand.CLI, v.ID)
}

func refText(rs []branch.ErasureRef) string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.String()
	}
	return strings.Join(out, "; ")
}

func appliedSummary(v branch.ErasureView) string {
	if v.Result == nil {
		return fmt.Sprintf("request #%d applied", v.ID)
	}
	return fmt.Sprintf("request #%d applied: %d row(s) changed in %d table(s); %s", v.ID, v.Result.Rows, len(v.Result.Tables), rewriteSummary(v))
}

func rewriteSummary(v branch.ErasureView) string {
	if v.Result == nil {
		return "not applied"
	}
	done := 0
	for _, w := range v.Result.Rewrites {
		if w.State == branch.RewriteDone {
			done++
		}
	}
	return fmt.Sprintf("%d of %d table(s) rewritten", done, len(v.Result.Rewrites))
}

var erasureActText = map[string]string{
	branch.ErasureActClear:    "CLEAR",
	branch.ErasureActDelete:   "DELETE",
	branch.ErasureActCascade:  "DELETED WITH IT",
	branch.ErasureActSetNull:  "REFERENCE CLEARED",
	branch.ErasureActKeep:     "LEFT AS IS",
	branch.ErasureActKeptLaw:  "KEPT (LAW)",
	branch.ErasureActReferral: "REFERS TO IT",
}

// auditBranches records each branch's outcome in the security log: applied
// with its count, or skipped and why. Only the one named, when one is.
func auditBranches(s *auth.Store, v branch.ErasureView, only string) {
	for _, b := range v.Branches {
		if only != "" && b.Branch != only {
			continue
		}
		switch b.State {
		case branch.BranchApplied:
			rows := 0
			if b.Result != nil {
				rows = b.Result.Rows
			}
			s.Audit(auth.EvErasureBranch, cliActor(), b.Branch, "", fmt.Sprintf("request #%d on %s: applied, %d row(s) changed", v.ID, b.Branch, rows))
		case branch.BranchSkipped:
			s.Audit(auth.EvErasureBranch, cliActor(), b.Branch, "", fmt.Sprintf("request #%d on %s: skipped", v.ID, b.Branch))
		}
	}
}

var branchStateText = map[string]string{
	branch.BranchPlanned: "PLANNED",
	branch.BranchApplied: "APPLIED",
	branch.BranchSkipped: "SKIPPED",
	branch.BranchListed:  "NOT ERASED",
	branch.BranchGone:    "DELETED",
}

// printBranches is a request's branches: each one's state, the branches made
// before the erasure to remake or delete, and those past the maximum age.
func printBranches(w io.Writer, v branch.ErasureView) {
	if len(v.Branches) > 0 {
		fmt.Fprintf(w, "\nBranches (%d):\n", len(v.Branches))
		tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
		for _, b := range v.Branches {
			what := ""
			switch {
			case b.State == branch.BranchApplied && b.Result != nil:
				what = fmt.Sprintf("%d row(s) changed", b.Result.Rows)
				if n := b.Result.RewritesPending(); n > 0 {
					what += fmt.Sprintf("; %d table(s) still to rewrite (%s dpdp erase rewrite %d --branch %s)", n, brand.CLI, v.ID, b.Branch)
				}
			case b.State == branch.BranchPlanned && b.Plan != nil:
				what = fmt.Sprintf("%d row(s) hold a value; %d change", b.Plan.Matched, b.Plan.Rows)
				if b.Plan.Blocked {
					what += "; PROBLEM: " + firstPlanProblem(*b.Plan)
				}
			default:
				what = b.Why
			}
			if b.Masked {
				what = "masked; " + what
			}
			if b.Done != "" {
				what += fmt.Sprintf(" (%s by %s)", b.Done, b.DoneBy)
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\n", b.Branch, branchStateText[b.State], what)
		}
		tw.Flush()
		if v.State == auth.ErasureApplied {
			for _, b := range v.Branches {
				if b.State == branch.BranchSkipped && b.Done == "" {
					fmt.Fprintf(w, "  apply to %s on its own: %s dpdp erase apply %d --branch %s\n", b.Branch, brand.CLI, v.ID, b.Branch)
				}
			}
		}
	}
	if len(v.MadeBefore) > 0 {
		fmt.Fprintf(w, "\nBranches made before the erasure (%d): the person remains in their files until each is remade or deleted:\n", len(v.MadeBefore))
		for _, m := range v.MadeBefore {
			owner := ""
			if m.Owner != "" {
				owner = ", owned by " + m.Owner
			}
			fmt.Fprintf(w, "  %s (from %s%s): %s\n    remake: %s branch reset %s --from %s   or delete: %s branch delete %s\n",
				m.Branch, m.Parent, owner, m.Why, brand.CLI, m.Branch, m.Parent, brand.CLI, m.Branch)
		}
	} else if v.State == auth.ErasureApplied {
		fmt.Fprintln(w, "\nNo branch made before the erasure is left.")
	}
	if len(v.Old) > 0 {
		fmt.Fprintf(w, "\nBranches older than %s (%d): an erasure cannot finish while one holds the person:\n", brand.EnvName(branch.EnvBranchMaxAge), len(v.Old))
		for _, o := range v.Old {
			held := "not running: personal data not checked"
			if o.Personal != nil {
				held = "no confirmed personal data"
				if *o.Personal {
					held = "holds confirmed personal data"
				}
			}
			fmt.Fprintf(w, "  %s: made %s, %d day(s) ago; %s\n", o.Branch, o.Made.Local().Format("2006-01-02"), o.Days, held)
		}
	}
}

func firstPlanProblem(p branch.ErasurePlan) string {
	for _, t := range p.Tables {
		if len(t.Problems) > 0 {
			return t.Schema + "." + t.Table + ": " + t.Problems[0]
		}
	}
	return "a table has a problem"
}

// printErasureBranch prints one branch's plan and result.
func printErasureBranch(w io.Writer, v branch.ErasureView, name string) {
	for _, b := range v.Branches {
		if b.Branch != name {
			continue
		}
		fmt.Fprintf(w, "Erasure request #%d on %s: %s", v.ID, name, branchStateText[b.State])
		if b.Why != "" {
			fmt.Fprintf(w, " (%s)", b.Why)
		}
		fmt.Fprintln(w)
		if b.Plan != nil {
			bv := v
			bv.Branch, bv.Plan, bv.Result, bv.Branches, bv.MadeBefore, bv.Old = name, *b.Plan, b.Result, nil, nil, nil
			printPlan(w, bv)
		}
		return
	}
	fmt.Fprintf(w, "request #%d has no part on %s\n", v.ID, name)
}

// printErasure prints a request: what it is for, its plan table by table,
// and, once applied, what it did.
func printErasure(w io.Writer, v branch.ErasureView) {
	fmt.Fprintf(w, "Erasure request #%d on %s: %s\n", v.ID, v.Branch, v.State)
	if v.State == auth.ErasureApplied {
		if n := v.BranchesLeft(); n > 0 {
			fmt.Fprintf(w, "  applied on main, %d branch(es) left\n", n)
		}
	}
	if len(v.Plan.Scope) > 0 {
		// A consent's withdrawal (A3): the tables resting on that consent alone.
		fmt.Fprintf(w, "  for a consent withdrawn: only %s\n", strings.Join(v.Plan.Scope, ", "))
	}
	printPlan(w, v)
	printBranches(w, v)
	printRestores(w, v)
}

// printRestores lists the restores past the request an admin decided, and
// how applying it again to each copy went (F4 step 4).
func printRestores(w io.Writer, v branch.ErasureView) {
	if len(v.Restores) == 0 {
		return
	}
	fmt.Fprintf(w, "\nRestores past it (%d), each applied the erasure again before it opened:\n", len(v.Restores))
	for _, r := range v.Restores {
		fmt.Fprintf(w, "  %s  %s of %s from %s into %s, by %s: %q\n", r.At.Local().Format("2006-01-02 15:04"), r.Door, r.Source, r.Point, r.Target, r.By, r.Reason)
		switch r.State {
		case auth.RestoreDone:
			var d branch.ReapplyDone
			_ = json.Unmarshal([]byte(r.Detail), &d)
			fmt.Fprintf(w, "    applied again: %d row(s) changed, by %s's row keys", d.Result.Rows, d.Keys)
			if d.Result.Blackbox != nil {
				fmt.Fprintf(w, "; %d Blackbox entr(ies) redacted, %d original(s) deleted", d.Result.Blackbox.Redacted, d.Result.Blackbox.Originals)
			}
			fmt.Fprintln(w)
			for _, n := range d.Notes {
				fmt.Fprintf(w, "    note: %s\n", n)
			}
		case auth.RestoreFailed:
			fmt.Fprintf(w, "    FAILED: %s\n", r.Error)
		default:
			fmt.Fprintln(w, "    being applied again")
		}
	}
}

// printPlan is a request's plan on one branch, and what applying did there.
func printPlan(w io.Writer, v branch.ErasureView) {
	p := v.Plan
	fmt.Fprintf(w, "  for: %s\n", refText(v.Refs))
	if v.Note != "" {
		fmt.Fprintf(w, "  note: %s\n", v.Note)
	}
	fmt.Fprintf(w, "  made by %s at %s; planned by %s at %s\n", v.CreatedBy, v.Created.Local().Format("2006-01-02 15:04"),
		v.PlannedBy, v.Planned.Local().Format("2006-01-02 15:04"))
	fmt.Fprintf(w, "\nPlan: %d row(s) hold a value; %d row(s) change. %d confirmed place(s) searched.\n", p.Matched, p.Rows, p.Searched)
	if b := p.Blackbox; b != nil {
		fmt.Fprintf(w, "  Blackbox: %d data change(s) hold a value, to be redacted with a seal; %d schema change(s) hold one, kept as they are and flagged; %d original text(s) beside the chain, to be deleted\n",
			b.Redact, b.Flagged, b.Originals)
	}
	if c := p.Copies; c != nil {
		fmt.Fprintf(w, "  Beside the branches: %d query history entr(ies) to delete (every actor's); %d audit log text(s) to remove; %d decided change request(s) to rewrite; %d vault record(s) of the Aadhaar number to delete\n",
			c.History, c.Forensic, c.Requests, c.Vault)
		for _, q := range c.Saved {
			fmt.Fprintf(w, "    saved query %q of %s holds a value: kept, for its owner to delete\n", q.Name, q.Owner)
		}
		if len(c.OpenRequests) > 0 {
			ids := make([]string, len(c.OpenRequests))
			for i, id := range c.OpenRequests {
				ids[i] = "#" + strconv.FormatInt(id, 10)
			}
			fmt.Fprintf(w, "    open change request(s) holding a value, left as they are until decided: %s\n", strings.Join(ids, ", "))
		}
		if c.RawAudit > 0 && c.RawUntil != nil {
			fmt.Fprintf(w, "    %d raw audit file(s) not yet collected may hold one; they go by %s\n", c.RawAudit, c.RawUntil.Local().Format("2006-01-02 15:04"))
		}
		for _, n := range c.Notes {
			fmt.Fprintf(w, "    note: %s\n", n)
		}
	}
	for _, t := range p.Tables {
		fmt.Fprintf(w, "\n  %s.%s: %s %d row(s)  (%s)\n", t.Schema, t.Table, erasureActText[t.Action], t.Rows, t.Why)
		switch {
		case t.Entry != nil:
			fmt.Fprintf(w, "    entry: on erasure %s; kept %s\n", erasureText(*t.Entry), t.Entry.Keep)
		case t.Default:
			fmt.Fprintln(w, "    no inventory entry: cleared, the default")
		}
		for _, c := range t.Columns {
			where := c.Column
			if c.Path != "" {
				where += " at " + c.Path
			}
			fmt.Fprintf(w, "    %s (%s) → %s\n", where, strings.Join(c.Categories, ", "), c.To)
		}
		for _, x := range t.Exceptions {
			fmt.Fprintf(w, "    kept: %s\n", x.Text)
		}
		switch t.Rewrite {
		case "apply":
			fmt.Fprintf(w, "    rewritten in the files with the apply (%s)\n", humanSize(t.Size))
		case "later":
			fmt.Fprintf(w, "    rewritten later: %s\n", t.RewriteWhy)
		}
		for _, n := range t.Notes {
			fmt.Fprintf(w, "    note: %s\n", n)
		}
		for _, pr := range t.Problems {
			fmt.Fprintf(w, "    PROBLEM: %s\n", pr)
		}
	}
	if len(p.Tables) == 0 {
		fmt.Fprintln(w, "\n  No row holds any of the values in a confirmed place.")
	}
	printMentions(w, p.Mentions, "they are left as they are, for a person to decide")
	if r := v.Result; r != nil {
		fmt.Fprintf(w, "\nApplied at %s by %s: %d row(s) changed", r.Applied.Local().Format("2006-01-02 15:04"), r.By, r.Rows)
		if r.Verified {
			fmt.Fprint(w, "; a search afterwards found none of the values where they were erased")
		}
		fmt.Fprintln(w, ".")
		for _, d := range r.Tables {
			fmt.Fprintf(w, "  %s.%s: %s %d row(s)\n", d.Schema, d.Table, erasureActText[d.Action], d.Rows)
		}
		if r.Vacuumed != nil {
			fmt.Fprintf(w, "  vacuumed %s: removed from live queries\n", r.Vacuumed.Local().Format("2006-01-02 15:04"))
		}
		for _, rw := range r.Rewrites {
			switch rw.State {
			case branch.RewriteDone:
				fmt.Fprintf(w, "  %s.%s rewritten in the files at %s\n", rw.Schema, rw.Table, rw.At.Local().Format("2006-01-02 15:04"))
			case branch.RewriteFailed:
				fmt.Fprintf(w, "  %s.%s NOT rewritten: %s (%s dpdp erase rewrite %d)\n", rw.Schema, rw.Table, rw.Error, brand.CLI, v.ID)
			default:
				fmt.Fprintf(w, "  %s.%s not rewritten yet: %s (%s dpdp erase rewrite %d)\n", rw.Schema, rw.Table, rw.Why, brand.CLI, v.ID)
			}
		}
		if r.Statistics != nil {
			fmt.Fprintf(w, "  statistics rewritten and the WAL switched out at %s\n", r.Statistics.Local().Format("2006-01-02 15:04"))
		}
		if b := r.Blackbox; b != nil {
			fmt.Fprintf(w, "  Blackbox: %d entr(ies) redacted with a seal", b.Redacted)
			if b.Entry > 0 {
				fmt.Fprintf(w, " (recorded as entry %d)", b.Entry)
			}
			fmt.Fprintf(w, "; %d original text(s) deleted\n", b.Originals)
			if r.AadhaarPlaces > 0 {
				fmt.Fprintf(w, "  %d Aadhaar exposure report place(s) in the rows erased removed\n", r.AadhaarPlaces)
			}
			if len(b.Flagged) > 0 {
				ids := make([]string, len(b.Flagged))
				for i, id := range b.Flagged {
					ids[i] = strconv.FormatInt(id, 10)
				}
				fmt.Fprintf(w, "  Blackbox entries holding a value and kept, being schema changes (replayed as written): %s\n", strings.Join(ids, ", "))
			}
		}
		if c := r.Copies; c != nil {
			fmt.Fprintf(w, "  beside the branches: %d query history entr(ies) deleted; %d audit log text(s) removed; %d change request(s) rewritten; %d vault record(s) deleted",
				c.History, c.Forensic, c.Requests, c.Vault)
			if c.VaultKept > 0 {
				fmt.Fprintf(w, ", %d kept by law", c.VaultKept)
			}
			fmt.Fprintf(w, "; %d Aadhaar log report place(s) removed\n", c.LogPlaces)
			for _, n := range c.Notes {
				fmt.Fprintf(w, "  note: %s\n", n)
			}
		}
		for _, n := range r.Notes {
			fmt.Fprintf(w, "  note: %s\n", n)
		}
	}
	fmt.Fprintln(w, "\nWhat this cannot claim:")
	for _, l := range p.Limits {
		fmt.Fprintf(w, "  - %s\n", l)
	}
	fmt.Fprintf(w, "  - %s\n", p.Review)

}

// printMentions lists the rows whose text mentions the person, by key.
func printMentions(w io.Writer, ms []branch.ErasureMention, then string) {
	if len(ms) == 0 {
		return
	}
	fmt.Fprintf(w, "\nOther rows whose text mentions them; %s:\n", then)
	for _, m := range ms {
		if m.Note != "" {
			fmt.Fprintf(w, "  %s: %s\n", m.Where(), m.Note)
			continue
		}
		fmt.Fprintf(w, "  %s: %d row(s)", m.Where(), m.Rows)
		if len(m.Keys) > 0 {
			ks := make([]string, len(m.Keys))
			for i, k := range m.Keys {
				ks[i] = string(k)
			}
			fmt.Fprintf(w, ", %s %s", strings.Join(m.KeyColumns, ", "), strings.Join(ks, " "))
			if m.Rows > len(m.Keys) {
				fmt.Fprintf(w, " and %d more", m.Rows-len(m.Keys))
			}
		}
		fmt.Fprintln(w)
		if len(m.Rebuild) > 0 {
			fmt.Fprintf(w, "    edited, build these again from it: %s\n", strings.Join(m.Rebuild, ", "))
		}
	}
}

// printRequestMentions is a request's text on every branch: as applied, or
// as planned while it is not.
func printRequestMentions(w io.Writer, v branch.ErasureView) {
	any := false
	one := func(name string, p *branch.ErasurePlan, r *branch.ErasureResult) {
		var ms []branch.ErasureMention
		switch {
		case r != nil:
			ms = r.Mentions
		case p != nil:
			ms = p.Mentions
		}
		if len(ms) > 0 {
			any = true
			fmt.Fprintf(w, "On %s:", name)
			printMentions(w, ms, "they are left as they are, for a person to decide")
		}
	}
	one(v.Branch, &v.Plan, v.Result)
	for _, b := range v.Branches {
		one(b.Branch, b.Plan, b.Result)
	}
	if !any {
		fmt.Fprintf(w, "request #%d: no confirmed free text mentions the person in a row that is not theirs\n", v.ID)
		return
	}
	if v.Result != nil && v.Result.Decided != nil {
		d := v.Result.Decided
		fmt.Fprintf(w, "Decided by %s at %s: %s\n", d.By, d.At.Local().Format("2006-01-02 15:04"), d.Note)
	} else if v.Result != nil {
		fmt.Fprintf(w, "Edit or keep each, then record it: %s dpdp erase mentions %d --decided \"what was done\"\n", brand.CLI, v.ID)
	}
}

func humanSize(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%d kB", n/1024)
}

// takeHostExports keeps the listing a host passed with --host-exports (base64
// JSON, which no forwarder's quoting changes) and returns the arguments
// without it.
func takeHostExports(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		if args[i] == "--host-exports" && i+1 < len(args) {
			if raw, err := base64.StdEncoding.DecodeString(args[i+1]); err == nil {
				if err := branch.SaveHostExports(string(raw)); err != nil {
					fmt.Fprintln(os.Stderr, "warning:", err)
				}
			}
			i++
			continue
		}
		out = append(out, args[i])
	}
	return out
}

// printOutcomes is a request's outcomes, its one date, and what FoxByte
// cannot reach (F4 step 5).
func printOutcomes(w io.Writer, o branch.ErasureOutcomes) {
	fmt.Fprintf(w, "\nOutcomes, read at %s:\n", o.Checked.Local().Format("2006-01-02 15:04"))
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, x := range o.Outcomes {
		if x.Key == branch.OutcomeOutside {
			continue
		}
		when := ""
		if x.Date != nil {
			when = x.Date.Local().Format("2006-01-02 15:04")
			if x.Estimated {
				when = "about " + x.Date.Local().Format("2006-01-02")
			}
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\n", x.Name, strings.ToUpper(x.State), when)
	}
	tw.Flush()
	for _, x := range o.Outcomes {
		if x.Why != "" && x.State != branch.StateMet {
			fmt.Fprintf(w, "  %s: %s\n", x.Name, x.Why)
		}
	}
	switch {
	case o.ClearsOn != nil:
		fmt.Fprintf(w, "\nClears on: %s\n", o.ClearsOn.Local().Format("2006-01-02"))
	case len(o.Never) > 0:
		fmt.Fprintf(w, "\nClears on: never, while:\n")
		for _, n := range o.Never {
			fmt.Fprintf(w, "  - %s\n", n)
		}
	default:
		fmt.Fprintf(w, "\nClears on: not known yet:\n")
		for _, n := range o.Unknown {
			fmt.Fprintf(w, "  - %s\n", n)
		}
	}
	if len(o.Outside) > 0 {
		fmt.Fprintf(w, "\nOutside FoxByte's reach (%d), listed, never reached:\n", len(o.Outside))
		for _, c := range o.Outside {
			mark := "-"
			if c.Warn {
				mark = "!"
			}
			when := ""
			if c.At != nil {
				when = c.At.Local().Format("2006-01-02 15:04") + "  "
			}
			fmt.Fprintf(w, "  %s %s%s\n", mark, when, c.What)
		}
	}
	for _, n := range o.Notes {
		fmt.Fprintf(w, "note: %s\n", n)
	}
}

// printEvidence is the evidence as a person reads it.
func printEvidence(w io.Writer, ev *branch.ErasureEvidence) {
	fmt.Fprintf(w, "Erasure evidence (%s), request #%d on %s, %s\n", ev.Format, ev.Request.ID, ev.Request.Branch, ev.Request.State)
	fmt.Fprintf(w, "  made %s by %s; generated %s by %s; %s %s, %s edition\n",
		ev.Request.Created.Local().Format("2006-01-02 15:04"), ev.Request.CreatedBy, ev.Generated, ev.By, ev.Product, ev.Version, ev.Edition)
	fmt.Fprintf(w, "  for: %s\n", refText(ev.Request.Values))
	if ev.Request.Note != "" {
		fmt.Fprintf(w, "  note: %s\n", ev.Request.Note)
	}
	fmt.Fprintln(w, "\nBranches:")
	for _, b := range ev.Branches {
		when := ""
		if b.Applied != nil {
			when = " at " + b.Applied.Local().Format("2006-01-02 15:04")
		}
		fmt.Fprintf(w, "  %s: %s%s, %d row(s)\n", b.Branch, b.State, when, b.Rows)
		for _, t := range b.Tables {
			keys := ""
			if len(t.Keys) > 0 {
				ks := make([]string, len(t.Keys))
				for i, k := range t.Keys {
					ks[i] = string(k)
				}
				keys = "; keys " + strings.Join(ks, " ")
			}
			fmt.Fprintf(w, "    %s.%s: %s %d row(s)%s\n", t.Schema, t.Table, t.Action, t.Rows, keys)
		}
		for _, m := range b.Mentions {
			if m.Note != "" {
				fmt.Fprintf(w, "    %s: text %s\n", m.Where(), m.Note)
				continue
			}
			fmt.Fprintf(w, "    %s: %d row(s) of text mention the person, left for a person to decide\n", m.Where(), m.Rows)
		}
		if b.Why != "" {
			fmt.Fprintf(w, "    %s\n", b.Why)
		}
	}
	printOutcomes(w, ev.Outcomes)
	if len(ev.Restores) > 0 {
		fmt.Fprintf(w, "\nRestores past it: %d (each applied the erasure again before it opened)\n", len(ev.Restores))
	}
	if !ev.Keys {
		fmt.Fprintf(w, "\nRow keys are not in this evidence; an admin adds them with --keys.\n")
	}
	fmt.Fprintln(w, "\nLimits:")
	for _, l := range ev.Limits {
		fmt.Fprintf(w, "  - %s\n", l)
	}
}
