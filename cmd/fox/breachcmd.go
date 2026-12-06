// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/access"
	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// The breach register (point 16.5):
//
//	fox privacy breach open --title "…" [--aware <time>|now] [--place schema.table]… [--nature] [--subjects N] [--records N] [--consequences] [--measures]
//	fox privacy breach [list] | show <id> [--json]
//	fox privacy breach update <id> [--authority-told <time>|now] [--authority-ref "…"] [--board-intimated <time>|now] [--board-report <time>|now]
//	                               [--people-told yes|no] [--people-why "…"] [--place …]… [--subjects N] [--records N] [--nature] [--consequences] [--measures]
//	fox privacy breach close <id> --reason "…"
//	fox privacy breach reads <id> [--branch b] [--from <time>] [--to <time>]
//	fox privacy breach draft <id> [--for dpdp-people|dpdp-board|dpdp-report|gdpr-authority|gdpr-people] [--json]
//	fox privacy breach notify <https://…> | notify off
//	fox privacy security [--json]          the GDPR's Article 32 view of the safeguards evidence
func breachCmd(args []string) {
	valueFlags := []string{"--title", "--aware", "--place", "--nature", "--subjects", "--records", "--consequences", "--measures",
		"--authority-told", "--authority-ref", "--board-intimated", "--board-report", "--people-told", "--people-why", "--reason",
		"--branch", "--from", "--to", "--for"}
	ps := positionals(args, valueFlags...)
	sub := "list"
	if len(ps) > 0 {
		sub = ps[0]
	}
	st := openStore()
	defer st.Close()
	audit := func(kind, detail string) { st.Audit(kind, cliActor(), "", "", detail) }
	at := func(flag string) *time.Time {
		v := strings.TrimSpace(optValue(args, flag))
		if v == "" {
			return nil
		}
		if v == "now" {
			t := time.Now().UTC()
			return &t
		}
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			must(fmt.Errorf("%s is a time such as 2026-12-01T09:30:00Z, or now, not %q", flag, v))
		}
		return &t
	}
	num := func(flag string) *int {
		v := strings.TrimSpace(optValue(args, flag))
		if v == "" {
			return nil
		}
		n, err := strconv.Atoi(v)
		must(err)
		return &n
	}
	text := func(flag string) *string {
		if !hasFlag(args, flag) {
			return nil
		}
		v := optValue(args, flag)
		return &v
	}
	id := func() int64 {
		if len(ps) < 2 {
			must(fmt.Errorf("name the breach: %s privacy breach %s <id>", brand.CLI, sub))
		}
		n, err := strconv.ParseInt(ps[1], 10, 64)
		must(err)
		return n
	}
	show := func(v branch.BreachView) {
		fmt.Printf("#%d %s (%s): aware %s, opened by %s\n", v.ID, v.Title, v.State, v.AwareAt.Format(time.RFC3339), v.OpenedBy)
		if len(v.Places) > 0 {
			fmt.Printf("  places: %s\n", strings.Join(v.Places, ", "))
		}
		if v.Subjects > 0 || v.Records > 0 {
			fmt.Printf("  about %d people, %d records\n", v.Subjects, v.Records)
		}
		for _, kv := range [][2]string{{"nature", v.Nature}, {"likely consequences", v.Consequences}, {"measures", v.Measures},
			{"the authority's reference", v.AuthorityRef}, {"why people were not told", v.PeopleWhy}} {
			if kv[1] != "" {
				fmt.Printf("  %s: %s\n", kv[0], kv[1])
			}
		}
		for _, c := range v.Clocks {
			line := fmt.Sprintf("  [%s] %s: %s", c.State, c.Law, c.What)
			if c.Left != "" {
				line += " — " + c.Left
			}
			if c.Done != nil && c.Due != nil {
				line += " — done " + c.Done.Format(time.RFC3339)
			}
			fmt.Println(line)
		}
		if v.ClosedAt != nil {
			fmt.Printf("  closed by %s: %s\n", v.ClosedBy, v.ClosedWhy)
		}
	}
	switch sub {
	case "open":
		o := branch.BreachOpen{Title: optValue(args, "--title"), Nature: optValue(args, "--nature"), Consequences: optValue(args, "--consequences"),
			Measures: optValue(args, "--measures"), Places: optValues(args, "--place")}
		if t := at("--aware"); t != nil {
			o.AwareAt = *t
		}
		if n := num("--subjects"); n != nil {
			o.Subjects = *n
		}
		if n := num("--records"); n != nil {
			o.Records = *n
		}
		v, err := branch.OpenBreach(st, o, cliActor())
		must(err)
		audit(auth.EvBreachOpen, fmt.Sprintf("#%d %s: aware %s", v.ID, v.Title, v.AwareAt.Format(time.RFC3339)))
		show(v)
	case "list":
		vs, err := branch.Breaches(st)
		must(err)
		if hasFlag(args, "--json") {
			printJSON(vs)
			return
		}
		if len(vs) == 0 {
			fmt.Println("no breach is recorded")
			return
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tSTATE\tAWARE\tTITLE\tCLOCKS")
		for _, v := range vs {
			var cs []string
			for _, c := range v.Clocks {
				cs = append(cs, c.ID+":"+c.State)
			}
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\n", v.ID, v.State, v.AwareAt.Format("2006-01-02 15:04"), v.Title, strings.Join(cs, " "))
		}
		tw.Flush()
	case "show":
		v, err := branch.BreachOf(st, id())
		must(err)
		if hasFlag(args, "--json") {
			printJSON(v)
			return
		}
		show(v)
	case "update":
		n := id()
		u := branch.BreachUpdate{Nature: text("--nature"), Consequences: text("--consequences"), Measures: text("--measures"),
			AuthorityRef: text("--authority-ref"), PeopleTold: text("--people-told"), PeopleWhy: text("--people-why"),
			Subjects: num("--subjects"), Records: num("--records"),
			AuthorityAt: at("--authority-told"), BoardAt: at("--board-intimated"), BoardReportAt: at("--board-report")}
		if hasFlag(args, "--place") {
			u.Places = optValues(args, "--place")
		}
		v, changed, err := branch.UpdateBreach(st, n, u)
		must(err)
		audit(auth.EvBreachEdit, fmt.Sprintf("#%d: %s", v.ID, strings.Join(changed, "; ")))
		show(v)
	case "close":
		n := id()
		v, err := branch.CloseBreach(st, n, optValue(args, "--reason"), cliActor())
		must(err)
		audit(auth.EvBreachClose, fmt.Sprintf("#%d: %s", v.ID, v.ClosedWhy))
		show(v)
	case "reads":
		n := id()
		var from, to time.Time
		if t := at("--from"); t != nil {
			from = *t
		}
		if t := at("--to"); t != nil {
			to = *t
		}
		rs, notes, err := branch.BreachReads(st, n, optValue(args, "--branch"), from, to)
		must(err)
		if hasFlag(args, "--json") {
			printJSON(map[string]any{"readers": rs, "notes": notes})
			return
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "TABLE\tLOGIN\tREADS\tWRITES\tFIRST\tLAST")
		for _, r := range rs {
			fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%s\t%s\n", r.Table, r.Login, r.Reads, r.Writes, r.First, r.Last)
		}
		tw.Flush()
		for _, n := range notes {
			fmt.Println("note: " + n)
		}
	case "draft":
		ds, err := branch.BreachDrafts(st, id())
		must(err)
		if f := strings.TrimSpace(optValue(args, "--for")); f != "" {
			var one []branch.BreachDraft
			for _, d := range ds {
				if d.ID == f {
					one = append(one, d)
				}
			}
			if len(one) == 0 {
				var ids []string
				for _, d := range ds {
					ids = append(ids, d.ID)
				}
				must(fmt.Errorf("--for is one of %s for this install, not %q", strings.Join(ids, ", "), f))
			}
			ds = one
		}
		if hasFlag(args, "--json") {
			printJSON(map[string]any{"drafts": ds})
			return
		}
		for i, d := range ds {
			if i > 0 {
				fmt.Println()
			}
			fmt.Printf("==== %s: %s (%s, %s)\n", d.ID, d.Title, d.Law, d.Rule)
			fmt.Printf("To: %s\n%s\n\n", d.To, d.How)
			fmt.Print(d.Text)
			if len(d.Missing) > 0 {
				fmt.Printf("\n%d gap(s) to fill before it goes: %s\n", len(d.Missing), strings.Join(d.Missing, "; "))
			}
		}
		fmt.Printf("\nDrafts only: %s sends none of them. Review each, fill the gaps, and send it the way the Board, the authority or your own channels ask.\n", brand.Product)
	case "notify":
		if len(ps) < 2 {
			n := branch.LoadBreachNotify()
			if n.URL == "" {
				fmt.Printf("no webhook: the console and %s check warn; set one with %s privacy breach notify https://…\n", brand.CLI, brand.CLI)
			} else {
				fmt.Printf("warnings go to %s\n", n.URL)
			}
			return
		}
		if ps[1] == "off" {
			must(branch.BreachNotifyOff())
			audit(auth.EvBreachWarn, "the webhook for warnings stopped")
			fmt.Println("the webhook for warnings is off")
			return
		}
		key, err := branch.SetBreachNotify(ps[1])
		must(err)
		audit(auth.EvBreachWarn, "warnings go to "+ps[1])
		fmt.Printf("warnings go to %s, at 24 hours left and when a deadline passes, signed in %s: sha256=<HMAC-SHA256 of the body, keyed with %s>\n",
			ps[1], branch.NoticeSignature, key)
		fmt.Println("the key is shown this once")
	default:
		fmt.Fprintf(os.Stderr, "usage: %s privacy breach open|list|show|update|close|reads|draft|notify …\n", brand.CLI)
		os.Exit(2)
	}
}

// securityCmd is the GDPR's Article 32 view of the safeguards evidence.
func securityCmd(args []string) {
	st := openStore()
	defer st.Close()
	ev, err := branch.GDPRSecurityFor(st, branch.SafeguardsOptions{By: cliActor(), Access: access.SafeguardAccessOf(st)})
	must(err)
	if hasFlag(args, "--json") {
		printJSON(ev)
		return
	}
	fmt.Printf("Security of processing (Article 32, %s)\n", ev.Law)
	for _, p := range ev.Parts {
		fmt.Printf("%s %s: %s\n", p.Article, p.Verdict, p.Requirement)
		for _, c := range p.Checks {
			mark := "x"
			if c.OK {
				mark = "ok"
			}
			fmt.Printf("  [%s] %s\n", mark, c.What)
		}
		for _, d := range p.Declared {
			fmt.Printf("  declared: %s\n", d)
		}
	}
	for _, l := range ev.Limits {
		fmt.Println("Limits: " + l)
	}
}
