// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// The privacy laws an install follows, the GDPR's record of processing, and
// a person's access request (points 16.1 and 16.2):
//
//	fox privacy [show]
//	fox privacy laws dpdp,gdpr,uk-gdpr --reason "…"
//	fox privacy controller --name "…" [--contact "…"] [--dpo "…"] [--representative "…"] [--measures "…"] --reason "…"
//	fox privacy record [--branch b] [--json | --csv]
//	fox privacy access --value [category:]value … [--branch b] [--csv] [--note "…"]
//
// An access request writes the person's rows to standard output and keeps
// nothing: the security log has the values' last four characters and counts.
func privacyCmd(args []string) {
	usage := func() {
		fmt.Fprintf(os.Stderr, `usage:
  %[1]s privacy [show]
  %[1]s privacy laws dpdp|gdpr|uk-gdpr[,…] --reason "…"
  %[1]s privacy controller --name "…" [--contact "…"] [--dpo "…"] [--representative "…"] [--measures "…"] --reason "…"
  %[1]s privacy record [--branch b] [--json | --csv]
  %[1]s privacy access --value [category:]value … [--branch b] [--csv] [--note "…"] [--request <id>]
  %[1]s privacy restrict --value [category:]value … --ground 18a|18b|18c|18d [--note "…"] [--request <id>]
  %[1]s privacy restriction [list] | show <id> | lift <id> --reason "…"
  %[1]s privacy restriction export <id> --ground consent|claims|rights|public-interest --reason "…" [--branch b] [--csv]
  %[1]s privacy rectify --value [category:]value … --set schema.table.column=value … [--note "…"] [--request <id>]
  %[1]s privacy request file --kind <kind> --identifier <kind>:<value> [--law dpdp|gdpr|uk-gdpr] [--ref "…"] [--received <time>] [--note "…"]
                         [--verified signed-in|code|document|other [--verified-by "…"] [--verify-note "…"]]
  %[1]s privacy request [list] [--open] | show <id> | kinds | verify <id> --method … [--by "…"] [--note "…"] [--at <time>]
  %[1]s privacy request extend <id> --months 1|2 --reason "…" | close <id> --outcome done|refused|withdrawn --note "…"
  %[1]s privacy request period <days> | notify <https://…>|off | intake create <name> --account <admin> | intake [list] | intake revoke <id>
  %[1]s privacy consent withdraw --value [category:]value … [--consent <id>]… [--verified …] | withdraw --request <id> --value … | show --value …
  %[1]s privacy breach open --title "…" [--aware <time>|now] [--place schema.table]… | list | show <id> | update <id> … | close <id> --reason "…"
  %[1]s privacy breach reads <id> [--branch b] [--from <time>] [--to <time>] | notify <https://…>|off
  %[1]s privacy security [--json]
`, brand.CLI)
		os.Exit(2)
	}
	ps := positionals(args, "--reason", "--name", "--contact", "--dpo", "--representative", "--measures", "--branch", "--value", "--note",
		"--ground", "--set", "--request")
	sub := "show"
	if len(ps) > 0 {
		sub = ps[0]
	}
	b := optValue(args, "--branch")
	if b == "" {
		b = "main"
	}
	audit := func(kind, subject, detail string) {
		if st := historyStore(); st != nil {
			st.Audit(kind, cliActor(), subject, "", detail)
			st.Close()
		}
	}
	reason := func() string {
		r := strings.TrimSpace(optValue(args, "--reason"))
		if r == "" {
			must(fmt.Errorf("say why with --reason"))
		}
		return r
	}
	switch sub {
	case "show":
		p := branch.LoadPrivacy()
		if hasFlag(args, "--json") {
			printJSON(p)
			return
		}
		fmt.Printf("laws: %s\n", strings.Join(p.Laws, ", "))
		if p.Controller.Name != "" {
			fmt.Printf("controller: %s\n", p.Controller.Name)
			for _, kv := range [][2]string{{"contact", p.Controller.Contact}, {"DPO", p.Controller.DPO},
				{"representative", p.Controller.Representative}, {"measures", p.Controller.Measures}} {
				if kv[1] != "" {
					fmt.Printf("  %s: %s\n", kv[0], kv[1])
				}
			}
		}
	case "laws":
		if len(ps) < 2 {
			usage()
		}
		r := reason()
		was := strings.Join(branch.LoadPrivacy().Laws, ", ")
		p, err := branch.SetPrivacyLaws(strings.Split(ps[1], ","), cliActor())
		must(err)
		audit(auth.EvPrivacyLaws, "", was+" → "+strings.Join(p.Laws, ", ")+": "+r)
		fmt.Printf("this install follows: %s\n", strings.Join(p.Laws, ", "))
		if p.GDPR() {
			fmt.Printf("each inventory entry now asks a GDPR basis (%s dpdp set … --gdpr-basis 6a…6f); the record is %s privacy record\n", brand.CLI, brand.CLI)
		}
	case "controller":
		r := reason()
		p, err := branch.SetPrivacyController(branch.PrivacyController{Name: optValue(args, "--name"), Contact: optValue(args, "--contact"),
			DPO: optValue(args, "--dpo"), Representative: optValue(args, "--representative"), Measures: optValue(args, "--measures")}, cliActor())
		must(err)
		audit(auth.EvPrivacyController, "", "the controller: "+p.Controller.Name+": "+r)
		fmt.Printf("the record names %s as the controller\n", p.Controller.Name)
	case "record":
		rec, err := branch.GDPRRecordOf(b)
		must(err)
		audit(auth.EvPrivacyRecord, b, fmt.Sprintf("%d activities, %d gaps", len(rec.Activities), len(rec.Gaps)))
		switch {
		case hasFlag(args, "--json"):
			printJSON(rec)
		case hasFlag(args, "--csv"):
			must(branch.WriteGDPRRecordCSV(os.Stdout, rec))
		default:
			fmt.Printf("Record of processing activities (Article 30, %s), %s, branch %s\n", rec.Law, rec.Controller.Name, rec.Branch)
			tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(tw, "PLACE\tPURPOSE\tBASIS\tDATA\tSPECIAL\tRECIPIENTS\tTRANSFERS\tKEPT")
			for _, a := range rec.Activities {
				var ts []string
				for _, t := range a.Transfers {
					ts = append(ts, t.Country+" ("+t.Safeguard+")")
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", a.Place, a.Purpose, a.Basis, strings.Join(a.Data, " "),
					strings.Join(a.Special, "; "), strings.Join(a.Recipients, "; "), strings.Join(ts, "; "), a.Retention)
			}
			tw.Flush()
			for _, g := range rec.Gaps {
				fmt.Printf("gap: %s\n", g)
			}
			for _, l := range rec.Limits {
				fmt.Printf("limit: %s\n", l)
			}
		}
	case "access":
		var vals []branch.ErasureValue
		for _, v := range optValues(args, "--value") {
			vals = append(vals, branch.ParseErasureValue(v))
		}
		var x branch.AccessExport
		st := openStore()
		note, err := branch.ForRights(st, rightsFlag(args), "access", vals, cliActor(), func() (string, string, error) {
			var err error
			x, err = branch.Access(b, vals, cliActor())
			return "", fmt.Sprintf("%d row(s) in %d table(s) on %s handed over", x.Rows, len(x.Tables), b), err
		})
		st.Close()
		must(err)
		rightsNote(note)
		var refs []string
		for _, r := range x.Refs {
			refs = append(refs, r.String())
		}
		detail := fmt.Sprintf("%s: %d row(s) in %d table(s) handed over", strings.Join(refs, ", "), x.Rows, len(x.Tables))
		if n := strings.TrimSpace(optValue(args, "--note")); n != "" {
			detail += ": " + n
		}
		audit(auth.EvPrivacyAccess, b, detail)
		if hasFlag(args, "--csv") {
			must(branch.WriteAccessCSV(os.Stdout, x))
		} else {
			printJSON(x)
		}
		fmt.Fprintf(os.Stderr, "%d row(s) in %d table(s) on %s; nothing was kept\n", x.Rows, len(x.Tables), b)
		printMentions(os.Stderr, x.Mentions, "read them and decide what to hand over")
		for _, e := range x.Elsewhere {
			if e.Rows > 0 || e.Mentions > 0 {
				fmt.Fprintf(os.Stderr, "  also on %s: %d row(s)", e.Branch, e.Rows)
				if e.Mentions > 0 {
					fmt.Fprintf(os.Stderr, ", and %d more whose text mentions them", e.Mentions)
				}
				fmt.Fprintln(os.Stderr)
			} else if e.Note != "" {
				fmt.Fprintf(os.Stderr, "  %s: %s\n", e.Branch, e.Note)
			}
		}
	case "breach":
		breachCmd(args[1:])
	case "request", "requests":
		rightsCmd(args[1:])
	case "consent":
		consentCmd(args[1:])
	case "security":
		securityCmd(args[1:])
	case "restrict", "restriction", "rectify":
		privacyRightsCmd(sub, ps, args, audit)
	default:
		usage()
	}
}

// privacyRightsCmd is a person's restriction and correction (point 16.3).
func privacyRightsCmd(sub string, ps, args []string, audit func(kind, subject, detail string)) {
	st := openStore()
	defer st.Close()
	values := func() []branch.ErasureValue {
		var vals []branch.ErasureValue
		for _, v := range optValues(args, "--value") {
			vals = append(vals, branch.ParseErasureValue(v))
		}
		return vals
	}
	show := func(v branch.PrivacyView) {
		var refs []string
		for _, r := range v.Refs {
			refs = append(refs, r.String())
		}
		what := "restriction"
		if v.Kind == auth.PrivacyRectify {
			what = "correction"
		}
		fmt.Printf("#%d %s, %s, for %s: %d row(s)\n", v.ID, what, v.State, strings.Join(refs, ", "), v.Rows)
		switch {
		case v.Ground == branch.GroundWithdrawal:
			fmt.Printf("  ground: %s\n", v.Note) // consent withdrawn (rights request #N)
		case v.Ground != "":
			fmt.Printf("  ground: %s\n", branch.DPDPLabel(branch.RestrictGrounds, v.Ground))
		}
		for _, p := range v.Places {
			if v.Ground == branch.GroundWithdrawal {
				fmt.Printf("  resting on the consent withdrawn: %s\n", p)
				continue
			}
			fmt.Printf("  corrected: %s\n", p)
		}
		for _, b := range v.Branches {
			line := fmt.Sprintf("  %s: %d row(s)", b.Branch, b.Rows)
			if len(b.Tables) > 0 {
				line += " in " + strings.Join(b.Tables, ", ")
			}
			if len(b.Skipped) > 0 {
				line += "; not named, so not done: " + strings.Join(b.Skipped, ", ")
			}
			if b.Note != "" {
				line += "; " + b.Note
			} else if b.Masked {
				line += "; masked, so found by main's keys"
			}
			fmt.Println(line)
		}
		if v.LiftedAt != nil {
			fmt.Printf("  lifted by %s: %s\n", v.LiftedBy, v.LiftWhy)
		}
	}
	reason := func() string {
		r := strings.TrimSpace(optValue(args, "--reason"))
		if r == "" {
			must(fmt.Errorf("say why with --reason"))
		}
		return r
	}
	reqID := func() int64 {
		if len(ps) < 3 {
			must(fmt.Errorf("name the request: %s privacy restriction %s <id>", brand.CLI, ps[1]))
		}
		n, err := strconv.ParseInt(ps[2], 10, 64)
		must(err)
		return n
	}
	switch sub {
	case "restrict":
		var v branch.PrivacyView
		note, err := branch.ForRights(st, rightsFlag(args), "restrict", values(), cliActor(), func() (string, string, error) {
			var err error
			v, err = branch.NewRestriction(st, values(), optValue(args, "--ground"), optValue(args, "--note"), cliActor())
			return strconv.FormatInt(v.ID, 10), fmt.Sprintf("restriction #%d: %d row(s)", v.ID, v.Rows), err
		})
		must(err)
		rightsNote(note)
		audit(auth.EvPrivacyRestrict, "", v.Ground+": "+branch.PrivacySummary(v))
		show(v)
		fmt.Printf("no SQL session reads or changes these rows now; an Article 18(2) use is %s privacy restriction export %d --ground …\n", brand.CLI, v.ID)
	case "rectify":
		var sets []branch.RectifySet
		for _, s := range optValues(args, "--set") {
			set, err := branch.ParseRectifySet(s)
			must(err)
			sets = append(sets, set)
		}
		var v branch.PrivacyView
		note, err := branch.ForRights(st, rightsFlag(args), "rectify", values(), cliActor(), func() (string, string, error) {
			var err error
			v, err = branch.Rectify(st, values(), sets, optValue(args, "--note"), cliActor())
			return strconv.FormatInt(v.ID, 10), fmt.Sprintf("correction #%d: %d row(s), %s", v.ID, v.Rows, strings.Join(v.Places, ", ")), err
		})
		must(err)
		rightsNote(note)
		audit(auth.EvPrivacyRectify, "", branch.PrivacySummary(v))
		show(v)
	case "restriction":
		action := "list"
		if len(ps) > 1 {
			action = ps[1]
		}
		switch action {
		case "list":
			vs, err := branch.PrivacyRequests(st)
			must(err)
			if hasFlag(args, "--json") {
				printJSON(vs)
				return
			}
			if len(vs) == 0 {
				fmt.Println("no restriction or correction has been made")
			}
			for _, v := range vs {
				show(v)
			}
		case "show":
			v, err := branch.PrivacyRequestOf(st, reqID())
			must(err)
			if hasFlag(args, "--json") {
				printJSON(v)
				return
			}
			show(v)
		case "lift":
			n := reqID()
			r := reason()
			v, err := branch.LiftRestriction(st, n, r, cliActor())
			must(err)
			audit(auth.EvPrivacyLift, "", branch.PrivacySummary(v)+": "+r)
			show(v)
		case "export":
			n := reqID()
			r := reason()
			b := optValue(args, "--branch")
			if b == "" {
				b = "main"
			}
			ground := optValue(args, "--ground")
			ts, v, err := branch.ExportRestricted(st, n, b, ground)
			must(err)
			rows := 0
			for _, t := range ts {
				rows += len(t.Rows)
			}
			audit(auth.EvPrivacyRead18, b, fmt.Sprintf("#%d on %s: %d row(s) read: %s", v.ID, ground, rows, r))
			x := branch.AccessExport{Branch: b, Made: time.Now().UTC(), By: cliActor(), Refs: v.Refs, Tables: ts, Rows: rows, Elsewhere: []branch.AccessElsewhere{}}
			if hasFlag(args, "--csv") {
				must(branch.WriteAccessCSV(os.Stdout, x))
			} else {
				printJSON(x)
			}
			fmt.Fprintf(os.Stderr, "%d restricted row(s) read on %s, under %s; recorded in the security log\n", rows, b, ground)
		default:
			must(fmt.Errorf("usage: %s privacy restriction [list] | show <id> | lift <id> --reason … | export <id> --ground … --reason …", brand.CLI))
		}
	}
}
