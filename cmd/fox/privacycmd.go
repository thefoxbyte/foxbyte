// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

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
  %[1]s privacy access --value [category:]value … [--branch b] [--csv] [--note "…"]
`, brand.CLI)
		os.Exit(2)
	}
	ps := positionals(args, "--reason", "--name", "--contact", "--dpo", "--representative", "--measures", "--branch", "--value", "--note")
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
		x, err := branch.Access(b, vals, cliActor())
		must(err)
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
		for _, e := range x.Elsewhere {
			if e.Rows > 0 {
				fmt.Fprintf(os.Stderr, "  also on %s: %d row(s)\n", e.Branch, e.Rows)
			} else if e.Note != "" {
				fmt.Fprintf(os.Stderr, "  %s: %s\n", e.Branch, e.Note)
			}
		}
	default:
		usage()
	}
}
