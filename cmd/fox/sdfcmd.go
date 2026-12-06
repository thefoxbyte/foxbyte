// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/ledger"
	"github.com/thefoxbyte/foxbyte/internal/sdf"
)

// A Significant Data Fiduciary and where data goes (review follow-up A4):
//
//	fox dpdp sdf [--json]                                                  the status, the current cycle, days left
//	fox dpdp sdf --notified YYYY-MM-DD [--reference "…"] [--dpo "…"] [--auditor "…"]   (admins; Enterprise)
//	fox dpdp sdf off --reason "…"
//	fox dpdp dpia [--cycle current|<n> | --since <date> --until <date>] [--json | --md]
//	fox dpdp audit-pack [--cycle current|<n> | --since <date> --until <date>] > pack.json
//	fox dpdp audit-pack verify pack.json [--pubkey anchor.pub]               (free)
//	fox dpdp audit-pack given <hash> --to "Firm"                            closes the pack's cycle
//	fox dpdp audit-pack list [--json]
//	fox dpdp transfers [--json]                                             every place FoxByte sends data (free)
//	fox dpdp transfers country <place> <ISO code>|none --reason "…"
//	fox dpdp transfers restricted <ISO code>…|none --reference "…"           the countries notified under s.16(1)
//	fox dpdp india-only [<schema.table> --reason "…" [--off]]                Rule 13(4)
func sdfCmd(args []string) {
	ps := positionals(args, "--notified", "--reference", "--dpo", "--auditor", "--reason")
	if len(ps) > 0 && ps[0] == "off" {
		st := openStore()
		defer st.Close()
		must(branch.SDFOff(st, optValue(args, "--reason"), cliActor()))
		fmt.Println("the SDF status is off; what was recorded stays")
		return
	}
	st := openStore()
	defer st.Close()
	if in := (branch.SDFSet{Notified: optValue(args, "--notified"), Reference: optValue(args, "--reference"), DPO: optValue(args, "--dpo"),
		Auditor: optValue(args, "--auditor")}); in != (branch.SDFSet{}) {
		_, err := branch.SetSDF(st, in, cliActor())
		must(err)
	}
	v, err := branch.SDFStatusView(st)
	must(err)
	if hasFlag(args, "--json") {
		printJSON(v)
		return
	}
	printSDF(os.Stdout, v)
}

func printSDF(w io.Writer, v branch.SDFView) {
	if !v.On {
		if v.OffReason != "" {
			fmt.Fprintf(w, "not a Significant Data Fiduciary: off since %s (%s)\n", v.At.Format("2006-01-02"), v.OffReason)
		} else {
			fmt.Fprintf(w, "no Significant Data Fiduciary status recorded; %s dpdp sdf --notified YYYY-MM-DD records it\n", brand.CLI)
		}
		return
	}
	fmt.Fprintf(w, "Significant Data Fiduciary since %s", v.Notified)
	if v.Reference != "" {
		fmt.Fprintf(w, " (%s)", v.Reference)
	}
	fmt.Fprintln(w)
	if v.DPO != "" {
		fmt.Fprintf(w, "  DPO: %s\n", v.DPO)
	}
	if v.Auditor != "" {
		fmt.Fprintf(w, "  auditor: %s\n", v.Auditor)
	}
	if c := v.Current; c != nil {
		fmt.Fprintf(w, "  cycle %d: %s to %s, %s", c.N, c.Start, c.End, c.State)
		if c.State == "running" || c.State == "due" {
			fmt.Fprintf(w, ", %d day(s) left", c.DaysLeft)
		}
		if c.Given != nil {
			fmt.Fprintf(w, ": pack %s given to %s on %s", c.Given.Hash[:16], c.Given.GivenTo, c.Given.GivenAt.Format("2006-01-02"))
		} else if c.Made > 0 {
			fmt.Fprintf(w, "; %d pack(s) made, none given yet", c.Made)
		}
		fmt.Fprintln(w)
	}
	for _, wn := range v.Warnings {
		fmt.Fprintf(w, "  warning: %s\n", wn)
	}
}

// periodFlags reads --cycle, --since and --until.
func periodFlags(args []string) sdf.Options {
	o := sdf.Options{Cycle: optValue(args, "--cycle"), By: cliActor()}
	date := func(flag string) time.Time {
		v := strings.TrimSpace(optValue(args, flag))
		if v == "" {
			return time.Time{}
		}
		if t, err := time.Parse("2006-01-02", v); err == nil {
			return t
		}
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			must(fmt.Errorf("%s is a date, YYYY-MM-DD, or a time such as 2026-12-01T09:30:00Z, not %q", flag, v))
		}
		return t
	}
	o.Since, o.Until = date("--since"), date("--until")
	if o.Cycle != "" && (!o.Since.IsZero() || !o.Until.IsZero()) {
		must(errors.New("give --cycle, or --since and --until, not both"))
	}
	return o
}

func dpiaCmd(args []string) {
	st := openStore()
	defer st.Close()
	d, err := sdf.BuildDPIA(st, periodFlags(args))
	must(err)
	risks := 0
	for _, r := range d.Risks {
		if r.Count > 0 {
			risks++
		}
	}
	st.Audit(auth.EvSDFDPIA, cliActor(), "", "", fmt.Sprintf("DPIA prefilled: %s to %s; %d table(s); %d risk(s) with a count", d.Period.Since[:10], d.Period.Until[:10],
		len(d.Processing.Tables), risks))
	if hasFlag(args, "--json") {
		printJSON(d)
		return
	}
	must(sdf.WriteDPIAMarkdown(os.Stdout, d))
	if isTerminal(os.Stdout) {
		fmt.Fprintf(os.Stderr, "\n(send it to a file: %s dpdp dpia > dpia.md)\n", brand.CLI)
	}
}

func auditPackCmd(args []string) {
	ps := positionals(args, "--cycle", "--since", "--until", "--to", "--pubkey")
	sub := ""
	if len(ps) > 0 {
		sub = ps[0]
	}
	switch sub {
	case "verify":
		if len(ps) < 2 {
			must(fmt.Errorf("usage: %s dpdp audit-pack verify pack.json [--pubkey anchor.pub]", brand.CLI))
		}
		data, err := os.ReadFile(ps[1])
		must(err)
		var pin ed25519.PublicKey
		if k := optValue(args, "--pubkey"); k != "" {
			pin, err = ledger.ReadPublicKey(k)
			must(err)
		} else if k, err := ledger.ReadPublicKey(branch.AnchorKeyPath() + ".pub"); err == nil {
			pin = k
		}
		c, err := ledger.VerifyDocument(data, pin)
		must(err)
		if c.Format != sdf.PackFormat {
			c.OK, c.Problems = false, append(c.Problems, fmt.Sprintf("a %q document, not an audit pack", c.Format))
		}
		if hasFlag(args, "--json") {
			printJSON(c)
		} else {
			if c.OK {
				fmt.Printf("intact: %s, hash %s\n", c.Format, c.Hash)
			} else {
				fmt.Println("NOT INTACT")
			}
			for _, p := range c.Problems {
				fmt.Println("  problem: " + p)
			}
			for _, n := range c.Notes {
				fmt.Println("  " + n)
			}
		}
		if !c.OK {
			os.Exit(1)
		}
	case "given":
		if len(ps) < 2 {
			must(fmt.Errorf("usage: %s dpdp audit-pack given <hash> --to \"Firm\"", brand.CLI))
		}
		st := openStore()
		defer st.Close()
		p, err := branch.GiveSDFPack(st, ps[1], optValue(args, "--to"), cliActor())
		must(err)
		what := "a period of its own"
		if p.Cycle > 0 {
			what = fmt.Sprintf("cycle %d, which it closes", p.Cycle)
		}
		fmt.Printf("pack %s given to %s (%s)\n", p.Hash[:16], p.GivenTo, what)
	case "list":
		st := openStore()
		defer st.Close()
		ps, err := st.SDFPacks()
		must(err)
		if hasFlag(args, "--json") {
			printJSON(map[string]any{"packs": ps})
			return
		}
		if len(ps) == 0 {
			fmt.Printf("no audit packs made; %s dpdp audit-pack > pack.json makes one\n", brand.CLI)
			return
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "HASH\tCYCLE\tPERIOD\tMADE\tGIVEN")
		for _, p := range ps {
			given := "no"
			if p.GivenAt != nil {
				given = p.GivenTo + ", " + p.GivenAt.Format("2006-01-02")
			}
			cy := "-"
			if p.Cycle > 0 {
				cy = fmt.Sprint(p.Cycle)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s to %s\t%s\t%s\n", p.Hash[:16], cy, p.Since.Format("2006-01-02"), p.Until.Format("2006-01-02"),
				p.MadeAt.Format("2006-01-02"), given)
		}
		tw.Flush()
	case "":
		st := openStore()
		defer st.Close()
		p, err := sdf.BuildPack(st, periodFlags(args))
		must(err)
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		must(enc.Encode(p.Document))
		fmt.Fprintf(os.Stderr, "audit pack %s signed by key %s\n", p.Hash, p.Document.Signature.KeyID)
		if isTerminal(os.Stdout) {
			fmt.Fprintf(os.Stderr, "(send it to a file: %s dpdp audit-pack > pack.json)\n", brand.CLI)
		}
	default:
		must(fmt.Errorf("%s dpdp audit-pack [verify|given|list]: not %q", brand.CLI, sub))
	}
}

func transfersCmd(args []string) {
	ps := positionals(args, "--reason", "--reference")
	st := openStore()
	defer st.Close()
	sub := ""
	if len(ps) > 0 {
		sub = ps[0]
	}
	switch sub {
	case "country":
		if len(ps) < 3 {
			must(fmt.Errorf("usage: %s dpdp transfers country <place> <ISO code>|none --reason \"…\"", brand.CLI))
		}
		c := ps[2]
		if strings.EqualFold(c, "none") {
			c = ""
		}
		stopped, err := branch.SetPlaceCountry(st, ps[1], c, optValue(args, "--reason"), cliActor())
		must(err)
		fmt.Printf("%s: %s\n", ps[1], map[bool]string{true: "no country", false: strings.ToUpper(c)}[c == ""])
		for _, t := range stopped {
			fmt.Printf("  stopped streaming %s: it is India-only\n", t)
		}
		return
	case "restricted":
		cs := ps[1:]
		if len(cs) == 1 && strings.EqualFold(cs[0], "none") {
			cs = nil
		}
		set, err := branch.SetRestrictedCountries(st, cs, optValue(args, "--reference"), cliActor())
		must(err)
		list := strings.Join(set.Restricted, ", ")
		if list == "" {
			list = "none"
		}
		fmt.Printf("countries restricted under s.16(1): %s\n", list)
		return
	case "":
	default:
		must(fmt.Errorf("%s dpdp transfers [country|restricted]: not %q", brand.CLI, sub))
	}
	m := branch.TransferMapFor(st)
	if hasFlag(args, "--json") {
		printJSON(m)
		return
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "PLACE\tWHAT GOES\tENDPOINT\tCOUNTRY")
	for _, p := range m.Places {
		c := p.Country
		switch {
		case c == "" && p.Suggested != "":
			c = "none (suggested " + p.Suggested + ")"
		case c == "":
			c = "none"
		case p.Implied:
			c += " (this machine)"
		}
		if p.Restrict {
			c += " RESTRICTED"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", p.ID, p.What, dash(p.Endpoint), c)
	}
	tw.Flush()
	if len(m.IndiaOnly) > 0 {
		fmt.Println("\nIndia-only (Rule 13(4)):")
		for _, t := range m.IndiaOnly {
			fmt.Printf("  %s (%s)\n", t.Table, t.Reason)
		}
	}
	if len(m.Restricted) > 0 {
		fmt.Printf("\nrestricted under s.16(1): %s%s\n", strings.Join(m.Restricted, ", "), refSuffix(m.RestrictedRef))
	}
	for _, w := range m.Warnings {
		fmt.Println("warning: " + w)
	}
}

func refSuffix(r string) string {
	if r == "" {
		return ""
	}
	return " (" + r + ")"
}

func indiaOnlyCmd(args []string) {
	ps := positionals(args, "--reason")
	st := openStore()
	defer st.Close()
	if len(ps) == 0 {
		m := branch.TransferMapFor(st)
		if hasFlag(args, "--json") {
			printJSON(map[string]any{"indiaOnly": m.IndiaOnly})
			return
		}
		if len(m.IndiaOnly) == 0 {
			fmt.Printf("no table is marked India-only; %s dpdp india-only <schema.table> --reason \"…\" marks one\n", brand.CLI)
			return
		}
		for _, t := range m.IndiaOnly {
			fmt.Printf("%s (%s; %s, %s)\n", t.Table, t.Reason, t.By, t.At[:10])
			for _, w := range t.Warnings {
				fmt.Println("  warning: " + w)
			}
		}
		return
	}
	off := hasFlag(args, "--off")
	stopped, err := branch.MarkIndiaOnly(st, ps[0], optValue(args, "--reason"), cliActor(), off)
	must(err)
	if off {
		fmt.Printf("%s is no longer India-only\n", ps[0])
		return
	}
	fmt.Printf("%s is India-only: realtime refuses it unless realtime is recorded in IN\n", ps[0])
	for _, t := range stopped {
		fmt.Printf("  stopped streaming %s\n", t)
	}
	m := branch.TransferMapFor(st)
	for _, t := range m.IndiaOnly {
		if t.Table != ps[0] {
			continue
		}
		for _, w := range t.Warnings {
			fmt.Println("  warning: " + w)
		}
	}
}
