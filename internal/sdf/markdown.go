// SPDX-License-Identifier: AGPL-3.0-or-later

package sdf

import (
	"fmt"
	"io"
	"strings"
)

func mdCell(s string) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), "\n", " ")
	s = strings.ReplaceAll(s, "|", `\|`)
	if s == "" {
		return "—"
	}
	return s
}

// WriteDPIAMarkdown writes the DPIA as a document the DPO finishes.
func WriteDPIAMarkdown(w io.Writer, d *DPIA) error {
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	p("# Data Protection Impact Assessment: the database's part\n\n")
	p("Prefilled by %s %s on %s for the period %s to %s", d.Product, d.Version, d.Generated, d.Period.Since[:10], d.Period.Until[:10])
	if d.Period.Cycle > 0 {
		p(" (cycle %d)", d.Period.Cycle)
	}
	p(".\n\n")
	if d.SDF.On {
		p("Significant Data Fiduciary since %s", d.SDF.Notified)
		if d.SDF.Reference != "" {
			p(" (%s)", d.SDF.Reference)
		}
		p(". DPO: %s. Independent data auditor: %s.\n\n", mdCell(d.SDF.DPO), mdCell(d.SDF.Auditor))
	}
	p("Under s.10(2)(c)(i) of the DPDP Act a DPIA describes the people's rights and the purpose of processing, and assesses and manages the risk to those rights. ")
	p("Sections 1 to 5 are what the database knows, each with where it came from. Section 6 is **for the DPO**.\n\n")

	p("## 1. The processing\n\n_Source: %s._\n\n", d.Processing.Source)
	if d.Processing.Note != "" {
		p("%s\n\n", d.Processing.Note)
	}
	if len(d.Processing.Tables) == 0 {
		p("No table holds confirmed personal data.\n\n")
	} else {
		p("| Table | Columns | Basis | Purpose | Whose | Children | Retention | Consent | India-only |\n|---|---|---|---|---|---|---|---|---|\n")
		for _, t := range d.Processing.Tables {
			consent := t.ConsentColumn
			if len(t.Notices) > 0 {
				consent = strings.TrimSpace(consent + " notices " + strings.Join(t.Notices, ", "))
			}
			basis := t.Basis
			if basis == "" {
				basis = "**no entry**"
			}
			p("| %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", mdCell(t.Table), mdCell(strings.Join(t.Columns, ", ")), basis, mdCell(t.Purpose),
				mdCell(strings.Join(t.Principals, ", ")), yes(t.Children), mdCell(t.Retention), mdCell(consent), yes(t.IndiaOnly))
		}
		p("\n")
	}
	p("Gaps: %d column(s) in %d table(s) with no entry; %d table(s) resting on consent with no notice version; %d finding(s) not yet reviewed.\n\n",
		d.Processing.GapColumns, d.Processing.GapTables, d.Processing.ConsentGaps, d.Processing.Undecided)

	p("## 2. The people's rights\n\n_Source: %s._\n\n| Right | Basis | How it is served here |\n|---|---|---|\n", d.Rights.Source)
	for _, r := range d.Rights.Served {
		p("| %s | %s | %s |\n", mdCell(r.Right), mdCell(r.Basis), mdCell(r.How))
	}
	rc := d.Rights.Register
	p("\nIn the period: %d request(s) filed, %d closed, %d late; %d open now.\n\n", rc.Filed, rc.Closed, rc.Late, rc.Open)
	if d.Rights.Note != "" {
		p("%s\n\n", d.Rights.Note)
	}

	p("## 3. The safeguards\n\n_Source: %s._\n\n", d.Safeguards.Source)
	if d.Safeguards.Note != "" {
		p("%s\n\n", d.Safeguards.Note)
	}
	if len(d.Safeguards.Rule6) > 0 {
		p("| Clause | Requirement | Verdict |\n|---|---|---|\n")
		for _, l := range append(append([]SafeguardLine{}, d.Safeguards.Rule6...), d.Safeguards.GDPR...) {
			p("| %s | %s | %s |\n", mdCell(l.Clause), mdCell(l.Requirement), mdCell(l.Verdict))
		}
		p("\n")
	}

	p("## 4. The risks FoxByte sees\n\nEach is counted from the database and FoxByte's own settings when this was produced.\n\n")
	for _, r := range d.Risks {
		count := fmt.Sprint(r.Count)
		if r.Unknown {
			count = "could not be read"
		}
		p("### %s: %s\n\n_Source: %s._\n\n", r.Title, count, r.Source)
		for _, w := range r.Where {
			p("- %s\n", w)
		}
		if len(r.Where) > 0 {
			p("\n")
		}
		if r.Note != "" {
			p("%s\n\n", r.Note)
		}
	}

	p("## 5. Where data goes\n\n_Source: the transfers map (`fox dpdp transfers`)._\n\n| Place | What goes | Endpoint | Country |\n|---|---|---|---|\n")
	for _, pl := range d.Transfers.Places {
		c := pl.Country
		switch {
		case c == "":
			c = "**none recorded**"
			if pl.Suggested != "" {
				c += " (suggested " + pl.Suggested + ")"
			}
		case pl.Implied:
			c += " (this machine)"
		}
		p("| %s | %s | %s | %s |\n", mdCell(pl.Name), mdCell(pl.What), mdCell(pl.Endpoint), c)
	}
	p("\n")
	for _, wn := range d.Transfers.Warnings {
		p("- %s\n", wn)
	}
	if len(d.Transfers.Warnings) > 0 {
		p("\n")
	}

	p("## 6. For the DPO\n\nFoxByte cannot fill these.\n\n")
	for _, s := range d.ForDPO {
		p("### %s\n\n_%s_\n\n**For the DPO.**\n\n", s.Heading, s.Ask)
	}
	p("## What this document is not\n\n")
	for _, l := range d.Limits {
		p("- %s\n", l)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func yes(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
