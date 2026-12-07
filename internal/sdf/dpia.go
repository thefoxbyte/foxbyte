// SPDX-License-Identifier: AGPL-3.0-or-later

// Package sdf is a Significant Data Fiduciary's documents (review follow-up
// A4; DPDP s.10(2)(c), Rule 13): the database's part of the Data Protection
// Impact Assessment, prefilled for the DPO to finish, and the signed audit
// pack that bundles a period's evidence for the independent auditor.
//
// Both are Enterprise (the dpdp feature). Verifying a pack is free, in
// internal/ledger and fox-verify. FoxByte assesses nothing: the sections only
// the DPO can write are left marked for them.
package sdf

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/access"
	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/edition"
	"github.com/thefoxbyte/foxbyte/internal/version"
)

// DPIAFormat names the document.
const DPIAFormat = "fox-dpia/1"

// ErrLicence is a document asked for without the dpdp feature.
var ErrLicence = errors.New("the DPIA and the audit pack need FoxByte's Enterprise licence (its dpdp feature)")

// Options say which period, and who asked.
type Options struct {
	Cycle        string // "", current or a number
	Since, Until time.Time
	By           string
}

// Period is what a document covers.
type Period struct {
	Cycle int    `json:"cycle"` // 0: a period of its own
	Since string `json:"since"`
	Until string `json:"until"`
}

// DPIA is the database's part of the assessment.
type DPIA struct {
	Format     string             `json:"format"`
	Generated  string             `json:"generated"`
	By         string             `json:"by"`
	Product    string             `json:"product"`
	Version    string             `json:"version"`
	Laws       []string           `json:"laws"`
	SDF        branch.SDFStatus   `json:"sdf"`
	Period     Period             `json:"period"`
	Processing Processing         `json:"processing"`
	Rights     Rights             `json:"rights"`
	Safeguards Safeguards         `json:"safeguards"`
	Risks      []Risk             `json:"risks"`
	Transfers  branch.TransferMap `json:"transfers"`
	ForDPO     []DPOSection       `json:"forDpo"`
	Limits     []string           `json:"limits"`
}

// Processing is section 1: from the inventory.
type Processing struct {
	Source      string            `json:"source"`
	Tables      []ProcessingTable `json:"tables"`
	GapColumns  int               `json:"gapColumns"`
	GapTables   int               `json:"gapTables"`
	ConsentGaps int               `json:"consentGaps"`
	Undecided   int               `json:"undecided"`
	Scanned     string            `json:"scanned,omitempty"`
	Note        string            `json:"note,omitempty"`
}

// ProcessingTable is one table with confirmed personal data.
type ProcessingTable struct {
	Table         string   `json:"table"`
	Columns       []string `json:"columns"`
	Basis         string   `json:"basis,omitempty"`
	Purpose       string   `json:"purpose,omitempty"`
	Principals    []string `json:"principals,omitempty"`
	Children      bool     `json:"children"`
	Retention     string   `json:"retention,omitempty"`
	ConsentColumn string   `json:"consentColumn,omitempty"`
	Notices       []string `json:"notices,omitempty"`
	Gaps          int      `json:"gaps"`
	IndiaOnly     bool     `json:"indiaOnly"`
}

// Rights is section 2.
type Rights struct {
	Source   string         `json:"source"`
	Served   []RightServed  `json:"served"`
	Register RegisterCounts `json:"register"`
	Note     string         `json:"note,omitempty"`
}

// RightServed is one right and how it is served here.
type RightServed struct {
	Right string `json:"right"`
	Basis string `json:"basis"`
	How   string `json:"how"`
}

// RegisterCounts are the rights register's, for the period.
type RegisterCounts struct {
	Filed  int            `json:"filed"`
	Closed int            `json:"closed"`
	Late   int            `json:"late"`
	Open   int            `json:"open"`
	ByKind map[string]int `json:"byKind"`
}

// Safeguards is section 3.
type Safeguards struct {
	Source string          `json:"source"`
	Rule6  []SafeguardLine `json:"rule6"`
	GDPR   []SafeguardLine `json:"gdpr,omitempty"`
	Note   string          `json:"note,omitempty"`
	Counts map[string]int  `json:"counts,omitempty"`
}

// SafeguardLine is one clause and its verdict.
type SafeguardLine struct {
	Clause      string `json:"clause"`
	Requirement string `json:"requirement"`
	Verdict     string `json:"verdict"`
}

// Risk is one risk FoxByte sees, with its count and where.
type Risk struct {
	ID      string   `json:"id"`
	Title   string   `json:"title"`
	Count   int      `json:"count"`
	Unknown bool     `json:"unknown,omitempty"` // it could not be read
	Where   []string `json:"where"`
	Source  string   `json:"source"`
	Note    string   `json:"note,omitempty"`
}

// DPOSection is a section left for the DPO.
type DPOSection struct {
	Heading string `json:"heading"`
	Ask     string `json:"ask"`
}

// DPOSections are what FoxByte cannot fill.
var DPOSections = []DPOSection{
	{"Likelihood and severity", "For each risk above, and each the business knows of outside the database: how likely it is, and how severe for the people (s.10(2)(c)(i))."},
	{"How each risk is managed", "Who owns it, and what is done about it now."},
	{"Measures planned", "What will be done, by whom, and by when."},
	{"Algorithmic software", "The algorithmic software used on the data, and the check that it is not likely to put people's rights at risk (Rule 13(3))."},
	{"Processing outside this database", "Applications, processors and other systems this assessment does not see."},
	{"Conclusion and sign-off", "The DPO's conclusion, and the board's or similar body's review (s.10(2)(a))."},
}

// DPIALimits are what the document is not.
var DPIALimits = []string{
	"Only the database's part is filled. The assessment of the risk to people's rights is the DPO's; the sections FoxByte cannot fill are marked for them.",
	"The risks are what FoxByte can see in the database and its own settings, counted when this was produced.",
	"FoxByte's reading of the DPDP Act and Rules is not legal advice: a privacy lawyer should review it before anyone relies on it.",
}

func requireDPDP() error {
	if edition.Has(edition.DPDP) {
		return nil
	}
	return ErrLicence
}

// rightsHow is how each kind is served here.
var rightsHow = map[string]string{
	"access":              "an export of the person's rows on every branch, as their request names them (fox privacy access, 16.2)",
	"correction":          "a correction applied and recorded (fox privacy rectify, 16.3)",
	"erasure":             "an erasure planned, applied by an admin on every branch, re-checked, with its evidence (fox dpdp erase, 11.2 / F4)",
	"grievance":           "filed in the rights register with its deadline (A2); the answer is the business's",
	"nomination":          "filed in the rights register (A2); acting on it is the business's",
	branch.KindWithdrawal: "the person's rows restricted at once and an erasure made for an admin to apply (fox privacy consent withdraw, A3)",
	"restriction":         "the person's rows restricted on every branch (fox privacy restrict, 16.3)",
	"portability":         "the access export, machine-readable (16.2)",
	"objection":           "filed in the rights register (A2); the rows can be restricted while it is decided (16.3)",
}

// BuildDPIA prefills the DPIA for a period. st is the install's store.
func BuildDPIA(st *auth.Store, o Options) (*DPIA, error) {
	if err := requireDPDP(); err != nil {
		return nil, err
	}
	if st == nil {
		return nil, errors.New("the install's store is not open, and the DPIA reads it")
	}
	cycle, since, until, err := branch.SDFPeriod(o.Cycle, o.Since, o.Until)
	if err != nil {
		return nil, err
	}
	p := branch.LoadPrivacy()
	d := &DPIA{Format: DPIAFormat, Generated: time.Now().UTC().Format(time.RFC3339), By: o.By, Product: brand.Product,
		Version: version.Version, Laws: p.Laws, SDF: branch.LoadSDF(),
		Period: Period{Cycle: cycle, Since: since.Format(time.RFC3339), Until: until.Format(time.RFC3339)},
		Risks:  []Risk{}, ForDPO: DPOSections, Limits: DPIALimits}
	if d.Laws == nil {
		d.Laws = []string{}
	}
	d.Transfers = branch.TransferMapFor(st)
	indiaOnly := map[string]bool{}
	for _, t := range d.Transfers.IndiaOnly {
		indiaOnly[t.Table] = true
	}

	// 1. The processing.
	d.Processing = Processing{Source: "the DPDP inventory of main (11.1), with A3's consent fields", Tables: []ProcessingTable{}}
	inv, invErr := branch.DPDPInventoryOf("main")
	if invErr != nil {
		d.Processing.Note = "the inventory could not be read: " + invErr.Error()
	} else {
		d.Processing.GapColumns, d.Processing.GapTables, d.Processing.ConsentGaps, d.Processing.Undecided =
			inv.GapColumns, inv.GapTables, inv.ConsentGaps, inv.Undecided
		if inv.Scanned != nil {
			d.Processing.Scanned = inv.Scanned.UTC().Format(time.RFC3339)
		}
		for _, t := range inv.Tables {
			pt := ProcessingTable{Table: t.Schema + "." + t.Table, Columns: []string{}, Gaps: t.Gaps, IndiaOnly: indiaOnly[t.Schema+"."+t.Table]}
			for _, c := range t.Columns {
				pt.Columns = append(pt.Columns, c.Column)
			}
			if e := t.Entry; e != nil {
				pt.Basis = branch.DPDPLabel(branch.DPDPWords.Bases, e.Basis)
				pt.Purpose, pt.Principals, pt.Retention, pt.ConsentColumn = e.Purpose, e.Principals, e.Keep.String(), e.ConsentColumn
				for _, pr := range e.Principals {
					if pr == "child" {
						pt.Children = true
					}
				}
				for _, n := range e.Notices {
					pt.Notices = append(pt.Notices, n.Version)
				}
			}
			d.Processing.Tables = append(d.Processing.Tables, pt)
		}
	}

	// 2. The people's rights.
	d.Rights = Rights{Source: "the rights the laws give, and the rights register (A2) for the period", Served: []RightServed{},
		Register: RegisterCounts{ByKind: map[string]int{}}}
	kinds := map[string]branch.RightsKind{}
	var order []string
	for _, law := range append([]string{branch.LawDPDP}, p.Laws...) {
		ks := branch.DPDPRightsKinds
		if law != branch.LawDPDP {
			ks = branch.GDPRRightsKinds
		}
		for _, k := range ks {
			if prev, ok := kinds[k.ID]; ok {
				if !strings.Contains(prev.Basis, k.Basis) {
					prev.Basis += "; " + k.Basis
					kinds[k.ID] = prev
				}
				continue
			}
			kinds[k.ID] = k
			order = append(order, k.ID)
		}
	}
	for _, id := range order {
		d.Rights.Served = append(d.Rights.Served, RightServed{Right: kinds[id].What, Basis: kinds[id].Basis, How: rightsHow[id]})
	}
	reqs, rerr := branch.RightsRequests(st, "")
	if rerr != nil {
		d.Rights.Note = "the register could not be read: " + rerr.Error()
	}
	var lateReqs, soonReqs []string
	for _, r := range reqs {
		in := !r.FiledAt.Before(since) && r.FiledAt.Before(until)
		if in {
			d.Rights.Register.Filed++
			d.Rights.Register.ByKind[r.Kind]++
		}
		if r.ClosedAt != nil && !r.ClosedAt.Before(since) && r.ClosedAt.Before(until) {
			d.Rights.Register.Closed++
		}
		if (in || r.State == "open") && strings.Contains(r.Clock.State, "late") {
			d.Rights.Register.Late++
		}
		if r.State == "open" {
			d.Rights.Register.Open++
			switch r.Clock.State {
			case "late":
				lateReqs = append(lateReqs, fmt.Sprintf("#%d %s, %s", r.ID, r.Kind, r.Clock.Left))
			case "soon":
				soonReqs = append(soonReqs, fmt.Sprintf("#%d %s, %s", r.ID, r.Kind, r.Clock.Left))
			}
		}
	}

	// 3. The safeguards.
	d.Safeguards = Safeguards{Source: "the Rule 6 safeguards evidence (11.4)", Rule6: []SafeguardLine{}}
	if ev, err := branch.SafeguardsEvidenceFor(st, branch.SafeguardsOptions{By: o.By, Access: access.SafeguardAccessOf(st)}); err != nil {
		d.Safeguards.Note = "the safeguards evidence could not be produced: " + err.Error()
	} else {
		d.Safeguards.Counts = ev.Summary
		for _, r := range ev.Rules {
			d.Safeguards.Rule6 = append(d.Safeguards.Rule6, SafeguardLine{Clause: r.Clause, Requirement: r.Requirement, Verdict: r.Verdict})
		}
	}
	if p.GDPR() {
		if g, err := branch.GDPRSecurityFor(st, branch.SafeguardsOptions{By: o.By, Access: access.SafeguardAccessOf(st)}); err == nil {
			d.Safeguards.Source += ", and the GDPR's Article 32 view (16.5)"
			for _, part := range g.Parts {
				d.Safeguards.GDPR = append(d.Safeguards.GDPR, SafeguardLine{Clause: "Art. " + part.Article, Requirement: part.Requirement, Verdict: part.Verdict})
			}
		}
	}

	// 4. The risks FoxByte sees.
	add := func(r Risk) {
		if r.Where == nil {
			r.Where = []string{}
		}
		d.Risks = append(d.Risks, r)
	}
	gaps := Risk{ID: "inventory-gaps", Title: "Confirmed personal data with no inventory entry", Source: "the DPDP inventory (11.1)"}
	if invErr != nil {
		gaps.Unknown, gaps.Note = true, invErr.Error()
	} else {
		gaps.Count = inv.GapColumns + inv.ConsentGaps
		for _, t := range inv.Tables {
			if t.Gaps > 0 {
				gaps.Where = append(gaps.Where, fmt.Sprintf("%s.%s: %d column(s)", t.Schema, t.Table, t.Gaps))
			}
			if t.ConsentGap != "" {
				gaps.Where = append(gaps.Where, fmt.Sprintf("%s.%s: resting on consent with no notice version", t.Schema, t.Table))
			}
		}
	}
	add(gaps)

	um := Risk{ID: "unmasked", Title: "Confirmed personal data no masking rule covers", Source: "the PII findings and masking rules (4, 7)"}
	if s, err := branch.UnmaskedPersonalData("main", ""); err != nil {
		um.Unknown, um.Note = true, err.Error()
	} else if !s.MaskingAvailable {
		um.Note = "masking is not in this licence: not counted"
	} else {
		um.Count, um.Where = s.NoRule, s.Examples
		if s.NoRule > len(s.Examples) && len(s.Examples) > 0 {
			um.Note = "the places are examples"
		}
	}
	add(um)

	aad := Risk{ID: "aadhaar", Title: "Aadhaar numbers held outside the vault", Source: "the Aadhaar exposure report (4.5)"}
	if rep, err := branch.AadhaarExposure("main"); err != nil {
		aad.Unknown, aad.Note = true, err.Error()
	} else if rep.Run == nil {
		aad.Note = "no exposure report has been run on main"
	} else {
		for _, c := range rep.Columns {
			aad.Count += int(c.Numbers)
			where := c.Schema + "." + c.Table + "." + c.Column
			if c.Path != "" {
				where += " " + c.Path
			}
			aad.Where = append(aad.Where, fmt.Sprintf("%s: %d number(s)", where, c.Numbers))
		}
	}
	add(aad)

	hard := Risk{ID: "hardening", Title: "Hardening checks failing at the basic level", Source: "the hardening report of main (3.2)"}
	if rep, err := branch.ProduceHardening("main"); err != nil {
		hard.Unknown, hard.Note = true, err.Error()
	} else {
		for _, c := range rep.Checks {
			if c.Level == "basic" && c.Status == "fail" {
				hard.Count++
				hard.Where = append(hard.Where, c.ID+": "+c.Title)
			}
		}
	}
	add(hard)

	rr := Risk{ID: "rights-late", Title: "Rights requests late, or due within 7 days", Source: "the rights register (A2)", Count: len(lateReqs) + len(soonReqs)}
	if rerr != nil {
		rr.Unknown, rr.Note = true, rerr.Error()
	}
	for _, l := range lateReqs {
		rr.Where = append(rr.Where, "late: "+l)
	}
	for _, s := range soonReqs {
		rr.Where = append(rr.Where, "due soon: "+s)
	}
	add(rr)

	br := Risk{ID: "breaches", Title: "Breaches open, or past a deadline", Source: "the breach register (16.5)"}
	if bs, err := branch.Breaches(st); err != nil {
		br.Unknown, br.Note = true, err.Error()
	} else {
		for _, b := range bs {
			var late []string
			for _, c := range b.Clocks {
				if c.State == "late" {
					late = append(late, c.ID)
				}
			}
			if b.State == "open" || len(late) > 0 {
				br.Count++
				w := fmt.Sprintf("#%d %s (%s)", b.ID, b.Title, b.State)
				if len(late) > 0 {
					w += ": late " + strings.Join(late, ", ")
				}
				br.Where = append(br.Where, w)
			}
		}
	}
	add(br)

	io := Risk{ID: "india-only", Title: "Tables marked India-only with a flow abroad, or to no country recorded", Source: "the transfers map (A4)"}
	for _, t := range d.Transfers.IndiaOnly {
		if len(t.Warnings) > 0 {
			io.Count++
			io.Where = append(io.Where, t.Table+": "+strings.Join(t.Warnings, "; "))
		}
	}
	add(io)

	tg := Risk{ID: "transfer-gaps", Title: "Places data goes with no country recorded", Source: "the transfers map (A4)", Count: d.Transfers.Gaps}
	for _, pl := range d.Transfers.Places {
		if pl.Gap {
			tg.Where = append(tg.Where, pl.Name)
		}
	}
	add(tg)

	ar := Risk{ID: "access-review", Title: "Access reviews not signed off", Source: "access review campaigns (4.9)"}
	if !edition.Has(edition.AccessReview) {
		ar.Note = "access review is not in this licence: not counted"
	} else if cs, err := access.Campaigns(st); err != nil {
		ar.Unknown, ar.Note = true, err.Error()
	} else {
		for _, c := range cs {
			if c.SignedAt == nil {
				ar.Count++
				w := fmt.Sprintf("#%d %s: %d line(s) undecided", c.ID, c.Name, c.Undecided)
				if c.Overdue {
					w += ", past its deadline"
				}
				ar.Where = append(ar.Where, w)
			}
		}
		if last, due, _, err := access.CampaignDue(st); err == nil && due {
			ar.Count++
			if last == nil {
				ar.Where = append(ar.Where, "no campaign has ever been signed off")
			} else {
				ar.Where = append(ar.Where, "the last was signed off on "+last.Format("2006-01-02")+": one is due")
			}
		}
	}
	add(ar)

	if v, err := branch.SDFStatusView(st); err == nil && v.On {
		cy := Risk{ID: "sdf-cycles", Title: "SDF cycles ended with no audit pack given to the auditor", Source: "the SDF status (A4)", Count: len(v.Unclosed)}
		for _, u := range v.Unclosed {
			cy.Where = append(cy.Where, fmt.Sprintf("cycle %d, %s to %s", u.N, u.Start, u.End))
		}
		add(cy)
	}
	sort.SliceStable(d.Risks, func(i, j int) bool { return d.Risks[i].Count > 0 && d.Risks[j].Count == 0 })
	return d, nil
}
