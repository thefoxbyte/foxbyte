// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"encoding/csv"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// The record of processing activities (point 16.1; Article 30(1)), from a
// branch's inventory: one activity for each table's entry and each column's
// own, with its purpose, basis, data subjects, the personal data a reviewer
// confirmed, the special categories and their condition, the recipients,
// the transfers and their safeguard, the retention, and the controller's
// details and measures. What the database cannot know is said as a gap.

// GDPRActivity is one processing activity in the record.
type GDPRActivity struct {
	Place      string         `json:"place"`
	Purpose    string         `json:"purpose"`
	Basis      string         `json:"basis"`
	BasisLabel string         `json:"basisLabel"`
	Subjects   []string       `json:"subjects"`
	Data       []string       `json:"data"`
	Special    []string       `json:"special"`
	Condition  string         `json:"condition"`
	Recipients []string       `json:"recipients"`
	Transfers  []GDPRTransfer `json:"transfers"`
	Retention  string         `json:"retention"`
	SetBy      string         `json:"setBy"`
	SetAt      time.Time      `json:"setAt"`
}

// GDPRRecord is the record.
type GDPRRecord struct {
	Law        string            `json:"law"`
	Branch     string            `json:"branch"`
	Made       time.Time         `json:"made"`
	Controller PrivacyController `json:"controller"`
	Activities []GDPRActivity    `json:"activities"`
	// Gaps are tables holding confirmed personal data the record cannot
	// describe: no entry, or an entry with no GDPR basis.
	Gaps   []string `json:"gaps"`
	Limits []string `json:"limits"`
}

// GDPRRecordLimits are what the record cannot claim.
var GDPRRecordLimits = []string{
	"The record is built from this branch's inventory and the personal data reviewers confirmed in it; processing outside this database is not in it.",
	"Recipients, transfers and the measures are what the controller recorded; FoxByte does not see where data goes after it leaves the database.",
	"FoxByte's reading of the GDPR is not legal advice: a privacy lawyer should review the record before anyone relies on it.",
}

// GDPRRecordOf is a branch's record. It needs the gdpr feature and an
// install that follows the GDPR.
func GDPRRecordOf(name string) (GDPRRecord, error) {
	if err := requireFeature(edition.GDPR); err != nil {
		return GDPRRecord{}, err
	}
	p := LoadPrivacy()
	if !p.GDPR() {
		return GDPRRecord{}, ErrNotGDPR
	}
	inv, err := DPDPInventoryOf(name)
	if err != nil {
		return GDPRRecord{}, err
	}
	return BuildGDPRRecord(inv, p), nil
}

// ErrNotGDPR is a GDPR export asked of an install that does not follow it.
var ErrNotGDPR = errorsNew("this install does not follow the GDPR: choose it with fox privacy laws")

// BuildGDPRRecord puts the record together from an inventory.
func BuildGDPRRecord(inv DPDPInventory, p PrivacySettings) GDPRRecord {
	r := GDPRRecord{Law: p.GDPRName(), Branch: inv.Branch, Made: time.Now().UTC(), Controller: p.Controller,
		Activities: []GDPRActivity{}, Gaps: []string{}, Limits: GDPRRecordLimits}
	label := func(cs []DPDPChoice, vs []string) []string {
		out := []string{}
		for _, v := range vs {
			out = append(out, DPDPLabel(cs, v))
		}
		return out
	}
	activity := func(place string, e *DPDPEntry, data []string) GDPRActivity {
		a := GDPRActivity{Place: place, Purpose: e.Purpose, Basis: e.GDPRBasis, BasisLabel: DPDPLabel(GDPRWords.Bases, e.GDPRBasis),
			Subjects: label(DPDPWords.Principals, e.Principals), Data: data, Special: label(GDPRWords.Special, e.GDPRSpecial),
			Recipients: e.Recipients, Transfers: e.Transfers, Retention: e.Keep.String(), SetBy: e.SetBy, SetAt: e.SetAt}
		if e.GDPRCondition != "" {
			a.Condition = DPDPLabel(GDPRWords.Conditions, e.GDPRCondition)
		}
		if a.Recipients == nil {
			a.Recipients = []string{}
		}
		if a.Transfers == nil {
			a.Transfers = []GDPRTransfer{}
		}
		return a
	}
	for _, t := range inv.Tables {
		place := t.Schema + "." + t.Table
		var tableData []string
		seen := map[string]bool{}
		for _, c := range t.Columns {
			if c.By == "column" && c.Override != nil {
				if c.Override.GDPRBasis == "" {
					r.Gaps = append(r.Gaps, place+"."+c.Column+": its entry gives no GDPR basis")
					continue
				}
				r.Activities = append(r.Activities, activity(place+"."+c.Column, c.Override, c.Categories))
				continue
			}
			for _, cat := range c.Categories {
				if !seen[cat] {
					seen[cat] = true
					tableData = append(tableData, cat)
				}
			}
		}
		sort.Strings(tableData)
		switch {
		case t.Entry == nil && len(tableData) > 0:
			r.Gaps = append(r.Gaps, place+": no entry")
		case t.Entry != nil && t.Entry.GDPRBasis == "":
			r.Gaps = append(r.Gaps, place+": its entry gives no GDPR basis")
		case t.Entry != nil:
			r.Activities = append(r.Activities, activity(place, t.Entry, tableData))
		}
	}
	if p.Controller.Name == "" {
		r.Gaps = append(r.Gaps, "the controller is not named (fox privacy controller)")
	}
	return r
}

// GDPRRecordCSVHeader is the record's CSV, one activity a row.
var GDPRRecordCSVHeader = []string{"place", "purpose", "basis", "data_subjects", "personal_data", "special_categories",
	"article_9_condition", "recipients", "transfers", "retention", "controller", "dpo", "set_by", "set_at"}

// WriteGDPRRecordCSV writes it.
func WriteGDPRRecordCSV(w io.Writer, r GDPRRecord) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(GDPRRecordCSVHeader); err != nil {
		return err
	}
	for _, a := range r.Activities {
		var ts []string
		for _, t := range a.Transfers {
			ts = append(ts, t.Country+" ("+DPDPLabel(GDPRWords.Safeguards, t.Safeguard)+")")
		}
		row := []string{a.Place, a.Purpose, a.BasisLabel, strings.Join(a.Subjects, "; "), strings.Join(a.Data, " "),
			strings.Join(a.Special, "; "), a.Condition, strings.Join(a.Recipients, "; "), strings.Join(ts, "; "), a.Retention,
			r.Controller.Name, r.Controller.DPO, a.SetBy, a.SetAt.UTC().Format(time.RFC3339)}
		for i := range row {
			row[i] = dpdpCell(row[i])
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
