// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/edition"
)

func privacyAt(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	old := privacySettingsPath
	privacySettingsPath = func() string { return filepath.Join(dir, "privacy.json") }
	t.Cleanup(func() { privacySettingsPath = old })
}

// An install follows the DPDP Act until it chooses; choosing needs each
// law's licence.
func TestTheLawsAreTheInstallsToChoose(t *testing.T) {
	privacyAt(t)
	if p := LoadPrivacy(); len(p.Laws) != 1 || p.Laws[0] != LawDPDP || p.GDPR() {
		t.Fatalf("the default: %+v", p)
	}
	if _, err := SetPrivacyLaws([]string{"ccpa"}, "me"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("not a law: %v", err)
	}
	edition.SetEntitlement(nil)
	t.Cleanup(func() { edition.SetEntitlement(nil) })
	if _, err := SetPrivacyLaws([]string{"gdpr"}, "me"); !errors.Is(err, ErrNotLicensed) {
		t.Fatalf("without the licence: %v", err)
	}
	if _, err := SetPrivacyController(PrivacyController{Name: "Acme"}, "me"); !errors.Is(err, ErrNotLicensed) {
		t.Fatalf("the controller without the licence: %v", err)
	}
	// The DPDP Act's feature names them too: its breach notices need a
	// contact. (A Standard build has no features to grant.)
	if edition.Enterprise {
		edition.SetEntitlement(func(f edition.Feature) bool { return f == edition.DPDP })
		if p, err := SetPrivacyController(PrivacyController{Name: "Acme", Contact: "privacy@acme.example"}, "me"); err != nil || p.Controller.Contact != "privacy@acme.example" {
			t.Fatalf("the controller under the dpdp feature: %v %+v", err, p.Controller)
		}
		edition.SetEntitlement(nil)
	}
	if _, err := GDPRRecordOf("main"); !errors.Is(err, ErrNotLicensed) {
		t.Fatalf("the record without the licence: %v", err)
	}
}

func gdprEntry() DPDPEntry {
	return DPDPEntry{Schema: "public", Table: "patients", Purpose: "Care", Principals: []string{"customer"},
		Keep:      DPDPKeep{Count: 8, Unit: "years", From: "contract_end", Reason: "law", Citation: "Health records law"},
		GDPRBasis: "6b", GDPRSpecial: []string{"health"}, GDPRCondition: "9h",
		Recipients: []string{"Our hosting provider", " "}, Transfers: []GDPRTransfer{{Country: "India", Safeguard: "scc"}}}
}

// The GDPR's fields are asked of an install that follows it, and kept from
// one that does not; the DPDP basis only where the DPDP Act is followed.
func TestAnEntrysGDPRFieldsFollowTheLaws(t *testing.T) {
	privacyAt(t)
	if _, err := CheckDPDPEntry(gdprEntry()); err == nil || !strings.Contains(err.Error(), "basis is one of") {
		t.Fatalf("the DPDP Act alone asks its basis: %v", err)
	}
	e := gdprEntry()
	e.Basis = "consent"
	if _, err := CheckDPDPEntry(e); err == nil || !strings.Contains(err.Error(), "does not follow the GDPR") {
		t.Fatalf("GDPR fields on an install that does not follow it: %v", err)
	}
	if err := savePrivacy(PrivacySettings{Laws: []string{LawGDPR}}); err != nil {
		t.Fatal(err)
	}
	got, err := CheckDPDPEntry(gdprEntry())
	if err != nil || got.Basis != "" || len(got.Recipients) != 1 || got.GDPRSpecial[0] != "health" {
		t.Fatalf("the GDPR alone, no DPDP basis: %v %+v", err, got)
	}
	for _, c := range []struct {
		what string
		edit func(*DPDPEntry)
		want string
	}{
		{"no Article 6 basis", func(e *DPDPEntry) { e.GDPRBasis = "" }, "Art. 6(1)"},
		{"special categories with no condition", func(e *DPDPEntry) { e.GDPRCondition = "" }, "Article 9(2) condition"},
		{"a condition with no special category", func(e *DPDPEntry) { e.GDPRSpecial = nil }, "for special categories"},
		{"a special category that is not one", func(e *DPDPEntry) { e.GDPRSpecial = []string{"shoe size"} }, "special category is one of"},
		{"a transfer on no safeguard", func(e *DPDPEntry) { e.Transfers = []GDPRTransfer{{Country: "India", Safeguard: "trust"}} }, "is on one of"},
		{"a transfer to nowhere", func(e *DPDPEntry) { e.Transfers = []GDPRTransfer{{Country: "", Safeguard: "scc"}} }, "names the country"},
	} {
		e := gdprEntry()
		c.edit(&e)
		if _, err := CheckDPDPEntry(e); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.what, err)
		}
	}
	// Criminal data alone needs no Article 9(2) condition (it is Article 10's).
	e = gdprEntry()
	e.GDPRSpecial, e.GDPRCondition = []string{"criminal"}, ""
	if _, err := CheckDPDPEntry(e); err != nil {
		t.Fatalf("criminal data: %v", err)
	}
	// Both laws: both bases.
	if err := savePrivacy(PrivacySettings{Laws: []string{LawDPDP, LawUKGDPR}}); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckDPDPEntry(gdprEntry()); err == nil {
		t.Fatal("both laws, no DPDP basis")
	}
	if p := LoadPrivacy(); p.GDPRName() != "the UK GDPR" {
		t.Fatalf("named: %s", p.GDPRName())
	}
}

// The record: one activity per entry, gaps for what it cannot describe.
func TestTheRecordOfProcessing(t *testing.T) {
	at := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC)
	te := gdprEntry()
	te.SetBy, te.SetAt = "dpo@acme.example", at
	col := gdprEntry()
	col.Column, col.GDPRBasis, col.GDPRSpecial, col.GDPRCondition, col.Purpose = "national_id", "6c", nil, "", "=HYPERLINK(\"x\")"
	noBasis := gdprEntry()
	noBasis.Table, noBasis.GDPRBasis = "leads", ""
	inv := DPDPInventory{Branch: "main", Tables: []DPDPTable{
		{Schema: "public", Table: "patients", Entry: &te, Columns: []DPDPColumn{
			{Column: "email", Categories: []string{"email"}, By: "table"},
			{Column: "phone", Categories: []string{"phone", "email"}, By: "table"},
			{Column: "national_id", Categories: []string{"aadhaar"}, By: "column", Override: &col},
		}},
		{Schema: "public", Table: "leads", Entry: &noBasis, Columns: []DPDPColumn{{Column: "email", Categories: []string{"email"}, By: "table"}}},
		{Schema: "public", Table: "visits", Columns: []DPDPColumn{{Column: "note", Categories: []string{"phone"}}}},
	}}
	r := BuildGDPRRecord(inv, PrivacySettings{Laws: []string{LawGDPR}})
	if r.Law != "the GDPR" || len(r.Activities) != 2 {
		t.Fatalf("activities: %+v", r)
	}
	a := r.Activities[1]
	if a.Place != "public.patients" || strings.Join(a.Data, " ") != "email phone" || a.Condition == "" || a.Special[0] != "Health" ||
		a.Retention == "" || a.Transfers[0].Country != "India" {
		t.Fatalf("the table's activity: %+v", a)
	}
	if r.Activities[0].Place != "public.patients.national_id" || strings.Join(r.Activities[0].Data, " ") != "aadhaar" {
		t.Fatalf("the column's own: %+v", r.Activities[0])
	}
	want := []string{"public.leads: its entry gives no GDPR basis", "public.visits: no entry", "the controller is not named (fox privacy controller)"}
	if strings.Join(r.Gaps, "|") != strings.Join(want, "|") {
		t.Fatalf("gaps: %q", r.Gaps)
	}
	var b bytes.Buffer
	if err := WriteGDPRRecordCSV(&b, r); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "place,purpose,basis,data_subjects") || !strings.Contains(b.String(), `'=HYPERLINK`) {
		t.Fatalf("the CSV: %s", b.String())
	}
}

func TestAnAccessExportAsCSV(t *testing.T) {
	x := AccessExport{Tables: []AccessTable{{Schema: "public", Table: "users", Rows: []map[string]any{
		{"id": 7.0, "email": "a@x.example", "tags": []any{"a"}, "note": "=1+1", "gone": nil},
	}}}}
	var b bytes.Buffer
	if err := WriteAccessCSV(&b, x); err != nil {
		t.Fatal(err)
	}
	got := b.String()
	for _, w := range []string{"schema,table,row,column,value", "public,users,1,email,a@x.example", `public,users,1,tags,"[""a""]"`,
		"public,users,1,id,7", "public,users,1,note,'=1+1", "public,users,1,gone,\n"} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in %s", w, got)
		}
	}
}
