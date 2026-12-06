// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
)

func rightsAt(t *testing.T) {
	t.Helper()
	privacyAt(t)
	dir := t.TempDir()
	old := rightsSettingsPathFn
	rightsSettingsPathFn = func() string { return filepath.Join(dir, "rights.json") }
	t.Cleanup(func() { rightsSettingsPathFn = old })
}

// The register keeps an identifier's last four characters, read as a person
// writes it, so the same person matches however the number was typed.
func TestAnIdentifierIsKeptByItsLastFour(t *testing.T) {
	for _, c := range []struct{ kind, v, want string }{
		{"mobile", "+91 98765-43210", "3210"},
		{"mobile", "9876543210", "3210"},
		{"email", " Asha@Example.COM ", "asha@"},
		{"email", "al@example.com", "al@"},
		{"email", "asha.rao@example.com", ".rao@"},
		{"customer-id", "CUST 0042", "0042"},
		{"username", "ab", "ab"},
		{"other", "short", "rt"},
	} {
		if got := identLast4(c.kind, c.v); got != c.want {
			t.Fatalf("%s %q: %q, want %q", c.kind, c.v, got, c.want)
		}
	}
}

// The DPDP Act's period is in days; the GDPR's is a calendar month.
func TestEachLawsDeadline(t *testing.T) {
	rec := time.Date(2026, 1, 31, 10, 0, 0, 0, time.UTC)
	if got := rightsDue(LawDPDP, "access", rec, 90); !got.Equal(rec.Add(90 * 24 * time.Hour)) {
		t.Fatalf("DPDP: %s", got)
	}
	if got := rightsDue(LawGDPR, "access", rec, 90); !got.Equal(rec.AddDate(0, 1, 0)) {
		t.Fatalf("GDPR: %s", got)
	}
}

// A grievance's ninety days are the law's; access's are FoxByte's default,
// and the clock says which.
func TestTheClockSaysWhoseDeadlineItIs(t *testing.T) {
	rec := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	r := auth.RightsRequest{Law: LawDPDP, Kind: "grievance", ReceivedAt: rec, DueAt: rec.Add(90 * 24 * time.Hour), State: "open"}
	c := rightsClock(r, rec.Add(24*time.Hour))
	if !c.Law || !strings.Contains(c.Basis, "Rule 14(3)") || c.State != "due" || c.Left != "89 days left" {
		t.Fatalf("a grievance: %+v", c)
	}
	r.Kind = "access"
	if c = rightsClock(r, rec.Add(85*24*time.Hour)); c.Law || !strings.Contains(c.Basis, "FoxByte's default") || c.State != "soon" {
		t.Fatalf("access, five days left: %+v", c)
	}
	if c = rightsClock(r, rec.Add(91*24*time.Hour)); c.State != "late" || c.Left != "late by 24h00m" {
		t.Fatalf("late: %+v", c)
	}
	closed := rec.Add(92 * 24 * time.Hour)
	r.State, r.ClosedAt = "closed", &closed
	if c = rightsClock(r, closed); c.State != "closed late" {
		t.Fatalf("closed after the deadline: %+v", c)
	}
	g := auth.RightsRequest{Law: LawGDPR, Kind: "erasure", ReceivedAt: rec, DueAt: rec.AddDate(0, 1, 0), State: "open"}
	if c = rightsClock(g, rec); !c.Law || !strings.Contains(c.Basis, "Art. 12(3)") {
		t.Fatalf("GDPR: %+v", c)
	}
}

// An action names the request's person, by the identifier's last four; one
// FoxByte does not find people by is not matched, and says so.
func TestAnActionNamesTheRequestsPerson(t *testing.T) {
	r := auth.RightsRequest{IdentKind: "mobile", IdentLast4: "3210"}
	if ok, _ := samePerson(r, []ErasureValue{{Category: "email", Value: "x@3210"}, {Value: "+91 98765 43210"}}); !ok {
		t.Fatal("the mobile number, written another way, is the same person")
	}
	if ok, _ := samePerson(r, []ErasureValue{{Category: "mobile", Value: "9876500000"}}); ok {
		t.Fatal("another number is not")
	}
	r = auth.RightsRequest{IdentKind: "customer-id", IdentLast4: "0042"}
	if ok, note := samePerson(r, []ErasureValue{{Category: "email", Value: "a@b.c"}}); !ok || !strings.Contains(note, "not matched") {
		t.Fatalf("a customer ID is not checked, and that is said: %v %q", ok, note)
	}
}

func TestTheRegisterNeedsTheLicence(t *testing.T) {
	rightsAt(t)
	s := erasureStore(t)
	if _, err := FileRights(s, RightsFile{Kind: "access", IdentKind: "email", Identifier: "a@b.com"}, "dpo", "cli"); !errors.Is(err, ErrRightsLicence) {
		t.Fatalf("without the gdpr or dpdp feature: %v", err)
	}
	if vs, err := RightsRequests(s, ""); err != nil || len(vs) != 0 {
		t.Fatalf("reading is free: %v %v", vs, err)
	}
}
