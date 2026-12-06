//go:build enterprise

// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/edition"
)

func rightsLicensed(t *testing.T, laws ...string) *auth.Store {
	t.Helper()
	rightsAt(t)
	if err := savePrivacy(PrivacySettings{Laws: laws}); err != nil {
		t.Fatal(err)
	}
	edition.SetEntitlement(func(f edition.Feature) bool { return f == edition.DPDP })
	t.Cleanup(func() { edition.SetEntitlement(nil) })
	return erasureStore(t)
}

// A request is filed under a law the install follows, as one of that law's
// kinds; only the identifier's last four characters are kept.
func TestARightsRequestIsFiledUnderItsLaw(t *testing.T) {
	s := rightsLicensed(t, LawDPDP)
	v, err := FileRights(s, RightsFile{Kind: "grievance", Ref: "TKT-88", IdentKind: "mobile", Identifier: "+91 98765 43210"}, "dpo", "cli")
	if err != nil {
		t.Fatal(err)
	}
	if v.Law != LawDPDP || v.IdentLast4 != "3210" || !v.Clock.Law || v.State != "open" || v.VerifiedAt != nil {
		t.Fatalf("filed: %+v", v)
	}
	b, _ := json.Marshal(v)
	if strings.Contains(string(b), "98765") {
		t.Fatalf("the number is not kept: %s", b)
	}
	for _, c := range []struct {
		f    RightsFile
		want string
	}{
		{RightsFile{Kind: "restriction", IdentKind: "email", Identifier: "a@b.com"}, "one of access, correction, erasure, grievance, nomination"},
		{RightsFile{Kind: "access", IdentKind: "aadhaar", Identifier: "1234"}, "the identifier is one of"},
		{RightsFile{Kind: "access", IdentKind: "email"}, "give the identifier"},
		{RightsFile{Law: LawGDPR, Kind: "access", IdentKind: "email", Identifier: "a@b.com"}, "this install follows dpdp"},
		{RightsFile{Kind: "access", IdentKind: "email", Identifier: "a@b.com", ReceivedAt: time.Now().Add(time.Hour)}, "not in the future"},
		{RightsFile{Kind: "access", IdentKind: "email", Identifier: "a@b.com", Verified: &RightsVerification{Method: "other"}}, "say how"},
	} {
		if _, err := FileRights(s, c.f, "dpo", "cli"); !errors.Is(err, ErrInvalidRequest) || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%+v: %v, want %q", c.f, err, c.want)
		}
	}
	if _, err := SetRightsPeriod(91, "dpo"); err == nil {
		t.Fatal("not beyond ninety days")
	}
	if _, err := SetRightsPeriod(30, "dpo"); err != nil {
		t.Fatal(err)
	}
	w, _ := FileRights(s, RightsFile{Kind: "access", IdentKind: "email", Identifier: "a@b.com"}, "dpo", "cli")
	if d := w.DueAt.Sub(w.ReceivedAt); d != 30*24*time.Hour || w.Clock.Law {
		t.Fatalf("a shorter period for new requests, FoxByte's: %s %+v", d, w.Clock)
	}
}

// Both laws: the request names its law; the GDPR's kinds include
// restriction, portability and objection.
func TestUnderBothLawsTheRequestNamesItsLaw(t *testing.T) {
	s := rightsLicensed(t, LawDPDP, LawUKGDPR)
	if _, err := FileRights(s, RightsFile{Kind: "access", IdentKind: "email", Identifier: "a@b.com"}, "dpo", "cli"); err == nil ||
		!strings.Contains(err.Error(), "--law") {
		t.Fatalf("which law: %v", err)
	}
	v, err := FileRights(s, RightsFile{Law: LawUKGDPR, Kind: "portability", IdentKind: "email", Identifier: "a@b.com"}, "dpo", "cli")
	if err != nil || v.LawName != "the UK GDPR" || !v.DueAt.Equal(v.ReceivedAt.AddDate(0, 1, 0)) {
		t.Fatalf("the UK GDPR's month: %+v %v", v, err)
	}
	// Each law's kinds, and a consent's withdrawal under both (A3).
	if ks := RightsKindsFor(); len(ks[LawDPDP]) != 6 || len(ks[LawUKGDPR]) != 7 {
		t.Fatalf("each law's kinds: %v", ks)
	}
}

// An action for a request needs the person verified, a kind the action
// serves, and the same person; it is then linked to the request.
func TestAnActionForARequestNeedsItVerified(t *testing.T) {
	s := rightsLicensed(t, LawDPDP)
	v, _ := FileRights(s, RightsFile{Kind: "erasure", Ref: "T-1", IdentKind: "email", Identifier: "asha@example.com"}, "dpo", "cli")
	if _, _, err := RightsForAction(s, v.ID, "erasure", asha); err == nil || !strings.Contains(err.Error(), "not verified") {
		t.Fatalf("unverified: %v", err)
	}
	if _, err := VerifyRights(s, v.ID, RightsVerification{Method: "signed-in", By: "the app"}, "dpo"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := RightsForAction(s, v.ID, "access", asha); err == nil || !strings.Contains(err.Error(), "is a erasure request") &&
		!strings.Contains(err.Error(), "erasure request") {
		t.Fatalf("access does not serve an erasure request: %v", err)
	}
	if _, _, err := RightsForAction(s, v.ID, "erasure", []ErasureValue{{Category: "email", Value: "ravi@example.com"}}); err == nil ||
		!strings.Contains(err.Error(), "email …asha@") {
		t.Fatalf("another person: %v", err)
	}
	if _, note, err := RightsForAction(s, v.ID, "erasure", asha); err != nil || note != "" {
		t.Fatalf("verified, the same person: %v %q", err, note)
	}
	if err := LinkRights(s, v.ID, "erasure", "12", "2 tables, 3 rows", "dpo"); err != nil {
		t.Fatal(err)
	}
	got, _ := RightsOf(s, v.ID)
	if len(got.Links) != 1 || got.Links[0].Ref != "12" || got.VerifyMethod != "signed-in" || got.VerifiedBy != "the app" || got.VerifyRecordedBy != "dpo" {
		t.Fatalf("linked and verified: %+v", got)
	}
}

// Done needs the person verified; refused needs a note; a closed request
// takes nothing more.
func TestClosingARequestNeedsItsOutcome(t *testing.T) {
	s := rightsLicensed(t, LawDPDP)
	v, _ := FileRights(s, RightsFile{Kind: "grievance", IdentKind: "customer-id", Identifier: "C-1009"}, "dpo", "cli")
	if _, err := CloseRights(s, v.ID, "done", "answered", "dpo"); err == nil || !strings.Contains(err.Error(), "not verified") {
		t.Fatalf("done, unverified: %v", err)
	}
	if _, err := CloseRights(s, v.ID, "refused", "", "dpo"); err == nil {
		t.Fatal("an outcome needs its note")
	}
	c, err := CloseRights(s, v.ID, "refused", "not a customer of ours", "dpo")
	if err != nil || c.State != "closed" || c.Clock.State != "met" {
		t.Fatalf("closed: %+v %v", c, err)
	}
	if _, err := VerifyRights(s, v.ID, RightsVerification{Method: "code"}, "dpo"); !errors.Is(err, ErrRightsClosed) {
		t.Fatalf("closed: %v", err)
	}
}

// The GDPR's month extends once, by one or two months, before it is up; the
// DPDP Act's period does not.
func TestOnlyTheGDPRsMonthExtends(t *testing.T) {
	s := rightsLicensed(t, LawDPDP, LawGDPR)
	d, _ := FileRights(s, RightsFile{Law: LawDPDP, Kind: "access", IdentKind: "email", Identifier: "a@b.com"}, "dpo", "cli")
	if _, err := ExtendRights(s, d.ID, 2, "many requests"); err == nil || !strings.Contains(err.Error(), "no extension") {
		t.Fatalf("DPDP: %v", err)
	}
	rec := time.Now().UTC().Add(-time.Hour)
	g, _ := FileRights(s, RightsFile{Law: LawGDPR, Kind: "access", IdentKind: "email", Identifier: "a@b.com", ReceivedAt: rec}, "dpo", "cli")
	if _, err := ExtendRights(s, g.ID, 3, "x"); err == nil {
		t.Fatal("at most two months")
	}
	if _, err := ExtendRights(s, g.ID, 2, ""); err == nil {
		t.Fatal("with the reasons")
	}
	e, err := ExtendRights(s, g.ID, 2, "a complex request across five systems")
	if err != nil || !e.DueAt.Equal(e.ReceivedAt.AddDate(0, 3, 0)) || !strings.Contains(e.Clock.Basis, "five systems") {
		t.Fatalf("extended: %+v %v", e, err)
	}
	if _, err := ExtendRights(s, g.ID, 1, "again"); err == nil || !strings.Contains(err.Error(), "extended already") {
		t.Fatalf("once: %v", err)
	}
	old, _ := FileRights(s, RightsFile{Law: LawGDPR, Kind: "access", IdentKind: "email", Identifier: "a@b.com", ReceivedAt: time.Now().AddDate(0, -2, 0)}, "dpo", "cli")
	if _, err := ExtendRights(s, old.ID, 1, "late"); err == nil || !strings.Contains(err.Error(), "the month is up") {
		t.Fatalf("after the month: %v", err)
	}
}

// The webhook is warned seven days before a deadline and when it passes,
// once each, signed; an intake key's requests are listed for it alone.
func TestTheRegisterWarnsTheWebhook(t *testing.T) {
	s := rightsLicensed(t, LawDPDP)
	var got []RightsWarning
	old := postBreach
	postBreach = func(n BreachNotify, body []byte) error {
		if n.Secret == "" || n.URL != "https://hooks.example/r" {
			t.Fatalf("signed, to the address: %+v", n)
		}
		var w RightsWarning
		_ = json.Unmarshal(body, &w)
		got = append(got, w)
		return nil
	}
	t.Cleanup(func() { postBreach = old })
	if _, err := SetRightsNotify("https://hooks.example/r", "dpo"); err != nil {
		t.Fatal(err)
	}
	rec := time.Now().UTC().Add(-85 * 24 * time.Hour)
	soon, _ := FileRights(s, RightsFile{Kind: "access", Ref: "A", IdentKind: "email", Identifier: "a@b.com", ReceivedAt: rec}, "intake:app", "intake:k1")
	late, _ := FileRights(s, RightsFile{Kind: "grievance", Ref: "B", IdentKind: "email", Identifier: "c@d.com", ReceivedAt: rec.Add(-10 * 24 * time.Hour)}, "dpo", "cli")
	fresh, _ := FileRights(s, RightsFile{Kind: "access", Ref: "C", IdentKind: "email", Identifier: "e@f.com"}, "dpo", "cli")
	n, err := RightsSweep(s)
	if err != nil || n != 3 {
		t.Fatalf("7d for one, 7d and late for the other: %d %v %+v", n, err, got)
	}
	if n, _ = RightsSweep(s); n != 0 {
		t.Fatalf("once each: %d", n)
	}
	kinds := map[int64][]string{}
	for _, w := range got {
		kinds[w.Request] = append(kinds[w.Request], w.Kind)
	}
	if strings.Join(kinds[soon.ID], ",") != "7d" || strings.Join(kinds[late.ID], ",") != "7d,late" || len(kinds[fresh.ID]) != 0 {
		t.Fatalf("warnings: %v", kinds)
	}
	mine, _ := RightsRequests(s, "intake:k1")
	if len(mine) != 1 || mine[0].ID != soon.ID {
		t.Fatalf("an intake key's own: %+v", mine)
	}
}
