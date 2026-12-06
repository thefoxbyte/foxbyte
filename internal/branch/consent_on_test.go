//go:build enterprise

// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"errors"
	"strings"
	"testing"

	"github.com/thefoxbyte/foxbyte/internal/auth"
)

// consentOnForTest stands the engines in: main's inventory has a table
// resting on consent with a consent column, one on another basis, and one
// kept by a law.
type fakeConsent struct {
	restricted [][]ConsentMatch
	scopes     [][]string
	ids        []map[string]ConsentIDHashes
}

func consentOnForTest(t *testing.T, laws ...string) (*auth.Store, *fakeConsent) {
	t.Helper()
	s := rightsLicensed(t, laws...)
	fc := &fakeConsent{}
	f := &fakeErasure{plan: ErasurePlan{Branch: "main", Rows: 1, Matched: 1}, fp: "fp1"}
	f.install(t)
	erasure.PlanIn = func(b string, vs []ErasureValue, ev map[string]string, actor string, seed ErasureSeed, vr []string, scope ErasureScope) (ErasurePlan, string, ErasureSeed, error) {
		fc.scopes = append(fc.scopes, scope.Tables)
		fc.ids = append(fc.ids, scope.IDs)
		p, fp, sd, err := erasure.Plan(b, vs, ev, actor, seed, vr)
		p.Scope, p.ScopeIDs = scope.Tables, scope.IDs
		return p, fp, sd, err
	}
	old := consentEng
	SetConsentEngine(ConsentEngine{
		RestrictIn: func(b, uid string, _ []ErasureValue, tables []ConsentMatch, _ string) (PrivacyBranch, error) {
			fc.restricted = append(fc.restricted, tables)
			return PrivacyBranch{Branch: b, Rows: 2, Tables: []string{tables[0].Table}}, nil
		},
		Show: func(b string, _ []ErasureValue, tables []ConsentMatch) ([]ConsentRows, error) {
			out := []ConsentRows{}
			for _, m := range tables {
				out = append(out, ConsentRows{Table: m.Table, Rows: 2, ConsentColumn: m.ConsentColumn, IDs: map[string]int{"c-5521": 2}})
			}
			return out, nil
		},
	})
	oldInv, oldRT := consentInventory, realtimeTablesOn
	consentInventory = func(string) (DPDPInventory, error) {
		news := goodEntry()
		news.Table, news.ConsentColumn, news.OnErasure = "newsletter", "consent_id", EraseDelete
		news.GDPRBasis = "6a"
		orders := goodEntry()
		orders.Table, orders.Basis = "orders", "7a"
		kyc := goodEntry()
		kyc.Table, kyc.Keep = "kyc", DPDPKeep{Count: 5, Unit: "years", From: "account_closed", Reason: "law", Citation: "PMLA s.12"}
		return DPDPInventory{Tables: []DPDPTable{
			{Schema: "public", Table: "newsletter", Entry: &news},
			{Schema: "public", Table: "orders", Entry: &orders},
			{Schema: "public", Table: "kyc", Entry: &kyc},
		}}, nil
	}
	realtimeTablesOn = func(string) (map[string]bool, error) { return map[string]bool{"public.newsletter": true}, nil }
	t.Cleanup(func() { consentEng, consentInventory, realtimeTablesOn = old, oldInv, oldRT })
	return s, fc
}

var ashaW = ConsentWithdrawal{
	RightsFile: RightsFile{Ref: "CM-77812", IdentKind: "email", Identifier: "asha@example.com"},
	Values:     []ErasureValue{{Category: "email", Value: "asha@example.com"}},
	ConsentIDs: []string{"c-5521"},
}

// Verified and with its values, a withdrawal restricts the tables resting
// on consent at once and makes an erasure of those tables alone.
func TestAVerifiedWithdrawalRestrictsAndPlansTheErasure(t *testing.T) {
	s, fc := consentOnForTest(t, LawDPDP)
	w := ashaW
	w.Verified = &RightsVerification{Method: "signed-in", By: "the app"}
	out, err := WithdrawConsent(s, w, "intake:portal", "intake:k1")
	if err != nil {
		t.Fatal(err)
	}
	if out.Waiting != "" || out.Restriction == nil || out.Erasure == nil {
		t.Fatalf("acted on at once: %+v", out)
	}
	if out.Request.Kind != KindWithdrawal || out.Request.IdentLast4 != "asha@" || out.Request.Clock.Law {
		t.Fatalf("the register's request: %+v", out.Request)
	}
	if len(fc.restricted) != 1 || len(fc.restricted[0]) != 1 || fc.restricted[0][0].Table != "public.newsletter" ||
		fc.restricted[0][0].ConsentIDs[0] != "c-5521" {
		t.Fatalf("restricted only what rests on consent, by its consent ID: %+v", fc.restricted)
	}
	if r := out.Restriction; r.Ground != GroundWithdrawal || r.State != auth.PrivacyActive || strings.Join(r.Places, ",") != "public.newsletter" {
		t.Fatalf("the restriction: %+v", r)
	}
	if e := out.Erasure; strings.Join(e.Plan.Scope, ",") != "public.newsletter" || e.State != auth.ErasurePlanned {
		t.Fatalf("the erasure is of the tables resting on consent alone, for an admin to apply: %+v", e.Plan.Scope)
	}
	left := map[string]bool{}
	for _, l := range out.Plan.Left {
		left[l.Table] = true
	}
	if !left["public.orders"] || !left["public.kyc"] || len(out.Plan.Readers) != 1 {
		t.Fatalf("left and readers: %+v", out.Plan)
	}
	var acts []string
	for _, l := range out.Request.Links {
		acts = append(acts, l.Action)
	}
	if strings.Join(acts, ",") != "restrict,erasure" {
		t.Fatalf("linked to the request: %v", acts)
	}
	// The erasure takes the rows the restriction took: by the consent ID's
	// hash, so the request keeps no ID.
	if h := out.Erasure.Plan.ScopeIDs["public.newsletter"]; h.Column != "consent_id" || len(h.Hashes) != 1 || h.Hashes[0] != HashConsentID("c-5521") ||
		strings.Contains(strings.Join(h.Hashes, ""), "c-5521") {
		t.Fatalf("the erasure's consent IDs: %+v", out.Erasure.Plan.ScopeIDs)
	}
	// Planned again, the erasure keeps its scope.
	if _, err := ReplanErasure(s, out.Erasure.ID, w.Values, "admin"); err != nil {
		t.Fatal(err)
	}
	if last := fc.scopes[len(fc.scopes)-1]; strings.Join(last, ",") != "public.newsletter" {
		t.Fatalf("replanned without its scope: %v", fc.scopes)
	}
	if last := fc.ids[len(fc.ids)-1]; last["public.newsletter"].Hashes[0] != HashConsentID("c-5521") {
		t.Fatalf("replanned without its consent IDs: %v", fc.ids)
	}
	// The proof: the consent IDs the person's rows hold, and the withdrawal.
	p, err := ShowConsent(s, w.Values)
	if err != nil {
		t.Fatal(err)
	}
	// Every table resting on consent, the one a law keeps included: a proof
	// is of the consent, whatever happens to the rows.
	if len(p.Tables) != 2 || p.Tables[0].Table != "public.newsletter" || p.Tables[0].IDs["c-5521"] != 2 ||
		len(p.Withdrawals) != 1 || len(p.Restricted) != 1 {
		t.Fatalf("proof: %+v", p)
	}
}

// Unverified, it is filed and waits; acted on later, it needs the
// verification and the same person.
func TestAnUnverifiedWithdrawalWaits(t *testing.T) {
	s, fc := consentOnForTest(t, LawDPDP)
	out, err := WithdrawConsent(s, ashaW, "dpo", "cli")
	if err != nil {
		t.Fatal(err)
	}
	if out.Restriction != nil || !strings.Contains(out.Waiting, "not verified") || len(fc.restricted) != 0 {
		t.Fatalf("waits for verification: %+v", out)
	}
	if _, err := ActOnWithdrawal(s, out.Request.ID, ashaW.Values, nil, "dpo"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("acted on unverified: %v", err)
	}
	if _, err := VerifyRights(s, out.Request.ID, RightsVerification{Method: "code"}, "dpo"); err != nil {
		t.Fatal(err)
	}
	other := []ErasureValue{{Category: "email", Value: "ravi@example.com"}}
	if _, err := ActOnWithdrawal(s, out.Request.ID, other, nil, "dpo"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("acted on for another person: %v", err)
	}
	acted, err := ActOnWithdrawal(s, out.Request.ID, ashaW.Values, nil, "dpo")
	if err != nil || acted.Restriction == nil {
		t.Fatalf("%+v %v", acted, err)
	}
	if m := fc.restricted[0][0]; m.By != "the person's values" || len(m.ConsentIDs) != 0 {
		t.Fatalf("no IDs given: matched by the values: %+v", m)
	}
	// An erasure request is no withdrawal, and a withdrawal no erasure request.
	if _, _, err := RightsForAction(s, out.Request.ID, "erasure", ashaW.Values); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("an erasure ran for a withdrawal: %v", err)
	}
}

// Filed verified, but for a person the values do not match: filed, kept, and
// said why, so the application does not file it again.
func TestAWithdrawalNotActedOnIsKeptAndSaysWhy(t *testing.T) {
	s, _ := consentOnForTest(t, LawDPDP)
	w := ashaW
	w.Verified = &RightsVerification{Method: "signed-in"}
	w.Values = []ErasureValue{{Category: "email", Value: "ravi@example.com"}}
	out, err := WithdrawConsent(s, w, "intake:portal", "intake:k1")
	if err != nil {
		t.Fatal(err)
	}
	if out.Request.ID == 0 || out.Restriction != nil || !strings.Contains(out.Waiting, "not acted on") {
		t.Fatalf("%+v", out)
	}
}

// Under the GDPR the erasure's ground is Art. 17(1)(b).
func TestAGDPRWithdrawalErasesOnArticle17b(t *testing.T) {
	s, _ := consentOnForTest(t, LawGDPR)
	w := ashaW
	w.Verified = &RightsVerification{Method: "signed-in"}
	out, err := WithdrawConsent(s, w, "dpo", "cli")
	if err != nil {
		t.Fatal(err)
	}
	if out.Erasure == nil || out.Erasure.Ground != "17b" {
		t.Fatalf("ground: %+v", out.Erasure)
	}
}
