//go:build enterprise

// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"errors"
	"strings"
	"testing"

	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// fakePrivacy stands in for the paid engine: it remembers what it was asked.
type fakePrivacy struct {
	restricted map[string]string // uid -> branch
	lifted     []string
	sets       []RectifySet
}

func privacyOnForTest(t *testing.T) *fakePrivacy {
	t.Helper()
	privacyAt(t)
	f := &fakePrivacy{restricted: map[string]string{}}
	oldP, oldE := privacyEng, erasure
	SetPrivacyEngine(PrivacyEngine{
		Restrict: func(b, uid string, _ []ErasureValue, _ string) (PrivacyBranch, error) {
			f.restricted[uid] = b
			return PrivacyBranch{Branch: b, Rows: 3, Tables: []string{"public.people", "public.orders"}, Skipped: []string{"public.log"}}, nil
		},
		Lift: func(b, uid string) (int, error) { f.lifted = append(f.lifted, uid); return 3, nil },
		Restricted: func(b, uid string) ([]AccessTable, error) {
			return []AccessTable{{Schema: "public", Table: "people", Rows: []map[string]any{{"id": 1.0}}}}, nil
		},
		Rectify: func(b string, _ []ErasureValue, sets []RectifySet, _ string) (PrivacyBranch, error) {
			f.sets = append(f.sets, sets...)
			return PrivacyBranch{Branch: b, Rows: 1, Tables: []string{sets[0].Place()}}, nil
		},
	})
	SetErasure(ErasureEngine{Refs: func(vs []ErasureValue) ([]ErasureRef, error) {
		var out []ErasureRef
		for _, v := range vs {
			out = append(out, ErasureRef{Categories: []string{"email"}, Last4: v.Value[len(v.Value)-4:]})
		}
		return out, nil
	}})
	edition.SetEntitlement(func(edition.Feature) bool { return true })
	t.Cleanup(func() { privacyEng, erasure = oldP, oldE; edition.SetEntitlement(nil) })
	return f
}

func TestARestrictionIsMadeLiftedAndUsedOnlyOnItsGrounds(t *testing.T) {
	f := privacyOnForTest(t)
	s := erasureStore(t)
	vals := []ErasureValue{{Category: "email", Value: "ana@example.eu"}}
	if _, err := NewRestriction(s, vals, "18a", "", "dpo@x"); !errors.Is(err, ErrNotGDPR) {
		t.Fatalf("an install that does not follow the GDPR: %v", err)
	}
	if err := savePrivacy(PrivacySettings{Laws: []string{LawGDPR}}); err != nil {
		t.Fatal(err)
	}
	if _, err := NewRestriction(s, vals, "because", "", "dpo@x"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("not an Article 18(1) ground: %v", err)
	}
	if _, err := NewRestriction(s, nil, "18a", "", "dpo@x"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("no value: %v", err)
	}
	v, err := NewRestriction(s, vals, "18a", "ticket 9", "dpo@x")
	if err != nil || v.State != "active" || v.Rows != 3 || len(v.Branches) == 0 || v.Branches[0].Branch != "main" || v.Refs[0].Last4 != "e.eu" {
		t.Fatalf("made: %v %+v", err, v)
	}
	if sum := PrivacySummary(v); strings.Contains(sum, "ana@") || !strings.Contains(sum, "email ending e.eu") {
		t.Fatalf("the summary: %s", sum)
	}
	if _, _, err := ExportRestricted(s, v.ID, "", "curiosity"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("not an Article 18(2) ground: %v", err)
	}
	ts, _, err := ExportRestricted(s, v.ID, "", "claims")
	if err != nil || len(ts) != 1 {
		t.Fatalf("an Article 18(2) read: %v %+v", err, ts)
	}
	if _, err := LiftRestriction(s, v.ID, " ", "dpo@x"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("lifted with no reason: %v", err)
	}
	got, err := LiftRestriction(s, v.ID, "accuracy confirmed, person told", "dpo@x")
	if err != nil || got.State != "lifted" || got.LiftWhy != "accuracy confirmed, person told" || len(f.lifted) == 0 {
		t.Fatalf("lifted: %v %+v", err, got)
	}
	if _, _, err := ExportRestricted(s, v.ID, "", "claims"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("a lifted restriction read: %v", err)
	}
	if _, err := LiftRestriction(s, v.ID, "again", "dpo@x"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("lifted twice: %v", err)
	}
	// Without the licence, nothing is made, but what was made can be read.
	edition.SetEntitlement(nil)
	if _, err := NewRestriction(s, vals, "18a", "", "dpo@x"); !errors.Is(err, ErrNotLicensed) {
		t.Fatalf("without the licence: %v", err)
	}
	if vs, err := PrivacyRequests(s); err != nil || len(vs) != 1 {
		t.Fatalf("read without the licence: %v %d", err, len(vs))
	}
}

func TestACorrectionKeepsNeitherValue(t *testing.T) {
	f := privacyOnForTest(t)
	s := erasureStore(t)
	vals := []ErasureValue{{Category: "email", Value: "ana@example.eu"}}
	if _, err := Rectify(s, vals, nil, "", "dpo@x"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("nothing to correct: %v", err)
	}
	set, _ := ParseRectifySet("public.people.phone=+49 151 0000000")
	v, err := Rectify(s, vals, []RectifySet{set}, "", "dpo@x")
	if err != nil || v.Kind != "rectify" || v.State != "applied" || v.Places[0] != "public.people.phone" || len(f.sets) == 0 {
		t.Fatalf("corrected: %v %+v", err, v)
	}
	rs, _ := s.PrivacyRequests()
	if strings.Contains(rs[0].Refs+rs[0].Places+rs[0].Branches, "+49 151") || strings.Contains(rs[0].Refs, "ana@") {
		t.Fatalf("a value kept: %+v", rs[0])
	}
}
