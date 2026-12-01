// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
)

func TestAnErasuresArticle17Ground(t *testing.T) {
	privacyAt(t)
	if err := CheckErasureGround(""); err != nil {
		t.Fatalf("the DPDP Act alone asks no ground: %v", err)
	}
	if err := CheckErasureGround("17b"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("a ground on an install that does not follow the GDPR: %v", err)
	}
	if err := savePrivacy(PrivacySettings{Laws: []string{LawDPDP, LawGDPR}}); err != nil {
		t.Fatal(err)
	}
	if err := CheckErasureGround(""); err == nil || !strings.Contains(err.Error(), "Art. 17(1)") {
		t.Fatalf("the GDPR asks it: %v", err)
	}
	if err := CheckErasureGround("17z"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("not a ground: %v", err)
	}
	if err := CheckErasureGround("17b"); err != nil {
		t.Fatalf("a ground: %v", err)
	}
}

// Each law's clocks, from when the controller became aware.
func TestABreachsClocksAreEachLaws(t *testing.T) {
	aware := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	b := auth.Breach{AwareAt: aware, State: "open"}
	ids := func(cs []BreachClock) string {
		var out []string
		for _, c := range cs {
			out = append(out, c.ID+":"+c.State)
		}
		return strings.Join(out, " ")
	}
	now := aware.Add(10 * time.Hour)
	if got := ids(breachClocks(b, PrivacySettings{Laws: []string{LawGDPR}}, now)); got != "gdpr-authority:due gdpr-people:decide" {
		t.Fatalf("the GDPR's: %s", got)
	}
	if got := ids(breachClocks(b, PrivacySettings{Laws: []string{LawDPDP}}, now)); got != "dpdp-board:late dpdp-report:due dpdp-people:decide" {
		t.Fatalf("the DPDP Act's (intimation without delay is due at once): %s", got)
	}
	cs := breachClocks(b, PrivacySettings{Laws: []string{LawDPDP, LawUKGDPR}}, now)
	if len(cs) != 5 || cs[0].Law != "the UK GDPR" || cs[0].Left != "62h00m left" || !cs[0].Due.Equal(aware.Add(72*time.Hour)) {
		t.Fatalf("both: %+v", cs)
	}
	told := aware.Add(20 * time.Hour)
	b.AuthorityAt, b.PeopleTold = &told, "no"
	cs = breachClocks(b, PrivacySettings{Laws: []string{LawGDPR, LawDPDP}}, aware.Add(80*time.Hour))
	if got := ids(cs); got != "gdpr-authority:met gdpr-people:met dpdp-board:late dpdp-report:late dpdp-people:decide" {
		t.Fatalf("met and late: %s", got)
	}
	if cs[3].Left != "late by 8h00m" {
		t.Fatalf("how late: %s", cs[3].Left)
	}
}

// The year of Rule 8(3) is the DPDP Act's alone.
func TestRetentionsYearIsTheDPDPActs(t *testing.T) {
	privacyAt(t)
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	k := DPDPKeep{Count: 90, Unit: "days"}
	if cut, raised, ok := retentionCutoff(k, now); !ok || !raised || !cut.Equal(now.AddDate(-1, 0, 0)) {
		t.Fatalf("the DPDP Act: %v %v %v", cut, raised, ok)
	}
	if err := savePrivacy(PrivacySettings{Laws: []string{LawGDPR}}); err != nil {
		t.Fatal(err)
	}
	if cut, raised, ok := retentionCutoff(k, now); !ok || raised || !cut.Equal(now.AddDate(0, 0, -90)) {
		t.Fatalf("the GDPR alone: %v %v %v", cut, raised, ok)
	}
	if !strings.Contains(strings.Join(retentionLimits(), " "), "Art. 5(1)(e)") {
		t.Fatal("the limits say so")
	}
	inv := BuildDPDPInventory("main", nil, nil)
	_ = inv
}
