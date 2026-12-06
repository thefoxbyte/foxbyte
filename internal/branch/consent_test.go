// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
)

// A table resting on consent names its consent column and notice versions;
// nothing else may.
func TestTheConsentFieldsAreForATableRestingOnConsent(t *testing.T) {
	privacyAt(t)
	e := goodEntry()
	e.ConsentColumn = "consent_id"
	e.Notices = []ConsentNotice{{Version: " v3 ", From: "2026-04-01", Ref: "https://acme.in/notice/v3"}, {Version: "v2", From: "2025-01-10"}}
	got, err := CheckDPDPEntry(e)
	if err != nil {
		t.Fatal(err)
	}
	if got.Notices[0].Version != "v2" || got.Notices[1].Version != "v3" {
		t.Fatalf("notices are kept oldest first and tidied: %+v", got.Notices)
	}
	for name, bad := range map[string]func(*DPDPEntry){
		"another basis":    func(e *DPDPEntry) { e.Basis = "7a" },
		"a column's entry": func(e *DPDPEntry) { e.Column = "email" },
		"not a column":     func(e *DPDPEntry) { e.ConsentColumn = "consent id; drop" },
		"a bad date":       func(e *DPDPEntry) { e.Notices[0].From = "1 April" },
		"no version":       func(e *DPDPEntry) { e.Notices[0].Version = "" },
		"a version twice":  func(e *DPDPEntry) { e.Notices[1].Version = e.Notices[0].Version },
	} {
		x := e
		x.Notices = append([]ConsentNotice(nil), e.Notices...)
		bad(&x)
		if _, err := CheckDPDPEntry(x); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
	// Neither field: nothing changes for an entry on another basis.
	plain := goodEntry()
	plain.Basis = "7a"
	if _, err := CheckDPDPEntry(plain); err != nil {
		t.Fatal(err)
	}
}

func TestAConsentNoticeIsReadWithItsReference(t *testing.T) {
	n, err := ParseConsentNotice("v3:2026-04-01:https://acme.in/notice:v3")
	if err != nil || n.Version != "v3" || n.From != "2026-04-01" || n.Ref != "https://acme.in/notice:v3" {
		t.Fatalf("%+v %v", n, err)
	}
	if n, err := ParseConsentNotice("v1:2025-01-01"); err != nil || n.Ref != "" {
		t.Fatalf("%+v %v", n, err)
	}
	if _, err := ParseConsentNotice("v1"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatal("a notice without its date was accepted")
	}
}

// The inventory warns about a table resting on consent with no notice:
// s.6(10) has the business prove the notice.
func TestAnEntryOnConsentWithNoNoticeIsAGap(t *testing.T) {
	privacyAt(t)
	fs := []PIIFinding{finding("customers", "email", "", "email", PIIConfirmed), finding("orders", "ship_to", "", "mobile", PIIConfirmed)}
	cust := goodEntry()
	ord := goodEntry()
	ord.Table, ord.Basis = "orders", "7a"
	inv := BuildDPDPInventory("main", fs, []DPDPEntry{cust, ord})
	if inv.ConsentGaps != 1 || !strings.Contains(inv.Tables[0].ConsentGap, "names no version of the notice") {
		t.Fatalf("customers rests on consent with no notice: gaps %d, %q", inv.ConsentGaps, inv.Tables[0].ConsentGap)
	}
	if inv.Tables[1].ConsentGap != "" {
		t.Fatal("orders rests on another basis, and was warned about")
	}
	cust.Notices = []ConsentNotice{{Version: "v1", From: "2025-01-01"}}
	if inv := BuildDPDPInventory("main", fs, []DPDPEntry{cust, ord}); inv.ConsentGaps != 0 {
		t.Fatal("a notice named is no gap")
	}
}

// A withdrawal is the tables resting on consent; the others are left, with why.
func TestAWithdrawalPlansTheTablesRestingOnConsent(t *testing.T) {
	entry := func(table, basis string) *DPDPEntry {
		e := goodEntry()
		e.Table, e.Basis, e.OnErasure = table, basis, EraseClear
		return &e
	}
	news := entry("newsletter", "consent")
	news.ConsentColumn, news.OnErasure = "consent_id", EraseDelete
	kyc := entry("kyc", "consent")
	kyc.Keep = DPDPKeep{Count: 5, Unit: "years", From: "account_closed", Reason: "law", Citation: "PMLA s.12"}
	gdpr := entry("eu_marketing", "")
	gdpr.GDPRBasis = "6a"
	inv := DPDPInventory{Tables: []DPDPTable{
		{Schema: "public", Table: "newsletter", Entry: news},
		{Schema: "public", Table: "profile", Entry: entry("profile", "consent")},
		{Schema: "public", Table: "orders", Entry: entry("orders", "7a")},
		{Schema: "public", Table: "kyc", Entry: kyc},
		{Schema: "public", Table: "eu_marketing", Entry: gdpr},
		{Schema: "public", Table: "audit", Entry: nil},
	}}
	p := PlanWithdrawal(inv, []string{"c-5521"})
	if got := strings.Join(p.Scope(), ","); got != "public.newsletter,public.profile,public.eu_marketing" {
		t.Fatalf("scope = %s", got)
	}
	if m := p.Tables[0]; m.By != "consent ID" || m.ConsentColumn != "consent_id" || m.ConsentIDs[0] != "c-5521" || m.Action != EraseDelete {
		t.Fatalf("newsletter is matched by its consent column: %+v", m)
	}
	if m := p.Tables[1]; m.By != "the person's values" || m.ConsentColumn != "" {
		t.Fatalf("profile has no consent column: %+v", m)
	}
	why := map[string]string{}
	for _, l := range p.Left {
		why[l.Table] = l.Why
	}
	if !strings.Contains(why["public.orders"], "not consent") || !strings.Contains(why["public.kyc"], "PMLA s.12") ||
		!strings.Contains(why["public.audit"], "no inventory entry") || len(p.Left) != 3 {
		t.Fatalf("left: %+v", p.Left)
	}
	// No IDs given: every table is matched by the values.
	if p := PlanWithdrawal(inv, nil); p.Tables[0].By != "the person's values" {
		t.Fatalf("%+v", p.Tables[0])
	}
}

// A withdrawal's clock is FoxByte's default under either law: s.6(6) says a
// reasonable time, and Art. 7(3) sets none.
func TestAWithdrawalsClockIsFoxBytesDefault(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	for _, law := range []string{LawDPDP, LawGDPR} {
		r := auth.RightsRequest{Law: law, Kind: KindWithdrawal, ReceivedAt: now, DueAt: rightsDue(law, KindWithdrawal, now, 90)}
		basis, isLaw := rightsBasis(r)
		if isLaw || !strings.Contains(basis, "FoxByte's default") {
			t.Fatalf("%s: %q, law %v", law, basis, isLaw)
		}
		if _, ok := rightsKind(law, KindWithdrawal); !ok {
			t.Fatalf("%s has no withdrawal kind", law)
		}
	}
}

func TestConsentIDsAreTidied(t *testing.T) {
	ids, err := checkConsentIDs([]string{" c-1 ", "", "c-1", "c-2"})
	if err != nil || strings.Join(ids, ",") != "c-1,c-2" {
		t.Fatalf("%v %v", ids, err)
	}
	many := make([]string, 51)
	for i := range many {
		many[i] = fmt.Sprintf("c-%d", i)
	}
	if _, err := checkConsentIDs(many); !errors.Is(err, ErrInvalidRequest) {
		t.Fatal("51 consent IDs accepted")
	}
}

// A request keeps a consent ID as Postgres hashes it, so the engine finds
// the rows by the hash alone.
func TestAConsentIDIsKeptAsItsHash(t *testing.T) {
	if got := HashConsentID("abc"); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatal(got)
	}
	p := ConsentPlan{Tables: []ConsentMatch{
		{Table: "public.newsletter", ConsentColumn: "consent_id", ConsentIDs: []string{"c-1", "c-2"}, By: "consent ID"},
		{Table: "public.profile", By: "the person's values"},
	}}
	sc := p.erasureScope()
	if strings.Join(sc.Tables, ",") != "public.newsletter,public.profile" || len(sc.IDs) != 1 ||
		sc.IDs["public.newsletter"].Hashes[1] != HashConsentID("c-2") {
		t.Fatalf("%+v", sc)
	}
	if sc := (ConsentPlan{Tables: []ConsentMatch{{Table: "public.profile"}}}).erasureScope(); sc.IDs != nil {
		t.Fatal("no IDs, no narrowing")
	}
}

// With no identifier given, a withdrawal is filed under the first email or
// mobile value, as the console and the command line file it.
func TestAWithdrawalsIdentifierComesFromItsValues(t *testing.T) {
	k, v, ok := IdentifierFromValues([]ErasureValue{{Category: "pan", Value: "ABCDE1234F"}, {Category: "phone", Value: "+91 98765 43210"}})
	if !ok || k != "mobile" || v != "+91 98765 43210" {
		t.Fatalf("%s %s %v", k, v, ok)
	}
	if _, _, ok := IdentifierFromValues([]ErasureValue{{Category: "pan", Value: "ABCDE1234F"}}); ok {
		t.Fatal("a PAN is no identifier the register keeps")
	}
}
