//go:build enterprise

// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/edition"
)

func TestTheBreachRegister(t *testing.T) {
	privacyAt(t)
	if err := savePrivacy(PrivacySettings{Laws: []string{LawGDPR, LawDPDP}}); err != nil {
		t.Fatal(err)
	}
	s := erasureStore(t)
	edition.SetEntitlement(nil)
	if _, err := OpenBreach(s, BreachOpen{Title: "x"}, "dpo"); !errors.Is(err, ErrBreachLicence) {
		t.Fatalf("without a licence: %v", err)
	}
	// Either law's feature unlocks it.
	edition.SetEntitlement(func(f edition.Feature) bool { return f == edition.DPDP })
	t.Cleanup(func() { edition.SetEntitlement(nil) })
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	old := breachNow
	breachNow = func() time.Time { return now }
	t.Cleanup(func() { breachNow = old })

	if _, err := OpenBreach(s, BreachOpen{}, "dpo"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("no title: %v", err)
	}
	if _, err := OpenBreach(s, BreachOpen{Title: "t", AwareAt: now.Add(time.Hour)}, "dpo"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("aware in the future: %v", err)
	}
	if _, err := OpenBreach(s, BreachOpen{Title: "t", Places: []string{"public.people.email"}}, "dpo"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("a column for a place: %v", err)
	}
	v, err := OpenBreach(s, BreachOpen{Title: "Laptop stolen", AwareAt: now.Add(-50 * time.Hour), Places: []string{"public.people", "orders"},
		Subjects: 120, Records: 300}, "dpo")
	if err != nil || len(v.Clocks) != 5 || v.Places[0] != "public.orders" || v.Clocks[0].Left != "22h00m left" {
		t.Fatalf("opened: %v %+v", err, v)
	}
	no := "no"
	if _, _, err := UpdateBreach(s, v.ID, BreachUpdate{PeopleTold: &no}); err == nil || !strings.Contains(err.Error(), "Art. 34(3)") {
		t.Fatalf("not told without why: %v", err)
	}
	why, told := "encrypted disk: no high risk", now.Add(-time.Hour)
	got, changed, err := UpdateBreach(s, v.ID, BreachUpdate{PeopleWhy: &why, PeopleTold: &no, AuthorityAt: &told})
	if err != nil || got.Clocks[0].State != "met" || got.Clocks[1].State != "met" || len(changed) != 3 {
		t.Fatalf("updated: %v %+v %v", err, got.Clocks, changed)
	}
	before := now.Add(-60 * time.Hour)
	if _, _, err := UpdateBreach(s, v.ID, BreachUpdate{BoardAt: &before}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("done before becoming aware: %v", err)
	}

	// The webhook: 24 hours left, then the deadline passed; each once.
	dir := t.TempDir()
	oldPath := breachNotifyPathFn
	breachNotifyPathFn = func() string { return filepath.Join(dir, "breach-notify.json") }
	t.Cleanup(func() { breachNotifyPathFn = oldPath })
	if _, err := SetBreachNotify("http://hooks.example/x"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("plain http to another machine: %v", err)
	}
	key, err := SetBreachNotify("https://hooks.example/fox")
	if err != nil || len(key) != 64 || LoadBreachNotify().Secret != "" {
		t.Fatalf("set: %v %q %+v", err, key, LoadBreachNotify())
	}
	var sent []BreachWarning
	oldPost := postBreach
	postBreach = func(n BreachNotify, body []byte) error {
		if n.Secret != key {
			t.Errorf("signed with another key")
		}
		var w BreachWarning
		_ = json.Unmarshal(body, &w)
		sent = append(sent, w)
		return nil
	}
	t.Cleanup(func() { postBreach = oldPost })
	// The Board's intimation was due at once: both its warnings have passed
	// and go now; the report has 22 hours left: its 24-hour warning goes.
	n, err := BreachSweep(s)
	kinds := map[string]bool{}
	for _, w := range sent {
		kinds[w.Clock.ID+":"+w.Kind] = true
	}
	if err != nil || n != 3 || !kinds["dpdp-board:24h"] || !kinds["dpdp-board:late"] || !kinds["dpdp-report:24h"] {
		t.Fatalf("the first sweep: %v %d %v", err, n, kinds)
	}
	if n, _ := BreachSweep(s); n != 0 {
		t.Fatalf("warned once: %d", n)
	}
	now = now.Add(23 * time.Hour)
	if n, _ := BreachSweep(s); n != 1 || sent[len(sent)-1].Kind != "late" || sent[len(sent)-1].Clock.ID != "dpdp-report" {
		t.Fatalf("the deadline passed: %d %+v", n, sent)
	}
	if _, err := CloseBreach(s, v.ID, "", "dpo"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("closed with no reason: %v", err)
	}
	c, err := CloseBreach(s, v.ID, "authority and Board told", "dpo")
	if err != nil || c.State != "closed" {
		t.Fatalf("closed: %v %+v", err, c)
	}
	if _, _, err := UpdateBreach(s, v.ID, BreachUpdate{PeopleWhy: &why}); !errors.Is(err, ErrBreachClosed) {
		t.Fatalf("a closed breach changed: %v", err)
	}
}
