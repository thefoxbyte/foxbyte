//go:build enterprise

// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// A recorded breach's drafts come from the register, under the laws the
// install follows; a breach that is not there is not drafted.
func TestARecordedBreachIsDrafted(t *testing.T) {
	privacyAt(t)
	if err := savePrivacy(PrivacySettings{Laws: []string{LawDPDP, LawGDPR}, Controller: PrivacyController{Name: "Acme"}}); err != nil {
		t.Fatal(err)
	}
	s := erasureStore(t)
	edition.SetEntitlement(func(f edition.Feature) bool { return f == edition.GDPR })
	t.Cleanup(func() { edition.SetEntitlement(nil) })
	v, err := OpenBreach(s, BreachOpen{Title: "stolen laptop", AwareAt: time.Now().UTC().Add(-time.Hour), Nature: "A laptop was stolen.", Subjects: 3}, "dpo")
	if err != nil {
		t.Fatal(err)
	}
	ds, err := BreachDrafts(s, v.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := draftIDs(ds); got != "dpdp-people dpdp-board dpdp-report gdpr-authority gdpr-people" {
		t.Fatalf("both laws' notices: %s", got)
	}
	if d := draftByID(t, ds, "dpdp-board"); !strings.Contains(d.Text, "A laptop was stolen.") || !strings.Contains(d.Text, "Data Fiduciary: Acme") {
		t.Fatalf("from the register and the settings:\n%s", d.Text)
	}
	if _, err := BreachDrafts(s, v.ID+100); !errors.Is(err, auth.ErrNoBreach) {
		t.Fatalf("no such breach: %v", err)
	}
}
