// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
)

func draftIDs(ds []BreachDraft) string {
	var out []string
	for _, d := range ds {
		out = append(out, d.ID)
	}
	return strings.Join(out, " ")
}

func draftByID(t *testing.T, ds []BreachDraft, id string) BreachDraft {
	t.Helper()
	for _, d := range ds {
		if d.ID == id {
			return d
		}
	}
	t.Fatalf("no %s draft in %s", id, draftIDs(ds))
	return BreachDraft{}
}

// Each law the install follows gets its own notices, and only those.
func TestBreachDraftsAreEachLawsNotices(t *testing.T) {
	b := BreachView{Breach: auth.Breach{ID: 3, Title: "t", AwareAt: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC), State: "open"}}
	for _, c := range []struct {
		laws []string
		want string
	}{
		{[]string{LawDPDP}, "dpdp-people dpdp-board dpdp-report"},
		{[]string{LawGDPR}, "gdpr-authority gdpr-people"},
		{[]string{LawDPDP, LawUKGDPR}, "dpdp-people dpdp-board dpdp-report gdpr-authority gdpr-people"},
	} {
		ds := breachDrafts(b, PrivacySettings{Laws: c.laws})
		if got := draftIDs(ds); got != c.want {
			t.Fatalf("%v: %s, want %s", c.laws, got, c.want)
		}
		for _, d := range ds {
			if d.Law == "" || d.Rule == "" || d.To == "" || d.Title == "" || d.How == "" || !strings.HasSuffix(d.Text, "\n") {
				t.Fatalf("%s is incomplete: %+v", d.ID, d)
			}
		}
	}
	if d := draftByID(t, breachDrafts(b, PrivacySettings{Laws: []string{LawUKGDPR}}), "gdpr-authority"); d.Law != "the UK GDPR" ||
		!strings.Contains(d.Text, "Article 33, the UK GDPR") {
		t.Fatalf("the UK GDPR is named: %+v", d)
	}
}

// An entry with nothing in it leaves every item a marked gap, so nothing is
// sent half-written by mistake; a full one fills them from the register.
func TestBreachDraftsFillFromTheEntryAndMarkTheGaps(t *testing.T) {
	aware := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	empty := BreachView{Breach: auth.Breach{ID: 7, Title: "laptop", AwareAt: aware, State: "open"}}
	p := PrivacySettings{Laws: []string{LawDPDP}}
	people := draftByID(t, breachDrafts(empty, p), "dpdp-people")
	for _, gap := range []string{"what happened, in plain words", "the consequences likely for the person",
		"what you have done, and are doing, to limit the harm", "the business contact of a person who can answer for you", "your organisation's name"} {
		if !strings.Contains(people.Text, "[to fill: "+gap+"]") || !containsStr(people.Missing, gap) {
			t.Fatalf("an empty entry leaves %q a gap:\n%s\n%v", gap, people.Text, people.Missing)
		}
	}
	if !strings.Contains(people.Text, "1 December 2026, 09:00 UTC") {
		t.Fatalf("when it was known is the register's: %s", people.Text)
	}

	full := BreachView{Breach: auth.Breach{ID: 7, Title: "laptop", AwareAt: aware, State: "open",
		Nature: "A laptop holding an export was stolen.", Subjects: 120, Records: 340,
		Consequences: "Names and phone numbers may be misused.", Measures: "The export's links were revoked.", PeopleTold: "no", PeopleWhy: "still finding who"},
		Places: []string{"public.customers"}}
	p.Controller = PrivacyController{Name: "Acme Lending", Contact: "privacy@acme.example"}
	ds := breachDrafts(full, p)
	people = draftByID(t, ds, "dpdp-people")
	for _, want := range []string{"A laptop holding an export was stolen.", "about 120 people and 340 records", "Names and phone numbers may be misused.",
		"The export's links were revoked.", "contact privacy@acme.example", "Acme Lending"} {
		if !strings.Contains(people.Text, want) {
			t.Fatalf("Rule 7(1)'s notice holds %q:\n%s", want, people.Text)
		}
	}
	// Rule 7(1)(d), the person's own steps, is never in the register.
	if !containsStr(people.Missing, "the steps the person can take to protect themselves, such as changing a password or watching for messages that ask for an OTP") {
		t.Fatalf("the person's steps are the customer's to write: %v", people.Missing)
	}
	board := draftByID(t, ds, "dpdp-board")
	for _, want := range []string{"Rule 7(2)(a)", "Nature of the breach", "Extent", "Timing", "Location of occurrence", "the database tables public.customers", "Likely impact"} {
		if !strings.Contains(board.Text, want) {
			t.Fatalf("the Board's intimation holds %q:\n%s", want, board.Text)
		}
	}
	report := draftByID(t, ds, "dpdp-report")
	for _, want := range []string{"(i) Updated", "(ii) The events", "(iii) Measures", "(iv) Findings", "(v) Remedial", "(vi) The intimations",
		"have not been intimated. Reason recorded: still finding who", "4 December 2026, 09:00 UTC"} {
		if !strings.Contains(report.Text+report.How, want) {
			t.Fatalf("the Board's report holds %q:\n%s\n%s", want, report.Text, report.How)
		}
	}
	if !strings.Contains(report.How, "privacy breach update 7 --board-report now") {
		t.Fatalf("how to record it: %s", report.How)
	}
}

// A GDPR notice past 72 hours asks for the reasons for the delay (Art. 33(1)).
func TestALateArticle33NotificationAsksWhy(t *testing.T) {
	aware := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	old := breachNow
	t.Cleanup(func() { breachNow = old })
	p := PrivacySettings{Laws: []string{LawGDPR}, Controller: PrivacyController{DPO: "dpo@acme.example"}}
	b := BreachView{Breach: auth.Breach{ID: 1, Title: "t", AwareAt: aware, State: "open"}}
	breachNow = func() time.Time { return aware.Add(10 * time.Hour) }
	d := draftByID(t, breachDrafts(b, p), "gdpr-authority")
	if strings.Contains(d.Text, "reasons for the delay") || !strings.Contains(d.Text, "dpo@acme.example") {
		t.Fatalf("in time, with the DPO:\n%s", d.Text)
	}
	breachNow = func() time.Time { return aware.Add(80 * time.Hour) }
	if d = draftByID(t, breachDrafts(b, p), "gdpr-authority"); !containsStr(d.Missing, "the reasons for the delay (Art. 33(1))") {
		t.Fatalf("late: %v", d.Missing)
	}
	told := aware.Add(20 * time.Hour)
	b.AuthorityAt = &told
	if d = draftByID(t, breachDrafts(b, p), "gdpr-authority"); containsStr(d.Missing, "the reasons for the delay (Art. 33(1))") {
		t.Fatalf("told in time, so no delay to explain: %v", d.Missing)
	}
}

func TestBreachDraftsNeedTheRegistersLicence(t *testing.T) {
	privacyAt(t)
	s := erasureStore(t)
	if _, err := BreachDrafts(s, 1); !errors.Is(err, ErrBreachLicence) {
		t.Fatalf("without the gdpr or dpdp feature: %v", err)
	}
}

func containsStr(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
