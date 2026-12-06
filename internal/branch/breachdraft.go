// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"fmt"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// Notice drafts for a recorded breach (the outside review of 5 Dec 2026, A1):
// the texts each law the install follows asks for, filled from the register
// entry, with what the register does not hold left as a marked gap. FoxByte
// drafts them; it sends none of them. The Board and a supervisory authority
// take a notice their own way, and people are told through the customer's
// own channels.
//
// DPDP Rules, 2025 (G.S.R. 846(E)), Rule 7:
//   - 7(1), to each affected Data Principal, concise, clear and plain, without
//     delay, through her user account or a way of contact she registered: (a)
//     the breach, its nature, extent and the timing of its occurrence; (b) the
//     consequences likely for her; (c) the measures taken and being taken to
//     mitigate risk; (d) the safety measures she may take; (e) the business
//     contact of a person who can answer for the Data Fiduciary.
//   - 7(2)(a), to the Board without delay: the breach, its nature, extent,
//     timing and location of occurrence, and the likely impact.
//   - 7(2)(b), to the Board within 72 hours of becoming aware (or longer, if
//     the Board allows on a written request): (i) updated and detailed
//     information on that; (ii) the broad facts of the events, circumstances
//     and reasons leading to it; (iii) measures implemented or proposed to
//     mitigate risk; (iv) findings on the person who caused it; (v) remedial
//     measures to prevent recurrence; (vi) a report on the intimations given
//     to the people affected.
//
// GDPR Art. 33(3), to the supervisory authority: (a) the nature, with the
// categories and approximate numbers of people and records; (b) the DPO's or
// another contact point's details; (c) the likely consequences; (d) the
// measures taken or proposed. Art. 34(2), to the people, in clear and plain
// language: the nature, and (b), (c) and (d) of Art. 33(3).

// BreachDraft is one notice, ready to review and send.
type BreachDraft struct {
	ID      string   `json:"id"`  // dpdp-people, dpdp-board, dpdp-report, gdpr-authority, gdpr-people
	Law     string   `json:"law"` // the DPDP Act, the EU GDPR, …
	Rule    string   `json:"rule"`
	To      string   `json:"to"`
	Title   string   `json:"title"`
	How     string   `json:"how"` // how and when it goes; FoxByte sends nothing
	Text    string   `json:"text"`
	Missing []string `json:"missing"` // what the text marks [to fill: …]
}

// BreachDraftIDs are the drafts, in the order they are shown.
var BreachDraftIDs = []string{"dpdp-people", "dpdp-board", "dpdp-report", "gdpr-authority", "gdpr-people"}

// draftWriter builds one draft's text and notes each gap it leaves.
type draftWriter struct {
	b       strings.Builder
	missing []string
}

func (w *draftWriter) line(s string)    { w.b.WriteString(s + "\n") }
func (w *draftWriter) blank()           { w.b.WriteString("\n") }
func (w *draftWriter) heading(s string) { w.blank(); w.line(s) }

// or is the recorded text, or a marked gap naming what goes there.
func (w *draftWriter) or(v, what string) string {
	if v = strings.TrimSpace(v); v != "" {
		return v
	}
	w.missing = append(w.missing, what)
	return "[to fill: " + what + "]"
}

func (w *draftWriter) gap(what string) string { return w.or("", what) }

func draftTime(t time.Time) string { return t.UTC().Format("2 January 2006, 15:04 UTC") }

func draftCount(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// extent says how many people and records, or leaves the gap.
func (w *draftWriter) extent(b BreachView) string {
	switch {
	case b.Subjects > 0 && b.Records > 0:
		return fmt.Sprintf("about %s and %s", draftCount(b.Subjects, "person", "people"), draftCount(b.Records, "record", "records"))
	case b.Subjects > 0:
		return "about " + draftCount(b.Subjects, "person", "people") + " (" + w.gap("how many records") + ")"
	case b.Records > 0:
		return "about " + draftCount(b.Records, "record", "records") + " (" + w.gap("how many people") + ")"
	}
	return w.gap("how many people and records")
}

func (w *draftWriter) places(b BreachView) string {
	if len(b.Places) == 0 {
		return w.gap("the systems and data affected")
	}
	return "the database tables " + strings.Join(b.Places, ", ")
}

func (w *draftWriter) signOff(c PrivacyController) {
	w.blank()
	w.line(w.or(c.Name, "your organisation's name"))
}

// BreachDrafts are the notices a recorded breach calls for, under each law the
// install follows. Enterprise, with the register (gdpr or dpdp).
func BreachDrafts(s *auth.Store, id int64) ([]BreachDraft, error) {
	if err := requireBreach(); err != nil {
		return nil, err
	}
	b, err := s.BreachByID(id)
	if err != nil {
		return nil, err
	}
	p := LoadPrivacy()
	return breachDrafts(viewBreach(b, p), p), nil
}

func breachDrafts(b BreachView, p PrivacySettings) []BreachDraft {
	var out []BreachDraft
	c := p.Controller
	if p.Follows(LawDPDP) {
		out = append(out, dpdpPeopleDraft(b, c), dpdpBoardDraft(b, c), dpdpReportDraft(b, c))
	}
	if p.GDPR() {
		out = append(out, gdprAuthorityDraft(b, c, p.GDPRName()), gdprPeopleDraft(b, c, p.GDPRName()))
	}
	return out
}

func finish(d BreachDraft, w *draftWriter) BreachDraft {
	d.Text = strings.TrimSpace(w.b.String()) + "\n"
	d.Missing = w.missing
	if d.Missing == nil {
		d.Missing = []string{}
	}
	return d
}

// contact is who answers people's questions: the contact, else the DPO.
func contact(c PrivacyController) string {
	if v := strings.TrimSpace(c.Contact); v != "" {
		return v
	}
	return strings.TrimSpace(c.DPO)
}

func dpdpPeopleDraft(b BreachView, c PrivacyController) BreachDraft {
	w := &draftWriter{}
	w.line("Subject: A personal data breach that affects your data")
	w.blank()
	w.line("We are writing to tell you about a personal data breach that affects data we hold about you.")
	w.heading("What happened")
	w.line(w.or(b.Nature, "what happened, in plain words"))
	w.line("We became aware of it on " + draftTime(b.AwareAt) + ". It happened " + w.gap("when it happened, as far as you know") + ".")
	w.line("It affects " + w.extent(b) + ".")
	w.heading("What it may mean for you")
	w.line(w.or(b.Consequences, "the consequences likely for the person"))
	w.heading("What we have done")
	w.line(w.or(b.Measures, "what you have done, and are doing, to limit the harm"))
	w.heading("What you can do")
	w.line(w.gap("the steps the person can take to protect themselves, such as changing a password or watching for messages that ask for an OTP"))
	w.heading("Who to contact")
	w.line("If you have questions, contact " + w.or(contact(c), "the business contact of a person who can answer for you") + ".")
	w.signOff(c)
	return finish(BreachDraft{ID: "dpdp-people", Law: "the DPDP Act", Rule: "Rule 7(1)", To: "Each affected Data Principal",
		Title: "Intimation to each person affected",
		How:   "Without delay, in concise, clear and plain words, through the person's user account or a way of contact they registered with you."}, w)
}

func (w *draftWriter) fiduciary(c PrivacyController) {
	w.line("Data Fiduciary: " + w.or(c.Name, "your organisation's name"))
	w.line("Contact: " + w.or(contact(c), "who the Board can reach about this breach"))
}

func dpdpBoardDraft(b BreachView, c PrivacyController) BreachDraft {
	w := &draftWriter{}
	w.line("Intimation of a personal data breach (Rule 7(2)(a), Digital Personal Data Protection Rules, 2025)")
	w.blank()
	w.fiduciary(c)
	w.line("Our reference: breach " + fmt.Sprint(b.ID) + ", " + b.Title)
	w.heading("Nature of the breach")
	w.line(w.or(b.Nature, "what happened"))
	w.heading("Extent")
	w.line("It affects " + w.extent(b) + ".")
	w.heading("Timing")
	w.line("It occurred " + w.gap("when it occurred, as far as you know") + ". We became aware of it on " + draftTime(b.AwareAt) + ".")
	w.heading("Location of occurrence")
	w.line(w.places(b) + "; " + w.gap("where the systems are, and where the breach took place"))
	w.heading("Likely impact")
	w.line(w.or(b.Consequences, "the likely impact on the people affected"))
	w.blank()
	w.line("A detailed report follows within 72 hours of our becoming aware of the breach (Rule 7(2)(b)).")
	return finish(BreachDraft{ID: "dpdp-board", Law: "the DPDP Act", Rule: "Rule 7(2)(a)", To: "The Data Protection Board of India",
		Title: "Intimation to the Board",
		How:   "Without delay, in the way the Board asks. Record when it went: " + recordFlag("--board-intimated now", b.ID) + "."}, w)
}

func dpdpReportDraft(b BreachView, c PrivacyController) BreachDraft {
	w := &draftWriter{}
	w.line("Report on a personal data breach (Rule 7(2)(b), Digital Personal Data Protection Rules, 2025)")
	w.blank()
	w.fiduciary(c)
	w.line("Our reference: breach " + fmt.Sprint(b.ID) + ", " + b.Title)
	if b.BoardAt != nil {
		w.line("Intimated to the Board on " + draftTime(*b.BoardAt) + ".")
	}
	w.heading("(i) Updated and detailed information on the breach")
	w.line(w.or(b.Nature, "what happened, in detail"))
	w.line("It affects " + w.extent(b) + ", in " + w.places(b) + ".")
	w.line("We became aware of it on " + draftTime(b.AwareAt) + ". It occurred " + w.gap("when it occurred") + ".")
	w.line("Likely impact: " + w.or(b.Consequences, "the likely impact on the people affected"))
	w.heading("(ii) The events, circumstances and reasons that led to it")
	w.line(w.gap("the broad facts: how it happened and why"))
	w.heading("(iii) Measures implemented or proposed to mitigate risk")
	w.line(w.or(b.Measures, "what was done and is planned to limit the harm"))
	w.heading("(iv) Findings on the person who caused it")
	w.line(w.gap("what is known of who caused it, or that it is not yet known"))
	w.heading("(v) Remedial measures to prevent it happening again")
	w.line(w.gap("what has changed so it does not happen again"))
	w.heading("(vi) The intimations given to the people affected")
	switch b.PeopleTold {
	case "yes":
		w.line("Each affected Data Principal was intimated (Rule 7(1)). " + w.gap("when, how, and to how many people"))
	case "no":
		w.line("The people affected have not been intimated. Reason recorded: " + w.or(b.PeopleWhy, "why not") +
			". Rule 7(1) asks each affected Data Principal to be intimated without delay.")
	default:
		w.line(w.gap("whether, when and how the people affected were intimated"))
	}
	return finish(BreachDraft{ID: "dpdp-report", Law: "the DPDP Act", Rule: "Rule 7(2)(b)", To: "The Data Protection Board of India",
		Title: "Detailed report to the Board",
		How: "Within 72 hours of becoming aware (" + draftTime(b.AwareAt.Add(72*time.Hour)) + "), or a longer period the Board allows on a written request. " +
			"Record when it went: " + recordFlag("--board-report now", b.ID) + "."}, w)
}

func gdprAuthorityDraft(b BreachView, c PrivacyController, law string) BreachDraft {
	w := &draftWriter{}
	w.line("Notification of a personal data breach (Article 33, " + law + ")")
	w.blank()
	w.line("Controller: " + w.or(c.Name, "your organisation's name"))
	w.line("Our reference: breach " + fmt.Sprint(b.ID) + ", " + b.Title)
	w.line("We became aware of it on " + draftTime(b.AwareAt) + ".")
	w.heading("(a) The nature of the breach")
	w.line(w.or(b.Nature, "what happened"))
	w.line("Categories of people and of personal data: " + w.gap("which kinds of people, and which kinds of data") + ", in " + w.places(b) + ".")
	w.line("Approximate numbers: " + w.extent(b) + ".")
	w.heading("(b) Contact point")
	w.line(w.or(c.DPO, "the data protection officer's name and contact, or another contact point"))
	w.heading("(c) Likely consequences")
	w.line(w.or(b.Consequences, "the likely consequences"))
	w.heading("(d) Measures taken or proposed")
	w.line(w.or(b.Measures, "the measures taken or proposed, including to mitigate possible adverse effects"))
	sent := breachNow()
	if b.AuthorityAt != nil {
		sent = *b.AuthorityAt
	}
	if b.AwareAt.Add(72 * time.Hour).Before(sent) {
		w.blank()
		w.line("This notification is made more than 72 hours after we became aware of the breach, because " + w.gap("the reasons for the delay (Art. 33(1))") + ".")
	}
	return finish(BreachDraft{ID: "gdpr-authority", Law: law, Rule: "Art. 33(3)", To: "The supervisory authority",
		Title: "Notification to the supervisory authority",
		How: "Within 72 hours of becoming aware (" + draftTime(b.AwareAt.Add(72*time.Hour)) + "), unless the breach is unlikely to result in a risk to people; " +
			"what is not yet known may follow in phases (Art. 33(4)). Record it: " + recordFlag("--authority-told now --authority-ref \"…\"", b.ID) + "."}, w)
}

func gdprPeopleDraft(b BreachView, c PrivacyController, law string) BreachDraft {
	w := &draftWriter{}
	w.line("Subject: A personal data breach that affects your data")
	w.blank()
	w.line("We are writing to tell you about a personal data breach that affects data we hold about you.")
	w.heading("What happened")
	w.line(w.or(b.Nature, "what happened, in plain words"))
	w.heading("What it may mean for you")
	w.line(w.or(b.Consequences, "the likely consequences for the person"))
	w.heading("What we have done")
	w.line(w.or(b.Measures, "what you have done, or will do, to deal with it and limit the harm"))
	w.heading("Who to contact")
	w.line("If you have questions, contact " + w.or(strings.TrimSpace(c.DPO), "the data protection officer, or another contact point") + ".")
	w.signOff(c)
	return finish(BreachDraft{ID: "gdpr-people", Law: law, Rule: "Art. 34(2)", To: "Each person affected",
		Title: "Communication to the people affected",
		How: "Without undue delay, in clear and plain language, when the breach is likely to result in a high risk to them; " +
			"if not, record why (Art. 34(3)): " + recordFlag("--people-told no --people-why \"…\"", b.ID) + "."}, w)
}

func recordFlag(flags string, id int64) string {
	return fmt.Sprintf("%s privacy breach update %d %s", brand.CLI, id, flags)
}
