// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// Erasure on the GDPR's terms (point 16.4) and the breach register (16.5).
//
// Decided 1 Dec 2026: a GDPR install's erasure request names its Article
// 17(1) ground; one breach register serves every law the install follows,
// with each law's clocks; warnings by the console, fox check and a signed
// webhook at 24 hours left and at the deadline.

// ---- Article 17 ----------------------------------------------------------------------------

// Art17Grounds are Article 17(1)'s.
var Art17Grounds = []DPDPChoice{
	{"17a", "No longer necessary for the purposes collected for (Art. 17(1)(a))"},
	{"17b", "The person withdrew consent, and there is no other basis (Art. 17(1)(b))"},
	{"17c", "The person objected, and there are no overriding grounds (Art. 17(1)(c))"},
	{"17d", "Processed unlawfully (Art. 17(1)(d))"},
	{"17e", "A legal obligation to erase (Art. 17(1)(e))"},
	{"17f", "Collected for an information society service offered to a child (Art. 17(1)(f))"},
}

// Art17Exception is how a place a law keeps reads under the GDPR.
const Art17Exception = "GDPR Art. 17(3)(b): a legal obligation keeps it"

// CheckErasureGround is the ground an erasure request is made on: required
// of an install that follows the GDPR, refused of one that does not.
func CheckErasureGround(ground string) error {
	ground = strings.TrimSpace(ground)
	if !LoadPrivacy().GDPR() {
		if ground != "" {
			return fmt.Errorf("%w: an Article 17 ground is the GDPR's, and this install does not follow it", ErrInvalidRequest)
		}
		return nil
	}
	if _, ok := dpdpFind(Art17Grounds, ground); !ok {
		return fmt.Errorf("%w: the GDPR asks the erasure's ground: one of %s (Art. 17(1)), not %q", ErrInvalidRequest, dpdpValues(Art17Grounds), ground)
	}
	return nil
}

// NewErasureWithGround is NewErasure with its Article 17(1) ground, which an
// install that follows the GDPR must give (point 16.4).
func NewErasureWithGround(s *auth.Store, values []ErasureValue, events map[string]string, note, ground, actor string) (ErasureView, error) {
	if err := CheckErasureGround(ground); err != nil {
		return ErasureView{}, err
	}
	v, err := NewErasure(s, "main", values, events, note, actor)
	if err != nil || strings.TrimSpace(ground) == "" {
		return v, err
	}
	if err := s.SetErasureGround(v.ID, strings.TrimSpace(ground)); err != nil {
		return v, err
	}
	return GetErasure(s, v.ID)
}

// gdprErasure puts the GDPR's words on a request's view: its ground, and
// each place a law keeps as Article 17(3)(b).
func gdprErasure(s *auth.Store, v *ErasureView) {
	if s == nil {
		return
	}
	if g := s.ErasureGround(v.ID); g != "" {
		v.Ground, v.GroundLabel = g, DPDPLabel(Art17Grounds, g)
	}
	if !LoadPrivacy().GDPR() {
		return
	}
	for i := range v.Plan.Tables {
		for j := range v.Plan.Tables[i].Exceptions {
			e := &v.Plan.Tables[i].Exceptions[j]
			if !strings.Contains(e.Text, "17(3)") {
				e.Text += " (" + Art17Exception + ")"
			}
		}
	}
}

// ---- Article 32 ----------------------------------------------------------------------------

// GDPRSecurityPart is one part of Article 32(1), read from the safeguards
// checks of the Rule 6 clauses that ask the same.
type GDPRSecurityPart struct {
	Article     string           `json:"article"`
	Requirement string           `json:"requirement"`
	Verdict     string           `json:"verdict"`
	From        []string         `json:"from"` // the Rule 6 clauses whose checks it reads
	Checks      []SafeguardCheck `json:"checks"`
	Declared    []string         `json:"declared"`
}

// GDPRSecurity is the GDPR's Article 32 view of the safeguards evidence.
type GDPRSecurity struct {
	Format    string             `json:"format"`
	Law       string             `json:"law"`
	Generated string             `json:"generated"`
	By        string             `json:"by"`
	Parts     []GDPRSecurityPart `json:"parts"`
	Limits    []string           `json:"limits"`
}

var art32 = []struct {
	article, req string
	from         []string
}{
	{"32(1)(a)", "the pseudonymisation and encryption of personal data", []string{"6(1)(a)"}},
	{"32(1)(b)", "the ability to ensure the ongoing confidentiality, integrity, availability and resilience of processing systems and services", []string{"6(1)(b)", "6(1)(c)"}},
	{"32(1)(c)", "the ability to restore the availability and access to personal data in a timely manner in the event of a physical or technical incident", []string{"6(1)(d)"}},
	{"32(1)(d)", "a process for regularly testing, assessing and evaluating the effectiveness of technical and organisational measures for ensuring the security of the processing", []string{"6(1)(g)"}},
	{"28(3)(c)", "a processor takes the measures Article 32 requires (its contract)", []string{"6(1)(f)"}},
}

// GDPRSecurityFor produces it. The gdpr feature, an install that follows the GDPR.
func GDPRSecurityFor(st *auth.Store, o SafeguardsOptions) (*GDPRSecurity, error) {
	if err := requireFeature(edition.GDPR); err != nil {
		return nil, err
	}
	p := LoadPrivacy()
	if !p.GDPR() {
		return nil, ErrNotGDPR
	}
	if st == nil {
		return nil, errors.New("the install's store is not open, and the evidence reads it")
	}
	ev := reckonSafeguards(gatherSafeguards(st, o))
	byClause := map[string]SafeguardRule{}
	for _, r := range ev.Rules {
		byClause[r.Clause] = r
	}
	out := &GDPRSecurity{Format: "gdpr-security/1", Law: p.GDPRName(), Generated: time.Now().UTC().Format(time.RFC3339), By: o.By,
		Parts: []GDPRSecurityPart{}, Limits: append([]string{
			"Each part is read from the checks and declarations of the DPDP Rules' clause that asks the same of the database; Article 32 asks more of the organisation than any database can show.",
			"FoxByte's reading of the GDPR is not legal advice: a privacy lawyer should review it before anyone relies on it.",
		}, ev.Limits...)}
	for _, a := range art32 {
		part := GDPRSecurityPart{Article: a.article, Requirement: a.req, From: a.from, Checks: []SafeguardCheck{}, Declared: []string{}}
		verdicts := map[string]bool{}
		for _, c := range a.from {
			r := byClause[c]
			part.Checks = append(part.Checks, r.Checks...)
			for _, d := range r.Declared {
				part.Declared = append(part.Declared, d.Item+": "+d.Value)
			}
			verdicts[r.Verdict] = true
		}
		switch {
		case verdicts[VaultNotMet]:
			part.Verdict = VaultNotMet
		case verdicts[VaultOpen] || len(verdicts) == 0:
			part.Verdict = VaultOpen
		default:
			part.Verdict = VaultMet
		}
		out.Parts = append(out.Parts, part)
	}
	st.Audit(auth.EvSafeguardEvidence, o.By, "main", "", fmt.Sprintf("the GDPR's Article 32 view produced: %d part(s)", len(out.Parts)))
	return out, nil
}

// ---- breaches ------------------------------------------------------------------------------

// BreachClock is one thing a law asks after a breach, and by when.
type BreachClock struct {
	ID    string     `json:"id"`
	Law   string     `json:"law"`
	What  string     `json:"what"`
	Due   *time.Time `json:"due,omitempty"`  // nil: no fixed hour ("without undue delay")
	Done  *time.Time `json:"done,omitempty"` // when it was done
	State string     `json:"state"`          // met, due, late, decide
	Left  string     `json:"left,omitempty"` // how long is left, or how late
}

// BreachView is a breach with its places and its clocks.
type BreachView struct {
	auth.Breach
	Places []string      `json:"places"`
	Clocks []BreachClock `json:"clocks"`
}

var (
	ErrBreachLicence = errors.New("the breach register needs FoxByte's Enterprise licence (its gdpr or dpdp feature)")
	ErrBreachClosed  = errors.New("that breach is closed")
)

func requireBreach() error {
	if edition.Has(edition.GDPR) || edition.Has(edition.DPDP) {
		return nil
	}
	return ErrBreachLicence
}

// breachNow is the clock; a test stands it in.
var breachNow = func() time.Time { return time.Now().UTC() }

func clockState(due, done *time.Time, now time.Time) (string, string) {
	switch {
	case done != nil:
		return "met", ""
	case due == nil:
		return "decide", ""
	case now.After(*due):
		return "late", "late by " + roundDur(now.Sub(*due))
	}
	return "due", roundDur(due.Sub(now)) + " left"
}

func roundDur(d time.Duration) string {
	if d >= time.Hour {
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dm", int(d.Minutes()))
}

// breachClocks are the clocks of every law the install follows.
func breachClocks(b auth.Breach, p PrivacySettings, now time.Time) []BreachClock {
	var cs []BreachClock
	add := func(id, law, what string, due, done *time.Time) {
		st, left := clockState(due, done, now)
		cs = append(cs, BreachClock{ID: id, Law: law, What: what, Due: due, Done: done, State: st, Left: left})
	}
	in72 := b.AwareAt.Add(72 * time.Hour)
	if p.GDPR() {
		add("gdpr-authority", p.GDPRName(), "Notify the supervisory authority within 72 hours of becoming aware (Art. 33(1)), unless the breach is unlikely to result in a risk to people", &in72, b.AuthorityAt)
		var told *time.Time
		if b.PeopleTold != "" {
			told = &b.AwareAt
		}
		add("gdpr-people", p.GDPRName(), "Tell the people without undue delay when the breach is likely to result in a high risk to them (Art. 34), or record why not (Art. 34(3))", nil, told)
	}
	if p.Follows(LawDPDP) {
		aware := b.AwareAt
		add("dpdp-board", "the DPDP Act", "Intimate the Data Protection Board without delay (Rule 7(2)(a))", &aware, b.BoardAt)
		add("dpdp-report", "the DPDP Act", "Send the Board the detailed report within 72 hours of becoming aware (Rule 7(2)(b))", &in72, b.BoardReportAt)
		var told *time.Time
		if b.PeopleTold == "yes" {
			told = &b.AwareAt
		}
		add("dpdp-people", "the DPDP Act", "Intimate each affected Data Principal without delay (Rule 7(1))", nil, told)
	}
	return cs
}

func viewBreach(b auth.Breach, p PrivacySettings) BreachView {
	v := BreachView{Breach: b, Places: []string{}}
	_ = json.Unmarshal([]byte(b.Places), &v.Places)
	if b.State == "open" {
		v.Clocks = breachClocks(b, p, breachNow())
	} else {
		v.Clocks = breachClocks(b, p, *b.ClosedAt)
	}
	return v
}

// BreachOpen is a breach as an admin records it.
type BreachOpen struct {
	Title, Nature, Consequences, Measures string
	AwareAt                               time.Time
	Places                                []string
	Subjects, Records                     int
}

func checkBreachText(fields map[string]*string) error {
	for what, v := range fields {
		*v = strings.TrimSpace(*v)
		if n := len([]rune(*v)); n > 2000 {
			return fmt.Errorf("%w: the %s is at most 2,000 characters, not %d", ErrInvalidRequest, what, n)
		}
	}
	return nil
}

func normalPlaces(ps []string) ([]string, error) {
	out := []string{}
	for _, p := range ps {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		s, t, c, err := SplitDPDPPlace(p)
		if err != nil || c != "" {
			return nil, fmt.Errorf("%w: a place is schema.table, not %q", ErrInvalidRequest, p)
		}
		out = append(out, s+"."+t)
	}
	sort.Strings(out)
	return out, nil
}

// OpenBreach records a breach; its clocks run from when the controller
// became aware of it.
func OpenBreach(s *auth.Store, o BreachOpen, by string) (BreachView, error) {
	if err := requireBreach(); err != nil {
		return BreachView{}, err
	}
	if err := checkBreachText(map[string]*string{"title": &o.Title, "nature": &o.Nature, "consequences": &o.Consequences, "measures": &o.Measures}); err != nil {
		return BreachView{}, err
	}
	if o.Title == "" {
		return BreachView{}, fmt.Errorf("%w: give the breach a title", ErrInvalidRequest)
	}
	if o.AwareAt.IsZero() {
		o.AwareAt = breachNow()
	}
	if o.AwareAt.After(breachNow().Add(time.Minute)) {
		return BreachView{}, fmt.Errorf("%w: when you became aware of it is not in the future", ErrInvalidRequest)
	}
	if o.Subjects < 0 || o.Records < 0 {
		return BreachView{}, fmt.Errorf("%w: the counts are 0 or more", ErrInvalidRequest)
	}
	places, err := normalPlaces(o.Places)
	if err != nil {
		return BreachView{}, err
	}
	pj, _ := json.Marshal(places)
	b, err := s.OpenBreach(auth.Breach{Title: o.Title, AwareAt: o.AwareAt.UTC(), OpenedBy: by, Nature: o.Nature, Places: string(pj),
		Subjects: o.Subjects, Records: o.Records, Consequences: o.Consequences, Measures: o.Measures})
	if err != nil {
		return BreachView{}, err
	}
	return viewBreach(b, LoadPrivacy()), nil
}

// BreachUpdate is what an admin changes: nil leaves a field as it is.
type BreachUpdate struct {
	Nature, Consequences, Measures, AuthorityRef, PeopleWhy *string
	PeopleTold                                              *string // yes, no
	Places                                                  []string
	Subjects, Records                                       *int
	AuthorityAt, BoardAt, BoardReportAt                     *time.Time
}

// UpdateBreach records what was done and learnt.
func UpdateBreach(s *auth.Store, id int64, u BreachUpdate) (BreachView, []string, error) {
	if err := requireBreach(); err != nil {
		return BreachView{}, nil, err
	}
	b, err := s.BreachByID(id)
	if err != nil {
		return BreachView{}, nil, err
	}
	if b.State != "open" {
		return viewBreach(b, LoadPrivacy()), nil, ErrBreachClosed
	}
	var changed []string
	set := func(name string, dst *string, v *string) {
		if v != nil {
			*dst = strings.TrimSpace(*v)
			changed = append(changed, name)
		}
	}
	set("nature", &b.Nature, u.Nature)
	set("consequences", &b.Consequences, u.Consequences)
	set("measures", &b.Measures, u.Measures)
	set("the authority's reference", &b.AuthorityRef, u.AuthorityRef)
	set("why people were not told", &b.PeopleWhy, u.PeopleWhy)
	if u.PeopleTold != nil {
		switch *u.PeopleTold {
		case "yes", "no":
		default:
			return BreachView{}, nil, fmt.Errorf("%w: whether people were told is yes or no", ErrInvalidRequest)
		}
		if *u.PeopleTold == "no" && strings.TrimSpace(b.PeopleWhy) == "" {
			return BreachView{}, nil, fmt.Errorf("%w: people not told: say why (Art. 34(3): unlikely to result in a high risk, measures taken, or a disproportionate effort)", ErrInvalidRequest)
		}
		b.PeopleTold = *u.PeopleTold
		changed = append(changed, "people told: "+b.PeopleTold)
	}
	if err := checkBreachText(map[string]*string{"nature": &b.Nature, "consequences": &b.Consequences, "measures": &b.Measures,
		"reference": &b.AuthorityRef, "reason": &b.PeopleWhy}); err != nil {
		return BreachView{}, nil, err
	}
	if u.Places != nil {
		ps, err := normalPlaces(u.Places)
		if err != nil {
			return BreachView{}, nil, err
		}
		pj, _ := json.Marshal(ps)
		b.Places = string(pj)
		changed = append(changed, "places")
	}
	if u.Subjects != nil {
		b.Subjects = *u.Subjects
		changed = append(changed, "people affected")
	}
	if u.Records != nil {
		b.Records = *u.Records
		changed = append(changed, "records affected")
	}
	when := func(name string, dst **time.Time, v *time.Time) error {
		if v == nil {
			return nil
		}
		if v.Before(b.AwareAt) || v.After(breachNow().Add(time.Minute)) {
			return fmt.Errorf("%w: %s is after becoming aware and not in the future", ErrInvalidRequest, name)
		}
		t := v.UTC()
		*dst = &t
		changed = append(changed, name+" at "+t.Format(time.RFC3339))
		return nil
	}
	for _, w := range []struct {
		name string
		dst  **time.Time
		v    *time.Time
	}{{"the authority notified", &b.AuthorityAt, u.AuthorityAt}, {"the Board intimated", &b.BoardAt, u.BoardAt},
		{"the Board's report sent", &b.BoardReportAt, u.BoardReportAt}} {
		if err := when(w.name, w.dst, w.v); err != nil {
			return BreachView{}, nil, err
		}
	}
	if b.Subjects < 0 || b.Records < 0 {
		return BreachView{}, nil, fmt.Errorf("%w: the counts are 0 or more", ErrInvalidRequest)
	}
	if err := s.SaveBreach(b); err != nil {
		return BreachView{}, nil, err
	}
	return viewBreach(b, LoadPrivacy()), changed, nil
}

// CloseBreach closes it, with why.
func CloseBreach(s *auth.Store, id int64, why, by string) (BreachView, error) {
	if err := requireBreach(); err != nil {
		return BreachView{}, err
	}
	b, err := s.BreachByID(id)
	if err != nil {
		return BreachView{}, err
	}
	if b.State != "open" {
		return viewBreach(b, LoadPrivacy()), ErrBreachClosed
	}
	if strings.TrimSpace(why) == "" {
		return BreachView{}, fmt.Errorf("%w: say why the breach is closed", ErrInvalidRequest)
	}
	now := breachNow()
	b.State, b.ClosedBy, b.ClosedAt, b.ClosedWhy = "closed", by, &now, strings.TrimSpace(why)
	if err := s.SaveBreach(b); err != nil {
		return BreachView{}, err
	}
	return viewBreach(b, LoadPrivacy()), nil
}

// Breaches lists them with their clocks; reading is free.
func Breaches(s *auth.Store) ([]BreachView, error) {
	bs, err := s.Breaches()
	if err != nil {
		return nil, err
	}
	p := LoadPrivacy()
	out := []BreachView{}
	for _, b := range bs {
		out = append(out, viewBreach(b, p))
	}
	return out, nil
}

// BreachOf is one.
func BreachOf(s *auth.Store, id int64) (BreachView, error) {
	b, err := s.BreachByID(id)
	if err != nil {
		return BreachView{}, err
	}
	return viewBreach(b, LoadPrivacy()), nil
}

// ---- who read the places ------------------------------------------------------------------

// BreachReader is one login's statements on a breach's places, from the
// audit log (point 3.1).
type BreachReader struct {
	Login  string `json:"login"`
	Table  string `json:"table"`
	Reads  int    `json:"reads"`
	Writes int    `json:"writes"`
	First  string `json:"first"`
	Last   string `json:"last"`
}

// BreachReads is who read or changed a breach's places, and when, on a
// branch, between two times: for the notification's description of what
// happened. It reads the audit log, so only marked tables were recorded.
func BreachReads(s *auth.Store, id int64, branchName string, from, to time.Time) ([]BreachReader, []string, error) {
	if err := requireBreach(); err != nil {
		return nil, nil, err
	}
	v, err := BreachOf(s, id)
	if err != nil {
		return nil, nil, err
	}
	if branchName == "" {
		branchName = "main"
	}
	if from.IsZero() {
		from = v.AwareAt.Add(-30 * 24 * time.Hour)
	}
	if to.IsZero() {
		to = breachNow()
	}
	notes := []string{"Only statements the audit log recorded: tables marked for audit (fox audit mark), on a branch with audit on."}
	if len(v.Places) == 0 {
		return []BreachReader{}, append(notes, "The breach names no place (schema.table): give its places to see who read them."), nil
	}
	agg := map[string]*BreachReader{}
	for _, place := range v.Places {
		es, err := ReadAudit(AuditQuery{Branch: branchName, Table: place, Since: from, Limit: 100000, Kinds: []string{"statement"}})
		if err != nil {
			return nil, nil, err
		}
		for _, e := range es {
			if e.Time > to.Format(time.RFC3339Nano) {
				continue
			}
			k := e.Login + "\x00" + place
			r := agg[k]
			if r == nil {
				r = &BreachReader{Login: e.Login, Table: place, First: e.Time, Last: e.Time}
				agg[k] = r
			}
			if e.Class == "READ" {
				r.Reads++
			} else {
				r.Writes++
			}
			if e.Time < r.First {
				r.First = e.Time
			}
			if e.Time > r.Last {
				r.Last = e.Time
			}
		}
	}
	out := []BreachReader{}
	for _, r := range agg {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Table != out[j].Table {
			return out[i].Table < out[j].Table
		}
		return out[i].Login < out[j].Login
	})
	return out, notes, nil
}

// ---- warnings -----------------------------------------------------------------------------

// BreachNotify is where warnings go, and the key they are signed with.
type BreachNotify struct {
	URL    string `json:"url"`
	Secret string `json:"secret,omitempty"`
}

// breachNotifyPathFn is where the address and key are kept; a test moves it.
var breachNotifyPathFn = func() string { return filepath.Join(brand.StateDir(), "breach-notify.json") }

func breachNotifyPath() string { return breachNotifyPathFn() }

// LoadBreachNotify is the address, without the key.
func LoadBreachNotify() BreachNotify {
	n := loadBreachNotify()
	n.Secret = ""
	return n
}

func loadBreachNotify() BreachNotify {
	var n BreachNotify
	if b, err := os.ReadFile(breachNotifyPath()); err == nil {
		_ = json.Unmarshal(b, &n)
	}
	return n
}

// SetBreachNotify sets the address and answers the key, shown this once.
func SetBreachNotify(url string) (string, error) {
	if err := requireBreach(); err != nil {
		return "", err
	}
	if err := checkNotifyURL(url); err != nil {
		return "", err
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return "", err
	}
	n := BreachNotify{URL: strings.TrimSpace(url), Secret: hex.EncodeToString(k)}
	b, _ := json.MarshalIndent(n, "", "  ")
	if err := os.MkdirAll(filepath.Dir(breachNotifyPath()), 0o700); err != nil {
		return "", err
	}
	return n.Secret, writeSecretFile(breachNotifyPath(), b)
}

// BreachNotifyOff stops the webhook; the console and fox check still warn.
func BreachNotifyOff() error {
	if err := os.Remove(breachNotifyPath()); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// postBreach delivers one warning, signed as retention's notices are.
var postBreach = func(n BreachNotify, body []byte) error {
	mac := hmac.New(sha256.New, []byte(n.Secret))
	mac.Write(body)
	req, err := http.NewRequest(http.MethodPost, n.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(NoticeSignature, "sha256="+hex.EncodeToString(mac.Sum(nil)))
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("the address answered %s", resp.Status)
	}
	return nil
}

// BreachWarning is a warning's body.
type BreachWarning struct {
	Kind   string      `json:"kind"` // 24h, late
	Breach int64       `json:"breach"`
	Title  string      `json:"title"`
	Clock  BreachClock `json:"clock"`
}

// BreachSweep sends what is due: for each open breach's clock with an hour
// and not done, a warning when 24 hours are left and when it has passed,
// once each. The control plane runs it every few minutes.
func BreachSweep(s *auth.Store) (int, error) {
	if requireBreach() != nil {
		return 0, nil
	}
	n := loadBreachNotify()
	if n.URL == "" {
		return 0, nil
	}
	vs, err := Breaches(s)
	if err != nil {
		return 0, err
	}
	now, sent := breachNow(), 0
	for _, v := range vs {
		if v.State != "open" {
			continue
		}
		for _, c := range v.Clocks {
			if c.Due == nil || c.Done != nil {
				continue
			}
			for _, kind := range []string{"24h", "late"} {
				at := c.Due.Add(-24 * time.Hour)
				if kind == "late" {
					at = *c.Due
				}
				if now.Before(at) || s.Warned(v.ID, c.ID, kind) {
					continue
				}
				body, _ := json.Marshal(BreachWarning{Kind: kind, Breach: v.ID, Title: v.Title, Clock: c})
				if err := postBreach(n, body); err != nil {
					s.Audit(auth.EvBreachWarn, "fox", "", "", fmt.Sprintf("breach #%d, %s (%s): not delivered: %v", v.ID, c.ID, kind, err))
					continue
				}
				_ = s.MarkWarned(v.ID, c.ID, kind)
				s.Audit(auth.EvBreachWarn, "fox", "", "", fmt.Sprintf("breach #%d, %s (%s): warned", v.ID, c.ID, kind))
				sent++
			}
		}
	}
	return sent, nil
}
