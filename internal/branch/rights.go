// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// The rights-request register (review follow-up A2, decided 6 Dec 2026).
//
// A person's request, as the customer received it, under the DPDP Act
// (ss.11–14; Rule 14) or the GDPR (Arts. 12, 15–21). Receiving it, verifying
// who the person is and answering them stay with the customer: the register
// keeps the clock, who verified the person and how, what FoxByte did for the
// request, and its outcome.
//
// The clocks:
//
//   - The DPDP Act: Rule 14(3) has a grievance answered within a reasonable
//     period not exceeding ninety days. No rule sets a period for access,
//     correction, erasure or nomination; FoxByte gives them the same ninety
//     days by default, says so, and an admin may shorten it.
//   - The GDPR: one month from receipt (Art. 12(3)), extendable once by up
//     to two further months where necessary, taking into account the
//     complexity and number of requests; the person is told of the extension,
//     with the reasons, within the first month.
//
// An action FoxByte takes for a request (an erasure, an access export, a
// correction, a restriction) is refused until the person's verification is
// recorded, and must name the person the request is for.

// RightsKind is one kind of request.
type RightsKind struct {
	ID    string `json:"id"`
	What  string `json:"what"`
	Basis string `json:"basis"`
}

// The kinds each law gives a person.
var (
	DPDPRightsKinds = []RightsKind{
		{"access", "a summary of the personal data processed and the processing, and who it was shared with", "DPDP Act s.11"},
		{"correction", "correction, completion or updating of the personal data", "DPDP Act s.12(2)"},
		{"erasure", "erasure of the personal data", "DPDP Act s.12(3)"},
		{"grievance", "a grievance about the fiduciary's processing or its duties", "DPDP Act s.13; Rule 14(3)"},
		{"nomination", "nominating someone to exercise the person's rights on death or incapacity", "DPDP Act s.14; Rule 14(4)"},
		{KindWithdrawal, "withdrawal of consent: processing stops within a reasonable time", "DPDP Act s.6(4) and (6)"},
	}
	GDPRRightsKinds = []RightsKind{
		{"access", "access to the personal data and the information about its processing", "GDPR Art. 15"},
		{"correction", "rectification of inaccurate data, or completion of incomplete data", "GDPR Art. 16"},
		{"erasure", "erasure (the right to be forgotten)", "GDPR Art. 17"},
		{"restriction", "restriction of processing", "GDPR Art. 18"},
		{"portability", "the data the person provided, in a structured, machine-readable form", "GDPR Art. 20"},
		{"objection", "an objection to processing", "GDPR Art. 21"},
		{KindWithdrawal, "withdrawal of consent, as easy as giving it", "GDPR Art. 7(3); Art. 17(1)(b)"},
	}
	// IdentifierKinds are what the person may be identified by: Rule 14(5)'s
	// list, and a username (Rule 14(1)(b)).
	IdentifierKinds = []string{"email", "mobile", "customer-id", "application", "enrolment", "licence", "username", "other"}
	// VerifyMethods are how the customer verified the person.
	VerifyMethods = []string{"signed-in", "code", "document", "other"}
	// RightsOutcomes close a request.
	RightsOutcomes = []string{"done", "refused", "withdrawn"}
)

// rightsActions are the actions FoxByte takes, and the kinds each serves.
var rightsActions = map[string][]string{
	"erasure":  {"erasure"},
	"access":   {"access", "portability"},
	"rectify":  {"correction"},
	"restrict": {"restriction"},
	"withdraw": {KindWithdrawal},
}

// KindWithdrawal is a consent's withdrawal (A3).
const KindWithdrawal = "withdrawal"

var (
	ErrRightsLicence = errors.New("the rights-request register needs FoxByte's Enterprise licence (its gdpr or dpdp feature)")
	ErrRightsClosed  = errors.New("that rights request is closed")
)

func requireRights() error {
	if edition.Has(edition.GDPR) || edition.Has(edition.DPDP) {
		return nil
	}
	return ErrRightsLicence
}

// RequireRights says whether the licence has the register.
func RequireRights() error { return requireRights() }

// rightsNow is the clock; a test stands it in.
var rightsNow = func() time.Time { return time.Now().UTC() }

// ---- settings -----------------------------------------------------------------------------

// RightsSettings are the install's: the DPDP Act's period, in days (ninety
// unless an admin shortened it), and where warnings go.
type RightsSettings struct {
	DPDPDays int    `json:"dpdpDays"`
	Notify   string `json:"notify,omitempty"`
	Secret   string `json:"secret,omitempty"`
	SetBy    string `json:"setBy,omitempty"`
}

const dpdpRightsMaxDays = 90

var rightsSettingsPathFn = func() string { return filepath.Join(brand.StateDir(), "rights.json") }

func loadRightsSettings() RightsSettings {
	var r RightsSettings
	if b, err := os.ReadFile(rightsSettingsPathFn()); err == nil {
		_ = json.Unmarshal(b, &r)
	}
	if r.DPDPDays <= 0 || r.DPDPDays > dpdpRightsMaxDays {
		r.DPDPDays = dpdpRightsMaxDays
	}
	return r
}

// LoadRightsSettings is the settings, without the warnings' key.
func LoadRightsSettings() RightsSettings {
	r := loadRightsSettings()
	r.Secret = ""
	return r
}

func saveRightsSettings(r RightsSettings) error {
	b, _ := json.MarshalIndent(r, "", "  ")
	if err := os.MkdirAll(filepath.Dir(rightsSettingsPathFn()), 0o700); err != nil {
		return err
	}
	return writeSecretFile(rightsSettingsPathFn(), b)
}

// SetRightsPeriod sets the DPDP Act's period for new requests, at most
// ninety days.
func SetRightsPeriod(days int, by string) (RightsSettings, error) {
	if err := requireRights(); err != nil {
		return RightsSettings{}, err
	}
	if days < 1 || days > dpdpRightsMaxDays {
		return RightsSettings{}, fmt.Errorf("%w: the period is 1 to 90 days (Rule 14(3): not exceeding ninety days)", ErrInvalidRequest)
	}
	r := loadRightsSettings()
	r.DPDPDays, r.SetBy = days, by
	if err := saveRightsSettings(r); err != nil {
		return RightsSettings{}, err
	}
	return LoadRightsSettings(), nil
}

// SetRightsNotify sets where warnings go and answers the key, shown once;
// an empty address stops them.
func SetRightsNotify(url, by string) (string, error) {
	if err := requireRights(); err != nil {
		return "", err
	}
	r := loadRightsSettings()
	if strings.TrimSpace(url) == "" {
		r.Notify, r.Secret, r.SetBy = "", "", by
		return "", saveRightsSettings(r)
	}
	if err := checkNotifyURL(url); err != nil {
		return "", err
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return "", err
	}
	r.Notify, r.Secret, r.SetBy = strings.TrimSpace(url), hex.EncodeToString(k), by
	return r.Secret, saveRightsSettings(r)
}

// ---- the clock ----------------------------------------------------------------------------

// RightsClock is a request's deadline and where it comes from.
type RightsClock struct {
	Due   time.Time `json:"due"`
	Basis string    `json:"basis"`
	Law   bool      `json:"law"`   // the law's own period, or FoxByte's default
	State string    `json:"state"` // due, soon, late, met, closed late
	Left  string    `json:"left,omitempty"`
}

// rightsDue is a new request's deadline.
func rightsDue(law, kind string, received time.Time, days int) time.Time {
	if law == LawDPDP {
		return received.Add(time.Duration(days) * 24 * time.Hour)
	}
	return received.AddDate(0, 1, 0)
}

func rightsBasis(r auth.RightsRequest) (string, bool) {
	if r.Kind == KindWithdrawal {
		days := int(r.DueAt.Sub(r.ReceivedAt).Hours()/24 + 0.5)
		if r.Law == LawDPDP {
			return fmt.Sprintf("%d days: FoxByte's default; s.6(6) asks the processing to stop within a reasonable time and sets no period", days), false
		}
		return "one month: FoxByte's default; Art. 7(3) sets no period (the erasure that follows runs on Art. 12(3)'s month)", false
	}
	if r.Law != LawDPDP {
		b := "one month from receipt (GDPR Art. 12(3))"
		if r.ExtendedAt != nil {
			b = "extended by the further months Art. 12(3) allows: " + r.ExtendWhy
		}
		return b, true
	}
	days := int(r.DueAt.Sub(r.ReceivedAt).Hours()/24 + 0.5)
	if r.Kind == "grievance" {
		return fmt.Sprintf("%d days: a reasonable period not exceeding ninety days (Rule 14(3))", days), true
	}
	return fmt.Sprintf("%d days: FoxByte's default; no rule sets a period for this kind", days), false
}

func roundDays(d time.Duration) string {
	if d >= 48*time.Hour {
		return fmt.Sprintf("%d days", int(d.Hours()/24))
	}
	return roundDur(d)
}

func rightsClock(r auth.RightsRequest, now time.Time) RightsClock {
	basis, law := rightsBasis(r)
	c := RightsClock{Due: r.DueAt, Basis: basis, Law: law}
	switch {
	case r.State == "closed" && r.ClosedAt != nil && r.ClosedAt.After(r.DueAt):
		c.State, c.Left = "closed late", "late by "+roundDays(r.ClosedAt.Sub(r.DueAt))
	case r.State == "closed":
		c.State = "met"
	case now.After(r.DueAt):
		c.State, c.Left = "late", "late by "+roundDays(now.Sub(r.DueAt))
	case r.DueAt.Sub(now) <= 7*24*time.Hour:
		c.State, c.Left = "soon", roundDays(r.DueAt.Sub(now))+" left"
	default:
		c.State, c.Left = "due", roundDays(r.DueAt.Sub(now))+" left"
	}
	return c
}

// RightsView is a request with its clock and what was done for it.
type RightsView struct {
	auth.RightsRequest
	LawName string            `json:"lawName"`
	What    string            `json:"what"`
	Clock   RightsClock       `json:"clock"`
	Links   []auth.RightsLink `json:"links"`
}

func lawName(law string) string {
	switch law {
	case LawDPDP:
		return "the DPDP Act"
	case LawUKGDPR:
		return "the UK GDPR"
	}
	return "the GDPR"
}

func rightsKindsOf(law string) []RightsKind {
	if law == LawDPDP {
		return DPDPRightsKinds
	}
	return GDPRRightsKinds
}

func rightsKind(law, kind string) (RightsKind, bool) {
	for _, k := range rightsKindsOf(law) {
		if k.ID == kind {
			return k, true
		}
	}
	return RightsKind{}, false
}

func viewRights(s *auth.Store, r auth.RightsRequest) RightsView {
	k, _ := rightsKind(r.Law, r.Kind)
	v := RightsView{RightsRequest: r, LawName: lawName(r.Law), What: k.What + " (" + k.Basis + ")", Clock: rightsClock(r, rightsNow())}
	v.Links, _ = s.RightsLinks(r.ID)
	if v.Links == nil {
		v.Links = []auth.RightsLink{}
	}
	return v
}

// ---- the person -----------------------------------------------------------------------------

// identLast4 is what the register keeps of an identifier: its last four
// characters (two of a short one), read as a person writes it: a mobile
// number by its digits, an email address in lower case.
func identLast4(kind, v string) string {
	v = strings.TrimSpace(v)
	switch kind {
	case "mobile":
		v = strings.Map(func(r rune) rune {
			if unicode.IsDigit(r) {
				return r
			}
			return -1
		}, v)
	case "email":
		// An address's own last four are nearly always its domain's (".com"),
		// which names nobody: an email always keeps the four characters before
		// the "@" (all of them, if there are fewer), however short the name.
		v = strings.ToLower(v)
		if i := strings.LastIndex(v, "@"); i > 0 {
			r := []rune(v[:i])
			if len(r) > 4 {
				r = r[len(r)-4:]
			}
			return string(r) + "@"
		}
	default:
		v = strings.Map(func(r rune) rune {
			if unicode.IsSpace(r) {
				return -1
			}
			return r
		}, v)
	}
	return lastRunes(v)
}

// lastRunes is a value's last four characters, or two of a value of six or
// fewer, so a short one is not kept nearly whole.
func lastRunes(v string) string {
	r := []rune(v)
	n := 4
	if len(r) <= 6 {
		n = 2
	}
	if len(r) < n {
		n = len(r)
	}
	return string(r[len(r)-n:])
}

// findableIdents are the identifiers an action finds a person by, so an
// action's values can be checked against the request's.
var findableIdents = map[string][]string{"email": {"email"}, "mobile": {"mobile", "phone"}}

// samePerson says whether an action's values include the request's
// identifier, by its last four characters; an identifier FoxByte does not
// find people by (a customer ID) is not checked, and says so.
func samePerson(r auth.RightsRequest, values []ErasureValue) (bool, string) {
	cats, ok := findableIdents[r.IdentKind]
	if !ok {
		return true, "the request's identifier is a " + r.IdentKind + ", which FoxByte does not find people by, so the person was not matched"
	}
	for _, v := range values {
		c := strings.ToLower(strings.TrimSpace(v.Category))
		if c != "" && !containsString(cats, c) {
			continue
		}
		if identLast4(r.IdentKind, v.Value) == r.IdentLast4 {
			return true, ""
		}
	}
	return false, ""
}

func containsString(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// ---- filing -------------------------------------------------------------------------------

// RightsVerification is how the customer verified the person.
type RightsVerification struct {
	Method string    `json:"method"`
	By     string    `json:"by"`
	Note   string    `json:"note"`
	At     time.Time `json:"at"`
}

// RightsFile is a request as filed.
type RightsFile struct {
	Law        string              `json:"law"`
	Kind       string              `json:"kind"`
	Ref        string              `json:"ref"`
	IdentKind  string              `json:"identifierKind"`
	Identifier string              `json:"identifier"`
	ReceivedAt time.Time           `json:"receivedAt"`
	Note       string              `json:"note"`
	Verified   *RightsVerification `json:"verified,omitempty"`
}

func checkLen(what, v string, max int) error {
	if n := len([]rune(v)); n > max {
		return fmt.Errorf("%w: the %s is at most %d characters, not %d", ErrInvalidRequest, what, max, n)
	}
	return nil
}

func lawFor(p PrivacySettings, law string) (string, error) {
	law = strings.TrimSpace(law)
	if law == "" {
		if len(p.Laws) == 1 {
			return p.Laws[0], nil
		}
		return "", fmt.Errorf("%w: this install follows %s; say which law the request is under (--law)", ErrInvalidRequest, strings.Join(p.Laws, " and "))
	}
	if !p.Follows(law) {
		return "", fmt.Errorf("%w: this install follows %s, not %q", ErrInvalidRequest, strings.Join(p.Laws, " and "), law)
	}
	return law, nil
}

func kindIDs(ks []RightsKind) string {
	var out []string
	for _, k := range ks {
		out = append(out, k.ID)
	}
	return strings.Join(out, ", ")
}

func checkVerification(v *RightsVerification, actor string) error {
	v.Method, v.By, v.Note = strings.TrimSpace(v.Method), strings.TrimSpace(v.By), strings.TrimSpace(v.Note)
	if !containsString(VerifyMethods, v.Method) {
		return fmt.Errorf("%w: how the person was verified is one of %s, not %q", ErrInvalidRequest, strings.Join(VerifyMethods, ", "), v.Method)
	}
	if v.Method == "other" && v.Note == "" {
		return fmt.Errorf("%w: verified another way: say how (--note)", ErrInvalidRequest)
	}
	if v.By == "" {
		v.By = actor
	}
	if v.At.IsZero() {
		v.At = rightsNow()
	}
	if v.At.After(rightsNow().Add(time.Minute)) {
		return fmt.Errorf("%w: the verification is not in the future", ErrInvalidRequest)
	}
	for what, val := range map[string]string{"verifier": v.By, "note": v.Note} {
		if err := checkLen(what, val, 500); err != nil {
			return err
		}
	}
	return nil
}

// FileRights records a request. via is how it came: cli, console, api, or
// intake:<key id>.
func FileRights(s *auth.Store, f RightsFile, by, via string) (RightsView, error) {
	if err := requireRights(); err != nil {
		return RightsView{}, err
	}
	law, err := lawFor(LoadPrivacy(), f.Law)
	if err != nil {
		return RightsView{}, err
	}
	f.Kind = strings.TrimSpace(f.Kind)
	if _, ok := rightsKind(law, f.Kind); !ok {
		return RightsView{}, fmt.Errorf("%w: under %s a request is one of %s, not %q", ErrInvalidRequest, lawName(law), kindIDs(rightsKindsOf(law)), f.Kind)
	}
	f.IdentKind, f.Ref, f.Note = strings.TrimSpace(f.IdentKind), strings.TrimSpace(f.Ref), strings.TrimSpace(f.Note)
	if !containsString(IdentifierKinds, f.IdentKind) {
		return RightsView{}, fmt.Errorf("%w: the identifier is one of %s, not %q", ErrInvalidRequest, strings.Join(IdentifierKinds, ", "), f.IdentKind)
	}
	last4 := identLast4(f.IdentKind, f.Identifier)
	if last4 == "" {
		return RightsView{}, fmt.Errorf("%w: give the identifier the person was known by; only its last four characters are kept", ErrInvalidRequest)
	}
	for what, v := range map[string]string{"reference": f.Ref, "note": f.Note} {
		if err := checkLen(what, v, 500); err != nil {
			return RightsView{}, err
		}
	}
	if f.ReceivedAt.IsZero() {
		f.ReceivedAt = rightsNow()
	}
	if f.ReceivedAt.After(rightsNow().Add(time.Minute)) {
		return RightsView{}, fmt.Errorf("%w: when the request was received is not in the future", ErrInvalidRequest)
	}
	r := auth.RightsRequest{Law: law, Kind: f.Kind, Ref: f.Ref, IdentKind: f.IdentKind, IdentLast4: last4, ReceivedAt: f.ReceivedAt.UTC(),
		DueAt: rightsDue(law, f.Kind, f.ReceivedAt.UTC(), loadRightsSettings().DPDPDays), FiledBy: by, FiledVia: via, Note: f.Note}
	if f.Verified != nil {
		if err := checkVerification(f.Verified, by); err != nil {
			return RightsView{}, err
		}
		at := f.Verified.At.UTC()
		r.VerifiedAt, r.VerifiedBy, r.VerifyMethod, r.VerifyNote, r.VerifyRecordedBy = &at, f.Verified.By, f.Verified.Method, f.Verified.Note, by
	}
	saved, err := s.FileRightsRequest(r)
	if err != nil {
		return RightsView{}, err
	}
	return viewRights(s, saved), nil
}

// RightsSummary is a request in the security log's words: no value.
func RightsSummary(v RightsView) string {
	return fmt.Sprintf("#%d %s, %s, %s …%s, ref %q, due %s", v.ID, v.Kind, v.LawName, v.IdentKind, v.IdentLast4, v.Ref, v.Clock.Due.Format(time.RFC3339))
}

func openRights(s *auth.Store, id int64) (auth.RightsRequest, error) {
	if err := requireRights(); err != nil {
		return auth.RightsRequest{}, err
	}
	r, err := s.RightsRequestByID(id)
	if err != nil {
		return r, err
	}
	if r.State != "open" {
		return r, ErrRightsClosed
	}
	return r, nil
}

// VerifyRights records how the person was verified.
func VerifyRights(s *auth.Store, id int64, v RightsVerification, by string) (RightsView, error) {
	r, err := openRights(s, id)
	if err != nil {
		return RightsView{}, err
	}
	if err := checkVerification(&v, by); err != nil {
		return RightsView{}, err
	}
	if v.At.Before(r.ReceivedAt.Add(-24 * time.Hour)) {
		return RightsView{}, fmt.Errorf("%w: the verification is for this request, so not long before it was received", ErrInvalidRequest)
	}
	at := v.At.UTC()
	r.VerifiedAt, r.VerifiedBy, r.VerifyMethod, r.VerifyNote, r.VerifyRecordedBy = &at, v.By, v.Method, v.Note, by
	if err := s.SaveRightsRequest(r); err != nil {
		return RightsView{}, err
	}
	return viewRights(s, r), nil
}

// ExtendRights extends a GDPR request's month by one or two months, once,
// before the month is up (Art. 12(3)).
func ExtendRights(s *auth.Store, id int64, months int, why string) (RightsView, error) {
	r, err := openRights(s, id)
	if err != nil {
		return RightsView{}, err
	}
	switch {
	case r.Law == LawDPDP:
		return RightsView{}, fmt.Errorf("%w: the DPDP Act has no extension; the request is answered within its period", ErrInvalidRequest)
	case r.ExtendedAt != nil:
		return RightsView{}, fmt.Errorf("%w: request #%d was extended already; Art. 12(3) allows two further months in all", ErrInvalidRequest, r.ID)
	case months < 1 || months > 2:
		return RightsView{}, fmt.Errorf("%w: an extension is one or two further months (Art. 12(3))", ErrInvalidRequest)
	case strings.TrimSpace(why) == "":
		return RightsView{}, fmt.Errorf("%w: say why it is needed (the complexity or number of requests); the person is told of it, with the reasons, within the first month", ErrInvalidRequest)
	case rightsNow().After(r.DueAt):
		return RightsView{}, fmt.Errorf("%w: the month is up; Art. 12(3) has the person told of an extension within it", ErrInvalidRequest)
	}
	if err := checkLen("reason", strings.TrimSpace(why), 500); err != nil {
		return RightsView{}, err
	}
	now := rightsNow()
	r.ExtendedAt, r.ExtendWhy, r.DueAt = &now, strings.TrimSpace(why), r.ReceivedAt.AddDate(0, 1+months, 0)
	if err := s.SaveRightsRequest(r); err != nil {
		return RightsView{}, err
	}
	return viewRights(s, r), nil
}

// CloseRights closes a request with its outcome. Done needs the person
// verified: whatever was done, it was done for them.
func CloseRights(s *auth.Store, id int64, outcome, note, by string) (RightsView, error) {
	r, err := openRights(s, id)
	if err != nil {
		return RightsView{}, err
	}
	outcome, note = strings.TrimSpace(outcome), strings.TrimSpace(note)
	if !containsString(RightsOutcomes, outcome) {
		return RightsView{}, fmt.Errorf("%w: the outcome is one of %s, not %q", ErrInvalidRequest, strings.Join(RightsOutcomes, ", "), outcome)
	}
	if note == "" {
		return RightsView{}, fmt.Errorf("%w: say what was answered (--note): what was done, or why it was refused", ErrInvalidRequest)
	}
	if err := checkLen("note", note, 2000); err != nil {
		return RightsView{}, err
	}
	if outcome == "done" && r.VerifiedAt == nil {
		return RightsView{}, fmt.Errorf("%w: request #%d is not verified; record how the person was verified first (verify), or close it refused or withdrawn", ErrInvalidRequest, r.ID)
	}
	now := rightsNow()
	r.State, r.Outcome, r.OutcomeNote, r.ClosedBy, r.ClosedAt = "closed", outcome, note, by, &now
	if err := s.SaveRightsRequest(r); err != nil {
		return RightsView{}, err
	}
	return viewRights(s, r), nil
}

// RightsRequests lists them with their clocks; reading is free. via, when
// not empty, keeps those filed that way.
func RightsRequests(s *auth.Store, via string) ([]RightsView, error) {
	rs, err := s.RightsRequests(via)
	if err != nil {
		return nil, err
	}
	out := []RightsView{}
	for _, r := range rs {
		out = append(out, viewRights(s, r))
	}
	return out, nil
}

// RightsOf is one.
func RightsOf(s *auth.Store, id int64) (RightsView, error) {
	r, err := s.RightsRequestByID(id)
	if err != nil {
		return RightsView{}, err
	}
	return viewRights(s, r), nil
}

// ---- actions taken for a request ---------------------------------------------------------

// RightsForAction checks that an action may run for a request: it is open,
// its kind is one the action serves, the person was verified, and the
// action's values include the request's identifier. It answers a note when
// the person could not be matched by identifier.
func RightsForAction(s *auth.Store, id int64, action string, values []ErasureValue) (auth.RightsRequest, string, error) {
	r, err := openRights(s, id)
	if err != nil {
		return r, "", err
	}
	kinds := rightsActions[action]
	if !containsString(kinds, r.Kind) {
		return r, "", fmt.Errorf("%w: request #%d is a %s request, and %s serves %s", ErrInvalidRequest, r.ID, r.Kind, action, strings.Join(kinds, " or "))
	}
	if r.VerifiedAt == nil {
		return r, "", fmt.Errorf("%w: request #%d is not verified; record how the person was verified first (%s privacy request verify %d)",
			ErrInvalidRequest, r.ID, brand.CLI, r.ID)
	}
	same, note := samePerson(r, values)
	if !same {
		return r, "", fmt.Errorf("%w: request #%d is for the %s …%s, and none of the values given is", ErrInvalidRequest, r.ID, r.IdentKind, r.IdentLast4)
	}
	return r, note, nil
}

// LinkRights records an action taken for a request.
func LinkRights(s *auth.Store, id int64, action, ref, detail, by string) error {
	return s.LinkRightsRequest(id, auth.RightsLink{Action: action, Ref: ref, Detail: detail, By: by})
}

// ParseRightsID reads a request's number, as given (7 or #7).
func ParseRightsID(v string) (int64, error) {
	id, err := strconv.ParseInt(strings.TrimPrefix(strings.TrimSpace(v), "#"), 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("%w: a request is its number, not %q", ErrInvalidRequest, v)
	}
	return id, nil
}

// ---- warnings -----------------------------------------------------------------------------

// RightsWarning is a warning's body.
type RightsWarning struct {
	Kind    string      `json:"kind"` // 7d, late
	Request int64       `json:"request"`
	Law     string      `json:"law"`
	Type    string      `json:"type"`
	Ref     string      `json:"ref"`
	Clock   RightsClock `json:"clock"`
}

// RightsSweep warns the webhook of each open request seven days before its
// deadline and when it passes, once each.
func RightsSweep(s *auth.Store) (int, error) {
	if requireRights() != nil {
		return 0, nil
	}
	set := loadRightsSettings()
	if set.Notify == "" {
		return 0, nil
	}
	vs, err := RightsRequests(s, "")
	if err != nil {
		return 0, err
	}
	now, sent := rightsNow(), 0
	for _, v := range vs {
		if v.State != "open" {
			continue
		}
		for _, kind := range []string{"7d", "late"} {
			at := v.DueAt.Add(-7 * 24 * time.Hour)
			if kind == "late" {
				at = v.DueAt
			}
			if now.Before(at) || s.RightsWarned(v.ID, kind) {
				continue
			}
			body, _ := json.Marshal(RightsWarning{Kind: kind, Request: v.ID, Law: v.Law, Type: v.Kind, Ref: v.Ref, Clock: v.Clock})
			if err := postBreach(BreachNotify{URL: set.Notify, Secret: set.Secret}, body); err != nil {
				s.Audit(auth.EvRightsWarn, "fox", "", "", fmt.Sprintf("request #%d (%s): not delivered: %v", v.ID, kind, err))
				continue
			}
			_ = s.MarkRightsWarned(v.ID, kind)
			s.Audit(auth.EvRightsWarn, "fox", "", "", fmt.Sprintf("request #%d (%s): warned", v.ID, kind))
			sent++
		}
	}
	return sent, nil
}

// RightsKindsFor lists the kinds of the laws the install follows.
func RightsKindsFor() map[string][]RightsKind {
	out := map[string][]RightsKind{}
	for _, l := range LoadPrivacy().Laws {
		out[l] = rightsKindsOf(l)
	}
	return out
}

// ForRights runs an action for a request: with no request (id 0) it only
// runs it, as before; with one, it checks the request first (open, the kind
// the action serves, the person verified and named) and links the action to
// it after. run answers the action's own id, if it has one, and what it did,
// in counts. The note says when the person could not be matched.
func ForRights(s *auth.Store, id int64, action string, values []ErasureValue, by string, run func() (ref, detail string, err error)) (string, error) {
	if id == 0 {
		_, _, err := run()
		return "", err
	}
	r, note, err := RightsForAction(s, id, action, values)
	switch {
	case errors.Is(err, ErrRightsLicence):
		return "", fmt.Errorf("%w: %v", ErrNotLicensed, err)
	case errors.Is(err, auth.ErrNoRightsRequest), errors.Is(err, ErrRightsClosed):
		return "", fmt.Errorf("%w: request #%d: %v", ErrInvalidRequest, id, err)
	case err != nil:
		return "", err
	}
	ref, detail, err := run()
	if err != nil {
		return note, err
	}
	if err := LinkRights(s, r.ID, action, ref, detail, by); err != nil {
		return note, fmt.Errorf("%s ran, but was not linked to request #%d: %w", action, r.ID, err)
	}
	msg := fmt.Sprintf("request #%d (%s, %s …%s): %s", r.ID, r.Kind, r.IdentKind, r.IdentLast4, action)
	if ref != "" {
		msg += " " + ref
	}
	if detail != "" {
		msg += ": " + detail
	}
	s.Audit(auth.EvRightsLink, by, "", "", msg)
	return note, nil
}
