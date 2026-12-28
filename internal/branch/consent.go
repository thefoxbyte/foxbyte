// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// Consent, and what a withdrawal does (review follow-up A3;
// docs/FOX_A3_Consent_Design.md).
//
// Decided 6 Dec 2026: a table resting on consent names, in its inventory
// entry, the column the customer's application writes each row's consent ID
// into and the versions of the notice the consent was given on. FoxByte keeps
// those references only: the consent record stays with the customer or its
// consent manager. A withdrawal (DPDP Act s.6(4) and (6); GDPR Art. 7(3)) is a
// request in the rights register; acted on, once the person is verified, it
// restricts the person's rows in the tables resting on consent at once, on
// main and every branch, and makes an erasure request of those tables alone,
// for an admin to apply. Tables on another basis, or kept by a law, are left,
// and the plan says why.
//
// The register keeps no value of the person (A2), so a withdrawal filed
// unverified is acted on later with the values given again, as every action
// for a request is.

// ConsentNotice is a version of the notice a table's consent was given on:
// a label, the date it applied from, and where it is (a URL or a document
// ID), never its text.
type ConsentNotice struct {
	Version string `json:"version"`
	From    string `json:"from"` // YYYY-MM-DD
	Ref     string `json:"ref"`
}

// ConsentNoNotice is the inventory's notice for an entry resting on consent
// with no notice version.
const ConsentNoNotice = "its data rests on consent, and its entry names no version of the notice the consent was given on: s.6(10) (and the GDPR's Art. 7(1)) has the business prove the notice and the consent; add one (--notice)"

// ConsentBased reports whether an entry's data rests on consent: the DPDP
// Act's basis consent, or the GDPR's Art. 6(1)(a) or 9(2)(a).
func (e DPDPEntry) ConsentBased() bool {
	return e.Basis == "consent" || e.GDPRBasis == "6a" || e.GDPRCondition == "9a"
}

// ConsentNoticesJSON is the notices as a branch keeps them.
func ConsentNoticesJSON(ns []ConsentNotice) string {
	if len(ns) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(ns)
	return string(b)
}

var identRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_$]{0,62}$`)

// ParseConsentNotice reads version:YYYY-MM-DD[:reference]; the reference
// may hold colons (a URL).
func ParseConsentNotice(s string) (ConsentNotice, error) {
	parts := strings.SplitN(strings.TrimSpace(s), ":", 3)
	if len(parts) < 2 {
		return ConsentNotice{}, fmt.Errorf("%w: a notice is version:YYYY-MM-DD[:where it is], not %q", ErrInvalidRequest, s)
	}
	n := ConsentNotice{Version: parts[0], From: parts[1]}
	if len(parts) == 3 {
		n.Ref = parts[2]
	}
	return n, nil
}

// checkConsentFields checks the consent column and the notices: on a table's
// entry resting on consent only.
func checkConsentFields(e DPDPEntry) (DPDPEntry, error) {
	bad := func(f string, a ...any) (DPDPEntry, error) {
		return e, fmt.Errorf("%w: %s", ErrInvalidRequest, fmt.Sprintf(f, a...))
	}
	e.ConsentColumn = strings.TrimSpace(e.ConsentColumn)
	if e.ConsentColumn == "" && len(e.Notices) == 0 {
		e.Notices = nil
		return e, nil
	}
	if e.Column != "" {
		return bad("the consent column and the notices are on the table's entry (schema.table), not a column's")
	}
	if !e.ConsentBased() {
		return bad("the consent column and the notices are for a table whose data rests on consent (--basis consent, or the GDPR's 6a or 9a)")
	}
	if e.ConsentColumn != "" && !identRe.MatchString(e.ConsentColumn) {
		return bad("the consent column is a column's name, not %q", e.ConsentColumn)
	}
	if len(e.Notices) > 20 {
		return bad("at most 20 notice versions, not %d", len(e.Notices))
	}
	seen := map[string]bool{}
	for i := range e.Notices {
		n := &e.Notices[i]
		n.Version, n.From, n.Ref = strings.TrimSpace(n.Version), strings.TrimSpace(n.From), strings.TrimSpace(n.Ref)
		if n.Version == "" || len([]rune(n.Version)) > 60 {
			return bad("a notice's version is 1 to 60 characters, not %q", n.Version)
		}
		if seen[n.Version] {
			return bad("the notice version %q is given twice", n.Version)
		}
		seen[n.Version] = true
		if _, err := time.Parse("2006-01-02", n.From); err != nil {
			return bad("a notice applied from a date, YYYY-MM-DD, not %q", n.From)
		}
		if len([]rune(n.Ref)) > 500 {
			return bad("where a notice is, is at most 500 characters")
		}
	}
	sort.SliceStable(e.Notices, func(i, j int) bool { return e.Notices[i].From < e.Notices[j].From })
	return e, nil
}

// checkConsentColumnOn refuses a consent column the table does not have.
func checkConsentColumnOn(name string, e DPDPEntry) error {
	if e.ConsentColumn == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	conn, err := OpenSuper(ctx, name)
	if err != nil {
		return err
	}
	defer conn.Close(context.Background())
	var n int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
		JOIN pg_namespace s ON s.oid = c.relnamespace
		WHERE s.nspname = $1 AND c.relname = $2 AND a.attname = $3 AND a.attnum > 0 AND NOT a.attisdropped`,
		e.Schema, e.Table, e.ConsentColumn).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return fmt.Errorf("%w: %s has no column %s (the consent column is where the application writes each row's consent ID)", ErrInvalidRequest, e.Where(), e.ConsentColumn)
	}
	return nil
}

// ---- the plan -------------------------------------------------------------------------------

// ConsentMatch is a table a withdrawal restricts and erases: the person's
// rows, and, where its entry names a consent column and consent IDs were
// given, only those of the person's rows holding one of them.
type ConsentMatch struct {
	Table         string   `json:"table"` // schema.table
	ConsentColumn string   `json:"consentColumn,omitempty"`
	ConsentIDs    []string `json:"consentIds,omitempty"`
	By            string   `json:"by"` // "consent ID" or "the person's values"
	Action        string   `json:"action"`
}

// ConsentLeft is a table holding personal data a withdrawal leaves, and why.
type ConsentLeft struct {
	Table string `json:"table"`
	Why   string `json:"why"`
}

// ConsentPlan is what a withdrawal does, made on main's inventory.
type ConsentPlan struct {
	Tables []ConsentMatch `json:"tables"`
	Left   []ConsentLeft  `json:"left"`
	// Readers are what reads the tables from inside FoxByte: s.6(6) has the
	// business cause its processors to stop, which FoxByte cannot do.
	Readers []string `json:"readers"`
}

// erasureScope is the plan's tables for its erasure, and, where a table is
// matched by consent ID, the IDs' hashes: the erasure takes the rows the
// restriction took, and leaves the person's rows under another consent.
func (p ConsentPlan) erasureScope() ErasureScope {
	sc := ErasureScope{Tables: p.Scope()}
	for _, m := range p.Tables {
		if m.ConsentColumn == "" || len(m.ConsentIDs) == 0 {
			continue
		}
		if sc.IDs == nil {
			sc.IDs = map[string]ConsentIDHashes{}
		}
		h := ConsentIDHashes{Column: m.ConsentColumn}
		for _, id := range m.ConsentIDs {
			h.Hashes = append(h.Hashes, HashConsentID(id))
		}
		sc.IDs[m.Table] = h
	}
	return sc
}

// IdentifierFromValues is a withdrawal's identifier when none is given: the
// first value that is an email address or a mobile number. The register
// keeps only its kind and last four characters.
func IdentifierFromValues(values []ErasureValue) (kind, value string, ok bool) {
	for _, v := range values {
		switch v.Category {
		case "email":
			return "email", v.Value, true
		case "mobile", "phone":
			return "mobile", v.Value, true
		}
	}
	return "", "", false
}

// Scope is the tables the plan restricts and erases.
func (p ConsentPlan) Scope() []string {
	out := []string{}
	for _, t := range p.Tables {
		out = append(out, t.Table)
	}
	return out
}

// PlanWithdrawal is what a withdrawal would do, from an inventory: each
// table with an entry resting on consent, and not kept by a law, is the
// withdrawal's; every other table is left, with why.
func PlanWithdrawal(inv DPDPInventory, consentIDs []string) ConsentPlan {
	p := ConsentPlan{Tables: []ConsentMatch{}, Left: []ConsentLeft{}, Readers: []string{}}
	for _, t := range inv.Tables {
		place := t.Schema + "." + t.Table
		e := t.Entry
		switch {
		case e == nil:
			p.Left = append(p.Left, ConsentLeft{place, "no inventory entry, so its basis is not recorded; FoxByte does not assume consent"})
		case !e.ConsentBased():
			p.Left = append(p.Left, ConsentLeft{place, "rests on " + basisWords(*e) + ", not consent"})
		case e.Keep.Reason == "law":
			p.Left = append(p.Left, ConsentLeft{place, "kept under a law (" + e.Keep.Citation + "), which s.6(6) and Art. 17(3)(b) allow"})
		default:
			m := ConsentMatch{Table: place, By: "the person's values", Action: e.OnErasure}
			if e.ConsentColumn != "" && len(consentIDs) > 0 {
				m.ConsentColumn, m.ConsentIDs, m.By = e.ConsentColumn, consentIDs, "consent ID"
			}
			p.Tables = append(p.Tables, m)
		}
	}
	return p
}

func basisWords(e DPDPEntry) string {
	var out []string
	if e.Basis != "" {
		out = append(out, DPDPLabel(DPDPWords.Bases, e.Basis))
	}
	if e.GDPRBasis != "" {
		out = append(out, DPDPLabel(GDPRWords.Bases, e.GDPRBasis))
	}
	if len(out) == 0 {
		return "another basis"
	}
	return strings.Join(out, "; ")
}

// checkConsentIDs cleans the consent IDs given.
func checkConsentIDs(ids []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		if len([]rune(id)) > 200 {
			return nil, fmt.Errorf("%w: a consent ID is at most 200 characters", ErrInvalidRequest)
		}
		seen[id] = true
		out = append(out, id)
	}
	if len(out) > 50 {
		return nil, fmt.Errorf("%w: at most 50 consent IDs, not %d", ErrInvalidRequest, len(out))
	}
	return out, nil
}

// ---- the withdrawal -------------------------------------------------------------------------

// ConsentEngine is the paid half (enterprise/dpdp).
type ConsentEngine struct {
	// RestrictIn restricts the person's rows in the tables matched, under uid.
	RestrictIn func(branch, uid string, values []ErasureValue, tables []ConsentMatch, actor string) (PrivacyBranch, error)
	// Show reads, on a branch, the person's rows in the tables resting on
	// consent, and the consent IDs they hold.
	Show func(branch string, values []ErasureValue, tables []ConsentMatch) ([]ConsentRows, error)
}

var consentEng *ConsentEngine

// SetConsentEngine installs it. Called from enterprise/dpdp's init.
func SetConsentEngine(e ConsentEngine) { consentEng = &e }

// ConsentWithdrawal is a withdrawal as filed: the person, the values to act
// on (never kept), the consent IDs where the application knows them.
type ConsentWithdrawal struct {
	RightsFile
	Values     []ErasureValue `json:"values"`
	ConsentIDs []string       `json:"consentIds"`
}

// ConsentOutcome is what a withdrawal did.
type ConsentOutcome struct {
	Request     RightsView   `json:"request"`
	Plan        *ConsentPlan `json:"plan,omitempty"`
	Restriction *PrivacyView `json:"restriction,omitempty"`
	Erasure     *ErasureView `json:"erasure,omitempty"`
	// Waiting says what is left to do: the verification, or the values.
	Waiting string `json:"waiting,omitempty"`
}

// ErrConsentEngine is a withdrawal asked of a build without the engine.
var ErrConsentEngine = errors.New("a consent's withdrawal needs FoxByte's Enterprise build (its dpdp or gdpr feature)")

func consentReady() (*ConsentEngine, *ErasureEngine, error) {
	if err := requireRights(); err != nil {
		return nil, nil, err
	}
	if consentEng == nil || erasure == nil {
		return nil, nil, ErrConsentEngine
	}
	return consentEng, erasure, nil
}

// WithdrawConsent files a withdrawal in the register and, when the person is
// verified and the values are given, acts on it at once.
func WithdrawConsent(s *auth.Store, w ConsentWithdrawal, by, via string) (ConsentOutcome, error) {
	if _, _, err := consentReady(); err != nil {
		return ConsentOutcome{}, err
	}
	ids, err := checkConsentIDs(w.ConsentIDs)
	if err != nil {
		return ConsentOutcome{}, err
	}
	f := w.RightsFile
	f.Kind = KindWithdrawal
	v, err := FileRights(s, f, by, via)
	if err != nil {
		return ConsentOutcome{}, err
	}
	out := ConsentOutcome{Request: v}
	switch {
	case v.VerifiedAt == nil:
		out.Waiting = fmt.Sprintf("the person is not verified: record how (%s privacy request verify %d), then act on it with the values (%s privacy consent withdraw --request %d --value …)",
			brand.CLI, v.ID, brand.CLI, v.ID)
		return out, nil
	case len(w.Values) == 0:
		out.Waiting = fmt.Sprintf("no values were given to find the person's rows: act on it with them (%s privacy consent withdraw --request %d --value …)", brand.CLI, v.ID)
		return out, nil
	}
	acted, err := ActOnWithdrawal(s, v.ID, w.Values, ids, by)
	if err != nil {
		// Filed, and kept: the reply says why it was not acted on, so the
		// caller does not file it again.
		out.Request, _ = RightsOf(s, v.ID)
		out.Waiting = fmt.Sprintf("filed as request #%d, and not acted on: %s", v.ID, err)
		return out, nil
	}
	return acted, nil
}

// ActOnWithdrawal acts on a verified withdrawal: the person's rows in the
// tables resting on consent restricted on main and every branch, and an
// erasure request of those tables made for an admin to apply. Both are linked
// to the request.
func ActOnWithdrawal(s *auth.Store, id int64, values []ErasureValue, consentIDs []string, by string) (ConsentOutcome, error) {
	eng, er, err := consentReady()
	if err != nil {
		return ConsentOutcome{}, err
	}
	ids, err := checkConsentIDs(consentIDs)
	if err != nil {
		return ConsentOutcome{}, err
	}
	r, _, err := RightsForAction(s, id, "withdraw", values)
	if err != nil {
		return ConsentOutcome{}, err
	}
	refs, err := valuesRefs(er, values)
	if err != nil {
		return ConsentOutcome{}, err
	}
	inv, err := consentInventory("main")
	if err != nil {
		return ConsentOutcome{}, err
	}
	plan := PlanWithdrawal(inv, ids)
	plan.Readers = consentReaders(plan.Scope())
	out := ConsentOutcome{Plan: &plan}
	if len(plan.Tables) == 0 {
		out.Waiting = "no table holding personal data rests on consent (an inventory entry with basis consent, or the GDPR's 6a or 9a), so nothing was restricted or erased; close the request with what the person was told"
		out.Request, _ = RightsOf(s, r.ID)
		return out, nil
	}
	uid, err := auth.NewPrivacyUID()
	if err != nil {
		return out, err
	}
	byValue := func(b string) (PrivacyBranch, error) { return eng.RestrictIn(b, uid, values, plan.Tables, by) }
	bs := restrictEveryBranch(privacyEngOrEmpty(), uid, byValue, byValue)
	if bs[0].Note != "" {
		return out, errors.New("main could not be restricted: " + strings.TrimPrefix(bs[0].Note, "not reached: "))
	}
	rj, _ := json.Marshal(refs)
	pj, _ := json.Marshal(plan.Scope())
	bj, _ := json.Marshal(bs)
	note := fmt.Sprintf("consent withdrawn (rights request #%d)", r.ID)
	rec, err := s.CreatePrivacyRequest(auth.PrivacyRequest{UID: uid, Kind: auth.PrivacyRestrict, State: auth.PrivacyActive,
		Refs: string(rj), Ground: GroundWithdrawal, Note: note, Places: string(pj), Branches: string(bj), CreatedBy: by})
	if err != nil {
		return out, err
	}
	pv := viewPrivacy(rec)
	out.Restriction = &pv
	_ = LinkRights(s, r.ID, "restrict", fmt.Sprintf("restriction #%d", pv.ID), fmt.Sprintf("%d row(s) in %s", pv.Rows, strings.Join(plan.Scope(), ", ")), by)
	ev, err := newErasure(s, "main", values, nil, note, by, plan.erasureScope())
	if err == nil && r.Law != LawDPDP {
		if gerr := s.SetErasureGround(ev.ID, "17b"); gerr == nil {
			ev, err = GetErasure(s, ev.ID)
		}
	}
	if err != nil {
		out.Waiting = "the rows are restricted, but the erasure request could not be made: " + err.Error()
		out.Request, _ = RightsOf(s, r.ID)
		return out, nil
	}
	out.Erasure = &ev
	_ = LinkRights(s, r.ID, "erasure", fmt.Sprintf("erasure #%d", ev.ID), "the tables resting on consent; an admin applies it", by)
	out.Request, _ = RightsOf(s, r.ID)
	return out, nil
}

// consentInventory reads a branch's inventory; swapped in tests.
var consentInventory = DPDPInventoryOf

// GroundWithdrawal is a restriction's ground when a withdrawal made it.
const GroundWithdrawal = "withdrawal"

// consentReaders lists what reads the tables from inside FoxByte: the
// realtime feed and the masked readers. Best effort: a failure lists none.
func consentReaders(tables []string) []string {
	out := []string{}
	if rt, err := realtimeTablesOn("main"); err == nil {
		for _, t := range tables {
			if rt[t] {
				out = append(out, t+": streamed by realtime (its subscribers hold what they were sent)")
			}
		}
	}
	return out
}

// realtimeTablesOn is the tables a branch streams; swapped in tests.
var realtimeTablesOn = func(name string) (map[string]bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := OpenSuper(ctx, name)
	if err != nil {
		return nil, err
	}
	defer conn.Close(context.Background())
	rows, err := conn.Query(ctx, `SELECT schemaname || '.' || tablename FROM pg_publication_tables`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]bool{}
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		m[t] = true
	}
	return m, rows.Err()
}

// ---- the proof -----------------------------------------------------------------------------

// ConsentRows is, on a table resting on consent, the person's rows and the
// consent IDs they hold.
type ConsentRows struct {
	Table         string          `json:"table"`
	Rows          int             `json:"rows"`
	ConsentColumn string          `json:"consentColumn,omitempty"`
	IDs           map[string]int  `json:"ids,omitempty"` // consent ID → rows holding it
	Notices       []ConsentNotice `json:"notices"`
}

// ConsentProof is what FoxByte can show of a person's consent: s.6(10), and
// the GDPR's Art. 7(1).
type ConsentProof struct {
	Refs        []ErasureRef  `json:"refs"`
	Tables      []ConsentRows `json:"tables"`
	Withdrawals []RightsView  `json:"withdrawals"`
	Restricted  []PrivacyView `json:"restricted"`
	Limits      []string      `json:"limits"`
}

// ShowConsent is the proof for the person the values name, on main.
func ShowConsent(s *auth.Store, values []ErasureValue) (ConsentProof, error) {
	eng, er, err := consentReady()
	if err != nil {
		return ConsentProof{}, err
	}
	refs, err := valuesRefs(er, values)
	if err != nil {
		return ConsentProof{}, err
	}
	inv, err := consentInventory("main")
	if err != nil {
		return ConsentProof{}, err
	}
	var tables []ConsentMatch
	notices := map[string][]ConsentNotice{}
	for _, t := range inv.Tables {
		if t.Entry != nil && t.Entry.ConsentBased() {
			place := t.Schema + "." + t.Table
			tables = append(tables, ConsentMatch{Table: place, ConsentColumn: t.Entry.ConsentColumn})
			notices[place] = t.Entry.Notices
		}
	}
	p := ConsentProof{Refs: refs, Tables: []ConsentRows{}, Withdrawals: []RightsView{}, Restricted: []PrivacyView{},
		Limits: []string{
			"The consent record (when it was given, on which notice, through which consent manager) is the customer's or its consent manager's; FoxByte keeps the references the inventory names.",
			"Rows are found as an erasure finds them: by the values given, in places a reviewer confirmed, and along foreign keys.",
		}}
	if len(tables) > 0 {
		rows, err := eng.Show("main", values, tables)
		if err != nil {
			return p, err
		}
		for i := range rows {
			rows[i].Notices = notices[rows[i].Table]
			if rows[i].Notices == nil {
				rows[i].Notices = []ConsentNotice{}
			}
		}
		p.Tables = rows
	}
	// Withdrawals and restrictions for the person: by the values' refs.
	if rs, err := s.PrivacyRequests(); err == nil {
		for _, r := range rs {
			v := viewPrivacy(r)
			if v.Ground == GroundWithdrawal && SameRefs(v.Refs, refs) {
				p.Restricted = append(p.Restricted, v)
			}
		}
	}
	if all, err := RightsRequests(s, ""); err == nil {
		for _, r := range all {
			if r.Kind == KindWithdrawal {
				if ok, _ := samePerson(r.RightsRequest, values); ok {
					p.Withdrawals = append(p.Withdrawals, r)
				}
			}
		}
	}
	return p, nil
}
