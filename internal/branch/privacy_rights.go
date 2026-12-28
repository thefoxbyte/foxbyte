// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// A person's restriction and correction (point 16.3).
//
// Decided 1 Dec 2026: both apply on main and every branch, as an erasure
// does; branches made later carry them. A restriction (GDPR Art. 18) is the
// person's rows, by key, kept in each branch (bb.restricted_rows), and a
// restrictive row-level policy on each table holding them, FORCEd so the
// table's owner is held too: no SQL session sees or changes them. The use
// Article 18(2) allows is through FoxByte alone (ExportRestricted), with its
// ground, recorded. A correction (GDPR Art. 16; the DPDP Act's s.12) sets a
// column of the person's rows to a value given. Neither keeps a value.

// PrivacyBranch is what a request did on one branch.
type PrivacyBranch struct {
	Branch  string   `json:"branch"`
	Rows    int      `json:"rows"`
	Tables  []string `json:"tables"`
	Skipped []string `json:"skipped,omitempty"` // tables whose rows cannot be named: no primary key or replica identity
	Note    string   `json:"note,omitempty"`    // why it was not reached
	// Keys are the rows restricted, by key: main's, which a masked branch is
	// restricted by (F34). Held for the request's run, never stored.
	Keys ErasureSeed `json:"-"`
	// Masked: the branch is masked, so its rows were found by main's keys.
	Masked bool `json:"masked,omitempty"`
}

// RectifySet is one correction: a column of the person's rows, and its value.
type RectifySet struct {
	Schema string `json:"schema"`
	Table  string `json:"table"`
	Column string `json:"column"`
	Value  string `json:"value"`
}

// Place is schema.table.column.
func (r RectifySet) Place() string { return r.Schema + "." + r.Table + "." + r.Column }

// ParseRectifySet reads schema.table.column=value.
func ParseRectifySet(s string) (RectifySet, error) {
	place, v, ok := strings.Cut(s, "=")
	if !ok {
		return RectifySet{}, fmt.Errorf("%w: a correction is schema.table.column=value, not %q", ErrInvalidRequest, s)
	}
	sc, t, c, err := SplitDPDPPlace(strings.TrimSpace(place))
	if err != nil || c == "" {
		return RectifySet{}, fmt.Errorf("%w: a correction names a column: schema.table.column=value", ErrInvalidRequest)
	}
	return RectifySet{Schema: sc, Table: t, Column: c, Value: v}, nil
}

// PrivacyEngine is the paid half (enterprise/dpdp).
type PrivacyEngine struct {
	// Restrict finds the person's rows on a branch and restricts them under uid.
	Restrict func(branch, uid string, values []ErasureValue, actor string) (PrivacyBranch, error)
	// Lift removes uid's rows from a branch's restrictions, and a table's
	// policies once none of its rows is restricted. It answers how many.
	Lift func(branch, uid string) (int, error)
	// Restricted reads uid's rows on a branch, as FoxByte (Art. 18(2)).
	Restricted func(branch, uid string) ([]AccessTable, error)
	// Rectify finds the person's rows on a branch and sets the columns.
	Rectify func(branch string, values []ErasureValue, sets []RectifySet, actor string) (PrivacyBranch, error)
	// RestrictKeys restricts, under uid, the rows of a branch with these keys
	// and no others: on a masked branch, the rows main's restriction took,
	// since its values are masked and a search by them finds nothing (F34).
	RestrictKeys func(branch, uid string, keys ErasureSeed) (PrivacyBranch, error)
}

var privacyEng *PrivacyEngine

// SetPrivacyEngine installs it. Called from enterprise/dpdp's init.
func SetPrivacyEngine(e PrivacyEngine) { privacyEng = &e }

// privacyEngOrEmpty is the engine, or one with nothing in it: a consent
// withdrawal needs only its RestrictKeys, for masked branches.
func privacyEngOrEmpty() *PrivacyEngine {
	if privacyEng != nil {
		return privacyEng
	}
	return &PrivacyEngine{}
}

// The grounds a restriction is made on (Art. 18(1)) and a restricted row is
// used on (Art. 18(2)).
var (
	RestrictGrounds = []DPDPChoice{
		{"18a", "The person contests the data's accuracy, while it is checked (Art. 18(1)(a))"},
		{"18b", "The processing is unlawful and the person asks restriction, not erasure (Art. 18(1)(b))"},
		{"18c", "No longer needed, but the person needs it for legal claims (Art. 18(1)(c))"},
		{"18d", "The person objected, while the grounds are weighed (Art. 18(1)(d))"},
	}
	UseGrounds = []DPDPChoice{
		{"consent", "The person's consent (Art. 18(2))"},
		{"claims", "Legal claims (Art. 18(2))"},
		{"rights", "Protecting the rights of another person (Art. 18(2))"},
		{"public-interest", "Important public interest (Art. 18(2))"},
	}
)

// PrivacyView is a request as shown: no value, only what it did.
type PrivacyView struct {
	ID        int64           `json:"id"`
	Kind      string          `json:"kind"`
	State     string          `json:"state"`
	Refs      []ErasureRef    `json:"refs"`
	Ground    string          `json:"ground"`
	Note      string          `json:"note"`
	Places    []string        `json:"places"`
	Branches  []PrivacyBranch `json:"branches"`
	Rows      int             `json:"rows"`
	CreatedBy string          `json:"createdBy"`
	CreatedAt time.Time       `json:"createdAt"`
	LiftedBy  string          `json:"liftedBy,omitempty"`
	LiftedAt  *time.Time      `json:"liftedAt,omitempty"`
	LiftWhy   string          `json:"liftWhy,omitempty"`
}

func viewPrivacy(r auth.PrivacyRequest) PrivacyView {
	v := PrivacyView{ID: r.ID, Kind: r.Kind, State: r.State, Ground: r.Ground, Note: r.Note, CreatedBy: r.CreatedBy,
		CreatedAt: r.CreatedAt, LiftedBy: r.LiftedBy, LiftedAt: r.LiftedAt, LiftWhy: r.LiftWhy,
		Refs: []ErasureRef{}, Places: []string{}, Branches: []PrivacyBranch{}}
	_ = json.Unmarshal([]byte(r.Refs), &v.Refs)
	_ = json.Unmarshal([]byte(r.Places), &v.Places)
	_ = json.Unmarshal([]byte(r.Branches), &v.Branches)
	for _, b := range v.Branches {
		v.Rows += b.Rows
	}
	return v
}

// ErrPrivacyEngine is a request asked of a build without the engine.
var ErrPrivacyEngine = notLicensed{edition.GDPR}

func privacyReady(features ...edition.Feature) (*PrivacyEngine, *ErasureEngine, error) {
	for _, f := range features {
		if err := requireFeature(f); err != nil {
			return nil, nil, err
		}
	}
	if privacyEng == nil || erasure == nil {
		return nil, nil, ErrPrivacyEngine
	}
	return privacyEng, erasure, nil
}

// everyBranch runs fn on main and then every other branch, started if it is
// not running; a branch that cannot be reached is listed with why.
func everyBranch(fn func(b string) (PrivacyBranch, error)) []PrivacyBranch {
	return everyBranchOf(func(bi BranchInfo) (PrivacyBranch, error) { return fn(bi.Name) })
}

// privacyBranchList and privacyWake are everyBranchOf's sources, variables so
// a test need not have a stack.
var (
	privacyBranchList = Branches
	privacyWake       = func(name string) error { _, err := EnsureRunning(name); return err }
)

// everyBranchOf is everyBranch, with each branch's facts. It covers the
// branches an erasure covers: every one, the HA standby apart (it follows main
// by replication). Agent branches were left out until review follow-up F34,
// though the record of processing says every branch, as an erasure does. A
// masked branch still being made, or whose making failed, is listed as not
// reached, as an erasure lists it.
func everyBranchOf(fn func(bi BranchInfo) (PrivacyBranch, error)) []PrivacyBranch {
	infos := []BranchInfo{{Name: "main", Primary: true}}
	if all, err := privacyBranchList(); err == nil {
		for _, bi := range all {
			if bi.Name != "main" && bi.Name != "standby" {
				infos = append(infos, bi)
			}
		}
	}
	var out []PrivacyBranch
	for _, bi := range infos {
		b := bi.Name
		if b != "main" {
			switch bi.Masked {
			case MaskedMaking:
				out = append(out, PrivacyBranch{Branch: b, Tables: []string{}, Masked: true, Note: "not reached: a masked branch being made; ask again once it is open"})
				continue
			case MaskedFailed:
				out = append(out, PrivacyBranch{Branch: b, Tables: []string{}, Masked: true, Note: "not reached: a masked branch whose making failed, which is never opened; delete it (" + brand.CLI + " branch delete " + b + ")"})
				continue
			}
			if err := privacyWake(b); err != nil {
				out = append(out, PrivacyBranch{Branch: b, Tables: []string{}, Masked: bi.Masked != "", Note: "not reached: " + err.Error()})
				continue
			}
		}
		pb, err := fn(bi)
		pb.Branch = b
		if pb.Tables == nil {
			pb.Tables = []string{}
		}
		if err != nil {
			pb.Note = "not reached: " + err.Error()
		}
		out = append(out, pb)
	}
	return out
}

// restrictEveryBranch restricts the person on main with onMain and then on
// every other branch: by value with onBranch, and a masked one by the keys of
// the rows main's restriction took (F34). main's result is first.
func restrictEveryBranch(eng *PrivacyEngine, uid string, onMain, onBranch func(b string) (PrivacyBranch, error)) []PrivacyBranch {
	var mainKeys ErasureSeed
	return everyBranchOf(func(bi BranchInfo) (PrivacyBranch, error) {
		switch {
		case bi.Name == "main":
			pb, err := onMain(bi.Name)
			mainKeys = pb.Keys
			return pb, err
		case bi.Masked != "":
			if eng.RestrictKeys == nil {
				return PrivacyBranch{Masked: true}, errors.New("a masked branch, whose values are masked, and this build cannot restrict one by main's keys")
			}
			if len(mainKeys) == 0 {
				return PrivacyBranch{Masked: true}, nil // nothing was restricted on main
			}
			pb, err := eng.RestrictKeys(bi.Name, uid, mainKeys)
			pb.Masked = true
			return pb, err
		}
		return onBranch(bi.Name)
	})
}

// NewRestriction restricts a person's rows on main and every branch (GDPR).
func NewRestriction(s *auth.Store, values []ErasureValue, ground, note, actor string) (PrivacyView, error) {
	eng, er, err := privacyReady(edition.GDPR)
	if err != nil {
		return PrivacyView{}, err
	}
	if !LoadPrivacy().GDPR() {
		return PrivacyView{}, ErrNotGDPR
	}
	if _, ok := dpdpFind(RestrictGrounds, ground); !ok {
		return PrivacyView{}, fmt.Errorf("%w: the ground is one of %s (Art. 18(1)), not %q", ErrInvalidRequest, dpdpValues(RestrictGrounds), ground)
	}
	if err := checkNote(note); err != nil {
		return PrivacyView{}, err
	}
	refs, err := valuesRefs(er, values)
	if err != nil {
		return PrivacyView{}, err
	}
	uid, err := auth.NewPrivacyUID()
	if err != nil {
		return PrivacyView{}, err
	}
	byValue := func(b string) (PrivacyBranch, error) { return eng.Restrict(b, uid, values, actor) }
	bs := restrictEveryBranch(eng, uid, byValue, byValue)
	if bs[0].Note != "" {
		return PrivacyView{}, errors.New("main could not be restricted: " + strings.TrimPrefix(bs[0].Note, "not reached: "))
	}
	rj, _ := json.Marshal(refs)
	bj, _ := json.Marshal(bs)
	rec, err := s.CreatePrivacyRequest(auth.PrivacyRequest{UID: uid, Kind: auth.PrivacyRestrict, State: auth.PrivacyActive,
		Refs: string(rj), Ground: ground, Note: strings.TrimSpace(note), Places: "[]", Branches: string(bj), CreatedBy: actor})
	if err != nil {
		return PrivacyView{}, err
	}
	return viewPrivacy(rec), nil
}

// LiftRestriction lifts it on every branch; its reason is recorded.
func LiftRestriction(s *auth.Store, id int64, why, actor string) (PrivacyView, error) {
	eng, _, err := privacyReady()
	if err != nil {
		return PrivacyView{}, err
	}
	rec, err := s.PrivacyRequestByID(id)
	if err != nil {
		return PrivacyView{}, err
	}
	if rec.Kind != auth.PrivacyRestrict || rec.State != auth.PrivacyActive {
		return viewPrivacy(rec), fmt.Errorf("%w: request %d is not a restriction in force", ErrInvalidRequest, id)
	}
	if strings.TrimSpace(why) == "" {
		return viewPrivacy(rec), fmt.Errorf("%w: say why the restriction is lifted (Art. 18(3): the person is told before)", ErrInvalidRequest)
	}
	bs := everyBranch(func(b string) (PrivacyBranch, error) {
		n, err := eng.Lift(b, rec.UID)
		return PrivacyBranch{Rows: n}, err
	})
	bj, _ := json.Marshal(bs)
	if err := s.LiftPrivacyRequest(id, actor, strings.TrimSpace(why), string(bj)); err != nil {
		return viewPrivacy(rec), err
	}
	rec, err = s.PrivacyRequestByID(id)
	return viewPrivacy(rec), err
}

// ExportRestricted reads a restriction's rows on a branch as FoxByte, for a
// use Article 18(2) allows: the ground and the reason are the caller's to
// record.
func ExportRestricted(s *auth.Store, id int64, branchName, ground string) ([]AccessTable, PrivacyView, error) {
	eng, _, err := privacyReady(edition.GDPR)
	if err != nil {
		return nil, PrivacyView{}, err
	}
	rec, err := s.PrivacyRequestByID(id)
	if err != nil {
		return nil, PrivacyView{}, err
	}
	v := viewPrivacy(rec)
	if rec.Kind != auth.PrivacyRestrict || rec.State != auth.PrivacyActive {
		return nil, v, fmt.Errorf("%w: request %d is not a restriction in force", ErrInvalidRequest, id)
	}
	if _, ok := dpdpFind(UseGrounds, ground); !ok {
		return nil, v, fmt.Errorf("%w: restricted data is used only on one of %s (Art. 18(2)), not %q", ErrInvalidRequest, dpdpValues(UseGrounds), ground)
	}
	if branchName == "" {
		branchName = "main"
	}
	ts, err := eng.Restricted(branchName, rec.UID)
	return ts, v, err
}

// Rectify corrects a person's rows on main and every branch (GDPR Art. 16;
// the DPDP Act's s.12).
func Rectify(s *auth.Store, values []ErasureValue, sets []RectifySet, note, actor string) (PrivacyView, error) {
	if err := RequirePrivacyFeatures(LoadPrivacy()); err != nil {
		return PrivacyView{}, err
	}
	eng, er, err := privacyReady()
	if err != nil {
		return PrivacyView{}, err
	}
	if len(sets) == 0 {
		return PrivacyView{}, fmt.Errorf("%w: say what to correct: schema.table.column=value", ErrInvalidRequest)
	}
	if err := checkNote(note); err != nil {
		return PrivacyView{}, err
	}
	refs, err := valuesRefs(er, values)
	if err != nil {
		return PrivacyView{}, err
	}
	uid, err := auth.NewPrivacyUID()
	if err != nil {
		return PrivacyView{}, err
	}
	bs := everyBranch(func(b string) (PrivacyBranch, error) { return eng.Rectify(b, values, sets, actor) })
	if bs[0].Note != "" {
		return PrivacyView{}, errors.New("main could not be corrected: " + strings.TrimPrefix(bs[0].Note, "not reached: "))
	}
	var places []string
	for _, st := range sets {
		places = append(places, st.Place())
	}
	rj, _ := json.Marshal(refs)
	pj, _ := json.Marshal(places)
	bj, _ := json.Marshal(bs)
	rec, err := s.CreatePrivacyRequest(auth.PrivacyRequest{UID: uid, Kind: auth.PrivacyRectify, State: auth.PrivacyApplied,
		Refs: string(rj), Note: strings.TrimSpace(note), Places: string(pj), Branches: string(bj), CreatedBy: actor})
	if err != nil {
		return PrivacyView{}, err
	}
	return viewPrivacy(rec), nil
}

func checkNote(note string) error {
	if n := len([]rune(note)); n > 500 {
		return fmt.Errorf("%w: the note is at most 500 characters, not %d", ErrInvalidRequest, n)
	}
	return nil
}

func valuesRefs(er *ErasureEngine, values []ErasureValue) ([]ErasureRef, error) {
	if len(values) == 0 {
		return nil, fmt.Errorf("%w: give the values the person is known by", ErrInvalidRequest)
	}
	return er.Refs(values)
}

// PrivacyRequests lists the requests; reading is free.
func PrivacyRequests(s *auth.Store) ([]PrivacyView, error) {
	rs, err := s.PrivacyRequests()
	if err != nil {
		return nil, err
	}
	out := []PrivacyView{}
	for _, r := range rs {
		out = append(out, viewPrivacy(r))
	}
	return out, nil
}

// PrivacyRequestOf is one.
func PrivacyRequestOf(s *auth.Store, id int64) (PrivacyView, error) {
	r, err := s.PrivacyRequestByID(id)
	if err != nil {
		return PrivacyView{}, err
	}
	return viewPrivacy(r), nil
}

// PrivacySummary is a request for the security log: refs and counts, no value.
func PrivacySummary(v PrivacyView) string {
	var refs []string
	for _, r := range v.Refs {
		refs = append(refs, r.String())
	}
	s := fmt.Sprintf("#%d %s: %d row(s) on %d branch(es)", v.ID, strings.Join(refs, ", "), v.Rows, len(v.Branches))
	for _, b := range v.Branches {
		if b.Note != "" {
			s += "; " + b.Branch + " " + b.Note
		}
	}
	if len(v.Places) > 0 {
		s += "; " + strings.Join(v.Places, ", ")
	}
	return s
}
