// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// A Significant Data Fiduciary's status and cycles (review follow-up A4; DPDP
// s.10, Rule 13(1)).
//
// Decided 6 Dec 2026: an admin records the date the business was notified as
// an SDF; it starts twelve-month cycles, each ending with an audit pack given
// to the auditor; a warning goes out 30 days before each cycle ends, by the
// breach register's signed webhook (no new setting), the console and fox
// check. Setting the status is Enterprise (the dpdp feature); reading it is
// free.

// SDFStatus is what an admin recorded. The DPO and the auditor are names and
// contacts the business chooses to record, not the people the database holds.
type SDFStatus struct {
	On        bool      `json:"on"`
	Notified  string    `json:"notified,omitempty"` // YYYY-MM-DD
	Reference string    `json:"reference,omitempty"`
	DPO       string    `json:"dpo,omitempty"`
	Auditor   string    `json:"auditor,omitempty"`
	By        string    `json:"by,omitempty"`
	At        time.Time `json:"at,omitempty"`
	OffReason string    `json:"offReason,omitempty"`
}

var sdfPathFn = func() string { return brand.StatePath("sdf.json") }

// sdfNow is the clock; a test stands it in.
var sdfNow = func() time.Time { return time.Now().UTC() }

// SDFWarnDays is how long before a cycle ends the warning goes out.
const SDFWarnDays = 30

// LoadSDF reads the status; none recorded is off.
func LoadSDF() SDFStatus {
	var s SDFStatus
	if b, err := os.ReadFile(sdfPathFn()); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

func saveSDF(s SDFStatus) error {
	b, _ := json.MarshalIndent(s, "", "  ")
	if err := os.MkdirAll(filepath.Dir(sdfPathFn()), 0o700); err != nil {
		return err
	}
	return writeSecretFile(sdfPathFn(), b)
}

// SDFSet is what an admin records; an empty field keeps what was there.
type SDFSet struct {
	Notified, Reference, DPO, Auditor string
}

// ErrNotSDF is asked of an install with no SDF status recorded.
var ErrNotSDF = errors.New("this install has no Significant Data Fiduciary status recorded")

func notifiedDate(s string) (time.Time, error) {
	t, err := time.Parse("2006-01-02", strings.TrimSpace(s))
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: the notification date is YYYY-MM-DD, not %q", ErrInvalidRequest, s)
	}
	return t, nil
}

// SetSDF records the status. Enterprise.
func SetSDF(st *auth.Store, in SDFSet, by string) (SDFView, error) {
	if err := requireFeature(edition.DPDP); err != nil {
		return SDFView{}, err
	}
	s := LoadSDF()
	if v := strings.TrimSpace(in.Notified); v != "" {
		t, err := notifiedDate(v)
		if err != nil {
			return SDFView{}, err
		}
		if t.After(sdfNow().Add(24 * time.Hour)) {
			return SDFView{}, fmt.Errorf("%w: the notification date is not in the future", ErrInvalidRequest)
		}
		s.Notified = t.Format("2006-01-02")
	}
	if s.Notified == "" {
		return SDFView{}, fmt.Errorf("%w: give the date the business was notified as an SDF: --notified YYYY-MM-DD", ErrInvalidRequest)
	}
	for what, f := range map[string]struct {
		dst *string
		v   string
	}{
		"reference": {&s.Reference, in.Reference}, "DPO": {&s.DPO, in.DPO}, "auditor": {&s.Auditor, in.Auditor}} {
		if v := strings.TrimSpace(f.v); v != "" {
			if len([]rune(v)) > 300 {
				return SDFView{}, fmt.Errorf("%w: the %s is at most 300 characters", ErrInvalidRequest, what)
			}
			*f.dst = v
		}
	}
	s.On, s.By, s.At, s.OffReason = true, by, sdfNow(), ""
	if err := saveSDF(s); err != nil {
		return SDFView{}, err
	}
	if st != nil {
		st.Audit(auth.EvSDFStatus, by, "", "", fmt.Sprintf("SDF since %s (%s); DPO and auditor recorded: %s, %s", s.Notified,
			sdfRef(s.Reference), yesNo(s.DPO != ""), yesNo(s.Auditor != "")))
	}
	return SDFStatusView(st)
}

func sdfRef(s string) string {
	if s == "" {
		return "no reference"
	}
	return s
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// SDFOff records that the install is no longer an SDF, with why. What was
// recorded stays, for the record. Enterprise.
func SDFOff(st *auth.Store, reason, by string) error {
	if err := requireFeature(edition.DPDP); err != nil {
		return err
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return fmt.Errorf("%w: say why: --reason \"…\"", ErrInvalidRequest)
	}
	s := LoadSDF()
	if !s.On {
		return ErrNotSDF
	}
	s.On, s.By, s.At, s.OffReason = false, by, sdfNow(), reason
	if err := saveSDF(s); err != nil {
		return err
	}
	if st != nil {
		st.Audit(auth.EvSDFStatus, by, "", "", "SDF status off ("+reason+")")
	}
	return nil
}

// ---- cycles --------------------------------------------------------------------------------

// SDFCycle is one twelve-month cycle (Rule 13(1)), counted from the
// notification date. End is the first day of the next.
type SDFCycle struct {
	N        int           `json:"n"`
	Start    string        `json:"start"`
	End      string        `json:"end"`
	State    string        `json:"state"` // upcoming, running, due (within 30 days of its end), ended, closed (a pack given)
	DaysLeft int           `json:"daysLeft"`
	Given    *auth.SDFPack `json:"given,omitempty"` // the pack given to the auditor for it
	Made     int           `json:"made"`            // packs made for it
}

// SDFView is the status with its cycles.
type SDFView struct {
	SDFStatus
	Current  *SDFCycle      `json:"current,omitempty"`
	Unclosed []SDFCycle     `json:"unclosed"` // ended with no pack given
	Warnings []string       `json:"warnings"`
	Packs    []auth.SDFPack `json:"packs"`
}

// cycleBounds is cycle n's start and end.
func cycleBounds(notified time.Time, n int) (time.Time, time.Time) {
	return notified.AddDate(n-1, 0, 0), notified.AddDate(n, 0, 0)
}

// currentCycle is the cycle now is in; 1, upcoming, before the date.
func currentCycle(notified, now time.Time) int {
	if now.Before(notified) {
		return 1
	}
	n := now.Year() - notified.Year() + 1
	for n > 1 {
		if s, _ := cycleBounds(notified, n); !s.After(now) {
			break
		}
		n--
	}
	for {
		if _, e := cycleBounds(notified, n); e.After(now) {
			return n
		}
		n++
	}
}

func daysUntil(t, now time.Time) int {
	d := t.Sub(now)
	if d <= 0 {
		return 0
	}
	return int((d + 24*time.Hour - time.Nanosecond) / (24 * time.Hour))
}

// SDFStatusView is the status, the current cycle, the cycles left unclosed
// and the warnings. Free. st nil leaves out the packs.
func SDFStatusView(st *auth.Store) (SDFView, error) {
	s := LoadSDF()
	v := SDFView{SDFStatus: s, Unclosed: []SDFCycle{}, Warnings: []string{}, Packs: []auth.SDFPack{}}
	if st != nil {
		ps, err := st.SDFPacks()
		if err != nil {
			return v, err
		}
		v.Packs = ps
	}
	if !s.On || s.Notified == "" {
		return v, nil
	}
	notified, err := notifiedDate(s.Notified)
	if err != nil {
		return v, err
	}
	now := sdfNow()
	cur := currentCycle(notified, now)
	cycle := func(n int) SDFCycle {
		start, end := cycleBounds(notified, n)
		c := SDFCycle{N: n, Start: start.Format("2006-01-02"), End: end.Format("2006-01-02"), DaysLeft: daysUntil(end, now)}
		for i := range v.Packs {
			// A pack is the cycle's when it covers it from its start: a
			// notification date recorded again starts cycles of its own.
			p := v.Packs[i]
			if p.Cycle != n || !p.Since.Equal(start) {
				continue
			}
			c.Made++
			if p.GivenAt != nil && c.Given == nil {
				c.Given = &p
			}
		}
		switch {
		case c.Given != nil:
			c.State = "closed"
		case now.Before(start):
			c.State = "upcoming"
		case !now.Before(end):
			c.State = "ended"
		case c.DaysLeft <= SDFWarnDays:
			c.State = "due"
		default:
			c.State = "running"
		}
		return c
	}
	c := cycle(cur)
	v.Current = &c
	for n := 1; n < cur; n++ {
		if p := cycle(n); p.State == "ended" {
			v.Unclosed = append(v.Unclosed, p)
		}
	}
	switch c.State {
	case "upcoming":
		v.Warnings = append(v.Warnings, fmt.Sprintf("the first cycle starts on %s", c.Start))
	case "due":
		v.Warnings = append(v.Warnings, fmt.Sprintf("cycle %d ends on %s, in %d day(s), and no audit pack has been given to the auditor for it (Rule 13(1))",
			c.N, c.End, c.DaysLeft))
	}
	for _, u := range v.Unclosed {
		v.Warnings = append(v.Warnings, fmt.Sprintf("cycle %d ended on %s with no audit pack given to the auditor (Rule 13(1))", u.N, u.End))
	}
	return v, nil
}

// SDFPeriod is the period a DPIA or an audit pack covers, and its cycle:
// given dates (cycle 0), a cycle's number, or the current cycle ("" or
// "current"). With no SDF status and no dates, the last twelve months.
func SDFPeriod(cycle string, since, until time.Time) (int, time.Time, time.Time, error) {
	now := sdfNow()
	if !since.IsZero() || !until.IsZero() {
		if until.IsZero() {
			until = now
		}
		if since.IsZero() {
			since = until.AddDate(-1, 0, 0)
		}
		if !since.Before(until) {
			return 0, since, until, fmt.Errorf("%w: the period ends before it starts", ErrInvalidRequest)
		}
		return 0, since.UTC(), until.UTC(), nil
	}
	s := LoadSDF()
	if !s.On || s.Notified == "" {
		if cycle != "" && cycle != "current" {
			return 0, since, until, ErrNotSDF
		}
		return 0, now.AddDate(-1, 0, 0), now, nil
	}
	notified, err := notifiedDate(s.Notified)
	if err != nil {
		return 0, since, until, err
	}
	cur := currentCycle(notified, now)
	n := cur
	if cycle != "" && cycle != "current" {
		k, err := strconv.Atoi(cycle)
		if err != nil || k < 1 || k > cur {
			return 0, since, until, fmt.Errorf("%w: a cycle is current or a number from 1 to %d, not %q", ErrInvalidRequest, cur, cycle)
		}
		n = k
	}
	start, end := cycleBounds(notified, n)
	if now.Before(start) {
		return 0, since, until, fmt.Errorf("%w: the first cycle starts on %s", ErrInvalidRequest, start.Format("2006-01-02"))
	}
	if end.After(now) {
		end = now
	}
	return n, start, end, nil
}

// GiveSDFPack records that a pack went to the auditor, which closes its
// cycle. Enterprise.
func GiveSDFPack(st *auth.Store, hash, to, by string) (auth.SDFPack, error) {
	if err := requireFeature(edition.DPDP); err != nil {
		return auth.SDFPack{}, err
	}
	hash = strings.ToLower(strings.TrimSpace(hash))
	to = strings.TrimSpace(to)
	if to == "" {
		return auth.SDFPack{}, fmt.Errorf("%w: say whom it went to: --to \"…\"", ErrInvalidRequest)
	}
	p, err := st.SDFPackByHash(hash)
	if err != nil {
		return p, err
	}
	if p.GivenAt != nil {
		return p, fmt.Errorf("%w: that pack was given to %s on %s", ErrInvalidRequest, p.GivenTo, p.GivenAt.Format("2006-01-02"))
	}
	if err := st.GiveSDFPack(hash, to, by, sdfNow()); err != nil {
		return p, err
	}
	p, err = st.SDFPackByHash(hash)
	if err == nil {
		what := "a period of its own"
		if p.Cycle > 0 {
			what = fmt.Sprintf("cycle %d", p.Cycle)
		}
		st.Audit(auth.EvSDFGiven, by, "", "", fmt.Sprintf("audit pack %s (%s) given to %s", shortHash(hash), what, to))
	}
	return p, err
}

func shortHash(h string) string {
	if len(h) > 16 {
		return h[:16]
	}
	return h
}

// ---- warnings ------------------------------------------------------------------------------

// SDFWarning is a cycle warning's body.
type SDFWarning struct {
	Kind      string `json:"kind"` // sdf-30d, sdf-due
	Cycle     int    `json:"cycle"`
	Start     string `json:"start"`
	End       string `json:"end"`
	DaysLeft  int    `json:"daysLeft"`
	Reference string `json:"reference,omitempty"`
	Text      string `json:"text"`
}

// SDFSweep sends the cycle warnings due, by the breach register's signed
// webhook: 30 days before a cycle ends, and when it has ended, unless a pack
// was given for it; once each. The control plane runs it with the breach
// warnings.
func SDFSweep(st *auth.Store) (int, error) {
	if !edition.Has(edition.DPDP) {
		return 0, nil
	}
	n := loadBreachNotify()
	if n.URL == "" {
		return 0, nil
	}
	v, err := SDFStatusView(st)
	if err != nil || v.Current == nil {
		return 0, err
	}
	sent := 0
	send := func(kind string, c SDFCycle, text string) {
		// Once per cycle of this notification date: recorded again, the
		// date starts cycles, and warnings, of its own.
		once := kind + "@" + v.Notified
		if st.SDFWarned(c.N, once) {
			return
		}
		body, _ := json.Marshal(SDFWarning{Kind: kind, Cycle: c.N, Start: c.Start, End: c.End, DaysLeft: c.DaysLeft, Reference: v.Reference, Text: text})
		if err := postBreach(n, body); err != nil {
			st.Audit(auth.EvSDFWarn, "fox", "", "", fmt.Sprintf("cycle %d (%s): not delivered: %v", c.N, kind, err))
			return
		}
		_ = st.MarkSDFWarned(c.N, once)
		st.Audit(auth.EvSDFWarn, "fox", "", "", fmt.Sprintf("cycle %d (%s): warned", c.N, kind))
		sent++
	}
	if c := *v.Current; c.State == "due" {
		send("sdf-30d", c, fmt.Sprintf("cycle %d ends on %s, in %d day(s): the DPIA and the audit are due (Rule 13(1))", c.N, c.End, c.DaysLeft))
	}
	for _, c := range v.Unclosed {
		send("sdf-due", c, fmt.Sprintf("cycle %d ended on %s with no audit pack given to the auditor (Rule 13(1))", c.N, c.End))
	}
	return sent, nil
}
