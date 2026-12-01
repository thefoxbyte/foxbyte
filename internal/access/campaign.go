// SPDX-License-Identifier: AGPL-3.0-or-later

package access

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// Access review campaigns (point 4.9). Decided 1 Dec 2026: a campaign covers
// the access that grants power (each account, its admin grant, its API and
// agent keys, its vault grants and unmask rights; a grant an SSO group gives
// is shown and revoked at the group); admins decide, never their own lines;
// a revoke takes effect when it is decided; quarterly, fox check warning
// when no campaign was signed off within FOX_REVIEW_EVERY (90 days), and
// undecided lines block the sign-off. Enterprise (the access-review feature).

// The kinds of line.
const (
	LineAccount = "account"
	LineAdmin   = "admin"
	LineKey     = "key"
	LineVault   = "vault"
	LineUnmask  = "unmask"
)

// CampaignView is a campaign with its lines.
type CampaignView struct {
	auth.Campaign
	Lines     []auth.CampaignLine `json:"lines,omitempty"`
	LineCount int                 `json:"lineCount"`
	Undecided int                 `json:"undecided"`
	Revoked   int                 `json:"revoked"`
	Overdue   bool                `json:"overdue"`
}

var (
	ErrCampaignClosed = errors.New("that campaign is signed off")
	ErrOwnLine        = errors.New("nobody reviews their own access: another admin decides this line")
	ErrUndecided      = errors.New("lines are undecided")
)

func campaignReady() error {
	if !edition.Has(edition.AccessReview) || reviewer == nil {
		return ErrReviewNotLicensed
	}
	return nil
}

// campaignNow is the clock, and these the branch calls; a test stands them in.
var (
	campaignNow    = func() time.Time { return time.Now().UTC() }
	unmaskGrants   = branch.UnmaskGrants
	setAdminOnMain = branch.SetAdminOnMain
	unmask         = branch.Unmask
)

func view(c auth.Campaign, lines []auth.CampaignLine) CampaignView {
	v := CampaignView{Campaign: c, Lines: lines, LineCount: len(lines)}
	for _, l := range lines {
		switch l.Decision {
		case "":
			v.Undecided++
		case "revoke":
			v.Revoked++
		}
	}
	v.Overdue = c.State == "open" && campaignNow().After(c.Deadline)
	return v
}

// StartCampaign snapshots the access that grants power into lines.
func StartCampaign(store *auth.Store, name string, deadline time.Duration, by string) (CampaignView, error) {
	if err := campaignReady(); err != nil {
		return CampaignView{}, err
	}
	if deadline <= 0 {
		deadline = 14 * 24 * time.Hour
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Access review " + campaignNow().Format("2006-01-02")
	}
	if len([]rune(name)) > 200 {
		return CampaignView{}, fmt.Errorf("%w: the name is at most 200 characters", ErrBadReview)
	}
	r, err := ProduceReview(store, ReviewOptions{})
	if err != nil {
		return CampaignView{}, err
	}
	lines := campaignLines(r, unmaskGrants())
	c, err := store.CreateCampaign(name, by, campaignNow().Add(deadline), lines)
	if err != nil {
		return CampaignView{}, err
	}
	ls, err := store.CampaignLines(c.ID)
	return view(c, ls), err
}

// campaignLines are the lines a review gives, account by account.
func campaignLines(r Review, unmasks []branch.UnmaskGrant) []auth.CampaignLine {
	day := func(t *time.Time) string {
		if t == nil {
			return "never"
		}
		return t.Format("2006-01-02")
	}
	var out []auth.CampaignLine
	for _, a := range r.Accounts {
		email := strings.ToLower(a.Email)
		detail := "last active " + day(a.LastActive)
		if a.Dormant {
			detail += ", dormant"
		}
		if a.Leaver {
			detail += ", the directory says it has left"
		}
		if len(a.SSO) > 0 {
			detail += ", signs in through " + strings.Join(a.SSO, ", ")
		}
		out = append(out, auth.CampaignLine{Kind: LineAccount, Account: email, What: "the account " + email, Detail: detail})
		if a.Admin {
			l := auth.CampaignLine{Kind: LineAdmin, Account: email, What: "admin on every branch", Detail: a.Reaches}
			for _, g := range a.ByGroups {
				if strings.HasPrefix(g, "admin (") {
					l.GroupGiven = strings.TrimSuffix(strings.TrimPrefix(g, "admin ("), ")")
				}
			}
			out = append(out, l)
		}
		for _, k := range r.Keys {
			if strings.EqualFold(k.Owner, email) {
				d := k.Identity + "; " + k.Reach + "; last used " + day(k.LastUsed)
				if k.Stale {
					d += "; stale: " + k.Why
				}
				out = append(out, auth.CampaignLine{Kind: LineKey, Account: email, Ref: k.ID,
					What: fmt.Sprintf("%s key %q (%s…)", k.Kind, k.Name, k.Prefix), Detail: d})
			}
		}
		for _, g := range r.VaultGrants {
			if strings.EqualFold(g.Email, email) {
				l := auth.CampaignLine{Kind: LineVault, Account: email, Ref: strconv.FormatInt(g.ID, 10),
					What:   fmt.Sprintf("vault %s on %s", g.Permission, g.Kind),
					Detail: fmt.Sprintf("%d an hour; last used %s; given by %s", g.PerHour, day(g.LastUsed), g.GrantedBy)}
				if g.Unused {
					l.Detail += "; unused in 90 days"
				}
				if strings.HasPrefix(g.GrantedBy, "sso: ") {
					l.GroupGiven = strings.TrimPrefix(g.GrantedBy, "sso: ")
				}
				out = append(out, l)
			}
		}
		for _, u := range unmasks {
			if strings.EqualFold(u.Email, email) {
				out = append(out, auth.CampaignLine{Kind: LineUnmask, Account: email, Ref: u.Branch,
					What: "unmask on " + u.Branch, Detail: "given by " + u.By + " " + u.At})
			}
		}
	}
	return out
}

// Campaigns lists them, without their lines; reading is free.
func Campaigns(store *auth.Store) ([]CampaignView, error) {
	cs, err := store.Campaigns()
	if err != nil {
		return nil, err
	}
	out := []CampaignView{}
	for _, c := range cs {
		ls, err := store.CampaignLines(c.ID)
		if err != nil {
			return nil, err
		}
		v := view(c, ls)
		v.Lines = nil
		out = append(out, v)
	}
	return out, nil
}

// CampaignOf is one, with its lines.
func CampaignOf(store *auth.Store, id int64) (CampaignView, error) {
	c, err := store.CampaignByID(id)
	if err != nil {
		return CampaignView{}, err
	}
	ls, err := store.CampaignLines(id)
	return view(c, ls), err
}

// Decide approves or revokes a line. A revoke takes effect now.
func Decide(store *auth.Store, id int64, n int, decision, note, by string) (auth.CampaignLine, error) {
	if err := campaignReady(); err != nil {
		return auth.CampaignLine{}, err
	}
	v, err := CampaignOf(store, id)
	if err != nil {
		return auth.CampaignLine{}, err
	}
	if v.State != "open" {
		return auth.CampaignLine{}, ErrCampaignClosed
	}
	if n < 1 || n > len(v.Lines) {
		return auth.CampaignLine{}, auth.ErrNoCampaignLine
	}
	l := v.Lines[n-1]
	switch decision {
	case "approve", "revoke":
	default:
		return l, fmt.Errorf("%w: a line is approved or revoked, not %q", ErrBadReview, decision)
	}
	if strings.EqualFold(l.Account, by) {
		return l, ErrOwnLine
	}
	if l.Decision == "revoke" {
		return l, fmt.Errorf("%w: line %d was revoked already", ErrBadReview, n)
	}
	note = strings.TrimSpace(note)
	if len([]rune(note)) > 500 {
		return l, fmt.Errorf("%w: the note is at most 500 characters", ErrBadReview)
	}
	outcome := ""
	if decision == "revoke" {
		if l.GroupGiven != "" {
			return l, fmt.Errorf("%w: it is given by %s: revoke it at the group (fox sso groups remove) or in the directory, then approve this line",
				ErrBadReview, l.GroupGiven)
		}
		if outcome, err = revokeLine(store, l, by); err != nil {
			return l, err
		}
	}
	if err := store.DecideLine(id, n, decision, by, note, outcome); err != nil {
		return l, err
	}
	store.Audit(auth.EvCampaignDecide, by, l.Account, "", fmt.Sprintf("campaign #%d line %d, %s: %s%s", id, n, l.What, decision, prefixed("; ", outcome)))
	ls, _ := store.CampaignLines(id)
	return ls[n-1], nil
}

func prefixed(p, s string) string {
	if s == "" {
		return ""
	}
	return p + s
}

// revokeLine does what revoking a line means, now.
func revokeLine(store *auth.Store, l auth.CampaignLine, by string) (string, error) {
	u, ok := store.UserByEmail(l.Account)
	switch l.Kind {
	case LineAccount:
		if !ok {
			return "the account was gone already", nil
		}
		s, k, err := store.DisableAccount(u.ID, "revoked in an access review", by)
		if err != nil {
			return "", err
		}
		store.Audit(auth.EvAccountDisable, by, u.Email, "", fmt.Sprintf("revoked in an access review: %d session(s) ended, %d key(s) revoked", s, k))
		return fmt.Sprintf("disabled: %d session(s) ended, %d key(s) revoked, its sign-ins refused", s, k), nil
	case LineAdmin:
		was, err := setAdminOnMain(l.Account, false)
		if err != nil {
			return "", err
		}
		if !was {
			return "it was no admin by then", nil
		}
		store.Audit(auth.EvAdminRevoked, by, l.Account, "", "revoked in an access review")
		return "the admin grant taken", nil
	case LineKey:
		if !ok {
			return "the account was gone already", nil
		}
		if err := store.RevokeKey(u.ID, l.Ref); err != nil {
			if errors.Is(err, auth.ErrNoSuchKey) {
				return "the key was gone already", nil
			}
			return "", err
		}
		store.Audit(auth.EvKeyRevoked, by, l.Account, "", "key "+l.Ref+", revoked in an access review")
		return "the key revoked", nil
	case LineVault:
		id, _ := strconv.ParseInt(l.Ref, 10, 64)
		if _, err := store.RevokeVaultGrant(id, by); err != nil {
			if errors.Is(err, auth.ErrNoVaultGrant) {
				return "the grant was gone already", nil
			}
			return "", err
		}
		store.Audit(auth.EvVaultGrant, by, l.Account, "", "grant #"+l.Ref+" revoked in an access review")
		return "the vault grant revoked", nil
	case LineUnmask:
		if err := unmask(l.Account, l.Ref, by, true); err != nil {
			return "", err
		}
		return "unmask on " + l.Ref + " taken", nil
	}
	return "", fmt.Errorf("%w: a line of kind %q", ErrBadReview, l.Kind)
}

// Sign signs a campaign off once every line is decided: its digest, the
// SHA-256 of its decided lines, goes into the security log.
func Sign(store *auth.Store, id int64, by string) (CampaignView, error) {
	if err := campaignReady(); err != nil {
		return CampaignView{}, err
	}
	v, err := CampaignOf(store, id)
	if err != nil {
		return v, err
	}
	if v.State != "open" {
		return v, ErrCampaignClosed
	}
	if v.Undecided > 0 {
		var open []string
		for _, l := range v.Lines {
			if l.Decision == "" {
				open = append(open, strconv.Itoa(l.N))
			}
		}
		return v, fmt.Errorf("%w: %d (lines %s); decide them, then sign off", ErrUndecided, v.Undecided, strings.Join(open, ", "))
	}
	digest := CampaignDigest(v.Lines)
	if err := store.SignCampaign(id, by, digest); err != nil {
		return v, err
	}
	store.Audit(auth.EvCampaignSign, by, "", "", fmt.Sprintf("campaign #%d %q signed off: %d line(s), %d revoked; sha256 %s", id, v.Name, len(v.Lines), v.Revoked, digest))
	return CampaignOf(store, id)
}

// CampaignDigest is the SHA-256 of what was decided, line by line.
func CampaignDigest(lines []auth.CampaignLine) string {
	type sealed struct {
		N                                       int
		Kind, Account, Ref, Decision, DecidedBy string
		DecidedAt                               string
		Note, Outcome, GroupGiven               string
	}
	var ss []sealed
	for _, l := range lines {
		at := ""
		if l.DecidedAt != nil {
			at = l.DecidedAt.UTC().Format(time.RFC3339Nano)
		}
		ss = append(ss, sealed{l.N, l.Kind, l.Account, l.Ref, l.Decision, l.DecidedBy, at, l.Note, l.Outcome, l.GroupGiven})
	}
	b, _ := json.Marshal(ss)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// WriteCampaignCSV writes its lines.
func WriteCampaignCSV(w io.Writer, v CampaignView) error {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"line", "kind", "account", "what", "detail", "group_given", "decision", "decided_by", "decided_at", "note", "outcome"})
	for _, l := range v.Lines {
		at := ""
		if l.DecidedAt != nil {
			at = l.DecidedAt.UTC().Format(time.RFC3339)
		}
		row := []string{strconv.Itoa(l.N), l.Kind, l.Account, l.What, l.Detail, l.GroupGiven, l.Decision, l.DecidedBy, at, l.Note, l.Outcome}
		for i := range row {
			row[i] = csvCell(row[i])
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// ReviewEvery is how often a campaign is signed off: 90 days, or FOX_REVIEW_EVERY.
func ReviewEvery() time.Duration {
	if v := strings.TrimSpace(os.Getenv("FOX_REVIEW_EVERY")); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
		if n, err := strconv.Atoi(strings.TrimSuffix(v, "d")); err == nil && n > 0 {
			return time.Duration(n) * 24 * time.Hour
		}
	}
	return 90 * 24 * time.Hour
}

// CampaignDue says what fox check says: the last sign-off and whether one
// is due, and the open campaigns past their deadline.
func CampaignDue(store *auth.Store) (last *time.Time, due bool, overdue []CampaignView, err error) {
	cs, err := Campaigns(store)
	if err != nil {
		return nil, false, nil, err
	}
	for _, c := range cs {
		if c.State == "signed" && c.SignedAt != nil && (last == nil || c.SignedAt.After(*last)) {
			last = c.SignedAt
		}
		if c.Overdue {
			overdue = append(overdue, c)
		}
	}
	due = last == nil || campaignNow().Sub(*last) > ReviewEvery()
	return last, due, overdue, nil
}
