//go:build enterprise

// SPDX-License-Identifier: AGPL-3.0-or-later

package access

import (
	"bytes"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// campaignFixture is an install with two admins and a developer: the
// developer has a key, a vault grant of their own and one a group gives,
// and unmask on qa; the second admin's admin grant is a group's.
func campaignFixture(t *testing.T) (*auth.Store, *[]string) {
	t.Helper()
	s, err := auth.Open(auth.Config{DBPath: filepath.Join(t.TempDir(), "c.db"), WebOrigin: "http://x", SignupOpen: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	for _, e := range []string{"admin@x.com", "other@x.com", "dev@x.com"} {
		if _, err := s.CreateUser(e, "password1"); err != nil {
			t.Fatal(err)
		}
	}
	dev, _ := s.UserByEmail("dev@x.com")
	_, key, err := s.CreateAPIKey(dev.ID, "ci")
	if err != nil {
		t.Fatal(err)
	}
	own, err := s.GrantVault("dev@x.com", "aadhaar", "use", 0, nil, "admin@x.com")
	if err != nil {
		t.Fatal(err)
	}
	group, err := s.GrantVault("dev@x.com", "pan", "use", 0, nil, "sso: group eng (the directory)")
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	oldR, oldU, oldA, oldM, oldN := reviewer, unmaskGrants, setAdminOnMain, unmask, campaignNow
	t.Cleanup(func() {
		reviewer, unmaskGrants, setAdminOnMain, unmask, campaignNow = oldR, oldU, oldA, oldM, oldN
		edition.SetEntitlement(nil)
	})
	edition.SetEntitlement(func(f edition.Feature) bool { return f == edition.AccessReview })
	reviewer = func(*auth.Store, ReviewOptions) (Review, error) {
		return Review{
			Accounts: []ReviewAccount{
				{Email: "admin@x.com", Admin: true, Reaches: "every branch (an install admin)"},
				{Email: "other@x.com", Admin: true, Reaches: "every branch (an install admin)", ByGroups: []string{"admin (group admins, the directory)"}},
				{Email: "dev@x.com", Reaches: "its own branches", Dormant: true},
			},
			Keys: []ReviewKey{{ID: key.ID, Name: "ci", Prefix: "key_ab", Owner: "dev@x.com", Kind: "api", Identity: "the account", Reach: "its branches"}},
			VaultGrants: []ReviewVaultGrant{
				{ID: own.ID, Email: "dev@x.com", Kind: "aadhaar", Permission: "use", GrantedBy: "admin@x.com"},
				{ID: group.ID, Email: "dev@x.com", Kind: "pan", Permission: "use", GrantedBy: "sso: group eng (the directory)"},
			},
		}, nil
	}
	unmaskGrants = func() []branch.UnmaskGrant {
		return []branch.UnmaskGrant{{Email: "dev@x.com", Branch: "qa", By: "admin@x.com", At: "2026-11-01"}}
	}
	setAdminOnMain = func(email string, on bool) (bool, error) {
		calls = append(calls, "admin "+email+" "+strconv.FormatBool(on))
		return true, nil
	}
	unmask = func(email, b, actor string, off bool) error {
		calls = append(calls, "unmask "+email+" "+b+" "+strconv.FormatBool(off))
		return nil
	}
	return s, &calls
}

func lineOf(t *testing.T, v CampaignView, kind, account, what string) auth.CampaignLine {
	t.Helper()
	for _, l := range v.Lines {
		if l.Kind == kind && l.Account == account && strings.Contains(l.What, what) {
			return l
		}
	}
	t.Fatalf("no %s line for %s (%s) in %+v", kind, account, what, v.Lines)
	return auth.CampaignLine{}
}

func TestCampaign(t *testing.T) {
	s, calls := campaignFixture(t)
	v, err := StartCampaign(s, "", 0, "admin@x.com")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("the lines are the access that grants power", func(t *testing.T) {
		// 3 accounts, 2 admin grants, 1 key, 2 vault grants, 1 unmask.
		if len(v.Lines) != 9 || v.Undecided != 9 || v.State != "open" {
			t.Fatalf("%d lines: %+v", len(v.Lines), v.Lines)
		}
		if lineOf(t, v, LineAdmin, "other@x.com", "admin").GroupGiven != "group admins, the directory" {
			t.Fatal("a group's admin grant not marked")
		}
		if lineOf(t, v, LineVault, "dev@x.com", "pan").GroupGiven != "group eng (the directory)" {
			t.Fatal("a group's vault grant not marked")
		}
		if lineOf(t, v, LineVault, "dev@x.com", "aadhaar").GroupGiven != "" {
			t.Fatal("an admin's vault grant marked as a group's")
		}
		if !strings.Contains(lineOf(t, v, LineAccount, "dev@x.com", "").Detail, "dormant") {
			t.Fatal("dormancy not shown")
		}
		if d := v.Deadline.Sub(v.CreatedAt); !strings.HasPrefix(v.Name, "Access review ") || d < 13*24*time.Hour || d > 15*24*time.Hour {
			t.Fatalf("%q, deadline %s", v.Name, v.Deadline)
		}
	})

	t.Run("nobody decides their own lines", func(t *testing.T) {
		l := lineOf(t, v, LineAdmin, "admin@x.com", "admin")
		if _, err := Decide(s, v.ID, l.N, "approve", "", "admin@x.com"); !errors.Is(err, ErrOwnLine) {
			t.Fatalf("own line: %v", err)
		}
		if _, err := Decide(s, v.ID, l.N, "approve", "", "ADMIN@x.com"); !errors.Is(err, ErrOwnLine) {
			t.Fatalf("own line, other case: %v", err)
		}
		if _, err := Decide(s, v.ID, l.N, "approve", "still runs the install", "other@x.com"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("a group's grant is revoked at the group", func(t *testing.T) {
		l := lineOf(t, v, LineVault, "dev@x.com", "pan")
		if _, err := Decide(s, v.ID, l.N, "revoke", "", "admin@x.com"); err == nil || !strings.Contains(err.Error(), "at the group") {
			t.Fatalf("%v", err)
		}
		if _, err := Decide(s, v.ID, l.N, "approve", "the group is right", "admin@x.com"); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("a decision is approve or revoke", func(t *testing.T) {
		if _, err := Decide(s, v.ID, 1, "maybe", "", "other@x.com"); !errors.Is(err, ErrBadReview) {
			t.Fatalf("%v", err)
		}
		if _, err := Decide(s, v.ID, 99, "approve", "", "other@x.com"); !errors.Is(err, auth.ErrNoCampaignLine) {
			t.Fatalf("%v", err)
		}
	})

	t.Run("a revoke takes effect when it is decided", func(t *testing.T) {
		dev, _ := s.UserByEmail("dev@x.com")
		k := lineOf(t, v, LineKey, "dev@x.com", "ci")
		got, err := Decide(s, v.ID, k.N, "revoke", "unused", "admin@x.com")
		if err != nil || got.Outcome != "the key revoked" || got.DecidedBy != "admin@x.com" || got.Note != "unused" {
			t.Fatalf("%+v %v", got, err)
		}
		if ks, _ := s.ListKeys(dev.ID); len(ks) != 0 {
			t.Fatal("the key is still there")
		}
		if _, err := Decide(s, v.ID, k.N, "approve", "", "admin@x.com"); err == nil {
			t.Fatal("a revoke undone by an approval")
		}
		g := lineOf(t, v, LineVault, "dev@x.com", "aadhaar")
		if got, err := Decide(s, v.ID, g.N, "revoke", "", "admin@x.com"); err != nil || got.Outcome != "the vault grant revoked" {
			t.Fatalf("%+v %v", got, err)
		}
		gs, _ := s.VaultGrantsOf("dev@x.com")
		for _, x := range gs {
			if x.Kind == "aadhaar" {
				t.Fatalf("the grant still holds: %+v", x)
			}
		}
		u := lineOf(t, v, LineUnmask, "dev@x.com", "qa")
		if _, err := Decide(s, v.ID, u.N, "revoke", "", "admin@x.com"); err != nil {
			t.Fatal(err)
		}
		a := lineOf(t, v, LineAdmin, "other@x.com", "admin")
		if _, err := Decide(s, v.ID, a.N, "revoke", "", "admin@x.com"); err == nil {
			t.Fatal("a group's admin grant revoked here")
		}
		if want := "unmask dev@x.com qa true"; len(*calls) != 1 || (*calls)[0] != want {
			t.Fatalf("calls %v", *calls)
		}
		acct := lineOf(t, v, LineAccount, "dev@x.com", "")
		got, err = Decide(s, v.ID, acct.N, "revoke", "left the team", "admin@x.com")
		if err != nil || !strings.HasPrefix(got.Outcome, "disabled") {
			t.Fatalf("%+v %v", got, err)
		}
		if !s.IsDisabled(dev.ID) {
			t.Fatal("not disabled")
		}
	})

	t.Run("undecided lines block the sign-off", func(t *testing.T) {
		_, err := Sign(s, v.ID, "admin@x.com")
		if !errors.Is(err, ErrUndecided) {
			t.Fatalf("%v", err)
		}
		cur, _ := CampaignOf(s, v.ID)
		for _, l := range cur.Lines {
			if l.Decision == "" {
				by := "admin@x.com"
				if l.Account == by {
					by = "other@x.com"
				}
				if _, err := Decide(s, v.ID, l.N, "approve", "", by); err != nil {
					t.Fatalf("line %d: %v", l.N, err)
				}
			}
		}
	})

	t.Run("sign-off seals it", func(t *testing.T) {
		got, err := Sign(s, v.ID, "other@x.com")
		if err != nil || got.State != "signed" || got.SignedBy != "other@x.com" || got.Revoked != 4 {
			t.Fatalf("%+v %v", got, err)
		}
		if got.Digest != CampaignDigest(got.Lines) || len(got.Digest) != 64 {
			t.Fatal("digest")
		}
		if _, err := Sign(s, v.ID, "admin@x.com"); !errors.Is(err, ErrCampaignClosed) {
			t.Fatalf("signed twice: %v", err)
		}
		if _, err := Decide(s, v.ID, 1, "approve", "", "other@x.com"); !errors.Is(err, ErrCampaignClosed) {
			t.Fatalf("decided after: %v", err)
		}
		evs, _ := s.RecentSecurityEvents(50)
		var signed, decided int
		for _, e := range evs {
			switch e.Kind {
			case auth.EvCampaignSign:
				signed++
				if !strings.Contains(e.Detail, got.Digest) {
					t.Fatalf("the digest is not in the log: %q", e.Detail)
				}
			case auth.EvCampaignDecide:
				decided++
			}
		}
		if signed != 1 || decided != 9 {
			t.Fatalf("signed %d, decided %d", signed, decided)
		}
		var buf bytes.Buffer
		if err := WriteCampaignCSV(&buf, got); err != nil || strings.Count(buf.String(), "\n") != 10 {
			t.Fatalf("%v\n%s", err, buf.String())
		}
	})

	t.Run("due quarterly, or FOX_REVIEW_EVERY", func(t *testing.T) {
		last, due, overdue, err := CampaignDue(s)
		if err != nil || last == nil || due || len(overdue) != 0 {
			t.Fatalf("%v %v %v %v", last, due, overdue, err)
		}
		campaignNow = func() time.Time { return time.Now().UTC().Add(91 * 24 * time.Hour) }
		if _, due, _, _ = CampaignDue(s); !due {
			t.Fatal("not due after 91 days")
		}
		t.Setenv("FOX_REVIEW_EVERY", "120d")
		if _, due, _, _ = CampaignDue(s); due {
			t.Fatal("due inside FOX_REVIEW_EVERY")
		}
		campaignNow = func() time.Time { return time.Now().UTC() }
	})

	t.Run("an open campaign past its deadline is overdue", func(t *testing.T) {
		v2, err := StartCampaign(s, "Q1", 24*time.Hour, "admin@x.com")
		if err != nil {
			t.Fatal(err)
		}
		campaignNow = func() time.Time { return time.Now().UTC().Add(48 * time.Hour) }
		_, _, overdue, _ := CampaignDue(s)
		if len(overdue) != 1 || overdue[0].ID != v2.ID {
			t.Fatalf("%+v", overdue)
		}
		// A disabled account is still reviewed: it is enabled, or left.
		lineOf(t, v2, LineAccount, "dev@x.com", "")
	})
}

func TestCampaignNeedsTheLicence(t *testing.T) {
	s, _ := campaignFixture(t)
	edition.SetEntitlement(nil)
	if _, err := StartCampaign(s, "x", 0, "admin@x.com"); !errors.Is(err, ErrReviewNotLicensed) {
		t.Fatalf("%v", err)
	}
	if _, err := Decide(s, 1, 1, "approve", "", "admin@x.com"); !errors.Is(err, ErrReviewNotLicensed) {
		t.Fatalf("%v", err)
	}
	if cs, err := Campaigns(s); err != nil || len(cs) != 0 {
		t.Fatalf("reading is free: %v", err)
	}
}

func TestReviewEvery(t *testing.T) {
	for v, want := range map[string]time.Duration{"": 90 * 24 * time.Hour, "30d": 30 * 24 * time.Hour, "720h": 720 * time.Hour, "junk": 90 * 24 * time.Hour, "-5d": 90 * 24 * time.Hour} {
		t.Setenv("FOX_REVIEW_EVERY", v)
		if got := ReviewEvery(); got != want {
			t.Errorf("%q: %s", v, got)
		}
	}
}
