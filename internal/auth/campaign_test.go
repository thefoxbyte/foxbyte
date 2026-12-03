// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestCampaignStore(t *testing.T) {
	s := testStore(t)
	c, err := s.CreateCampaign("Q4", "admin@x.com", time.Now().Add(time.Hour), []CampaignLine{
		{Kind: "account", Account: "a@x.com", What: "the account a@x.com"},
		{Kind: "key", Account: "a@x.com", Ref: "k1", What: "key"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ls, _ := s.CampaignLines(c.ID)
	if c.State != "open" || len(ls) != 2 || ls[0].N != 1 || ls[1].N != 2 || ls[1].Ref != "k1" {
		t.Fatalf("%+v %+v", c, ls)
	}
	if err := s.DecideLine(c.ID, 3, "approve", "b@x.com", "", ""); !errors.Is(err, ErrNoCampaignLine) {
		t.Fatalf("line 3: %v", err)
	}
	if err := s.SignCampaign(c.ID, "b@x.com", "d"); err == nil {
		t.Fatal("signed with lines undecided")
	}
	for n := 1; n <= 2; n++ {
		if err := s.DecideLine(c.ID, n, "approve", "b@x.com", "ok", ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.SignCampaign(c.ID, "b@x.com", "digest"); err != nil {
		t.Fatal(err)
	}
	if err := s.DecideLine(c.ID, 1, "revoke", "b@x.com", "", ""); err == nil {
		t.Fatal("a signed campaign's line changed")
	}
	got, _ := s.CampaignByID(c.ID)
	if got.State != "signed" || got.SignedBy != "b@x.com" || got.Digest != "digest" || got.SignedAt == nil {
		t.Fatalf("%+v", got)
	}
	if _, err := s.CampaignByID(99); !errors.Is(err, ErrNoCampaign) {
		t.Fatalf("99: %v", err)
	}
	if cs, _ := s.Campaigns(); len(cs) != 1 {
		t.Fatalf("%d campaigns", len(cs))
	}
}

func TestDisableAccount(t *testing.T) {
	s := testStore(t)
	u, err := s.CreateUser("a@x.com", "password1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.createSession(u.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.newPending(u); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateAPIKey(u.ID, "ci"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.directoryAllows(context.Background(), u, ""); !ok {
		t.Fatal("refused before it was disabled")
	}
	sess, keys, err := s.DisableAccount(u.ID, "revoked in an access review", "b@x.com")
	if err != nil || sess != 1 || keys != 1 {
		t.Fatalf("%d %d %v", sess, keys, err)
	}
	var pending int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM mfa_pending WHERE user_id = ?`, u.ID).Scan(&pending)
	if pending != 0 {
		t.Fatal("a pending sign-in outlived the disabling")
	}
	if ok, why := s.directoryAllows(context.Background(), u, ""); ok || why != ErrDisabled.Error() {
		t.Fatalf("a disabled account let in: %v %q", ok, why)
	}
	list, _ := s.ListAccounts()
	if len(list) != 1 || !list[0].Disabled {
		t.Fatalf("%+v", list)
	}
	if was, err := s.EnableAccount(u.ID); !was || err != nil {
		t.Fatalf("%v %v", was, err)
	}
	if was, _ := s.EnableAccount(u.ID); was {
		t.Fatal("enabled twice")
	}
	if ok, _ := s.directoryAllows(context.Background(), u, ""); !ok {
		t.Fatal("refused once enabled")
	}
	if ks, _ := s.ListKeys(u.ID); len(ks) != 0 {
		t.Fatal("its keys came back")
	}
	// Deleting it clears the mark: an id used again is another account.
	_, _, _ = s.DisableAccount(u.ID, "x", "b@x.com")
	if err := s.DeleteAccount(u.ID); err != nil {
		t.Fatal(err)
	}
	if s.IsDisabled(u.ID) {
		t.Fatal("the mark outlived the account")
	}
}
