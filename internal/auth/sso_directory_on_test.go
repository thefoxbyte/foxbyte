//go:build enterprise

// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

// fakeDirectory is the company directory, as a test says it is.
type fakeDirectory struct {
	people map[string]LDAPPerson
	down   bool
}

func (d *fakeDirectory) Check(context.Context, LDAPConfig) error { return nil }

func (d *fakeDirectory) Lookup(_ context.Context, _ LDAPConfig, email string) (LDAPPerson, error) {
	if d.down {
		return LDAPPerson{}, context.DeadlineExceeded
	}
	return d.people[strings.ToLower(email)], nil
}

// admins stands in for main's admin grants.
type admins map[string]bool

func (a admins) set(email string, on bool) (bool, error) {
	was := a[email]
	a[email] = on
	return was, nil
}

// testNow is the clock ssoDirectoryStore set, for a test that moves it.
var testNow *time.Time

func ssoDirectoryStore(t *testing.T) (*Store, *fakeOIDC, *fakeDirectory, admins) {
	t.Helper()
	testNow = mfaClock(t)
	f := ssoOnForTest(t)
	d := &fakeDirectory{people: map[string]LDAPPerson{}}
	SetLDAP(d)
	t.Cleanup(func() { SetLDAP(nil) })
	s := testStore(t)
	a := admins{}
	s.SetAdmin = a.set
	s.IsAdmin = func(u User) bool { return a[u.Email] }
	if err := s.SetMFAPolicy(MFANone); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetSSOProvider(context.Background(), SSOSet{Name: "corp", Issuer: "https://idp.corp.example", ClientID: "fox", Secret: "s3cret",
		Domains: []string{"corp.example"}, TrustMFA: true}, "me"); err != nil {
		t.Fatal(err)
	}
	return s, f, d, a
}

func TestGroupsGiveAdminAndVaultGrantsAndTakeThemBack(t *testing.T) {
	s, _, _, a := ssoDirectoryStore(t)
	u, _ := s.CreateUser("alice@corp.example", "")
	if _, err := s.AddGroupMap("nope", "fox-admins", GroupAdmin, "", "me"); err != ErrGroupSource {
		t.Fatalf("an unknown source: %v", err)
	}
	if _, _, err := ParseGroupGrant("vault-use"); err != ErrGroupGrant {
		t.Fatalf("a vault grant with no kind: %v", err)
	}
	if _, err := s.AddGroupMap("corp", "fox-admins", GroupAdmin, "", "me"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddGroupMap(LDAPSource, "Fox-Admins", GroupAdmin, "", "me"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddGroupMap("corp", "aadhaar-readers", GroupVaultDetokenise, "aadhaar", "me"); err != nil {
		t.Fatal(err)
	}

	ch, err := s.SyncGroups(u, "corp", []string{"FOX-ADMINS", "aadhaar-readers", "other"}, "")
	if err != nil || len(ch) != 2 || !a["alice@corp.example"] {
		t.Fatalf("given: %v %v %v", err, ch, a)
	}
	if g, err := s.HeldVaultGrant(u.Email, "aadhaar", VaultDetokenise); err != nil || !strings.Contains(g.GrantedBy, "group aadhaar-readers") {
		t.Fatalf("the vault grant: %v %+v", err, g)
	}
	if ch, _ = s.SyncGroups(u, "corp", []string{"fox-admins", "aadhaar-readers"}, ""); len(ch) != 0 {
		t.Fatalf("nothing new: %v", ch)
	}
	// The directory gives admin too: one source dropping it keeps it.
	if _, err := s.SyncGroups(u, LDAPSource, []string{"fox-admins"}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SyncGroups(u, "corp", nil, ""); err != nil || !a["alice@corp.example"] {
		t.Fatalf("kept while the directory still gives it: %v %v", err, a)
	}
	if _, err := s.HeldVaultGrant(u.Email, "aadhaar", VaultDetokenise); err != ErrNoVaultGrant {
		t.Fatalf("the vault grant taken back: %v", err)
	}
	if _, err := s.SyncGroups(u, LDAPSource, nil, ""); err != nil || a["alice@corp.example"] {
		t.Fatalf("taken back when no group gives it: %v %v", err, a)
	}

	// A grant made by hand is not a group's, and is not taken back.
	b, _ := s.CreateUser("bob@corp.example", "")
	a["bob@corp.example"] = true
	if ch, _ := s.SyncGroups(b, "corp", []string{"fox-admins"}, ""); len(ch) != 0 {
		t.Fatalf("an admin by hand: %v", ch)
	}
	if _, err := s.SyncGroups(b, "corp", nil, ""); err != nil || !a["bob@corp.example"] {
		t.Fatalf("a hand-made admin kept: %v %v", err, a)
	}
	if got := s.GroupGrantsOf(u.ID); len(got) != 0 {
		t.Fatalf("nothing left from groups: %v", got)
	}
}

func TestTheProvidersGroupsAreAppliedAtEachSignIn(t *testing.T) {
	s, f, _, a := ssoDirectoryStore(t)
	s.CreateUser("alice@corp.example", "")
	if _, err := s.AddGroupMap("corp", "fox-admins", GroupAdmin, "", "me"); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s.MountPublic(mux)
	alice := SSOClaims{Subject: "a-1", Email: "alice@corp.example", EmailVerified: true, Groups: []string{"fox-admins"}}
	if got := ssoSignIn(t, mux, jar{}, f, alice); !strings.HasSuffix(got, "/dashboard") || !a["alice@corp.example"] {
		t.Fatalf("admin by group: %s %v", got, a)
	}
	if got := s.GroupGrantsOf(1); len(got) != 1 || !strings.Contains(got[0], "group fox-admins, provider corp") {
		t.Fatalf("in the review: %v", got)
	}
	alice.Groups = nil
	if got := ssoSignIn(t, mux, jar{}, f, alice); !strings.HasSuffix(got, "/dashboard") || a["alice@corp.example"] {
		t.Fatalf("taken back at the next sign-in: %s %v", got, a)
	}
	if p, at := s.SSOSeen(1); p != "corp" || at == nil {
		t.Fatalf("the last sign-in through it: %s %v", p, at)
	}
}

func TestAnEnforcedDomainSignsInOnlyThroughItsProvider(t *testing.T) {
	s, f, _, a := ssoDirectoryStore(t)
	s.CreateUser("alice@corp.example", "password1")
	s.CreateUser("x@other.example", "password1")
	a["alice@corp.example"] = true
	if err := s.Enforce("other.example", "corp", "me"); err != ErrEnforce {
		t.Fatalf("a domain the provider does not sign in: %v", err)
	}
	if err := s.Enforce("Corp.Example", "corp", "me"); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	s.MountPublic(mux)
	if w, out := (jar{}).do(t, mux, "POST", "/auth/login", `{"email":"alice@corp.example","password":"password1"}`); w.Code != 403 || out["sso"] != "corp" {
		t.Fatalf("an admin's password, enforced: %d %v", w.Code, out)
	}
	if w, _ := (jar{}).do(t, mux, "POST", "/auth/login", `{"email":"x@other.example","password":"password1"}`); w.Code != 200 {
		t.Fatalf("another domain: %d", w.Code)
	}
	if w, _ := (jar{}).do(t, mux, "POST", "/auth/register", `{"email":"new@corp.example","password":"password1"}`); w.Code != 403 {
		t.Fatalf("a sign-up in it: %d", w.Code)
	}
	if got := ssoSignIn(t, mux, jar{}, f, SSOClaims{Subject: "a-1", Email: "alice@corp.example", EmailVerified: true}); !strings.HasSuffix(got, "/dashboard") {
		t.Fatalf("through the provider: %s", got)
	}
	// The way back in needs no licence.
	ssoOff(t)
	if err := s.Unenforce("corp.example"); err != nil {
		t.Fatal(err)
	}
	if w, _ := (jar{}).do(t, mux, "POST", "/auth/login", `{"email":"alice@corp.example","password":"password1"}`); w.Code != 200 {
		t.Fatalf("after the operator turned it off: %d", w.Code)
	}
}

func ssoOff(t *testing.T) {
	t.Helper()
	SetOIDC(nil)
	SetLDAP(nil)
}

func TestTheDirectorySaysWhoHasLeft(t *testing.T) {
	s, f, d, a := ssoDirectoryStore(t)
	ctx := context.Background()
	if err := s.SetLDAP(ctx, LDAPSet{URL: "ldap://dc.corp.example", BindDN: "cn=fox", Password: "pw", Base: "dc=corp,dc=example",
		Domains: []string{"corp.example"}}, "me"); err != ErrLDAPURL {
		t.Fatalf("plain ldap to another machine: %v", err)
	}
	if err := s.SetLDAP(ctx, LDAPSet{URL: "ldaps://dc.corp.example", BindDN: "cn=fox", Password: "pw", Base: "dc=corp,dc=example",
		Domains: []string{"corp.example"}}, "me"); err != nil {
		t.Fatal(err)
	}
	var sealed string
	_ = s.db.QueryRow(`SELECT sealed FROM sso_ldap`).Scan(&sealed)
	if strings.Contains(sealed, "pw") && !strings.HasPrefix(sealed, "v1:") {
		t.Fatalf("the directory's password in the clear: %s", sealed)
	}
	if _, err := s.AddGroupMap(LDAPSource, "fox-admins", GroupAdmin, "", "me"); err != nil {
		t.Fatal(err)
	}
	u, _ := s.CreateUser("alice@corp.example", "password1")
	local, _ := s.CreateUser("ops@corp.example", "password1") // never in the directory: left alone
	d.people["alice@corp.example"] = LDAPPerson{Found: true, DN: "uid=alice", Groups: []string{"fox-admins"}}

	mux := http.NewServeMux()
	s.MountPublic(mux)
	alice := SSOClaims{Subject: "a-1", Email: "alice@corp.example", EmailVerified: true}
	if got := ssoSignIn(t, mux, jar{}, f, alice); !strings.HasSuffix(got, "/dashboard") || !a["alice@corp.example"] {
		t.Fatalf("the directory's groups at sign-in: %s %v", got, a)
	}
	key, _, _ := s.CreateAPIKey(u.ID, "ci")
	j := jar{}
	if w, _ := j.do(t, mux, "POST", "/auth/login", `{"email":"alice@corp.example","password":"password1"}`); w.Code != 200 {
		t.Fatalf("a password sign-in, the directory saying yes: %d", w.Code)
	}

	// Disabled in the directory: the sweep takes its sessions, keys and grants.
	d.people["alice@corp.example"] = LDAPPerson{Found: true, Disabled: true, DN: "uid=alice", Groups: []string{"fox-admins"}}
	res, err := s.Sweep(ctx)
	if err != nil || res.Checked != 2 || len(res.Leavers) != 1 || res.Leavers[0] != "alice@corp.example" {
		t.Fatalf("the sweep: %v %+v", err, res)
	}
	if _, _, ok := s.VerifyKey(key); ok || a["alice@corp.example"] || !s.IsLeaver(u.ID) {
		t.Fatalf("its key, its admin: %v %v", ok, a)
	}
	if _, ok := s.userBySession(j[cookieName]); ok {
		t.Fatal("its session survived")
	}
	if w, _ := (jar{}).do(t, mux, "POST", "/auth/login", `{"email":"alice@corp.example","password":"password1"}`); w.Code != 403 {
		t.Fatalf("a leaver's password: %d", w.Code)
	}
	if got := ssoSignIn(t, mux, jar{}, f, alice); !strings.HasSuffix(got, "?sso=leaver") {
		t.Fatalf("a leaver through the provider: %s", got)
	}
	if s.IsLeaver(local.ID) {
		t.Fatal("a local account the directory never had was taken for a leaver")
	}
	// The directory unreachable: a sign-in it speaks for is refused.
	d.down = true
	d.people["alice@corp.example"] = LDAPPerson{Found: true, DN: "uid=alice"}
	if got := ssoSignIn(t, mux, jar{}, f, alice); !strings.HasSuffix(got, "?sso=directory") {
		t.Fatalf("the directory down: %s", got)
	}
	// Back in the directory: it may sign in again.
	d.down = false
	if got := ssoSignIn(t, mux, jar{}, f, alice); !strings.HasSuffix(got, "/dashboard") || s.IsLeaver(u.ID) {
		t.Fatalf("back: %s", got)
	}
	// Gone from the directory altogether: a leaver too, as it was there before.
	delete(d.people, "alice@corp.example")
	if res, _ := s.Sweep(ctx); len(res.Leavers) != 1 {
		t.Fatalf("gone: %+v", res)
	}
}

func TestAnSSOAccountsKeysStopWithoutASignInThroughItsProvider(t *testing.T) {
	s, f, _, _ := ssoDirectoryStore(t)
	now := testNow
	u, _ := s.CreateUser("alice@corp.example", "")
	key, _, _ := s.CreateAPIKey(u.ID, "ci")
	mux := http.NewServeMux()
	s.MountPublic(mux)
	ssoSignIn(t, mux, jar{}, f, SSOClaims{Subject: "a-1", Email: "alice@corp.example", EmailVerified: true})
	if _, _, ok := s.VerifyKey(key); !ok {
		t.Fatal("a key, just signed in")
	}
	*now = now.Add(31 * 24 * time.Hour)
	if _, _, ok := s.VerifyKey(key); ok {
		t.Fatal("a key 31 days after the last sign-in through the provider")
	}
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM security_events WHERE kind = ?`, EvSSOKeyStale).Scan(&n)
	if n != 1 {
		t.Fatalf("logged once: %d", n)
	}
	t.Setenv("FOX_SSO_KEY_DAYS", "0")
	if _, _, ok := s.VerifyKey(key); !ok {
		t.Fatal("FOX_SSO_KEY_DAYS=0 stops nothing")
	}
	t.Setenv("FOX_SSO_KEY_DAYS", "60")
	if _, _, ok := s.VerifyKey(key); !ok {
		t.Fatal("within 60 days")
	}
	t.Setenv("FOX_SSO_KEY_DAYS", "")
	// Signed in again through the provider: its keys work again.
	ssoSignIn(t, mux, jar{}, f, SSOClaims{Subject: "a-1"})
	if _, _, ok := s.VerifyKey(key); !ok {
		t.Fatal("after a sign-in through the provider")
	}
	// A password account's keys are not the provider's to stop.
	p, _ := s.CreateUser("pat@corp.example", "password1")
	pk, _, _ := s.CreateAPIKey(p.ID, "ci")
	*now = now.Add(365 * 24 * time.Hour)
	if _, _, ok := s.VerifyKey(pk); !ok {
		t.Fatal("a password account's key")
	}
}
