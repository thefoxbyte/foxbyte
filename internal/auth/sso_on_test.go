//go:build enterprise

// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// fakeOIDC stands in for the provider: it hands back the claims a test sets,
// for the sign-in it was asked to start, and checks the verifier and nonce
// come back with it.
type fakeOIDC struct {
	claims          SSOClaims
	nonce, verifier string
}

func (f *fakeOIDC) Discover(context.Context, string) error { return nil }

func (f *fakeOIDC) AuthURL(_ context.Context, c OIDCClient, state, nonce, verifier string) (string, error) {
	f.nonce, f.verifier = nonce, verifier
	return c.Issuer + "/auth?state=" + state + "&redirect_uri=" + url.QueryEscape(c.Redirect), nil
}

func (f *fakeOIDC) Exchange(_ context.Context, c OIDCClient, code, verifier, nonce string) (SSOClaims, error) {
	if code != "good" || verifier != f.verifier || nonce != f.nonce || c.Secret != "s3cret" {
		return SSOClaims{}, errors.New("refused")
	}
	return f.claims, nil
}

func ssoOnForTest(t *testing.T) *fakeOIDC {
	t.Helper()
	edition.SetEntitlement(func(edition.Feature) bool { return true })
	f := &fakeOIDC{}
	SetOIDC(f)
	t.Cleanup(func() { edition.SetEntitlement(nil); SetOIDC(nil) })
	return f
}

// ssoSignIn goes to the provider and comes back with the claims given; it
// answers where the browser was sent.
func ssoSignIn(t *testing.T, mux http.Handler, j jar, f *fakeOIDC, c SSOClaims) string {
	t.Helper()
	f.claims = c
	w, _ := j.do(t, mux, "GET", "/auth/sso/corp", "")
	loc, _ := url.Parse(w.Header().Get("Location"))
	if w.Code != http.StatusFound || loc.Query().Get("state") == "" {
		t.Fatalf("start: %d %s", w.Code, w.Header().Get("Location"))
	}
	w, _ = j.do(t, mux, "GET", "/auth/sso/corp/callback?code=good&state="+loc.Query().Get("state"), "")
	return w.Header().Get("Location")
}

func TestSignInThroughTheCompanysProvider(t *testing.T) {
	mfaClock(t)
	f := ssoOnForTest(t)
	s := testStore(t)
	admins := map[string]bool{}
	s.IsAdmin = func(u User) bool { return admins[u.Email] }
	ctx := context.Background()
	if _, err := s.SetSSOProvider(ctx, SSOSet{Name: "corp", Label: "Corp staff", Issuer: "https://idp.corp.example", ClientID: "fox", Secret: "s3cret",
		Domains: []string{"corp.example"}, TrustMFA: true}, "me"); err != nil {
		t.Fatal(err)
	}
	var sealed string
	_ = s.db.QueryRow(`SELECT sealed FROM sso_providers WHERE name = 'corp'`).Scan(&sealed)
	if strings.Contains(sealed, "s3cret") || !strings.HasPrefix(sealed, "v1:") {
		t.Fatalf("the client secret is in the store in the clear: %s", sealed)
	}
	if got := s.ssoPublic(); len(got) != 1 || got[0]["label"] != "Corp staff" {
		t.Fatalf("offered: %v", got)
	}
	mux := http.NewServeMux()
	s.MountPublic(mux)
	api := http.NewServeMux()
	s.MountMFA(api)
	s.MountSSO(api)
	api.HandleFunc("GET /api/branches", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]any{"ok": true}) })
	mux.Handle("/api/", s.Authn(api))
	audits := func(kind string) int {
		var n int
		_ = s.db.QueryRow(`SELECT COUNT(*) FROM security_events WHERE kind = ?`, kind).Scan(&n)
		return n
	}

	alice := SSOClaims{Subject: "a-1", Email: "Alice@corp.example", EmailVerified: true}
	// Refused: no account; another domain; an email the provider has not verified.
	if got := ssoSignIn(t, mux, jar{}, f, alice); !strings.HasSuffix(got, "/login?sso=no-account") {
		t.Fatalf("no account: %s", got)
	}
	if got := ssoSignIn(t, mux, jar{}, f, SSOClaims{Subject: "e-1", Email: "eve@other.example", EmailVerified: true}); !strings.HasSuffix(got, "?sso=domain") {
		t.Fatalf("another domain: %s", got)
	}
	u, _ := s.CreateUser("alice@corp.example", "")
	if got := ssoSignIn(t, mux, jar{}, f, SSOClaims{Subject: "a-1", Email: "alice@corp.example"}); !strings.HasSuffix(got, "?sso=unverified") {
		t.Fatalf("unverified: %s", got)
	}
	if audits(EvSSORefused) != 3 {
		t.Fatalf("refusals logged: %d", audits(EvSSORefused))
	}

	// The account an admin made is joined by its verified email, and signed in.
	j := jar{}
	if got := ssoSignIn(t, mux, j, f, alice); !strings.HasSuffix(got, "/dashboard") || j[cookieName] == "" {
		t.Fatalf("joined: %s %v", got, j)
	}
	var joined int64
	if s.db.QueryRow(`SELECT user_id FROM oauth_identities WHERE provider = 'sso:corp' AND subject = 'a-1'`).Scan(&joined); joined != u.ID || audits(EvSSOLinked) != 1 {
		t.Fatalf("the join: %d %d", joined, audits(EvSSOLinked))
	}
	// Once joined, the subject signs in, whatever email the token carries now.
	if got := ssoSignIn(t, mux, jar{}, f, SSOClaims{Subject: "a-1"}); !strings.HasSuffix(got, "/dashboard") {
		t.Fatalf("by subject: %s", got)
	}

	// A state is used once, and only the browser's own.
	w, _ := j.do(t, mux, "GET", "/auth/sso/corp", "")
	loc, _ := url.Parse(w.Header().Get("Location"))
	if w, _ = (jar{}).do(t, mux, "GET", "/auth/sso/corp/callback?code=good&state="+loc.Query().Get("state"), ""); !strings.HasSuffix(w.Header().Get("Location"), "?sso=state") {
		t.Fatalf("another browser's state: %s", w.Header().Get("Location"))
	}
	// The browser's own works, once: the cookie and the flight are both spent.
	if w, _ = j.do(t, mux, "GET", "/auth/sso/corp/callback?code=good&state="+loc.Query().Get("state"), ""); !strings.HasSuffix(w.Header().Get("Location"), "/dashboard") {
		t.Fatalf("its own state: %s", w.Header().Get("Location"))
	}
	j[ssoStateCookie] = loc.Query().Get("state")
	if w, _ = j.do(t, mux, "GET", "/auth/sso/corp/callback?code=good&state="+loc.Query().Get("state"), ""); !strings.HasSuffix(w.Header().Get("Location"), "?sso=state") {
		t.Fatalf("a state used twice: %s", w.Header().Get("Location"))
	}

	// The second factor. An admin with none signing in with the password
	// alone is held to setting one up; with the provider's, it is not.
	admins["alice@corp.example"] = true
	j = jar{}
	ssoSignIn(t, mux, j, f, alice)
	if w, out := j.do(t, mux, "GET", "/api/branches", ""); w.Code != 403 || out["mfa"] != "enrol" {
		t.Fatalf("held without the provider's factor: %d %v", w.Code, out)
	}
	j = jar{}
	ssoSignIn(t, mux, j, f, SSOClaims{Subject: "a-1", AMR: []string{"pwd", "otp"}})
	if w, _ := j.do(t, mux, "GET", "/api/branches", ""); w.Code != 200 {
		t.Fatalf("let in with the provider's factor: %d", w.Code)
	}
	// …but a step-up is FoxByte's own factor.
	r, _ := http.NewRequest("GET", "/", nil)
	r.AddCookie(&http.Cookie{Name: cookieName, Value: j[cookieName]})
	if err := s.StepUp(r); !errors.Is(err, ErrMFAEnrol) {
		t.Fatalf("step-up with only the provider's factor: %v", err)
	}
	// With a factor of its own, a sign-in without the provider's waits for it.
	if _, err := s.BeginTOTP(u); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConfirmTOTP(u, codeFor(t, s, u, mfaNow())); err != nil {
		t.Fatal(err)
	}
	if got := ssoSignIn(t, mux, jar{}, f, SSOClaims{Subject: "a-1"}); !strings.HasSuffix(got, "/login?mfa=1") {
		t.Fatalf("waits for its own factor: %s", got)
	}
	if got := ssoSignIn(t, mux, jar{}, f, SSOClaims{Subject: "a-1", AMR: []string{"mfa"}}); !strings.HasSuffix(got, "/dashboard") {
		t.Fatalf("the provider's factor trusted: %s", got)
	}
	// A provider whose factor is not trusted is asked for FoxByte's.
	if _, err := s.SetSSOProvider(ctx, SSOSet{Name: "corp", Issuer: "https://idp.corp.example", ClientID: "fox", Domains: []string{"corp.example"}}, "me"); err != nil {
		t.Fatal(err)
	}
	if got := ssoSignIn(t, mux, jar{}, f, SSOClaims{Subject: "a-1", AMR: []string{"mfa"}}); !strings.HasSuffix(got, "/login?mfa=1") {
		t.Fatalf("the provider's factor not trusted: %s", got)
	}

	// The domains narrowed: a join made under the old ones does not get past them.
	if _, err := s.SetSSOProvider(ctx, SSOSet{Name: "corp", Issuer: "https://idp.corp.example", ClientID: "fox", Domains: []string{"other.example"}}, "me"); err != nil {
		t.Fatal(err)
	}
	if got := ssoSignIn(t, mux, jar{}, f, SSOClaims{Subject: "a-1"}); !strings.HasSuffix(got, "?sso=domain") {
		t.Fatalf("narrowed: %s", got)
	}

	// The admin's routes: admins only, with a reason; never the secret.
	j = jar{}
	admins["alice@corp.example"] = false
	if err := s.ResetMFA(u); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetSSOProvider(ctx, SSOSet{Name: "corp", Issuer: "https://idp.corp.example", ClientID: "fox", Domains: []string{"corp.example"}}, "me"); err != nil {
		t.Fatal(err)
	}
	ssoSignIn(t, mux, j, f, alice)
	if w, _ := j.do(t, mux, "GET", "/api/sso/providers", ""); w.Code != 403 {
		t.Fatalf("not an admin: %d", w.Code)
	}
	admins["alice@corp.example"] = true
	if w, out := j.do(t, mux, "GET", "/api/sso/providers", ""); w.Code != 403 || out["mfa"] != "enrol" {
		// An admin with no factor is held to setting one up, here too.
		t.Fatalf("an admin with no factor: %d %v", w.Code, out)
	}
	admins["alice@corp.example"] = false
	s.IsAdmin = func(User) bool { return true }
	if err := s.SetMFAPolicy(MFANone); err != nil {
		t.Fatal(err)
	}
	w, out := j.do(t, mux, "GET", "/api/sso/providers", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "s3cret") || out["available"] != true {
		t.Fatalf("listed: %d %s", w.Code, w.Body.String())
	}
	if w, _ = j.do(t, mux, "PUT", "/api/sso/providers/corp", `{"issuer":"https://idp.corp.example","clientId":"fox","domains":["corp.example"]}`); w.Code != 400 {
		t.Fatalf("no reason: %d", w.Code)
	}
	if w, _ = j.do(t, mux, "PUT", "/api/sso/providers/second", `{"issuer":"https://idp2.corp.example","clientId":"fox","domains":["corp.example"],"reason":"r"}`); w.Code != 400 {
		t.Fatalf("a new one with no secret: %d", w.Code)
	}
	if w, _ = j.do(t, mux, "PUT", "/api/sso/providers/second", `{"issuer":"https://idp2.corp.example","clientId":"fox","secret":"x","domains":["corp.example"],"reason":"r"}`); w.Code != 201 {
		t.Fatalf("added: %d %s", w.Code, w.Body.String())
	}
	if w, _ = j.do(t, mux, "DELETE", "/api/sso/providers/second", `{"reason":"r"}`); w.Code != 200 || audits(EvSSOProvider) != 2 {
		t.Fatalf("removed: %d %d", w.Code, audits(EvSSOProvider))
	}

	// Removed, the provider signs nobody in, and its joins go.
	if err := s.RemoveSSOProvider("corp"); err != nil {
		t.Fatal(err)
	}
	if w, _ := (jar{}).do(t, mux, "GET", "/auth/sso/corp", ""); !strings.HasSuffix(w.Header().Get("Location"), "?sso=unknown") {
		t.Fatalf("removed: %s", w.Header().Get("Location"))
	}
	var n int
	if _ = s.db.QueryRow(`SELECT COUNT(*) FROM oauth_identities WHERE provider = 'sso:corp'`).Scan(&n); n != 0 {
		t.Fatalf("joins left: %d", n)
	}
}
