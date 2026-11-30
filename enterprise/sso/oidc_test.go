//go:build enterprise

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

package sso

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/thefoxbyte/foxbyte/internal/auth"
)

// idp is a provider of the test's own: discovery, keys, and a token
// endpoint that checks PKCE and signs what the test says.
type idp struct {
	srv       *httptest.Server
	key       *rsa.PrivateKey
	signWith  *rsa.PrivateKey
	challenge string
	claims    map[string]any
	methods   []string
}

func newIDP(t *testing.T) *idp {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &idp{key: k, signWith: k, methods: []string{"S256"}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": p.srv.URL, "authorization_endpoint": p.srv.URL + "/auth", "token_endpoint": p.srv.URL + "/token",
			"jwks_uri": p.srv.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"},
			"code_challenge_methods_supported": p.methods,
		})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &p.key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		id, secret, _ := r.BasicAuth()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if r.Form.Get("code") != "good" || id != "fox" || secret != "s3cret" ||
			base64.RawURLEncoding.EncodeToString(sum[:]) != p.challenge {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: p.signWith, KeyID: "k1"}},
			(&jose.SignerOptions{}).WithType("JWT"))
		if err != nil {
			t.Error(err)
			return
		}
		body, _ := json.Marshal(p.claims)
		jws, err := sig.Sign(body)
		if err != nil {
			t.Error(err)
			return
		}
		raw, _ := jws.CompactSerialize()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 300, "id_token": raw})
	})
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

func TestTheCodeFlowChecksTheProvidersToken(t *testing.T) {
	p := newIDP(t)
	e := newEngine()
	ctx := context.Background()
	if err := e.Discover(ctx, p.srv.URL); err != nil {
		t.Fatalf("discover: %v", err)
	}
	c := auth.OIDCClient{Issuer: p.srv.URL, ClientID: "fox", Secret: "s3cret", Redirect: "https://fox.example/auth/sso/corp/callback"}
	start := func() (verifier string) {
		verifier = strings.Repeat("v", 50)
		u, err := e.AuthURL(ctx, c, "st", "n-1", verifier)
		if err != nil {
			t.Fatal(err)
		}
		q, _ := url.Parse(u)
		if q.Query().Get("code_challenge_method") != "S256" || q.Query().Get("nonce") != "n-1" || q.Query().Get("redirect_uri") != c.Redirect ||
			!strings.Contains(q.Query().Get("scope"), "openid") {
			t.Fatalf("the sign-in address: %s", u)
		}
		p.challenge = q.Query().Get("code_challenge")
		return verifier
	}
	good := func() map[string]any {
		return map[string]any{"iss": p.srv.URL, "aud": "fox", "sub": "a-1", "nonce": "n-1", "exp": time.Now().Add(5 * time.Minute).Unix(),
			"iat": time.Now().Unix(), "email": "alice@corp.example", "email_verified": true, "amr": []string{"pwd", "otp"}}
	}

	v := start()
	p.claims = good()
	got, err := e.Exchange(ctx, c, "good", v, "n-1")
	if err != nil || got.Subject != "a-1" || got.Email != "alice@corp.example" || !got.EmailVerified || len(got.AMR) != 2 {
		t.Fatalf("a good sign-in: %v %+v", err, got)
	}
	// Microsoft Entra ID: no email_verified, its xms_edov instead; some send a string.
	for _, cl := range []map[string]any{{"email_verified": "true"}, {"xms_edov": true}} {
		v = start()
		p.claims = good()
		delete(p.claims, "email_verified")
		for k, x := range cl {
			p.claims[k] = x
		}
		if got, err = e.Exchange(ctx, c, "good", v, "n-1"); err != nil || !got.EmailVerified {
			t.Fatalf("verified as %v: %v %+v", cl, err, got)
		}
	}
	v = start()
	p.claims = good()
	delete(p.claims, "email_verified")
	if got, _ = e.Exchange(ctx, c, "good", v, "n-1"); got.EmailVerified {
		t.Fatal("an email the provider did not verify read as verified")
	}

	for _, bad := range []struct {
		what string
		edit func(map[string]any) (code, verifier, nonce string)
	}{
		{"another sign-in's nonce", func(m map[string]any) (string, string, string) { m["nonce"] = "n-2"; return "good", "", "n-1" }},
		{"another client's token", func(m map[string]any) (string, string, string) { m["aud"] = "other"; return "good", "", "n-1" }},
		{"an expired token", func(m map[string]any) (string, string, string) {
			m["exp"] = time.Now().Add(-time.Hour).Unix()
			return "good", "", "n-1"
		}},
		{"another issuer", func(m map[string]any) (string, string, string) {
			m["iss"] = "https://evil.example"
			return "good", "", "n-1"
		}},
		{"the wrong verifier (PKCE)", func(m map[string]any) (string, string, string) { return "good", strings.Repeat("w", 50), "n-1" }},
		{"a code the provider did not give", func(m map[string]any) (string, string, string) { return "bad", "", "n-1" }},
	} {
		v = start()
		p.claims = good()
		code, verifier, nonce := bad.edit(p.claims)
		if verifier == "" {
			verifier = v
		}
		if _, err := e.Exchange(ctx, c, code, verifier, nonce); err == nil {
			t.Errorf("%s was accepted", bad.what)
		}
	}
	// Signed with a key the provider does not publish.
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	p.signWith = other
	v = start()
	p.claims = good()
	if _, err := e.Exchange(ctx, c, "good", v, "n-1"); err == nil {
		t.Error("a token signed with another key was accepted")
	}

	// A provider that offers PKCE only as plain is refused when it is set.
	p.methods = []string{"plain"}
	if err := e.Discover(ctx, p.srv.URL); err == nil {
		t.Error("a provider without S256 was accepted")
	}
}
