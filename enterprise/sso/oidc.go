//go:build enterprise

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

package sso

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/brand"
)

func init() { auth.SetOIDC(newEngine()) }

// providerTTL is how long an issuer's configuration is kept before it is
// read again. Its keys are fetched again by go-oidc whenever a token names
// one it does not have, so a rotation needs no wait.
const providerTTL = time.Hour

type engine struct {
	mu     sync.Mutex
	cached map[string]cachedProvider
	client *http.Client
}

type cachedProvider struct {
	p  *oidc.Provider
	at time.Time
}

func newEngine() *engine {
	return &engine{cached: map[string]cachedProvider{}, client: httpClient()}
}

// httpClient talks to providers. An on-prem provider often has a certificate
// from the company's own authority: FOX_SSO_CA_FILE adds it (PEM) to the
// machine's.
func httpClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if f := brand.Getenv("SSO_CA_FILE"); f != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if pem, err := os.ReadFile(f); err == nil && pool.AppendCertsFromPEM(pem) {
			tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		} else {
			fmt.Fprintf(os.Stderr, "sso: %s holds no certificate this can read; using the machine's authorities only\n", f)
		}
	}
	return &http.Client{Transport: tr, Timeout: 15 * time.Second}
}

// background carries the client, and outlives the request that first asked:
// the provider keeps it to fetch keys later.
func (e *engine) background() context.Context {
	return oidc.ClientContext(context.Background(), e.client)
}

func (e *engine) provider(issuer string, fresh bool) (*oidc.Provider, error) {
	e.mu.Lock()
	c, ok := e.cached[issuer]
	e.mu.Unlock()
	if ok && !fresh && time.Since(c.at) < providerTTL {
		return c.p, nil
	}
	p, err := oidc.NewProvider(e.background(), issuer)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	e.cached[issuer] = cachedProvider{p: p, at: time.Now()}
	e.mu.Unlock()
	return p, nil
}

func (e *engine) Discover(ctx context.Context, issuer string) error {
	p, err := e.provider(issuer, true)
	if err != nil {
		return err
	}
	var meta struct {
		Methods []string `json:"code_challenge_methods_supported"`
	}
	_ = p.Claims(&meta)
	// Every provider in the plan supports PKCE with S256; one that says it
	// does not is still tried, as a provider that omits the list may.
	for _, m := range meta.Methods {
		if m == "S256" {
			return nil
		}
	}
	if len(meta.Methods) > 0 {
		return errors.New("the provider does not offer PKCE with S256")
	}
	return nil
}

func (e *engine) config(p *oidc.Provider, c auth.OIDCClient) *oauth2.Config {
	return &oauth2.Config{ClientID: c.ClientID, ClientSecret: c.Secret, Endpoint: p.Endpoint(), RedirectURL: c.Redirect,
		Scopes: []string{oidc.ScopeOpenID, "email", "profile"}}
}

func (e *engine) AuthURL(_ context.Context, c auth.OIDCClient, state, nonce, verifier string) (string, error) {
	p, err := e.provider(c.Issuer, false)
	if err != nil {
		return "", err
	}
	return e.config(p, c).AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), nil
}

func (e *engine) Exchange(ctx context.Context, c auth.OIDCClient, code, verifier, nonce string) (auth.SSOClaims, error) {
	if code == "" {
		return auth.SSOClaims{}, errors.New("the provider sent no code")
	}
	p, err := e.provider(c.Issuer, false)
	if err != nil {
		return auth.SSOClaims{}, err
	}
	ctx = oidc.ClientContext(ctx, e.client)
	tok, err := e.config(p, c).Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return auth.SSOClaims{}, fmt.Errorf("the code was not accepted: %w", err)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return auth.SSOClaims{}, errors.New("the provider sent no ID token")
	}
	idt, err := p.Verifier(&oidc.Config{ClientID: c.ClientID}).Verify(ctx, raw)
	if err != nil {
		return auth.SSOClaims{}, fmt.Errorf("the ID token is not one to trust: %w", err)
	}
	if idt.Nonce != nonce {
		return auth.SSOClaims{}, errors.New("the ID token is not for this sign-in (nonce)")
	}
	var cl struct {
		Email    string   `json:"email"`
		Verified any      `json:"email_verified"`
		EDOV     any      `json:"xms_edov"`
		AMR      []string `json:"amr"`
		Groups   any      `json:"groups"`
	}
	if err := idt.Claims(&cl); err != nil {
		return auth.SSOClaims{}, err
	}
	return auth.SSOClaims{Subject: idt.Subject, Email: cl.Email, EmailVerified: truthy(cl.Verified) || truthy(cl.EDOV), AMR: cl.AMR,
		Groups: groupNames(cl.Groups)}, nil
}

// truthy reads a claim some providers send as a boolean and some as a
// string. Microsoft Entra ID sends no email_verified; its optional claim
// xms_edov says the email's domain is the tenant's verified one.
func truthy(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return strings.EqualFold(x, "true") || x == "1"
	case float64:
		return x == 1
	}
	return false
}

// groupNames reads a groups claim: a list of names (or ids), or one name.
func groupNames(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}
