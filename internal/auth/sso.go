// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// Single sign-on through the company's own identity provider (point 14.1):
// any OpenID Connect provider, by its issuer, client id and secret, limited
// to the company's email domains. Enterprise.
//
// Decided 30 Nov 2026: a sign-in through a provider signs in only an account
// an admin made; an account with the same email is joined when the email is
// in the provider's domains and the provider says it is verified; and the
// provider's own second factor is trusted when its token says one was used,
// so FoxByte does not ask for its own at sign-in (a step-up still does).
//
// The free half here keeps the providers, the sign-in's rules and the routes.
// The protocol (discovery, the code flow with PKCE, the ID token's signature)
// is the paid engine's, enterprise/sso, installed with SetOIDC.

const ssoSchema = `
CREATE TABLE IF NOT EXISTS sso_providers (
  name       TEXT PRIMARY KEY,
  label      TEXT NOT NULL,
  issuer     TEXT NOT NULL,
  client_id  TEXT NOT NULL,
  sealed     TEXT NOT NULL,
  domains    TEXT NOT NULL,
  trust_mfa  INTEGER NOT NULL DEFAULT 1,
  created    INTEGER NOT NULL,
  updated    INTEGER NOT NULL,
  updated_by TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS session_sso (
  token    TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  mfa      INTEGER NOT NULL DEFAULT 0,
  at       INTEGER NOT NULL
);
`

// SSOProvider is one identity provider, as an admin sees it: never its secret.
type SSOProvider struct {
	Name      string   `json:"name"`
	Label     string   `json:"label"`
	Issuer    string   `json:"issuer"`
	ClientID  string   `json:"clientId"`
	Domains   []string `json:"domains"`
	TrustMFA  bool     `json:"trustMfa"`
	HasSecret bool     `json:"hasSecret"`
	Redirect  string   `json:"redirect"`
	Created   int64    `json:"created"`
	Updated   int64    `json:"updated"`
	UpdatedBy string   `json:"updatedBy"`
}

// OIDCClient is what the engine needs to talk to a provider.
type OIDCClient struct {
	Issuer, ClientID, Secret, Redirect string
}

// SSOClaims is what a provider's ID token says about the person.
type SSOClaims struct {
	Subject       string
	Email         string
	EmailVerified bool
	// AMR is the token's authentication methods (RFC 8176), for whether a
	// second factor was used.
	AMR []string
	// Groups are the token's "groups" claim (point 14.3), nil when it has none.
	Groups []string
}

// OIDCEngine is the protocol, supplied by the paid edition.
type OIDCEngine interface {
	// Discover reads the issuer's configuration, so a provider is checked
	// when it is set rather than at someone's first sign-in.
	Discover(ctx context.Context, issuer string) error
	// AuthURL is where the browser goes to sign in.
	AuthURL(ctx context.Context, c OIDCClient, state, nonce, verifier string) (string, error)
	// Exchange turns the provider's code into verified claims: the ID token's
	// signature, issuer, audience, expiry and nonce all checked.
	Exchange(ctx context.Context, c OIDCClient, code, verifier, nonce string) (SSOClaims, error)
}

var (
	oidcMu     sync.RWMutex
	oidcEngine OIDCEngine
)

// SetOIDC installs the protocol engine (enterprise/sso does, at start).
func SetOIDC(e OIDCEngine) { oidcMu.Lock(); oidcEngine = e; oidcMu.Unlock() }

func oidc() OIDCEngine { oidcMu.RLock(); defer oidcMu.RUnlock(); return oidcEngine }

var (
	// ErrSSOLicence is SSO asked of an install without it.
	ErrSSOLicence = errors.New("single sign-on needs FoxByte's Enterprise licence (its sso feature)")
	// ErrSSOName is a provider name that cannot be part of an address.
	ErrSSOName = errors.New("a provider's name is 1 to 32 lowercase letters, digits or hyphens")
	// ErrSSOIssuer is an issuer that is not an https address, or http to this machine.
	ErrSSOIssuer = errors.New("the issuer is an https:// address (plain http only to this machine)")
	// ErrSSODomains is a provider with no company domain, or one that is not a domain.
	ErrSSODomains = errors.New("say which email domains the provider signs in, such as example.com")
	// ErrSSONoProvider is a provider that is not set up.
	ErrSSONoProvider = errors.New("no such sign-in provider")
	// ErrSSOSecret is a new provider with no client secret.
	ErrSSOSecret = errors.New("the provider's client secret is needed")
)

// The refusals a sign-in can end with. Each is a code the sign-in page reads.
var (
	errSSODomain     = errors.New("domain")
	errSSOUnverified = errors.New("unverified")
	errSSONoAccount  = errors.New("no-account")
)

var ssoName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
var ssoDomain = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$`)

// ssoOn says whether SSO may be used: the licence, and the engine compiled in.
func ssoOn() bool { return edition.Has(edition.SSO) && oidc() != nil }

// SSORedirect is the address a provider sends the browser back to, which the
// admin registers with the provider.
func (s *Store) SSORedirect(name string) string {
	return strings.TrimRight(s.cfg.PublicURL, "/") + "/auth/sso/" + name + "/callback"
}

// SSOProviders lists the providers, by name.
func (s *Store) SSOProviders() ([]SSOProvider, error) {
	out := []SSOProvider{}
	err := s.each(`SELECT name, label, issuer, client_id, sealed, domains, trust_mfa, created, updated, updated_by
		FROM sso_providers ORDER BY name`, nil, func(rows *sql.Rows) error {
		p, _, err := scanSSO(rows.Scan)
		if err == nil {
			p.Redirect = s.SSORedirect(p.Name)
			out = append(out, p)
		}
		return err
	})
	return out, err
}

// scanSSO reads a provider's row, and its sealed secret apart.
func scanSSO(scan func(...any) error) (SSOProvider, string, error) {
	var p SSOProvider
	var sealed, domains string
	var trust int
	if err := scan(&p.Name, &p.Label, &p.Issuer, &p.ClientID, &sealed, &domains, &trust, &p.Created, &p.Updated, &p.UpdatedBy); err != nil {
		return p, "", err
	}
	_ = json.Unmarshal([]byte(domains), &p.Domains)
	p.TrustMFA, p.HasSecret = trust == 1, sealed != ""
	return p, sealed, nil
}

// ssoProvider is one provider, and its client for the engine.
func (s *Store) ssoProvider(name string) (SSOProvider, OIDCClient, error) {
	p, sealed, err := scanSSO(s.db.QueryRow(`SELECT name, label, issuer, client_id, sealed, domains, trust_mfa, created, updated, updated_by
		FROM sso_providers WHERE name = ?`, name).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return p, OIDCClient{}, ErrSSONoProvider
	}
	if err != nil {
		return p, OIDCClient{}, err
	}
	sec, err := unseal(sealed)
	if err != nil {
		return p, OIDCClient{}, fmt.Errorf("the provider's secret cannot be read on this machine: %w", err)
	}
	p.Redirect = s.SSORedirect(p.Name)
	return p, OIDCClient{Issuer: p.Issuer, ClientID: p.ClientID, Secret: string(sec), Redirect: p.Redirect}, nil
}

// SSOProviderOf is one provider as an admin sees it.
func (s *Store) SSOProviderOf(name string) (SSOProvider, error) {
	p, _, err := s.ssoProvider(name)
	return p, err
}

// SSOSet is a provider as an admin sets it. An empty Secret keeps the one
// stored; an empty Label is the name.
type SSOSet struct {
	Name, Label, Issuer, ClientID, Secret string
	Domains                               []string
	TrustMFA                              bool
}

// normalSSO checks a provider and puts it in its stored form.
func normalSSO(p SSOSet) (SSOSet, error) {
	p.Name = strings.TrimSpace(p.Name)
	if !ssoName.MatchString(p.Name) {
		return p, ErrSSOName
	}
	p.Label = strings.TrimSpace(p.Label)
	if p.Label == "" {
		p.Label = p.Name
	}
	if len(p.Label) > 60 {
		return p, errors.New("the label is at most 60 characters")
	}
	p.Issuer = strings.TrimRight(strings.TrimSpace(p.Issuer), "/")
	u, err := url.Parse(p.Issuer)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return p, ErrSSOIssuer
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !loopbackHost(u.Hostname()) {
			return p, ErrSSOIssuer
		}
	default:
		return p, ErrSSOIssuer
	}
	p.ClientID = strings.TrimSpace(p.ClientID)
	if p.ClientID == "" {
		return p, errors.New("the provider's client id is needed")
	}
	seen := map[string]bool{}
	var ds []string
	for _, d := range p.Domains {
		d = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "@"))
		if d == "" || seen[d] {
			continue
		}
		if !ssoDomain.MatchString(d) {
			return p, fmt.Errorf("%q is not an email domain: %w", d, ErrSSODomains)
		}
		seen[d] = true
		ds = append(ds, d)
	}
	if len(ds) == 0 {
		return p, ErrSSODomains
	}
	sort.Strings(ds)
	p.Domains = ds
	return p, nil
}

func loopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// SetSSOProvider adds a provider or changes one, after the engine has read
// the issuer's configuration. It says whether it was new.
func (s *Store) SetSSOProvider(ctx context.Context, p SSOSet, actor string) (created bool, err error) {
	if !ssoOn() {
		return false, ErrSSOLicence
	}
	if p, err = normalSSO(p); err != nil {
		return false, err
	}
	var old string
	switch err := s.db.QueryRow(`SELECT sealed FROM sso_providers WHERE name = ?`, p.Name).Scan(&old); {
	case errors.Is(err, sql.ErrNoRows):
		created = true
	case err != nil:
		return false, err
	}
	if created && p.Secret == "" {
		return false, ErrSSOSecret
	}
	if err := oidc().Discover(ctx, p.Issuer); err != nil {
		return false, fmt.Errorf("the issuer's configuration could not be read (%s/.well-known/openid-configuration): %w", p.Issuer, err)
	}
	sealed := old
	if p.Secret != "" {
		if sealed, err = seal([]byte(p.Secret)); err != nil {
			return false, err
		}
	}
	ds, _ := json.Marshal(p.Domains)
	now := time.Now().Unix()
	trust := 0
	if p.TrustMFA {
		trust = 1
	}
	err = retryBusy(func() error {
		_, err := s.db.Exec(`INSERT INTO sso_providers (name, label, issuer, client_id, sealed, domains, trust_mfa, created, updated, updated_by)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(name) DO UPDATE SET label = excluded.label, issuer = excluded.issuer, client_id = excluded.client_id,
			  sealed = excluded.sealed, domains = excluded.domains, trust_mfa = excluded.trust_mfa,
			  updated = excluded.updated, updated_by = excluded.updated_by`,
			p.Name, p.Label, p.Issuer, p.ClientID, sealed, string(ds), trust, now, now, actor)
		return err
	})
	return created, err
}

// RemoveSSOProvider takes a provider away. Its accounts stay, and sign in by
// password or another provider; the joins to it go.
func (s *Store) RemoveSSOProvider(name string) error {
	var n int64
	err := retryBusy(func() error {
		res, err := s.db.Exec(`DELETE FROM sso_providers WHERE name = ?`, name)
		if err != nil {
			return err
		}
		n, _ = res.RowsAffected()
		_, err = s.db.Exec(`DELETE FROM oauth_identities WHERE provider = ?`, ssoKind(name))
		return err
	})
	if err == nil && n == 0 {
		return ErrSSONoProvider
	}
	return err
}

// ssoKind is how a provider's joins are kept beside GitHub's and Google's.
func ssoKind(name string) string { return "sso:" + name }

// emailDomain is the part of an address after its @.
func emailDomain(email string) string {
	_, d, _ := strings.Cut(email, "@")
	return strings.ToLower(d)
}

func inDomains(email string, ds []string) bool {
	d := emailDomain(email)
	for _, x := range ds {
		if d == x {
			return true
		}
	}
	return false
}

// amrHasSecondFactor reads RFC 8176's methods: "mfa", or methods of two
// kinds (something known, held, or of the person).
func amrHasSecondFactor(amr []string) bool {
	kinds := map[string]bool{}
	for _, m := range amr {
		switch strings.ToLower(m) {
		case "mfa":
			return true
		case "pwd", "pin", "kba":
			kinds["know"] = true
		case "otp", "hwk", "swk", "sms", "tel", "sc":
			kinds["have"] = true
		case "fpt", "face", "iris", "retina", "vbm", "user":
			kinds["are"] = true
		}
	}
	return len(kinds) >= 2
}

// ssoAccount finds the account a provider's sign-in is for, by the rules
// decided: a known join; else, only for an email in the provider's domains
// that the provider has verified, the account an admin made with it, joined
// now. Never a new account.
func (s *Store) ssoAccount(p SSOProvider, c SSOClaims, ip string) (User, bool, error) {
	email := strings.ToLower(strings.TrimSpace(c.Email))
	var uid int64
	if err := s.db.QueryRow(`SELECT user_id FROM oauth_identities WHERE provider = ? AND subject = ?`, ssoKind(p.Name), c.Subject).Scan(&uid); err == nil {
		u, err := s.userByID(uid)
		if err != nil {
			return User{}, false, errSSONoAccount
		}
		// The domains are the admin's to narrow: a join made under the old
		// ones is not a way past the new.
		if !inDomains(u.Email, p.Domains) {
			return User{}, false, errSSODomain
		}
		return u, false, nil
	}
	if email == "" || !inDomains(email, p.Domains) {
		return User{}, false, errSSODomain
	}
	if !c.EmailVerified {
		return User{}, false, errSSOUnverified
	}
	u, ok, err := s.linkOAuth(ssoKind(p.Name), c.Subject, email, ip)
	if err != nil {
		return User{}, false, err
	}
	if !ok {
		return User{}, false, errSSONoAccount
	}
	return u, true, nil
}

// ---- the sign-in's round trip -------------------------------------------------------------

// ssoFlight is a sign-in sent to a provider and not yet back.
type ssoFlight struct {
	provider, nonce, verifier string
	at                        time.Time
}

var (
	flightsMu sync.Mutex
	flights   = map[string]ssoFlight{}
)

const ssoFlightTTL = 10 * time.Minute

func keepFlight(state string, f ssoFlight) {
	flightsMu.Lock()
	defer flightsMu.Unlock()
	for k, v := range flights {
		if mfaNow().Sub(v.at) > ssoFlightTTL {
			delete(flights, k)
		}
	}
	flights[state] = f
}

// takeFlight is used once, whatever happens next.
func takeFlight(state string) (ssoFlight, bool) {
	flightsMu.Lock()
	defer flightsMu.Unlock()
	f, ok := flights[state]
	delete(flights, state)
	return f, ok && mfaNow().Sub(f.at) <= ssoFlightTTL
}

// sessionSSO records the provider a session came through, and whether the
// provider's second factor was given.
func (s *Store) sessionSSO(tok, provider string, mfa bool) {
	m := 0
	if mfa {
		m = 1
	}
	_ = retryBusy(func() error {
		_, err := s.db.Exec(`INSERT INTO session_sso (token, provider, mfa, at) VALUES (?, ?, ?, ?)
			ON CONFLICT(token) DO UPDATE SET provider = excluded.provider, mfa = excluded.mfa, at = excluded.at`,
			hashKey(tok), provider, m, time.Now().Unix())
		return err
	})
}

// providerMFA says whether a session's sign-in gave the provider's second factor.
func (s *Store) providerMFA(tok string) bool {
	var m int
	return tok != "" && s.db.QueryRow(`SELECT mfa FROM session_sso WHERE token = ?`, hashKey(tok)).Scan(&m) == nil && m == 1
}
