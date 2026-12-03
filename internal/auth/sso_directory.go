// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// Single sign-on's groups, enforcement and directory (points 14.3 and 14.4).
// Enterprise, like 14.1.
//
// Decided 30 Nov 2026:
//   - the provider's groups (an OIDC "groups" claim) or the directory's give
//     admin and vault grants, looked at again at every sign-in (and at each
//     sweep), and taken back when the group goes. Only what a group gave is
//     taken back: a grant made by hand stays.
//   - SSO enforced for an email domain refuses every other way in for its
//     accounts, admins too; the operator on the machine turns it off.
//   - where an LDAP / Active Directory is set up, an hourly sweep finds the
//     people it says are disabled or gone and takes their sessions, keys and
//     group grants; where it is not, an SSO account's keys stop once it has
//     not signed in through its provider for 30 days (FOX_SSO_KEY_DAYS).
//   - the directory is read with a service account for groups and leavers
//     only: FoxByte never takes a directory password.

const ssoDirectorySchema = `
CREATE TABLE IF NOT EXISTS sso_group_maps (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  source     TEXT NOT NULL,
  grp        TEXT NOT NULL COLLATE NOCASE,
  grant_kind TEXT NOT NULL,
  vault_kind TEXT NOT NULL DEFAULT '',
  created    INTEGER NOT NULL,
  created_by TEXT NOT NULL DEFAULT '',
  UNIQUE (source, grp, grant_kind, vault_kind)
);
CREATE TABLE IF NOT EXISTS sso_group_grants (
  user_id    INTEGER NOT NULL,
  source     TEXT NOT NULL,
  grant_kind TEXT NOT NULL,
  vault_kind TEXT NOT NULL DEFAULT '',
  grp        TEXT NOT NULL,
  already    INTEGER NOT NULL DEFAULT 0,
  vault_id   INTEGER NOT NULL DEFAULT 0,
  at         INTEGER NOT NULL,
  PRIMARY KEY (user_id, source, grant_kind, vault_kind)
);
CREATE TABLE IF NOT EXISTS sso_enforced (
  domain   TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  at       INTEGER NOT NULL,
  by       TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS sso_seen (
  user_id  INTEGER PRIMARY KEY,
  provider TEXT NOT NULL,
  at       INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sso_leavers (
  user_id INTEGER PRIMARY KEY,
  why     TEXT NOT NULL,
  at      INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sso_directory_seen (
  user_id INTEGER PRIMARY KEY,
  at      INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sso_ldap (
  id              INTEGER PRIMARY KEY CHECK (id = 1),
  url             TEXT NOT NULL,
  start_tls       INTEGER NOT NULL DEFAULT 0,
  bind_dn         TEXT NOT NULL,
  sealed          TEXT NOT NULL,
  base            TEXT NOT NULL,
  user_filter     TEXT NOT NULL,
  disabled_filter TEXT NOT NULL DEFAULT '',
  group_base      TEXT NOT NULL DEFAULT '',
  domains         TEXT NOT NULL,
  updated         INTEGER NOT NULL,
  updated_by      TEXT NOT NULL DEFAULT '',
  last_sweep      INTEGER NOT NULL DEFAULT 0,
  last_result     TEXT NOT NULL DEFAULT ''
);
`

// The grants a group can give.
const (
	GroupAdmin           = "admin"
	GroupVaultUse        = "vault-use"
	GroupVaultDetokenise = "vault-detokenise"
)

// LDAPSource is the directory, as a group map's source.
const LDAPSource = "ldap"

// GroupMap gives a grant to the members of a group, from a provider or the
// directory.
type GroupMap struct {
	ID        int64  `json:"id"`
	Source    string `json:"source"`
	Group     string `json:"group"`
	Grant     string `json:"grant"`
	VaultKind string `json:"vaultKind,omitempty"`
	Created   int64  `json:"created"`
	CreatedBy string `json:"createdBy"`
}

// Enforced is an email domain whose accounts sign in only through a provider.
type Enforced struct {
	Domain   string `json:"domain"`
	Provider string `json:"provider"`
	At       int64  `json:"at"`
	By       string `json:"by"`
}

// LDAPConfig is the directory, as the engine needs it (with its password).
type LDAPConfig struct {
	URL, BindDN, Password, Base, UserFilter, DisabledFilter, GroupBase string
	StartTLS                                                           bool
}

// LDAPSettings is the directory as an admin sees it: never its password.
type LDAPSettings struct {
	URL            string   `json:"url"`
	StartTLS       bool     `json:"startTls"`
	BindDN         string   `json:"bindDn"`
	Base           string   `json:"base"`
	UserFilter     string   `json:"userFilter"`
	DisabledFilter string   `json:"disabledFilter"`
	GroupBase      string   `json:"groupBase"`
	Domains        []string `json:"domains"`
	Updated        int64    `json:"updated"`
	UpdatedBy      string   `json:"updatedBy"`
	LastSweep      int64    `json:"lastSweep"`
	LastResult     string   `json:"lastResult"`
}

// LDAPPerson is what the directory says of one email.
type LDAPPerson struct {
	Found    bool
	Disabled bool
	DN       string
	Groups   []string
}

// LDAPEngine reads the directory; supplied by the paid edition.
type LDAPEngine interface {
	// Check binds with the service account and reads the base.
	Check(ctx context.Context, c LDAPConfig) error
	// Lookup finds the person with this email, whether the directory says
	// they are disabled, and their groups' names.
	Lookup(ctx context.Context, c LDAPConfig, email string) (LDAPPerson, error)
}

var (
	ldapMu     sync.RWMutex
	ldapEngine LDAPEngine
)

// SetLDAP installs the directory engine (enterprise/sso does, at start).
func SetLDAP(e LDAPEngine) { ldapMu.Lock(); ldapEngine = e; ldapMu.Unlock() }

func ldapEng() LDAPEngine { ldapMu.RLock(); defer ldapMu.RUnlock(); return ldapEngine }

var (
	ErrGroupGrant  = errors.New("a group gives admin, vault-use:<kind> or vault-detokenise:<kind>")
	ErrGroupSource = errors.New("a group's source is a sign-in provider's name, or ldap")
	ErrNoGroupMap  = errors.New("no such group mapping")
	ErrEnforce     = errors.New("a domain is enforced only through a provider that signs it in")
	ErrNotEnforced = errors.New("that domain is not enforced")
	ErrLDAPURL     = errors.New("the directory is an ldaps:// address, or ldap:// with --start-tls (plain ldap:// only to this machine)")
	ErrNoLDAP      = errors.New("no directory is set up")
	ErrEnforced    = errors.New("this email's domain signs in only through its company provider")
	ErrLeaver      = errors.New("the company directory says this account has left; an admin can look at the security log")
)

// ParseGroupGrant reads "admin", "vault-use:<kind>" or "vault-detokenise:<kind>".
func ParseGroupGrant(s string) (grant, kind string, err error) {
	g, k, _ := strings.Cut(strings.TrimSpace(s), ":")
	switch g {
	case GroupAdmin:
		if k != "" {
			return "", "", ErrGroupGrant
		}
		return g, "", nil
	case GroupVaultUse, GroupVaultDetokenise:
		if k == "" {
			return "", "", ErrGroupGrant
		}
		return g, k, nil
	}
	return "", "", ErrGroupGrant
}

// ---- group maps -------------------------------------------------------------------------

// AddGroupMap gives a grant to a group's members, from the next sign-in or sweep.
func (s *Store) AddGroupMap(source, group, grant, vaultKind, by string) (GroupMap, error) {
	if !ssoOn() {
		return GroupMap{}, ErrSSOLicence
	}
	source, group = strings.TrimSpace(source), strings.TrimSpace(group)
	if group == "" {
		return GroupMap{}, errors.New("name the group")
	}
	if source != LDAPSource {
		if _, err := s.SSOProviderOf(source); err != nil {
			return GroupMap{}, ErrGroupSource
		}
	}
	if grant == GroupAdmin {
		vaultKind = ""
	} else if grant != GroupVaultUse && grant != GroupVaultDetokenise || vaultKind == "" {
		return GroupMap{}, ErrGroupGrant
	}
	var id int64
	err := retryBusy(func() error {
		res, err := s.db.Exec(`INSERT INTO sso_group_maps (source, grp, grant_kind, vault_kind, created, created_by) VALUES (?, ?, ?, ?, ?, ?)`,
			source, group, grant, vaultKind, time.Now().Unix(), by)
		if err != nil {
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return GroupMap{}, errors.New("that group already gives that grant")
	}
	if err != nil {
		return GroupMap{}, err
	}
	return s.groupMap(id)
}

func (s *Store) groupMap(id int64) (GroupMap, error) {
	var m GroupMap
	err := s.db.QueryRow(`SELECT id, source, grp, grant_kind, vault_kind, created, created_by FROM sso_group_maps WHERE id = ?`, id).
		Scan(&m.ID, &m.Source, &m.Group, &m.Grant, &m.VaultKind, &m.Created, &m.CreatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return m, ErrNoGroupMap
	}
	return m, err
}

// GroupMaps lists the mappings.
func (s *Store) GroupMaps() ([]GroupMap, error) {
	out := []GroupMap{}
	err := s.each(`SELECT id, source, grp, grant_kind, vault_kind, created, created_by FROM sso_group_maps ORDER BY source, grp, id`, nil,
		func(r *sql.Rows) error {
			var m GroupMap
			if err := r.Scan(&m.ID, &m.Source, &m.Group, &m.Grant, &m.VaultKind, &m.Created, &m.CreatedBy); err != nil {
				return err
			}
			out = append(out, m)
			return nil
		})
	return out, err
}

// RemoveGroupMap stops a group giving a grant. What it gave is taken back at
// each member's next sign-in or sweep.
func (s *Store) RemoveGroupMap(id int64) (GroupMap, error) {
	m, err := s.groupMap(id)
	if err != nil {
		return m, err
	}
	err = retryBusy(func() error {
		_, err := s.db.Exec(`DELETE FROM sso_group_maps WHERE id = ?`, id)
		return err
	})
	return m, err
}

type grantKey struct{ grant, kind string }

// SyncGroups gives an account what its groups from one source give, and takes
// back what that source's groups gave and no longer do. It says what changed.
func (s *Store) SyncGroups(u User, source string, groups []string, ip string) ([]string, error) {
	in := map[string]bool{}
	for _, g := range groups {
		in[strings.ToLower(strings.TrimSpace(g))] = true
	}
	want := map[grantKey]string{} // the grant, and a group that gives it
	maps, err := s.GroupMaps()
	if err != nil {
		return nil, err
	}
	for _, m := range maps {
		if m.Source == source && in[strings.ToLower(m.Group)] {
			want[grantKey{m.Grant, m.VaultKind}] = m.Group
		}
	}
	type given struct {
		grp     string
		already bool
		vaultID int64
	}
	have := map[grantKey]given{}
	if err := s.each(`SELECT grant_kind, vault_kind, grp, already, vault_id FROM sso_group_grants WHERE user_id = ? AND source = ?`,
		[]any{u.ID, source}, func(r *sql.Rows) error {
			var k grantKey
			var g given
			var a int
			if err := r.Scan(&k.grant, &k.kind, &g.grp, &a, &g.vaultID); err != nil {
				return err
			}
			g.already = a == 1
			have[k] = g
			return nil
		}); err != nil {
		return nil, err
	}
	var changes []string
	via := func(grp string) string { return "group " + grp + " (" + sourceWords(source) + ")" }
	for k, grp := range want {
		if _, ok := have[k]; ok {
			continue
		}
		already, vaultID := false, int64(0)
		// Another source's group gave it already: it is a group's grant,
		// shared, and goes when the last group giving it goes.
		var shared int64 = -1
		_ = s.db.QueryRow(`SELECT vault_id FROM sso_group_grants WHERE user_id = ? AND grant_kind = ? AND vault_kind = ? AND already = 0 LIMIT 1`,
			u.ID, k.grant, k.kind).Scan(&shared)
		switch {
		case shared >= 0:
			vaultID = shared
		case k.grant == GroupAdmin:
			if s.SetAdmin == nil {
				return changes, errors.New("this process cannot give the admin grant")
			}
			was, err := s.SetAdmin(u.Email, true)
			if err != nil {
				return changes, err
			}
			if was {
				already = true
				break
			}
			s.Audit(EvAdminGranted, "sso", u.Email, ip, "by "+via(grp))
			changes = append(changes, "admin, by "+via(grp))
		default:
			perm := VaultUse
			if k.grant == GroupVaultDetokenise {
				perm = VaultDetokenise
			}
			if g, err := s.HeldVaultGrant(u.Email, k.kind, perm); err == nil && g.ID != 0 {
				already = true
				break
			}
			g, err := s.GrantVault(u.Email, k.kind, perm, 0, nil, "sso: "+via(grp))
			if err != nil {
				return changes, err
			}
			vaultID = g.ID
			s.Audit(EvVaultGrant, "sso", u.Email, ip, fmt.Sprintf("granted %s on %s by %s", perm, k.kind, via(grp)))
			changes = append(changes, fmt.Sprintf("vault %s on %s, by %s", perm, k.kind, via(grp)))
		}
		a := 0
		if already {
			a = 1
		}
		if err := retryBusy(func() error {
			_, err := s.db.Exec(`INSERT INTO sso_group_grants (user_id, source, grant_kind, vault_kind, grp, already, vault_id, at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT DO NOTHING`, u.ID, source, k.grant, k.kind, grp, a, vaultID, time.Now().Unix())
			return err
		}); err != nil {
			return changes, err
		}
	}
	for k, g := range have {
		if _, ok := want[k]; ok {
			continue
		}
		if err := s.takeBack(u, source, k, g.grp, g.already, g.vaultID, ip, "no longer in "+via(g.grp)); err != nil {
			return changes, err
		}
		if !g.already {
			changes = append(changes, "took back "+grantWords(k)+": no longer in "+via(g.grp))
		}
	}
	sort.Strings(changes)
	return changes, nil
}

func grantWords(k grantKey) string {
	switch k.grant {
	case GroupAdmin:
		return "admin"
	case GroupVaultUse:
		return "vault use on " + k.kind
	}
	return "vault detokenise on " + k.kind
}

func sourceWords(source string) string {
	if source == LDAPSource {
		return "the directory"
	}
	return "provider " + source
}

// takeBack removes one group-given grant's record, and the grant itself if a
// group gave it and no other source's group still does.
func (s *Store) takeBack(u User, source string, k grantKey, grp string, already bool, vaultID int64, ip, why string) error {
	if err := retryBusy(func() error {
		_, err := s.db.Exec(`DELETE FROM sso_group_grants WHERE user_id = ? AND source = ? AND grant_kind = ? AND vault_kind = ?`, u.ID, source, k.grant, k.kind)
		return err
	}); err != nil {
		return err
	}
	if already {
		return nil
	}
	var others int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM sso_group_grants WHERE user_id = ? AND grant_kind = ? AND vault_kind = ? AND already = 0`,
		u.ID, k.grant, k.kind).Scan(&others)
	if others > 0 {
		return nil
	}
	switch k.grant {
	case GroupAdmin:
		if s.SetAdmin == nil {
			return errors.New("this process cannot take the admin grant back")
		}
		if _, err := s.SetAdmin(u.Email, false); err != nil {
			return err
		}
		s.Audit(EvAdminRevoked, "sso", u.Email, ip, why)
	default:
		if vaultID != 0 {
			if g, err := s.VaultGrantByID(vaultID); err == nil && g.Active(time.Now()) {
				if _, err := s.RevokeVaultGrant(vaultID, "sso"); err != nil {
					return err
				}
				s.Audit(EvVaultGrant, "sso", u.Email, ip, fmt.Sprintf("revoked %s: %s", grantWords(k), why))
			}
		}
	}
	return nil
}

// takeBackAll takes back every grant a group gave the account, from every source.
func (s *Store) takeBackAll(u User, ip, why string) error {
	type row struct {
		source, grp string
		k           grantKey
		already     bool
		vaultID     int64
	}
	var rows []row
	if err := s.each(`SELECT source, grant_kind, vault_kind, grp, already, vault_id FROM sso_group_grants WHERE user_id = ?`, []any{u.ID},
		func(r *sql.Rows) error {
			var x row
			var a int
			if err := r.Scan(&x.source, &x.k.grant, &x.k.kind, &x.grp, &a, &x.vaultID); err != nil {
				return err
			}
			x.already = a == 1
			rows = append(rows, x)
			return nil
		}); err != nil {
		return err
	}
	for _, x := range rows {
		if err := s.takeBack(u, x.source, x.k, x.grp, x.already, x.vaultID, ip, why); err != nil {
			return err
		}
	}
	return nil
}

// GroupGrantsOf is what groups gave an account, in words, for the access review.
func (s *Store) GroupGrantsOf(userID int64) []string {
	var out []string
	_ = s.each(`SELECT source, grant_kind, vault_kind, grp FROM sso_group_grants WHERE user_id = ? AND already = 0 ORDER BY grant_kind, vault_kind`,
		[]any{userID}, func(r *sql.Rows) error {
			var source, grp string
			var k grantKey
			if err := r.Scan(&source, &k.grant, &k.kind, &grp); err != nil {
				return err
			}
			out = append(out, grantWords(k)+" (group "+grp+", "+sourceWords(source)+")")
			return nil
		})
	return out
}

// ---- enforcement ------------------------------------------------------------------------

// Enforce makes a domain's accounts sign in only through a provider that
// signs that domain in.
func (s *Store) Enforce(domain, provider, by string) error {
	if !ssoOn() {
		return ErrSSOLicence
	}
	domain = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(domain), "@"))
	p, err := s.SSOProviderOf(provider)
	if err != nil {
		return ErrSSONoProvider
	}
	found := false
	for _, d := range p.Domains {
		found = found || d == domain
	}
	if !found {
		return ErrEnforce
	}
	return retryBusy(func() error {
		_, err := s.db.Exec(`INSERT INTO sso_enforced (domain, provider, at, by) VALUES (?, ?, ?, ?)
			ON CONFLICT(domain) DO UPDATE SET provider = excluded.provider, at = excluded.at, by = excluded.by`,
			domain, provider, time.Now().Unix(), by)
		return err
	})
}

// Unenforce lets a domain's accounts sign in other ways again. It needs no
// licence: it is the way back in when the provider is down.
func (s *Store) Unenforce(domain string) error {
	domain = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(domain), "@"))
	var n int64
	err := retryBusy(func() error {
		res, err := s.db.Exec(`DELETE FROM sso_enforced WHERE domain = ?`, domain)
		if err == nil {
			n, _ = res.RowsAffected()
		}
		return err
	})
	if err == nil && n == 0 {
		return ErrNotEnforced
	}
	return err
}

// EnforcedDomains lists them.
func (s *Store) EnforcedDomains() ([]Enforced, error) {
	out := []Enforced{}
	err := s.each(`SELECT domain, provider, at, by FROM sso_enforced ORDER BY domain`, nil, func(r *sql.Rows) error {
		var e Enforced
		if err := r.Scan(&e.Domain, &e.Provider, &e.At, &e.By); err != nil {
			return err
		}
		out = append(out, e)
		return nil
	})
	return out, err
}

// enforcedFor says which provider an email must sign in through, or "".
// Without the licence nothing is enforced: SSO itself is off then.
func (s *Store) enforcedFor(email string) string {
	if !ssoOn() {
		return ""
	}
	var p string
	_ = s.db.QueryRow(`SELECT provider FROM sso_enforced WHERE domain = ?`, emailDomain(strings.ToLower(email))).Scan(&p)
	return p
}

// ---- the directory ----------------------------------------------------------------------

// LDAPSet is the directory as an admin sets it. An empty Password keeps the
// one stored.
type LDAPSet struct {
	URL, BindDN, Password, Base, UserFilter, DisabledFilter, GroupBase string
	StartTLS                                                           bool
	Domains                                                            []string
}

func normalLDAP(c LDAPSet) (LDAPSet, error) {
	c.URL = strings.TrimSpace(c.URL)
	u, err := url.Parse(c.URL)
	if err != nil || u.Host == "" {
		return c, ErrLDAPURL
	}
	switch u.Scheme {
	case "ldaps":
		c.StartTLS = false
	case "ldap":
		if !c.StartTLS && !loopbackHost(u.Hostname()) {
			return c, ErrLDAPURL
		}
	default:
		return c, ErrLDAPURL
	}
	c.BindDN, c.Base = strings.TrimSpace(c.BindDN), strings.TrimSpace(c.Base)
	if c.BindDN == "" || c.Base == "" {
		return c, errors.New("the directory needs its service account's DN and the base to read under")
	}
	c.UserFilter = strings.TrimSpace(c.UserFilter)
	if c.UserFilter == "" {
		c.UserFilter = "(mail={email})"
	}
	if !strings.Contains(c.UserFilter, "{email}") {
		return c, errors.New("the user filter names the email as {email}, such as (mail={email})")
	}
	ds, err := normalSSO(SSOSet{Name: "x", Issuer: "https://x.example", ClientID: "x", Domains: c.Domains})
	if err != nil {
		return c, ErrSSODomains
	}
	c.Domains = ds.Domains
	return c, nil
}

// SetLDAP sets the directory up, after binding to it.
func (s *Store) SetLDAP(ctx context.Context, c LDAPSet, by string) error {
	if !ssoOn() || ldapEng() == nil {
		return ErrSSOLicence
	}
	c, err := normalLDAP(c)
	if err != nil {
		return err
	}
	var old string
	_ = s.db.QueryRow(`SELECT sealed FROM sso_ldap WHERE id = 1`).Scan(&old)
	pw := c.Password
	if pw == "" {
		if old == "" {
			return errors.New("the service account's password is needed")
		}
		b, err := unseal(old)
		if err != nil {
			return err
		}
		pw = string(b)
	}
	cfg := LDAPConfig{URL: c.URL, StartTLS: c.StartTLS, BindDN: c.BindDN, Password: pw, Base: c.Base, UserFilter: c.UserFilter,
		DisabledFilter: c.DisabledFilter, GroupBase: c.GroupBase}
	if err := ldapEng().Check(ctx, cfg); err != nil {
		return fmt.Errorf("the directory could not be read: %w", err)
	}
	sealed := old
	if c.Password != "" {
		if sealed, err = seal([]byte(c.Password)); err != nil {
			return err
		}
	}
	ds, _ := json.Marshal(c.Domains)
	tls := 0
	if c.StartTLS {
		tls = 1
	}
	return retryBusy(func() error {
		_, err := s.db.Exec(`INSERT INTO sso_ldap (id, url, start_tls, bind_dn, sealed, base, user_filter, disabled_filter, group_base, domains, updated, updated_by)
			VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET url = excluded.url, start_tls = excluded.start_tls, bind_dn = excluded.bind_dn, sealed = excluded.sealed,
			  base = excluded.base, user_filter = excluded.user_filter, disabled_filter = excluded.disabled_filter, group_base = excluded.group_base,
			  domains = excluded.domains, updated = excluded.updated, updated_by = excluded.updated_by`,
			c.URL, tls, c.BindDN, sealed, c.Base, c.UserFilter, c.DisabledFilter, c.GroupBase, string(ds), time.Now().Unix(), by)
		return err
	})
}

// RemoveLDAP takes the directory away. What its groups gave is taken back
// at the next sign-in of each account.
func (s *Store) RemoveLDAP() error {
	var n int64
	err := retryBusy(func() error {
		res, err := s.db.Exec(`DELETE FROM sso_ldap WHERE id = 1`)
		if err == nil {
			n, _ = res.RowsAffected()
		}
		return err
	})
	if err == nil && n == 0 {
		return ErrNoLDAP
	}
	return err
}

// LDAP is the directory's settings, if one is set up.
func (s *Store) LDAP() (LDAPSettings, bool) {
	c, _, ok := s.ldapConfig()
	return c, ok
}

func (s *Store) ldapConfig() (LDAPSettings, LDAPConfig, bool) {
	var st LDAPSettings
	var sealed, domains string
	var tls int
	err := s.db.QueryRow(`SELECT url, start_tls, bind_dn, sealed, base, user_filter, disabled_filter, group_base, domains, updated, updated_by, last_sweep, last_result
		FROM sso_ldap WHERE id = 1`).Scan(&st.URL, &tls, &st.BindDN, &sealed, &st.Base, &st.UserFilter, &st.DisabledFilter, &st.GroupBase,
		&domains, &st.Updated, &st.UpdatedBy, &st.LastSweep, &st.LastResult)
	if err != nil {
		return st, LDAPConfig{}, false
	}
	st.StartTLS = tls == 1
	_ = json.Unmarshal([]byte(domains), &st.Domains)
	pw, _ := unseal(sealed)
	return st, LDAPConfig{URL: st.URL, StartTLS: st.StartTLS, BindDN: st.BindDN, Password: string(pw), Base: st.Base,
		UserFilter: st.UserFilter, DisabledFilter: st.DisabledFilter, GroupBase: st.GroupBase}, true
}

// ldapCovers says whether the directory speaks for an email: set up, the
// licence and the engine there, and the email in its domains.
func (s *Store) ldapCovers(email string) (LDAPConfig, bool) {
	if !ssoOn() || ldapEng() == nil {
		return LDAPConfig{}, false
	}
	st, c, ok := s.ldapConfig()
	if !ok || !inDomains(email, st.Domains) {
		return LDAPConfig{}, false
	}
	return c, true
}

// ---- leavers ----------------------------------------------------------------------------

// leaver marks an account the directory says has left: its sessions, keys
// and group grants go, and it cannot sign in until the directory says
// otherwise.
func (s *Store) leaver(u User, why, ip string) error {
	if err := retryBusy(func() error {
		if _, err := s.db.Exec(`INSERT INTO sso_leavers (user_id, why, at) VALUES (?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET why = excluded.why`,
			u.ID, why, time.Now().Unix()); err != nil {
			return err
		}
		return nil
	}); err != nil {
		return err
	}
	var ns, nk int64
	if err := retryBusy(func() error {
		res, err := s.db.Exec(`DELETE FROM sessions WHERE user_id = ?`, u.ID)
		if err != nil {
			return err
		}
		ns, _ = res.RowsAffected()
		res, err = s.db.Exec(`DELETE FROM api_keys WHERE user_id = ?`, u.ID)
		if err != nil {
			return err
		}
		nk, _ = res.RowsAffected()
		return nil
	}); err != nil {
		return err
	}
	if err := s.takeBackAll(u, ip, why); err != nil {
		return err
	}
	s.Audit(EvSSOLeaver, "sso", u.Email, ip, fmt.Sprintf("%s: %d session(s) and %d API key(s) removed, its group grants taken back", why, ns, nk))
	return nil
}

func (s *Store) isLeaver(userID int64) bool {
	var n int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM sso_leavers WHERE user_id = ?`, userID).Scan(&n)
	return n > 0
}

func (s *Store) notLeaver(u User, ip string) {
	var n int64
	_ = retryBusy(func() error {
		res, err := s.db.Exec(`DELETE FROM sso_leavers WHERE user_id = ?`, u.ID)
		if err == nil {
			n, _ = res.RowsAffected()
		}
		return err
	})
	if n > 0 {
		s.Audit(EvSSOLeaver, "sso", u.Email, ip, "the directory has the account again: it may sign in")
	}
}

// directoryCheck is what the directory says of an account now, acted on:
// gone or disabled, it is a leaver; there, its groups are applied. ok is
// false when the account may not sign in.
func (s *Store) directoryCheck(ctx context.Context, u User, ip string) (ok bool, changes []string, err error) {
	c, covered := s.ldapCovers(u.Email)
	if !covered {
		return true, nil, nil
	}
	p, err := ldapEng().Lookup(ctx, c, u.Email)
	if err != nil {
		return false, nil, err
	}
	switch {
	case !p.Found:
		// Only an account that is the directory's to speak for: one joined
		// to a provider, or found in the directory before. A local account
		// that happens to share the domain is left alone.
		if !s.directoryKnows(u.ID) {
			return true, nil, nil
		}
		return false, nil, s.leaver(u, "the directory no longer has "+u.Email, ip)
	case p.Disabled:
		_ = s.markDirectorySeen(u.ID)
		return false, nil, s.leaver(u, "the directory says "+u.Email+" is disabled", ip)
	}
	_ = s.markDirectorySeen(u.ID)
	s.notLeaver(u, ip)
	changes, err = s.SyncGroups(u, LDAPSource, p.Groups, ip)
	return true, changes, err
}

func (s *Store) markDirectorySeen(userID int64) error {
	return retryBusy(func() error {
		_, err := s.db.Exec(`INSERT INTO sso_directory_seen (user_id, at) VALUES (?, ?) ON CONFLICT(user_id) DO UPDATE SET at = excluded.at`,
			userID, time.Now().Unix())
		return err
	})
}

func (s *Store) directoryKnows(userID int64) bool {
	var n int
	_ = s.db.QueryRow(`SELECT (SELECT COUNT(*) FROM sso_directory_seen WHERE user_id = ?) + (SELECT COUNT(*) FROM oauth_identities WHERE user_id = ? AND provider LIKE 'sso:%')`,
		userID, userID).Scan(&n)
	return n > 0
}

// SweepResult is what a sweep found and did.
type SweepResult struct {
	At       time.Time `json:"at"`
	Checked  int       `json:"checked"`
	Leavers  []string  `json:"leavers"`
	Changes  []string  `json:"changes"`
	Problems []string  `json:"problems"`
}

// Sweep asks the directory about every account in its domains (point 14.4):
// leavers lose their sessions, keys and group grants; the others' groups are
// applied. The control plane runs it hourly; `fox sso check` runs it now.
func (s *Store) Sweep(ctx context.Context) (SweepResult, error) {
	r := SweepResult{At: time.Now().UTC(), Leavers: []string{}, Changes: []string{}, Problems: []string{}}
	if !ssoOn() || ldapEng() == nil {
		return r, ErrSSOLicence
	}
	st, _, ok := s.ldapConfig()
	if !ok {
		return r, ErrNoLDAP
	}
	accounts, err := s.ListAccounts()
	if err != nil {
		return r, err
	}
	for _, a := range accounts {
		if !inDomains(a.Email, st.Domains) {
			continue
		}
		u := User{ID: a.ID, Email: a.Email}
		r.Checked++
		was := s.isLeaver(u.ID)
		ok, ch, err := s.directoryCheck(ctx, u, "")
		if err != nil {
			r.Problems = append(r.Problems, a.Email+": "+err.Error())
			continue
		}
		if !ok && !was {
			r.Leavers = append(r.Leavers, a.Email)
		}
		for _, c := range ch {
			r.Changes = append(r.Changes, a.Email+": "+c)
		}
	}
	res := fmt.Sprintf("%d checked, %d leaver(s), %d change(s), %d problem(s)", r.Checked, len(r.Leavers), len(r.Changes), len(r.Problems))
	_ = retryBusy(func() error {
		_, err := s.db.Exec(`UPDATE sso_ldap SET last_sweep = ?, last_result = ? WHERE id = 1`, r.At.Unix(), res)
		return err
	})
	s.Audit(EvSSOSweep, "sso", "", "", res)
	return r, nil
}

// SweepDue runs the sweep when an hour has passed since the last.
func (s *Store) SweepDue(ctx context.Context) {
	st, ok := s.LDAP()
	if !ok || !ssoOn() || ldapEng() == nil || time.Since(time.Unix(st.LastSweep, 0)) < sweepEvery() {
		return
	}
	_, _ = s.Sweep(ctx)
}

func sweepEvery() time.Duration {
	if d, err := time.ParseDuration(brand.Getenv("SSO_SWEEP")); err == nil && d > 0 {
		return d
	}
	return time.Hour
}

// ---- keys of SSO accounts without a directory -------------------------------------------

// seenThrough records a sign-in through a provider.
func (s *Store) seenThrough(u User, provider string) {
	_ = retryBusy(func() error {
		_, err := s.db.Exec(`INSERT INTO sso_seen (user_id, provider, at) VALUES (?, ?, ?)
			ON CONFLICT(user_id) DO UPDATE SET provider = excluded.provider, at = excluded.at`, u.ID, provider, mfaNow().Unix())
		return err
	})
}

// ssoKeyDays is how long an SSO account's keys work after its last sign-in
// through its provider, where no directory speaks for it. 0 is never stopped.
func ssoKeyDays() int {
	if v := strings.TrimSpace(brand.Getenv("SSO_KEY_DAYS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			return n
		}
	}
	return 30
}

var (
	staleMu     sync.Mutex
	staleLogged = map[int64]time.Time{}
)

// keyStale says whether an account's keys have stopped: it signs in through
// a provider, no directory speaks for it, and its last sign-in there is
// older than FOX_SSO_KEY_DAYS. Refusals are logged once a day per account.
func (s *Store) keyStale(u User) bool {
	days := ssoKeyDays()
	if days == 0 || !ssoOn() {
		return false
	}
	var at int64
	var provider string
	if s.db.QueryRow(`SELECT provider, at FROM sso_seen WHERE user_id = ?`, u.ID).Scan(&provider, &at) != nil {
		return false
	}
	if mfaNow().Sub(time.Unix(at, 0)) <= time.Duration(days)*24*time.Hour {
		return false
	}
	if _, covered := s.ldapCovers(u.Email); covered {
		return false
	}
	staleMu.Lock()
	last := staleLogged[u.ID]
	log := mfaNow().Sub(last) > 24*time.Hour
	if log {
		staleLogged[u.ID] = mfaNow()
	}
	staleMu.Unlock()
	if log {
		s.Audit(EvSSOKeyStale, "sso", u.Email, "", fmt.Sprintf("its keys stopped: no sign-in through %s for over %d days (FOX_SSO_KEY_DAYS)", provider, days))
	}
	return true
}

// SSOSeen is an account's last sign-in through a provider, for the access review.
func (s *Store) SSOSeen(userID int64) (provider string, at *time.Time) {
	var t int64
	if s.db.QueryRow(`SELECT provider, at FROM sso_seen WHERE user_id = ?`, userID).Scan(&provider, &t) == nil {
		x := time.Unix(t, 0).UTC()
		return provider, &x
	}
	return "", nil
}

// SSOProvidersOf are the providers an account is joined to.
func (s *Store) SSOProvidersOf(userID int64) []string {
	var out []string
	_ = s.each(`SELECT provider FROM oauth_identities WHERE user_id = ? AND provider LIKE 'sso:%' ORDER BY provider`, []any{userID},
		func(r *sql.Rows) error {
			var p string
			if err := r.Scan(&p); err != nil {
				return err
			}
			out = append(out, strings.TrimPrefix(p, "sso:"))
			return nil
		})
	return out
}

// IsLeaver says whether the directory says an account has left.
func (s *Store) IsLeaver(userID int64) bool { return s.isLeaver(userID) }

// directoryAllows is the check at every sign-in (point 14.4): an account the
// directory says has left is refused, and one it has is given its groups. A
// directory that cannot be read refuses: it is the company's say on who has
// left, and the operator on the machine can take it away (fox sso ldap off).
func (s *Store) directoryAllows(ctx context.Context, u User, ip string) (bool, string) {
	// An account an access review disabled (point 4.9) signs in no way:
	// password, GitHub and Google, and SSO all ask here.
	if s.IsDisabled(u.ID) {
		return false, ErrDisabled.Error()
	}
	if _, covered := s.ldapCovers(u.Email); !covered {
		if s.isLeaver(u.ID) {
			return false, ErrLeaver.Error()
		}
		return true, ""
	}
	ok, _, err := s.directoryCheck(ctx, u, ip)
	if err != nil {
		return false, "the company directory could not be read to check this account: try again, or ask an admin"
	}
	if !ok {
		return false, ErrLeaver.Error()
	}
	return true, ""
}
