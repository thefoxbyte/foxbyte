// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// Passkeys and security keys (point 15.2): WebAuthn, through
// github.com/go-webauthn/webauthn (decided 29 Nov 2026), as a second factor
// beside the authenticator app. The relying party is the console's own
// origin; a passkey made on one address does not open another. The store
// keeps each credential's public key and counter, never a secret.

// ErrNoPasskeys is an install whose console address cannot carry passkeys.
var ErrNoPasskeys = errors.New("passkeys need the console's address (FOX_WEB_ORIGIN) to be set")

// ErrCeremony is a passkey answer with no question asked first, or one asked
// too long ago.
var ErrCeremony = errors.New("the passkey prompt took too long, or was not asked: try again")

func (s *Store) webAuthn() (*webauthn.WebAuthn, error) {
	o := strings.TrimRight(s.cfg.WebOrigin, "/")
	u, err := url.Parse(o)
	if err != nil || u.Hostname() == "" {
		return nil, ErrNoPasskeys
	}
	origins := []string{o}
	if p := strings.TrimRight(s.cfg.PublicURL, "/"); p != "" && p != o {
		origins = append(origins, p)
	}
	return webauthn.New(&webauthn.Config{RPID: u.Hostname(), RPDisplayName: brand.Product, RPOrigins: origins})
}

// waUser is an account as WebAuthn sees it.
type waUser struct {
	u     User
	creds []webauthn.Credential
}

func (w waUser) WebAuthnID() []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, uint64(w.u.ID))
	return b
}
func (w waUser) WebAuthnName() string                       { return w.u.Email }
func (w waUser) WebAuthnDisplayName() string                { return w.u.Email }
func (w waUser) WebAuthnCredentials() []webauthn.Credential { return w.creds }

// ceremonies are the questions a browser is answering: registering a passkey,
// signing in with one, or a step-up. Kept in memory a few minutes, by the
// session or pending sign-in they belong to.
var ceremonies = struct {
	sync.Mutex
	m map[string]ceremony
}{m: map[string]ceremony{}}

type ceremony struct {
	data    webauthn.SessionData
	userID  int64
	expires time.Time
}

func keepCeremony(key string, uid int64, d *webauthn.SessionData) {
	ceremonies.Lock()
	defer ceremonies.Unlock()
	now := mfaNow()
	for k, c := range ceremonies.m {
		if now.After(c.expires) {
			delete(ceremonies.m, k)
		}
	}
	ceremonies.m[key] = ceremony{data: *d, userID: uid, expires: now.Add(pendingTTL)}
}

func takeCeremony(key string, uid int64) (webauthn.SessionData, error) {
	ceremonies.Lock()
	defer ceremonies.Unlock()
	c, ok := ceremonies.m[key]
	delete(ceremonies.m, key)
	if !ok || c.userID != uid || mfaNow().After(c.expires) {
		return webauthn.SessionData{}, ErrCeremony
	}
	return c.data, nil
}

func (s *Store) credentialsOf(u User) []webauthn.Credential {
	rows, err := s.db.Query(`SELECT credential FROM mfa_passkeys WHERE user_id = ? ORDER BY created`, u.ID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []webauthn.Credential
	for rows.Next() {
		var raw string
		var c webauthn.Credential
		if rows.Scan(&raw) == nil && json.Unmarshal([]byte(raw), &c) == nil {
			out = append(out, c)
		}
	}
	return out
}

func (s *Store) passkeysOf(u User) []Passkey {
	out := []Passkey{}
	rows, err := s.db.Query(`SELECT id, name, created, last_used FROM mfa_passkeys WHERE user_id = ? ORDER BY created`, u.ID)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var p Passkey
		var created, used int64
		if rows.Scan(&p.ID, &p.Name, &created, &used) == nil {
			p.Created = time.UnixMilli(created).UTC()
			if used > 0 {
				t := time.UnixMilli(used).UTC()
				p.LastUsed = &t
			}
			out = append(out, p)
		}
	}
	return out
}

func credID(c *webauthn.Credential) string { return base64.RawURLEncoding.EncodeToString(c.ID) }

// BeginPasskey asks the browser to make a passkey for the account. key names
// the ceremony: the session it is made in.
func (s *Store) BeginPasskey(u User, key string) (*protocol.CredentialCreation, error) {
	wa, err := s.webAuthn()
	if err != nil {
		return nil, err
	}
	creds := s.credentialsOf(u)
	excl := make([]protocol.CredentialDescriptor, len(creds))
	for i := range creds {
		excl[i] = creds[i].Descriptor()
	}
	opts, data, err := wa.BeginRegistration(waUser{u: u, creds: creds}, webauthn.WithExclusions(excl),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementPreferred))
	if err != nil {
		return nil, err
	}
	keepCeremony("reg:"+key, u.ID, data)
	return opts, nil
}

// FinishPasskey checks the browser's new passkey and keeps it, named.
func (s *Store) FinishPasskey(u User, key, name string, r *http.Request) (Passkey, error) {
	wa, err := s.webAuthn()
	if err != nil {
		return Passkey{}, err
	}
	data, err := takeCeremony("reg:"+key, u.ID)
	if err != nil {
		return Passkey{}, err
	}
	c, err := wa.FinishRegistration(waUser{u: u, creds: s.credentialsOf(u)}, data, r)
	if err != nil {
		return Passkey{}, fmt.Errorf("the passkey was not accepted: %w", err)
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Passkey"
	}
	if len(name) > 80 {
		name = name[:80]
	}
	raw, _ := json.Marshal(c)
	now := mfaNow()
	p := Passkey{ID: credID(c), Name: name, Created: now.UTC()}
	if err := retryBusy(func() error {
		_, err := s.db.Exec(`INSERT INTO mfa_passkeys (id, user_id, name, credential, created) VALUES (?, ?, ?, ?, ?)`,
			p.ID, u.ID, name, string(raw), now.UnixMilli())
		return err
	}); err != nil {
		return Passkey{}, err
	}
	return p, nil
}

// BeginPasskeyCheck asks the browser for one of the account's passkeys: at
// sign-in (key: the pending sign-in) or for a step-up (the session).
func (s *Store) BeginPasskeyCheck(u User, key string) (*protocol.CredentialAssertion, error) {
	wa, err := s.webAuthn()
	if err != nil {
		return nil, err
	}
	creds := s.credentialsOf(u)
	if len(creds) == 0 {
		return nil, ErrMFANone
	}
	opts, data, err := wa.BeginLogin(waUser{u: u, creds: creds})
	if err != nil {
		return nil, err
	}
	keepCeremony("chk:"+key, u.ID, data)
	return opts, nil
}

// FinishPasskeyCheck checks the browser's answer, and keeps the passkey's
// counter: a counter gone back says the key was copied.
func (s *Store) FinishPasskeyCheck(u User, key string, r *http.Request) error {
	wa, err := s.webAuthn()
	if err != nil {
		return err
	}
	data, err := takeCeremony("chk:"+key, u.ID)
	if err != nil {
		return err
	}
	c, err := wa.FinishLogin(waUser{u: u, creds: s.credentialsOf(u)}, data, r)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrMFACode, err)
	}
	if c.Authenticator.CloneWarning {
		return fmt.Errorf("%w: the passkey's counter went back, which a copied key does", ErrMFACode)
	}
	raw, _ := json.Marshal(c)
	return retryBusy(func() error {
		_, err := s.db.Exec(`UPDATE mfa_passkeys SET credential = ?, last_used = ? WHERE id = ? AND user_id = ?`,
			string(raw), mfaNow().UnixMilli(), credID(c), u.ID)
		return err
	})
}

// RemovePasskey takes one of the account's passkeys off.
func (s *Store) RemovePasskey(u User, id string) error {
	var n int64
	err := retryBusy(func() error {
		res, err := s.db.Exec(`DELETE FROM mfa_passkeys WHERE id = ? AND user_id = ?`, id, u.ID)
		if err != nil {
			return err
		}
		n, _ = res.RowsAffected()
		return nil
	})
	if err == nil && n == 0 {
		return errors.New("no such passkey on this account")
	}
	return err
}
