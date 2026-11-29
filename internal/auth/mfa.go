// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/brand"
	"golang.org/x/crypto/bcrypt"
)

// A second factor for console sign-ins (point 15; docs/FOX_P15_MFA_Design.md).
// Decided 29 Nov 2026: in every edition; admins must set one up at their next
// sign-in by default, everyone else may; the operator on the machine (the
// fox CLI) is never asked, so nobody is locked out; API and agent keys are
// credentials of their own and are not asked either. A fresh code (step-up)
// is asked before reading values back from the vault, its grants, rotating
// the masking or vault keys, unmasking an account, and changing admins or
// someone's second factor.
//
// Authenticator codes are TOTP (RFC 6238: HMAC-SHA1, 30 seconds, 6 digits),
// one step either side, each step used once. The secret is kept encrypted
// (AES-256-GCM) with a key in the state directory, never in the clear in the
// store. Recovery codes are ten, one use each, kept as bcrypt hashes.
// Passkeys are mfa_webauthn.go's.

const mfaSchema = `
CREATE TABLE IF NOT EXISTS mfa_totp (
  user_id   INTEGER PRIMARY KEY,
  sealed    TEXT NOT NULL,
  confirmed INTEGER NOT NULL DEFAULT 0,
  created   INTEGER NOT NULL,
  last_step INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS mfa_recovery (
  user_id   INTEGER NOT NULL,
  code_hash TEXT NOT NULL,
  created   INTEGER NOT NULL,
  used      INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id, code_hash)
);
CREATE TABLE IF NOT EXISTS mfa_passkeys (
  id         TEXT PRIMARY KEY,
  user_id    INTEGER NOT NULL,
  name       TEXT NOT NULL,
  credential TEXT NOT NULL,
  created    INTEGER NOT NULL,
  last_used  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS mfa_passkeys_user ON mfa_passkeys(user_id);
CREATE TABLE IF NOT EXISTS mfa_pending (
  token   TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  expires INTEGER NOT NULL,
  method  TEXT NOT NULL DEFAULT '',
  fails   INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS session_mfa (
  token    TEXT PRIMARY KEY,
  verified INTEGER NOT NULL DEFAULT 0,
  stepup   INTEGER NOT NULL DEFAULT 0
);
`

// The policies: who must have a second factor.
const (
	MFANone     = "none"
	MFAAdmins   = "admins"   // the default
	MFAGrants   = "grants"   // admins, and accounts that may read values back from the vault
	MFAEveryone = "everyone" // every console account
)

const mfaPolicyKey = "mfa_policy"

// ErrMFAPolicy is a policy that is none of them.
var ErrMFAPolicy = errors.New(`the second-factor policy is none, admins, grants or everyone`)

// Errors a second factor answers with.
var (
	ErrMFACode     = errors.New("that code is not right, or was used already")
	ErrMFANone     = errors.New("no second factor is set up")
	ErrMFAPending  = errors.New("the sign-in is not waiting for a second factor, or took too long: sign in again")
	ErrMFALast     = errors.New("it is this account's last second factor, and the policy requires one: set up another first")
	ErrStepUp      = errors.New("confirm it is you: give a code from your authenticator app, a recovery code, or your passkey")
	ErrMFAEnrol    = errors.New("set up a second factor first: the policy requires one for this account")
	ErrMFAUnproven = errors.New("the code was not confirmed")
)

// stepUpWindow is how long a fresh code stands for a step-up: five minutes,
// or FOX_MFA_STEPUP (a duration, a second or more), which the suites shorten.
func stepUpWindow() time.Duration {
	if v := strings.TrimSpace(brand.Getenv("MFA_STEPUP")); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d >= time.Second {
			return d
		}
	}
	return 5 * time.Minute
}

// pendingTTL is how long a sign-in waits for its second factor.
const pendingTTL = 5 * time.Minute

// MFAPolicy is the install's policy; admins when none was set.
func (s *Store) MFAPolicy() string {
	var v string
	if err := s.db.QueryRow(`SELECT value FROM install_settings WHERE key = ?`, mfaPolicyKey).Scan(&v); err != nil || v == "" {
		return MFAAdmins
	}
	return v
}

// SetMFAPolicy sets who must have a second factor.
func (s *Store) SetMFAPolicy(p string) error {
	switch p {
	case MFANone, MFAAdmins, MFAGrants, MFAEveryone:
	default:
		return ErrMFAPolicy
	}
	return retryBusy(func() error {
		_, err := s.db.Exec(`INSERT INTO install_settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, mfaPolicyKey, p)
		return err
	})
}

// MFARequired says whether the policy requires the account to have a second
// factor. Admin is the engine's to say (IsAdmin), which this package cannot
// reach.
func (s *Store) MFARequired(u User) bool {
	switch s.MFAPolicy() {
	case MFANone:
		return false
	case MFAEveryone:
		return true
	case MFAGrants:
		if s.isAdmin(u) {
			return true
		}
		gs, _ := s.VaultGrantsOf(u.Email)
		for _, g := range gs {
			if g.Permission == VaultDetokenise {
				return true
			}
		}
		return false
	default:
		return s.isAdmin(u)
	}
}

func (s *Store) isAdmin(u User) bool {
	if s.IsAdmin == nil {
		return false
	}
	return s.IsAdmin(u)
}

// ---- the secret's key -----------------------------------------------------------

var mfaKeyPath = func() string { return brand.StatePath("mfa.key") }

// mfaKey is the key the authenticator secrets are encrypted with, made the
// first time one is set up. An HA peer needs the same file to check codes.
func mfaKey() ([]byte, error) {
	p := mfaKeyPath()
	if b, err := os.ReadFile(p); err == nil {
		k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(k) != 32 {
			return nil, fmt.Errorf("%s is not a key this can read", p)
		}
		return k, nil
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return mfaKey() // another process made it first
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if _, err := f.WriteString(base64.StdEncoding.EncodeToString(k) + "\n"); err != nil {
		return nil, err
	}
	return k, nil
}

func seal(plain []byte) (string, error) {
	k, err := mfaKey()
	if err != nil {
		return "", err
	}
	blk, err := aes.NewCipher(k)
	if err != nil {
		return "", err
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return "v1:" + base64.StdEncoding.EncodeToString(g.Seal(nonce, nonce, plain, nil)), nil
}

func unseal(s string) ([]byte, error) {
	raw, ok := strings.CutPrefix(s, "v1:")
	if !ok {
		return nil, errors.New("not a sealed secret")
	}
	b, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, err
	}
	k, err := mfaKey()
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	if len(b) < g.NonceSize() {
		return nil, errors.New("a sealed secret too short")
	}
	return g.Open(nil, b[:g.NonceSize()], b[g.NonceSize():], nil)
}

// ---- TOTP (RFC 6238) ------------------------------------------------------------------

const totpPeriod = 30

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// totpAt is the code for a secret at a time step.
func totpAt(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := (binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", v)
}

var mfaNow = time.Now

// TOTPEnrolment is what setting up an authenticator app shows: the secret,
// to type in, and the otpauth address, to open or scan.
type TOTPEnrolment struct {
	Secret string `json:"secret"`
	URI    string `json:"uri"`
}

// BeginTOTP makes a new secret for an account, unconfirmed until a code from
// it is given (ConfirmTOTP). One confirmed already stays in force until then.
func (s *Store) BeginTOTP(u User) (TOTPEnrolment, error) {
	secret := make([]byte, 20)
	if _, err := rand.Read(secret); err != nil {
		return TOTPEnrolment{}, err
	}
	sealed, err := seal(secret)
	if err != nil {
		return TOTPEnrolment{}, err
	}
	// The pending secret sits beside a confirmed one, as a row of its own.
	if err := retryBusy(func() error {
		_, err := s.db.Exec(`INSERT INTO mfa_totp (user_id, sealed, confirmed, created) VALUES (?, ?, 0, ?)
			ON CONFLICT(user_id) DO UPDATE SET sealed = CASE WHEN mfa_totp.confirmed = 0 THEN excluded.sealed ELSE mfa_totp.sealed END,
			  created = CASE WHEN mfa_totp.confirmed = 0 THEN excluded.created ELSE mfa_totp.created END`,
			-u.ID, sealed, mfaNow().UnixMilli())
		return err
	}); err != nil {
		return TOTPEnrolment{}, err
	}
	enc := b32.EncodeToString(secret)
	label := url.PathEscape(brand.Product + ":" + u.Email)
	uri := fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=%d", label, enc, url.QueryEscape(brand.Product), totpPeriod)
	return TOTPEnrolment{Secret: enc, URI: uri}, nil
}

// ConfirmTOTP checks a code from the secret BeginTOTP made and puts it in
// force, replacing any other, and returns a fresh set of recovery codes,
// shown once.
func (s *Store) ConfirmTOTP(u User, code string) ([]string, error) {
	var sealed string
	if err := s.db.QueryRow(`SELECT sealed FROM mfa_totp WHERE user_id = ?`, -u.ID).Scan(&sealed); err != nil {
		return nil, fmt.Errorf("%w: set up the authenticator app again", ErrMFAUnproven)
	}
	secret, err := unseal(sealed)
	if err != nil {
		return nil, err
	}
	step, ok := matchTOTP(secret, code, 0)
	if !ok {
		return nil, ErrMFACode
	}
	now := mfaNow().UnixMilli()
	if err := retryBusy(func() error {
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err := tx.Exec(`DELETE FROM mfa_totp WHERE user_id IN (?, ?)`, u.ID, -u.ID); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO mfa_totp (user_id, sealed, confirmed, created, last_step) VALUES (?, ?, ?, ?, ?)`,
			u.ID, sealed, now, now, step); err != nil {
			return err
		}
		return tx.Commit()
	}); err != nil {
		return nil, err
	}
	return s.NewRecoveryCodes(u)
}

// matchTOTP finds the step a code belongs to, one either side of now, past
// the last one used.
func matchTOTP(secret []byte, code string, lastStep int64) (int64, bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != 6 {
		return 0, false
	}
	now := mfaNow().Unix() / totpPeriod
	for _, st := range []int64{now - 1, now, now + 1} {
		if st <= lastStep {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(totpAt(secret, st)), []byte(code)) == 1 {
			return st, true
		}
	}
	return 0, false
}

// checkTOTP checks a code against the account's authenticator app, and uses
// its step up.
func (s *Store) checkTOTP(u User, code string) bool {
	var sealed string
	var last int64
	if err := s.db.QueryRow(`SELECT sealed, last_step FROM mfa_totp WHERE user_id = ? AND confirmed > 0`, u.ID).Scan(&sealed, &last); err != nil {
		return false
	}
	secret, err := unseal(sealed)
	if err != nil {
		return false
	}
	step, ok := matchTOTP(secret, code, last)
	if !ok {
		return false
	}
	var n int64
	_ = retryBusy(func() error {
		res, err := s.db.Exec(`UPDATE mfa_totp SET last_step = ? WHERE user_id = ? AND last_step < ?`, step, u.ID, step)
		if err != nil {
			return err
		}
		n, _ = res.RowsAffected()
		return nil
	})
	return n == 1 // another sign-in used it first
}

// RemoveTOTP takes the account's authenticator app off.
func (s *Store) RemoveTOTP(u User) error {
	return retryBusy(func() error {
		_, err := s.db.Exec(`DELETE FROM mfa_totp WHERE user_id IN (?, ?)`, u.ID, -u.ID)
		return err
	})
}

// ---- recovery codes ---------------------------------------------------------------------

const recoveryCount = 10

// NewRecoveryCodes replaces the account's recovery codes with ten new ones,
// returned this once.
func (s *Store) NewRecoveryCodes(u User) ([]string, error) {
	codes := make([]string, recoveryCount)
	hashes := make([]string, recoveryCount)
	for i := range codes {
		b := make([]byte, 6)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		c := strings.ToLower(b32.EncodeToString(b)) // 10 characters
		codes[i] = c[:5] + "-" + c[5:]
		h, err := bcrypt.GenerateFromPassword([]byte(c), bcrypt.DefaultCost)
		if err != nil {
			return nil, err
		}
		hashes[i] = string(h)
	}
	now := mfaNow().UnixMilli()
	err := retryBusy(func() error {
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err := tx.Exec(`DELETE FROM mfa_recovery WHERE user_id = ?`, u.ID); err != nil {
			return err
		}
		for _, h := range hashes {
			if _, err := tx.Exec(`INSERT INTO mfa_recovery (user_id, code_hash, created) VALUES (?, ?, ?)`, u.ID, h, now); err != nil {
				return err
			}
		}
		return tx.Commit()
	})
	return codes, err
}

// useRecovery spends one of the account's recovery codes.
func (s *Store) useRecovery(u User, code string) bool {
	c := strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(code), "-", ""), " ", ""))
	if len(c) != 10 {
		return false
	}
	rows, err := s.db.Query(`SELECT code_hash FROM mfa_recovery WHERE user_id = ? AND used = 0`, u.ID)
	if err != nil {
		return false
	}
	var hs []string
	for rows.Next() {
		var h string
		if rows.Scan(&h) == nil {
			hs = append(hs, h)
		}
	}
	rows.Close()
	for _, h := range hs {
		if bcrypt.CompareHashAndPassword([]byte(h), []byte(c)) == nil {
			var n int64
			_ = retryBusy(func() error {
				res, err := s.db.Exec(`UPDATE mfa_recovery SET used = ? WHERE user_id = ? AND code_hash = ? AND used = 0`, mfaNow().UnixMilli(), u.ID, h)
				if err != nil {
					return err
				}
				n, _ = res.RowsAffected()
				return nil
			})
			return n == 1
		}
	}
	return false
}

// ---- what an account has ------------------------------------------------------------------

// MFAStatus is an account's second factors, without a secret.
type MFAStatus struct {
	TOTP     bool       `json:"totp"`
	Since    *time.Time `json:"since,omitempty"`
	Passkeys []Passkey  `json:"passkeys"`
	Recovery int        `json:"recovery"` // unused recovery codes
	Required bool       `json:"required"`
	Policy   string     `json:"policy"`
	Methods  []string   `json:"methods"` // what a sign-in may use: totp, passkey, recovery
}

// Passkey is one passkey or security key, as listed.
type Passkey struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Created  time.Time  `json:"created"`
	LastUsed *time.Time `json:"lastUsed,omitempty"`
}

// MFAStatusOf reads an account's second factors.
func (s *Store) MFAStatusOf(u User) MFAStatus {
	st := MFAStatus{Passkeys: []Passkey{}, Methods: []string{}, Policy: s.MFAPolicy(), Required: s.MFARequired(u)}
	var since int64
	if s.db.QueryRow(`SELECT confirmed FROM mfa_totp WHERE user_id = ? AND confirmed > 0`, u.ID).Scan(&since) == nil {
		st.TOTP = true
		t := time.UnixMilli(since).UTC()
		st.Since = &t
		st.Methods = append(st.Methods, "totp")
	}
	st.Passkeys = s.passkeysOf(u)
	if len(st.Passkeys) > 0 {
		st.Methods = append(st.Methods, "passkey")
	}
	_ = s.db.QueryRow(`SELECT count(*) FROM mfa_recovery WHERE user_id = ? AND used = 0`, u.ID).Scan(&st.Recovery)
	if st.Recovery > 0 && len(st.Methods) > 0 {
		st.Methods = append(st.Methods, "recovery")
	}
	return st
}

// HasMFA says whether the account has a second factor in force.
func (s *Store) HasMFA(u User) bool {
	var n int
	_ = s.db.QueryRow(`SELECT (SELECT count(*) FROM mfa_totp WHERE user_id = ? AND confirmed > 0) + (SELECT count(*) FROM mfa_passkeys WHERE user_id = ?)`,
		u.ID, u.ID).Scan(&n)
	return n > 0
}

// factors counts an account's factors in force, the recovery codes apart.
func (s *Store) factors(u User) int {
	st := s.MFAStatusOf(u)
	n := len(st.Passkeys)
	if st.TOTP {
		n++
	}
	return n
}

// CheckSecondFactor checks a code: the authenticator app's, or a recovery code.
func (s *Store) CheckSecondFactor(u User, code string) (method string, ok bool) {
	if s.checkTOTP(u, code) {
		return "totp", true
	}
	if s.useRecovery(u, code) {
		return "recovery", true
	}
	return "", false
}

// ResetMFA takes every second factor off an account, its recovery codes and
// its sessions with them: an admin's reset, or the operator's.
func (s *Store) ResetMFA(u User) error {
	return retryBusy(func() error {
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		for _, q := range []string{`DELETE FROM mfa_totp WHERE user_id IN (?, -?)`, `DELETE FROM mfa_recovery WHERE user_id = ?`,
			`DELETE FROM mfa_passkeys WHERE user_id = ?`, `DELETE FROM sessions WHERE user_id = ?`} {
			args := []any{u.ID}
			if strings.Count(q, "?") == 2 {
				args = append(args, u.ID)
			}
			if _, err := tx.Exec(q, args...); err != nil {
				return err
			}
		}
		return tx.Commit()
	})
}

// ---- the sign-in waiting for its second factor --------------------------------------------

// newPending records a sign-in whose password (or provider) was right, and
// that waits for its second factor. The token goes to the browser in its own
// cookie; the store keeps its hash.
func (s *Store) newPending(u User) (string, error) {
	tok := randToken(24)
	err := retryBusy(func() error {
		_, err := s.db.Exec(`INSERT INTO mfa_pending (token, user_id, expires) VALUES (?, ?, ?)`, hashKey(tok), u.ID, mfaNow().Add(pendingTTL).Unix())
		return err
	})
	return tok, err
}

// pendingUser is the account a pending sign-in is for.
func (s *Store) pendingUser(tok string) (User, error) {
	var uid, exp int64
	var fails int
	err := s.db.QueryRow(`SELECT user_id, expires, fails FROM mfa_pending WHERE token = ?`, hashKey(tok)).Scan(&uid, &exp, &fails)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (exp < mfaNow().Unix() || fails >= 5)) {
		return User{}, ErrMFAPending
	}
	if err != nil {
		return User{}, err
	}
	return s.userByID(uid)
}

func (s *Store) pendingFailed(tok string) {
	_ = retryBusy(func() error {
		_, err := s.db.Exec(`UPDATE mfa_pending SET fails = fails + 1 WHERE token = ?`, hashKey(tok))
		return err
	})
}

func (s *Store) endPending(tok string) {
	_ = retryBusy(func() error {
		_, err := s.db.Exec(`DELETE FROM mfa_pending WHERE token = ? OR expires < ?`, hashKey(tok), mfaNow().Unix())
		return err
	})
}

// ---- a session's second factor ------------------------------------------------------------

// markSession records that a session's second factor was given now: at sign-in,
// at a step-up, or when one was set up.
func (s *Store) markSession(tok string, signIn bool) {
	if tok == "" {
		return
	}
	now := mfaNow().UnixMilli()
	_ = retryBusy(func() error {
		var err error
		if signIn {
			_, err = s.db.Exec(`INSERT INTO session_mfa (token, verified, stepup) VALUES (?, ?, ?)
				ON CONFLICT(token) DO UPDATE SET verified = excluded.verified, stepup = excluded.stepup`, hashKey(tok), now, now)
		} else {
			_, err = s.db.Exec(`INSERT INTO session_mfa (token, verified, stepup) VALUES (?, 0, ?)
				ON CONFLICT(token) DO UPDATE SET stepup = excluded.stepup`, hashKey(tok), now)
		}
		return err
	})
}

// steppedUp says whether a session gave a fresh second factor in the last
// few minutes.
func (s *Store) steppedUp(tok string) bool {
	var at int64
	if s.db.QueryRow(`SELECT stepup FROM session_mfa WHERE token = ?`, hashKey(tok)).Scan(&at) != nil {
		return false
	}
	return mfaNow().Sub(time.UnixMilli(at)) <= stepUpWindow()
}

// MFAGate says why a console session may not go on, or nil: the policy
// requires the account to have a second factor and it has none.
func (s *Store) MFAGate(u User) error {
	if s.MFARequired(u) && !s.HasMFA(u) {
		return ErrMFAEnrol
	}
	return nil
}
