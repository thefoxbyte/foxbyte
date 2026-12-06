// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"
)

// An intake key is what the customer's own application holds to file a
// person's rights request in the register (review follow-up A2, decided
// 6 Dec 2026), so that the application server never holds an admin's key.
//
//	intake key   rqk_   file a rights request, and read the status of those
//	                    it filed. Nothing else.
//
// It has no scope and a kind, so the control plane's Authn refuses it (it
// accepts only an empty scope and an empty kind), the branch stream and
// realtime doors refuse it (they need a scope), and the Gateway and the MCP
// server refuse it by kind. Only UserForIntake accepts it.
const (
	// KindIntake marks a key minted for filing rights requests.
	KindIntake = "intake"
	// IntakeKeyPrefix begins one, so a key found in a config file says at a
	// glance what it could have done.
	IntakeKeyPrefix = "rqk_"
)

// ErrNoIntakeKey is an id that is not an intake key.
var ErrNoIntakeKey = errors.New("no such intake key")

// IntakeKey is one, without its secret, which is not stored.
type IntakeKey struct {
	KeyInfo
	Owner    string `json:"owner"`
	LastUsed int64  `json:"lastUsed,omitempty"`
}

// CreateIntakeKey mints one for an admin's application and returns the
// secret, shown once.
func (s *Store) CreateIntakeKey(userID int64, name string) (string, KeyInfo, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "intake"
	}
	secret := IntakeKeyPrefix + randToken(24)
	id := randToken(8)
	prefix := secret[:12]
	now := time.Now().Unix()
	if _, err := s.db.Exec(
		`INSERT INTO api_keys(id,user_id,name,key_hash,prefix,created,scope,kind) VALUES(?,?,?,?,?,?,?,?)`,
		id, userID, name, hashKey(secret), prefix, now, "", KindIntake); err != nil {
		return "", KeyInfo{}, err
	}
	return secret, KeyInfo{ID: id, Name: name, Prefix: prefix, Created: now, Kind: KindIntake}, nil
}

// IntakeKeys lists every intake key, whoever made it.
func (s *Store) IntakeKeys() ([]IntakeKey, error) {
	out := []IntakeKey{}
	err := s.each(`SELECT k.id, k.name, k.prefix, k.created, k.last_used, coalesce(u.email, '') FROM api_keys k
		LEFT JOIN users u ON u.id = k.user_id WHERE k.kind = ? ORDER BY k.created DESC`, []any{KindIntake},
		func(rows *sql.Rows) error {
			var k IntakeKey
			var used sql.NullInt64
			if err := rows.Scan(&k.ID, &k.Name, &k.Prefix, &k.Created, &used, &k.Owner); err != nil {
				return err
			}
			k.Kind, k.LastUsed = KindIntake, used.Int64
			out = append(out, k)
			return nil
		})
	return out, err
}

// RevokeIntakeKey removes one, whoever made it; an admin's call.
func (s *Store) RevokeIntakeKey(id string) (IntakeKey, error) {
	ks, err := s.IntakeKeys()
	if err != nil {
		return IntakeKey{}, err
	}
	for _, k := range ks {
		if k.ID == strings.TrimSpace(id) {
			_, err := s.db.Exec(`DELETE FROM api_keys WHERE id = ? AND kind = ?`, k.ID, KindIntake)
			return k, err
		}
	}
	return IntakeKey{}, ErrNoIntakeKey
}

// UserForIntake authenticates the intake door: an intake key, and nothing
// else, not even an admin's session (the register's own endpoints are for
// those). It answers the key's id and name, which the requests it files are
// kept under.
func (s *Store) UserForIntake(r *http.Request) (User, IntakeKey, bool) {
	key := bearerKey(r)
	if !strings.HasPrefix(key, IntakeKeyPrefix) {
		return User{}, IntakeKey{}, false
	}
	u, scope, kind, ok := s.VerifyKeyKind(key)
	if !ok || scope != "" || kind != KindIntake {
		return User{}, IntakeKey{}, false
	}
	var k IntakeKey
	if err := s.db.QueryRow(`SELECT id, name, prefix, created FROM api_keys WHERE key_hash = ?`, hashKey(key)).
		Scan(&k.ID, &k.Name, &k.Prefix, &k.Created); err != nil {
		return User{}, IntakeKey{}, false
	}
	k.Kind, k.Owner = KindIntake, u.Email
	return u, k, true
}
