// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"time"
)

// A person's restriction (GDPR Art. 18) or correction (Art. 16; the DPDP
// Act's s.12) (point 16.3). Like an erasure request, it keeps only what the
// values were read as and their last four characters (refs), never a value:
// not the one it found the person by, and, for a correction, neither the old
// value nor the new.

const privacyRequestSchema = `
CREATE TABLE IF NOT EXISTS privacy_requests (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  uid        TEXT NOT NULL,
  kind       TEXT NOT NULL CHECK (kind IN ('restrict', 'rectify')),
  state      TEXT NOT NULL CHECK (state IN ('active', 'lifted', 'applied')),
  refs       TEXT NOT NULL,
  ground     TEXT NOT NULL DEFAULT '',
  note       TEXT NOT NULL DEFAULT '',
  places     TEXT NOT NULL DEFAULT '[]',
  branches   TEXT NOT NULL DEFAULT '[]',
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  lifted_by  TEXT NOT NULL DEFAULT '',
  lifted_at  INTEGER,
  lift_why   TEXT NOT NULL DEFAULT ''
);
`

// PrivacyRequest is one request as kept.
type PrivacyRequest struct {
	ID        int64
	UID       string
	Kind      string
	State     string
	Refs      string // JSON: the values as read, by their last four characters
	Ground    string
	Note      string
	Places    string // JSON: a correction's places (schema.table.column), never a value
	Branches  string // JSON: what was done on each branch
	CreatedBy string
	CreatedAt time.Time
	LiftedBy  string
	LiftedAt  *time.Time
	LiftWhy   string
}

// The kinds and states.
const (
	PrivacyRestrict = "restrict"
	PrivacyRectify  = "rectify"
	PrivacyActive   = "active"
	PrivacyLifted   = "lifted"
	PrivacyApplied  = "applied"
)

// ErrNoPrivacyRequest is an id that is not one.
var ErrNoPrivacyRequest = errors.New("no such privacy request")

const privacyRequestCols = `id, uid, kind, state, refs, ground, note, places, branches, created_by, created_at, lifted_by, lifted_at, lift_why`

func scanPrivacyRequest(sc interface{ Scan(...any) error }) (PrivacyRequest, error) {
	var r PrivacyRequest
	var created int64
	var lifted sql.NullInt64
	err := sc.Scan(&r.ID, &r.UID, &r.Kind, &r.State, &r.Refs, &r.Ground, &r.Note, &r.Places, &r.Branches, &r.CreatedBy, &created,
		&r.LiftedBy, &lifted, &r.LiftWhy)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNoPrivacyRequest
	}
	r.CreatedAt = time.UnixMilli(created).UTC()
	r.LiftedAt = msPtr(lifted)
	return r, err
}

// NewPrivacyUID is the name a request's rows carry on each branch.
func NewPrivacyUID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// CreatePrivacyRequest records one.
func (s *Store) CreatePrivacyRequest(r PrivacyRequest) (PrivacyRequest, error) {
	var id int64
	err := retryBusy(func() error {
		res, err := s.db.Exec(`INSERT INTO privacy_requests (uid, kind, state, refs, ground, note, places, branches, created_by, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, r.UID, r.Kind, r.State, r.Refs, r.Ground, r.Note, r.Places, r.Branches, r.CreatedBy, time.Now().UnixMilli())
		if err != nil {
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	if err != nil {
		return PrivacyRequest{}, err
	}
	return s.PrivacyRequestByID(id)
}

// PrivacyRequestByID reads one.
func (s *Store) PrivacyRequestByID(id int64) (PrivacyRequest, error) {
	return scanPrivacyRequest(s.db.QueryRow(`SELECT `+privacyRequestCols+` FROM privacy_requests WHERE id = ?`, id))
}

// PrivacyRequests lists them, newest first.
func (s *Store) PrivacyRequests() ([]PrivacyRequest, error) {
	out := []PrivacyRequest{}
	err := s.each(`SELECT `+privacyRequestCols+` FROM privacy_requests ORDER BY id DESC`, nil, func(rows *sql.Rows) error {
		r, err := scanPrivacyRequest(rows)
		if err == nil {
			out = append(out, r)
		}
		return err
	})
	return out, err
}

// LiftPrivacyRequest records a restriction lifted, and what was done on
// each branch.
func (s *Store) LiftPrivacyRequest(id int64, by, why, branches string) error {
	return retryBusy(func() error {
		_, err := s.db.Exec(`UPDATE privacy_requests SET state = 'lifted', lifted_by = ?, lifted_at = ?, lift_why = ?, branches = ?
			WHERE id = ? AND state = 'active'`, by, time.Now().UnixMilli(), why, branches, id)
		return err
	})
}

// SavePrivacyBranches records what was done on each branch.
func (s *Store) SavePrivacyBranches(id int64, branches string) error {
	return retryBusy(func() error {
		_, err := s.db.Exec(`UPDATE privacy_requests SET branches = ? WHERE id = ?`, branches, id)
		return err
	})
}
