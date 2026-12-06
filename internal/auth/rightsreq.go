// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"database/sql"
	"errors"
	"time"
)

// The rights-request register (review follow-up A2): a person's request under
// the DPDP Act (ss.11–14) or the GDPR (Arts. 15–21), as the customer received
// it, with its clock, who verified the person and how, the actions FoxByte
// took for it, and its outcome. Receiving the request and answering the
// person stay with the customer (founders, 5 Nov 2026), so the register keeps
// no way to reach the person: the customer's own reference, what kind of
// identifier the person gave, and its last four characters.

const rightsRequestSchema = `
CREATE TABLE IF NOT EXISTS rights_requests (
  id                 INTEGER PRIMARY KEY AUTOINCREMENT,
  law                TEXT NOT NULL,
  kind               TEXT NOT NULL,
  ref                TEXT NOT NULL DEFAULT '',
  ident_kind         TEXT NOT NULL,
  ident_last4        TEXT NOT NULL,
  received_at        INTEGER NOT NULL,
  due_at             INTEGER NOT NULL,
  filed_by           TEXT NOT NULL,
  filed_via          TEXT NOT NULL,
  filed_at           INTEGER NOT NULL,
  note               TEXT NOT NULL DEFAULT '',
  verified_at        INTEGER,
  verified_by        TEXT NOT NULL DEFAULT '',
  verify_method      TEXT NOT NULL DEFAULT '',
  verify_note        TEXT NOT NULL DEFAULT '',
  verify_recorded_by TEXT NOT NULL DEFAULT '',
  extended_at        INTEGER,
  extend_why         TEXT NOT NULL DEFAULT '',
  state              TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'closed')),
  outcome            TEXT NOT NULL DEFAULT '',
  outcome_note       TEXT NOT NULL DEFAULT '',
  closed_by          TEXT NOT NULL DEFAULT '',
  closed_at          INTEGER
);
CREATE TABLE IF NOT EXISTS rights_request_links (
  request_id INTEGER NOT NULL,
  action     TEXT NOT NULL,
  ref        TEXT NOT NULL DEFAULT '',
  detail     TEXT NOT NULL DEFAULT '',
  by_whom    TEXT NOT NULL,
  at         INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS rights_request_warnings (
  request_id INTEGER NOT NULL,
  kind       TEXT NOT NULL,
  at         INTEGER NOT NULL,
  PRIMARY KEY (request_id, kind)
);
`

// RightsRequest is one request as kept.
type RightsRequest struct {
	ID               int64      `json:"id"`
	Law              string     `json:"law"`
	Kind             string     `json:"kind"`
	Ref              string     `json:"ref"`
	IdentKind        string     `json:"identifierKind"`
	IdentLast4       string     `json:"identifierLast4"`
	ReceivedAt       time.Time  `json:"receivedAt"`
	DueAt            time.Time  `json:"dueAt"`
	FiledBy          string     `json:"filedBy"`
	FiledVia         string     `json:"filedVia"`
	FiledAt          time.Time  `json:"filedAt"`
	Note             string     `json:"note"`
	VerifiedAt       *time.Time `json:"verifiedAt,omitempty"`
	VerifiedBy       string     `json:"verifiedBy,omitempty"`
	VerifyMethod     string     `json:"verifyMethod,omitempty"`
	VerifyNote       string     `json:"verifyNote,omitempty"`
	VerifyRecordedBy string     `json:"verifyRecordedBy,omitempty"`
	ExtendedAt       *time.Time `json:"extendedAt,omitempty"`
	ExtendWhy        string     `json:"extendWhy,omitempty"`
	State            string     `json:"state"`
	Outcome          string     `json:"outcome,omitempty"`
	OutcomeNote      string     `json:"outcomeNote,omitempty"`
	ClosedBy         string     `json:"closedBy,omitempty"`
	ClosedAt         *time.Time `json:"closedAt,omitempty"`
}

// RightsLink is one action FoxByte took for a request.
type RightsLink struct {
	Action string    `json:"action"` // erasure, access, rectify, restrict
	Ref    string    `json:"ref"`    // the action's own id, where it has one
	Detail string    `json:"detail"` // counts and places, never a value
	By     string    `json:"by"`
	At     time.Time `json:"at"`
}

// ErrNoRightsRequest is an id that is not one.
var ErrNoRightsRequest = errors.New("no such rights request")

const rightsRequestCols = `id, law, kind, ref, ident_kind, ident_last4, received_at, due_at, filed_by, filed_via, filed_at, note,
	verified_at, verified_by, verify_method, verify_note, verify_recorded_by, extended_at, extend_why,
	state, outcome, outcome_note, closed_by, closed_at`

func scanRightsRequest(sc interface{ Scan(...any) error }) (RightsRequest, error) {
	var r RightsRequest
	var received, due, filed int64
	var verified, extended, closed sql.NullInt64
	err := sc.Scan(&r.ID, &r.Law, &r.Kind, &r.Ref, &r.IdentKind, &r.IdentLast4, &received, &due, &r.FiledBy, &r.FiledVia, &filed, &r.Note,
		&verified, &r.VerifiedBy, &r.VerifyMethod, &r.VerifyNote, &r.VerifyRecordedBy, &extended, &r.ExtendWhy,
		&r.State, &r.Outcome, &r.OutcomeNote, &r.ClosedBy, &closed)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNoRightsRequest
	}
	r.ReceivedAt, r.DueAt, r.FiledAt = time.UnixMilli(received).UTC(), time.UnixMilli(due).UTC(), time.UnixMilli(filed).UTC()
	r.VerifiedAt, r.ExtendedAt, r.ClosedAt = msPtr(verified), msPtr(extended), msPtr(closed)
	return r, err
}

// FileRightsRequest records one, and its verification when it came with one.
func (s *Store) FileRightsRequest(r RightsRequest) (RightsRequest, error) {
	var id int64
	err := retryBusy(func() error {
		res, err := s.db.Exec(`INSERT INTO rights_requests (law, kind, ref, ident_kind, ident_last4, received_at, due_at, filed_by, filed_via, filed_at, note,
			verified_at, verified_by, verify_method, verify_note, verify_recorded_by)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.Law, r.Kind, r.Ref, r.IdentKind, r.IdentLast4, r.ReceivedAt.UnixMilli(), r.DueAt.UnixMilli(), r.FiledBy, r.FiledVia,
			time.Now().UnixMilli(), r.Note, msOrNil(r.VerifiedAt), r.VerifiedBy, r.VerifyMethod, r.VerifyNote, r.VerifyRecordedBy)
		if err != nil {
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	if err != nil {
		return RightsRequest{}, err
	}
	return s.RightsRequestByID(id)
}

// SaveRightsRequest writes what can change of a request.
func (s *Store) SaveRightsRequest(r RightsRequest) error {
	return retryBusy(func() error {
		_, err := s.db.Exec(`UPDATE rights_requests SET due_at = ?, verified_at = ?, verified_by = ?, verify_method = ?, verify_note = ?,
			verify_recorded_by = ?, extended_at = ?, extend_why = ?, state = ?, outcome = ?, outcome_note = ?, closed_by = ?, closed_at = ?
			WHERE id = ?`,
			r.DueAt.UnixMilli(), msOrNil(r.VerifiedAt), r.VerifiedBy, r.VerifyMethod, r.VerifyNote, r.VerifyRecordedBy,
			msOrNil(r.ExtendedAt), r.ExtendWhy, r.State, r.Outcome, r.OutcomeNote, r.ClosedBy, msOrNil(r.ClosedAt), r.ID)
		return err
	})
}

// RightsRequestByID reads one.
func (s *Store) RightsRequestByID(id int64) (RightsRequest, error) {
	return scanRightsRequest(s.db.QueryRow(`SELECT `+rightsRequestCols+` FROM rights_requests WHERE id = ?`, id))
}

// RightsRequests lists them, newest first; via, when not empty, only those
// filed that way (an intake key reads only its own).
func (s *Store) RightsRequests(via string) ([]RightsRequest, error) {
	q, args := `SELECT `+rightsRequestCols+` FROM rights_requests ORDER BY id DESC`, []any(nil)
	if via != "" {
		q, args = `SELECT `+rightsRequestCols+` FROM rights_requests WHERE filed_via = ? ORDER BY id DESC`, []any{via}
	}
	out := []RightsRequest{}
	err := s.each(q, args, func(rows *sql.Rows) error {
		r, err := scanRightsRequest(rows)
		if err == nil {
			out = append(out, r)
		}
		return err
	})
	return out, err
}

// LinkRightsRequest records an action taken for a request.
func (s *Store) LinkRightsRequest(id int64, l RightsLink) error {
	return retryBusy(func() error {
		_, err := s.db.Exec(`INSERT INTO rights_request_links (request_id, action, ref, detail, by_whom, at) VALUES (?, ?, ?, ?, ?, ?)`,
			id, l.Action, l.Ref, l.Detail, l.By, time.Now().UnixMilli())
		return err
	})
}

// RightsLinks are a request's actions, oldest first.
func (s *Store) RightsLinks(id int64) ([]RightsLink, error) {
	out := []RightsLink{}
	err := s.each(`SELECT action, ref, detail, by_whom, at FROM rights_request_links WHERE request_id = ? ORDER BY rowid`, []any{id},
		func(rows *sql.Rows) error {
			var l RightsLink
			var at int64
			if err := rows.Scan(&l.Action, &l.Ref, &l.Detail, &l.By, &at); err != nil {
				return err
			}
			l.At = time.UnixMilli(at).UTC()
			out = append(out, l)
			return nil
		})
	return out, err
}

// RightsWarned says whether a request was warned of, of a kind (7d, late).
func (s *Store) RightsWarned(id int64, kind string) bool {
	var n int
	_ = s.db.QueryRow(`SELECT count(*) FROM rights_request_warnings WHERE request_id = ? AND kind = ?`, id, kind).Scan(&n)
	return n > 0
}

// MarkRightsWarned records a warning delivered.
func (s *Store) MarkRightsWarned(id int64, kind string) error {
	return retryBusy(func() error {
		_, err := s.db.Exec(`INSERT INTO rights_request_warnings (request_id, kind, at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING`,
			id, kind, time.Now().UnixMilli())
		return err
	})
}
