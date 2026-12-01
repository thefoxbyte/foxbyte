// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Access review campaigns (point 4.9), and accounts disabled by one. A
// campaign is a snapshot of the access that grants power, one line each,
// approved or revoked by an admin who is not the line's own account, then
// signed off by an admin: the lines' digest goes into the security log.

const campaignSchema = `
CREATE TABLE IF NOT EXISTS review_campaigns (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  name        TEXT NOT NULL,
  created_by  TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  deadline    INTEGER NOT NULL,
  state       TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'signed')),
  signed_by   TEXT NOT NULL DEFAULT '',
  signed_at   INTEGER,
  digest      TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS review_lines (
  campaign_id INTEGER NOT NULL,
  n           INTEGER NOT NULL,
  kind        TEXT NOT NULL,
  account     TEXT NOT NULL,
  ref         TEXT NOT NULL DEFAULT '',
  what        TEXT NOT NULL,
  detail      TEXT NOT NULL DEFAULT '',
  group_given TEXT NOT NULL DEFAULT '',
  decision    TEXT NOT NULL DEFAULT '' CHECK (decision IN ('', 'approve', 'revoke')),
  decided_by  TEXT NOT NULL DEFAULT '',
  decided_at  INTEGER,
  note        TEXT NOT NULL DEFAULT '',
  outcome     TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (campaign_id, n)
);
CREATE TABLE IF NOT EXISTS disabled_accounts (
  user_id INTEGER PRIMARY KEY,
  why     TEXT NOT NULL,
  by      TEXT NOT NULL,
  at      INTEGER NOT NULL
);
`

// Campaign is one campaign as kept.
type Campaign struct {
	ID        int64      `json:"id"`
	Name      string     `json:"name"`
	CreatedBy string     `json:"createdBy"`
	CreatedAt time.Time  `json:"createdAt"`
	Deadline  time.Time  `json:"deadline"`
	State     string     `json:"state"`
	SignedBy  string     `json:"signedBy,omitempty"`
	SignedAt  *time.Time `json:"signedAt,omitempty"`
	Digest    string     `json:"digest,omitempty"`
}

// CampaignLine is one line: a piece of access, and what was decided.
type CampaignLine struct {
	N          int        `json:"n"`
	Kind       string     `json:"kind"` // account, admin, key, vault, unmask
	Account    string     `json:"account"`
	Ref        string     `json:"ref"` // the key's id, the grant's id, the branch: what revoking acts on
	What       string     `json:"what"`
	Detail     string     `json:"detail"`
	GroupGiven string     `json:"groupGiven,omitempty"` // the group that gives it: revoked there, not here
	Decision   string     `json:"decision"`
	DecidedBy  string     `json:"decidedBy,omitempty"`
	DecidedAt  *time.Time `json:"decidedAt,omitempty"`
	Note       string     `json:"note,omitempty"`
	Outcome    string     `json:"outcome,omitempty"` // what revoking did
}

var (
	ErrNoCampaign     = errors.New("no such review campaign")
	ErrNoCampaignLine = errors.New("no such line in that campaign")
)

const campaignCols = `id, name, created_by, created_at, deadline, state, signed_by, signed_at, digest`

func scanCampaign(sc interface{ Scan(...any) error }) (Campaign, error) {
	var c Campaign
	var created, deadline int64
	var signed sql.NullInt64
	err := sc.Scan(&c.ID, &c.Name, &c.CreatedBy, &created, &deadline, &c.State, &c.SignedBy, &signed, &c.Digest)
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNoCampaign
	}
	c.CreatedAt, c.Deadline, c.SignedAt = time.UnixMilli(created).UTC(), time.UnixMilli(deadline).UTC(), msPtr(signed)
	return c, err
}

// CreateCampaign records a campaign and its lines, in one transaction.
func (s *Store) CreateCampaign(name, by string, deadline time.Time, lines []CampaignLine) (Campaign, error) {
	var id int64
	err := retryBusy(func() error {
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		res, err := tx.Exec(`INSERT INTO review_campaigns (name, created_by, created_at, deadline) VALUES (?, ?, ?, ?)`,
			name, by, time.Now().UnixMilli(), deadline.UnixMilli())
		if err != nil {
			return err
		}
		if id, err = res.LastInsertId(); err != nil {
			return err
		}
		for i, l := range lines {
			if _, err := tx.Exec(`INSERT INTO review_lines (campaign_id, n, kind, account, ref, what, detail, group_given) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
				id, i+1, l.Kind, l.Account, l.Ref, l.What, l.Detail, l.GroupGiven); err != nil {
				return err
			}
		}
		return tx.Commit()
	})
	if err != nil {
		return Campaign{}, err
	}
	return s.CampaignByID(id)
}

// CampaignByID reads one.
func (s *Store) CampaignByID(id int64) (Campaign, error) {
	return scanCampaign(s.db.QueryRow(`SELECT `+campaignCols+` FROM review_campaigns WHERE id = ?`, id))
}

// Campaigns lists them, newest first.
func (s *Store) Campaigns() ([]Campaign, error) {
	out := []Campaign{}
	err := s.each(`SELECT `+campaignCols+` FROM review_campaigns ORDER BY id DESC`, nil, func(rows *sql.Rows) error {
		c, err := scanCampaign(rows)
		if err == nil {
			out = append(out, c)
		}
		return err
	})
	return out, err
}

// CampaignLines reads a campaign's lines, in order.
func (s *Store) CampaignLines(id int64) ([]CampaignLine, error) {
	out := []CampaignLine{}
	err := s.each(`SELECT n, kind, account, ref, what, detail, group_given, decision, decided_by, decided_at, note, outcome
		FROM review_lines WHERE campaign_id = ? ORDER BY n`, []any{id}, func(rows *sql.Rows) error {
		var l CampaignLine
		var at sql.NullInt64
		if err := rows.Scan(&l.N, &l.Kind, &l.Account, &l.Ref, &l.What, &l.Detail, &l.GroupGiven, &l.Decision, &l.DecidedBy, &at, &l.Note, &l.Outcome); err != nil {
			return err
		}
		l.DecidedAt = msPtr(at)
		out = append(out, l)
		return nil
	})
	return out, err
}

// DecideLine records a line's decision and what it did.
func (s *Store) DecideLine(id int64, n int, decision, by, note, outcome string) error {
	var changed int64
	err := retryBusy(func() error {
		res, err := s.db.Exec(`UPDATE review_lines SET decision = ?, decided_by = ?, decided_at = ?, note = ?, outcome = ?
			WHERE campaign_id = ? AND n = ?
			AND EXISTS (SELECT 1 FROM review_campaigns c WHERE c.id = review_lines.campaign_id AND c.state = 'open')`,
			decision, by, time.Now().UnixMilli(), note, outcome, id, n)
		if err == nil {
			changed, _ = res.RowsAffected()
		}
		return err
	})
	if err == nil && changed == 0 {
		return ErrNoCampaignLine
	}
	return err
}

// SignCampaign seals it.
func (s *Store) SignCampaign(id int64, by, digest string) error {
	return retryBusy(func() error {
		// Open, and with no line undecided: another admin's decision
		// cannot slip in between the check and the seal.
		res, err := s.db.Exec(`UPDATE review_campaigns SET state = 'signed', signed_by = ?, signed_at = ?, digest = ?
			WHERE id = ? AND state = 'open' AND NOT EXISTS (SELECT 1 FROM review_lines WHERE campaign_id = ? AND decision = '')`,
			by, time.Now().UnixMilli(), digest, id, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return fmt.Errorf("campaign %d is not open, or a line is undecided", id)
		}
		return nil
	})
}

// ---- disabled accounts ---------------------------------------------------------------------

// ErrDisabled is a sign-in of an account a review disabled.
var ErrDisabled = errors.New("this account was disabled by an access review; an admin can enable it again")

// DisableAccount ends an account's sessions, revokes its keys and refuses
// its sign-ins until an admin enables it. It says how many of each went.
func (s *Store) DisableAccount(userID int64, why, by string) (sessions, keys int64, err error) {
	err = retryBusy(func() error {
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err := tx.Exec(`INSERT INTO disabled_accounts (user_id, why, by, at) VALUES (?, ?, ?, ?)
			ON CONFLICT(user_id) DO UPDATE SET why = excluded.why, by = excluded.by, at = excluded.at`, userID, why, by, time.Now().UnixMilli()); err != nil {
			return err
		}
		r, err := tx.Exec(`DELETE FROM sessions WHERE user_id = ?`, userID)
		if err != nil {
			return err
		}
		sessions, _ = r.RowsAffected()
		// A sign-in waiting for its second factor ends too.
		if _, err := tx.Exec(`DELETE FROM mfa_pending WHERE user_id = ?`, userID); err != nil {
			return err
		}
		r, err = tx.Exec(`DELETE FROM api_keys WHERE user_id = ?`, userID)
		if err != nil {
			return err
		}
		keys, _ = r.RowsAffected()
		return tx.Commit()
	})
	return sessions, keys, err
}

// EnableAccount lets it sign in again; its keys and sessions do not come back.
func (s *Store) EnableAccount(userID int64) (bool, error) {
	var n int64
	err := retryBusy(func() error {
		r, err := s.db.Exec(`DELETE FROM disabled_accounts WHERE user_id = ?`, userID)
		if err == nil {
			n, _ = r.RowsAffected()
		}
		return err
	})
	return n > 0, err
}

// IsDisabled says whether a review disabled an account.
func (s *Store) IsDisabled(userID int64) bool {
	var n int
	_ = s.db.QueryRow(`SELECT count(*) FROM disabled_accounts WHERE user_id = ?`, userID).Scan(&n)
	return n > 0
}
