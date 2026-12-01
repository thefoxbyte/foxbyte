// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"database/sql"
	"errors"
	"time"
)

// The breach register (point 16.5) and an erasure request's Article 17(1)
// ground (point 16.4), kept in the install's store. A breach is described in
// words and counts, never with a person's value.

const breachSchema = `
CREATE TABLE IF NOT EXISTS breaches (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  title           TEXT NOT NULL,
  aware_at        INTEGER NOT NULL,
  opened_by       TEXT NOT NULL,
  opened_at       INTEGER NOT NULL,
  nature          TEXT NOT NULL DEFAULT '',
  places          TEXT NOT NULL DEFAULT '[]',
  subjects        INTEGER NOT NULL DEFAULT 0,
  records         INTEGER NOT NULL DEFAULT 0,
  consequences    TEXT NOT NULL DEFAULT '',
  measures        TEXT NOT NULL DEFAULT '',
  authority_at    INTEGER,
  authority_ref   TEXT NOT NULL DEFAULT '',
  people_told     TEXT NOT NULL DEFAULT '',
  people_why      TEXT NOT NULL DEFAULT '',
  board_at        INTEGER,
  board_report_at INTEGER,
  state           TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'closed')),
  closed_by       TEXT NOT NULL DEFAULT '',
  closed_at       INTEGER,
  closed_why      TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS breach_warnings (
  breach_id INTEGER NOT NULL,
  clock     TEXT NOT NULL,
  kind      TEXT NOT NULL,
  at        INTEGER NOT NULL,
  PRIMARY KEY (breach_id, clock, kind)
);
CREATE TABLE IF NOT EXISTS erasure_grounds (
  request_id INTEGER PRIMARY KEY,
  ground     TEXT NOT NULL
);
`

// Breach is one breach as recorded.
type Breach struct {
	ID            int64      `json:"id"`
	Title         string     `json:"title"`
	AwareAt       time.Time  `json:"awareAt"`
	OpenedBy      string     `json:"openedBy"`
	OpenedAt      time.Time  `json:"openedAt"`
	Nature        string     `json:"nature"`
	Places        string     `json:"-"`
	Subjects      int        `json:"subjects"`
	Records       int        `json:"records"`
	Consequences  string     `json:"consequences"`
	Measures      string     `json:"measures"`
	AuthorityAt   *time.Time `json:"authorityAt,omitempty"`
	AuthorityRef  string     `json:"authorityRef"`
	PeopleTold    string     `json:"peopleTold"`
	PeopleWhy     string     `json:"peopleWhy"`
	BoardAt       *time.Time `json:"boardAt,omitempty"`
	BoardReportAt *time.Time `json:"boardReportAt,omitempty"`
	State         string     `json:"state"`
	ClosedBy      string     `json:"closedBy,omitempty"`
	ClosedAt      *time.Time `json:"closedAt,omitempty"`
	ClosedWhy     string     `json:"closedWhy,omitempty"`
}

// ErrNoBreach is an id that is not one.
var ErrNoBreach = errors.New("no such breach")

const breachCols = `id, title, aware_at, opened_by, opened_at, nature, places, subjects, records, consequences, measures,
	authority_at, authority_ref, people_told, people_why, board_at, board_report_at, state, closed_by, closed_at, closed_why`

func scanBreach(sc interface{ Scan(...any) error }) (Breach, error) {
	var b Breach
	var aware, opened int64
	var auth, board, report, closed sql.NullInt64
	err := sc.Scan(&b.ID, &b.Title, &aware, &b.OpenedBy, &opened, &b.Nature, &b.Places, &b.Subjects, &b.Records, &b.Consequences,
		&b.Measures, &auth, &b.AuthorityRef, &b.PeopleTold, &b.PeopleWhy, &board, &report, &b.State, &b.ClosedBy, &closed, &b.ClosedWhy)
	if errors.Is(err, sql.ErrNoRows) {
		return b, ErrNoBreach
	}
	b.AwareAt, b.OpenedAt = time.UnixMilli(aware).UTC(), time.UnixMilli(opened).UTC()
	b.AuthorityAt, b.BoardAt, b.BoardReportAt, b.ClosedAt = msPtr(auth), msPtr(board), msPtr(report), msPtr(closed)
	return b, err
}

func msOrNil(t *time.Time) any {
	if t == nil {
		return nil
	}
	return t.UnixMilli()
}

// OpenBreach records one.
func (s *Store) OpenBreach(b Breach) (Breach, error) {
	var id int64
	err := retryBusy(func() error {
		res, err := s.db.Exec(`INSERT INTO breaches (title, aware_at, opened_by, opened_at, nature, places, subjects, records, consequences, measures)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, b.Title, b.AwareAt.UnixMilli(), b.OpenedBy, time.Now().UnixMilli(), b.Nature, b.Places,
			b.Subjects, b.Records, b.Consequences, b.Measures)
		if err != nil {
			return err
		}
		id, err = res.LastInsertId()
		return err
	})
	if err != nil {
		return Breach{}, err
	}
	return s.BreachByID(id)
}

// SaveBreach writes what can change of an open breach.
func (s *Store) SaveBreach(b Breach) error {
	return retryBusy(func() error {
		_, err := s.db.Exec(`UPDATE breaches SET nature = ?, places = ?, subjects = ?, records = ?, consequences = ?, measures = ?,
			authority_at = ?, authority_ref = ?, people_told = ?, people_why = ?, board_at = ?, board_report_at = ?,
			state = ?, closed_by = ?, closed_at = ?, closed_why = ? WHERE id = ?`,
			b.Nature, b.Places, b.Subjects, b.Records, b.Consequences, b.Measures, msOrNil(b.AuthorityAt), b.AuthorityRef,
			b.PeopleTold, b.PeopleWhy, msOrNil(b.BoardAt), msOrNil(b.BoardReportAt), b.State, b.ClosedBy, msOrNil(b.ClosedAt), b.ClosedWhy, b.ID)
		return err
	})
}

// BreachByID reads one.
func (s *Store) BreachByID(id int64) (Breach, error) {
	return scanBreach(s.db.QueryRow(`SELECT `+breachCols+` FROM breaches WHERE id = ?`, id))
}

// Breaches lists them, newest first.
func (s *Store) Breaches() ([]Breach, error) {
	out := []Breach{}
	err := s.each(`SELECT `+breachCols+` FROM breaches ORDER BY id DESC`, nil, func(rows *sql.Rows) error {
		b, err := scanBreach(rows)
		if err == nil {
			out = append(out, b)
		}
		return err
	})
	return out, err
}

// Warned says whether a breach's clock was warned of, of a kind (24h, late).
func (s *Store) Warned(id int64, clock, kind string) bool {
	var n int
	_ = s.db.QueryRow(`SELECT count(*) FROM breach_warnings WHERE breach_id = ? AND clock = ? AND kind = ?`, id, clock, kind).Scan(&n)
	return n > 0
}

// MarkWarned records a warning delivered.
func (s *Store) MarkWarned(id int64, clock, kind string) error {
	return retryBusy(func() error {
		_, err := s.db.Exec(`INSERT INTO breach_warnings (breach_id, clock, kind, at) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING`,
			id, clock, kind, time.Now().UnixMilli())
		return err
	})
}

// SetErasureGround records an erasure request's Article 17(1) ground.
func (s *Store) SetErasureGround(id int64, ground string) error {
	return retryBusy(func() error {
		_, err := s.db.Exec(`INSERT INTO erasure_grounds (request_id, ground) VALUES (?, ?)
			ON CONFLICT(request_id) DO UPDATE SET ground = excluded.ground`, id, ground)
		return err
	})
}

// ErasureGround is an erasure request's Article 17(1) ground, or "".
func (s *Store) ErasureGround(id int64) string {
	var g string
	_ = s.db.QueryRow(`SELECT ground FROM erasure_grounds WHERE request_id = ?`, id).Scan(&g)
	return g
}
