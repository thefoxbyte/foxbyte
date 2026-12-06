// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"database/sql"
	"errors"
	"time"
)

// A Significant Data Fiduciary's audit packs (review follow-up A4): each pack
// made, by the hash of what it holds, and whether it was given to the
// auditor, which closes its cycle; and the cycle warnings sent, once each.
// The SDF status and the transfers map are settings in the state directory.

const sdfSchema = `
CREATE TABLE IF NOT EXISTS sdf_packs (
  hash      TEXT PRIMARY KEY,
  cycle     INTEGER NOT NULL DEFAULT 0,
  since     INTEGER NOT NULL,
  until     INTEGER NOT NULL,
  made_by   TEXT NOT NULL,
  made_at   INTEGER NOT NULL,
  given_to  TEXT NOT NULL DEFAULT '',
  given_by  TEXT NOT NULL DEFAULT '',
  given_at  INTEGER
);
CREATE TABLE IF NOT EXISTS sdf_warnings (
  cycle INTEGER NOT NULL,
  kind  TEXT NOT NULL,
  at    INTEGER NOT NULL,
  PRIMARY KEY (cycle, kind)
);
`

// SDFPack is one audit pack as recorded: never its content, only its hash.
type SDFPack struct {
	Hash    string     `json:"hash"`
	Cycle   int        `json:"cycle"` // 0: a period of its own (--since/--until)
	Since   time.Time  `json:"since"`
	Until   time.Time  `json:"until"`
	MadeBy  string     `json:"madeBy"`
	MadeAt  time.Time  `json:"madeAt"`
	GivenTo string     `json:"givenTo,omitempty"`
	GivenBy string     `json:"givenBy,omitempty"`
	GivenAt *time.Time `json:"givenAt,omitempty"`
}

// ErrNoSDFPack is a hash no pack was made with.
var ErrNoSDFPack = errors.New("no audit pack was made with that hash")

const sdfPackCols = `hash, cycle, since, until, made_by, made_at, given_to, given_by, given_at`

func scanSDFPack(sc interface{ Scan(...any) error }) (SDFPack, error) {
	var p SDFPack
	var since, until, made int64
	var given sql.NullInt64
	err := sc.Scan(&p.Hash, &p.Cycle, &since, &until, &p.MadeBy, &made, &p.GivenTo, &p.GivenBy, &given)
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrNoSDFPack
	}
	p.Since, p.Until, p.MadeAt = time.UnixMilli(since).UTC(), time.UnixMilli(until).UTC(), time.UnixMilli(made).UTC()
	p.GivenAt = msPtr(given)
	return p, err
}

// RecordSDFPack records a pack made; the same pack made again keeps its
// first record.
func (s *Store) RecordSDFPack(p SDFPack) error {
	return retryBusy(func() error {
		_, err := s.db.Exec(`INSERT INTO sdf_packs (hash, cycle, since, until, made_by, made_at) VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT(hash) DO NOTHING`, p.Hash, p.Cycle, p.Since.UnixMilli(), p.Until.UnixMilli(), p.MadeBy, time.Now().UnixMilli())
		return err
	})
}

// SDFPackByHash is one pack's record.
func (s *Store) SDFPackByHash(hash string) (SDFPack, error) {
	return scanSDFPack(s.db.QueryRow(`SELECT `+sdfPackCols+` FROM sdf_packs WHERE hash = ?`, hash))
}

// SDFPacks is every pack made, newest first.
func (s *Store) SDFPacks() ([]SDFPack, error) {
	rows, err := s.db.Query(`SELECT ` + sdfPackCols + ` FROM sdf_packs ORDER BY made_at DESC, hash`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SDFPack{}
	for rows.Next() {
		p, err := scanSDFPack(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GiveSDFPack records a pack given to the auditor. Once.
func (s *Store) GiveSDFPack(hash, to, by string, at time.Time) error {
	return retryBusy(func() error {
		res, err := s.db.Exec(`UPDATE sdf_packs SET given_to = ?, given_by = ?, given_at = ? WHERE hash = ? AND given_at IS NULL`,
			to, by, at.UnixMilli(), hash)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNoSDFPack
		}
		return nil
	})
}

// SDFWarned reports whether a cycle's warning was delivered.
func (s *Store) SDFWarned(cycle int, kind string) bool {
	var n int
	_ = s.db.QueryRow(`SELECT count(*) FROM sdf_warnings WHERE cycle = ? AND kind = ?`, cycle, kind).Scan(&n)
	return n > 0
}

// MarkSDFWarned records a cycle's warning delivered.
func (s *Store) MarkSDFWarned(cycle int, kind string) error {
	return retryBusy(func() error {
		_, err := s.db.Exec(`INSERT INTO sdf_warnings (cycle, kind, at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING`, cycle, kind, time.Now().UnixMilli())
		return err
	})
}
