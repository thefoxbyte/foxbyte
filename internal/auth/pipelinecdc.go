// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Change data capture's setups (point 2.3): one per pipeline branch, made by
// `fox pipeline cdc setup`. The control plane reads them to watch each slot
// even when no run does, so the source's connection string is kept here,
// sealed as the single sign-on secrets are.
const pipelineCDCSchema = `
CREATE TABLE IF NOT EXISTS pipeline_cdc (
  branch      TEXT PRIMARY KEY,
  slot        TEXT NOT NULL,
  publication TEXT NOT NULL,
  tables      TEXT NOT NULL,
  sealed      TEXT NOT NULL,
  max_wal     INTEGER NOT NULL,
  max_idle    INTEGER NOT NULL,
  created     INTEGER NOT NULL,
  created_by  TEXT NOT NULL,
  last_read   INTEGER NOT NULL DEFAULT 0,
  dropped     INTEGER NOT NULL DEFAULT 0,
  dropped_why TEXT NOT NULL DEFAULT ''
);`

// CDCSetup is one pipeline branch's change data capture, without its source.
type CDCSetup struct {
	Branch      string        `json:"branch"`
	Slot        string        `json:"slot"`
	Publication string        `json:"publication"`
	Tables      []string      `json:"tables"`
	MaxWAL      int64         `json:"max_retained_wal"`
	MaxIdle     time.Duration `json:"max_idle_ns"`
	Created     int64         `json:"created"`
	CreatedBy   string        `json:"created_by"`
	LastRead    int64         `json:"last_read"` // the last run that read the slot, or setup
	Dropped     int64         `json:"dropped"`   // when FoxByte dropped the slot; 0 while it stands
	DroppedWhy  string        `json:"dropped_why,omitempty"`
}

// ErrNoCDC is returned for a branch with no change data capture set up.
var ErrNoCDC = errors.New("change data capture is not set up for this branch")

// SetCDC records a setup, its source sealed. A setup made again replaces it.
func (s *Store) SetCDC(c CDCSetup, source string) error {
	sealed, err := seal([]byte(source))
	if err != nil {
		return err
	}
	now := time.Now().Unix()
	_, err = s.db.Exec(`INSERT INTO pipeline_cdc (branch, slot, publication, tables, sealed, max_wal, max_idle, created, created_by, last_read)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (branch) DO UPDATE SET slot = excluded.slot, publication = excluded.publication, tables = excluded.tables,
		  sealed = excluded.sealed, max_wal = excluded.max_wal, max_idle = excluded.max_idle, created = excluded.created,
		  created_by = excluded.created_by, last_read = excluded.last_read, dropped = 0, dropped_why = ''`,
		c.Branch, c.Slot, c.Publication, strings.Join(c.Tables, ","), sealed, c.MaxWAL, int64(c.MaxIdle/time.Second), now, c.CreatedBy, now)
	return err
}

const cdcCols = `branch, slot, publication, tables, max_wal, max_idle, created, created_by, last_read, dropped, dropped_why`

func scanCDC(r interface{ Scan(...any) error }) (CDCSetup, error) {
	var c CDCSetup
	var tables string
	var idle int64
	err := r.Scan(&c.Branch, &c.Slot, &c.Publication, &tables, &c.MaxWAL, &idle, &c.Created, &c.CreatedBy, &c.LastRead, &c.Dropped, &c.DroppedWhy)
	if tables != "" {
		c.Tables = strings.Split(tables, ",")
	}
	c.MaxIdle = time.Duration(idle) * time.Second
	return c, err
}

// CDC is one branch's setup.
func (s *Store) CDC(branchName string) (CDCSetup, error) {
	c, err := scanCDC(s.db.QueryRow(`SELECT `+cdcCols+` FROM pipeline_cdc WHERE branch = ?`, branchName))
	if errors.Is(err, sql.ErrNoRows) {
		return c, ErrNoCDC
	}
	return c, err
}

// CDCs lists every setup, by branch.
func (s *Store) CDCs() ([]CDCSetup, error) {
	rows, err := s.db.Query(`SELECT ` + cdcCols + ` FROM pipeline_cdc ORDER BY branch`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CDCSetup
	for rows.Next() {
		c, err := scanCDC(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CDCSource is a setup's source connection string, unsealed.
func (s *Store) CDCSource(branchName string) (string, error) {
	var sealed string
	err := s.db.QueryRow(`SELECT sealed FROM pipeline_cdc WHERE branch = ?`, branchName).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNoCDC
	}
	if err != nil {
		return "", err
	}
	b, err := unseal(sealed)
	return string(b), err
}

// CDCRead records that a run read the slot: the idle clock starts again, and
// a slot dropped before has been made again by that run.
func (s *Store) CDCRead(branchName string) error {
	_, err := s.db.Exec(`UPDATE pipeline_cdc SET last_read = ?, dropped = 0, dropped_why = '' WHERE branch = ?`, time.Now().Unix(), branchName)
	return err
}

// CDCDropped records that FoxByte dropped the slot, and why.
func (s *Store) CDCDropped(branchName, why string) error {
	_, err := s.db.Exec(`UPDATE pipeline_cdc SET dropped = ?, dropped_why = ? WHERE branch = ?`, time.Now().Unix(), why, branchName)
	return err
}

// DeleteCDC forgets a setup.
func (s *Store) DeleteCDC(branchName string) error {
	_, err := s.db.Exec(`DELETE FROM pipeline_cdc WHERE branch = ?`, branchName)
	return err
}
