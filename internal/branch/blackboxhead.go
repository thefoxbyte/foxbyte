// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

// The Blackbox's newest entry, recorded outside the database (review B2).
//
// The hash chain catches an entry changed or removed in the middle: every
// hash after it breaks. It cannot catch the newest entries removed from the
// end, since what is left is still a whole chain; and bb.ledger_head, which
// remembers the last id, is in the same database, where whoever removed the
// entries can rewrite it too. Enterprise's signed anchors catch that. This
// catches it in every edition, from a record kept outside the database: each
// branch's newest entry, its id and hash, written by the control plane every
// minute and at each verify. An entry the record names that is gone, or has
// another hash now, is reported, in `fox blackbox verify`, the integrity
// report and `fox check`, and once in the security log.
//
// It is not signed. It holds against the database's own users (a branch's
// superuser, an application's role), who cannot reach this file; it does not
// hold against root on this machine, who can rewrite it with the database.
// Signed anchors, copied off the machine, are what hold there (Enterprise).
// It is kept beside the anchors: under FOX_ANCHOR_DIR when that is set, which
// can be a mount elsewhere.
//
// FoxByte's own commands that move a Blackbox back move its record with it,
// and say so in the security log: a branch deleted, reset or remade, a
// pipeline run rolled back, an HA failover and failback. Each holds the
// branch's lock while it does, and the check takes the same lock, so it
// never sees one half done. Anything else is reported until an admin, having
// looked, accepts the Blackbox as it is (`fox blackbox head accept`).

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/ledger"
	"github.com/thefoxbyte/foxbyte/internal/safego"
)

const (
	// BlackboxHeadFormat names a record's layout.
	BlackboxHeadFormat = "fox-blackbox-head/1"
	// Beside the branches' anchor directories: no branch name starts with '_'.
	// The files are not .json, so neither the anchor reader nor the mirror,
	// which copy anchors off the machine, take them for anchors.
	blackboxHeadDirName = "_blackbox-head"
	blackboxHeadEvery   = time.Minute
	// How long the minute's check waits for a branch another command holds:
	// a moment, then it is checked the next minute.
	blackboxHeadTickWait = 2 * time.Second
	// BlackboxHeadVerifyWait is how long a verify waits for it.
	BlackboxHeadVerifyWait = 15 * time.Second
)

// BlackboxHead is a branch's record.
type BlackboxHead struct {
	Format string `json:"format"`
	Branch string `json:"branch"`
	// ID and Hash are the newest entry's: 0 and "" for an empty Blackbox.
	ID   int64  `json:"id"`
	Hash string `json:"hash"`
	// At is when the record last held; Since, when it was started or moved.
	At    time.Time `json:"at"`
	Since time.Time `json:"since"`
	// What a check found, kept until an admin accepts the Blackbox as it is.
	Problem   string    `json:"problem,omitempty"`
	ProblemAt time.Time `json:"problem_at,omitempty"`
}

// BlackboxHeadCheck is what one check found.
type BlackboxHeadCheck struct {
	Branch  string       `json:"branch"`
	Record  BlackboxHead `json:"record"`
	Started bool         `json:"started,omitempty"` // there was no record: this one starts it
	Problem string       `json:"problem,omitempty"`
	Skipped string       `json:"skipped,omitempty"` // not checked, and why
}

// BlackboxHeadDir is where the records are.
func BlackboxHeadDir() string { return filepath.Join(anchorBase(), blackboxHeadDirName) }

func blackboxHeadPath(name string) string { return filepath.Join(BlackboxHeadDir(), name+".head") }

// ReadBlackboxHead reads a branch's record; false when it has none.
func ReadBlackboxHead(name string) (BlackboxHead, bool, error) {
	b, err := os.ReadFile(blackboxHeadPath(name))
	if errors.Is(err, os.ErrNotExist) {
		return BlackboxHead{}, false, nil
	}
	if err != nil {
		return BlackboxHead{}, false, err
	}
	var h BlackboxHead
	if err := json.Unmarshal(b, &h); err != nil {
		return BlackboxHead{}, false, fmt.Errorf("the Blackbox record %s cannot be read: %w", blackboxHeadPath(name), err)
	}
	return h, true, nil
}

// BlackboxHeads lists every record, by branch.
func BlackboxHeads() []BlackboxHead {
	entries, _ := os.ReadDir(BlackboxHeadDir())
	var out []BlackboxHead
	for _, e := range entries {
		if n, ok := strings.CutSuffix(e.Name(), ".head"); ok && !e.IsDir() {
			if h, had, err := ReadBlackboxHead(n); err == nil && had {
				out = append(out, h)
			}
		}
	}
	return out
}

// writeBlackboxHead replaces a record whole: written beside it, then renamed
// over it, so a reader never finds half of one.
func writeBlackboxHead(h BlackboxHead) error {
	h.Format = BlackboxHeadFormat
	if err := os.MkdirAll(BlackboxHeadDir(), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return err
	}
	p := blackboxHeadPath(h.Branch)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// ledgerTip is a branch's Blackbox now, read in one query: its newest entry,
// and the hash of the entry a record names.
type ledgerTip struct {
	Has      bool // the branch has a Blackbox
	ID       int64
	Hash     string
	RecFound bool // the entry the record names is there
	RecHash  string
}

// blackboxHeadSQL reads the newest entry and the recorded one. A legacy entry,
// from before the chain, has no hash and reads as "".
func blackboxHeadSQL(rec int64) string {
	return "SELECT coalesce((SELECT id::text || ' ' || coalesce(row_hash, '') FROM bb.schema_ledger ORDER BY id DESC LIMIT 1), '0 ')" +
		" || '|' || coalesce((SELECT 'y ' || coalesce(row_hash, '') FROM bb.schema_ledger WHERE id = " + strconv.FormatInt(rec, 10) + "), 'n ')"
}

func parseLedgerTip(out string) (ledgerTip, error) {
	tip, rec, ok := strings.Cut(strings.TrimSpace(out), "|")
	if !ok {
		return ledgerTip{}, fmt.Errorf("unexpected answer reading the Blackbox's newest entry: %q", out)
	}
	id, hash, _ := strings.Cut(tip, " ")
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return ledgerTip{}, fmt.Errorf("unexpected answer reading the Blackbox's newest entry: %q", out)
	}
	found, rh, _ := strings.Cut(rec, " ")
	return ledgerTip{Has: true, ID: n, Hash: hash, RecFound: found == "y", RecHash: rh}, nil
}

// headContainer is the container whose Blackbox is the branch's: main's is
// wherever main is served from, the promoted standby after a failover.
func headContainer(name string) string {
	if name == "main" {
		return PrimaryContainer()
	}
	return container(name)
}

// readLedgerTip never starts a stopped branch: a branch that is not running
// cannot change, and is checked when it runs again.
var readLedgerTip = func(name string, rec int64) (ledgerTip, error) {
	out, err := captureCombined("docker", "exec", "--env-file", pgEnvFile(), headContainer(name),
		"psql", "-U", pgUser, "-d", pgDatabase, "-X", "-q", "-t", "-A", "-v", "ON_ERROR_STOP=1", "-c", blackboxHeadSQL(rec))
	if err != nil {
		if strings.Contains(out, `"bb.schema_ledger" does not exist`) {
			return ledgerTip{}, nil
		}
		return ledgerTip{}, fmt.Errorf("reading the Blackbox of %s: %w: %s", name, err, lastLines(out, 1))
	}
	return parseLedgerTip(out)
}

// judgeBlackboxHead compares a record with the Blackbox now: what is wrong,
// or "" when the record holds.
func judgeBlackboxHead(h BlackboxHead, t ledgerTip) string {
	if h.ID == 0 {
		return "" // it was empty: nothing it knew of can have gone
	}
	at := h.At.UTC().Format("2006-01-02 15:04:05Z")
	switch {
	case !t.RecFound && t.ID < h.ID:
		return fmt.Sprintf("entries removed: the record kept outside the database (%s) has entry #%d as the newest, and the Blackbox now ends at #%d", at, h.ID, t.ID)
	case !t.RecFound:
		return fmt.Sprintf("entry #%d, the newest at the record kept outside the database (%s), is gone, though entries after it are there", h.ID, at)
	case t.RecHash != h.Hash:
		return fmt.Sprintf("entry #%d has changed since the record kept outside the database (%s): its hash was %s, it is %s", h.ID, at, headHash(h.Hash), headHash(t.RecHash))
	}
	return ""
}

func headHash(h string) string {
	if h == "" {
		return "none"
	}
	if len(h) > 12 {
		return h[:12] + "…"
	}
	return h
}

// CheckBlackboxHead checks a branch's record against its Blackbox and, when
// it holds, moves it to the newest entry; with no record, it starts one. It
// waits up to wait for the branch's lock. A branch busy for longer, closed
// (a masked branch being made), or with no Blackbox, is not checked, and
// Skipped says why.
func CheckBlackboxHead(name string, wait time.Duration) (BlackboxHeadCheck, error) {
	name, err := ledgerBranchName(name)
	if err != nil {
		return BlackboxHeadCheck{}, err
	}
	c := BlackboxHeadCheck{Branch: name}
	if notOwnBlackbox(name) {
		c.Skipped = "it is a copy of main, whose record is main's"
		return c, nil
	}
	if err := checkBranchOpen(name); err != nil {
		c.Skipped = "the branch is closed"
		return c, nil
	}
	unlock, err := lockBranchWithin(name, "checked against its Blackbox record", wait)
	if errors.Is(err, ErrBranchBusy) {
		c.Skipped = "the branch is busy with another command"
		return c, nil
	}
	if err != nil {
		return c, err
	}
	defer unlock()
	return checkBlackboxHeadLocked(name)
}

func checkBlackboxHeadLocked(name string) (BlackboxHeadCheck, error) {
	c := BlackboxHeadCheck{Branch: name}
	h, had, err := ReadBlackboxHead(name)
	if err != nil {
		return c, err
	}
	t, err := readLedgerTip(name, h.ID)
	if err != nil {
		return c, err
	}
	if !t.Has {
		c.Skipped = "the branch has no Blackbox"
		return c, nil
	}
	now := time.Now().UTC()
	if had {
		p := judgeBlackboxHead(h, t)
		if p == "" {
			p = h.Problem // found before and not yet accepted: still the finding
		}
		if p != "" {
			if h.Problem == "" {
				h.Problem, h.ProblemAt = p, now
				if err := writeBlackboxHead(h); err != nil {
					return c, err
				}
				auditBlackboxHead(brand.CLI, name, "found: "+p)
			}
			c.Record, c.Problem = h, h.Problem
			return c, nil
		}
	} else {
		h = BlackboxHead{Branch: name, Since: now}
		c.Started = true
	}
	h.ID, h.Hash, h.At = t.ID, t.Hash, now
	if err := writeBlackboxHead(h); err != nil {
		return c, err
	}
	c.Record = h
	return c, nil
}

// moveBlackboxHeadLocked moves a branch's record to its newest entry after
// one of FoxByte's own commands moved its Blackbox back (why), and says so in
// the security log, with what the record had that is gone. The caller holds
// the branch's lock. A branch with no record yet is left: its next check
// starts one.
func moveBlackboxHeadLocked(name, why string) {
	h, had, err := ReadBlackboxHead(name)
	if err != nil || !had {
		return
	}
	t, err := readLedgerTip(name, h.ID)
	if err != nil || !t.Has {
		// Unread now: removed, so the next check starts it from the branch
		// as it then is, rather than reporting what this command did.
		if os.Remove(blackboxHeadPath(name)) == nil {
			auditBlackboxHead(brand.CLI, name, fmt.Sprintf("record removed with %s: the Blackbox could not be read afterwards, and the next check starts it again", why))
		}
		return
	}
	now := time.Now().UTC()
	moved := BlackboxHead{Branch: name, ID: t.ID, Hash: t.Hash, At: now, Since: now}
	if err := writeBlackboxHead(moved); err != nil {
		log.Printf("blackbox record %s: %v", name, err)
		return
	}
	detail := fmt.Sprintf("record moved with %s: from entry #%d to #%d", why, h.ID, t.ID)
	if judgeBlackboxHead(h, t) != "" {
		if !t.RecFound && t.ID < h.ID {
			detail += fmt.Sprintf("; the %d newest entr(ies) the record had are not in the Blackbox now", h.ID-t.ID)
		} else {
			detail += fmt.Sprintf("; entry #%d, the record's newest, is not as it was", h.ID)
		}
	}
	if h.Problem != "" {
		detail += "; it had reported: " + h.Problem
	}
	auditBlackboxHead(brand.CLI, name, detail)
}

// forgetBlackboxHead removes a branch's record with the branch (deleted,
// reset or remade): its next check starts it again from the branch's own
// Blackbox. The caller holds the branch's lock.
func forgetBlackboxHead(name string) {
	h, had, _ := ReadBlackboxHead(name)
	if os.Remove(blackboxHeadPath(name)) != nil || !had {
		return
	}
	detail := fmt.Sprintf("record removed with the branch (deleted, reset or remade) at entry #%d; the next check starts it again", h.ID)
	if h.Problem != "" {
		detail += "; it had reported: " + h.Problem
	}
	auditBlackboxHead(brand.CLI, name, detail)
}

// AcceptBlackboxHead moves a branch's record to its Blackbox as it is now,
// after an admin has looked into what it reported, with why. Recorded in the
// security log, with what was reported.
func AcceptBlackboxHead(name, reason, by string) (BlackboxHead, error) {
	name, err := ledgerBranchName(name)
	if err != nil {
		return BlackboxHead{}, err
	}
	if notOwnBlackbox(name) {
		return BlackboxHead{}, fmt.Errorf("%w: %s is a copy of main: accept main's record", ErrInvalidRequest, name)
	}
	if strings.TrimSpace(reason) == "" {
		return BlackboxHead{}, fmt.Errorf("%w: say why the Blackbox is accepted as it is (--reason)", ErrInvalidRequest)
	}
	unlock, err := lockBranch(name, "given a new Blackbox record")
	if err != nil {
		return BlackboxHead{}, err
	}
	defer unlock()
	h, had, err := ReadBlackboxHead(name)
	if err != nil {
		h, had = BlackboxHead{}, false // an unreadable record is replaced: that is what accepting is for
	}
	t, err := readLedgerTip(name, h.ID)
	if err != nil {
		return BlackboxHead{}, err
	}
	if !t.Has {
		return BlackboxHead{}, fmt.Errorf("%w: %s has no Blackbox", ErrInvalidRequest, name)
	}
	now := time.Now().UTC()
	nh := BlackboxHead{Branch: name, ID: t.ID, Hash: t.Hash, At: now, Since: now}
	if err := writeBlackboxHead(nh); err != nil {
		return BlackboxHead{}, err
	}
	detail := fmt.Sprintf("record accepted at entry #%d", t.ID)
	if had {
		detail += fmt.Sprintf(" (it had #%d)", h.ID)
	}
	if had && h.Problem != "" {
		detail += "; it had reported: " + h.Problem
	}
	auditBlackboxHead(by, name, detail+"; why: "+strings.TrimSpace(reason))
	return nh, nil
}

// notOwnBlackbox names the containers that hold a copy of main's Blackbox
// rather than one of their own: the standby, a restore, and the scheduled
// restore check's.
func notOwnBlackbox(name string) bool {
	return name == "standby" || name == "restore" || name == restoreCheckContainer
}

// BlackboxHeadLimit is said with every finding: what the record holds against.
const BlackboxHeadLimit = "the record is unsigned: it holds against the database's own users, not against root on this machine"

// LedgerVerifyFull is LedgerVerify and then the record kept outside the
// database: what `fox blackbox verify`, `fox check` and an agent's verify
// run. LedgerVerify alone stays the chain's check, for callers that hold the
// branch's lock (a restore checks what it restored with it), since the record
// takes that lock. A record that cannot be checked is said, not failed: the
// chain was.
func LedgerVerifyFull(name string) (string, error) {
	return LedgerVerifyFullWithin(name, BlackboxHeadVerifyWait)
}

// LedgerVerifyFullWithin is LedgerVerifyFull waiting up to wait for a branch
// another command holds.
func LedgerVerifyFullWithin(name string, wait time.Duration) (string, error) {
	msg, err := LedgerVerify(name)
	if err != nil {
		return msg, err
	}
	c, err := CheckBlackboxHead(name, wait)
	if err != nil {
		return msg + "; the record outside the database was not checked: " + err.Error(), nil
	}
	if c.Problem != "" {
		return "", fmt.Errorf("ledger TAMPERED — %s (%s; once looked into: %s blackbox head accept %s --reason \"…\")",
			c.Problem, BlackboxHeadLimit, brand.CLI, c.Branch)
	}
	return msg + blackboxHeadVerifyNote(c), nil
}

// noteBlackboxHead adds the record's check to an integrity report.
func noteBlackboxHead(name string, rep *ledger.Report) {
	c, err := CheckBlackboxHead(name, BlackboxHeadVerifyWait)
	switch {
	case err != nil:
		rep.Notes = append(rep.Notes, "the Blackbox record outside the database was not checked: "+err.Error())
	case c.Problem != "":
		rep.Intact = false
		rep.Problems = append(rep.Problems, c.Problem+" ("+BlackboxHeadLimit+")")
	default:
		rep.Notes = append(rep.Notes, strings.TrimPrefix(blackboxHeadVerifyNote(c), "; "))
	}
}

func auditBlackboxHead(actor, name, detail string) {
	s, err := auth.OpenFromEnv()
	if err != nil {
		log.Printf("blackbox record %s: %s (not in the security log: %v)", name, detail, err)
		return
	}
	defer s.Close()
	s.Audit(auth.EvBlackboxHead, actor, name, "", detail)
}

// blackboxHeadVerifyNote is what a verify adds to its line: the record held,
// was started, or was not checked.
func blackboxHeadVerifyNote(c BlackboxHeadCheck) string {
	switch {
	case c.Skipped != "":
		return "; the record outside the database was not checked: " + c.Skipped
	case c.Started:
		return fmt.Sprintf("; newest entry #%d recorded outside the database (unsigned)", c.Record.ID)
	}
	return fmt.Sprintf("; newest entry #%d matches the record outside the database (unsigned)", c.Record.ID)
}

// StartBlackboxHeads checks every running branch's record every minute. Free
// in every edition. A branch that is not running is left: it cannot change.
func StartBlackboxHeads() {
	go func() {
		time.Sleep(30 * time.Second) // let the stack settle after a start
		said := map[string]string{}
		for {
			safego.Run("blackbox record", func() { blackboxHeadTick(said) })
			time.Sleep(blackboxHeadEvery)
		}
	}()
}

func blackboxHeadTick(said map[string]string) {
	names, err := RunningBranches()
	if err != nil {
		return
	}
	// After a failover, main is served from the promoted standby, which the
	// list leaves out.
	if primaryBranch() != "main" && !containsName(names, "main") && ContainerState(primaryBranch()) == "running" {
		names = append(names, "main")
	}
	for _, n := range names {
		c, err := CheckBlackboxHead(n, blackboxHeadTickWait)
		msg := ""
		if err != nil {
			msg = err.Error()
		} else if c.Problem != "" {
			msg = c.Problem
		}
		if msg != said[n] {
			if msg != "" {
				log.Printf("blackbox record %s: %s", n, msg)
			}
			said[n] = msg
		}
	}
}

func containsName(names []string, n string) bool {
	for _, x := range names {
		if x == n {
			return true
		}
	}
	return false
}
