// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/ledger"
)

// fakeBlackbox stands in for a branch's bb.schema_ledger: entry ids and their
// hashes, read the way readLedgerTip reads the real one.
type fakeBlackbox struct{ hash map[int64]string }

func (f *fakeBlackbox) add(ids ...int64) {
	for _, id := range ids {
		f.hash[id] = "h" + strings.Repeat("0", 20) + string(rune('a'+id%26))
	}
}

func (f *fakeBlackbox) tip(rec int64) ledgerTip {
	var ids []int64
	for id := range f.hash {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	t := ledgerTip{Has: true}
	if len(ids) > 0 {
		t.ID = ids[len(ids)-1]
		t.Hash = f.hash[t.ID]
	}
	t.RecHash, t.RecFound = f.hash[rec]
	return t
}

// withBlackbox gives the test a Blackbox of its own, anchors and a record
// directory of its own, and a security log of its own, which it returns.
func withBlackbox(t *testing.T, ids ...int64) (*fakeBlackbox, *auth.Store) {
	t.Helper()
	t.Setenv("FOX_ANCHOR_DIR", t.TempDir())
	t.Setenv("FOX_DB", filepath.Join(t.TempDir(), "auth.db"))
	st, err := auth.OpenFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	f := &fakeBlackbox{hash: map[int64]string{}}
	f.add(ids...)
	old := readLedgerTip
	readLedgerTip = func(_ string, rec int64) (ledgerTip, error) { return f.tip(rec), nil }
	t.Cleanup(func() { readLedgerTip = old })
	return f, st
}

func headEvents(t *testing.T, st *auth.Store) []string {
	t.Helper()
	evs, err := st.SecurityEventsOfKind(auth.EvBlackboxHead)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range evs {
		out = append(out, e.Subject+": "+e.Detail)
	}
	return out
}

func TestParseLedgerTip(t *testing.T) {
	got, err := parseLedgerTip("42 abc|y def\n")
	if err != nil || got != (ledgerTip{Has: true, ID: 42, Hash: "abc", RecFound: true, RecHash: "def"}) {
		t.Errorf("parse = %+v, %v", got, err)
	}
	// An empty Blackbox, and an entry the record names that is gone.
	got, err = parseLedgerTip("0 |n ")
	if err != nil || got != (ledgerTip{Has: true}) {
		t.Errorf("empty = %+v, %v", got, err)
	}
	// A legacy entry has no hash.
	got, err = parseLedgerTip("7 |y ")
	if err != nil || got.ID != 7 || got.Hash != "" || !got.RecFound {
		t.Errorf("legacy = %+v, %v", got, err)
	}
	for _, bad := range []string{"", "nonsense", "x y|y z"} {
		if _, err := parseLedgerTip(bad); err == nil {
			t.Errorf("parseLedgerTip(%q) was accepted", bad)
		}
	}
	if q := blackboxHeadSQL(12); !strings.Contains(q, "WHERE id = 12") || !strings.Contains(q, "ORDER BY id DESC LIMIT 1") {
		t.Errorf("query: %s", q)
	}
}

func TestJudgeBlackboxHead(t *testing.T) {
	rec := BlackboxHead{ID: 6, Hash: "aaaa", At: time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)}
	for _, c := range []struct {
		what string
		h    BlackboxHead
		t    ledgerTip
		want string
	}{
		{"it was empty", BlackboxHead{}, ledgerTip{Has: true}, ""},
		{"unchanged", rec, ledgerTip{Has: true, ID: 6, Hash: "aaaa", RecFound: true, RecHash: "aaaa"}, ""},
		{"grown", rec, ledgerTip{Has: true, ID: 9, Hash: "bbbb", RecFound: true, RecHash: "aaaa"}, ""},
		{"removed from the end", rec, ledgerTip{Has: true, ID: 4, Hash: "cccc"}, "entries removed: the record kept outside the database (2026-12-07 10:00:00Z) has entry #6 as the newest, and the Blackbox now ends at #4"},
		{"all removed", rec, ledgerTip{Has: true}, "the Blackbox now ends at #0"},
		{"removed, then more written", rec, ledgerTip{Has: true, ID: 8, Hash: "dddd"}, "entry #6, the newest at the record kept outside the database (2026-12-07 10:00:00Z), is gone"},
		{"rewritten", rec, ledgerTip{Has: true, ID: 6, Hash: "eeee", RecFound: true, RecHash: "eeee"}, "entry #6 has changed since the record kept outside the database (2026-12-07 10:00:00Z): its hash was aaaa, it is eeee"},
	} {
		got := judgeBlackboxHead(c.h, c.t)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want %q", c.what, got, c.want)
		}
	}
}

// The record sits beside the anchors and is never taken for one: not a .json
// file, under a directory no branch can be named.
func TestBlackboxHeadIsNotAnAnchor(t *testing.T) {
	withBlackbox(t, 1, 2, 3)
	if _, err := CheckBlackboxHead("main", time.Second); err != nil {
		t.Fatal(err)
	}
	p := blackboxHeadPath("main")
	if filepath.Dir(p) != filepath.Join(anchorBase(), "_blackbox-head") || filepath.Ext(p) != ".head" {
		t.Errorf("record at %s", p)
	}
	// Readable by the engine's user alone; Windows files have no such bits.
	if fi, err := os.Stat(p); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Errorf("record %v, %v; want it written 0600", fi, err)
	}
	if checkName("_blackbox-head") == nil {
		t.Error("a branch could be named as the records' directory")
	}
	if as, err := ledger.LoadAnchors(BlackboxHeadDir()); err != nil || len(as) != 0 {
		t.Errorf("the anchor reader took %d record(s) for anchors (%v)", len(as), err)
	}
}

// Entries removed from the end leave a whole chain; the record finds it, says
// so once in the security log, and keeps saying so until it is accepted.
func TestBlackboxHeadFindsEntriesRemovedFromTheEnd(t *testing.T) {
	f, st := withBlackbox(t, 1, 2, 3, 4, 5)
	c, err := CheckBlackboxHead("dev", time.Second)
	if err != nil || !c.Started || c.Record.ID != 5 || c.Problem != "" {
		t.Fatalf("first check: %+v, %v", c, err)
	}
	f.add(6)
	if c, _ = CheckBlackboxHead("dev", time.Second); c.Record.ID != 6 || c.Started || c.Problem != "" {
		t.Fatalf("after a write: %+v", c)
	}
	delete(f.hash, 5)
	delete(f.hash, 6)
	c, _ = CheckBlackboxHead("dev", time.Second)
	if !strings.Contains(c.Problem, "entries removed") || !strings.Contains(c.Problem, "ends at #4") {
		t.Fatalf("removed from the end: %+v", c)
	}
	// Writing on does not wash it out, and a second check is not a second event.
	f.add(7, 8, 9)
	if c, _ = CheckBlackboxHead("dev", time.Second); !strings.Contains(c.Problem, "entries removed") {
		t.Errorf("written over: %+v", c)
	}
	h, _, _ := ReadBlackboxHead("dev")
	if h.ID != 6 || h.ProblemAt.IsZero() {
		t.Errorf("the record moved on while a finding stood: %+v", h)
	}
	if ev := headEvents(t, st); len(ev) != 1 || !strings.HasPrefix(ev[0], "dev: found: entries removed") {
		t.Errorf("security log: %q", ev)
	}
	if bs := BlackboxHeads(); len(bs) != 1 || bs[0].Problem == "" {
		t.Errorf("BlackboxHeads: %+v", bs)
	}
	rep := ledger.Report{Intact: true}
	noteBlackboxHead("dev", &rep)
	if rep.Intact || len(rep.Problems) != 1 || !strings.Contains(rep.Problems[0], "not against root on this machine") {
		t.Errorf("integrity report: %+v", rep)
	}

	if _, err := AcceptBlackboxHead("dev", "  ", "admin@x.com"); err == nil {
		t.Error("accepted without a reason")
	}
	nh, err := AcceptBlackboxHead("dev", "a test removed them", "admin@x.com")
	if err != nil || nh.ID != 9 || nh.Problem != "" {
		t.Fatalf("accept: %+v, %v", nh, err)
	}
	ev := headEvents(t, st)
	if len(ev) != 2 || !strings.Contains(ev[1], "record accepted at entry #9 (it had #6); it had reported: entries removed") ||
		!strings.HasSuffix(ev[1], "why: a test removed them") {
		t.Errorf("accept in the security log: %q", ev)
	}
	if c, _ = CheckBlackboxHead("dev", time.Second); c.Problem != "" || c.Record.ID != 9 {
		t.Errorf("after accepting: %+v", c)
	}
	rep = ledger.Report{Intact: true}
	noteBlackboxHead("dev", &rep)
	if !rep.Intact || len(rep.Notes) != 1 || !strings.Contains(rep.Notes[0], "newest entry #9 matches") {
		t.Errorf("integrity report after accepting: %+v", rep)
	}
}

func TestBlackboxHeadFindsTheNewestEntryRewritten(t *testing.T) {
	f, _ := withBlackbox(t, 1, 2, 3)
	if _, err := CheckBlackboxHead("dev", time.Second); err != nil {
		t.Fatal(err)
	}
	f.hash[3] = "rewritten"
	c, _ := CheckBlackboxHead("dev", time.Second)
	if !strings.Contains(c.Problem, "entry #3 has changed") {
		t.Errorf("rewritten: %+v", c)
	}
}

// FoxByte's own rollbacks move the record with them, and say what it had.
func TestBlackboxHeadMovesWithTheProductsRollback(t *testing.T) {
	f, st := withBlackbox(t, 1, 2, 3, 4, 5, 6)
	if _, err := CheckBlackboxHead("dev", time.Second); err != nil {
		t.Fatal(err)
	}
	delete(f.hash, 5)
	delete(f.hash, 6)
	moveBlackboxHeadLocked("dev", "a pipeline rollback to before run 3")
	h, _, _ := ReadBlackboxHead("dev")
	if h.ID != 4 || h.Problem != "" {
		t.Errorf("moved record: %+v", h)
	}
	ev := headEvents(t, st)
	if len(ev) != 1 || !strings.Contains(ev[0], "record moved with a pipeline rollback to before run 3: from entry #6 to #4; the 2 newest") {
		t.Errorf("security log: %q", ev)
	}
	if c, _ := CheckBlackboxHead("dev", time.Second); c.Problem != "" {
		t.Errorf("after the move: %+v", c)
	}
	// No record yet: nothing to move, nothing said; the next check starts one.
	moveBlackboxHeadLocked("other", "an HA failover")
	if _, had, _ := ReadBlackboxHead("other"); had || len(headEvents(t, st)) != 1 {
		t.Error("a move started a record or logged one that did not exist")
	}
}

func TestBlackboxHeadGoesWithTheBranch(t *testing.T) {
	_, st := withBlackbox(t, 1, 2)
	if _, err := CheckBlackboxHead("dev", time.Second); err != nil {
		t.Fatal(err)
	}
	forgetBlackboxHead("dev")
	if _, had, _ := ReadBlackboxHead("dev"); had {
		t.Error("the record outlived its branch")
	}
	if ev := headEvents(t, st); len(ev) != 1 || !strings.Contains(ev[0], "record removed with the branch (deleted, reset or remade) at entry #2") {
		t.Errorf("security log: %q", ev)
	}
	forgetBlackboxHead("dev") // gone already: nothing more said
	if len(headEvents(t, st)) != 1 {
		t.Error("a second forget was logged")
	}
}

// A branch another command holds is left for the next minute, not waited on
// for long, and not reported as anything.
func TestBlackboxHeadSkipsABusyBranch(t *testing.T) {
	withBlackbox(t, 1)
	unlock, err := lockBranch("dev", "deleted")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	start := time.Now()
	c, err := CheckBlackboxHead("dev", 50*time.Millisecond)
	if err != nil || c.Skipped == "" || c.Problem != "" {
		t.Errorf("busy: %+v, %v", c, err)
	}
	if time.Since(start) > 2*time.Second {
		t.Errorf("waited %s", time.Since(start))
	}
	if note := blackboxHeadVerifyNote(c); !strings.Contains(note, "not checked: the branch is busy") {
		t.Errorf("note: %q", note)
	}
}

// The standby and a restore hold copies of main's Blackbox: they have no
// record of their own.
func TestCopiesOfMainHaveNoRecord(t *testing.T) {
	withBlackbox(t, 1)
	for _, n := range []string{"standby", "restore", "restore-check"} {
		if c, err := CheckBlackboxHead(n, time.Second); err != nil || c.Skipped == "" {
			t.Errorf("%s: %+v, %v", n, c, err)
		}
		if _, err := AcceptBlackboxHead(n, "why", "a"); err == nil {
			t.Errorf("%s: accepted", n)
		}
		if _, had, _ := ReadBlackboxHead(n); had {
			t.Errorf("%s: a record was started", n)
		}
	}
}

// A branch with no Blackbox has nothing to record.
func TestNoBlackboxNoRecord(t *testing.T) {
	withBlackbox(t)
	readLedgerTip = func(string, int64) (ledgerTip, error) { return ledgerTip{}, nil }
	if c, err := CheckBlackboxHead("dev", time.Second); err != nil || c.Skipped != "the branch has no Blackbox" {
		t.Errorf("%+v, %v", c, err)
	}
	if _, err := AcceptBlackboxHead("dev", "why", "a"); err == nil {
		t.Error("accepted a branch with no Blackbox")
	}
}
