// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// fakeSource stands in for the import's source and the target's catalog.
type fakeSource struct {
	lsnErr   error
	caughtUp bool
	seqs     string
	asked    []string
}

func stubCutover(t *testing.T, f *fakeSource) {
	t.Helper()
	oldQ, oldT, oldPoll := sourceQuery, targetLines, cutoverPoll
	cutoverPoll = time.Millisecond
	targetLines = func(_, sql string) ([]string, error) {
		if strings.Contains(sql, "subconninfo") {
			return []string{"postgresql://u:p@src:5432/db"}, nil
		}
		return nil, errors.New("unexpected target SQL")
	}
	sourceQuery = func(_, conninfo, sql string) (string, error) {
		f.asked = append(f.asked, sql)
		switch {
		case strings.Contains(sql, "pg_current_wal_lsn"):
			return "0/3000060", f.lsnErr
		case strings.Contains(sql, "confirmed_flush_lsn >="):
			if f.caughtUp {
				return "t", nil
			}
			return "f", nil
		case strings.Contains(sql, "pg_size_pretty"):
			return "12 kB", nil
		case strings.Contains(sql, "pg_sequences"):
			return f.seqs, nil
		}
		return "", errors.New("unexpected source SQL: " + sql)
	}
	t.Cleanup(func() { sourceQuery, targetLines, cutoverPoll = oldQ, oldT, oldPoll })
}

var quiet0 = &Progress{Log: io.Discard}

func ready(n int) Replication { return Replication{Replicating: true, Tables: n, TablesReady: n} }

func TestCutoverWaitsForTheSourceAndReadsItsSequences(t *testing.T) {
	f := &fakeSource{caughtUp: true, seqs: `{"public.items_id_seq" : 5}`}
	stubCutover(t, f)
	got, err := catchUp(quiet0, "t1", ready(2), false)
	if err != nil {
		t.Fatal(err)
	}
	if got != f.seqs {
		t.Errorf("sequences = %q", got)
	}
	if !strings.Contains(strings.Join(f.asked, "\n"), `confirmed_flush_lsn >= '0/3000060'::pg_lsn`) {
		t.Errorf("did not wait for the LSN read at the start: %q", f.asked)
	}
}

func TestCutoverRefusesWhileATableIsStillCopying(t *testing.T) {
	stubCutover(t, &fakeSource{caughtUp: true})
	_, err := catchUp(quiet0, "t1", Replication{Replicating: true, Tables: 3, TablesReady: 1}, false)
	if !errors.Is(err, ErrCutoverNotReady) || !strings.Contains(err.Error(), "2 of 3 tables") {
		t.Fatalf("err = %v", err)
	}
	if _, err := catchUp(quiet0, "t1", Replication{Replicating: true, Tables: 3, TablesReady: 1}, true); err != nil {
		t.Fatalf("--force: %v", err)
	}
}

func TestCutoverRefusesWhenTheSourceHasNotSentEverything(t *testing.T) {
	stubCutover(t, &fakeSource{caughtUp: false})
	t.Setenv(brand.EnvName(EnvCutoverWait), "20ms")
	_, err := catchUp(quiet0, "t1", ready(1), false)
	if !errors.Is(err, ErrCutoverNotReady) || !strings.Contains(err.Error(), "12 kB behind") || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("err = %v", err)
	}
	if _, err := catchUp(quiet0, "t1", ready(1), true); err != nil {
		t.Fatalf("--force: %v", err)
	}
}

func TestCutoverRefusesWhenTheSourceCannotBeReached(t *testing.T) {
	stubCutover(t, &fakeSource{lsnErr: errors.New("connection refused")})
	_, err := catchUp(quiet0, "t1", ready(1), false)
	if !errors.Is(err, ErrCutoverNotReady) || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("err = %v", err)
	}
	if s, err := catchUp(quiet0, "t1", ready(1), true); err != nil || s != "" {
		t.Fatalf("--force: %q, %v", s, err)
	}
}

func TestCutoverWaitDefaultsAndReadsTheSetting(t *testing.T) {
	t.Setenv(brand.EnvName(EnvCutoverWait), "")
	if d := cutoverWait(); d != 2*time.Minute {
		t.Errorf("default %v", d)
	}
	t.Setenv(brand.EnvName(EnvCutoverWait), "5m")
	if d := cutoverWait(); d != 5*time.Minute {
		t.Errorf("5m read as %v", d)
	}
	t.Setenv(brand.EnvName(EnvCutoverWait), "soon")
	if d := cutoverWait(); d != 2*time.Minute {
		t.Errorf("garbage read as %v", d)
	}
}

// The SQL never moves a sequence back, skips the Blackbox's own, and takes
// the source's values as a literal, whatever is in them.
func TestMoveSequencesSQL(t *testing.T) {
	sql := moveSequencesSQL(`{"public.o'neil_seq": 3}`)
	for _, want := range []string{"pg_sequence_last_value", "v <= cur", "greatest(v, m)", "deptype IN ('a', 'i')", "'bb'", `'{"public.o''neil_seq": 3}'::json`, "setval(r.oid, v, true)"} {
		if !strings.Contains(sql, want) {
			t.Errorf("SQL lacks %q", want)
		}
	}
	if !strings.Contains(moveSequencesSQL(""), "'{}'::json") {
		t.Error("an empty source map is not '{}'")
	}
}
