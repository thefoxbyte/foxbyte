//go:build enterprise

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

package anchor

import (
	"errors"
	"fmt"
	"testing"

	"github.com/thefoxbyte/foxbyte/internal/ledger"
)

// The message as it actually arrives: raised by bb.checkpoint_contiguous,
// printed by psql, carried back through LedgerQuery as an exit status, and
// wrapped by writeFrom. Nothing in that chain leaves a SQLSTATE behind, which
// is why chainMoved reads the text.
func refusedAsItArrives() error {
	return fmt.Errorf("recording the checkpoint: %w",
		errors.New("exit status 1: ERROR:  checkpoint must start at ledger id 1525 (got 1513)"))
}

func TestChainMoved(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{"the refusal as it arrives from psql", refusedAsItArrives(), true},
		{"nothing went wrong", nil, false},
		{
			// Not this race: for from_id to line up while the root did not,
			// the chain would have to have forked, and retrying that would
			// hide what the Blackbox is for.
			"a prev_root that does not match is a fork, not a collision",
			fmt.Errorf("recording the checkpoint: %w",
				errors.New("exit status 1: ERROR:  checkpoint prev_root does not match the previous checkpoint")),
			false,
		},
		{
			"a broken hash chain is reported, never retried",
			errors.New(`not anchoring "cdinc": row 1514 does not chain — inspect with: fox ledger integrity cdinc`),
			false,
		},
		{"an unrelated failure", errors.New("exit status 1: could not connect to server"), false},
	} {
		if got := chainMoved(c.err); got != c.want {
			t.Errorf("%s: chainMoved = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestAnchorWithRetry(t *testing.T) {
	anchored := &ledger.Anchor{FromID: 1525, ToID: 1530}

	t.Run("a writer that wins first time is not retried", func(t *testing.T) {
		calls := 0
		a, path, err := anchorWithRetry("cdinc", anchorAttempts, func() (*ledger.Anchor, string, error) {
			calls++
			return anchored, "/anchors/cdinc/1530.json", nil
		})
		if calls != 1 {
			t.Errorf("tried %d times, want 1", calls)
		}
		if err != nil || a != anchored || path == "" {
			t.Errorf("got (%v, %q, %v), want the anchor it wrote", a, path, err)
		}
	})

	t.Run("losing the race reads again and anchors what is left", func(t *testing.T) {
		calls := 0
		a, _, err := anchorWithRetry("cdinc", anchorAttempts, func() (*ledger.Anchor, string, error) {
			calls++
			if calls == 1 {
				return nil, "", refusedAsItArrives()
			}
			return anchored, "/anchors/cdinc/1530.json", nil
		})
		if calls != 2 {
			t.Errorf("tried %d times, want 2", calls)
		}
		if err != nil || a != anchored {
			t.Errorf("got (%v, %v), want the anchor the second attempt wrote", a, err)
		}
	})

	t.Run("…and nothing left to anchor is success, not failure", func(t *testing.T) {
		// What the losing caller usually sees: the winner anchored every entry
		// it wanted, so the second read finds none. `fox pipeline run` checks
		// only the error, so this is what lets the run go on to its snapshot.
		calls := 0
		a, path, err := anchorWithRetry("cdinc", anchorAttempts, func() (*ledger.Anchor, string, error) {
			calls++
			if calls == 1 {
				return nil, "", refusedAsItArrives()
			}
			return nil, "", nil
		})
		if calls != 2 || err != nil || a != nil || path != "" {
			t.Errorf("tried %d times, got (%v, %q, %v), want 2 tries and the nothing-new answer", calls, a, path, err)
		}
	})

	t.Run("a writer that keeps losing gives up and says so", func(t *testing.T) {
		calls := 0
		_, _, err := anchorWithRetry("cdinc", anchorAttempts, func() (*ledger.Anchor, string, error) {
			calls++
			return nil, "", refusedAsItArrives()
		})
		if calls != anchorAttempts {
			t.Errorf("tried %d times, want %d", calls, anchorAttempts)
		}
		if !chainMoved(err) {
			t.Errorf("gave up with %v, want the refusal it kept getting", err)
		}
	})

	t.Run("any other failure is returned at once", func(t *testing.T) {
		// A chain that does not chain, a database that is not there: retrying
		// would only delay the report and could hide a broken Blackbox.
		want := errors.New(`not anchoring "cdinc": row 1514 does not chain`)
		calls := 0
		_, _, err := anchorWithRetry("cdinc", anchorAttempts, func() (*ledger.Anchor, string, error) {
			calls++
			return nil, "", want
		})
		if calls != 1 {
			t.Errorf("tried %d times, want 1", calls)
		}
		if !errors.Is(err, want) {
			t.Errorf("got %v, want it returned unchanged", err)
		}
	})
}
