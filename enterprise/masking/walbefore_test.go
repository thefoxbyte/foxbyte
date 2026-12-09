//go:build enterprise

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

package masking

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
)

// fakeWAL is pg_wal as the WAL step sees it: segment numbers present, the
// one being written, and whether recycling is off. A switch moves to the next
// number; a checkpoint deletes, with recycling off, every one below it.
type fakeWAL struct {
	files      map[int]bool
	current    int
	recycleOff bool
	back       bool
	failAfter  int // a switching round that fails, from 1; 0 never
	rounds     int
}

func seg(n int) string { return fmt.Sprintf("%016X", n) }

func (f *fakeWAL) run(_ string, sql string) (string, error) {
	switch {
	case sql == walStateSQL:
		top := 0
		for n := range f.files {
			top = max(top, n)
		}
		return fmt.Sprintf("%s|%s|16777216\n", seg(top), seg(f.current)), nil
	case sql == walOffSQL:
		f.recycleOff = true
		return "", nil
	case sql == walBackSQL:
		f.recycleOff, f.back = false, true
		return "", nil
	case strings.HasPrefix(sql, "SELECT pg_switch_wal();"):
		f.rounds++
		if f.rounds == f.failAfter {
			return "", errors.New("the branch went away")
		}
		for range strings.Count(sql, "pg_switch_wal()") {
			f.current++
			f.files[f.current] = true
			if f.recycleOff {
				for n := range f.files {
					if n < f.current {
						delete(f.files, n)
					}
				}
			}
		}
		return "", nil
	}
	return "", fmt.Errorf("unexpected SQL %q", sql)
}

func withFakeWAL(t *testing.T, f *fakeWAL) {
	old := walSQL
	walSQL = f.run
	t.Cleanup(func() { walSQL = old })
}

// The copy came with the source's recycled segments ahead of the one being
// written, with a gap among them: the switches go on until the branch writes
// past every one, and nothing it came with is left.
func TestDropWALBeforeGetsPastRecycledSegments(t *testing.T) {
	f := &fakeWAL{files: map[int]bool{0x30: true, 0x31: true, 0x32: true, 0x35: true, 0x50: true}, current: 0x32}
	withFakeWAL(t, f)
	top, err := dropWALBefore("mb")
	if err != nil {
		t.Fatal(err)
	}
	if top != seg(0x50) || f.current <= 0x50 {
		t.Fatalf("top %s, writing %s", top, seg(f.current))
	}
	var left []string
	for n := range f.files {
		if seg(n) <= top {
			left = append(left, seg(n))
		}
	}
	sort.Strings(left)
	if len(left) > 0 || !f.back || f.recycleOff {
		t.Fatalf("left %v, recycling back %v", left, f.back)
	}
	if f.rounds != 1 || f.current != 0x51 {
		t.Fatalf("one round to just past the highest: %d, writing %s", f.rounds, seg(f.current))
	}
}

// With nothing ahead, three switches are still made, as before.
func TestDropWALBeforeAtLeastThree(t *testing.T) {
	f := &fakeWAL{files: map[int]bool{0x10: true}, current: 0x10}
	withFakeWAL(t, f)
	if _, err := dropWALBefore("mb"); err != nil {
		t.Fatal(err)
	}
	if f.current != 0x13 || f.rounds != 1 {
		t.Fatalf("writing %s after %d round(s)", seg(f.current), f.rounds)
	}
}

// A failure part-way still turns recycling back on.
func TestDropWALBeforePutsRecyclingBack(t *testing.T) {
	f := &fakeWAL{files: map[int]bool{0x10: true, 0x40: true}, current: 0x10, failAfter: 1}
	withFakeWAL(t, f)
	if _, err := dropWALBefore("mb"); err == nil || !strings.Contains(err.Error(), "went away") {
		t.Fatalf("err %v", err)
	}
	if !f.back || f.recycleOff {
		t.Fatal("recycling left off")
	}
}

func TestParseWALState(t *testing.T) {
	st, err := parseWALState("SET\n0000000000000050|0000000000000032|16777216\n")
	if err != nil || st.top != seg(0x50) || st.current != seg(0x32) || st.segBytes != 16<<20 {
		t.Fatalf("%+v %v", st, err)
	}
	for _, bad := range []string{"", "a|b", "a|b|c", "0000000000000050|0000000000000032|0", "50|0000000000000032|16777216"} {
		if _, err := parseWALState(bad); err == nil {
			t.Errorf("%q read", bad)
		}
	}
	// Across a log number: 256 segments of 16 MB to a log.
	st = walState{current: "00000000000000FE", segBytes: 16 << 20}
	if n := walSwitches(st, "0000000100000001", false); n != 4 {
		t.Errorf("across a log: %d", n)
	}
	if walSwitches(st, "0000000000000010", true) != minWALSwitches || walSwitches(st, "0000000000000010", false) != 1 {
		t.Error("nothing ahead")
	}
	if walSwitches(st, "0000FFFF00000000", false) != maxWALSwitches {
		t.Error("a round is bounded")
	}
}
