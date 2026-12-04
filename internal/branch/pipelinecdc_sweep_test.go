// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"strings"
	"testing"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
)

func TestCDCOverLimit(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	c := auth.CDCSetup{MaxWAL: 1 << 30, MaxIdle: time.Hour, LastRead: now.Add(-10 * time.Minute).Unix()}
	for name, tc := range map[string]struct {
		s    CDCSlot
		c    auth.CDCSetup
		want string
	}{
		"within":    {CDCSlot{Exists: true, RetainedWAL: 1 << 20}, c, ""},
		"lost":      {CDCSlot{Exists: true, Lost: true}, c, "invalidated"},
		"too much":  {CDCSlot{Exists: true, RetainedWAL: 2 << 30}, c, "over its limit of 1.0 GB"},
		"idle":      {CDCSlot{Exists: true}, auth.CDCSetup{MaxWAL: 1 << 30, MaxIdle: time.Hour, LastRead: now.Add(-2 * time.Hour).Unix()}, "no run read it for 2h0m0s"},
		"no limits": {CDCSlot{Exists: true, RetainedWAL: 9 << 40}, auth.CDCSetup{LastRead: 0}, ""},
	} {
		got := overLimit(tc.c, tc.s, now)
		if tc.want == "" && got != "" || tc.want != "" && !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestCDCSweepEvery(t *testing.T) {
	for v, want := range map[string]time.Duration{"": 10 * time.Minute, "off": 0, "5m": 5 * time.Minute, "10s": 10 * time.Minute, "x": 10 * time.Minute} {
		t.Setenv("FOX_PIPELINE_CDC_SWEEP", v)
		if got := cdcSweepEvery(); got != want {
			t.Errorf("%q: %s", v, got)
		}
	}
}
