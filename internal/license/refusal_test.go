// SPDX-License-Identifier: AGPL-3.0-or-later

package license

import (
	"strings"
	"testing"

	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// Each of the four reasons a paid feature is refused gets its own sentence,
// naming its own fix.
func TestRefusalNamesTheReason(t *testing.T) {
	active := Status{State: Active, License: License{ID: "FB-1", Features: []string{"anchors", "export"}}}
	lapsed := Status{State: Lapsed, Reason: "the licence ran out on 1 Dec 2026.", License: License{ID: "FB-1"}}
	cases := []struct {
		name       string
		enterprise bool
		st         Status
		want, not  []string
	}{
		{"standard, no licence", false, Status{}, []string{"Enterprise is needed for the vault", "standard edition"}, []string{"upgrade --edition"}},
		{"standard, licence active", false, active, []string{"standard edition", "a licence is activated", "upgrade --edition enterprise"}, nil},
		{"enterprise, no licence", true, Status{}, []string{"needs a licence", "none is activated"}, []string{"standard"}},
		{"enterprise, lapsed", true, lapsed, []string{"stopped unlocking (the licence ran out on 1 Dec 2026)"}, []string{"standard", ".)"}},
		{"enterprise, licence predates it", true, active, []string{"does not include the vault", "it names anchors, export", `includes "vault"`}, []string{"standard", "Enterprise is needed"}},
	}
	for _, c := range cases {
		got := refusalFor(c.enterprise, c.st, edition.Vault)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q lacks %q", c.name, got, w)
			}
		}
		for _, n := range c.not {
			if strings.Contains(got, n) {
				t.Errorf("%s: %q says %q", c.name, got, n)
			}
		}
	}
}
