//go:build enterprise

// SPDX-License-Identifier: LicenseRef-FoxByte-Enterprise-1.0

package masking

import (
	"testing"

	"github.com/thefoxbyte/foxbyte/internal/branch"
)

func TestRealValues(t *testing.T) {
	masked := map[string]bool{"email": true, branch.PIIFreeText: true}
	for _, c := range []struct {
		cat, state string
		want       bool
	}{
		{"email", branch.PIISuggested, true},
		{"email", branch.PIIRejected, false},
		{"mobile", branch.PIISuggested, false},
		{"mobile", branch.PIIConfirmed, true},
		{branch.PIIFreeText, branch.PIISuggested, false}, // a risk, not a value
		{branch.PIIFreeText, branch.PIIConfirmed, true},
	} {
		if got := realValues(branch.PIIFinding{Category: c.cat, State: c.state}, masked); got != c.want {
			t.Errorf("%s, %s: %v, want %v", c.cat, c.state, got, c.want)
		}
	}
}
