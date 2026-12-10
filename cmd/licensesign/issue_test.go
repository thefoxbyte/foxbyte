// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"strings"
	"testing"

	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// "all" has to mean every feature this build knows about, or an evaluation
// licence quietly stops covering whatever was added last. Keeping the list in
// step by hand is exactly the job this exists to remove.
func TestFeaturesAllIsEveryFeature(t *testing.T) {
	got, err := featureList("all")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(edition.Features()) {
		t.Fatalf("all gave %d features, this build has %d: %v", len(got), len(edition.Features()), got)
	}
	have := strings.Join(got, ",")
	for _, f := range edition.Features() {
		if !strings.Contains(have, string(f)) {
			t.Errorf("all does not include %q", f)
		}
	}
}

// An Enterprise licence unlocks every Enterprise feature, later ones included,
// so a narrower list is refused rather than signed into a file that would look
// as if it restricted something. Left out, it means all.
func TestANarrowerListIsRefused(t *testing.T) {
	if _, err := featureList("anchors, policy "); err == nil || !strings.Contains(err.Error(), "every Enterprise feature") {
		t.Errorf("a narrower list was accepted: %v", err)
	}
	got, err := featureList("  ")
	if err != nil || len(got) != len(edition.Features()) {
		t.Errorf("--features left out gave %v, %v; want every feature", got, err)
	}
}
