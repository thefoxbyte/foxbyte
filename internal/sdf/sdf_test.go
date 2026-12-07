// SPDX-License-Identifier: AGPL-3.0-or-later

package sdf

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
)

// TestMain keeps the tests off the machine's own state directory: HOME is a
// temporary one before anything reads it.
func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "fox-sdf-test-")
	if err != nil {
		panic(err)
	}
	os.Setenv("HOME", home)
	code := m.Run()
	os.RemoveAll(home)
	os.Exit(code)
}

func testStore(t *testing.T) *auth.Store {
	t.Helper()
	s, err := auth.Open(auth.Config{DBPath: filepath.Join(t.TempDir(), "a.db"), WebOrigin: "http://x"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestTheDocumentsNeedTheLicence(t *testing.T) {
	s := testStore(t)
	if _, err := BuildDPIA(s, Options{}); !errors.Is(err, ErrLicence) {
		t.Fatalf("DPIA: %v", err)
	}
	if _, err := BuildPack(s, Options{}); !errors.Is(err, ErrLicence) {
		t.Fatalf("pack: %v", err)
	}
}

// The Markdown leaves the DPO's sections marked, says where each part came
// from, and escapes what a table cell cannot hold.
func TestTheDPIAMarkdown(t *testing.T) {
	d := &DPIA{Product: "FoxByte", Version: "1.0", Generated: "2027-06-01T00:00:00Z",
		Period:     Period{Cycle: 2, Since: "2028-06-01T00:00:00Z", Until: "2029-05-10T00:00:00Z"},
		SDF:        branch.SDFStatus{On: true, Notified: "2027-06-01", Reference: "G.S.R. 1(E)", DPO: "Asha"},
		Processing: Processing{Source: "the inventory", Tables: []ProcessingTable{{Table: "public.kyc", Columns: []string{"pan"}, Purpose: "KYC | onboarding", IndiaOnly: true}}},
		Rights:     Rights{Source: "the register", Served: []RightServed{{Right: "erasure", Basis: "s.12(3)", How: "fox dpdp erase"}}},
		Safeguards: Safeguards{Source: "Rule 6", Rule6: []SafeguardLine{{Clause: "6(1)(a)", Requirement: "encryption", Verdict: "met"}}},
		Risks:      []Risk{{ID: "aadhaar", Title: "Aadhaar outside the vault", Count: 3, Where: []string{"public.kyc.note: 3 number(s)"}, Source: "4.5"}, {ID: "hardening", Title: "Hardening", Unknown: true, Source: "3.2"}},
		Transfers:  branch.TransferMap{Places: []branch.TransferPlace{{ID: "backup", Name: "The backup target", Suggested: "IE", Gap: true}}, Warnings: []string{"public.kyc is India-only: it goes in the backups"}},
		ForDPO:     DPOSections, Limits: DPIALimits}
	var b strings.Builder
	if err := WriteDPIAMarkdown(&b, d); err != nil {
		t.Fatal(err)
	}
	md := b.String()
	for _, want := range []string{"(cycle 2)", "G.S.R. 1(E)", "**no entry**", `KYC \| onboarding`, "Aadhaar outside the vault: 3", "Hardening: could not be read",
		"**none recorded** (suggested IE)", "it goes in the backups", "Rule 13(3)", "**For the DPO.**", "not legal advice"} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Count(md, "**For the DPO.**") != len(DPOSections) {
		t.Errorf("each DPO section marked")
	}
}
