//go:build enterprise

// SPDX-License-Identifier: AGPL-3.0-or-later

package sdf

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/edition"
	"github.com/thefoxbyte/foxbyte/internal/ledger"
)

// With no engine running, every piece that reads a branch is listed as
// missing or unknown, and the pack is still made, signed and recorded: an
// auditor sees what could not be read rather than a pack that is not there.
func TestAPackIsSignedRecordedAndChecked(t *testing.T) {
	s := testStore(t)
	t.Setenv("FOX_ANCHOR_KEY", t.TempDir()+"/anchor.key")
	edition.SetEntitlement(func(f edition.Feature) bool { return f == edition.DPDP })
	t.Cleanup(func() { edition.SetEntitlement(nil) })
	s.Audit(auth.EvRightsFile, "admin@acme", "", "10.0.0.1", "request #1: erasure, email …a.in")

	start := time.Now()
	d, err := BuildDPIA(s, Options{By: "admin@acme"})
	if err != nil {
		t.Fatal(err)
	}
	if d.Format != DPIAFormat || d.Period.Cycle != 0 || len(d.ForDPO) != len(DPOSections) || len(d.Rights.Served) == 0 || len(d.Risks) < 8 {
		t.Fatalf("dpia: %+v", d)
	}
	p, err := BuildPack(s, Options{By: "admin@acme"})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("built in %s", time.Since(start))
	data, _ := json.MarshalIndent(p.Document, "", "  ")
	c, err := ledger.VerifyDocument(data, nil)
	if err != nil || !c.OK || c.Format != PackFormat || c.Hash != p.Hash {
		t.Fatalf("verify: %v %+v", err, c)
	}
	var body PackBody
	if err := json.Unmarshal(p.Document.Body, &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Events) == 0 || body.Events[0].Kind != auth.EvRightsFile || len(body.Missing) == 0 {
		t.Fatalf("body: events %+v, missing %v", body.Events, body.Missing)
	}
	// No address the event came from.
	if bytes.Contains(p.Document.Body, []byte("10.0.0.1")) {
		t.Fatal("the pack carries an IP address")
	}
	if r, err := s.SDFPackByHash(p.Hash); err != nil || r.MadeBy != "admin@acme" || r.Cycle != 0 {
		t.Fatalf("recorded: %v %+v", err, r)
	}
	if evs, _ := s.SecurityEventsOfKind(auth.EvSDFPack); len(evs) != 1 || !strings.Contains(evs[0].Detail, p.Hash[:16]) {
		t.Fatalf("security log: %+v", evs)
	}
	// One value changed in the body is caught.
	bad := bytes.Replace(data, []byte(`"admin@acme"`), []byte(`"someone@else"`), 1)
	if c, _ := ledger.VerifyDocument(bad, nil); c.OK {
		t.Fatal("a changed pack checked")
	}
}
