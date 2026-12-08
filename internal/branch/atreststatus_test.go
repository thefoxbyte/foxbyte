// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"bytes"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/atrest"
)

const atRestList = "dbpool\toff\t-\t-\tyes\n" +
	"dbpool/audit\taes-256-gcm\tdbpool/audit\tavailable\tyes\n" +
	"dbpool/branches\taes-256-gcm\tdbpool/branches\tavailable\tyes\n" +
	"dbpool/branches/main\taes-256-gcm\tdbpool/branches\tavailable\tyes\n" +
	"dbpool/branches/feat\taes-256-gcm\tdbpool/branches\tavailable\tyes\n" +
	"dbpool/objstore\taes-256-gcm\tdbpool/objstore\tavailable\tyes\n" +
	"dbpool/state\taes-256-gcm\tdbpool/state\tavailable\tyes\n" +
	"dbpool/branches.plain\toff\t-\t-\tyes\n"

var atRestTestRoots = []string{"dbpool/branches", "dbpool/audit", "dbpool/objstore", "dbpool/state"}

func TestAtRestDatasetsInScope(t *testing.T) {
	ds := parseAtRestDatasets(atRestList, atRestTestRoots)
	if len(ds) != 7 {
		t.Fatalf("datasets (the pool's root left out): %+v", ds)
	}
	for _, d := range ds {
		if d.InScope == (d.Name == "dbpool/branches.plain") {
			t.Errorf("%s: in scope %v", d.Name, d.InScope)
		}
	}
	if p := atRestProblems(ds, atRestTestRoots, false); len(p) != 0 {
		t.Fatalf("all well, yet: %v", p)
	}
}

func TestAtRestProblems(t *testing.T) {
	list := strings.NewReplacer(
		"dbpool/branches/feat\taes-256-gcm\tdbpool/branches", "dbpool/branches/feat\toff\t-", // a plain branch
		"dbpool/objstore\taes-256-gcm\tdbpool/objstore\tavailable", "dbpool/objstore\taes-256-gcm\tdbpool/objstore\tunavailable",
	).Replace(atRestList)
	list = strings.Replace(list, "dbpool/audit\t", "dbpool/audit-x\t", 1)       // the audit root gone
	list += "dbpool/state/own\taes-256-gcm\tdbpool/state/own\tavailable\tyes\n" // a root of its own
	p := strings.Join(atRestProblems(parseAtRestDatasets(list, atRestTestRoots), atRestTestRoots, true), "\n")
	for _, want := range []string{
		"dbpool/audit is not there",
		"dbpool/branches/feat is not encrypted",
		"dbpool/objstore is locked",
		"dbpool/state/own is encrypted under dbpool/state/own, not dbpool/state",
		"the state directory is not the encrypted one",
	} {
		if !strings.Contains(p, want) {
			t.Errorf("no %q in\n%s", want, p)
		}
	}
}

func TestAtRestCheckLine(t *testing.T) {
	st := AtRestStatus{On: true, Provider: "vault-transit", KeyID: "fox-data:3", Roots: atRestTestRoots,
		Datasets: parseAtRestDatasets(atRestList, atRestTestRoots)}
	if s, d, _ := AtRestCheckLine(st); s != 0 || d != "6 datasets in 4 roots encrypted with vault-transit, key fox-data:3" {
		t.Fatalf("ok: %d %q", s, d)
	}
	st.Plain = []string{"dbpool/branches.plain"}
	if s, _, fix := AtRestCheckLine(st); s != 1 || !strings.Contains(fix, "--finalize") {
		t.Fatalf("plain copies: %d %q", s, fix)
	}
	st.Problems = []string{"dbpool/audit is not there"}
	if s, d, fix := AtRestCheckLine(st); s != 2 || d != "dbpool/audit is not there" || !strings.Contains(fix, "encryption status") {
		t.Fatalf("a problem: %d %q %q", s, d, fix)
	}
	if s, d, _ := AtRestCheckLine(AtRestStatus{Notes: []string{"not set up: …"}}); s != 0 || !strings.HasPrefix(d, "not set up") {
		t.Fatalf("off: %d %q", s, d)
	}
}

func TestAtRestStatusOffAndRendered(t *testing.T) {
	withAtRest(t, false)
	st := AtRestStatusNow()
	if st.On || st.OK() || len(st.Notes) != 1 || st.Limit != AtRestLimit {
		t.Fatalf("off: %+v", st)
	}
	var b bytes.Buffer
	st.Render(&b)
	if !strings.Contains(b.String(), "  off") {
		t.Fatal(b.String())
	}
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	on := AtRestStatus{On: true, Provider: "aws-kms", KeyID: "arn:k", Created: &now, Roots: atRestTestRoots, BootFile: "/etc/dbengine/encryption.json",
		Datasets: parseAtRestDatasets(atRestList, atRestTestRoots), Plain: []string{"dbpool/branches.plain"},
		Notes: []string{"the plain copies a migration kept are still on the disk"}, Limit: AtRestLimit, ZFSLimit: AtRestZFSLimit}
	b.Reset()
	on.Render(&b)
	for _, want := range []string{"on, unlocked", "arn:k", "rotated      never", "- dbpool/branches.plain", "not one of FoxByte's encryption roots", "note: the plain copies", AtRestZFSLimit} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("no %q in\n%s", want, b.String())
		}
	}
}

// A rotation's new boot file beside the old one is a rotation that stopped.
func TestAtRestRotatingFile(t *testing.T) {
	withAtRest(t, true)
	if AtRestRotating() {
		t.Fatal("no rotation file, yet rotating")
	}
	b := atrest.Boot{Format: atrest.BootFormat, Provider: "command", Wrapped: "x", KeyCheck: "y", Created: time.Now()}
	if err := atrest.WriteBoot(atRestRotatingPath(), b); err != nil {
		t.Fatal(err)
	}
	if !AtRestRotating() || !strings.HasSuffix(atRestRotatingPath(), "encryption.json.rotating") {
		t.Fatal("the rotation file is there, yet not rotating")
	}
}

func TestAtRestCovers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("encryption at rest is refused off ZFS, so on Windows; its datasets are the Linux host's paths")
	}
	state := withAtRest(t, false)
	if AtRestCovers(state + "/exports/x.tar") {
		t.Fatal("a plain install covers nothing")
	}
	state = withAtRest(t, true)
	for path, want := range map[string]bool{
		state + "/exports/x.tar":         true,
		"/dbpool/branches/main/x":        true,
		"/dbpool/objstore/data/x":        true,
		"/dbpool/branches.plain/main/x":  false,
		"/var/tmp/x.tar":                 false,
		state + ".plain/exports/x.tar":   false,
		"/dbpool/audit/2026/12/08.jsonl": true,
	} {
		if AtRestCovers(path) != want {
			t.Errorf("%s: want %v", path, want)
		}
	}
}
