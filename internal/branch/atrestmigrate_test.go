// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"bytes"
	"strings"
	"testing"
)

func TestMigrateComparesSnapshotGUIDs(t *testing.T) {
	src := guidsFrom(strings.Join([]string{
		"dbpool/branches@b3mig2\t11",
		"dbpool/branches/main@b3mig2\t12",
		"dbpool/branches/main@snap-feat\t13", // another snapshot: not compared
		"dbpool/branches/feat@b3mig2\t14",
		"",
	}, "\n"), "dbpool/branches", "b3mig2")
	if len(src) != 3 || src["/main@b3mig2"] != "12" || src["@b3mig2"] != "11" {
		t.Fatalf("source: %v", src)
	}
	same := guidsFrom("dbpool/branches.enc@b3mig2\t11\ndbpool/branches.enc/main@b3mig2\t12\ndbpool/branches.enc/feat@b3mig2\t14\n", "dbpool/branches.enc", "b3mig2")
	if d := sameGUIDs(src, same); d != "" {
		t.Fatalf("a faithful copy differs: %s", d)
	}
	for name, dst := range map[string]map[string]string{
		"changed": {"@b3mig2": "11", "/main@b3mig2": "99", "/feat@b3mig2": "14"},
		"missing": {"@b3mig2": "11", "/main@b3mig2": "12"},
		"extra":   {"@b3mig2": "11", "/main@b3mig2": "12", "/feat@b3mig2": "14", "/x@b3mig2": "15"},
	} {
		if sameGUIDs(src, dst) == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	if sameGUIDs(map[string]string{}, map[string]string{}) == "" {
		t.Error("nothing to compare, yet accepted")
	}
}

func TestMigrateFindsPlainCopies(t *testing.T) {
	out := "dbpool/branches.enc\tdbpool/branches.enc\ndbpool/branches.enc/main\tdbpool/branches.enc\ndbpool/branches.enc/new\t-\n"
	if got := notUnderRoot(out, "dbpool/branches.enc"); len(got) != 1 || got[0] != "dbpool/branches.enc/new" {
		t.Fatalf("plain: %v", got)
	}
	if got := notUnderRoot("dbpool/audit.enc\tdbpool/audit.enc\n", "dbpool/audit.enc"); len(got) != 0 {
		t.Fatalf("all encrypted, yet: %v", got)
	}
}

func TestMigratePlanSaysWhatItKeeps(t *testing.T) {
	var b bytes.Buffer
	AtRestMigratePlan{
		Copies:    []AtRestCopy{{What: "the audit log", From: auditDataset, To: auditDataset, Bytes: 1 << 20}},
		NeedBytes: 2 << 30, FreeBytes: 1 << 30,
		Refusals: []string{"the pool has 1.0 GB free"},
	}.Render(&b)
	for _, want := range []string{"the audit log", "--finalize", "--rollback", "refused: the pool has"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("no %q in\n%s", want, b.String())
		}
	}
}

func TestMigrateRefusesAnEncryptedInstall(t *testing.T) {
	withAtRest(t, true)
	if activeStorage().name() != "zfs" {
		t.Skip("the default storage here is not ZFS")
	}
	p := PlanAtRestMigrate()
	if len(p.Refusals) != 1 || !strings.Contains(p.Refusals[0], "already encrypted") {
		t.Fatalf("refusals: %v", p.Refusals)
	}
}

func TestFinalizeAndRollbackNeedPlainCopies(t *testing.T) {
	withAtRest(t, false)
	if _, err := ShowAtRestPlain(&bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "not encrypted") {
		t.Fatalf("plain install: %v", err)
	}
	if err := FinalizeAtRestMigrate("t"); err == nil {
		t.Fatal("finalized a plain install")
	}
	if err := RollbackAtRestMigrate("t", func() error { t.Fatal("stopped"); return nil }); err == nil {
		t.Fatal("rolled back a plain install")
	}
}
