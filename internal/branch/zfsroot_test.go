// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"strings"
	"testing"
)

func useZFSRoot(t *testing.T, root string) {
	t.Helper()
	before := pool
	setZFSRoot(root)
	t.Cleanup(func() { setZFSRoot(before) })
}

func TestZFSRootDefaultIsTheOwnPool(t *testing.T) {
	useZFSRoot(t, Pool)
	if Delegated() {
		t.Error("the own pool is not a delegated dataset")
	}
	if Zpool() != "dbpool" || Dataset() != "dbpool" {
		t.Errorf("pool %q, dataset %q", Zpool(), Dataset())
	}
	for ds, want := range map[string]string{
		datasetBase:     "dbpool/branches",
		standbyDataset:  "dbpool/standby",
		auditDataset:    "dbpool/audit",
		objStoreDataset: "dbpool/objstore",
		stateDataset:    "dbpool/state",
	} {
		if ds != want {
			t.Errorf("dataset %q, want %q", ds, want)
		}
	}
}

func TestZFSRootDelegatedKeepsEveryPath(t *testing.T) {
	const root = "tank/incus/custom/default_t1-data/pool"
	useZFSRoot(t, root)
	if !Delegated() {
		t.Fatal("a dataset inside another pool is delegated")
	}
	if Zpool() != "tank" || Dataset() != root {
		t.Errorf("pool %q, dataset %q", Zpool(), Dataset())
	}
	for ds, mount := range map[string]string{
		datasetBase:     mountBase,
		standbyDataset:  standbyMount,
		auditDataset:    auditZFSMount,
		objStoreDataset: objStoreMount,
	} {
		if !strings.HasPrefix(ds, root+"/") {
			t.Errorf("dataset %q is not under %q", ds, root)
		}
		if got := mountOf(ds); got != mount {
			t.Errorf("%q mounts at %q, want %q", ds, got, mount)
		}
	}
	if mountBase != "/dbpool/branches" || auditZFSMount != "/dbpool/audit" || standbyMount != "/dbpool/standby" || objStoreMount != "/dbpool/objstore" {
		t.Error("mount paths moved with the dataset")
	}
	if got := dataset("main"); got != root+"/branches/main" {
		t.Errorf("main's dataset %q", got)
	}
	if got := mountpoint("main"); got != "/dbpool/branches/main" {
		t.Errorf("main's mount %q", got)
	}
}

func TestZFSRootSetting(t *testing.T) {
	t.Setenv(envZFSDataset, "")
	if got := zfsRootSetting(); got != Pool {
		t.Errorf("unset: %q, want %q", got, Pool)
	}
	t.Setenv(envZFSDataset, " /tank/fox/ ")
	if got := zfsRootSetting(); got != "tank/fox" {
		t.Errorf("got %q, want tank/fox", got)
	}
}

func TestCheckZFSRoot(t *testing.T) {
	for _, ok := range []string{Pool, "tank/fox", "tank/a.b:c-d_e/f", "rpool/data/default_t1-data/pool"} {
		if err := checkZFSRoot(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	if err := checkZFSRoot("tank"); err == nil || !strings.Contains(err.Error(), "names a whole pool") {
		t.Errorf("a whole pool: %v", err)
	}
	for _, bad := range []string{"tank//x", "tank/../x", "tank/x@snap", "tank/x#b", "tank/ x", "-tank/x", "tank/-x", "tank/x;rm"} {
		if err := checkZFSRoot(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
