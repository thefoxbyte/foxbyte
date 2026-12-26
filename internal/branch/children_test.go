// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

// F31: a branch with branches made from it is not deleted or reset, because
// on ZFS the children are clones of its snapshots and would go with it.

func TestClonesOfReadsOnlyTheBranchsOwnClones(t *testing.T) {
	b := datasetBase
	list := strings.Join([]string{
		b + "\t-",
		b + "/main\t-",
		b + "/dev\t" + b + "/main@for-dev",
		b + "/kid2\t" + b + "/dev@for-kid2",
		b + "/kid1\t" + b + "/dev@for-kid1",
		b + "/devx\t" + b + "/main@for-devx",        // made from main, not dev
		b + "/grand\t" + b + "/kid1@for-grand",      // dev's grandchild: kid1 names it
		b + "/other\t" + b + "/dev2@for-other",      // a branch whose name starts with dev
		"elsewhere/branches/x\t" + b + "/dev@for-x", // not FoxByte's
		"",
	}, "\n")
	if got := strings.Join(clonesOf(list, "dev"), ","); got != "kid1,kid2" {
		t.Errorf("clonesOf(dev) = %q, want kid1,kid2", got)
	}
	if got := clonesOf(list, "kid2"); len(got) != 0 {
		t.Errorf("clonesOf(kid2) = %q, want none", got)
	}
	if got := strings.Join(clonesOf(list, "main"), ","); got != "dev,devx" {
		t.Errorf("clonesOf(main) = %q, want dev,devx", got)
	}
}

// childrenSetup gives Delete and Reset a fake docker and storage, with kids
// made from "par", and counts what reaches the teardown.
func childrenSetup(t *testing.T, kids []string, depErr error) *int {
	t.Helper()
	d, _ := withFakeDocker(t)
	t.Setenv("FOX_DB", filepath.Join(t.TempDir(), "auth.db"))
	d.set("pg-par", "exited", "")
	torn := 0
	stubTeardown(t, func(string) error { torn++; return nil })
	branchDependents = func(name string) ([]string, error) {
		if name == "par" {
			return kids, depErr
		}
		return nil, nil
	}
	return &torn
}

func TestDeleteRefusesABranchWithChildrenAndRemovesNothing(t *testing.T) {
	torn := childrenSetup(t, []string{"kid1", "kid2"}, nil)
	err := Delete("par")
	if !errors.Is(err, ErrHasChildren) {
		t.Fatalf("Delete = %v, want ErrHasChildren", err)
	}
	for _, want := range []string{`"par" has 2 branches made from it (kid1, kid2)`, "destroyed with it", "branch delete kid1"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("message %q lacks %q", err, want)
		}
	}
	if *torn != 0 {
		t.Fatalf("the teardown ran %d times; a refused delete must remove nothing", *torn)
	}
}

func TestDeleteOfOneChildSaysIt(t *testing.T) {
	childrenSetup(t, []string{"kid1"}, nil)
	err := Delete("par")
	if err == nil || !strings.Contains(err.Error(), "has a branch made from it (kid1)") || !strings.Contains(err.Error(), "Delete it first") {
		t.Fatalf("Delete = %v", err)
	}
}

func TestResetRefusesABranchWithChildren(t *testing.T) {
	torn := childrenSetup(t, []string{"kid1"}, nil)
	if err := Reset("par", ""); !errors.Is(err, ErrHasChildren) {
		t.Fatalf("Reset = %v, want ErrHasChildren", err)
	}
	if *torn != 0 {
		t.Fatalf("the teardown ran %d times on a refused reset", *torn)
	}
}

// A check that cannot be made is a refusal too: guessing "no children" is how
// data was lost.
func TestDeleteRefusesWhenTheChildrenCannotBeRead(t *testing.T) {
	torn := childrenSetup(t, nil, errors.New("zfs: pool is busy"))
	err := Delete("par")
	if err == nil || !strings.Contains(err.Error(), "could not check which branches were made from") || !strings.Contains(err.Error(), "pool is busy") {
		t.Fatalf("Delete = %v", err)
	}
	if *torn != 0 {
		t.Fatalf("the teardown ran %d times", *torn)
	}
}

// With no children the delete goes ahead as before.
func TestDeleteWithoutChildrenStillDeletes(t *testing.T) {
	torn := childrenSetup(t, nil, nil)
	if err := Delete("par"); err != nil {
		t.Fatal(err)
	}
	if *torn != 1 {
		t.Fatalf("the teardown ran %d times, want 1", *torn)
	}
}
