// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// The restored copy is reached by its name on the check network, with the
// live role's own credentials: nothing else in the connection string moves.
func TestVaultCheckDSN(t *testing.T) {
	got, err := vaultCheckDSN("postgres://fox_vault:s3cret@172.29.213.2:5432/vault?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	if want := "postgres://fox_vault:s3cret@" + vaultCheckDB + ":5432/vault?sslmode=disable"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	got, err = vaultCheckDSN("postgres://u:p@10.0.0.2/vault")
	if err != nil || !strings.Contains(got, "@"+vaultCheckDB+":5432/") {
		t.Fatalf("a connection string without a port: %q, %v", got, err)
	}
	for _, bad := range []string{"", "not a url", "host=10.0.0.2 user=u"} {
		if _, err := vaultCheckDSN(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// Every step a rehearsal can stop at says what it means for a person.
func TestVaultStepFailureCoversEveryStep(t *testing.T) {
	for _, step := range []string{"probe", "archived", "copied", "pulled", "restored", "opened", "matched"} {
		if vaultStepFailure[step] == "" {
			t.Errorf("no words for a failure at %q", step)
		}
	}
	if !strings.Contains(vaultStepFailure["opened"], "keys") {
		t.Errorf("a failure to open must name the keys: %q", vaultStepFailure["opened"])
	}
}

// The rehearsal's own throwaway names never collide with the live vault's.
func TestVaultCheckNamesAreTheirOwn(t *testing.T) {
	live := []string{vaultDBContainer, vaultSvcContainer, VaultNetwork, VaultHSMNetwork, VaultDBVolume, VaultStagingVolume}
	for _, n := range []string{vaultCheckDB, vaultCheckSvc, vaultCheckNetwork, vaultCheckScratch} {
		for _, l := range live {
			if n == l {
				t.Errorf("%q is the live vault's", n)
			}
		}
	}
}

func TestVaultRestoreState(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	week := 7 * 24 * time.Hour
	last := func(c VaultRestoreCheck, ok bool) func() (VaultRestoreCheck, bool) {
		return func() (VaultRestoreCheck, bool) { return c, ok }
	}
	s := vaultRestoreState(last(VaultRestoreCheck{}, false), week, now)
	if s.Proven || !strings.Contains(s.Advice, "vault backup verify") {
		t.Fatalf("never rehearsed: %+v", s)
	}
	s = vaultRestoreState(last(VaultRestoreCheck{At: now.Add(-time.Hour), OK: true}, true), week, now)
	if !s.Proven || s.Advice != "" {
		t.Fatalf("an hour ago, passed: %+v", s)
	}
	s = vaultRestoreState(last(VaultRestoreCheck{At: now.Add(-time.Hour), Step: "opened", Err: "restored, but the keys do not open it: x"}, true), week, now)
	if s.Proven || !strings.Contains(s.Advice, "keys do not open it") {
		t.Fatalf("failed: %+v", s)
	}
	s = vaultRestoreState(last(VaultRestoreCheck{At: now.Add(-15 * 24 * time.Hour), OK: true}, true), week, now)
	if s.Proven || !strings.Contains(s.Advice, "last proven") {
		t.Fatalf("stale past twice the interval: %+v", s)
	}
	s = vaultRestoreState(last(VaultRestoreCheck{At: now.Add(-13 * 24 * time.Hour), OK: true}, true), week, now)
	if !s.Proven {
		t.Fatalf("within twice the interval: %+v", s)
	}
	// The schedule off: a fortnight still bounds it.
	s = vaultRestoreState(last(VaultRestoreCheck{At: now.Add(-15 * 24 * time.Hour), OK: true}, true), 0, now)
	if s.Proven {
		t.Fatalf("the schedule off does not make an old rehearsal current: %+v", s)
	}
}

// 7(f)'s checks hold only on a backup off the machine and a rehearsal that
// passed; before, each says what is missing.
func TestVaultDRChecks(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	cs := vaultDRChecks(vaultMachine{
		backup:  VaultBackupStatus{Problems: []string{"no base backup of the vault yet"}},
		restore: VaultRestoreState{Advice: "no restore of the vault has been rehearsed: fox vault backup verify"},
	})
	if len(cs) != 3 || cs[0].OK || cs[1].OK || cs[2].OK || !strings.Contains(cs[0].Detail, "no base backup") || !strings.Contains(cs[1].Detail, "vault backup verify") {
		t.Fatalf("before: %+v", cs)
	}
	cs = vaultDRChecks(vaultMachine{
		backup: VaultBackupStatus{BackedUp: true, Root: "s3://wal-archive/vault",
			Newest: &VaultBackup{Name: "base_000000010000000000000006", Finished: now.Add(-time.Hour)}},
		restore: VaultRestoreState{Proven: true, Last: &VaultRestoreCheck{At: now, OK: true, Backup: "base_000000010000000000000006", Target: "s3://wal-archive/vault", Keys: "the software token ab12"}},
		standby: VaultStandbyStatus{Configured: true, Addr: "172.29.213.4", Streaming: true, Healthy: true, LagBytes: 0},
	})
	if !cs[0].OK || !cs[1].OK || !cs[2].OK || !strings.Contains(cs[2].Detail, "172.29.213.4") || !strings.Contains(cs[0].Detail, "s3://wal-archive/vault") || !strings.Contains(cs[1].Detail, "opened with the software token ab12") {
		t.Fatalf("after: %+v", cs)
	}
	for _, c := range cs {
		if c.Basis != BasisChecked {
			t.Errorf("%q is checked on the machine, not declared: %s", c.What, c.Basis)
		}
	}
	cs = vaultDRChecks(vaultMachine{backup: VaultBackupStatus{BackedUp: true}, backupErr: errors.New("boom")})
	if cs[0].OK {
		t.Fatalf("an unreadable status is not backed up: %+v", cs[0])
	}
}

// One rehearsal at a time: a second is refused, not queued, and touches
// nothing.
func TestVaultRestoreOneAtATime(t *testing.T) {
	vaultCheckMu.Lock()
	defer vaultCheckMu.Unlock()
	if _, err := VerifyVaultRestore(nil, "", func(string, ...any) {}); !errors.Is(err, ErrVaultCheckRunning) {
		t.Fatalf("got %v, want ErrVaultCheckRunning", err)
	}
}
