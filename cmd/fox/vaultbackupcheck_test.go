// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/branch"
)

func TestVaultDRLines(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	good := branch.VaultBackupStatus{BackedUp: true, Root: "s3://wal-archive/vault", LastMirror: now.Add(-time.Minute),
		Newest: &branch.VaultBackup{Name: "base_000000010000000000000006", Finished: now.Add(-3 * time.Hour)}}
	proven := branch.VaultRestoreState{Proven: true, Last: &branch.VaultRestoreCheck{At: now.Add(-2 * time.Hour), OK: true, Backup: "base_000000010000000000000006", Keys: "the software token ab12"}}
	exported := branch.VaultTokenState{Software: true, Exported: true, Current: true, Fingerprint: "ab12", ExportedAt: now.Add(-24 * time.Hour)}
	streaming := branch.VaultStandbyStatus{Configured: true, Addr: "172.29.213.4", Running: true, Streaming: true, Healthy: true}
	none := branch.VaultStandbyStatus{Problem: "the vault has no standby: fox vault standby enable (or fox ha enable)"}

	ls := vaultDRLines(good, nil, proven, streaming, exported, nil, now)
	if got := names(ls); got != "vault backup=ok vault restore=ok vault standby=ok vault token export=ok" {
		t.Fatalf("all well: %s", got)
	}
	if !strings.Contains(ls[0].detail, "3h old") || !strings.Contains(ls[1].detail, "the software token ab12") {
		t.Errorf("details: %q / %q", ls[0].detail, ls[1].detail)
	}

	// An HSM: no token line, its keys are the customer's.
	if got := names(vaultDRLines(good, nil, proven, streaming, branch.VaultTokenState{}, nil, now)); got != "vault backup=ok vault restore=ok vault standby=ok" {
		t.Fatalf("an HSM: %s", got)
	}

	// Nothing yet: no backup, never rehearsed, no standby, never exported:
	// four warnings.
	bad := branch.VaultBackupStatus{Problems: []string{"no base backup of the vault yet"}}
	never := branch.VaultRestoreState{Advice: "no restore of the vault has been rehearsed: fox vault backup verify"}
	ls = vaultDRLines(bad, nil, never, none, branch.VaultTokenState{Software: true, Advice: "never exported"}, nil, now)
	if got := names(ls); got != "vault backup=warn vault restore=warn vault standby=warn vault token export=warn" {
		t.Fatalf("nothing done: %s", got)
	}
	if !strings.Contains(ls[0].detail, "no base backup") {
		t.Errorf("the backup's problem is shown: %q", ls[0].detail)
	}

	// A rehearsal that failed fails, and says at which step.
	failed := branch.VaultRestoreState{Advice: "x", Last: &branch.VaultRestoreCheck{At: now.Add(-time.Hour), Step: "opened", Err: "restored, but the keys do not open it: status 500"}}
	ls = vaultDRLines(good, nil, failed, streaming, exported, nil, now)
	if ls[1].state != 2 || !strings.Contains(ls[1].detail, `"opened"`) || !strings.Contains(ls[1].detail, "keys do not open it") {
		t.Fatalf("a failed rehearsal: %+v", ls[1])
	}

	// Errors reading the state warn, never fail.
	ls = vaultDRLines(good, errors.New("boom"), proven, streaming, exported, errors.New("bang"), now)
	if got := names(ls); got != "vault backup=warn vault restore=ok vault standby=ok vault token export=warn" {
		t.Fatalf("unreadable: %s", got)
	}

	// Backups late, once there are some, fail (design: fails); a standby
	// lagging warns.
	late := branch.VaultBackupStatus{Newest: good.Newest, Problems: []string{"the newest base backup is 50h old (more than 48h)"}}
	lag := branch.VaultStandbyStatus{Configured: true, Running: true, Streaming: true, Problem: "the vault's standby is 20.0 MiB behind the database"}
	ls = vaultDRLines(late, nil, proven, lag, exported, nil, now)
	if got := names(ls); got != "vault backup=fail vault restore=ok vault standby=warn vault token export=ok" {
		t.Fatalf("late and lagging: %s", got)
	}
	if !strings.Contains(ls[2].detail, "behind") {
		t.Errorf("the lag is said: %q", ls[2].detail)
	}
}

func TestVaultShippingLines(t *testing.T) {
	healthy := branch.VaultStandbyStatus{Configured: true, Mode: "shipping", Addr: "s3://dr/vault", Healthy: true}
	ls := vaultShippingLines(healthy, branch.VaultTokenState{Software: true, Fingerprint: "ab12"})
	if got := names(ls); got != "vault=ok vault standby=ok vault keys=ok" {
		t.Fatalf("healthy, keys here: %s", got)
	}
	ls = vaultShippingLines(branch.VaultStandbyStatus{Problem: "the bucket's archive could not be copied here: x"}, branch.VaultTokenState{Software: true})
	if got := names(ls); got != "vault=ok vault standby=warn vault keys=warn" || !strings.Contains(ls[2].fix, "vault token import") {
		t.Fatalf("stale, no keys: %s %+v", got, ls[2])
	}
	if got := names(vaultShippingLines(healthy, branch.VaultTokenState{})); got != "vault=ok vault standby=ok vault keys=ok" {
		t.Fatalf("an HSM: %s", got)
	}
}
