// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"strings"
	"testing"
	"time"
)

// The vault database is never given the bucket's keys: its wal-g writes to
// the staging volume, and only the backup key reaches it, for an encrypted
// target.
func TestVaultWalgEnvHoldsNoBucketKeys(t *testing.T) {
	remote := Target{Kind: "s3", Endpoint: "https://s3.example.com", Bucket: "b", Region: "ap-south-1",
		AccessKey: "AKIAEXAMPLE", SecretKey: "s3cr3t-example"}
	for _, tg := range []Target{localTarget(), remote} {
		env := vaultWalgEnvContent(tg)
		if !strings.Contains(env, "WALG_FILE_PREFIX="+vaultStagingDir+"/wal-g\n") {
			t.Errorf("%s: no file prefix on the staging volume:\n%s", tg.Kind, env)
		}
		for _, bad := range []string{"AWS_", "WALG_S3_PREFIX", tg.AccessKey, tg.SecretKey} {
			if bad != "" && strings.Contains(env, bad) {
				t.Errorf("%s: the vault database's wal-g settings hold %q:\n%s", tg.Kind, bad, env)
			}
		}
	}
}

// The uploader joins the engine's network and never the vault's, reads the
// staging volume read-only (on a primary), stays up idle so that no
// container is made each minute, takes the bucket's keys from a file with
// each copy, and copies to <root>/vault.
func TestVaultUploaderStaysOffTheVaultNetwork(t *testing.T) {
	for _, rw := range []bool{false, true} {
		args := vaultUploaderRunArgs("mc:test", rw)
		joined := strings.Join(args, " ")
		var nets []string
		for i, a := range args {
			if a == "--network" && i+1 < len(args) {
				nets = append(nets, args[i+1])
			}
		}
		if len(nets) != 1 || nets[0] != network {
			t.Fatalf("the uploader's networks are %v, want only %s (never %s): %s", nets, network, VaultNetwork, joined)
		}
		// Read-only on a primary, which only sends; writable only on a
		// standby fed from the bucket.
		if ro := strings.Contains(joined, VaultStagingVolume+":/staging:ro"); ro == rw {
			t.Errorf("rw=%v, the staging volume read-only=%v: %s", rw, ro, joined)
		}
		// Made idle, as a named container that stays: never --rm, and no
		// copy in its own command.
		if strings.Contains(joined, "--rm") || !strings.Contains(joined, "--name "+vaultUploaderContainer) || strings.Contains(joined, "mc ") {
			t.Errorf("not a long-lived, idle uploader: %s", joined)
		}
		if !strings.Contains(joined, vaultUploaderLabel+"="+vaultUploaderStamp("mc:test", rw)) {
			t.Errorf("not stamped with what it is made with: %s", joined)
		}
	}
	if vaultUploaderStamp("mc:test", false) == vaultUploaderStamp("mc:test", true) || vaultUploaderStamp("mc:a", false) == vaultUploaderStamp("mc:b", false) {
		t.Fatal("a different image or mode is not told apart, and would not make it again")
	}
	// Each copy is an exec, the bucket's keys from an env file, never an
	// argument; to <root>/vault/<id>.
	tg := Target{Kind: "s3", Bucket: "acme", Prefix: "fox", SecretKey: "s3cr3t-example", AccessKey: "AKIAEXAMPLE"}
	dest := strings.TrimPrefix(tg.Root(), "s3://") + "/vault"
	ex := strings.Join(vaultUploaderExecArgs("/state/vault/mc.env", vaultMirrorScript(dest, "/staging/wal-g", "t/"+dest, true)), " ")
	if !strings.HasPrefix(ex, "exec --env-file /state/vault/mc.env "+vaultUploaderContainer+" sh -c ") {
		t.Errorf("a copy is not an exec in the uploader with the keys' env file: %s", ex)
	}
	if strings.Contains(ex, tg.SecretKey) || strings.Contains(ex, tg.AccessKey) {
		t.Errorf("a bucket key is an argument: %s", ex)
	}
	if !strings.Contains(ex, "/staging/wal-g t/acme/fox/vault ||") {
		t.Errorf("the uploader copies elsewhere than <root>/vault: %s", ex)
	}
}

func TestVaultBackupRoot(t *testing.T) {
	if got := VaultBackupRoot(Target{Kind: "s3", Bucket: "acme"}); got != "s3://acme/vault" {
		t.Errorf("got %s", got)
	}
	if got := VaultBackupRoot(Target{Kind: "s3", Bucket: "acme", Prefix: "/fox/"}); got != "s3://acme/fox/vault" {
		t.Errorf("got %s", got)
	}
}

// The container's label names the archive settings without anything secret,
// and changes when encryption or its key does, so the database is made again.
func TestVaultArchiveStamp(t *testing.T) {
	plain := Target{Kind: "s3", Bucket: "b", SecretKey: "one"}
	plain2 := Target{Kind: "s3", Bucket: "other", SecretKey: "two"}
	enc := Target{Kind: "s3", Bucket: "b", Encrypted: true, KeyID: "k1"}
	enc2 := Target{Kind: "s3", Bucket: "b", Encrypted: true, KeyID: "k2"}
	if vaultArchiveStamp(plain) != vaultArchiveStamp(plain2) {
		t.Error("the stamp changed with the bucket or its keys, which the vault database never sees")
	}
	if vaultArchiveStamp(plain) == vaultArchiveStamp(enc) || vaultArchiveStamp(enc) == vaultArchiveStamp(enc2) {
		t.Error("the stamp did not change with encryption or its key")
	}
	if vaultArchiveStamp(localTarget()) != vaultArchiveStamp(plain) {
		t.Error("a local target and a plain bucket write the same files, so the same stamp")
	}
	if s := vaultArchiveStamp(enc); len(s) != 12 || strings.Contains(s, "k1") {
		t.Errorf("stamp %q", s)
	}
}

func TestVaultArchiveSettings(t *testing.T) {
	got := strings.Join(vaultArchiveSettings(), " ")
	for _, want := range []string{"archive_mode=on", "archive_command=wal-g wal-push %p", "archive_timeout=60"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
}

func TestParseVaultArchiver(t *testing.T) {
	a := parseVaultArchiver("000000010000000000000003|2026-12-07T10:00:00Z||\n")
	if a.LastArchived != "000000010000000000000003" || a.Failing || a.LastArchivedAt.IsZero() {
		t.Errorf("%+v", a)
	}
	a = parseVaultArchiver("000000010000000000000003|2026-12-07T10:00:00Z|000000010000000000000004|2026-12-07T10:05:00Z")
	if !a.Failing {
		t.Errorf("a failure after the last success is failing: %+v", a)
	}
	a = parseVaultArchiver("000000010000000000000005|2026-12-07T10:06:00Z|000000010000000000000004|2026-12-07T10:05:00Z")
	if a.Failing {
		t.Errorf("a success after the failure is not failing: %+v", a)
	}
	if a := parseVaultArchiver(""); a.Failing || a.LastArchived != "" {
		t.Errorf("nothing archived yet: %+v", a)
	}
}

func TestVaultBackupProblems(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	ok := VaultBackupStatus{DBRunning: true, Newest: &VaultBackup{Finished: now.Add(-3 * time.Hour)}, LastMirror: now.Add(-time.Minute)}
	if p := vaultBackupProblems(ok, 24*time.Hour, now); len(p) != 0 {
		t.Fatalf("backed up, yet: %v", p)
	}
	cases := []struct {
		name string
		mod  func(*VaultBackupStatus)
		want string
	}{
		{"stopped", func(s *VaultBackupStatus) { s.DBRunning = false }, "not running"},
		{"no backup", func(s *VaultBackupStatus) { s.Newest = nil }, "no base backup"},
		{"old backup", func(s *VaultBackupStatus) { s.Newest.Finished = now.Add(-49 * time.Hour) }, "old (more than 48h"},
		{"never copied", func(s *VaultBackupStatus) { s.LastMirror = time.Time{} }, "not been copied"},
		{"copy stale", func(s *VaultBackupStatus) { s.LastMirror = now.Add(-11 * time.Minute) }, "last copied to the bucket 11m"},
		{"copy failing", func(s *VaultBackupStatus) { s.MirrorErr = "Access Denied" }, "fails: Access Denied"},
		{"archiver failing", func(s *VaultBackupStatus) { s.Archiver.Failing, s.Archiver.LastFailed = true, "0001" }, "fails to archive WAL"},
	}
	for _, c := range cases {
		s := ok
		n := *ok.Newest
		s.Newest = &n
		c.mod(&s)
		p := strings.Join(vaultBackupProblems(s, 24*time.Hour, now), "; ")
		if !strings.Contains(p, c.want) {
			t.Errorf("%s: got %q, want it to say %q", c.name, p, c.want)
		}
	}
	// With base backups off, a backup older than 48 hours is still late.
	s := ok
	s.Newest = &VaultBackup{Finished: now.Add(-47 * time.Hour)}
	if p := vaultBackupProblems(s, 0, now); len(p) != 0 {
		t.Errorf("interval off, 47h old: %v", p)
	}
}

// mc mirror exits 0 with the bucket down: the copy is checked, both ways.
func TestVaultMirrorScriptChecks(t *testing.T) {
	up := vaultMirrorScript("acme/fox/vault/7581234567890123456", "/staging/wal-g", "t/acme/fox/vault/7581234567890123456", true)
	for _, want := range []string{"mc stat t/acme >/dev/null || exit 3", "mc mirror --overwrite --quiet /staging/wal-g t/acme/fox/vault/7581234567890123456 || exit 4",
		"mc diff /staging/wal-g t/acme/fox/vault/7581234567890123456", `"<"*|"!"*`, "exit 5"} {
		if !strings.Contains(up, want) {
			t.Errorf("the upload is missing %q: %s", want, up)
		}
	}
	down := vaultMirrorScript("acme/vault/1", "t/acme/vault/1", "/scratch/wal-g", false)
	if strings.Contains(down, "--overwrite") || !strings.Contains(down, "mc diff t/acme/vault/1 /scratch/wal-g") {
		t.Errorf("the pull: %s", down)
	}
}
