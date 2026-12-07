// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/thefoxbyte/foxbyte/internal/secrets"
)

func shipToken(t *testing.T, tok vaultStandbyToken) string {
	t.Helper()
	b, _ := json.Marshal(tok)
	return base64.RawURLEncoding.EncodeToString(b)
}

func goodShipToken() vaultStandbyToken {
	return vaultStandbyToken{Format: VaultStandbyTokenFormat, DSN: "postgres://vault_svc:pw@172.29.213.2:5432/vault?sslmode=disable",
		Subnet: "172.29.213.0/29", PGMajor: "17", Token: "fox-vault", Archive: "7581234567890123456",
		Target: Target{Kind: "s3", Endpoint: "https://s3.example.test", Bucket: "dr", AccessKey: "AK", SecretKey: "SK"}}
}

func TestReadVaultStandbyToken(t *testing.T) {
	got, err := readVaultStandbyToken(shipToken(t, goodShipToken()))
	if err != nil || got.Target.Bucket != "dr" || got.PGMajor != "17" {
		t.Fatalf("a good token: %+v, %v", got, err)
	}
	// Padded or not, with spaces around: as a person pastes it.
	b, _ := json.Marshal(goodShipToken())
	if _, err := readVaultStandbyToken("  " + base64.URLEncoding.EncodeToString(b) + "\n"); err != nil {
		t.Fatalf("padded: %v", err)
	}
	for name, bad := range map[string]string{
		"not base64":   "!!! not a token !!!",
		"not json":     base64.RawURLEncoding.EncodeToString([]byte("hello")),
		"node's":       base64.RawURLEncoding.EncodeToString([]byte(`{"v":1,"address":"a"}`)),
		"other format": func() string { x := goodShipToken(); x.Format = "fox-vault-standby/9"; return shipToken(t, x) }(),
		"no dsn":       func() string { x := goodShipToken(); x.DSN = ""; return shipToken(t, x) }(),
		"no archive":   func() string { x := goodShipToken(); x.Archive = ""; return shipToken(t, x) }(),
		"bad archive":  func() string { x := goodShipToken(); x.Archive = "../x"; return shipToken(t, x) }(),
	} {
		if _, err := readVaultStandbyToken(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// An encrypted archive's token carries its key, and only the key the archive
// was written with is taken.
func TestReadVaultStandbyTokenKey(t *testing.T) {
	k := strings.Repeat("ab", 32)
	x := goodShipToken()
	x.Target.Encrypted, x.Target.KeyID, x.BackupKey = true, secrets.BackupKeyID(k), k
	if _, err := readVaultStandbyToken(shipToken(t, x)); err != nil {
		t.Fatalf("the right key: %v", err)
	}
	x.BackupKey = strings.Repeat("cd", 32)
	if _, err := readVaultStandbyToken(shipToken(t, x)); err == nil || !strings.Contains(err.Error(), "not the one") {
		t.Fatalf("another key: %v", err)
	}
	x.BackupKey = "short"
	if _, err := readVaultStandbyToken(shipToken(t, x)); err == nil {
		t.Fatal("a malformed key was accepted")
	}
	x.BackupKey = ""
	if _, err := readVaultStandbyToken(shipToken(t, x)); err == nil {
		t.Fatal("an encrypted archive with no key was accepted")
	}
}

func TestSegmentIndexes(t *testing.T) {
	a, ok := segmentIndex("00000001000000000000000D.lz4")
	b, ok2 := lsnSegmentIndex("0/D004290")
	if !ok || !ok2 || a != b || a != 13 {
		t.Fatalf("segment D: %d %d", a, b)
	}
	// Past the first 4 GiB, and across a timeline: the timeline is not
	// counted.
	a, _ = segmentIndex("000000030000000100000002")
	b, _ = lsnSegmentIndex("1/2000060")
	if a != b || a != 258 {
		t.Fatalf("1/02: %d %d", a, b)
	}
	for _, bad := range []string{"", "wal_005", "0000000100000000000000ZZ"} {
		if _, ok := segmentIndex(bad); ok {
			t.Errorf("%q read as a segment", bad)
		}
	}
	if _, ok := lsnSegmentIndex("nonsense"); ok {
		t.Error("nonsense read as an LSN")
	}
}

// The shipping standby is the database's own arguments, run through the
// script that makes its data from the bucket's copy, reading each segment
// from the staging volume.
func TestVaultShippingRunArgs(t *testing.T) {
	c := standbyTestConfig()
	c.Standby = &VaultStandby{Mode: "shipping"}
	args := vaultShippingRunArgs(c)
	j := strings.Join(args, "\x00")
	img := PostgresImageFor(c.PGMajor)
	for _, want := range []string{"--entrypoint\x00bash\x00" + img + "\x00-c\x00" + vaultShipScript + "\x00fox-vault-standby\x00postgres",
		"--name\x00" + vaultDBContainer, "--network\x00" + VaultNetwork, "-c\x00restore_command=wal-g wal-fetch %f %p", VaultStagingVolume + ":"} {
		if !strings.Contains(j, want) {
			t.Errorf("missing %q", strings.ReplaceAll(want, "\x00", " "))
		}
	}
	if strings.Count(j, img) != 1 {
		t.Fatalf("the image appears %d times", strings.Count(j, img))
	}
	if !strings.Contains(vaultShipScript, "backup-fetch") || !strings.Contains(vaultShipScript, "standby.signal") || !strings.Contains(vaultShipScript, `-s "$PGDATA/PG_VERSION"`) {
		t.Fatal("the script makes the data once, as a standby")
	}
}

func TestDSNPassword(t *testing.T) {
	if p, err := dsnPassword("postgres://vault_svc:s3cr3t@10.0.0.2:5432/vault"); err != nil || p != "s3cr3t" {
		t.Fatalf("%q %v", p, err)
	}
	if _, err := dsnPassword("postgres://vault_svc@10.0.0.2/vault"); err == nil {
		t.Fatal("no password read as one")
	}
}

// A joined standby's archive was encrypted with the primary's key, which the
// token carried here: its wal-g runs use that key, never this install's own.
func TestVaultEncryptionEnvUsesTheCarriedKey(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	tg := Target{Kind: "s3", Endpoint: "https://s3.example.test", Bucket: "dr", Encrypted: true, KeyID: "x"}
	if err := os.MkdirAll(vaultPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	carried := strings.Repeat("ef", 32)
	if err := os.WriteFile(vaultBackupKeyPath(), []byte(carried+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := vaultEncryptionEnv(tg)
	if !strings.Contains(env, "WALG_LIBSODIUM_KEY="+carried+"\n") || !strings.Contains(env, "TRANSFORM=hex") {
		t.Fatalf("the carried key is not used: %q", env)
	}
	if !strings.Contains(vaultWalgEnvContent(tg), carried) {
		t.Fatal("the vault's wal-g settings do not carry it")
	}
	tg.Encrypted = false
	if vaultEncryptionEnv(tg) != "" {
		t.Fatal("a plain archive was given a key")
	}
}

// Each vault database archives into its own folder under <root>/vault: a
// vault set up again with the same target never writes into, or restores
// from, an earlier database's archive.
func TestVaultBackupRootIsPerDatabase(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	tg := Target{Kind: "s3", Endpoint: "https://s3.example.test", Bucket: "dr"}
	if got := VaultBackupRoot(tg); got != tg.Root()+"/vault" {
		t.Fatalf("no vault: %q", got)
	}
	if err := os.MkdirAll(vaultPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	c := standbyTestConfig()
	c.Archive = "7581234567890123456"
	if err := saveVaultConfig(c); err != nil {
		t.Fatal(err)
	}
	if got := VaultBackupRoot(tg); got != tg.Root()+"/vault/7581234567890123456" {
		t.Fatalf("named: %q", got)
	}
}
