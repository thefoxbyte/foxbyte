//go:build enterprise

// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// vaultTokenForTest is a vault set up with FoxByte's software token: a
// config, two token files and the PINs, in a state directory of its own.
func vaultTokenForTest(t *testing.T, hsm bool) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	edition.SetEntitlement(func(f edition.Feature) bool { return f == edition.Vault })
	t.Cleanup(func() { edition.SetEntitlement(nil) })
	for _, d := range []string{"tokens/0a1b-uuid", "secret"} {
		if err := os.MkdirAll(vaultPath(d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	c := VaultConfig{SetUpAt: time.Now(), Subnet: vaultDefaultSubnet, Token: "fox-vault", PGMajor: "18"}
	if hsm {
		c.HSM = &VaultHSM{Dir: "/opt/hsm", Lib: "lib/pkcs11.so"}
	}
	b, _ := json.Marshal(c)
	for name, body := range map[string]string{
		"vault.json":                    string(b),
		"tokens/0a1b-uuid/token.object": "the token's own object",
		"tokens/0a1b-uuid/a1.object":    "a data key, sealed by SoftHSM",
		"secret/pin":                    "1234pin\n",
		"secret/so-pin":                 "5678so\n",
		"secret/secret":                 "the engine's secret, never exported\n",
		"secret/dsn":                    "postgres://vault_svc:pw@172.29.213.2:5432/vault\n",
	} {
		if err := os.WriteFile(vaultPath(strings.Split(name, "/")...), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

const testPassphrase = "correct horse battery staple"

// Exported and imported on another machine: the token's files and PINs come
// back as they were, and nothing else of the vault's goes with them.
func TestVaultTokenExportImport(t *testing.T) {
	vaultTokenForTest(t, false)
	if st, _ := ReadVaultTokenState(); st.Exported || st.Advice == "" {
		t.Fatalf("before an export: %+v", st)
	}
	sealed, fp, err := VaultTokenExport(testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"1234pin", "token's own object", "engine's secret", "vault_svc:pw"} {
		if bytes.Contains(sealed, []byte(leak)) {
			t.Fatalf("the sealed file holds %q in the clear", leak)
		}
	}
	if st, _ := ReadVaultTokenState(); !st.Exported || !st.Current || st.Advice != "" || st.Fingerprint != fp {
		t.Fatalf("after an export: %+v", st)
	}
	_, files, err := vaultOpenSealed(sealed, testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := files["secret/secret"]; ok {
		t.Error("the engine's secret was exported")
	}
	if _, ok := files["secret/dsn"]; ok {
		t.Error("the database's connection string was exported")
	}

	// Another machine: nothing there yet.
	t.Setenv("HOME", t.TempDir())
	label, got, err := VaultTokenImport(sealed, testPassphrase, false)
	if err != nil {
		t.Fatal(err)
	}
	if label != "fox-vault" || got != fp {
		t.Fatalf("imported %s %s, want fox-vault %s", label, got, fp)
	}
	if b, _ := os.ReadFile(vaultPath("secret", "pin")); string(b) != "1234pin\n" {
		t.Errorf("the PIN came back as %q", b)
	}
	if fi, err := os.Stat(vaultPath("tokens", "0a1b-uuid", "a1.object")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("a token file came back as %v, %v", fi, err)
	}
	// The same file again changes nothing.
	if _, _, err := VaultTokenImport(sealed, testPassphrase, false); err != nil {
		t.Errorf("the same token imported again: %v", err)
	}
}

func TestVaultTokenSealRefusals(t *testing.T) {
	vaultTokenForTest(t, false)
	if _, _, err := VaultTokenExport("short"); !errors.Is(err, ErrInvalidRequest) {
		t.Errorf("a short passphrase: %v", err)
	}
	sealed, _, err := VaultTokenExport(testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := vaultOpenSealed(sealed, testPassphrase+"!"); err == nil || !strings.Contains(err.Error(), "does not open it") {
		t.Errorf("the wrong passphrase: %v", err)
	}
	// The header is bound to the seal: a relabelled file does not open.
	var v vaultSealed
	_ = json.Unmarshal(sealed, &v)
	v.Token = "someone-else"
	relabelled, _ := json.Marshal(v)
	if _, _, err := vaultOpenSealed(relabelled, testPassphrase); err == nil {
		t.Error("a file with its header changed opened")
	}
	// A cheap key derivation is not one FoxByte makes.
	_ = json.Unmarshal(sealed, &v)
	v.KDF.N = 2
	cheap, _ := json.Marshal(v)
	if _, _, err := vaultOpenSealed(cheap, testPassphrase); err == nil || !strings.Contains(err.Error(), "key derivation") {
		t.Errorf("a cheap key derivation: %v", err)
	}
	if _, _, err := vaultOpenSealed([]byte(`{"format":"something/1"}`), testPassphrase); err == nil {
		t.Error("another format opened")
	}
}

// SoftHSM rewrites the token's own record and its generation counter each
// time the service starts: that is not a new key, and the export stays
// current. A key object changed is.
func TestVaultTokenFingerprintIsTheKeys(t *testing.T) {
	vaultTokenForTest(t, false)
	if _, _, err := VaultTokenExport(testPassphrase); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"token.object": "flags rewritten at login", "generation": "9", "a1.lock": ""} {
		if err := os.WriteFile(vaultPath("tokens", "0a1b-uuid", name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if st, _ := ReadVaultTokenState(); !st.Current {
		t.Fatalf("a restart's rewrite made the export stale: %+v", st)
	}
	if err := os.WriteFile(vaultPath("tokens", "0a1b-uuid", "b2.object"), []byte("a key rotated in"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, _ := ReadVaultTokenState(); st.Current {
		t.Fatalf("a new key object left the export current: %+v", st)
	}
}

// A different token on the machine is replaced only when asked.
func TestVaultTokenImportReplaces(t *testing.T) {
	vaultTokenForTest(t, false)
	sealed, fp, err := VaultTokenExport(testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vaultPath("tokens", "0a1b-uuid", "a1.object"), []byte("a key made since"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, _ := ReadVaultTokenState(); st.Current || !strings.Contains(st.Advice, "changed since it was exported") {
		t.Fatalf("a token changed since its export: %+v", st)
	}
	if _, _, err := VaultTokenImport(sealed, testPassphrase, false); err == nil || !strings.Contains(err.Error(), "--replace") {
		t.Fatalf("another token here, no --replace: %v", err)
	}
	if _, got, err := VaultTokenImport(sealed, testPassphrase, true); err != nil || got != fp {
		t.Fatalf("--replace: %s %v", got, err)
	}
	if b, _ := os.ReadFile(vaultPath("tokens", "0a1b-uuid", "a1.object")); string(b) != "a data key, sealed by SoftHSM" {
		t.Errorf("after --replace the file holds %q", b)
	}
}

// A real HSM's keys cannot leave it: nothing to export.
func TestVaultTokenHSMHasNothingToExport(t *testing.T) {
	vaultTokenForTest(t, true)
	if _, _, err := VaultTokenExport(testPassphrase); err == nil || !strings.Contains(err.Error(), "cannot leave it") {
		t.Errorf("export with an HSM: %v", err)
	}
	if st, err := ReadVaultTokenState(); err != nil || st.Software || !st.Current || st.Advice != "" {
		t.Errorf("an HSM's state: %+v %v", st, err)
	}
}

// Only a token's own names come out of a sealed file: never a path that
// climbs out, a link, or anything else.
func TestVaultUntarRefusesOtherNames(t *testing.T) {
	for _, bad := range []string{"../etc/passwd", "tokens/../../x", "/tokens/a", "secret/secret", "tokens//a", "tokens/./a", "dsn", `tokens\a`} {
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gz)
		_ = tw.WriteHeader(&tar.Header{Name: "secret/pin", Mode: 0o600, Size: 1, Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte("1"))
		_ = tw.WriteHeader(&tar.Header{Name: bad, Mode: 0o600, Size: 1, Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte("x"))
		tw.Close()
		gz.Close()
		if _, err := vaultUntarGz(buf.Bytes()); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "secret/pin", Mode: 0o600, Size: 1, Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte("1"))
	_ = tw.WriteHeader(&tar.Header{Name: "tokens/link", Linkname: "/etc/shadow", Typeflag: tar.TypeSymlink})
	tw.Close()
	gz.Close()
	if _, err := vaultUntarGz(buf.Bytes()); err == nil {
		t.Error("a link was accepted")
	}
}
