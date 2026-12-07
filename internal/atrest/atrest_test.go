// SPDX-License-Identifier: AGPL-3.0-or-later

package atrest

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// xorProvider is a fake provider: it "wraps" by XOR with a pad, and can be
// told to refuse, or to give back the wrong key.
type xorProvider struct {
	pad     byte
	refuse  bool
	corrupt bool
}

func (x *xorProvider) Name() string                { return "xor" }
func (x *xorProvider) Describe() string            { return "a test pad" }
func (x *xorProvider) Settings() map[string]string { return map[string]string{"pad": string(x.pad)} }
func (x *xorProvider) Wrap(_ context.Context, key []byte) (string, string, error) {
	out := make([]byte, len(key))
	for i := range key {
		out[i] = key[i] ^ x.pad
	}
	return base64.StdEncoding.EncodeToString(out), "xor-1", nil
}
func (x *xorProvider) Unwrap(_ context.Context, w string) ([]byte, error) {
	if x.refuse {
		return nil, &Error{Provider: "xor", Op: "unwrap", Err: errors.New("key disabled")}
	}
	b, _ := base64.StdEncoding.DecodeString(w)
	for i := range b {
		b[i] ^= x.pad
	}
	if x.corrupt {
		b[0] ^= 1
	}
	return b, nil
}

func withXOR(t *testing.T, p *xorProvider) {
	t.Helper()
	makers["xor"] = func(map[string]string) (Provider, error) { return p, nil }
	t.Cleanup(func() { delete(makers, "xor") })
}

func TestSealOpen(t *testing.T) {
	p := &xorProvider{pad: 0x5a}
	withXOR(t, p)
	key, err := NewDataKey()
	if err != nil || len(key) != KeySize {
		t.Fatalf("NewDataKey: %v %d", err, len(key))
	}
	b, err := Seal(context.Background(), p, key)
	if err != nil {
		t.Fatal(err)
	}
	if b.Format != BootFormat || b.Provider != "xor" || b.KeyID != "xor-1" || b.KeyCheck != KeyCheck(key) {
		t.Fatalf("boot: %+v", b)
	}
	if strings.Contains(b.Wrapped, base64.StdEncoding.EncodeToString(key)) {
		t.Fatal("the boot file holds the key in the clear")
	}
	got, err := Open(context.Background(), b)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("Open: %v", err)
	}

	p.corrupt = true
	if _, err := Open(context.Background(), b); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("a different key: %v", err)
	}
	p.corrupt = false
	p.refuse = true
	_, err = Open(context.Background(), b)
	var pe *Error
	if !errors.As(err, &pe) || !strings.Contains(err.Error(), "xor could not unwrap") || !strings.Contains(err.Error(), "key disabled") {
		t.Fatalf("a refusal says which provider and why: %v", err)
	}

	if _, err := Seal(context.Background(), p, key[:16]); err == nil {
		t.Fatal("a short key was sealed")
	}
}

func TestSelfTest(t *testing.T) {
	if id, err := SelfTest(context.Background(), &xorProvider{pad: 1}); err != nil || id != "xor-1" {
		t.Fatalf("SelfTest: %q %v", id, err)
	}
	if _, err := SelfTest(context.Background(), &xorProvider{pad: 1, corrupt: true}); err == nil {
		t.Fatal("a provider that gives back something else passed")
	}
	if _, err := SelfTest(context.Background(), &xorProvider{pad: 1, refuse: true}); err == nil {
		t.Fatal("a provider that refuses passed")
	}
}

func TestKeyCheckSaysNothingOfTheKey(t *testing.T) {
	a, _ := NewDataKey()
	b, _ := NewDataKey()
	if KeyCheck(a) == KeyCheck(b) || len(KeyCheck(a)) != 16 || KeyCheck(a) != KeyCheck(append([]byte(nil), a...)) {
		t.Fatal("key check is not a stable, distinct keyed hash")
	}
}

func TestBootFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "etc", "encryption.json")
	if _, err := ReadBoot(path); !errors.Is(err, ErrNoBoot) {
		t.Fatalf("missing: %v", err)
	}
	p := &xorProvider{pad: 7}
	key, _ := NewDataKey()
	b, err := Seal(context.Background(), p, key)
	if err != nil {
		t.Fatal(err)
	}
	b.Roots = []string{"dbpool/branches", "dbpool/state"}
	if err := WriteBoot(path, b); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(path)
		di, _ := os.Stat(filepath.Dir(path))
		if fi.Mode().Perm() != 0o600 || di.Mode().Perm() != 0o700 {
			t.Fatalf("modes: file %v dir %v", fi.Mode().Perm(), di.Mode().Perm())
		}
	}
	got, err := ReadBoot(path)
	if err != nil || got.Wrapped != b.Wrapped || got.KeyCheck != b.KeyCheck || len(got.Roots) != 2 || !got.Created.Equal(b.Created) {
		t.Fatalf("read back: %+v %v", got, err)
	}
	// rewritten in place, and no temporary file left behind
	b.KeyID = "xor-2"
	if err := WriteBoot(path, b); err != nil {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(filepath.Dir(path)); len(ents) != 1 {
		t.Fatalf("left behind: %v", ents)
	}

	os.WriteFile(path, []byte(`{"format":"fox-encryption-boot/9","provider":"x","wrapped_key":"a","key_check":"b"}`), 0o600)
	if _, err := ReadBoot(path); err == nil || !strings.Contains(err.Error(), "fox-encryption-boot/9") {
		t.Fatalf("another format: %v", err)
	}
	os.WriteFile(path, []byte(`{"format":"fox-encryption-boot/1","provider":"x"}`), 0o600)
	if _, err := ReadBoot(path); err == nil {
		t.Fatal("a boot file with no wrapped key was read")
	}
	os.WriteFile(path, []byte(`not json`), 0o600)
	if _, err := ReadBoot(path); err == nil {
		t.Fatal("garbage was read")
	}
}

func TestBootPath(t *testing.T) {
	t.Setenv("FOX_ENCRYPTION_BOOT", "")
	if BootPath() != "/etc/dbengine/encryption.json" {
		t.Fatal(BootPath())
	}
	t.Setenv("FOX_ENCRYPTION_BOOT", "/tmp/x.json")
	if BootPath() != "/tmp/x.json" {
		t.Fatal(BootPath())
	}
}

func TestNewRefusesUnknown(t *testing.T) {
	if _, err := New("gcp-kms", nil); err == nil || !strings.Contains(err.Error(), "aws-kms, command, vault-transit") {
		t.Fatalf("unknown provider: %v", err)
	}
	if _, err := New("vault-transit", map[string]string{"addr": "https://v", "key": "k", "tokne_file": "/x"}); err == nil || !strings.Contains(err.Error(), "tokne_file") {
		t.Fatalf("a misspelt setting: %v", err)
	}
	if _, err := New("vault-transit", map[string]string{"addr": "https://v"}); err == nil || !strings.Contains(err.Error(), "key is required") {
		t.Fatalf("a missing setting: %v", err)
	}
}
