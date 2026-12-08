// SPDX-License-Identifier: AGPL-3.0-or-later

package atrest

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCommandProvider(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the command provider runs /bin/sh; encryption at rest is not on Windows")
	}
	dir := t.TempDir()
	seen := filepath.Join(dir, "op")
	// "wraps" by writing the key as hex, and checks the op it was told
	p, err := New("command", map[string]string{
		"wrap":   `echo "$FOX_ENCRYPTION_OP" > ` + seen + `; od -An -tx1 | tr -d ' \n' | tr 'a-f' 'A-F'`,
		"unwrap": `tr 'A-F' 'a-f'`,
		"key_id": "tang:https://tang.internal",
	})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := NewDataKey()
	b, err := Seal(context.Background(), p, key)
	if err != nil {
		t.Fatal(err)
	}
	if op, _ := os.ReadFile(seen); strings.TrimSpace(string(op)) != "wrap" {
		t.Fatalf("FOX_ENCRYPTION_OP was %q", op)
	}
	if b.KeyID != "tang:https://tang.internal" {
		t.Fatalf("key id %q", b.KeyID)
	}
	got, err := Open(context.Background(), b)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("Open: %v", err)
	}

	// base64 on stdout is taken too (raw bytes: decodeKey, below)
	b.Settings = map[string]string{"wrap": p.Settings()["wrap"], "unwrap": `echo ` + base64.StdEncoding.EncodeToString(key)}
	if got, err := Open(context.Background(), b); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("a base64 unwrap: %v", err)
	}
}

func TestCommandProviderFailures(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the command provider runs /bin/sh")
	}
	key, _ := NewDataKey()
	p, _ := New("command", map[string]string{"wrap": "cat", "unwrap": "cat"})
	if _, _, err := p.Wrap(context.Background(), key); err == nil || !strings.Contains(err.Error(), "does not wrap") {
		t.Fatalf("a wrap that gives the key back: %v", err)
	}
	p, _ = New("command", map[string]string{"wrap": "true", "unwrap": "cat"})
	if _, _, err := p.Wrap(context.Background(), key); err == nil || !strings.Contains(err.Error(), "wrote nothing") {
		t.Fatalf("a wrap that writes nothing: %v", err)
	}
	p, _ = New("command", map[string]string{"wrap": "rev", "unwrap": "echo 'tang: key revoked' >&2; exit 3"})
	_, err := p.Unwrap(context.Background(), base64.StdEncoding.EncodeToString([]byte("x")))
	if err == nil || !strings.Contains(err.Error(), "command could not unwrap") || !strings.Contains(err.Error(), "tang: key revoked") {
		t.Fatalf("a refusal: %v", err)
	}
	p, _ = New("command", map[string]string{"wrap": "rev", "unwrap": "echo short"})
	if _, err := p.Unwrap(context.Background(), base64.StdEncoding.EncodeToString([]byte("x"))); err == nil || !strings.Contains(err.Error(), "must write 32 bytes") {
		t.Fatalf("a short key: %v", err)
	}
	if _, err := p.Unwrap(context.Background(), "not base64!"); err == nil {
		t.Fatal("a broken boot file was unwrapped")
	}
	if c, _ := New("command", map[string]string{"wrap": "a", "unwrap": "b"}); !strings.HasPrefix(c.(*command).keyID(), "command ") {
		t.Fatal("no default key id")
	}
	if k, ok := decodeKey([]byte(hex.EncodeToString(key) + "\n")); !ok || !bytes.Equal(k, key) {
		t.Fatal("hex with a newline")
	}
	if k, ok := decodeKey(key); !ok || !bytes.Equal(k, key) {
		t.Fatal("raw bytes")
	}
	if _, ok := decodeKey([]byte("too short")); ok {
		t.Fatal("a short key")
	}
}
