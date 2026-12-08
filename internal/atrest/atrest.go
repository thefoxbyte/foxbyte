// SPDX-License-Identifier: AGPL-3.0-or-later

// Package atrest holds the key for encryption at rest (review follow-up B3):
// the data key that ZFS's encryption roots are locked with, and the
// customer's key provider that wraps it.
//
// The data key is 32 random bytes. It is never written to disk in plain
// text: the boot file holds it only wrapped by the provider (HashiCorp
// Vault's Transit engine, AWS KMS, or a command of the customer's), with the
// provider's settings and no secrets. Unlocking unwraps it, hands it to ZFS
// and drops it. Revoking the key at the provider makes the next unlock fail,
// which is the point: the key is the customer's.
//
// This package is in every edition. Setting encryption up is Enterprise, but
// unlocking an install that has it is never refused on the licence.
package atrest

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// KeySize is the data key's length: ZFS's keyformat=raw wants exactly 32
// bytes for aes-256-gcm.
const KeySize = 32

// BootFormat names the boot file's layout.
const BootFormat = "encryption-boot/1"

// defaultBootPath is outside everything encrypted, because the state
// directory is itself encrypted. Like other names stored on disk (dbpool,
// appdb) it carries no product name, so a rename does not move it.
const defaultBootPath = "/etc/dbengine/encryption.json"

// BootPath is where the boot file is, FOX_ENCRYPTION_BOOT overriding it (for
// tests, and for a machine whose /etc is read-only).
func BootPath() string {
	if p := os.Getenv(brand.EnvName("ENCRYPTION_BOOT")); p != "" {
		return p
	}
	return defaultBootPath
}

// Boot is the boot file: what is needed to unwrap the data key, and nothing
// that unwraps it alone.
type Boot struct {
	Format   string            `json:"format"`
	Provider string            `json:"provider"`
	Settings map[string]string `json:"settings"`
	// Wrapped is the data key as the provider wrapped it, in the provider's
	// own text form (Vault's "vault:v1:…", base64 for the others).
	Wrapped string `json:"wrapped_key"`
	// KeyID is the provider's name for the key that wrapped it: the KMS key's
	// ARN, Vault's key and version.
	KeyID string `json:"key_id"`
	// KeyCheck tells whether an unwrapped key is the one that was wrapped,
	// before ZFS is given it: a keyed hash, which says nothing of the key.
	KeyCheck string     `json:"key_check"`
	Created  time.Time  `json:"created_at"`
	Rotated  *time.Time `json:"rotated_at,omitempty"`
	// Roots are the ZFS encryption roots this key unlocks.
	Roots []string `json:"roots,omitempty"`
	// Plain are the plain copies a migration keeps until `fox encryption
	// migrate --finalize` removes them or `--rollback` returns to them:
	// datasets, "volume:<name>" and "dir:<path>".
	Plain    []string   `json:"plain_copies,omitempty"`
	Migrated *time.Time `json:"migrated_at,omitempty"`
	// RecoveryAt is when `fox encryption recovery export` last sealed the
	// data key under a passphrase, and RecoveryKeyCheck the key check of the
	// key it sealed: after a rotation the two differ, and that copy no
	// longer opens anything.
	RecoveryAt       *time.Time `json:"recovery_exported_at,omitempty"`
	RecoveryKeyCheck string     `json:"recovery_key_check,omitempty"`
}

// ErrNoBoot is the boot file not being there: the install has not set up
// encryption at rest.
var ErrNoBoot = errors.New("encryption at rest is not set up on this machine (no boot file)")

// ErrWrongKey is an unwrap that gave back a key other than the one wrapped.
var ErrWrongKey = errors.New("the provider gave back a key that is not this install's data key")

// NewDataKey makes a data key.
func NewDataKey() ([]byte, error) {
	k := make([]byte, KeySize)
	if _, err := rand.Read(k); err != nil {
		return nil, fmt.Errorf("making the data key: %w", err)
	}
	return k, nil
}

// Wipe overwrites a key held in memory once it is no longer needed.
func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// KeyCheck is a short keyed hash of the data key, kept in the boot file to
// recognise it.
func KeyCheck(key []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("encryption at rest: key check"))
	return hex.EncodeToString(m.Sum(nil))[:16]
}

// Seal wraps key with p and returns the boot file that unwraps it again.
func Seal(ctx context.Context, p Provider, key []byte) (Boot, error) {
	if len(key) != KeySize {
		return Boot{}, fmt.Errorf("a data key is %d bytes, not %d", KeySize, len(key))
	}
	wrapped, id, err := p.Wrap(ctx, key)
	if err != nil {
		return Boot{}, err
	}
	return Boot{
		Format:   BootFormat,
		Provider: p.Name(),
		Settings: p.Settings(),
		Wrapped:  wrapped,
		KeyID:    id,
		KeyCheck: KeyCheck(key),
		Created:  time.Now().UTC().Truncate(time.Second),
	}, nil
}

// Open unwraps the boot file's data key through its provider and checks it.
// The caller wipes the key when done with it.
func Open(ctx context.Context, b Boot) ([]byte, error) {
	p, err := New(b.Provider, b.Settings)
	if err != nil {
		return nil, err
	}
	key, err := p.Unwrap(ctx, b.Wrapped)
	if err != nil {
		return nil, err
	}
	if len(key) != KeySize {
		Wipe(key)
		return nil, fmt.Errorf("%w: it is %d bytes, not %d", ErrWrongKey, len(key), KeySize)
	}
	if !hmac.Equal([]byte(KeyCheck(key)), []byte(b.KeyCheck)) {
		Wipe(key)
		return nil, ErrWrongKey
	}
	return key, nil
}

// SelfTest wraps a throwaway key with p and unwraps it again, so a provider
// that cannot do both is found before anything is encrypted with it. It
// returns the provider's id for the key.
func SelfTest(ctx context.Context, p Provider) (string, error) {
	probe, err := NewDataKey()
	if err != nil {
		return "", err
	}
	defer Wipe(probe)
	wrapped, id, err := p.Wrap(ctx, probe)
	if err != nil {
		return "", err
	}
	back, err := p.Unwrap(ctx, wrapped)
	if err != nil {
		return "", err
	}
	defer Wipe(back)
	if !bytes.Equal(back, probe) {
		return "", fmt.Errorf("%s: wrapping a test key and unwrapping it gave back something else", p.Name())
	}
	return id, nil
}

// ReadBoot reads the boot file at path.
func ReadBoot(path string) (Boot, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Boot{}, ErrNoBoot
	}
	if err != nil {
		return Boot{}, fmt.Errorf("reading the encryption boot file: %w", err)
	}
	return ParseBoot(data, path)
}

// ParseBoot reads a boot file's contents, for a caller that read it with
// privileges (the file is root's, 0600); path is for messages.
func ParseBoot(data []byte, path string) (Boot, error) {
	var b Boot
	if err := json.Unmarshal(data, &b); err != nil {
		return Boot{}, fmt.Errorf("%s is not an encryption boot file: %w", path, err)
	}
	if b.Format != BootFormat {
		return Boot{}, fmt.Errorf("%s: format %q, and this build reads %q", path, b.Format, BootFormat)
	}
	if b.Provider == "" || b.Wrapped == "" || b.KeyCheck == "" {
		return Boot{}, fmt.Errorf("%s: no provider, wrapped key or key check", path)
	}
	return b, nil
}

// WriteBoot writes the boot file at path, 0600, by a temporary file renamed
// into place so a crash leaves the old one or the new one and never half of
// either. The directory is 0755: the file holds nothing secret, and an
// unprivileged fox must be able to see that it is there to know the install
// is encrypted.
func WriteBoot(path string, b Boot) error {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("making %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".encryption-*.tmp")
	if err != nil {
		return fmt.Errorf("writing the encryption boot file: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name) // a no-op after the rename
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("writing the encryption boot file: %w", err)
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}
