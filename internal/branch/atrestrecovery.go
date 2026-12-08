// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"golang.org/x/crypto/scrypt"

	"github.com/thefoxbyte/foxbyte/internal/atrest"
	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// A recovery copy of the data key (B3, design question 2, decided 8 December
// 2026: offered, never required).
//
// The data key is kept only wrapped by the customer's provider: lose the KMS
// key or the HSM, and the data is lost with it. `fox encryption recovery
// export` seals the data key under a passphrase the admin types (scrypt, then
// AES-256-GCM, as `fox vault token export` does), for the admin to keep away
// from this machine. `fox encryption recovery import` opens it, checks it
// against the boot file and against ZFS, and wraps it again with a provider
// that works, writing a new boot file; the next `fox start` unlocks as usual.
//
// A customer who wants a revoked key to be final simply never exports one.
// Each export and import is in the security log; the boot file records the
// last export, so `fox encryption status` and `fox check` can say when a
// rotation has left that copy unable to open anything.

// AtRestRecoveryFormat is the sealed file's format. Like every name stored
// on disk, it carries no product name.
const AtRestRecoveryFormat = "encryption-recovery/1"

// atRestRecoverySealed is the sealed file: what it is in the clear, and the
// data key sealed. The header is bound to the seal, so changing it breaks the
// open.
type atRestRecoverySealed struct {
	Format   string    `json:"format"`
	Made     time.Time `json:"made"`
	KeyCheck string    `json:"key_check"` // of the sealed key, to match it to a boot file
	Provider string    `json:"provider"`  // what wrapped it when it was exported
	KeyID    string    `json:"key_id"`
	KDF      struct {
		Name string `json:"name"`
		N    int    `json:"n"`
		R    int    `json:"r"`
		P    int    `json:"p"`
		Salt []byte `json:"salt"`
	} `json:"kdf"`
	Nonce []byte `json:"nonce"`
	Data  []byte `json:"data"`
}

func (v atRestRecoverySealed) aad() []byte {
	return []byte(v.Format + "\n" + v.Made.UTC().Format(time.RFC3339Nano) + "\n" + v.KeyCheck + "\n" + v.Provider + "\n" + v.KeyID + "\n")
}

func (v atRestRecoverySealed) aead(passphrase string) (cipher.AEAD, error) {
	if v.KDF.Name != "scrypt" || v.KDF.N < 1<<14 || v.KDF.N > 1<<20 || v.KDF.R < 1 || v.KDF.R > 32 || v.KDF.P < 1 || v.KDF.P > 4 || len(v.KDF.Salt) < 16 {
		return nil, fmt.Errorf("%w: the recovery file's key derivation is not one FoxByte makes", ErrInvalidRequest)
	}
	k, err := scrypt.Key([]byte(passphrase), v.KDF.Salt, v.KDF.N, v.KDF.R, v.KDF.P, 32)
	if err != nil {
		return nil, err
	}
	defer atrest.Wipe(k)
	blk, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// sealAtRestRecovery seals key under passphrase. b is the boot file the key
// came from, for the header.
func sealAtRestRecovery(key []byte, passphrase string, b atrest.Boot, now time.Time) ([]byte, error) {
	if len([]rune(passphrase)) < vaultPassphraseMin {
		return nil, fmt.Errorf("%w: the passphrase is at least %d characters", ErrInvalidRequest, vaultPassphraseMin)
	}
	v := atRestRecoverySealed{Format: AtRestRecoveryFormat, Made: now.UTC(), KeyCheck: atrest.KeyCheck(key), Provider: b.Provider, KeyID: b.KeyID}
	v.KDF.Name, v.KDF.N, v.KDF.R, v.KDF.P = "scrypt", vaultScryptN, vaultScryptR, vaultScryptP
	v.KDF.Salt = make([]byte, 16)
	v.Nonce = make([]byte, 12)
	if _, err := rand.Read(v.KDF.Salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(v.Nonce); err != nil {
		return nil, err
	}
	a, err := v.aead(passphrase)
	if err != nil {
		return nil, err
	}
	v.Data = a.Seal(nil, v.Nonce, key, v.aad())
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// openAtRestRecovery opens a sealed file. The caller wipes the key.
func openAtRestRecovery(data []byte, passphrase string) ([]byte, atRestRecoverySealed, error) {
	var v atRestRecoverySealed
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, v, fmt.Errorf("%w: this is not a recovery file: %v", ErrInvalidRequest, err)
	}
	if v.Format != AtRestRecoveryFormat {
		return nil, v, fmt.Errorf("%w: this is not a recovery file of encryption at rest (format %q)", ErrInvalidRequest, v.Format)
	}
	a, err := v.aead(passphrase)
	if err != nil {
		return nil, v, err
	}
	if len(v.Nonce) != a.NonceSize() {
		return nil, v, fmt.Errorf("%w: the recovery file is damaged", ErrInvalidRequest)
	}
	key, err := a.Open(nil, v.Nonce, v.Data, v.aad())
	if err != nil {
		return nil, v, fmt.Errorf("%w: the passphrase is wrong, or the file was changed", ErrInvalidRequest)
	}
	if len(key) != atrest.KeySize || atrest.KeyCheck(key) != v.KeyCheck {
		atrest.Wipe(key)
		return nil, v, fmt.Errorf("%w: the recovery file is damaged", ErrInvalidRequest)
	}
	return key, v, nil
}

// ExportAtRestRecovery unwraps the data key through the provider and seals
// it under passphrase. It records the export in the boot file and the
// security log, never the key.
func ExportAtRestRecovery(passphrase, actor string) ([]byte, atrest.Boot, error) {
	if !AtRestOn() {
		return nil, atrest.Boot{}, errors.New("this install is not encrypted at rest")
	}
	if AtRestRotating() {
		return nil, atrest.Boot{}, fmt.Errorf("a key rotation stopped half-way: run `%s encryption rotate` to finish it first", brand.CLI)
	}
	b, err := readAtRestBoot()
	if err != nil {
		return nil, atrest.Boot{}, err
	}
	key, err := atrest.Open(context.Background(), b)
	if err != nil {
		return nil, atrest.Boot{}, fmt.Errorf("unwrapping the data key: %w", err)
	}
	defer atrest.Wipe(key)
	now := time.Now().UTC().Truncate(time.Second)
	out, err := sealAtRestRecovery(key, passphrase, b, now)
	if err != nil {
		return nil, atrest.Boot{}, err
	}
	b.RecoveryAt, b.RecoveryKeyCheck = &now, b.KeyCheck
	if err := writeAtRestBoot(atRestBootPath(), b); err != nil {
		return nil, atrest.Boot{}, fmt.Errorf("recording the export in the boot file: %w", err)
	}
	auditAtRest(auth.EvEncryptionRecovery, actor, fmt.Sprintf("recovery copy of the data key exported, sealed under a passphrase (key check %s)", b.KeyCheck))
	return out, b, nil
}

// atRestRootCandidates are the datasets that are encryption roots on an
// encrypted install, in the order setup makes them.
func atRestRootCandidates() []string {
	return []string{datasetBase, auditDataset, objStoreDataset, stateDataset}
}

// zfsEncryptionRoot reads a dataset's encryption root and key status.
var zfsEncryptionRoot = func(ds string) (root, keyStatus string, err error) {
	out, err := capture("zfs", "get", "-H", "-o", "value", "encryptionroot,keystatus", ds)
	if err != nil {
		return "", "", err
	}
	f := strings.Fields(out)
	if len(f) != 2 {
		return "", "", fmt.Errorf("unexpected zfs output for %s: %q", ds, out)
	}
	return f[0], f[1], nil
}

// zfsKeyOpens asks ZFS whether key opens a locked root, loading nothing.
var zfsKeyOpens = func(root string, key []byte) error {
	return runInput(key, "zfs", "load-key", "-n", root)
}

// ImportAtRestRecovery opens a recovery file and wraps its data key again
// with p, replacing the boot file: for an install whose provider was lost.
// The key must be this install's: the boot file's key check says so when
// there is one, and ZFS, asked without loading it, for every locked root.
// With no boot file (a machine rebuilt around its data disk), the roots are
// found on the pool. Never refused on the licence: it is how the data is got
// back.
func ImportAtRestRecovery(data []byte, passphrase string, p atrest.Provider, actor string) (atrest.Boot, error) {
	key, v, err := openAtRestRecovery(data, passphrase)
	if err != nil {
		return atrest.Boot{}, err
	}
	defer atrest.Wipe(key)
	if AtRestRotating() {
		return atrest.Boot{}, fmt.Errorf("a key rotation stopped half-way (%s): the roots are on two keys, and a recovery copy holds one; "+
			"finish the rotation with `%s encryption rotate` while its provider works", atRestRotatingPath(), brand.CLI)
	}
	old, err := readAtRestBoot()
	haveBoot := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, atrest.ErrNoBoot) {
		return atrest.Boot{}, fmt.Errorf("reading the boot file: %w", err)
	}
	if haveBoot && old.KeyCheck != v.KeyCheck {
		return atrest.Boot{}, fmt.Errorf("this recovery copy (exported %s) is of another key than this install's: "+
			"a rotation since has made it unable to open anything", v.Made.Local().Format(time.DateTime))
	}
	var roots []string
	if haveBoot {
		roots = atRestRoots(old)
	} else {
		for _, ds := range atRestRootCandidates() {
			if r, _, err := zfsEncryptionRoot(ds); err == nil && r == ds {
				roots = append(roots, ds)
			}
		}
		if len(roots) == 0 {
			return atrest.Boot{}, fmt.Errorf("no boot file, and no encrypted dataset on the pool: there is nothing here this key opens")
		}
	}
	checked := 0
	for _, r := range roots {
		root, ks, err := zfsEncryptionRoot(r)
		if err != nil {
			return atrest.Boot{}, fmt.Errorf("the encrypted dataset %s is not there: %w", r, err)
		}
		if root != r {
			return atrest.Boot{}, fmt.Errorf("%s is not an encryption root (its root is %s)", r, root)
		}
		if ks == "available" {
			continue // loaded: ZFS cannot be asked again without unloading it
		}
		if err := zfsKeyOpens(r, key); err != nil {
			return atrest.Boot{}, fmt.Errorf("ZFS does not accept this key for %s: %w", r, err)
		}
		checked++
	}
	if !haveBoot && checked == 0 {
		return atrest.Boot{}, errors.New("no boot file, and every root is already unlocked: nothing tells whether this key is theirs")
	}
	nb, err := atrest.Seal(context.Background(), p, key)
	if err != nil {
		return atrest.Boot{}, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	if haveBoot {
		nb.Created, nb.Roots, nb.Plain, nb.Migrated = old.Created, old.Roots, old.Plain, old.Migrated
		nb.RecoveryAt, nb.RecoveryKeyCheck = old.RecoveryAt, old.RecoveryKeyCheck
	} else {
		nb.Roots = roots
	}
	nb.Rotated = &now
	if nb.RecoveryAt == nil {
		// The copy just used opens this key: it is the one on record.
		t := v.Made
		nb.RecoveryAt, nb.RecoveryKeyCheck = &t, v.KeyCheck
	}
	if err := writeAtRestBoot(atRestBootPath(), nb); err != nil {
		return atrest.Boot{}, fmt.Errorf("writing the boot file: %w", err)
	}
	was := "no boot file"
	if haveBoot {
		was = fmt.Sprintf("was %s, key %s", old.Provider, old.KeyID)
	}
	auditAtRest(auth.EvEncryptionRecovery, actor, fmt.Sprintf("recovery copy exported %s imported: data key wrapped again with %s, key %s (%s)",
		v.Made.Format(time.RFC3339), nb.Provider, nb.KeyID, was))
	return nb, nil
}
