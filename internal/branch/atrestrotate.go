// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/atrest"
	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// Rotating the key of an encrypted install (B3, step 4).
//
// A full rotation makes a new data key, gives it to each encryption root
// with `zfs change-key` (seconds: ZFS re-wraps its own master key, and no
// data is rewritten), and replaces the boot file. The new boot file is
// written beside the old one first, as <boot>.rotating, and renamed over it
// last: a rotation that stops half-way leaves some roots on each key, the
// unlock tries both, and running rotate again finishes it.
//
// --wrap-only keeps the data key and wraps it again, for a key rotated or
// replaced at the provider; with provider flags, it moves the install to
// another key or provider. It changes only the boot file.

// atRestRotatingPath is where a rotation's new boot file waits.
func atRestRotatingPath() string { return atRestBootPath() + ".rotating" }

// rotationKey is the data key of a rotation that stopped half-way, or nil.
func rotationKey() []byte {
	b, err := readBootAt(atRestRotatingPath())
	if err != nil {
		return nil
	}
	key, err := atrest.Open(context.Background(), b)
	if err != nil {
		return nil
	}
	return key
}

// AtRestRotating says whether a rotation stopped half-way.
func AtRestRotating() bool {
	_, err := readBootAt(atRestRotatingPath())
	return err == nil || (!errors.Is(err, fs.ErrNotExist) && !errors.Is(err, atrest.ErrNoBoot))
}

// RotateAtRest rotates the install's key. p is the provider to wrap with:
// nil keeps the boot file's. wrapOnly keeps the data key.
func RotateAtRest(p atrest.Provider, actor string, wrapOnly bool) (atrest.Boot, error) {
	if !AtRestOn() {
		return atrest.Boot{}, errors.New("this install is not encrypted at rest")
	}
	if AtRestLocked() {
		return atrest.Boot{}, ErrAtRestLocked
	}
	old, err := readAtRestBoot()
	if err != nil {
		return atrest.Boot{}, err
	}
	if p == nil {
		if p, err = atrest.New(old.Provider, old.Settings); err != nil {
			return atrest.Boot{}, err
		}
	}
	ctx := context.Background()
	key, err := atrest.Open(ctx, old)
	if err != nil {
		return atrest.Boot{}, fmt.Errorf("unwrapping the current key: %w", err)
	}
	defer atrest.Wipe(key)
	now := time.Now().UTC().Truncate(time.Second)
	keep := func(nb atrest.Boot) atrest.Boot {
		nb.Created, nb.Roots, nb.Plain, nb.Migrated, nb.Rotated = old.Created, old.Roots, old.Plain, old.Migrated, &now
		// The record of the last recovery copy stays: its key check says
		// whether that copy still opens the new key.
		nb.RecoveryAt, nb.RecoveryKeyCheck = old.RecoveryAt, old.RecoveryKeyCheck
		return nb
	}
	rotating := atRestRotatingPath()

	if wrapOnly {
		if AtRestRotating() {
			return atrest.Boot{}, fmt.Errorf("a rotation stopped half-way: run `%s encryption rotate` (without --wrap-only) to finish it first", brand.CLI)
		}
		nb, err := atrest.Seal(ctx, p, key)
		if err != nil {
			return atrest.Boot{}, err
		}
		nb = keep(nb)
		if err := writeAtRestBoot(atRestBootPath(), nb); err != nil {
			return atrest.Boot{}, fmt.Errorf("writing the boot file: %w", err)
		}
		auditAtRest(auth.EvEncryptionRotate, actor, fmt.Sprintf("data key wrapped again with %s, key %s (was %s, key %s)",
			nb.Provider, nb.KeyID, old.Provider, old.KeyID))
		return nb, nil
	}

	roots := atRestRoots(old)
	for _, r := range roots {
		ks, err := capture("zfs", "get", "-H", "-o", "value", "keystatus", r)
		if err != nil {
			return atrest.Boot{}, fmt.Errorf("the encrypted dataset %s is not there: %w", r, err)
		}
		if ks != "available" {
			return atrest.Boot{}, fmt.Errorf("%s is locked: run `%s encryption unlock` first", r, brand.CLI)
		}
	}
	var nb atrest.Boot
	var next []byte
	if prev, err := readBootAt(rotating); err == nil {
		// Finish the rotation that stopped: its key, as it was wrapped.
		fmt.Println("Finishing the rotation that stopped half-way…")
		if next, err = atrest.Open(ctx, prev); err != nil {
			return atrest.Boot{}, fmt.Errorf("unwrapping the stopped rotation's key (%s): %w", rotating, err)
		}
		nb = prev
	} else {
		if next, err = atrest.NewDataKey(); err != nil {
			return atrest.Boot{}, err
		}
		if nb, err = atrest.Seal(ctx, p, next); err != nil {
			atrest.Wipe(next)
			return atrest.Boot{}, err
		}
		nb = keep(nb)
		if err := writeAtRestBoot(rotating, nb); err != nil {
			atrest.Wipe(next)
			return atrest.Boot{}, fmt.Errorf("writing the new boot file: %w", err)
		}
	}
	defer atrest.Wipe(next)
	for _, r := range roots {
		fmt.Printf("  %s: the new key\n", r)
		if err := runInput(next, "zfs", "change-key", "-o", "keyformat=raw", "-o", "keylocation=prompt", r); err != nil {
			return atrest.Boot{}, fmt.Errorf("%w\nThe rotation stopped: the roots before %s have the new key, the rest the old; "+
				"both unlock. Run `%s encryption rotate` again to finish it", err, r, brand.CLI)
		}
	}
	if err := writeAtRestBoot(atRestBootPath(), nb); err != nil {
		return atrest.Boot{}, fmt.Errorf("writing the boot file: %w (the new one is %s: run `%s encryption rotate` again)", err, rotating, brand.CLI)
	}
	quiet("rm", "-f", rotating)
	auditAtRest(auth.EvEncryptionRotate, actor, fmt.Sprintf("new data key in %s, wrapped with %s, key %s",
		strings.Join(roots, ", "), nb.Provider, nb.KeyID))
	return nb, nil
}
