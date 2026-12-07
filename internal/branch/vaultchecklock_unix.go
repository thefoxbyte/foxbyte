// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !windows

package branch

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// lockVaultCheck keeps to one rehearsal of the vault's restore across
// processes: the server's schedule and an admin's `fox vault backup verify`
// share the throwaway containers' names. It does not wait: a second
// rehearsal is refused.
func lockVaultCheck() (func(), error) {
	f, err := os.OpenFile(vaultPath("check.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrVaultCheckRunning
		}
		return nil, err
	}
	return func() { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN); f.Close() }, nil
}
