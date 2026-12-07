// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

// lockVaultCheck: the vault runs on Linux only; the in-process lock is the
// guard here.
func lockVaultCheck() (func(), error) { return func() {}, nil }
