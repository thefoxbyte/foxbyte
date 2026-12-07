// SPDX-License-Identifier: AGPL-3.0-or-later

package controlplane

import (
	"errors"
	"net/http"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// registerVaultBackup is the vault database's backups over the API (review
// follow-up B1), for admins; Enterprise, as the vault is.
//
//	GET  /api/vault/backups    the status, and the base backups in the bucket
//	POST /api/vault/backups    take a base backup now and copy it to the bucket
//	GET  /api/vault/backups/verify   the last rehearsal of the restore
//	POST /api/vault/backups/verify   rehearse the restore now, keys included
//	                                  (minutes: it restores a copy)
//
// Setting the vault's own target stays the operator's (`fox vault backup
// target set`): it carries a bucket's secret key.
func registerVaultBackup(mux *http.ServeMux) {
	gate := func(w http.ResponseWriter, r *http.Request) bool {
		if !requireFeature(w, edition.Vault) {
			return false
		}
		if !isAdmin(r) {
			writeErr(w, 403, errors.New("the vault's backups are for admins"))
			return false
		}
		return true
	}
	mux.HandleFunc("GET /api/vault/backups", func(w http.ResponseWriter, r *http.Request) {
		if !gate(w, r) {
			return
		}
		s, err := branch.ReadVaultBackupStatus()
		if err != nil {
			vaultFail(w, err)
			return
		}
		out := map[string]any{"status": s, "backups": []*branch.VaultBackup{}, "standby": branch.ReadVaultStandbyStatus()}
		// The keys' copy (the software token's export): a restore needs them.
		if ts, err := branch.ReadVaultTokenState(); err == nil {
			out["token"] = ts
		}
		if bs, err := branch.VaultBucketBackups(); err != nil {
			out["backups_error"] = err.Error()
		} else {
			out["backups"] = bs
		}
		writeJSON(w, 200, out)
	})
	mux.HandleFunc("POST /api/vault/backups", func(w http.ResponseWriter, r *http.Request) {
		if !gate(w, r) {
			return
		}
		b, err := branch.VaultBackupNow()
		if err != nil {
			vaultFail(w, err)
			return
		}
		u, _ := auth.UserFrom(r.Context())
		secLog.Audit(auth.EvVaultBackup, u.Email, "", remoteIP(r), "base backup "+b.Name+" taken and copied to the bucket")
		writeJSON(w, 201, b)
	})
	mux.HandleFunc("GET /api/vault/backups/verify", func(w http.ResponseWriter, r *http.Request) {
		if !gate(w, r) {
			return
		}
		writeJSON(w, 200, branch.ReadVaultRestoreState())
	})
	mux.HandleFunc("POST /api/vault/backups/verify", func(w http.ResponseWriter, r *http.Request) {
		if !gate(w, r) {
			return
		}
		u, _ := auth.UserFrom(r.Context())
		c, err := branch.VerifyVaultRestore(secLog, u.Email, func(string, ...any) {})
		switch {
		case errors.Is(err, branch.ErrVaultCheckRunning):
			writeErr(w, 409, err)
		case err != nil && c.Step == "":
			vaultFail(w, err)
		default:
			// A failed rehearsal is an answer, not a failed request: the
			// result says which step failed.
			writeJSON(w, 200, c)
		}
	})
}
