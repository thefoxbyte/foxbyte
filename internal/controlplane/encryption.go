// SPDX-License-Identifier: AGPL-3.0-or-later

package controlplane

import (
	"errors"
	"net/http"

	"github.com/thefoxbyte/foxbyte/internal/branch"
)

// Encryption at rest over HTTP (B3, step 4).
//
//	GET /api/encryption   the status, as `fox encryption status --json`
//
// Admins only, in every edition, read-only: setting it up, migrating and
// rotating are CLI steps, since they involve the machine's own files and the
// provider's credentials.
var atRestStatus = func() branch.AtRestStatus { return branch.AtRestStatusNow().WithLastUnlock(secLog) }

func registerEncryption(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/encryption", func(w http.ResponseWriter, r *http.Request) {
		if !isAdmin(r) {
			writeErr(w, 403, errors.New("only an admin may read the encryption status"))
			return
		}
		writeJSON(w, 200, atRestStatus())
	})
}
