// SPDX-License-Identifier: AGPL-3.0-or-later

package controlplane

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// registerVault is the vault's API (point 13): its state, kinds, grants and
// access log for admins (13.1, 13.2); tokenising and finding values for admins
// and holders of a use grant on the kind; reading values back only for holders
// of a detokenise grant on it, within its limit an hour, never a masked
// account and never an admin by being one (branch.VaultCallAs). Setting the
// vault up is the operator's (`fox vault setup`).
func registerVault(mux *http.ServeMux) {
	gate := func(w http.ResponseWriter, r *http.Request) bool {
		if !requireFeature(w, edition.Vault) {
			return false
		}
		if !isAdmin(r) {
			writeErr(w, 403, errors.New("the vault is for admins"))
			return false
		}
		return true
	}

	mux.HandleFunc("GET /api/vault", func(w http.ResponseWriter, r *http.Request) {
		if !gate(w, r) {
			return
		}
		st, err := branch.VaultStatus(secLog)
		if err != nil {
			vaultFail(w, err)
			return
		}
		writeJSON(w, 200, st)
	})

	mux.HandleFunc("GET /api/vault/kinds", func(w http.ResponseWriter, r *http.Request) {
		if !gate(w, r) {
			return
		}
		ks, err := branch.VaultKinds()
		if err != nil {
			vaultFail(w, err)
			return
		}
		writeJSON(w, 200, ks)
	})

	call := func(path string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !requireFeature(w, edition.Vault) {
				return
			}
			body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4<<20))
			if err != nil {
				writeErr(w, 400, errors.New("the body is too large: at most 4 MB a call"))
				return
			}
			// Reading values back, and rotating the keys, ask a fresh second
			// factor of a session (point 15).
			if (path == "detokenise" || path == "rotate") && !stepUp(w, r) {
				return
			}
			u, _ := auth.UserFrom(r.Context())
			caller := branch.VaultCaller{Email: u.Email, Admin: isAdmin(r), IP: remoteIP(r)}
			reply, code, err := branch.VaultCallAs(secLog, caller, path, body)
			if err != nil {
				vaultFail(w, err)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_, _ = w.Write(reply)
		}
	}
	mux.HandleFunc("POST /api/vault/tokenise", call("tokenise"))
	mux.HandleFunc("POST /api/vault/find", call("find"))
	mux.HandleFunc("POST /api/vault/detokenise", call("detokenise"))
	// 13.4: admins only (branch.VaultCallAs), each delete and update with a
	// purpose.
	mux.HandleFunc("POST /api/vault/delete", call("delete"))
	mux.HandleFunc("POST /api/vault/update", call("update"))
	mux.HandleFunc("POST /api/vault/rotate", call("rotate"))

	// What the caller may do: any signed-in account, so the console can show a
	// grant holder their part of the vault.
	mux.HandleFunc("GET /api/vault/mine", func(w http.ResponseWriter, r *http.Request) {
		if !requireFeature(w, edition.Vault) {
			return
		}
		u, _ := auth.UserFrom(r.Context())
		out := map[string]any{"set_up": branch.VaultSetUp(), "admin": isAdmin(r), "grants": []auth.VaultGrant{}, "kinds": []branch.VaultKind{}}
		gs, err := secLog.VaultGrantsOf(u.Email)
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		if gs != nil {
			out["grants"] = gs
		}
		if len(gs) > 0 || isAdmin(r) {
			if ks, err := branch.VaultKinds(); err == nil {
				out["kinds"] = ks
			}
		}
		writeJSON(w, 200, out)
	})

	mux.HandleFunc("GET /api/vault/grants", func(w http.ResponseWriter, r *http.Request) {
		if !gate(w, r) {
			return
		}
		gs, err := secLog.VaultGrants(r.URL.Query().Get("all") == "1")
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		if gs == nil {
			gs = []auth.VaultGrant{}
		}
		writeJSON(w, 200, gs)
	})

	mux.HandleFunc("POST /api/vault/grants", func(w http.ResponseWriter, r *http.Request) {
		if !gate(w, r) || !stepUp(w, r) {
			return
		}
		var b struct {
			Email      string `json:"email"`
			Kind       string `json:"kind"`
			Permission string `json:"permission"`
			PerHour    int    `json:"per_hour"`
			Expires    string `json:"expires"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&b); err != nil {
			writeErr(w, 400, errors.New("the body must be JSON: email, kind, permission (use or detokenise), per_hour, expires"))
			return
		}
		exp, err := branch.ParseVaultExpiry(b.Expires, time.Now())
		if err != nil {
			vaultFail(w, err)
			return
		}
		u, _ := auth.UserFrom(r.Context())
		g, err := branch.GrantVault(secLog, branch.VaultGrantOptions{Email: b.Email, Kind: b.Kind, Permission: b.Permission, PerHour: b.PerHour, Expires: exp}, u.Email, remoteIP(r))
		if err != nil {
			vaultFail(w, err)
			return
		}
		writeJSON(w, 201, g)
	})

	mux.HandleFunc("DELETE /api/vault/grants/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !gate(w, r) || !stepUp(w, r) {
			return
		}
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			writeErr(w, 400, errors.New("a grant is named by its number"))
			return
		}
		u, _ := auth.UserFrom(r.Context())
		g, err := branch.RevokeVault(secLog, id, u.Email, remoteIP(r))
		if err != nil {
			vaultFail(w, err)
			return
		}
		writeJSON(w, 200, g)
	})

	// 13.4b: the evidence, and the customer's declarations, for admins.
	mux.HandleFunc("GET /api/vault/evidence", func(w http.ResponseWriter, r *http.Request) {
		if !gate(w, r) {
			return
		}
		q := r.URL.Query()
		now := time.Now().UTC()
		since, err := evidenceTime(q.Get("since"), now.AddDate(0, 0, -90), now)
		if err != nil {
			writeErr(w, 400, fmt.Errorf("since: %w", err))
			return
		}
		u, _ := auth.UserFrom(r.Context())
		ev, err := branch.VaultEvidenceFor(secLog, branch.VaultEvidenceOptions{
			Kind: q.Get("kind"), Since: since, Entries: q.Get("entries") == "1", By: u.Email, IP: remoteIP(r)})
		if err != nil {
			vaultFail(w, err)
			return
		}
		writeJSON(w, 200, ev)
	})

	mux.HandleFunc("GET /api/vault/declarations", func(w http.ResponseWriter, r *http.Request) {
		if !gate(w, r) {
			return
		}
		kind := r.URL.Query().Get("kind")
		ds, err := secLog.VaultDeclarations(kind, r.URL.Query().Get("all") == "1")
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		items := branch.VaultDeclItems(kind)
		if items == nil {
			items = []branch.VaultDeclItem{}
		}
		writeJSON(w, 200, map[string]any{"items": items, "declarations": ds})
	})

	mux.HandleFunc("POST /api/vault/declarations", func(w http.ResponseWriter, r *http.Request) {
		if !gate(w, r) {
			return
		}
		var b struct {
			Kind  string `json:"kind"`
			Item  string `json:"item"`
			Value string `json:"value"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<14)).Decode(&b); err != nil {
			writeErr(w, 400, errors.New("the body must be JSON: kind, item, value (empty to withdraw)"))
			return
		}
		u, _ := auth.UserFrom(r.Context())
		d, err := branch.DeclareVault(secLog, b.Kind, b.Item, b.Value, u.Email, remoteIP(r))
		if err != nil {
			vaultFail(w, err)
			return
		}
		writeJSON(w, 201, d)
	})

	mux.HandleFunc("GET /api/vault/log", func(w http.ResponseWriter, r *http.Request) {
		if !gate(w, r) {
			return
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		before, _ := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
		b, err := branch.VaultLog(limit, before)
		if err != nil {
			vaultFail(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	})
}

func vaultFail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, branch.ErrVaultNotSetUp):
		writeErr(w, 409, err)
	case errors.Is(err, branch.ErrInvalidRequest), errors.Is(err, branch.ErrVaultNoItem), errors.Is(err, auth.ErrVaultDeclaration):
		writeErr(w, 400, err)
	case errors.Is(err, branch.ErrNotLicensed), errors.Is(err, branch.ErrVaultForbidden):
		writeErr(w, 403, err)
	case errors.Is(err, branch.ErrVaultLimit):
		writeErr(w, 429, err)
	default:
		writeErr(w, 500, err)
	}
}
