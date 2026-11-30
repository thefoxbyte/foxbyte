// SPDX-License-Identifier: AGPL-3.0-or-later

package controlplane

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/thefoxbyte/foxbyte/internal/access"
	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
)

// decode reads a JSON body; an empty one decodes to the zero value.
func decode(r *http.Request, v any) error {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

// acl is the access rule (internal/access) the control plane applies. Serve
// sets it; every branch route, and every handler that makes a branch, uses it.
var acl *access.Checker

// secLog is the account store, for the security log (auth.Store.Audit). Serve sets it.
var secLog *auth.Store

// remoteIP is the address a request came from (not X-Forwarded-For; see auth).
func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// Every handler under /api/branches/{name} used to check only that the caller
// was signed in, so any account could read, query, suspend or delete any other
// account's branch by name (audit v2 G02). authorize applies the access rule
// before any of them runs:
//
//   - a branch the caller may not reach answers 404, as if it did not exist,
//     so names are not confirmed to someone who cannot use them;
//   - deleting a branch, cutting an import over and writing a Blackbox
//     checkpoint need Manage (owner or admin); everything else needs Use.
//
// Policies and admins on a branch keep their own, stricter check (db_admin).
func authorize(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, _ := auth.UserFrom(r.Context())
		if rest, ok := strings.CutPrefix(r.URL.EscapedPath(), "/api/branches/"); ok {
			seg, tail, _ := strings.Cut(rest, "/")
			name, _ := url.PathUnescape(seg)
			if name != "" && !allowed(w, r, u, name, needFor(r.Method, tail)) {
				return
			}
			// A masked branch is closed until it is masked and verified
			// (masking step 5): it may only be deleted. After the access
			// check, so a caller who may not reach it learns nothing.
			if name != "" && !(r.Method == http.MethodDelete && tail == "") {
				if err := branch.CheckBranchOpen(name); err != nil {
					writeErr(w, 423, err)
					return
				}
			}
		}
		switch r.URL.Path {
		case "/api/ledger/diff", "/api/blackbox/diff":
			for _, k := range []string{"a", "b"} {
				if n := r.URL.Query().Get(k); n != "" && !allowed(w, r, u, n, access.Use) {
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// allowed answers the request and returns false when u may not do need to name.
func allowed(w http.ResponseWriter, r *http.Request, u auth.User, name string, need access.Level) bool {
	lvl := acl.Level(u, name)
	if lvl < need {
		secLog.Audit(auth.EvDenied, u.Email, name, remoteIP(r), r.Method+" "+r.URL.Path)
	}
	switch {
	case lvl == access.None:
		writeErr(w, 404, fmt.Errorf("no branch %q", name))
		return false
	case lvl < need:
		writeErr(w, 403, fmt.Errorf("only the owner of %q or an admin may do that", name))
		return false
	}
	return true
}

// needFor is the level a branch route needs; tail is the path after the name.
func needFor(method, tail string) access.Level {
	switch {
	case method == http.MethodDelete && tail == "":
		return access.Manage
	case tail == "replication/cutover", tail == "ledger/checkpoint", tail == "blackbox/checkpoint":
		return access.Manage
	// Realtime: choosing what streams, running the DDL that makes a table
	// ready, and minting the credential an application subscribes with are all
	// the owner's decisions, not a user's. Reading the verdicts is not —
	// that is Use, and it is served by the realtime front door.
	//
	// A prefix rather than exact tails, so realtime/keys/<id> is covered and a
	// route added later cannot default to Use by being forgotten here.
	case strings.HasPrefix(tail, "realtime/"):
		return access.Manage
	// Row tracking (points 5, 6) adds columns to a table and a trigger to
	// keep them: the owner's decision. Reading what is tracked is Use.
	case strings.HasPrefix(tail, "tracking/"):
		return access.Manage
	// Marking a table for the audit log (F6) decides whose statements are
	// recorded: the owner's decision, as tracking is. Reading which tables are
	// marked is Use: the grants are in the catalog for anyone to see.
	case strings.HasPrefix(tail, "audit/") && method != http.MethodGet:
		return access.Manage
	// Personal-data discovery (point 4): where personal data sits is itself
	// sensitive, so reading the findings is the owner's, as scanning is.
	case tail == "personal-data", strings.HasPrefix(tail, "personal-data/"):
		return access.Manage
	// The DPDP inventory (point 11.1) lists where personal data sits and why:
	// sensitive as the findings are, so reading it is the owner's too.
	case tail == "dpdp", strings.HasPrefix(tail, "dpdp/"):
		return access.Manage
	// Vacuuming and analysing (point 12.5) change how the branch runs: the
	// owner's. Reading a table's upkeep, and one's own sessions, is Use; whose
	// sessions are shown and may be signalled is decided in sessions.go.
	case tail == "maintenance" && method != http.MethodGet:
		return access.Manage
	}
	return access.Use
}

// own records the caller as the owner of a branch they just made. A failure
// is reported, not ignored: the branch would be reachable only by admins.
func own(r *http.Request, name string) error {
	if name == "" {
		return nil
	}
	u, _ := auth.UserFrom(r.Context())
	if err := acl.Own(u, name); err != nil {
		return fmt.Errorf("the branch %q was made, but recording you as its owner failed: %w", name, err)
	}
	return nil
}

// stepUp asks a console session for a fresh second factor before a
// sensitive action (point 15); a key, and an account the policy lets go
// without one, pass. It answers the request when it refuses.
func stepUp(w http.ResponseWriter, r *http.Request) bool {
	if secLog == nil {
		return true
	}
	if err := secLog.StepUp(r); err != nil {
		auth.WriteStepUp(w, err)
		return false
	}
	return true
}

// isAdmin reports whether the caller is an admin.
func isAdmin(r *http.Request) bool {
	u, _ := auth.UserFrom(r.Context())
	return acl.Admin(u)
}

// registerAccounts mounts the account endpoints (audit v2 G16): your own
// password, and — for admins — the list of accounts and deleting one.
func registerAccounts(mux *http.ServeMux, store *auth.Store) {
	mux.HandleFunc("GET /api/account", func(w http.ResponseWriter, r *http.Request) {
		u, _ := auth.UserFrom(r.Context())
		writeJSON(w, 200, map[string]any{"user": u, "admin": acl.Admin(u)})
	})
	mux.HandleFunc("POST /api/account/password", func(w http.ResponseWriter, r *http.Request) {
		u, _ := auth.UserFrom(r.Context())
		var body struct {
			Current string `json:"current"`
			New     string `json:"new"`
		}
		if err := decode(r, &body); err != nil {
			writeErr(w, 400, err)
			return
		}
		if err := store.ChangePassword(u.ID, body.Current, body.New, auth.SessionToken(r)); err != nil {
			writeErr(w, 400, err)
			return
		}
		store.Audit(auth.EvPasswordChange, u.Email, u.Email, remoteIP(r), "")
		writeJSON(w, 200, map[string]string{"status": "changed", "note": "every other session of this account was signed out"})
	})
	mux.HandleFunc("GET /api/audit", func(w http.ResponseWriter, r *http.Request) {
		if !isAdmin(r) {
			writeErr(w, 403, errors.New("only an admin may read the security log"))
			return
		}
		limit := 100
		if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
		evs, err := store.RecentSecurityEvents(limit)
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, 200, map[string]any{"events": evs})
	})
	mux.HandleFunc("GET /api/users", func(w http.ResponseWriter, r *http.Request) {
		if !isAdmin(r) {
			writeErr(w, 403, errors.New("only an admin may list accounts"))
			return
		}
		list, err := store.ListAccounts()
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		// Each with its second factors (point 15), for an admin's reset.
		type withMFA struct {
			auth.Account
			MFA auth.MFAStatus `json:"mfa"`
		}
		out := make([]withMFA, 0, len(list))
		for _, a := range list {
			m := auth.MFAStatus{Passkeys: []auth.Passkey{}, Methods: []string{}}
			if u, ok := store.UserByEmail(a.Email); ok {
				m = store.MFAStatusOf(u)
			}
			out = append(out, withMFA{Account: a, MFA: m})
		}
		writeJSON(w, 200, map[string]any{"users": out})
	})
	// An admin's reset of someone's second factor (point 15): every factor and
	// recovery code off, their sessions ended. A step-up first.
	mux.HandleFunc("POST /api/users/{id}/mfa/reset", func(w http.ResponseWriter, r *http.Request) {
		if !isAdmin(r) {
			writeErr(w, 403, errors.New("only an admin may reset someone's second factor"))
			return
		}
		if !stepUp(w, r) {
			return
		}
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		var b struct{ Reason string }
		_ = decode(r, &b)
		if strings.TrimSpace(b.Reason) == "" {
			writeErr(w, 400, errors.New("say why the second factor is reset (reason)"))
			return
		}
		target, ok := store.UserByEmail(store.EmailOf(id))
		if !ok {
			writeErr(w, 404, errors.New("no such account"))
			return
		}
		if err := store.ResetMFA(target); err != nil {
			writeErr(w, 500, err)
			return
		}
		me, _ := auth.UserFrom(r.Context())
		store.Audit(auth.EvMFAReset, me.Email, target.Email, remoteIP(r), "reset by an admin: "+strings.TrimSpace(b.Reason))
		writeJSON(w, 200, map[string]any{"reset": target.Email})
	})
	mux.HandleFunc("DELETE /api/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !isAdmin(r) {
			writeErr(w, 403, errors.New("only an admin may delete an account"))
			return
		}
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			writeErr(w, 400, errors.New("id must be an account id"))
			return
		}
		if u, _ := auth.UserFrom(r.Context()); u.ID == id {
			writeErr(w, 400, errors.New("you cannot delete your own account"))
			return
		}
		email := ""
		if list, err := store.ListAccounts(); err == nil {
			for _, a := range list {
				if a.ID == id {
					email = a.Email
				}
			}
		}
		by, _ := auth.UserFrom(r.Context())
		// The deletion, its admin grant and the security log's pseudonym are
		// one routine for every way an account is deleted (accountprivacy.go).
		res, err := eraseAccount(store, id, email, by.Email, remoteIP(r), "", true)
		if err != nil {
			code := 404
			if errors.Is(err, auth.ErrSecurityLogUnavailable) {
				code = 503 // the intent could not be recorded, so nothing was deleted
			}
			writeErr(w, code, err)
			return
		}
		out := map[string]string{"status": "deleted",
			"note": "its sessions, keys and pipelines are gone; the branches it owned are now reachable by admins only"}
		if res != "" {
			out["securityLog"] = res
		}
		writeJSON(w, 200, out)
	})
	registerAccountPrivacy(mux, store) // GET /api/account/export, DELETE /api/account
}
