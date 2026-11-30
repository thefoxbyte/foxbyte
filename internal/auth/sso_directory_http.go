// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// The admin's routes for groups, enforcement and the directory (points 14.3
// and 14.4). Reading is an admin's; every change asks a step-up and a reason
// and is in the security log. Mounted with MountSSO.

func (s *Store) mountSSODirectory(mux *http.ServeMux, admin func(http.ResponseWriter, *http.Request) (User, bool)) {
	// change is an admin's change: the licence, a step-up and a reason.
	change := func(w http.ResponseWriter, r *http.Request, body any, reason *string) (User, bool) {
		u, ok := admin(w, r)
		if !ok {
			return u, false
		}
		if !ssoOn() && r.Method != http.MethodDelete {
			writeJSON(w, http.StatusPaymentRequired, map[string]string{"error": ErrSSOLicence.Error()})
			return u, false
		}
		if err := s.StepUp(r); err != nil {
			WriteStepUp(w, err)
			return u, false
		}
		decodeBody(w, r, maxAuthBody, body)
		if strings.TrimSpace(*reason) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "say why (reason)"})
			return u, false
		}
		*reason = strings.TrimSpace(*reason)
		return u, true
	}
	bad := func(w http.ResponseWriter, err error) {
		code := http.StatusBadRequest
		if errors.Is(err, ErrNoGroupMap) || errors.Is(err, ErrNotEnforced) || errors.Is(err, ErrNoLDAP) {
			code = http.StatusNotFound
		}
		writeJSON(w, code, map[string]string{"error": err.Error()})
	}

	mux.HandleFunc("GET /api/sso/groups", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := admin(w, r); !ok {
			return
		}
		ms, err := s.GroupMaps()
		if err != nil {
			bad(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"groups": ms})
	})
	mux.HandleFunc("POST /api/sso/groups", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Source, Group, Grant, Reason string }
		u, ok := change(w, r, &b, &b.Reason)
		if !ok {
			return
		}
		grant, kind, err := ParseGroupGrant(b.Grant)
		if err != nil {
			bad(w, err)
			return
		}
		m, err := s.AddGroupMap(b.Source, b.Group, grant, kind, u.Email)
		if err != nil {
			bad(w, err)
			return
		}
		s.Audit(EvSSOGroups, u.Email, "", clientIP(r), fmt.Sprintf("added #%d: group %s (%s) gives %s: %s", m.ID, m.Group, sourceWords(m.Source), b.Grant, b.Reason))
		writeJSON(w, http.StatusCreated, map[string]any{"group": m})
	})
	mux.HandleFunc("DELETE /api/sso/groups/{id}", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Reason string }
		u, ok := change(w, r, &b, &b.Reason)
		if !ok {
			return
		}
		id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
		m, err := s.RemoveGroupMap(id)
		if err != nil {
			bad(w, err)
			return
		}
		s.Audit(EvSSOGroups, u.Email, "", clientIP(r), fmt.Sprintf("removed #%d: group %s (%s) no longer gives %s: %s", m.ID, m.Group, sourceWords(m.Source), m.Grant, b.Reason))
		writeJSON(w, http.StatusOK, map[string]any{"removed": m.ID})
	})

	mux.HandleFunc("GET /api/sso/enforced", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := admin(w, r); !ok {
			return
		}
		es, err := s.EnforcedDomains()
		if err != nil {
			bad(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"enforced": es})
	})
	mux.HandleFunc("PUT /api/sso/enforced/{domain}", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Provider, Reason string }
		u, ok := change(w, r, &b, &b.Reason)
		if !ok {
			return
		}
		d := r.PathValue("domain")
		if err := s.Enforce(d, b.Provider, u.Email); err != nil {
			bad(w, err)
			return
		}
		s.Audit(EvSSOEnforce, u.Email, "", clientIP(r), fmt.Sprintf("%s signs in only through %s: %s", strings.ToLower(d), b.Provider, b.Reason))
		writeJSON(w, http.StatusOK, map[string]any{"domain": strings.ToLower(d), "provider": b.Provider})
	})
	mux.HandleFunc("DELETE /api/sso/enforced/{domain}", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Reason string }
		u, ok := change(w, r, &b, &b.Reason)
		if !ok {
			return
		}
		d := r.PathValue("domain")
		if err := s.Unenforce(d); err != nil {
			bad(w, err)
			return
		}
		s.Audit(EvSSOEnforce, u.Email, "", clientIP(r), fmt.Sprintf("%s may sign in other ways again: %s", strings.ToLower(d), b.Reason))
		writeJSON(w, http.StatusOK, map[string]any{"removed": strings.ToLower(d)})
	})

	mux.HandleFunc("GET /api/sso/ldap", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := admin(w, r); !ok {
			return
		}
		if st, ok := s.LDAP(); ok {
			writeJSON(w, http.StatusOK, map[string]any{"ldap": st})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ldap": nil})
	})
	mux.HandleFunc("PUT /api/sso/ldap", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			URL, BindDN, Password, Base, UserFilter, DisabledFilter, GroupBase, Reason string
			StartTLS                                                                   bool
			Domains                                                                    []string
		}
		u, ok := change(w, r, &b, &b.Reason)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		set := LDAPSet{URL: b.URL, StartTLS: b.StartTLS, BindDN: b.BindDN, Password: b.Password, Base: b.Base, UserFilter: b.UserFilter,
			DisabledFilter: b.DisabledFilter, GroupBase: b.GroupBase, Domains: b.Domains}
		if err := s.SetLDAP(ctx, set, u.Email); err != nil {
			bad(w, err)
			return
		}
		st, _ := s.LDAP()
		s.Audit(EvSSODirectory, u.Email, "", clientIP(r), fmt.Sprintf("the directory set: %s as %s, under %s, for %s: %s", st.URL, st.BindDN, st.Base, strings.Join(st.Domains, " "), b.Reason))
		writeJSON(w, http.StatusOK, map[string]any{"ldap": st})
	})
	mux.HandleFunc("DELETE /api/sso/ldap", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Reason string }
		u, ok := change(w, r, &b, &b.Reason)
		if !ok {
			return
		}
		if err := s.RemoveLDAP(); err != nil {
			bad(w, err)
			return
		}
		s.Audit(EvSSODirectory, u.Email, "", clientIP(r), "the directory removed: "+b.Reason)
		writeJSON(w, http.StatusOK, map[string]any{"removed": true})
	})
	mux.HandleFunc("POST /api/sso/check", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := admin(w, r); !ok {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
		defer cancel()
		res, err := s.Sweep(ctx)
		if err != nil {
			bad(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	})
}
