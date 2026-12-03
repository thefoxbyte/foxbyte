// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"errors"
	"net/http"
	"strings"
	"time"
)

// The second factor's routes (point 15). Signing in: once the password (or
// the provider) is right, an account with a second factor gets no session
// yet, only a pending sign-in in its own cookie, which a code or a passkey
// turns into one. Setting one up, removing one, the recovery codes, the
// step-up and the policy are behind Authn, for a console session.

const pendingCookie = "dbengine_mfa"

func (s *Store) setPendingCookie(w http.ResponseWriter, tok string) {
	http.SetCookie(w, &http.Cookie{Name: pendingCookie, Value: tok, Path: "/auth/mfa", HttpOnly: true,
		Secure: strings.HasPrefix(s.cfg.WebOrigin, "https"), SameSite: http.SameSiteLaxMode, Expires: mfaNow().Add(pendingTTL)})
}

func (s *Store) clearPendingCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: pendingCookie, Value: "", Path: "/auth/mfa", MaxAge: -1, HttpOnly: true,
		Secure: strings.HasPrefix(s.cfg.WebOrigin, "https"), SameSite: http.SameSiteLaxMode})
}

// signedIn finishes a sign-in whose first factor was right: a session, or,
// for an account with a second factor, a pending sign-in waiting for it.
// It says which.
func (s *Store) signedIn(w http.ResponseWriter, u User) (pending bool) {
	if s.HasMFA(u) {
		tok, err := s.newPending(u)
		if err != nil {
			return true
		}
		s.setPendingCookie(w, tok)
		return true
	}
	tok, _ := s.createSession(u.ID)
	s.setCookie(w, tok)
	return false
}

// mfaAnswer is what a sign-in waiting for its second factor answers.
func (s *Store) mfaAnswer(u User) map[string]any {
	return map[string]any{"mfa": map[string]any{"methods": s.MFAStatusOf(u).Methods}}
}

// MountMFAPublic registers the routes a pending sign-in uses (no session yet).
func (s *Store) MountMFAPublic(mux *http.ServeMux) {
	mux.HandleFunc("POST /auth/mfa/verify", s.handleMFAVerify)
	mux.HandleFunc("POST /auth/mfa/passkey/begin", s.handleMFAPasskeyBegin)
	mux.HandleFunc("POST /auth/mfa/passkey/finish", s.handleMFAPasskeyFinish)
}

func (s *Store) pending(w http.ResponseWriter, r *http.Request) (User, string, bool) {
	c, err := r.Cookie(pendingCookie)
	if err != nil || c.Value == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": ErrMFAPending.Error()})
		return User{}, "", false
	}
	u, err := s.pendingUser(c.Value)
	if err != nil {
		s.clearPendingCookie(w)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": ErrMFAPending.Error()})
		return User{}, "", false
	}
	return u, c.Value, true
}

// completeSignIn turns a pending sign-in into a session, its second factor
// given now.
func (s *Store) completeSignIn(w http.ResponseWriter, r *http.Request, u User, pend, method string) {
	s.endPending(pend)
	s.clearPendingCookie(w)
	// Disabled by an access review (point 4.9) while it waited.
	if s.IsDisabled(u.ID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": ErrDisabled.Error()})
		return
	}
	s.throttle.clear("email:" + strings.ToLower(u.Email))
	tok, _ := s.createSession(u.ID)
	s.markSession(tok, true)
	s.setCookie(w, tok)
	s.Audit(EvMFAOK, u.Email, u.Email, clientIP(r), "sign-in, "+method)
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (s *Store) handleMFAVerify(w http.ResponseWriter, r *http.Request) {
	var b struct{ Code string }
	decodeBody(w, r, maxAuthBody, &b)
	u, pend, ok := s.pending(w, r)
	if !ok {
		return
	}
	acct := "email:" + strings.ToLower(u.Email)
	if held, wait := s.throttle.blocked("ip:"+clientIP(r), acct); held {
		s.Audit(EvThrottled, "", u.Email, clientIP(r), "second factor")
		tooMany(w, wait)
		return
	}
	method, good := s.CheckSecondFactor(u, b.Code)
	if !good {
		s.pendingFailed(pend)
		s.throttle.fail("ip:"+clientIP(r), acct)
		s.Audit(EvMFAFailed, "", u.Email, clientIP(r), "sign-in")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": ErrMFACode.Error()})
		return
	}
	if method == "recovery" {
		s.Audit(EvMFARecovery, u.Email, u.Email, clientIP(r), "a recovery code used at sign-in")
	}
	s.completeSignIn(w, r, u, pend, method)
}

func (s *Store) handleMFAPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	u, pend, ok := s.pending(w, r)
	if !ok {
		return
	}
	opts, err := s.BeginPasskeyCheck(u, pend)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, opts)
}

func (s *Store) handleMFAPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	u, pend, ok := s.pending(w, r)
	if !ok {
		return
	}
	if err := s.FinishPasskeyCheck(u, pend, r); err != nil {
		s.pendingFailed(pend)
		s.Audit(EvMFAFailed, "", u.Email, clientIP(r), "sign-in, passkey")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return
	}
	s.completeSignIn(w, r, u, pend, "passkey")
}

// ---- for a signed-in session ------------------------------------------------------------

// mfaOpen are the paths a session whose account must set up a second factor
// may still reach: its own second factor, its account, and the status the
// console starts with.
func mfaOpen(r *http.Request) bool {
	p := r.URL.Path
	switch {
	case strings.HasPrefix(p, "/api/mfa"):
		return true
	case r.Method == http.MethodGet && (p == "/api/account" || p == "/api/status"):
		return true
	}
	return false
}

// sessionUser is the account of a console session, and its token; ok is
// false for a key, or no session.
func (s *Store) sessionUser(r *http.Request) (User, string, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil || c.Value == "" {
		return User{}, "", false
	}
	u, ok := s.userBySession(c.Value)
	return u, c.Value, ok
}

// StepUp says whether a request may do a sensitive thing now: a key may (it
// is a credential of its own); a session may if it gave a second factor in
// the last few minutes, or if its account has none and the policy does not
// require one. Otherwise ErrStepUp, or ErrMFAEnrol.
func (s *Store) StepUp(r *http.Request) error {
	u, tok, ok := s.sessionUser(r)
	if !ok {
		return nil
	}
	if !s.HasMFA(u) {
		if s.MFARequired(u) {
			return ErrMFAEnrol
		}
		return nil
	}
	if s.steppedUp(tok) {
		return nil
	}
	return ErrStepUp
}

// WriteStepUp answers a request a step-up refused.
func WriteStepUp(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrMFAEnrol) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error(), "mfa": "enrol"})
		return
	}
	writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error(), "stepup": true})
}

// MountMFA registers a session's second-factor routes (wrapped in Authn by
// the caller, as MountKeys is).
func (s *Store) MountMFA(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/mfa", s.withSession(func(w http.ResponseWriter, r *http.Request, u User, tok string) {
		writeJSON(w, http.StatusOK, s.MFAStatusOf(u))
	}))
	// An authenticator app: begin (the secret), then confirm (a code from it).
	// Replacing one in force needs a step-up.
	mux.HandleFunc("POST /api/mfa/totp", s.withSession(func(w http.ResponseWriter, r *http.Request, u User, tok string) {
		if s.MFAStatusOf(u).TOTP && !s.stepped(w, r) {
			return
		}
		e, err := s.BeginTOTP(u)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, e)
	}))
	mux.HandleFunc("POST /api/mfa/totp/confirm", s.withSession(func(w http.ResponseWriter, r *http.Request, u User, tok string) {
		var b struct{ Code string }
		decodeBody(w, r, maxAuthBody, &b)
		codes, err := s.ConfirmTOTP(u, b.Code)
		if err != nil {
			s.Audit(EvMFAFailed, u.Email, u.Email, clientIP(r), "setting up an authenticator app")
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		s.markSession(tok, true)
		s.Audit(EvMFAEnrolled, u.Email, u.Email, clientIP(r), "authenticator app")
		writeJSON(w, http.StatusOK, map[string]any{"recovery": codes})
	}))
	mux.HandleFunc("DELETE /api/mfa/totp", s.withSession(func(w http.ResponseWriter, r *http.Request, u User, tok string) {
		if !s.stepped(w, r) || !s.notLast(w, u, "totp") {
			return
		}
		if err := s.RemoveTOTP(u); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		s.Audit(EvMFARemoved, u.Email, u.Email, clientIP(r), "authenticator app")
		writeJSON(w, http.StatusOK, s.MFAStatusOf(u))
	}))
	mux.HandleFunc("POST /api/mfa/recovery", s.withSession(func(w http.ResponseWriter, r *http.Request, u User, tok string) {
		if !s.HasMFA(u) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": ErrMFANone.Error()})
			return
		}
		if !s.stepped(w, r) {
			return
		}
		codes, err := s.NewRecoveryCodes(u)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		s.Audit(EvMFARecovery, u.Email, u.Email, clientIP(r), "new recovery codes")
		writeJSON(w, http.StatusOK, map[string]any{"recovery": codes})
	}))
	// A passkey: begin (the browser's question), then finish (its answer).
	// Adding one beside a factor in force needs a step-up.
	mux.HandleFunc("POST /api/mfa/passkeys/begin", s.withSession(func(w http.ResponseWriter, r *http.Request, u User, tok string) {
		if s.HasMFA(u) && !s.stepped(w, r) {
			return
		}
		opts, err := s.BeginPasskey(u, tok)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, opts)
	}))
	mux.HandleFunc("POST /api/mfa/passkeys/finish", s.withSession(func(w http.ResponseWriter, r *http.Request, u User, tok string) {
		first := !s.HasMFA(u)
		p, err := s.FinishPasskey(u, tok, r.URL.Query().Get("name"), r)
		if err != nil {
			s.Audit(EvMFAFailed, u.Email, u.Email, clientIP(r), "adding a passkey")
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		s.Audit(EvMFAEnrolled, u.Email, u.Email, clientIP(r), "passkey "+p.Name)
		out := map[string]any{"passkey": p}
		if first {
			s.markSession(tok, true)
			if codes, err := s.NewRecoveryCodes(u); err == nil {
				out["recovery"] = codes
			}
		}
		writeJSON(w, http.StatusOK, out)
	}))
	mux.HandleFunc("DELETE /api/mfa/passkeys/{id}", s.withSession(func(w http.ResponseWriter, r *http.Request, u User, tok string) {
		if !s.stepped(w, r) || !s.notLast(w, u, "passkey") {
			return
		}
		if err := s.RemovePasskey(u, r.PathValue("id")); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		s.Audit(EvMFARemoved, u.Email, u.Email, clientIP(r), "a passkey")
		writeJSON(w, http.StatusOK, s.MFAStatusOf(u))
	}))
	// The step-up: a fresh code, or a passkey.
	mux.HandleFunc("POST /api/mfa/stepup", s.withSession(func(w http.ResponseWriter, r *http.Request, u User, tok string) {
		var b struct{ Code string }
		decodeBody(w, r, maxAuthBody, &b)
		acct := "email:" + strings.ToLower(u.Email)
		if held, wait := s.throttle.blocked(acct); held {
			tooMany(w, wait)
			return
		}
		method, ok := s.CheckSecondFactor(u, b.Code)
		if !ok {
			s.throttle.fail(acct)
			s.Audit(EvMFAFailed, u.Email, u.Email, clientIP(r), "step-up")
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": ErrMFACode.Error()})
			return
		}
		s.markSession(tok, false)
		s.Audit(EvMFAOK, u.Email, u.Email, clientIP(r), "step-up, "+method)
		writeJSON(w, http.StatusOK, map[string]any{"until": mfaNow().Add(stepUpWindow()).UTC().Format(time.RFC3339)})
	}))
	mux.HandleFunc("POST /api/mfa/stepup/passkey/begin", s.withSession(func(w http.ResponseWriter, r *http.Request, u User, tok string) {
		opts, err := s.BeginPasskeyCheck(u, tok)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, opts)
	}))
	mux.HandleFunc("POST /api/mfa/stepup/passkey/finish", s.withSession(func(w http.ResponseWriter, r *http.Request, u User, tok string) {
		if err := s.FinishPasskeyCheck(u, tok, r); err != nil {
			s.Audit(EvMFAFailed, u.Email, u.Email, clientIP(r), "step-up, passkey")
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
			return
		}
		s.markSession(tok, false)
		s.Audit(EvMFAOK, u.Email, u.Email, clientIP(r), "step-up, passkey")
		writeJSON(w, http.StatusOK, map[string]any{"until": mfaNow().Add(stepUpWindow()).UTC().Format(time.RFC3339)})
	}))
	// The policy: anyone signed in reads it; an admin sets it, after a step-up.
	mux.HandleFunc("GET /api/mfa/policy", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"policy": s.MFAPolicy()})
	})
	mux.HandleFunc("PUT /api/mfa/policy", func(w http.ResponseWriter, r *http.Request) {
		u, _ := UserFrom(r.Context())
		if !s.isAdmin(u) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "the second-factor policy is an admin's to set"})
			return
		}
		if err := s.StepUp(r); err != nil {
			WriteStepUp(w, err)
			return
		}
		var b struct{ Policy, Reason string }
		decodeBody(w, r, maxAuthBody, &b)
		if strings.TrimSpace(b.Reason) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "say why the policy changes (reason)"})
			return
		}
		was := s.MFAPolicy()
		if err := s.SetMFAPolicy(b.Policy); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		s.Audit(EvMFAPolicy, u.Email, "", clientIP(r), was+" → "+b.Policy+": "+strings.TrimSpace(b.Reason))
		writeJSON(w, http.StatusOK, map[string]string{"policy": b.Policy})
	})
}

// withSession runs a handler for a console session only: a second factor is
// a person's, and a key has none.
func (s *Store) withSession(h func(w http.ResponseWriter, r *http.Request, u User, tok string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, tok, ok := s.sessionUser(r)
		if !ok {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "a second factor is set up from the console, signed in, not with a key"})
			return
		}
		h(w, r, u, tok)
	}
}

func (s *Store) stepped(w http.ResponseWriter, r *http.Request) bool {
	if err := s.StepUp(r); err != nil {
		WriteStepUp(w, err)
		return false
	}
	return true
}

// notLast refuses removing an account's last factor while the policy
// requires one.
func (s *Store) notLast(w http.ResponseWriter, u User, kind string) bool {
	if s.MFARequired(u) && s.factors(u) <= 1 {
		writeJSON(w, http.StatusConflict, map[string]string{"error": ErrMFALast.Error()})
		return false
	}
	return true
}
