// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

// maxAuthBody bounds what an auth endpoint reads: an email, a password and a
// token fit in far less.
const maxAuthBody = 64 << 10

// decodeBody reads a small JSON body, refusing anything larger than limit.
func decodeBody(w http.ResponseWriter, r *http.Request, limit int64, v any) {
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(v)
}

// clientIP is the address the request came from. X-Forwarded-For is not
// trusted: the services are reached directly, and a header anyone can set
// would let a guesser pick a fresh address for every attempt.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

type ctxKey int

const userKey ctxKey = 0
const cookieName = "dbengine_session"

// UserFrom returns the authenticated user attached by Authn.
func UserFrom(ctx context.Context) (User, bool) {
	u, ok := ctx.Value(userKey).(User)
	return u, ok
}

func (s *Store) setCookie(w http.ResponseWriter, tok string) {
	secure := strings.HasPrefix(s.cfg.WebOrigin, "https")
	ss := http.SameSiteLaxMode
	// Only a UI hosted on another origin needs the cookie sent cross-site; the
	// console served by the control plane itself keeps the stricter Lax.
	if secure && s.cfg.WebOrigin != s.cfg.PublicURL {
		ss = http.SameSiteNoneMode
	}
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: tok, Path: "/", HttpOnly: true,
		Secure: secure, SameSite: ss, Expires: time.Now().Add(sessionTTL),
	})
}

func (s *Store) clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true,
		Secure: strings.HasPrefix(s.cfg.WebOrigin, "https"), SameSite: http.SameSiteLaxMode})
}

// RequestSource names how a request was signed in, for query history: the
// console, with a session cookie, or the API, with a key. It follows
// userFromRequest, which tries the session first.
func RequestSource(r *http.Request) string {
	if c, err := r.Cookie(cookieName); err == nil && c.Value != "" {
		return "console"
	}
	return "api"
}

// userFromRequest resolves a user via session cookie or API key.
func (s *Store) userFromRequest(r *http.Request) (User, bool) {
	if c, err := r.Cookie(cookieName); err == nil && c.Value != "" {
		if u, ok := s.userBySession(c.Value); ok {
			return u, true
		}
	}
	key := ""
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		key = strings.TrimPrefix(h, "Bearer ")
	}
	if key == "" {
		key = r.Header.Get("X-API-Key")
	}
	if key != "" {
		// A scoped key opens one branch through the Gateway and nothing else, so
		// it must not authenticate an HTTP request: that would hand an agent the
		// control plane, and with it every branch its owner can reach. Nor may an
		// agent key (agentkey.go): the console's SQL runs as a person, so an agent
		// using one here would be recorded as its owner again.
		if u, scope, kind, ok := s.VerifyKeyKind(key); ok && scope == "" && kind == "" {
			return u, true
		}
	}
	return User{}, false
}

// UserForBranchStream authenticates a request that may use a branch-scoped key,
// and only for the branch that key is scoped to.
//
// Authn above refuses a scoped key outright, and that reasoning stands: it is
// about the control plane, where one key would otherwise reach every branch its
// owner can. This is the narrow exception, and it is safe because the reach
// shrinks rather than grows — that key already opens all SQL on that branch
// through the Gateway, as db_client. A read-only stream of the tables somebody
// with Manage explicitly enabled, on the same branch, is a strict subset of
// what it could already do.
//
// It is deliberately not a widening of Authn: a caller has to name the branch,
// and a key scoped to another one is simply not authenticated here.
func (s *Store) UserForBranchStream(r *http.Request, branchName string) (User, bool) {
	if u, ok := s.userFromRequest(r); ok {
		return u, true // a session, or an unscoped key: Authn's rules
	}
	key := ""
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		key = strings.TrimPrefix(h, "Bearer ")
	}
	if key == "" {
		key = r.Header.Get("X-API-Key")
	}
	if key == "" || branchName == "" {
		return User{}, false
	}
	u, scope, ok := s.VerifyKey(key)
	if !ok || scope == "" || scope != branchName {
		return User{}, false
	}
	return u, true
}

// Authn wraps a handler, requiring a valid session or API key.
func (s *Store) Authn(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, ok := s.userFromRequest(r)
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
			return
		}
		// A console session of an account the policy requires a second factor
		// of, with none set up, reaches only its own setting up (point 15).
		// A key is not a session, and is not held.
		// A sign-in the company's provider gave its own second factor to is
		// not held (point 14.1): a step-up still asks for FoxByte's.
		if _, tok, session := s.sessionUser(r); session && !mfaOpen(r) && !s.providerMFA(tok) {
			if err := s.MFAGate(u); err != nil {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error(), "mfa": "enrol"})
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey, u)))
	})
}

// MountPublic registers unauthenticated auth endpoints.
func (s *Store) MountPublic(mux *http.ServeMux) {
	mux.HandleFunc("POST /auth/register", s.handleRegister)
	mux.HandleFunc("POST /auth/login", s.handleLogin)
	mux.HandleFunc("POST /auth/logout", s.handleLogout)
	mux.HandleFunc("GET /auth/me", s.handleMe)
	mux.HandleFunc("GET /auth/providers", s.handleProviders)
	mux.HandleFunc("GET /auth/oauth/{provider}", s.handleOAuthStart)
	mux.HandleFunc("GET /auth/oauth/{provider}/callback", s.handleOAuthCallback)
	s.MountMFAPublic(mux)
	s.MountSSOPublic(mux)
}

// MountKeys registers API-key management (must be wrapped in Authn by the caller).
func (s *Store) MountKeys(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/keys", s.handleListKeys)
	mux.HandleFunc("POST /api/keys", s.handleCreateKey)
	mux.HandleFunc("DELETE /api/keys/{id}", s.handleRevokeKey)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Store) handleRegister(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Email, Password string
		SetupToken      string `json:"setup_token"`
	}
	decodeBody(w, r, maxAuthBody, &b)
	ip := "ip:" + clientIP(r)
	if held, wait := s.throttle.blocked(ip); held {
		s.Audit(EvThrottled, "", b.Email, clientIP(r), "sign-up")
		tooMany(w, wait)
		return
	}
	if p := s.enforcedFor(b.Email); p != "" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": ErrEnforced.Error(), "sso": p})
		return
	}
	if len(b.Password) < 8 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "password must be at least 8 characters"})
		return
	}
	u, err := s.Register(b.Email, b.Password, b.SetupToken)
	switch {
	case errors.Is(err, ErrSetupToken):
		s.throttle.fail(ip) // a guessed token counts like a guessed password
		s.Audit(EvSetupRefused, "", b.Email, clientIP(r), "")
		writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	case errors.Is(err, ErrSignupClosed):
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "signups are closed"})
		return
	case err != nil:
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}
	s.Audit(EvRegister, u.Email, u.Email, clientIP(r), "web sign-up")
	tok, _ := s.createSession(u.ID)
	s.setCookie(w, tok)
	writeJSON(w, http.StatusCreated, map[string]any{"user": u, "mfa": map[string]any{"enrol": s.MFAGate(u) != nil}})
}

func (s *Store) handleLogin(w http.ResponseWriter, r *http.Request) {
	var b struct{ Email, Password string }
	decodeBody(w, r, maxAuthBody, &b)
	ip, acct := "ip:"+clientIP(r), "email:"+strings.ToLower(strings.TrimSpace(b.Email))
	if held, wait := s.throttle.blocked(ip, acct); held {
		s.Audit(EvThrottled, "", b.Email, clientIP(r), "sign-in")
		tooMany(w, wait)
		return
	}
	// A domain whose accounts sign in only through the company's provider
	// (point 14.3): said before the password is checked, as it is the
	// domain's rule and not the account's.
	if p := s.enforcedFor(b.Email); p != "" {
		s.Audit(EvSSORefused, "", strings.ToLower(strings.TrimSpace(b.Email)), clientIP(r), "a password sign-in in a domain enforced through sso:"+p)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": ErrEnforced.Error(), "sso": p})
		return
	}
	u, err := s.Login(b.Email, b.Password)
	if err != nil {
		s.throttle.fail(ip, acct)
		s.Audit(EvLoginFailed, "", b.Email, clientIP(r), "password")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}
	s.throttle.clear(acct)
	if ok, why := s.directoryAllows(r.Context(), u, clientIP(r)); !ok {
		s.Audit(EvSSORefused, "", u.Email, clientIP(r), "password: "+why)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": why})
		return
	}
	s.Audit(EvLoginOK, u.Email, u.Email, clientIP(r), "password")
	// An account with a second factor gets a pending sign-in, not a session,
	// until it gives one (mfa_http.go).
	if s.signedIn(w, u) {
		writeJSON(w, http.StatusOK, s.mfaAnswer(u))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": u, "mfa": map[string]any{"enrol": s.MFAGate(u) != nil}})
}

func (s *Store) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(cookieName); err == nil {
		s.deleteSession(c.Value)
	}
	s.clearCookie(w)
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Store) handleMe(w http.ResponseWriter, r *http.Request) {
	if u, ok := s.userFromRequest(r); ok {
		out := map[string]any{"user": u}
		if _, _, session := s.sessionUser(r); session {
			out["mfa"] = map[string]any{"enrol": s.MFAGate(u) != nil, "has": s.HasMFA(u)}
		}
		writeJSON(w, http.StatusOK, out)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": nil})
}

func (s *Store) handleProviders(w http.ResponseWriter, r *http.Request) {
	setup := !s.HasAnyUser()
	writeJSON(w, http.StatusOK, map[string]any{
		"github": s.cfg.GitHub.enabled(),
		"google": s.cfg.Google.enabled(),
		// signup: the sign-up form is usable — for the first account (with the
		// setup token) or because sign-up is open. setup: this is the first one.
		"signup": s.cfg.SignupOpen || setup,
		"setup":  setup,
		// The company's own sign-in providers (point 14.1), by name and label.
		"sso": s.ssoPublic(),
	})
}

// tooMany answers a throttled request with 429 and when to try again.
func tooMany(w http.ResponseWriter, wait time.Duration) {
	secs := int(wait.Seconds()) + 1
	w.Header().Set("Retry-After", fmt.Sprint(secs))
	writeJSON(w, http.StatusTooManyRequests, map[string]string{
		"error": fmt.Sprintf("too many failed attempts — try again in %d minute(s)", (secs+59)/60)})
}

func (s *Store) handleListKeys(w http.ResponseWriter, r *http.Request) {
	u, _ := UserFrom(r.Context())
	keys, _ := s.listAPIKeys(u.ID)
	if keys == nil {
		keys = []KeyInfo{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

func (s *Store) handleCreateKey(w http.ResponseWriter, r *http.Request) {
	u, _ := UserFrom(r.Context())
	var b struct{ Name, Kind string }
	decodeBody(w, r, maxAuthBody, &b)
	var (
		secret string
		info   KeyInfo
		err    error
	)
	switch b.Kind {
	case "":
		secret, info, err = s.CreateAPIKey(u.ID, b.Name)
	case KindAgent:
		secret, info, err = s.CreateAgentKey(u.ID, b.Name)
	default:
		// Realtime keys are minted for a branch, by someone who may manage it
		// (realtimekey.go), never here.
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "kind must be empty (an account key) or \"agent\""})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.Audit(EvKeyCreated, u.Email, keyLabel(info), clientIP(r), "")
	writeJSON(w, http.StatusCreated, map[string]any{"key": secret, "info": info})
}

func (s *Store) handleRevokeKey(w http.ResponseWriter, r *http.Request) {
	u, _ := UserFrom(r.Context())
	id := r.PathValue("id")
	// A key that was not there is a 404, not a cheerful "revoked": someone
	// revoking a key needs to know whether the door is actually shut. A key
	// belonging to another account is the same answer, so this says nothing about
	// whose keys exist.
	if err := s.revokeAPIKey(u.ID, id); err != nil {
		if errors.Is(err, ErrNoSuchKey) {
			s.Audit(EvKeyRevoked, u.Email, "key "+id, clientIP(r), "refused: no such key for this account")
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such API key"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.Audit(EvKeyRevoked, u.Email, "key "+id, clientIP(r), "")
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

// SessionToken is the browser session a request carries, if any.
func SessionToken(r *http.Request) string {
	if c, err := r.Cookie(cookieName); err == nil {
		return c.Value
	}
	return ""
}

// keyLabel names a key in the security log: its prefix and name, and its kind
// when it is not an ordinary account key.
func keyLabel(k KeyInfo) string {
	l := k.Prefix + "… (" + k.Name + ")"
	if k.Kind != "" {
		l += " [" + k.Kind + "]"
	}
	return l
}
