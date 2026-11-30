// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// The sign-in through a provider, and the admin's routes for the providers
// (point 14.1).

const ssoStateCookie = "dbengine_sso_state"

func (s *Store) ssoStateCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{Name: ssoStateCookie, Value: value, Path: "/auth/sso/", HttpOnly: true,
		Secure: strings.HasPrefix(s.cfg.PublicURL, "https"), SameSite: http.SameSiteLaxMode, MaxAge: maxAge}
}

// ssoBack sends the browser to the sign-in page, saying why it is there.
func (s *Store) ssoBack(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, s.cfg.WebOrigin+"/login?sso="+url.QueryEscape(code), http.StatusFound)
}

// MountSSOPublic registers the sign-in's round trip (no session yet).
func (s *Store) MountSSOPublic(mux *http.ServeMux) {
	mux.HandleFunc("GET /auth/sso/{name}", s.handleSSOStart)
	mux.HandleFunc("GET /auth/sso/{name}/callback", s.handleSSOCallback)
}

func (s *Store) handleSSOStart(w http.ResponseWriter, r *http.Request) {
	if !ssoOn() {
		s.ssoBack(w, r, "off")
		return
	}
	p, c, err := s.ssoProvider(r.PathValue("name"))
	if err != nil {
		s.ssoBack(w, r, "unknown")
		return
	}
	state, nonce, verifier := randToken(16), randToken(16), randToken(32)
	u, err := oidc().AuthURL(r.Context(), c, state, nonce, verifier)
	if err != nil {
		s.Audit(EvSSORefused, "", "", clientIP(r), ssoKind(p.Name)+": the provider could not be reached: "+err.Error())
		s.ssoBack(w, r, "failed")
		return
	}
	keepFlight(state, ssoFlight{provider: p.Name, nonce: nonce, verifier: verifier, at: mfaNow()})
	http.SetCookie(w, s.ssoStateCookie(state, int(ssoFlightTTL.Seconds())))
	http.Redirect(w, r, u, http.StatusFound)
}

func (s *Store) handleSSOCallback(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	st, err := r.Cookie(ssoStateCookie)
	http.SetCookie(w, s.ssoStateCookie("", -1)) // one use only, whatever happens next
	q := r.URL.Query()
	if err != nil || st.Value == "" || q.Get("state") != st.Value {
		s.ssoBack(w, r, "state")
		return
	}
	f, ok := takeFlight(st.Value)
	if !ok || f.provider != name {
		s.ssoBack(w, r, "state")
		return
	}
	if !ssoOn() {
		s.ssoBack(w, r, "off")
		return
	}
	p, c, err := s.ssoProvider(name)
	if err != nil {
		s.ssoBack(w, r, "unknown")
		return
	}
	ip := clientIP(r)
	if e := q.Get("error"); e != "" {
		// The provider's own refusal (the person cancelled, or is not let in).
		s.Audit(EvSSORefused, "", "", ip, ssoKind(name)+": the provider answered "+e)
		s.ssoBack(w, r, "failed")
		return
	}
	claims, err := oidc().Exchange(r.Context(), c, q.Get("code"), f.verifier, f.nonce)
	if err != nil || claims.Subject == "" {
		why := "no subject"
		if err != nil {
			why = err.Error()
		}
		s.Audit(EvSSORefused, "", "", ip, ssoKind(name)+": the sign-in could not be checked: "+why)
		s.ssoBack(w, r, "failed")
		return
	}
	u, joined, err := s.ssoAccount(p, claims, ip)
	if err != nil {
		code := "failed"
		switch {
		case errors.Is(err, errSSODomain):
			code = "domain"
		case errors.Is(err, errSSOUnverified):
			code = "unverified"
		case errors.Is(err, errSSONoAccount):
			code = "no-account"
		}
		s.Audit(EvSSORefused, "", strings.ToLower(claims.Email), ip, ssoKind(name)+": "+ssoWhy(code))
		s.ssoBack(w, r, code)
		return
	}
	if joined {
		s.Audit(EvSSOLinked, u.Email, u.Email, ip, ssoKind(name)+": joined by its verified email in "+emailDomain(u.Email))
	}
	// The directory has its say (point 14.4), then the provider's groups
	// give and take back what they map to (14.3).
	if ok, why := s.directoryAllows(r.Context(), u, ip); !ok {
		s.Audit(EvSSORefused, "", u.Email, ip, ssoKind(name)+": "+why)
		if why == ErrLeaver.Error() {
			s.ssoBack(w, r, "leaver")
		} else {
			s.ssoBack(w, r, "directory")
		}
		return
	}
	if _, err := s.SyncGroups(u, name, claims.Groups, ip); err != nil {
		s.Audit(EvSSORefused, "", u.Email, ip, ssoKind(name)+": its groups could not be applied: "+err.Error())
		s.ssoBack(w, r, "failed")
		return
	}
	s.seenThrough(u, name)
	trusted := p.TrustMFA && amrHasSecondFactor(claims.AMR)
	if s.HasMFA(u) && !trusted {
		// The provider's sign-in is a first factor here: the account gives
		// its own second factor on the sign-in page (point 15).
		s.Audit(EvLoginOK, u.Email, u.Email, ip, ssoKind(name)+", waiting for the second factor")
		s.signedIn(w, u)
		http.Redirect(w, r, s.cfg.WebOrigin+"/login?mfa=1", http.StatusFound)
		return
	}
	tok, err := s.createSession(u.ID)
	if err != nil {
		s.ssoBack(w, r, "failed")
		return
	}
	s.sessionSSO(tok, name, trusted)
	detail := ssoKind(name)
	if trusted {
		s.markSession(tok, true)
		detail += ", the provider's second factor (" + strings.Join(claims.AMR, " ") + ")"
	}
	s.setCookie(w, tok)
	s.throttle.clear("email:" + strings.ToLower(u.Email))
	s.Audit(EvLoginOK, u.Email, u.Email, ip, detail)
	http.Redirect(w, r, s.cfg.WebOrigin+"/dashboard", http.StatusFound)
}

// ssoWhy is a refusal in words, for the security log.
func ssoWhy(code string) string {
	switch code {
	case "domain":
		return "the email is not in the provider's domains"
	case "unverified":
		return "the provider has not verified the email"
	case "no-account":
		return "no account has this email: an admin makes it first"
	case "leaver":
		return "the company directory says this account has left"
	case "directory":
		return "the company directory could not be read"
	}
	return "refused"
}

// ssoPublic is the providers the sign-in page offers.
func (s *Store) ssoPublic() []map[string]string {
	out := []map[string]string{}
	if !ssoOn() {
		return out
	}
	ps, _ := s.SSOProviders()
	for _, p := range ps {
		out = append(out, map[string]string{"name": p.Name, "label": p.Label})
	}
	return out
}

// MountSSO registers the admin's routes for the providers (wrapped in Authn
// by the caller).
func (s *Store) MountSSO(mux *http.ServeMux) {
	admin := func(w http.ResponseWriter, r *http.Request) (User, bool) {
		u, _ := UserFrom(r.Context())
		if !s.isAdmin(u) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "sign-in providers are an admin's to set"})
			return u, false
		}
		return u, true
	}
	s.mountSSODirectory(mux, admin)
	mux.HandleFunc("GET /api/sso/providers", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := admin(w, r); !ok {
			return
		}
		ps, err := s.SSOProviders()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"providers": ps, "available": ssoOn(),
			"redirectBase": strings.TrimRight(s.cfg.PublicURL, "/") + "/auth/sso/"})
	})
	mux.HandleFunc("PUT /api/sso/providers/{name}", func(w http.ResponseWriter, r *http.Request) {
		u, ok := admin(w, r)
		if !ok {
			return
		}
		if !ssoOn() {
			writeJSON(w, http.StatusPaymentRequired, map[string]string{"error": ErrSSOLicence.Error()})
			return
		}
		if err := s.StepUp(r); err != nil {
			WriteStepUp(w, err)
			return
		}
		var b struct {
			Label, Issuer, ClientID, Secret, Reason string
			Domains                                 []string
			TrustMFA                                *bool
		}
		decodeBody(w, r, maxAuthBody, &b)
		if strings.TrimSpace(b.Reason) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "say why the provider changes (reason)"})
			return
		}
		trust := true
		if b.TrustMFA != nil {
			trust = *b.TrustMFA
		}
		set := SSOSet{Name: r.PathValue("name"), Label: b.Label, Issuer: b.Issuer, ClientID: b.ClientID, Secret: b.Secret,
			Domains: b.Domains, TrustMFA: trust}
		created, err := s.SetSSOProvider(r.Context(), set, u.Email)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		p, _ := s.SSOProviderOf(set.Name)
		s.Audit(EvSSOProvider, u.Email, "", clientIP(r), ssoChange(p, created, b.Secret != "")+": "+strings.TrimSpace(b.Reason))
		code := http.StatusOK
		if created {
			code = http.StatusCreated
		}
		writeJSON(w, code, map[string]any{"provider": p})
	})
	mux.HandleFunc("DELETE /api/sso/providers/{name}", func(w http.ResponseWriter, r *http.Request) {
		u, ok := admin(w, r)
		if !ok {
			return
		}
		if err := s.StepUp(r); err != nil {
			WriteStepUp(w, err)
			return
		}
		var b struct{ Reason string }
		decodeBody(w, r, maxAuthBody, &b)
		if strings.TrimSpace(b.Reason) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "say why the provider goes (reason)"})
			return
		}
		name := r.PathValue("name")
		if err := s.RemoveSSOProvider(name); err != nil {
			code := http.StatusInternalServerError
			if errors.Is(err, ErrSSONoProvider) {
				code = http.StatusNotFound
			}
			writeJSON(w, code, map[string]string{"error": err.Error()})
			return
		}
		s.Audit(EvSSOProvider, u.Email, "", clientIP(r), "removed "+name+": "+strings.TrimSpace(b.Reason))
		writeJSON(w, http.StatusOK, map[string]string{"removed": name})
	})
}

// ssoChange is a provider set, in words, for the security log: never its secret.
func ssoChange(p SSOProvider, created, secret bool) string {
	verb := "changed "
	if created {
		verb = "added "
	}
	out := verb + p.Name + " (issuer " + p.Issuer + ", client " + p.ClientID + ", domains " + strings.Join(p.Domains, " ")
	if !p.TrustMFA {
		out += ", its second factor not trusted"
	}
	if secret && !created {
		out += ", a new secret"
	}
	return out + ")"
}
