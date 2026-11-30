// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The RFC 6238 appendix B vectors, SHA-1, cut to six digits.
func TestTOTPMatchesRFC6238(t *testing.T) {
	secret := []byte("12345678901234567890")
	for unix, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037"} {
		if got := totpAt(secret, unix/totpPeriod); got != want {
			t.Errorf("at %d: %s, want %s", unix, got, want)
		}
	}
}

// mfaClock fixes the time and the key's place for a test.
func mfaClock(t *testing.T) *time.Time {
	t.Helper()
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	oldNow, oldKey := mfaNow, mfaKeyPath
	dir := t.TempDir()
	mfaNow = func() time.Time { return now }
	mfaKeyPath = func() string { return filepath.Join(dir, "mfa.key") }
	t.Cleanup(func() { mfaNow, mfaKeyPath = oldNow, oldKey })
	return &now
}

func codeFor(t *testing.T, s *Store, u User, at time.Time) string {
	t.Helper()
	var sealed string
	if err := s.db.QueryRow(`SELECT sealed FROM mfa_totp WHERE user_id IN (?, ?) ORDER BY user_id DESC LIMIT 1`, u.ID, -u.ID).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	secret, err := unseal(sealed)
	if err != nil {
		t.Fatal(err)
	}
	return totpAt(secret, at.Unix()/totpPeriod)
}

func TestTheSecretIsSealedWithAKeyOfItsOwn(t *testing.T) {
	mfaClock(t)
	s := testStore(t)
	u, _ := s.CreateUser("a@x.com", "password1")
	e, err := s.BeginTOTP(u)
	if err != nil || len(e.Secret) != 32 || !strings.HasPrefix(e.URI, "otpauth://totp/") || !strings.Contains(e.URI, "issuer=") {
		t.Fatalf("begin: %v %+v", err, e)
	}
	var sealed string
	_ = s.db.QueryRow(`SELECT sealed FROM mfa_totp WHERE user_id = ?`, -u.ID).Scan(&sealed)
	if strings.Contains(sealed, e.Secret) || !strings.HasPrefix(sealed, "v1:") {
		t.Fatalf("the secret is in the store in the clear: %s", sealed)
	}
	// Windows has no Unix modes (a file reads 0666 there): the key must exist,
	// and is its owner's only where modes exist.
	if fi, err := os.Stat(mfaKeyPath()); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Fatalf("the key: %v %v", err, fi)
	}
}

func TestEnrolSignInAndRecovery(t *testing.T) {
	now := mfaClock(t)
	s := testStore(t)
	u, _ := s.CreateUser("a@x.com", "password1")
	if s.HasMFA(u) {
		t.Fatal("a factor before one was set up")
	}
	if _, err := s.BeginTOTP(u); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ConfirmTOTP(u, "000000"); !errors.Is(err, ErrMFACode) {
		t.Fatalf("a wrong code confirmed: %v", err)
	}
	codes, err := s.ConfirmTOTP(u, codeFor(t, s, u, *now))
	if err != nil || len(codes) != recoveryCount || !s.HasMFA(u) {
		t.Fatalf("confirm: %v %v", err, codes)
	}
	// The step used to confirm cannot be used again; the next can, once.
	*now = now.Add(30 * time.Second)
	next := codeFor(t, s, u, *now)
	if _, ok := s.CheckSecondFactor(u, next); !ok {
		t.Fatal("the next step's code was refused")
	}
	if _, ok := s.CheckSecondFactor(u, next); ok {
		t.Fatal("a code was used twice")
	}
	// A recovery code works once, in any case and with or without its dash.
	c := strings.ToUpper(strings.ReplaceAll(codes[3], "-", ""))
	if m, ok := s.CheckSecondFactor(u, c); !ok || m != "recovery" {
		t.Fatalf("a recovery code: %v %s", ok, m)
	}
	if _, ok := s.CheckSecondFactor(u, codes[3]); ok {
		t.Fatal("a recovery code used twice")
	}
	if st := s.MFAStatusOf(u); !st.TOTP || st.Recovery != recoveryCount-1 || strings.Join(st.Methods, ",") != "totp,recovery" {
		t.Fatalf("status: %+v", st)
	}
	// The operator's reset takes everything off, and the sessions with it.
	tok, _ := s.createSession(u.ID)
	if err := s.ResetMFA(u); err != nil {
		t.Fatal(err)
	}
	if s.HasMFA(u) || s.MFAStatusOf(u).Recovery != 0 {
		t.Fatal("a factor left after the reset")
	}
	if _, ok := s.userBySession(tok); ok {
		t.Fatal("a session left after the reset")
	}
}

func TestPolicyAndGate(t *testing.T) {
	mfaClock(t)
	s := testStore(t)
	admin, _ := s.CreateUser("admin@x.com", "password1")
	other, _ := s.CreateUser("other@x.com", "password1")
	s.IsAdmin = func(u User) bool { return u.ID == admin.ID }
	if s.MFAPolicy() != MFAAdmins || !s.MFARequired(admin) || s.MFARequired(other) {
		t.Fatal("the default is admins")
	}
	if !errors.Is(s.MFAGate(admin), ErrMFAEnrol) || s.MFAGate(other) != nil {
		t.Fatal("the gate holds admins without a factor, nobody else")
	}
	if err := s.SetMFAPolicy("sometimes"); !errors.Is(err, ErrMFAPolicy) {
		t.Fatalf("a policy that is none: %v", err)
	}
	_ = s.SetMFAPolicy(MFAEveryone)
	if !s.MFARequired(other) {
		t.Fatal("everyone")
	}
	_ = s.SetMFAPolicy(MFAGrants)
	if s.MFARequired(other) {
		t.Fatal("grants, with none")
	}
	if _, err := s.GrantVault("other@x.com", "aadhaar", VaultDetokenise, 10, nil, "admin@x.com"); err != nil {
		t.Fatal(err)
	}
	if !s.MFARequired(other) {
		t.Fatal("grants: a detokenise holder")
	}
	_ = s.SetMFAPolicy(MFANone)
	if s.MFARequired(admin) || s.MFAGate(admin) != nil {
		t.Fatal("none")
	}
}

// jar keeps a test's cookies by name.
type jar map[string]string

func (j jar) keep(w *httptest.ResponseRecorder) {
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 || c.Value == "" {
			delete(j, c.Name)
		} else {
			j[c.Name] = c.Value
		}
	}
}

func (j jar) do(t *testing.T, h http.Handler, method, path, body string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	r := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	r.RemoteAddr = "203.0.113.9:1"
	for n, v := range j {
		r.AddCookie(&http.Cookie{Name: n, Value: v})
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	j.keep(w)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w, out
}

func TestSignInWaitsForTheSecondFactor(t *testing.T) {
	now := mfaClock(t)
	s := testStore(t)
	u, _ := s.CreateUser("admin@x.com", "password1")
	s.IsAdmin = func(User) bool { return true }
	mux := http.NewServeMux()
	s.MountPublic(mux)
	api := http.NewServeMux()
	s.MountMFA(api)
	api.HandleFunc("GET /api/branches", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]any{"ok": true}) })
	api.HandleFunc("POST /api/vault/detokenise", func(w http.ResponseWriter, r *http.Request) {
		if err := s.StepUp(r); err != nil {
			WriteStepUp(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	mux.Handle("/api/", s.Authn(api))
	j := jar{}

	// No factor yet: a session, held to setting one up.
	w, out := j.do(t, mux, "POST", "/auth/login", `{"email":"admin@x.com","password":"password1"}`)
	if w.Code != 200 || out["user"] == nil || out["mfa"].(map[string]any)["enrol"] != true {
		t.Fatalf("first sign-in: %d %v", w.Code, out)
	}
	if w, out = j.do(t, mux, "GET", "/api/branches", ""); w.Code != 403 || out["mfa"] != "enrol" {
		t.Fatalf("held: %d %v", w.Code, out)
	}
	if w, out = j.do(t, mux, "POST", "/api/mfa/totp", ""); w.Code != 200 || out["secret"] == nil {
		t.Fatalf("begin: %d %v", w.Code, out)
	}
	if w, out = j.do(t, mux, "POST", "/api/mfa/totp/confirm", `{"code":"`+codeFor(t, s, u, *now)+`"}`); w.Code != 200 || len(out["recovery"].([]any)) != recoveryCount {
		t.Fatalf("confirm: %d %v", w.Code, out)
	}
	if w, _ = j.do(t, mux, "GET", "/api/branches", ""); w.Code != 200 {
		t.Fatalf("set up, still held: %d", w.Code)
	}
	// Setting it up counts as a fresh factor for a step-up, a few minutes.
	if w, _ = j.do(t, mux, "POST", "/api/vault/detokenise", ""); w.Code != 200 {
		t.Fatalf("just set up, a step-up was asked: %d", w.Code)
	}
	*now = now.Add(10 * time.Minute)
	if w, out = j.do(t, mux, "POST", "/api/vault/detokenise", ""); w.Code != 403 || out["stepup"] != true {
		t.Fatalf("ten minutes on, no step-up asked: %d %v", w.Code, out)
	}
	if w, _ = j.do(t, mux, "POST", "/api/mfa/stepup", `{"code":"000000"}`); w.Code != 401 {
		t.Fatalf("a wrong step-up: %d", w.Code)
	}
	if w, _ = j.do(t, mux, "POST", "/api/mfa/stepup", `{"code":"`+codeFor(t, s, u, *now)+`"}`); w.Code != 200 {
		t.Fatalf("step-up: %d", w.Code)
	}
	if w, _ = j.do(t, mux, "POST", "/api/vault/detokenise", ""); w.Code != 200 {
		t.Fatalf("after the step-up: %d", w.Code)
	}

	// Signing in again: the password gives a pending sign-in, not a session.
	j = jar{}
	*now = now.Add(time.Minute)
	if w, out = j.do(t, mux, "POST", "/auth/login", `{"email":"admin@x.com","password":"password1"}`); w.Code != 200 || out["user"] != nil || j[cookieName] != "" || j[pendingCookie] == "" {
		t.Fatalf("with a factor, a session came before it: %d %v %v", w.Code, out, j)
	}
	if w, _ = j.do(t, mux, "GET", "/api/branches", ""); w.Code != 401 {
		t.Fatalf("a pending sign-in reached the API: %d", w.Code)
	}
	if w, _ = j.do(t, mux, "POST", "/auth/mfa/verify", `{"code":"123456"}`); w.Code != 401 {
		t.Fatalf("a wrong code: %d", w.Code)
	}
	if w, out = j.do(t, mux, "POST", "/auth/mfa/verify", `{"code":"`+codeFor(t, s, u, *now)+`"}`); w.Code != 200 || out["user"] == nil || j[cookieName] == "" || j[pendingCookie] != "" {
		t.Fatalf("verify: %d %v %v", w.Code, out, j)
	}
	if w, _ = j.do(t, mux, "GET", "/api/branches", ""); w.Code != 200 {
		t.Fatalf("signed in: %d", w.Code)
	}
	// The last factor stays while the policy requires one.
	if w, _ = j.do(t, mux, "DELETE", "/api/mfa/totp", ""); w.Code != 409 {
		t.Fatalf("the last factor removed: %d", w.Code)
	}
	// A pending sign-in dies after five wrong codes.
	j = jar{}
	j.do(t, mux, "POST", "/auth/login", `{"email":"admin@x.com","password":"password1"}`)
	for i := 0; i < 5; i++ {
		j.do(t, mux, "POST", "/auth/mfa/verify", `{"code":"111111"}`)
	}
	*now = now.Add(30 * time.Second)
	if w, _ = j.do(t, mux, "POST", "/auth/mfa/verify", `{"code":"`+codeFor(t, s, u, *now)+`"}`); w.Code != 401 {
		t.Fatalf("after five wrong codes the right one opened it: %d", w.Code)
	}
}

func TestAKeyIsNotHeldOrSteppedUp(t *testing.T) {
	mfaClock(t)
	s := testStore(t)
	u, _ := s.CreateUser("admin@x.com", "password1")
	s.IsAdmin = func(User) bool { return true }
	key, _, err := s.CreateAPIKey(u.ID, "ci")
	if err != nil {
		t.Fatal(err)
	}
	api := http.NewServeMux()
	api.HandleFunc("GET /api/branches", func(w http.ResponseWriter, r *http.Request) {
		if err := s.StepUp(r); err != nil {
			WriteStepUp(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	h := s.Authn(api)
	r := httptest.NewRequest("GET", "/api/branches", nil)
	r.Header.Set("Authorization", "Bearer "+key)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("a key was held for a second factor: %d %s", w.Code, w.Body.String())
	}
}
