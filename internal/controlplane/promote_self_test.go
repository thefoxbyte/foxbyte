// SPDX-License-Identifier: AGPL-3.0-or-later

package controlplane

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thefoxbyte/foxbyte/internal/access"
	"github.com/thefoxbyte/foxbyte/internal/auth"
)

// selfServer is the change-request routes over a temp store with ada as an
// admin and bo as an ordinary account, and admins listed as main would list
// them. It returns the store and a caller per account.
func selfServer(t *testing.T, admins ...string) (*auth.Store, map[string]func(method, path, body string) *httptest.ResponseRecorder) {
	t.Helper()
	s, err := auth.Open(auth.Config{DBPath: filepath.Join(t.TempDir(), "a.db"), WebOrigin: "http://x"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	isAdmin := map[string]bool{}
	for _, a := range admins {
		isAdmin[a] = true
	}
	oldACL, oldLog, oldAdmins := acl, secLog, mainAdmins
	acl, secLog = access.NewWith(s, func(e string) bool { return isAdmin[e] }), s
	mainAdmins = func() ([]string, error) { return admins, nil }
	t.Cleanup(func() { acl, secLog, mainAdmins = oldACL, oldLog, oldAdmins })
	mux := http.NewServeMux()
	registerRequests(mux, s)
	h := s.Authn(mux)
	callers := map[string]func(method, path, body string) *httptest.ResponseRecorder{}
	for _, e := range []string{"ada@x.com", "bo@x.com", "cy@x.com"} {
		u, err := s.CreateUser(e, "password1")
		if err != nil {
			t.Fatal(err)
		}
		key, _, _ := s.CreateAPIKey(u.ID, "t")
		callers[e] = func(method, p, body string) *httptest.ResponseRecorder {
			r := httptest.NewRequest(method, p, strings.NewReader(body))
			r.Header.Set("Authorization", "Bearer "+key)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			return w
		}
	}
	return s, callers
}

func requestBy(t *testing.T, s *auth.Store, email, target string) auth.ChangeRequest {
	t.Helper()
	u, ok := s.UserByEmail(email)
	if !ok {
		t.Fatalf("no account %s", email)
	}
	c, _, err := s.OpenChangeRequest(u.ID, auth.NewChangeRequest{Source: "dev", Target: target,
		Entries: `[{"id":1,"command":"CREATE TABLE","object":"public.t","sql":"CREATE TABLE t ()"}]`, EntryKey: email + target})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func stubApply(t *testing.T) {
	t.Helper()
	old := applyClaimed
	applyClaimed = func(st *auth.Store, c auth.ChangeRequest, _ string) (int, error, error) {
		return 1, nil, st.FinishChangeRequest(c.ID, 1, "")
	}
	t.Cleanup(func() { applyClaimed = old })
}

func events(t *testing.T, s *auth.Store, kind string) []auth.SecurityEvent {
	t.Helper()
	evs, err := s.SecurityEvents(0, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []auth.SecurityEvent
	for _, e := range evs {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

// F35: with a second admin, the one who asked may not approve; the other may.
func TestOwnRequestNeedsAnotherApprover(t *testing.T) {
	entitlePromotion(t)
	stubApply(t)
	s, as := selfServer(t, "ada@x.com", "cy@x.com")
	c := requestBy(t, s, "ada@x.com", "main")

	w := as["ada@x.com"]("POST", "/api/requests/"+itoa(c.ID)+"/approve", `{}`)
	if w.Code != 403 || !strings.Contains(w.Body.String(), "another account that manages") ||
		!strings.Contains(w.Body.String(), "1 other account(s)") {
		t.Fatalf("own approval: %d %s", w.Code, w.Body)
	}
	if got, _ := s.ChangeRequest(c.ID); got.Status != auth.RequestOpen {
		t.Errorf("after a refused approval the request is %s, want open", got.Status)
	}
	if d := events(t, s, auth.EvDenied); len(d) != 1 || !strings.Contains(d[0].Detail, "one's own change request") {
		t.Errorf("denials = %+v", d)
	}
	if n := len(events(t, s, auth.EvChangeDecideStarted)); n != 0 {
		t.Errorf("a refused approval wrote %d decide intents", n)
	}

	w = as["cy@x.com"]("POST", "/api/requests/"+itoa(c.ID)+"/approve", `{}`)
	if w.Code != 200 {
		t.Fatalf("other admin's approval: %d %s", w.Code, w.Body)
	}
	var v map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &v)
	if v["status"] != auth.RequestApproved || v["self_approved"] != nil {
		t.Errorf("approved by another: %v", v)
	}
}

// Rejecting one's own request changes nothing, and stays allowed.
func TestOwnRequestMayBeRejected(t *testing.T) {
	s, as := selfServer(t, "ada@x.com", "cy@x.com")
	c := requestBy(t, s, "ada@x.com", "main")
	if w := as["ada@x.com"]("POST", "/api/requests/"+itoa(c.ID)+"/reject", `{}`); w.Code != 200 {
		t.Fatalf("own rejection: %d %s", w.Code, w.Body)
	}
}

// With nobody else to ask, the only admin approves their own request, and it
// is recorded as self-approved: in the security log and on the request.
func TestSoleAdminSelfApprovesAndItIsRecorded(t *testing.T) {
	entitlePromotion(t)
	stubApply(t)
	s, as := selfServer(t, "ada@x.com")
	c := requestBy(t, s, "ada@x.com", "main")
	w := as["ada@x.com"]("POST", "/api/requests/"+itoa(c.ID)+"/approve", `{}`)
	if w.Code != 200 {
		t.Fatalf("sole admin's approval: %d %s", w.Code, w.Body)
	}
	var v map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &v)
	if v["self_approved"] != true {
		t.Errorf("self_approved = %v", v["self_approved"])
	}
	st := events(t, s, auth.EvChangeDecideStarted)
	if len(st) != 1 || !strings.Contains(st[0].Subject, "self-approved: no other account manages main") {
		t.Errorf("decide intent = %+v", st)
	}
	got, _ := s.ChangeRequest(c.ID)
	if !got.SelfApproved() {
		t.Errorf("stored request %+v does not read as self-approved", got)
	}
	if w := as["ada@x.com"]("GET", "/api/requests/"+itoa(c.ID), ``); !strings.Contains(w.Body.String(), `"self_approved":true`) {
		t.Errorf("GET shows %s", w.Body)
	}
}

// Off main, the branch's owner counts as another approver; an admin role
// without an account (a grant left under an email) does not.
func TestOwnerCountsAndAccountlessAdminDoesNot(t *testing.T) {
	s, _ := selfServer(t, "ada@x.com", "gone@x.com")
	bo, _ := s.UserByEmail("bo@x.com")
	ada, _ := s.UserByEmail("ada@x.com")
	if n, err := otherApprovers(s, "main", ada); n != 0 || err != nil {
		t.Errorf("main, ada: %d %v; an admin without an account is nobody", n, err)
	}
	if err := s.SetBranchOwner("feat", bo.ID); err != nil {
		t.Fatal(err)
	}
	if n, _ := otherApprovers(s, "feat", ada); n != 1 {
		t.Errorf("feat owned by bo, ada asking: %d, want 1", n)
	}
	if n, _ := otherApprovers(s, "feat", bo); n != 1 {
		t.Errorf("feat owned by bo, bo asking: %d, want 1 (ada)", n)
	}
}

// Admins that cannot be read, with nobody else found, refuse rather than let
// the asker approve as if alone.
func TestUnreadableAdminsRefuseOwnApproval(t *testing.T) {
	entitlePromotion(t)
	s, as := selfServer(t, "ada@x.com")
	mainAdmins = func() ([]string, error) { return nil, errors.New("main is not running") }
	c := requestBy(t, s, "ada@x.com", "main")
	w := as["ada@x.com"]("POST", "/api/requests/"+itoa(c.ID)+"/approve", `{}`)
	if w.Code != 503 || !strings.Contains(w.Body.String(), "main is not running") {
		t.Fatalf("got %d %s", w.Code, w.Body)
	}
	if got, _ := s.ChangeRequest(c.ID); got.Status != auth.RequestOpen {
		t.Errorf("request is %s, want open", got.Status)
	}
}
