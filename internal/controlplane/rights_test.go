// SPDX-License-Identifier: AGPL-3.0-or-later

package controlplane

import (
	"net/http"
	"testing"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
)

// rightsServer is the register's routes behind sign-in, and the intake door
// outside it, as the server mounts them. The privacy routes are mounted
// beside them, as on the server, so a path the two share panics here first.
func rightsServer(t *testing.T) (*auth.Store, http.Handler, map[string]string) {
	t.Helper()
	s, admin, alice, _ := withACL(t)
	api := http.NewServeMux()
	registerPrivacy(api, s)
	registerRights(api, s)
	registerConsent(api, s)
	registerAPI(api)
	mux := http.NewServeMux()
	registerIntake(mux, s)
	mux.Handle("/api/", s.Authn(api))
	keys := map[string]string{}
	for name, u := range map[string]auth.User{"admin": admin, "alice": alice} {
		k, _, _ := s.CreateAPIKey(u.ID, "t")
		keys[name] = k
	}
	for _, name := range []string{"app", "other"} {
		k, _, err := s.CreateIntakeKey(admin.ID, name)
		if err != nil {
			t.Fatal(err)
		}
		keys[name] = k
	}
	return s, mux, keys
}

// An intake key files rights requests and nothing else: the console's API
// refuses it, and the intake door refuses every other credential.
func TestAnIntakeKeyOpensOnlyItsDoor(t *testing.T) {
	_, h, k := rightsServer(t)
	for _, p := range []string{"/api/privacy/rights", "/api/privacy/intake-keys", "/api/status", "/api/branches"} {
		if code, _ := serve(t, h, k["app"], "GET", p, ""); code != 401 {
			t.Errorf("an intake key at %s: %d, want 401", p, code)
		}
	}
	if code, _ := serve(t, h, k["alice"], "GET", "/api/privacy/rights", ""); code != 403 {
		t.Errorf("not an admin: %d, want 403", code)
	}
	for _, key := range []string{k["admin"], k["alice"], "", "rqk_not-a-key"} {
		if code, _ := serve(t, h, key, "GET", "/api/intake/rights", ""); code != 401 {
			t.Errorf("the intake door with %q: %d, want 401", key, code)
		}
	}
	if code, out := serve(t, h, k["app"], "POST", "/api/intake/rights", `{"kind":"access","identifierKind":"email","identifier":"a@b.com"}`); code != 403 {
		t.Errorf("filing needs the licence: %d %v", code, out)
	}
	// A consent's withdrawal (A3): the same door, and the admins' routes
	// closed to it and to an account that is not an admin's.
	for _, key := range []string{k["admin"], k["alice"], "", "rqk_not-a-key"} {
		if code, _ := serve(t, h, key, "POST", "/api/intake/consent", `{}`); code != 401 {
			t.Errorf("the withdrawal door with %q: %d, want 401", key, code)
		}
	}
	for _, p := range []string{"/api/privacy/consent/withdraw", "/api/privacy/consent/show"} {
		if code, _ := serve(t, h, k["app"], "POST", p, `{}`); code != 401 {
			t.Errorf("an intake key at %s: %d, want 401", p, code)
		}
		if code, _ := serve(t, h, k["alice"], "POST", p, `{}`); code != 403 {
			t.Errorf("not an admin at %s: %d, want 403", p, code)
		}
	}
	if code, out := serve(t, h, k["app"], "POST", "/api/intake/consent", `{"identifierKind":"email","identifier":"a@b.com"}`); code != 403 {
		t.Errorf("a withdrawal needs the licence: %d %v", code, out)
	}
	if code, _ := serve(t, h, k["app"], "POST", "/api/intake/consent", `{"request":7}`); code != 400 {
		t.Errorf("an intake key acting on a request filed before: %d, want 400", code)
	}
}

// An intake key reads back the requests it filed, and only those, without
// what was done for them.
func TestAnIntakeKeyReadsOnlyWhatItFiled(t *testing.T) {
	s, h, k := rightsServer(t)
	keys, err := s.IntakeKeys()
	if err != nil || len(keys) != 2 {
		t.Fatalf("two intake keys: %v %v", keys, err)
	}
	ids := map[string]string{}
	for _, key := range keys {
		ids[key.Name] = key.ID
	}
	now := time.Now().UTC()
	mine, err := s.FileRightsRequest(auth.RightsRequest{Law: "dpdp", Kind: "access", Ref: "T-1", IdentKind: "email", IdentLast4: ".com",
		ReceivedAt: now, DueAt: now.Add(90 * 24 * time.Hour), FiledBy: "intake:app", FiledVia: "intake:" + ids["app"]})
	if err != nil {
		t.Fatal(err)
	}
	theirs, _ := s.FileRightsRequest(auth.RightsRequest{Law: "dpdp", Kind: "erasure", IdentKind: "email", IdentLast4: ".org",
		ReceivedAt: now, DueAt: now.Add(90 * 24 * time.Hour), FiledBy: "dpo", FiledVia: "cli"})
	_ = s.LinkRightsRequest(mine.ID, auth.RightsLink{Action: "access", Detail: "3 rows", By: "dpo"})

	code, out := serve(t, h, k["app"], "GET", "/api/intake/rights", "")
	rs, _ := out["requests"].([]any)
	if code != 200 || len(rs) != 1 {
		t.Fatalf("its own: %d %v", code, out)
	}
	if code, out = serve(t, h, k["app"], "GET", "/api/intake/rights/"+itoa(mine.ID), ""); code != 200 || out["ref"] != "T-1" ||
		out["identifierLast4"] != ".com" || out["state"] != "open" || out["verified"] != false {
		t.Fatalf("one of its own: %d %v", code, out)
	}
	if _, has := out["links"]; has {
		t.Fatalf("not what was done for it: %v", out)
	}
	for _, c := range []struct {
		key string
		id  int64
	}{{k["app"], theirs.ID}, {k["other"], mine.ID}, {k["app"], 999}} {
		if code, _ := serve(t, h, c.key, "GET", "/api/intake/rights/"+itoa(c.id), ""); code != 404 {
			t.Errorf("not filed by this key (#%d): %d, want 404", c.id, code)
		}
	}
	if code, out = serve(t, h, k["admin"], "GET", "/api/privacy/rights", ""); code != 200 || len(out["requests"].([]any)) != 2 {
		t.Fatalf("an admin reads the register: %d %v", code, out)
	}
	if code, _ = serve(t, h, k["admin"], "DELETE", "/api/privacy/intake-keys/"+ids["app"], ""); code != 200 {
		t.Fatalf("revoked: %d", code)
	}
	if code, _ := serve(t, h, k["app"], "GET", "/api/intake/rights", ""); code != 401 {
		t.Errorf("a revoked key: %d, want 401", code)
	}
}
