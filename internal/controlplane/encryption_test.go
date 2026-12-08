// SPDX-License-Identifier: AGPL-3.0-or-later

package controlplane

import (
	"net/http"
	"testing"

	"github.com/thefoxbyte/foxbyte/internal/branch"
)

// Admins only; the status as the CLI's JSON has it.
func TestEncryptionRoute(t *testing.T) {
	s, admin, alice, _ := withACL(t)
	old := atRestStatus
	atRestStatus = func() branch.AtRestStatus {
		return branch.AtRestStatus{On: true, Provider: "aws-kms", KeyID: "arn:k", Roots: []string{"dbpool/branches"}, Limit: branch.AtRestLimit}
	}
	t.Cleanup(func() { atRestStatus = old })
	mux := http.NewServeMux()
	registerEncryption(mux)
	h := s.Authn(mux)
	ka, _, _ := s.CreateAPIKey(admin.ID, "t")
	kb, _, _ := s.CreateAPIKey(alice.ID, "t")
	if code, _ := serve(t, h, kb, "GET", "/api/encryption", ""); code != 403 {
		t.Errorf("a user who is not an admin: %d", code)
	}
	code, body := serve(t, h, ka, "GET", "/api/encryption", "")
	if code != 200 || body["keyId"] != "arn:k" || body["on"] != true {
		t.Fatalf("%d %s", code, body)
	}
	if code, _ := serve(t, h, ka, "POST", "/api/encryption", "{}"); code == 200 {
		t.Error("the route changes nothing, yet a POST was taken")
	}
}
