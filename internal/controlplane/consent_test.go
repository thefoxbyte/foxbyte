// SPDX-License-Identifier: AGPL-3.0-or-later

package controlplane

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// A withdrawal sent without an identifier is filed under its first email or
// mobile value, as the command line files it: the console's form sends none.
func TestAWithdrawalTakesItsIdentifierFromItsValues(t *testing.T) {
	body := `{"values": [{"category": "email", "value": "asha@example.in"}], "consentIds": ["c-1"]}`
	w := httptest.NewRecorder()
	cw, ok := decodeWithdrawal(w, httptest.NewRequest("POST", "/api/privacy/consent/withdraw", strings.NewReader(body)))
	if !ok || cw.IdentKind != "email" || cw.Identifier != "asha@example.in" || cw.ConsentIDs[0] != "c-1" {
		t.Fatalf("%+v %v %s", cw, ok, w.Body.String())
	}
	// One given is kept.
	body = `{"identifierKind": "customer-id", "identifier": "C-1042", "values": [{"category": "email", "value": "asha@example.in"}]}`
	cw, ok = decodeWithdrawal(httptest.NewRecorder(), httptest.NewRequest("POST", "/", strings.NewReader(body)))
	if !ok || cw.IdentKind != "customer-id" || cw.Identifier != "C-1042" {
		t.Fatalf("%+v", cw)
	}
}
