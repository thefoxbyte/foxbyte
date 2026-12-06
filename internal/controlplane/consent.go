// SPDX-License-Identifier: AGPL-3.0-or-later

package controlplane

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
)

// A consent's withdrawal (review follow-up A3). Admins:
//
//	POST /api/privacy/consent/withdraw   the rights-request body, with "values": [{category, value}] and
//	                                     "consentIds"; or {"request": <id>, "values", "consentIds"} to act
//	                                     on a withdrawal already filed and verified
//	POST /api/privacy/consent/show       {"values": [...]}: the person's rows in the tables resting on
//	                                     consent, the consent IDs they hold, the notices, the withdrawals
//
// The customer's application relays one with an intake key at
// POST /api/intake/consent (rights.go). Values travel in a body, never a URL.
func registerConsent(mux *http.ServeMux, store *auth.Store) {
	admin := func(w http.ResponseWriter, r *http.Request) (string, bool) {
		if !isAdmin(r) {
			writeErr(w, 403, fmt.Errorf("a consent's withdrawal is recorded by admins"))
			return "", false
		}
		u, _ := auth.UserFrom(r.Context())
		return u.Email, true
	}
	audit := func(r *http.Request, by string) func(kind, detail string) {
		return func(kind, detail string) {
			if secLog != nil {
				secLog.Audit(kind, by, "", remoteIP(r), detail)
			}
		}
	}
	mux.HandleFunc("POST /api/privacy/consent/withdraw", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		cw, ok := decodeWithdrawal(w, r)
		if !ok {
			return
		}
		var out branch.ConsentOutcome
		var err error
		if cw.request > 0 {
			out, err = branch.ActOnWithdrawal(store, cw.request, cw.Values, cw.ConsentIDs, by)
		} else {
			out, err = branch.WithdrawConsent(store, cw.ConsentWithdrawal, by, "console")
			if err == nil {
				auditFiled(r, func(r *http.Request, kind, by, detail string) { audit(r, by)(kind, detail) }, by, out.Request)
			}
		}
		if err != nil {
			rightsFail(w, err)
			return
		}
		auditWithdrawal(audit(r, by), out)
		writeJSON(w, 201, out)
	})
	mux.HandleFunc("POST /api/privacy/consent/show", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		var b struct {
			Values []branch.ErasureValue `json:"values"`
		}
		if json.NewDecoder(r.Body).Decode(&b) != nil {
			writeErr(w, 400, fmt.Errorf(`{"values": [{"category", "value"}]}`))
			return
		}
		p, err := branch.ShowConsent(store, b.Values)
		if err != nil {
			rightsFail(w, err)
			return
		}
		n := 0
		for _, t := range p.Tables {
			n += t.Rows
		}
		audit(r, by)(auth.EvConsentShow, fmt.Sprintf("%s: %d row(s) in %d table(s) resting on consent", refsText(p.Refs), n, len(p.Tables)))
		writeJSON(w, 200, p)
	})
}

// withdrawalBody is a withdrawal as the API takes it.
type withdrawalBody struct {
	branch.ConsentWithdrawal
	request int64
}

func decodeWithdrawal(w http.ResponseWriter, r *http.Request) (withdrawalBody, bool) {
	var b struct {
		Law, Ref, IdentifierKind, Identifier, ReceivedAt, Note string
		Verified                                               *struct{ Method, By, Note, At string }
		Values                                                 []branch.ErasureValue `json:"values"`
		ConsentIDs                                             []string              `json:"consentIds"`
		Request                                                int64                 `json:"request"`
	}
	if json.NewDecoder(r.Body).Decode(&b) != nil {
		writeErr(w, 400, fmt.Errorf(`{"law", "ref", "identifierKind", "identifier", "receivedAt", "note", "verified": {"method", "by", "note", "at"}, "values": [{"category", "value"}], "consentIds": [...]}`))
		return withdrawalBody{}, false
	}
	rec, err := rightsTime(b.ReceivedAt)
	if err != nil {
		rightsFail(w, err)
		return withdrawalBody{}, false
	}
	out := withdrawalBody{request: b.Request}
	out.RightsFile = branch.RightsFile{Law: b.Law, Kind: branch.KindWithdrawal, Ref: b.Ref, IdentKind: b.IdentifierKind,
		Identifier: b.Identifier, ReceivedAt: rec, Note: b.Note}
	if b.Verified != nil {
		at, err := rightsTime(b.Verified.At)
		if err != nil {
			rightsFail(w, err)
			return withdrawalBody{}, false
		}
		out.Verified = &branch.RightsVerification{Method: b.Verified.Method, By: b.Verified.By, Note: b.Verified.Note, At: at}
	}
	out.Values, out.ConsentIDs = b.Values, b.ConsentIDs
	if out.IdentKind == "" && out.Identifier == "" {
		// None given: the first email or mobile value, as the command line does.
		out.IdentKind, out.Identifier, _ = branch.IdentifierFromValues(b.Values)
	}
	return out, true
}

// auditWithdrawal records what a withdrawal did: counts and tables, no value.
func auditWithdrawal(audit func(kind, detail string), out branch.ConsentOutcome) {
	if out.Restriction == nil && out.Plan == nil {
		return
	}
	d := fmt.Sprintf("request #%d", out.Request.ID)
	if out.Restriction != nil {
		d += fmt.Sprintf(": restriction #%d, %d row(s) in %s", out.Restriction.ID, out.Restriction.Rows, strings.Join(out.Restriction.Places, ", "))
	} else {
		d += ": no table rests on consent"
	}
	if out.Erasure != nil {
		d += fmt.Sprintf("; erasure #%d made, for an admin to apply", out.Erasure.ID)
	}
	audit(auth.EvConsentWithdraw, d)
	if out.Restriction != nil {
		audit(auth.EvRightsLink, fmt.Sprintf("request #%d: restriction #%d", out.Request.ID, out.Restriction.ID))
	}
}

// intakeConsentView is what the application reads back: the request, and
// whether its rows are restricted, not where.
func intakeConsentView(out branch.ConsentOutcome) map[string]any {
	v := intakeView(out.Request)
	v["restricted"] = out.Restriction != nil
	if out.Waiting != "" {
		v["waiting"] = out.Waiting
	}
	return v
}

func refsText(refs []branch.ErasureRef) string {
	var out []string
	for _, r := range refs {
		out = append(out, r.String())
	}
	return strings.Join(out, ", ")
}
