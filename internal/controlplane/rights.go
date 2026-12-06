// SPDX-License-Identifier: AGPL-3.0-or-later

package controlplane

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/safego"
)

// The rights-request register (review follow-up A2). Admins:
//
//	GET    /api/privacy/rights                 every request with its clock; the kinds, identifiers and methods; the settings
//	POST   /api/privacy/rights                 {law, kind, ref, identifierKind, identifier, receivedAt, note, verified: {method, by, note, at}}
//	GET    /api/privacy/rights/{id}
//	POST   /api/privacy/rights/{id}/verify     {method, by, note, at}
//	POST   /api/privacy/rights/{id}/extend     {months, reason}        (the GDPR only, Art. 12(3))
//	POST   /api/privacy/rights/{id}/close      {outcome, note}
//	PUT    /api/privacy/rights/period          {days}                  (the DPDP Act's, at most 90)
//	PUT    /api/privacy/rights/notify          {url} answers the key once; DELETE stops the warnings
//	GET    /api/privacy/intake-keys              the intake keys; POST {name} makes one (shown once); DELETE …/{id} revokes one
//
// The customer's application, with an intake key and nothing else:
//
//	POST   /api/intake/rights                    file a request (the same body)
//	GET    /api/intake/rights                    the requests this key filed
//	GET    /api/intake/rights/{id}               one of them
//
// An erasure, access export, correction or restriction runs for a request
// with "request": <id> in its own body.
func registerRights(mux *http.ServeMux, store *auth.Store) {
	admin := func(w http.ResponseWriter, r *http.Request) (string, bool) {
		if !isAdmin(r) {
			writeErr(w, 403, fmt.Errorf("the rights-request register is for admins"))
			return "", false
		}
		u, _ := auth.UserFrom(r.Context())
		return u.Email, true
	}
	audit := func(r *http.Request, kind, by, detail string) {
		if secLog != nil {
			secLog.Audit(kind, by, "", remoteIP(r), detail)
		}
	}
	mux.HandleFunc("GET /api/privacy/rights", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := admin(w, r); !ok {
			return
		}
		vs, err := branch.RightsRequests(store, "")
		if err != nil {
			rightsFail(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"requests": vs, "kinds": branch.RightsKindsFor(), "identifiers": branch.IdentifierKinds,
			"methods": branch.VerifyMethods, "outcomes": branch.RightsOutcomes, "settings": branch.LoadRightsSettings()})
	})
	mux.HandleFunc("POST /api/privacy/rights", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		f, ok := decodeRightsFile(w, r)
		if !ok {
			return
		}
		v, err := branch.FileRights(store, f, by, "api")
		if err != nil {
			rightsFail(w, err)
			return
		}
		auditFiled(r, audit, by, v)
		writeJSON(w, 201, v)
	})
	mux.HandleFunc("GET /api/privacy/rights/{id}", func(w http.ResponseWriter, r *http.Request) {
		n, ok := rightsID(w, r)
		if _, ok2 := admin(w, r); !ok || !ok2 {
			return
		}
		v, err := branch.RightsOf(store, n)
		if err != nil {
			rightsFail(w, err)
			return
		}
		writeJSON(w, 200, v)
	})
	mux.HandleFunc("POST /api/privacy/rights/{id}/verify", func(w http.ResponseWriter, r *http.Request) {
		n, ok := rightsID(w, r)
		by, ok2 := admin(w, r)
		if !ok || !ok2 {
			return
		}
		var b struct{ Method, By, Note, At string }
		if json.NewDecoder(r.Body).Decode(&b) != nil {
			writeErr(w, 400, fmt.Errorf(`{"method": "signed-in|code|document|other", "by", "note", "at": "RFC 3339"}`))
			return
		}
		at, err := rightsTime(b.At)
		if err != nil {
			rightsFail(w, err)
			return
		}
		v, err := branch.VerifyRights(store, n, branch.RightsVerification{Method: b.Method, By: b.By, Note: b.Note, At: at}, by)
		if err != nil {
			rightsFail(w, err)
			return
		}
		audit(r, auth.EvRightsVerify, by, fmt.Sprintf("request #%d: %s, by %s", v.ID, v.VerifyMethod, v.VerifiedBy))
		writeJSON(w, 200, v)
	})
	mux.HandleFunc("POST /api/privacy/rights/{id}/extend", func(w http.ResponseWriter, r *http.Request) {
		n, ok := rightsID(w, r)
		by, ok2 := admin(w, r)
		if !ok || !ok2 {
			return
		}
		var b struct {
			Months int
			Reason string
		}
		if json.NewDecoder(r.Body).Decode(&b) != nil {
			writeErr(w, 400, fmt.Errorf(`{"months": 1 or 2, "reason"}`))
			return
		}
		v, err := branch.ExtendRights(store, n, b.Months, b.Reason)
		if err != nil {
			rightsFail(w, err)
			return
		}
		audit(r, auth.EvRightsExtend, by, fmt.Sprintf("request #%d: due %s: %s", v.ID, v.DueAt.Format(time.RFC3339), v.ExtendWhy))
		writeJSON(w, 200, v)
	})
	mux.HandleFunc("POST /api/privacy/rights/{id}/close", func(w http.ResponseWriter, r *http.Request) {
		n, ok := rightsID(w, r)
		by, ok2 := admin(w, r)
		if !ok || !ok2 {
			return
		}
		var b struct{ Outcome, Note string }
		if json.NewDecoder(r.Body).Decode(&b) != nil {
			writeErr(w, 400, fmt.Errorf(`{"outcome": "done|refused|withdrawn", "note"}`))
			return
		}
		v, err := branch.CloseRights(store, n, b.Outcome, b.Note, by)
		if err != nil {
			rightsFail(w, err)
			return
		}
		audit(r, auth.EvRightsClose, by, fmt.Sprintf("request #%d: %s, %s", v.ID, v.Outcome, v.Clock.State))
		writeJSON(w, 200, v)
	})
	mux.HandleFunc("PUT /api/privacy/rights/period", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		var b struct{ Days int }
		if json.NewDecoder(r.Body).Decode(&b) != nil {
			writeErr(w, 400, fmt.Errorf(`{"days": 1 to 90}`))
			return
		}
		set, err := branch.SetRightsPeriod(b.Days, by)
		if err != nil {
			rightsFail(w, err)
			return
		}
		audit(r, auth.EvRightsFile, by, fmt.Sprintf("the DPDP Act's period for new requests: %d days", set.DPDPDays))
		writeJSON(w, 200, set)
	})
	mux.HandleFunc("PUT /api/privacy/rights/notify", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		var b struct{ URL string }
		_ = json.NewDecoder(r.Body).Decode(&b)
		if strings.TrimSpace(b.URL) == "" {
			writeErr(w, 400, fmt.Errorf(`{"url": "https://…"}; DELETE stops the warnings`))
			return
		}
		key, err := branch.SetRightsNotify(b.URL, by)
		if err != nil {
			rightsFail(w, err)
			return
		}
		audit(r, auth.EvRightsWarn, by, "warnings go to "+strings.TrimSpace(b.URL))
		writeJSON(w, 200, map[string]string{"url": strings.TrimSpace(b.URL), "secret": key})
	})
	mux.HandleFunc("DELETE /api/privacy/rights/notify", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		if _, err := branch.SetRightsNotify("", by); err != nil {
			rightsFail(w, err)
			return
		}
		audit(r, auth.EvRightsWarn, by, "the webhook for warnings stopped")
		writeJSON(w, 200, map[string]bool{"off": true})
	})
	mux.HandleFunc("GET /api/privacy/intake-keys", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := admin(w, r); !ok {
			return
		}
		ks, err := store.IntakeKeys()
		if err != nil {
			rightsFail(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"keys": ks})
	})
	mux.HandleFunc("POST /api/privacy/intake-keys", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		if err := branch.RequireRights(); err != nil {
			rightsFail(w, err)
			return
		}
		var b struct{ Name string }
		_ = json.NewDecoder(r.Body).Decode(&b)
		u, _ := auth.UserFrom(r.Context())
		secret, k, err := store.CreateIntakeKey(u.ID, b.Name)
		if err != nil {
			rightsFail(w, err)
			return
		}
		audit(r, auth.EvIntakeKey, by, fmt.Sprintf("made %s (%s)", k.ID, k.Name))
		writeJSON(w, 201, map[string]any{"key": k, "secret": secret})
	})
	mux.HandleFunc("DELETE /api/privacy/intake-keys/{id}", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		k, err := store.RevokeIntakeKey(r.PathValue("id"))
		if err != nil {
			rightsFail(w, err)
			return
		}
		audit(r, auth.EvIntakeKey, by, fmt.Sprintf("revoked %s (%s)", k.ID, k.Name))
		writeJSON(w, 200, map[string]bool{"revoked": true})
	})
}

// registerIntake is the customer's application's door, outside Authn: an
// intake key and nothing else.
func registerIntake(mux *http.ServeMux, store *auth.Store) {
	key := func(w http.ResponseWriter, r *http.Request) (auth.IntakeKey, bool) {
		_, k, ok := store.UserForIntake(r)
		if !ok {
			if secLog != nil && strings.TrimSpace(r.Header.Get("Authorization")+r.Header.Get("X-API-Key")) != "" {
				secLog.Audit(auth.EvIntakeRefused, "", "", remoteIP(r), r.Method+" "+r.URL.Path+": not an intake key")
			}
			writeErr(w, 401, fmt.Errorf("an intake key (rqk_…) is needed here, and only one"))
			return k, false
		}
		return k, true
	}
	via := func(k auth.IntakeKey) string { return "intake:" + k.ID }
	mux.HandleFunc("POST /api/intake/rights", func(w http.ResponseWriter, r *http.Request) {
		k, ok := key(w, r)
		if !ok {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		f, ok := decodeRightsFile(w, r)
		if !ok {
			return
		}
		by := "intake:" + k.Name
		v, err := branch.FileRights(store, f, by, via(k))
		if err != nil {
			rightsFail(w, err)
			return
		}
		if secLog != nil {
			secLog.Audit(auth.EvRightsFile, by, "", remoteIP(r), branch.RightsSummary(v)+", by intake key "+k.ID)
			if v.VerifiedAt != nil {
				secLog.Audit(auth.EvRightsVerify, by, "", remoteIP(r), fmt.Sprintf("request #%d: %s, by %s", v.ID, v.VerifyMethod, v.VerifiedBy))
			}
		}
		writeJSON(w, 201, intakeView(v))
	})
	// A consent's withdrawal, relayed by the application (A3): filed as a
	// request, and acted on at once when the person is verified and the
	// values are given. The reply says only the request and what was done.
	mux.HandleFunc("POST /api/intake/consent", func(w http.ResponseWriter, r *http.Request) {
		k, ok := key(w, r)
		if !ok {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		cw, ok := decodeWithdrawal(w, r)
		if !ok {
			return
		}
		if cw.request > 0 {
			writeErr(w, 400, fmt.Errorf("an intake key files a withdrawal, verified with its values; acting on one filed before is an admin's"))
			return
		}
		by := "intake:" + k.Name
		out, err := branch.WithdrawConsent(store, cw.ConsentWithdrawal, by, via(k))
		if err != nil {
			rightsFail(w, err)
			return
		}
		if secLog != nil {
			secLog.Audit(auth.EvRightsFile, by, "", remoteIP(r), branch.RightsSummary(out.Request)+", by intake key "+k.ID)
			auditWithdrawal(func(kind, detail string) { secLog.Audit(kind, by, "", remoteIP(r), detail) }, out)
		}
		writeJSON(w, 201, intakeConsentView(out))
	})
	mux.HandleFunc("GET /api/intake/rights", func(w http.ResponseWriter, r *http.Request) {
		k, ok := key(w, r)
		if !ok {
			return
		}
		vs, err := branch.RightsRequests(store, via(k))
		if err != nil {
			rightsFail(w, err)
			return
		}
		out := []map[string]any{}
		for _, v := range vs {
			out = append(out, intakeView(v))
		}
		writeJSON(w, 200, map[string]any{"requests": out})
	})
	mux.HandleFunc("GET /api/intake/rights/{id}", func(w http.ResponseWriter, r *http.Request) {
		k, ok := key(w, r)
		if !ok {
			return
		}
		n, ok := rightsID(w, r)
		if !ok {
			return
		}
		v, err := branch.RightsOf(store, n)
		if err != nil || v.FiledVia != via(k) {
			writeErr(w, 404, auth.ErrNoRightsRequest)
			return
		}
		writeJSON(w, 200, intakeView(v))
	})
}

// intakeView is what the application reads back: the request's state and
// clock, not what FoxByte did for it or who did it.
func intakeView(v branch.RightsView) map[string]any {
	return map[string]any{"id": v.ID, "law": v.Law, "kind": v.Kind, "ref": v.Ref, "identifierKind": v.IdentKind,
		"identifierLast4": v.IdentLast4, "receivedAt": v.ReceivedAt, "dueAt": v.DueAt, "verified": v.VerifiedAt != nil,
		"state": v.State, "clock": v.Clock.State, "outcome": v.Outcome}
}

func decodeRightsFile(w http.ResponseWriter, r *http.Request) (branch.RightsFile, bool) {
	var b struct {
		Law, Kind, Ref, IdentifierKind, Identifier, ReceivedAt, Note string
		Verified                                                     *struct{ Method, By, Note, At string }
	}
	if json.NewDecoder(r.Body).Decode(&b) != nil {
		writeErr(w, 400, fmt.Errorf(`{"law", "kind", "ref", "identifierKind", "identifier", "receivedAt": "RFC 3339", "note", "verified": {"method", "by", "note", "at"}}`))
		return branch.RightsFile{}, false
	}
	rec, err := rightsTime(b.ReceivedAt)
	if err != nil {
		rightsFail(w, err)
		return branch.RightsFile{}, false
	}
	f := branch.RightsFile{Law: b.Law, Kind: b.Kind, Ref: b.Ref, IdentKind: b.IdentifierKind, Identifier: b.Identifier, ReceivedAt: rec, Note: b.Note}
	if b.Verified != nil {
		at, err := rightsTime(b.Verified.At)
		if err != nil {
			rightsFail(w, err)
			return branch.RightsFile{}, false
		}
		f.Verified = &branch.RightsVerification{Method: b.Verified.Method, By: b.Verified.By, Note: b.Verified.Note, At: at}
	}
	return f, true
}

func auditFiled(r *http.Request, audit func(*http.Request, string, string, string), by string, v branch.RightsView) {
	audit(r, auth.EvRightsFile, by, branch.RightsSummary(v))
	if v.VerifiedAt != nil {
		audit(r, auth.EvRightsVerify, by, fmt.Sprintf("request #%d: %s, by %s", v.ID, v.VerifyMethod, v.VerifiedBy))
	}
}

func rightsID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	n, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || n <= 0 {
		writeErr(w, 400, fmt.Errorf("a request's id is a number"))
		return 0, false
	}
	return n, true
}

func rightsTime(s string) (time.Time, error) {
	if strings.TrimSpace(s) == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(s))
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: a time is RFC 3339, such as 2026-12-01T09:30:00Z, not %q", branch.ErrInvalidRequest, s)
	}
	return t, nil
}

func rightsFail(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, branch.ErrInvalidRequest), errors.Is(err, branch.ErrRightsClosed):
		writeErr(w, 400, err)
	case errors.Is(err, auth.ErrNoRightsRequest), errors.Is(err, auth.ErrNoIntakeKey):
		writeErr(w, 404, err)
	case errors.Is(err, branch.ErrRightsLicence), errors.Is(err, branch.ErrNotLicensed), errors.Is(err, branch.ErrConsentEngine):
		writeErr(w, 403, err)
	default:
		writeErr(w, 500, err)
	}
}

// startRightsSweep sends the register's warnings, on the breach sweep's
// schedule.
func startRightsSweep(store *auth.Store) {
	go func() {
		time.Sleep(time.Minute)
		for {
			safego.Run("rights warnings", func() { _, _ = branch.RightsSweep(store) })
			time.Sleep(breachSweepEvery())
		}
	}()
}
