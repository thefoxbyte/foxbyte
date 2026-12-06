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
)

// The privacy laws an install follows, the GDPR's record of processing, and
// a person's access request (points 16.1 and 16.2). Admins.
//
//	GET  /api/privacy                                   the laws, the controller, the GDPR's words
//	PUT  /api/privacy/laws                              {laws: ["dpdp", "gdpr", "uk-gdpr"], reason}
//	PUT  /api/privacy/controller                        {name, contact, dpo, representative, measures, reason} (gdpr)
//	GET  /api/branches/{name}/privacy/record[?format=csv]   the Article 30 record (gdpr)
//	POST /api/branches/{name}/privacy/access            {values: [{category, value}], format: json|csv, note}: the person's rows (dpdp or gdpr)
func registerPrivacy(mux *http.ServeMux, store *auth.Store) {
	admin := func(w http.ResponseWriter, r *http.Request) (string, bool) {
		if !isAdmin(r) {
			writeErr(w, 403, fmt.Errorf("the privacy settings and requests are for admins"))
			return "", false
		}
		u, _ := auth.UserFrom(r.Context())
		return u.Email, true
	}
	fail := func(w http.ResponseWriter, err error) {
		switch {
		case errors.Is(err, branch.ErrInvalidRequest), errors.Is(err, branch.ErrNotGDPR):
			writeErr(w, 400, err)
		case errors.Is(err, auth.ErrNoPrivacyRequest):
			writeErr(w, 404, err)
		case errors.Is(err, branch.ErrNotLicensed):
			writeErr(w, 403, err)
		default:
			writeErr(w, 500, err)
		}
	}
	audit := func(r *http.Request, kind, by, subject, detail string) {
		if secLog != nil {
			secLog.Audit(kind, by, subject, remoteIP(r), detail)
		}
	}
	mux.HandleFunc("GET /api/privacy", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := admin(w, r); !ok {
			return
		}
		writeJSON(w, 200, map[string]any{"settings": branch.LoadPrivacy(), "gdpr": branch.GDPRWords})
	})
	mux.HandleFunc("PUT /api/privacy/laws", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		var b struct {
			Laws   []string `json:"laws"`
			Reason string   `json:"reason"`
		}
		if json.NewDecoder(r.Body).Decode(&b) != nil || strings.TrimSpace(b.Reason) == "" {
			writeErr(w, 400, fmt.Errorf(`{"laws": ["dpdp", "gdpr", "uk-gdpr"], "reason": "why"}: say why the laws change`))
			return
		}
		was := strings.Join(branch.LoadPrivacy().Laws, ", ")
		p, err := branch.SetPrivacyLaws(b.Laws, by)
		if err != nil {
			fail(w, err)
			return
		}
		audit(r, auth.EvPrivacyLaws, by, "", was+" → "+strings.Join(p.Laws, ", ")+": "+strings.TrimSpace(b.Reason))
		writeJSON(w, 200, p)
	})
	mux.HandleFunc("PUT /api/privacy/controller", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		var b struct {
			branch.PrivacyController
			Reason string `json:"reason"`
		}
		if json.NewDecoder(r.Body).Decode(&b) != nil || strings.TrimSpace(b.Reason) == "" {
			writeErr(w, 400, fmt.Errorf(`{"name", "contact", "dpo", "representative", "measures", "reason"}: say why it changes`))
			return
		}
		p, err := branch.SetPrivacyController(b.PrivacyController, by)
		if err != nil {
			fail(w, err)
			return
		}
		audit(r, auth.EvPrivacyController, by, "", "the controller: "+p.Controller.Name+": "+strings.TrimSpace(b.Reason))
		writeJSON(w, 200, p)
	})
	mux.HandleFunc("GET /api/branches/{name}/privacy/record", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		name := r.PathValue("name")
		if _, err := branch.EnsureRunning(name); err != nil {
			writeErr(w, 404, err)
			return
		}
		rec, err := branch.GDPRRecordOf(name)
		if err != nil {
			fail(w, err)
			return
		}
		audit(r, auth.EvPrivacyRecord, by, name, fmt.Sprintf("%d activities, %d gaps", len(rec.Activities), len(rec.Gaps)))
		switch f := r.URL.Query().Get("format"); f {
		case "", "json":
			writeJSON(w, 200, rec)
		case "csv":
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="record-of-processing-%s.csv"`, name))
			_ = branch.WriteGDPRRecordCSV(w, rec)
		default:
			writeErr(w, 400, fmt.Errorf("format is json or csv, not %q", f))
		}
	})
	mux.HandleFunc("POST /api/branches/{name}/privacy/access", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		name := r.PathValue("name")
		if _, err := branch.EnsureRunning(name); err != nil {
			writeErr(w, 404, err)
			return
		}
		var b struct {
			Values  []branch.ErasureValue `json:"values"`
			Format  string                `json:"format"`
			Note    string                `json:"note"`
			Request int64                 `json:"request"`
		}
		if json.NewDecoder(r.Body).Decode(&b) != nil {
			writeErr(w, 400, fmt.Errorf(`{"values": [{"category", "value"}], "format": "json|csv", "note"}`))
			return
		}
		var x branch.AccessExport
		_, err := branch.ForRights(store, b.Request, "access", b.Values, by, func() (string, string, error) {
			var err error
			x, err = branch.Access(name, b.Values, by)
			return "", fmt.Sprintf("%d row(s) in %d table(s) on %s handed over", x.Rows, len(x.Tables), name), err
		})
		if err != nil {
			fail(w, err)
			return
		}
		audit(r, auth.EvPrivacyAccess, by, name, accessSummary(x, b.Note))
		switch b.Format {
		case "", "json":
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="access-%s.json"`, name))
			writeJSON(w, 200, x)
		case "csv":
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="access-%s.csv"`, name))
			_ = branch.WriteAccessCSV(w, x)
		default:
			writeErr(w, 400, fmt.Errorf("format is json or csv, not %q", b.Format))
		}
	})
	registerPrivacyRights(mux, store, admin, fail, audit)
}

// registerPrivacyRights serves a person's restriction and correction (point
// 16.3), admins:
//
//	GET  /api/privacy/requests[/{id}]                 the restrictions and corrections: refs and counts, no value
//	POST /api/privacy/restrictions                    {values, ground: 18a…18d, note}: main and every branch
//	POST /api/privacy/requests/{id}/lift              {reason}
//	POST /api/privacy/requests/{id}/export            {ground: consent|claims|rights|public-interest, reason, branch, format}: a step-up
//	POST /api/privacy/rectifications                  {values, sets: ["schema.table.column=value"], note}: main and every branch
func registerPrivacyRights(mux *http.ServeMux, store *auth.Store, admin func(http.ResponseWriter, *http.Request) (string, bool),
	fail func(http.ResponseWriter, error), audit func(*http.Request, string, string, string, string)) {
	id := func(w http.ResponseWriter, r *http.Request) (int64, bool) {
		n, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			writeErr(w, 400, fmt.Errorf("a request's id is a number"))
			return 0, false
		}
		return n, true
	}
	mux.HandleFunc("GET /api/privacy/requests", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := admin(w, r); !ok {
			return
		}
		rs, err := branch.PrivacyRequests(store)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"requests": rs, "restrictGrounds": branch.RestrictGrounds, "useGrounds": branch.UseGrounds})
	})
	mux.HandleFunc("GET /api/privacy/requests/{id}", func(w http.ResponseWriter, r *http.Request) {
		n, ok := id(w, r)
		if _, ok2 := admin(w, r); !ok || !ok2 {
			return
		}
		v, err := branch.PrivacyRequestOf(store, n)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, v)
	})
	mux.HandleFunc("POST /api/privacy/restrictions", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		var b struct {
			Values  []branch.ErasureValue `json:"values"`
			Ground  string                `json:"ground"`
			Note    string                `json:"note"`
			Request int64                 `json:"request"`
		}
		if json.NewDecoder(r.Body).Decode(&b) != nil {
			writeErr(w, 400, fmt.Errorf(`{"values": [{"category", "value"}], "ground": "18a|18b|18c|18d", "note"}`))
			return
		}
		var v branch.PrivacyView
		_, err := branch.ForRights(store, b.Request, "restrict", b.Values, by, func() (string, string, error) {
			var err error
			v, err = branch.NewRestriction(store, b.Values, b.Ground, b.Note, by)
			return strconv.FormatInt(v.ID, 10), fmt.Sprintf("restriction #%d: %d row(s)", v.ID, v.Rows), err
		})
		if err != nil {
			fail(w, err)
			return
		}
		audit(r, auth.EvPrivacyRestrict, by, "", v.Ground+": "+branch.PrivacySummary(v))
		writeJSON(w, 201, v)
	})
	mux.HandleFunc("POST /api/privacy/requests/{id}/lift", func(w http.ResponseWriter, r *http.Request) {
		n, ok := id(w, r)
		by, ok2 := admin(w, r)
		if !ok || !ok2 {
			return
		}
		var b struct{ Reason string }
		_ = json.NewDecoder(r.Body).Decode(&b)
		v, err := branch.LiftRestriction(store, n, b.Reason, by)
		if err != nil {
			fail(w, err)
			return
		}
		audit(r, auth.EvPrivacyLift, by, "", branch.PrivacySummary(v)+": "+strings.TrimSpace(b.Reason))
		writeJSON(w, 200, v)
	})
	mux.HandleFunc("POST /api/privacy/requests/{id}/export", func(w http.ResponseWriter, r *http.Request) {
		n, ok := id(w, r)
		by, ok2 := admin(w, r)
		if !ok || !ok2 {
			return
		}
		// Restricted data read back is as sensitive as a value read from
		// the vault: a fresh second factor (point 15).
		if err := store.StepUp(r); err != nil {
			auth.WriteStepUp(w, err)
			return
		}
		var b struct{ Ground, Reason, Branch, Format string }
		if json.NewDecoder(r.Body).Decode(&b) != nil || strings.TrimSpace(b.Reason) == "" {
			writeErr(w, 400, fmt.Errorf(`{"ground": "consent|claims|rights|public-interest", "reason", "branch", "format": "json|csv"}: say why`))
			return
		}
		ts, v, err := branch.ExportRestricted(store, n, b.Branch, b.Ground)
		if err != nil {
			fail(w, err)
			return
		}
		rows := 0
		for _, t := range ts {
			rows += len(t.Rows)
		}
		br := b.Branch
		if br == "" {
			br = "main"
		}
		audit(r, auth.EvPrivacyRead18, by, br, fmt.Sprintf("#%d on %s: %d row(s) read: %s", v.ID, b.Ground, rows, strings.TrimSpace(b.Reason)))
		x := branch.AccessExport{Branch: br, Made: time.Now().UTC(), By: by, Refs: v.Refs, Tables: ts, Rows: rows, Elsewhere: []branch.AccessElsewhere{}}
		if b.Format == "csv" {
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="restricted-%d.csv"`, v.ID))
			_ = branch.WriteAccessCSV(w, x)
			return
		}
		writeJSON(w, 200, x)
	})
	mux.HandleFunc("POST /api/privacy/rectifications", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		var b struct {
			Values  []branch.ErasureValue `json:"values"`
			Sets    []string              `json:"sets"`
			Note    string                `json:"note"`
			Request int64                 `json:"request"`
		}
		if json.NewDecoder(r.Body).Decode(&b) != nil {
			writeErr(w, 400, fmt.Errorf(`{"values": [{"category", "value"}], "sets": ["schema.table.column=value"], "note"}`))
			return
		}
		var sets []branch.RectifySet
		for _, s := range b.Sets {
			set, err := branch.ParseRectifySet(s)
			if err != nil {
				fail(w, err)
				return
			}
			sets = append(sets, set)
		}
		var v branch.PrivacyView
		_, err := branch.ForRights(store, b.Request, "rectify", b.Values, by, func() (string, string, error) {
			var err error
			v, err = branch.Rectify(store, b.Values, sets, b.Note, by)
			return strconv.FormatInt(v.ID, 10), fmt.Sprintf("correction #%d: %d row(s), %s", v.ID, v.Rows, strings.Join(v.Places, ", ")), err
		})
		if err != nil {
			fail(w, err)
			return
		}
		audit(r, auth.EvPrivacyRectify, by, "", branch.PrivacySummary(v))
		writeJSON(w, 201, v)
	})
}

// accessSummary is an access request for the security log: the values' last
// four characters and the counts, never a value or a row.
func accessSummary(x branch.AccessExport, note string) string {
	var refs []string
	for _, r := range x.Refs {
		refs = append(refs, r.String())
	}
	s := fmt.Sprintf("%s: %d row(s) in %d table(s) handed over", strings.Join(refs, ", "), x.Rows, len(x.Tables))
	for _, e := range x.Elsewhere {
		if e.Rows > 0 {
			s += fmt.Sprintf("; %d on %s", e.Rows, e.Branch)
		}
	}
	if n := strings.TrimSpace(note); n != "" {
		s += ": " + n
	}
	return s
}
