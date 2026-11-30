// SPDX-License-Identifier: AGPL-3.0-or-later

package controlplane

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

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
func registerPrivacy(mux *http.ServeMux) {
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
			Values []branch.ErasureValue `json:"values"`
			Format string                `json:"format"`
			Note   string                `json:"note"`
		}
		if json.NewDecoder(r.Body).Decode(&b) != nil {
			writeErr(w, 400, fmt.Errorf(`{"values": [{"category", "value"}], "format": "json|csv", "note"}`))
			return
		}
		x, err := branch.Access(name, b.Values, by)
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
