// SPDX-License-Identifier: AGPL-3.0-or-later

package controlplane

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/ledger"
	"github.com/thefoxbyte/foxbyte/internal/sdf"
)

// A Significant Data Fiduciary and where data goes (review follow-up A4).
// Admins.
//
//	GET  /api/dpdp/sdf                          the status, the current cycle, the warnings, the packs made
//	PUT  /api/dpdp/sdf                          {notified, reference, dpo, auditor} (Enterprise)
//	POST /api/dpdp/sdf/off                      {reason} (Enterprise)
//	GET  /api/dpdp/dpia[?cycle=|since=&until=][&format=md]   the DPIA prefilled (Enterprise)
//	GET  /api/dpdp/audit-pack[?cycle=|since=&until=]         a signed audit pack, to download (Enterprise)
//	POST /api/dpdp/audit-pack/verify            the pack as the body: whether it is intact (free)
//	POST /api/dpdp/audit-packs/{hash}/given     {to}: closes the pack's cycle (Enterprise)
//	GET  /api/dpdp/transfers                    every place FoxByte sends data (free)
//	PUT  /api/dpdp/transfers/places/{place}     {country, reason}; country "" clears it (Enterprise)
//	PUT  /api/dpdp/transfers/restricted         {countries, reference} (Enterprise)
//	PUT  /api/dpdp/india-only                   {table, reason, off} (Enterprise)
func registerSDF(mux *http.ServeMux, store *auth.Store) {
	admin := func(w http.ResponseWriter, r *http.Request) (string, bool) {
		if !isAdmin(r) {
			writeErr(w, 403, fmt.Errorf("the SDF documents and the transfers map are for admins"))
			return "", false
		}
		u, _ := auth.UserFrom(r.Context())
		return u.Email, true
	}
	fail := func(w http.ResponseWriter, err error) {
		switch {
		case errors.Is(err, branch.ErrInvalidRequest), errors.Is(err, branch.ErrNotSDF):
			writeErr(w, 400, err)
		case errors.Is(err, auth.ErrNoSDFPack), errors.Is(err, branch.ErrNoPlace):
			writeErr(w, 404, err)
		case errors.Is(err, branch.ErrNotLicensed), errors.Is(err, sdf.ErrLicence):
			writeErr(w, 403, err)
		default:
			writeErr(w, 500, err)
		}
	}
	period := func(r *http.Request, by string) (sdf.Options, error) {
		q := r.URL.Query()
		o := sdf.Options{Cycle: q.Get("cycle"), By: by}
		for _, f := range []struct {
			name string
			dst  *time.Time
		}{{"since", &o.Since}, {"until", &o.Until}} {
			v := strings.TrimSpace(q.Get(f.name))
			if v == "" {
				continue
			}
			t, err := time.Parse("2006-01-02", v)
			if err != nil {
				if t, err = time.Parse(time.RFC3339, v); err != nil {
					return o, fmt.Errorf("%w: %s is a date, YYYY-MM-DD, not %q", branch.ErrInvalidRequest, f.name, v)
				}
			}
			*f.dst = t
		}
		if o.Cycle != "" && (!o.Since.IsZero() || !o.Until.IsZero()) {
			return o, fmt.Errorf("%w: give a cycle, or since and until, not both", branch.ErrInvalidRequest)
		}
		return o, nil
	}

	mux.HandleFunc("GET /api/dpdp/sdf", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := admin(w, r); !ok {
			return
		}
		v, err := branch.SDFStatusView(store)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, v)
	})
	mux.HandleFunc("PUT /api/dpdp/sdf", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		var b struct {
			Notified  string `json:"notified"`
			Reference string `json:"reference"`
			DPO       string `json:"dpo"`
			Auditor   string `json:"auditor"`
		}
		if err := decode(r, &b); err != nil {
			writeErr(w, 400, err)
			return
		}
		v, err := branch.SetSDF(store, branch.SDFSet{Notified: b.Notified, Reference: b.Reference, DPO: b.DPO, Auditor: b.Auditor}, by)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, v)
	})
	mux.HandleFunc("POST /api/dpdp/sdf/off", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		var b struct {
			Reason string `json:"reason"`
		}
		if err := decode(r, &b); err != nil {
			writeErr(w, 400, err)
			return
		}
		if err := branch.SDFOff(store, b.Reason, by); err != nil {
			fail(w, err)
			return
		}
		v, _ := branch.SDFStatusView(store)
		writeJSON(w, 200, v)
	})
	mux.HandleFunc("GET /api/dpdp/dpia", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		o, err := period(r, by)
		if err != nil {
			fail(w, err)
			return
		}
		d, err := sdf.BuildDPIA(store, o)
		if err != nil {
			fail(w, err)
			return
		}
		risks := 0
		for _, rk := range d.Risks {
			if rk.Count > 0 {
				risks++
			}
		}
		store.Audit(auth.EvSDFDPIA, by, "", remoteIP(r), fmt.Sprintf("DPIA prefilled: %s to %s; %d table(s); %d risk(s) with a count",
			d.Period.Since[:10], d.Period.Until[:10], len(d.Processing.Tables), risks))
		if r.URL.Query().Get("format") == "md" {
			w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="dpia.md"`)
			_ = sdf.WriteDPIAMarkdown(w, d)
			return
		}
		writeJSON(w, 200, d)
	})
	mux.HandleFunc("GET /api/dpdp/audit-pack", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		o, err := period(r, by)
		if err != nil {
			fail(w, err)
			return
		}
		p, err := sdf.BuildPack(store, o)
		if err != nil {
			fail(w, err)
			return
		}
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="audit-pack-%s.json"`, p.Hash[:12]))
		w.Header().Set("X-Pack-Hash", p.Hash)
		writeJSON(w, 200, p.Document)
	})
	mux.HandleFunc("POST /api/dpdp/audit-pack/verify", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := admin(w, r); !ok {
			return
		}
		data, err := io.ReadAll(io.LimitReader(r.Body, 256<<20))
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		pin, _ := ledger.ReadPublicKey(branch.AnchorKeyPath() + ".pub")
		c, err := ledger.VerifyDocument(data, pin)
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		if c.Format != sdf.PackFormat {
			c.OK, c.Problems = false, append(c.Problems, fmt.Sprintf("a %q document, not an audit pack", c.Format))
		}
		writeJSON(w, 200, c)
	})
	mux.HandleFunc("POST /api/dpdp/audit-packs/{hash}/given", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		var b struct {
			To string `json:"to"`
		}
		if err := decode(r, &b); err != nil {
			writeErr(w, 400, err)
			return
		}
		p, err := branch.GiveSDFPack(store, r.PathValue("hash"), b.To, by)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, p)
	})
	mux.HandleFunc("GET /api/dpdp/transfers", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := admin(w, r); !ok {
			return
		}
		writeJSON(w, 200, branch.TransferMapFor(store))
	})
	mux.HandleFunc("PUT /api/dpdp/transfers/places/{place}", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		var b struct {
			Country string `json:"country"`
			Reason  string `json:"reason"`
		}
		if err := decode(r, &b); err != nil {
			writeErr(w, 400, err)
			return
		}
		stopped, err := branch.SetPlaceCountry(store, r.PathValue("place"), b.Country, b.Reason, by)
		if err != nil {
			fail(w, err)
			return
		}
		if stopped == nil {
			stopped = []string{}
		}
		writeJSON(w, 200, map[string]any{"map": branch.TransferMapFor(store), "stopped": stopped})
	})
	mux.HandleFunc("PUT /api/dpdp/transfers/restricted", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		var b struct {
			Countries []string `json:"countries"`
			Reference string   `json:"reference"`
		}
		if err := decode(r, &b); err != nil {
			writeErr(w, 400, err)
			return
		}
		if _, err := branch.SetRestrictedCountries(store, b.Countries, b.Reference, by); err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, branch.TransferMapFor(store))
	})
	mux.HandleFunc("PUT /api/dpdp/india-only", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		var b struct {
			Table  string `json:"table"`
			Reason string `json:"reason"`
			Off    bool   `json:"off"`
		}
		if err := decode(r, &b); err != nil {
			writeErr(w, 400, err)
			return
		}
		stopped, err := branch.MarkIndiaOnly(store, b.Table, b.Reason, by, b.Off)
		if err != nil {
			fail(w, err)
			return
		}
		if stopped == nil {
			stopped = []string{}
		}
		writeJSON(w, 200, map[string]any{"map": branch.TransferMapFor(store), "stopped": stopped})
	})
}
