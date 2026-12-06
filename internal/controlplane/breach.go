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

	"github.com/thefoxbyte/foxbyte/internal/access"
	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/safego"
)

// The breach register and the GDPR's Article 32 view (point 16.5). Admins.
//
//	GET  /api/privacy/breaches                  every breach, with its clocks (open ones first in the console)
//	POST /api/privacy/breaches                  {title, awareAt, nature, places, subjects, records, consequences, measures}
//	GET  /api/privacy/breaches/{id}
//	POST /api/privacy/breaches/{id}             what was done or learnt: {authorityAt, authorityRef, boardAt, boardReportAt,
//	                                            peopleTold, peopleWhy, nature, places, subjects, records, consequences, measures}
//	POST /api/privacy/breaches/{id}/close       {reason}
//	GET  /api/privacy/breaches/{id}/reads[?branch=&from=&to=]   who read or changed its places (the audit log)
//	GET  /api/privacy/breaches/{id}/drafts       the notices each law followed asks for, drafted from the entry; nothing is sent
//	GET  /api/privacy/breach-notify             the warnings' address; PUT {url} answers the key once; DELETE stops them
//	GET  /api/privacy/security                  the GDPR's Article 32 view of the safeguards evidence
func registerBreaches(mux *http.ServeMux, store *auth.Store) {
	admin := func(w http.ResponseWriter, r *http.Request) (string, bool) {
		if !isAdmin(r) {
			writeErr(w, 403, fmt.Errorf("the breach register is for admins"))
			return "", false
		}
		u, _ := auth.UserFrom(r.Context())
		return u.Email, true
	}
	fail := func(w http.ResponseWriter, err error) {
		switch {
		case errors.Is(err, branch.ErrInvalidRequest), errors.Is(err, branch.ErrNotGDPR), errors.Is(err, branch.ErrBreachClosed):
			writeErr(w, 400, err)
		case errors.Is(err, auth.ErrNoBreach):
			writeErr(w, 404, err)
		case errors.Is(err, branch.ErrBreachLicence), errors.Is(err, branch.ErrNotLicensed):
			writeErr(w, 403, err)
		default:
			writeErr(w, 500, err)
		}
	}
	audit := func(r *http.Request, kind, by, detail string) {
		if secLog != nil {
			secLog.Audit(kind, by, "", remoteIP(r), detail)
		}
	}
	id := func(w http.ResponseWriter, r *http.Request) (int64, bool) {
		n, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			writeErr(w, 400, fmt.Errorf("a breach's id is a number"))
			return 0, false
		}
		return n, true
	}
	when := func(s string) (*time.Time, error) {
		if strings.TrimSpace(s) == "" {
			return nil, nil
		}
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("%w: a time is RFC 3339, such as 2026-12-01T09:30:00Z, not %q", branch.ErrInvalidRequest, s)
		}
		return &t, nil
	}
	mux.HandleFunc("GET /api/privacy/breaches", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := admin(w, r); !ok {
			return
		}
		bs, err := branch.Breaches(store)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"breaches": bs, "notify": branch.LoadBreachNotify().URL})
	})
	mux.HandleFunc("POST /api/privacy/breaches", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		var b struct {
			Title, AwareAt, Nature, Consequences, Measures string
			Places                                         []string
			Subjects, Records                              int
		}
		if json.NewDecoder(r.Body).Decode(&b) != nil {
			writeErr(w, 400, fmt.Errorf(`{"title", "awareAt": "RFC 3339", "nature", "places": ["schema.table"], "subjects", "records", "consequences", "measures"}`))
			return
		}
		aware, err := when(b.AwareAt)
		if err != nil {
			fail(w, err)
			return
		}
		o := branch.BreachOpen{Title: b.Title, Nature: b.Nature, Consequences: b.Consequences, Measures: b.Measures, Places: b.Places,
			Subjects: b.Subjects, Records: b.Records}
		if aware != nil {
			o.AwareAt = *aware
		}
		v, err := branch.OpenBreach(store, o, by)
		if err != nil {
			fail(w, err)
			return
		}
		audit(r, auth.EvBreachOpen, by, fmt.Sprintf("#%d %s: aware %s", v.ID, v.Title, v.AwareAt.Format(time.RFC3339)))
		writeJSON(w, 201, v)
	})
	mux.HandleFunc("GET /api/privacy/breaches/{id}", func(w http.ResponseWriter, r *http.Request) {
		n, ok := id(w, r)
		if _, ok2 := admin(w, r); !ok || !ok2 {
			return
		}
		v, err := branch.BreachOf(store, n)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, v)
	})
	mux.HandleFunc("POST /api/privacy/breaches/{id}", func(w http.ResponseWriter, r *http.Request) {
		n, ok := id(w, r)
		by, ok2 := admin(w, r)
		if !ok || !ok2 {
			return
		}
		var b struct {
			AuthorityAt, BoardAt, BoardReportAt                                 *string
			AuthorityRef, PeopleTold, PeopleWhy, Nature, Consequences, Measures *string
			Places                                                              []string
			Subjects, Records                                                   *int
		}
		if json.NewDecoder(r.Body).Decode(&b) != nil {
			writeErr(w, 400, fmt.Errorf("the body is JSON: the fields that change"))
			return
		}
		u := branch.BreachUpdate{AuthorityRef: b.AuthorityRef, PeopleTold: b.PeopleTold, PeopleWhy: b.PeopleWhy, Nature: b.Nature,
			Consequences: b.Consequences, Measures: b.Measures, Places: b.Places, Subjects: b.Subjects, Records: b.Records}
		for _, t := range []struct {
			src *string
			dst **time.Time
		}{{b.AuthorityAt, &u.AuthorityAt}, {b.BoardAt, &u.BoardAt}, {b.BoardReportAt, &u.BoardReportAt}} {
			if t.src == nil {
				continue
			}
			v, err := when(*t.src)
			if err != nil {
				fail(w, err)
				return
			}
			*t.dst = v
		}
		v, changed, err := branch.UpdateBreach(store, n, u)
		if err != nil {
			fail(w, err)
			return
		}
		audit(r, auth.EvBreachEdit, by, fmt.Sprintf("#%d: %s", v.ID, strings.Join(changed, "; ")))
		writeJSON(w, 200, v)
	})
	mux.HandleFunc("POST /api/privacy/breaches/{id}/close", func(w http.ResponseWriter, r *http.Request) {
		n, ok := id(w, r)
		by, ok2 := admin(w, r)
		if !ok || !ok2 {
			return
		}
		var b struct{ Reason string }
		_ = json.NewDecoder(r.Body).Decode(&b)
		v, err := branch.CloseBreach(store, n, b.Reason, by)
		if err != nil {
			fail(w, err)
			return
		}
		audit(r, auth.EvBreachClose, by, fmt.Sprintf("#%d: %s", v.ID, v.ClosedWhy))
		writeJSON(w, 200, v)
	})
	mux.HandleFunc("GET /api/privacy/breaches/{id}/drafts", func(w http.ResponseWriter, r *http.Request) {
		n, ok := id(w, r)
		if _, ok2 := admin(w, r); !ok || !ok2 {
			return
		}
		ds, err := branch.BreachDrafts(store, n)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"drafts": ds})
	})
	mux.HandleFunc("GET /api/privacy/breaches/{id}/reads", func(w http.ResponseWriter, r *http.Request) {
		n, ok := id(w, r)
		if _, ok2 := admin(w, r); !ok || !ok2 {
			return
		}
		q := r.URL.Query()
		from, err := when(q.Get("from"))
		if err != nil {
			fail(w, err)
			return
		}
		to, err := when(q.Get("to"))
		if err != nil {
			fail(w, err)
			return
		}
		var f, t time.Time
		if from != nil {
			f = *from
		}
		if to != nil {
			t = *to
		}
		rs, notes, err := branch.BreachReads(store, n, q.Get("branch"), f, t)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"readers": rs, "notes": notes})
	})
	mux.HandleFunc("GET /api/privacy/breach-notify", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := admin(w, r); !ok {
			return
		}
		writeJSON(w, 200, branch.LoadBreachNotify())
	})
	mux.HandleFunc("PUT /api/privacy/breach-notify", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		var b struct{ URL string }
		_ = json.NewDecoder(r.Body).Decode(&b)
		key, err := branch.SetBreachNotify(b.URL)
		if err != nil {
			fail(w, err)
			return
		}
		audit(r, auth.EvBreachWarn, by, "warnings go to "+strings.TrimSpace(b.URL))
		writeJSON(w, 200, map[string]string{"url": strings.TrimSpace(b.URL), "secret": key})
	})
	mux.HandleFunc("DELETE /api/privacy/breach-notify", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		if err := branch.BreachNotifyOff(); err != nil {
			fail(w, err)
			return
		}
		audit(r, auth.EvBreachWarn, by, "the webhook for warnings stopped")
		writeJSON(w, 200, map[string]bool{"off": true})
	})
	mux.HandleFunc("GET /api/privacy/security", func(w http.ResponseWriter, r *http.Request) {
		by, ok := admin(w, r)
		if !ok {
			return
		}
		ev, err := branch.GDPRSecurityFor(store, branch.SafeguardsOptions{By: by, Access: access.SafeguardAccessOf(store)})
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, ev)
	})
}

// startBreachSweep sends the breach warnings that are due (point 16.5).
func startBreachSweep(store *auth.Store) {
	go func() {
		time.Sleep(time.Minute)
		for {
			safego.Run("breach warnings", func() { _, _ = branch.BreachSweep(store) })
			safego.Run("SDF cycle warnings", func() { _, _ = branch.SDFSweep(store) }) // review A4: by the same webhook
			time.Sleep(breachSweepEvery())
		}
	}()
}

// breachSweepEvery is how often the warnings are looked at: five minutes, or
// FOX_BREACH_SWEEP (the suites use seconds).
func breachSweepEvery() time.Duration {
	if d, err := time.ParseDuration(brand.Getenv("BREACH_SWEEP")); err == nil && d > 0 {
		return d
	}
	return 5 * time.Minute
}
