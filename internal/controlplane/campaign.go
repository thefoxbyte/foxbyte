// SPDX-License-Identifier: AGPL-3.0-or-later

package controlplane

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/access"
	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// Access review campaigns over HTTP (point 4.9). Admins only.
//
//	GET  /api/access-review/campaigns                       every campaign, without lines
//	POST /api/access-review/campaigns                       {name, days}: start one
//	GET  /api/access-review/campaigns/{id}                  one, with its lines (?format=csv)
//	POST /api/access-review/campaigns/{id}/lines/{n}        {decision, note}: approve or revoke
//	POST /api/access-review/campaigns/{id}/sign             sign it off
//	POST /api/users/{id}/enable                             an account a review disabled, enabled again
//
// Reading what was recorded is free; starting, deciding and signing need
// FoxByte's Enterprise licence (its access-review feature). A revoke and an
// account enabled again ask for a step-up.
func registerCampaigns(mux *http.ServeMux, store *auth.Store) {
	admin := func(w http.ResponseWriter, r *http.Request, what string) (auth.User, bool) {
		if !isAdmin(r) {
			writeErr(w, 403, fmt.Errorf("only an admin may %s", what))
			return auth.User{}, false
		}
		u, _ := auth.UserFrom(r.Context())
		return u, true
	}
	fail := func(w http.ResponseWriter, err error) {
		switch {
		case errors.Is(err, access.ErrReviewNotLicensed):
			writeErr(w, 402, err)
		case errors.Is(err, auth.ErrNoCampaign), errors.Is(err, auth.ErrNoCampaignLine):
			writeErr(w, 404, err)
		case errors.Is(err, access.ErrOwnLine):
			writeErr(w, 403, err)
		case errors.Is(err, access.ErrCampaignClosed), errors.Is(err, access.ErrUndecided):
			writeErr(w, 409, err)
		case errors.Is(err, access.ErrBadReview):
			writeErr(w, 400, err)
		default:
			writeErr(w, 500, err)
		}
	}
	campaignID := func(w http.ResponseWriter, r *http.Request) (int64, bool) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id < 1 {
			writeErr(w, 400, errors.New("id must be a campaign number"))
			return 0, false
		}
		return id, true
	}

	mux.HandleFunc("GET /api/access-review/campaigns", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := admin(w, r, "read the access review campaigns"); !ok {
			return
		}
		cs, err := access.Campaigns(store)
		if err != nil {
			fail(w, err)
			return
		}
		last, due, overdue, _ := access.CampaignDue(store)
		writeJSON(w, 200, map[string]any{"campaigns": cs, "lastSigned": last, "due": due,
			"overdue": len(overdue), "everyDays": int(access.ReviewEvery().Hours() / 24)})
	})
	mux.HandleFunc("POST /api/access-review/campaigns", func(w http.ResponseWriter, r *http.Request) {
		if !requireFeature(w, edition.AccessReview) {
			return
		}
		u, ok := admin(w, r, "start an access review campaign")
		if !ok {
			return
		}
		var b struct {
			Name string `json:"name"`
			Days int    `json:"days"`
		}
		if err := decode(r, &b); err != nil {
			writeErr(w, 400, err)
			return
		}
		if b.Days < 0 || b.Days > 365 {
			writeErr(w, 400, fmt.Errorf("days is 1 to 365, not %d", b.Days))
			return
		}
		v, err := access.StartCampaign(store, b.Name, time.Duration(b.Days)*24*time.Hour, u.Email)
		if err != nil {
			fail(w, err)
			return
		}
		store.Audit(auth.EvCampaignStart, u.Email, "", remoteIP(r),
			fmt.Sprintf("campaign #%d %q: %d line(s), due %s", v.ID, v.Name, len(v.Lines), v.Deadline.Format("2006-01-02")))
		writeJSON(w, 201, v)
	})
	mux.HandleFunc("GET /api/access-review/campaigns/{id}", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := admin(w, r, "read an access review campaign"); !ok {
			return
		}
		id, ok := campaignID(w, r)
		if !ok {
			return
		}
		v, err := access.CampaignOf(store, id)
		if err != nil {
			fail(w, err)
			return
		}
		switch r.URL.Query().Get("format") {
		case "", "json":
			writeJSON(w, 200, v)
		case "csv":
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="access-review-campaign-%d.csv"`, v.ID))
			_ = access.WriteCampaignCSV(w, v)
		default:
			writeErr(w, 400, fmt.Errorf("format is json or csv, not %q", r.URL.Query().Get("format")))
		}
	})
	mux.HandleFunc("POST /api/access-review/campaigns/{id}/lines/{n}", func(w http.ResponseWriter, r *http.Request) {
		if !requireFeature(w, edition.AccessReview) {
			return
		}
		u, ok := admin(w, r, "decide an access review line")
		if !ok {
			return
		}
		id, ok := campaignID(w, r)
		if !ok {
			return
		}
		n, err := strconv.Atoi(r.PathValue("n"))
		if err != nil || n < 1 {
			writeErr(w, 400, errors.New("n must be a line number"))
			return
		}
		var b struct {
			Decision string `json:"decision"`
			Note     string `json:"note"`
		}
		if err := decode(r, &b); err != nil {
			writeErr(w, 400, err)
			return
		}
		b.Decision = strings.ToLower(strings.TrimSpace(b.Decision))
		if b.Decision == "revoke" && !stepUp(w, r) {
			return
		}
		l, err := access.Decide(store, id, n, b.Decision, b.Note, u.Email)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, l)
	})
	mux.HandleFunc("POST /api/access-review/campaigns/{id}/sign", func(w http.ResponseWriter, r *http.Request) {
		if !requireFeature(w, edition.AccessReview) {
			return
		}
		u, ok := admin(w, r, "sign an access review off")
		if !ok {
			return
		}
		id, ok := campaignID(w, r)
		if !ok {
			return
		}
		v, err := access.Sign(store, id, u.Email)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, 200, v)
	})
	// Enabling an account again is free: a licence lapsing must not strand
	// someone a review disabled.
	mux.HandleFunc("POST /api/users/{id}/enable", func(w http.ResponseWriter, r *http.Request) {
		me, ok := admin(w, r, "enable an account")
		if !ok {
			return
		}
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			writeErr(w, 400, errors.New("id must be an account id"))
			return
		}
		email := store.EmailOf(id)
		if email == "" {
			writeErr(w, 404, errors.New("no such account"))
			return
		}
		if !stepUp(w, r) {
			return
		}
		was, err := store.EnableAccount(id)
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		if was {
			store.Audit(auth.EvAccountEnable, me.Email, email, remoteIP(r), "enabled again by an admin")
		}
		writeJSON(w, 200, map[string]any{"enabled": email, "wasDisabled": was})
	})
}
