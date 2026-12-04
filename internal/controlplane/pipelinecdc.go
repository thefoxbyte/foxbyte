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
	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// Change data capture for a saved pipeline (point 2.3). Setting it up writes
// to the source, so the console shows the SQL first: GET says what POST would
// run, and POST runs it only with {"yes": true}. Removing it needs no
// licence, as `fox pipeline cdc teardown` does not.
func registerPipelineCDC(mux *http.ServeMux, store *auth.Store) {
	type view struct {
		Branch      string            `json:"branch"`
		Setup       *auth.CDCSetup    `json:"setup"`
		Status      *branch.CDCStatus `json:"status,omitempty"`
		Plan        *branch.CDCPlan   `json:"plan,omitempty"`
		PlanError   string            `json:"plan_error,omitempty"`
		TeardownSQL []string          `json:"teardown_sql"`
		MaxWAL      int64             `json:"max_retained_wal"`
		MaxIdle     string            `json:"max_idle"`
	}
	// load finds the pipeline, its spec with its source pinned, and refuses a
	// branch or a setup that is someone else's.
	load := func(w http.ResponseWriter, r *http.Request) (u auth.User, target string, spec branch.PipelineSpec, ok bool) {
		u, _ = auth.UserFrom(r.Context())
		pl, found := store.GetPipeline(r.PathValue("id"), u.ID)
		if !found {
			writeErr(w, 404, fmt.Errorf("pipeline not found"))
			return
		}
		if err := json.Unmarshal([]byte(pl.Spec), &spec); err != nil {
			writeErr(w, 400, fmt.Errorf("invalid pipeline spec: %w", err))
			return
		}
		target = pipelineBranch(pl)
		if branch.Exists(target) && !store.PipelineMayReplace(pl.ID, u.ID, target) {
			writeErr(w, 409, fmt.Errorf("a branch named %q already exists and was not made by this pipeline", target))
			return
		}
		if c, err := store.CDC(target); err == nil && c.CreatedBy != u.Email && !isAdmin(r) {
			writeErr(w, 409, fmt.Errorf("change data capture for %q was set up by another account", target))
			return
		}
		return u, target, spec, true
	}
	describe := func(r *http.Request, target string, spec branch.PipelineSpec, plan bool) view {
		v := view{Branch: target, TeardownSQL: branch.TeardownCDCSQL(target)}
		wal, idle, _ := spec.CDCLimits()
		v.MaxWAL, v.MaxIdle = wal, idle.String()
		if st, err := branch.CDCStatusOf(store, target); err == nil {
			v.Setup, v.Status = &st.CDCSetup, &st
		}
		if plan {
			p, err := planFor(r, target, spec)
			if err != nil {
				v.PlanError = err.Error()
			} else {
				v.Plan = &p
			}
		}
		return v
	}
	mux.HandleFunc("GET /api/pipelines/{id}/cdc", func(w http.ResponseWriter, r *http.Request) {
		if !requireFeature(w, edition.Pipelines) {
			return
		}
		_, target, spec, ok := load(w, r)
		if !ok {
			return
		}
		writeJSON(w, 200, describe(r, target, spec, len(spec.CDCTables()) > 0))
	})
	mux.HandleFunc("POST /api/pipelines/{id}/cdc", func(w http.ResponseWriter, r *http.Request) {
		if !requireFeature(w, edition.Pipelines) {
			return
		}
		var body struct {
			Yes bool `json:"yes"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		u, target, spec, ok := load(w, r)
		if !ok {
			return
		}
		if err := spec.CheckLoadModes(); err != nil {
			writeErr(w, 400, err)
			return
		}
		maxWAL, maxIdle, _ := spec.CDCLimits()
		src, err := cdcSource(r, spec)
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		plan, err := branch.PlanCDC(src, target, spec.CDCTables())
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		if len(plan.Problems) > 0 {
			writeJSON(w, 409, map[string]any{"error": "the source is not ready: " + strings.Join(plan.Problems, "; "), "plan": plan})
			return
		}
		if !body.Yes {
			writeJSON(w, 200, map[string]any{"plan": plan, "applied": false})
			return
		}
		if err := branch.ApplyCDC(src, plan); err != nil {
			writeErr(w, 502, err)
			return
		}
		if err := store.SetCDC(auth.CDCSetup{Branch: target, Slot: plan.Slot, Publication: plan.Publication, Tables: plan.Tables,
			MaxWAL: maxWAL, MaxIdle: maxIdle, CreatedBy: u.Email}, src); err != nil {
			writeErr(w, 500, err)
			return
		}
		store.Audit(auth.EvPipelineCDCSetup, u.Email, target, remoteIP(r),
			fmt.Sprintf("publication and slot %s on the source, for %s", plan.Slot, strings.Join(plan.Tables, ", ")))
		writeJSON(w, 200, map[string]any{"plan": plan, "applied": true})
	})
	mux.HandleFunc("DELETE /api/pipelines/{id}/cdc", func(w http.ResponseWriter, r *http.Request) {
		u, target, _, ok := load(w, r)
		if !ok {
			return
		}
		c, err := store.CDC(target)
		if errors.Is(err, auth.ErrNoCDC) {
			writeErr(w, 404, err)
			return
		}
		src, err := store.CDCSource(target)
		if err == nil {
			err = branch.TeardownCDC(src, target)
		}
		if err != nil && r.URL.Query().Get("forget") != "1" {
			writeErr(w, 502, fmt.Errorf("%v (if the source is gone for good, ?forget=1 removes the setup without reaching it)", err))
			return
		}
		if err := store.DeleteCDC(target); err != nil {
			writeErr(w, 500, err)
			return
		}
		store.Audit(auth.EvPipelineCDCTeardown, u.Email, target, remoteIP(r), fmt.Sprintf("slot and publication %s removed from the source", c.Slot))
		writeJSON(w, 200, map[string]string{"status": "removed"})
	})
}

// cdcSource is the spec's source as a run would reach it: a database address
// only, and for an account that is not an admin, pinned to the address it
// resolved to when checked.
func cdcSource(r *http.Request, spec branch.PipelineSpec) (string, error) {
	if err := checkPipelineSource(spec.Source); err != nil {
		return "", err
	}
	src, _, err := pinImportSource(spec.Source, isAdmin(r))
	return src, err
}

func planFor(r *http.Request, target string, spec branch.PipelineSpec) (branch.CDCPlan, error) {
	if err := spec.CheckLoadModes(); err != nil {
		return branch.CDCPlan{}, err
	}
	src, err := cdcSource(r, spec)
	if err != nil {
		return branch.CDCPlan{}, err
	}
	return branch.PlanCDC(src, target, spec.CDCTables())
}
