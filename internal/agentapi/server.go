// SPDX-License-Identifier: AGPL-3.0-or-later

// Package agentapi exposes the Agent Branch API: a small HTTP service that
// gives each AI agent its own instant, isolated database branch. All /agents
// routes require authentication (an API key).
//
//	POST   /agents/{id}/branch   -> create a branch for the agent, return a DSN
//	                                (optional body {task_id, parent_session_id, session_id}
//	                                records Blackbox provenance for the agent's changes)
//	DELETE /agents/{id}/branch   -> tear the agent's branch down
//	GET    /agents               -> list active agent branches
//	GET    /healthz              -> liveness (public)
package agentapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/safego"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/access"
	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/httpx"
	"github.com/thefoxbyte/foxbyte/internal/tlsutil"
)

// agentTTL is how long an agent branch may live before the reaper removes it
// (FOX_AGENT_TTL, e.g. "30m"; unset/0 disables reaping).
func agentTTL() time.Duration {
	if v := brand.Getenv("AGENT_TTL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return 0
}

// reapLoop periodically deletes agent branches past their TTL, so abandoned
// sandboxes don't accumulate and hold pool space.
func reapLoop(ttl time.Duration) {
	interval := ttl / 4
	if interval < time.Minute {
		interval = time.Minute
	}
	if interval > 15*time.Minute {
		interval = 15 * time.Minute
	}
	for {
		time.Sleep(interval)
		// One round in Run: a panic is logged and the next round still comes.
		safego.Run("agent branch reaper", func() {
			if n, err := branch.ReapAgentBranches(ttl); err == nil && n > 0 {
				log.Printf("reaped %d expired agent branch(es)", n)
			}
		})
	}
}

// Serve starts the Agent Branch API on addr (e.g. ":8088").
func Serve(addr string) error {
	store, err := auth.OpenFromEnv()
	if err != nil {
		return err
	}

	if ttl := agentTTL(); ttl > 0 {
		go reapLoop(ttl)
		log.Printf("agent branch TTL enabled: reaping branches older than %s", ttl)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	// An agent's branch belongs to the account that asked for it (audit v2
	// G02): the list shows an account its own agents (an admin, all of them),
	// and only the owner or an admin may delete one.
	acl := access.New(store)
	agents := http.NewServeMux()
	agents.HandleFunc("GET /agents", func(w http.ResponseWriter, r *http.Request) {
		infos, err := branch.ListAgentBranches()
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		u, _ := auth.UserFrom(r.Context())
		visible := []branch.Info{}
		for _, i := range infos {
			if acl.Can(u, i.Branch, access.Use) {
				visible = append(visible, i)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"agents": visible})
	})
	agents.HandleFunc("POST /agents/{id}/branch", createHandler(store, acl))
	agents.HandleFunc("DELETE /agents/{id}/branch", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		u, _ := auth.UserFrom(r.Context())
		lvl := acl.Level(u, "agent-"+id)
		if lvl < access.Manage {
			store.Audit(auth.EvDenied, u.Email, "agent-"+id, r.RemoteAddr, "DELETE agent branch")
		}
		switch {
		case lvl == access.None:
			writeErr(w, http.StatusNotFound, fmt.Errorf("no branch for agent %q", id))
			return
		case lvl < access.Manage:
			writeErr(w, http.StatusForbidden, fmt.Errorf("only the owner of agent %q or an admin may delete it", id))
			return
		}
		if err := branch.DeleteAgentBranch(id); err != nil {
			if errors.Is(err, branch.ErrHasChildren) { // refused, nothing removed (F31)
				writeErr(w, http.StatusConflict, err)
				return
			}
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"agent": id, "status": "deleted"})
	})

	// An agent key is accepted here and nowhere else on HTTP: every branch this
	// API makes is an agent's, so an agent may use it with the key it was given.
	protected := store.AuthnAgents(checkAgentID(agents))
	mux.Handle("/agents", protected)
	mux.Handle("/agents/", protected)

	// The Agent API answers machines only, so nothing it returns may load or be framed.
	// A change a browser sends from another site is refused, as on the control plane.
	// Every route here is an ordinary one, under one read and write deadline
	// (FOX_HTTP_TIMEOUT), so a client that stops reading or sending is cut off.
	t := httpx.RequestTimeout()
	handler := httpx.Deadlines(func(*http.Request) httpx.Budget { return httpx.Budget{Read: t, Write: t} })(
		httpx.SecurityHeaders(httpx.APIPolicy)(httpx.CORS(store.WebOrigin())(httpx.RefuseCrossSite(store.WebOrigin())(
			logging(httpx.LimitBodies(httpx.MaxBody, nil)(mux))))))
	srv := httpx.Server(addr, handler)
	cert, key, tlsErr := tlsutil.EnsureCert()
	if tlsErr != nil {
		// Plain HTTP would send API keys in the clear, so only a listener no
		// other machine can reach may fall back to it.
		if !httpx.IsLoopback(addr) {
			return fmt.Errorf("refusing to serve %s without TLS (%v) — fix the certificate (FOX_TLS_CERT/FOX_TLS_KEY) or listen on 127.0.0.1", addr, tlsErr)
		}
		log.Printf("agent branch API on %s (auth on; TLS disabled, loopback only: %v)", addr, tlsErr)
		return srv.ListenAndServe()
	}
	log.Printf("agent branch API on %s (auth on; TLS)", addr)
	return srv.ListenAndServeTLS(cert, key)
}

// What creating an agent's branch calls, as variables so the handler can be
// tested without Docker.
var (
	createAgentBranch    = branch.CreateAgentBranchFor
	createWithProvenance = branch.CreateAgentBranchWithProvenanceFor
	// agentWarnings is what to tell whoever asked for the branch (PRIV-1): an
	// agent's branch is a copy of main, so it holds main's personal data, and
	// the agent's own role reads it unmasked unless the branch is a masked one.
	agentWarnings = func(name, owner string) []string {
		return branch.PersonalDataWarnings(name, "", "agents using it", owner)
	}
)

// createHandler is POST /agents/{id}/branch.
func createHandler(store *auth.Store, acl *access.Checker) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// The body is optional. Without provenance the request takes exactly the
		// original path and returns the original response, with warnings
		// beside it when there are any.
		var p branch.Provenance
		_ = json.NewDecoder(r.Body).Decode(&p)
		u, _ := auth.UserFrom(r.Context())
		// The account's branch limit and create rate; admins pass.
		if err := branch.AllowBranchCreate(u.ID, acl.Admin(u)); err != nil {
			code := http.StatusForbidden
			if errors.Is(err, branch.ErrCreateRate) {
				code = http.StatusTooManyRequests
			} else if !errors.Is(err, branch.ErrBranchQuota) {
				code = http.StatusInternalServerError
			}
			writeErr(w, code, err)
			return
		}
		if !p.Requested() {
			info, err := createAgentBranch(u.ID, r.PathValue("id"))
			if err != nil {
				writeErr(w, http.StatusConflict, err)
				return
			}
			// A warning, never a refusal: masking is opt-in, and the branch is
			// made either way. The caller is told so it is a choice.
			writeJSON(w, http.StatusCreated, struct {
				branch.Info
				Warnings []string `json:"warnings,omitempty"`
			}{info, agentWarnings(info.Branch, u.Email)})
			return
		}
		// Whom the session is for (application identity, F1): checked here,
		// before anything is made, by bb.act_for's rules. The token is never
		// kept, only the verdict; a failure is recorded as "none" with why,
		// unless the application registered failures to be refused.
		if p.ActFor != "" {
			a := store.CheckAppToken(p.ActFor, u, auth.ViaAgentKey(r.Context()), "agent-"+r.PathValue("id"), time.Now())
			p.ActFor = ""
			if a.Refuse {
				store.Audit(auth.EvDenied, u.Email, "agent-"+r.PathValue("id"), r.RemoteAddr, "agent branch refused: application identity "+a.Note)
				writeErr(w, http.StatusForbidden, fmt.Errorf("application identity refused: %s", strings.TrimPrefix(a.Note, "token refused: ")))
				return
			}
			p.App = &a
		}
		info, s, err := createWithProvenance(u.ID, r.PathValue("id"), p)
		if err != nil {
			code := http.StatusConflict
			if errors.Is(err, branch.ErrInvalidRequest) {
				code = http.StatusBadRequest
			}
			writeErr(w, code, err)
			return
		}
		writeJSON(w, http.StatusCreated, struct {
			branch.Info
			SessionID       string   `json:"session_id"`
			TaskID          string   `json:"task_id,omitempty"`
			ParentSessionID string   `json:"parent_session_id,omitempty"`
			AppFor          *string  `json:"app_for,omitempty"`
			AppState        *string  `json:"app_state,omitempty"`
			AppNote         *string  `json:"app_note,omitempty"`
			Warnings        []string `json:"warnings,omitempty"`
		}{info, s.SessionID, p.TaskID, p.ParentSessionID, s.AppFor, s.AppState, s.AppNote, agentWarnings(info.Branch, u.Email)})
	}
}

// checkAgentID refuses an /agents/{id}/… request whose id would not make a
// branch name the engine accepts. The engine checks again; this answers 400.
func checkAgentID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rest, ok := strings.CutPrefix(r.URL.EscapedPath(), "/agents/"); ok {
			seg, _, _ := strings.Cut(rest, "/")
			id, err := url.PathUnescape(seg)
			if seg != "" && (err != nil || !branch.ValidName("agent-"+id)) {
				writeErr(w, http.StatusBadRequest, fmt.Errorf("invalid agent id %q", id))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

func logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("%s %s (%s)", r.Method, r.URL.Path, time.Since(start).Round(time.Millisecond))
	})
}
