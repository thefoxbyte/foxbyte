// SPDX-License-Identifier: AGPL-3.0-or-later

// Package controlplane serves FoxByte's management REST API (JSON only),
// gated by internal/auth. The web UI is a separate app (see web/).
package controlplane

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/thefoxbyte/foxbyte/internal/access"
	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/daemon"
	"github.com/thefoxbyte/foxbyte/internal/edition"
	"github.com/thefoxbyte/foxbyte/internal/httpx"
	"github.com/thefoxbyte/foxbyte/internal/license"
	"github.com/thefoxbyte/foxbyte/internal/tlsutil"
	"github.com/thefoxbyte/foxbyte/web"
)

var nameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)

// checkNewBranchName is the rule for a branch name an account picks.
func checkNewBranchName(name string) error {
	if !nameRe.MatchString(name) {
		return fmt.Errorf("invalid name (use lowercase letters, digits, dashes)")
	}
	return branch.CheckNewName(name)
}

// ruleIDRe matches a Blackbox policy rule id (bb.policy_rules.rule_id).
var ruleIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// openapiSpec is the canonical API description, served at GET /api/openapi.yaml
// so any client generator can consume it.
//
//go:embed openapi.yaml
var openapiSpec []byte

// Serve starts the control-plane REST API on addr (e.g. ":8080").
func Serve(addr string) error {
	store, err := auth.OpenFromEnv()
	if err != nil {
		return err
	}
	// Whoever signs up first on a fresh install gets the admin grant: the engine
	// no longer creates an account of its own to hold it.
	store.OnFirstUser = func(u auth.User) { branch.AdminForFirstAccount(u.Email) }
	// A new account never inherits an admin grant left under its email.
	store.OnLaterUser = func(u auth.User) { branch.ClearStaleAdmin(u.Email) }

	acl = access.New(store)
	// The second factor's policy asks who is an admin (point 15).
	store.IsAdmin = acl.Admin
	store.SetAdmin = setAdminOnMain // groups give admin (point 14.3)
	secLog = store
	// The console's and the API's use of a branch, for the gateway's idle
	// reaper (auth/branchuse.go).
	branch.OnUse = throttledTouch(store)

	// What this engine honours, in the security log. license.Install() has
	// already run in main; this records the decision this process is actually
	// serving under rather than reading the licence a second time. It writes
	// nothing when nothing has changed, so a steady install records one event
	// ever, not one per restart.
	license.Record(store, license.Installed())
	// And whatever it honours from here on: a licence activated from the
	// console, pushed from the host, removed, or lapsing with time is picked
	// up without a restart and recorded when it starts being honoured.
	license.Watch(func(st license.Status) { license.Record(store, st) })

	mux := http.NewServeMux()
	store.MountPublic(mux) // /auth/* (register, login, logout, me, providers, oauth)

	// The API description, public so client generators can fetch it. More
	// specific than the "/api/" auth gate below, so it wins and stays open.
	mux.HandleFunc("GET /api/openapi.yaml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write(openapiSpec)
	})

	registerEditionPublic(mux) // GET /api/edition, public: which edition this engine is
	registerIntake(mux, store) // /api/intake/rights*: an intake key only, outside Authn (review A2)

	api := http.NewServeMux()
	registerAPI(api)
	registerPipelines(api, store)      // /api/pipelines* (ETL)
	registerImpact(api)                // /api/branches/{name}/impact, /api/{ledger,blackbox}/diff
	registerPolicy(api, store)         // /api/branches/{name}/policies* and /admins (Blackbox policy gate)
	registerLedgerV2(api)              // /api/branches/{name}/ledger/{integrity,checkpoint,export,entries,{id}/branch}
	store.MountKeys(api)               // /api/keys (protected via Authn below)
	store.MountMFA(api)                // /api/mfa* (a session's second factor, point 15; Authn below)
	store.MountSSO(api)                // /api/sso/* (sign-in providers, point 14.1; Authn below)
	registerAccounts(api, store)       // /api/account*, /api/users* (admins)
	registerAccessReview(api, store)   // /api/access-review (admins; point 4.8)
	registerCampaigns(api, store)      // /api/access-review/campaigns (admins; point 4.9)
	registerMainWrite(api, store)      // /api/access/main-write* (admins; who may change main, LIVE-1)
	registerApps(api, store)           // /api/apps* (admins; application identity, F1)
	registerAuditLog(api, store)       // /api/audit-log (admins; the databases' audit log, F6)
	registerAuditMarks(api)            // /api/branches/{name}/audit/tables* (F6: marked tables)
	registerAuditRecords(api)          // /api/audit-log/records (admins; F6: the records)
	registerAuditSettings(api)         // /api/audit-log/{mode,retention,purge} (admins; F6 step 5a)
	registerAuditEvidence(api)         // /api/audit-log/evidence (admins, Enterprise; F6 step 6b)
	registerHardening(api)             // /api/hardening (admins; point 3.2)
	registerEncryption(api)            // /api/encryption (admins; B3, read-only)
	registerHardeningFixes(api)        // /api/hardening/{fix,profile} (admins, Enterprise; points 3.3, 3.4)
	registerMasking(api)               // /api/masking (admins; setting it is Enterprise; F5, point 4.6)
	registerRequests(api, store)       // /api/branches/{name}/request, /api/requests*
	registerLicense(api)               // /api/license
	registerHistory(api, store)        // /api/history* (the caller's own query history)
	registerSavedQueries(api, store)   // /api/saved-queries* (the caller's own)
	registerTracking(api)              // /api/branches/{name}/tracking* (points 5, 6)
	registerSessions(api)              // /api/branches/{name}/{sessions*,maintenance} (point 12.5)
	registerPersonalData(api)          // /api/branches/{name}/personal-data* (point 4)
	registerPersonalDataReview(api)    // /api/branches/{name}/personal-data/findings/* (point 4.6)
	registerPersonalDataInventory(api) // /api/branches/{name}/personal-data/{unclassified,columns/*} (point 4.7)
	registerAadhaarExposure(api)       // /api/branches/{name}/personal-data/aadhaar* (point 4.5)
	registerDPDP(api)                  // /api/branches/{name}/dpdp/* (the DPDP inventory; setting it is Enterprise; point 11.1)
	registerErasure(api, store)        // /api/dpdp/erasures* (erasure requests, admins; making and applying are Enterprise; F4)
	registerPrivacy(api, store)        // /api/privacy*, /api/branches/{name}/privacy/* (the laws, the GDPR record, access; point 16)
	registerBreaches(api, store)       // /api/privacy/breaches*, /api/privacy/security (the breach register; point 16.5)
	registerRights(api, store)         // /api/privacy/rights*, /api/privacy/intake-keys* (the rights-request register, admins; review A2)
	registerConsent(api, store)        // /api/privacy/consent/* (a consent's withdrawal and its proof, admins; review A3)
	registerRetention(api, store)      // /api/dpdp/retention* (retention acted on, admins; acting is Enterprise; point 11.3)
	registerSafeguards(api, store)     // /api/dpdp/evidence, /api/dpdp/declarations (Rule 6 safeguards evidence, admins; Enterprise; point 11.4)
	registerSDF(api, store)            // /api/dpdp/sdf, dpia, audit-pack*, transfers*, india-only (an SDF's documents and where data goes, admins; review A4)
	registerVault(api)                 // /api/vault* (admins; Enterprise; point 13)
	registerVaultBackup(api)           // /api/vault/backups (admins; Enterprise; review B1)
	registerVaultMigrate(api)          // /api/branches/{name}/personal-data/aadhaar/migrat*, /api/vault/orphans* (point 13.3)
	registerEditionSwitch(api, store)  // /api/edition/switch (the Upgrade modal's Install button)
	// The paid edition's routes. Compiled out of the Standard build entirely,
	// where this call does nothing (internal/controlplane/enterprise_off.go).
	mountEnterprise(api, mux, store, acl)
	// versionAlias first: /api/v1/… is rewritten to /api/… before authorization or
	// the Blackbox alias look at the path, so every route is reachable both ways
	// without a second copy of it (audit v2 G35).
	mux.Handle("/api/", versionAlias(store.Authn(checkBranchName(authorize(blackboxAlias(api)))))) // …/blackbox… also reaches …/ledger… routes

	// Blackbox 2.0: anchor new ledger entries outside the database on a schedule.
	branch.StartCheckpointer()
	// And what the event triggers did not record: changes made with them
	// stopped, and roles, memberships, databases and settings, which they never
	// see. Free in every edition.
	branch.StartCatalogScanner()
	// Each running branch's newest Blackbox entry, recorded outside the
	// database every minute, so entries removed from the end are found: the
	// chain alone cannot see that (review B2). Free in every edition.
	branch.StartBlackboxHeads()
	// The audit log's raw lines into its hash-chained store (F6), every
	// minute, and the raw files away once they are two days old.
	branch.StartAuditCollector()
	// And its heartbeat: every audited database writes a line of the engine's
	// every five minutes, so a log that stops arriving is noticed (step 4).
	branch.StartAuditHeartbeat()
	// Base backups on a schedule, pruned to a retention (audit v2 G19).
	branch.StartBackupScheduler()
	// The vault database's archive copied to the bucket every minute, and its
	// base backups on the same schedule (review B1). Nothing without a vault.
	branch.StartVaultBackups()
	// Retention acted on (point 11.3): a run a day while it is on.
	branch.StartRetentionScheduler(store)
	startSSOSweep(store)    // the directory's hourly sweep for leavers (point 14.4)
	startBreachSweep(store) // the breach clocks' warnings (point 16.5)
	startRightsSweep(store) // the rights requests' warnings (review A2)
	// Change data capture's slots dropped once they keep too much of a
	// source's WAL (point 2.3). In every edition: a lapsed licence must not
	// leave a slot filling someone's disk.
	branch.StartCDCSweep(store)
	// And proof that they restore: a backup nothing has ever restored is a hope,
	// not a backup.
	branch.StartRestoreVerifier()
	branch.StartVaultRestoreVerifier(secLog) // review B1: the vault's restore, rehearsed with its keys
	// Accounts and keys reach the other machine (HA plan phase 2), so a
	// failover does not leave nobody able to sign in. One process per node does
	// this and this is it: the gateway and the agent API hold the same store,
	// and three writers carrying the same document would be three chances to
	// carry it wrongly.
	branch.StartStateSync(store)

	// Security headers on every response; the console's page adds its own
	// Content-Security-Policy (serveUI), so the guide's PDF and the API's JSON
	// are not held to a policy written for an app.
	// …and a change a browser sends from another site is refused (cross-site
	// request forgery; matters most when FOX_WEB_ORIGIN makes the cookie
	// SameSite=None).
	// And each request has its own read and write deadlines (deadlines.go): a
	// body that trickles in, or a reader that stops reading, is cut off rather
	// than held for ever.
	handler := httpx.Deadlines(routeBudgets())(httpx.SecurityHeaders("")(httpx.CORS(store.WebOrigin())(httpx.RefuseCrossSite(store.WebOrigin())(
		logging(httpx.LimitBodies(httpx.MaxBody, isUpload)(mux))))))

	// TLS when a certificate is available (self-signed on first run, or a real
	// one via FOX_TLS_CERT/KEY), so API keys and session tokens are never
	// sent in cleartext. Without one, only a loopback listener may fall back to
	// plain HTTP: on any other address that would put passwords, session
	// cookies and API keys on the network in the clear.
	scheme := "https"
	cert, key, tlsErr := tlsutil.EnsureCert()
	if tlsErr != nil {
		if !httpx.IsLoopback(addr) {
			return fmt.Errorf("refusing to serve %s without TLS (%v) — fix the certificate (FOX_TLS_CERT/FOX_TLS_KEY) or listen on 127.0.0.1", addr, tlsErr)
		}
		scheme = "http"
		log.Printf("control-plane TLS disabled (%v) — serving plain HTTP on loopback only", tlsErr)
	}

	if ui := web.FS(); ui != nil {
		serveUI(mux, ui)
		log.Printf("web UI served at %s://localhost%s/", scheme, addr)
	}

	log.Printf("control-plane API on %s://localhost%s (auth on; UI origin %s)", scheme, addr, store.WebOrigin())
	srv := httpx.Server(addr, handler)
	if tlsErr != nil {
		return srv.ListenAndServe()
	}
	return srv.ListenAndServeTLS(cert, key)
}

// checkBranchName refuses a request whose /api/branches/{name} segment is not a
// name the engine accepts, before any handler sees it. The segment is read
// escaped and then decoded, so "x%2F..%2Fmain" is one segment that decodes to
// a path, and is refused as one. The engine checks again (branch.ValidName);
// this makes the answer a 400 that says why.
func checkBranchName(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rest, ok := strings.CutPrefix(r.URL.EscapedPath(), "/api/branches/"); ok {
			seg, _, _ := strings.Cut(rest, "/")
			name, err := url.PathUnescape(seg)
			if seg != "" && (err != nil || !branch.ValidName(name)) {
				writeErr(w, 400, fmt.Errorf("invalid branch name %q", name))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// backupHealth caches the backup judgement for a minute: reading it lists the
// backups from a container, and the dashboard polls /api/status.
var backupHealth struct {
	sync.Mutex
	at time.Time
	h  branch.BackupHealth
}

func cachedBackupHealth() branch.BackupHealth {
	backupHealth.Lock()
	defer backupHealth.Unlock()
	if time.Since(backupHealth.at) > time.Minute {
		// Listing can start a container, so it gets more than a probe; still
		// seconds, because this is answering a page. "Could not tell" is a
		// verdict the dashboard already knows how to show.
		backupHealth.h, backupHealth.at = branch.CurrentBackupHealthProbe(30*time.Second), time.Now()
	}
	return backupHealth.h
}

// The console's polling reads these rather than walking the branches itself
// (branch/snapshot.go): variables so a test can count what is behind them.
var (
	listBranches    = branch.BranchesSnapshot
	listReplicating = branch.ReplicatingSnapshot
)

// statusFacts is the engine's part of /api/status, the same for every caller.
type statusFacts struct {
	branches []branch.BranchInfo
	ha       branch.HAState
	backup   branch.BackupHealth
	storage  branch.Storage
}

var statusSnapshot = branch.NewSnapshot(branch.SnapshotTTL, branch.SnapshotWait, readStatusFacts)

func readStatusFacts() (statusFacts, error) {
	bs, err := listBranches()
	if err != nil {
		return statusFacts{}, err
	}
	return statusFacts{branches: bs, ha: branch.HAInfoProbe(), backup: cachedBackupHealth(), storage: branch.StorageInfo()}, nil
}

// isUpload is the one route whose body is a file rather than JSON; it has its
// own, larger cap (maxUpload).
func isUpload(r *http.Request) bool { return apiPath(r) == "/api/import/file" }

// maxUpload caps a file import's upload: FOX_MAX_UPLOAD_MB, 4096 MiB by
// default. The part of an upload that does not fit in memory is written to a
// temporary file, so without a cap one request could fill the disk.
func maxUpload() int64 {
	if n, err := strconv.ParseInt(strings.TrimSpace(brand.Getenv("MAX_UPLOAD_MB")), 10, 64); err == nil && n > 0 {
		return n << 20
	}
	return 4096 << 20
}

func registerAPI(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		st, err := statusSnapshot.Get()
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		var nBranch, nAgent int
		mainReady := false
		for _, b := range st.branches {
			switch {
			case b.Primary:
				mainReady = b.State == "running"
			case b.Agent:
				nAgent++
			default:
				nBranch++
			}
		}
		writeJSON(w, 200, map[string]any{
			"mainReady": mainReady,
			"branches":  nBranch,
			"agents":    nAgent,
			// Which edition this engine is, and which paid features are actually
			// usable right now. The console shows a locked feature rather than
			// hiding it, so it needs both: a Standard build reports no features,
			// and so does an Enterprise build with no licence.
			"edition":  edition.Name(),
			"features": featureNames(),
			"ha":       st.ha,
			"backup":   st.backup,
			"storage":  st.storage,
			"servers": map[string]bool{
				"gateway": daemon.Alive("gateway"),
				"api":     daemon.Alive("api"),
			},
		})
	})

	mux.HandleFunc("GET /api/branches", func(w http.ResponseWriter, r *http.Request) {
		bs, err := listBranches()
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		// Only the branches the caller may reach: main, their own, and — for
		// an admin — all of them. Here, per request, and never in the shared
		// list above, which is the same for everybody.
		u, _ := auth.UserFrom(r.Context())
		visible := []branch.BranchInfo{}
		for _, b := range bs {
			if acl.Can(u, b.Name, access.Use) {
				visible = append(visible, b)
			}
		}
		// The unmasked-personal-data badge is per caller too: whether a
		// column is masked depends on who reads it.
		writeJSON(w, 200, withPersonalData(visible, u.Email))
	})

	mux.HandleFunc("POST /api/branches", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Name   string `json:"name"`
			From   string `json:"from"`   // the branch to copy; default main
			Masked bool   `json:"masked"` // a masked branch (masking step 5): made in the background
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if err := checkNewBranchName(body.Name); err != nil {
			writeErr(w, 400, err)
			return
		}
		if body.From != "" && !nameRe.MatchString(body.From) {
			writeErr(w, 400, fmt.Errorf("invalid from: %q is not a branch name", body.From))
			return
		}
		// Copying a branch reads all of it, so it needs the right to use it.
		if u, _ := auth.UserFrom(r.Context()); !acl.Can(u, body.From, access.Use) {
			writeErr(w, 404, fmt.Errorf("%w: %q", branch.ErrParentNotFound, body.From))
			return
		}
		if !allowCreate(w, r) {
			return
		}
		if body.Masked {
			createMaskedBranch(w, r, body.Name, body.From)
			return
		}
		if err := branch.Create(body.Name, body.From); err != nil {
			code := 409
			if errors.Is(err, branch.ErrParentNotFound) {
				code = 404
			}
			writeErr(w, code, err)
			return
		}
		if err := own(r, body.Name); err != nil {
			writeErr(w, 500, err)
			return
		}
		from := body.From
		if from == "" {
			from = "main"
		}
		res := map[string]any{"name": body.Name, "from": from, "status": "created"}
		// A copy holds what its source holds: say so when its confirmed
		// personal data reaches whoever uses it as real values. Never a
		// refusal; masking is opt-in (PRIV-1).
		u, _ := auth.UserFrom(r.Context())
		if ws := branch.PersonalDataWarnings(body.Name, u.Email, "people and agents using it", u.Email); len(ws) > 0 {
			res["warnings"] = ws
		}
		writeJSON(w, 201, res)
	})

	mux.HandleFunc("DELETE /api/branches/{name}", func(w http.ResponseWriter, r *http.Request) {
		// The console's pooled sessions first: they would hold the branch open.
		closeConsolePools(r.PathValue("name"))
		if err := branch.Delete(r.PathValue("name")); err != nil {
			// Branches made from it: refused, nothing removed (F31).
			if errors.Is(err, branch.ErrHasChildren) {
				writeErr(w, http.StatusConflict, err)
				return
			}
			writeErr(w, 500, err)
			return
		}
		acl.Forget(r.PathValue("name"))
		writeJSON(w, 200, map[string]string{"status": "deleted"})
	})

	mux.HandleFunc("POST /api/branches/{name}/suspend", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if name == "main" {
			writeErr(w, 400, fmt.Errorf("refusing to suspend the primary 'main'"))
			return
		}
		// And its pooled console sessions, which would otherwise count as a
		// client using it.
		closeConsolePools(name)
		if err := branch.Suspend(name); err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, 200, map[string]string{"status": "suspended"})
	})

	mux.HandleFunc("POST /api/branches/{name}/resume", func(w http.ResponseWriter, r *http.Request) {
		if err := branch.Wake(r.PathValue("name")); err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, 200, map[string]string{"status": "resumed"})
	})

	// The whole result of one statement, streamed as a file (point 1.3).
	mux.HandleFunc("POST /api/branches/{name}/export", exportSlots.Wrap(handleExport))

	// The object browser (point 12.1): what the branch holds, and each
	// object's CREATE script.
	mux.HandleFunc("GET /api/branches/{name}/schema", handleCatalog)
	mux.HandleFunc("GET /api/branches/{name}/schema/{kind}/{oid}", handleCatalogObject)

	// The data grid's saves (point 12.2): rows added, changed and deleted on
	// screen, applied together as the signed-in user.
	mux.HandleFunc("POST /api/branches/{name}/rows", handleRowEdits)

	// Run SQL against a branch (powers the web SQL console).
	mux.HandleFunc("POST /api/branches/{name}/query", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		var body struct {
			SQL string `json:"sql"`
			// AllowDestructive applies SET bb.allow_destructive=on to this one
			// query. The guardrail still decides whether it counts.
			AllowDestructive bool `json:"allow_destructive"`
			// AllowRules applies SET bb.policy_allow to this one query: the
			// per-rule override for a Blackbox policy block (BBX01), which
			// allow_destructive does not cover. Also honoured only for admins.
			AllowRules []string `json:"allow_rules"`
			// History false keeps this query out of the caller's history
			// (point 8.1): the console's own reads of a table, which nobody
			// typed. Anything else is kept, so the SDKs record without asking.
			History *bool `json:"history"`
			// ActFor is an application identity token (F1): the query runs
			// in one transaction acting for the user it names, recorded so
			// in the Blackbox and row tracking. Never kept anywhere.
			ActFor string `json:"act_for"`
			// ActForRequired refuses the query, with nothing run, when the
			// token is not taken, whatever the application registered: for
			// a caller that would rather fail than record a change for
			// nobody (the SDKs' withActor).
			ActForRequired bool `json:"act_for_required"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if strings.TrimSpace(body.SQL) == "" {
			writeErr(w, 400, fmt.Errorf("sql is required"))
			return
		}
		addr, err := branch.EnsureRunning(name)
		if err != nil {
			writeErr(w, 404, err)
			return
		}
		u, _ := auth.UserFrom(r.Context())
		for _, id := range body.AllowRules {
			if !ruleIDRe.MatchString(id) {
				writeErr(w, 400, fmt.Errorf("allow_rules: %q is not a rule id", id))
				return
			}
		}
		start := time.Now()
		res := runQuery(addr, body.SQL, queryAs{Branch: name, Actor: u.Email, AllowDestructive: body.AllowDestructive,
			AllowRules: body.AllowRules, ActFor: body.ActFor, ActForRequired: body.ActForRequired})
		if body.History == nil || *body.History {
			rows, errText := queryOutcome(res)
			recordQuery(auth.HistoryEntry{Actor: u.Email, Branch: name, Source: auth.RequestSource(r), SQL: body.SQL,
				At: start.UnixMilli(), DurationMS: time.Since(start).Milliseconds(), Rows: rows, OK: errText == "", Error: errText})
		}
		writeJSON(w, 200, res)
	})

	// Migration: import a source database into a new instance from a connection
	// string. The web wizard accepts a URL source (no arbitrary server file paths
	// from a browser); file imports (.sql/.csv/.json) go through /api/import/file.
	mux.HandleFunc("POST /api/import", importSlots.Wrap(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Source     string `json:"source"`
			Target     string `json:"target"`
			Continuous bool   `json:"continuous"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		body.Source = strings.TrimSpace(body.Source)
		// Before the stream opens, so a refusal is a plain 429 or 403.
		if !allowCreate(w, r) {
			return
		}
		send, p, ok := newSSE(w)
		if !ok {
			writeErr(w, 500, fmt.Errorf("streaming is not supported by this server"))
			return
		}
		if !isConnString(body.Source) {
			send("error", map[string]string{"message": "web import needs a connection string (postgres://, mysql://, mariadb://, mongodb://); use the file panel for .sql/.csv/.json"})
			return
		}
		// Checked, and for anyone but an admin held to the addresses it was
		// checked at (pinImportSource).
		src, pins, perr := pinImportSource(body.Source, isAdmin(r))
		if perr != nil {
			send("error", map[string]string{"message": perr.Error()})
			return
		}
		as, aok := importAs(r)
		if !aok {
			send("error", map[string]string{"message": errNoImportAccount.Error()})
			return
		}
		as.Pins = pins
		status, target, err := "imported", "", error(nil)
		if body.Continuous {
			status = "replicating"
			target, err = branch.ImportContinuousToAs(p, src, strings.TrimSpace(body.Target), as)
		} else {
			target, err = branch.ImportToAs(p, src, strings.TrimSpace(body.Target), as)
		}
		// The new branch is the importer's, even when the load failed part way:
		// what was loaded is theirs to inspect or delete.
		if oerr := own(r, target); oerr != nil && err == nil {
			err = oerr
		}
		if err != nil {
			send("error", map[string]string{"message": err.Error()})
			return
		}
		send("done", map[string]any{"status": status, "target": target, "tables": branch.TableCount(target)})
	}))

	// Base backups in object storage: what a point-in-time restore can start
	// from. Read-only -- a restore itself is `fox restore --to`, which needs a
	// port on the host and leaves a disposable container behind.
	mux.HandleFunc("GET /api/backups", func(w http.ResponseWriter, r *http.Request) {
		list, err := branch.Backups()
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, 200, list)
	})

	// Continuous imports (logical replication into a branch): where each stands,
	// and the cutover that turns one into a standalone branch.
	mux.HandleFunc("GET /api/replication", func(w http.ResponseWriter, r *http.Request) {
		list, err := listReplicating()
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		u, _ := auth.UserFrom(r.Context())
		visible := []branch.Replication{}
		for _, rep := range list {
			if acl.Can(u, rep.Branch, access.Use) {
				visible = append(visible, rep)
			}
		}
		writeJSON(w, 200, visible)
	})
	mux.HandleFunc("GET /api/branches/{name}/replication", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if _, err := branch.EnsureRunning(name); err != nil {
			writeErr(w, 404, err)
			return
		}
		rep, err := branch.ReplicationStatus(name)
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, 200, rep)
	})
	mux.HandleFunc("POST /api/branches/{name}/replication/cutover", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		if _, err := branch.EnsureRunning(name); err != nil {
			writeErr(w, 404, err)
			return
		}
		// ?force=1 cuts over even before the copy has caught up (F33).
		force := r.URL.Query().Get("force") == "1" || r.URL.Query().Get("force") == "true"
		tables, err := branch.CutoverReplicationForce(name, force)
		if err != nil {
			code := 500
			if errors.Is(err, branch.ErrNotReplicating) || errors.Is(err, branch.ErrCutoverNotReady) {
				code = 409
			}
			writeErr(w, code, err)
			return
		}
		writeJSON(w, 200, map[string]any{"branch": name, "status": "standalone", "tables": tables})
	})

	// Migration via file upload: a .sql/.csv/.json file streamed from the browser
	// into a new instance (kind inferred from the filename). Progress streams as SSE.
	mux.HandleFunc("POST /api/import/file", importSlots.Wrap(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxUpload())
		// Before the upload is read or the stream opens.
		if !allowCreate(w, r) {
			return
		}
		file, hdr, ferr := r.FormFile("file")
		send, p, ok := newSSE(w)
		if !ok {
			writeErr(w, 500, fmt.Errorf("streaming is not supported by this server"))
			return
		}
		if ferr != nil {
			send("error", map[string]string{"message": "a file is required"})
			return
		}
		defer file.Close()
		kind, err := branch.ParseKind(filepath.Ext(hdr.Filename))
		if err != nil {
			send("error", map[string]string{"message": err.Error()})
			return
		}
		as, aok := importAs(r)
		if !aok {
			send("error", map[string]string{"message": errNoImportAccount.Error()})
			return
		}
		target, err := branch.ImportReaderToAs(p, file, kind, hdr.Filename, strings.TrimSpace(r.FormValue("target")), as)
		if oerr := own(r, target); oerr != nil && err == nil {
			err = oerr
		}
		if err != nil {
			send("error", map[string]string{"message": err.Error()})
			return
		}
		send("done", map[string]any{"status": "imported", "target": target, "tables": branch.TableCount(target)})
	}))

	// Blackbox (RECORD layer): the queryable history of DDL changes on a
	// branch, filterable by actor/table/risk/status/kind/time.
	mux.HandleFunc("GET /api/branches/{name}/ledger", func(w http.ResponseWriter, r *http.Request) {
		addr, err := branch.EnsureRunning(r.PathValue("name"))
		if err != nil {
			writeErr(w, 404, err)
			return
		}
		// Who sees which statements' text is readLedger's to decide: a masked
		// account none (design, section 9; step 4), a reader of main their own,
		// whoever manages the branch all of them (ledgerread.go).
		writeJSON(w, 200, readLedger(r, addr, r.PathValue("name"), ledgerSQL(r.URL.Query())))
	})

	// Tamper-evidence: recompute the ledger's hash chain and report whether it
	// is intact (columns: legacy, chained, broken, first_broken).
	mux.HandleFunc("GET /api/branches/{name}/ledger/verify", func(w http.ResponseWriter, r *http.Request) {
		addr, err := branch.EnsureRunning(r.PathValue("name"))
		if err != nil {
			writeErr(w, 404, err)
			return
		}
		writeJSON(w, 200, runQuery(addr, branch.LedgerVerifySQL, queryAs{}))
	})
}

// maskedStatementSQL is what a masked account reads for a Blackbox entry's
// statement.
const maskedStatementSQL = `'(hidden from masked accounts: a statement can hold real values)'::text`

// The console's way out to a branch, variables so a test can stand in for one
// that moved.
var (
	pgConnect    = pgx.ConnectConfig
	sessionRoute = branch.EnsureRunning
)

// connectSession connects, and if the address could not be dialled, forgets it,
// routes the branch again and tries once more. The address may be seconds old
// (branch/statecache.go), and a suspend run by the gateway's idle reaper leaves
// it behind without this process hearing about it. Only for a failure to reach
// the address: a refused password or a full server is an answer from a backend
// that is there.
func connectSession(ctx context.Context, cfg *pgx.ConnConfig, name string) (*pgx.Conn, error) {
	conn, err := pgConnect(ctx, cfg)
	if err == nil || name == "" || !isDialFailure(err) {
		return conn, err
	}
	branch.ForgetBackends()
	addr, rerr := sessionRoute(name)
	if rerr != nil {
		return nil, err
	}
	again, perr := pgx.ParseConfig(fmt.Sprintf("postgres://%s/%s", addr, branch.Database))
	if perr != nil {
		return nil, err
	}
	again.User, again.Password = cfg.User, cfg.Password
	return pgConnect(ctx, again)
}

func isDialFailure(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

func sqlEsc(s string) string { return strings.ReplaceAll(s, "'", "''") }

// ledgerSQL builds a filtered, bounded query over bb.schema_ledger. Filter
// values are single-quote-escaped and only ever appear as string literals.
func ledgerSQL(q url.Values) string {
	where := []string{"true"}
	like := func(col, v string) {
		if v = strings.TrimSpace(v); v != "" {
			where = append(where, fmt.Sprintf("%s ILIKE '%%%s%%'", col, sqlEsc(v)))
		}
	}
	eq := func(col, v string) {
		if v = strings.TrimSpace(v); v != "" {
			where = append(where, fmt.Sprintf("%s = '%s'", col, sqlEsc(v)))
		}
	}
	like("actor", q.Get("actor"))
	like("object_identity", q.Get("table"))
	eq("risk", q.Get("risk"))
	eq("status", q.Get("status"))
	eq("actor_kind", q.Get("kind"))
	if v := strings.TrimSpace(q.Get("since")); v != "" {
		where = append(where, fmt.Sprintf("at >= '%s'", sqlEsc(v)))
	}
	if v := strings.TrimSpace(q.Get("until")); v != "" {
		where = append(where, fmt.Sprintf("at <= '%s'", sqlEsc(v)))
	}
	limit := 200
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 && n <= 2000 {
		limit = n
	}
	offset := 0
	if n, err := strconv.Atoi(q.Get("offset")); err == nil && n > 0 {
		offset = n
	}
	// Extra columns are opt-in (with=session,chain), so the default response keeps
	// exactly the columns clients were built against.
	//
	// with=chain adds the entry's id and the two hashes that chain it to the one
	// before. Without them the console could show that a record existed but not
	// that it was linked, which is the whole claim — and it could not offer to
	// branch from before an entry, because it never knew an entry's id.
	//
	// with=for adds who each change was made for, where an application said so
	// (application identity): app_for, app_state, app_kid, app_note.
	extra, join := "", ""
	for _, w := range strings.Split(q.Get("with"), ",") {
		switch strings.TrimSpace(w) {
		case "session":
			extra += ", session"
		case "chain":
			extra += ", id, prev_hash, row_hash"
		case "for":
			if join == "" {
				cols, j := branch.AppForSQL("bb.schema_ledger", compromisedKeys())
				extra, join = extra+", "+cols, j
			}
		}
	}
	return fmt.Sprintf(`SELECT to_char(at,'YYYY-MM-DD HH24:MI:SS') AS at, actor, actor_kind, tool,
		branch, command_tag, object_identity, statement, status, risk%s
		FROM bb.schema_ledger%s WHERE %s ORDER BY at DESC LIMIT %d OFFSET %d`,
		extra, join, strings.Join(where, " AND "), limit, offset)
}

// compromisedKeys reads the keys reported compromised from the account store,
// for the Blackbox's "for" column. A variable so tests supply their own.
var compromisedKeys = func() []branch.CompromisedKey {
	if secLog == nil {
		return nil
	}
	apps, err := secLog.Apps()
	if err != nil {
		return nil
	}
	return branch.CompromisedKeys(apps)
}

// queryAs says whose session a query runs in.
type queryAs struct {
	// Branch and Actor identify the signed-in user. When set, the query logs in
	// as that user's own role, as the Gateway does, so the guardrail knows who is
	// asking and the Blackbox records the real login. Empty for the engine's own
	// reads, which run as the shared client role.
	Branch, Actor string
	// AllowDestructive applies SET bb.allow_destructive=on to this query's
	// session. It is honoured only for superusers and members of db_admin.
	AllowDestructive bool
	// AllowRules applies SET bb.policy_allow (comma-separated rule ids) to this
	// query's session: the override for policy rules, which allow_destructive
	// does not cover. Also honoured only for superusers and db_admin members.
	AllowRules []string
	// Label names a session with no account of its own, such as `fox sql` run
	// by whoever administers the machine: the Blackbox records it as the
	// actor, and App as the tool. Only when Actor is empty.
	Label, App string
	// ActFor is an application identity token (F1): the query then runs in one
	// transaction that first asserts the user it names, with the token bound
	// as a parameter, never in the SQL text.
	ActFor string
	// ActForRequired: a token not taken refuses the query instead.
	ActForRequired bool
}

// runQuery executes SQL against a branch backend and returns columns/rows (or an
// error message the console can render). Capped at RowCap rows a statement, and
// time-bounded on the server (FOX_CONSOLE_STATEMENT_TIMEOUT) and here, a little
// later, so the server's own message is what normally says a query ran too long.
// The session comes from the console's pool (consolepool.go).
func runQuery(addr, sql string, as queryAs) map[string]any {
	ctx, cancel := context.WithTimeout(context.Background(), consoleStatementTimeout()+5*time.Second)
	defer cancel()

	conn, release, err := acquireSession(ctx, addr, as)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	defer release()
	if as.ActFor != "" {
		return withMainWriteHint(as, runActingFor(ctx, conn, sql, as.ActFor, as.ActForRequired))
	}
	return withMainWriteHint(as, runOn(ctx, conn, sql))
}

// runActingFor runs sql in one transaction that first asserts the application
// actor a token names (bb.act_for, internal/ledger/identity.sql), so every
// change it makes is recorded for that user. The token goes as a bind
// parameter, so it is in neither the SQL text, query history, nor
// pg_stat_statements. The reply says whom it acted for, or why the token was
// not taken; an application registered to refuse an invalid token gets the
// refusal as the query's error, and nothing runs.
func runActingFor(ctx context.Context, conn *pgx.Conn, sql, token string, required bool) map[string]any {
	if _, err := conn.Exec(ctx, "BEGIN"); err != nil {
		return map[string]any{"error": err.Error()}
	}
	var user *string
	var why string
	if err := conn.QueryRow(ctx, "SELECT bb.act_for($1), coalesce(current_setting('bb.app.failure', true), '')", token).Scan(&user, &why); err != nil {
		_, _ = conn.Exec(ctx, "ROLLBACK")
		out := queryErr(err)
		return out
	}
	acting := map[string]any{"user": nil}
	if user != nil {
		acting["user"] = *user
	} else {
		acting["refused"] = why
		if required {
			_, _ = conn.Exec(ctx, "ROLLBACK")
			return map[string]any{"error": "application identity refused: " + why + " (act_for_required: nothing was run)", "act_for": acting}
		}
	}
	out := runOn(ctx, conn, sql)
	if _, failed := out["error"]; failed {
		_, _ = conn.Exec(ctx, "ROLLBACK")
	} else if _, err := conn.Exec(ctx, "COMMIT"); err != nil {
		out = queryErr(err)
	}
	out["act_for"] = acting
	return out
}

// consoleRowCap is the most rows a console result holds.
const consoleRowCap = 1000

// runOn runs sql on an open session: one query through a cursor, so it stops
// at the cap, else one statement through the extended protocol, or a script
// when Postgres refuses that.
func runOn(ctx context.Context, conn *pgx.Conn, sql string) map[string]any {
	if readsRows(sql) {
		if out, ran := runCapped(ctx, conn, sql); ran {
			return out
		}
	}
	return runStreamed(ctx, conn, sql)
}

// capCursor names the cursor runCapped opens. Unlikely to be a name the
// user's own SQL uses, and it only lives for one request either way.
const capCursor = "fox_console_cap"

// runCapped runs a query through a cursor and reads one row past the cap, so
// Postgres stops there instead of working through the rest.
//
// The console shows at most 1,000 rows, but the plain path read the whole
// result off the wire to finish the statement: a 30-million-row SELECT took
// 3.9 s to show 1,000 rows, against 0.4 s for a query that only had 1,000.
// Postgres stops a portal that nobody fetches from, and a cursor is the
// portal the console can name. Cancelling the query at the cap was the other
// way, and it is not used: a cancel aborts the transaction, so a SELECT that
// called a function which writes, or a data-modifying WITH, would lose what
// it did, and in an act_for run the whole transaction would go with it.
//
// Postgres decides what a cursor may hold: only a single SELECT, VALUES or
// TABLE, with no data-modifying WITH. Anything else, a script among them, is
// refused at DECLARE before it runs, and ran is false: the caller runs the
// SQL the way it always has, and nothing has happened twice. A syntax error
// takes that path too, so its position is counted in the user's own text.
//
// DECLARE goes through the extended protocol on purpose. That protocol
// refuses a second command, so the cursor can never wrap the first statement
// of a script and run the rest outside it.
//
// The cursor lives in a transaction: one opened here and committed after the
// fetch, or, when the session is already in one (act_for), a savepoint inside
// it. Either way the session is idle again before it goes back to the pool.
// A failure part way leaves a transaction open or the connection closed, and
// the pool closes such a connection rather than reuse it (consolepool.go).
func runCapped(ctx context.Context, conn *pgx.Conn, sql string) (out map[string]any, ran bool) {
	pc := conn.PgConn()
	// The Sessions page reads pg_stat_activity.query. While this cursor is
	// fetching, that column says FETCH FROM fox_console_cap, which is not the
	// statement the person ran — a pg_sleep tagged so a test can find it never
	// shows up, and neither does anyone else's query. Recorded under the
	// backend's pid for as long as this call holds the connection.
	if pid := int(pc.PID()); pid != 0 {
		noteConsoleQuery(pid, sql)
		defer clearConsoleQuery(pid)
	}
	open, undo, done := "BEGIN", "ROLLBACK", "COMMIT"
	switch pc.TxStatus() {
	case 'I':
	case 'T':
		open = "SAVEPOINT " + capCursor
		undo = "ROLLBACK TO SAVEPOINT " + capCursor + "; RELEASE SAVEPOINT " + capCursor
		done = "RELEASE SAVEPOINT " + capCursor
	default:
		return nil, false // a failed transaction: the plain path reports it
	}
	if _, err := conn.Exec(ctx, open); err != nil {
		return nil, false
	}
	if _, err := pc.ExecParams(ctx, "DECLARE "+capCursor+" NO SCROLL CURSOR FOR "+sql,
		nil, nil, nil, nil).Close(); err != nil {
		// Not a query a cursor can hold, or not one Postgres can parse. Nothing
		// ran; put the session back as it was and let the plain path answer.
		if _, uerr := conn.Exec(ctx, undo); uerr != nil {
			return queryErr(uerr), true
		}
		return nil, false
	}
	fail := func(err error) map[string]any {
		_, _ = conn.Exec(ctx, undo)
		return map[string]any{"error": err.Error()}
	}
	// Described afresh each time rather than cached: the same FETCH text
	// returns different columns for each query it reads.
	rows, err := conn.Query(ctx, fmt.Sprintf("FETCH FORWARD %d FROM %s", consoleRowCap+1, capCursor),
		pgx.QueryExecModeDescribeExec)
	if err != nil {
		return fail(err), true
	}
	cols, got, err := readRows(conn, rows, consoleRowCap+1)
	if err != nil {
		return fail(err), true
	}
	// Closing the cursor is what ends the query on the server, mid-scan if
	// it got that far.
	if _, err := conn.Exec(ctx, "CLOSE "+capCursor); err != nil {
		return fail(err), true
	}
	if _, err := conn.Exec(ctx, done); err != nil {
		return queryErr(err), true
	}
	truncated := len(got) > consoleRowCap
	if truncated {
		got = got[:consoleRowCap]
	}
	tag := fmt.Sprintf("SELECT %d", len(got))
	one := map[string]any{"columns": cols, "rows": got, "command": tag}
	res := map[string]any{"columns": cols, "rows": got, "command": tag}
	if truncated {
		// The count of rows the query would have returned is not known: not
		// knowing it is the point. Said, so nobody takes 1,000 for the total.
		note := fmt.Sprintf("showing the first %d rows: the query was stopped there, so the total is not known. Export the result for every row.", consoleRowCap)
		for _, m := range []map[string]any{one, res} {
			m["truncated"] = true
			m["note"] = note
		}
	}
	one["results"] = []map[string]any{res}
	return one, true
}

// readsRows reports whether sql starts the way a cursor's query can: SELECT,
// VALUES, TABLE or WITH, after any comments and opening brackets. Only a
// first look, to spare every INSERT a refused DECLARE; Postgres makes the
// real decision.
func readsRows(sql string) bool {
	s := sql
	for {
		s = strings.TrimLeft(s, " \t\r\n\f(")
		switch {
		case strings.HasPrefix(s, "--"):
			i := strings.IndexByte(s, '\n')
			if i < 0 {
				return false
			}
			s = s[i+1:]
			continue
		case strings.HasPrefix(s, "/*"):
			// Postgres's block comments nest.
			depth, i := 0, 0
			for i < len(s) {
				if strings.HasPrefix(s[i:], "/*") {
					depth, i = depth+1, i+2
				} else if strings.HasPrefix(s[i:], "*/") {
					depth, i = depth-1, i+2
					if depth == 0 {
						break
					}
				} else {
					i++
				}
			}
			if depth != 0 {
				return false
			}
			s = s[i:]
			continue
		}
		break
	}
	end := strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z')
	})
	if end < 0 {
		end = len(s)
	}
	switch strings.ToLower(s[:end]) {
	case "select", "values", "table", "with":
		return true
	}
	return false
}

// readRows reads up to limit rows as the console renders them.
func readRows(conn *pgx.Conn, rows pgx.Rows, limit int) ([]string, [][]any, error) {
	defer rows.Close()
	fds := rows.FieldDescriptions()
	cols := make([]string, len(fds))
	for i, f := range fds {
		cols[i] = f.Name
	}
	out := [][]any{}
	for rows.Next() {
		if len(out) >= limit {
			break
		}
		vals, err := rows.Values()
		if err != nil {
			return nil, nil, err
		}
		row := make([]any, len(vals))
		for i, v := range vals {
			row[i] = cell(v, fds[i].DataTypeOID, conn.TypeMap())
		}
		out = append(out, row)
	}
	rows.Close()
	return cols, out, rows.Err()
}

// runStreamed is how the console ran every statement before runCapped: one
// statement through the extended protocol, or a script when Postgres refuses
// that. A statement that returns more rows than the cap is still read to its
// end, because stopping it part way would change what it did; it is only
// reached by statements a cursor cannot hold.
func runStreamed(ctx context.Context, conn *pgx.Conn, sql string) map[string]any {
	rows, err := conn.Query(ctx, sql)
	if err != nil {
		// Postgres refuses more than one command in the extended protocol, which
		// is what pgx speaks. That is a protocol limit rather than a rule of
		// ours — the guardrail and the policy gate are triggers, so they fire per
		// statement whichever protocol carried it — and a console that cannot run
		// a script is a console people paste into psql instead. Nothing has run
		// at this point: the refusal happens while parsing, before execution, so
		// sending the same text again is safe.
		if strings.Contains(err.Error(), "cannot insert multiple commands") {
			return runScript(ctx, conn, sql)
		}
		out := queryErr(err)
		if sg := suggestFor(ctx, conn, sql, err); sg != nil {
			out["suggestion"] = sg // "did you mean" (point 9.2)
		}
		return out
	}
	defer rows.Close()

	fds := rows.FieldDescriptions()
	cols := make([]string, len(fds))
	for i, f := range fds {
		cols[i] = f.Name
	}
	out := [][]any{}
	for rows.Next() {
		if len(out) >= consoleRowCap {
			break
		}
		vals, err := rows.Values()
		if err != nil {
			return map[string]any{"error": err.Error()}
		}
		row := make([]any, len(vals))
		for i, v := range vals {
			row[i] = cell(v, fds[i].DataTypeOID, conn.TypeMap())
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return map[string]any{"error": err.Error()}
	}
	one := map[string]any{"columns": cols, "rows": out, "command": rows.CommandTag().String()}
	// `results` is always present, so a caller can read one shape whether the SQL
	// held one statement or ten. The single-statement fields stay beside it
	// exactly as they were: this endpoint is public, the SDKs and the console's
	// own browse mode read them, and a response that changed shape would break
	// every one of them for a feature they did not ask for.
	one["results"] = []map[string]any{{"columns": cols, "rows": out, "command": rows.CommandTag().String()}}
	return one
}

// openSession connects to a branch the way the console does: as the signed-in
// user's own role when there is one (a member of db_client that acts as it),
// else as the shared client role, labelled for the Blackbox, with the session
// settings this run asked for. Shared by a query and an export, so the two log
// in identically.
// ensureUserRole is branch.EnsureUserRole, a variable so the refusal below is
// tested without an engine.
var ensureUserRole = branch.EnsureUserRole

// errNoOwnRole is a console session refused because the signed-in user's own
// role could not be made or reached.
var errNoOwnRole = errors.New("could not log you in as your own role")

func openSession(ctx context.Context, addr string, as queryAs) (*pgx.Conn, error) {
	cfg, err := sessionConfig(addr, as)
	if err != nil {
		return nil, err
	}
	conn, err := connectSession(ctx, cfg, as.Branch)
	if err != nil {
		return nil, err
	}
	if err := prepareSession(ctx, conn, as); err != nil {
		conn.Close(ctx)
		return nil, err
	}
	return conn, nil
}

// sessionConfig is the login a console session uses: the role, and its password.
func sessionConfig(addr string, as queryAs) (*pgx.ConnConfig, error) {
	cfg, err := pgx.ParseConfig(fmt.Sprintf("postgres://%s/%s", addr, branch.Database))
	if err != nil {
		return nil, err
	}
	// Idle pooled connections keep this name, which the reaper does not count
	// (branch.ConsolePoolApp). A query in progress replaces it below.
	if cfg.RuntimeParams == nil {
		cfg.RuntimeParams = map[string]string{}
	}
	cfg.RuntimeParams["application_name"] = branch.ConsolePoolApp
	// The non-superuser client role, so the web console is bound by the same
	// rules as any other client (RLS, and the append-only ledger).
	cfg.User, cfg.Password = branch.ClientRole, branch.ClientRolePassword()
	if err := branch.EnsureAppRole(as.Branch); err != nil {
		log.Printf("console: client role on %s: %v", as.Branch, err)
	}
	if as.Actor != "" && as.Branch != "" {
		// The signed-in user's own role: a member of db_client that acts as
		// db_client, so data access and object ownership are unchanged, but
		// session_user is the user. Every console session used to be db_client,
		// which is never in db_admin — so no one, not even an admin, could
		// override the guardrail from the console.
		//
		// Refused, rather than run as db_client, when that role cannot be
		// had: the shared role would record the change under bb.actor, a
		// setting the user's own SQL can change (G1; F1 design, section 9).
		if err := ensureUserRole(as.Branch, as.Actor); err != nil {
			log.Printf("console: per-user role %q on %s: %v (refused)", as.Actor, as.Branch, err)
			return nil, fmt.Errorf("%w on %q: %v. The console runs SQL only as your own role, so the Blackbox records it under a name your session cannot change; it does not fall back to the shared role", errNoOwnRole, as.Branch, err)
		}
		cfg.User, cfg.Password = as.Actor, branch.UserRolePassword(as.Actor)
	}
	return cfg, nil
}

// prepareSession gives a connected session the settings this run asked for.
// They are session settings, so a pooled connection has them taken off again
// before anyone else is given it (consolepool.go).
func prepareSession(ctx context.Context, conn *pgx.Conn, as queryAs) error {
	// Attribute console DDL in the Blackbox to the signed-in user — our own
	// tool should not be the blind spot. The engine's reads skip this.
	if as.Actor != "" {
		if _, err := conn.Exec(ctx,
			"SELECT set_config('bb.actor',$1,false), set_config('bb.actor_kind','human',false), set_config('application_name','console',false)",
			as.Actor); err != nil {
			return err
		}
	}
	if as.Actor == "" && as.Label != "" {
		if _, err := conn.Exec(ctx, "SELECT set_config('bb.actor',$1,false), set_config('application_name',$2,false)",
			as.Label, as.App); err != nil {
			return err
		}
	}
	// Each console run starts from a clean session, a new one or a pooled one
	// reset, so a SET typed in one run is gone by the next; the override has to
	// travel with the query it is meant for.
	if len(as.AllowRules) > 0 {
		if _, err := conn.Exec(ctx, "SELECT set_config('bb.policy_allow',$1,false)", strings.Join(as.AllowRules, ",")); err != nil {
			return err
		}
	}
	if as.AllowDestructive {
		if _, err := conn.Exec(ctx, "SELECT set_config('bb.allow_destructive','on',false)"); err != nil {
			return err
		}
	}

	return nil
}

// queryErr renders a failed query for the console: the message, and where
// Postgres says the trouble is.
//
// Postgres reports the character offset of a syntax error, and it was being
// thrown away — the console showed `syntax error at or near "FORM"` and left
// someone to find which "FORM" in forty lines of SQL. The offset is 1-based and
// counts characters, not bytes, which is why it is handed over as Postgres gives
// it and turned into a line and column by the thing that has the text.
//
// Detail and hint come too when Postgres offers them. Its hints are often the
// whole answer — "Perhaps you meant to reference the column t.name" — and
// repeating them costs nothing.
func queryErr(err error) map[string]any {
	out := map[string]any{"error": err.Error()}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		if pg.Position > 0 {
			out["position"] = pg.Position
		}
		if pg.Detail != "" {
			out["detail"] = pg.Detail
		}
		if pg.Hint != "" {
			out["hint"] = pg.Hint
		}
	}
	return out
}

// runScript runs SQL holding more than one statement, and returns a result per
// statement.
//
// It speaks the simple protocol (pgconn.Exec) because that is the one that
// accepts several commands. Two things follow, and both are worth knowing:
//
//   - Postgres wraps the whole string in one implicit transaction unless the SQL
//     does its own BEGIN/COMMIT. A script that fails at statement seven leaves
//     nothing behind, which is what someone running a migration wants and is why
//     this is not split up and run statement by statement. Splitting would also
//     need a real SQL parser — semicolons live inside strings and dollar-quoted
//     function bodies, so cutting on them is wrong in a way that silently
//     corrupts.
//   - Values arrive as text, because the simple protocol has no binary form. They
//     are decoded through the same type map the extended path uses, so a uuid,
//     an interval or a bytea reads the same either way.
func runScript(ctx context.Context, conn *pgx.Conn, sql string) map[string]any {
	m := conn.TypeMap()
	rdr := conn.PgConn().Exec(ctx, sql)
	results := []map[string]any{}

	for rdr.NextResult() {
		rr := rdr.ResultReader()
		fds := rr.FieldDescriptions()
		cols := make([]string, len(fds))
		for i, f := range fds {
			cols[i] = f.Name
		}
		out := [][]any{}
		for rr.NextRow() {
			if len(out) >= 1000 {
				continue // drain the rest; stopping early would desynchronise the stream
			}
			raw := rr.Values()
			row := make([]any, len(raw))
			for i, b := range raw {
				row[i] = scriptCell(b, fds[i].DataTypeOID, m)
			}
			out = append(out, row)
		}
		tag, err := rr.Close()
		res := map[string]any{"columns": cols, "rows": out, "command": tag.String()}
		if err != nil {
			for k, v := range queryErr(err) {
				res[k] = v
			}
		}
		results = append(results, res)
	}
	if err := rdr.Close(); err != nil {
		// The statement that failed took the implicit transaction with it, so say
		// so once rather than leaving the reader to infer it from the last result.
		out := queryErr(err)
		out["results"] = results
		out["note"] = "nothing was applied: Postgres runs a multi-statement script in one transaction unless the script opens its own"
		// Asked only now: while the script's results were being read, the
		// connection could not run anything else.
		if sg := suggestFor(ctx, conn, sql, err); sg != nil {
			out["suggestion"] = sg
			for _, r := range results {
				if _, bad := r["error"]; bad {
					r["suggestion"] = sg
				}
			}
		}
		return out
	}
	if len(results) == 0 {
		return map[string]any{"error": "no statements to run"}
	}
	last := results[len(results)-1]
	return map[string]any{
		"columns": last["columns"], "rows": last["rows"], "command": last["command"],
		"results": results,
	}
}

// scriptCell renders one value from the simple protocol, where everything
// arrives as text. Decoding it through the type map rather than handing back the
// string keeps a script's results identical to the same query run on its own.
func scriptCell(b []byte, oid uint32, m *pgtype.Map) any {
	if b == nil {
		return nil
	}
	if t, ok := m.TypeForOID(oid); ok {
		if v, err := t.Codec.DecodeValue(m, oid, pgtype.TextFormatCode, b); err == nil {
			return cell(v, oid, m)
		}
	}
	return string(b)
}

// cell renders one result value for the console.
//
// pgx decodes each column into the Go type that fits it, and for several types
// that is a byte array or a struct with no useful JSON form. A uuid decodes to
// [16]byte, so it used to reach the console as "[195,64,152,78,…]" — 16 numbers
// where the user expects c340984e-87bf-4006-a013-72aca6fc7d77. An interval
// became {"Microseconds":7200000000,"Days":1,…}, an inet carried its quotes,
// and bytea was mangled into whatever its bytes looked like as text. For those,
// Postgres's own text form — what psql would print — is both correct and what
// someone reading a table wants, and pgx can produce it for any type it knows
// (pgText). Values that already render well are left exactly as they were.
func cell(v any, oid uint32, m *pgtype.Map) any {
	// A json or jsonb value is JSON whole: an array in it is not a Postgres
	// array, and its objects are not cells of their own. Rendered element by
	// element, '[{"a": 1}]' reached the console as ["{\"a\":1}"], and an
	// EXPLAIN (FORMAT JSON) plan as a list holding its text (point 12.4).
	if a, ok := v.([]any); ok && (oid == pgtype.JSONOID || oid == pgtype.JSONBOID) {
		return jsonText(a)
	}
	switch t := v.(type) {
	case nil, bool, string, int16, int32, int64, float32, float64:
		return v
	case time.Time:
		return t.Format(time.RFC3339Nano)
	case [16]byte:
		// uuid.
		if s, ok := pgText(m, oid, v); ok {
			return s
		}
		return fmt.Sprintf("%x", t)
	case []byte:
		// bytea, which Postgres writes as \x0102; string(t) would hand the browser
		// raw bytes. Only for a real bytea column: pgx also returns []byte for a
		// type it has no codec for — a custom enum or domain arrives as the bytes
		// of its text form — and hex would make those unreadable.
		if oid == pgtype.ByteaOID {
			if s, ok := pgText(m, oid, v); ok {
				return s
			}
		}
		return string(t)
	case []any:
		// An array column (pgx decodes every array to []any). Its elements can be
		// any of the above — a uuid[] would otherwise be a list of lists of
		// numbers — so each is rendered on its own, by the element's own type.
		elem := elementOID(m, oid)
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = cell(e, elem, m)
		}
		return jsonText(out)
	case map[string]any:
		// jsonb/json objects: real JSON, readable and copy-pasteable.
		return jsonText(v)
	}
	// pgtype's own types that define a JSON form (numeric, point, …) keep it.
	if _, ok := v.(json.Marshaler); ok {
		return jsonText(v)
	}
	// Everything else — interval, time of day, bits, inet, macaddr, the geometric
	// types, ranges, hstore — as Postgres writes it.
	if s, ok := pgText(m, oid, v); ok {
		return s
	}
	return jsonText(v)
}

// pgText asks pgx for Postgres's text representation of a decoded value. It
// fails (ok false) when the type map has no encoder for that OID, in which case
// the caller keeps whatever it did before.
func pgText(m *pgtype.Map, oid uint32, v any) (string, bool) {
	if m == nil || oid == 0 {
		return "", false
	}
	b, err := m.Encode(oid, pgtype.TextFormatCode, v, nil)
	if err != nil || b == nil {
		return "", false
	}
	return string(b), true
}

// elementOID is the element type of an array type, so array members can be
// rendered by their own type. 0 when oid is not a known array type.
func elementOID(m *pgtype.Map, oid uint32) uint32 {
	if m == nil {
		return 0
	}
	t, ok := m.TypeForOID(oid)
	if !ok {
		return 0
	}
	if ac, ok := t.Codec.(*pgtype.ArrayCodec); ok && ac.ElementType != nil {
		return ac.ElementType.OID
	}
	return 0
}

// jsonText renders a value as JSON, falling back to %v (which is what the
// console showed before there was anything better).
func jsonText(v any) any {
	if b, err := json.Marshal(v); err == nil {
		return string(b)
	}
	return fmt.Sprintf("%v", v)
}

// registerPipelines mounts the ETL pipeline CRUD + run endpoints. All are behind
// Authn and scoped to the calling user.
func registerPipelines(mux *http.ServeMux, store *auth.Store) {
	mux.HandleFunc("GET /api/pipelines", func(w http.ResponseWriter, r *http.Request) {
		if !requireFeature(w, edition.Pipelines) {
			return
		}
		u, _ := auth.UserFrom(r.Context())
		ps, err := store.ListPipelines(u.ID)
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, 200, map[string]any{"pipelines": ps})
	})
	mux.HandleFunc("POST /api/pipelines", func(w http.ResponseWriter, r *http.Request) {
		if !requireFeature(w, edition.Pipelines) {
			return
		}
		u, _ := auth.UserFrom(r.Context())
		name, spec, err := decodePipelineBody(r)
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		p, err := store.CreatePipeline(u.ID, name, spec)
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, 200, p)
	})
	mux.HandleFunc("GET /api/pipelines/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !requireFeature(w, edition.Pipelines) {
			return
		}
		u, _ := auth.UserFrom(r.Context())
		p, ok := store.GetPipeline(r.PathValue("id"), u.ID)
		if !ok {
			writeErr(w, 404, fmt.Errorf("pipeline not found"))
			return
		}
		writeJSON(w, 200, p)
	})
	mux.HandleFunc("PUT /api/pipelines/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !requireFeature(w, edition.Pipelines) {
			return
		}
		u, _ := auth.UserFrom(r.Context())
		name, spec, err := decodePipelineBody(r)
		if err != nil {
			writeErr(w, 400, err)
			return
		}
		if err := store.UpdatePipeline(r.PathValue("id"), u.ID, name, spec); err != nil {
			writeErr(w, 404, err)
			return
		}
		writeJSON(w, 200, map[string]string{"status": "updated"})
	})
	mux.HandleFunc("DELETE /api/pipelines/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !requireFeature(w, edition.Pipelines) {
			return
		}
		u, _ := auth.UserFrom(r.Context())
		if err := store.DeletePipeline(r.PathValue("id"), u.ID); err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, 200, map[string]string{"status": "deleted"})
	})
	mux.HandleFunc("GET /api/pipelines/{id}/runs", func(w http.ResponseWriter, r *http.Request) {
		if !requireFeature(w, edition.Pipelines) {
			return
		}
		u, _ := auth.UserFrom(r.Context())
		runs, err := store.ListRuns(r.PathValue("id"), u.ID)
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, 200, map[string]any{"runs": runs})
	})
	// Run a pipeline, streaming its log/progress as SSE (same contract as import).
	mux.HandleFunc("POST /api/pipelines/{id}/run", func(w http.ResponseWriter, r *http.Request) {
		if !requireFeature(w, edition.Pipelines) {
			return
		}
		u, _ := auth.UserFrom(r.Context())
		pl, ok := store.GetPipeline(r.PathValue("id"), u.ID)
		send, _, sok := newSSE(w)
		if !sok {
			writeErr(w, 500, fmt.Errorf("streaming is not supported by this server"))
			return
		}
		if !ok {
			send("error", map[string]string{"message": "pipeline not found"})
			return
		}
		var spec branch.PipelineSpec
		if err := json.Unmarshal([]byte(pl.Spec), &spec); err != nil {
			send("error", map[string]string{"message": "invalid pipeline spec: " + err.Error()})
			return
		}
		target := pipelineBranch(pl)
		// Before anything else: the engine begins by deleting whatever has this
		// name, and a run is recorded as owning its target even when it fails.
		if err := branch.CheckNewName(target); err != nil {
			send("error", map[string]string{"message": fmt.Sprintf("rename the pipeline: %v", err)})
			return
		}
		// A spec saved before sources were checked may still name a file.
		if err := checkPipelineSource(spec.Source); err != nil {
			send("error", map[string]string{"message": err.Error()})
			return
		}
		// A run deletes and re-creates its target, so it may only do that to
		// a branch this pipeline made and this account still owns.
		if branch.Exists(target) && !store.PipelineMayReplace(pl.ID, u.ID, target) {
			send("error", map[string]string{"message": fmt.Sprintf(
				"a branch named %q already exists and was not made by this pipeline — rename the pipeline, or delete that branch first", target)})
			return
		}
		// This run's copy of the spec only: what is stored keeps the address
		// as its owner wrote it, and the next run checks it afresh.
		src, pins, perr := pinImportSource(spec.Source, isAdmin(r))
		if perr != nil {
			send("error", map[string]string{"message": perr.Error()})
			return
		}
		spec.Source = src
		if err := store.ClaimPipelineTarget(pl.ID, target); err != nil {
			send("error", map[string]string{"message": fmt.Sprintf("branch %q: %v", target, err)})
			return
		}
		// Stream the log to the client AND capture it for the run record.
		var logBuf strings.Builder
		p := &branch.Progress{
			Log: writeFunc(func(b []byte) (int, error) {
				logBuf.Write(b)
				for _, line := range strings.Split(string(b), "\n") {
					if line != "" {
						send("log", map[string]string{"line": line})
					}
				}
				return len(b), nil
			}),
			Step: func(done, total int, label string) {
				send("progress", map[string]any{"done": done, "total": total, "label": label})
			},
		}
		as, aok := importAs(r)
		if !aok {
			send("error", map[string]string{"message": errNoImportAccount.Error()})
			return
		}
		as.Pins = pins
		runID, _ := store.StartRun(pl.ID, u.ID)
		// A kept branch (point 2.2) is merged into; ?rebuild=1 makes it again
		// from the whole source, ?compare=1 compares keys with the source's.
		opts := branch.RunOptions{Rebuild: r.URL.Query().Get("rebuild") == "1", CompareKeys: r.URL.Query().Get("compare") == "1"}
		res, err := branch.RunPipelineWith(p, spec, target, as, opts)
		if res.CDC {
			_ = store.CDCRead(target)
		}
		if oerr := own(r, target); oerr != nil && err == nil {
			err = oerr
		}
		if err != nil {
			_ = store.FinishRun(runID, "error", 0, "[]", logBuf.String())
			send("error", map[string]string{"message": err.Error()})
			return
		}
		status := "success"
		if res.Failed {
			status = "failed"
		}
		testsJSON, _ := json.Marshal(res.Tests)
		_ = store.FinishRun(runID, status, res.Tables, string(testsJSON), logBuf.String())
		send("done", map[string]any{
			"status": status, "target": target, "tables": res.Tables,
			"tests": res.Tests, "failed": res.Failed,
			"run": res.Run, "mode": res.Mode, "snapshot": res.Snapshot, "counts": res.Counts, "notes": res.Notes,
		})
	})
	// A kept pipeline branch's history (points 2.2, 2.4): its runs, what each
	// did to each table and model, and the watermarks the next run reads from.
	mux.HandleFunc("GET /api/pipelines/{id}/history", func(w http.ResponseWriter, r *http.Request) {
		if !requireFeature(w, edition.Pipelines) {
			return
		}
		u, _ := auth.UserFrom(r.Context())
		pl, ok := store.GetPipeline(r.PathValue("id"), u.ID)
		if !ok {
			writeErr(w, 404, fmt.Errorf("pipeline not found"))
			return
		}
		target := pipelineBranch(pl)
		if !branch.Exists(target) || !store.PipelineMayReplace(pl.ID, u.ID, target) {
			writeJSON(w, 200, branch.PipelineHistory{Branch: target, Runs: []branch.PipelineRunRecord{}, Watermarks: []branch.PipelineWatermark{}})
			return
		}
		h, err := branch.ReadPipelineHistory(target)
		if err != nil {
			writeErr(w, 500, err)
			return
		}
		writeJSON(w, 200, h)
	})
	// Put a kept pipeline branch back as it was before a run (point 2.2).
	mux.HandleFunc("POST /api/pipelines/{id}/rollback", func(w http.ResponseWriter, r *http.Request) {
		if !requireFeature(w, edition.Pipelines) {
			return
		}
		u, _ := auth.UserFrom(r.Context())
		pl, ok := store.GetPipeline(r.PathValue("id"), u.ID)
		if !ok {
			writeErr(w, 404, fmt.Errorf("pipeline not found"))
			return
		}
		var body struct {
			Run int64 `json:"run"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		target := pipelineBranch(pl)
		if !branch.Exists(target) || !store.PipelineMayReplace(pl.ID, u.ID, target) {
			writeErr(w, 409, fmt.Errorf("the pipeline's branch %q is not there, or not this pipeline's", target))
			return
		}
		res, err := branch.RollbackPipelineRun(target, body.Run)
		switch {
		case errors.Is(err, branch.ErrNoSnapshot):
			writeErr(w, 409, err)
			return
		case errors.Is(err, branch.ErrInvalidRequest):
			writeErr(w, 400, err)
			return
		case err != nil:
			writeErr(w, 500, err)
			return
		}
		detail := fmt.Sprintf("put back as it was before run %d", res.Run)
		if len(res.Anchors) > 0 {
			detail += fmt.Sprintf("; %d anchor(s) set aside in %s", len(res.Anchors), res.KeptIn)
		}
		store.Audit(auth.EvPipelineRolledBack, u.Email, target, remoteIP(r), detail)
		writeJSON(w, 200, res)
	})
	registerPipelineCDC(mux, store)
}

// decodePipelineBody reads a {name, spec} body and validates the spec.
func decodePipelineBody(r *http.Request) (name, spec string, err error) {
	var body struct {
		Name string          `json:"name"`
		Spec json.RawMessage `json:"spec"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	name = strings.TrimSpace(body.Name)
	if name == "" {
		return "", "", fmt.Errorf("a pipeline name is required")
	}
	if len(body.Spec) == 0 {
		return "", "", fmt.Errorf("a pipeline spec is required")
	}
	var ps branch.PipelineSpec
	if err := json.Unmarshal(body.Spec, &ps); err != nil {
		return "", "", fmt.Errorf("invalid spec: %w", err)
	}
	if err := checkPipelineSource(ps.Source); err != nil {
		return "", "", err
	}
	if err := ps.CheckLoadModes(); err != nil {
		return "", "", err
	}
	return name, string(body.Spec), nil
}

// checkPipelineSource accepts a database connection string and nothing else.
// The import engine also reads files, but a path in a pipeline would be read on
// the server, with the engine's permissions — its secrets file included — and
// loaded into a branch the caller can query.
func checkPipelineSource(src string) error {
	src = strings.TrimSpace(src)
	if src == "" {
		return fmt.Errorf("the pipeline spec needs a source connection string")
	}
	if !isConnString(src) {
		return fmt.Errorf("a pipeline source must be a connection string (postgres://, mysql://, mongodb://…); files are imported with the Import page")
	}
	return nil
}

// pipelineBranch derives a stable, connectable instance name for a pipeline's runs.
func pipelineBranch(p auth.Pipeline) string {
	var b strings.Builder
	for _, r := range strings.ToLower(p.Name) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	name := strings.Trim(b.String(), "-")
	if name == "" || name[0] < 'a' || name[0] > 'z' {
		name = "pl-" + p.ID
	}
	if len(name) > 40 {
		name = strings.Trim(name[:40], "-")
	}
	return name
}

// serveUI serves the embedded single-page app on "/" (more specific /api/ and
// /auth/ patterns take precedence). Real assets are served from the build; any
// other path falls back to index.html so client-side routes work on refresh.
func serveUI(mux *http.ServeMux, ui fs.FS) {
	fsrv := http.FileServer(http.FS(ui))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if p != "" {
			if _, err := fs.Stat(ui, p); err == nil {
				fsrv.ServeHTTP(w, r) // a real asset (JS/CSS/favicon/…)
				return
			}
		}
		// An API path that reached here matched no route, so it does not exist
		// on this build — the paid routes are not compiled into a Standard
		// binary at all. Answering with the console's HTML gives every client a
		// 200 that is not JSON, and a client then reports whatever its parser
		// says instead of "no such route": the console turned one into an empty
		// object and crashed reading a field out of it, and the error named a
		// property rather than the missing endpoint.
		//
		// A caller that asked for JSON gets JSON.
		if isAPIPath(r.URL.Path) {
			writeErr(w, 404, fmt.Errorf("no such endpoint on this build: %s %s", r.Method, r.URL.Path))
			return
		}
		b, err := fs.ReadFile(ui, "index.html")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", httpx.ConsolePolicy)
		_, _ = w.Write(b)
	})
}

// realtimeAPIPrefix is the realtime front door's namespace.
//
// Declared here, in the core, because a Standard build must know which paths
// are API paths even though it compiles none of the realtime routes — that is
// exactly the build where this matters. enterprise/realtime owns the public
// constant, and an enterprise-tagged test holds the two equal.
const realtimeAPIPrefix = "/realtime/v1"

// isAPIPath reports whether a path was meant for a machine rather than for the
// console's router.
//
// /api/ and the realtime front door are the two namespaces a client calls. The
// console's own routes — /dashboard, /realtime, /console — are page addresses
// and must keep returning index.html so a reload of a deep link works.
func isAPIPath(p string) bool {
	return strings.HasPrefix(p, "/api/") || strings.HasPrefix(p, realtimeAPIPrefix+"/")
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

// writeFunc adapts a function into an io.Writer.
type writeFunc func([]byte) (int, error)

func (f writeFunc) Write(b []byte) (int, error) { return f(b) }

// newSSE turns w into a Server-Sent Events stream and returns a `send(event,data)`
// emitter plus a branch.Progress that streams the engine's log lines (as `log`
// events) and item-level steps (as `progress` events). ok is false if the server
// can't stream (no http.Flusher).
func newSSE(w http.ResponseWriter) (send func(string, any), p *branch.Progress, ok bool) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		return nil, nil, false
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no") // don't let a proxy buffer the stream
	w.WriteHeader(http.StatusOK)
	// WriteHeader only buffers the status line. A quiet stream — one that has
	// not had a change to send yet — would otherwise hold it until the first
	// event or until the handler returned, and a client that only waited for
	// the status (curl --max-time, the subscriber cap's "a place frees up")
	// saw no response at all.
	flusher.Flush()
	send = func(event string, data any) {
		b, _ := json.Marshal(data)
		// Each event under its own write deadline: a stream may run for hours,
		// but a reader that stops reading is dropped after a minute, and the
		// failed write ends the request's context so the handler stops too.
		_ = httpx.StreamWrite(w, func() error {
			_, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, b)
			return err
		})
	}
	p = &branch.Progress{
		Log: writeFunc(func(b []byte) (int, error) {
			for _, line := range strings.Split(string(b), "\n") {
				if line != "" {
					send("log", map[string]string{"line": line})
				}
			}
			return len(b), nil
		}),
		Step: func(done, total int, label string) {
			send("progress", map[string]any{"done": done, "total": total, "label": label})
		},
	}
	return send, p, true
}

// isConnString reports whether s is a database connection URL the import engine
// understands (as opposed to a file path, which the browser must not send).
func isConnString(s string) bool {
	for _, scheme := range []string{"postgres://", "postgresql://", "mysql://", "mariadb://", "mongodb://", "mongodb+srv://"} {
		if strings.HasPrefix(s, scheme) {
			return true
		}
	}
	return false
}

func logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		if r.URL.Path != "/api/status" && r.URL.Path != "/api/branches" {
			log.Printf("%s %s (%s)", r.Method, r.URL.Path, time.Since(start).Round(time.Millisecond))
		}
	})
}
