// SPDX-License-Identifier: AGPL-3.0-or-later

// Package proxy is the foxbyte front door: a single PostgreSQL
// wire-protocol endpoint that routes each connection to the right branch based
// on the database name in the client's startup message, then pipes the rest of
// the session through transparently.
package proxy

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/thefoxbyte/foxbyte/internal/brand"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/access"
	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/httpx"
	"github.com/thefoxbyte/foxbyte/internal/tlsutil"
)

// authStore verifies API keys presented as the connection password. When nil
// (FOX_GATEWAY_NOAUTH), the Gateway accepts any client and still mediates
// the backend login — convenient for trusted/local use.
var authStore *auth.Store

// gatewayACL applies the access rule (internal/access) to an account key: it
// opens main, the account's own branches, and — for an admin — any branch.
var gatewayACL *access.Checker

// tlsConfig, when non-nil, lets the Gateway answer SSLRequest with 'S' and wrap
// the client connection in TLS — so clients with sslmode=require connect and the
// API key never crosses the wire in cleartext. Loaded once in Serve.
var tlsConfig *tls.Config

// gatewayNoAuth reports whether the gateway's API-key check is disabled. The
// FOX_GATEWAY_NOAUTH escape hatch is only honored in builds made with
// `-tags insecure`; release builds compile it out (insecureAllowed == false), so
// a full auth bypass can never be flipped on in production by an env var.
func gatewayNoAuth() bool {
	if !insecureAllowed {
		return false
	}
	v := brand.Getenv("GATEWAY_NOAUTH")
	return v == "1" || v == "true"
}

// lastActivity tracks when the proxy last routed a connection to each branch, so
// the reaper can suspend branches that have been idle.
var (
	mu           sync.Mutex
	lastActivity = map[string]time.Time{}
)

func touch(name string) {
	mu.Lock()
	lastActivity[name] = time.Now()
	mu.Unlock()
}

// realDatabase is the actual Postgres database inside every branch. The client's
// requested "database" is the branch NAME (routing key), which we rewrite to
// this before forwarding to the backend.
const realDatabase = branch.Database

// scopeAllows reports whether a key may open target: an unscoped key opens any
// branch, a scoped one only the branch it names.
func scopeAllows(scope, target string) bool { return scope == "" || scope == target }

// noteScopedRefusal records a key that is real but named the wrong branch.
// Other refusals already reach the security log; this one used to return
// 42501 and leave no event.
func noteScopedRefusal(account auth.User, scope, target, ip string) {
	if authStore == nil {
		return
	}
	authStore.GatewayRefused(auth.EvDenied, account.Email, target, ip, "scoped key for "+scope)
}

// realUser is the Postgres role the Gateway logs clients in as — a non-superuser
// role, so client sessions obey RLS/GRANTs and cannot bypass the append-only
// ledger. The API key gates the client; this role bounds what they can do.
const realUser = branch.ClientRole

const (
	codeStartup30 = 196608   // protocol 3.0 StartupMessage
	codeSSL       = 80877103 // SSLRequest
	codeGSS       = 80877104 // GSSENCRequest
	codeCancel    = 80877102 // CancelRequest

	// maxStartupPacket is the longest startup packet accepted, length field
	// included: Postgres's own MAX_STARTUP_PACKET_LENGTH, so no client that
	// works with Postgres is refused here.
	maxStartupPacket = 10000
)

// errHandledCancel signals that readStartup already handled a CancelRequest, so
// handle() should just return without logging or opening a session.
var errHandledCancel = errors.New("cancel request handled")

// cancelTargets maps a backend's key (pid:secret, as the client learned it from
// the backend's BackendKeyData) to the backend address, so a CancelRequest — which
// arrives on a fresh connection carrying only that key — can be forwarded to the
// right branch. Registered when a session starts, removed when it ends.
var (
	cancelMu      sync.Mutex
	cancelTargets = map[string]string{}
)

func cancelKey(pid, secret uint32) string {
	return fmt.Sprintf("%d:%d", pid, secret)
}

func registerCancel(key, addr string) {
	cancelMu.Lock()
	cancelTargets[key] = addr
	cancelMu.Unlock()
}

func deregisterCancel(key string) {
	cancelMu.Lock()
	delete(cancelTargets, key)
	cancelMu.Unlock()
}

// forwardCancel relays a client's CancelRequest to the backend that owns the key.
// body is the CancelRequest packet body: code(4), pid(4), secret(4).
func forwardCancel(body []byte) {
	if len(body) < 12 {
		return
	}
	key := cancelKey(binary.BigEndian.Uint32(body[4:8]), binary.BigEndian.Uint32(body[8:12]))
	cancelMu.Lock()
	addr := cancelTargets[key]
	cancelMu.Unlock()
	if addr == "" {
		return // unknown/expired key
	}
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return
	}
	defer c.Close()
	// A CancelRequest is length(4)=16, code, pid, secret — the same pid/secret.
	pkt := make([]byte, 16)
	binary.BigEndian.PutUint32(pkt[0:], 16)
	binary.BigEndian.PutUint32(pkt[4:], codeCancel)
	copy(pkt[8:], body[4:12])
	_, _ = c.Write(pkt)
}

// relayStartupCaptureKey forwards backend->client messages after authentication
// (ParameterStatus, BackendKeyData, ReadyForQuery), capturing the BackendKeyData
// so a later CancelRequest can be routed, and returns the captured key (or "")
// once ReadyForQuery is seen. After it returns, the session is a raw pipe.
func relayStartupCaptureKey(client, backend net.Conn, addr string) (string, error) {
	var key string
	for {
		typ, body, err := readMsg(backend)
		if err != nil {
			return key, err
		}
		if err := writeMsg(client, typ, body); err != nil {
			return key, err
		}
		switch typ {
		case 'K': // BackendKeyData: pid(4), secret(4)
			if len(body) >= 8 {
				key = cancelKey(binary.BigEndian.Uint32(body[0:4]), binary.BigEndian.Uint32(body[4:8]))
				registerCancel(key, addr)
			}
		case 'Z': // ReadyForQuery — startup complete
			return key, nil
		case 'E': // ErrorResponse during startup
			return key, fmt.Errorf("backend error during startup")
		}
	}
}

// Serve listens on addr (e.g. ":6432") and proxies Postgres connections,
// auto-resuming suspended branches on connect and auto-suspending branches idle
// for longer than idle (0 disables suspension).
func Serve(addr string, idle time.Duration) error {
	branch.OnWake = func(name, state string) { log.Printf("auto-resume: waking %s (was %s)", name, state) }
	if gatewayNoAuth() {
		log.Printf("gateway authentication DISABLED (FOX_GATEWAY_NOAUTH) — trusted/local mode")
	} else {
		store, err := auth.OpenFromEnv()
		if err != nil {
			return fmt.Errorf("open auth store: %w", err)
		}
		authStore = store
		gatewayACL = access.New(store)
		log.Printf("gateway authentication ENABLED — connect with an API key (key_…) as the password")
	}
	if cfg, err := tlsutil.ServerConfig(); err != nil {
		// Without TLS every API key crosses the wire in the clear, so only a
		// listener no other machine can reach may run without it.
		if !httpx.IsLoopback(addr) {
			return fmt.Errorf("refusing to serve %s without TLS (%v) — fix the certificate (FOX_TLS_CERT/FOX_TLS_KEY) or listen on 127.0.0.1", addr, err)
		}
		log.Printf("TLS disabled (could not load certificate): %v — loopback clients only, with sslmode=disable", err)
	} else {
		tlsConfig = cfg
		log.Printf("TLS enabled — clients connect with sslmode=require (required from other machines)")
	}
	lc := net.ListenConfig{KeepAliveConfig: clientKeepAlive}
	ln, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		return err
	}
	limits := limitsFromEnv()
	if idle > 0 {
		go reaper(idle)
		log.Printf("auto-suspend enabled: idle branches stop after %s", idle)
	}
	log.Printf("wire-protocol proxy listening on %s — connect with dbname=<branch> (e.g. dbname=main); at most %d connections (%d authenticating, %d per address, %d per key)",
		addr, cap(limits.slots), cap(limits.preauth), limits.perIP.max, limits.perKey.max)
	if d := sessionIdleTimeout(); d > 0 {
		log.Printf("sessions idle for %s are closed", d)
	}
	return serveListener(ln, limits, handleAdmitted)
}

// serveListener accepts connections until the listener is closed, admitting
// each against limits and serving it with handleConn on its own goroutine.
func serveListener(ln net.Listener, limits *gatewayLimits, handleConn func(net.Conn, *ticket)) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			log.Printf("accept: %v", err)
			continue
		}
		t, refusal := limits.admit(c)
		if t == nil {
			// Full: say so in Postgres's own words and close, rather than
			// holding a goroutine and a socket for every extra client.
			go refuse(c, refusal)
			continue
		}
		go func() {
			defer t.release()
			defer recovered("client session", c)
			handleConn(c, t)
		}()
	}
}

// startupTimeout bounds the startup phase — TLS, the startup message and the
// password. A client that connects and then sends nothing, or one byte at a
// time, would otherwise hold its slot for ever.
const startupTimeout = 30 * time.Second

// Stock Postgres allows 100 connections and keeps 3 of them for superusers
// (superuser_reserved_connections). Every gateway client is a non-superuser,
// so the 97th is refused by Postgres itself, with a message about reserved
// slots. The default sits one under that line: the gateway says 53300 first.
const (
	defaultMaxConnections    = 100
	defaultSuperuserReserved = 3
)

// ConnectionCap is how many client sessions fit under Postgres's non-superuser
// limit with one slot to spare, so the gateway refuses before Postgres does.
// A non-positive max is the stock setting. The result is at least 1.
func ConnectionCap(maxConn, reserved int) int {
	if maxConn <= 0 {
		maxConn = defaultMaxConnections
	}
	if reserved < 0 {
		reserved = defaultSuperuserReserved
	}
	room := maxConn - reserved - 1
	if room < 1 {
		return 1
	}
	return room
}

// MaxConns is how many client connections the gateway serves at once:
// FOX_GATEWAY_MAX_CONNS when that is set, otherwise ConnectionCap for a stock
// Postgres (96).
func MaxConns() int { return maxConns() }

// maxConns is FOX_GATEWAY_MAX_CONNS, or the stock cap when it is unset.
func maxConns() int {
	if n, err := strconv.Atoi(strings.TrimSpace(brand.Getenv("GATEWAY_MAX_CONNS"))); err == nil && n > 0 {
		return n
	}
	return ConnectionCap(defaultMaxConnections, defaultSuperuserReserved)
}

// The role cache and the backend handshake, variables so a test can show a
// branch that was deleted and created again while this process kept running.
var (
	forgetLoginRole     = branch.ForgetUserRole
	ensureLoginRole     = branch.EnsureUserRole
	authenticateBackend = backendAuth
	// mainWriteRefusal says whether an account whose own role could not be
	// had may be given the shared client role instead: never on main when
	// main is read-only for it.
	mainWriteRefusal = branch.MainWriteRefusal
)

// authNeedsRole reports a backend refusal that a missing or stale login role
// produces. A wrong password and a role the clone does not have both look
// like this; provisioning the role again fixes the second and leaves the
// first refused.
func authNeedsRole(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "28p01") || strings.Contains(s, "28000") ||
		strings.Contains(s, "password authentication failed") ||
		strings.Contains(s, "does not exist")
}

// reopenIfRoleMissing logs in, and when Postgres refuses because the role is
// not the one this process remembers, forgets that memory, makes the role,
// and tries once on a new connection. user is empty when this session is not
// a per-user role.
func reopenIfRoleMissing(backend net.Conn, redial func() (net.Conn, error), params map[string]string, password, branchName, user string, err error) (net.Conn, error) {
	if err == nil || user == "" || !authNeedsRole(err) {
		return backend, err
	}
	forgetLoginRole(branchName, user)
	if e := ensureLoginRole(branchName, user); e != nil {
		return backend, err
	}
	_ = backend.Close()
	again, dialErr := redial()
	if dialErr != nil {
		return nil, err
	}
	if e := authenticateBackend(again, params, password); e != nil {
		_ = again.Close()
		return nil, e
	}
	return again, nil
}

// remoteHost is the address a client connected from.
func remoteHost(c net.Conn) string {
	if c == nil || c.RemoteAddr() == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(c.RemoteAddr().String())
	if err != nil {
		return c.RemoteAddr().String()
	}
	return host
}

// refuse turns a connection away with too_many_connections, the SQLSTATE
// Postgres itself uses when it is full, so clients and pools treat both alike.
func refuse(c net.Conn, message string) {
	defer c.Close()
	defer recovered("connection refusal", c)
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	sendError(c, "53300", message) // too_many_connections
}

// needsTLS reports whether a client must have upgraded to TLS before it may
// send its password. A client on this machine may skip TLS (psql in the VM,
// the test suites); one on another machine may not, because its password is
// an API key and the Gateway asks for it in cleartext.
func needsTLS(client net.Conn) bool {
	if _, ok := client.(*tls.Conn); ok {
		return false
	}
	return !httpx.IsLoopbackConn(client.RemoteAddr())
}

// handle serves a connection that holds nothing against the gateway's limits.
func handle(client net.Conn) { handleAdmitted(client, nil) }

// handleAdmitted serves one connection; t is what it holds against the
// gateway's limits, or nil.
func handleAdmitted(client net.Conn, t *ticket) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(startupTimeout))

	// readStartup may upgrade the connection to TLS, so it returns the conn to
	// use for the rest of the session (Go passes net.Conn by value).
	client, params, err := readStartup(client)
	if err != nil {
		if !errors.Is(err, errHandledCancel) {
			log.Printf("startup: %v", err)
		}
		return
	}
	if needsTLS(client) {
		sendError(client, "28000", "this gateway requires TLS from other machines — connect with sslmode=require") // invalid_authorization_specification
		return
	}

	// Gateway authentication: the client's password must be a valid API key.
	// The authenticated identity becomes the ledger "actor" for this session.
	var actor, keyScope string
	var agentKey bool
	var account auth.User
	if authStore != nil {
		// Before the password is even asked for: an address that has used up
		// its invalid keys costs no key lookup and no row in the security log.
		if held, wait := authStore.GatewayThrottled(params["database"], remoteHost(client)); held {
			sendError(client, "28000", fmt.Sprintf("too many invalid API keys from this address — try again in %s", wait.Round(time.Second)))
			return
		}
		key, err := requestClientPassword(client)
		if err != nil {
			log.Printf("gateway auth: %v", err)
			return
		}
		u, scope, kind, ok := authStore.VerifyKeyKind(key)
		if !ok {
			authStore.GatewayInvalidKey(params["database"], remoteHost(client))
			sendError(client, "28P01", "invalid API key — use a key_ key as the password")
			return
		}
		// A realtime key subscribes to a change feed and does not open SQL.
		// This refusal is the whole reason that kind exists: without it a
		// stream-only credential would still reach every table on its branch
		// as db_client, which is exactly the reach it was minted to avoid.
		// Refused before the branch is resolved, so such a key cannot even
		// wake one.
		if kind == auth.KindRealtime {
			authStore.GatewayRefused(auth.EvGatewayRefused, u.Email, params["database"], remoteHost(client), "realtime key at the gateway")
			sendError(client, "28P01", "this is a realtime key: it subscribes to the change feed and cannot run SQL — use a key_ key as the password")
			return
		}
		// An intake key files a person's rights request and nothing else
		// (auth/intakekey.go): it has no scope, so without this it would open
		// SQL as the admin who made it.
		if kind == auth.KindIntake {
			authStore.GatewayRefused(auth.EvGatewayRefused, u.Email, params["database"], remoteHost(client), "intake key at the gateway")
			sendError(client, "28P01", "this is an intake key: it files rights requests and cannot run SQL — use a key_ key as the password")
			return
		}
		// Counted only once the key is known to be real, so nobody can use up
		// a key's allowance without holding the key.
		if !t.admitKey(key) {
			sendError(client, "53300", "too many connections to the gateway with this API key — try again shortly") // too_many_connections
			return
		}
		actor, keyScope, account = u.Email, scope, u
		agentKey = kind == auth.KindAgent
	}
	// Past the password: the slot kept for clients still authenticating goes
	// back for the next one.
	t.authenticated()
	// Authenticated: the startup deadline has done its job. Waking a
	// suspended branch can take longer, and a session may idle for hours.
	_ = client.SetDeadline(time.Time{})

	target := params["database"]
	if target == "" {
		target = "main"
	}
	// A session asks for the standby's copy by name: "main:standby" rather than
	// "main" (HA plan phase 7). Resolved before anything else looks at the
	// name, so the ACL, a key's scope, the audit record and the per-user role
	// are all about the branch — a suffix is a choice of backend, never a
	// different thing to be allowed.
	target, standbyRead := branch.SplitReadTarget(target)
	// A branch-scoped key (an agent's) opens its own branch and nothing else.
	// Checked before the branch is touched, so such a key cannot even wake
	// another branch, and the actor recorded is the agent, not the key's owner.
	if keyScope != "" {
		if !scopeAllows(keyScope, target) {
			noteScopedRefusal(account, keyScope, target, remoteHost(client))
			sendError(client, "42501", fmt.Sprintf("this key only opens branch %q", keyScope))
			return
		}
		actor = keyScope
	} else if gatewayACL != nil && !gatewayACL.Can(account, target, access.Use) {
		authStore.GatewayRefused(auth.EvDenied, account.Email, target, remoteHost(client), "gateway")
		// Answered like a branch that does not exist, so a name is not
		// confirmed to someone who may not open it — and checked before the
		// branch is woken.
		sendError(client, "3D000", fmt.Sprintf("no branch %q", target))
		return
	}
	touch(target)
	route := func() (string, error) {
		if standbyRead {
			// Never EnsureRunning: the standby is not a branch, nothing may
			// start it on a client's behalf, and a stepped-down primary must
			// not be revived by somebody opening a read-only session.
			return standbyAddr(target)
		}
		return ensureRunning(target) // resumes the branch if suspended
	}
	addr, err := route()
	if err != nil {
		sendRouteError(client, target, standbyRead, err)
		return
	}
	backend, addr, err := connectBackend(addr, route)
	if err != nil {
		var refused *routeFailure
		if errors.As(err, &refused) {
			sendRouteError(client, target, standbyRead, refused.err)
			return
		}
		log.Printf("dial backend %s: %v", addr, err)
		sendError(client, "08006", fmt.Sprintf("could not reach branch %q", target))
		return
	}
	defer backend.Close()

	// Log in to the backend as the real role/database; the branch name and client
	// user were only routing/identity inputs. The Gateway performs the backend
	// handshake so the client never needs the real DB password.
	params["database"] = realDatabase
	// Log the client in as a per-user role named for their identity, so the
	// ledger's session_user (which a client cannot change) is the authoritative
	// actor — attribution becomes non-forgeable. Fall back to the shared role if
	// the per-user role can't be provisioned.
	loginUser := realUser
	backendPass := branch.ClientRolePassword()
	switch {
	case keyScope != "":
		// The branch's own agent role. Its password is derived from the install
		// secret (branch.AgentRolePassword), so session_user is the agent and the
		// attribution cannot be forged. Deliberately not EnsureUserRole: that
		// would reset this role's password and break the DSN already issued.
		loginUser = keyScope
		backendPass = branch.AgentRolePassword(keyScope)
	case agentKey:
		// An agent key: its owner's branches, as an agent ("agent:<email>"),
		// so the Blackbox records an agent and the agent-only guardrails apply
		// (branch/agentrole.go). Never the shared role on failure: that would
		// make it a person again, which is what this kind exists to prevent.
		role := branch.AgentKeyRole(actor)
		if err := branch.EnsureAgentKeyRole(target, actor); err != nil {
			log.Printf("agent role %q on %s: %v", role, target, err)
			msg := fmt.Sprintf("could not log this agent key in to branch %q", target)
			if errors.Is(err, branch.ErrAgentRolesNeedUpgrade) {
				msg = fmt.Sprintf("branch %q predates agent keys: upgrade its Blackbox with `%s ledger upgrade %s`, or use an account key", target, brand.CLI, target)
			}
			sendError(client, "28000", msg)
			return
		}
		if standbyRead && !branch.StandbyKnowsRole(role) {
			if branch.IsMaskedAccount(actor) {
				// The shared role reads real values (step 4).
				sendError(client, "57P03", fmt.Sprintf("this agent's masked role is not on the standby yet: try again in a moment, or read from %q's primary", target))
				return
			}
			// As for a person below: a read-only session has nothing to be
			// attributed for.
			log.Printf("standby read: role %q not replayed yet (using %s)", role, realUser)
		} else {
			loginUser, backendPass = role, branch.AgentKeyRolePassword(actor)
		}
	case actor != "":
		// A masked account never falls back to the shared role, which reads
		// real values (step 4): it is refused, and tries again.
		masked := branch.IsMaskedAccount(actor)
		if err := branch.EnsureUserRole(target, actor); err != nil {
			if masked {
				log.Printf("per-user role %q on %s: %v (masked: refused)", actor, target, err)
				sendError(client, "28000", fmt.Sprintf("could not log %s in to branch %q as its masked role", actor, target))
				return
			}
			// Nor an account main is read-only for: the shared role writes
			// main (branch/mainwrite.go).
			if refusal := mainWriteRefusal(target, actor); refusal != nil {
				log.Printf("per-user role %q on %s: %v (refused: %v)", actor, target, err, refusal)
				sendError(client, "28000", fmt.Sprintf("could not log %s in to branch %q as its own role, and %v", actor, target, refusal))
				return
			}
			log.Printf("per-user role %q on %s: %v (using %s)", actor, target, err, realUser)
		} else if standbyRead && !branch.StandbyKnowsRole(actor) {
			if masked {
				sendError(client, "57P03", fmt.Sprintf("your masked role is not on the standby yet: try again in a moment, or read from %q's primary", target))
				return
			}
			// The role was created on the primary a moment ago and the copy has
			// not replayed it yet. The shared role costs attribution and
			// nothing else here: this session cannot write, so it has nothing
			// to be attributed for, and the alternative is refusing a
			// connection over a catalogue change that lands in milliseconds.
			log.Printf("standby read: role %q not replayed yet (using %s)", actor, realUser)
		} else {
			loginUser, backendPass = actor, branch.UserRolePassword(actor)
		}
	}
	if loginUser == realUser {
		if err := branch.EnsureAppRole(target); err != nil {
			log.Printf("client role on %s: %v", target, err)
		}
	}
	params["user"] = loginUser
	// Attribution for the Blackbox: inject connection context that the
	// branch's DDL event triggers read via current_setting('foxbyte.*'). For a
	// per-user login this is a fallback/display value; session_user is authoritative.
	params["options"] = ledgerOptions(params["options"], actor, target, keyScope == "", agentKey)
	// Only a person's own role is reprovisioned. An agent role and the shared
	// client role are made by other paths; EnsureUserRole on those names would
	// create a second, ordinary role under the same name.
	roleUser := ""
	if !agentKey && keyScope == "" && actor != "" && loginUser == actor {
		roleUser = actor
	}
	backend, err = reopenIfRoleMissing(backend, func() (net.Conn, error) {
		var e error
		var c net.Conn
		c, addr, e = connectBackend(addr, route)
		return c, e
	}, params, backendPass, target, roleUser, backendAuth(backend, params, backendPass))
	if err != nil {
		log.Printf("backend auth %s: %v", addr, err)
		sendError(client, "08006", fmt.Sprintf("branch %q authentication failed", target))
		return
	}
	// Authentication (client + backend) complete — tell the client it's in.
	if err := writeAuthOk(client); err != nil {
		return
	}
	log.Printf("routed: dbname=%s -> %s", target, addr)

	// Relay the startup tail (ParameterStatus, BackendKeyData, ReadyForQuery),
	// capturing the backend key so a later CancelRequest from this client can be
	// routed to this branch. After ReadyForQuery it's a raw pipe.
	key, err := relayStartupCaptureKey(client, backend, addr)
	if err != nil {
		return
	}
	if key != "" {
		defer deregisterCancel(key)
	}

	pipe(client, backend, sessionIdleTimeout())
}

// The dials are bounded, unlike the rest of a session. The first is short
// because a backend on the same docker bridge answers in a millisecond, and the
// one that does not is an address the container has left. The second has come
// through a fresh look at docker and is allowed more.
const (
	backendDialFirst = 3 * time.Second
	backendDialRetry = 10 * time.Second
)

// The gateway's ways out to the engine, variables so a test can stand in for a
// branch that moved.
var (
	ensureRunning  = branch.EnsureRunning
	standbyAddr    = branch.StandbyReadAddr
	forgetBackends = branch.ForgetBackends
	dialBackend    = net.DialTimeout
)

// routeFailure is a retry that could not find the branch at all, which the
// client is told about as a routing problem rather than a dial failure.
type routeFailure struct{ err error }

func (r *routeFailure) Error() string { return r.err.Error() }

// connectBackend dials addr, and when that fails, routes again and dials once
// more.
//
// The address may be seconds old (branch/statecache.go): a suspend or a restart
// run by another process leaves it behind and nothing can tell this process. So
// a failed dial says the memory was wrong, and it is dropped before routing
// again, which then finds a suspended branch and wakes it. The client sees a
// slightly slower connect instead of an error. Once only: a backend that fails
// twice is down, and more tries would only make the client wait to hear it.
func connectBackend(addr string, route func() (string, error)) (net.Conn, string, error) {
	backend, err := dialBackend("tcp", addr, backendDialFirst)
	if err == nil {
		return backend, addr, nil
	}
	log.Printf("dial backend %s: %v (looking the branch up again)", addr, err)
	forgetBackends()
	again, rerr := route()
	if rerr != nil {
		return nil, addr, &routeFailure{err: rerr}
	}
	backend, err = dialBackend("tcp", again, backendDialRetry)
	if err != nil {
		return nil, again, err
	}
	return backend, again, nil
}

// sendRouteError tells the client why its branch could not be routed to.
func sendRouteError(client net.Conn, target string, standbyRead bool, err error) {
	name := target
	if standbyRead {
		name = branch.StandbyReadName(target)
	}
	log.Printf("route dbname=%q: %v", name, err)
	sendError(client, routeErrorCode(standbyRead, err), err.Error())
}

// routeErrorCode separates a refusal that retrying cannot change, which is a
// name problem, from one that waiting can — a standby mid-rebuild or promoted
// and not yet failed back, a masked branch being made, a docker that did not
// answer in time — which tells the client to come back instead.
func routeErrorCode(standbyRead bool, err error) string {
	const cannotConnectNow, invalidCatalog = "57P03", "3D000"
	switch {
	case errors.Is(err, branch.ErrStateUnknown):
		return cannotConnectNow
	case standbyRead && !errors.Is(err, branch.ErrNoStandbyRead):
		return cannotConnectNow
	case errors.Is(err, branch.ErrBranchClosed):
		return cannotConnectNow
	case errors.Is(err, branch.ErrBranchBusy): // another operation held it too long
		return cannotConnectNow
	}
	return invalidCatalog
}

// readStartup reads the startup phase and returns the startup parameters (user,
// database, ...). When TLS is configured it accepts an SSLRequest, upgrades the
// connection, and returns the wrapped conn — the caller must use the returned
// conn for the rest of the session. GSS is always declined.
func readStartup(client net.Conn) (net.Conn, map[string]string, error) {
	for {
		header := make([]byte, 4)
		if _, err := io.ReadFull(client, header); err != nil {
			return client, nil, err
		}
		// A uint32 kept whole: on a 32-bit build int() could turn a huge length negative.
		msgLen := binary.BigEndian.Uint32(header)
		if msgLen < 8 || msgLen > maxStartupPacket {
			sendError(client, "08P01", "invalid length of startup packet") // protocol_violation
			return client, nil, fmt.Errorf("bad startup length %d", msgLen)
		}
		body := make([]byte, msgLen-4)
		if _, err := io.ReadFull(client, body); err != nil {
			return client, nil, err
		}
		switch binary.BigEndian.Uint32(body[:4]) {
		case codeSSL:
			if tlsConfig == nil {
				if _, err := client.Write([]byte{'N'}); err != nil { // we don't offer it
					return client, nil, err
				}
				continue
			}
			// Offer TLS: reply 'S', then wrap and hand the loop the encrypted
			// conn to read the real StartupMessage over.
			if _, err := client.Write([]byte{'S'}); err != nil {
				return client, nil, err
			}
			tconn := tls.Server(client, tlsConfig)
			if err := tconn.Handshake(); err != nil {
				return client, nil, fmt.Errorf("tls handshake: %w", err)
			}
			client = tconn
			continue
		case codeGSS:
			if _, err := client.Write([]byte{'N'}); err != nil { // GSS never offered
				return client, nil, err
			}
			continue
		case codeCancel:
			// A cancel is a fresh, session-less connection carrying only a backend
			// key. Forward it to that backend and we're done (restores Ctrl-C).
			forwardCancel(body)
			return client, nil, errHandledCancel
		case codeStartup30:
			return client, parseParams(body[4:]), nil
		default:
			return client, nil, fmt.Errorf("unsupported startup code %d", binary.BigEndian.Uint32(body[:4]))
		}
	}
}

// sendError writes a Postgres ErrorResponse (a FATAL with the given SQLSTATE
// code and message) so the client shows a clear error instead of "server closed
// the connection unexpectedly".
func sendError(conn net.Conn, code, message string) {
	var fields []byte
	add := func(typ byte, val string) {
		fields = append(fields, typ)
		fields = append(fields, val...)
		fields = append(fields, 0)
	}
	add('S', "FATAL")
	add('C', code)
	add('M', message)
	fields = append(fields, 0) // terminator

	out := make([]byte, 5+len(fields))
	out[0] = 'E'
	binary.BigEndian.PutUint32(out[1:], uint32(4+len(fields)))
	copy(out[5:], fields)
	_, _ = conn.Write(out)
}

func parseParams(b []byte) map[string]string {
	var parts []string
	start := 0
	for i := 0; i < len(b); i++ {
		if b[i] == 0 {
			parts = append(parts, string(b[start:i]))
			start = i + 1
		}
	}
	params := map[string]string{}
	for i := 0; i+1 < len(parts); i += 2 {
		if parts[i] == "" {
			break
		}
		params[parts[i]] = parts[i+1]
	}
	return params
}

func buildStartup(params map[string]string) []byte {
	body := make([]byte, 4)
	binary.BigEndian.PutUint32(body, codeStartup30)
	for k, v := range params {
		body = append(body, k...)
		body = append(body, 0)
		body = append(body, v...)
		body = append(body, 0)
	}
	body = append(body, 0) // final terminator
	out := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(out, uint32(4+len(body)))
	copy(out[4:], body)
	return out
}

// Probes the reaper uses to decide whether an idle branch is really unused.
// Package-level so tests can stand in for Docker and Postgres.
var (
	probeConnections = branch.ActiveConnections
	probeReplication = branch.ReplicationStatus
	probeRealtime    = branch.RealtimeActive
	listSuspendable  = branch.SuspendableBranches
	suspendBranch    = branch.SuspendIdle // rechecks for use under the branch's lock
	// When the console or the API last used a branch: the control plane's use,
	// which never passes through this gateway (auth/branchuse.go).
	probeLastUse = func(name string) time.Time {
		if authStore == nil {
			return time.Time{}
		}
		t, _ := authStore.BranchUsedAt(name)
		return t
	}
)

// canSuspend reports whether a branch that has been idle past the window can be
// stopped. It refuses a branch that still has client connections, and a branch
// with a continuous import: replication has no client connections of its own
// (the subscription's apply worker is a background worker), so an importing
// branch looks idle, and suspending it silently stops the import until
// something wakes the branch again. A probe that fails leaves the branch
// running -- an unreachable branch is not proof that it is unused.
//
// A branch with a live change feed is refused for the same reason, and the
// question is put to Postgres rather than answered from memory here: the reaper
// runs in the gateway and the decoder runs in the control plane, so
// process-local state would know nothing about it and a subscribed branch would
// be suspended out from under its subscribers. pg_replication_slots is the one
// thing both processes can see.
func canSuspend(name string) bool {
	active, err := probeConnections(name)
	if err != nil || active > 0 {
		return false
	}
	r, err := probeReplication(name)
	if err != nil || r.Replicating {
		return false
	}
	streaming, err := probeRealtime(name)
	if err != nil || streaming {
		return false
	}
	return true
}

// reaper periodically suspends branches idle (no proxy activity, no active
// connections and no continuous import) for longer than idle.
func reaper(idle time.Duration) {
	interval := idle / 3
	if interval < 5*time.Second {
		interval = 5 * time.Second
	}
	if interval > 30*time.Second {
		interval = 30 * time.Second
	}
	for {
		time.Sleep(interval)
		// Recovered per pass, so one bad pass costs that pass and not
		// auto-suspend for the rest of the process's life.
		func() {
			defer recovered("auto-suspend sweep")
			sweepOnce(idle)
		}()
	}
}

// sweepOnce is one pass of the reaper: suspend every branch that has been idle
// past the window and that nothing is still using. Separate from the loop above
// so the idle bookkeeping can be tested without waiting for one.
func sweepOnce(idle time.Duration) {
	names, err := listSuspendable()
	if err != nil {
		return
	}
	for _, n := range names {
		mu.Lock()
		last, seen := lastActivity[n]
		if !seen {
			lastActivity[n] = time.Now() // first sight: start the idle clock
			mu.Unlock()
			continue
		}
		mu.Unlock()
		// Gateway traffic or the console's use, whichever was later.
		if u := probeLastUse(n); u.After(last) {
			last = u
		}
		idleFor := time.Since(last)
		if idleFor < idle || !canSuspend(n) {
			continue
		}
		// Asked again after the probes, which take a moment: someone may have
		// started using the branch while they ran.
		if u := probeLastUse(n); time.Since(u) < idle {
			continue
		}
		log.Printf("auto-suspend: %s idle %s, 0 connections -> stopping", n, idleFor.Round(time.Second))
		if err := suspendBranch(n); err != nil {
			log.Printf("suspend %s: %v", n, err)
			continue
		}
		// Forget the idle clock, so whatever resumes this branch next gets a
		// full window. Keeping the timestamp meant a branch resumed by anything
		// other than a gateway connection -- `fox branch resume`, the agent
		// API, a change-feed subscriber -- was eligible for suspension again
		// the moment it came back, before its first client could connect: a
		// subscriber would wake a branch and have it stopped underneath them
		// seconds later, over and over.
		mu.Lock()
		delete(lastActivity, n)
		mu.Unlock()
	}
}
