// SPDX-License-Identifier: AGPL-3.0-or-later

package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/thefoxbyte/foxbyte/internal/access"
	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
)

// Authentication for the MCP server.
//
// The tools here create databases, run SQL and branch main: everything the
// engine can do. The server used to take none, relying on whoever started the
// process being trusted, which left two holes. Nothing tied a session to an
// account, so its changes were recorded against the shared role rather than
// anyone in particular; and a stdio server bridged to anything reachable (a
// socket, a container, a remote runner) handed every tool to whatever
// was on the other end. It now requires an API key, the same kind of key the
// Gateway and the REST API take, and acts as that key's account. A key scoped
// to one branch (an agent's) reaches only that branch.

// identity is who this server acts as for the life of the process.
type identity struct {
	Actor string    // the key's account, recorded as the Blackbox actor
	Scope string    // "" for an account key; a branch name for a scoped one
	User  auth.User // the key's account
}

// acl applies the access rule (internal/access) to an account key's calls:
// main and the account's own branches, or every branch for an admin — the
// same as the REST API and the Gateway. Set by authenticate.
var acl *access.Checker

// me is set once, by authenticate, before any request is served.
var me identity

// store is the account store this server authenticated against, kept for the
// tools that write to it (change requests).
var store *auth.Store

// ErrNoKey is returned when no key was given at all -- told apart from a wrong
// key so the message can explain how to make one.
var ErrNoKey = errors.New("no API key")

// KeyHelp is printed when the key is missing or rejected. stdout carries the
// MCP protocol, so this goes to stderr.
const KeyHelp = `fox mcp needs an API key: its tools create databases, run SQL and branch main,
and every change is recorded against the account the key belongs to.

  fox apikey create you@example.com mcp

Then give it to the MCP server as FOX_API_KEY (or --key) -- in a client
config that is the "env" block next to "command". A key scoped to one branch
limits the server to that branch.`

// authenticate verifies the key the server was started with and returns who it
// acts as. It reads the same store the control plane and Gateway use.
func authenticate(key string) (identity, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return identity{}, ErrNoKey
	}
	s, err := auth.OpenFromEnv()
	if err != nil {
		return identity{}, fmt.Errorf("opening the account store: %w", err)
	}
	store = s
	u, scope, kind, ok := store.VerifyKeyKind(key)
	if !ok {
		return identity{}, errors.New("that API key is not valid (it may have been revoked)")
	}
	if u.Email == "" {
		return identity{}, errors.New("that API key has no account")
	}
	// The MCP server runs SQL, so it takes the keys that may: an account key
	// (scoped to a branch or not) and an agent key. A realtime key subscribes
	// to one branch's change feed and nothing else (auth/realtimekey.go); the
	// Gateway refuses it by kind, and so does this. Any kind added later is
	// refused here until it is meant to run SQL.
	if kind != "" && kind != auth.KindAgent {
		if kind == auth.KindRealtime {
			return identity{}, errors.New("that is a realtime key: it subscribes to one branch's change feed and cannot run SQL; give the MCP server an account key (key_)")
		}
		if kind == auth.KindIntake {
			return identity{}, errors.New("that is an intake key: it files rights requests and cannot run SQL; give the MCP server an account key (key_)")
		}
		return identity{}, fmt.Errorf("that key is a %s key and cannot run SQL; give the MCP server an account key (key_)", kind)
	}
	acl = access.New(store)
	// MCP's SQL is an agent's whichever key it holds. An agent key also names
	// it as one, as the Gateway does ("agent:<email>"), so its record reads as
	// the agent rather than the person who made the key.
	actor := u.Email
	if kind == auth.KindAgent {
		actor = branch.AgentKeyRole(u.Email)
	}
	return identity{Actor: actor, Scope: scope, User: u}, nil
}

// branchArgs lists the branches a tool call names, with what it needs of each.
// A missing branch argument is main.
func branchArgs(tool string, args []byte) map[string]access.Level {
	var m map[string]any
	_ = json.Unmarshal(args, &m)
	str := func(k string) string { v, _ := m[k].(string); return v }
	out := map[string]access.Level{}
	switch tool {
	case "create_branch", "list_branches":
		// Nothing named: a new branch, or a list filtered to what is reachable.
	case "delete_branch":
		out["agent-"+str("agent_id")] = access.Manage
	case "blackbox_diff":
		out[str("a")], out[str("b")] = access.Use, access.Use
	case "request_changes":
		// Both branches are read; approving is what needs more, and no tool does it.
		out[str("branch")], out[str("target")] = access.Use, access.Use
	default:
		b := str("branch")
		if b == "" {
			b = "main"
		}
		out[b] = access.Use
	}
	return out
}

// checkAccess refuses a call that names a branch the key's account may not
// reach, in the words the REST API uses. A scoped key is held to its branch by
// applyScope instead.
func checkAccess(tool string, args []byte) error {
	if me.Scope != "" {
		return nil
	}
	if acl == nil {
		return errors.New("not authenticated")
	}
	for name, need := range branchArgs(tool, args) {
		switch lvl := acl.Level(me.User, name); {
		case lvl == access.None:
			return fmt.Errorf("no branch %q", name)
		case lvl < need:
			return fmt.Errorf("only the owner of %q or an admin may do that", name)
		}
	}
	return checkMainWrite(tool, args)
}

// checkMainWrite refuses, before Postgres would, a tool that exists to change
// its branch when that branch is main and main is read-only for the account
// (branch/mainwrite.go). run_sql is not one: it also reads, and what it may
// write is Postgres's to refuse (mainWriteHint says why).
func checkMainWrite(tool string, args []byte) error {
	if tool != "execute_change" {
		return nil
	}
	var a struct {
		Branch string `json:"branch"`
		DryRun bool   `json:"dry_run"`
	}
	_ = json.Unmarshal(args, &a)
	if a.DryRun || (a.Branch != "" && a.Branch != "main") || acl.MayWriteMain(me.User) {
		return nil
	}
	return branch.MainReadOnlyError(me.User.Email)
}

// mainWriteHint adds to a refused statement on main the reason, when it is
// that main is read-only for the account.
func mainWriteHint(branchName string, err error) error {
	if err == nil || (branchName != "" && branchName != "main") || acl == nil || me.Scope != "" {
		return err
	}
	if !strings.Contains(err.Error(), "permission denied") && !strings.Contains(err.Error(), "must be owner") {
		return err
	}
	if acl.MayWriteMain(me.User) {
		return err
	}
	return fmt.Errorf("%v\n%v", err, branch.MainReadOnlyError(me.User.Email))
}

// Tools a branch-scoped key may not use at all: they either reach beyond one
// branch or act on main. An account key (no scope) is unaffected.
var scopedKeyRefuses = map[string]string{
	"create_branch":        "creating another agent's branch",
	"delete_branch":        "deleting another agent's branch",
	"list_branches":        "listing every agent's branch",
	"blackbox_diff":        "comparing two branches",
	"branch_before_change": "branching main",
}

// applyScope enforces a branch-scoped key on one tool call: it refuses the
// tools that reach past a single branch, and pins every "branch" argument to
// the key's own branch -- an absent one included, so a default of "main" can
// never be what a scoped key gets. Returns the arguments to use.
func applyScope(tool string, args []byte) ([]byte, error) {
	if me.Scope == "" {
		return args, nil
	}
	if what, refused := scopedKeyRefuses[tool]; refused {
		return nil, fmt.Errorf("this API key is limited to branch %q, so %s is out of reach", me.Scope, what)
	}
	var m map[string]any
	if len(args) > 0 {
		if err := json.Unmarshal(args, &m); err != nil {
			return nil, fmt.Errorf("arguments are not a JSON object: %w", err)
		}
	}
	if m == nil {
		m = map[string]any{}
	}
	if v, ok := m["branch"]; ok {
		if name, _ := v.(string); name != "" && name != me.Scope {
			return nil, fmt.Errorf("this API key is limited to branch %q, so %q is out of reach", me.Scope, name)
		}
	}
	m["branch"] = me.Scope
	out, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return out, nil
}
