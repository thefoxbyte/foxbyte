// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"fmt"
	"github.com/thefoxbyte/foxbyte/internal/brand"
	"log"
	"sort"
	"strings"
)

// Least-privilege access for agents and the MCP server, and the db_admin role
// that alone may override the destructive-DDL guardrail.
//
// Agent branches used to hand out the superuser's DSN, and MCP run_sql ran as the
// superuser, so an agent could switch off the guardrail or the ledger's
// append-only triggers. Both now use non-superuser login roles.
// FOX_AGENT_SUPERUSER=1 and FOX_MCP_SUPERUSER=1 restore the previous
// behaviour for setups that depend on it (e.g. an agent running CREATE EXTENSION).

// truthyEnv reports whether an environment variable is set to a true value.
// AdminRole may override the destructive-DDL guardrail. Brand-free: it is a
// cluster-global role in an existing install, so a rename must not touch it.
const AdminRole = "db_admin"

func truthyEnv(key string) bool {
	switch strings.ToLower(strings.TrimSpace(brand.GetenvFull(key))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// AgentSuperuser reports whether agent branches get the legacy superuser DSN.
// Only a build made with `-tags insecure` honours FOX_AGENT_SUPERUSER, like
// FOX_GATEWAY_NOAUTH: the DSN it returns carries the install's master password.
func AgentSuperuser() bool { return insecureAllowed && truthyEnv("FOX_AGENT_SUPERUSER") }

// MCPSuperuser reports whether MCP run_sql runs as the legacy superuser. Only a
// build made with `-tags insecure` honours FOX_MCP_SUPERUSER.
func MCPSuperuser() bool { return insecureAllowed && truthyEnv("FOX_MCP_SUPERUSER") }

// ensureLoginRole creates (or updates) a non-superuser login role on a branch with
// its own password. It has the same shape as the gateway's per-user roles
// (EnsureUserRole): a member of db_client that acts as db_client by default, so
// data access and object ownership match every other client.
func ensureLoginRole(branchName, role, password string) error {
	sql := fmt.Sprintf(`DO $do$
DECLARE r text := %s;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
    EXECUTE format('CREATE ROLE %%I LOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB NOBYPASSRLS INHERIT IN ROLE db_client', r);
  END IF;
  EXECUTE format('ALTER ROLE %%I WITH LOGIN NOSUPERUSER PASSWORD %%L', r, %s);
  EXECUTE format('ALTER ROLE %%I SET role = db_client', r);
END $do$;`, bodyLiteral(role), bodyLiteral(password))
	return psqlStdin(branchName, sql)
}

// ClientQueryText runs SQL on a branch as the non-superuser db_client role and
// returns psql's rendered output; on failure the returned string is psql's error.
// tool becomes the session's application_name. On a non-agent branch the change
// is attributed to tool as an agent; agent branches keep their per-database agent
// attribution (set when the branch was created).
func ClientQueryText(branchName, sql, tool string) (string, error) {
	return ClientQueryTextAs(branchName, sql, tool, tool)
}

// ClientQueryTextAs is ClientQueryText with the Blackbox actor given
// separately from the tool. The MCP server passes the account its API key
// belongs to, so its changes name a person rather than just "mcp"; tool still
// says how they arrived. An empty actor falls back to the tool, as before.
func ClientQueryTextAs(branchName, sql, tool, actor string) (string, error) {
	if branchName == "" {
		branchName = "main"
	}
	if actor == "" {
		actor = tool
	}
	// As the agent's own role where there is one, so the Blackbox reads the
	// agent from session_user and the SQL it runs cannot say otherwise
	// (engineagent.go). The name travels as a setting only on a branch whose
	// Blackbox predates agent roles, or as a claim when the role could not be
	// had.
	login := engineAgentLogin(branchName, actor)
	if login.refused != nil {
		return "", login.refused
	}
	// Over pgx with the caps and the statement timeout (mcpquery.go), told at
	// login exactly what PGOPTIONS told psql.
	return clientQueryCapped(branchName, sql, tool, login, engineSessionOptions(login, branchName, actor))
}

// AdminForFirstAccount gives the first account on an install the admin grant on
// main, so somebody can override the destructive-change guardrail. Nothing else
// hands it out on a fresh install, and the engine no longer creates an account
// of its own to hold it.
//
// Best-effort by design: a failure here must not stop an account being created.
// It is reported, not returned.
func AdminForFirstAccount(email string) {
	if err := GrantAdmin("main", email); err != nil {
		log.Printf("could not give %s the admin grant on main: %v — `fox admin grant %s` does it by hand", email, err, email)
	}
}

// ClearStaleAdmin takes away the admin grant main and every running branch
// still hold for an account that has just been created, and that therefore
// cannot have been given one (see auth.Store.OnLaterUser). It covers the same
// branches `fox admin grant` does without --branch. Best-effort like
// AdminForFirstAccount: it must not stop an account being created, so a
// failure is reported, not returned.
func ClearStaleAdmin(email string) {
	running, err := RunningBranches()
	if err != nil || len(running) == 0 {
		log.Printf("could not check for an admin grant left under %s (is main running?): %v — `fox admin list` shows one, `fox admin revoke %s` removes it", email, err, email)
		return
	}
	for _, b := range running {
		was, err := IsAdmin(b, email)
		if err != nil {
			log.Printf("could not check %s for an admin grant left under %s: %v — `fox admin revoke %s --branch %s` removes one", b, email, err, email, b)
			continue
		}
		if !was {
			continue
		}
		if err := RevokeAdmin(b, email); err != nil {
			log.Printf("%s still holds an admin grant for %s from an earlier account with this email, and it could not be removed: %v — `fox admin revoke %s --branch %s` does it by hand", b, email, err, email, b)
			continue
		}
		log.Printf("removed an admin grant %s still held for %s from an earlier account with this email; a new account starts without one", b, email)
	}
}

// GrantAdmin makes email's per-user role a member of db_admin on a branch, so
// that user may override the destructive-DDL guardrail there.
func GrantAdmin(branchName, email string) error {
	if err := EnsureUserRole(branchName, email); err != nil {
		return err
	}
	return psqlStdin(branchName, fmt.Sprintf(`DO $do$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'db_admin') THEN
    CREATE ROLE db_admin NOLOGIN;
  END IF;
  EXECUTE format('GRANT db_admin TO %%I', %s);
END $do$;`, bodyLiteral(email))+adminMainAccess(branchName, email))
}

// RevokeAdmin removes email's per-user role from db_admin on a branch.
func RevokeAdmin(branchName, email string) error {
	return psqlStdin(branchName, fmt.Sprintf(`DO $do$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'db_admin')
     AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = %[1]s) THEN
    EXECUTE format('REVOKE db_admin FROM %%I', %[1]s);
  END IF;
END $do$;`, bodyLiteral(email))+adminMainAccess(branchName, email))
}

// adminMainAccess is what follows an admin grant or revoke on main: an admin
// may always change main, so the account's roles there, its own and its agent
// keys', go into db_client or out of it with the grant (mainwrite.go).
func adminMainAccess(branchName, email string) string {
	if branchName != "" && branchName != "main" {
		return ""
	}
	defer forgetUserRole("main", email)
	write, err := mainWriteFor("main", email)
	if err != nil {
		// The admin grant still goes in; the roles are set again at the
		// next start, or by `fox access main-write`.
		log.Printf("main write for %s: %v", email, err)
		return ""
	}
	return "\n" + mainAccessSQL(write, nil, []string{email, AgentKeyRole(email)})
}

// ListAdmins returns the roles that are members of db_admin on a branch.
func ListAdmins(branchName string) ([]string, error) {
	out, err := Query(branchName, `SELECT r.rolname FROM pg_auth_members m
  JOIN pg_roles r ON r.oid = m.member
  WHERE m.roleid = (SELECT oid FROM pg_roles WHERE rolname = 'db_admin')
  ORDER BY 1`)
	if err != nil {
		return nil, fmt.Errorf("listing admins on %q: %w", branchName, err)
	}
	return strings.Fields(out), nil
}

// RunningBranches lists running branches with main first, excluding the
// disposable restore target and the read-only HA standby (roles and the ledger
// can't be changed there).
func RunningBranches() ([]string, error) {
	out, err := capture("docker", "ps", "--filter", "name=pg-", "--format", "{{.Names}}")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, n := range strings.Fields(out) {
		bn := strings.TrimPrefix(n, containerPrefix)
		if bn == n || bn == "restore" || bn == "standby" {
			continue
		}
		names = append(names, bn)
	}
	sort.Slice(names, func(i, j int) bool {
		if (names[i] == "main") != (names[j] == "main") {
			return names[i] == "main"
		}
		return names[i] < names[j]
	})
	return names, nil
}

// SetAdminOnMain gives or takes the admin grant on main, and says whether the
// account was an admin before: what a provider's or the directory's groups do
// (point 14.3), read from main itself rather than a cache, so a grant made by
// hand is never mistaken for one a group gave.
func SetAdminOnMain(email string, on bool) (bool, error) {
	was, err := IsAdmin("main", email)
	if err != nil {
		return false, err
	}
	switch {
	case on && !was:
		return was, GrantAdmin("main", email)
	case !on && was:
		return was, RevokeAdmin("main", email)
	}
	return was, nil
}
