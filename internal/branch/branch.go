// SPDX-License-Identifier: AGPL-3.0-or-later

// Package branch implements instant copy-on-write database branching on ZFS.
//
// Each branch is a `zfs clone` of a parent dataset, served by its own Postgres
// container. Cloning is O(1) and space-efficient (copy-on-write), so a branch
// is created in seconds regardless of database size — the parent is untouched
// and the branch only stores the blocks it changes.
//
// This runs inside the Linux dev VM (ZFS + Docker). zfs and docker need root
// there, so privileged commands are run through sudo (passwordless in Lima).
package branch

import (
	"context"
	"errors"
	"fmt"
	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/brand"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/thefoxbyte/foxbyte/internal/ledger"
	"github.com/thefoxbyte/foxbyte/internal/secrets"
)

const (
	mountBase = mountRoot + "/branches"
	network   = "dbnet"
	// Throwaway loader images used by the migration adapters, run on the shared
	// network so they can reach both the source and the target instance.
	// pgloaderImage is built locally on first use — Debian packages pgloader for
	// both amd64 and arm64, unlike the amd64-only Docker Hub image.
	pgloaderImage = "dbengine/pgloader:local" // MariaDB / MySQL ≤5.7 → Postgres
	mysqlImage    = "mysql:8"                 // client + mysqldump; speaks the MySQL 8.x protocol pgloader can't
	mongoImage    = "mongo:7"                 // ships mongosh for enumerating/exporting collections
	pgUser        = "dbadmin"
	pgDatabase    = "appdb"
	pgUID         = "999" // the postgres user's uid inside the official image

	// Names written into Docker and object storage. They carry no product name
	// on purpose: the product has been renamed twice, and each time anything
	// branded in an existing install had to be migrated or thrown away. These
	// are frozen (see brand.json and docs/branding.md).
	containerPrefix = "pg-"
	walBucket       = "wal-archive"
	objStoreVolume  = "objstore-data"
	// objStoreEndpoint is where wal-g and mc reach the object store. It follows
	// objStore: when the container was renamed and this was not, WAL archiving,
	// backups and restores all failed to resolve the host.
	objStoreEndpoint = "http://" + objStore + ":9000"
	objStoreWait     = 60 // seconds to wait for the object store before giving up
)

// The same names, exported: the uninstaller removes what the engine creates, and
// both must mean the same thing. Frozen and brand-free (see docs/branding.md).
const (
	// Database and ClientRole are what the Gateway must log clients into; it
	// used to spell them out again, and after a rename it connected to a
	// database that no longer existed.
	Database        = pgDatabase
	Superuser       = pgUser
	ClientRole      = "db_client"
	ContainerPrefix = containerPrefix
	ObjStore        = objStore
	ObjStoreVolume  = objStoreVolume
	Network         = network
	WALBucket       = walBucket
	ManagedLabel    = managedLabel
)

// Credentials are generated per install (internal/secrets), not hardcoded. The
// engine sets them on the containers it starts; the gateway reads the same
// Postgres password to authenticate to the backend.
func pgPass() string    { return secrets.Load().PGPassword }
func minioUser() string { return secrets.Load().MinioUser }
func minioPass() string { return secrets.Load().MinioPassword }

func dataset(name string) string    { return datasetBase + "/" + name }
func mountpoint(name string) string { return mountBase + "/" + name }
func container(name string) string  { return containerPrefix + name }
func snapFor(parent, name string) string {
	return dataset(parent) + "@for-" + name
}

// restartPolicy keeps a long-lived container running: Docker starts it again if
// its process dies, and after the machine or the engine VM reboots. Nothing was
// supervised before, so a Postgres that crashed stayed down until someone noticed
// and ran `fox start` (audit v2 G27, the half that matters on one machine).
//
// "unless-stopped", not "always": a container stopped on purpose — `fox stop`, or
// suspending a branch — must stay stopped. The restore and branch-before
// containers deliberately do not carry it; they do one job and are thrown away,
// and bringing them back after a reboot would resurrect a database nobody asked
// for.
var restartPolicy = []string{"--restart", "unless-stopped"}

// Nothing the engine shells out to used to have a deadline (audit v2 G30). A
// docker daemon that stopped answering, an object store that accepted a
// connection and then went quiet, a psql waiting on a lock — any of them left
// `fox` sitting there for ever, with no output and nothing to read. Every
// command now runs under a context, so it is stopped and the failure says which
// command it was and how long it waited.
//
// Tiers, because one deadline cannot fit every case: a base backup of a large
// database legitimately runs for a long time, while `docker inspect` answering
// slowly means something is wrong. The numbers are deliberately generous — the
// point is to bound a hang, not to cut work short — and FOX_EXEC_TIMEOUT tunes
// them, with "off" restoring the old unbounded behaviour.
const (
	// execLong covers whatever streams its progress: base backups, imports,
	// restores, image builds and pulls.
	execLong = 60 * time.Minute
	// execQuick covers answering a question: inspect, ps, zfs list, a psql -tAc,
	// a backup listing, a small object copy.
	execQuick = 10 * time.Minute
	// execClean covers best-effort cleanup, which is never long.
	execClean = 2 * time.Minute
	// execProbe covers asking something that may not be there at all, where an
	// answer that comes late is worth nothing. It is the one tier measured in
	// seconds, because its caller is `fox check`: that is the command somebody
	// runs when the install is already broken, and a line saying a thing could
	// not be determined is worth more there than a correct line that never
	// appears.
	//
	// It has to stay comfortably under the deadline `check` puts on a whole
	// line (FOX_CHECK_TIMEOUT, ten seconds), so that the probe gives up first:
	// the one that gives up first is the one that gets to say why, and the only
	// one that can clean up the container it started.
	execProbe = 5 * time.Second
)

// EnvExecTimeout tunes the long deadline (a duration such as "30m"), or switches
// every deadline off with "off".
const EnvExecTimeout = "EXEC_TIMEOUT"

// execTimeout is d, adjusted by FOX_EXEC_TIMEOUT. A shorter setting applies to
// every tier, so one number can tighten the lot; a longer one only raises the
// long tier, since nothing quick becomes slow legitimately.
func execTimeout(d time.Duration) time.Duration {
	v := strings.ToLower(strings.TrimSpace(brand.Getenv(EnvExecTimeout)))
	switch v {
	case "":
		return d
	case "off", "0", "false", "no":
		return 0
	}
	set, err := time.ParseDuration(v)
	if err != nil || set <= 0 {
		return d
	}
	if d == execLong || set < d {
		return set
	}
	return d
}

// sudoCmd prepares a privileged command bounded by d. The returned context is
// nil when deadlines are switched off.
func sudoCmd(d time.Duration, name string, args ...string) (*exec.Cmd, context.Context, context.CancelFunc) {
	full := append([]string{name}, withAppArmor(name, args)...) // the containers' profile (apparmor.go)
	t := execTimeout(d)
	if t <= 0 {
		return exec.Command("sudo", full...), nil, func() {}
	}
	ctx, cancel := context.WithTimeout(context.Background(), t)
	cmd := exec.CommandContext(ctx, "sudo", full...)
	// Without this, a killed child that leaves a pipe open keeps Wait blocked —
	// the hang this is meant to end, one level down. Killing sudo does not kill
	// the docker client under it, so a hung dockerd reaches this every time, and
	// a probe measured in seconds must not then wait ten more.
	cmd.WaitDelay = 10 * time.Second
	if t <= execProbe {
		cmd.WaitDelay = time.Second
	}
	return cmd, ctx, cancel
}

// execErr turns a deadline into a sentence naming the command and the wait.
func execErr(ctx context.Context, d time.Duration, name string, err error) error {
	if err == nil || ctx == nil || !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return err
	}
	return fmt.Errorf("%s did not finish within %s and was stopped (set %s to change that, or %s=off)",
		name, execTimeout(d), brand.EnvName(EnvExecTimeout), brand.EnvName(EnvExecTimeout))
}

// run executes a privileged command and streams output to the terminal.
func run(name string, args ...string) error {
	defer noteIfChange(name, args)
	cmd, ctx, cancel := sudoCmd(execLong, name, args...)
	defer cancel()
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return execErr(ctx, execLong, name, cmd.Run())
}

// runQuiet is run for a command whose output is not for the person running
// fox: what it prints is kept, and shown only inside the error if it fails.
// `docker start <c>` prints the container's name; through run, a command that
// woke a suspended branch put that name on its own stdout, ahead of its JSON
// (the nightly suite's erasure checks read "pg-…" where JSON should start).
func runQuiet(name string, args ...string) error {
	defer noteIfChange(name, args)
	cmd, ctx, cancel := sudoCmd(execLong, name, args...)
	defer cancel()
	out, err := cmd.CombinedOutput()
	if err = execErr(ctx, execLong, name, err); err != nil {
		if o := strings.TrimSpace(string(out)); o != "" {
			return fmt.Errorf("%w: %s", err, o)
		}
	}
	return err
}

// quiet executes a privileged command, discarding output and errors. Used for
// best-effort cleanup where "not found" is not a failure.
func quiet(name string, args ...string) {
	defer noteIfChange(name, args)
	cmd, _, cancel := sudoCmd(execClean, name, args...)
	defer cancel()
	_ = cmd.Run()
}

// execSudo prepares a privileged command for a caller that wires its own input
// or output. Deliberately without a deadline: its callers are an interactive psql
// shell, which should last as long as the person wants, and the piped halves of
// an import or export, whose length is the size of the data.
func execSudo(name string, args ...string) *exec.Cmd {
	return exec.Command("sudo", append([]string{name}, withAppArmor(name, args)...)...)
}

// capture runs a privileged command and returns its trimmed stdout.
//
// Parsing stays on stdout, because callers split it on separators and a NOTICE
// or a docker warning must not reach them — but a failure keeps stderr, since
// "exit status 1" on its own says nothing anybody can act on. `fox check`'s
// Blackbox line could only report "cannot verify the record: verify query: exit
// status 1" while psql had written the reason to the other stream, and that is
// the one line a person reads when they are asking whether their audit record
// is intact. cmd.Output() already collects stderr into ExitError.Stderr; it was
// simply dropped.
//
// Safe to surface because the engine keeps credentials out of argv and in env
// files — the invariant TestNoPasswordOnCommandLines holds — so a command's own
// text, which is what it echoes on failure, carries no secret. Checked rather
// than assumed: no capture call passes a password, a conninfo or a secret.
func capture(name string, args ...string) (string, error) {
	defer noteIfChange(name, args)
	cmd, ctx, cancel := sudoCmd(execQuick, name, args...)
	defer cancel()
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), execErr(ctx, execQuick, name, withStderr(err))
}

// stderrShown bounds what reaches an error message. The callers that print one
// mostly print its first line, and an unbounded paste of psql's LINE/caret
// detail would push the part that matters off the end of a terminal.
const stderrShown = 300

// withStderr adds what a failing command wrote to stderr to its error.
//
// One line: the first that says anything. psql puts the sentence worth reading
// first ("connection refused", `relation "x" does not exist`) and the detail
// after it, and keeping it to one line is what lets every caller carry on
// treating an error as a phrase it can wrap.
//
// A deadline is not touched here — execErr says something better about it than
// a killed command's half-written stderr would.
func withStderr(err error) error {
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return err
	}
	if line := stderrLine(ee.Stderr); line != "" {
		return fmt.Errorf("%w: %s", err, line)
	}
	return err
}

// stderrLine is the first line of stderr worth repeating, bounded. Pure, and
// tested, because the cases that matter — nothing written, a leading blank
// line, a sudo banner, something far too long — all arrive from outside the
// process and none of them should produce a useless or unreadable error.
func stderrLine(b []byte) string {
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		// By rune, not by byte: a message is text, and cutting one in half
		// mid-character would print a replacement glyph instead of a letter.
		if r := []rune(l); len(r) > stderrShown {
			return string(r[:stderrShown]) + "…"
		}
		return l
	}
	return ""
}

func datasetExists(ds string) bool {
	cmd, _, cancel := sudoCmd(execQuick, "zfs", "list", "-H", "-o", "name", ds)
	defer cancel()
	return cmd.Run() == nil
}

// ensureNetwork creates the shared docker network (idempotent) so Postgres
// containers can reach MinIO by name.
func ensureNetwork() error {
	if exec.Command("sudo", "docker", "network", "inspect", network).Run() == nil {
		return nil
	}
	return run("docker", "network", "create", network)
}

// startContainer (re)starts the Postgres container for a branch, bind-mounting
// its ZFS dataset as the data directory. The primary ("main") additionally
// archives WAL to object storage (MinIO); branches do not archive — they are
// ephemeral copy-on-write clones.
func startContainer(name string, primary bool) error {
	img := pgImage()
	if err := checkDataMajor(name, dataMajor(name), img); err != nil {
		return err
	}
	removeContainer(container(name))
	// On an encrypted install the bind is of pgdata, which a new dataset
	// does not have yet (atrest.go).
	if err := ensurePGData(mountpoint(name)); err != nil {
		return err
	}
	args := []string{"run", "-d",
		"--name", container(name),
		"--network", network,
		"--label", managedLabel,
		"-e", "POSTGRES_USER=" + pgUser,
		"--env-file", pgEnvFile(),
		"-e", "POSTGRES_DB=" + pgDatabase,
		"-e", "PGDATA=/var/lib/postgresql/data/pgdata",
	}
	args = append(args, pgDataMount(mountpoint(name))...)
	args = append(args, restartPolicy...)
	// The masking keys, read-only, once masking is set up (mask.go).
	args = append(args, maskMount(name)...)
	// The audit log's directory, outside the data directory, which a clone
	// would copy. Made first: a logging process that cannot write its file
	// stops the server starting.
	if AuditOn() {
		if err := ensureAuditDir(name); err != nil {
			return err
		}
		args = append(args, auditMount(name)...)
	}
	// Branch Postgres is reached by the in-guest gateway over the docker network
	// (BackendAddr -> containerIP), so no host port is published by default. That
	// keeps branch databases unreachable from outside the VM, where a direct
	// connection would bypass the gateway, its API key, TLS, and ledger
	// attribution. FOX_DEBUG_PORTS publishes a host port for debugging.
	if brand.Getenv("DEBUG_PORTS") != "" {
		if primary {
			args = append(args, "-p", loopbackPort("5432", "5432"))
		} else {
			args = append(args, "-p", loopbackPort("0", "5432"))
		}
	}
	if primary {
		args = append(args, walgEnv()...)
		args = append(args, "-e", "WALG_COMPRESSION_METHOD=lz4")
		// A primary somebody published for a standby on another machine: the
		// host port, bound to the one address rather than every interface, and
		// the certificate it serves. Both are fixed when a container is made,
		// which is why `node expose` restarts main. Off on every install that
		// has not asked (node.go).
		if e, ok := CurrentExposure(); ok {
			args = append(args, exposePublish(e, true)...)
			args = append(args, exposeMount(true)...)
		}
	}
	args = append(args, img)
	args = append(args, postgresArgs(primary, imageMajor(img))...)
	if primary {
		args = append(args, exposeArgs(Exposed())...)
	}
	// `docker run -d` answers with the container id, which was the last thing
	// `fox branch create` printed — a 64-character hash where a person wanted the
	// branch's name and how to reach it. The id is kept for a failure, where it is
	// the only clue.
	if out, err := captureCombined("docker", args...); err != nil {
		return fmt.Errorf("starting the container for %q: %w\n%s", name, err, strings.TrimSpace(out))
	}
	return nil
}

// postgresArgs is the command line a container's Postgres is started with.
//
// Extracted so the change feed's settings have one place to be added and one
// place to be tested. The shape to preserve, and the reason this is additive:
// with the feed off, a primary gets exactly the five settings it always got, in
// the order it always got them, and a branch gets no command line at all — the
// image's own default. Anything else would restart every database on upgrade
// for a feature nobody asked for.
//
// major is the PostgreSQL major of the image about to run, because two of these
// settings do not exist on every supported major and an unrecognised setting is
// fatal. Passed in rather than read here so this stays a pure function of what
// is being started, testable without a pool.
func postgresArgs(primary bool, major string) []string {
	// And, with audit on, pgAudit and the log's settings, added last, so with
	// it off nothing above changes by a byte (audit.go).
	return withAudit(realtimeArgs(primary, major))
}

// realtimeArgs is the command line as the change feed decides it.
func realtimeArgs(primary bool, major string) []string {
	if !RealtimeOn() {
		if !primary {
			return nil
		}
		return primaryArgs("replica")
	}
	// The budget is what makes durable replay safe: past it Postgres
	// invalidates an abandoned slot instead of holding WAL for it forever,
	// which on a pool shared with main is how a closed laptop takes a database
	// read-only. See WALKeepSize.
	keep := "max_slot_wal_keep_size=" + WALKeepSize()
	if !primary {
		// A branch has never been given a command line. `postgres` has to lead
		// it, or docker takes the first flag for the command — and
		// listen_addresses is stated rather than inherited, because a branch is
		// reached over the docker network and should say so.
		//
		// No slot synchronisation: a branch is a clone, never a standby, so it
		// has no standby of its own to carry its slots. The settings would be
		// inert rather than harmful, which is a worse thing to leave for the
		// next reader than nothing.
		return []string{"postgres",
			"-c", "wal_level=logical",
			"-c", keep,
			"-c", "listen_addresses=*",
		}
	}
	// Slot synchronisation, so a subscriber survives a failover.
	//
	// A logical slot lives on the primary. Promote a standby and the slot is
	// gone with the old primary, so every subscriber is told to resync and
	// re-reads everything — at the worst possible moment, because a failover is
	// already a bad day. PostgreSQL 17 added slots that follow a promotion.
	//
	// These are the arguments both main and the HA standby run with
	// (standbyRunArgs), and both get them on purpose. They do nothing on a
	// primary, and which container *is* the primary changes: `ha failover`
	// promotes the standby, `ha failback` makes main a standby again. Giving
	// them only to the standby would mean a failed-back main quietly stopped
	// synchronising slots, which is exactly the kind of thing nobody notices
	// until the second failover.
	//
	// synchronized_standby_slots is deliberately NOT set. It makes logical WAL
	// senders *wait for* the slots it names, so naming one that does not exist
	// stops decoding altogether — a setting that turns a missing standby into a
	// stalled feed does not belong in a default.
	args := append(primaryArgs("logical"), "-c", keep)
	if slotSyncSupported(major) {
		args = append(args, "-c", "hot_standby_feedback=on", "-c", "sync_replication_slots=on")
	}
	return args
}

// primaryArgs is the primary's five settings, with wal_level named once.
//
// Postgres does take the last of a repeated -c, but a setting that decides
// whether the write-ahead log can be decoded at all is not a thing to leave
// resting on precedence: stated once, it is either right or obviously wrong.
func primaryArgs(walLevel string) []string {
	return []string{
		"postgres",
		"-c", "wal_level=" + walLevel,
		"-c", "archive_mode=on",
		"-c", "archive_command=wal-g wal-push %p",
		"-c", fmt.Sprintf("archive_timeout=%d", archiveTimeoutSeconds),
		"-c", "listen_addresses=*",
	}
}

func waitReady(name string) error {
	// Probed over TCP, deliberately, not the Unix socket.
	//
	// On a container's first start the Postgres entrypoint runs initdb against a
	// *temporary* server so it can create the database and run init scripts. That
	// server listens on the Unix socket but is started with listen_addresses='',
	// so a socket probe reports ready while the real cluster does not yet exist.
	// The engine then connects and gets either `database "foxbyte" does not
	// exist` or, if it lands in the window where the entrypoint stops the
	// temporary server, `the database system is shutting down` — which is exactly
	// how setup failed on a fresh Windows machine.
	//
	// TCP is refused for the whole of that window and accepted only once the real
	// server is up, which is the condition actually wanted here. Measured on a
	// fresh container: at the first socket-ready sample TCP still reported
	// "Connection refused" on every attempt, and the socket query failed with one
	// of the two errors above.
	deadline := time.Now().Add(60 * time.Second)
	for {
		if exec.Command("sudo", "docker", "exec", container(name),
			"pg_isready", "-h", "127.0.0.1", "-U", pgUser, "-d", pgDatabase).Run() == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("branch %q did not become ready in time", name)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// Init creates the primary "main" dataset (if absent) and starts its Postgres
// container. On first run Postgres initializes a fresh cluster on the dataset.
func Init() error {
	if err := ensureNetwork(); err != nil {
		return err
	}
	// A promotion a crash interrupted is settled first, so the marker read
	// below names the server that really is the primary (ha.go).
	if err := settlePromotion(); err != nil {
		return err
	}
	// After `fox ha failover` the promoted standby is the primary; the old main
	// must stay stopped.
	if PrimaryContainer() == container("standby") {
		if err := ensurePromotedStandby(); err != nil {
			return err
		}
		guardSyncAtStartup()
		return nil
	}
	// A main made under Docker's AppArmor profile by an earlier fox is made
	// again below, from its data, under FoxByte's (apparmor.go): on the kernels
	// that profile is for, it is "running" and will never answer.
	if ContainerState("main") == "running" && !appArmorStale(container("main")) {
		// Before the first write, and before anything below it: see
		// guardSyncAtStartup. A commit that waits for a standby `fox stop`
		// removed never returns, and every line after this one is a commit.
		guardSyncAtStartup()
		if err := syncRolePassword("main"); err != nil { // ensure the role matches the generated secret
			return err
		}
		activeStorage().protectPrimary()
		if err := InstallLedger("main"); err != nil { // ensure the ledger is present
			return err
		}
		ensureLedgerV2BestEffort("main")
		return finishMain()
	}
	store := activeStorage()
	if !store.exists("main") {
		if err := store.createEmpty("main"); err != nil {
			return err
		}
		// A main made afresh has a Blackbox of its own: a record kept from
		// the one before (its data removed, this machine's state kept) would
		// report its entries as removed (B2).
		forgetBlackboxHead("main")
	}
	if err := run("chown", "-R", pgUID+":"+pgUID, mountpoint("main")); err != nil {
		return err
	}
	if err := startContainer("main", true); err != nil {
		return err
	}
	if err := waitReady("main"); err != nil {
		return err
	}
	// The same guard as the already-running path above, for the same reason:
	// main has just come up carrying whatever postgresql.auto.conf says, and
	// everything below this line is a commit.
	guardSyncAtStartup()
	// The data dir may have been initialized with a different POSTGRES_PASSWORD
	// (an older install, or before per-install secrets existed). Sync the role
	// password to the generated secret so the gateway's TCP login matches.
	if err := syncRolePassword("main"); err != nil {
		return err
	}
	// Reserve pool space for the primary so branches can't take it read-only
	// (idempotent — also applies on an upgrade of an existing install).
	store.protectPrimary()
	// Install the Blackbox into main; every branch (a ZFS clone) inherits it.
	if err := InstallLedger("main"); err != nil {
		return err
	}
	ensureLedgerV2BestEffort("main")
	return finishMain()
}

// finishMain is the end of every start of main: the client role's password,
// then who may change main (mainwrite.go), applied again so that grants made to
// db_client by hand since the last start reach main's readers too.
func finishMain() error {
	if err := syncAppRole("main"); err != nil {
		return err
	}
	applyMainWriteAtStart()
	return nil
}

// syncAppRole sets the non-superuser client role's password (its own, derived
// from the install secret), so the gateway can log clients in as it. The role
// is created by the ledger install (roles are cluster-global and travel with a
// branch's clone).
func syncAppRole(name string) error {
	return psqlStdin(name, fmt.Sprintf("ALTER ROLE db_client WITH LOGIN PASSWORD %s;", quoteLiteral(ClientRolePassword())))
}

// appRoleSynced records the branches whose client-role password this process
// has set. A branch cloned before 22 Sep 2026 carries the old password (the
// install secret) until something sets it, so whatever logs in as db_client
// calls EnsureAppRole first.
var appRoleSynced sync.Map

// forgetBranchRoles drops what this process remembers about a branch's login
// roles. A branch made, deleted and made again under the same name is a fresh
// clone: it carries only the roles main had when it was cloned. Without this,
// the caches still said "already provisioned" and the Gateway or the console
// tried to log in as a role the new branch does not have — which Postgres
// reports as "password authentication failed", not as a missing role.
// ForgetUserRole drops this process's memory that email's login role is
// already on the branch. The memory is not shared with the process that
// deleted and recreated the branch, so a gateway that logged in once still
// believes the role is there. The next password failure has to provision
// it again; otherwise Postgres reports "password authentication failed"
// for a role the new clone does not have, until this process restarts.
func ForgetUserRole(branchName, email string) {
	if branchName == "" {
		branchName = "main"
	}
	prefix := branchName + "\x00" + email + "\x00"
	ensuredRoles.Range(func(k, _ any) bool {
		if s, ok := k.(string); ok && strings.HasPrefix(s, prefix) {
			ensuredRoles.Delete(k)
		}
		return true
	})
}

func forgetBranchRoles(name string) {
	appRoleSynced.Delete(name)
	agentRolesReady.Range(func(k, _ any) bool {
		if s, ok := k.(string); ok && strings.HasPrefix(s, name+"\x00") {
			agentRolesReady.Delete(k)
		}
		return true
	})
	prefix := name + "\x00"
	ensuredRoles.Range(func(k, _ any) bool {
		if s, ok := k.(string); ok && strings.HasPrefix(s, prefix) {
			ensuredRoles.Delete(k)
		}
		return true
	})
}

// EnsureAppRole sets a branch's client-role password once per process.
func EnsureAppRole(name string) error {
	if name == "" {
		name = "main"
	}
	if _, ok := appRoleSynced.Load(name); ok {
		return nil
	}
	if err := syncAppRole(name); err != nil {
		return err
	}
	appRoleSynced.Store(name, struct{}{})
	return nil
}

// ensuredRoles caches which (branch, email) per-user roles this process has
// already provisioned, so the create runs at most once each.
var ensuredRoles sync.Map

// EnsureUserRole makes sure a per-user login role named for email exists on the
// branch's Postgres, so the gateway can log a client in AS that role — and the
// ledger can read session_user as the actor, an identity the client cannot forge
// (SET ROLE does not change session_user). The role is a member of db_client
// (inherits its data access) and defaults its current role to db_client, so
// object ownership and RLS stay shared exactly as before.
func EnsureUserRole(branchName, email string) error {
	if branchName == "" {
		branchName = "main"
	}
	// Masked or not is part of the key: an admin masking an account changes
	// what its role must be, in every process that makes roles (mask.go).
	maskedHere := accountMasked(branchName, email)
	audited := readsAudited(branchName, email)
	state := "plain"
	switch {
	case maskedHere:
		state = "masked"
	case audited:
		state = "unmasked" // an unmask holder: real values, reads audited
	}
	// Whether it may change the branch is part of the key too: on main a
	// role may not, until it is granted write (mainwrite.go).
	write, err := mainWriteFor(branchName, email)
	if err != nil {
		return err
	}
	k := branchName + "\x00" + email + "\x00" + state + "\x00" + fmt.Sprint(write)
	if _, ok := ensuredRoles.Load(k); ok {
		return nil
	}
	// One at a time per branch and role, and the one that waited finds the
	// work done (roleguard.go).
	defer lockRole("user\x00" + branchName + "\x00" + email)()
	if _, ok := ensuredRoles.Load(k); ok {
		return nil
	}
	sql := userRoleSQL(email, UserRolePassword(email))
	switch {
	case maskedHere:
		sql = maskedRoleSQL(email, UserRolePassword(email))
	case MaskOn():
		// Unmasked, or exempt here: a role once a masked reader's is made an
		// ordinary account's again, its reads audited if it holds unmask here.
		sql += "\n" + unmaskedRoleSQL(email) + "\n" + auditedReadsSQL(email, audited)
	}
	// In db_client or main's reader. Off main always db_client: a branch is
	// cloned with main's roles, readers included, and belongs to its owner.
	sql += "\n" + mainAccessSQL(write, nil, []string{email})
	if err := provisionRole(branchName, sql); err != nil {
		return err
	}
	ensuredRoles.Store(k, struct{}{})
	return nil
}

// userRoleSQL makes a person's login role if it is missing and sets its
// password, tolerating another session doing the same at that moment. A role
// that main has made read-only (in db_main_reader, mainwrite.go) keeps acting
// as the reader: only mainAccessSQL moves a role between the two.
func userRoleSQL(email, password string) string {
	return retryingRoleDO(fmt.Sprintf("r text := %s;", bodyLiteral(email)), fmt.Sprintf(`      IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
        EXECUTE format('CREATE ROLE %%I LOGIN NOSUPERUSER NOCREATEROLE NOCREATEDB INHERIT IN ROLE db_client', r);
      END IF;
      EXECUTE format('ALTER ROLE %%I WITH LOGIN PASSWORD %%L', r, %s);
      IF NOT EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.roleid = to_regrole('%s')
                       AND m.member = (SELECT oid FROM pg_roles WHERE rolname = r)) THEN
        EXECUTE format('ALTER ROLE %%I SET role = db_client', r);
      END IF;`, bodyLiteral(password), MainReaderRole))
}

// syncRolePassword sets the Postgres role password to the per-install secret.
// It connects over the container's local socket (trust auth), so it works even
// when the stored password differs from the current secret.
func syncRolePassword(name string) error {
	return psqlStdin(name, fmt.Sprintf("ALTER USER %s WITH PASSWORD %s;", pgUser, quoteLiteral(pgPass())))
}

// quoteLiteral renders s as a single-quoted SQL string literal (doubling any
// embedded quotes). The generated password is hex, but quote defensively.
//
// A NUL byte is dropped: Postgres text cannot hold one, so a value with one
// could never match anything, and psql reads its input as C strings, so a NUL
// would cut the line short and leave the quote it is in unterminated.
func quoteLiteral(s string) string {
	return "'" + strings.ReplaceAll(strings.ReplaceAll(s, "\x00", ""), "'", "''") + "'"
}

// bodyLiteral renders s as a SQL expression whose value is s and whose text
// holds no '$'. Every value placed inside a dollar-quoted body (DO $$ … $$,
// $do$ … $do$) must go through it, never through quoteLiteral alone.
//
// A single-quoted literal is only safe inside a dollar-quoted body as long as
// it cannot contain the body's closing tag. A value holding "$$" (or "$do$")
// would end the body early, and everything after it would be read as SQL, or
// as psql meta-commands, by a session that is the superuser. Writing each '$'
// as chr(36) means no tag can ever appear, whatever tag the body uses. The
// result is an expression, so it fits anywhere a DO body takes a value
// (DECLARE … :=, format() arguments, VALUES, comparisons), not where only a
// bare literal is allowed.
func bodyLiteral(s string) string {
	if !strings.Contains(s, "$") {
		return quoteLiteral(s)
	}
	parts := strings.Split(s, "$")
	for i, p := range parts {
		parts[i] = quoteLiteral(p)
	}
	return "(" + strings.Join(parts, " || chr(36) || ") + ")"
}

// BodyLiteral is bodyLiteral for packages that build DO blocks of their own.
func BodyLiteral(s string) string { return bodyLiteral(s) }

// removeContainer removes a container and the anonymous volumes Docker made
// for it (docker rm -f -v), whether it is running or not.
//
// Without -v every removal left a volume behind. The Postgres image declares
// VOLUME /var/lib/postgresql and a branch mounts its dataset one level down,
// at /var/lib/postgresql/data, so Docker gave each container an anonymous
// volume for the parent: a branch deleted, a stop and start, a failback each
// left one, and a `fox backup verify` left its whole restored copy of main
// (found 20 Oct 2026, when the test VM's disk filled with 2,284 of them).
// Named volumes are never removed by -v: the object store's data, the WAL
// archive and the backups, stay.
func removeContainer(name string) {
	quiet("docker", "rm", "-f", "-v", name)
}

// psqlStdin runs a (possibly multi-statement) SQL script on a branch's Postgres
// by piping it to psql over stdin, aborting on the first error.
func psqlStdin(name, sql string) error {
	cmd := exec.Command("sudo", "docker", "exec", "-i",
		"--env-file", pgEnvFile(), container(name),
		"psql", "-U", pgUser, "-d", pgDatabase, "-v", "ON_ERROR_STOP=1", "-q")
	cmd.Stdin = strings.NewReader(sql)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// InstallLedger installs (or upgrades) the Blackbox into a branch. It is
// idempotent and safe to run repeatedly.
func InstallLedger(name string) error {
	return psqlStdin(name, ledger.Schema)
}

// Ledger prints a branch's Blackbox (most recent first) — the RECORD layer:
// every DDL change, attributed and policy-checked.
func Ledger(name string, limit int) error {
	if name == "" {
		name = "main"
	}
	if limit <= 0 {
		limit = 50
	}
	// "for": who the change was made for, where an application said so
	// (application identity), beside "actor", who made it.
	appCols, appJoin := AppForSQL("l", compromisedNow())
	q := fmt.Sprintf(`SELECT time, actor,
		CASE WHEN app_state = 'none' AND app_note IS NOT NULL THEN 'none: ' || app_note
		     WHEN app_state IS NOT NULL AND app_state <> 'none' THEN coalesce(app_for || ', ' || app_state, app_state)
		     WHEN session_for IS NOT NULL THEN 'session for ' || session_for
		     ELSE '-' END AS "for",
		kind, tool, command, object, status, risk FROM (
		SELECT to_char(l.at,'MM-DD HH24:MI:SS') AS time, l.at AS sort_at,
		coalesce(l.actor,'-') AS actor, l.actor_kind AS kind, coalesce(l.tool,'-') AS tool,
		l.command_tag AS command, coalesce(l.object_identity,'') AS object,
		l.status, coalesce(l.risk,'') AS risk, %s
		FROM bb.schema_ledger l%s ORDER BY l.at DESC LIMIT %d) e ORDER BY sort_at DESC`, appCols, appJoin, limit)
	return run("docker", "exec", "--env-file", pgEnvFile(), container(name),
		"psql", "-U", pgUser, "-d", pgDatabase, "-P", "pager=off", "-c", q)
}

// ledgerVerifySQL recomputes each row's hash from the previous row's and this
// row's fields, and checks the chain linkage, returning:
//
//	legacy | chained | broken | first_broken_id
//
// It reads every entry's statement, which only the superuser may (audit
// PRIV-3), so it is what `fox ledger verify` runs, and it works on a branch
// whose Blackbox predates bb.ledger_verify.
const ledgerVerifySQL = `WITH v AS (
  SELECT id, prev_hash, row_hash, bb._ledger_hash(s.*) AS recomputed,
         lag(row_hash) OVER (ORDER BY id) AS prev_link
  FROM bb.schema_ledger s WHERE row_hash IS NOT NULL)
SELECT (SELECT count(*) FROM bb.schema_ledger WHERE row_hash IS NULL) AS legacy,
       count(*) AS chained,
       count(*) FILTER (WHERE row_hash <> recomputed OR prev_hash IS DISTINCT FROM coalesce(prev_link,'')) AS broken,
       coalesce(min(id) FILTER (WHERE row_hash <> recomputed OR prev_hash IS DISTINCT FROM coalesce(prev_link,''))::text,'') AS first_broken
FROM v`

// ledgerVerifySealedSQL is ledgerVerifySQL on a Blackbox with seals (F4): an
// entry an erasure redacted counts by the hash it was chained with when its
// seal holds, as bb.ledger_verify does.
const ledgerVerifySealedSQL = `WITH v AS (
  SELECT s.id, s.prev_hash, s.row_hash,
         CASE WHEN z.id IS NOT NULL AND z.orig_row_hash = s.row_hash
                   AND z.seal = bb._seal(z.orig_row_hash, bb._ledger_hash(s.*))
              THEN s.row_hash ELSE bb._ledger_hash(s.*) END AS recomputed,
         lag(s.row_hash) OVER (ORDER BY s.id) AS prev_link
  FROM bb.schema_ledger s LEFT JOIN bb.ledger_seals z ON z.id = s.id WHERE s.row_hash IS NOT NULL)
SELECT (SELECT count(*) FROM bb.schema_ledger WHERE row_hash IS NULL) AS legacy,
       count(*) AS chained,
       count(*) FILTER (WHERE row_hash <> recomputed OR prev_hash IS DISTINCT FROM coalesce(prev_link,'')) AS broken,
       coalesce(min(id) FILTER (WHERE row_hash <> recomputed OR prev_hash IS DISTINCT FROM coalesce(prev_link,''))::text,'') AS first_broken
FROM v`

// LedgerVerifySQL is the same check for a client session, such as the
// console's, which runs as db_client: bb.ledger_verify does it as the
// Blackbox's owner and returns the same four columns. A branch whose Blackbox
// predates it needs `fox ledger upgrade <branch>`.
const LedgerVerifySQL = `SELECT legacy, chained, broken, first_broken FROM bb.ledger_verify()`

// LedgerVerify recomputes the ledger's hash chain and returns a human-readable
// summary. A non-nil error means the chain is broken (a row was deleted or
// edited after the fact) — the message says where.
func LedgerVerify(name string) (string, error) {
	if name == "" {
		name = "main"
	}
	q := ledgerVerifySQL
	if ledgerSeals(name) {
		q = ledgerVerifySealedSQL
	}
	out, err := capture("docker", "exec", "--env-file", pgEnvFile(), container(name),
		"psql", "-U", pgUser, "-d", pgDatabase, "-tA", "-F", "|", "-c", q)
	if err != nil {
		return "", fmt.Errorf("verify query: %w", err)
	}
	f := strings.Split(strings.TrimSpace(out), "|")
	if len(f) < 3 {
		return "", fmt.Errorf("unexpected verify output: %q", out)
	}
	legacy, chained, broken := f[0], f[1], f[2]
	firstBroken := ""
	if len(f) >= 4 {
		firstBroken = f[3]
	}
	if broken != "0" {
		return "", fmt.Errorf("ledger TAMPERED — %s of %s chained rows fail verification (first at id %s)",
			broken, chained, firstBroken)
	}
	msg := fmt.Sprintf("ledger intact — %s rows hash-chained and verified", chained)
	if legacy != "0" && legacy != "" {
		msg += fmt.Sprintf("; %s earlier row(s) predate tamper-evidence and are unchained", legacy)
	}
	return msg, nil
}

// captureCombined runs a privileged command and returns its combined
// stdout+stderr, so a failing psql includes the server's error text.
func captureCombined(name string, args ...string) (string, error) {
	defer noteIfChange(name, args)
	cmd, ctx, cancel := sudoCmd(execQuick, name, args...)
	defer cancel()
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), execErr(ctx, execQuick, name, err)
}

// QueryText runs SQL on a branch and returns psql's rendered output (used by the
// MCP run_sql tool and other capture callers). On failure the returned string is
// psql's error message.
func QueryText(name, sql string) (string, error) {
	if name == "" {
		name = "main"
	}
	out, err := captureCombined("docker", "exec", "--env-file", pgEnvFile(), container(name),
		"psql", "-U", pgUser, "-d", pgDatabase, "-P", "pager=off", "-c", sql)
	if err != nil {
		return out, fmt.Errorf("%s", out)
	}
	return out, nil
}

// LedgerText returns a branch's recent Blackbox entries as rendered text —
// the "show me what I changed" view for an agent.
func LedgerText(name string, limit int) (string, error) {
	if limit <= 0 {
		limit = 50
	}
	q := fmt.Sprintf(`SELECT to_char(at,'MM-DD HH24:MI:SS') AS time,
		coalesce(actor,'-') AS actor, actor_kind AS kind, command_tag AS command,
		coalesce(object_identity,'') AS object, status, coalesce(risk,'') AS risk
		FROM bb.schema_ledger ORDER BY at DESC LIMIT %d`, limit)
	return QueryText(name, q)
}

// ErrParentNotFound: a branch was asked to be created from one that doesn't exist.
var ErrParentNotFound = errors.New("no branch to create from")

// Create makes an instant copy-on-write branch of parent (default "main") and
// starts a Postgres container serving it.
//
// Any key scoped to the name is revoked first (see revokeBranchKeys): a new
// branch under an old name is somebody else's, and must not open to the key
// of the one it replaces, even if that one's delete never got as far as
// revoking it.
func Create(name, parent string) error { return createBranch(name, parent, false) }

// createBranch is Create holding the branch's lock. keepKeys is for a reset,
// which makes the branch again for the same people and keeps their keys.
func createBranch(name, parent string, keepKeys bool) error {
	if parent == "" {
		parent = "main"
	}
	if err := checkName(name); err != nil {
		return err
	}
	if err := checkName(parent); err != nil {
		return err
	}
	unlock, err := lockBranch(name, "created")
	if err != nil {
		return err
	}
	defer unlock()
	return createLocked(name, parent, keepKeys)
}

// createLocked is Create for a caller that holds the branch's lock.
//
// It also holds the parent's erasing lock while it copies: a branch is not
// copied from one whose rows an erasure request is changing and whose files
// it is rewriting, or the copy would keep what the erasure removes (F4,
// section 6). The wait is the branch lock's, and ends in ErrBranchBusy.
func createLocked(name, parent string, keepKeys bool) error {
	unlockParent, err := lockBranch(erasingLock(parent), "copied")
	if err != nil {
		return err
	}
	defer unlockParent()
	// Last, as well as at each docker command: the dataset is part of what the
	// console lists.
	defer noteStateChange()
	forgetBranchRoles(name)
	forgetCatalogScan(name)
	// A record left by an earlier branch of this name, one removed outside
	// FoxByte: the new branch's Blackbox is its parent's, and starts its own.
	forgetBlackboxHead(name)
	// Cloning a branch that doesn't exist fails deep in the storage layer with a
	// message about datasets or snapshots; say what's actually wrong.
	if !branchExists(parent) {
		return fmt.Errorf("%w: %q", ErrParentNotFound, parent)
	}
	if branchExists(name) {
		return fmt.Errorf("branch %q already exists", name)
	}
	// Asked now, under the lock, and a docker that does not answer is a
	// refusal: making the branch starts by removing any container of its name.
	f, err := probeContainer(container(name))
	if err != nil {
		return fmt.Errorf("branch %q: %w", name, err)
	}
	if err := checkNoContainer(name, f.state); err != nil {
		return err
	}
	// Only once it is certain the name is free: an existing branch keeps its
	// keys when somebody asks to make it again.
	if !keepKeys {
		revokeBranchKeys(name, "a new branch was made under this name")
	}
	return buildBranch(name, parent)
}

// buildBranch is the part of Create that makes the clone and its container, a
// variable so a test can stand in for the storage and docker work.
var buildBranch = func(name, parent string) error {
	// A masked branch being made, or one that failed, is copied by nobody;
	// a copy of an open one is masked too (maskedbranch.go).
	if err := inheritMasked(name, parent); err != nil {
		return err
	}
	if err := ensureNetwork(); err != nil {
		return err
	}
	// Flush the parent to disk so the clone starts from a clean checkpoint
	// (best-effort; crash recovery would handle it either way).
	quiet("docker", "exec", "--env-file", pgEnvFile(), container(parent),
		"psql", "-U", pgUser, "-d", pgDatabase, "-c", "CHECKPOINT;")

	if err := activeStorage().clone(parent, name); err != nil {
		return err
	}
	if err := run("chown", "-R", pgUID+":"+pgUID, mountpoint(name)); err != nil {
		return err
	}
	if err := startContainer(name, false); err != nil {
		return err
	}
	if err := waitReady(name); err != nil {
		return err
	}
	// Before anyone can reach it: until now it answers to its parent's name.
	syncIdentityBestEffort(name, true)
	applyAuditBestEffort(name)
	// Cloned with main's roles: those main keeps read-only write here, on a
	// branch that belongs to whoever made it (mainwrite.go).
	restoreBranchWriters(name)
	return nil
}

// Delete stops a branch's container and destroys its dataset and origin
// snapshot. Refuses to delete "main".
//
// Every key scoped to the branch is revoked first, whichever door the delete
// came through (the console, the CLI, the Agent API, MCP): a scoped key is let
// past the gateway's per-branch check, so one that outlived its branch would
// open whatever is next made under the name.
func Delete(name string) error { return deleteBranch(name, false) }

// deleteBranch is Delete holding the branch's lock; keepKeys as for
// createBranch.
func deleteBranch(name string, keepKeys bool) error {
	if err := checkName(name); err != nil {
		return err
	}
	if name == "main" {
		return fmt.Errorf("refusing to delete the primary branch 'main'")
	}
	unlock, err := lockBranch(name, "deleted")
	if err != nil {
		return err
	}
	defer unlock()
	return deleteLocked(name, keepKeys)
}

// deleteLocked is Delete for a caller that holds the branch's lock. A wake
// queued behind it looks again once it has the lock, finds no data, and says
// the branch does not exist rather than starting it again.
func deleteLocked(name string, keepKeys bool) error {
	// First of all, before a key is revoked or a role forgotten: a branch with
	// branches made from it cannot go without taking them along (F31).
	if err := refuseIfParent(name); err != nil {
		return err
	}
	defer noteStateChange() // after the dataset goes, which the console lists
	// Before anything is removed, so a delete that fails part way still leaves
	// no key behind.
	if !keepKeys {
		revokeBranchKeys(name, "its branch was deleted")
	}
	forgetBranchRoles(name)
	forgetCatalogScan(name)
	forgetBranchUnmasks(name)
	if err := teardownBranch(name); err != nil {
		return err
	}
	forgetMaskedBranch(name)
	// Its Blackbox went with its data: the record goes too, and says so (B2).
	forgetBlackboxHead(name)
	// A branch closed until an erasure was applied to it again is gone with it.
	_ = unmarkReapplying(name)
	return nil
}

// ErrHasChildren is a delete or reset refused because other branches were made
// from the branch. On ZFS a branch made from another is a clone of a snapshot
// of it, and removing the parent's dataset removes every such clone with it:
// before F31 that was done without a word, and a child suspended at the time
// lost its data while the delete reported success.
var ErrHasChildren = errors.New("other branches were made from this branch")

// branchDependents names the branches made from name that its removal would
// take with it; a variable so a test can stand in for the storage driver.
var branchDependents = func(name string) ([]string, error) {
	if d, ok := activeStorage().(interface {
		dependents(string) ([]string, error)
	}); ok {
		return d.dependents(name)
	}
	return nil, nil // btrfs snapshots are independent copies: nothing goes with a parent
}

// refuseIfParent is the refusal: it names the children and what to do.
func refuseIfParent(name string) error {
	kids, err := branchDependents(name)
	if err != nil {
		return fmt.Errorf("could not check which branches were made from %q, so it was left as it is: %w", name, err)
	}
	if len(kids) == 0 {
		return nil
	}
	what, them := "a branch", "it"
	if len(kids) > 1 {
		what, them = strconv.Itoa(len(kids))+" branches", "them"
	}
	return hasChildrenError(fmt.Sprintf("%q has %s made from it (%s), which would be destroyed with it, so it was left as it is. Delete %s first (%s branch delete %s), then try again",
		name, what, strings.Join(kids, ", "), them, cliName(), kids[0]))
}

// hasChildrenError reads as its sentence alone and is ErrHasChildren to
// errors.Is, which is what the APIs answer 409 by.
type hasChildrenError string

func (e hasChildrenError) Error() string        { return string(e) }
func (e hasChildrenError) Is(target error) bool { return target == ErrHasChildren }

// teardownBranch removes a branch's container and its data, a variable so a
// test can stand in for docker and the storage driver.
var teardownBranch = func(name string) error {
	removeContainer(container(name))
	return activeStorage().destroy(name)
}

// Reset re-creates a branch as a fresh copy-on-write clone of parent (default
// "main"), discarding everything done on it. The most-wanted operation in an
// agent workflow — start over cheaply — and near-instant on the existing
// primitives.
//
// The branch's keys and owner stay: it is the same branch, started over.
func Reset(name, parent string) error {
	if err := checkName(name); err != nil {
		return err
	}
	if name == "main" {
		return fmt.Errorf("refusing to reset the primary branch 'main'")
	}
	if parent == "" {
		parent = "main"
	}
	if err := checkName(parent); err != nil {
		return err
	}
	// A masked branch is made again as one, from its own source. Not under one
	// lock throughout: masking works on the new branch through the ordinary
	// paths, which take the lock themselves.
	if r, ok := MaskedBranchOf(name); ok && !r.Inherited {
		if err := deleteBranch(name, true); err != nil {
			return err
		}
		_, err := createMasked(name, r.From, r.By, func(s string) { fmt.Println("  " + s) }, true)
		return err
	}
	// Held from the delete to the end of the create, so nothing can wake the
	// branch, or make another under its name, in between.
	unlock, err := lockBranch(name, "reset")
	if err != nil {
		return err
	}
	defer unlock()
	if err := deleteLocked(name, true); err != nil {
		return err
	}
	return createLocked(name, parent, true)
}

// List shows the branches and their containers.
func List() error {
	store := activeStorage()
	// The heading names what the driver can actually report: ZFS gives a
	// per-branch copy-on-write delta, btrfs does not without quota groups, and
	// promising a column that is not there reads as a bug.
	if store.name() == "zfs" {
		fmt.Println("=== branch datasets (USED shows copy-on-write delta) ===")
	} else {
		fmt.Println("=== branches (copy-on-write subvolumes) ===")
	}
	if err := store.list(); err != nil {
		return err
	}
	fmt.Println("\n=== postgres containers ===")
	return run("docker", "ps", "--filter", "name=pg-",
		"--format", "table {{.Names}}\t{{.Status}}")
}

// SQL runs a single statement against a branch (used by the demo and, later,
// the Agent Branch API).
func SQL(name, stmt string) error {
	return run("docker", "exec", "--env-file", pgEnvFile(), container(name),
		"psql", "-U", pgUser, "-d", pgDatabase, "-c", stmt)
}

// Query runs a statement against a branch and returns trimmed stdout (unaligned,
// tuples-only) for programmatic checks.
func Query(name, stmt string) (string, error) {
	// Bounded like any other question the engine asks: a psql waiting on a lock
	// used to hold whatever called this open indefinitely.
	cmd, ctx, cancel := sudoCmd(execQuick, "docker", "exec",
		"--env-file", pgEnvFile(), container(name),
		"psql", "-U", pgUser, "-d", pgDatabase, "-tAc", stmt)
	defer cancel()
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), execErr(ctx, execQuick, "psql", err)
}

// --- unified VM stack: MinIO + primary + backups + PITR ---

// objStore is the object-storage container (MinIO), which holds archived WAL
// and base backups. The name is ours, not the software's: a container called
// plainly "minio" is common on a developer's machine, and the two would collide
// -- `setup` would find that container, skip creating its own, and then look
// for it on a network it was never attached to.
const objStore = "objstore"

func objStoreRunning() bool {
	out, _ := capture("docker", "ps", "--filter", "name=^"+objStore+"$", "--format", "{{.Names}}")
	return out == objStore
}

// objStorePublic reports whether the running object store publishes a port on
// every interface, as installs made before 22 Sep 2026 did. Up re-creates it
// bound to loopback; its data is on a named volume, so nothing is lost.
func objStorePublic() bool {
	out, _ := capture("docker", "port", objStore)
	return publishedPublicly(out)
}

// publishedPublicly reads `docker port` output ("9000/tcp -> 0.0.0.0:9000", one
// mapping per line) and reports whether any mapping is on every interface.
func publishedPublicly(dockerPort string) bool {
	for _, line := range strings.Split(dockerPort, "\n") {
		_, hostAddr, ok := strings.Cut(line, "->")
		if !ok {
			continue
		}
		hostAddr = strings.TrimSpace(hostAddr)
		if strings.HasPrefix(hostAddr, "0.0.0.0:") || strings.HasPrefix(hostAddr, "[::]:") || strings.HasPrefix(hostAddr, ":::") {
			return true
		}
	}
	return false
}

// managedLabel marks every container this engine creates, so cleanup finds them
// by what they are rather than by what they are called. Naming conventions have
// changed with the product's name; the label does not.
const managedLabel = "dev.dbengine.managed=1"

// Up brings up the full stack: docker network, MinIO (object storage) with its
// WAL bucket, and the primary "main" branch (which archives WAL to MinIO).
func Up() error {
	// A slot nobody is draining holds WAL forever, and the engine coming up is
	// the moment nobody is subscribed yet. Best-effort: this must never stop
	// the stack from starting.
	defer SweepRealtimeSlots()
	// An encrypted install is unlocked before anything else (atrest.go): a
	// container started on a locked dataset would find nothing, or worse.
	if err := UnlockAtRest(); err != nil {
		return err
	}
	if err := Provision(); err != nil {
		return err
	}
	warnTargetAtStart()
	if err := ensureNetwork(); err != nil {
		return err
	}
	if !objStoreRunning() || objStorePublic() || appArmorStale(objStore) {
		removeContainer(objStore)
		args := []string{"run", "-d",
			"--name", objStore, "--network", network,
			"--label", managedLabel,
			"--env-file", minioEnvFile(),
			// Loopback only: the bucket holds every WAL segment and base
			// backup, a full copy of main. wal-g reaches it over the docker
			// network; the host port is for the console. Docker's published
			// ports bypass the host firewall, so an unbound one is public.
			"-p", loopbackPort("9000", "9000"), "-p", loopbackPort("9001", "9001"),
		}
		// Its volume, or on an encrypted install its dataset (atrest.go).
		args = append(args, objStoreDataMount()...)
		args = append(args, restartPolicy...)
		args = append(args, minioImage(), "server", "/data", "--console-address", ":9001")
		if err := run("docker", args...); err != nil {
			return err
		}
	}
	// Create the WAL bucket (idempotent). The wait is bounded: if the object
	// store never answers, this used to retry for ever, printing one connection
	// error per second and never saying what was wrong.
	if err := run("docker", "run", "--rm", "--network", network, "--env-file", localMCEnvFile(),
		"--entrypoint", "sh", mcImage(), "-c",
		fmt.Sprintf("for i in $(seq 1 %d); do mc ls t >/dev/null 2>&1 && exec mc mb -p t/%s; sleep 1; done; "+
			"echo \"could not reach the object store at %s:9000 after %ds\" >&2; exit 1",
			objStoreWait, walBucket, objStore, objStoreWait),
	); err != nil {
		return fmt.Errorf("preparing the %s bucket: %w", walBucket, err)
	}
	if err := Init(); err != nil {
		return err
	}
	// What Docker restarted at boot as an earlier fox made it (apparmor.go).
	// After main, which a standby and every branch need; never fatal.
	if PrimaryContainer() != container("standby") {
		if err := remakeStaleStandby(); err != nil {
			fmt.Fprintf(os.Stderr, "warning: the standby: %v\n", err)
		}
	}
	remakeStaleBranches()
	applyAuditBestEffort("main")
	// Before the first backup, so the sample data is inside it and a restore to
	// the install's first minutes still has something to show.
	ensureDemoData()
	ensureFirstBackup()
	// The vault, when the install has one (point 13). It never stops the rest
	// of the stack starting: a database nobody can reach for want of the
	// vault is worse than a vault that says why it is down.
	if err := VaultUp(); err != nil {
		fmt.Fprintf(os.Stderr, "warning: the vault did not start: %v\n", err)
	}
	return nil
}

// Down stops the object store and all Postgres containers (branches + main).
// ZFS datasets and the object store's volume are preserved.
//
// Containers are found by the managed label rather than by name: a container
// left behind by an earlier version (named for whatever the product was called
// then) would otherwise survive, holding the ZFS mounts and the ports.
func Down() error {
	out, _ := capture("docker", "ps", "-a", "--filter", "label="+managedLabel, "--format", "{{.Names}}")
	names := strings.Fields(out)
	// Containers created before the label existed, by name.
	legacy, _ := capture("docker", "ps", "-a", "--format", "{{.Names}}") // legacy: pre-label naming
	for _, n := range strings.Fields(legacy) {
		if n == objStore || strings.HasPrefix(n, containerPrefix) {
			names = append(names, n)
		}
	}
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			continue
		}
		seen[n] = true
		removeContainer(n)
	}
	return nil
}

// Backup takes a base backup of the current primary and pushes it to object
// storage. It follows the primary pointer rather than always using pg-main:
// after `fox ha failover` main is stopped and the promoted standby holds every
// write, so a backup of main would be stale — or would simply fail.
func Backup() error {
	primary := PrimaryContainer()
	if primary != container("main") {
		fmt.Printf("backing up %s, which is serving main since the failover\n", primary)
	}
	return run("docker", "exec",
		"-e", "PGHOST=localhost", "-e", "PGUSER="+pgUser,
		"--env-file", pgEnvFile(), "-e", "PGDATABASE="+pgDatabase,
		primary, "wal-g", "backup-push", "/var/lib/postgresql/data/pgdata")
}

// BackupList lists base backups in object storage. It reads them from a
// throwaway container (listBaseBackups does the same for its own JSON), so the
// listing works whichever container is primary and even with the stack down --
// the backups are in object storage, not in any one container.
func BackupList() error {
	args := append([]string{"run", "--rm", "--network", network}, walgEnv()...)
	args = append(args, pgImage(), "wal-g", "backup-list", "--detail")
	return run("docker", args...)
}

// Restore performs point-in-time recovery into a disposable container on port
// 5433. ts is a timestamp within the archived WAL window, or "latest".
func Restore(ts string) error { return restorePITRInto("restore", ts, true) }

// restorePITRInto is Restore with the container named and the host port optional,
// so the periodic restore check (restoreverify.go) can do the same work without
// taking over the container or the port a person's own `fox restore` uses.
// (restoreInto in export.go is a different thing: restoring one branch of an
// export.)
func restorePITRInto(name, ts string, publish bool) error {
	backup, err := restoreBackupName(ts)
	if err != nil {
		return err
	}
	if backup != "LATEST" {
		fmt.Printf("starting from base backup %s (the newest one that precedes %s)\n", backup, ts)
	}
	removeContainer(container(name))
	args := []string{"run", "-d",
		"--name", container(name), "--network", network,
		"--label", managedLabel,
	}
	// The same per-install object-store credentials the primary archives WAL
	// with — the store rejects anything else, so a hardcoded pair cannot fetch.
	args = append(args, walgEnv()...)
	args = append(args,
		"-e", "PGDATA=/var/lib/postgresql/data/pgdata",
		"-e", "RECOVERY_TARGET_TIME="+ts,
		"-e", "BACKUP_NAME="+backup,
	)
	if publish {
		args = append(args, "-p", loopbackPort("5433", "5432")) // a full copy of main: this machine only
	}
	args = append(args,
		// The script is carried in the binary and run with `bash -c`, as
		// BranchBeforeEntry does, so installs whose image predates it still get
		// the chosen base backup instead of the image's LATEST-only entrypoint.
		"--entrypoint", "bash",
		pgImage(), "-c", restorePITRScript,
	)
	// The container id docker prints is not what a person is waiting to read; it
	// is kept for a failure, where it is the only clue.
	if out, err := captureCombined("docker", args...); err != nil {
		return fmt.Errorf("starting the restore container: %w\n%s", err, strings.TrimSpace(out))
	}
	if err := waitRecovered(name); err != nil {
		return err
	}
	if publish {
		fmt.Printf("restored to %q, ready as container %s (port 5433). Query it with:\n"+
			"  sudo docker exec %s psql -U dbadmin -d appdb -c 'SELECT ...'\n",
			ts, container(name), container(name))
	}
	return nil
}

func waitRecovered(name string) error {
	for i := 0; i < 40; i++ {
		if exec.Command("sudo", "docker", "exec", container(name),
			"pg_isready", "-h", "localhost", "-U", pgUser, "-d", pgDatabase).Run() == nil {
			out, _ := exec.Command("sudo", "docker", "exec",
				"--env-file", pgEnvFile(), container(name),
				"psql", "-h", "localhost", "-U", pgUser, "-d", pgDatabase,
				"-tAc", "SELECT pg_is_in_recovery();").Output()
			if strings.TrimSpace(string(out)) == "f" {
				return nil
			}
		}
		time.Sleep(2 * time.Second)
	}
	return fmt.Errorf("restore did not complete in time")
}

// Status prints primary readiness, stored backups, and branches.
func Status() error {
	primary := PrimaryContainer()
	if primary == container("main") {
		fmt.Println("=== main readiness ===")
	} else {
		// After a failover the promoted standby serves main, so probing pg-main
		// would report the stopped container and look like an outage.
		fmt.Printf("=== main readiness (served by %s since the failover) ===\n", primary)
	}
	_ = run("docker", "exec", primary, "pg_isready", "-U", pgUser, "-d", pgDatabase)
	fmt.Println("\n=== base backups ===")
	h := CurrentBackupHealth()
	fmt.Printf("target:   %s\nschedule: %s, keeping %d\n", h.Target, h.Schedule, backupRetain())
	switch {
	case h.Unknown:
		fmt.Printf("WARNING: the base backups could not be listed: %s\n", h.Err)
	case h.Newest == "":
		fmt.Printf("WARNING: no base backup — point-in-time restore has nothing to start from; run `%s backup create`\n", brand.CLI)
	case h.Stale:
		fmt.Printf("WARNING: the newest base backup is %d hours old\n", h.AgeHours)
	default:
		fmt.Printf("newest:   %s (%d hours ago)\n", h.Newest, h.AgeHours)
	}
	if !h.Remote {
		fmt.Printf("note:     backups are on this machine; a disk failure takes them with main — `%s backup target set` moves them\n", brand.CLI)
	}
	_ = BackupList()
	fmt.Println("\n=== branches ===")
	return List()
}

// PsqlShell opens an interactive psql session on a branch.
func PsqlShell(name string) error {
	cmd := exec.Command("sudo", "docker", "exec", "-it",
		"--env-file", pgEnvFile(), container(name),
		"psql", "-U", pgUser, "-d", pgDatabase)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// --- Agent Branch API support: one branch per agent ---

// Info describes an agent's branch and how to connect to it.
type Info struct {
	Agent  string `json:"agent,omitempty"`
	Branch string `json:"branch"`
	Host   string `json:"host"`
	Port   string `json:"port"`
	DSN    string `json:"dsn"`
	Status string `json:"status"`
}

func agentBranch(id string) string { return "agent-" + id }

// ErrBadName is returned for a branch or agent name the engine will not use.
var ErrBadName = errors.New("invalid name: use letters, digits, '.', '-' and '_' (at most 63, starting with a letter or digit)")

// safeNameRe is every name the engine passes to Docker, ZFS or btrfs. Stricter
// rules for new names live where names are made (the control plane's nameRe,
// and CheckNewName); this is the floor under every path that acts on an existing one. A '/' would
// walk out of the branch directory on btrfs (filepath.Join), '@' would name a
// ZFS snapshot of another dataset, and "..", a space or a leading '-' mean
// something to one tool or another.
var safeNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)

func checkName(name string) error {
	if !safeNameRe.MatchString(name) || strings.Contains(name, "..") {
		return fmt.Errorf("%w (got %q)", ErrBadName, name)
	}
	return nil
}

// ErrReservedName is returned for a new branch named like one the engine makes
// for itself.
var ErrReservedName = errors.New("reserved branch name")

// engineName reports whether name is one the engine's own containers and
// branches use: the primary, the HA standby, the two restores, an agent's.
func engineName(name string) bool {
	switch name {
	case "main", "standby", "restore", restoreCheckContainer:
		return true
	}
	return strings.HasPrefix(name, "agent-")
}

// CheckNewName is the rule for a name a person or an account picks. A branch's
// container is named after it and creating one starts by removing whatever
// holds that name, so a branch called "standby" used to kill the live HA
// standby. The engine makes these names itself by calling Create directly, and
// checkName must go on accepting them, so the refusal belongs here, where names
// come in from outside. Compared in lower case: an import target is not held to
// the control plane's lower-case nameRe, and Agent-x is still an agent's name
// to anyone reading it.
func CheckNewName(name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	if n := strings.ToLower(name); engineName(n) || strings.Contains(n, "-before-") {
		return fmt.Errorf("%w: %q is kept for the engine (main, standby, restore, restore-check, agent-*, *-before-*), choose another name", ErrReservedName, name)
	}
	return nil
}

// checkNoContainer refuses a new branch whose container name is already taken,
// given that container's state: the storage check cannot see a container that
// has no branch behind it, like the standby's or a restore's, and starting the
// new one would remove it.
func checkNoContainer(name, state string) error {
	if state == "absent" {
		return nil
	}
	return fmt.Errorf("%w: a container named %s is already there (%s), and making this branch would remove it", ErrBranchExists, container(name), state)
}

// Exists reports whether a branch's data exists, running or not.
func Exists(name string) bool { return checkName(name) == nil && activeStorage().exists(name) }

// ValidName reports whether the engine accepts name for a branch.
func ValidName(name string) bool { return checkName(name) == nil }

// loopbackPort is a `docker run -p` value that publishes a container port on
// this machine's loopback only. Without the address Docker listens on every
// interface — and on Linux its rules sit in front of ufw and firewalld, so a
// host firewall does not close it.
func loopbackPort(host, container string) string {
	return "127.0.0.1:" + host + ":" + container
}

func dsn(host, port string) string {
	return fmt.Sprintf("postgresql://%s:%s@%s:%s/%s", pgUser, pgPass(), host, port, pgDatabase)
}

// containerIP returns a container's IP on the foxbyte docker network. The
// in-guest gateway routes to it directly, so branch Postgres needs no published
// host port and stays unreachable from outside the VM.
func containerIP(cont string) (string, error) {
	out, err := capture("docker", "inspect", "-f",
		fmt.Sprintf("{{.NetworkSettings.Networks.%s.IPAddress}}", network), cont)
	if err != nil {
		return "", err
	}
	ip := strings.TrimSpace(out)
	if ip == "" {
		return "", fmt.Errorf("container %q has no IP on the %q network", cont, network)
	}
	return ip, nil
}

// parsePublishedPort extracts the host port from `docker port` output such as
// "0.0.0.0:32781\n[::]:32781". Retained for FOX_DEBUG_PORTS tooling.
func parsePublishedPort(out string) (string, error) {
	line := out
	if i := strings.IndexByte(out, '\n'); i >= 0 {
		line = out[:i]
	}
	i := strings.LastIndex(line, ":")
	if i < 0 || i+1 >= len(line) {
		return "", fmt.Errorf("could not parse published port from %q", out)
	}
	return strings.TrimSpace(line[i+1:]), nil
}

// CreateAgentBranch gives agent id its own instant branch and returns how to
// connect to it. The branch and its key belong to the install's first account;
// callers with an authenticated account use CreateAgentBranchFor.
func CreateAgentBranch(agentID string) (Info, error) { return CreateAgentBranchFor(0, agentID) }

// CreateAgentBranchFor is CreateAgentBranch on behalf of an account: owner
// owns the branch (it may use and delete it) and the branch-scoped key minted
// with it. 0 means no account, as from the command line.
func CreateAgentBranchFor(owner int64, agentID string) (Info, error) {
	// An agent branch's own role reads real values, so a masked account's
	// agent is given a masked branch of main (design, sections 10 and 12): its
	// data holds the masks. Main without rules has nothing to mask, and the
	// account reads it as it is.
	maskedFor := ""
	if owner != 0 {
		if st, err := auth.OpenFromEnv(); err == nil {
			email := st.EmailOf(owner)
			st.Close()
			if email != "" && IsMaskedAccount(email) {
				maskedFor = email
			}
		}
	}
	// Cap concurrent agent branches so an agent loop can't exhaust the pool
	// (each branch is a full Postgres). 0 disables the cap.
	if max := agentMax(); max > 0 {
		if existing, err := ListAgentBranches(); err == nil && len(existing) >= max {
			return Info{}, fmt.Errorf("agent branch limit reached (%d) — delete some or raise FOX_AGENT_MAX", max)
		}
	}
	name := agentBranch(agentID)
	made := false
	if maskedFor != "" {
		switch _, err := CreateMasked(name, "main", maskedFor, nil); {
		case err == nil:
			made = true
		case errors.Is(err, ErrNothingToMask):
		default:
			return Info{}, err
		}
	}
	if !made {
		if err := Create(name, "main"); err != nil {
			return Info{}, err
		}
	}
	ip, err := containerIP(container(name))
	if err != nil {
		return Info{}, err
	}
	// Default this branch's attribution to the agent, so its Blackbox records
	// direct connections as agent activity even without the Gateway in the path.
	actor := "agent-" + strings.ReplaceAll(agentID, "'", "''")
	_ = psqlStdin(name, fmt.Sprintf(
		"ALTER DATABASE %s SET bb.actor = '%s'; ALTER DATABASE %s SET bb.actor_kind = 'agent';",
		pgDatabase, actor, pgDatabase))
	// The compatibility switch keeps the old superuser DSN over the docker
	// network, which only resolves inside the VM.
	if AgentSuperuser() {
		return Info{Agent: agentID, Branch: name, Host: ip, Port: "5432", DSN: dsn(ip, "5432"), Status: "ready"}, nil
	}
	// The agent logs in as its own non-superuser role, named like its ledger actor
	// ("agent-<id>"): it is bound by the guardrail and the ledger's append-only
	// protection, and its changes are attributed to an identity it cannot change.
	// The role's password is derived from the install secret so the Gateway can
	// log in as this role (see agent_access.go) without it being stored.
	if err := ensureLoginRole(name, name, AgentRolePassword(name)); err != nil {
		return Info{}, fmt.Errorf("creating the agent's database role: %w", err)
	}
	// The DSN goes through the Gateway, so it works from the host as well as
	// inside the VM, over TLS, with a key that opens this branch and nothing
	// else. Without the key the branch would be unreachable, so a failure here
	// takes the branch down with it rather than returning a DSN nobody can use.
	key, err := mintAgentKey(name, owner)
	if err != nil {
		_ = Delete(name)
		return Info{}, fmt.Errorf("minting the agent's branch-scoped key: %w", err)
	}
	host, port := splitGatewayHostPort()
	return Info{Agent: agentID, Branch: name, Host: host, Port: port, DSN: agentGatewayDSN(name, key), Status: "ready"}, nil
}

// DeleteAgentBranch tears down agent id's branch and revokes the key issued
// with it, so the credential cannot outlive the database it was scoped to.
//
// Reset deliberately does not do this: a reset keeps the branch (and so the
// key's scope), and the agent goes on using the DSN it was given.
func DeleteAgentBranch(agentID string) error {
	name := agentBranch(agentID)
	if err := checkName(name); err != nil {
		return err
	}
	// Delete revokes the keys, as it does for every caller.
	err := Delete(name)
	// The owner goes once the branch has: kept after a failed delete, so the
	// owner can try again, and dropped when there is nothing left to own, so
	// it is not counted against their branch limit.
	if err == nil || !branchExists(name) {
		forgetAgentBranch(name)
	}
	return err
}

// BackendAddr returns host:port where a branch's Postgres is reachable, used by
// the wire-protocol proxy to route connections. For "main" it resolves the
// container currently serving as primary (which changes after an HA failover).
//
// PrimaryContainer is read each time and the memory is per container, so a
// failover run by another process moves "main" at once.
func BackendAddr(name string) (string, error) {
	if name == "" {
		name = "main"
	}
	cont := container(name)
	if name == "main" {
		cont = PrimaryContainer()
	}
	f, err := containers.lookup(cont)
	if err != nil {
		return "", err
	}
	if f.ip == "" {
		return "", fmt.Errorf("container %q has no IP on the %q network", cont, network)
	}
	return f.addr(), nil
}

// primaryFile records which branch container currently serves as the "main"
// primary ("main" normally, "standby" after a failover).
func primaryFile() string { return brand.StatePath("primary") }

// PrimaryContainer is the container currently acting as the "main" primary.
func PrimaryContainer() string { return container(primaryBranch()) }

// primaryBranch is the branch name now serving as primary -- "main" unless a
// failover pointed it elsewhere. Callers that need a branch name (to run SQL,
// to name it in a message) use this; those that need a container use
// PrimaryContainer.
func primaryBranch() string {
	if b, err := os.ReadFile(primaryFile()); err == nil {
		if n := strings.TrimSpace(string(b)); n != "" {
			return n
		}
	}
	return "main"
}

// setPrimary records the branch name now serving as primary.
//
// Written whole or not at all. A plain write truncates the file first, and a
// crash in that moment left it empty, which reads as "main": the next `fox
// up` then started the stepped-down primary as main beside the promoted
// standby.
func setPrimary(name string) error {
	defer noteStateChange()
	return writeStateAtomic(primaryFile(), []byte(name))
}

// syncFile is (*os.File).Sync, a variable so a test can fail it.
var syncFile = func(f *os.File) error { return f.Sync() }

// writeStateAtomic replaces a small state file so that a reader, or a start
// after a crash at any moment, finds the old contents or the new and never a
// part: written to a temporary file beside it, flushed to disk, renamed over
// it, and the directory flushed so the rename itself survives a power cut.
func writeStateAtomic(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			_ = os.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err == nil {
		err = syncFile(f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err = os.Chmod(tmp, 0o644); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(dir)
}

// syncDir flushes a directory's entries. Windows cannot open a directory for
// that, and the engine runs on Linux, so there it is skipped.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return syncFile(d)
}

// BranchInfo describes a branch for the control-plane API / dashboard.
type BranchInfo struct {
	Name        string `json:"name"`
	Primary     bool   `json:"primary"`
	Agent       bool   `json:"agent"`
	State       string `json:"state"` // running | exited | created | absent
	Used        string `json:"used"`  // copy-on-write delta (human)
	Refer       string `json:"refer"` // logical size referenced (human)
	Connections int    `json:"connections"`
	Port        string `json:"port"`
	// Masked: a masked branch's state (making, open, failed), "" for any
	// other (masking step 5).
	Masked string `json:"masked,omitempty"`
}

// Branches returns structured info for every branch (including main), enriched
// with container state, connections, and copy-on-write size.
//
// One docker inspect for every branch's state and address, then each running
// branch's connection count, several at a time. A docker that does not answer
// shows every branch as absent, as it always did: this is a report, and nothing
// that removes a container reads it.
func Branches() ([]BranchInfo, error) {
	usages, err := branchUsages()
	if err != nil {
		return nil, err
	}
	var infos []BranchInfo
	var conts []string
	for _, u := range usages {
		name := u.Name
		if strings.Contains(name, "/") {
			continue // only direct children
		}
		infos = append(infos, BranchInfo{
			Masked:  maskedStateOf(name),
			Name:    name,
			Used:    u.Used,
			Refer:   u.Refer,
			Primary: name == "main",
			Agent:   strings.HasPrefix(name, "agent-"),
			State:   "absent",
		})
		conts = append(conts, container(name))
	}
	if len(conts) == 0 {
		return infos, nil
	}
	out, _ := inspectContainers(execProbe, conts) // what it found, whatever else it says
	facts := parseFacts(out)
	forEachBounded(len(infos), func(i int) {
		f, ok := facts[conts[i]]
		if !ok {
			return
		}
		infos[i].State = f.state
		if f.state == "running" {
			infos[i].Port = "5432" // in-container port; branches are reached via the gateway
			if c, err := countConnections(infos[i].Name, f.ip); err == nil {
				infos[i].Connections = c
			}
		}
	})
	return infos, nil
}

// branchUsages and countConnections are Branches' other two sources, variables
// so a test can count them.
var (
	branchUsages = func() ([]branchUsage, error) { return activeStorage().usage() }

	countConnections = func(name, ip string) (int, error) {
		if ip != "" {
			if n, err := connectionsOver(ip); err == nil {
				return n, nil
			}
		}
		return activeConnectionsWithin(execProbe, name)
	}
)

// connectionsOver reads a branch's connection count over the docker network,
// which stateConn already does as this role: no sudo, docker or psql process for
// a number the dashboard wants for every branch every few seconds. Its callers
// fall back to the exec, so a branch this cannot reach is no worse off.
func connectionsOver(ip string) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cfg, err := pgx.ParseConfig(fmt.Sprintf("postgres://%s@%s:5432/%s", pgUser, ip, pgDatabase))
	if err != nil {
		return 0, err
	}
	cfg.Password = pgPass()
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return 0, err
	}
	defer conn.Close(context.Background())
	var n int
	if err := conn.QueryRow(ctx, activeConnectionsSQL).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// Storage summarises pool usage for the dashboard.
type Storage struct {
	Used  string `json:"used"`
	Avail string `json:"avail"`
}

// StorageInfo reports how much of the copy-on-write substrate is in use.
func StorageInfo() Storage {
	used, avail, err := activeStorage().capacity()
	if err != nil {
		return Storage{}
	}
	return Storage{Used: used, Avail: avail}
}

// --- auto-suspend / auto-resume ---

// ContainerState returns "running", "exited"/"created", or "absent".
//
// Always asks docker: the engine's own decisions are made on this, and
// statecache.go's memory is only for routing a connection.
func ContainerState(name string) string { return containerStateWithin(execQuick, name) }

// containerStateWithin is ContainerState bounded by d.
func containerStateWithin(d time.Duration, name string) string {
	out, err := captureWithin(d, "docker", "inspect", "-f", "{{.State.Status}}", container(name))
	if err != nil {
		return "absent"
	}
	return out
}

// Suspend stops a branch's container. The ZFS dataset (its data) is preserved,
// so it can be resumed later with no data loss. The primary and the HA standby
// can't be suspended (see suspendRefusal).
func Suspend(name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := checkSuspendable(name); err != nil {
		return err
	}
	// Under the lock, so a stop never lands in the middle of a wake, a create
	// or a reset of the same branch.
	unlock, err := lockBranch(name, "suspended")
	if err != nil {
		return err
	}
	defer unlock()
	return stopBranch(name)
}

// checkSuspendable is suspendRefusal for the install as it is now, a variable
// so a test can stand in for docker.
var checkSuspendable = func(name string) error {
	return suspendRefusal(name, PrimaryContainer(), ContainerState("standby") != "absent")
}

// stopBranch stops a branch's container, a variable so a test can stand in
// for docker.
var stopBranch = func(name string) error { return run("docker", "stop", container(name)) }

// ErrBranchInUse: the idle reaper found a branch in use after all, once it
// held the branch's lock.
var ErrBranchInUse = errors.New("branch is in use")

// probeActive counts a branch's client connections for SuspendIdle, on a
// short deadline: a docker slow to answer is no reason to hold the lock long.
var probeActive = func(name string) (int, error) { return activeConnectionsWithin(execProbe, name) }

// SuspendIdle is Suspend for the gateway's idle reaper, which has decided the
// branch is idle and must not be wrong about it. Holding the branch's lock, it
// refuses a branch that someone was routed to within suspendGrace (a client
// still connecting, which Postgres does not count yet), and one with a client
// connection now. The reaper's own probes ran before the lock was granted, and
// a wake may have finished in between.
//
// Suspend itself does not ask: a person who says to suspend a branch means it.
func SuspendIdle(name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := checkSuspendable(name); err != nil {
		return err
	}
	// Restored past an erasure, and having it applied again (F4 step 4).
	if reapplyingNow(name) {
		return fmt.Errorf("%w: %q is having an erasure applied to it again", ErrBranchInUse, name)
	}
	unlock, err := lockBranch(name, "suspended")
	if err != nil {
		return err
	}
	defer unlock()
	if routedWithin(name, suspendGrace) {
		return fmt.Errorf("%w: %q had a connection routed to it in the last %s", ErrBranchInUse, name, suspendGrace)
	}
	n, err := probeActive(name)
	if err != nil {
		return fmt.Errorf("not suspending %q: counting its connections: %w", name, err)
	}
	if n > 0 {
		return fmt.Errorf("%w: %q has %d client connection(s)", ErrBranchInUse, name, n)
	}
	return stopBranch(name)
}

// suspendRefusal says why a branch must not be suspended: the gateway never wakes
// the primary (that could revive a stepped-down one), and the HA standby is
// managed by `fox ha` — after a failover it is the primary itself.
func suspendRefusal(name, primary string, haEnabled bool) error {
	switch {
	case name == "main":
		return fmt.Errorf("refusing to suspend the primary branch 'main': the gateway won't wake it (stop everything with `fox stop`)")
	case container(name) == primary:
		return fmt.Errorf("refusing to suspend %q: it is serving 'main' since `fox ha failover`", name)
	case name == "standby" && haEnabled:
		return fmt.Errorf("refusing to suspend the HA standby: manage it with `fox ha` (e.g. `fox ha disable`)")
	}
	return nil
}

// Resume starts a suspended branch container and waits until it is ready.
func Resume(name string) error {
	// A container started before audit was turned on or off keeps its command
	// line through a stop and a start, so it is made again instead, from the
	// same data, with the install's setting. Waking is when a branch picks the
	// change up.
	if AuditMismatch(name) || appArmorStale(container(name)) {
		if err := startContainer(name, false); err != nil {
			return err
		}
	} else if err := runQuiet("docker", "start", container(name)); err != nil {
		return err
	}
	if err := waitReady(name); err != nil {
		return err
	}
	// Registrations may have changed while it slept: a key revoked then is
	// refused from its first transaction.
	syncIdentityBestEffort(name, false)
	applyAuditBestEffort(name)
	return nil
}

// EnsureRunning makes sure a branch is running (resuming it if suspended) and
// returns its current backend address. Errors if the branch does not exist.
// OnUse, when set, is told each time a branch is about to be used through
// EnsureRunning. The control plane sets it to record the use where the gateway's
// idle reaper can see it (auth.Store.TouchBranch): the console's queries are not
// gateway connections, and without it the reaper took a branch in use for an
// idle one.
var OnUse func(name string)

// OnWake, when set, is told a suspended branch is about to be resumed, and what
// state it was in. The gateway logs it.
var OnWake func(name, state string)

// recreateBranch and resumeBranch are EnsureRunning's two ways of bringing a
// branch up, and branchExists the check before the first: variables so a test
// can see that a stale or missing answer never reaches them.
var (
	branchExists = func(name string) bool { return activeStorage().exists(name) }

	recreateBranch = func(name string) error {
		if err := startContainer(name, name == "main"); err != nil {
			return err
		}
		if err := waitReady(name); err != nil {
			return err
		}
		// A new container, perhaps from a newer image: the SQL too.
		syncIdentityBestEffort(name, true)
		applyAuditBestEffort(name)
		reconcileGuard(name)
		return nil
	}

	resumeBranch = func(name string) error {
		if err := Resume(name); err != nil {
			return err
		}
		reconcileGuard(name)
		return nil
	}
)

func EnsureRunning(name string) (string, error) {
	if err := checkName(name); err != nil {
		return "", err
	}
	// A masked branch is closed until it is masked and verified.
	if err := checkBranchOpen(name); err != nil {
		return "", err
	}
	// Before the branch is woken or looked at, so the idle reaper (which runs
	// in another process) sees it as in use from the first moment.
	if OnUse != nil {
		OnUse(name)
	}
	if name == "main" {
		// The primary's lifecycle is managed by `up`/`ha`. Never auto-start it
		// here — that could revive a stepped-down old primary after a failover
		// and cause split-brain. Just route to the current primary.
		return BackendAddr("main")
	}
	cont := container(name)
	// The ordinary case, and the only one remembered answers can settle: it was
	// serving a moment ago, and if that has stopped being true the dial fails
	// and the caller comes back through here.
	noteRouted(name)
	if f, err := containers.lookup(cont); err == nil && f.serving() {
		return f.addr(), nil
	}
	// One wake per branch in this process, and that one under the branch's
	// lock, so it neither races a wake from another process nor lands in the
	// middle of a delete, a reset or a suspend.
	return wakeOnce(name, func() (string, error) { return wakeLocked(name) })
}

// wakeLocked is EnsureRunning's slow path: take the branch's lock, then decide
// on what docker and the storage say now. What was seen before the lock was
// granted may describe a branch somebody has since deleted.
func wakeLocked(name string) (string, error) {
	unlock, err := lockBranch(name, "woken")
	if err != nil {
		return "", err
	}
	defer unlock()
	cont := container(name)
	// Anything else may start or recreate a container, so it stands on an
	// answer asked for here and now.
	f, err := probeContainer(cont)
	if err != nil {
		return "", fmt.Errorf("branch %q: %w", name, err)
	}
	switch f.state {
	case "running":
		// already up
	case "absent":
		// No container. If the dataset survives (e.g. after a full stop),
		// recreate the container on it; otherwise the branch truly doesn't exist.
		if !branchExists(name) {
			return "", fmt.Errorf("branch %q does not exist", name)
		}
		if err := recreateBranch(name); err != nil {
			return "", err
		}
	default: // exited, created, paused, ...
		if OnWake != nil {
			OnWake(name, f.state)
		}
		if err := resumeBranch(name); err != nil {
			return "", err
		}
	}
	return BackendAddr(name)
}

// Wake ensures a branch is running (resuming or recreating as needed).
func Wake(name string) error {
	_, err := EnsureRunning(name)
	return err
}

// ActiveConnections returns the number of client connections currently open to a
// branch (used to avoid suspending a branch that is in use).
func ActiveConnections(name string) (int, error) { return activeConnectionsWithin(execQuick, name) }

// ConsolePoolApp is the application_name of a console connection sitting idle
// in its pool. The reaper does not count those: nobody is running a query on
// them, and a connection kept for the next request must not keep the branch
// awake past the idle window. An active console query changes application_name
// for the duration of the query, so that one still counts.
const ConsolePoolApp = "fox-console"

const activeConnectionsSQL = "SELECT count(*) FROM pg_stat_activity WHERE backend_type='client backend' AND pid<>pg_backend_pid()" +
	" AND NOT (coalesce(state,'') = 'idle' AND application_name = '" + ConsolePoolApp + "');"

// activeConnectionsWithin is ActiveConnections bounded by d.
func activeConnectionsWithin(d time.Duration, name string) (int, error) {
	out, err := captureWithin(d, "docker", "exec", "--env-file", pgEnvFile(), container(name),
		"psql", "-U", pgUser, "-d", pgDatabase, "-tAc", activeConnectionsSQL)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(out))
}

// SuspendableBranches lists running branches eligible for auto-suspend (every
// pg-* container except the primary "main" and the disposable "restore").
func SuspendableBranches() ([]string, error) {
	out, err := capture("docker", "ps", "--filter", "name=pg-", "--format", "{{.Names}}")
	if err != nil {
		return nil, err
	}
	var names []string
	for _, n := range strings.Fields(out) {
		bn := strings.TrimPrefix(n, containerPrefix)
		if bn == "main" || bn == "restore" || bn == "standby" {
			continue // primary, restore target, and HA standby never auto-suspend
		}
		names = append(names, bn)
	}
	return names, nil
}

// agentMax is the maximum number of concurrent agent branches (default 50; 0
// disables the cap). Set FOX_AGENT_MAX to override.
func agentMax() int {
	if v := brand.Getenv("AGENT_MAX"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			return n
		}
	}
	return 50
}

// ReapAgentBranches deletes agent branches whose container is older than maxAge
// (0 disables). Returns how many were reaped. Abandoned agent sandboxes would
// otherwise accumulate and hold pool space forever.
func ReapAgentBranches(maxAge time.Duration) (int, error) {
	if maxAge <= 0 {
		return 0, nil
	}
	// -a: a suspended agent branch still holds its storage, so it must be
	// reaped like a running one (the Gateway suspends idle branches, so an
	// abandoned sandbox is usually stopped, not running).
	out, err := capture("docker", "ps", "-a", "--filter", "name=pg-agent-", "--format", "{{.Names}}")
	if err != nil {
		return 0, err
	}
	reaped := 0
	for _, cont := range strings.Fields(out) {
		createdStr, err := capture("docker", "inspect", "-f", "{{.Created}}", cont)
		if err != nil {
			continue
		}
		created, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(createdStr))
		if err != nil {
			continue
		}
		if time.Since(created) <= maxAge {
			continue
		}
		agentID := strings.TrimPrefix(strings.TrimPrefix(cont, containerPrefix), "agent-")
		if err := DeleteAgentBranch(agentID); err == nil {
			reaped++
		}
	}
	return reaped, nil
}

// ListAgentBranches lists the agent branches, running or suspended. A suspended
// branch still exists and still holds storage, and the Gateway wakes it on
// connect, so leaving it out would hide it from the cap, from the reaper and
// from anyone asking what exists.
func ListAgentBranches() ([]Info, error) {
	out, err := capture("docker", "ps", "-a", "--filter", "name=pg-agent-", "--format", "{{.Names}}")
	if err != nil {
		return nil, err
	}
	var infos []Info
	for _, n := range strings.Fields(out) {
		bn := strings.TrimPrefix(n, containerPrefix)
		// The DSN carries no key: it is shown once, when the branch is created.
		// The legacy switch keeps the old superuser DSN over the docker network.
		d := agentGatewayDSN(bn, "")
		host, port := splitGatewayHostPort()
		if AgentSuperuser() {
			ip, _ := containerIP(n)
			d, host, port = dsn(ip, "5432"), ip, "5432"
		}
		status := "ready"
		if ContainerState(bn) != "running" {
			status = "suspended"
		}
		infos = append(infos, Info{
			Agent:  strings.TrimPrefix(bn, "agent-"),
			Branch: bn, Host: host, Port: port, DSN: d, Status: status,
		})
	}
	return infos, nil
}
