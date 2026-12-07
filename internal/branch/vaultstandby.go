// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// The vault's standby on this machine (review follow-up B1, design section 4,
// "The standby"): a second copy of the vault database, streaming from it on
// the vault's own sealed network, at the subnet's free address. Nothing is
// added outside the network: the replication role is let in from the
// standby's address only. It also reads the staged archive, so a pause in
// streaming does not strand it.
//
// A failover fences the vault database (removes its container; the volume
// stays), promotes the standby and puts it in the database's place: the same
// container name, its own address and volume recorded in vault.json, the
// service's connection string moved to it. A new standby, made later, goes
// on the other address and the other volume, so the two alternate.

const (
	vaultStandbyContainer = "fox-vault-standby"
	// vaultDBVolume2 is the second of the two volumes the database and its
	// standby alternate between.
	vaultDBVolume2 = "fox-vault-db-2"
	vaultReplRole  = "vault_repl"
)

// VaultStandby is a standby recorded in vault.json.
type VaultStandby struct {
	Mode   string    `json:"mode"` // "local": streaming, on this machine
	Addr   string    `json:"addr"`
	Volume string    `json:"volume"`
	Since  time.Time `json:"since"`
}

// dbVolume is the volume the vault database runs on: the first, until a
// failover moves it.
func (c *VaultConfig) dbVolume() string {
	if c.DBVolume != "" {
		return c.DBVolume
	}
	return VaultDBVolume
}

// vaultOtherVolume is the volume the database is not on.
func (c *VaultConfig) vaultOtherVolume() string {
	if c.dbVolume() == VaultDBVolume {
		return vaultDBVolume2
	}
	return VaultDBVolume
}

// vaultStandbyAddr is the subnet's address the database is not on, of the
// two beside the service's: the database's own at setup, and the one after
// the service's.
func vaultStandbyAddr(c *VaultConfig) (string, error) {
	svc, err := netip.ParseAddr(c.SvcAddr)
	if err != nil {
		return "", fmt.Errorf("the vault service's address %q: %w", c.SvcAddr, err)
	}
	p, err := netip.ParsePrefix(c.Subnet)
	if err != nil {
		return "", fmt.Errorf("the vault's subnet %q: %w", c.Subnet, err)
	}
	for _, a := range []netip.Addr{svc.Prev(), svc.Next()} {
		// Neither the network's own address, nor its gateway, nor its
		// broadcast (the last: the one whose next is outside).
		if a.String() != c.DBAddr && p.Contains(a) && p.Contains(a.Next()) && a != p.Masked().Addr() && a != p.Masked().Addr().Next() {
			return a.String(), nil
		}
	}
	return "", fmt.Errorf("%w: the vault's subnet %s has no free address beside its service for a standby", ErrInvalidRequest, c.Subnet)
}

// vaultDBRunArgs are the docker arguments of a vault database: the live one
// (vaultUp) and its standby, which differ only in name, address and volume,
// so a standby promoted is what vaultUp would make in its place.
func vaultDBRunArgs(c *VaultConfig, name, addr, volume string) []string {
	args := []string{"run", "-d", "--name", name, "--network", VaultNetwork, "--ip", addr,
		"--label", managedLabel, "--label", vaultLabel,
		"--env-file", vaultPath("db.env"),
		"-v", volume + ":/var/lib/postgresql",
	}
	// Files in the state directory: --mount on an encrypted install (atrest.go).
	args = append(args, bindMount(vaultPath("db", "pg_hba.conf"), "/etc/fox-vault-db/pg_hba.conf", true)...)
	args = append(args, bindMount(vaultPath("db", "init.sh"), "/docker-entrypoint-initdb.d/10-fox-vault.sh", true)...)
	args = append(args, vaultArchiveArgs()...)
	args = append(args, restartPolicy...)
	args = append(args, PostgresImageFor(c.PGMajor), "-c", "hba_file=/etc/fox-vault-db/pg_hba.conf", "-c", "listen_addresses=*")
	return append(args, vaultArchiveSettings()...)
}

// vaultStandbyRunArgs are the standby's: the database's, reading the staged
// archive as well as the stream.
func vaultStandbyRunArgs(c *VaultConfig) []string {
	return append(vaultDBRunArgs(c, vaultStandbyContainer, c.Standby.Addr, c.Standby.Volume),
		"-c", "restore_command=wal-g wal-fetch %f %p")
}

// vaultHBAFor is the database's rules with the standby's replication role let
// in from the standby's address, and from nowhere else.
func vaultHBAFor(c *VaultConfig) string {
	h := vaultHBA(c.SvcAddr)
	if c.Standby == nil || c.Standby.Mode != "local" {
		return h
	}
	line := "host replication " + vaultReplRole + " " + c.Standby.Addr + "/32 scram-sha-256\n"
	return strings.Replace(h, "host all all all reject\n", line+"host all all all reject\n", 1)
}

func saveVaultConfig(c *VaultConfig) error {
	b, _ := json.MarshalIndent(c, "", "  ")
	tmp := vaultConfigPath() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, vaultConfigPath())
}

// vaultReload rewrites the database's rules and has it read them again.
func vaultReload(c *VaultConfig) error {
	if err := writePlain(vaultPath("db", "pg_hba.conf"), vaultHBAFor(c)); err != nil {
		return err
	}
	if out, err := vaultExec("psql", "-tAc", "SELECT pg_reload_conf()"); err != nil {
		return fmt.Errorf("reloading the vault database's rules: %w: %s", err, lastLines(out, 2))
	}
	return nil
}

// vaultSQLStdin runs SQL in a vault database from stdin, so a password in it
// is on no command line.
func vaultSQLStdin(container, sql string) error {
	cmd := exec.Command("docker", "exec", "-i", "-u", "postgres", "-e", "PGHOST=/var/run/postgresql", "-e", "PGUSER=postgres",
		container, "psql", "-v", "ON_ERROR_STOP=1", "-q", "-f", "-")
	cmd.Stdin = strings.NewReader(sql)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, lastLines(string(out), 2))
	}
	return nil
}

// VaultStandbyEnable makes the vault's standby on this machine: the
// replication role, the rules, a base backup over the vault's network, the
// standby started and seen streaming. A standby already there is made
// again.
func VaultStandbyEnable() error {
	if err := requireVaultDB(); err != nil {
		return err
	}
	c, err := LoadVaultConfig()
	if err != nil {
		return err
	}
	if c.Standby != nil && c.Standby.Mode == "shipping" {
		return ErrVaultIsStandby
	}
	addr, err := vaultStandbyAddr(c)
	if err != nil {
		return err
	}
	removeContainer(vaultStandbyContainer)
	c.Standby = &VaultStandby{Mode: "local", Addr: addr, Volume: c.vaultOtherVolume(), Since: time.Now().UTC()}

	// 1. The role, with a password made now: the standby's connection is
	// written with it below, and nothing else uses it.
	pass := randomHex(16)
	if err := vaultSQLStdin(vaultDBContainer, fmt.Sprintf(`DO $$ BEGIN
  IF EXISTS (SELECT FROM pg_roles WHERE rolname = '%[1]s') THEN
    ALTER ROLE %[1]s WITH REPLICATION LOGIN PASSWORD '%[2]s';
  ELSE
    CREATE ROLE %[1]s WITH REPLICATION LOGIN PASSWORD '%[2]s';
  END IF;
END $$;`, vaultReplRole, pass)); err != nil {
		return fmt.Errorf("making the vault's replication role: %w", err)
	}
	// 2. Let it in from the standby's address only.
	if err := vaultReload(c); err != nil {
		return err
	}
	// 3. A fresh copy: the volume emptied, then a base backup over the
	// vault's own network, written with the connection to stream from.
	img := PostgresImageFor(c.PGMajor)
	quiet("docker", "volume", "rm", "-f", c.Standby.Volume)
	env := vaultReplEnvFile(pass) // pgenv.go
	defer os.Remove(env)
	out, err := captureCombined("docker", "run", "--rm", "--label", managedLabel, "--network", VaultNetwork, "--ip", addr,
		"--env-file", env, "-v", c.Standby.Volume+":/var/lib/postgresql", "--entrypoint", "sh", img, "-c",
		`set -e; mkdir -p "$PGDATA"; chown -R postgres:postgres /var/lib/postgresql; `+
			`gosu postgres pg_basebackup -h `+c.DBAddr+` -U `+vaultReplRole+` -D "$PGDATA" -X stream -R -c fast; `+
			// The connection written out in full, its password from the
			// environment: on no command line.
			`printf "primary_conninfo = 'host=%s port=5432 user=%s password=%s application_name=%s'\n" `+
			c.DBAddr+` `+vaultReplRole+` "$PGPASSWORD" `+vaultStandbyContainer+` >> "$PGDATA/postgresql.auto.conf"`)
	if err != nil {
		quiet("docker", "volume", "rm", "-f", c.Standby.Volume)
		c.Standby = nil
		_ = vaultReload(c)
		return fmt.Errorf("copying the vault database to its standby: %w: %s", err, lastLines(out, 3))
	}
	// 4. Recorded, then started.
	if err := saveVaultConfig(c); err != nil {
		return err
	}
	if out, err := captureCombined("docker", vaultStandbyRunArgs(c)...); err != nil {
		return fmt.Errorf("starting the vault's standby: %w: %s", err, lastLines(out, 2))
	}
	return pollUntil("the vault's standby to stream", 2*time.Minute, func() bool {
		s := ReadVaultStandbyStatus()
		return s.Streaming
	})
}

// vaultStandbyUp starts a recorded standby that is not running, on its own
// volume, where it resumes: after a restart of the machine, or when the
// archive settings changed. Nothing when there is none.
func vaultStandbyUp(c *VaultConfig) error {
	if c.Standby == nil || c.Standby.Mode != "local" {
		return nil
	}
	if vaultRunning(vaultStandbyContainer) && !appArmorStale(vaultStandbyContainer) && !vaultStandbyArchiveStale() {
		return nil
	}
	removeContainer(vaultStandbyContainer)
	if out, err := captureCombined("docker", vaultStandbyRunArgs(c)...); err != nil {
		return fmt.Errorf("%w: %s", err, lastLines(out, 2))
	}
	return nil
}

func vaultStandbyArchiveStale() bool {
	out, err := capture("docker", "inspect", "-f", "{{index .Config.Labels \""+vaultArchiveLabel+"\"}}", vaultStandbyContainer)
	return err == nil && strings.TrimSpace(out) != vaultArchiveStamp(vaultTarget())
}

// VaultStandbyDisable removes the standby and its copy, and the role's way in.
func VaultStandbyDisable() error {
	if err := requireFeature(edition.Vault); err != nil {
		return err
	}
	c, err := LoadVaultConfig()
	if err != nil {
		return err
	}
	if c.Standby == nil {
		return nil
	}
	removeContainer(vaultStandbyContainer)
	quiet("docker", "volume", "rm", "-f", c.Standby.Volume)
	c.Standby = nil
	if err := saveVaultConfig(c); err != nil {
		return err
	}
	if vaultRunning(vaultDBContainer) {
		return vaultReload(c)
	}
	return writePlain(vaultPath("db", "pg_hba.conf"), vaultHBAFor(c))
}

// VaultStandbyStatus is where the standby is and how far behind.
type VaultStandbyStatus struct {
	Configured bool      `json:"configured"`
	Mode       string    `json:"mode,omitempty"`
	Addr       string    `json:"addr,omitempty"`
	Since      time.Time `json:"since,omitempty"`
	Running    bool      `json:"running"`
	Streaming  bool      `json:"streaming"`
	// LagBytes is the WAL the database has written that the standby has not
	// replayed; -1 when it cannot be read.
	LagBytes   int64     `json:"lag_bytes"`
	ReplayedAt time.Time `json:"replayed_at,omitempty"` // the last transaction the standby replayed
	ReplayLSN  string    `json:"replay_lsn,omitempty"`
	// A log-shipping standby's (vaultship.go): segments of the bucket's
	// archive not yet replayed (-1 unknown), and the downloader's last pull.
	SegmentsBehind int                  `json:"segments_behind"` // 0 is an answer: caught up
	LastPull       time.Time            `json:"last_pull,omitempty"`
	PullErr        string               `json:"pull_error,omitempty"`
	LastFailover   *VaultFailoverRecord `json:"last_failover,omitempty"`
	Problem        string               `json:"problem,omitempty"`
	Healthy        bool                 `json:"healthy"`
}

// VaultFailoverRecord is the last failover, kept in vault.json.
type VaultFailoverRecord struct {
	At     time.Time `json:"at"`
	From   string    `json:"from"`
	To     string    `json:"to"`
	Backup string    `json:"base_backup,omitempty"`
	Mode   string    `json:"mode,omitempty"` // "local", or "shipping" for a standby fed from the bucket
}

// vaultStandbyLagLimit is the lag past which the standby is not healthy:
// 16 MiB of WAL, a segment, or ten minutes since it replayed anything while
// the database was written.
const vaultStandbyLagLimit = 16 << 20

// ReadVaultStandbyStatus reads it from the database and the standby.
func ReadVaultStandbyStatus() VaultStandbyStatus {
	s := VaultStandbyStatus{LagBytes: -1}
	c, err := LoadVaultConfig()
	if err != nil {
		s.Problem = err.Error()
		return s
	}
	s.LastFailover = c.LastFailover
	if c.Standby == nil {
		s.Problem = fmt.Sprintf("the vault has no standby: %s vault standby enable (or %s ha enable)", brand.CLI, brand.CLI)
		return s
	}
	if c.Standby.Mode == "shipping" {
		vaultShippingStatus(c, &s)
		return s
	}
	s.Configured, s.Mode, s.Addr, s.Since = true, c.Standby.Mode, c.Standby.Addr, c.Standby.Since
	s.Running = vaultRunning(vaultStandbyContainer)
	if !s.Running {
		s.Problem = "the vault's standby is not running: " + brand.CLI + " start"
		return s
	}
	out, err := vaultExec("psql", "-tA", "-F", "|", "-c",
		"SELECT state, pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn)::bigint FROM pg_stat_replication WHERE client_addr = '"+c.Standby.Addr+"'")
	if err == nil {
		st, lag, _ := strings.Cut(strings.TrimSpace(out), "|")
		s.Streaming = st == "streaming"
		if n, err := strconv.ParseInt(strings.TrimSpace(lag), 10, 64); err == nil {
			s.LagBytes = n
		}
	}
	out, err = captureCombined("docker", "exec", "-u", "postgres", vaultStandbyContainer, "psql", "-tA", "-F", "|", "-c",
		"SELECT pg_last_wal_replay_lsn(), coalesce(extract(epoch from pg_last_xact_replay_timestamp())::bigint, 0)")
	if err == nil {
		lsn, at, _ := strings.Cut(strings.TrimSpace(out), "|")
		s.ReplayLSN = lsn
		if n, err := strconv.ParseInt(strings.TrimSpace(at), 10, 64); err == nil && n > 0 {
			s.ReplayedAt = time.Unix(n, 0).UTC()
		}
	}
	switch {
	case !s.Streaming:
		s.Problem = "the vault's standby is running but not streaming from the database"
	case s.LagBytes > vaultStandbyLagLimit:
		s.Problem = fmt.Sprintf("the vault's standby is %s behind the database", humanBytes(uint64(s.LagBytes)))
	default:
		s.Healthy = true
	}
	return s
}

// ErrNoVaultStandby is a failover asked for with no standby to promote.
var ErrNoVaultStandby = errors.New("the vault has no standby running to promote")

// VaultFailover promotes the vault's standby in the database's place: the
// database fenced (its container removed, its volume kept until a new standby
// takes it), the standby promoted and named as the database, vault.json
// moved to its address and volume, the service pointed at it and restarted,
// and a base backup taken on the new timeline. logf narrates.
func VaultFailover(logf func(string, ...any)) (VaultFailoverRecord, error) {
	var r VaultFailoverRecord
	if err := requireFeature(edition.Vault); err != nil {
		return r, err
	}
	c, err := LoadVaultConfig()
	if err != nil {
		return r, err
	}
	if c.Standby != nil && c.Standby.Mode == "shipping" {
		return vaultShippingFailover(c, logf) // vaultship.go
	}
	if c.Standby == nil || c.Standby.Mode != "local" || !vaultRunning(vaultStandbyContainer) {
		return r, ErrNoVaultStandby
	}
	r.From, r.To, r.Mode = c.DBAddr, c.Standby.Addr, "local"
	// 1. Fenced: nothing writes to the old copy again.
	logf("stopping the vault database at %s", c.DBAddr)
	removeContainer(vaultDBContainer)
	// 2. Promoted.
	logf("promoting the vault's standby at %s", c.Standby.Addr)
	if out, err := captureCombined("docker", "exec", "-u", "postgres", vaultStandbyContainer, "psql", "-tAc", "SELECT pg_promote(true, 60)"); err != nil || strings.TrimSpace(out) != "t" {
		return r, fmt.Errorf("promoting the vault's standby: %v: %s (the old database is stopped; its data is on volume %s)", err, lastLines(out, 2), c.dbVolume())
	}
	// 3. In the database's place.
	if out, err := captureCombined("docker", "rename", vaultStandbyContainer, vaultDBContainer); err != nil {
		return r, fmt.Errorf("naming the promoted standby %s: %w: %s", vaultDBContainer, err, lastLines(out, 1))
	}
	c.DBAddr, c.DBVolume = c.Standby.Addr, c.Standby.Volume
	c.Standby = nil
	r.At = time.Now().UTC()
	c.LastFailover = &r
	if err := saveVaultConfig(c); err != nil {
		return r, err
	}
	if err := vaultReload(c); err != nil {
		return r, err
	}
	// 4. The service, moved.
	logf("pointing the vault service at %s", c.DBAddr)
	dsn, err := os.ReadFile(vaultPath("secret", "dsn"))
	if err != nil {
		return r, err
	}
	moved, err := vaultDSNHost(strings.TrimSpace(string(dsn)), c.DBAddr)
	if err != nil {
		return r, err
	}
	if err := writeSecretFile(vaultPath("secret", "dsn"), []byte(moved+"\n")); err != nil {
		return r, err
	}
	removeContainer(vaultSvcContainer)
	_ = os.Remove(VaultSocket())
	img, err := ensureVaultImage()
	if err != nil {
		return r, err
	}
	if err := vaultUp(c, img); err != nil {
		return r, fmt.Errorf("restarting the vault service on the promoted copy: %w", err)
	}
	// 5. A base backup on the new timeline, so a restore need not cross the
	// promotion. Said, not fatal: the archive carries on either way.
	logf("taking a base backup of the promoted copy")
	if b, err := VaultBackupNow(); err != nil {
		logf("warning: the base backup after the failover: %v — run `%s vault backup now`", err, brand.CLI)
	} else {
		r.Backup = b.Name
		c.LastFailover = &r
		_ = saveVaultConfig(c)
	}
	return r, nil
}

// vaultDSNHost is a connection string with its host moved, port kept.
func vaultDSNHost(dsn, host string) (string, error) {
	u, err := url.Parse(dsn)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("the vault's connection string cannot be read")
	}
	port := u.Port()
	if port == "" {
		port = "5432"
	}
	u.Host = host + ":" + port
	return u.String(), nil
}
