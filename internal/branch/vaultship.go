// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/edition"
	"github.com/thefoxbyte/foxbyte/internal/secrets"
)

// The vault's standby on a second machine (review follow-up B1, design
// section 4, "On a second machine"). The vault's network publishes no port,
// so nothing streams to another machine: the standby there is fed from the
// bucket. A downloader on that machine copies <root>/vault into its own
// staging volume every minute, and its vault database, made from the newest
// base backup there, replays each segment as it arrives (restore_command).
// Its lag is the primary's archive (a minute), the copy to the bucket (a
// minute) and the copy back (a minute).
//
// `fox vault standby token` on the primary prints what the second machine
// needs and has no other way to get: the bucket and its keys, the backup key
// when the archive is encrypted, and the service role's connection string.
// It is a secret of the same class as `fox node`'s join token, shown once.
// `fox vault standby join TOKEN` there makes the standby. The keys go
// separately: `fox vault token import`, or the customer's HSM holding the
// same keys. The vault service there starts only at a failover.

// VaultStandbyTokenFormat names the token's contents.
const VaultStandbyTokenFormat = "fox-vault-standby/1"

// ErrVaultIsStandby is a primary's action asked of a log-shipping standby.
var ErrVaultIsStandby = fmt.Errorf("%w: this machine's vault is a standby fed from the bucket: its backups, restores and standbys are the primary's; %s vault failover --yes makes it the primary", ErrInvalidRequest, brand.CLI)

type vaultStandbyToken struct {
	Format    string    `json:"format"`
	Made      time.Time `json:"made"`
	Target    Target    `json:"target"`
	BackupKey string    `json:"backup_key,omitempty"` // hex, when the target is encrypted
	DSN       string    `json:"dsn"`                  // the service role's, its host the primary's
	Subnet    string    `json:"subnet"`
	PGMajor   string    `json:"pg_major"`
	Token     string    `json:"token"` // the PKCS#11 token's label
	HSM       bool      `json:"hsm"`
	Archive   string    `json:"archive"` // the primary's folder under <root>/vault (VaultConfig.Archive)
}

func vaultBackupKeyPath() string { return vaultPath("backup.key") }

// VaultShipping reports whether this machine's vault is a log-shipping
// standby.
func VaultShipping() bool { return vaultShipping() }

func vaultShipping() bool {
	c, err := LoadVaultConfig()
	return err == nil && c.Standby != nil && c.Standby.Mode == "shipping"
}

// VaultStandbyToken is the token for a second machine, and a warning when
// its target is this machine's own object store, which no other machine can
// reach.
func VaultStandbyToken() (token, warning string, err error) {
	if err := requireVaultDB(); err != nil {
		return "", "", err
	}
	c, err := LoadVaultConfig()
	if err != nil {
		return "", "", err
	}
	if c.Standby != nil && c.Standby.Mode == "shipping" {
		return "", "", ErrVaultIsStandby
	}
	if err := vaultEnsureArchive(); err != nil {
		return "", "", err
	}
	if c, err = LoadVaultConfig(); err != nil {
		return "", "", err
	}
	t := vaultTarget()
	tok := vaultStandbyToken{Format: VaultStandbyTokenFormat, Made: time.Now().UTC(), Target: t,
		Subnet: c.Subnet, PGMajor: c.PGMajor, Token: c.Token, HSM: c.HSM != nil, Archive: c.Archive}
	if t.Remote() && t.Encrypted {
		k := ""
		if b, err := os.ReadFile(vaultBackupKeyPath()); err == nil {
			k = strings.TrimSpace(string(b))
		} else if k, err = secrets.BackupKey(); err != nil {
			return "", "", fmt.Errorf("the backup key the vault's archive is encrypted with: %w", err)
		}
		tok.BackupKey = k
	}
	dsn, err := os.ReadFile(vaultPath("secret", "dsn"))
	if err != nil {
		return "", "", err
	}
	tok.DSN = strings.TrimSpace(string(dsn))
	if !t.Remote() {
		warning = fmt.Sprintf("the vault's backups are in this machine's own object store (%s), which another machine cannot reach: "+
			"this token can rebuild the vault on this machine only. Give the vault a bucket elsewhere first: %s vault backup target set …", VaultBackupRoot(t), brand.CLI)
	}
	b, _ := json.Marshal(tok)
	return base64.RawURLEncoding.EncodeToString(b), warning, nil
}

func readVaultStandbyToken(s string) (vaultStandbyToken, error) {
	var t vaultStandbyToken
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(s), "="))
	if err != nil || json.Unmarshal(b, &t) != nil {
		return t, fmt.Errorf("%w: that is not a vault standby token (%s vault standby token, on the primary)", ErrInvalidRequest, brand.CLI)
	}
	if t.Format != VaultStandbyTokenFormat {
		return t, fmt.Errorf("%w: a vault standby token of format %q, not %s: from a different release", ErrInvalidRequest, t.Format, VaultStandbyTokenFormat)
	}
	if t.DSN == "" || t.PGMajor == "" || t.Subnet == "" || t.Token == "" || t.Archive == "" {
		return t, fmt.Errorf("%w: the vault standby token is missing a part", ErrInvalidRequest)
	}
	if _, err := strconv.ParseUint(t.Archive, 10, 64); err != nil {
		return t, fmt.Errorf("%w: the vault standby token's archive folder is not a database's system identifier", ErrInvalidRequest)
	}
	if t.Target.Encrypted {
		if err := secrets.CheckBackupKey(t.BackupKey); err != nil {
			return t, fmt.Errorf("%w: the token's backup key: %v", ErrInvalidRequest, err)
		}
		if t.Target.KeyID != "" && secrets.BackupKeyID(t.BackupKey) != t.Target.KeyID {
			return t, fmt.Errorf("%w: the token's backup key is not the one its archive was written with", ErrInvalidRequest)
		}
	}
	return t, nil
}

// VaultStandbyJoin makes this machine's vault a standby of another's, fed
// from the bucket the token names. o carries an HSM's settings when the
// primary's keys are in one; with the software token, the keys come later by
// `fox vault token import`, before a failover.
func VaultStandbyJoin(token string, o VaultSetupOptions) (*VaultConfig, error) {
	if err := requireFeature(edition.Vault); err != nil {
		return nil, err
	}
	if VaultSetUp() {
		return nil, fmt.Errorf("%w: this machine has a vault already", ErrInvalidRequest)
	}
	tok, err := readVaultStandbyToken(token)
	if err != nil {
		return nil, err
	}
	c := &VaultConfig{SetUpAt: time.Now().UTC(), Subnet: tok.Subnet, PGMajor: tok.PGMajor, Token: tok.Token, Archive: tok.Archive,
		Standby: &VaultStandby{Mode: "shipping", Since: time.Now().UTC()}}
	if s := strings.TrimSpace(brand.Getenv("VAULT_SUBNET")); s != "" {
		c.Subnet = s
	}
	if c.DBAddr, c.SvcAddr, err = vaultAddrs(c.Subnet); err != nil {
		return nil, err
	}
	pin := ""
	switch {
	case tok.HSM && o.HSMDir == "":
		return nil, fmt.Errorf("%w: the primary's keys are in an HSM: give this machine's (--hsm-dir, --hsm-lib, --pin-file), holding the same keys", ErrInvalidRequest)
	case tok.HSM:
		if c.HSM, pin, err = vaultHSMOptions(o); err != nil {
			return nil, err
		}
	case o.HSMDir != "" || o.HSMLib != "":
		return nil, fmt.Errorf("%w: the primary's keys are in FoxByte's software token: bring them with %s vault token import, not an HSM", ErrInvalidRequest, brand.CLI)
	}
	dsn, err := vaultDSNHost(tok.DSN, c.DBAddr)
	if err != nil {
		return nil, err
	}

	ok := false
	defer func() {
		if !ok {
			vaultTakeBack()
		}
	}()
	for _, d := range []string{"", "secret", "run", "tokens", "db"} {
		if err := os.MkdirAll(vaultPath(d), 0o700); err != nil {
			return nil, err
		}
		if err := os.Chmod(vaultPath(d), 0o700); err != nil {
			return nil, err
		}
	}
	files := map[string]string{"secret": randomHex(32), "dsn": dsn}
	if pin != "" {
		files["pin"] = pin
	}
	for name, v := range files {
		if err := writeSecretFile(vaultPath("secret", name), []byte(v+"\n")); err != nil {
			return nil, err
		}
	}
	svcPass := ""
	if p, err := dsnPassword(dsn); err == nil {
		svcPass = p
	}
	if _, err := os.Stat(vaultDBEnvFile(randomHex(16), svcPass)); err != nil {
		return nil, fmt.Errorf("the vault database's environment file: %w", err)
	}
	if len(o.HSMEnv) > 0 {
		if err := writeSecretFile(vaultPath("hsm.env"), []byte(strings.Join(o.HSMEnv, "\n")+"\n")); err != nil {
			return nil, err
		}
	}
	if err := writePlain(vaultPath("db", "pg_hba.conf"), vaultHBA(c.SvcAddr)); err != nil {
		return nil, err
	}
	if err := writePlain(vaultPath("db", "init.sh"), vaultDBInit); err != nil {
		return nil, err
	}
	// The primary's bucket, as the vault's own target here; its key when
	// the archive is encrypted. A local target is this machine's object
	// store: main's, which vaultTarget reads anyway.
	if tok.Target.Remote() {
		b, _ := json.MarshalIndent(tok.Target, "", "  ")
		if err := writeSecretFile(vaultTargetPath(), b); err != nil {
			return nil, err
		}
		if tok.Target.Encrypted {
			if err := writeSecretFile(vaultBackupKeyPath(), []byte(tok.BackupKey+"\n")); err != nil {
				return nil, err
			}
		}
	}
	if _, err := ensureVaultImage(); err != nil {
		return nil, err
	}
	if err := ensureImageRef(PostgresImageFor(c.PGMajor)); err != nil {
		return nil, err
	}
	if err := ensureVaultNetworks(c); err != nil {
		return nil, err
	}
	if err := saveVaultConfig(c); err != nil {
		return nil, err
	}
	if err := prepareVaultStaging(PostgresImageFor(c.PGMajor)); err != nil {
		return nil, err
	}
	if err := VaultShipPull(); err != nil {
		return nil, err
	}
	if err := vaultShippingUp(c); err != nil {
		return nil, err
	}
	if err := pollUntil("the vault's standby to open", 5*time.Minute, func() bool {
		out, err := vaultExec("psql", "-tAc", "SELECT pg_is_in_recovery()")
		if err == nil && strings.TrimSpace(out) == "t" {
			return true
		}
		return !containerRunning(vaultDBContainer)
	}); err != nil {
		return nil, err
	}
	if !containerRunning(vaultDBContainer) {
		logs, _ := captureCombined("docker", "logs", "--tail", "5", vaultDBContainer)
		return nil, fmt.Errorf("the vault's standby stopped: %s", lastLines(logs, 3))
	}
	ok = true
	return c, nil
}

// dsnPassword is a connection string's password.
func dsnPassword(dsn string) (string, error) {
	i := strings.Index(dsn, "://")
	at := strings.LastIndex(dsn, "@")
	if i < 0 || at < i {
		return "", errors.New("no credentials")
	}
	_, pass, found := strings.Cut(dsn[i+3:at], ":")
	if !found {
		return "", errors.New("no password")
	}
	return pass, nil
}

// vaultShipScript makes the standby's data from the newest base backup in the
// staging volume on its first start, marks it a standby, and starts Postgres
// as the image does. Later starts find the data and go straight on.
const vaultShipScript = `set -euo pipefail
: "${PGDATA:?}"
if [ ! -s "$PGDATA/PG_VERSION" ]; then
	echo ">> the vault's standby: the newest base backup, from the bucket's copy"
	mkdir -p "$PGDATA"
	chown -R postgres:postgres "$(dirname "$PGDATA")"
	chmod 700 "$PGDATA"
	gosu postgres wal-g backup-fetch "$PGDATA" LATEST
	gosu postgres touch "$PGDATA/standby.signal"
fi
exec docker-entrypoint.sh "$@"
`

// vaultShippingRunArgs are the database's, run through vaultShipScript, and
// reading each segment from the staging volume as the downloader brings it.
func vaultShippingRunArgs(c *VaultConfig) []string {
	img := PostgresImageFor(c.PGMajor)
	base := vaultDBRunArgs(c, vaultDBContainer, c.DBAddr, c.dbVolume())
	for i, a := range base {
		if a == img {
			out := append([]string{}, base[:i]...)
			out = append(out, "--entrypoint", "bash", img, "-c", vaultShipScript, "fox-vault-standby", "postgres")
			out = append(out, base[i+1:]...)
			return append(out, "-c", "restore_command=wal-g wal-fetch %f %p")
		}
	}
	return base
}

// vaultShippingUp is vaultUp for a log-shipping standby: its database, and
// no service until a failover.
func vaultShippingUp(c *VaultConfig) error {
	if vaultRunning(vaultDBContainer) && !appArmorStale(vaultDBContainer) && !vaultArchiveStale() {
		return nil
	}
	removeContainer(vaultDBContainer)
	if err := prepareVaultStaging(PostgresImageFor(c.PGMajor)); err != nil {
		return err
	}
	if out, err := captureCombined("docker", vaultShippingRunArgs(c)...); err != nil {
		return fmt.Errorf("starting the vault's standby: %w: %s", err, lastLines(out, 2))
	}
	return nil
}

// VaultShipPull copies the primary's archive from the bucket into this
// machine's staging volume: the downloader, every minute.
func VaultShipPull() error {
	t := vaultTarget()
	src := strings.TrimPrefix(VaultBackupRoot(t), "s3://")
	// The uploader, its staging volume writable here: what it fills is the
	// bucket's copy (vaultUploaderExec says why it stays up).
	out, err := vaultUploaderExec(true, "mkdir -p /staging/wal-g && "+vaultMirrorScript(src, "t/"+src, "/staging/wal-g", true))
	st := loadVaultBackupState()
	if err != nil {
		st.PullErr = lastLines(out, 2)
		saveVaultBackupState(st)
		return fmt.Errorf("copying the primary's archive from %s: %w: %s", VaultBackupRoot(t), err, lastLines(out, 2))
	}
	st.LastPull, st.PullErr = time.Now().UTC(), ""
	saveVaultBackupState(st)
	return nil
}

// segmentIndex is a WAL segment's place in the log, from its name's last
// sixteen hex digits (16 MiB segments, the vault's): the timeline is not
// counted, so a standby and its primary compare across a promotion.
func segmentIndex(name string) (uint64, bool) {
	if len(name) < 24 {
		return 0, false
	}
	hi, err1 := strconv.ParseUint(name[8:16], 16, 32)
	lo, err2 := strconv.ParseUint(name[16:24], 16, 32)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	return hi<<8 | lo, true
}

// lsnSegmentIndex is the segment an LSN ("0/D004290") is in.
func lsnSegmentIndex(lsn string) (uint64, bool) {
	a, b, ok := strings.Cut(strings.TrimSpace(lsn), "/")
	if !ok {
		return 0, false
	}
	hi, err1 := strconv.ParseUint(a, 16, 32)
	lo, err2 := strconv.ParseUint(b, 16, 32)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	return hi<<8 | lo>>24, true
}

// vaultShippingStatus fills a log-shipping standby's status: replaying, how
// many segments behind the bucket's copy, and the downloader's last pull.
func vaultShippingStatus(c *VaultConfig, s *VaultStandbyStatus) {
	s.Configured, s.Mode, s.Since = true, "shipping", c.Standby.Since
	s.Addr = VaultBackupRoot(vaultTarget())
	st := loadVaultBackupState()
	s.LastPull, s.PullErr = st.LastPull, st.PullErr
	s.Running = vaultRunning(vaultDBContainer)
	if !s.Running {
		s.Problem = "the vault's standby is not running: " + brand.CLI + " start"
		return
	}
	out, err := vaultExec("psql", "-tA", "-F", "|", "-c",
		"SELECT pg_is_in_recovery(), pg_last_wal_replay_lsn(), coalesce(extract(epoch from pg_last_xact_replay_timestamp())::bigint, 0)")
	f := strings.Split(strings.TrimSpace(out), "|")
	if err != nil || len(f) != 3 {
		s.Problem = "the vault's standby does not answer: " + lastLines(out, 1)
		return
	}
	s.Streaming = f[0] == "t" // replaying, for a standby fed from the bucket
	s.ReplayLSN = f[1]
	if n, err := strconv.ParseInt(f[2], 10, 64); err == nil && n > 0 {
		s.ReplayedAt = time.Unix(n, 0).UTC()
	}
	newest, _ := vaultExec("sh", "-c", "ls "+vaultStagingDir+"/wal-g/wal_005 2>/dev/null | grep -E '^[0-9A-F]{24}' | sort | tail -1")
	s.SegmentsBehind = -1
	if a, ok := segmentIndex(strings.TrimSpace(newest)); ok {
		if b, ok := lsnSegmentIndex(s.ReplayLSN); ok {
			s.SegmentsBehind = 0
			if a > b {
				s.SegmentsBehind = int(a - b)
			}
		}
	}
	switch {
	case !s.Streaming:
		s.Problem = "the vault's database here is not a standby any more"
	case s.PullErr != "":
		s.Problem = "the bucket's archive could not be copied here: " + s.PullErr
	case s.LastPull.IsZero() || time.Since(s.LastPull) > vaultMirrorFresh:
		s.Problem = fmt.Sprintf("the bucket's archive was last copied here more than %s ago", vaultMirrorFresh)
	case s.SegmentsBehind > 3:
		s.Problem = fmt.Sprintf("the vault's standby is %d segments behind the bucket's archive", s.SegmentsBehind)
	default:
		s.Healthy = true
	}
}

// vaultShippingFailover promotes a log-shipping standby: the keys checked
// first, the last of the archive pulled and replayed, then promoted; the
// service started, a base backup taken and sent to the bucket.
func vaultShippingFailover(c *VaultConfig, logf func(string, ...any)) (VaultFailoverRecord, error) {
	r := VaultFailoverRecord{From: "the primary (" + VaultBackupRoot(vaultTarget()) + ")", To: "this machine, " + c.DBAddr, Mode: "shipping"}
	if c.HSM == nil {
		if _, err := vaultTokenFingerprint(); err != nil {
			return r, fmt.Errorf("%w: the vault's keys are not on this machine: %s vault token import FILE first (the file the primary's %s vault token export made)", ErrInvalidRequest, brand.CLI, brand.CLI)
		}
	}
	if _, err := os.Stat(vaultPath("secret", "pin")); err != nil {
		return r, fmt.Errorf("%w: the token's PIN is not on this machine: %s vault token import FILE first", ErrInvalidRequest, brand.CLI)
	}
	logf("copying the last of the primary's archive from the bucket")
	if err := VaultShipPull(); err != nil {
		logf("warning: %v — promoting what is here", err)
	}
	_ = pollUntil("the standby to replay what was copied", time.Minute, func() bool {
		var s VaultStandbyStatus
		vaultShippingStatus(c, &s)
		return s.SegmentsBehind == 0
	})
	// The downloaded files are root's; the promoted database archives into
	// the same volume as postgres.
	if err := prepareVaultStaging(PostgresImageFor(c.PGMajor)); err != nil {
		return r, err
	}
	logf("promoting the vault's standby")
	if out, err := vaultExec("psql", "-tAc", "SELECT pg_promote(true, 60)"); err != nil || strings.TrimSpace(out) != "t" {
		return r, fmt.Errorf("promoting the vault's standby: %v: %s", err, lastLines(out, 2))
	}
	c.Standby = nil
	r.At = time.Now().UTC()
	c.LastFailover = &r
	if err := saveVaultConfig(c); err != nil {
		return r, err
	}
	logf("starting the vault service")
	img, err := ensureVaultImage()
	if err != nil {
		return r, err
	}
	if err := vaultUp(c, img); err != nil {
		return r, fmt.Errorf("starting the vault service on the promoted copy: %w", err)
	}
	logf("taking a base backup and sending it to the bucket")
	if b, err := VaultBackupNow(); err != nil {
		logf("warning: the base backup after the failover: %v — run `%s vault backup now`", err, brand.CLI)
	} else {
		r.Backup = b.Name
		c.LastFailover = &r
		_ = saveVaultConfig(c)
	}
	return r, nil
}
