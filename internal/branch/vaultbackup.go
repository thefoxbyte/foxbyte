// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/edition"
	"github.com/thefoxbyte/foxbyte/internal/safego"
	"github.com/thefoxbyte/foxbyte/internal/secrets"
)

// The vault database's backups (review follow-up B1,
// docs/FOX_B1_Vault_Backup_Design.md).
//
// The vault's network is made --internal and is its main protection, so wal-g
// inside fox-vault-db cannot reach the bucket, and nothing that can reach the
// bucket ever joins that network. wal-g there writes to a staging volume
// (file storage, encrypted with the install's backup key when the target is),
// and a short-lived uploader on the engine's own network mirrors that volume
// to <target root>/vault. The vault database holds no bucket keys; the
// uploader cannot reach the vault database; what crosses is wal-g's files.
//
// wal-g's layout is the same on every storage, so the mirrored prefix is an
// ordinary S3 archive: listed, pruned and restored from with WALG_S3_PREFIX.

const (
	// VaultStagingVolume holds wal-g's files until the uploader copies them.
	VaultStagingVolume = "fox-vault-staging"
	vaultStagingDir    = "/fox-vault-staging"
	// vaultArchiveLabel stamps the vault database's container with the
	// archive settings it was made with, so a change to them (a target set,
	// encryption on) makes it again.
	vaultArchiveLabel = "dev.dbengine.vault-archive"
	// vaultStagingRetain is how many full backups the staging volume keeps:
	// it is a waiting room, the bucket is the archive.
	vaultStagingRetain = 2
	// vaultMirrorEvery is how often the uploader runs: with archive_timeout
	// at 60s, a write is in the bucket within about two minutes.
	vaultMirrorEvery = time.Minute
)

// --- where the vault's backups go ------------------------------------------

func vaultTargetPath() string { return vaultPath("backup-target.json") }

// VaultTarget is where the vault's backups go: its own target when an admin
// gave it one, else main's. own says which.
func VaultTarget() (t Target, own bool, err error) {
	b, err := os.ReadFile(vaultTargetPath())
	if errors.Is(err, fs.ErrNotExist) {
		t, err = CurrentTarget()
		return t, false, err
	}
	if err != nil {
		return Target{}, true, err
	}
	if err := json.Unmarshal(b, &t); err != nil {
		return Target{}, true, fmt.Errorf("%s: %w", vaultTargetPath(), err)
	}
	if t.Kind != "s3" {
		return localTarget(), true, nil
	}
	return t, true, nil
}

// vaultTarget is VaultTarget for the paths that cannot return an error.
func vaultTarget() Target {
	t, _, err := VaultTarget()
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: the vault's backup target: %v — using the local object store\n", err)
		return localTarget()
	}
	return t
}

// VaultBackupRoot is the vault's archive in a target: <root>/vault/<the
// vault database's system identifier> (VaultConfig.Archive); <root>/vault
// alone until its first backup has named it.
func VaultBackupRoot(t Target) string {
	r := t.Root() + "/vault"
	if c, err := LoadVaultConfig(); err == nil && c.Archive != "" {
		return r + "/" + c.Archive
	}
	return r
}

// vaultEnsureArchive names this vault database's archive folder the first
// time it is needed: before anything is copied to the bucket.
func vaultEnsureArchive() error {
	c, err := LoadVaultConfig()
	if err != nil || c.Archive != "" {
		return err
	}
	out, err := vaultExec("psql", "-XAtc", "SELECT system_identifier FROM pg_control_system()")
	if err != nil {
		return fmt.Errorf("reading the vault database's system identifier: %w: %s", err, lastLines(out, 2))
	}
	id := strings.TrimSpace(out)
	if _, err := strconv.ParseUint(id, 10, 64); err != nil {
		return fmt.Errorf("the vault database's system identifier read as %q", id)
	}
	c.Archive = id
	return saveVaultConfig(c)
}

// vaultWalgEnvContent is the vault database's wal-g settings: file storage
// on the staging volume, and the backup key when the target is encrypted.
// Never the bucket's keys.
func vaultWalgEnvContent(t Target) string {
	return "WALG_FILE_PREFIX=" + vaultStagingDir + "/wal-g\n" +
		"WALG_COMPRESSION_METHOD=lz4\n" +
		vaultEncryptionEnv(t)
}

// vaultEncryptionEnv is main's encryption settings, except on a machine that
// joined as the vault's standby (vaultship.go): its archive was written with
// the primary's backup key, which the standby token carried here and which
// is not this install's own.
func vaultEncryptionEnv(t Target) string {
	if !t.Remote() || !t.Encrypted {
		return ""
	}
	if k, err := os.ReadFile(vaultBackupKeyPath()); err == nil {
		return encryptionEnvWith(t, strings.TrimSpace(string(k)))
	}
	return encryptionEnv(t)
}

func vaultWalgEnvFile() string {
	return envFile(filepath.Join("vault", "walg.env"), vaultWalgEnvContent(vaultTarget()))
}

// vaultS3EnvFile is the bucket's settings for the vault's archive, for the
// containers outside the vault's network that list, prune and fetch it.
func vaultS3EnvFile() string {
	return envFile(filepath.Join("vault", "s3.env"), s3EnvContent(vaultTarget()))
}

func vaultMCEnvFile() string {
	return envFile(filepath.Join("vault", "mc.env"), mcEnvContent(vaultTarget()))
}

// vaultArchiveStamp names the archive settings for vaultArchiveLabel: whether
// wal-g encrypts, and under which key's id. Never anything secret: a label is
// readable to anyone who can inspect the container.
func vaultArchiveStamp(t Target) string {
	enc := t.Remote() && t.Encrypted
	sum := sha256.Sum256([]byte(fmt.Sprintf("b1|file|lz4|enc=%t|key=%s", enc, map[bool]string{true: t.KeyID}[enc])))
	return hex.EncodeToString(sum[:6])
}

// vaultArchiveArgs are what the vault database's container is made with so
// it archives: the staging volume, wal-g's settings and the stamp.
func vaultArchiveArgs() []string {
	return []string{
		"-v", VaultStagingVolume + ":" + vaultStagingDir,
		"--env-file", vaultWalgEnvFile(),
		"--label", vaultArchiveLabel + "=" + vaultArchiveStamp(vaultTarget()),
	}
}

// vaultArchiveSettings are the server's own: archive every segment with
// wal-g, closing one at least every minute, as main does.
func vaultArchiveSettings() []string {
	return []string{
		"-c", "archive_mode=on",
		"-c", "archive_command=wal-g wal-push %p",
		"-c", "archive_timeout=" + strconv.Itoa(archiveTimeoutSeconds),
	}
}

// vaultArchiveStale reports whether the running vault database was made with
// other archive settings than these, or none: an install from before B1, or
// a target changed since.
func vaultArchiveStale() bool {
	out, err := capture("docker", "inspect", "-f", "{{index .Config.Labels \""+vaultArchiveLabel+"\"}}", vaultDBContainer)
	if err != nil {
		return false // not there: vaultUp makes it anyway
	}
	return strings.TrimSpace(out) != vaultArchiveStamp(vaultTarget())
}

// VaultArchiveMoved follows main's target to wherever it was just set: the
// staging volume is emptied (one archive is all encrypted or all plain, and
// the old files are in the old target already), the vault database is made
// again with the new settings, and a first base backup is taken there. A
// vault with a target of its own is not moved.
func VaultArchiveMoved() error {
	if !VaultSetUp() || !edition.Has(edition.Vault) {
		return nil
	}
	if _, own, err := VaultTarget(); err != nil || own {
		return err
	}
	return vaultRearchive()
}

// vaultRearchive empties the staging volume, makes the vault database again
// and takes a first base backup.
func vaultRearchive() error {
	c, err := LoadVaultConfig()
	if err != nil {
		return err
	}
	fmt.Println("Moving the vault's archive: its database restarts once …")
	removeContainer(vaultDBContainer)
	if out, err := captureCombined("docker", "run", "--rm", "--network", "none", "--label", managedLabel,
		"-v", VaultStagingVolume+":/s", "--entrypoint", "sh", PostgresImageFor(c.PGMajor),
		"-c", "rm -rf /s/wal-g"); err != nil {
		return fmt.Errorf("emptying the vault's staging volume: %w: %s", err, strings.TrimSpace(out))
	}
	saveVaultBackupState(vaultBackupState{})
	if err := VaultUp(); err != nil {
		return err
	}
	if b, err := VaultBackupNow(); err != nil {
		return fmt.Errorf("the vault's first base backup there: %w", err)
	} else {
		fmt.Printf("The vault's first base backup there: %s.\n", b.Name)
	}
	return nil
}

// prepareVaultStaging makes the staging volume writable by the database's
// own user. A new named volume is root's.
func prepareVaultStaging(img string) error {
	if out, err := captureCombined("docker", "run", "--rm", "--network", "none",
		"--label", managedLabel, "-v", VaultStagingVolume+":/s", "--entrypoint", "sh", img,
		"-c", "mkdir -p /s/wal-g && chown -R postgres:postgres /s && chmod 700 /s"); err != nil {
		return fmt.Errorf("preparing the vault's staging volume: %w: %s", err, strings.TrimSpace(out))
	}
	return nil
}

// --- backing up ------------------------------------------------------------

// vaultExec runs a command inside the vault database as its own user.
func vaultExec(args ...string) (string, error) {
	return captureCombined("docker", append([]string{"exec", "-u", "postgres",
		"-e", "PGHOST=/var/run/postgresql", "-e", "PGUSER=postgres", vaultDBContainer}, args...)...)
}

func requireVaultDB() error {
	if err := requireFeature(edition.Vault); err != nil {
		return err
	}
	if !VaultSetUp() {
		return ErrVaultNotSetUp
	}
	if !vaultRunning(vaultDBContainer) {
		return fmt.Errorf("%w: the vault database is not running: %s start", ErrInvalidRequest, brand.CLI)
	}
	return nil
}

// VaultBackupNow takes a base backup of the vault database into the staging
// volume and copies it to the bucket.
func VaultBackupNow() (walgBackup, error) {
	if err := requireVaultDB(); err != nil {
		return walgBackup{}, err
	}
	if vaultShipping() {
		return walgBackup{}, ErrVaultIsStandby
	}
	if out, err := vaultExec("sh", "-c", `exec wal-g backup-push "$PGDATA"`); err != nil {
		return walgBackup{}, fmt.Errorf("the vault's base backup: %w: %s", err, lastLines(out, 3))
	}
	bs, err := vaultStagingBackups()
	if err != nil || len(bs) == 0 {
		return walgBackup{}, fmt.Errorf("the vault's base backup was taken, but the staging volume does not list it: %v", err)
	}
	newest := newestOf(bs)
	if err := VaultMirror(); err != nil {
		return newest, fmt.Errorf("the base backup %s is taken but not yet in the bucket: %w", newest.Name, err)
	}
	return newest, nil
}

func newestOf(bs []walgBackup) walgBackup {
	var n walgBackup
	for _, b := range bs {
		if b.FinishTime.After(n.FinishTime) {
			n = b
		}
	}
	return n
}

// vaultStagingBackups lists the base backups in the staging volume.
func vaultStagingBackups() ([]walgBackup, error) {
	out, err := vaultExec("wal-g", "backup-list", "--json", "--detail")
	if err != nil {
		if strings.Contains(out, "No backups found") {
			return nil, nil
		}
		return nil, fmt.Errorf("listing the vault's staged backups: %w: %s", err, lastLines(out, 2))
	}
	return parseBackups([]byte(out))
}

// VaultBucketBackups lists the vault's base backups in the bucket, oldest
// first: the copies that matter, off the machine.
func VaultBucketBackups() ([]*VaultBackup, error) {
	bs, err := vaultBucketBackups()
	out := []*VaultBackup{}
	for _, b := range bs {
		out = append(out, vaultBackupView(b))
	}
	return out, err
}

func vaultBucketBackups() ([]walgBackup, error) {
	if err := requireFeature(edition.Vault); err != nil {
		return nil, err
	}
	c, err := LoadVaultConfig()
	if err != nil {
		return nil, err
	}
	t := vaultTarget()
	out, err := captureCombined("docker", "run", "--rm", "--label", managedLabel, "--network", network,
		"-e", "WALG_S3_PREFIX="+VaultBackupRoot(t), "--env-file", vaultS3EnvFile(),
		PostgresImageFor(c.PGMajor), "wal-g", "backup-list", "--json", "--detail")
	if err != nil {
		if strings.Contains(out, "No backups found") {
			return nil, nil
		}
		return nil, fmt.Errorf("listing the vault's backups in %s: %w: %s", VaultBackupRoot(t), err, lastLines(out, 2))
	}
	return parseBackups([]byte(out))
}

// VaultMirror copies the staging volume to the bucket. The uploader joins the
// engine's network, never the vault's, and reads the volume read-only. It
// overwrites a copied file that changed since, so a file copied while wal-g
// was still writing it is copied again whole.
func VaultMirror() error {
	if vaultShipping() {
		return ErrVaultIsStandby // its staging volume is the bucket's copy, not to be sent back
	}
	if err := vaultEnsureArchive(); err != nil {
		return err
	}
	t := vaultTarget()
	dest := strings.TrimPrefix(VaultBackupRoot(t), "s3://")
	out, err := vaultUploaderExec(false, vaultMirrorScript(dest, "/staging/wal-g", "t/"+dest, true))
	st := loadVaultBackupState()
	if err != nil {
		st.MirrorErr, st.MirrorErrAt = lastLines(out, 2), time.Now().UTC()
		saveVaultBackupState(st)
		return fmt.Errorf("copying the vault's archive to %s: %w: %s", VaultBackupRoot(t), err, lastLines(out, 2))
	}
	st.LastMirror, st.MirrorErr, st.MirrorErrAt = time.Now().UTC(), "", time.Time{}
	saveVaultBackupState(st)
	return nil
}

// The uploader copies the vault's archive between the staging volume and the
// bucket, every minute. It stays up, idle, and each copy is a `docker exec`
// in it: a container made and removed every minute changes the host's
// network interfaces each time, and a browser on the same machine (Chromium,
// on Linux) drops every request it has in flight when they change. The
// console's own tests met that, a page's request failing at random.
//
// It holds no secret: the bucket's keys go in with each copy, from an env
// file, so new keys need no new container. Its label names what it was made
// with (the image, the network, the volume read-only or not); anything else
// makes it again.
const (
	vaultUploaderContainer = "fox-vault-uploader"
	vaultUploaderLabel     = "dev.dbengine.vault-uploader"
	// vaultUploaderIdle keeps it up doing nothing, and lets it stop at once.
	vaultUploaderIdle = `trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done`
)

var vaultUploaderMu sync.Mutex // the schedule and a backup asked for may both copy

// vaultUploaderStamp is what the uploader is made with, for its label.
func vaultUploaderStamp(img string, rw bool) string {
	mode := "ro"
	if rw {
		mode = "rw"
	}
	return img + "|" + network + "|" + mode
}

// vaultUploaderRunArgs makes the uploader: on the engine's own network, never
// the vault's; the staging volume read-only on a primary, which only sends
// it, and writable only on a standby fed from the bucket, which fills it.
func vaultUploaderRunArgs(img string, rw bool) []string {
	mount := VaultStagingVolume + ":/staging"
	if !rw {
		mount += ":ro"
	}
	return []string{"run", "-d", "--name", vaultUploaderContainer, "--label", managedLabel,
		"--label", vaultUploaderLabel + "=" + vaultUploaderStamp(img, rw), "--network", network,
		"-v", mount, "--entrypoint", "sh", img, "-c", vaultUploaderIdle}
}

// ensureVaultUploader has the uploader running as rw asks, making it again
// when it was made otherwise.
func ensureVaultUploader(rw bool) error {
	img := mcImage()
	want := vaultUploaderStamp(img, rw)
	if out, err := capture("docker", "inspect", "-f", "{{.State.Running}} {{index .Config.Labels \""+vaultUploaderLabel+"\"}}", vaultUploaderContainer); err == nil {
		running, stamp, _ := strings.Cut(strings.TrimSpace(out), " ")
		if stamp == want {
			if running == "true" {
				return nil
			}
			if _, err := captureCombined("docker", "start", vaultUploaderContainer); err == nil {
				return nil
			}
		}
		removeContainer(vaultUploaderContainer)
	}
	if out, err := captureCombined("docker", vaultUploaderRunArgs(img, rw)...); err != nil {
		return fmt.Errorf("starting the vault's uploader: %w: %s", err, lastLines(out, 2))
	}
	return nil
}

// vaultUploaderExec runs a copy in the uploader, the bucket's keys given to
// that copy alone.
func vaultUploaderExec(rw bool, script string) (string, error) {
	vaultUploaderMu.Lock()
	defer vaultUploaderMu.Unlock()
	if err := ensureVaultUploader(rw); err != nil {
		return "", err
	}
	return captureCombined("docker", vaultUploaderExecArgs(vaultMCEnvFile(), script)...)
}

func vaultUploaderExecArgs(mcEnv, script string) []string {
	return []string{"exec", "--env-file", mcEnv, vaultUploaderContainer, "sh", "-c", script}
}

// vaultMirrorScript is an mc mirror that fails when it did not copy. mc
// mirror exits 0 with the bucket unreachable, having copied nothing: so the
// bucket is looked at first, and afterwards mc diff must find nothing of
// from missing from to, or different there. remote is the bucket's side,
// bucket[/prefix]/vault/<id>.
func vaultMirrorScript(remote, from, to string, overwrite bool) string {
	o := ""
	if overwrite {
		o = "--overwrite "
	}
	bucket := strings.SplitN(remote, "/", 2)[0]
	return "mc stat t/" + bucket + " >/dev/null || exit 3; " +
		"mc mirror " + o + "--quiet " + from + " " + to + " || exit 4; " +
		"mc diff " + from + " " + to + ` | { n=0; while IFS= read -r l; do case "$l" in "<"*|"!"*) n=$((n+1)) ;; esac; done; ` +
		`[ "$n" = 0 ] || { echo "$n file(s) not copied"; exit 5; }; }`
}

// vaultPrune keeps the newest full backups: two in the staging volume, the
// install's retention in the bucket.
func vaultPrune() error {
	c, err := LoadVaultConfig()
	if err != nil {
		return err
	}
	keep := backupRetain()
	stage := vaultStagingRetain
	if keep < stage {
		stage = keep // never more staged than kept, or the mirror would bring one back
	}
	if out, err := vaultExec("wal-g", "delete", "retain", "FULL", strconv.Itoa(stage), "--confirm"); err != nil {
		return fmt.Errorf("pruning the vault's staging volume: %w: %s", err, lastLines(out, 2))
	}
	t := vaultTarget()
	if out, err := captureCombined("docker", "run", "--rm", "--label", managedLabel, "--network", network,
		"-e", "WALG_S3_PREFIX="+VaultBackupRoot(t), "--env-file", vaultS3EnvFile(),
		PostgresImageFor(c.PGMajor), "wal-g", "delete", "retain", "FULL", strconv.Itoa(keep), "--confirm"); err != nil {
		return fmt.Errorf("pruning the vault's backups in %s: %w: %s", VaultBackupRoot(t), err, lastLines(out, 2))
	}
	return nil
}

// --- what was done, for status, the evidence and fox check -------------------

// vaultBackupState is what the scheduler last did, kept in the state
// directory for the commands that read it.
type vaultBackupState struct {
	LastMirror  time.Time `json:"last_mirror,omitempty"`
	MirrorErr   string    `json:"mirror_error,omitempty"`
	MirrorErrAt time.Time `json:"mirror_error_at,omitempty"`
	LastBackup  time.Time `json:"last_backup_attempt,omitempty"`
	BackupErr   string    `json:"backup_error,omitempty"`
	// A log-shipping standby's downloader (vaultship.go).
	LastPull time.Time `json:"last_pull,omitempty"`
	PullErr  string    `json:"pull_error,omitempty"`
}

func vaultBackupStatePath() string { return vaultPath("backup-state.json") }

func loadVaultBackupState() vaultBackupState {
	var s vaultBackupState
	if b, err := os.ReadFile(vaultBackupStatePath()); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

func saveVaultBackupState(s vaultBackupState) {
	b, _ := json.MarshalIndent(s, "", "  ")
	if err := writeSecretFile(vaultBackupStatePath(), b); err != nil {
		log.Printf("vault backups: writing %s: %v", vaultBackupStatePath(), err)
	}
}

// VaultArchiver is the vault database's own count of what it archived.
type VaultArchiver struct {
	LastArchived   string    `json:"last_archived_wal,omitempty"`
	LastArchivedAt time.Time `json:"last_archived_at,omitempty"`
	LastFailed     string    `json:"last_failed_wal,omitempty"`
	LastFailedAt   time.Time `json:"last_failed_at,omitempty"`
	Failing        bool      `json:"failing"` // the last attempt failed
}

func vaultArchiverNow() (VaultArchiver, error) {
	out, err := vaultExec("psql", "-tA", "-F", "|", "-c",
		"SELECT coalesce(last_archived_wal,''), coalesce(to_char(last_archived_time AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),''), "+
			"coalesce(last_failed_wal,''), coalesce(to_char(last_failed_time AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),'') FROM pg_stat_archiver")
	if err != nil {
		return VaultArchiver{}, fmt.Errorf("reading the vault database's archiver: %w: %s", err, lastLines(out, 2))
	}
	return parseVaultArchiver(out), nil
}

func parseVaultArchiver(out string) VaultArchiver {
	f := strings.Split(strings.TrimSpace(out), "|")
	for len(f) < 4 {
		f = append(f, "")
	}
	a := VaultArchiver{LastArchived: f[0], LastFailed: f[2]}
	a.LastArchivedAt, _ = time.Parse(time.RFC3339, f[1])
	a.LastFailedAt, _ = time.Parse(time.RFC3339, f[3])
	a.Failing = !a.LastFailedAt.IsZero() && a.LastFailedAt.After(a.LastArchivedAt)
	return a
}

// VaultBackupStatus is what `fox vault backup status`, the console and the
// evidence read.
type VaultBackupStatus struct {
	Target       string        `json:"target"`     // described, without the secret
	OwnTarget    bool          `json:"own_target"` // the vault's own, not main's
	Root         string        `json:"root"`       // s3://bucket[/prefix]/vault/<system identifier>
	Encrypted    bool          `json:"encrypted"`
	Newest       *VaultBackup  `json:"newest,omitempty"` // in the staging volume
	Interval     string        `json:"interval"`         // FOX_BACKUP_INTERVAL, "off" when off
	Retain       int           `json:"retain"`
	LastMirror   time.Time     `json:"last_mirror,omitempty"`
	MirrorErr    string        `json:"mirror_error,omitempty"`
	BackupErr    string        `json:"backup_error,omitempty"`
	Archiver     VaultArchiver `json:"archiver"`
	ArchiverErr  string        `json:"archiver_error,omitempty"`
	DBRunning    bool          `json:"database_running"`
	BackedUp     bool          `json:"backed_up"` // the evidence's check
	Problems     []string      `json:"problems"`
	CheckedAt    time.Time     `json:"checked_at"`
	MirrorWithin string        `json:"mirror_within"` // how fresh the copy must be
}

// VaultBackup is one base backup as people read it.
type VaultBackup struct {
	Name     string    `json:"name"`
	Finished time.Time `json:"finished"`
	Bytes    int64     `json:"bytes,omitempty"`
}

func vaultBackupView(b walgBackup) *VaultBackup {
	n, _ := b.CompressedSize.Int64()
	return &VaultBackup{Name: b.Name, Finished: b.FinishTime.UTC(), Bytes: n}
}

// vaultMirrorFresh is how recent the last copy to the bucket must be for the
// vault to count as backed up.
const vaultMirrorFresh = 10 * time.Minute

// ReadVaultBackupStatus reads the vault's backups now.
func ReadVaultBackupStatus() (VaultBackupStatus, error) {
	if err := requireFeature(edition.Vault); err != nil {
		return VaultBackupStatus{}, err
	}
	if !VaultSetUp() {
		return VaultBackupStatus{}, ErrVaultNotSetUp
	}
	t, own, err := VaultTarget()
	if err != nil {
		return VaultBackupStatus{}, err
	}
	iv := backupInterval()
	s := VaultBackupStatus{Target: t.Describe(), OwnTarget: own, Root: VaultBackupRoot(t), Encrypted: t.Remote() && t.Encrypted,
		Interval: "off", Retain: backupRetain(), CheckedAt: time.Now().UTC(), MirrorWithin: vaultMirrorFresh.String(), Problems: []string{}}
	if iv > 0 {
		s.Interval = iv.String()
	}
	st := loadVaultBackupState()
	s.LastMirror, s.MirrorErr, s.BackupErr = st.LastMirror, st.MirrorErr, st.BackupErr
	s.DBRunning = vaultRunning(vaultDBContainer)
	if s.DBRunning {
		if bs, err := vaultStagingBackups(); err != nil {
			s.Problems = append(s.Problems, err.Error())
		} else if len(bs) > 0 {
			s.Newest = vaultBackupView(newestOf(bs))
		}
		if a, err := vaultArchiverNow(); err != nil {
			s.ArchiverErr = err.Error()
		} else {
			s.Archiver = a
		}
	}
	s.Problems = append(s.Problems, vaultBackupProblems(s, iv, time.Now())...)
	s.BackedUp = len(s.Problems) == 0
	return s, nil
}

// vaultBackupProblems says why the vault does not count as backed up: no
// base backup, one older than twice the interval, a copy to the bucket older
// than ten minutes or failing, or the archiver failing.
func vaultBackupProblems(s VaultBackupStatus, iv time.Duration, now time.Time) []string {
	var p []string
	if !s.DBRunning {
		p = append(p, "the vault database is not running")
		return p
	}
	limit := 2 * iv
	if iv == 0 {
		limit = 48 * time.Hour
	}
	switch {
	case s.Newest == nil:
		p = append(p, "the vault database has no base backup yet")
	case now.Sub(s.Newest.Finished) > limit:
		p = append(p, fmt.Sprintf("the newest base backup of the vault is %s old (more than %s)", now.Sub(s.Newest.Finished).Round(time.Hour), limit))
	}
	switch {
	case s.MirrorErr != "":
		p = append(p, "copying the vault's archive to the bucket fails: "+s.MirrorErr)
	case s.LastMirror.IsZero():
		p = append(p, "the vault's archive has not been copied to the bucket yet")
	case now.Sub(s.LastMirror) > vaultMirrorFresh:
		p = append(p, fmt.Sprintf("the vault's archive was last copied to the bucket %s ago (more than %s)", now.Sub(s.LastMirror).Round(time.Minute), vaultMirrorFresh))
	}
	if s.ArchiverErr != "" {
		p = append(p, s.ArchiverErr)
	} else if s.Archiver.Failing {
		p = append(p, "the vault database fails to archive WAL (last failed: "+s.Archiver.LastFailed+")")
	}
	return p
}

// --- the schedule ----------------------------------------------------------

// StartVaultBackups copies the vault's archive to the bucket every minute and
// takes a base backup when the newest is older than FOX_BACKUP_INTERVAL (one
// at once when there is none), pruning after each. It does nothing on an
// install with no vault, or a licence without one.
func StartVaultBackups() {
	go func() {
		time.Sleep(time.Minute) // let the stack settle after a start
		var lastDue time.Time
		for {
			safego.Run("vault backups", func() {
				if !VaultSetUp() || !edition.Has(edition.Vault) || !vaultRunning(vaultDBContainer) {
					return
				}
				// A standby fed from the bucket pulls instead: its backups
				// are the primary's (vaultship.go).
				if vaultShipping() {
					if err := VaultShipPull(); err != nil {
						log.Printf("vault standby: %v", err)
					}
					return
				}
				if time.Since(lastDue) >= 10*time.Minute {
					lastDue = time.Now()
					vaultBackupIfDue(backupInterval())
				}
				if err := VaultMirror(); err != nil {
					log.Printf("vault backups: %v", err)
				}
			})
			time.Sleep(vaultMirrorEvery)
		}
	}()
}

func vaultBackupIfDue(iv time.Duration) {
	bs, err := vaultStagingBackups()
	if err != nil {
		log.Printf("vault backups: %v", err)
		return
	}
	if len(bs) > 0 && (iv == 0 || time.Since(newestOf(bs).FinishTime) < iv) {
		return
	}
	log.Printf("vault backups: taking a base backup of the vault database")
	st := loadVaultBackupState()
	st.LastBackup = time.Now().UTC()
	_, err = VaultBackupNow()
	st = loadVaultBackupState() // VaultBackupNow's mirror wrote it
	st.LastBackup = time.Now().UTC()
	st.BackupErr = ""
	if err != nil {
		st.BackupErr = err.Error()
		log.Printf("vault backups: %v", err)
	}
	saveVaultBackupState(st)
	if err == nil {
		if err := vaultPrune(); err != nil {
			log.Printf("vault backups: %v", err)
		}
	}
}

// --- the vault's own target -------------------------------------------------

// SetVaultBackupTarget gives the vault a target of its own, checked and with
// its encryption chosen as `fox backup target set` does. The staging volume
// is emptied and the vault's database made again, and its first base backup
// taken there. Main's target is not touched.
func SetVaultBackupTarget(t Target, o TargetOptions) error {
	if err := requireVaultDB(); err != nil {
		return err
	}
	if !t.Remote() {
		return fmt.Errorf("%w: the vault's own target is a bucket (s3://…); %s vault backup target clear goes back to main's", ErrInvalidRequest, brand.CLI)
	}
	if err := t.Validate(o.AllowInsecureHTTP); err != nil {
		return err
	}
	if t.InsecureHTTP() {
		fmt.Fprintf(os.Stderr, "warning: %s is plain HTTP to another machine: the bucket's secret key crosses the network readable.\n", t.Endpoint)
	}
	fmt.Printf("Checking %s …\n", t.Root())
	if _, err := CheckTarget(t); err != nil {
		return err
	}
	cur, _, _ := VaultTarget()
	holds, listErr := false, error(nil)
	if o.Encrypt == "" {
		probe := t
		probe.Prefix = strings.Trim(strings.Trim(t.Prefix, "/")+"/vault", "/")
		holds, listErr = targetHoldsArchive(probe)
	}
	enc, err := chooseEncryption(t, cur, o.Encrypt, holds, listErr)
	if err != nil {
		return err
	}
	t.Encrypted, t.KeyID = enc, ""
	if enc {
		k, err := secrets.EnsureBackupKey()
		if err != nil {
			return fmt.Errorf("the backup encryption key: %w", err)
		}
		t.KeyID = secrets.BackupKeyID(k)
	}
	b, _ := json.MarshalIndent(t, "", "  ")
	if err := writeSecretFile(vaultTargetPath(), b); err != nil {
		return err
	}
	fmt.Printf("The vault's backups now go to %s, under %s.\n", t.Describe(), VaultBackupRoot(t))
	return vaultRearchive()
}

// ClearVaultBackupTarget sends the vault's backups back to main's target.
func ClearVaultBackupTarget() error {
	if err := requireVaultDB(); err != nil {
		return err
	}
	if _, err := os.Stat(vaultTargetPath()); errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: the vault has no target of its own: its backups go to main's", ErrInvalidRequest)
	}
	if err := os.Remove(vaultTargetPath()); err != nil {
		return err
	}
	fmt.Printf("The vault's backups go to main's target again: %s.\n", VaultBackupRoot(vaultTarget()))
	return vaultRearchive()
}
