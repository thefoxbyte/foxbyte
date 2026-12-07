// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/edition"
	"github.com/thefoxbyte/foxbyte/internal/safego"
)

// The vault's restore, rehearsed (review follow-up B1, design section 4, "The
// restore, rehearsed"): the whole path, as main's check is, with the keys.
//
//  1. a probe value stored in the live vault, as fox:restore-check;
//  2. its WAL segment archived to the staging volume;
//  3. copied to the bucket;
//  4. pulled back from the bucket, not the staging volume, into a scratch
//     volume: the copy that matters is the one off the machine;
//  5. restored into a throwaway database on a throwaway --internal network;
//  6. opened by a throwaway vault service holding the keys (a copy of the
//     software token's files, or the HSM's settings), which reads the probe
//     back;
//  7. compared; then everything taken down and the probe deleted.
//
// A failure says which step failed: "restored, but the keys do not open it"
// is a token replaced without an import, or an HSM missing the key.

const (
	vaultCheckNetwork = "fox-vault-check"
	vaultCheckDB      = "fox-vault-check-db"
	vaultCheckSvc     = "fox-vault-check"
	vaultCheckScratch = "fox-vault-check-scratch"
	// VaultCheckActor is who the rehearsal is in the vault's access log and
	// the security log: FoxByte itself, never a person.
	VaultCheckActor = "fox:restore-check"
)

// VaultRestoreCheck is one rehearsal's result, kept for status, fox check and
// the evidence.
type VaultRestoreCheck struct {
	At      time.Time `json:"at"`
	OK      bool      `json:"ok"`
	Step    string    `json:"step"` // the last step reached
	Err     string    `json:"error,omitempty"`
	Backup  string    `json:"base_backup,omitempty"`
	Seconds int       `json:"seconds"`
	Keys    string    `json:"keys"` // the software token by fingerprint, or the HSM
	Target  string    `json:"target,omitempty"`
}

// vaultCheckMu keeps to one rehearsal at a time: the schedule's, an admin's
// from the console and the CLI's share the containers' names.
var vaultCheckMu sync.Mutex

// ErrVaultCheckRunning is a rehearsal asked for while one runs.
var ErrVaultCheckRunning = errors.New("a rehearsal of the vault's restore is running already")

func vaultRestoreCheckPath() string { return vaultPath("restore-check.json") }

// LastVaultRestoreCheck is the last rehearsal, if any.
func LastVaultRestoreCheck() (VaultRestoreCheck, bool) {
	var c VaultRestoreCheck
	b, err := os.ReadFile(vaultRestoreCheckPath())
	if err != nil || json.Unmarshal(b, &c) != nil {
		return c, false
	}
	return c, true
}

// vaultStepFailure is what a failure at each step means, for a person.
var vaultStepFailure = map[string]string{
	"probe":    "a probe value could not be stored in the vault",
	"archived": "the vault database did not archive the probe's WAL",
	"copied":   "the archive did not reach the bucket",
	"pulled":   "the archive could not be read back from the bucket",
	"restored": "the vault's backup did not restore",
	"opened":   "restored, but the keys do not open it",
	"matched":  "restored and opened, but the probe read back is not the value stored",
}

// VerifyVaultRestore rehearses a restore of the vault, keys included, and
// records the result. by is who asked, for the security log ("" for the
// schedule); in the vault's own access log the calls are always
// VaultCheckActor's.
func VerifyVaultRestore(st *auth.Store, by string, logf func(string, ...any)) (VaultRestoreCheck, error) {
	if by == "" {
		by = VaultCheckActor
	}
	if !vaultCheckMu.TryLock() {
		return VaultRestoreCheck{}, ErrVaultCheckRunning
	}
	defer vaultCheckMu.Unlock()
	started := time.Now()
	c := VaultRestoreCheck{At: started.UTC()}
	if err := requireVault(); err != nil {
		return c, err
	}
	if vaultShipping() {
		return c, ErrVaultIsStandby
	}
	unlock, err := lockVaultCheck()
	if err != nil {
		return c, err
	}
	defer unlock()
	if err := requireVaultDB(); err != nil {
		return c, err
	}
	if err := vaultEnsureArchive(); err != nil { // the folder it pulls from
		return c, err
	}
	cfg, err := LoadVaultConfig()
	if err != nil {
		return c, err
	}
	t := vaultTarget()
	c.Target = VaultBackupRoot(t)
	c.Keys = "the HSM " + func() string {
		if cfg.HSM != nil {
			return cfg.HSM.Lib
		}
		return ""
	}()
	if cfg.HSM == nil {
		fp, err := vaultTokenFingerprint()
		if err != nil {
			return c, err
		}
		c.Keys = "the software token " + fp
	}
	ref, probe := "", "fox restore probe "+randomHex(12)
	defer vaultCheckTakeDown()
	defer func() {
		if ref != "" {
			// The probe's own key: a random value only the rehearsal stored.
			body, _ := json.Marshal(map[string]any{"kind": "text", "refs": []string{ref}, "purpose": "restore check: the probe removed"})
			if _, code, err := VaultCallActor(st, by, VaultCheckActor, "", "delete", body); err != nil || code >= 300 {
				log.Printf("vault restore check: deleting the probe %s: %v (status %d)", ref, err, code)
			}
		}
	}()
	fail := func(step string, err error) (VaultRestoreCheck, error) {
		c.Step, c.OK = step, false
		c.Err = vaultStepFailure[step] + ": " + err.Error()
		c.Seconds = int(time.Since(started).Seconds())
		saveVaultRestoreCheck(c)
		st.Audit(auth.EvVaultRestoreCheck, by, "", "", "FAILED at "+step+": "+c.Err)
		return c, errors.New(c.Err)
	}

	// 1. The probe.
	logf("storing a probe value in the vault")
	body, _ := json.Marshal(map[string]any{"kind": "text", "values": []string{probe}, "purpose": "restore check"})
	reply, code, err := VaultCallActor(st, by, VaultCheckActor, "", "tokenise", body)
	var r struct {
		Refs  []string `json:"refs"`
		Error string   `json:"error"`
	}
	_ = json.Unmarshal(reply, &r)
	if err == nil && (code >= 300 || len(r.Refs) != 1 || r.Refs[0] == "") {
		err = fmt.Errorf("status %d: %s", code, r.Error)
	}
	if err != nil {
		return fail("probe", err)
	}
	ref = r.Refs[0]

	// 2. Archived.
	logf("archiving the probe's WAL segment")
	if err := vaultWaitArchived(); err != nil {
		return fail("archived", err)
	}
	// 3. Copied to the bucket.
	logf("copying the archive to %s", c.Target)
	if err := VaultMirror(); err != nil {
		return fail("copied", err)
	}
	// 4. Pulled back from the bucket.
	logf("reading the archive back from %s", c.Target)
	vaultCheckTakeDown()
	if err := vaultCheckPull(t, cfg); err != nil {
		return fail("pulled", err)
	}
	// 5. Restored, on a network of its own that reaches nothing.
	logf("restoring the newest base backup and replaying the WAL")
	if c.Backup, err = vaultCheckRestore(cfg); err != nil {
		return fail("restored", err)
	}
	// 6. Opened with the keys.
	logf("opening the restored copy with %s", c.Keys)
	secret, err := vaultSecret()
	if err != nil {
		return fail("opened", err)
	}
	sock, err := vaultCheckService(cfg)
	if err != nil {
		return fail("opened", err)
	}
	body, _ = json.Marshal(map[string]any{"kind": "text", "refs": []string{ref}, "purpose": "restore check: the restored copy read"})
	out, _, code, err := vaulter.Call(sock, secret, VaultCheckActor, "detokenise", body)
	var d struct {
		Values  []string `json:"values"`
		Results []string `json:"results"`
		Error   string   `json:"error"`
	}
	_ = json.Unmarshal(out, &d)
	if err == nil && (code >= 300 || len(d.Values) != 1) {
		err = fmt.Errorf("status %d: %s %v", code, d.Error, d.Results)
	}
	if err != nil {
		return fail("opened", err)
	}
	// 7. The same value.
	if d.Values[0] != probe {
		return fail("matched", fmt.Errorf("a different value came back"))
	}
	c.Step, c.OK, c.Err = "matched", true, ""
	c.Seconds = int(time.Since(started).Seconds())
	saveVaultRestoreCheck(c)
	st.Audit(auth.EvVaultRestoreCheck, by, "", "", fmt.Sprintf("the vault restores: base backup %s from %s, opened with %s, %ds", c.Backup, c.Target, c.Keys, c.Seconds))
	return c, nil
}

func saveVaultRestoreCheck(c VaultRestoreCheck) {
	b, _ := json.MarshalIndent(c, "", "  ")
	if err := writeSecretFile(vaultRestoreCheckPath(), b); err != nil {
		log.Printf("vault restore check: writing %s: %v", vaultRestoreCheckPath(), err)
	}
}

// vaultWaitArchived closes the current WAL segment and waits until the
// vault database has archived it.
func vaultWaitArchived() error {
	seg, err := vaultExec("psql", "-tAc", "SELECT pg_walfile_name(pg_switch_wal())")
	if err != nil {
		return fmt.Errorf("%w: %s", err, lastLines(seg, 2))
	}
	seg = strings.TrimSpace(seg)
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		if a, err := vaultArchiverNow(); err == nil && a.LastArchived != "" && strings.SplitN(a.LastArchived, ".", 2)[0] >= seg {
			return nil
		}
		time.Sleep(2 * time.Second)
	}
	return fmt.Errorf("segment %s was not archived within 2 minutes", seg)
}

// vaultCheckPull copies <root>/vault from the bucket into the scratch volume,
// owned by the database's user.
func vaultCheckPull(t Target, cfg *VaultConfig) error {
	src := strings.TrimPrefix(VaultBackupRoot(t), "s3://")
	if out, err := captureCombined("docker", "run", "--rm", "--label", managedLabel, "--network", network,
		"--env-file", vaultMCEnvFile(), "-v", vaultCheckScratch+":/scratch",
		"--entrypoint", "sh", mcImage(), "-c", "mkdir -p /scratch/wal-g && "+vaultMirrorScript(src, "t/"+src, "/scratch/wal-g", false)); err != nil {
		return fmt.Errorf("%w: %s", err, lastLines(out, 2))
	}
	if out, err := captureCombined("docker", "run", "--rm", "--label", managedLabel, "--network", "none",
		"-v", vaultCheckScratch+":/scratch", "--entrypoint", "sh", PostgresImageFor(cfg.PGMajor),
		"-c", "chown -R postgres:postgres /scratch"); err != nil {
		return fmt.Errorf("%w: %s", err, lastLines(out, 2))
	}
	return nil
}

// vaultCheckRestore restores the newest base backup in the scratch volume
// into a throwaway database on a throwaway internal network, replays every
// segment, and waits for it to be open. It returns the base backup's name.
func vaultCheckRestore(cfg *VaultConfig) (string, error) {
	if out, err := captureCombined("docker", "network", "create", "--internal", "--label", managedLabel, vaultCheckNetwork); err != nil {
		return "", fmt.Errorf("making the network %s: %w: %s", vaultCheckNetwork, err, lastLines(out, 1))
	}
	if out, err := captureCombined("docker", "run", "-d", "--name", vaultCheckDB, "--label", managedLabel,
		"--network", vaultCheckNetwork, "-v", vaultCheckScratch+":"+vaultStagingDir,
		"--env-file", vaultWalgEnvFile(), "-e", "RECOVERY_TARGET_TIME=latest", "-e", "BACKUP_NAME=LATEST",
		"--entrypoint", "bash", PostgresImageFor(cfg.PGMajor), "-c", restorePITRScript); err != nil {
		return "", fmt.Errorf("%w: %s", err, lastLines(out, 2))
	}
	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) {
		out, err := captureCombined("docker", "exec", "-u", "postgres", vaultCheckDB, "psql", "-tAc", "SELECT pg_is_in_recovery()")
		if err == nil && strings.TrimSpace(out) == "f" {
			// The base backup LATEST named: the newest in what was pulled.
			out, err := captureCombined("docker", "exec", "-u", "postgres", vaultCheckDB, "wal-g", "backup-list", "--json", "--detail")
			if err == nil {
				if bs, err := parseBackups([]byte(out)); err == nil && len(bs) > 0 {
					return newestOf(bs).Name, nil
				}
			}
			return "LATEST", nil
		}
		if !containerRunning(vaultCheckDB) {
			logs, _ := captureCombined("docker", "logs", "--tail", "5", vaultCheckDB)
			return "", fmt.Errorf("the restore stopped: %s", lastLines(logs, 3))
		}
		time.Sleep(2 * time.Second)
	}
	return "", fmt.Errorf("the restored copy was not open within 3 minutes")
}

// vaultCheckService starts a throwaway vault service on the check network,
// pointed at the restored copy, with a copy of the keys, and returns its
// socket.
func vaultCheckService(cfg *VaultConfig) (string, error) {
	dir := vaultPath("check")
	_ = os.RemoveAll(dir)
	for _, d := range []string{"secret", "run", "tokens"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			return "", err
		}
	}
	for _, f := range []string{"secret", "pin", "so-pin"} {
		b, err := os.ReadFile(vaultPath("secret", f))
		if errors.Is(err, os.ErrNotExist) && f == "so-pin" {
			continue
		}
		if err != nil {
			return "", err
		}
		if err := writeSecretFile(filepath.Join(dir, "secret", f), b); err != nil {
			return "", err
		}
	}
	dsn, err := os.ReadFile(vaultPath("secret", "dsn"))
	if err != nil {
		return "", err
	}
	moved, err := vaultCheckDSN(strings.TrimSpace(string(dsn)))
	if err != nil {
		return "", err
	}
	if err := writeSecretFile(filepath.Join(dir, "secret", "dsn"), []byte(moved+"\n")); err != nil {
		return "", err
	}
	if cfg.HSM == nil {
		files, err := vaultTokenFiles()
		if err != nil {
			return "", err
		}
		for _, f := range files {
			if !strings.HasPrefix(f, "tokens/") {
				continue
			}
			b, err := os.ReadFile(vaultPath(filepath.FromSlash(f)))
			if err != nil {
				return "", err
			}
			p := filepath.Join(dir, filepath.FromSlash(f))
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				return "", err
			}
			if err := writeSecretFile(p, b); err != nil {
				return "", err
			}
		}
	}
	img, err := ensureVaultImage()
	if err != nil {
		return "", err
	}
	args := []string{"create", "--name", vaultCheckSvc, "--network", vaultCheckNetwork,
		"--label", managedLabel, "--user", vaultUser(),
		"-v", filepath.Join(dir, "tokens") + ":/var/lib/fox-vault/tokens",
		"-v", filepath.Join(dir, "secret") + ":/etc/fox-vault/secret:ro",
		"-v", filepath.Join(dir, "run") + ":/run/fox-vault",
	}
	lib := vaultSoftLib
	if cfg.HSM != nil {
		args = append(args, "-v", cfg.HSM.Dir+":/opt/hsm")
		lib = filepath.ToSlash(filepath.Join("/opt/hsm", cfg.HSM.Lib))
		if _, err := os.Stat(vaultPath("hsm.env")); err == nil {
			args = append(args, "--env-file", vaultPath("hsm.env"))
		}
	}
	args = append(args, img, "serve", "--pkcs11-lib", lib, "--token", cfg.Token)
	if out, err := captureCombined("docker", args...); err != nil {
		return "", fmt.Errorf("making the check's vault service: %w: %s", err, lastLines(out, 2))
	}
	if cfg.HSM != nil {
		if out, err := captureCombined("docker", "network", "connect", VaultHSMNetwork, vaultCheckSvc); err != nil {
			return "", fmt.Errorf("joining the check's service to %s: %w: %s", VaultHSMNetwork, err, lastLines(out, 1))
		}
	}
	if out, err := captureCombined("docker", "start", vaultCheckSvc); err != nil {
		return "", fmt.Errorf("starting the check's vault service: %w: %s", err, lastLines(out, 2))
	}
	sock := filepath.Join(dir, "run", "vault.sock")
	secret, _ := vaultSecret()
	deadline := time.Now().Add(100 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(sock); err == nil {
			if _, err := vaulter.Status(sock, secret); err == nil {
				return sock, nil
			}
		}
		if !containerRunning(vaultCheckSvc) {
			break
		}
		time.Sleep(time.Second)
	}
	logs, _ := captureCombined("docker", "logs", "--tail", "5", vaultCheckSvc)
	return "", fmt.Errorf("the check's vault service did not answer: %s", lastLines(logs, 3))
}

// vaultCheckDSN is the service's connection string pointed at the restored
// copy, by its name on the check network: the role and its password are the
// restored database's own.
func vaultCheckDSN(dsn string) (string, error) {
	u, err := url.Parse(dsn)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("the vault's connection string cannot be read")
	}
	port := u.Port()
	if port == "" {
		port = "5432"
	}
	u.Host = vaultCheckDB + ":" + port
	return u.String(), nil
}

// vaultCheckTakeDown removes everything a rehearsal makes: its two
// containers, their network, the scratch volume and the copy of the keys.
func vaultCheckTakeDown() {
	removeContainer(vaultCheckSvc)
	removeContainer(vaultCheckDB)
	quiet("docker", "network", "rm", vaultCheckNetwork)
	quiet("docker", "volume", "rm", "-f", vaultCheckScratch)
	if d := vaultPath("check"); strings.HasSuffix(d, string(filepath.Separator)+"check") {
		_ = os.RemoveAll(d)
	}
}

// StartVaultRestoreVerifier rehearses the vault's restore on main's schedule
// (FOX_RESTORE_CHECK_INTERVAL), waiting longer after a start than main's
// check so the vault has a base backup to restore.
func StartVaultRestoreVerifier(st *auth.Store) {
	iv := restoreCheckInterval()
	if iv == 0 {
		return
	}
	go func() {
		time.Sleep(10 * time.Minute)
		for {
			safego.Run("vault restore check", func() {
				if !VaultSetUp() || !edition.Has(edition.Vault) || vaulter == nil || !vaultRunning(vaultDBContainer) {
					return
				}
				if last, ok := LastVaultRestoreCheck(); ok && time.Since(last.At) < iv {
					return
				}
				c, err := VerifyVaultRestore(st, "", func(f string, a ...any) { log.Printf("vault restore check: "+f, a...) })
				if err != nil {
					log.Printf("vault restore check: FAILED at %s: %v", c.Step, err)
					return
				}
				log.Printf("vault restore check: the vault restores (%ds, from %s, opened with %s)", c.Seconds, c.Backup, c.Keys)
			})
			time.Sleep(time.Hour)
		}
	}()
}

// VaultRestoreState is the last rehearsal as fox check and the evidence judge
// it: proven within twice the interval.
type VaultRestoreState struct {
	Last   *VaultRestoreCheck `json:"last,omitempty"`
	Proven bool               `json:"proven"`
	Advice string             `json:"advice,omitempty"`
}

// ReadVaultRestoreState judges the last rehearsal.
func ReadVaultRestoreState() VaultRestoreState {
	return vaultRestoreState(LastVaultRestoreCheck, restoreCheckInterval(), time.Now())
}

func vaultRestoreState(last func() (VaultRestoreCheck, bool), iv time.Duration, now time.Time) VaultRestoreState {
	c, ok := last()
	if !ok {
		return VaultRestoreState{Advice: fmt.Sprintf("no restore of the vault has been rehearsed: %s vault backup verify", brand.CLI)}
	}
	s := VaultRestoreState{Last: &c}
	limit := 2 * iv
	if iv == 0 {
		limit = 14 * 24 * time.Hour
	}
	switch {
	case !c.OK:
		s.Advice = "the last rehearsal of the vault's restore failed: " + c.Err
	case now.Sub(c.At) > limit:
		s.Advice = fmt.Sprintf("the vault's restore was last proven %s ago (more than %s): %s vault backup verify", now.Sub(c.At).Round(time.Hour), limit, brand.CLI)
	default:
		s.Proven = true
	}
	return s
}
