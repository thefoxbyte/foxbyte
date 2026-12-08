// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/atrest"
	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// Encryption at rest (review follow-up B3, docs/FOX_B3_Encryption_Design.md).
//
// The databases, the audit log, the local object store and the state
// directory are ZFS encryption roots locked with one data key, which is kept
// on this machine only wrapped by the customer's key provider (package
// atrest). `fox start` unwraps it, loads it into ZFS, mounts, and drops it.
//
// Nothing may start before that. Docker restarts its containers at boot, and
// a container bind-mounted with -v onto a locked dataset's mountpoint makes
// the directory and initialises a new, empty database there, which the later
// mount hides (Gate 0, finding 1). So on an encrypted install every bind is
// --mount, whose source must exist, and each source lies inside its dataset:
// the data directory's pgdata, the object store's data. A container Docker
// could not start at boot waits, and `fox start` starts it after the unlock.

const (
	// objStoreDataset holds the object store's data on an encrypted install,
	// instead of the objstore-data volume, which ZFS cannot encrypt.
	objStoreDataset = pool + "/objstore"
	objStoreMount   = "/" + objStoreDataset
	objStoreDataDir = objStoreMount + "/data"
	// stateDataset is mounted over the state directory (~/.fox).
	stateDataset = pool + "/state"
	// atRestMarker is a file only the mounted state dataset has: its absence
	// on an encrypted install means the state directory is the empty one
	// underneath, and nothing may be written there.
	atRestMarker = ".at-rest"
)

// Seams for tests.
var (
	atRestBootPath = atrest.BootPath
	atRestStateDir = brand.StateDir
)

// AtRestOn reports whether this install has encryption at rest: the boot file
// is there. A stat, which an unprivileged fox can make: the file is root's,
// but its directory is not closed.
func AtRestOn() bool {
	_, err := os.Stat(atRestBootPath())
	return err == nil
}

// AtRestLocked reports whether this install is encrypted and its state
// directory is not unlocked yet: everything but starting it must wait.
func AtRestLocked() bool {
	if !AtRestOn() {
		return false
	}
	_, err := os.Stat(filepath.Join(atRestStateDir(), atRestMarker))
	return err != nil
}

// ErrAtRestLocked is a command refused while the install is locked.
var ErrAtRestLocked = fmt.Errorf("this install is encrypted and locked: run `%s start`, which unlocks it", brand.CLI)

// bindMount is a container's bind of a host path. On an encrypted install it
// is --mount, which refuses a source that is not there instead of making it.
func bindMount(src, dst string, readOnly bool) []string {
	if !AtRestOn() {
		v := src + ":" + dst
		if readOnly {
			v += ":ro"
		}
		return []string{"-v", v}
	}
	m := "type=bind,source=" + src + ",target=" + dst
	if readOnly {
		m += ",readonly"
	}
	return []string{"--mount", m}
}

// pgDataMount is a Postgres container's data directory. On an encrypted
// install the bind is of pgdata inside the dataset, which exists only while
// the dataset is mounted; the mountpoint itself can be an empty directory on
// the pool's root while it is locked.
func pgDataMount(root string) []string {
	if !AtRestOn() {
		return []string{"-v", root + ":/var/lib/postgresql/data"}
	}
	return bindMount(root+"/pgdata", "/var/lib/postgresql/data/pgdata", false)
}

// ensurePGData makes pgdata in a new, empty dataset on an encrypted install,
// owned and closed as Postgres wants it; on a dataset that has it, it only
// sets those again.
func ensurePGData(root string) error {
	if !AtRestOn() {
		return nil
	}
	return run("install", "-d", "-o", pgUID, "-g", pgUID, "-m", "0700", root+"/pgdata")
}

// objStoreDataMount is the object store's data: its volume, or on an
// encrypted install its dataset.
func objStoreDataMount() []string {
	if !AtRestOn() {
		return []string{"-v", objStoreVolume + ":/data"}
	}
	return bindMount(objStoreDataDir, "/data", false)
}

// runInput runs a privileged command with input on its stdin, which is how a
// key reaches ZFS: never an argument, a file or the environment.
func runInput(input []byte, name string, args ...string) error {
	defer noteIfChange(name, args)
	cmd, ctx, cancel := sudoCmd(execLong, name, args...)
	defer cancel()
	cmd.Stdin = bytes.NewReader(input)
	var errb bytes.Buffer
	cmd.Stderr = &errb
	if err := execErr(ctx, execLong, name, cmd.Run()); err != nil {
		if msg := strings.TrimSpace(errb.String()); msg != "" {
			return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, msg)
		}
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

// readAtRestBoot reads the boot file, through sudo when this fox may not.
func readAtRestBoot() (atrest.Boot, error) { return readBootAt(atRestBootPath()) }

// readBootAt reads a boot file at path (the boot file, or a rotation's).
func readBootAt(path string) (atrest.Boot, error) {
	b, err := atrest.ReadBoot(path)
	if err == nil || !errors.Is(err, fs.ErrPermission) {
		return b, err
	}
	out, err := capture("cat", path)
	if err != nil {
		return atrest.Boot{}, fmt.Errorf("reading %s: %w", path, err)
	}
	return atrest.ParseBoot([]byte(out), path)
}

// writeAtRestBoot writes a boot file as root, 0600 in a 0755 directory, by a
// temporary file renamed into place.
func writeAtRestBoot(path string, b atrest.Boot) error {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	const script = `set -e; umask 077; d=$(dirname "$1"); mkdir -p "$d"; chmod 0755 "$d"; cat > "$1.tmp"; mv "$1.tmp" "$1"`
	return runInput(append(data, '\n'), "sh", "-c", script, "sh", path)
}

// createEncryptedRoot makes ds an encryption root locked with key.
func createEncryptedRoot(ds string, key []byte, mountpoint string) error {
	args := []string{"create", "-o", "encryption=aes-256-gcm", "-o", "keyformat=raw", "-o", "keylocation=prompt"}
	if mountpoint != "" {
		args = append(args, "-o", "mountpoint="+mountpoint)
	}
	return runInput(key, "zfs", append(args, ds)...)
}

// withDataKey unwraps the data key for fn and wipes it after.
func withDataKey(fn func(key []byte) error) error {
	b, err := readAtRestBoot()
	if err != nil {
		return err
	}
	key, err := atrest.Open(context.Background(), b)
	if err != nil {
		return err
	}
	defer atrest.Wipe(key)
	return fn(key)
}

// atRestRoots are the encryption roots the boot file names, and the HA
// standby's when it has one (made by `ha enable`, after setup).
func atRestRoots(b atrest.Boot) []string {
	roots := slices.Clone(b.Roots)
	if !slices.Contains(roots, standbyDataset) && datasetExists(standbyDataset) {
		roots = append(roots, standbyDataset)
	}
	return roots
}

// UnlockAtRest unlocks an encrypted install: unwraps the data key through
// the customer's provider, loads it into each encryption root, mounts, checks
// the state directory is the dataset's, and starts the containers Docker
// could not start while the data was locked. A no-op on an install without
// encryption at rest, and on one already unlocked (but for those containers).
//
// Never refused on the licence: an install whose licence lapsed still serves
// its data.
func UnlockAtRest() error {
	if !AtRestOn() {
		return nil
	}
	b, err := readAtRestBoot()
	if err != nil {
		return fmt.Errorf("this install is encrypted, and its boot file could not be read: %w", err)
	}
	var locked []string
	for _, r := range atRestRoots(b) {
		ks, err := capture("zfs", "get", "-H", "-o", "value", "keystatus", r)
		if err != nil {
			return fmt.Errorf("the encrypted dataset %s is not there: %w", r, err)
		}
		if ks != "available" {
			locked = append(locked, r)
		}
	}
	p, _ := atrest.New(b.Provider, b.Settings)
	if slices.Contains(locked, stateDataset) {
		warnWrittenWhileLocked(atRestStateDir())
	}
	if len(locked) > 0 {
		where := b.Provider
		if p != nil {
			where = p.Describe()
		}
		fmt.Printf("Unlocking the encrypted data with %s…\n", where)
		key, err := atrest.Open(context.Background(), b)
		if err != nil {
			return fmt.Errorf("%w\nThe data stays locked, and nothing was started", err)
		}
		// A rotation that stopped half-way left some roots on the new key:
		// they are loaded with it.
		next := rotationKey()
		for _, r := range locked {
			err := runInput(key, "zfs", "load-key", r)
			if err != nil && next != nil {
				err = runInput(next, "zfs", "load-key", r)
			}
			if err != nil {
				atrest.Wipe(key)
				atrest.Wipe(next)
				return fmt.Errorf("loading the key into %s: %w", r, err)
			}
		}
		atrest.Wipe(key)
		atrest.Wipe(next)
		if next != nil {
			fmt.Fprintf(os.Stderr, "warning: a key rotation stopped half-way: run `%s encryption rotate` again to finish it\n", brand.CLI)
		}
	}
	// Mounts everything that can be; what matters is checked below.
	_, _ = captureCombined("zfs", "mount", "-a")
	for _, r := range atRestRoots(b) {
		out, err := capture("zfs", "list", "-H", "-o", "name,mounted,canmount", "-r", r)
		if err != nil {
			return fmt.Errorf("reading %s after the unlock: %w", r, err)
		}
		for _, line := range strings.Split(out, "\n") {
			f := strings.Fields(line)
			if len(f) == 3 && f[1] != "yes" && f[2] == "on" {
				return fmt.Errorf("%s is unlocked but did not mount: run `sudo zfs mount %s` to see why", f[0], f[0])
			}
		}
	}
	if _, err := os.Stat(filepath.Join(atRestStateDir(), atRestMarker)); err != nil {
		return fmt.Errorf("the state directory %s is not the encrypted one after the unlock (no %s): is %s mounted there?",
			atRestStateDir(), atRestMarker, stateDataset)
	}
	if len(locked) > 0 {
		fmt.Printf("Unlocked %s.\n", strings.Join(locked, ", "))
		auditAtRest(auth.EvEncryptionUnlock, "fox start", fmt.Sprintf("unlocked %s with %s, key %s",
			strings.Join(locked, ", "), b.Provider, b.KeyID))
	}
	flushPendingAtRestAudit()
	startRefusedAtBoot()
	return nil
}

// warnWrittenWhileLocked says what something wrote into the empty directory
// under the locked state dataset: the mount is about to hide it, and it was
// not FoxByte's state (nothing of FoxByte's writes there while locked).
func warnWrittenWhileLocked(dir string) {
	ents, err := os.ReadDir(dir)
	if err != nil || len(ents) == 0 {
		return
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	fmt.Fprintf(os.Stderr, "warning: something wrote %s into %s while it was locked; the unlock mounts the encrypted state over it and hides it. "+
		"It is not FoxByte's state: look at it after `%s stop` with `sudo zfs unmount %s`, then remove it.\n",
		strings.Join(names, ", "), dir, brand.CLI, stateDataset)
}

// startRefusedAtBoot starts the containers Docker could not start at boot
// because their data was locked. Docker does not try them again, and on a
// plain install it would have started them, so this is the same end state.
func startRefusedAtBoot() {
	out, err := capture("docker", "ps", "-a", "--filter", "label="+managedLabel, "--format", "{{.Names}}")
	if err != nil || strings.TrimSpace(out) == "" {
		return
	}
	insp, err := capture("docker", append([]string{"inspect", "-f", "{{.Name}}\t{{.State.Status}}\t{{.State.Error}}"}, strings.Fields(out)...)...)
	if err != nil {
		return
	}
	for _, n := range refusedAtBoot(insp) {
		fmt.Printf("Starting %s, which Docker could not start while the data was locked…\n", n)
		if err := run("docker", "start", n); err != nil {
			fmt.Fprintf(os.Stderr, "warning: %s: %v\n", n, err)
		}
	}
}

// refusedAtBoot reads `docker inspect -f '{{.Name}}\t{{.State.Status}}\t
// {{.State.Error}}'`: the containers that are not running because a mount's
// source was missing. One stopped on purpose has no error, and stays stopped.
func refusedAtBoot(insp string) []string {
	var names []string
	for _, line := range strings.Split(insp, "\n") {
		f := strings.SplitN(line, "\t", 3)
		if len(f) != 3 {
			continue
		}
		state, msg := f[1], strings.ToLower(f[2])
		if (state == "exited" || state == "created") && strings.Contains(msg, "mount") && strings.Contains(msg, "no such file or directory") {
			names = append(names, strings.TrimPrefix(strings.TrimSpace(f[0]), "/"))
		}
	}
	return names
}

func auditAtRest(kind, actor, detail string) {
	if AtRestOn() && AtRestLocked() {
		// The security log is in the locked state directory: the entry
		// waits beside the boot file, and the next unlock writes it.
		if err := queueAtRestAudit(pendingAtRestAudit{Kind: kind, Actor: actor, At: time.Now().UTC(), Detail: detail}); err != nil {
			fmt.Fprintf(os.Stderr, "note: %s (not in the security log: %v)\n", detail, err)
			return
		}
		fmt.Fprintln(os.Stderr, "note: the security log is locked with the data; this is written to it at the next unlock")
		return
	}
	s, err := auth.OpenFromEnv()
	if err != nil {
		fmt.Fprintf(os.Stderr, "note: %s (not in the security log: %v)\n", detail, err)
		return
	}
	defer s.Close()
	s.Audit(kind, actor, "", "", detail)
}

// pendingAtRestAudit is a security-log entry made while the install was
// locked (a recovery copy imported, say), kept beside the boot file until
// the next unlock writes it.
type pendingAtRestAudit struct {
	Kind   string    `json:"kind"`
	Actor  string    `json:"actor"`
	At     time.Time `json:"at"`
	Detail string    `json:"detail"`
}

func atRestPendingAuditPath() string { return atRestBootPath() + ".log-pending" }

func queueAtRestAudit(e pendingAtRestAudit) error {
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	const script = `set -e; umask 077; cat >> "$1"`
	return runInput(append(line, '\n'), "sh", "-c", script, "sh", atRestPendingAuditPath())
}

// parsePendingAtRestAudit reads the queued entries; a line it cannot read
// is kept as text, so nothing queued is dropped unseen.
func parsePendingAtRestAudit(data string) []pendingAtRestAudit {
	var out []pendingAtRestAudit
	for _, ln := range strings.Split(data, "\n") {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		var e pendingAtRestAudit
		if json.Unmarshal([]byte(ln), &e) != nil || e.Kind == "" {
			e = pendingAtRestAudit{Kind: auth.EvEncryptionUnlock, Actor: "fox start", Detail: "an unreadable entry queued while locked: " + ln}
		}
		out = append(out, e)
	}
	return out
}

// flushPendingAtRestAudit writes what was queued while locked into the
// security log, then removes the queue.
func flushPendingAtRestAudit() {
	path := atRestPendingAuditPath()
	if _, err := os.Stat(path); err != nil {
		return
	}
	data, err := capture("cat", path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: reading %s: %v\n", path, err)
		return
	}
	s, err := auth.OpenFromEnv()
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: %s waits for the security log: %v\n", path, err)
		return
	}
	defer s.Close()
	for _, e := range parsePendingAtRestAudit(data) {
		when := ""
		if !e.At.IsZero() {
			when = " (at " + e.At.Format(time.RFC3339) + ", while locked)"
		}
		s.Audit(e.Kind, e.Actor, "", "", e.Detail+when)
	}
	quiet("rm", "-f", path)
}

// ---------------------------------------------------------------- setup

// AtRestSetupCheck says why encryption at rest cannot be set up here, or
// nil. Setup is for an install with no data yet: one with data is moved
// with `fox encryption migrate`.
func AtRestSetupCheck() error {
	if activeStorage().name() != "zfs" {
		return errors.New("encryption at rest needs ZFS storage; this install uses " + activeStorage().name())
	}
	if AtRestOn() {
		return fmt.Errorf("encryption at rest is already set up (%s)", atRestBootPath())
	}
	if out, _ := capture("docker", "ps", "--filter", "label="+managedLabel, "--filter", "status=running", "--format", "{{.Names}}"); strings.TrimSpace(out) != "" {
		return fmt.Errorf("the stack is running (%s): stop it first with `%s stop`", strings.Join(strings.Fields(out), ", "), brand.CLI)
	}
	var data []string
	if poolExists() {
		out, _ := capture("zfs", "list", "-H", "-o", "name", "-d", "1", pool)
		for _, ds := range strings.Fields(out) {
			switch ds {
			case pool:
			case datasetBase:
				if kids, _ := capture("zfs", "list", "-H", "-o", "name", "-r", "-t", "filesystem,snapshot", datasetBase); len(strings.Fields(kids)) > 1 {
					data = append(data, "its branches ("+datasetBase+")")
				}
			case auditDataset, standbyDataset:
				if hasFiles("/" + ds) {
					data = append(data, ds)
				}
			default:
				data = append(data, ds)
			}
		}
	}
	if mp, err := capture("docker", "volume", "inspect", "-f", "{{.Mountpoint}}", objStoreVolume); err == nil && hasFiles(mp) {
		data = append(data, "the object store ("+objStoreVolume+")")
	}
	if len(data) > 0 {
		return fmt.Errorf("this install has data: %s. Encryption at rest is set up on a new install, before its first start; an install with data is moved to it with `%s encryption migrate` (not in this build yet)",
			strings.Join(data, ", "), brand.CLI)
	}
	return nil
}

// hasFiles reports whether a directory holds any file at any depth.
func hasFiles(dir string) bool {
	out, err := capture("find", dir, "-mindepth", "1", "-type", "f", "-print", "-quit")
	return err == nil && strings.TrimSpace(out) != ""
}

// SetupAtRest sets encryption at rest up on an install with no data: a data
// key wrapped by p; the branches, the audit log and the object store made
// encryption roots; the state directory moved into one. The boot file is
// written first under a .pending name, so the wrapped key is on disk before
// anything is locked with it, and renamed into place last: a failure on the
// way puts back what was there.
func SetupAtRest(p atrest.Provider, actor string) (atrest.Boot, error) {
	if err := AtRestSetupCheck(); err != nil {
		return atrest.Boot{}, err
	}
	if err := ensurePoolOnly(); err != nil {
		return atrest.Boot{}, err
	}
	key, err := atrest.NewDataKey()
	if err != nil {
		return atrest.Boot{}, err
	}
	defer atrest.Wipe(key)
	b, err := atrest.Seal(context.Background(), p, key)
	if err != nil {
		return atrest.Boot{}, err
	}
	b.Roots = []string{datasetBase, auditDataset, objStoreDataset, stateDataset}

	final := atRestBootPath()
	pending := final + ".pending"
	if err := writeAtRestBoot(pending, b); err != nil {
		return atrest.Boot{}, fmt.Errorf("writing the boot file: %w", err)
	}
	var undo []func()
	fail := func(err error) (atrest.Boot, error) {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
		quiet("rm", "-f", pending)
		return atrest.Boot{}, err
	}

	// The plain datasets are empty (AtRestSetupCheck); they make way.
	for _, ds := range []string{standbyDataset, auditDataset, datasetBase} {
		if datasetExists(ds) {
			if err := run("zfs", "destroy", "-r", ds); err != nil {
				return fail(fmt.Errorf("removing the empty %s: %w", ds, err))
			}
			undo = append(undo, func() { quiet("zfs", "create", "-p", ds) })
		}
	}
	quiet("docker", "volume", "rm", objStoreVolume) // empty, or not there
	for _, ds := range []string{datasetBase, auditDataset, objStoreDataset} {
		fmt.Printf("Making %s an encryption root…\n", ds)
		if err := createEncryptedRoot(ds, key, ""); err != nil {
			return fail(err)
		}
		undo = append(undo, func() { quiet("zfs", "destroy", "-r", ds) })
	}
	if err := run("install", "-d", "-m", "0700", objStoreDataDir); err != nil {
		return fail(err)
	}
	if err := moveStateIntoDataset(key, &undo, false); err != nil {
		return fail(err)
	}
	if err := run("mv", pending, final); err != nil {
		return fail(fmt.Errorf("putting the boot file in place: %w", err))
	}
	auditAtRest(auth.EvEncryptionSetup, actor, fmt.Sprintf("set up with %s, key %s; encryption roots %s",
		b.Provider, b.KeyID, strings.Join(b.Roots, ", ")))
	return b, nil
}

// moveStateIntoDataset copies the state directory into a new encryption
// root, checks the copy, mounts the root over the directory, and removes the
// plain copy, or keeps it beside as <dir>.plain (a migration, until
// --finalize).
func moveStateIntoDataset(key []byte, undo *[]func(), keepPlain bool) error {
	dir := atRestStateDir()
	if dir == "" || !filepath.IsAbs(dir) || filepath.Dir(dir) == dir {
		return fmt.Errorf("the state directory %q is not a path this can move", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	staging := dir + ".at-rest-new"
	fmt.Printf("Moving the state directory %s into %s…\n", dir, stateDataset)
	if err := createEncryptedRoot(stateDataset, key, staging); err != nil {
		return err
	}
	*undo = append(*undo, func() { quiet("zfs", "destroy", "-r", stateDataset); quiet("rmdir", staging) })
	owner := strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
	for _, step := range [][]string{
		{"cp", "-a", dir + "/.", staging + "/"},
		{"touch", staging + "/" + atRestMarker},
		{"chown", owner, staging, staging + "/" + atRestMarker},
		{"chmod", "0700", staging},
	} {
		if err := run(step[0], step[1:]...); err != nil {
			return fmt.Errorf("copying the state directory: %w", err)
		}
	}
	if diff, _ := captureCombined("diff", "-rq", dir, staging); !stateCopyMatches(diff) {
		return fmt.Errorf("the copy of the state directory differs from it:\n%s", diff)
	}
	plain := dir + ".plain"
	if err := os.Rename(dir, plain); err != nil {
		return fmt.Errorf("setting the plain state directory aside: %w", err)
	}
	*undo = append(*undo, func() {
		quiet("zfs", "set", "mountpoint="+staging, stateDataset)
		_ = os.Rename(plain, dir)
	})
	if err := run("zfs", "set", "mountpoint="+dir, stateDataset); err != nil {
		return fmt.Errorf("mounting %s over %s: %w", stateDataset, dir, err)
	}
	if _, err := os.Stat(filepath.Join(dir, atRestMarker)); err != nil {
		return fmt.Errorf("%s did not mount over %s", stateDataset, dir)
	}
	quiet("rmdir", staging)
	if keepPlain || !strings.HasSuffix(plain, ".plain") || len(plain) < len("/x/.plain") {
		return nil
	}
	if err := run("rm", "-rf", "--one-file-system", plain); err != nil {
		fmt.Fprintf(os.Stderr, "warning: the plain copy of the state directory is still at %s: remove it (%v)\n", plain, err)
	}
	return nil
}

// stateCopyMatches reads `diff -rq dir copy`: only the marker may be new,
// and sockets and pipes, which diff cannot compare, are ignored.
func stateCopyMatches(diff string) bool {
	for _, line := range strings.Split(strings.TrimSpace(diff), "\n") {
		switch {
		case line == "":
		case strings.HasPrefix(line, "Only in ") && strings.HasSuffix(line, ": "+atRestMarker):
		case strings.Contains(line, " is a socket") || strings.Contains(line, " is a fifo"):
		default:
			return false
		}
	}
	return true
}

// AtRestARMNote is said where encryption is set up on an ARM machine, whose
// OpenZFS has no accelerated AES-GCM (Gate 0: writes about a third slower).
func AtRestARMNote() string {
	if runtime.GOARCH != "arm64" {
		return ""
	}
	return "This is an ARM machine. OpenZFS has no accelerated AES-GCM here, and writes to encrypted data measured about a third slower (reads from memory are not). On x86-64 with AES-NI the cost is a few percent."
}

// AtRestLimit is the one sentence every report of encryption at rest says.
const AtRestLimit = "This protects a stolen disk, a copied disk image or a discarded volume; while FoxByte runs the data is unlocked, and root on this machine can read it."
