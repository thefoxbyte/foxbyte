// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/atrest"
	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// Moving an install that has data to encryption at rest (B3, step 3).
//
// The branches and the audit log are copied with `zfs send -R | zfs receive
// -o encryption=on` into new encryption roots beside them, which keeps clones
// as clones (Gate 0, finding 3). The key reaches receive on fd 3, because its
// stdin is the stream. The object store's volume is copied file by file into
// its dataset. All of that runs while the install serves; then it stops, what
// changed is sent again, every snapshot's GUID is compared with its source's
// and the object store's files with the volume's, and the copies take the
// plain datasets' names. The state directory moves while stopped. The plain
// copies are kept until --finalize; --rollback returns to them.

const (
	migSnap1     = "b3mig1"
	migSnap2     = "b3mig2"
	migEncSuffix = ".enc"
	plainSuffix  = ".plain"
)

// AtRestCopy is one thing a migration copies.
type AtRestCopy struct {
	What  string `json:"what"`
	From  string `json:"from"`
	To    string `json:"to"`
	Bytes uint64 `json:"bytes"`
}

// AtRestMigratePlan is what `fox encryption migrate` would do.
type AtRestMigratePlan struct {
	Copies    []AtRestCopy `json:"copies"`
	NeedBytes uint64       `json:"needBytes"`
	FreeBytes uint64       `json:"freeBytes"`
	Refusals  []string     `json:"refusals,omitempty"`
}

// migDatasets are the plain datasets a migration copies.
func migDatasets() []string {
	var out []string
	for _, ds := range []string{datasetBase, auditDataset} {
		if datasetExists(ds) {
			out = append(out, ds)
		}
	}
	return out
}

// PlanAtRestMigrate gathers the facts. It changes nothing.
func PlanAtRestMigrate() AtRestMigratePlan {
	var p AtRestMigratePlan
	refuse := func(f string, a ...any) { p.Refusals = append(p.Refusals, fmt.Sprintf(f, a...)) }
	if activeStorage().name() != "zfs" {
		refuse("encryption at rest needs ZFS storage; this install uses %s", activeStorage().name())
		return p
	}
	if AtRestOn() {
		refuse("this install is already encrypted at rest (%s)", atRestBootPath())
		return p
	}
	if !poolExists() || !datasetExists(datasetBase) {
		refuse("this install has no data yet: `%s encryption setup` sets it up directly", brand.CLI)
		return p
	}
	ha := HAInfo()
	switch {
	case ha.Primary != "" && ha.Primary != "main":
		refuse("main is served by the HA standby since a failover: run `%s ha failback` first", brand.CLI)
	case ha.Enabled:
		refuse("high availability is on: run `%s ha disable`, migrate, then `%s ha enable`, which makes the standby encrypted", brand.CLI, brand.CLI)
	}
	if lot, _ := heldUpgrade(); lot != "" {
		refuse("the databases kept by a PostgreSQL upgrade (%s) are still held: `%s pg upgrade --finalize` or `--rollback` first", lot, brand.CLI)
	}
	out, _ := capture("zfs", "list", "-H", "-o", "name", "-d", "1", pool)
	for _, ds := range strings.Fields(out) {
		switch ds {
		case pool, datasetBase, auditDataset:
		case standbyDataset:
			if !ha.Enabled {
				refuse("%s is left from high availability turned off: remove it with `sudo zfs destroy -r %s`", ds, ds)
			}
		default:
			refuse("%s is not something a migration knows: an earlier one stopped half-way, or it is not FoxByte's. Look at it, and remove it with `sudo zfs destroy -r %s` if it is a migration's", ds, ds)
		}
	}
	for _, ds := range migDatasets() {
		p.Copies = append(p.Copies, AtRestCopy{What: describeDataset(ds), From: ds, To: ds, Bytes: datasetCopyBytes(ds)})
	}
	if mp, err := capture("docker", "volume", "inspect", "-f", "{{.Mountpoint}}", objStoreVolume); err == nil {
		p.Copies = append(p.Copies, AtRestCopy{What: "the object store (WAL archive and base backups)", From: "volume " + objStoreVolume, To: objStoreDataset, Bytes: duBytes(mp)})
	}
	p.Copies = append(p.Copies, AtRestCopy{What: "the state directory", From: atRestStateDir(), To: stateDataset, Bytes: duBytes(atRestStateDir())})
	var sum uint64
	for _, c := range p.Copies {
		sum += c.Bytes
	}
	p.NeedBytes = sum + sum/10 + 512<<20
	if f, err := capture("zfs", "get", "-Hp", "-o", "value", "available", pool); err == nil {
		p.FreeBytes, _ = strconv.ParseUint(strings.TrimSpace(f), 10, 64)
	}
	if p.FreeBytes < p.NeedBytes {
		refuse("the pool has %s free, and the copies need %s (with a margin): the plain copies stay until --finalize, so both fit at once",
			humanBytes(p.FreeBytes), humanBytes(p.NeedBytes))
	}
	return p
}

func describeDataset(ds string) string {
	switch ds {
	case datasetBase:
		return "main and every branch (clones stay clones)"
	case auditDataset:
		return "the audit log"
	}
	return ds
}

// datasetCopyBytes is what a copy of ds and everything under it takes: its
// data and its snapshots', not its reservations.
func datasetCopyBytes(ds string) uint64 {
	out, err := capture("zfs", "list", "-Hp", "-o", "usedbydataset,usedbysnapshots", "-r", ds)
	if err != nil {
		return 0
	}
	var n uint64
	for _, f := range strings.Fields(out) {
		v, _ := strconv.ParseUint(f, 10, 64)
		n += v
	}
	return n
}

func duBytes(dir string) uint64 {
	out, err := capture("du", "-sb", dir)
	if err != nil {
		return 0
	}
	f := strings.Fields(out)
	if len(f) == 0 {
		return 0
	}
	n, _ := strconv.ParseUint(f[0], 10, 64)
	return n
}

// Render prints the plan.
func (p AtRestMigratePlan) Render(w io.Writer) {
	fmt.Fprintln(w, "Encryption at rest: moving this install's data")
	for _, c := range p.Copies {
		fmt.Fprintf(w, "  %-48s %10s  %s -> %s\n", c.What, humanBytes(c.Bytes), c.From, c.To)
	}
	fmt.Fprintf(w, "  space: the copies need %s with a margin; the pool has %s free\n", humanBytes(p.NeedBytes), humanBytes(p.FreeBytes))
	fmt.Fprintln(w, "\nThe copies are made while the install serves. Then it stops for a short while: what")
	fmt.Fprintln(w, "changed since is copied, every copy is checked against its source, the copies take")
	fmt.Fprintln(w, "the plain datasets' names, and the state directory moves. Then it starts again.")
	fmt.Fprintf(w, "The plain copies stay on the disk until `%s encryption migrate --finalize`; until then\n", brand.CLI)
	fmt.Fprintf(w, "`%s encryption migrate --rollback` returns to them (losing what was written since).\n", brand.CLI)
	for _, r := range p.Refusals {
		fmt.Fprintln(w, "\nrefused: "+r)
	}
}

// sendFull copies snap's dataset tree into a new encryption root dst, keys
// on fd 3, not mounted; the reservations stay with the plain copy (main's is
// set again when it starts).
func sendFull(snap, dst string, key []byte) error {
	const script = `exec 3<&0 </dev/null; set -o pipefail; zfs send -R "$1" | zfs receive -u -x reservation -x refreservation -o encryption=on -o keyformat=raw -o keylocation=file:///dev/fd/3 "$2"`
	if err := runInput(key, "bash", "-c", script, "bash", snap, dst); err != nil {
		return fmt.Errorf("copying %s into %s: %w", snap, dst, err)
	}
	return run("zfs", "set", "keylocation=prompt", dst)
}

// sendIncremental sends what changed in ds between two snapshots to dst.
func sendIncremental(ds, from, to, dst string) error {
	const script = `set -o pipefail; zfs send -R -I "$1" "$2" | zfs receive -u -F -x reservation -x refreservation "$3"`
	if err := run("bash", "-c", script, "bash", "@"+from, ds+"@"+to, dst); err != nil {
		return fmt.Errorf("copying what changed in %s: %w", ds, err)
	}
	return nil
}

// snapshotGUIDs maps each snapshot named snap under root, by its name
// relative to root, to its GUID, which a send and receive keeps.
func snapshotGUIDs(root, snap string) (map[string]string, error) {
	out, err := capture("zfs", "list", "-Hp", "-t", "snapshot", "-o", "name,guid", "-r", root)
	if err != nil {
		return nil, err
	}
	return guidsFrom(out, root, snap), nil
}

func guidsFrom(out, root, snap string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || !strings.HasSuffix(f[0], "@"+snap) {
			continue
		}
		m[strings.TrimPrefix(f[0], root)] = f[1]
	}
	return m
}

// notUnderRoot reads `zfs get -r -o name,value encryptionroot`: the
// datasets whose encryption root is not root.
func notUnderRoot(out, root string) []string {
	var bad []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 2 || f[1] != root {
			bad = append(bad, f[0])
		}
	}
	return bad
}

// sameGUIDs says how two trees' snapshots differ, or "".
func sameGUIDs(src, dst map[string]string) string {
	if len(src) == 0 {
		return "the source has no snapshot to compare"
	}
	for k, g := range src {
		if dst[k] != g {
			return fmt.Sprintf("%s: the copy's snapshot is %q, the source's %q", k, dst[k], g)
		}
	}
	for k := range dst {
		if _, ok := src[k]; !ok {
			return k + ": in the copy, not in the source"
		}
	}
	return ""
}

// copyFilesInto makes dst's files what src's are: rsync when it is there, a fresh
// copy when not.
func copyFilesInto(src, dst string) error {
	if _, err := capture("sh", "-c", "command -v rsync"); err == nil {
		return run("rsync", "-a", "--delete", src+"/", dst+"/")
	}
	if err := run("find", dst, "-mindepth", "1", "-delete"); err != nil {
		return err
	}
	return run("cp", "-a", src+"/.", dst+"/")
}

// MigrateAtRest moves an install with data to encryption at rest. stop stops
// the install (its servers and containers) for the short final step; the
// caller starts it again after, whether this succeeded or not.
func MigrateAtRest(p atrest.Provider, actor string, stop func() error) (atrest.Boot, error) {
	plan := PlanAtRestMigrate()
	if len(plan.Refusals) > 0 {
		return atrest.Boot{}, fmt.Errorf("refusing to migrate: %s", strings.Join(plan.Refusals, "; "))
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
	dsets := migDatasets()
	volMP, volErr := capture("docker", "volume", "inspect", "-f", "{{.Mountpoint}}", objStoreVolume)
	hasVol := volErr == nil

	// Before the swap a failure removes the copies and leaves the install
	// as it was.
	discard := func(err error) (atrest.Boot, error) {
		for _, ds := range dsets {
			quiet("zfs", "destroy", "-r", ds+migEncSuffix)
			quiet("zfs", "destroy", "-r", ds+"@"+migSnap1)
			quiet("zfs", "destroy", "-r", ds+"@"+migSnap2)
		}
		quiet("zfs", "destroy", "-r", objStoreDataset)
		if !slices.Contains(dsets, auditDataset) {
			quiet("zfs", "destroy", "-r", auditDataset+migEncSuffix)
		}
		quiet("rm", "-f", pending)
		return atrest.Boot{}, fmt.Errorf("%w\nNothing was changed: the copies were removed, and the install is as it was", err)
	}

	// 1. Copies, while the install serves.
	start := time.Now()
	for _, ds := range dsets {
		fmt.Printf("Copying %s into %s, encrypted…\n", ds, ds+migEncSuffix)
		if err := run("zfs", "snapshot", "-r", ds+"@"+migSnap1); err != nil {
			return discard(err)
		}
		if err := sendFull(ds+"@"+migSnap1, ds+migEncSuffix, key); err != nil {
			return discard(err)
		}
	}
	if !slices.Contains(dsets, auditDataset) {
		// No audit log yet: its encrypted root is made empty.
		if err := createEncryptedRoot(auditDataset+migEncSuffix, key, ""); err != nil {
			return discard(err)
		}
	}
	if err := createEncryptedRoot(objStoreDataset, key, ""); err != nil {
		return discard(err)
	}
	if err := run("install", "-d", "-m", "0700", objStoreDataDir); err != nil {
		return discard(err)
	}
	if hasVol {
		fmt.Printf("Copying the object store's files into %s…\n", objStoreDataset)
		if err := copyFilesInto(volMP, objStoreDataDir); err != nil {
			return discard(err)
		}
	}
	fmt.Printf("The copies took %s.\n\n", time.Since(start).Round(time.Second))

	// 2. The stop.
	fmt.Println("Stopping the install for the last copy…")
	stopped := time.Now()
	if err := stop(); err != nil {
		return discard(fmt.Errorf("stopping the install: %w", err))
	}
	for _, ds := range dsets {
		if err := run("zfs", "snapshot", "-r", ds+"@"+migSnap2); err != nil {
			return discard(err)
		}
		if err := sendIncremental(ds, migSnap1, migSnap2, ds+migEncSuffix); err != nil {
			return discard(err)
		}
	}
	if hasVol {
		if err := copyFilesInto(volMP, objStoreDataDir); err != nil {
			return discard(err)
		}
	}

	// 3. The check.
	for _, ds := range dsets {
		src, err := snapshotGUIDs(ds, migSnap2)
		if err != nil {
			return discard(err)
		}
		dst, err := snapshotGUIDs(ds+migEncSuffix, migSnap2)
		if err != nil {
			return discard(err)
		}
		if d := sameGUIDs(src, dst); d != "" {
			return discard(fmt.Errorf("the copy of %s does not match it: %s", ds, d))
		}
		roots, err := capture("zfs", "get", "-H", "-r", "-t", "filesystem,volume", "-o", "name,value", "encryptionroot", ds+migEncSuffix)
		if err != nil {
			return discard(err)
		}
		if plain := notUnderRoot(roots, ds+migEncSuffix); len(plain) > 0 {
			return discard(fmt.Errorf("these copies are not encrypted: %s. A branch made during the copy is received plain (ZFS gives a new dataset in an incremental stream no key); run the migration again",
				strings.Join(plain, ", ")))
		}
		fmt.Printf("  %s: %d snapshots, each the same as its source's\n", ds, len(src))
	}
	if hasVol {
		if diff, _ := captureCombined("diff", "-rq", volMP, objStoreDataDir); strings.TrimSpace(diff) != "" {
			return discard(fmt.Errorf("the object store's copy differs from its volume:\n%s", diff))
		}
		fmt.Println("  the object store: every file the same as the volume's")
	}

	// 4. The swap. From here a failure puts back what it can and says so.
	var undo []func()
	fail := func(err error) (atrest.Boot, error) {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
		return discard(fmt.Errorf("the swap failed, and was undone: %w", err))
	}
	swap := slices.Clone(dsets)
	if !slices.Contains(swap, auditDataset) {
		swap = append(swap, auditDataset)
	}
	for _, ds := range swap {
		if datasetExists(ds) {
			if err := run("zfs", "rename", ds, ds+plainSuffix); err != nil {
				return fail(err)
			}
			undo = append(undo, func() { quiet("zfs", "rename", ds+plainSuffix, ds) })
		}
		if err := run("zfs", "rename", ds+migEncSuffix, ds); err != nil {
			return fail(err)
		}
		undo = append(undo, func() { quiet("zfs", "rename", ds, ds+migEncSuffix) })
	}
	if err := moveStateIntoDataset(key, &undo, true); err != nil {
		return fail(err)
	}
	for _, ds := range []string{datasetBase, auditDataset} {
		quiet("zfs", "destroy", "-r", ds+"@"+migSnap1)
		quiet("zfs", "destroy", "-r", ds+"@"+migSnap2)
	}
	_, _ = captureCombined("zfs", "mount", "-a")
	now := time.Now().UTC().Truncate(time.Second)
	b.Migrated = &now
	for _, ds := range dsets {
		b.Plain = append(b.Plain, ds+plainSuffix)
	}
	if hasVol {
		b.Plain = append(b.Plain, "volume:"+objStoreVolume)
	}
	b.Plain = append(b.Plain, "dir:"+atRestStateDir()+plainSuffix)
	if err := writeAtRestBoot(final, b); err != nil {
		return fail(fmt.Errorf("writing the boot file: %w", err))
	}
	quiet("rm", "-f", pending)
	fmt.Printf("The install was stopped for %s.\n", time.Since(stopped).Round(time.Second))
	auditAtRest(auth.EvEncryptionMigrate, actor, fmt.Sprintf("migrated with %s, key %s; plain copies kept: %s",
		b.Provider, b.KeyID, strings.Join(b.Plain, ", ")))
	return b, nil
}

// ShowAtRestPlain prints the plain copies a migration kept.
func ShowAtRestPlain(w io.Writer) (atrest.Boot, error) {
	if !AtRestOn() {
		return atrest.Boot{}, fmt.Errorf("this install is not encrypted at rest")
	}
	b, err := readAtRestBoot()
	if err != nil {
		return b, err
	}
	if len(b.Plain) == 0 {
		return b, fmt.Errorf("no plain copies are kept: the migration was finalized, or encryption was set up on a new install")
	}
	when := "?"
	if b.Migrated != nil {
		when = b.Migrated.Local().Format(time.DateTime)
	}
	fmt.Fprintf(w, "The plain copies kept since the migration (%s):\n", when)
	for _, p := range b.Plain {
		fmt.Fprintln(w, "  "+p)
	}
	return b, nil
}

// FinalizeAtRestMigrate removes the plain copies.
func FinalizeAtRestMigrate(actor string) error {
	b, err := ShowAtRestPlain(io.Discard)
	if err != nil {
		return err
	}
	var left []string
	for _, p := range b.Plain {
		var err error
		switch {
		case strings.HasPrefix(p, "volume:"):
			err = run("docker", "volume", "rm", strings.TrimPrefix(p, "volume:"))
		case strings.HasPrefix(p, "dir:"):
			d := strings.TrimPrefix(p, "dir:")
			if !strings.HasSuffix(d, plainSuffix) || !filepath.IsAbs(d) {
				err = fmt.Errorf("%q is not a plain copy's path", d)
				break
			}
			err = run("rm", "-rf", "--one-file-system", d)
		default:
			if !strings.HasSuffix(p, plainSuffix) || !strings.HasPrefix(p, pool+"/") {
				err = fmt.Errorf("%q is not a plain copy's dataset", p)
				break
			}
			err = run("zfs", "destroy", "-r", p)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: %s: %v\n", p, err)
			left = append(left, p)
			continue
		}
		fmt.Println("removed " + p)
	}
	b.Plain = left
	if err := writeAtRestBoot(atRestBootPath(), b); err != nil {
		return err
	}
	auditAtRest(auth.EvEncryptionMigrate, actor, "finalized: plain copies removed")
	if len(left) > 0 {
		return fmt.Errorf("some plain copies were not removed: %s", strings.Join(left, ", "))
	}
	return nil
}

// RollbackAtRestMigrate returns to the plain copies a migration kept: what
// was written since is lost. stop stops the install first.
func RollbackAtRestMigrate(actor string, stop func() error) error {
	b, err := ShowAtRestPlain(io.Discard)
	if err != nil {
		return err
	}
	if HAInfo().Enabled {
		return fmt.Errorf("high availability is on: run `%s ha disable` first", brand.CLI)
	}
	// The plain copies are the databases from before the migration; a lot an
	// upgrade made since sits in the encrypted ones and would go with them.
	if lot, _ := heldUpgrade(); lot != "" {
		return fmt.Errorf("the databases kept by a PostgreSQL upgrade (%s) are still held: `%s pg upgrade --rollback` or `--finalize` first", lot, brand.CLI)
	}
	if err := stop(); err != nil {
		return fmt.Errorf("stopping the install: %w", err)
	}
	var dir string
	for _, p := range b.Plain {
		if strings.HasPrefix(p, "dir:") {
			dir = strings.TrimPrefix(p, "dir:")
		}
	}
	// The state directory first: the encrypted one is unmounted, the plain
	// one takes its place.
	state := atRestStateDir()
	if dir != "" {
		if err := run("zfs", "set", "mountpoint=none", stateDataset); err != nil {
			return fmt.Errorf("unmounting the encrypted state: %w", err)
		}
		quiet("rmdir", state)
		if err := os.Rename(dir, state); err != nil {
			return fmt.Errorf("putting the plain state directory back: %w", err)
		}
	}
	for _, p := range b.Plain {
		if strings.HasPrefix(p, "volume:") || strings.HasPrefix(p, "dir:") {
			continue
		}
		ds := strings.TrimSuffix(p, plainSuffix)
		if err := run("zfs", "rename", ds, ds+".rolled-back"); err != nil {
			return err
		}
		if err := run("zfs", "rename", p, ds); err != nil {
			return err
		}
		quiet("zfs", "destroy", "-r", ds+"@"+migSnap1)
		quiet("zfs", "destroy", "-r", ds+"@"+migSnap2)
		if err := run("zfs", "destroy", "-r", ds+".rolled-back"); err != nil {
			fmt.Fprintf(os.Stderr, "warning: the encrypted %s is still there as %s.rolled-back: %v\n", ds, ds, err)
		}
	}
	// An audit log made empty by the migration has no plain copy.
	if datasetExists(auditDataset) && !slices.Contains(b.Plain, auditDataset+plainSuffix) {
		quiet("zfs", "destroy", "-r", auditDataset)
	}
	quiet("zfs", "destroy", "-r", objStoreDataset)
	quiet("zfs", "destroy", "-r", stateDataset)
	if err := run("rm", "-f", atRestBootPath()); err != nil {
		return err
	}
	auditAtRest(auth.EvEncryptionMigrate, actor, "rolled back to the plain copies kept since "+orDash(fmtTime(b.Migrated)))
	return nil
}

func fmtTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.Local().Format(time.DateTime)
}
