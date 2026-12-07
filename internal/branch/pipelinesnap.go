// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/edition"
	"github.com/thefoxbyte/foxbyte/internal/ledger"
)

// Snapshots of a pipeline's branch (point 2.2). An incremental run merges into
// the branch it ran into before, so a bad source or a bad model would spoil
// what was good. Before each run the branch's storage is snapshotted, and the
// last few snapshots are kept: a rollback puts the branch back as it was before
// a run, its watermarks and run history with it, since both live in the branch.
//
// A snapshot is the storage's own: a ZFS snapshot of the branch's dataset, or
// a read-only btrfs snapshot beside the branches. It holds no container and
// costs only the blocks changed since. Deleting the branch deletes them.

// pipelineSnapPrefix names a run's snapshot: pl-<run>.
const pipelineSnapPrefix = "pl-"

// DefaultKeepSnapshots is how many runs back a pipeline's branch can be rolled.
const DefaultKeepSnapshots = 3

// PipelineSnapTag is the snapshot taken before a run.
func PipelineSnapTag(run int64) string { return pipelineSnapPrefix + strconv.FormatInt(run, 10) }

// snapRun reads a run's number back from its snapshot's tag; 0 for another.
func snapRun(tag string) int64 {
	if !strings.HasPrefix(tag, pipelineSnapPrefix) {
		return 0
	}
	n, err := strconv.ParseInt(strings.TrimPrefix(tag, pipelineSnapPrefix), 10, 64)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// snapshotter is what a storage driver does for pipeline snapshots. Both
// drivers have it; a test stands in for it.
type snapshotter interface {
	snapshot(branch, tag string) error
	snapshots(branch string) ([]string, error)
	dropSnapshot(branch, tag string) error
	// rollbackBlockers is what a rollback to tag would destroy that is not the
	// branch's own: branches made from it since.
	rollbackBlockers(branch, tag string) ([]string, error)
	// rollback puts the branch's storage back as it was at tag, and drops the
	// snapshots taken after it. The branch's container is stopped.
	rollback(branch, tag string) error
}

var activeSnapshotter = func() snapshotter {
	if s, ok := activeStorage().(snapshotter); ok {
		return s
	}
	return nil
}

// --- ZFS ---

func zfsSnap(branch, tag string) string { return dataset(branch) + "@" + tag }

func (zfsStorage) snapshot(branch, tag string) error {
	return run("zfs", "snapshot", zfsSnap(branch, tag))
}

func (zfsStorage) snapshots(branch string) ([]string, error) {
	out, err := capture("zfs", "list", "-H", "-t", "snapshot", "-o", "name", "-s", "createtxg", "-d", "1", dataset(branch))
	if err != nil {
		return nil, err
	}
	var tags []string
	for _, ln := range strings.Fields(out) {
		if i := strings.LastIndexByte(ln, '@'); i >= 0 && snapRun(ln[i+1:]) > 0 {
			tags = append(tags, ln[i+1:])
		}
	}
	return tags, nil
}

func (zfsStorage) dropSnapshot(branch, tag string) error {
	return run("zfs", "destroy", zfsSnap(branch, tag))
}

// rollbackBlockers is the clones of the snapshots after tag: zfs rollback -r
// destroys those snapshots, and refuses while a branch was made from one.
func (zfsStorage) rollbackBlockers(branch, tag string) ([]string, error) {
	out, err := capture("zfs", "list", "-H", "-t", "snapshot", "-o", "name,clones", "-s", "createtxg", "-d", "1", dataset(branch))
	if err != nil {
		return nil, err
	}
	return clonesAfter(out, tag), nil
}

// clonesAfter reads `zfs list -o name,clones` and names the branches cloned
// from a snapshot taken after tag.
func clonesAfter(listing, tag string) []string {
	var out []string
	after := false
	for _, ln := range strings.Split(strings.TrimSpace(listing), "\n") {
		f := strings.SplitN(ln, "\t", 2)
		if len(f) < 2 {
			continue
		}
		if strings.HasSuffix(f[0], "@"+tag) {
			after = true
			continue
		}
		if !after || f[1] == "-" || f[1] == "" {
			continue
		}
		for _, c := range strings.Split(f[1], ",") {
			out = append(out, filepath.Base(strings.TrimSpace(c)))
		}
	}
	return out
}

func (zfsStorage) rollback(branch, tag string) error {
	return run("zfs", "rollback", "-r", zfsSnap(branch, tag))
}

// --- btrfs ---

// btrfsSnapDir holds a branch's pipeline snapshots, read-only subvolumes in a
// dot-directory the branch listing's glob does not match.
func btrfsSnapDir(branch string) string {
	return filepath.Join(btrfsMount, ".pipeline-snapshots", branch)
}

func (btrfsStorage) snapshot(branch, tag string) error {
	if err := run("mkdir", "-p", btrfsSnapDir(branch)); err != nil {
		return err
	}
	return run("btrfs", "subvolume", "snapshot", "-r", btrfsSubvol(branch), filepath.Join(btrfsSnapDir(branch), tag))
}

func (btrfsStorage) snapshots(branch string) ([]string, error) {
	out, _ := capture("ls", "-1", btrfsSnapDir(branch))
	var tags []string
	for _, t := range strings.Fields(out) {
		if snapRun(t) > 0 {
			tags = append(tags, t)
		}
	}
	sort.Slice(tags, func(i, j int) bool { return snapRun(tags[i]) < snapRun(tags[j]) })
	return tags, nil
}

func (btrfsStorage) dropSnapshot(branch, tag string) error {
	return run("btrfs", "subvolume", "delete", filepath.Join(btrfsSnapDir(branch), tag))
}

// A btrfs branch made from another is a snapshot that depends on nothing.
func (btrfsStorage) rollbackBlockers(string, string) ([]string, error) { return nil, nil }

// rollback swaps the branch's subvolume for a writable snapshot of tag, then
// drops what it replaced and the snapshots after tag.
func (b btrfsStorage) rollback(branch, tag string) error {
	snap := filepath.Join(btrfsSnapDir(branch), tag)
	old := btrfsSubvol(branch) + ".rolled-back"
	quiet("btrfs", "subvolume", "delete", old)
	if err := run("mv", btrfsSubvol(branch), old); err != nil {
		return err
	}
	if err := run("btrfs", "subvolume", "snapshot", snap, btrfsSubvol(branch)); err != nil {
		_ = run("mv", old, btrfsSubvol(branch)) // as it was
		return err
	}
	quiet("btrfs", "subvolume", "delete", old)
	tags, _ := b.snapshots(branch)
	for _, t := range tags {
		if snapRun(t) > snapRun(tag) {
			quiet("btrfs", "subvolume", "delete", filepath.Join(btrfsSnapDir(branch), t))
		}
	}
	return nil
}

// dropBtrfsSnapshots removes a deleted branch's snapshots, which btrfs keeps
// apart from it.
func dropBtrfsSnapshots(branch string) {
	tags, _ := btrfsStorage{}.snapshots(branch)
	for _, t := range tags {
		quiet("btrfs", "subvolume", "delete", filepath.Join(btrfsSnapDir(branch), t))
	}
	quiet("rmdir", btrfsSnapDir(branch))
}

// --- what the engine and the commands use ---

// SnapshotForRun snapshots a pipeline's branch before run, then keeps only the
// newest keep. Before the snapshot, the branch's ledger is anchored where
// anchors are written, so a rollback can set aside exactly the anchors written
// after it. It returns the snapshot's tag.
func SnapshotForRun(name string, run int64, keep int) (string, error) {
	s := activeSnapshotter()
	if s == nil {
		return "", fmt.Errorf("this storage cannot snapshot a branch")
	}
	if writeAnchor != nil && edition.Has(edition.Anchors) {
		if _, _, err := Checkpoint(name); err != nil {
			return "", fmt.Errorf("anchoring %s before its snapshot: %w", name, err)
		}
	}
	tag := PipelineSnapTag(run)
	if err := s.snapshot(name, tag); err != nil {
		return "", fmt.Errorf("snapshotting %s: %w", name, err)
	}
	if keep <= 0 {
		keep = DefaultKeepSnapshots
	}
	tags, err := s.snapshots(name)
	if err == nil && len(tags) > keep {
		for _, t := range tags[:len(tags)-keep] {
			_ = s.dropSnapshot(name, t)
		}
	}
	return tag, nil
}

// PipelineSnapshots is the runs a branch can be rolled back to before, oldest
// first.
func PipelineSnapshots(name string) []int64 {
	s := activeSnapshotter()
	if s == nil || !Exists(name) {
		return nil
	}
	tags, _ := s.snapshots(name)
	var out []int64
	for _, t := range tags {
		out = append(out, snapRun(t))
	}
	return out
}

// DropPipelineSnapshots deletes every pipeline snapshot of a branch: an
// erasure applied to it must not leave the person in a copy of it from before
// (F4). It returns how many went.
func DropPipelineSnapshots(name string) (int, error) {
	s := activeSnapshotter()
	if s == nil {
		return 0, nil
	}
	tags, err := s.snapshots(name)
	if err != nil {
		return 0, nil // no such branch, or none
	}
	n := 0
	for _, t := range tags {
		if err := s.dropSnapshot(name, t); err != nil {
			return n, fmt.Errorf("deleting %s's snapshot before run %d: %w", name, snapRun(t), err)
		}
		n++
	}
	return n, nil
}

// PipelineRollback is what a rollback did.
type PipelineRollback struct {
	Branch string `json:"branch"`
	Run    int64  `json:"run"` // the branch is as it was before this run
	// Anchors are the anchor files written after the snapshot, set aside with
	// the branch's ledger as it was, so its history stays provable and the
	// branch's own anchors still verify.
	Anchors  []string `json:"anchors"`
	KeptIn   string   `json:"keptIn,omitempty"`
	Snapshot []int64  `json:"snapshots"` // left after it
}

// ErrNoSnapshot: there is no snapshot from before that run.
var ErrNoSnapshot = errors.New("no snapshot from before that run")

// RollbackPipeline puts a pipeline's branch back as it was before run (0: the
// latest run that has a snapshot). ledgerBefore is the ledger's last entry when
// the snapshot was taken, as the branch recorded it: every entry after it is
// exported, and the anchors written over them set aside beside it.
func RollbackPipeline(name string, run, ledgerBefore int64) (PipelineRollback, error) {
	res := PipelineRollback{Branch: name}
	if err := requireFeature(edition.Pipelines); err != nil {
		return res, err
	}
	s := activeSnapshotter()
	if s == nil {
		return res, fmt.Errorf("this storage cannot roll a branch back")
	}
	runs := PipelineSnapshots(name)
	if len(runs) == 0 {
		return res, fmt.Errorf("%w: %s has no pipeline snapshots", ErrNoSnapshot, name)
	}
	if run == 0 {
		run = runs[len(runs)-1]
	}
	found := false
	for _, r := range runs {
		found = found || r == run
	}
	if !found {
		return res, fmt.Errorf("%w: %s keeps snapshots from before runs %s", ErrNoSnapshot, name, joinRuns(runs))
	}
	tag := PipelineSnapTag(run)
	blockers, err := s.rollbackBlockers(name, tag)
	if err != nil {
		return res, err
	}
	if len(blockers) > 0 {
		return res, fmt.Errorf("%w: branches were made from %s after that run's snapshot (%s): delete them first",
			ErrInvalidRequest, name, strings.Join(blockers, ", "))
	}
	unlock, err := lockBranch(name, "rolled back")
	if err != nil {
		return res, err
	}
	defer unlock()
	// The ledger as it is now, anchored, then kept beside the anchors set
	// aside: what the rolled-back runs did stays provable.
	running := ContainerState(name) == "running"
	// The Blackbox record checked first, while the branch is as the runs left
	// it: entries removed before this rollback are reported as found, not
	// hidden in the move below (B2). A check that fails is no reason to stop.
	if running {
		_, _ = checkBlackboxHeadLocked(name)
	}
	if running && writeAnchor != nil && edition.Has(edition.Anchors) {
		if _, _, err := Checkpoint(name); err != nil {
			return res, fmt.Errorf("anchoring %s before the rollback: %w", name, err)
		}
	}
	keep := filepath.Join(AnchorDir(name), "rolled-back", fmt.Sprintf("run-%d-%s", run, time.Now().UTC().Format("20060102T150405Z")))
	moved, err := setAsideAnchors(AnchorDir(name), keep, ledgerBefore)
	if err != nil {
		return res, err
	}
	if len(moved) > 0 {
		res.Anchors, res.KeptIn = moved, keep
		if running && exportLedger != nil {
			if f, err := os.Create(filepath.Join(keep, "ledger.jsonl")); err == nil {
				_ = exportLedger(name, f)
				_ = f.Close()
			}
		}
	}
	if running {
		if err := stopBranch(name); err != nil {
			return res, err
		}
	}
	if err := s.rollback(name, tag); err != nil {
		return res, fmt.Errorf("rolling %s back: %w", name, err)
	}
	// The snapshot of this run goes too: the branch is that snapshot now.
	_ = s.dropSnapshot(name, tag)
	if err := Resume(name); err != nil {
		return res, err
	}
	reconcileGuard(name)
	moveBlackboxHeadLocked(name, fmt.Sprintf("a pipeline rollback to before run %d", run))
	res.Run, res.Snapshot = run, PipelineSnapshots(name)
	return res, nil
}

// setAsideAnchors moves the anchors over ledger entries after id into keep.
func setAsideAnchors(dir, keep string, after int64) ([]string, error) {
	anchors, err := ledger.LoadAnchors(dir)
	if err != nil {
		return nil, err
	}
	var moved []string
	for _, a := range anchors {
		if a.ToID <= after {
			continue
		}
		if err := os.MkdirAll(keep, 0o700); err != nil {
			return moved, err
		}
		base := ledger.AnchorFileName(a.ToID)
		for _, suffix := range []string{"", mirroredSuffix, lockedSuffix} {
			from := filepath.Join(dir, base+suffix)
			if _, err := os.Stat(from); err != nil {
				continue
			}
			if err := os.Rename(from, filepath.Join(keep, base+suffix)); err != nil {
				return moved, fmt.Errorf("setting anchor %s aside: %w", base, err)
			}
		}
		moved = append(moved, base)
	}
	return moved, nil
}

func joinRuns(runs []int64) string {
	s := make([]string, len(runs))
	for i, r := range runs {
		s[i] = strconv.FormatInt(r, 10)
	}
	return strings.Join(s, ", ")
}
