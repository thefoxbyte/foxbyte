// SPDX-License-Identifier: AGPL-3.0-or-later

package branch

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/atrest"
	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// What reports encryption at rest (B3, step 4): `fox encryption status`,
// GET /api/encryption, `fox check` and the safeguards evidence all read
// AtRestStatusNow. It reads the boot file and ZFS; never the state
// directory, which is locked when the install is.

// AtRestZFSLimit is the limit of a rotation, said in the status.
const AtRestZFSLimit = "A rotation changes the key that unlocks each root; ZFS's own master key under it stays until the data is copied again (a ZFS limit)."

// AtRestDataset is one dataset in the status.
type AtRestDataset struct {
	Name       string `json:"name"`
	Encryption string `json:"encryption"`
	Root       string `json:"encryptionRoot"`
	KeyStatus  string `json:"keyStatus"`
	Mounted    bool   `json:"mounted"`
	InScope    bool   `json:"inScope"`
}

// AtRestStatus is encryption at rest on this install.
type AtRestStatus struct {
	On         bool       `json:"on"`
	Storage    string     `json:"storage"`
	Locked     bool       `json:"locked"`
	BootFile   string     `json:"bootFile,omitempty"`
	Provider   string     `json:"provider,omitempty"`
	Describe   string     `json:"describe,omitempty"`
	KeyID      string     `json:"keyId,omitempty"`
	Created    *time.Time `json:"createdAt,omitempty"`
	Rotated    *time.Time `json:"rotatedAt,omitempty"`
	Migrated   *time.Time `json:"migratedAt,omitempty"`
	LastUnlock *time.Time `json:"lastUnlock,omitempty"`
	// RecoveryAt is the last `fox encryption recovery export`, and
	// RecoveryCurrent whether that copy opens the key in use now.
	RecoveryAt      *time.Time `json:"recoveryExportedAt,omitempty"`
	RecoveryCurrent bool       `json:"recoveryCurrent,omitempty"`
	// PlainStandby is a machine without encryption at rest that follows an
	// encrypted primary (`fox node join`): its copy is plain.
	PlainStandby bool            `json:"plainStandby,omitempty"`
	Roots        []string        `json:"roots,omitempty"`
	Plain        []string        `json:"plainCopies,omitempty"`
	Datasets     []AtRestDataset `json:"datasets,omitempty"`
	Problems     []string        `json:"problems,omitempty"`
	Notes        []string        `json:"notes,omitempty"`
	Limit        string          `json:"limit"`
	ZFSLimit     string          `json:"zfsLimit,omitempty"`
}

// OK says whether every dataset in scope is encrypted and unlocked.
func (s AtRestStatus) OK() bool { return s.On && len(s.Problems) == 0 }

// listAtRestDatasets reads every file system on the pool.
var listAtRestDatasets = func() (string, error) {
	return capture("zfs", "list", "-H", "-t", "filesystem", "-o", "name,encryption,encryptionroot,keystatus,mounted", "-r", pool)
}

// AtRestStatusNow reads the status. Nothing is changed.
func AtRestStatusNow() AtRestStatus {
	s := AtRestStatus{Storage: activeStorage().name(), Limit: AtRestLimit}
	if !AtRestOn() {
		switch {
		case s.Storage != "zfs":
			s.Notes = append(s.Notes, "encryption at rest needs ZFS storage; this install uses "+s.Storage)
		default:
			s.Notes = append(s.Notes, fmt.Sprintf("not set up: `%s encryption setup` on a new install, `%s encryption migrate` on one with data (Enterprise)", brand.CLI, brand.CLI))
		}
		if j, ok := CurrentJoin(); ok && j.PrimaryEncrypted {
			s.PlainStandby = true
			s.Notes = append(s.Notes, plainStandbyNote(j))
		}
		return s
	}
	s.On, s.BootFile, s.ZFSLimit = true, atRestBootPath(), AtRestZFSLimit
	b, err := readAtRestBoot()
	if err != nil {
		s.Problems = append(s.Problems, "the boot file cannot be read: "+err.Error())
		return s
	}
	s.Provider, s.KeyID, s.Created, s.Rotated, s.Migrated, s.Plain = b.Provider, b.KeyID, &b.Created, b.Rotated, b.Migrated, b.Plain
	s.RecoveryAt, s.RecoveryCurrent = b.RecoveryAt, b.RecoveryAt != nil && b.RecoveryKeyCheck == b.KeyCheck
	if p, err := atrest.New(b.Provider, b.Settings); err == nil {
		s.Describe = p.Describe()
	}
	s.Roots = atRestRoots(b)
	out, err := listAtRestDatasets()
	if err != nil {
		s.Problems = append(s.Problems, "the pool cannot be read: "+err.Error())
		return s
	}
	s.Datasets = parseAtRestDatasets(out, s.Roots)
	s.Locked = AtRestLocked()
	s.Problems = append(s.Problems, atRestProblems(s.Datasets, s.Roots, s.Locked)...)
	if AtRestRotating() {
		s.Problems = append(s.Problems, fmt.Sprintf("a key rotation stopped half-way: run `%s encryption rotate` again", brand.CLI))
	}
	if _, err := os.Stat(atRestBootPath() + ".pending"); err == nil {
		s.Problems = append(s.Problems, fmt.Sprintf("%s.pending is left from a setup or migration that stopped: look at it, then remove it", atRestBootPath()))
	}
	if len(s.Plain) > 0 {
		s.Notes = append(s.Notes, fmt.Sprintf("the plain copies a migration kept are still on the disk (%s): `%s encryption migrate --finalize` removes them",
			strings.Join(s.Plain, ", "), brand.CLI))
	}
	if s.RecoveryAt != nil && !s.RecoveryCurrent {
		s.Notes = append(s.Notes, recoveryStaleNote(*s.RecoveryAt))
	}
	if e, ok := CurrentExposure(); ok {
		s.Notes = append(s.Notes, fmt.Sprintf("Postgres is published for a standby at %s (`%s node expose`): that machine's copy is encrypted only if it ran "+
			"`%s encryption setup` before joining; `%s encryption status` there says", e.Peer, brand.CLI, brand.CLI, brand.CLI))
	}
	return s
}

func recoveryStaleNote(at time.Time) string {
	return fmt.Sprintf("the recovery copy exported %s is of a key rotated since, and opens nothing now: `%s encryption recovery export` makes one of this key",
		at.Local().Format(time.DateTime), brand.CLI)
}

func plainStandbyNote(j Joined) string {
	return fmt.Sprintf("this machine follows %s:%d, which is encrypted at rest, and its copy of that data is plain: "+
		"`%s node leave`, `%s encryption setup`, then join again to keep it encrypted", j.Address, j.Port, brand.CLI, brand.CLI)
}

// parseAtRestDatasets reads `zfs list -H -o name,encryption,encryptionroot,
// keystatus,mounted`; in scope is a root or anything under one.
func parseAtRestDatasets(out string, roots []string) []AtRestDataset {
	var ds []AtRestDataset
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) != 5 || f[0] == pool {
			continue
		}
		d := AtRestDataset{Name: f[0], Encryption: f[1], Root: f[2], KeyStatus: f[3], Mounted: f[4] == "yes"}
		for _, r := range roots {
			d.InScope = d.InScope || d.Name == r || strings.HasPrefix(d.Name, r+"/")
		}
		ds = append(ds, d)
	}
	return ds
}

// atRestProblems says what is wrong with the datasets in scope.
func atRestProblems(ds []AtRestDataset, roots []string, locked bool) []string {
	var p []string
	for _, r := range roots {
		if !slices.ContainsFunc(ds, func(d AtRestDataset) bool { return d.Name == r }) {
			p = append(p, r+" is not there")
		}
	}
	for _, d := range ds {
		if !d.InScope {
			continue
		}
		top := d.Name
		for _, r := range roots {
			if d.Name == r || strings.HasPrefix(d.Name, r+"/") {
				top = r
			}
		}
		switch {
		case d.Encryption == "off" || d.Encryption == "-":
			p = append(p, d.Name+" is not encrypted")
		case d.Root != top:
			p = append(p, fmt.Sprintf("%s is encrypted under %s, not %s", d.Name, d.Root, top))
		case d.KeyStatus != "available":
			p = append(p, fmt.Sprintf("%s is locked: `%s start` unlocks it", d.Name, brand.CLI))
		}
	}
	if locked {
		p = append(p, fmt.Sprintf("the state directory is not the encrypted one: `%s start` unlocks it", brand.CLI))
	}
	return p
}

// Render prints the status.
func (s AtRestStatus) Render(w io.Writer) {
	fmt.Fprintln(w, "Encryption at rest")
	if !s.On {
		fmt.Fprintln(w, "  off")
		for _, n := range s.Notes {
			fmt.Fprintln(w, "  "+n)
		}
		fmt.Fprintln(w, "\n"+s.Limit)
		return
	}
	when := func(t *time.Time) string {
		if t == nil {
			return "never"
		}
		return t.Local().Format(time.DateTime)
	}
	state := "on, unlocked"
	if s.Locked {
		state = "on, LOCKED"
	}
	fmt.Fprintf(w, "  %-12s %s\n", "state", state)
	prov := s.Provider
	if s.Describe != "" {
		prov = s.Describe
	}
	fmt.Fprintf(w, "  %-12s %s\n", "provider", prov)
	fmt.Fprintf(w, "  %-12s %s\n", "key", s.KeyID)
	fmt.Fprintf(w, "  %-12s %s\n", "set up", when(s.Created))
	fmt.Fprintf(w, "  %-12s %s\n", "rotated", when(s.Rotated))
	if s.Migrated != nil {
		fmt.Fprintf(w, "  %-12s %s\n", "migrated", when(s.Migrated))
	}
	if s.LastUnlock != nil {
		fmt.Fprintf(w, "  %-12s %s\n", "last unlock", when(s.LastUnlock))
	}
	switch {
	case s.RecoveryAt == nil:
		fmt.Fprintf(w, "  %-12s none (optional: `%s encryption recovery export`)\n", "recovery", brand.CLI)
	case s.RecoveryCurrent:
		fmt.Fprintf(w, "  %-12s exported %s, of this key\n", "recovery", when(s.RecoveryAt))
	default:
		fmt.Fprintf(w, "  %-12s exported %s, of an earlier key: opens nothing now\n", "recovery", when(s.RecoveryAt))
	}
	fmt.Fprintf(w, "  %-12s %s\n", "boot file", s.BootFile)
	fmt.Fprintln(w, "\n  DATASET                        ENCRYPTION   ROOT                 KEY          MOUNTED")
	for _, d := range s.Datasets {
		mark := " "
		if !d.InScope {
			mark = "-"
		}
		fmt.Fprintf(w, "%s %-30s %-12s %-20s %-12s %v\n", mark, d.Name, d.Encryption, d.Root, d.KeyStatus, d.Mounted)
	}
	if slices.ContainsFunc(s.Datasets, func(d AtRestDataset) bool { return !d.InScope }) {
		fmt.Fprintln(w, "  (- not one of FoxByte's encryption roots)")
	}
	for _, p := range s.Problems {
		fmt.Fprintln(w, "\nproblem: "+p)
	}
	for _, n := range s.Notes {
		fmt.Fprintln(w, "\nnote: "+n)
	}
	fmt.Fprintln(w, "\n"+s.Limit)
	fmt.Fprintln(w, s.ZFSLimit)
}

// AtRestCheckLine is `fox check`'s line: 0 ok, 1 warn, 2 fail, with what to
// say and what to run.
func AtRestCheckLine(s AtRestStatus) (state int, detail, fix string) {
	switch {
	case !s.On && s.PlainStandby:
		return 1, "not set up on this machine, which follows an encrypted primary: its copy of that data is plain", brand.CLI + " encryption status"
	case !s.On:
		return 0, "not set up (" + strings.Join(s.Notes, "; ") + ")", ""
	case len(s.Problems) > 0:
		return 2, strings.Join(s.Problems, "; "), brand.CLI + " encryption status"
	case len(s.Plain) > 0:
		return 1, fmt.Sprintf("encrypted with %s, key %s; the plain copies a migration kept are still on the disk", s.Provider, s.KeyID),
			brand.CLI + " encryption migrate --finalize"
	case s.RecoveryAt != nil && !s.RecoveryCurrent:
		return 1, fmt.Sprintf("encrypted with %s, key %s; the recovery copy exported %s is of an earlier key and opens nothing now",
			s.Provider, s.KeyID, s.RecoveryAt.Local().Format(time.DateTime)), brand.CLI + " encryption recovery export"
	}
	n := 0
	for _, d := range s.Datasets {
		if d.InScope {
			n++
		}
	}
	return 0, fmt.Sprintf("%d datasets in %d roots encrypted with %s, key %s", n, len(s.Roots), s.Provider, s.KeyID), ""
}

// WithLastUnlock adds the last unlock from the security log. Only on an
// unlocked install: a locked one's log is in the locked state directory.
func (s AtRestStatus) WithLastUnlock(st *auth.Store) AtRestStatus {
	if !s.On || s.Locked || st == nil {
		return s
	}
	if e, err := st.LastSecurityEventOfKind(auth.EvEncryptionUnlock); err == nil && e != nil {
		if t, err := time.Parse(time.RFC3339Nano, e.At); err == nil {
			s.LastUnlock = &t
		}
	}
	return s
}

// AtRestCovers says whether path lies in one of the encrypted datasets of an
// encrypted install (the state directory, the branches, the audit log, the
// object store). False on an install without encryption at rest.
func AtRestCovers(path string) bool {
	if !AtRestOn() {
		return false
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	for _, dir := range []string{atRestStateDir(), mountBase, "/" + auditDataset, objStoreMount} {
		if dir != "" && (abs == dir || strings.HasPrefix(abs, dir+"/")) {
			return true
		}
	}
	return false
}

// AtRestBackupWarning is what setup and migrate say when backups leave the
// machine without FoxByte's encryption: the pool is encrypted, and its data
// would leave it in plain text. "" when there is nothing to say.
func AtRestBackupWarning() string {
	t, err := CurrentTarget()
	if err != nil || !t.Remote() || t.Encrypted {
		return ""
	}
	return fmt.Sprintf("warning: backups go to %s without a backup key: encrypted here, they would leave this machine in plain text. "+
		"Set the target again with `%s backup target set … --encrypt`.", t.Describe(), brand.CLI)
}
