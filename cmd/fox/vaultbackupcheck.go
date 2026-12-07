// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// vaultDRLines are fox check's lines for the vault's backups, the last
// rehearsal of its restore and the software token's export (review B1),
// graded as main's "backups" and "restore proven" are: missing or stale
// warns, a rehearsal that failed fails.
func vaultDRLines(b branch.VaultBackupStatus, berr error, r branch.VaultRestoreState, tok branch.VaultTokenState, terr error, now time.Time) []checkLine {
	var out []checkLine
	switch {
	case berr != nil:
		out = append(out, warn("vault backup", "could not be read: "+firstLine(berr.Error()), brand.CLI+" vault backup status"))
	case b.BackedUp && b.Newest != nil:
		out = append(out, ok("vault backup", fmt.Sprintf("newest %s, %dh old, WAL copied %s ago, in %s",
			b.Newest.Name, int(now.Sub(b.Newest.Finished).Hours()), now.Sub(b.LastMirror).Round(time.Minute), b.Root)))
	case len(b.Problems) > 0:
		out = append(out, warn("vault backup", strings.Join(b.Problems, "; "), brand.CLI+" vault backup now"))
	default:
		out = append(out, warn("vault backup", "not backed up", brand.CLI+" vault backup now"))
	}
	switch {
	case r.Proven && r.Last != nil:
		out = append(out, ok("vault restore", fmt.Sprintf("proven %s ago: %s restored from the bucket, opened with %s, in %ds",
			now.Sub(r.Last.At).Round(time.Hour), r.Last.Backup, r.Last.Keys, r.Last.Seconds)))
	case r.Last != nil && !r.Last.OK:
		out = append(out, fail("vault restore", fmt.Sprintf("the last rehearsal (%s ago) failed at %q: %s", now.Sub(r.Last.At).Round(time.Minute), r.Last.Step, firstLine(r.Last.Err)),
			brand.CLI+" vault backup verify"))
	default:
		out = append(out, warn("vault restore", r.Advice, brand.CLI+" vault backup verify"))
	}
	switch {
	case terr != nil:
		out = append(out, warn("vault token export", "could not be read: "+firstLine(terr.Error()), brand.CLI+" vault token status"))
	case !tok.Software:
		// The HSM's keys are the customer's, replicated by the HSM.
	case tok.Exported && tok.Current:
		out = append(out, ok("vault token export", fmt.Sprintf("the software token (%s) exported %s, as it is now", tok.Fingerprint, tok.ExportedAt.Local().Format("2006-01-02"))))
	default:
		out = append(out, warn("vault token export", tok.Advice, brand.CLI+" vault token export --out FILE"))
	}
	return out
}
