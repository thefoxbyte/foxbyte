// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// vaultStandbyCmd is `fox vault standby status|enable|disable` (review B1):
// the vault database's standby on this machine, streaming on the vault's own
// network. `fox ha enable` makes it with main's.
func vaultStandbyCmd(args []string) {
	sub := "status"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "status":
		s := branch.ReadVaultStandbyStatus()
		if hasFlag(args, "--json") {
			printJSON(s)
			return
		}
		printVaultStandbyStatus(s)
	case "enable":
		fmt.Println("Making the vault's standby on this machine…")
		must(branch.VaultStandbyEnable())
		s := branch.ReadVaultStandbyStatus()
		recordVault(auth.EvVaultStandby, "", "standby made at "+s.Addr+", streaming")
		fmt.Printf("The vault's standby is streaming at %s, on the vault's own network.\n", s.Addr)
	case "token":
		// For a second machine: the bucket, its keys and the backup key.
		tok, warning, err := branch.VaultStandbyToken()
		must(err)
		recordVault(auth.EvVaultStandby, "", "standby token issued for a second machine (it holds the bucket's keys)")
		if warning != "" {
			fmt.Fprintln(os.Stderr, "warning: "+warning)
		}
		fmt.Fprintf(os.Stderr, "The token below holds the bucket's keys and the vault service's database password: treat it as a secret,\n"+
			"as %s node's join token is. On the second machine: %s vault standby join TOKEN\n"+
			"Then bring the keys there: %s vault token import FILE (or that machine's HSM, holding the same keys).\n\n", brand.CLI, brand.CLI, brand.CLI)
		fmt.Println(tok)
	case "join":
		if len(args) == 0 || strings.HasPrefix(args[0], "-") {
			fmt.Fprintf(os.Stderr, "usage: %s vault standby join TOKEN [--hsm-dir DIR --hsm-lib LIB --pin-file FILE [--hsm-env NAME=VALUE]…]\n", brand.CLI)
			os.Exit(2)
		}
		o := branch.VaultSetupOptions{HSMDir: optValue(args, "--hsm-dir"), HSMLib: optValue(args, "--hsm-lib"), PINFile: optValue(args, "--pin-file")}
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "--hsm-env" {
				o.HSMEnv = append(o.HSMEnv, args[i+1])
			}
		}
		fmt.Println("Making this machine's vault a standby, fed from the primary's bucket…")
		_, err := branch.VaultStandbyJoin(args[0], o)
		must(err)
		s := branch.ReadVaultStandbyStatus()
		recordVault(auth.EvVaultStandby, "", "joined as a standby fed from "+s.Addr)
		fmt.Printf("This machine's vault is a standby of the primary's, replaying its archive from %s.\n", s.Addr)
		if tok, _ := branch.ReadVaultTokenState(); tok.Software && tok.Fingerprint == "" {
			fmt.Printf("Its keys are not here yet: %s vault token import FILE, before a failover needs them.\n", brand.CLI)
		}
	case "disable":
		must(branch.VaultStandbyDisable())
		recordVault(auth.EvVaultStandby, "", "standby removed")
		fmt.Println("The vault's standby is removed.")
	default:
		fmt.Fprintf(os.Stderr, "usage: %s vault standby [status [--json] | enable | disable | token | join TOKEN]\n", brand.CLI)
		os.Exit(2)
	}
}

func printVaultStandbyStatus(s branch.VaultStandbyStatus) {
	if s.Configured && s.Mode == "shipping" {
		fmt.Printf("This machine's vault is a standby, replaying the primary's archive from %s, since %s\n", s.Addr, s.Since.Local().Format("2006-01-02 15:04"))
		if !s.LastPull.IsZero() {
			fmt.Printf("  copied from the bucket: %s ago\n", time.Since(s.LastPull).Round(time.Second))
		}
		if s.ReplayLSN != "" {
			fmt.Printf("  replayed to: %s", s.ReplayLSN)
			if s.SegmentsBehind >= 0 {
				fmt.Printf(", %d segment(s) behind the bucket's copy", s.SegmentsBehind)
			}
			fmt.Println()
		}
	} else if s.Configured {
		fmt.Printf("Standby: on this machine at %s, since %s\n", s.Addr, s.Since.Local().Format("2006-01-02 15:04"))
		state := "not running"
		if s.Running {
			state = "running, not streaming"
		}
		if s.Streaming {
			state = "streaming"
		}
		fmt.Printf("  state: %s\n", state)
		if s.LagBytes >= 0 {
			fmt.Printf("  behind the database: %d bytes of WAL\n", s.LagBytes)
		}
		if s.ReplayLSN != "" {
			fmt.Printf("  replayed to: %s", s.ReplayLSN)
			if !s.ReplayedAt.IsZero() {
				fmt.Printf(" (last transaction %s ago)", time.Since(s.ReplayedAt).Round(time.Second))
			}
			fmt.Println()
		}
	}
	if f := s.LastFailover; f != nil {
		fmt.Printf("Last failover: %s, from %s to %s", f.At.Local().Format("2006-01-02 15:04"), f.From, f.To)
		if f.Backup != "" {
			fmt.Printf(", base backup %s taken after", f.Backup)
		}
		fmt.Println()
	}
	if s.Healthy {
		fmt.Println("Standby healthy: yes")
		return
	}
	fmt.Println("Standby healthy: no")
	fmt.Println("  -", s.Problem)
}

// vaultFailoverCmd is `fox vault failover`: the vault's part of a failover
// alone. The operator's, at the command line: there is no API route, as
// there is none for `fox ha failover`.
func vaultFailoverCmd(args []string) {
	if !hasFlag(args, "--yes") {
		fmt.Fprintf(os.Stderr, "%s vault failover stops the vault database and promotes its standby in its place.\n"+
			"Values written to the database and not yet on the standby are lost. Run it with --yes.\n", brand.CLI)
		os.Exit(2)
	}
	r, err := branch.VaultFailover(func(f string, a ...any) { fmt.Printf("  "+f+"\n", a...) })
	if err != nil {
		recordVault(auth.EvVaultStandby, "", "failover FAILED: "+err.Error())
		must(err)
	}
	recordVault(auth.EvVaultStandby, "", fmt.Sprintf("failover: the standby at %s promoted in place of the database at %s", r.To, r.From))
	fmt.Printf("The vault failed over: its database is now the copy at %s; the service reads from it.\n", r.To)
	if r.Mode == "shipping" {
		fmt.Printf("Its backups go to the bucket again. The old primary must not be started as a vault again: it would write to the same archive.\n")
		return
	}
	fmt.Printf("There is no standby now: %s vault standby enable makes one (on %s's old volume).\n", brand.CLI, r.From)
}

// The vault goes with main's HA (B1 decision 3): what `fox ha enable`,
// `failover` and `disable` do to the vault after main's part. A failure of
// the vault's part is said and does not undo main's.
func vaultFollowsHA(action string) {
	if !edition.Has(edition.Vault) || !branch.VaultSetUp() {
		return
	}
	switch action {
	case "enable":
		fmt.Println("Making the vault's standby too…")
		if err := branch.VaultStandbyEnable(); err != nil {
			fmt.Fprintf(os.Stderr, "warning: main's standby is made, the vault's is not: %v\n  %s vault standby enable tries again\n", err, brand.CLI)
			return
		}
		s := branch.ReadVaultStandbyStatus()
		recordVault(auth.EvVaultStandby, "", "standby made at "+s.Addr+" with main's (ha enable)")
		fmt.Printf("The vault's standby is streaming at %s.\n", s.Addr)
	case "failover":
		r, err := branch.VaultFailover(func(f string, a ...any) { fmt.Printf("  vault: "+f+"\n", a...) })
		switch {
		case errors.Is(err, branch.ErrNoVaultStandby):
			fmt.Println("The vault has no standby: its database stays where it is.")
		case err != nil:
			recordVault(auth.EvVaultStandby, "", "failover with main's FAILED: "+err.Error())
			fmt.Fprintf(os.Stderr, "warning: main failed over, the vault did not: %v\n  %s vault failover --yes tries again\n", err, brand.CLI)
		default:
			recordVault(auth.EvVaultStandby, "", fmt.Sprintf("failover with main's (ha failover): the standby at %s promoted in place of the database at %s", r.To, r.From))
			fmt.Printf("The vault failed over with main: its database is now the copy at %s.\n", r.To)
		}
	case "disable":
		if err := branch.VaultStandbyDisable(); err != nil {
			fmt.Fprintf(os.Stderr, "warning: the vault's standby was not removed: %v\n", err)
			return
		}
		recordVault(auth.EvVaultStandby, "", "standby removed with main's (ha disable)")
	}
}

// vaultShippingLines are fox check's vault lines on a machine whose vault is
// a standby fed from the bucket: no service runs here until a failover, so
// the primary's lines do not apply.
func vaultShippingLines(s branch.VaultStandbyStatus, tok branch.VaultTokenState) []checkLine {
	out := []checkLine{ok("vault", "a standby of another machine's vault, fed from its bucket; the service starts at a failover")}
	if s.Healthy {
		out = append(out, ok("vault standby", fmt.Sprintf("replaying from %s, %d segment(s) behind", s.Addr, s.SegmentsBehind)))
	} else {
		out = append(out, warn("vault standby", s.Problem, brand.CLI+" vault standby status"))
	}
	switch {
	case !tok.Software:
		out = append(out, ok("vault keys", "in this machine's HSM"))
	case tok.Fingerprint != "":
		out = append(out, ok("vault keys", "the software token's keys are here ("+tok.Fingerprint+")"))
	default:
		out = append(out, warn("vault keys", "the keys are not on this machine: a failover could not read a value", brand.CLI+" vault token import FILE"))
	}
	return out
}
