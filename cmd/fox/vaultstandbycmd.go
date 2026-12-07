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
	case "disable":
		must(branch.VaultStandbyDisable())
		recordVault(auth.EvVaultStandby, "", "standby removed")
		fmt.Println("The vault's standby is removed.")
	default:
		fmt.Fprintf(os.Stderr, "usage: %s vault standby [status [--json] | enable | disable]\n", brand.CLI)
		os.Exit(2)
	}
}

func printVaultStandbyStatus(s branch.VaultStandbyStatus) {
	if s.Configured {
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
	fmt.Printf("The vault failed over: its database is now the copy at %s; the service reads from it.\n"+
		"There is no standby now: %s vault standby enable makes one (on %s's old volume).\n", r.To, brand.CLI, r.From)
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
