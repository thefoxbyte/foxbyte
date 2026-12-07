// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/brand"
)

// vaultBackupCmd is `fox vault backup` (review follow-up B1,
// docs/FOX_B1_Vault_Backup_Design.md): the vault database's backups, which go
// to main's target under vault/ unless the vault has a target of its own.
func vaultBackupCmd(args []string) {
	sub := "status"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "status":
		s, err := branch.ReadVaultBackupStatus()
		must(err)
		if hasFlag(args, "--json") {
			printJSON(s)
			return
		}
		printVaultBackupStatus(s)
	case "now", "create":
		b, err := branch.VaultBackupNow()
		must(err)
		recordVault(auth.EvVaultBackup, "", "base backup "+b.Name+" taken and copied to the bucket")
		fmt.Printf("The vault's base backup %s is taken and in the bucket.\n", b.Name)
	case "verify", "check":
		// The restore, rehearsed (B1, design section 4), keys included.
		if hasFlag(args, "--last") {
			s := branch.ReadVaultRestoreState()
			if hasFlag(args, "--json") {
				printJSON(s)
				return
			}
			printVaultRestoreState(s)
			return
		}
		st := openStore()
		if st != nil {
			defer st.Close()
		}
		quietLog := hasFlag(args, "--json")
		c, err := branch.VerifyVaultRestore(st, cliActor(), func(f string, a ...any) {
			if !quietLog {
				fmt.Printf("  "+f+"\n", a...)
			}
		})
		if quietLog {
			printJSON(c)
		}
		if err != nil {
			if st != nil {
				st.Close()
			}
			if c.Step == "" { // refused before it began: not a failed restore
				must(err)
			}
			must(fmt.Errorf("the vault's restore FAILED at %q: %w", c.Step, err))
		}
		if !quietLog {
			fmt.Printf("The vault restores: base backup %s from %s, replayed, opened with %s, the probe read back (%ds).\n", c.Backup, c.Target, c.Keys, c.Seconds)
		}
	case "list":
		bs, err := branch.VaultBucketBackups()
		must(err)
		if hasFlag(args, "--json") {
			printJSON(map[string]any{"backups": bs})
			return
		}
		if len(bs) == 0 {
			fmt.Println("no base backup of the vault in the bucket yet")
			return
		}
		for _, v := range bs {
			fmt.Printf("%s  finished %s  %s\n", v.Name, v.Finished.Local().Format("2006-01-02 15:04"), humanBytes(v.Bytes))
		}
	case "target":
		vaultBackupTarget(args)
	default:
		fmt.Fprintf(os.Stderr, "unknown vault backup command %q\n\n%s", sub, vaultUsage)
		os.Exit(2)
	}
}

func vaultBackupTarget(args []string) {
	sub := ""
	if len(args) > 0 {
		sub = args[0]
	}
	switch sub {
	case "set":
		if len(args) < 2 || strings.HasPrefix(args[1], "-") {
			fmt.Printf("usage: %s vault backup target set s3://bucket[/prefix] --endpoint <https-url> --access-key <key> [--region <r>] [--path-style] [--encrypt|--no-encrypt] [--allow-insecure-http]\n", brand.CLI)
			os.Exit(2)
		}
		bucket, prefix, err := branch.ParseTargetURL(args[1])
		must(err)
		t := branch.Target{Kind: "s3", Bucket: bucket, Prefix: prefix,
			Endpoint:  optValue(args, "--endpoint"),
			AccessKey: optValue(args, "--access-key"),
			Region:    optValue(args, "--region"),
			PathStyle: hasFlag(args, "--path-style")}
		if t.Region == "" {
			t.Region = "us-east-1"
		}
		t.SecretKey = strings.TrimSpace(brand.Getenv("BACKUP_S3_SECRET_KEY"))
		if t.SecretKey == "" {
			fmt.Print("secret key: ")
			line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
			t.SecretKey = strings.TrimSpace(line)
		}
		opts, err := targetSetOptions(args)
		must(err)
		must(branch.SetVaultBackupTarget(t, opts))
		recordVault(auth.EvVaultBackup, "", "target of its own set: "+t.Describe())
	case "clear":
		must(branch.ClearVaultBackupTarget())
		recordVault(auth.EvVaultBackup, "", "target of its own cleared: back to main's")
	case "", "show":
		t, own, err := branch.VaultTarget()
		must(err)
		whose := "main's target"
		if own {
			whose = "a target of its own"
		}
		fmt.Printf("the vault's backups go to %s, %s, under %s\n", whose, t.Describe(), branch.VaultBackupRoot(t))
	default:
		fmt.Fprintf(os.Stderr, "usage: %s vault backup target [show | set s3://… | clear]\n", brand.CLI)
		os.Exit(2)
	}
}

func printVaultBackupStatus(s branch.VaultBackupStatus) {
	whose := "main's target"
	if s.OwnTarget {
		whose = "its own target"
	}
	fmt.Printf("The vault's backups go to %s: %s, under %s\n", whose, s.Target, s.Root)
	if s.Newest != nil {
		fmt.Printf("  newest base backup: %s, %s ago\n", s.Newest.Name, time.Since(s.Newest.Finished).Round(time.Minute))
	} else {
		fmt.Println("  newest base backup: none yet")
	}
	fmt.Printf("  base backups: every %s, %d kept in the bucket\n", s.Interval, s.Retain)
	if !s.LastMirror.IsZero() {
		fmt.Printf("  copied to the bucket: %s ago (must be within %s)\n", time.Since(s.LastMirror).Round(time.Second), s.MirrorWithin)
	}
	if s.Archiver.LastArchived != "" {
		fmt.Printf("  WAL archived: %s, at %s\n", s.Archiver.LastArchived, s.Archiver.LastArchivedAt.Local().Format("2006-01-02 15:04:05"))
	}
	if s.BackedUp {
		fmt.Println("Backed up: yes")
		return
	}
	fmt.Println("Backed up: no")
	for _, p := range s.Problems {
		fmt.Println("  -", p)
	}
}

// printVaultRestoreState is the last rehearsal of the vault's restore.
func printVaultRestoreState(s branch.VaultRestoreState) {
	if s.Last != nil {
		c := s.Last
		result := "restored and opened with " + c.Keys
		if !c.OK {
			result = "FAILED at " + c.Step + ": " + c.Err
		}
		fmt.Printf("Last rehearsal: %s (%s ago): %s\n", c.At.Local().Format("2006-01-02 15:04"), time.Since(c.At).Round(time.Minute), result)
	}
	if s.Proven {
		fmt.Println("Restore proven: yes")
		return
	}
	fmt.Println("Restore proven: no")
	fmt.Println("  -", s.Advice)
}

// vaultTokenCmd is `fox vault token export|import|status` (review B1): the
// software token's files, sealed under a passphrase, for an admin to keep
// somewhere that is neither this machine nor the bucket. A restored vault
// backup cannot be read without them.
func vaultTokenCmd(args []string) {
	sub := "status"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	switch sub {
	case "status":
		s, err := branch.ReadVaultTokenState()
		must(err)
		if hasFlag(args, "--json") {
			printJSON(s)
			return
		}
		switch {
		case !s.Software:
			fmt.Println("The vault's keys are in an HSM: nothing to export. The HSM's own replication holds them at the DR site.")
		case s.Exported && s.Current:
			fmt.Printf("The software token (%s) was exported on %s, as it is now.\n", s.Fingerprint, s.ExportedAt.Local().Format("2006-01-02 15:04"))
		default:
			fmt.Println("warning:", s.Advice)
		}
	case "export":
		out := optValue(args, "--out")
		if out == "" {
			fmt.Fprintf(os.Stderr, "usage: %s vault token export --out FILE   (the passphrase is read from stdin, twice)\n", brand.CLI)
			os.Exit(2)
		}
		if _, err := os.Stat(out); err == nil && !hasFlag(args, "--force") {
			must(fmt.Errorf("%s exists: --force writes over it", out))
		}
		pass := readPassphrase("passphrase for the sealed token (at least 12 characters): ", true)
		sealed, fp, err := branch.VaultTokenExport(pass)
		must(err)
		must(os.WriteFile(out, sealed, 0o600))
		recordVault(auth.EvVaultToken, "", "software token "+fp+" exported, sealed")
		fmt.Printf("The software token (%s) is sealed in %s.\n", fp, out)
		fmt.Println("Keep that file, and its passphrase apart from it, somewhere that is neither this machine nor the bucket.")
		fmt.Println("Without both, a restored vault backup cannot be read.")
	case "import":
		if len(args) < 1 || strings.HasPrefix(args[0], "-") {
			fmt.Fprintf(os.Stderr, "usage: %s vault token import FILE [--replace]   (the passphrase is read from stdin)\n", brand.CLI)
			os.Exit(2)
		}
		data, err := os.ReadFile(args[0])
		must(err)
		pass := readPassphrase("passphrase: ", false)
		label, fp, err := branch.VaultTokenImport(data, pass, hasFlag(args, "--replace"))
		must(err)
		recordVault(auth.EvVaultToken, "", "software token "+fp+" imported ("+label+")")
		fmt.Printf("The software token %q (%s) is in place.\n", label, fp)
	default:
		fmt.Fprintf(os.Stderr, "unknown vault token command %q\n\n%s", sub, vaultUsage)
		os.Exit(2)
	}
}

// readPassphrase reads a line from stdin, and when twice is set and stdin is
// a terminal, a second one that must match.
func readPassphrase(prompt string, twice bool) string {
	r := bufio.NewReader(os.Stdin)
	fmt.Fprint(os.Stderr, prompt)
	line, _ := r.ReadString('\n')
	p := strings.TrimRight(line, "\r\n")
	if twice && isTerminal(os.Stdin) {
		fmt.Fprint(os.Stderr, "again: ")
		again, _ := r.ReadString('\n')
		if strings.TrimRight(again, "\r\n") != p {
			must(fmt.Errorf("the two passphrases differ"))
		}
	}
	return p
}
