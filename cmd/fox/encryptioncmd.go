// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/thefoxbyte/foxbyte/internal/atrest"
	"github.com/thefoxbyte/foxbyte/internal/auth"
	"github.com/thefoxbyte/foxbyte/internal/branch"
	"github.com/thefoxbyte/foxbyte/internal/brand"
	"github.com/thefoxbyte/foxbyte/internal/daemon"
	"github.com/thefoxbyte/foxbyte/internal/edition"
)

// encryptionCmd is encryption at rest with the customer's own key (review
// follow-up B3):
//
//	fox encryption setup --provider vault-transit --vault-addr <url> --key <name> [--mount m] [--namespace n] [--token-file f | --token-env V] [--ca-file f] [--yes]
//	fox encryption setup --provider aws-kms --key <arn> [--region r] [--endpoint url] [--profile p] [--context k=v] [--yes]
//	fox encryption setup --provider pkcs11 --hsm-dir <dir> --hsm-lib <lib> --token <label> --pin-file <f> --key <label> [--hsm-env-file f] [--key-id id] [--yes]
//	fox encryption setup --provider command --wrap "<cmd>" --unwrap "<cmd>" [--key-id id] [--yes]
//	fox encryption migrate --provider … [--yes]   an install that has data
//	fox encryption migrate --finalize [--yes]     remove the plain copies it kept
//	fox encryption migrate --rollback [--yes]     return to them
//	fox encryption rotate [--wrap-only] [--provider … ] [--yes]
//	fox encryption status [--json]
//	fox encryption unlock     unlock without starting anything
//	fox encryption recovery export --out FILE [--force]           (passphrase on stdin)
//	fox encryption recovery import FILE --provider … [--yes]      (passphrase on stdin)
//
// Setting up is Enterprise; unlocking, and importing a recovery copy, never
// ask for a licence.
func encryptionCmd(args []string) {
	if len(args) == 0 {
		encryptionUsage()
	}
	switch args[0] {
	case "setup":
		encryptionSetup(args[1:])
	case "migrate":
		encryptionMigrate(args[1:])
	case "rotate":
		encryptionRotate(args[1:])
	case "status":
		encryptionStatus(args[1:])
	case "recovery":
		encryptionRecovery(args[1:])
	case "unlock":
		must(branch.UnlockAtRest())
		if !branch.AtRestOn() {
			fmt.Println("encryption at rest is not set up on this install: nothing to unlock")
			return
		}
		fmt.Println("unlocked")
	default:
		encryptionUsage()
	}
}

func encryptionUsage() {
	fmt.Fprintf(os.Stderr, `usage:
  %[1]s encryption setup --provider vault-transit --vault-addr <url> --key <name> [--mount <m>] [--namespace <n>]
                          [--token-file <f> | --token-env <VAR>] [--ca-file <f>] [--yes]
  %[1]s encryption setup --provider aws-kms --key <arn> [--region <r>] [--endpoint <url>] [--profile <p>] [--context k=v,…] [--yes]
  %[1]s encryption setup --provider pkcs11 --hsm-dir <dir> --hsm-lib <lib in dir> --token <label> --pin-file <f> --key <label>
                          [--hsm-env-file <f>] [--key-id <id>] [--yes]
                          (the HSM the vault uses; the PIN file and the directory outside the state directory)
  %[1]s encryption setup --provider command --wrap "<cmd>" --unwrap "<cmd>" [--key-id <id>] [--yes]
  %[1]s encryption migrate --provider <as for setup> … [--yes]
  %[1]s encryption migrate --finalize [--yes]
  %[1]s encryption migrate --rollback [--yes]
  %[1]s encryption rotate [--yes]                 a new data key in every root (seconds; no data rewritten)
  %[1]s encryption rotate --wrap-only [--provider <as for setup> …] [--yes]
                                                  the same data key wrapped again (a key rotated at the provider,
                                                  or another key or provider)
  %[1]s encryption status [--json]
  %[1]s encryption unlock
  %[1]s encryption recovery export --out <file> [--force]
                                                  the data key sealed under a passphrase (stdin), kept off this
                                                  machine: optional, for a provider that is lost
  %[1]s encryption recovery import <file> --provider <as for setup> … [--yes]
                                                  open it (passphrase on stdin) and wrap the key with that provider
`, brand.CLI)
	os.Exit(2)
}

// providerFlags maps each provider's flags to its settings.
var providerFlags = map[string]map[string]string{
	"vault-transit": {"--vault-addr": "addr", "--key": "key", "--mount": "mount", "--namespace": "namespace",
		"--token-file": "token_file", "--token-env": "token_env", "--ca-file": "ca_file"},
	"aws-kms": {"--key": "key", "--region": "region", "--endpoint": "endpoint", "--profile": "profile", "--context": "context"},
	"command": {"--wrap": "wrap", "--unwrap": "unwrap", "--key-id": "key_id"},
	"pkcs11": {"--hsm-dir": "hsm_dir", "--hsm-lib": "hsm_lib", "--hsm-env-file": "hsm_env_file", "--token": "token",
		"--pin-file": "pin_file", "--key": "key", "--key-id": "key_id"},
}

// providerSettings reads a provider's flags. A flag that belongs to no
// provider, or to another, is refused rather than ignored.
func providerSettings(args []string) (string, map[string]string, error) {
	name := optValue(args, "--provider")
	if name == "" {
		return "", nil, fmt.Errorf("--provider is required (%s)", strings.Join(atrest.Providers(), ", "))
	}
	flags, ok := providerFlags[name]
	if !ok {
		return "", nil, fmt.Errorf("no key provider %q (there are %s)", name, strings.Join(atrest.Providers(), ", "))
	}
	s := map[string]string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--yes":
		case a == "--provider":
			i++
		case strings.HasPrefix(a, "--"):
			setting, ok := flags[a]
			if !ok {
				return "", nil, fmt.Errorf("%s is not a setting of %s", a, name)
			}
			if i+1 >= len(args) {
				return "", nil, fmt.Errorf("%s needs a value", a)
			}
			i++
			s[setting] = args[i]
		default:
			return "", nil, fmt.Errorf("unexpected %q", a)
		}
	}
	return name, s, nil
}

func encryptionSetup(args []string) {
	requireFeature(edition.Encryption)
	name, settings, err := providerSettings(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		encryptionUsage()
	}
	for svc := range services {
		if daemon.Alive(svc) {
			die(fmt.Errorf("the %s server is running: stop the stack first with `%s stop`", svc, brand.CLI))
		}
	}
	must(branch.AtRestSetupCheck())
	p, err := atrest.New(name, settings)
	must(err)

	fmt.Printf("Checking %s: wrapping a test key and unwrapping it…\n", p.Describe())
	id, err := atrest.SelfTest(context.Background(), p)
	must(err)
	fmt.Printf("  ok, key %s\n\n", id)
	fmt.Println("Setting up encryption at rest will:")
	fmt.Println("  - make a data key and keep it only wrapped by that key, in " + atrest.BootPath())
	fmt.Println("  - make the branches, the audit log and the object store encrypted datasets (aes-256-gcm)")
	fmt.Printf("  - move the state directory %s into an encrypted dataset\n", brand.StateDir())
	fmt.Printf("  - unlock them at every `%s start`, through the provider: revoke the key there, and the next start cannot\n", brand.CLI)
	fmt.Println()
	fmt.Println(branch.AtRestLimit)
	if note := branch.AtRestARMNote(); note != "" {
		fmt.Println(note)
	}
	if w := branch.AtRestBackupWarning(); w != "" {
		fmt.Println(w)
	}
	if !hasFlag(args, "--yes") {
		fmt.Println("\nNothing was changed. Run it again with --yes to set it up.")
		return
	}
	fmt.Println()
	b, err := branch.SetupAtRest(p, cliActor())
	must(err)
	fmt.Printf("\nEncryption at rest is set up: %s, key %s.\n", b.Provider, b.KeyID)
	fmt.Printf("Encrypted: %s.\n", strings.Join(b.Roots, ", "))
	fmt.Printf("Start the stack with `%s start`; it unlocks first.\n", brand.CLI)
}

// lockedAllowed is what may run while an encrypted install is locked: what
// starts or stops it, unlocks it, or reads nothing from its state.
func lockedAllowed(cmd string) bool {
	switch cmd {
	case "start", "up", "stop", "down", "encryption", "version", "-v", "--version",
		"help", "-h", "--help", "setup", "vm", "uninstall":
		return true
	}
	return false
}

// encryptionMigrate moves an install that has data to encryption at rest:
// copies while it serves, a short stop for the last copy and the swap, and
// the plain copies kept until --finalize (or returned to by --rollback).
func encryptionMigrate(args []string) {
	switch {
	case hasFlag(args, "--finalize"):
		encryptionMigrateFinalize(args)
		return
	case hasFlag(args, "--rollback"):
		encryptionMigrateRollback(args)
		return
	}
	requireFeature(edition.Encryption)
	name, settings, err := providerSettings(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		encryptionUsage()
	}
	plan := branch.PlanAtRestMigrate()
	plan.Render(os.Stdout)
	if len(plan.Refusals) > 0 {
		os.Exit(1)
	}
	p, err := atrest.New(name, settings)
	must(err)
	fmt.Printf("\nChecking %s: wrapping a test key and unwrapping it…\n", p.Describe())
	id, err := atrest.SelfTest(context.Background(), p)
	must(err)
	fmt.Printf("  ok, key %s\n\n", id)
	fmt.Println(branch.AtRestLimit)
	if note := branch.AtRestARMNote(); note != "" {
		fmt.Println(note)
	}
	if w := branch.AtRestBackupWarning(); w != "" {
		fmt.Println(w)
	}
	if !hasFlag(args, "--yes") {
		fmt.Println("\nNothing was changed. Run it again with --yes to migrate.")
		return
	}
	fmt.Println()
	running := stackRunning()
	b, err := branch.MigrateAtRest(p, cliActor(), stopStack)
	if running {
		fmt.Println("\nStarting the install again…")
		if serr := startStack(); serr != nil {
			fmt.Fprintf(os.Stderr, "warning: starting it again: %v\n", serr)
		}
	}
	must(err)
	fmt.Printf("\nThis install is encrypted at rest: %s, key %s.\n", b.Provider, b.KeyID)
	fmt.Printf("The plain copies are kept: %s.\n", strings.Join(b.Plain, ", "))
	fmt.Printf("Check the install, then remove them with `%s encryption migrate --finalize`,\n", brand.CLI)
	fmt.Printf("or go back to them (losing what was written since) with `%s encryption migrate --rollback`.\n", brand.CLI)
}

func encryptionMigrateFinalize(args []string) {
	_, err := branch.ShowAtRestPlain(os.Stdout)
	must(err)
	fmt.Println("\n--finalize removes them for good: --rollback will no longer be possible.")
	if !hasFlag(args, "--yes") {
		fmt.Println("Nothing was changed. Run it again with --yes to remove them.")
		return
	}
	must(branch.FinalizeAtRestMigrate(cliActor()))
	fmt.Println("Finalized: only the encrypted data is left.")
}

func encryptionMigrateRollback(args []string) {
	_, err := branch.ShowAtRestPlain(os.Stdout)
	must(err)
	fmt.Println("\n--rollback stops the install, puts these back, and removes the encrypted data and the")
	fmt.Println("boot file: whatever was written since the migration is lost.")
	if !hasFlag(args, "--yes") {
		fmt.Println("Nothing was changed. Run it again with --yes to roll back.")
		return
	}
	running := stackRunning()
	err = branch.RollbackAtRestMigrate(cliActor(), stopStack)
	if err == nil && running {
		fmt.Println("Starting the install again…")
		err = startStack()
	}
	must(err)
	fmt.Println("Rolled back: the install is plain again, as it was before the migration.")
}

// stackRunning says whether any server or main's database is running.
func stackRunning() bool {
	for svc := range services {
		if daemon.Alive(svc) {
			return true
		}
	}
	running, _ := branch.RunningBranches()
	return len(running) > 0
}

// stopStack is `fox stop`: the servers, then every container.
func stopStack() error {
	for name := range services {
		daemon.Stop(name)
	}
	return branch.Down()
}

// startStack is what `fox start` starts.
func startStack() error {
	if err := branch.Up(); err != nil {
		return err
	}
	for name, args := range services {
		if err := daemon.Start(name, args); err != nil {
			return err
		}
	}
	return nil
}

// encryptionRotate rotates the key: a new data key in every root, or with
// --wrap-only the same one wrapped again (and with provider flags, by
// another key or provider).
func encryptionRotate(args []string) {
	requireFeature(edition.Encryption)
	if !branch.AtRestOn() {
		die(fmt.Errorf("this install is not encrypted at rest"))
	}
	wrapOnly := hasFlag(args, "--wrap-only")
	var p atrest.Provider
	if optValue(args, "--provider") != "" {
		if !wrapOnly {
			die(fmt.Errorf("--provider moves the data key to another key or provider: it goes with --wrap-only (rotate the data key itself separately)"))
		}
		var rest []string
		for _, a := range args {
			if a != "--wrap-only" {
				rest = append(rest, a)
			}
		}
		name, settings, err := providerSettings(rest)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			encryptionUsage()
		}
		p, err = atrest.New(name, settings)
		must(err)
	} else {
		for _, a := range args {
			if a != "--yes" && a != "--wrap-only" {
				fmt.Fprintf(os.Stderr, "error: unexpected %q\n", a)
				encryptionUsage()
			}
		}
	}
	st := branch.AtRestStatusNow()
	if st.Locked {
		die(branch.ErrAtRestLocked)
	}
	if p != nil {
		fmt.Printf("Checking %s: wrapping a test key and unwrapping it…\n", p.Describe())
		id, err := atrest.SelfTest(context.Background(), p)
		must(err)
		fmt.Printf("  ok, key %s\n\n", id)
	}
	if wrapOnly {
		to := "the same provider and key"
		if p != nil {
			to = p.Describe()
		}
		fmt.Printf("Rotating will wrap the data key again with %s and replace the boot file.\n", to)
		fmt.Println("The data and the datasets' keys are not touched.")
	} else {
		fmt.Printf("Rotating will make a new data key, give it to %s with `zfs change-key`\n", strings.Join(st.Roots, ", "))
		fmt.Printf("(seconds; no data is rewritten), and wrap it with %s, key %s.\n", st.Provider, st.KeyID)
		fmt.Println(branch.AtRestZFSLimit)
	}
	if !hasFlag(args, "--yes") {
		fmt.Println("\nNothing was changed. Run it again with --yes to rotate.")
		return
	}
	fmt.Println()
	b, err := branch.RotateAtRest(p, cliActor(), wrapOnly)
	must(err)
	fmt.Printf("\nRotated: %s, key %s.\n", b.Provider, b.KeyID)
}

// encryptionStatus prints encryption at rest on this install. Every
// edition; it reads the security log only when unlocked.
func encryptionStatus(args []string) {
	for _, a := range args {
		if a != "--json" {
			fmt.Fprintf(os.Stderr, "error: unexpected %q\n", a)
			encryptionUsage()
		}
	}
	st := branch.AtRestStatusNow()
	if st.On && !st.Locked {
		if s, err := auth.OpenFromEnv(); err == nil {
			st = st.WithLastUnlock(s)
			s.Close()
		}
	}
	if hasFlag(args, "--json") {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		must(enc.Encode(st))
	} else {
		st.Render(os.Stdout)
	}
	if st.On && !st.OK() {
		os.Exit(1)
	}
}

// encryptionRecovery is the optional recovery copy of the data key (B3,
// decided 8 December 2026): exported sealed under a passphrase, imported to
// wrap the key again with a provider that works.
func encryptionRecovery(args []string) {
	if len(args) == 0 {
		encryptionUsage()
	}
	switch args[0] {
	case "export":
		requireFeature(edition.Encryption)
		out := optValue(args[1:], "--out")
		if out == "" {
			encryptionUsage()
		}
		for i := 1; i < len(args); i++ {
			switch args[i] {
			case "--out":
				i++
			case "--force":
			default:
				fmt.Fprintf(os.Stderr, "error: unexpected %q\n", args[i])
				encryptionUsage()
			}
		}
		if branch.AtRestCovers(out) {
			die(fmt.Errorf("%s is inside this install's encrypted data, which is what the copy has to open: keep it off this machine", out))
		}
		if _, err := os.Stat(out); err == nil && !hasFlag(args, "--force") {
			die(fmt.Errorf("%s exists: --force writes over it", out))
		}
		fmt.Fprintln(os.Stderr, "The recovery copy opens this install's data with the passphrase alone, whatever happens to the key provider.")
		fmt.Fprintln(os.Stderr, "Without one, revoking the key at the provider is final; with one, it is not.")
		pass := readPassphrase("passphrase for the recovery copy (at least 12 characters): ", true)
		sealed, b, err := branch.ExportAtRestRecovery(pass, cliActor())
		must(err)
		must(os.WriteFile(out, sealed, 0o600))
		fmt.Printf("The data key is sealed in %s (key check %s).\n", out, b.KeyCheck)
		fmt.Println("Keep that file, and its passphrase apart from it, somewhere that is neither this machine nor its backups.")
		fmt.Printf("A full `%s encryption rotate` makes a new data key: export again after one.\n", brand.CLI)
	case "import":
		if len(args) < 2 || strings.HasPrefix(args[1], "-") {
			encryptionUsage()
		}
		data, err := os.ReadFile(args[1])
		must(err)
		name, settings, err := providerSettings(args[2:])
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			encryptionUsage()
		}
		p, err := atrest.New(name, settings)
		must(err)
		fmt.Printf("Checking %s: wrapping a test key and unwrapping it…\n", p.Describe())
		id, err := atrest.SelfTest(context.Background(), p)
		must(err)
		fmt.Printf("  ok, key %s\n\n", id)
		fmt.Println("Importing will open the recovery copy, check its key against the boot file and ZFS, wrap it with")
		fmt.Printf("%s, and replace the boot file %s. The data is not touched.\n", p.Describe(), atrest.BootPath())
		if !hasFlag(args, "--yes") {
			fmt.Println("\nNothing was changed. Run it again with --yes to import.")
			return
		}
		pass := readPassphrase("passphrase: ", false)
		b, err := branch.ImportAtRestRecovery(data, pass, p, cliActor())
		must(err)
		fmt.Printf("\nThe data key is wrapped with %s, key %s.\n", b.Provider, b.KeyID)
		if branch.AtRestLocked() {
			fmt.Printf("`%s start` unlocks the install with it.\n", brand.CLI)
		}
	default:
		encryptionUsage()
	}
}
