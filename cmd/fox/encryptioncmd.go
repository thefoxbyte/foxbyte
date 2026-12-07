// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/thefoxbyte/foxbyte/internal/atrest"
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
//	fox encryption setup --provider command --wrap "<cmd>" --unwrap "<cmd>" [--key-id id] [--yes]
//	fox encryption unlock     unlock without starting anything
//
// Setting up is Enterprise; unlocking never asks for a licence.
func encryptionCmd(args []string) {
	if len(args) == 0 {
		encryptionUsage()
	}
	switch args[0] {
	case "setup":
		encryptionSetup(args[1:])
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
  %[1]s encryption setup --provider command --wrap "<cmd>" --unwrap "<cmd>" [--key-id <id>] [--yes]
  %[1]s encryption unlock
`, brand.CLI)
	os.Exit(2)
}

// providerFlags maps each provider's flags to its settings.
var providerFlags = map[string]map[string]string{
	"vault-transit": {"--vault-addr": "addr", "--key": "key", "--mount": "mount", "--namespace": "namespace",
		"--token-file": "token_file", "--token-env": "token_env", "--ca-file": "ca_file"},
	"aws-kms": {"--key": "key", "--region": "region", "--endpoint": "endpoint", "--profile": "profile", "--context": "context"},
	"command": {"--wrap": "wrap", "--unwrap": "unwrap", "--key-id": "key_id"},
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
